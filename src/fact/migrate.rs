//! Creates the v2 schema and copies (read-only, never altering) the legacy `beskar.db` into `beskar-v2.db`,
//! incrementally: each legacy row is recorded in `legacy_copy` with a hash, so a re-run copies only new
//! or changed rows, and colliding ids are remapped. [`cutover`] then makes the v2 store the canonical
//! `beskar.db` once, after backing both up; it is deferred when another beskar has the store open.
use super::merge::LEGACY_PARSER;
use super::model::{Access, Cred, CredKind, Fact, FactRecord, Host, Hostname, HostnameSource, Port, PortState, Proto, Provenance, ScopeStatus, Service, Severity, Vuln};
use super::store::{now, upsert_one, Result, UpsertOpts};
use super::{sanitize, validate, views};
use rusqlite::types::Value as Sql;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

/// Schema version written to `meta.schema_version` by this migration.
pub const SCHEMA_VERSION: i64 = 2;

/// A pre-engagement legacy store (targets without `engagement_id`) is read as this engagement.
pub const LEGACY_ENGAGEMENT_ID: i64 = 1;
pub const LEGACY_LABEL: &str = "legacy-pre-engagement-data";

/// The v2 tables plus the copy bookkeeping. Views are created by [`views::create_all`].
pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS engagements(id INTEGER PRIMARY KEY, label TEXT, created INTEGER NOT NULL, last_touched INTEGER NOT NULL,
    force_gen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS targets(id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL REFERENCES engagements(id), host TEXT NOT NULL,
    first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER,
    scope TEXT NOT NULL DEFAULT 'pending_approval', scope_evidence TEXT, UNIQUE(engagement_id, host));
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, target_id INTEGER, port INTEGER, proto TEXT, rule_id TEXT, fingerprint TEXT, risk TEXT,
    cmd TEXT, why TEXT, status TEXT, evidence TEXT, exit_code INTEGER, secs REAL, output_path TEXT, started INTEGER,
    mode TEXT, parser TEXT, lane_run_id INTEGER, argv_json TEXT);
CREATE INDEX IF NOT EXISTS runs_lookup ON runs(target_id,port,proto,rule_id);
CREATE INDEX IF NOT EXISTS runs_memory ON runs(rule_id,fingerprint);
CREATE TABLE IF NOT EXISTS lessons(key TEXT, rule_id TEXT, runs INTEGER DEFAULT 0, hits INTEGER DEFAULT 0, infos INTEGER DEFAULT 0,
    negs INTEGER DEFAULT 0, last_hit_target TEXT DEFAULT '', last_hit_evidence TEXT DEFAULT '', last_hit_ts INTEGER DEFAULT 0,
    PRIMARY KEY(key,rule_id));
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, key TEXT, note TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS facts (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id),
    kind          TEXT    NOT NULL,
    identity      TEXT    NOT NULL,
    attrs         TEXT    NOT NULL,
    attrs_hash    TEXT    NOT NULL,
    subject       TEXT    NOT NULL,
    port          INTEGER,
    confidence    INTEGER NOT NULL,
    depth         INTEGER NOT NULL DEFAULT 0,
    scope         TEXT    NOT NULL,
    scope_reason  TEXT    NOT NULL DEFAULT '',
    source_lane   TEXT    NOT NULL DEFAULT '',
    source_parser TEXT    NOT NULL DEFAULT '',
    source_tool   TEXT    NOT NULL DEFAULT '',
    run_id        INTEGER REFERENCES runs(id),
    evidence      TEXT    NOT NULL DEFAULT '',
    first_seen    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL,
    UNIQUE(engagement_id, kind, identity)
);
CREATE INDEX IF NOT EXISTS facts_kind    ON facts(engagement_id, kind);
CREATE INDEX IF NOT EXISTS facts_subject ON facts(engagement_id, subject);
CREATE INDEX IF NOT EXISTS facts_scope   ON facts(engagement_id, scope);
CREATE TABLE IF NOT EXISTS lane_runs (
    id               INTEGER PRIMARY KEY,
    engagement_id    INTEGER NOT NULL,
    lane_id          TEXT    NOT NULL,
    instance_key     TEXT    NOT NULL,
    primary_identity TEXT    NOT NULL DEFAULT '',
    trigger_fact_id  INTEGER NOT NULL REFERENCES facts(id),
    bound_fact_ids   TEXT    NOT NULL DEFAULT '[]',
    mode             TEXT    NOT NULL,
    gen              INTEGER NOT NULL DEFAULT 0,
    state            TEXT    NOT NULL,
    reason           TEXT    NOT NULL DEFAULT '',
    run_id           INTEGER REFERENCES runs(id),
    attempts         INTEGER NOT NULL DEFAULT 0,
    queued           INTEGER NOT NULL,
    started          INTEGER,
    finished         INTEGER,
    UNIQUE(engagement_id, lane_id, instance_key, mode, gen)
);
CREATE INDEX IF NOT EXISTS lane_runs_primary ON lane_runs(engagement_id, lane_id, primary_identity, mode, gen);
CREATE INDEX IF NOT EXISTS lane_runs_state ON lane_runs(engagement_id, state);
CREATE TABLE IF NOT EXISTS approvals (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL,
    kind          TEXT    NOT NULL,
    fact_id       INTEGER REFERENCES facts(id),
    lane_run_id   INTEGER REFERENCES lane_runs(id),
    batch_key     TEXT,
    summary       TEXT    NOT NULL,
    evidence      TEXT    NOT NULL DEFAULT '',
    argv_json     TEXT,
    state         TEXT    NOT NULL DEFAULT 'pending',
    created       INTEGER NOT NULL,
    decided       INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS approvals_once ON approvals(
    engagement_id, kind, COALESCE(fact_id,0), COALESCE(lane_run_id,0), COALESCE(batch_key,''))
    WHERE state = 'pending';
CREATE TABLE IF NOT EXISTS scope_config (engagement_id INTEGER PRIMARY KEY, config_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS legacy_copy (tbl TEXT NOT NULL, legacy_key TEXT NOT NULL, row_hash TEXT NOT NULL, v2_id INTEGER, skipped TEXT,
    PRIMARY KEY(tbl, legacy_key));
CREATE TABLE IF NOT EXISTS legacy_lessons (key TEXT NOT NULL, rule_id TEXT NOT NULL, runs INTEGER NOT NULL, hits INTEGER NOT NULL,
    infos INTEGER NOT NULL, negs INTEGER NOT NULL, PRIMARY KEY(key, rule_id));
";

/// Lane-id map for `runs.rule_id` and `lessons.rule_id`. Rules not listed keep
/// their id: the same-id lanes and the retired rules (kept as history only).
pub static LANE_MAP: &[(&str, &str)] = &[
    ("smb-null-shares", "smb-list-fallback"),
    ("smb-netexec", "smb-fingerprint"),
    ("smb-nmap-info", "smb-nse"),
    ("smb-enum4linux", "smb-e4l"),
    ("http-httpx", "web-probe"),
    ("https-testssl", "web-tls-deep"),
    ("http-feroxbuster", "web-content-loud"),
    ("http-nuclei", "web-nuclei"),
    ("http-wpscan", "wpscan"),
    ("searchsploit-version", "searchsploit"),
    ("generic-banner-grab", "banner-grab"),
    ("ssh-auth-methods", "ssh-nse"),
    ("smtp-commands", "smtp-caps"),
    ("smtp-vrfy", "smtp-caps"),
    ("smtp-open-relay", "smtp-relay"),
    ("rdp-enc", "rdp-ntlm"),
    ("ldap-rootdse", "ldap-rootdse"),
    ("nfs-exports", "nfs-exports"),
    ("snmp-public", "snmp-public"),
    ("ftp-anon", "ftp-anon"),
    ("ssh-audit", "ssh-audit-loud"),
    ("dns-axfr", "dns-axfr"),
    ("mysql-info", "mysql-info"),
    ("redis-info", "redis-info"),
    ("mongodb-info", "mongodb-info"),
    ("vnc-info", "vnc-info"),
    ("telnet-info", "telnet-info"),
];

/// Legacy rules with no v1 lane; their runs and lessons keep the old id as history.
pub static RETIRED_RULES: &[&str] = &["ssh-hydra", "ftp-hydra", "https-sslscan", "http-whatweb", "http-nikto", "http-headers", "http-robots", "smb-vuln-scripts"];

/// The v1 lane id for a legacy rule id.
pub fn lane_for_rule(rule: &str) -> String {
    LANE_MAP.iter().find(|(r, _)| *r == rule).map(|(_, l)| l.to_string()).unwrap_or_else(|| rule.to_string())
}

/// Old lesson keys `"{canon}|{product}"` become `"service|{canon}|{product}"`.
pub fn lesson_key(old: &str) -> String {
    format!("service|{}", old)
}

/// Split the legacy `services.scripts` text (`[id]\n{output}` entries joined by `\n`) back into
/// NSE id → output. Text before the first header is kept under `output`.
pub fn split_scripts(s: &str) -> BTreeMap<String, String> {
    fn header(line: &str) -> Option<&str> {
        let id = line.strip_prefix('[')?.strip_suffix(']')?;
        (!id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))).then_some(id)
    }
    let mut out = BTreeMap::new();
    if s.is_empty() {
        return out;
    }
    let mut cur: (String, Vec<&str>) = ("output".to_string(), Vec::new());
    let mut started = false;
    for line in s.split('\n') {
        if let Some(id) = header(line) {
            if started || !cur.1.is_empty() {
                out.insert(std::mem::take(&mut cur.0), cur.1.join("\n"));
            }
            cur = (id.to_string(), Vec::new());
            started = true;
        } else {
            cur.1.push(line);
        }
    }
    out.insert(cur.0, cur.1.join("\n"));
    out
}

/// Create every table, index and view (idempotent). Views are recreated only when their
/// definitions changed.
pub fn create_schema(conn: &Connection) -> Result<()> {
    with_tx(conn, |c| {
        c.execute_batch(SCHEMA)?;
        let want = views::definitions_hash();
        let have: Option<String> = c.query_row("SELECT value FROM meta WHERE key='views_hash'", [], |r| r.get(0)).optional()?;
        let present: i64 = c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='view'", [], |r| r.get(0))?;
        if have.as_deref() != Some(want.as_str()) || present < views::VIEWS.len() as i64 {
            views::create_all(c)?;
            set_meta(c, "views_hash", &want)?;
        }
        if get_meta(c, "schema_version")?.as_deref() != Some(&SCHEMA_VERSION.to_string()) {
            set_meta(c, "schema_version", &SCHEMA_VERSION.to_string())?;
        }
        Ok(())
    })
}

/// Run on the v2 connection inside `StoreHandle::open`. `legacy` is the legacy `beskar.db`
/// path; it is opened read-only and never written.
pub fn migrate_facts_v1(conn: &Connection, legacy: &Path) -> Result<()> {
    with_tx(conn, |c| {
        create_schema(c)?;
        if legacy.exists() {
            copy_legacy(c, legacy)?;
            set_meta(c, "legacy_copied_at", &now().to_string())?;
        }
        Ok(())
    })
}

fn with_tx<T>(c: &Connection, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    if !c.is_autocommit() {
        return f(c);
    }
    c.execute_batch("BEGIN IMMEDIATE")?;
    match f(c) {
        Ok(v) => {
            c.execute_batch("COMMIT")?;
            Ok(v)
        }
        Err(e) => {
            let _ = c.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

pub(crate) fn get_meta(c: &Connection, key: &str) -> Result<Option<String>> {
    Ok(c.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0)).optional()?)
}

pub(crate) fn set_meta(c: &Connection, key: &str, value: &str) -> Result<()> {
    c.execute("INSERT INTO meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [key, value])?;
    Ok(())
}

/// What one copy pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CopyStats {
    pub engagements: u32,
    pub targets: u32,
    pub runs: u32,
    pub notes: u32,
    pub lessons: u32,
    pub facts: u32,
    /// rows that landed on a new id because theirs was taken in v2
    pub remapped: u32,
    pub skipped: u32,
}

/// Open the legacy store read-only.
fn open_legacy(path: &Path) -> Result<Connection> {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_URI)?;
    c.busy_timeout(Duration::from_secs(30))?;
    c.execute_batch("PRAGMA query_only = ON;")?;
    Ok(c)
}

/// One copy pass from the legacy file into `v2` (the caller holds the v2 transaction).
pub fn copy_legacy(v2: &Connection, legacy: &Path) -> Result<CopyStats> {
    let lc = open_legacy(legacy)?;
    lc.execute_batch("BEGIN")?;
    let r = Copier::new(v2, &lc).run();
    let _ = lc.execute_batch("COMMIT");
    r
}

// --- legacy row access -------------------------------------------------------------------------

fn table_exists(c: &Connection, name: &str) -> Result<bool> {
    Ok(c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get::<_, i64>(0))? > 0)
}

/// Every row of `table` with `cols` in order; a column the legacy version lacks reads as NULL, a
/// missing table as no rows.
fn read_rows(c: &Connection, table: &str, cols: &[&str]) -> Result<Vec<Vec<Sql>>> {
    if !table_exists(c, table)? {
        return Ok(Vec::new());
    }
    let have: HashSet<String> = {
        let mut st = c.prepare("SELECT name FROM pragma_table_info(?1)")?;
        let names = st.query_map([table], |r| r.get::<_, String>(0))?;
        names.collect::<rusqlite::Result<_>>()?
    };
    let select: Vec<String> = cols.iter().map(|col| if have.contains(*col) { format!("\"{}\"", col) } else { format!("NULL AS \"{}\"", col) }).collect();
    let mut st = c.prepare(&format!("SELECT {} FROM \"{}\"", select.join(","), table))?;
    let n = cols.len();
    let rows = st.query_map([], |r| (0..n).map(|i| r.get::<_, Sql>(i)).collect::<rusqlite::Result<Vec<Sql>>>())?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn int(v: &Sql) -> Option<i64> {
    match v {
        Sql::Integer(i) => Some(*i),
        Sql::Real(f) => Some(*f as i64),
        Sql::Text(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn txt(v: &Sql) -> Option<String> {
    match v {
        Sql::Text(s) => Some(s.clone()),
        Sql::Integer(i) => Some(i.to_string()),
        Sql::Real(f) => Some(f.to_string()),
        Sql::Blob(b) => Some(String::from_utf8_lossy(b).into_owned()),
        Sql::Null => None,
    }
}

fn port_of(v: &Sql) -> Option<u16> {
    int(v).and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0)
}

fn row_hash(row: &[Sql]) -> String {
    let mut h = Sha256::new();
    for v in row {
        match v {
            Sql::Null => h.update(b"N;"),
            Sql::Integer(i) => h.update(format!("I{};", i).as_bytes()),
            Sql::Real(f) => h.update(format!("R{:?};", f).as_bytes()),
            Sql::Text(s) => h.update(format!("T{}:{};", s.len(), s).as_bytes()),
            Sql::Blob(b) => h.update(format!("B{}:{};", b.len(), hex::encode(b)).as_bytes()),
        }
    }
    hex::encode(h.finalize())
}

/// A composite legacy key; the unit separator cannot appear in what the legacy engine stores.
fn key_of(parts: &[&Sql]) -> String {
    parts.iter().map(|v| txt(v).unwrap_or_default()).collect::<Vec<_>>().join("\u{1f}")
}

type Seen = HashMap<String, (String, Option<i64>)>;

fn load_seen(v2: &Connection, tbl: &str) -> Result<Seen> {
    let mut st = v2.prepare("SELECT legacy_key, row_hash, v2_id FROM legacy_copy WHERE tbl=?1")?;
    let rows = st.query_map([tbl], |r| Ok((r.get::<_, String>(0)?, (r.get::<_, String>(1)?, r.get::<_, Option<i64>>(2)?))))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn mark(v2: &Connection, tbl: &str, key: &str, hash: &str, v2_id: Option<i64>, skipped: Option<&str>) -> Result<()> {
    v2.execute(
        "INSERT INTO legacy_copy(tbl,legacy_key,row_hash,v2_id,skipped) VALUES(?1,?2,?3,?4,?5)
         ON CONFLICT(tbl,legacy_key) DO UPDATE SET row_hash=excluded.row_hash, v2_id=excluded.v2_id, skipped=excluded.skipped",
        params![tbl, key, hash, v2_id, skipped],
    )?;
    Ok(())
}

fn id_free(v2: &Connection, table: &str, id: i64) -> Result<bool> {
    Ok(v2.query_row(&format!("SELECT NOT EXISTS(SELECT 1 FROM {} WHERE id=?1)", table), [id], |r| r.get::<_, bool>(0))?)
}

/// Unchanged since the last copy (or skipped and still unchanged).
fn unchanged(seen: &Seen, key: &str, hash: &str) -> bool {
    seen.get(key).is_some_and(|(h, _)| h == hash)
}

// --- the copy ----------------------------------------------------------------------------------

struct LegacyTarget {
    v2: i64,
    eng: i64,
    host: String,
    ip: Option<IpAddr>,
    authorized: bool,
}

struct Copier<'a> {
    v2: &'a Connection,
    lc: &'a Connection,
    eng: HashMap<i64, i64>,
    targets: HashMap<i64, LegacyTarget>,
    runs: HashMap<i64, i64>,
    run_targets: HashSet<i64>,
    touched: BTreeSet<i64>,
    stats: CopyStats,
}

const AUTHORIZED: &str = "legacy_authorized";
const UNAUTHORIZED: &str = "legacy_unauthorized";
const HOSTNAME: &str = "legacy_hostname";

impl<'a> Copier<'a> {
    fn new(v2: &'a Connection, lc: &'a Connection) -> Copier<'a> {
        Copier { v2, lc, eng: HashMap::new(), targets: HashMap::new(), runs: HashMap::new(), run_targets: HashSet::new(), touched: BTreeSet::new(), stats: CopyStats::default() }
    }

    fn run(mut self) -> Result<CopyStats> {
        self.run_targets = read_rows(self.lc, "runs", &["target_id"])?.iter().filter_map(|r| int(&r[0])).collect();
        self.engagements()?;
        self.targets()?;
        self.runs()?;
        self.target_facts()?;
        self.notes()?;
        self.lessons()?;
        self.services()?;
        self.credentials()?;
        self.access_levels()?;
        self.findings()?;
        Ok(self.stats)
    }

    fn skip(&mut self, tbl: &str, key: &str, hash: &str, why: &str) -> Result<()> {
        self.stats.skipped += 1;
        tracing::debug!(table = tbl, key, why, "legacy row not copied");
        mark(self.v2, tbl, key, hash, None, Some(why))
    }

    fn engagements(&mut self) -> Result<()> {
        let rows = if table_exists(self.lc, "engagements")? {
            read_rows(self.lc, "engagements", &["id", "label", "created", "last_touched"])?
        } else if table_exists(self.lc, "targets")? {
            // a pre-engagement store: everything belongs to the legacy engagement (store.rs migrate_targets)
            vec![vec![Sql::Integer(LEGACY_ENGAGEMENT_ID), Sql::Text(LEGACY_LABEL.into()), Sql::Integer(0), Sql::Integer(0)]]
        } else {
            Vec::new()
        };
        let seen = load_seen(self.v2, "engagements")?;
        for row in rows {
            let Some(id) = int(&row[0]) else { continue };
            let label = txt(&row[1]);
            let created = int(&row[2]).unwrap_or(0);
            let touched = int(&row[3]).unwrap_or(created);
            let (key, h) = (id.to_string(), row_hash(&row));
            let v2id = match seen.get(&key) {
                Some((old, Some(v2id))) => {
                    if *old != h {
                        self.v2.execute("UPDATE engagements SET last_touched=MAX(last_touched,?2) WHERE id=?1", params![v2id, touched])?;
                        mark(self.v2, "engagements", &key, &h, Some(*v2id), None)?;
                    }
                    *v2id
                }
                _ => {
                    let v2id = if id_free(self.v2, "engagements", id)? {
                        self.v2.execute("INSERT INTO engagements(id,label,created,last_touched,force_gen) VALUES(?1,?2,?3,?4,0)", params![id, label, created, touched])?;
                        id
                    } else {
                        let label = Some(match label {
                            Some(l) => format!("{} (legacy)", l),
                            None => "(legacy)".to_string(),
                        });
                        self.v2.execute("INSERT INTO engagements(label,created,last_touched,force_gen) VALUES(?1,?2,?3,0)", params![label, created, touched])?;
                        self.stats.remapped += 1;
                        self.v2.last_insert_rowid()
                    };
                    mark(self.v2, "engagements", &key, &h, Some(v2id), None)?;
                    self.stats.engagements += 1;
                    v2id
                }
            };
            self.eng.insert(id, v2id);
        }
        Ok(())
    }

    fn targets(&mut self) -> Result<()> {
        let rows = read_rows(self.lc, "targets", &["id", "engagement_id", "host", "first_seen", "last_seen", "authorized_at"])?;
        let seen = load_seen(self.v2, "targets")?;
        for row in rows {
            let Some(id) = int(&row[0]) else { continue };
            let (key, h) = (id.to_string(), row_hash(&row));
            let leng = int(&row[1]).unwrap_or(LEGACY_ENGAGEMENT_ID);
            let (Some(&eng), Some(raw)) = (self.eng.get(&leng), txt(&row[2])) else {
                if !unchanged(&seen, &key, &h) {
                    self.skip("targets", &key, &h, "no engagement or no host")?;
                }
                continue;
            };
            let ip = raw.trim().parse::<IpAddr>().ok().map(|a| a.to_canonical());
            let host = ip.map(|a| a.to_string()).unwrap_or_else(|| raw.clone());
            let (first, last, auth) = (int(&row[3]), int(&row[4]), int(&row[5]));
            let qualifies = ip.is_some() && (auth.is_some() || self.run_targets.contains(&id));
            let (scope, why) = match (ip.is_some(), qualifies) {
                (true, true) => ("in_scope", AUTHORIZED),
                (true, false) => ("pending_approval", UNAUTHORIZED),
                (false, _) => ("pending_approval", HOSTNAME),
            };
            let mut changed = true;
            let v2id = match seen.get(&key) {
                Some((old, Some(v2id))) => {
                    changed = *old != h;
                    if changed {
                        self.update_target(*v2id, first, last, auth)?;
                    }
                    *v2id
                }
                _ => {
                    let existing: Option<i64> = self.v2.query_row("SELECT id FROM targets WHERE engagement_id=?1 AND host=?2", params![eng, host], |r| r.get(0)).optional()?;
                    match existing {
                        Some(t) => {
                            self.update_target(t, first, last, auth)?;
                            t
                        }
                        None => {
                            let keep = id_free(self.v2, "targets", id)?;
                            self.v2.execute(
                                "INSERT INTO targets(id,engagement_id,host,first_seen,last_seen,authorized_at,scope,scope_evidence) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                                params![keep.then_some(id), eng, host, first, last, auth, scope, why],
                            )?;
                            self.stats.targets += 1;
                            if !keep {
                                self.stats.remapped += 1;
                            }
                            self.v2.last_insert_rowid()
                        }
                    }
                }
            };
            if changed {
                mark(self.v2, "targets", &key, &h, Some(v2id), None)?;
                self.touched.insert(id);
            }
            self.targets.insert(id, LegacyTarget { v2: v2id, eng, host, ip, authorized: auth.is_some() });
        }
        Ok(())
    }

    fn update_target(&self, id: i64, first: Option<i64>, last: Option<i64>, auth: Option<i64>) -> Result<()> {
        self.v2.execute(
            "UPDATE targets SET
               first_seen = CASE WHEN first_seen IS NULL OR ?2 < first_seen THEN COALESCE(?2, first_seen) ELSE first_seen END,
               last_seen  = CASE WHEN last_seen IS NULL OR ?3 > last_seen THEN COALESCE(?3, last_seen) ELSE last_seen END,
               authorized_at = COALESCE(authorized_at, ?4)
             WHERE id=?1",
            params![id, first, last, auth],
        )?;
        Ok(())
    }

    fn runs(&mut self) -> Result<()> {
        let cols = ["id", "target_id", "port", "proto", "rule_id", "fingerprint", "risk", "cmd", "why", "status", "evidence", "exit_code", "secs", "output_path", "started"];
        let rows = read_rows(self.lc, "runs", &cols)?;
        let seen = load_seen(self.v2, "runs")?;
        for row in rows {
            let Some(id) = int(&row[0]) else { continue };
            let (key, h) = (id.to_string(), row_hash(&row));
            if let Some((old, Some(v2id))) = seen.get(&key) {
                if *old != h {
                    self.v2.execute(
                        "UPDATE runs SET status=?2, evidence=?3, exit_code=?4, secs=?5, output_path=?6 WHERE id=?1",
                        params![v2id, row[9], row[10], row[11], row[12], row[13]],
                    )?;
                    mark(self.v2, "runs", &key, &h, Some(*v2id), None)?;
                }
                self.runs.insert(id, *v2id);
                continue;
            }
            let tid = int(&row[1]).and_then(|t| self.targets.get(&t)).map(|t| t.v2);
            let lane = txt(&row[4]).map(|r| lane_for_rule(&r));
            let keep = id_free(self.v2, "runs", id)?;
            self.v2.execute(
                "INSERT INTO runs(id,target_id,port,proto,rule_id,fingerprint,risk,cmd,why,status,evidence,exit_code,secs,output_path,started)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
                params![keep.then_some(id), tid, row[2], row[3], lane, row[5], row[6], row[7], row[8], row[9], row[10], row[11], row[12], row[13], row[14]],
            )?;
            let v2id = self.v2.last_insert_rowid();
            if !keep {
                self.stats.remapped += 1;
            }
            mark(self.v2, "runs", &key, &h, Some(v2id), None)?;
            self.runs.insert(id, v2id);
            self.stats.runs += 1;
            if let Some(t) = int(&row[1]) {
                self.touched.insert(t);
            }
        }
        Ok(())
    }

    fn prov(lane: String, tool: &str, run_id: Option<i64>, evidence: &str, ts: i64) -> Provenance {
        Provenance { lane_id: lane, parser: LEGACY_PARSER.into(), tool: tool.into(), run_id, evidence: sanitize::evidence(evidence), ts }
    }

    fn upsert(&mut self, eng: i64, fact: Fact, prov: Provenance, scope: ScopeStatus, depth: u16, opts: UpsertOpts) -> Result<()> {
        let rec = FactRecord { fact, prov, confidence: super::model::Confidence::Observed, depth, scope };
        upsert_one(self.v2, eng, &rec, &opts)?;
        self.stats.facts += 1;
        Ok(())
    }

    /// `host`/`hostname` facts for targets that are new, changed or got a run in this pass.
    fn target_facts(&mut self) -> Result<()> {
        let touched: Vec<i64> = self.touched.iter().copied().collect();
        for lid in touched {
            let Some(t) = self.targets.get(&lid) else { continue };
            let (eng, v2id, host, ip, authorized) = (t.eng, t.v2, t.host.clone(), t.ip, t.authorized);
            let ran = self.run_targets.contains(&lid);
            let evidence = format!("legacy target #{}", lid);
            // The legacy target's own time, never the migration's: the host fact mirrors into
            // `targets` with MAX(last_seen, ts), and the copy must leave that column as it was.
            let ts = self
                .v2
                .query_row("SELECT COALESCE(last_seen, first_seen) FROM targets WHERE id=?1", params![v2id], |r| r.get::<_, Option<i64>>(0))?
                .unwrap_or_else(now);
            match ip {
                Some(ip) if authorized || ran => {
                    let prov = Self::prov(String::new(), "beskar-legacy", None, &evidence, ts);
                    let opts = UpsertOpts { scope_reason: AUTHORIZED.into(), ..UpsertOpts::default() };
                    self.upsert(eng, Fact::Host(Host { ip, provider: None, cdn: false }), prov, ScopeStatus::InScope, 0, opts)?;
                    // facts copied while this target was still unauthorized follow it into scope
                    self.v2.execute(
                        "UPDATE facts SET scope='in_scope', scope_reason=?3 WHERE engagement_id=?1 AND scope_reason=?4 AND json_extract(attrs,'$.ip')=?2",
                        params![eng, ip.to_string(), AUTHORIZED, UNAUTHORIZED],
                    )?;
                    self.v2.execute("UPDATE targets SET scope='in_scope', scope_evidence=?2 WHERE id=?1 AND scope_evidence=?3", params![v2id, AUTHORIZED, UNAUTHORIZED])?;
                }
                // an IP that was never authorized and never scanned keeps only its targets row
                Some(_) => {}
                // hostname targets are discovered names: pending, never swept
                None => match validate::hostname(&host, true) {
                    Ok(fqdn) => {
                        let via = if authorized || ran { HostnameSource::Operator } else { HostnameSource::Passive };
                        let prov = Self::prov(String::new(), "beskar-legacy", None, &evidence, ts);
                        let opts = UpsertOpts { scope_reason: HOSTNAME.into(), ..UpsertOpts::default() };
                        let depth = if authorized { 0 } else { 1 };
                        self.upsert(eng, Fact::Hostname(Hostname { fqdn, via: BTreeSet::from([via]) }), prov, ScopeStatus::PendingApproval, depth, opts)?;
                    }
                    Err(e) => {
                        self.stats.skipped += 1;
                        tracing::debug!(host = %host, error = %e, "legacy hostname target is not a valid hostname; targets row only");
                    }
                },
            }
        }
        Ok(())
    }

    fn notes(&mut self) -> Result<()> {
        let rows = read_rows(self.lc, "notes", &["id", "key", "note", "created"])?;
        let seen = load_seen(self.v2, "notes")?;
        for row in rows {
            let Some(id) = int(&row[0]) else { continue };
            let (key, h) = (id.to_string(), row_hash(&row));
            match seen.get(&key) {
                Some((old, Some(v2id))) => {
                    if *old != h {
                        self.v2.execute("UPDATE notes SET key=?2, note=?3 WHERE id=?1", params![v2id, row[1], row[2]])?;
                        mark(self.v2, "notes", &key, &h, Some(*v2id), None)?;
                    }
                }
                _ => {
                    let keep = id_free(self.v2, "notes", id)?;
                    self.v2.execute("INSERT INTO notes(id,key,note,created) VALUES(?1,?2,?3,?4)", params![keep.then_some(id), row[1], row[2], row[3]])?;
                    if !keep {
                        self.stats.remapped += 1;
                    }
                    mark(self.v2, "notes", &key, &h, Some(self.v2.last_insert_rowid()), None)?;
                    self.stats.notes += 1;
                }
            }
        }
        Ok(())
    }

    /// Lessons: keys rewritten, rule ids mapped (counts of rules mapping to one lane add up), and
    /// only the growth since the last copy is added, so lessons the v2 engine recorded are kept.
    fn lessons(&mut self) -> Result<()> {
        let cols = ["key", "rule_id", "runs", "hits", "infos", "negs", "last_hit_target", "last_hit_evidence", "last_hit_ts"];
        for row in read_rows(self.lc, "lessons", &cols)? {
            let (Some(key), Some(rule)) = (txt(&row[0]), txt(&row[1])) else { continue };
            let cur: [i64; 4] = [2, 3, 4, 5].map(|i| int(&row[i]).unwrap_or(0));
            let prev: Option<[i64; 4]> = self
                .v2
                .query_row("SELECT runs,hits,infos,negs FROM legacy_lessons WHERE key=?1 AND rule_id=?2", params![key, rule], |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]))
                .optional()?;
            let base = prev.unwrap_or([0; 4]);
            let delta: [i64; 4] = [0, 1, 2, 3].map(|i| (cur[i] - base[i]).max(0));
            if prev.is_some() && delta == [0; 4] {
                continue;
            }
            let (lt, le, lts) = (txt(&row[6]).unwrap_or_default(), txt(&row[7]).unwrap_or_default(), int(&row[8]).unwrap_or(0));
            self.v2.execute(
                "INSERT INTO lessons(key,rule_id,runs,hits,infos,negs,last_hit_target,last_hit_evidence,last_hit_ts) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
                 ON CONFLICT(key,rule_id) DO UPDATE SET runs=runs+excluded.runs, hits=hits+excluded.hits, infos=infos+excluded.infos, negs=negs+excluded.negs,
                   last_hit_target = CASE WHEN excluded.last_hit_ts > COALESCE(last_hit_ts,0) THEN excluded.last_hit_target ELSE last_hit_target END,
                   last_hit_evidence = CASE WHEN excluded.last_hit_ts > COALESCE(last_hit_ts,0) THEN excluded.last_hit_evidence ELSE last_hit_evidence END,
                   last_hit_ts = MAX(COALESCE(last_hit_ts,0), excluded.last_hit_ts)",
                params![lesson_key(&key), lane_for_rule(&rule), delta[0], delta[1], delta[2], delta[3], lt, le, lts],
            )?;
            self.v2.execute(
                "INSERT INTO legacy_lessons(key,rule_id,runs,hits,infos,negs) VALUES(?1,?2,?3,?4,?5,?6)
                 ON CONFLICT(key,rule_id) DO UPDATE SET runs=excluded.runs, hits=excluded.hits, infos=excluded.infos, negs=excluded.negs",
                params![key, rule, cur[0], cur[1], cur[2], cur[3]],
            )?;
            self.stats.lessons += 1;
        }
        Ok(())
    }

    /// The legacy target a fact row hangs off, with its IP and the scope its facts take.
    fn fact_target(&self, tid: &Sql) -> std::result::Result<(i64, IpAddr, ScopeStatus, &'static str), &'static str> {
        let lid = int(tid).ok_or("no target id")?;
        let t = self.targets.get(&lid).ok_or("unknown target")?;
        let ip = t.ip.ok_or("hostname target: a fact needs an IP")?;
        if t.authorized || self.run_targets.contains(&lid) {
            Ok((t.eng, ip, ScopeStatus::InScope, AUTHORIZED))
        } else {
            Ok((t.eng, ip, ScopeStatus::PendingApproval, UNAUTHORIZED))
        }
    }

    fn mapped_run(&self, v: &Sql) -> Option<i64> {
        int(v).and_then(|r| self.runs.get(&r)).copied()
    }

    fn services(&mut self) -> Result<()> {
        let cols = ["target_id", "port", "proto", "state", "name", "canon", "product", "version", "extra", "tunnel", "fingerprint", "scripts", "last_seen"];
        let rows = read_rows(self.lc, "services", &cols)?;
        let seen = load_seen(self.v2, "services")?;
        for row in rows {
            let (key, h) = (key_of(&[&row[0], &row[1], &row[2]]), row_hash(&row));
            if unchanged(&seen, &key, &h) {
                continue;
            }
            let (eng, ip, scope, why) = match self.fact_target(&row[0]) {
                Ok(t) => t,
                Err(e) => {
                    self.skip("services", &key, &h, e)?;
                    continue;
                }
            };
            let Some(port) = port_of(&row[1]) else {
                self.skip("services", &key, &h, "port out of range")?;
                continue;
            };
            let proto = match txt(&row[2]).map(|p| p.trim().to_ascii_lowercase()).as_deref() {
                Some("tcp") => Proto::Tcp,
                Some("udp") => Proto::Udp,
                _ => {
                    self.skip("services", &key, &h, "proto is not tcp/udp")?;
                    continue;
                }
            };
            let s = |i: usize| txt(&row[i]).unwrap_or_default();
            let state = match s(3).trim() {
                "gone" | "closed" => PortState::Closed,
                "filtered" => PortState::Filtered,
                "open|filtered" => PortState::OpenFiltered,
                _ => PortState::Open,
            };
            let scripts = split_scripts(&s(11)).into_iter().map(|(k, v)| (k, sanitize::clean(v.as_bytes()))).collect();
            let ts = int(&row[12]).unwrap_or_else(now);
            let svc = Service {
                ip,
                port,
                proto,
                canon: s(5),
                name: s(4),
                product: s(6),
                version: s(7),
                extra: s(8),
                tunnel: s(9),
                cpe: BTreeSet::new(),
                scripts,
                fingerprint: s(10),
            };
            let opts = UpsertOpts { scope_reason: why.into(), ..UpsertOpts::default() };
            self.upsert(eng, Fact::Port(Port { ip, port, proto, state }), Self::prov(String::new(), "nmap", None, "", ts), scope, 0, opts.clone())?;
            self.upsert(eng, Fact::Service(svc), Self::prov(String::new(), "nmap", None, "", ts), scope, 0, opts)?;
            mark(self.v2, "services", &key, &h, None, None)?;
        }
        Ok(())
    }

    fn credentials(&mut self) -> Result<()> {
        let cols = ["target_id", "principal", "secret", "kind", "source_rule", "run_id", "port", "proto", "service", "evidence", "last_seen"];
        let rows = read_rows(self.lc, "credentials", &cols)?;
        let seen = load_seen(self.v2, "credentials")?;
        for row in rows {
            let (key, h) = (key_of(&[&row[0], &row[1], &row[2]]), row_hash(&row));
            if unchanged(&seen, &key, &h) {
                continue;
            }
            let (eng, ip, scope, why) = match self.fact_target(&row[0]) {
                Ok(t) => t,
                Err(e) => {
                    self.skip("credentials", &key, &h, e)?;
                    continue;
                }
            };
            let raw_kind = txt(&row[3]).unwrap_or_default();
            let parsed = serde_json::from_value::<CredKind>(json!(raw_kind.trim().to_ascii_lowercase())).ok();
            let kind = parsed.unwrap_or(CredKind::Password);
            let mut legacy = json!({ "proto": txt(&row[7]) });
            if parsed.is_none() || super::identity::snake(&kind) != raw_kind {
                legacy["kind"] = json!(raw_kind);
            }
            let cred = Cred { ip, service: txt(&row[8]), principal: txt(&row[1]).unwrap_or_default(), secret: txt(&row[2]).unwrap_or_default(), kind };
            let prov = Self::prov(lane_for_rule(&txt(&row[4]).unwrap_or_default()), "beskar-legacy", self.mapped_run(&row[5]), &txt(&row[9]).unwrap_or_default(), int(&row[10]).unwrap_or_else(now));
            let opts = UpsertOpts { scope_reason: why.into(), port: port_of(&row[6]), legacy: Some(legacy) };
            self.upsert(eng, Fact::Cred(cred), prov, scope, 0, opts)?;
            mark(self.v2, "credentials", &key, &h, None, None)?;
        }
        Ok(())
    }

    fn access_levels(&mut self) -> Result<()> {
        let cols = ["target_id", "principal", "level", "source_rule", "run_id", "port", "proto", "service", "evidence", "last_seen"];
        let rows = read_rows(self.lc, "access_levels", &cols)?;
        let seen = load_seen(self.v2, "access_levels")?;
        for row in rows {
            let (key, h) = (key_of(&[&row[0], &row[1], &row[2]]), row_hash(&row));
            if unchanged(&seen, &key, &h) {
                continue;
            }
            let (eng, ip, scope, why) = match self.fact_target(&row[0]) {
                Ok(t) => t,
                Err(e) => {
                    self.skip("access_levels", &key, &h, e)?;
                    continue;
                }
            };
            let access = Access { ip, port: port_of(&row[5]), principal: txt(&row[1]).unwrap_or_default(), level: txt(&row[2]).unwrap_or_default() };
            let legacy = json!({ "proto": txt(&row[6]), "service": txt(&row[7]) });
            let prov = Self::prov(lane_for_rule(&txt(&row[3]).unwrap_or_default()), "beskar-legacy", self.mapped_run(&row[4]), &txt(&row[8]).unwrap_or_default(), int(&row[9]).unwrap_or_else(now));
            let opts = UpsertOpts { scope_reason: why.into(), port: None, legacy: Some(legacy) };
            self.upsert(eng, Fact::Access(access), prov, scope, 0, opts)?;
            mark(self.v2, "access_levels", &key, &h, None, None)?;
        }
        Ok(())
    }

    fn findings(&mut self) -> Result<()> {
        let cols = ["target_id", "source", "ref", "name", "cve", "severity", "port", "proto", "service", "source_rule", "evidence", "last_seen"];
        let rows = read_rows(self.lc, "findings", &cols)?;
        let seen = load_seen(self.v2, "findings")?;
        for row in rows {
            let (key, h) = (key_of(&[&row[0], &row[1], &row[2]]), row_hash(&row));
            if unchanged(&seen, &key, &h) {
                continue;
            }
            let (eng, ip, scope, why) = match self.fact_target(&row[0]) {
                Ok(t) => t,
                Err(e) => {
                    self.skip("findings", &key, &h, e)?;
                    continue;
                }
            };
            let raw_sev = txt(&row[5]).unwrap_or_default();
            let severity = Severity::from_str(&raw_sev.trim().to_ascii_lowercase()).unwrap_or(Severity::Unknown);
            let cve = txt(&row[4]);
            let mut legacy = json!({ "proto": txt(&row[7]), "service": txt(&row[8]), "cve": cve });
            if <&'static str>::from(severity) != raw_sev {
                legacy["severity"] = json!(raw_sev);
            }
            let vuln = Vuln {
                ip,
                port: port_of(&row[6]),
                web_root: None,
                source: txt(&row[1]).unwrap_or_default(),
                reference: txt(&row[2]).unwrap_or_default(),
                title: txt(&row[3]).unwrap_or_default(),
                cves: cve.iter().map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect(),
                severity,
                kev: false,
                poc: false,
                template: None,
                epss: None,
            };
            let prov = Self::prov(lane_for_rule(&txt(&row[9]).unwrap_or_default()), "beskar-legacy", None, &txt(&row[10]).unwrap_or_default(), int(&row[11]).unwrap_or_else(now));
            let opts = UpsertOpts { scope_reason: why.into(), port: None, legacy: Some(legacy) };
            self.upsert(eng, Fact::Vuln(vuln), prov, scope, 0, opts)?;
            mark(self.v2, "findings", &key, &h, None, None)?;
        }
        Ok(())
    }
}

// --- the cutover ---------------------------------------------------------------------------

/// The canonical store in the data dir: the v2 store since the cutover, the old engine's before.
pub const STORE_FILE: &str = "beskar.db";
/// Where the v2 store lived until the cutover.
pub const PRE_CUTOVER_FILE: &str = "beskar-v2.db";
/// Where the cutover keeps the old engine's store (never read again).
pub const LEGACY_KEPT_FILE: &str = "beskar-legacy.db";
/// How long a second beskar waits for a cutover another one is running.
const CUTOVER_WAIT: Duration = Duration::from_secs(60);

/// What a database file holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    Missing,
    /// a SQLite file with no tables yet
    Empty,
    /// the old engine's store (a `services` or `targets` table, no `facts`)
    Legacy,
    /// the v2 store (`facts`)
    V2,
    /// not readable as SQLite by this user: never touched
    Unreadable(String),
}

/// What a database file holds, read through a read-only connection.
pub fn shape(path: &Path) -> Shape {
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Shape::Missing,
        Err(e) => return Shape::Unreadable(e.to_string()),
        Ok(m) if m.len() == 0 => return Shape::Empty,
        Ok(_) => {}
    }
    let names = (|| -> rusqlite::Result<HashSet<String>> {
        let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        c.busy_timeout(Duration::from_secs(10))?;
        let mut st = c.prepare("SELECT name FROM sqlite_master WHERE type='table'")?;
        let names = st.query_map([], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<HashSet<String>>>()?;
        Ok(names)
    })();
    match names {
        Err(e) => Shape::Unreadable(e.to_string()),
        Ok(n) if n.contains("facts") => Shape::V2,
        Ok(n) if n.contains("services") || n.contains("targets") => Shape::Legacy,
        Ok(n) if n.is_empty() => Shape::Empty,
        // tables, but none of ours: leave it alone
        Ok(n) => Shape::Unreadable(format!("not a beskar store (tables: {})", n.into_iter().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", "))),
    }
}

/// What [`cutover`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cutover {
    /// `beskar.db` is the v2 store already, or there is no store yet: nothing to do
    Ready,
    /// moved now
    Done(CutoverReport),
    /// not now: the files are as they were and the store opens at `beskar-v2.db`
    Deferred { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutoverReport {
    /// `<data>/backup/cutover-<ts>/`: both files as they were just before the renames
    pub backup_dir: PathBuf,
    /// where the old engine's store went (`None` when there was none, only `beskar-v2.db`)
    pub legacy_kept: Option<PathBuf>,
    /// the final incremental copy
    pub copied: CopyStats,
}

impl CutoverReport {
    /// The lines a command prints once, after the cutover ran.
    pub fn lines(&self, store: &Path) -> Vec<String> {
        let mut v = vec![format!("the store moved to {} (one-time cutover from the old engine's store)", store.display())];
        if let Some(l) = &self.legacy_kept {
            v.push(format!("the old store is kept as {} (never read again)", l.display()));
            let c = &self.copied;
            if c != &CopyStats::default() {
                v.push(format!(
                    "last copy: {} engagement(s), {} target(s), {} run(s), {} note(s), {} fact(s); {} row(s) took a new id",
                    c.engagements, c.targets, c.runs, c.notes, c.facts, c.remapped
                ));
            }
        }
        v.push(format!("a backup of both files is in {}", self.backup_dir.display()));
        v
    }
}

/// Where a cutover step stops in a crash test.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// the final copy is committed in `beskar-v2.db`
    Copied,
    /// both backups are written and checked
    BackedUp,
    /// `beskar.db` → `beskar-legacy.db`
    LegacyMoved,
}

/// The `beskar-v2.db` next to a canonical `beskar.db`.
pub fn pre_cutover_path(store: &Path) -> PathBuf {
    store.with_file_name(PRE_CUTOVER_FILE)
}

/// Make `store` (`<data>/beskar.db`) the v2 store, once. See the module docs.
pub fn cutover(store: &Path) -> Cutover {
    cutover_until(store, None).unwrap_or_else(|e| Cutover::Deferred { reason: e })
}

/// [`cutover`], stopping right after `crash` as a killed process would (crash tests only).
pub fn cutover_until(store: &Path, crash: Option<Step>) -> std::result::Result<Cutover, String> {
    let v2 = pre_cutover_path(store);
    let needed = |s: &Shape| match s {
        Shape::V2 => Ok(false),
        Shape::Missing | Shape::Empty => Ok(v2.exists()),
        Shape::Legacy => Ok(true),
        Shape::Unreadable(e) => Err(format!(
            "the store cutover cannot read {} ({}); if root owns it, run one beskar command with sudo (e.g. `sudo beskar engagements`) to finish the move",
            store.display(),
            e
        )),
    };
    if !needed(&shape(store))? {
        return Ok(Cutover::Ready);
    }
    let dir = store.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_path_buf();
    let _lock = cutover_lock(&dir)?;
    // another beskar may have finished it while we waited
    let now_shape = shape(store);
    if !needed(&now_shape)? {
        return Ok(Cutover::Ready);
    }
    run_cutover(&dir, store, &v2, now_shape == Shape::Legacy, crash).map(Cutover::Done)
}

/// The exclusive lock around a cutover: `<data>/locks/store-cutover.lock`.
#[cfg(unix)]
fn cutover_lock(dir: &Path) -> std::result::Result<crate::sys::FileLock, String> {
    let path = dir.join("locks").join("store-cutover.lock");
    let t0 = std::time::Instant::now();
    loop {
        match crate::sys::try_lock_exclusive(&path) {
            Ok(Some(l)) => return Ok(l),
            Ok(None) if t0.elapsed() < CUTOVER_WAIT => std::thread::sleep(Duration::from_millis(200)),
            Ok(None) => return Err(format!("another beskar is moving the store ({} is held)", path.display())),
            Err(e) => return Err(format!("the store cutover cannot write in {}: {}", dir.display(), e)),
        }
    }
}

/// Non-Unix dev builds have no `flock`: the "lock" only checks that the directory is writable.
#[cfg(not(unix))]
struct NoLock;

#[cfg(not(unix))]
fn cutover_lock(dir: &Path) -> std::result::Result<NoLock, String> {
    let _ = CUTOVER_WAIT;
    std::fs::create_dir_all(dir.join("locks")).map(|_| NoLock).map_err(|e| format!("the store cutover cannot write in {}: {}", dir.display(), e))
}

/// `<db>-wal` / `<db>-shm`
fn sidecar(db: &Path, suffix: &str) -> PathBuf {
    let mut s = db.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// Whether another process has `db` open, by SQLite's own rule: every connection to a WAL
/// database holds a shared lock on byte 128 of its `-shm` file (the DMS slot) for as long as it is
/// open. Our own connections are closed when this runs (closing an fd drops this process's
/// `fcntl` locks on the file, so it must never run while we hold one).
#[cfg(unix)]
fn in_use(db: &Path) -> std::result::Result<bool, String> {
    use nix::fcntl::{fcntl, FcntlArg};
    use nix::libc;
    let shm = sidecar(db, "-shm");
    let f = match std::fs::OpenOptions::new().read(true).write(true).open(&shm) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("cannot check whether {} is open elsewhere ({}: {})", db.display(), shm.display(), e)),
    };
    // SAFETY: a plain C struct; every field we rely on is set below.
    let mut lk: libc::flock = unsafe { std::mem::zeroed() };
    lk.l_type = libc::F_WRLCK as _;
    lk.l_whence = libc::SEEK_SET as _;
    lk.l_start = 128;
    lk.l_len = 1;
    match fcntl(&f, FcntlArg::F_SETLK(&lk)) {
        Ok(_) => {
            lk.l_type = libc::F_UNLCK as _;
            let _ = fcntl(&f, FcntlArg::F_SETLK(&lk));
            Ok(false)
        }
        Err(nix::errno::Errno::EAGAIN) | Err(nix::errno::Errno::EACCES) => Ok(true),
        Err(e) => Err(format!("cannot check whether {} is open elsewhere: {}", db.display(), e)),
    }
}

/// Windows dev builds: SQLite's sidecars after our own close are the only check.
#[cfg(not(unix))]
fn in_use(_db: &Path) -> std::result::Result<bool, String> {
    Ok(false)
}

/// Engagements whose lock another beskar holds (a hunt or resume is running).
fn running_hunts(dir: &Path) -> Vec<i64> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir.join("locks")) else { return v };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(id) = name.strip_prefix("engagement-").and_then(|n| n.strip_suffix(".lock")).and_then(|n| n.parse::<i64>().ok()) else { continue };
        #[cfg(unix)]
        if matches!(crate::sys::try_lock_exclusive(&e.path()), Ok(None)) {
            v.push(id);
        }
        #[cfg(not(unix))]
        let _ = id;
    }
    v.sort_unstable();
    v
}

/// Nobody else may have either file open while it is renamed: their WAL would pair with the wrong
/// file. Deferred, the cutover runs on a later command.
fn ensure_unused(dir: &Path, dbs: &[&Path]) -> std::result::Result<(), String> {
    let hunts = running_hunts(dir);
    if let Some(id) = hunts.first() {
        return Err(format!("the store cutover waits: engagement #{} is running in another beskar; it runs on the first command after that hunt ends", id));
    }
    for db in dbs {
        if in_use(db)? {
            return Err(format!("the store cutover waits: {} is open in another process (an older beskar?); it runs once that process exits", db.display()));
        }
    }
    Ok(())
}

/// Checkpoint `db`'s WAL into the main file and close it, so the file stands alone. Fails when
/// another connection keeps frames in the WAL.
fn settle(c: Connection, db: &Path) -> std::result::Result<(), String> {
    let (busy, _, _): (i64, i64, i64) = c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| format!("{}: checkpoint: {}", db.display(), e))?;
    c.close().map_err(|(_, e)| format!("{}: close: {}", db.display(), e))?;
    if busy != 0 {
        return Err(format!("the store cutover waits: {} is busy in another process", db.display()));
    }
    Ok(())
}

/// After [`settle`] (or with no WAL at all): drop SQLite's empty side files, which nobody holds.
/// A WAL that still has frames means someone else wrote: stop.
fn drop_sidecars(db: &Path) -> std::result::Result<(), String> {
    let wal = sidecar(db, "-wal");
    if std::fs::metadata(&wal).map(|m| m.len() > 0).unwrap_or(false) {
        return Err(format!("the store cutover waits: {} still has a write-ahead log in use", db.display()));
    }
    for p in [wal, sidecar(db, "-shm")] {
        match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot remove {}: {}", p.display(), e)),
        }
    }
    Ok(())
}

/// `VACUUM INTO` a self-contained copy (rollback journal, one file), then check it.
fn backup(src: &Path, dest: &Path) -> std::result::Result<(), String> {
    let c = Connection::open_with_flags(src, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(|e| format!("{}: {}", src.display(), e))?;
    c.busy_timeout(Duration::from_secs(30)).map_err(|e| e.to_string())?;
    c.execute("VACUUM INTO ?1", [dest.to_string_lossy()]).map_err(|e| format!("backup of {} to {}: {}", src.display(), dest.display(), e))?;
    c.close().map_err(|(_, e)| format!("{}: close: {}", src.display(), e))?;
    let b = Connection::open(dest).map_err(|e| format!("{}: {}", dest.display(), e))?;
    let _: String = b.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0)).map_err(|e| format!("{}: {}", dest.display(), e))?;
    let ok: String = b.query_row("PRAGMA integrity_check", [], |r| r.get(0)).map_err(|e| format!("{}: {}", dest.display(), e))?;
    b.close().map_err(|(_, e)| format!("{}: close: {}", dest.display(), e))?;
    if ok != "ok" {
        return Err(format!("the backup {} fails its integrity check: {}", dest.display(), ok));
    }
    std::fs::OpenOptions::new().read(true).write(true).open(dest).and_then(|f| f.sync_all()).map_err(|e| format!("{}: sync: {}", dest.display(), e))
}

/// fsync a directory, so a rename survives a power cut (Unix; a no-op elsewhere).
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Err(e) = std::fs::File::open(dir).and_then(|f| f.sync_all()) {
        tracing::warn!(dir = %dir.display(), error = %e, "fsync of the data dir failed");
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// A name in `dir` that is free: `name`, else `<stem>.<ts>.<ext>` (`<name>-<ts>` without an
/// extension), then with `-2`, `-3`, … appended to the stem.
fn free_name(dir: &Path, name: &str, ts: i64) -> PathBuf {
    let taken = |p: &Path| p.exists() || sidecar(p, "-wal").exists();
    let p = dir.join(name);
    if !taken(&p) {
        return p;
    }
    let candidate = |n: u32| {
        let tag = if n == 1 { ts.to_string() } else { format!("{}-{}", ts, n) };
        match name.rsplit_once('.') {
            Some((stem, ext)) => dir.join(format!("{}.{}.{}", stem, tag, ext)),
            None => dir.join(format!("{}-{}", name, tag)),
        }
    };
    (1..).map(candidate).find(|p| !taken(p)).unwrap_or_else(|| candidate(1))
}

const BACKUP_README: &str = "\
These are the two store files as they were just before beskar's one-time store cutover:

  beskar.db      the old engine's store (also kept, untouched, as ../../beskar-legacy.db)
  beskar-v2.db   the v2 store, after the last copy from the old one (now ../../beskar.db)

Each is a self-contained SQLite file. To go back to the layout before the cutover, stop every
beskar, then copy beskar.db and beskar-v2.db from here into the data dir (replacing beskar.db).
";

/// A half-written backup that an interrupted cutover left: `cutover-<ts>.partial`, and nothing
/// else (other files under `backup/` are not the cutover's to remove).
fn is_stale_cutover_partial(name: &str) -> bool {
    name.strip_prefix("cutover-").and_then(|rest| rest.strip_suffix(".partial")).is_some_and(|ts| !ts.is_empty())
}

/// Remove the half-written backups of earlier interrupted cutovers, only those.
fn clear_stale_partials(backups: &Path) {
    if let Ok(rd) = std::fs::read_dir(backups) {
        for e in rd.flatten() {
            if is_stale_cutover_partial(&e.file_name().to_string_lossy()) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
}

fn run_cutover(dir: &Path, store: &Path, v2: &Path, legacy: bool, crash: Option<Step>) -> std::result::Result<CutoverReport, String> {
    let stop = |s: Step| if crash == Some(s) { Err(format!("crash test: stopped after {:?}", s)) } else { Ok(()) };
    ensure_unused(dir, &[store, v2])?;

    // 1. the final incremental copy, in one transaction on beskar-v2.db (created when missing)
    let c = super::store::open_rw(v2).map_err(|e| format!("{}: {}", v2.display(), e))?;
    let copied = if legacy {
        with_tx(&c, |c| {
            create_schema(c)?;
            let stats = copy_legacy(c, store)?;
            set_meta(c, "legacy_copied_at", &now().to_string())?;
            Ok(stats)
        })
        .map_err(|e| format!("the last copy from {} failed: {}", store.display(), e))?
    } else {
        create_schema(&c).map_err(|e| format!("{}: {}", v2.display(), e))?;
        CopyStats::default()
    };
    settle(c, v2)?;
    stop(Step::Copied)?;

    // 2. back both up, checked, before anything is renamed
    let ts = now();
    let backups = dir.join("backup");
    clear_stale_partials(&backups);
    let partial = backups.join(format!("cutover-{}.partial", ts));
    std::fs::create_dir_all(&partial).map_err(|e| format!("the store cutover cannot write {}: {}", partial.display(), e))?;
    if legacy {
        backup(store, &partial.join(STORE_FILE))?;
    }
    backup(v2, &partial.join(PRE_CUTOVER_FILE))?;
    std::fs::write(partial.join("README.txt"), BACKUP_README).map_err(|e| format!("{}: {}", partial.display(), e))?;
    let backup_dir = free_name(&backups, &format!("cutover-{}", ts), ts);
    std::fs::rename(&partial, &backup_dir).map_err(|e| format!("{}: {}", backup_dir.display(), e))?;
    sync_dir(&backups);
    stop(Step::BackedUp)?;

    // 3. nobody opened either file meanwhile; then each must stand alone (no WAL) to be renamed
    ensure_unused(dir, &[store, v2])?;
    drop_sidecars(v2)?;
    let legacy_kept = if legacy {
        if std::fs::metadata(sidecar(store, "-wal")).map(|m| m.len() > 0).unwrap_or(false) {
            // frames a crashed old engine never checkpointed (they are in the backup already)
            let c = Connection::open(store).map_err(|e| format!("{}: {}", store.display(), e))?;
            c.busy_timeout(Duration::from_secs(10)).map_err(|e| e.to_string())?;
            settle(c, store)?;
        }
        drop_sidecars(store)?;
        let kept = free_name(dir, LEGACY_KEPT_FILE, ts);
        std::fs::rename(store, &kept).map_err(|e| format!("cannot rename {} to {}: {}", store.display(), kept.display(), e))?;
        sync_dir(dir);
        stop(Step::LegacyMoved)?;
        Some(kept)
    } else {
        if store.exists() {
            // an empty file at beskar.db (no tables): keep it with the backups
            std::fs::rename(store, backup_dir.join("empty-beskar.db")).map_err(|e| format!("cannot move the empty {} aside: {}", store.display(), e))?;
        }
        None
    };

    // 4. the v2 store takes the canonical name; on failure the old store goes back where it was
    if let Err(e) = std::fs::rename(v2, store) {
        if let Some(kept) = &legacy_kept {
            if let Err(e2) = std::fs::rename(kept, store) {
                return Err(format!("cannot rename {} to {} ({}), nor put {} back ({}): restore from {}", v2.display(), store.display(), e, kept.display(), e2, backup_dir.display()));
            }
        }
        return Err(format!("cannot rename {} to {}: {}", v2.display(), store.display(), e));
    }
    sync_dir(dir);
    Ok(CutoverReport { backup_dir, legacy_kept, copied })
}

/// The old engine's store format, for tests (its schema and writers).
#[cfg(test)]
#[path = "legacy_fixture.rs"]
pub(crate) mod legacy_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fact::model::*;
    use crate::fact::store::{FactQuery, RunStart, StoreHandle};
    use crate::fact::FactIndex;
    use crate::lane::model::{Mode, Risk};
    use super::legacy_fixture::{FactOrigin, LegacyDb, RunRec};
    use std::path::PathBuf;

    struct Legacy {
        e1: i64,
        e2: i64,
        t_ip: i64,
        t_seed_name: i64,
        t_name: i64,
        t_unauth: i64,
        t_ip2: i64,
        run_smb: i64,
    }

    fn svc(port: u16, proto: &str, name: &str, product: &str, version: &str, scripts: &[(&str, &str)]) -> crate::llm::Svc {
        crate::llm::Svc {
            port,
            proto: proto.into(),
            name: name.into(),
            product: product.into(),
            version: version.into(),
            extra: String::new(),
            tunnel: String::new(),
            scripts: scripts.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
        }
    }

    fn run(st: &LegacyDb, tid: i64, port: u16, proto: &str, rule: &str, status: &str) -> i64 {
        st.insert_run(&RunRec {
            target_id: tid,
            port,
            proto: proto.into(),
            rule_id: rule.into(),
            fingerprint: format!("{}|fp", rule),
            risk: "safe".into(),
            cmd: format!("{} --flag", rule),
            why: "because".into(),
            status: status.into(),
            evidence: format!("{} evidence", rule),
            exit_code: Some(0),
            secs: 1.25,
            output_path: "/loot/x".into(),
            started: 1_700_000_000,
        })
    }

    /// A legacy `beskar.db` written through the old engine's schema and writers.
    fn build_legacy(path: &Path) -> Legacy {
        let st = LegacyDb::open_at(path).unwrap();
        let e1 = st.create_engagement(Some("htb-box")).unwrap();
        let t_ip = st.target_id(e1, "10.129.100.177").unwrap();
        st.authorize(t_ip);
        let t_seed_name = st.target_id(e1, "box.htb").unwrap();
        st.authorize(t_seed_name);
        let t_name = st.record_discovered_hosts(e1, "10.129.100.177", &["api.lab.example".to_string()]).unwrap()[0];
        let t_unauth = st.target_id(e1, "10.129.100.200").unwrap();

        let ssh = svc(22, "tcp", "ssh", "OpenSSH", "9.6p1 Ubuntu 3ubuntu13", &[("ssh-hostkey", "256 aa (ED25519)\n3072 bb (RSA)"), ("ssh2-enum-algos", "kex: curve25519")]);
        let smb = svc(445, "tcp", "microsoft-ds", "Samba smbd", "4", &[]);
        st.upsert_service(t_ip, &ssh, "ssh", "ssh|openssh|9.6p1 ubuntu 3ubuntu13|");
        st.upsert_service(t_ip, &smb, "smb", "smb|samba smbd|4|");
        st.upsert_service(t_ip, &svc(161, "udp", "snmp", "net-snmp", "", &[]), "snmp", "snmp|net-snmp||");
        // a rescan without 161: it goes `gone`
        st.reset_services(t_ip);
        st.upsert_service(t_ip, &ssh, "ssh", "ssh|openssh|9.6p1 ubuntu 3ubuntu13|");
        st.upsert_service(t_ip, &smb, "smb", "smb|samba smbd|4|");
        // a service on a hostname seed has no IP: it cannot become a fact
        st.upsert_service(t_seed_name, &svc(80, "tcp", "http", "nginx", "1.24", &[]), "http", "http|nginx|1.24|");

        let run_smb = run(&st, t_ip, 445, "tcp", "smb-netexec", "finding");
        run(&st, t_ip, 22, "tcp", "ssh-hydra", "negative");
        run(&st, t_ip, 25, "tcp", "smtp-vrfy", "info");
        run(&st, t_seed_name, 80, "tcp", "http-httpx", "info");

        let smb_origin = FactOrigin { run_id: Some(run_smb), port: Some(445), proto: Some("tcp"), service: Some("smb") };
        st.upsert_credential(t_ip, "CORP\\jsmith", "Passw0rd!", "password", "smb-netexec", smb_origin, "[+] CORP\\jsmith:Passw0rd! (Pwn3d!)");
        st.upsert_credential(t_ip, "public", "", "community_string", "snmp-public", FactOrigin { run_id: None, port: Some(161), proto: Some("udp"), service: Some("snmp") }, "public");
        st.upsert_credential(t_ip, "svc|odd", "a|b", "api_token", "wbird:secretsdump", FactOrigin::default(), "free text");
        // two levels for one principal: two legacy rows, two facts
        st.upsert_access_level(t_ip, "(unspecified)", "admin", "smb-netexec", smb_origin, "administrator access");
        st.upsert_access_level(t_ip, "(unspecified)", "domain_admin", "smb-netexec", FactOrigin::default(), "domain admin");
        st.upsert_access_level(t_ip, "anonymous", "anonymous", "ftp-anon", FactOrigin { run_id: None, port: Some(21), proto: Some("tcp"), service: Some("ftp") }, "230 Login successful");
        st.upsert_finding(
            t_ip,
            "searchsploit",
            "linux/remote/25775.rb",
            "Nginx 1.3.9 < 1.4.0 - Chunked Encoding",
            None,
            "unknown",
            "searchsploit-version",
            FactOrigin { run_id: None, port: Some(443), proto: Some("tcp"), service: Some("http") },
            "searchsploit nginx",
        );
        st.upsert_finding(t_ip, "nuclei", "CVE-2021-23017", "nginx resolver off-by-one", Some("CVE-2021-23017"), "high", "http-nuclei", FactOrigin::default(), "[CVE-2021-23017] [dns] [high]");
        st.upsert_finding(t_ip, "nmap", "smb-vuln-x", "odd severity", None, "Informational", "smb-vuln-scripts", FactOrigin::default(), "x");

        st.bump_lesson("smb", "samba smbd", "smb-netexec", "finding", "10.129.100.177", "Pwn3d!");
        st.bump_lesson("smtp", "postfix", "smtp-commands", "info", "10.129.100.177", "");
        st.bump_lesson("smtp", "postfix", "smtp-vrfy", "negative", "10.129.100.177", "");
        st.bump_lesson("ssh", "openssh", "ssh-hydra", "negative", "10.129.100.177", "");
        st.add_note("samba", "try the null session").unwrap();

        let e2 = st.create_engagement(Some("rerun")).unwrap();
        let t_ip2 = st.target_id(e2, "10.129.100.177").unwrap();
        st.authorize(t_ip2);
        st.upsert_service(t_ip2, &svc(80, "tcp", "http", "nginx", "1.24", &[]), "http", "http|nginx|1.24|");
        Legacy { e1, e2, t_ip, t_seed_name, t_name, t_unauth, t_ip2, run_smb }
    }

    struct Env {
        _dir: tempfile::TempDir,
        legacy: PathBuf,
        v2: PathBuf,
    }

    fn env() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("beskar.db");
        let v2 = dir.path().join("beskar-v2.db");
        Env { _dir: dir, legacy, v2 }
    }

    fn rows(c: &Connection, sql: &str) -> Vec<Vec<Sql>> {
        let mut st = c.prepare(sql).unwrap();
        let n = st.column_count();
        let it = st.query_map([], |r| (0..n).map(|i| r.get::<_, Sql>(i)).collect::<rusqlite::Result<Vec<_>>>()).unwrap();
        it.collect::<rusqlite::Result<_>>().unwrap()
    }

    fn one<T: rusqlite::types::FromSql>(c: &Connection, sql: &str) -> T {
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn ro(path: &Path) -> Connection {
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
    }

    /// One copy pass into the v2 file: the schema, then the incremental copy.
    fn open_v2(e: &Env) {
        let c = crate::fact::store::open_rw(&e.v2).unwrap();
        create_schema(&c).unwrap();
        migrate_facts_v1(&c, &e.legacy).unwrap();
    }

    /// Every v2 table the copy writes, as text, for before/after comparisons.
    fn snapshot(path: &Path) -> Vec<String> {
        let c = ro(path);
        let mut out = Vec::new();
        for t in ["engagements", "targets", "runs", "lessons", "notes", "facts", "legacy_copy", "legacy_lessons"] {
            for r in rows(&c, &format!("SELECT * FROM {} ORDER BY 1, 2", t)) {
                out.push(format!("{}: {:?}", t, r));
            }
        }
        out
    }

    type FactRow = (Fact, String, String, i64, Option<i64>, String, String, i64, Option<i64>);

    /// (fact, scope, scope_reason, depth, port, source_lane, evidence, last_seen, run_id)
    fn facts_of(c: &Connection, eng: i64, kind: &str) -> Vec<FactRow> {
        let mut st = c
            .prepare("SELECT attrs, scope, scope_reason, depth, port, source_lane, evidence, last_seen, run_id FROM facts WHERE engagement_id=?1 AND kind=?2 ORDER BY id")
            .unwrap();
        let k = FactKind::from_str(kind).unwrap();
        let it = st
            .query_map(params![eng, kind], |r| {
                let attrs: String = r.get(0)?;
                Ok((Fact::from_row(k, &serde_json::from_str(&attrs).unwrap()).unwrap(), r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?))
            })
            .unwrap();
        it.collect::<rusqlite::Result<_>>().unwrap()
    }

    fn meta(c: &Connection) -> Option<String> {
        c.query_row("SELECT value FROM meta WHERE key='schema_version'", [], |r| r.get(0)).optional().unwrap()
    }

    #[test]
    fn migration_keeps_legacy_target_times_instead_of_now() {
        // Regression: host facts were stamped with now(), and their mirror into `targets`
        // bumped last_seen to the migration time (flaky when the fixture crossed a second).
        let e = env();
        build_legacy(&e.legacy);
        Connection::open(&e.legacy).unwrap().execute("UPDATE targets SET first_seen = 1000, last_seen = 1000", []).unwrap();
        open_v2(&e);
        let (lc, v) = (ro(&e.legacy), ro(&e.v2));
        let q = "SELECT id, first_seen, last_seen FROM targets ORDER BY id";
        assert_eq!(rows(&v, q), rows(&lc, q));
    }

    #[test]
    fn migrates_every_legacy_column() {
        let e = env();
        let l = build_legacy(&e.legacy);
        open_v2(&e);
        let (lc, v) = (ro(&e.legacy), ro(&e.v2));

        // engagements, targets, runs and notes keep their ids and every column
        assert_eq!(rows(&v, "SELECT id,label,created,last_touched FROM engagements ORDER BY id"), rows(&lc, "SELECT id,label,created,last_touched FROM engagements ORDER BY id"));
        assert_eq!(one::<i64>(&v, "SELECT SUM(force_gen) FROM engagements"), 0);
        assert_eq!(
            rows(&v, "SELECT id,engagement_id,host,first_seen,last_seen,authorized_at FROM targets ORDER BY id"),
            rows(&lc, "SELECT id,engagement_id,host,first_seen,last_seen,authorized_at FROM targets ORDER BY id")
        );
        let scopes = rows(&v, "SELECT id, scope, scope_evidence FROM targets ORDER BY id");
        let scope_of = |id: i64| scopes.iter().find(|r| r[0] == Sql::Integer(id)).map(|r| (txt(&r[1]).unwrap(), txt(&r[2]).unwrap())).unwrap();
        assert_eq!(scope_of(l.t_ip), ("in_scope".into(), "legacy_authorized".into()));
        assert_eq!(scope_of(l.t_ip2), ("in_scope".into(), "legacy_authorized".into()));
        assert_eq!(scope_of(l.t_seed_name), ("pending_approval".into(), "legacy_hostname".into()));
        assert_eq!(scope_of(l.t_name), ("pending_approval".into(), "legacy_hostname".into()));
        assert_eq!(scope_of(l.t_unauth), ("pending_approval".into(), "legacy_unauthorized".into()));
        let run_cols = "id,target_id,port,proto,rule_id,fingerprint,risk,cmd,why,status,evidence,exit_code,secs,output_path,started";
        let mut legacy_runs = rows(&lc, &format!("SELECT {} FROM runs ORDER BY id", run_cols));
        for r in &mut legacy_runs {
            r[4] = Sql::Text(lane_for_rule(&txt(&r[4]).unwrap()));
        }
        assert_eq!(rows(&v, &format!("SELECT {} FROM runs ORDER BY id", run_cols)), legacy_runs);
        let lanes: Vec<String> = rows(&v, "SELECT rule_id FROM runs ORDER BY id").iter().map(|r| txt(&r[0]).unwrap()).collect();
        assert_eq!(lanes, ["smb-fingerprint", "ssh-hydra", "smtp-caps", "web-probe"], "lane-id map; a retired rule keeps its id");
        assert_eq!(rows(&v, "SELECT id,key,note,created FROM notes"), rows(&lc, "SELECT id,key,note,created FROM notes"));

        // lessons: keys rewritten, rule ids mapped, counts merged where two rules map to one lane
        let lesson = |key: &str, lane: &str| -> Vec<Sql> { rows(&v, &format!("SELECT runs,hits,infos,negs,last_hit_target FROM lessons WHERE key='{}' AND rule_id='{}'", key, lane)).remove(0) };
        assert_eq!(lesson("service|smb|samba smbd", "smb-fingerprint"), vec![Sql::Integer(1), Sql::Integer(1), Sql::Integer(0), Sql::Integer(0), Sql::Text("10.129.100.177".into())]);
        assert_eq!(lesson("service|smb|", "smb-fingerprint")[0], Sql::Integer(1));
        assert_eq!(lesson("service|smtp|postfix", "smtp-caps")[..4], [Sql::Integer(2), Sql::Integer(0), Sql::Integer(1), Sql::Integer(1)]);
        assert_eq!(lesson("service|ssh|openssh", "ssh-hydra")[3], Sql::Integer(1));
        assert_eq!(one::<i64>(&v, "SELECT COUNT(*) FROM lessons WHERE key NOT LIKE 'service|%'"), 0);

        // targets → host facts (authorized IPs) and pending hostname facts
        let ip: IpAddr = "10.129.100.177".parse().unwrap();
        let hosts = facts_of(&v, l.e1, "host");
        assert_eq!(hosts.len(), 1, "the unauthorized, never-scanned IP gets no host fact");
        assert_eq!(hosts[0].0, Fact::Host(Host { ip, provider: None, cdn: false }));
        assert_eq!((hosts[0].1.as_str(), hosts[0].2.as_str()), ("in_scope", "legacy_authorized"));
        assert_eq!(facts_of(&v, l.e2, "host").len(), 1);
        let names = facts_of(&v, l.e1, "hostname");
        let summary: Vec<(String, Vec<HostnameSource>, &str, &str, i64)> = names
            .iter()
            .map(|(f, scope, why, depth, ..)| {
                let Fact::Hostname(h) = f else { unreachable!() };
                (h.fqdn.clone(), h.via.iter().copied().collect(), scope.as_str(), why.as_str(), *depth)
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("box.htb".to_string(), vec![HostnameSource::Operator], "pending_approval", "legacy_hostname", 0),
                ("api.lab.example".to_string(), vec![HostnameSource::Passive], "pending_approval", "legacy_hostname", 1),
            ]
        );

        // services → Service + Port{state}
        let services = facts_of(&v, l.e1, "service");
        assert_eq!(services.len(), 3);
        let legacy_ssh = rows(&lc, &format!("SELECT last_seen FROM services WHERE target_id={} AND port=22", l.t_ip)).remove(0);
        let (Fact::Service(s22), scope, why, _, port, _, _, last_seen, _) = &services[0] else { panic!() };
        assert_eq!(
            s22,
            &Service {
                ip,
                port: 22,
                proto: Proto::Tcp,
                canon: "ssh".into(),
                name: "ssh".into(),
                product: "OpenSSH".into(),
                version: "9.6p1 Ubuntu 3ubuntu13".into(),
                extra: String::new(),
                tunnel: String::new(),
                cpe: BTreeSet::new(),
                scripts: BTreeMap::from([("ssh-hostkey".to_string(), "256 aa (ED25519)\n3072 bb (RSA)".to_string()), ("ssh2-enum-algos".to_string(), "kex: curve25519".to_string())]),
                fingerprint: "ssh|openssh|9.6p1 ubuntu 3ubuntu13|".into(),
            }
        );
        assert_eq!((scope.as_str(), why.as_str(), *port, Sql::Integer(*last_seen)), ("in_scope", "legacy_authorized", Some(22), legacy_ssh[0].clone()));
        let ports: Vec<(u16, Proto, PortState)> = facts_of(&v, l.e1, "port")
            .iter()
            .map(|(f, ..)| {
                let Fact::Port(p) = f else { unreachable!() };
                (p.port, p.proto, p.state)
            })
            .collect();
        assert_eq!(ports, vec![(22, Proto::Tcp, PortState::Open), (445, Proto::Tcp, PortState::Open), (161, Proto::Udp, PortState::Closed)]);
        let skipped: Vec<Sql> = rows(&v, "SELECT legacy_key, skipped FROM legacy_copy WHERE tbl='services' AND skipped IS NOT NULL").remove(0);
        assert_eq!(skipped[1], Sql::Text("hostname target: a fact needs an IP".into()));

        // credentials → Cred, port to facts.port, rule → lane, run id followed
        let creds = facts_of(&v, l.e1, "cred");
        assert_eq!(creds.len(), 3);
        let (f, _, _, _, port, lane, evidence, _, run_id) = &creds[0];
        assert_eq!(f, &Fact::Cred(Cred { ip, service: Some("smb".into()), principal: "CORP\\jsmith".into(), secret: "Passw0rd!".into(), kind: CredKind::Password }));
        assert_eq!((*port, lane.as_str(), evidence.as_str(), *run_id), (Some(445), "smb-fingerprint", "[+] CORP\\jsmith:Passw0rd! (Pwn3d!)", Some(l.run_smb)));
        let Fact::Cred(community) = &creds[1].0 else { panic!() };
        assert_eq!((community.kind, community.secret.as_str()), (CredKind::CommunityString, ""));
        let Fact::Cred(odd) = &creds[2].0 else { panic!() };
        assert_eq!((odd.principal.as_str(), odd.secret.as_str(), odd.kind), ("svc|odd", "a|b", CredKind::Password), "an unknown legacy kind keeps its raw value in _legacy");

        // access_levels → Access; two levels of one principal stay two facts
        let access: Vec<(Option<u16>, String, String)> = facts_of(&v, l.e1, "access")
            .iter()
            .map(|(f, ..)| {
                let Fact::Access(a) = f else { unreachable!() };
                (a.port, a.principal.clone(), a.level.clone())
            })
            .collect();
        assert_eq!(
            access,
            vec![(Some(445), "(unspecified)".into(), "admin".into()), (None, "(unspecified)".into(), "domain_admin".into()), (Some(21), "anonymous".into(), "anonymous".into())]
        );

        // findings → Vuln
        let vulns = facts_of(&v, l.e1, "vuln");
        let Fact::Vuln(nuclei) = &vulns[1].0 else { panic!() };
        assert_eq!(
            (nuclei.source.as_str(), nuclei.reference.as_str(), nuclei.title.as_str(), nuclei.cves.iter().cloned().collect::<Vec<_>>(), nuclei.severity),
            ("nuclei", "CVE-2021-23017", "nginx resolver off-by-one", vec!["CVE-2021-23017".to_string()], Severity::High)
        );
        assert_eq!(vulns[1].5, "web-nuclei");
        let Fact::Vuln(ss) = &vulns[0].0 else { panic!() };
        assert_eq!((ss.port, ss.severity, ss.cves.is_empty()), (Some(443), Severity::Unknown, true));
        let Fact::Vuln(odd) = &vulns[2].0 else { panic!() };
        assert_eq!(odd.severity, Severity::Unknown);
        assert_eq!(meta(&v), Some(SCHEMA_VERSION.to_string()));
    }

    /// Compare a compat view with the legacy table: same rows, each exactly once. `rule_col` is
    /// mapped through the lane-id map; rows of `skip_targets` never became facts.
    fn assert_compat(lc: &Connection, v: &Connection, table: &str, cols: &str, rule_col: Option<usize>, skip_targets: &[i64]) {
        let key = |r: &Vec<Sql>| format!("{:?}", r);
        let mut want: Vec<Vec<Sql>> = rows(lc, &format!("SELECT {} FROM {}", cols, table)).into_iter().filter(|r| !skip_targets.iter().any(|t| r[0] == Sql::Integer(*t))).collect();
        if let Some(i) = rule_col {
            for r in &mut want {
                if let Some(rule) = txt(&r[i]) {
                    r[i] = Sql::Text(lane_for_rule(&rule));
                }
            }
        }
        let mut got = rows(v, &format!("SELECT {} FROM {}", cols, table));
        want.sort_by_key(key);
        got.sort_by_key(key);
        assert!(!want.is_empty(), "{} fixture is empty", table);
        assert_eq!(got, want, "compat view {}", table);
    }

    #[test]
    fn every_migrated_row_appears_exactly_once_through_its_compat_view() {
        let e = env();
        let l = build_legacy(&e.legacy);
        open_v2(&e);
        let (lc, v) = (ro(&e.legacy), ro(&e.v2));
        for name in views::COMPAT {
            assert_eq!(one::<String>(&v, &format!("SELECT type FROM sqlite_master WHERE name='{}'", name)), "view", "{} is a view in v2", name);
        }
        assert_compat(&lc, &v, "services", "target_id,port,proto,state,name,canon,product,version,extra,tunnel,fingerprint,scripts,last_seen", None, &[l.t_seed_name]);
        assert_compat(&lc, &v, "credentials", "target_id,principal,secret,kind,source_rule,run_id,port,proto,service,evidence,last_seen", Some(4), &[]);
        assert_compat(&lc, &v, "access_levels", "target_id,principal,level,source_rule,run_id,port,proto,service,evidence,last_seen", Some(3), &[]);
        assert_compat(&lc, &v, "findings", "target_id,source,ref,name,cve,severity,port,proto,service,source_rule,evidence,last_seen", Some(9), &[]);
        // the views have one source: facts. No legacy table hides behind them.
        for (name, sql) in views::VIEWS.iter().filter(|(n, _)| views::COMPAT.contains(n)) {
            assert!(!sql.contains("UNION"), "{} unions another source", name);
        }
    }

    #[test]
    fn legacy_file_is_byte_identical_after_the_copy_and_still_writable() {
        let e = env();
        let l = build_legacy(&e.legacy);
        let before = std::fs::read(&e.legacy).unwrap();
        open_v2(&e);
        open_v2(&e);
        assert_eq!(std::fs::read(&e.legacy).unwrap(), before, "the legacy beskar.db changed");
        let wal = PathBuf::from(format!("{}-wal", e.legacy.display()));
        if wal.exists() {
            assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0, "the copy wrote into the legacy WAL");
        }
        assert!(one::<i64>(&ro(&e.v2), "SELECT COUNT(*) FROM facts") > 0);

        // the copy leaves no lock behind: the legacy file still takes writes afterwards
        let st = LegacyDb::open_at(&e.legacy).unwrap();
        let eng = st.create_engagement(Some("after")).unwrap();
        let tid = st.target_id(eng, "10.129.100.177").unwrap();
        st.authorize(tid);
        st.upsert_service(tid, &svc(8080, "tcp", "http", "Jetty", "9", &[]), "http", "http|jetty|9|");
        st.upsert_credential(tid, "admin", "admin", "password", "http-nuclei", FactOrigin::default(), "default");
        assert!(run(&st, tid, 8080, "tcp", "http-nuclei", "finding") > 0);
        assert_eq!(st.count(&format!("SELECT COUNT(*) FROM services WHERE target_id={}", tid)), 1);
        assert_eq!(st.count(&format!("SELECT COUNT(*) FROM credentials WHERE target_id={}", tid)), 1);
        assert_eq!(st.count(&format!("SELECT COUNT(*) FROM engagements WHERE id={}", l.e1)), 1);
    }

    #[test]
    fn a_second_copy_adds_nothing() {
        let e = env();
        build_legacy(&e.legacy);
        open_v2(&e);
        let first = snapshot(&e.v2);
        assert!(first.iter().any(|r| r.starts_with("facts:")));
        open_v2(&e);
        assert_eq!(snapshot(&e.v2), first, "a reopen changed the copy");
        // and straight through the migration entry point on a raw connection
        let c = Connection::open(&e.v2).unwrap();
        migrate_facts_v1(&c, &e.legacy).unwrap();
        let stats = with_tx(&c, |c| copy_legacy(c, &e.legacy)).unwrap();
        assert_eq!(stats, CopyStats::default());
        drop(c);
        assert_eq!(snapshot(&e.v2), first);
    }

    #[tokio::test]
    async fn legacy_hostname_targets_stay_pending_after_resume() {
        let e = env();
        let l = build_legacy(&e.legacy);
        open_v2(&e);
        // the legacy engine resumes engagement 1: it touches the discovered names again and runs
        // a lane against one of them
        {
            let st = LegacyDb::open_at(&e.legacy).unwrap();
            st.touch_engagement(l.e1);
            st.record_discovered_hosts(l.e1, "10.129.100.177", &["api.lab.example".to_string(), "box.htb".to_string()]).unwrap();
            run(&st, l.t_name, 443, "tcp", "http-httpx", "info");
        }
        // the incremental copy picks that up, then the v2 side resumes and rebuilds its index
        open_v2(&e);
        let s = StoreHandle::open(&e.v2).unwrap();
        let names = s.query_facts(FactQuery { eng: l.e1, kinds: vec![FactKind::Hostname], ..FactQuery::default() }).await.unwrap();
        assert_eq!(names.len(), 2);
        assert!(names.iter().all(|f| f.rec.scope == ScopeStatus::PendingApproval && f.scope_reason == "legacy_hostname"));
        let in_scope = s.query_facts(FactQuery { eng: l.e1, scopes: vec![ScopeStatus::InScope], ..FactQuery::default() }).await.unwrap();
        assert!(!in_scope.is_empty());
        assert!(in_scope.iter().all(|f| !matches!(f.rec.fact, Fact::Hostname(_))), "nothing sweeps a legacy hostname into scope");
        let mut idx = FactIndex::new();
        for f in s.query_facts(FactQuery { eng: l.e1, ..FactQuery::default() }).await.unwrap() {
            idx.insert(f);
        }
        assert_eq!(idx.of_kind(FactKind::Hostname).len(), 2);
        assert!(idx.of_kind(FactKind::Hostname).iter().all(|f| f.rec.scope == ScopeStatus::PendingApproval));
        let (t_name, seed) = (l.t_name, l.t_seed_name);
        let scopes: Vec<String> = s
            .read(move |c| {
                let mut st = c.prepare("SELECT scope FROM targets WHERE id IN (?1, ?2)")?;
                let it = st.query_map(params![t_name, seed], |r| r.get(0))?;
                Ok(it.collect::<rusqlite::Result<_>>()?)
            })
            .await
            .unwrap();
        assert_eq!(scopes, ["pending_approval", "pending_approval"]);
        // the new legacy run was copied, on the same target row
        let runs_on_name: i64 = s.read(move |c| Ok(c.query_row("SELECT COUNT(*) FROM runs WHERE target_id=?1", [t_name], |r| r.get(0))?)).await.unwrap();
        assert_eq!(runs_on_name, 1);
    }

    #[tokio::test]
    async fn the_incremental_copy_picks_up_a_later_legacy_hunt_with_id_remapping() {
        let e = env();
        let l = build_legacy(&e.legacy);
        open_v2(&e);

        // the v2 engine works first: an engagement, a target, a run and a note, each taking the
        // next free id of its table
        let s = StoreHandle::open(&e.v2).unwrap();
        let v2_eng = s.create_engagement(Some("v2 hunt".into())).await.unwrap();
        let v2_run = s
            .begin_run(RunStart {
                eng: v2_eng,
                target: "10.10.10.10".into(),
                port: Some(22),
                proto: Some(Proto::Tcp),
                lane_id: "ssh-audit-loud".into(),
                lane_run_id: 0,
                fingerprint: "fp".into(),
                risk: Risk::Safe,
                mode: Mode::Loud,
                parser: "ssh_audit_json".into(),
                why: "w".into(),
                argv: vec!["ssh-audit".into()],
                started: 1,
            })
            .await
            .unwrap();
        let v2_note: i64 = s
            .write(|c| {
                c.execute("INSERT INTO notes(key,note,created) VALUES('v2','from the new engine',0)", [])?;
                Ok(c.last_insert_rowid())
            })
            .await
            .unwrap();
        let v2_target: i64 = s.read(|c| Ok(c.query_row("SELECT MAX(id) FROM targets", [], |r| r.get(0))?)).await.unwrap();
        drop(s);

        // then a legacy hunt runs: its new ids collide with the v2 rows above
        let (l_eng, l_target, l_run, l_note) = {
            let st = LegacyDb::open_at(&e.legacy).unwrap();
            let eng = st.create_engagement(Some("later")).unwrap();
            let tid = st.target_id(eng, "10.129.100.150").unwrap();
            st.authorize(tid);
            let rid = run(&st, tid, 80, "tcp", "http-nuclei", "finding");
            st.upsert_service(tid, &svc(80, "tcp", "http", "nginx", "1.25", &[]), "http", "http|nginx|1.25|");
            st.upsert_credential(tid, "admin", "tomcat", "password", "http-nuclei", FactOrigin { run_id: Some(rid), port: Some(80), proto: Some("tcp"), service: Some("http") }, "default login");
            st.add_note("nginx", "check the alias traversal").unwrap();
            st.bump_lesson("smb", "samba smbd", "smb-netexec", "negative", "10.129.100.150", "");
            let note: i64 = st.conn.query_row("SELECT MAX(id) FROM notes", [], |r| r.get(0)).unwrap();
            (eng, tid, rid, note)
        };
        assert_eq!((l_eng, l_target, l_run, l_note), (v2_eng, v2_target, v2_run, v2_note), "the fixture forces a collision in every id-bearing table");

        open_v2(&e);
        let v = ro(&e.v2);
        let mapped = |tbl: &str, id: i64| -> i64 { one(&v, &format!("SELECT v2_id FROM legacy_copy WHERE tbl='{}' AND legacy_key='{}'", tbl, id)) };
        let (eng2, target2, run2, note2) = (mapped("engagements", l_eng), mapped("targets", l_target), mapped("runs", l_run), mapped("notes", l_note));
        assert_eq!((eng2, target2, run2, note2), (v2_eng + 1, v2_target + 1, v2_run + 1, v2_note + 1));
        // remapped rows, every reference following
        assert_eq!(one::<String>(&v, &format!("SELECT label FROM engagements WHERE id={}", eng2)), "later (legacy)");
        assert_eq!(rows(&v, &format!("SELECT engagement_id, host, scope FROM targets WHERE id={}", target2)), vec![vec![Sql::Integer(eng2), Sql::Text("10.129.100.150".into()), Sql::Text("in_scope".into())]]);
        assert_eq!(rows(&v, &format!("SELECT target_id, rule_id FROM runs WHERE id={}", run2)), vec![vec![Sql::Integer(target2), Sql::Text("web-nuclei".into())]]);
        assert_eq!(one::<String>(&v, &format!("SELECT note FROM notes WHERE id={}", note2)), "check the alias traversal");
        let cred = facts_of(&v, eng2, "cred");
        assert_eq!(cred.len(), 1);
        assert_eq!(cred[0].8, Some(run2), "facts.run_id follows the remapped run");
        assert_eq!(
            rows(&v, "SELECT target_id, run_id, source_rule FROM credentials WHERE principal='admin' AND secret='tomcat'"),
            vec![vec![Sql::Integer(target2), Sql::Integer(run2), Sql::Text("web-nuclei".into())]],
            "the later legacy credential appears once through the compat view"
        );
        assert_eq!(facts_of(&v, eng2, "service").len(), 1);
        assert_eq!(facts_of(&v, eng2, "host").len(), 1);
        // the v2 engine's own rows are untouched
        assert_eq!(one::<String>(&v, &format!("SELECT label FROM engagements WHERE id={}", v2_eng)), "v2 hunt");
        assert_eq!(rows(&v, &format!("SELECT engagement_id, host FROM targets WHERE id={}", v2_target)), vec![vec![Sql::Integer(v2_eng), Sql::Text("10.10.10.10".into())]]);
        assert_eq!(one::<String>(&v, &format!("SELECT rule_id FROM runs WHERE id={}", v2_run)), "ssh-audit-loud");
        assert_eq!(one::<String>(&v, &format!("SELECT key FROM notes WHERE id={}", v2_note)), "v2");
        // lessons grow by the legacy delta only
        assert_eq!(rows(&v, "SELECT runs,hits,negs FROM lessons WHERE key='service|smb|samba smbd' AND rule_id='smb-fingerprint'"), vec![vec![Sql::Integer(2), Sql::Integer(1), Sql::Integer(1)]]);
        // the original engagement is still where it was
        assert_eq!(one::<String>(&v, &format!("SELECT label FROM engagements WHERE id={}", l.e1)), "htb-box");
        drop(v);
        let after = snapshot(&e.v2);
        open_v2(&e);
        assert_eq!(snapshot(&e.v2), after, "a third open adds nothing");
    }

    #[test]
    fn a_pre_engagement_legacy_store_is_read_without_upgrading_it() {
        let e = env();
        {
            let c = Connection::open(&e.legacy).unwrap();
            c.execute_batch(include_str!("../../tests/fixtures/fact/legacy_pre_engagement.sql")).unwrap();
        }
        let before = std::fs::read(&e.legacy).unwrap();
        open_v2(&e);
        assert_eq!(std::fs::read(&e.legacy).unwrap(), before);
        let v = ro(&e.v2);
        assert_eq!(rows(&v, "SELECT id, label FROM engagements"), vec![vec![Sql::Integer(LEGACY_ENGAGEMENT_ID), Sql::Text(LEGACY_LABEL.into())]]);
        assert_eq!(rows(&v, "SELECT id FROM targets ORDER BY id"), vec![vec![Sql::Integer(7)], vec![Sql::Integer(9)]]);
        assert_eq!(one::<String>(&v, "SELECT scope FROM targets WHERE id=7"), "in_scope");
        assert_eq!(facts_of(&v, LEGACY_ENGAGEMENT_ID, "service").len(), 1);
        assert_eq!(facts_of(&v, LEGACY_ENGAGEMENT_ID, "hostname")[0].1, "pending_approval");
        assert_eq!(one::<String>(&v, "SELECT rule_id FROM runs WHERE id=3"), "ssh-audit-loud");
        assert_eq!(one::<i64>(&v, "SELECT infos FROM lessons WHERE key='service|ssh|openssh' AND rule_id='ssh-audit-loud'"), 1);
        assert_eq!(rows(&v, "SELECT target_id, port, product FROM services"), vec![vec![Sql::Integer(7), Sql::Integer(22), Sql::Text("OpenSSH".into())]]);
    }

    #[test]
    fn an_unreadable_legacy_file_does_not_block_the_v2_store() {
        // a beskar.db this user cannot read defers the cutover; the store opens in beskar-v2.db and says why
        let e = env();
        std::fs::write(&e.legacy, b"this is not a sqlite database, just bytes").unwrap();
        let s = StoreHandle::open(&e.legacy).unwrap();
        assert_eq!(s.path(), e.v2.as_path());
        drop(s);
        let err: Option<String> = ro(&e.v2).query_row("SELECT value FROM meta WHERE key='legacy_copy_error'", [], |r| r.get(0)).optional().unwrap();
        assert!(err.as_deref().is_some_and(|m| m.contains("cannot read") && m.contains("beskar.db")), "{:?}", err);
        assert_eq!(std::fs::read(&e.legacy).unwrap(), b"this is not a sqlite database, just bytes");
        // without a legacy file there is nothing to copy and nothing to report
        let e2 = env();
        open_v2(&e2);
        assert_eq!(meta(&ro(&e2.v2)), Some(SCHEMA_VERSION.to_string()));
    }

    #[test]
    fn scripts_split_back_into_their_ids() {
        assert_eq!(split_scripts(""), BTreeMap::new());
        let legacy = "[ssh-hostkey]\n256 aa\n3072 bb\n[ssh2-enum-algos]\nkex: x\n";
        let m = split_scripts(legacy);
        assert_eq!(m.len(), 2);
        assert_eq!(m["ssh-hostkey"], "256 aa\n3072 bb");
        assert_eq!(m["ssh2-enum-algos"], "kex: x\n");
        let rebuilt = m.iter().map(|(k, v)| format!("[{}]\n{}", k, v)).collect::<Vec<_>>().join("\n");
        assert_eq!(rebuilt, legacy);
        assert_eq!(split_scripts("no header")["output"], "no header");
        assert_eq!(lane_for_rule("ssh-audit"), "ssh-audit-loud");
        assert_eq!(lane_for_rule("ssh-hydra"), "ssh-hydra");
        assert!(RETIRED_RULES.iter().all(|r| lane_for_rule(r) == *r));
        assert_eq!(lesson_key("smb|samba smbd"), "service|smb|samba smbd");
    }

    // --- the cutover ---------------------------------------------------------------------------

    fn dir_of(e: &Env) -> PathBuf {
        e.legacy.parent().unwrap().to_path_buf()
    }

    fn backup_dirs(e: &Env) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(dir_of(e).join("backup")).map(|rd| rd.flatten().map(|d| d.path()).collect()).unwrap_or_default();
        v.sort();
        v
    }

    fn integrity(path: &Path) -> String {
        one(&ro(path), "PRAGMA integrity_check")
    }

    /// The v2 rows a later legacy hunt collides with, and everything hanging off them.
    struct V2Side {
        eng: i64,
        target: i64,
        run: i64,
        note: i64,
        fact: i64,
        lane_run: i64,
        approval: i64,
        loot: PathBuf,
    }

    /// The first copy, then a v2 hunt (an engagement, a target, a run, a note, a fact
    /// with that run, a lane run, an approval, a scope snapshot and a loot dir), then a legacy hunt
    /// whose new ids collide with each of them, in every id-bearing table.
    async fn colliding_stores(e: &Env) -> (Legacy, V2Side, (i64, i64, i64, i64), PathBuf) {
        let l = build_legacy(&e.legacy);
        open_v2(e);
        let s = StoreHandle::open(&e.v2).unwrap();
        let eng = s.create_engagement(Some("v2 hunt".into())).await.unwrap();
        let rs = RunStart {
            eng,
            target: "10.10.10.10".into(),
            port: Some(22),
            proto: Some(Proto::Tcp),
            lane_id: "ssh-audit-loud".into(),
            lane_run_id: 0,
            fingerprint: "fp".into(),
            risk: Risk::Safe,
            mode: Mode::Loud,
            parser: "ssh_audit_json".into(),
            why: "w".into(),
            argv: vec!["ssh-audit".into()],
            started: 1,
        };
        let run = s.begin_run(rs).await.unwrap();
        let prov = Provenance { lane_id: "ssh-audit-loud".into(), parser: "ssh_audit_json".into(), tool: "ssh-audit".into(), run_id: Some(run), evidence: "e".into(), ts: 1 };
        let host = FactRecord { fact: Fact::Host(Host { ip: "10.10.10.10".parse().unwrap(), provider: None, cdn: false }), prov, confidence: Confidence::Observed, depth: 0, scope: ScopeStatus::InScope };
        let fact = s.upsert_facts(eng, vec![host]).await.unwrap()[0].fact_id;
        let (note, lane_run, approval, target) = s
            .write(move |c| {
                c.execute("INSERT INTO notes(key,note,created) VALUES('v2','from the new engine',0)", [])?;
                let note = c.last_insert_rowid();
                c.execute(
                    "INSERT INTO lane_runs(engagement_id,lane_id,instance_key,trigger_fact_id,mode,state,run_id,queued) VALUES(?1,'ssh-audit-loud','k',?2,'loud','finished',?3,1)",
                    params![eng, fact, run],
                )?;
                let lane_run = c.last_insert_rowid();
                c.execute("INSERT INTO approvals(engagement_id,kind,fact_id,lane_run_id,summary,created) VALUES(?1,'risk_noisy',?2,?3,'s',1)", params![eng, fact, lane_run])?;
                let approval = c.last_insert_rowid();
                c.execute("INSERT INTO scope_config(engagement_id,config_json) VALUES(?1,'{}')", [eng])?;
                let target: i64 = c.query_row("SELECT MAX(id) FROM targets", [], |r| r.get(0))?;
                Ok((note, lane_run, approval, target))
            })
            .await
            .unwrap();
        drop(s);
        // the dropped handle's writer thread closes its connection right after; on Windows an open
        // file cannot be renamed, so let it finish
        std::thread::sleep(Duration::from_millis(300));
        let loot = dir_of(e).join("loot").join(eng.to_string()).join(lane_run.to_string()).join("stdout.txt");
        std::fs::create_dir_all(loot.parent().unwrap()).unwrap();
        std::fs::write(&loot, "v2 lane output").unwrap();

        // the old engine's loot dirs are named by target and time, never by an id
        let legacy_loot = dir_of(e).join("loot").join("10.129.100.150").join("20261219-120000").join("http-nuclei.txt");
        std::fs::create_dir_all(legacy_loot.parent().unwrap()).unwrap();
        std::fs::write(&legacy_loot, "legacy output").unwrap();
        let ids = {
            let st = LegacyDb::open_at(&e.legacy).unwrap();
            let leng = st.create_engagement(Some("later")).unwrap();
            let tid = st.target_id(leng, "10.129.100.150").unwrap();
            st.authorize(tid);
            let rid = st.insert_run(&RunRec {
                target_id: tid,
                port: 80,
                proto: "tcp".into(),
                rule_id: "http-nuclei".into(),
                fingerprint: "fp".into(),
                risk: "safe".into(),
                cmd: "nuclei".into(),
                why: "w".into(),
                status: "finding".into(),
                evidence: "default login".into(),
                exit_code: Some(0),
                secs: 1.0,
                output_path: legacy_loot.display().to_string(),
                started: 1_700_000_000,
            });
            st.upsert_service(tid, &svc(80, "tcp", "http", "nginx", "1.25", &[]), "http", "http|nginx|1.25|");
            st.upsert_credential(tid, "admin", "tomcat", "password", "http-nuclei", FactOrigin { run_id: Some(rid), port: Some(80), proto: Some("tcp"), service: Some("http") }, "default login");
            st.upsert_access_level(tid, "admin", "admin", "http-nuclei", FactOrigin { run_id: Some(rid), port: Some(80), proto: Some("tcp"), service: Some("http") }, "manager");
            st.add_note("nginx", "check the alias traversal").unwrap();
            let lnote: i64 = st.conn.query_row("SELECT MAX(id) FROM notes", [], |r| r.get(0)).unwrap();
            (leng, tid, rid, lnote)
        };
        assert_eq!(ids, (eng, target, run, note), "the fixture forces a collision in every id-bearing table");
        (l, V2Side { eng, target, run, note, fact, lane_run, approval, loot }, ids, legacy_loot)
    }

    /// A compat view against the legacy table, with legacy target and run ids mapped to where the
    /// copy put them (`legacy_copy`): each legacy row exactly once.
    fn assert_compat_mapped(lc: &Connection, v: &Connection, table: &str, cols: &str, rule_col: Option<usize>, run_col: Option<usize>, skip_targets: &[i64]) {
        let map = |tbl: &str, id: &Sql| -> Sql {
            match int(id) {
                Some(i) => v.query_row("SELECT v2_id FROM legacy_copy WHERE tbl=?1 AND legacy_key=?2", params![tbl, i.to_string()], |r| r.get::<_, Sql>(0)).unwrap_or(Sql::Null),
                None => Sql::Null,
            }
        };
        let key = |r: &Vec<Sql>| format!("{:?}", r);
        let mut want: Vec<Vec<Sql>> = rows(lc, &format!("SELECT {} FROM {}", cols, table)).into_iter().filter(|r| !skip_targets.iter().any(|t| r[0] == Sql::Integer(*t))).collect();
        for r in &mut want {
            r[0] = map("targets", &r[0]);
            if let Some(i) = run_col {
                r[i] = map("runs", &r[i]);
            }
            if let Some(i) = rule_col {
                if let Some(rule) = txt(&r[i]) {
                    r[i] = Sql::Text(lane_for_rule(&rule));
                }
            }
        }
        let mut got = rows(v, &format!("SELECT {} FROM {}", cols, table));
        want.sort_by_key(key);
        got.sort_by_key(key);
        assert!(!want.is_empty(), "{} fixture is empty", table);
        assert_eq!(got, want, "compat view {}", table);
    }

    #[tokio::test]
    async fn the_cutover_remaps_one_collision_per_table_and_every_reference_follows() {
        let e = env();
        let (l, v2, (l_eng, l_target, l_run, l_note), legacy_loot) = colliding_stores(&e).await;
        let legacy_bytes = std::fs::read(&e.legacy).unwrap();
        let legacy_counts: Vec<i64> = ["engagements", "targets", "runs", "notes", "services", "credentials", "access_levels", "findings"]
            .iter()
            .map(|t| one(&ro(&e.legacy), &format!("SELECT COUNT(*) FROM {}", t)))
            .collect();

        // the first open of the canonical beskar.db cuts over
        let s = StoreHandle::open(&e.legacy).unwrap();
        assert_eq!(s.path(), e.legacy.as_path());
        drop(s);
        let dir = dir_of(&e);
        let kept = dir.join(LEGACY_KEPT_FILE);
        // (checked before anything reads it: a read-only reader leaves empty side files behind)
        assert!(!sidecar(&kept, "-wal").exists() && !sidecar(&kept, "-shm").exists(), "the kept file stands alone");
        assert_eq!(std::fs::read(&kept).unwrap(), legacy_bytes, "the old store is kept byte for byte");
        assert_eq!(shape(&e.legacy), Shape::V2, "beskar.db is the v2 store now");
        assert_eq!(shape(&kept), Shape::Legacy);
        assert!(!e.v2.exists(), "beskar-v2.db took the canonical name");

        // both files were backed up first, each self-contained and checked
        let backups = backup_dirs(&e);
        assert_eq!(backups.len(), 1, "{:?}", backups);
        let b = &backups[0];
        assert!(b.file_name().unwrap().to_string_lossy().starts_with("cutover-") && b.join("README.txt").is_file());
        assert_eq!((integrity(&b.join(STORE_FILE)), integrity(&b.join(PRE_CUTOVER_FILE))), ("ok".to_string(), "ok".to_string()));
        let backup_counts: Vec<i64> = ["engagements", "targets", "runs", "notes", "services", "credentials", "access_levels", "findings"]
            .iter()
            .map(|t| one(&ro(&b.join(STORE_FILE)), &format!("SELECT COUNT(*) FROM {}", t)))
            .collect();
        assert_eq!(backup_counts, legacy_counts);
        assert_eq!(shape(&b.join(PRE_CUTOVER_FILE)), Shape::V2);

        let v = ro(&e.legacy);
        let lc = ro(&kept);
        let mapped = |tbl: &str, id: i64| -> i64 { one(&v, &format!("SELECT v2_id FROM legacy_copy WHERE tbl='{}' AND legacy_key='{}'", tbl, id)) };
        let (eng2, target2, run2, note2) = (mapped("engagements", l_eng), mapped("targets", l_target), mapped("runs", l_run), mapped("notes", l_note));
        assert!(eng2 != v2.eng && target2 != v2.target && run2 != v2.run && note2 != v2.note, "every colliding legacy row took a new id");

        // the remapped legacy rows, every reference following
        assert_eq!(one::<String>(&v, &format!("SELECT label FROM engagements WHERE id={}", eng2)), "later (legacy)");
        assert_eq!(rows(&v, &format!("SELECT engagement_id, host FROM targets WHERE id={}", target2)), vec![vec![Sql::Integer(eng2), Sql::Text("10.129.100.150".into())]], "targets.engagement_id");
        assert_eq!(
            rows(&v, &format!("SELECT target_id, rule_id, output_path FROM runs WHERE id={}", run2)),
            vec![vec![Sql::Integer(target2), Sql::Text("web-nuclei".into()), Sql::Text(legacy_loot.display().to_string())]],
            "runs.target_id; the old engine's loot path is kept"
        );
        assert_eq!(std::fs::read_to_string(&legacy_loot).unwrap(), "legacy output", "the old engine's loot dir did not move");
        assert_eq!(one::<String>(&v, &format!("SELECT note FROM notes WHERE id={}", note2)), "check the alias traversal");
        let cred = facts_of(&v, eng2, "cred");
        assert_eq!((cred.len(), cred[0].8), (1, Some(run2)), "facts.engagement_id and facts.run_id");
        let access = facts_of(&v, eng2, "access");
        assert_eq!((access.len(), access[0].8), (1, Some(run2)));
        assert_eq!(facts_of(&v, eng2, "service").len(), 1);
        assert_eq!(one::<i64>(&v, &format!("SELECT COUNT(*) FROM facts WHERE engagement_id={} AND kind='host'", eng2)), 1);

        // the v2 rows they collided with kept their ids, and everything hanging off them
        assert_eq!(one::<String>(&v, &format!("SELECT label FROM engagements WHERE id={}", v2.eng)), "v2 hunt");
        assert_eq!(rows(&v, &format!("SELECT engagement_id, host FROM targets WHERE id={}", v2.target)), vec![vec![Sql::Integer(v2.eng), Sql::Text("10.10.10.10".into())]]);
        assert_eq!(rows(&v, &format!("SELECT target_id, rule_id FROM runs WHERE id={}", v2.run)), vec![vec![Sql::Integer(v2.target), Sql::Text("ssh-audit-loud".into())]]);
        assert_eq!(one::<String>(&v, &format!("SELECT key FROM notes WHERE id={}", v2.note)), "v2");
        assert_eq!(rows(&v, &format!("SELECT engagement_id, run_id FROM facts WHERE id={}", v2.fact)), vec![vec![Sql::Integer(v2.eng), Sql::Integer(v2.run)]], "facts.run_id");
        assert_eq!(
            rows(&v, &format!("SELECT engagement_id, run_id, trigger_fact_id FROM lane_runs WHERE id={}", v2.lane_run)),
            vec![vec![Sql::Integer(v2.eng), Sql::Integer(v2.run), Sql::Integer(v2.fact)]],
            "lane_runs.engagement_id, lane_runs.run_id"
        );
        assert_eq!(
            rows(&v, &format!("SELECT engagement_id, fact_id, lane_run_id FROM approvals WHERE id={}", v2.approval)),
            vec![vec![Sql::Integer(v2.eng), Sql::Integer(v2.fact), Sql::Integer(v2.lane_run)]],
            "approvals.engagement_id"
        );
        assert_eq!(one::<i64>(&v, &format!("SELECT COUNT(*) FROM scope_config WHERE engagement_id={}", v2.eng)), 1, "scope_config.engagement_id");
        assert_eq!(std::fs::read_to_string(&v2.loot).unwrap(), "v2 lane output", "loot/<engagement>/<lane_run>/ still matches its ids");
        assert!(!dir.join("loot").join(eng2.to_string()).exists(), "no loot dir was invented for the remapped engagement");
        assert_eq!(one::<String>(&v, &format!("SELECT label FROM engagements WHERE id={}", l.e1)), "htb-box");
        assert!(rows(&v, "PRAGMA foreign_key_check").is_empty(), "no dangling reference");

        // the compat views at beskar.db: each legacy row exactly once, with mapped ids
        assert_compat_mapped(&lc, &v, "services", "target_id,port,proto,state,name,canon,product,version,extra,tunnel,fingerprint,scripts,last_seen", None, None, &[l.t_seed_name]);
        assert_compat_mapped(&lc, &v, "credentials", "target_id,principal,secret,kind,source_rule,run_id,port,proto,service,evidence,last_seen", Some(4), Some(5), &[]);
        assert_compat_mapped(&lc, &v, "access_levels", "target_id,principal,level,source_rule,run_id,port,proto,service,evidence,last_seen", Some(3), Some(4), &[]);
        assert_compat_mapped(&lc, &v, "findings", "target_id,source,ref,name,cve,severity,port,proto,service,source_rule,evidence,last_seen", Some(9), None, &[]);
        let m = |k: &str| -> Option<String> { v.query_row("SELECT value FROM meta WHERE key=?1", [k], |r| r.get(0)).optional().unwrap() };
        assert!(m("cutover_at").is_some() && m("cutover_backup").as_deref() == Some(b.display().to_string().as_str()));
        assert_eq!(m("legacy_copy_error"), None);
        drop((v, lc));

        // a re-run is a no-op: nothing copied, nothing backed up, nothing renamed
        let before = snapshot(&e.legacy);
        assert_eq!(cutover(&e.legacy), Cutover::Ready);
        drop(StoreHandle::open(&e.legacy).unwrap());
        assert_eq!(snapshot(&e.legacy), before);
        assert_eq!(backup_dirs(&e), backups);
        assert_eq!(std::fs::read(&kept).unwrap(), legacy_bytes);
        assert!(!e.v2.exists());
    }

    #[test]
    fn a_crash_after_any_step_leaves_both_stores_usable_and_a_rerun_finishes() {
        for step in [Step::Copied, Step::BackedUp, Step::LegacyMoved] {
            let e = env();
            build_legacy(&e.legacy);
            let engagements: i64 = one(&ro(&e.legacy), "SELECT COUNT(*) FROM engagements");
            // a stale half-written backup from an earlier crash is cleaned up
            std::fs::create_dir_all(dir_of(&e).join("backup").join("cutover-1.partial")).unwrap();
            let err = cutover_until(&e.legacy, Some(step)).unwrap_err();
            assert!(err.contains("crash test"), "{}", err);

            // both stores are where a reader finds them, whole
            let old = if step == Step::LegacyMoved { dir_of(&e).join(LEGACY_KEPT_FILE) } else { e.legacy.clone() };
            assert_eq!((shape(&old), integrity(&old)), (Shape::Legacy, "ok".to_string()), "{:?}", step);
            assert_eq!(one::<i64>(&ro(&old), "SELECT COUNT(*) FROM engagements"), engagements, "{:?}", step);
            assert_eq!((shape(&e.v2), integrity(&e.v2)), (Shape::V2, "ok".to_string()), "{:?}", step);
            assert_eq!(one::<i64>(&ro(&e.v2), "SELECT COUNT(*) FROM engagements"), engagements, "{:?}: the copy is committed", step);
            let copied = snapshot(&e.v2);
            if step == Step::Copied {
                assert!(backup_dirs(&e).iter().all(|b| b.to_string_lossy().ends_with(".partial")), "nothing is backed up before the copy is committed");
            }

            // the next open finishes the job, and adds nothing to the copy
            let s = StoreHandle::open(&e.legacy).unwrap();
            assert_eq!(s.path(), e.legacy.as_path());
            drop(s);
            assert_eq!((shape(&e.legacy), shape(&dir_of(&e).join(LEGACY_KEPT_FILE))), (Shape::V2, Shape::Legacy), "{:?}", step);
            assert!(!e.v2.exists());
            assert_eq!(snapshot(&e.legacy), copied, "{:?}: the re-run copied nothing twice", step);
            assert!(!dir_of(&e).join("backup").join("cutover-1.partial").exists(), "a stale half-written backup is cleaned up");
            assert!(backup_dirs(&e).iter().all(|b| !b.to_string_lossy().ends_with(".partial") && integrity(&b.join(PRE_CUTOVER_FILE)) == "ok"));
        }
    }

    #[test]
    fn a_v2_only_store_is_renamed_and_a_fresh_one_needs_nothing() {
        // only beskar-v2.db: a box that never ran the old engine (or a crash between the renames)
        let e = env();
        {
            let c = crate::fact::store::open_rw(&e.v2).unwrap();
            create_schema(&c).unwrap();
            c.execute("INSERT INTO engagements(label,created,last_touched) VALUES('only v2',1,1)", []).unwrap();
        }
        let r = match cutover(&e.legacy) {
            Cutover::Done(r) => r,
            other => panic!("no cutover: {:?}", other),
        };
        assert_eq!((r.legacy_kept.clone(), r.copied.clone()), (None, CopyStats::default()));
        assert!(r.lines(&e.legacy).iter().any(|l| l.contains("backup")));
        assert_eq!(shape(&e.legacy), Shape::V2);
        assert!(!e.v2.exists() && !dir_of(&e).join(LEGACY_KEPT_FILE).exists());
        assert_eq!(one::<String>(&ro(&e.legacy), "SELECT label FROM engagements"), "only v2");
        assert_eq!(integrity(&r.backup_dir.join(PRE_CUTOVER_FILE)), "ok");

        // a new box: nothing to move, nothing backed up
        let f = env();
        assert_eq!(cutover(&f.legacy), Cutover::Ready);
        drop(StoreHandle::open(&f.legacy).unwrap());
        assert_eq!(shape(&f.legacy), Shape::V2);
        assert!(backup_dirs(&f).is_empty() && !f.v2.exists());
    }

    #[test]
    fn a_taken_legacy_name_is_never_overwritten() {
        let e = env();
        build_legacy(&e.legacy);
        let other = dir_of(&e).join(LEGACY_KEPT_FILE);
        std::fs::write(&other, b"someone else's file").unwrap();
        let r = match cutover(&e.legacy) {
            Cutover::Done(r) => r,
            other => panic!("no cutover: {:?}", other),
        };
        let kept = r.legacy_kept.unwrap();
        assert_ne!(kept, other);
        assert!(kept.file_name().unwrap().to_string_lossy().starts_with("beskar-legacy.") && shape(&kept) == Shape::Legacy);
        assert_eq!(std::fs::read(&other).unwrap(), b"someone else's file");
    }

    /// A store a crashed process left with frames only in its WAL: the copy, the backups
    /// and the kept file all carry those rows.
    #[test]
    fn frames_left_in_a_wal_by_a_crash_are_carried_over() {
        let src = env();
        build_legacy(&src.legacy);
        let e = env();
        {
            // a writer that never checkpoints, copied mid-flight: what a kill -9 leaves behind
            let w = Connection::open(&src.legacy).unwrap();
            w.execute_batch("PRAGMA wal_autocheckpoint=0;").unwrap();
            w.execute("INSERT INTO engagements(label,created,last_touched) VALUES('only in the wal',5,5)", []).unwrap();
            assert!(std::fs::metadata(sidecar(&src.legacy, "-wal")).unwrap().len() > 0);
            std::fs::copy(&src.legacy, &e.legacy).unwrap();
            std::fs::copy(sidecar(&src.legacy, "-wal"), sidecar(&e.legacy, "-wal")).unwrap();
            let v2src = src.legacy.with_file_name("v2-writer.db");
            let c = crate::fact::store::open_rw(&v2src).unwrap();
            create_schema(&c).unwrap();
            c.execute_batch("PRAGMA wal_autocheckpoint=0;").unwrap();
            c.execute("INSERT INTO engagements(id,label,created,last_touched) VALUES(90,'v2 wal only',9,9)", []).unwrap();
            std::fs::copy(&v2src, &e.v2).unwrap();
            std::fs::copy(sidecar(&v2src, "-wal"), sidecar(&e.v2, "-wal")).unwrap();
        }
        let r = match cutover(&e.legacy) {
            Cutover::Done(r) => r,
            other => panic!("no cutover: {:?}", other),
        };
        let kept = r.legacy_kept.clone().unwrap();
        assert!(!sidecar(&kept, "-wal").exists(), "the kept file stands alone");
        assert_eq!(one::<i64>(&ro(&kept), "SELECT COUNT(*) FROM engagements WHERE label='only in the wal'"), 1, "the kept file holds its WAL's rows");
        assert_eq!(one::<i64>(&ro(&r.backup_dir.join(STORE_FILE)), "SELECT COUNT(*) FROM engagements WHERE label='only in the wal'"), 1);
        let v = ro(&e.legacy);
        assert_eq!(one::<i64>(&v, "SELECT COUNT(*) FROM engagements WHERE label='v2 wal only'"), 1, "the v2 store's own WAL rows survived the rename");
        assert_eq!(one::<i64>(&v, "SELECT COUNT(*) FROM engagements WHERE label LIKE 'only in the wal%'"), 1, "and the WAL-only legacy row was copied");
    }

    #[test]
    fn only_the_cutovers_own_partial_backups_are_cleared() {
        assert!(is_stale_cutover_partial("cutover-1797900000.partial"));
        for name in ["cutover-.partial", "notes.partial", "x-cutover-1.partial", "cutover-1797900000", "cutover-1797900000.partial.bak"] {
            assert!(!is_stale_cutover_partial(name), "{}", name);
        }
        let tmp = tempfile::tempdir().unwrap();
        let b = tmp.path().join("backup");
        for d in ["cutover-1.partial", "cutover-2", "operator.partial"] {
            std::fs::create_dir_all(b.join(d)).unwrap();
            std::fs::write(b.join(d).join("f"), "x").unwrap();
        }
        std::fs::write(b.join("export.partial"), "a file").unwrap();
        clear_stale_partials(&b);
        let mut left: Vec<String> = std::fs::read_dir(&b).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left, ["cutover-2", "export.partial", "operator.partial"]);
        clear_stale_partials(&tmp.path().join("missing"));
    }

    #[cfg(unix)]
    #[test]
    fn the_cutover_waits_while_a_hunt_holds_an_engagement_lock() {
        let e = env();
        build_legacy(&e.legacy);
        let bytes = std::fs::read(&e.legacy).unwrap();
        let lock = crate::sched::control::EngagementLock::acquire(&dir_of(&e), 5).unwrap();
        let s = StoreHandle::open(&e.legacy).unwrap();
        assert_eq!(s.path(), e.v2.as_path(), "deferred: the store opens as before");
        drop(s);
        let why: String = one(&ro(&e.v2), "SELECT value FROM meta WHERE key='legacy_copy_error'");
        assert!(why.contains("engagement #5 is running"), "{}", why);
        assert!(one::<i64>(&ro(&e.v2), "SELECT COUNT(*) FROM engagements") > 0, "the old store is still copied in, read-only");
        assert_eq!(std::fs::read(&e.legacy).unwrap(), bytes);
        assert!(backup_dirs(&e).is_empty());
        drop(lock);
        let s = StoreHandle::open(&e.legacy).unwrap();
        assert_eq!(s.path(), e.legacy.as_path());
        drop(s);
        assert_eq!(shape(&e.legacy), Shape::V2);
        assert_eq!(ro(&e.legacy).query_row("SELECT value FROM meta WHERE key='legacy_copy_error'", [], |r| r.get::<_, String>(0)).optional().unwrap(), None);
    }

    /// An old store this user cannot read (root's, mode 600) defers the cutover with a
    /// message that says what to run; nothing is touched, and the next open as a user who can read
    /// it finishes. (As root every file is readable, so this only runs unprivileged.)
    #[cfg(unix)]
    #[test]
    fn an_unreadable_old_store_defers_and_says_how_to_finish() {
        use std::os::unix::fs::PermissionsExt;
        if crate::sys::is_root() {
            return;
        }
        let e = env();
        build_legacy(&e.legacy);
        std::fs::set_permissions(&e.legacy, std::fs::Permissions::from_mode(0o000)).unwrap();
        let s = StoreHandle::open(&e.legacy).unwrap();
        assert_eq!(s.path(), e.v2.as_path());
        drop(s);
        let why: String = one(&ro(&e.v2), "SELECT value FROM meta WHERE key='legacy_copy_error'");
        assert!(why.contains("cannot read") && why.contains("sudo"), "{}", why);
        std::fs::set_permissions(&e.legacy, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(shape(&e.legacy), Shape::Legacy, "untouched");
        assert!(matches!(cutover(&e.legacy), Cutover::Done(_)));
    }
}
