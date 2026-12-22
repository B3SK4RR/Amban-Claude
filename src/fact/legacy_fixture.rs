//! Test fixture: writes a store in the pre-v2 format, through the old engine's own schema and
//! writer SQL. Real installs still have such a `beskar.db` until the one-time cutover moves them
//! over, so the cutover and the copy are tested against byte-real legacy files. Only tests use this.
use crate::llm::Svc;
use rusqlite::{params, Connection};
use std::path::Path;

/// The legacy schema (`tests/fixtures/fact/legacy_schema.sql`).
pub const SCHEMA: &str = include_str!("../../tests/fixtures/fact/legacy_schema.sql");

/// One legacy `runs` row.
pub struct RunRec {
    pub target_id: i64,
    pub port: u16,
    pub proto: String,
    pub rule_id: String,
    pub fingerprint: String,
    pub risk: String,
    pub cmd: String,
    pub why: String,
    pub status: String,
    pub evidence: String,
    pub exit_code: Option<i32>,
    pub secs: f64,
    pub output_path: String,
    pub started: i64,
}

/// Where a legacy credential/access/finding row came from (the old `FactOrigin`).
#[derive(Default, Clone, Copy)]
pub struct FactOrigin<'a> {
    pub run_id: Option<i64>,
    pub port: Option<u16>,
    pub proto: Option<&'a str>,
    pub service: Option<&'a str>,
}

/// A legacy `beskar.db`, written the way the old engine wrote it.
pub struct LegacyDb {
    pub conn: Connection,
}

fn now() -> i64 {
    crate::ui::now()
}

impl LegacyDb {
    pub fn open_at(path: &Path) -> Result<LegacyDb, String> {
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        Ok(LegacyDb { conn })
    }

    pub fn create_engagement(&self, label: Option<&str>) -> Result<i64, String> {
        self.conn.execute("INSERT INTO engagements(label,created,last_touched) VALUES(?1,?2,?2)", params![label, now()]).map_err(|e| e.to_string())?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn touch_engagement(&self, id: i64) {
        self.conn.execute("UPDATE engagements SET last_touched=?2 WHERE id=?1", params![id, now()]).unwrap();
    }

    /// Upserts the (engagement, host) row and returns its id.
    pub fn target_id(&self, engagement_id: i64, host: &str) -> Result<i64, String> {
        self.conn
            .execute(
                "INSERT INTO targets(engagement_id,host,first_seen,last_seen) VALUES(?1,?2,?3,?3) ON CONFLICT(engagement_id,host) DO UPDATE SET last_seen=?3",
                params![engagement_id, host, now()],
            )
            .map_err(|e| e.to_string())?;
        self.conn.query_row("SELECT id FROM targets WHERE engagement_id=?1 AND host=?2", params![engagement_id, host], |r| r.get(0)).map_err(|e| e.to_string())
    }

    pub fn authorize(&self, tid: i64) {
        self.conn.execute("UPDATE targets SET authorized_at=?2 WHERE id=?1", params![tid, now()]).unwrap();
    }

    /// A rescan marks every service `gone` before re-upserting what it saw.
    pub fn reset_services(&self, tid: i64) {
        self.conn.execute("UPDATE services SET state='gone' WHERE target_id=?1", params![tid]).unwrap();
    }

    pub fn upsert_service(&self, tid: i64, s: &Svc, canon: &str, fp: &str) {
        let scripts: String = s.scripts.iter().map(|(i, o)| format!("[{}]\n{}", i, o)).collect::<Vec<_>>().join("\n");
        self.conn
            .execute(
                "INSERT INTO services(target_id,port,proto,state,name,canon,product,version,extra,tunnel,fingerprint,scripts,last_seen)
                 VALUES(?1,?2,?3,'open',?4,?5,?6,?7,?8,?9,?10,?11,?12)
                 ON CONFLICT(target_id,port,proto) DO UPDATE SET state='open',name=?4,canon=?5,product=?6,version=?7,extra=?8,tunnel=?9,fingerprint=?10,scripts=?11,last_seen=?12",
                params![tid, s.port, s.proto, s.name, canon, s.product, s.version, s.extra, s.tunnel, fp, scripts, now()],
            )
            .unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_credential(&self, tid: i64, principal: &str, secret: &str, kind: &str, source_rule: &str, origin: FactOrigin, evidence: &str) {
        self.conn
            .execute(
                "INSERT INTO credentials(target_id,principal,secret,kind,source_rule,run_id,port,proto,service,evidence,last_seen) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
                 ON CONFLICT(target_id,principal,secret) DO UPDATE SET kind=?4,source_rule=?5,run_id=?6,port=?7,proto=?8,service=?9,evidence=?10,last_seen=?11",
                params![tid, principal, secret, kind, source_rule, origin.run_id, origin.port, origin.proto, origin.service, evidence, now()],
            )
            .unwrap();
    }

    pub fn upsert_access_level(&self, tid: i64, principal: &str, level: &str, source_rule: &str, origin: FactOrigin, evidence: &str) {
        self.conn
            .execute(
                "INSERT INTO access_levels(target_id,principal,level,source_rule,run_id,port,proto,service,evidence,last_seen) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
                 ON CONFLICT(target_id,principal,level) DO UPDATE SET source_rule=?4,run_id=?5,port=?6,proto=?7,service=?8,evidence=?9,last_seen=?10",
                params![tid, principal, level, source_rule, origin.run_id, origin.port, origin.proto, origin.service, evidence, now()],
            )
            .unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_finding(&self, tid: i64, source: &str, r#ref: &str, name: &str, cve: Option<&str>, severity: &str, source_rule: &str, origin: FactOrigin, evidence: &str) {
        self.conn
            .execute(
                "INSERT INTO findings(target_id,source,ref,name,cve,severity,port,proto,service,source_rule,evidence,last_seen) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
                 ON CONFLICT(target_id,source,ref) DO UPDATE SET name=?4,cve=?5,severity=?6,port=?7,proto=?8,service=?9,source_rule=?10,evidence=?11,last_seen=?12",
                params![tid, source, r#ref, name, cve, severity, origin.port, origin.proto, origin.service, source_rule, evidence, now()],
            )
            .unwrap();
    }

    pub fn insert_run(&self, r: &RunRec) -> i64 {
        self.conn
            .execute(
                "INSERT INTO runs(target_id,port,proto,rule_id,fingerprint,risk,cmd,why,status,evidence,exit_code,secs,output_path,started) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                params![r.target_id, r.port, r.proto, r.rule_id, r.fingerprint, r.risk, r.cmd, r.why, r.status, r.evidence, r.exit_code, r.secs, r.output_path, r.started],
            )
            .unwrap();
        self.conn.last_insert_rowid()
    }

    pub fn bump_lesson(&self, canon: &str, product_lc: &str, rule_id: &str, status: &str, target: &str, evidence: &str) {
        let mut keys = vec![format!("{}|", canon)];
        if !product_lc.is_empty() {
            keys.push(format!("{}|{}", canon, product_lc));
        }
        let (h, i, n) = match status {
            "finding" => (1, 0, 0),
            "info" => (0, 1, 0),
            "negative" => (0, 0, 1),
            _ => return,
        };
        for key in keys {
            self.conn
                .execute(
                    "INSERT INTO lessons(key,rule_id,runs,hits,infos,negs) VALUES(?1,?2,1,?3,?4,?5)
                     ON CONFLICT(key,rule_id) DO UPDATE SET runs=runs+1,hits=hits+?3,infos=infos+?4,negs=negs+?5",
                    params![key, rule_id, h, i, n],
                )
                .unwrap();
            if h == 1 {
                self.conn
                    .execute("UPDATE lessons SET last_hit_target=?3,last_hit_evidence=?4,last_hit_ts=?5 WHERE key=?1 AND rule_id=?2", params![key, rule_id, target, evidence, now()])
                    .unwrap();
            }
        }
    }

    pub fn add_note(&self, key: &str, note: &str) -> Result<(), String> {
        self.conn.execute("INSERT INTO notes(key,note,created) VALUES(?1,?2,?3)", params![key.to_lowercase(), note, now()]).map(|_| ()).map_err(|e| e.to_string())
    }

    /// The old engine's `record_discovered_hosts`: a target row per discovered name (never
    /// authorized, never scanned), except the literal target itself.
    pub fn record_discovered_hosts(&self, eng: i64, literal_target: &str, found: &[String]) -> Result<Vec<i64>, String> {
        let mut ids = vec![];
        for h in found.iter().filter(|h| !h.eq_ignore_ascii_case(literal_target)) {
            ids.push(self.target_id(eng, h)?);
        }
        Ok(ids)
    }

    /// `SELECT COUNT(*) …` on the legacy file.
    pub fn count(&self, sql: &str) -> i64 {
        self.conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }
}
