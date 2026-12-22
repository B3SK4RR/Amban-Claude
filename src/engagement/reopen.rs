//! Reopening a known engagement: its data comes back, its permissions do not. [`reopen`] runs once,
//! in one transaction, before the supervisor starts. Facts are marked left over ([`store::RECALLED`]);
//! addresses, ports and host names are leads that come into scope only through this run's seed,
//! `--scope` or a new approval. Authorizations and approvals are taken back. `--resume` never comes here.
use super::display_name;
use super::recall::{ago, assets_key, meta_json, Assets, SeedKey};
use crate::event::ApprovalKind;
use crate::fact::merge;
use crate::fact::model::{Confidence, Domain, Fact, FactKind, FactRecord, Host, Hostname, HostnameSource, Provenance, ScopeStatus};
use crate::fact::store::{self, approved_before_note, recall_gen_key, upsert_one, Result as StoreResult, StoreError, UpsertOpts};
use crate::scope::{generic, org, ScopeConfig, ScopeFile, ScopeSources};
use crate::ui;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// The parser id of the stand-in facts [`reopen`] writes for a re-asked approval whose subject has
/// no host, name or domain fact of its own.
const PARSER: &str = "recall";

/// The last time an engagement was reopened (`meta` key `recall:<id>`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recall {
    pub at: i64,
    /// `engagements.force_gen` of the reopened run
    pub gen: i64,
    /// when the engagement was last seen before
    pub before: i64,
    /// why the seed belongs to it, in words
    pub why: String,
}

pub fn recall_key(eng: i64) -> String {
    format!("recall:{}", eng)
}

/// The last reopening of `eng`, if it ever was.
pub fn last(c: &Connection, eng: i64) -> StoreResult<Option<Recall>> {
    meta_json(c, &recall_key(eng))
}

/// Lane runs from before the last reopening. The supervisor counts every stored row against
/// `max_lane_runs`, so the hunt raises that budget by this many.
pub fn old_lane_runs(c: &Connection, eng: i64) -> StoreResult<u32> {
    let Some(r) = last(c, eng)? else { return Ok(0) };
    Ok(c.query_row("SELECT COUNT(*) FROM lane_runs WHERE engagement_id=?1 AND gen<?2", params![eng, r.gen], |r| r.get(0))?)
}

/// What the reopening is based on.
#[derive(Clone, Debug)]
pub struct Reopen {
    pub now: i64,
    pub seed: SeedKey,
    /// this run's effective scope: what an old approval need not be asked about again
    pub scope: ScopeConfig,
    /// what the engagement holds (`recall::load_one`), kept so it stays known
    pub assets: Assets,
    pub why: String,
}

/// What the operator sees about a reopened engagement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Overview {
    pub id: i64,
    pub label: Option<String>,
    pub why: String,
    pub now: i64,
    pub last_seen: i64,
    pub hosts: usize,
    pub names: usize,
    pub services: usize,
    pub vulns: usize,
    pub secrets: usize,
    /// approvals that are pending again
    pub asked_again: usize,
    /// earlier explicit scope that does not count in this run
    pub old_scope: Vec<String>,
}

fn n(count: usize, one: &str, many: &str) -> String {
    format!("{} {}", count, if count == 1 { one } else { many })
}

impl Overview {
    pub fn name(&self) -> String {
        display_name(self.id, self.label.as_deref())
    }

    pub fn known(&self) -> String {
        let mut v = vec![n(self.hosts, "host", "hosts"), n(self.names, "name", "names"), n(self.services, "service", "services"), n(self.vulns, "finding", "findings")];
        if self.secrets > 0 {
            v.push(n(self.secrets, "secret", "secrets"));
        }
        v.join(", ")
    }

    /// `(what, value)` lines, the same in plain output and in the TUI's log.
    pub fn lines(&self) -> Vec<(&'static str, String)> {
        let mut v = vec![
            ("why", self.why.clone()),
            ("last seen", ago(self.last_seen, self.now)),
            ("known", self.known()),
            ("this run", "everything is checked again; only this run's seed, scope and approvals allow a test".to_string()),
        ];
        if self.asked_again > 0 {
            v.push(("approvals", format!("{} from before, pending again", n(self.asked_again, "approval", "approvals"))));
        }
        if !self.old_scope.is_empty() {
            v.push(("old scope", format!("{} no longer counts; add it with --scope if you may still test it", self.old_scope.join(", "))));
        }
        v
    }

    /// The TUI toast: title and body.
    pub fn toast(&self) -> (String, String) {
        (format!("REOPENED {}", self.name()), format!("{} · last seen {}", self.known(), ago(self.last_seen, self.now)))
    }
}

/// Reopen `eng`. Everything here happens or nothing does (one store request).
pub fn reopen(c: &Connection, eng: i64, r: &Reopen) -> StoreResult<Overview> {
    let count = |sql: &str| -> StoreResult<usize> { Ok(c.query_row(sql, [eng], |r| r.get::<_, i64>(0))?.max(0) as usize) };
    let (label, touched): (Option<String>, i64) = c.query_row("SELECT label, last_touched FROM engagements WHERE id=?1", [eng], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let seen: i64 = c.query_row("SELECT COALESCE(MAX(last_seen),0) FROM facts WHERE engagement_id=?1", [eng], |r| r.get(0))?;
    let mut over = Overview {
        id: eng,
        label,
        why: r.why.clone(),
        now: r.now,
        last_seen: touched.max(seen),
        hosts: r.assets.ips.len(),
        names: r.assets.names.len(),
        services: count("SELECT COUNT(*) FROM v_services s WHERE s.engagement_id=?1 AND COALESCE(s.state,'open') IN ('open','open_filtered')")?,
        vulns: count("SELECT COUNT(*) FROM v_findings WHERE engagement_id=?1")?,
        secrets: count("SELECT COUNT(*) FROM v_credentials WHERE engagement_id=?1")?,
        ..Overview::default()
    };
    put_meta(c, &assets_key(eng), &serde_json::to_string(&r.assets)?)?;

    let ask = approvals(c, eng, r)?;
    over.asked_again = ask.len();
    facts(c, eng, &ask.iter().copied().collect())?;
    targets(c, eng)?;
    // whatever an earlier run left open is over: its approval is closed, and the lane may run anew.
    // `skipped`, since the report reads `cancelled` as work a resume still has to do
    c.execute(
        "UPDATE lane_runs SET state='skipped', reason='the engagement was reopened', finished=COALESCE(finished,?2) WHERE engagement_id=?1 AND state IN ('pending','running','waiting_approval','cancelled','failed_transient')",
        params![eng, r.now],
    )?;

    c.execute("UPDATE engagements SET force_gen=force_gen+1 WHERE id=?1", [eng])?;
    let gen: i64 = c.query_row("SELECT force_gen FROM engagements WHERE id=?1", [eng], |r| r.get(0))?;
    put_meta(c, &recall_gen_key(eng), &gen.to_string())?;
    put_meta(c, &recall_key(eng), &serde_json::to_string(&Recall { at: r.now, gen, before: over.last_seen, why: r.why.clone() })?)?;
    Ok(over)
}

fn put_meta(c: &Connection, key: &str, value: &str) -> StoreResult<()> {
    c.execute("INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key, value])?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Facts and targets
// ---------------------------------------------------------------------------------------------

/// Mark every fact as left over. `asked`: the facts the re-asked approvals are about.
fn facts(c: &Connection, eng: i64, asked: &BTreeSet<i64>) -> StoreResult<()> {
    // a name keeps its place in the report, but how it was once found is no evidence now: an
    // operator-typed or redirected-to name would pull its whole domain into scope
    let vias: Vec<(i64, String, i64)> = {
        let mut st = c.prepare("SELECT id, attrs, last_seen FROM facts WHERE engagement_id=?1 AND kind='hostname'")?;
        let rows = st.query_map([eng], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for (id, attrs, seen) in vias {
        let old: serde_json::Value = serde_json::from_str(&attrs)?;
        let Ok(Fact::Hostname(h)) = Fact::from_row(FactKind::Hostname, &old) else { continue };
        let passive = BTreeSet::from([HostnameSource::Passive]);
        if h.via == passive {
            continue;
        }
        let mut new = Fact::Hostname(Hostname { fqdn: h.fqdn, via: passive }).to_attrs();
        merge::stamp(&mut new, Confidence::Reported, 0);
        let new = merge::seen_again(FactKind::Hostname, &old, &new, seen);
        c.execute("UPDATE facts SET attrs=?2, attrs_hash=?3 WHERE id=?1", params![id, merge::canonical_json(&new), merge::attrs_hash(&new)])?;
    }

    let pending: &'static str = ScopeStatus::PendingApproval.into();
    let lead = "(kind IN ('host','hostname') OR (kind='port' AND COALESCE(json_extract(attrs,'$.state'),'open') IN ('open','open_filtered'))) AND scope='in_scope'";
    c.execute(
        &format!(
            "UPDATE facts SET scope_reason=CASE WHEN {lead} THEN ?2 ELSE ?3 END || scope || ':' || scope_reason, scope=CASE scope WHEN 'in_scope' THEN ?4 ELSE scope END
             WHERE engagement_id=?1 AND substr(scope_reason,1,length(?2))<>?2 AND substr(scope_reason,1,length(?3))<>?3"
        ),
        params![eng, store::RECALLED_LEAD, store::RECALLED, pending],
    )?;
    for id in asked {
        c.execute(
            "UPDATE facts SET scope_reason=?2 || substr(scope_reason, length(?3)+1) WHERE id=?1 AND substr(scope_reason,1,length(?3))=?3",
            params![id, store::RECALLED_LEAD, store::RECALLED],
        )?;
    }
    Ok(())
}

/// An authorization was given for one run. Its date stays readable in `scope_evidence`; the column
/// that says "may be tested" (the hunt, the report and wbird read it) is empty again.
fn targets(c: &Connection, eng: i64) -> StoreResult<()> {
    let rows: Vec<(i64, i64)> = {
        let mut st = c.prepare("SELECT id, authorized_at FROM targets WHERE engagement_id=?1 AND authorized_at IS NOT NULL")?;
        let rows = st.query_map([eng], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for (id, at) in rows {
        c.execute("UPDATE targets SET authorized_at=NULL, scope_evidence=?2 WHERE id=?1", params![id, format!("authorized before, on {}", ui::fmt_ts(at))])?;
    }
    c.execute("UPDATE targets SET scope='pending_approval' WHERE engagement_id=?1 AND scope='in_scope'", [eng])?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------------------------

struct Row {
    id: i64,
    kind: String,
    fact_id: Option<i64>,
    lane_run_id: Option<i64>,
    batch_key: Option<String>,
    summary: String,
    state: String,
    decided: Option<i64>,
}

impl Row {
    /// In scope after an answer or new evidence in some earlier run, also when a reopening superseded
    /// it since.
    fn was_approved(&self) -> bool {
        matches!(self.state.as_str(), "approved" | "resolved") || (self.state == "superseded" && self.decided.is_some())
    }
}

/// Take the approvals back. Per scope subject the latest answer counts: an approval is pending again
/// (unless this run's scope covers it), a decline stays. Lane, cap and hosts questions are superseded
/// and asked again. Returns the facts of the scope approvals now pending.
fn approvals(c: &Connection, eng: i64, r: &Reopen) -> StoreResult<Vec<i64>> {
    let rows: Vec<Row> = {
        let mut st = c.prepare("SELECT id, kind, fact_id, lane_run_id, batch_key, summary, state, decided FROM approvals WHERE engagement_id=?1 ORDER BY id")?;
        let rows = st.query_map([eng], |r| {
            Ok(Row { id: r.get(0)?, kind: r.get(1)?, fact_id: r.get(2)?, lane_run_id: r.get(3)?, batch_key: r.get(4)?, summary: r.get(5)?, state: r.get(6)?, decided: r.get(7)? })
        })?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let supersede = |id: i64| c.execute("UPDATE approvals SET state='superseded' WHERE id=?1", [id]);
    let mut subjects: BTreeMap<String, Vec<Row>> = BTreeMap::new();
    for row in rows {
        match row.batch_key.as_deref().filter(|_| row.lane_run_id.is_none() && row.kind.starts_with("scope_")).and_then(|k| k.strip_prefix("scope:")) {
            Some(s) => subjects.entry(s.to_string()).or_default().push(row),
            None if matches!(row.state.as_str(), "pending" | "approved") => {
                supersede(row.id)?;
            }
            None => {}
        }
    }
    let mut asked = Vec::new();
    for (subject, rows) in subjects {
        let covered = covered(&subject, r);
        let last = rows.iter().rfind(|x| x.was_approved() || x.state == "declined");
        let (approved_last, last) = (last.is_some_and(Row::was_approved), last.map(|x| x.id));
        let open = rows.iter().any(|x| x.state == "pending");
        for x in &rows {
            let ask = match x.state.as_str() {
                "pending" => !covered,
                _ if x.was_approved() => Some(x.id) == last && !covered && !open,
                // overruled by a later approval, which is asked about again; it was never an approval
                "declined" if approved_last => {
                    c.execute("UPDATE approvals SET decided=NULL WHERE id=?1", [x.id])?;
                    false
                }
                _ => continue,
            };
            if !ask {
                supersede(x.id)?;
                continue;
            }
            let fact = rep_fact(c, eng, x, &subject, r.now)?;
            let mut summary = x.summary.clone();
            // a question that was pending again and not answered keeps the note it has
            if let Some(at) = rows.iter().filter(|x| x.was_approved()).filter_map(|x| x.decided).max() {
                summary.truncate(summary.find(NOTE_MARK).unwrap_or(summary.len()));
                summary.push_str(&if approved_by_hand(c, fact)? { approved_before_note(at) } else { format!("{}in scope before, on {}", NOTE_MARK, ui::fmt_ts(at)) });
            }
            c.execute("UPDATE approvals SET state='pending', decided=NULL, fact_id=?2, summary=?3 WHERE id=?1", params![x.id, fact, summary])?;
            asked.extend(fact);
        }
    }
    Ok(asked)
}

/// What starts the note on a re-asked approval ([`approved_before_note`]).
const NOTE_MARK: &str = " · ";

/// Was the subject in scope because the operator said so? The supervisor also closes a question as
/// approved when evidence answered it, and that was nobody's approval. A domain approval joins the
/// org identity, so its reason reads `org_domain`.
fn approved_by_hand(c: &Connection, fact: Option<i64>) -> StoreResult<bool> {
    let Some(id) = fact else { return Ok(true) };
    let (scope, reason): (String, String) = c.query_row("SELECT scope, scope_reason FROM facts WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let (scope, reason) = match store::recalled_from(&reason) {
        Some((s, r)) => (<&'static str>::from(s).to_string(), r.to_string()),
        None => (scope, reason),
    };
    Ok(scope != "in_scope" || reason.starts_with("approved") || reason == "org_domain")
}

/// Does this run's own seed or scope already decide the subject (`ip:…`, `name:…`, `domain:…`)?
fn covered(subject: &str, r: &Reopen) -> bool {
    let (kind, v) = subject.split_once(':').unwrap_or(("", subject));
    if kind == "ip" {
        let Ok(ip) = v.parse::<IpAddr>().map(|a| a.to_canonical()) else { return false };
        return ip == r.seed.ip.to_canonical() || r.scope.entries.iter().chain(&r.scope.exclude).any(|e| e.contains_ip(ip));
    }
    let own = || r.scope.entries.is_empty() && r.seed.name.as_deref().and_then(org::registrable_domain).is_some_and(|d| generic::under(v, &d));
    r.seed.name.as_deref() == Some(v) || r.scope.entries.iter().chain(&r.scope.exclude).any(|e| e.covers_name(v)) || own()
}

/// The fact a re-asked approval points at: the host, name or domain itself (never a binding or a
/// certificate, which would be evidence), written as a stand-in when there is none.
fn rep_fact(c: &Connection, eng: i64, x: &Row, subject: &str, now: i64) -> StoreResult<Option<i64>> {
    if x.kind == <&'static str>::from(ApprovalKind::ScopeNetwork) {
        return Ok(x.fact_id);
    }
    let fact = match subject.split_once(':') {
        Some(("ip", v)) => match v.parse() {
            Ok(ip) => Fact::Host(Host { ip, provider: None, cdn: false }),
            Err(_) => return Ok(x.fact_id),
        },
        Some(("name", v)) => Fact::Hostname(Hostname { fqdn: v.into(), via: BTreeSet::from([HostnameSource::Passive]) }),
        Some(("domain", v)) => Fact::Domain(Domain { name: v.into(), kind: crate::lane::derive::domain_kind(v) }),
        _ => return Ok(x.fact_id),
    };
    let found: Option<i64> = c
        .query_row("SELECT id FROM facts WHERE engagement_id=?1 AND kind=?2 AND identity=?3", params![eng, <&'static str>::from(fact.kind()), fact.identity()], |r| r.get(0))
        .optional()?;
    if found.is_some() {
        return Ok(found);
    }
    let rec = FactRecord {
        fact,
        prov: Provenance { lane_id: String::new(), parser: PARSER.into(), tool: String::new(), run_id: None, evidence: format!("approval #{}", x.id), ts: x.decided.unwrap_or(now) },
        confidence: Confidence::Reported,
        depth: 1,
        scope: ScopeStatus::PendingApproval,
    };
    Ok(Some(upsert_one(c, eng, &rec, &UpsertOpts::default())?.fact_id))
}

// ---------------------------------------------------------------------------------------------
// Scope
// ---------------------------------------------------------------------------------------------

/// What of the engagement's stored scope still holds: everything that limits (exclusions, operator
/// networks, the stricter settings), nothing that allows.
pub fn limits_of(old: Option<&ScopeConfig>) -> ScopeConfig {
    ScopeConfig { entries: Vec::new(), ..old.cloned().unwrap_or_default() }
}

/// The engagement's scope file (`scope.d/<id>.toml`) without its allow entries, so a `beskar scope
/// add` during this run still works and an entry from before does not. The old file is kept next to
/// it; returns where, or `None` when there was nothing to set aside.
pub fn set_aside_scope_file(config_dir: &Path, eng: i64, now: i64) -> Result<Option<PathBuf>, String> {
    let path = ScopeSources::engagement_file(config_dir, eng);
    let Some(mut f) = ScopeFile::load(&path)?.filter(|f| !f.scope.is_empty()) else { return Ok(None) };
    let kept = kept_file(&path, now);
    let err = |p: &Path, e: std::io::Error| format!("{}: {}", p.display(), e);
    std::fs::copy(&path, &kept).map_err(|e| err(&kept, e))?;
    f.scope.clear();
    f.save(&path).map_err(|e| err(&path, e))?;
    Ok(Some(kept))
}

fn kept_file(path: &Path, now: i64) -> PathBuf {
    path.with_extension(format!("before-{}.bak", now))
}

/// The store error of a reopening as the hunt reports it.
pub fn failed(eng: i64, e: &StoreError) -> String {
    format!("engagement #{} could not be reopened, nothing was changed: {}", eng, e)
}

#[cfg(test)]
mod tests {
    use super::super::recall::load_one;
    use super::super::tests::fixtures::{rec, service, v2_session};
    use super::super::Session;
    use super::*;
    use crate::fact::model::{Port, PortState, Proto, Resolution, ResolveVia};
    use crate::fact::store::{is_recalled, recalled_from, FactQuery, LaneClaim, NewApproval, Novelty, StoredFact};
    use crate::lane::model::Mode;
    use crate::scope::ScopeEntry;

    const THEN: i64 = 1_780_000_000;
    const NOW: i64 = 1_800_000_000;
    const SEED: &str = "203.0.113.7";
    const OTHER: &str = "203.0.113.50";
    const THIRD: &str = "203.0.113.60";

    fn host(i: &str) -> Fact {
        Fact::Host(Host { ip: i.parse().unwrap(), provider: None, cdn: false })
    }

    fn port(i: &str, p: u16) -> Fact {
        Fact::Port(Port { ip: i.parse().unwrap(), port: p, proto: Proto::Tcp, state: PortState::Open })
    }

    fn name(n: &str, via: HostnameSource) -> Fact {
        Fact::Hostname(Hostname { fqdn: n.into(), via: BTreeSet::from([via]) })
    }

    fn fact(s: &Session, eng: i64, f: &Fact) -> StoredFact {
        let (kind, id) = (f.kind(), f.identity());
        s.read(move |c| store::query_facts_on(c, &FactQuery { eng, kinds: vec![kind], recalled: true, ..FactQuery::default() })).unwrap().into_iter().find(|x| x.rec.fact.identity() == id).unwrap()
    }

    /// Record a scope decision the way the hunt does: the row, and the fact's scope.
    fn decide(s: &Session, eng: i64, subject: &str, f: &Fact, approve: bool, at: i64) -> i64 {
        let id = fact(s, eng, f).id;
        let key = format!("scope:{}", subject);
        let st = s.store().clone();
        let subject = subject.to_string();
        s.block_on(async move {
            let a = NewApproval { eng, kind: ApprovalKind::ScopeUnlinked, fact_id: Some(id), lane_run_id: None, batch_key: Some(key), summary: format!("bring into scope: {} (no_link)", subject), evidence: String::new(), argv: None };
            let row = st.approval_open(a).await.unwrap().unwrap();
            st.set_scope(id, if approve { ScopeStatus::InScope } else { ScopeStatus::OutOfScope }, if approve { "approved" } else { "declined" }).await.unwrap();
            let state = if approve { "approved" } else { "declined" };
            st.write(move |c| Ok(c.execute("UPDATE approvals SET state=?2, decided=?3 WHERE id=?1", params![row, state, at])?)).await.unwrap();
            row
        })
    }

    /// An engagement from long ago: a seed, an approved and a declined host, a name, a service.
    fn old_hunt() -> (tempfile::TempDir, Session, i64) {
        let (d, s) = v2_session();
        let st = s.store().clone();
        let eng = s.block_on(async {
            let e = st.create_engagement(Some("acme".into())).await.unwrap();
            let facts = [
                host(SEED),
                host(OTHER),
                host(THIRD),
                port(SEED, 22),
                port(OTHER, 443),
                service(SEED, 22, "ssh", "OpenSSH", "7.2"),
                name("www.example.com", HostnameSource::Operator),
                Fact::Resolution(Resolution { name: "www.example.com".into(), ip: SEED.parse().unwrap(), via: ResolveVia::Operator }),
            ];
            let recs = facts.into_iter().map(|f| {
                let mut r = rec(f);
                r.prov.ts = THEN;
                r
            });
            st.upsert_facts(e, recs.collect()).await.unwrap();
            st.write(move |c| {
                c.execute("UPDATE engagements SET last_touched=?2 WHERE id=?1", [e, THEN])?;
                c.execute("UPDATE targets SET authorized_at=?2 WHERE engagement_id=?1 AND host=?3", params![e, THEN, SEED])?;
                Ok(())
            })
            .await
            .unwrap();
            e
        });
        (d, s, eng)
    }

    fn request(s: &Session, eng: i64, seed: SeedKey, scope: &[&str]) -> Reopen {
        let known = s.read(move |c| load_one(c, eng, None)).unwrap();
        let scope = ScopeConfig::from_cli(&scope.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &[]).unwrap();
        Reopen { now: NOW, seed, scope, assets: known.assets, why: "it is one of its hosts".into() }
    }

    fn seed() -> SeedKey {
        SeedKey { ip: SEED.parse().unwrap(), name: None }
    }

    fn run(s: &Session, eng: i64, scope: &[&str]) -> Overview {
        let r = request(s, eng, seed(), scope);
        let st = s.store().clone();
        s.block_on(st.write(move |c| reopen(c, eng, &r))).unwrap()
    }

    type ApprovalLine = (String, String, Option<i64>, String);

    fn rows(s: &Session, eng: i64) -> Vec<ApprovalLine> {
        s.read(move |c| {
            let mut st = c.prepare("SELECT COALESCE(batch_key,''), state, decided, summary FROM approvals WHERE engagement_id=?1 ORDER BY id")?;
            let r = st.query_map([eng], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            Ok(r.collect::<rusqlite::Result<_>>()?)
        })
        .unwrap()
    }

    #[test]
    fn everything_stays_readable_and_nothing_is_in_scope_any_more() {
        let (_d, s, e) = old_hunt();
        let o = run(&s, e, &[]);
        assert_eq!((o.hosts, o.names, o.services, o.last_seen), (3, 1, 1, THEN));
        assert_eq!(o.name(), format!("#{} acme", e));
        let all = s.read(move |c| store::query_facts_on(c, &FactQuery { eng: e, recalled: true, ..FactQuery::default() })).unwrap();
        assert_eq!(all.len(), 8, "no fact is lost");
        assert!(all.iter().all(|f| f.recalled() && f.rec.scope != ScopeStatus::InScope && f.in_scope_or_was()));
        // the engine loads only the leads
        let leads = s.read(move |c| store::query_facts_on(c, &FactQuery { eng: e, ..FactQuery::default() })).unwrap();
        assert_eq!(leads.iter().map(|f| f.rec.fact.kind()).collect::<Vec<_>>(), vec![FactKind::Host, FactKind::Host, FactKind::Host, FactKind::Port, FactKind::Port, FactKind::Hostname]);
        // an operator-typed name of an earlier run is no operator evidence in this one
        let Fact::Hostname(h) = &leads[5].rec.fact else { panic!() };
        assert_eq!(h.via, BTreeSet::from([HostnameSource::Passive]));
        // the authorization is gone, its date is not
        let t: (Option<i64>, String, String) = s.read(move |c| Ok(c.query_row("SELECT authorized_at, scope, scope_evidence FROM targets WHERE engagement_id=?1 AND host=?2", params![e, SEED], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?)).unwrap();
        assert_eq!((t.0, t.1.as_str()), (None, "pending_approval"));
        assert_eq!(t.2, format!("authorized before, on {}", ui::fmt_ts(THEN)));
        let gen: i64 = s.read(move |c| Ok(c.query_row("SELECT force_gen FROM engagements WHERE id=?1", [e], |r| r.get(0))?)).unwrap();
        assert_eq!(s.read(move |c| last(c, e)).unwrap(), Some(Recall { at: NOW, gen, before: THEN, why: "it is one of its hosts".into() }));
        assert_eq!(gen, 1);
    }

    #[test]
    fn an_old_approval_is_pending_again_with_its_date_and_a_decline_stays() {
        let (_d, s, e) = old_hunt();
        let (yes, no) = (format!("ip:{}", OTHER), format!("ip:{}", THIRD));
        decide(&s, e, &yes, &host(OTHER), true, THEN + 60);
        decide(&s, e, &no, &host(THIRD), false, THEN + 60);
        let o = run(&s, e, &[]);
        assert_eq!(o.asked_again, 1);
        let r = rows(&s, e);
        assert_eq!((r[0].1.as_str(), r[0].2), ("pending", None));
        assert_eq!(r[0].3, format!("bring into scope: {} (no_link){}", yes, approved_before_note(THEN + 60)));
        assert_eq!((r[1].1.as_str(), r[1].2), ("declined", Some(THEN + 60)));
        assert_eq!(recalled_from(&fact(&s, e, &host(THIRD)).scope_reason), Some((ScopeStatus::OutOfScope, "declined")));
        // reopened again without an answer: still one question, with the same date
        assert_eq!(run(&s, e, &[]).asked_again, 1);
        assert_eq!(rows(&s, e), r);
    }

    #[test]
    fn what_this_runs_scope_covers_is_not_asked_about_again() {
        let (_d, s, e) = old_hunt();
        decide(&s, e, &format!("ip:{}", OTHER), &host(OTHER), true, THEN);
        let o = run(&s, e, &["203.0.113.0/26"]);
        assert_eq!(o.asked_again, 0);
        assert_eq!(rows(&s, e)[0].1, "superseded");
        // a later run without that scope asks again
        assert_eq!(run(&s, e, &[]).asked_again, 1);
        assert_eq!((rows(&s, e)[0].1.as_str(), rows(&s, e)[0].3.ends_with(&approved_before_note(THEN))), ("pending", true));
    }

    #[test]
    fn the_latest_answer_counts_and_evidence_is_no_approval() {
        let (_d, s, e) = old_hunt();
        let k = format!("ip:{}", OTHER);
        decide(&s, e, &k, &host(OTHER), false, THEN);
        decide(&s, e, &k, &host(OTHER), true, THEN + 60);
        run(&s, e, &[]);
        assert_eq!(rows(&s, e).iter().map(|r| r.1.as_str()).collect::<Vec<_>>(), vec!["superseded", "pending"]);
        let (_d, s, e) = old_hunt();
        decide(&s, e, &k, &host(OTHER), true, THEN);
        decide(&s, e, &k, &host(OTHER), false, THEN + 60);
        for _ in 0..2 {
            assert_eq!(run(&s, e, &[]).asked_again, 0);
            assert_eq!(rows(&s, e).iter().map(|r| r.1.as_str()).collect::<Vec<_>>(), vec!["superseded", "declined"]);
        }
        // the supervisor closes a question as approved when evidence answered it
        let (_d, s, e) = old_hunt();
        decide(&s, e, &k, &host(OTHER), true, THEN);
        let id = fact(&s, e, &host(OTHER)).id;
        s.block_on(s.store().set_scope(id, ScopeStatus::InScope, "seed_chain:ptr")).unwrap();
        run(&s, e, &[]);
        assert!(rows(&s, e)[0].3.ends_with(&format!("in scope before, on {}", ui::fmt_ts(THEN))), "{:?}", rows(&s, e));
    }

    #[test]
    fn a_fact_seen_again_is_new_and_keeps_its_first_sighting() {
        let (_d, s, e) = old_hunt();
        run(&s, e, &[]);
        let old = fact(&s, e, &service(SEED, 22, "ssh", "OpenSSH", "7.2"));
        assert!(is_recalled(&old.scope_reason));
        let mut r = rec(service(SEED, 22, "ssh", "OpenSSH", "9.6"));
        r.prov.ts = NOW;
        let up = s.block_on(s.store().upsert_facts(e, vec![r])).unwrap();
        assert_eq!((up[0].fact_id, up[0].novelty.clone()), (old.id, Novelty::New));
        let new = fact(&s, e, &service(SEED, 22, "ssh", "OpenSSH", "9.6"));
        assert_eq!((new.first_seen, new.last_seen, new.recalled(), new.rec.scope), (THEN, NOW, false, ScopeStatus::InScope));
        let prev: String = s.read(move |c| Ok(c.query_row("SELECT json_extract(attrs,'$._prev.attrs.version') FROM facts WHERE id=?1", [old.id], |r| r.get(0))?)).unwrap();
        assert_eq!(prev, "7.2", "what changed since then stays readable");
    }

    #[test]
    fn lanes_may_run_again_but_a_declined_one_may_not() {
        let (_d, s, e) = old_hunt();
        let id = fact(&s, e, &host(SEED)).id;
        let claim = |lane: &str| LaneClaim { eng: e, lane_id: lane.into(), instance_key: "k".into(), primary: SEED.into(), trigger_fact_id: id, bound_fact_ids: vec![id], mode: Mode::Loud, max_refires: 3 };
        let st = s.store().clone();
        let (done, declined, open) = s.block_on(async {
            (st.claim_lane_run(claim("ports")).await.unwrap().unwrap(), st.claim_lane_run(claim("noisy")).await.unwrap().unwrap(), st.claim_lane_run(claim("open")).await.unwrap().unwrap())
        });
        s.block_on(st.write(move |c| {
            c.execute("UPDATE lane_runs SET state='done' WHERE id=?1", [done])?;
            c.execute("UPDATE lane_runs SET state='declined' WHERE id=?1", [declined])?;
            Ok(())
        }))
        .unwrap();
        assert_eq!(s.block_on(st.claim_lane_run(claim("ports"))).unwrap(), None, "the same run never does it twice");
        run(&s, e, &[]);
        let left: (String, String) = s.read(move |c| Ok(c.query_row("SELECT state, reason FROM lane_runs WHERE id=?1", [open], |r| Ok((r.get(0)?, r.get(1)?)))?)).unwrap();
        assert_eq!((left.0.as_str(), left.1.as_str()), ("skipped", "the engagement was reopened"), "nothing from before is still open");
        assert!(s.block_on(st.claim_lane_run(claim("ports"))).unwrap().is_some(), "after the reopening it runs again");
        assert_eq!(s.block_on(st.claim_lane_run(claim("noisy"))).unwrap(), None);
        assert_eq!(s.read(move |c| old_lane_runs(c, e)).unwrap(), 3);
        let state: String = s.read(move |c| Ok(c.query_row("SELECT state || ': ' || reason FROM lane_runs WHERE lane_id='noisy' ORDER BY id DESC LIMIT 1", [], |r| r.get(0))?)).unwrap();
        assert_eq!(state, "declined: declined in an earlier run");
    }

    #[test]
    fn a_lane_approved_before_is_asked_about_again_with_the_date() {
        let (_d, s, e) = old_hunt();
        let id = fact(&s, e, &host(SEED)).id;
        let st = s.store().clone();
        let ask = |lane: &str| {
            let (st, lane) = (st.clone(), lane.to_string());
            s.block_on(async move {
                let lr = st.claim_lane_run(LaneClaim { eng: e, lane_id: lane, instance_key: "k".into(), primary: SEED.into(), trigger_fact_id: id, bound_fact_ids: vec![id], mode: Mode::Loud, max_refires: 3 }).await.unwrap().unwrap();
                let a = NewApproval { eng: e, kind: ApprovalKind::RiskNoisy, fact_id: Some(id), lane_run_id: Some(lr), batch_key: None, summary: "run it".into(), evidence: String::new(), argv: None };
                st.approval_open(a).await.unwrap().unwrap()
            })
        };
        let row = ask("noisy");
        s.block_on(st.write(move |c| Ok(c.execute("UPDATE approvals SET state='approved', decided=?2 WHERE id=?1", [row, THEN])?))).unwrap();
        run(&s, e, &[]);
        assert_eq!(rows(&s, e)[0].1, "superseded", "the old answer opens no gate");
        ask("noisy");
        ask("other");
        let r = rows(&s, e);
        assert_eq!((r[1].1.as_str(), r[1].3.as_str()), ("pending", format!("run it{}", approved_before_note(THEN)).as_str()));
        assert_eq!(r[2].3, "run it", "another lane was never approved");
    }

    #[test]
    fn assets_survive_a_narrower_run() {
        let (_d, s, e) = old_hunt();
        run(&s, e, &[]);
        let k = s.read(move |c| load_one(c, e, None)).unwrap();
        assert!(k.assets.ips.contains(&OTHER.parse().unwrap()) && k.assets.names.contains("www.example.com"));
        // also when only `meta` remembers it
        s.block_on(s.store().write(move |c| Ok(c.execute("DELETE FROM facts WHERE engagement_id=?1", [e])?))).unwrap();
        assert!(s.read(move |c| load_one(c, e, None)).unwrap().assets.ips.contains(&OTHER.parse().unwrap()));
    }

    #[test]
    fn only_the_limits_of_an_old_scope_still_hold() {
        let old = ScopeConfig::from_cli(&["203.0.113.0/24".to_string()], &["203.0.113.9".to_string()]).unwrap();
        let l = limits_of(Some(&old));
        assert!(l.entries.is_empty());
        assert_eq!(l.exclude, old.exclude);
        assert_eq!(limits_of(None), ScopeConfig::default());

        let d = tempfile::tempdir().unwrap();
        assert_eq!(set_aside_scope_file(d.path(), 4, NOW), Ok(None), "no file, nothing to do");
        let p = ScopeSources::engagement_file(d.path(), 4);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "scope = [\"203.0.113.0/24\"]\nexclude = [\"203.0.113.9\"]\n").unwrap();
        assert_eq!(set_aside_scope_file(d.path(), 4, NOW), Ok(Some(kept_file(&p, NOW))));
        let f = ScopeFile::load(&p).unwrap().unwrap();
        assert!(f.scope.is_empty());
        assert_eq!(f.exclude, vec!["203.0.113.9".to_string()], "an exclusion stays");
        assert!(std::fs::read_to_string(kept_file(&p, NOW)).unwrap().contains("203.0.113.0/24"), "the old file is kept");
        assert!(matches!(ScopeConfig::from_cli(&["203.0.113.0/24".to_string()], &[]).unwrap().entries[0], ScopeEntry::Cidr(_)));
    }

    #[test]
    fn the_overview_says_what_is_known_and_when() {
        let o = Overview { id: 7, label: Some("acme".into()), why: "it is one of its hosts".into(), now: NOW, last_seen: NOW - 240 * 86_400, hosts: 1, names: 2, services: 3, vulns: 0, secrets: 1, asked_again: 1, old_scope: vec!["203.0.113.0/24".into()] };
        assert_eq!(o.known(), "1 host, 2 names, 3 services, 0 findings, 1 secret");
        let l = o.lines();
        assert!(l.iter().any(|(k, v)| *k == "last seen" && v.contains("8 months ago")), "{:?}", l);
        assert!(l.iter().any(|(k, v)| *k == "approvals" && v.starts_with("1 approval from before")));
        assert!(l.iter().any(|(k, v)| *k == "old scope" && v.starts_with("203.0.113.0/24 no longer counts")));
        assert_eq!(o.toast().0, "REOPENED #7 acme");
    }
}
