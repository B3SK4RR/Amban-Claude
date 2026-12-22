//! Engagement-level helpers: what `beskar diff` compares ([`Facts`], [`diff`]), the store-quota math,
//! the read model behind `beskar engagements`, `history` and `diff` (the `v_*` views of `beskar-v2.db`),
//! and engagement recall ([`recall`], [`probe`], [`reopen`]). [`Session`] is a blocking bridge onto the
//! async [`StoreHandle`].

pub mod probe;
pub mod recall;
pub mod reopen;

use crate::fact::store::{Result as StoreResult, StoreHandle};
use rusqlite::{Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Default soft quota for `beskar.db`, in GiB. Override with `--quota-gb`.
pub const DEFAULT_QUOTA_GB: f64 = 10.0;
/// The prompt fires once the store reaches this fraction of the quota.
pub const WARN_FRACTION: f64 = 0.75;
/// "Older than 3 months", counted as 90 days.
pub const STALE_AFTER_SECS: i64 = 90 * 86_400;

/// Everything one engagement holds, keyed by host string so two engagements can be compared. Only ever
/// built from a single engagement's rows; nothing here pairs engagements on its own.
#[derive(Default, Debug, Clone, PartialEq)]
pub struct Facts {
    /// host -> authorized?
    pub targets: BTreeMap<String, bool>,
    /// (host, port, proto) -> "name product version"
    pub services: BTreeMap<(String, i64, String), String>,
    /// (host, principal, kind). The secret is deliberately not part of the key or the output.
    pub credentials: BTreeSet<(String, String, String)>,
    /// (host, principal, level)
    pub access_levels: BTreeSet<(String, String, String)>,
}

#[derive(Default, Debug, Clone, PartialEq)]
pub struct Change {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

#[derive(Default, Debug, Clone, PartialEq)]
pub struct Diff {
    pub targets: Change,
    pub services: Change,
    pub credentials: Change,
    pub access_levels: Change,
}

/// What changed going from engagement `a` to engagement `b`.
pub fn diff(a: &Facts, b: &Facts) -> Diff {
    let mut d = Diff::default();

    for host in b.targets.keys().filter(|h| !a.targets.contains_key(*h)) {
        d.targets.added.push(host.clone());
    }
    for host in a.targets.keys().filter(|h| !b.targets.contains_key(*h)) {
        d.targets.removed.push(host.clone());
    }

    for (k, v) in &b.services {
        match a.services.get(k) {
            None => d.services.added.push(format!("{} {}/{} {}", k.0, k.1, k.2, v)),
            Some(old) if old != v => d.services.changed.push(format!("{} {}/{}: `{}` -> `{}`", k.0, k.1, k.2, old, v)),
            _ => {}
        }
    }
    for (k, v) in &a.services {
        if !b.services.contains_key(k) {
            d.services.removed.push(format!("{} {}/{} {}", k.0, k.1, k.2, v));
        }
    }

    for c in b.credentials.difference(&a.credentials) {
        d.credentials.added.push(format!("{} {} ({})", c.0, c.1, c.2));
    }
    for c in a.credentials.difference(&b.credentials) {
        d.credentials.removed.push(format!("{} {} ({})", c.0, c.1, c.2));
    }

    for l in b.access_levels.difference(&a.access_levels) {
        d.access_levels.added.push(format!("{} {} {}", l.0, l.1, l.2));
    }
    for l in a.access_levels.difference(&b.access_levels) {
        d.access_levels.removed.push(format!("{} {} {}", l.0, l.1, l.2));
    }

    d
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        [&self.targets, &self.services, &self.credentials, &self.access_levels].iter().all(|c| c.added.is_empty() && c.removed.is_empty() && c.changed.is_empty())
    }

    /// Plain-text rendering used by `beskar diff`. `a_label` and `b_label` name the two sides.
    pub fn render(&self, a_label: &str, b_label: &str) -> String {
        let mut out = format!("  diff: {} -> {}\n", a_label, b_label);
        if self.is_empty() {
            out.push_str("  no differences in targets, services, credentials or access levels.\n");
            return out;
        }
        let sections: [(&str, &Change); 4] = [("targets", &self.targets), ("services", &self.services), ("credentials", &self.credentials), ("access_levels", &self.access_levels)];
        for (name, c) in sections {
            if c.added.is_empty() && c.removed.is_empty() && c.changed.is_empty() {
                continue;
            }
            out.push_str(&format!("\n  {}\n", name));
            for x in &c.added {
                out.push_str(&format!("    + {}\n", x));
            }
            for x in &c.removed {
                out.push_str(&format!("    - {}\n", x));
            }
            for x in &c.changed {
                out.push_str(&format!("    ~ {}\n", x));
            }
        }
        out
    }
}

/// Quota in bytes for a GiB figure.
pub fn quota_bytes(gb: f64) -> u64 {
    (gb * 1024.0 * 1024.0 * 1024.0) as u64
}

/// True once the store has reached 75% of its quota.
pub fn over_threshold(used: u64, quota: u64) -> bool {
    used as f64 >= quota as f64 * WARN_FRACTION
}

/// True if an engagement hasn't been touched within the stale window as of `now`.
pub fn is_stale(last_touched: i64, now: i64) -> bool {
    last_touched < now - STALE_AFTER_SECS
}

/// Bytes a SQLite file occupies on disk, including its WAL and shared-memory side files.
pub fn file_bytes(db: &Path) -> u64 {
    ["", "-wal", "-shm"].iter().map(|suffix| std::fs::metadata(format!("{}{}", db.display(), suffix)).map(|m| m.len()).unwrap_or(0)).sum()
}

// The read model

/// A service counts as open unless its `port` fact says otherwise. The old store counted `state='open'`;
/// now nmap's `open|filtered` (UDP) counts too, and a service with no port fact is open.
const OPEN_SERVICE: &str = "COALESCE(s.state,'open') IN ('open','open_filtered')";

/// One row of `beskar engagements`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngagementSummary {
    pub id: i64,
    pub label: Option<String>,
    pub created: i64,
    pub last_touched: i64,
    /// `targets` rows: hosts (mirrored from `host` facts) and the old hostname targets
    pub targets: i64,
    /// open services (`v_services`)
    pub services: i64,
    /// vulnerability findings (`v_findings`)
    pub vulns: i64,
    /// approvals still waiting (`v_approvals_pending`)
    pub pending: i64,
}

/// One row of `beskar history`: a target of one engagement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRow {
    pub eng: i64,
    pub host: String,
    /// in_scope | third_party | out_of_scope | pending_approval
    pub scope: String,
    pub last_seen: i64,
    /// open services on this host (`v_services`)
    pub services: i64,
    pub runs: i64,
    /// runs classified `finding`
    pub bounties: i64,
    /// vulnerability findings on this host (`v_findings`)
    pub vulns: i64,
}

/// Every engagement, most recently touched first.
pub fn engagements(c: &Connection) -> StoreResult<Vec<EngagementSummary>> {
    let sql = format!(
        "SELECT e.id, e.label, e.created, e.last_touched,
                (SELECT COUNT(*) FROM targets t WHERE t.engagement_id=e.id),
                (SELECT COUNT(*) FROM v_services s WHERE s.engagement_id=e.id AND {OPEN_SERVICE}),
                (SELECT COUNT(*) FROM v_findings f WHERE f.engagement_id=e.id),
                (SELECT COUNT(*) FROM v_approvals_pending a WHERE a.engagement_id=e.id)
         FROM engagements e ORDER BY e.last_touched DESC, e.id DESC"
    );
    let mut st = c.prepare(&sql)?;
    let rows = st.query_map([], |r| {
        Ok(EngagementSummary {
            id: r.get(0)?,
            label: r.get(1)?,
            created: r.get(2)?,
            last_touched: r.get(3)?,
            targets: r.get(4)?,
            services: r.get(5)?,
            vulns: r.get(6)?,
            pending: r.get(7)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Every target of every engagement, most recently seen first (what `beskar history` lists).
pub fn history(c: &Connection) -> StoreResult<Vec<HostRow>> {
    let sql = format!(
        "SELECT t.engagement_id, t.host, t.scope, COALESCE(t.last_seen, t.first_seen, 0),
                (SELECT COUNT(*) FROM v_services s WHERE s.engagement_id=t.engagement_id AND s.host=t.host AND {OPEN_SERVICE}),
                (SELECT COUNT(*) FROM runs r WHERE r.target_id=t.id),
                (SELECT COUNT(*) FROM runs r WHERE r.target_id=t.id AND r.status='finding'),
                (SELECT COUNT(*) FROM v_findings f WHERE f.engagement_id=t.engagement_id AND f.host=t.host)
         FROM targets t ORDER BY COALESCE(t.last_seen, t.first_seen, 0) DESC, t.id DESC"
    );
    let mut st = c.prepare(&sql)?;
    let rows = st.query_map([], |r| {
        Ok(HostRow {
            eng: r.get(0)?,
            host: r.get(1)?,
            scope: r.get(2)?,
            last_seen: r.get(3)?,
            services: r.get(4)?,
            runs: r.get(5)?,
            bounties: r.get(6)?,
            vulns: r.get(7)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Everything one engagement holds, keyed by host, for [`diff`]: hosts from `v_hosts`, open services from
/// `v_services`, credentials from `v_credentials`, access levels from `v_access`. A host counts as
/// authorized when the old engine authorized it or its fact is in scope.
pub fn facts_of(c: &Connection, eng: i64) -> StoreResult<Facts> {
    let mut f = Facts::default();
    let text = |v: Option<String>| v.unwrap_or_default();
    {
        let mut st = c.prepare("SELECT host, authorized_at IS NOT NULL OR scope='in_scope' FROM v_hosts WHERE engagement_id=?1")?;
        for row in st.query_map([eng], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, bool>(1)?)))? {
            let (host, authorized) = row?;
            f.targets.insert(text(host), authorized);
        }
    }
    {
        let sql = format!("SELECT s.host, s.port, s.proto, s.name, s.product, s.version FROM v_services s WHERE s.engagement_id=?1 AND {OPEN_SERVICE}");
        let mut st = c.prepare(&sql)?;
        let rows = st.query_map([eng], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<String>>(2)?,
                [r.get::<_, Option<String>>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, Option<String>>(5)?],
            ))
        })?;
        for row in rows {
            let (host, port, proto, desc) = row?;
            let desc = desc.into_iter().flatten().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
            f.services.insert((text(host), port.unwrap_or(0), text(proto)), desc);
        }
    }
    for (view, col, set) in [("v_credentials", "kind", &mut f.credentials), ("v_access", "level", &mut f.access_levels)] {
        let mut st = c.prepare(&format!("SELECT host, principal, {col} FROM {view} WHERE engagement_id=?1"))?;
        for row in st.query_map([eng], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<String>>(2)?)))? {
            let (host, principal, what) = row?;
            set.insert((text(host), text(principal), text(what)));
        }
    }
    Ok(f)
}

/// Resolve an engagement by id or by label; a label must match exactly one engagement (the same
/// rule as `--resume`).
pub fn resolve(c: &Connection, sel: &str) -> Result<i64, String> {
    let db = |e: rusqlite::Error| format!("store: {}", e);
    if let Ok(id) = sel.parse::<i64>() {
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM engagements WHERE id=?1", [id], |r| r.get(0)).map_err(db)?;
        return if exists > 0 { Ok(id) } else { Err(format!("no engagement #{}", id)) };
    }
    let mut st = c.prepare("SELECT id FROM engagements WHERE label=?1 ORDER BY last_touched DESC, id DESC").map_err(db)?;
    let ids: Vec<i64> = st.query_map([sel], |r| r.get(0)).map_err(db)?.collect::<rusqlite::Result<_>>().map_err(db)?;
    match ids.as_slice() {
        [] => Err(format!("no engagement labelled `{}`", sel)),
        [one] => Ok(*one),
        many => Err(format!("label `{}` is on {} engagements ({}); use the id", sel, many.len(), many.iter().map(|i| format!("#{}", i)).collect::<Vec<_>>().join(", "))),
    }
}

/// `#3 acme-q3`, or `#3` when the engagement has no label.
pub fn display_name(id: i64, label: Option<&str>) -> String {
    match label.map(str::trim).filter(|l| !l.is_empty()) {
        Some(l) => format!("#{} {}", id, l),
        None => format!("#{}", id),
    }
}

/// [`display_name`] of a stored engagement.
pub fn name_of(c: &Connection, id: i64) -> StoreResult<String> {
    let label: Option<String> = c.query_row("SELECT label FROM engagements WHERE id=?1", [id], |r| r.get(0)).optional()?.flatten();
    Ok(display_name(id, label.as_deref()))
}

/// Why the store cutover is deferred, or why the copy from the old `beskar.db` failed
/// (`meta.legacy_copy_error`). `None` once the cutover is done.
pub fn legacy_copy_error(c: &Connection) -> StoreResult<Option<String>> {
    Ok(c.query_row("SELECT value FROM meta WHERE key='legacy_copy_error'", [], |r| r.get(0)).optional()?)
}

/// A blocking handle on the store for one-shot commands. Opening it runs the migrations and, once, the
/// cutover from the old store. Reads use the read pool and writes the writer thread. Not for use inside an
/// async runtime: it drives its own single-threaded one.
pub struct Session {
    rt: tokio::runtime::Runtime,
    store: StoreHandle,
}

impl Session {
    /// The default v2 store, `StoreHandle::default_path()`.
    pub fn open() -> Result<Session, String> {
        Session::open_at(&StoreHandle::default_path())
    }

    pub fn open_at(path: &Path) -> Result<Session, String> {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| format!("cannot start the async runtime: {}", e))?;
        let store = StoreHandle::open(path).map_err(|e| format!("cannot open {}: {}", path.display(), e))?;
        Ok(Session { rt, store })
    }

    /// [`Session::open`] for a command: failures and a deferred cutover are reported on the
    /// terminal. `None` means the command should exit 1.
    pub fn open_or_report() -> Option<Session> {
        match Session::open() {
            Ok(s) => {
                if let Ok(Some(e)) = s.read(legacy_copy_error) {
                    crate::ui::warn(&format!("{}; showing what {} has", e, s.store().path().display()));
                }
                Some(s)
            }
            Err(e) => {
                crate::ui::fail(&e);
                None
            }
        }
    }

    pub fn store(&self) -> &StoreHandle {
        &self.store
    }

    /// Run `f` on a read-only pooled connection.
    pub fn read<T, F>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    {
        self.rt.block_on(self.store.read(f)).map_err(|e| e.to_string())
    }

    /// Run `f` on the writer thread, in its own savepoint.
    pub fn write<T, F>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    {
        self.rt.block_on(self.store.write(f)).map_err(|e| e.to_string())
    }

    /// Drive any store future (e.g. `teach::notes_for_subject`) to completion.
    pub fn block_on<F: std::future::Future>(&self, fut: F) -> F::Output {
        self.rt.block_on(fut)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn facts(host: &str) -> Facts {
        let mut f = Facts::default();
        f.targets.insert(host.into(), true);
        f
    }

    #[test]
    fn diff_reports_added_removed_and_changed() {
        let mut a = facts("10.0.0.5");
        a.targets.insert("gone.example".into(), true);
        a.services.insert(("10.0.0.5".into(), 22, "tcp".into()), "ssh OpenSSH 7.2".into());
        a.services.insert(("10.0.0.5".into(), 80, "tcp".into()), "http nginx 1.18".into());
        a.credentials.insert(("10.0.0.5".into(), "admin".into(), "password".into()));

        let mut b = facts("10.0.0.5");
        b.targets.insert("new.example".into(), false);
        b.services.insert(("10.0.0.5".into(), 22, "tcp".into()), "ssh OpenSSH 8.9".into()); // version bump
        b.services.insert(("10.0.0.5".into(), 443, "tcp".into()), "https Apache 2.4".into());
        b.credentials.insert(("10.0.0.5".into(), "admin".into(), "password".into())); // unchanged
        b.credentials.insert(("10.0.0.5".into(), "root".into(), "ntlm_hash".into()));
        b.access_levels.insert(("10.0.0.5".into(), "root".into(), "root".into()));

        let d = diff(&a, &b);
        assert_eq!(d.targets.added, vec!["new.example"]);
        assert_eq!(d.targets.removed, vec!["gone.example"]);
        assert_eq!(d.services.added, vec!["10.0.0.5 443/tcp https Apache 2.4"]);
        assert_eq!(d.services.removed, vec!["10.0.0.5 80/tcp http nginx 1.18"]);
        assert_eq!(d.services.changed, vec!["10.0.0.5 22/tcp: `ssh OpenSSH 7.2` -> `ssh OpenSSH 8.9`"]);
        assert_eq!(d.credentials.added, vec!["10.0.0.5 root (ntlm_hash)"]);
        assert!(d.credentials.removed.is_empty());
        assert_eq!(d.access_levels.added, vec!["10.0.0.5 root root"]);
        assert!(!d.is_empty());
    }

    #[test]
    fn diff_of_identical_engagements_is_empty() {
        let a = facts("10.0.0.5");
        let d = diff(&a, &a.clone());
        assert!(d.is_empty());
        assert!(d.render("#1", "#2").contains("no differences"));
    }

    #[test]
    fn same_host_in_two_engagements_is_compared_not_merged() {
        // 127.0.0.1 in two unrelated engagements: each side keeps its own services, and the diff reports what
        // differs rather than treating them as one row.
        let mut a = facts("127.0.0.1");
        a.services.insert(("127.0.0.1".into(), 8080, "tcp".into()), "http Jetty 9".into());
        let mut b = facts("127.0.0.1");
        b.services.insert(("127.0.0.1".into(), 3306, "tcp".into()), "mysql MySQL 8".into());
        let d = diff(&a, &b);
        assert_eq!(d.services.added, vec!["127.0.0.1 3306/tcp mysql MySQL 8"]);
        assert_eq!(d.services.removed, vec!["127.0.0.1 8080/tcp http Jetty 9"]);
        assert!(d.targets.added.is_empty() && d.targets.removed.is_empty());
    }

    #[test]
    fn quota_threshold_fires_at_75_percent_and_not_below() {
        let quota = quota_bytes(DEFAULT_QUOTA_GB);
        assert_eq!(quota, 10 * 1024 * 1024 * 1024);
        let seventy_five = quota / 4 * 3; // exact: quota is a whole number of GiB
        assert!(over_threshold(seventy_five, quota));
        assert!(over_threshold(quota, quota));
        assert!(!over_threshold(seventy_five - 1, quota));
        assert!(!over_threshold(0, quota));
        // a smaller configured quota moves the threshold with it
        let two_gb = quota_bytes(2.0);
        assert!(over_threshold(quota_bytes(1.5), two_gb));
        assert!(!over_threshold(quota_bytes(1.4), two_gb));
    }

    #[test]
    fn stale_means_older_than_ninety_days() {
        let now = 1_800_000_000;
        assert!(is_stale(now - STALE_AFTER_SECS - 1, now));
        assert!(!is_stale(now - STALE_AFTER_SECS, now));
        assert!(!is_stale(now, now));
    }

    use crate::fact::model::{Access, Cred, CredKind, Fact, Host, Port, PortState, Proto, Severity, Vuln};
    use fixtures::*;

    #[test]
    fn v2_engagements_history_and_diff_read_the_views() {
        let (_d, s) = v2_session();
        let st = s.store().clone();
        let (a, b) = s.block_on(async { (st.create_engagement(Some("first".into())).await.unwrap(), st.create_engagement(Some("second".into())).await.unwrap()) });
        let ip = BOX;
        let host = Fact::Host(Host { ip: ip.parse().unwrap(), provider: None, cdn: false });
        let cred = Fact::Cred(Cred { ip: ip.parse().unwrap(), service: Some("smb".into()), principal: "guest".into(), secret: "".into(), kind: CredKind::Password });
        let access = Fact::Access(Access { ip: ip.parse().unwrap(), port: Some(445), principal: "anonymous".into(), level: "anonymous".into() });
        let vuln = Fact::Vuln(Vuln {
            ip: ip.parse().unwrap(),
            port: Some(22),
            web_root: None,
            source: "searchsploit".into(),
            reference: "45233".into(),
            title: "OpenSSH user enum".into(),
            cves: Default::default(),
            severity: Severity::Medium,
            kev: false,
            poc: true,
            template: None,
            epss: None,
        });
        upsert(&s, a, vec![host.clone(), service(ip, 22, "ssh", "OpenSSH", "9.6p1"), service(ip, 445, "microsoft-ds", "Samba smbd", "4"), cred, access, vuln]);
        // the second hunt: ssh moved on, smb is closed now, http is new
        let closed = Fact::Port(Port { ip: ip.parse().unwrap(), port: 445, proto: Proto::Tcp, state: PortState::Closed });
        upsert(&s, b, vec![host, service(ip, 22, "ssh", "OpenSSH", "9.7p1"), service(ip, 445, "microsoft-ds", "Samba smbd", "4"), closed, service(ip, 80, "http", "nginx", "1.24")]);

        let list = s.read(engagements).unwrap();
        assert_eq!(list.iter().map(|e| (e.id, e.label.clone(), e.targets, e.services, e.vulns, e.pending)).collect::<Vec<_>>(), vec![
            (b, Some("second".into()), 1, 2, 0, 0),
            (a, Some("first".into()), 1, 2, 1, 0),
        ]);
        let hist = s.read(history).unwrap();
        let row = |eng: i64| hist.iter().find(|h| h.eng == eng).cloned().unwrap();
        assert_eq!((row(a).host.as_str(), row(a).scope.as_str(), row(a).services, row(a).vulns), (BOX, "in_scope", 2, 1));
        assert_eq!((row(b).services, row(b).runs, row(b).bounties), (2, 0, 0), "the closed smb port is not an open service");

        let (fa, fb) = s.read(move |c| Ok((facts_of(c, a)?, facts_of(c, b)?))).unwrap();
        assert_eq!(fa.targets.get(BOX), Some(&true), "an in-scope host fact is authorized");
        let d = diff(&fa, &fb);
        assert_eq!(d.services.changed, vec![format!("{} 22/tcp: `ssh OpenSSH 9.6p1` -> `ssh OpenSSH 9.7p1`", BOX)]);
        assert_eq!(d.services.added, vec![format!("{} 80/tcp http nginx 1.24", BOX)]);
        assert_eq!(d.services.removed, vec![format!("{} 445/tcp microsoft-ds Samba smbd 4", BOX)]);
        assert_eq!(d.credentials.removed, vec![format!("{} guest (password)", BOX)]);
        assert_eq!(d.access_levels.removed, vec![format!("{} anonymous anonymous", BOX)]);
        assert!(d.targets.added.is_empty() && d.targets.removed.is_empty());

        assert_eq!(s.read(|c| Ok(resolve(c, "second"))).unwrap(), Ok(b));
        assert_eq!(s.read(move |c| Ok(resolve(c, &a.to_string()))).unwrap(), Ok(a));
        assert_eq!(s.read(|c| Ok(resolve(c, "nope"))).unwrap(), Err("no engagement labelled `nope`".to_string()));
        assert_eq!(s.read(|c| Ok(resolve(c, "999"))).unwrap(), Err("no engagement #999".to_string()));
        assert_eq!(s.read(move |c| name_of(c, a)).unwrap(), format!("#{} first", a));
    }

    #[test]
    fn an_ambiguous_label_resolves_to_nothing() {
        let (_d, s) = v2_session();
        let st = s.store().clone();
        let (x, y) = s.block_on(async { (st.create_engagement(Some("htb".into())).await.unwrap(), st.create_engagement(Some("htb".into())).await.unwrap()) });
        let err = s.read(|c| Ok(resolve(c, "htb"))).unwrap().unwrap_err();
        assert!(err.contains("is on 2 engagements") && err.contains(&format!("#{}", x)) && err.contains(&format!("#{}", y)), "{}", err);
        assert_eq!(display_name(7, None), "#7");
        assert_eq!(display_name(7, Some("  ")), "#7");
    }

    /// An old `beskar.db` cut over to the new store shows up in `engagements`, `history` and `diff`.
    #[test]
    fn a_migrated_legacy_store_shows_up_in_engagements_history_and_diff() {
        let (dir, legacy) = legacy_store();
        let s = Session::open_at(&dir.path().join("beskar.db")).unwrap();
        assert_eq!(s.read(legacy_copy_error).unwrap(), None);
        assert!(dir.path().join("beskar-legacy.db").is_file() && !dir.path().join("beskar-v2.db").exists());

        let list = s.read(engagements).unwrap();
        let summary = |id: i64| list.iter().find(|e| e.id == id).cloned().unwrap();
        assert_eq!(summary(legacy.e1).label.as_deref(), Some("htb-box"));
        assert_eq!(summary(legacy.e2).label.as_deref(), Some("rerun"));
        assert_eq!((summary(legacy.e1).targets, summary(legacy.e1).services), (2, 2), "the box and the discovered hostname; ssh and smb");
        assert_eq!(summary(legacy.e2).services, 2);

        let hist = s.read(history).unwrap();
        let box1 = hist.iter().find(|h| h.eng == legacy.e1 && h.host == BOX).unwrap();
        assert_eq!((box1.services, box1.runs, box1.bounties, box1.scope.as_str()), (2, 2, 1, "in_scope"));
        let name = hist.iter().find(|h| h.eng == legacy.e1 && h.host == "api.lab.example").unwrap();
        assert_eq!((name.scope.as_str(), name.services, name.runs), ("pending_approval", 0, 0), "a discovered hostname stays pending");

        let (e1, e2) = (legacy.e1, legacy.e2);
        let (f1, f2) = s.read(move |c| Ok((facts_of(c, e1)?, facts_of(c, e2)?))).unwrap();
        let d = diff(&f1, &f2);
        assert_eq!(d.services.changed, vec![format!("{} 22/tcp: `ssh OpenSSH 9.6p1` -> `ssh OpenSSH 9.7p1`", BOX)]);
        assert_eq!(d.services.added, vec![format!("{} 80/tcp http nginx 1.24", BOX)]);
        assert_eq!(d.services.removed, vec![format!("{} 445/tcp microsoft-ds Samba smbd 4", BOX)]);
        assert_eq!(d.credentials.removed, vec![format!("{} guest (password)", BOX)]);
        assert_eq!(d.access_levels.removed, vec![format!("{} anonymous anonymous", BOX)]);
        assert!(d.render("#1 htb-box", "#2 rerun").contains("~ 10.129.100.177 22/tcp"));
        assert_eq!(s.read(|c| Ok(resolve(c, "rerun"))).unwrap(), Ok(e2));
    }

    /// Fixtures shared by the kept commands' tests (lessons, teach, doctor).
    pub(crate) mod fixtures {
        use super::super::Session;
        use crate::fact::model::{Confidence, Fact, FactRecord, Provenance, Proto, ScopeStatus, Service};
        use crate::fact::migrate::legacy_fixture::{FactOrigin, LegacyDb, RunRec};
        use std::path::Path;

        pub const BOX: &str = "10.129.100.177";

        /// An empty v2 store in a temp dir (no legacy file next to it).
        pub fn v2_session() -> (tempfile::TempDir, Session) {
            let d = tempfile::tempdir().unwrap();
            let s = Session::open_at(&d.path().join("beskar-v2.db")).unwrap();
            (d, s)
        }

        pub fn service(ip: &str, port: u16, name: &str, product: &str, version: &str) -> Fact {
            let canon = match name {
                "microsoft-ds" => "smb",
                other => other,
            };
            Fact::Service(Service {
                ip: ip.parse().unwrap(),
                port,
                proto: Proto::Tcp,
                canon: canon.into(),
                name: name.into(),
                product: product.into(),
                version: version.into(),
                extra: String::new(),
                tunnel: String::new(),
                cpe: Default::default(),
                scripts: Default::default(),
                fingerprint: String::new(),
            })
        }

        pub fn rec(fact: Fact) -> FactRecord {
            FactRecord {
                fact,
                prov: Provenance { lane_id: "svc-version".into(), parser: "nmap_xml".into(), tool: "nmap".into(), run_id: None, evidence: "fixture".into(), ts: 1_700_000_000 },
                confidence: Confidence::Observed,
                depth: 0,
                scope: ScopeStatus::InScope,
            }
        }

        /// Upsert facts into engagement `eng` through the store's writer (FKs are enforced).
        pub fn upsert(s: &Session, eng: i64, facts: Vec<Fact>) {
            let st = s.store().clone();
            s.block_on(st.upsert_facts(eng, facts.into_iter().map(rec).collect())).unwrap();
        }

        pub struct Legacy {
            pub e1: i64,
            pub e2: i64,
        }

        fn svc(port: u16, name: &str, product: &str, version: &str) -> crate::llm::Svc {
            crate::llm::Svc {
                port,
                proto: "tcp".into(),
                name: name.into(),
                product: product.into(),
                version: version.into(),
                extra: String::new(),
                tunnel: String::new(),
                scripts: Vec::new(),
            }
        }

        fn run(st: &LegacyDb, tid: i64, port: u16, rule: &str, status: &str) -> i64 {
            st.insert_run(&RunRec {
                target_id: tid,
                port,
                proto: "tcp".into(),
                rule_id: rule.into(),
                fingerprint: format!("{}|fp", rule),
                risk: "safe".into(),
                cmd: format!("{} {}", rule, BOX),
                why: "fixture".into(),
                status: status.into(),
                evidence: format!("{} evidence", rule),
                exit_code: Some(0),
                secs: 1.0,
                output_path: String::new(),
                started: 1_700_000_000,
            })
        }

        /// An old `beskar.db` built through the old schema in a temp dir; opening it cuts it over. `htb-box`: ssh
        /// OpenSSH 9.6p1 + smb Samba smbd 4, a finding run and a negative one, a guest credential, anonymous
        /// access, a hostname, three empty `smb-netexec` runs and a `samba` note. `rerun`: ssh 9.7p1 + nginx 1.24.
        pub fn legacy_store() -> (tempfile::TempDir, Legacy) {
            let dir = tempfile::tempdir().unwrap();
            let legacy = build(&dir.path().join("beskar.db"));
            (dir, legacy)
        }

        fn build(path: &Path) -> Legacy {
            let st = LegacyDb::open_at(path).unwrap();
            let e1 = st.create_engagement(Some("htb-box")).unwrap();
            let t1 = st.target_id(e1, BOX).unwrap();
            st.authorize(t1);
            st.upsert_service(t1, &svc(22, "ssh", "OpenSSH", "9.6p1"), "ssh", "ssh|openssh|9.6p1|");
            st.upsert_service(t1, &svc(445, "microsoft-ds", "Samba smbd", "4"), "smb", "smb|samba smbd|4|");
            run(&st, t1, 445, "smb-netexec", "finding");
            run(&st, t1, 22, "ssh-audit", "negative");
            st.upsert_credential(t1, "guest", "", "password", "smb-netexec", FactOrigin::default(), "guest session");
            st.upsert_access_level(t1, "anonymous", "anonymous", "smb-netexec", FactOrigin::default(), "null session");
            st.record_discovered_hosts(e1, BOX, &["api.lab.example".to_string()]).unwrap();
            for _ in 0..3 {
                st.bump_lesson("smb", "samba smbd", "smb-netexec", "negative", BOX, "");
            }
            st.bump_lesson("ssh", "openssh", "ssh-audit", "finding", BOX, "weak kex");
            st.add_note("Samba", "try the null session").unwrap();

            let e2 = st.create_engagement(Some("rerun")).unwrap();
            let t2 = st.target_id(e2, BOX).unwrap();
            st.authorize(t2);
            st.upsert_service(t2, &svc(22, "ssh", "OpenSSH", "9.7p1"), "ssh", "ssh|openssh|9.7p1|");
            st.upsert_service(t2, &svc(80, "http", "nginx", "1.24"), "http", "http|nginx|1.24|");
            Legacy { e1, e2 }
        }
    }
}
