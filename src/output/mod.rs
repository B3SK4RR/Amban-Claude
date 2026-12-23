//! Outputs from the views: the Markdown report, the versioned wbird bundle and the naming-convention
//! rule, behind the `Finisher`. One read transaction loads an [`EngagementData`] snapshot; `report::render`
//! and `wbird::bundle` are pure functions of it, so the two always agree. Fact kinds with a `v_*` view are
//! read through it; the rest come from `query_facts`, notes from `commands::teach`, runs from their tables.
pub mod naming;
pub mod report;
pub mod wbird;

use crate::event::DoneStatus;
use crate::fact::model::{Fact, FactKind, ScopeStatus, User};
use crate::fact::store::{self, query_facts_on, FactQuery, StoreError, StoredFact};
use crate::fact::StoreHandle;
use crate::sched::finisher::{FinishError, FinishedOutputs, Finisher};
use rusqlite::{Connection, OptionalExtension, Row};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// The `Finisher` the supervisor calls: writes `report.md` and `wbird.json` into the
/// engagement's loot dir.
#[derive(Clone)]
pub struct ReportFinisher {
    store: StoreHandle,
    /// where the engagement's `/etc/hosts` block is read from; `None` skips it
    hosts_file: Option<PathBuf>,
}

impl ReportFinisher {
    pub fn new(store: StoreHandle) -> ReportFinisher {
        ReportFinisher { store, hosts_file: default_hosts_file() }
    }

    /// Read the engagement's hosts block from another file (tests), or from none.
    pub fn with_hosts_file(mut self, path: Option<PathBuf>) -> ReportFinisher {
        self.hosts_file = path;
        self
    }

    /// `<data>/loot/<engagement>/`, next to the lane dirs. The data dir is the store's.
    pub fn engagement_dir(&self, eng: i64) -> PathBuf {
        engagement_dir(self.store.path(), eng)
    }
}

#[async_trait::async_trait]
impl Finisher for ReportFinisher {
    async fn finish(&self, eng: i64, status: &DoneStatus) -> Result<FinishedOutputs, FinishError> {
        let mut data = load(&self.store, eng).await.map_err(|e| FinishError::Store(e.to_string()))?;
        if let Some(path) = &self.hosts_file {
            data.set_hosts_block(path);
        }
        let status = HuntStatus::Done(*status);
        let now = crate::ui::now();
        let md = report::render(&data, status, now);
        let json = wbird::to_json(&wbird::bundle(&data, status, now));
        let dir = self.engagement_dir(eng);
        tokio::task::spawn_blocking(move || -> std::io::Result<FinishedOutputs> {
            let owner = file_owner();
            if let Some(loot) = dir.parent() {
                ensure_dir(loot, owner)?;
            }
            ensure_dir(&dir, owner)?;
            let (report_md, wbird_json) = (dir.join("report.md"), dir.join("wbird.json"));
            write_private(&report_md, md.as_bytes(), owner)?;
            write_private(&wbird_json, json.as_bytes(), owner)?;
            Ok(FinishedOutputs { report_md: Some(report_md), wbird_json: Some(wbird_json) })
        })
        .await
        .map_err(|e| FinishError::Io(format!("writer task: {}", e)))?
        .map_err(|e| FinishError::Io(e.to_string()))
    }
}

/// `<data>/loot/<engagement>/` for a store at `<data>/beskar-v2.db`.
pub fn engagement_dir(store_path: &Path, eng: i64) -> PathBuf {
    store_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")).join("loot").join(eng.to_string())
}

#[cfg(unix)]
fn default_hosts_file() -> Option<PathBuf> {
    Some(PathBuf::from("/etc/hosts"))
}

#[cfg(not(unix))]
fn default_hosts_file() -> Option<PathBuf> {
    None
}

// ---------------------------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------------------------

/// How the hunt stands when the outputs are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HuntStatus {
    /// what the supervisor ended with (the finisher's input)
    Done(DoneStatus),
    /// read from the store with no supervisor to ask (`beskar show`/`export`): lane runs are still
    /// open, so the hunt is running or stopped early
    Unfinished { open: u32 },
}

impl HuntStatus {
    /// The status of an engagement as the store sees it: pending approvals first, then lane runs
    /// that never reached an end state, else complete.
    pub fn derive(data: &EngagementData) -> HuntStatus {
        if !data.approvals.is_empty() {
            return HuntStatus::Done(DoneStatus::WaitingForApproval { pending: data.approvals.len() as u32 });
        }
        let open = data.lane_runs.iter().filter(|l| OPEN_STATES.contains(&l.state.as_str())).count() as u32;
        if open > 0 {
            HuntStatus::Unfinished { open }
        } else {
            HuntStatus::Done(DoneStatus::Complete)
        }
    }

    /// The bundle's `engagement.status` value.
    pub fn wire(self) -> &'static str {
        match self {
            HuntStatus::Done(DoneStatus::Complete) => "complete",
            HuntStatus::Done(DoneStatus::WaitingForApproval { .. }) => "waiting_for_approval",
            HuntStatus::Done(DoneStatus::BudgetExhausted) => "budget_exhausted",
            HuntStatus::Done(DoneStatus::Cancelled) => "cancelled",
            HuntStatus::Unfinished { .. } => "unfinished",
        }
    }
}

/// Lane-run states that mean the work is not finished (re-runnable on resume).
const OPEN_STATES: &[&str] = &["pending", "running", "waiting_approval", "cancelled", "failed_transient"];

// ---------------------------------------------------------------------------------------------
// The snapshot
// ---------------------------------------------------------------------------------------------

/// The columns every `v_*` view ends with, plus its `fact_id`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Meta {
    pub fact_id: i64,
    pub scope: String,
    pub scope_reason: String,
    pub evidence: String,
    pub source_lane: String,
    pub run_id: Option<i64>,
    pub first_seen: i64,
    pub last_seen: i64,
}

impl Meta {
    /// Known only from a run before the engagement was reopened.
    pub fn recalled(&self) -> bool {
        store::is_recalled(&self.scope_reason)
    }

    /// [`Meta::recalled`], and in scope back then: an item of the engagement, not a stray.
    pub fn was_in_scope(&self) -> bool {
        matches!(store::recalled_from(&self.scope_reason), Some((ScopeStatus::InScope, _)))
    }
}

/// `v_hosts`
#[derive(Clone, Debug, PartialEq)]
pub struct HostRow {
    pub meta: Meta,
    pub host: String,
    pub provider: Option<String>,
    pub cdn: bool,
    pub depth: i64,
    pub authorized_at: Option<i64>,
}

/// `v_services`
#[derive(Clone, Debug, PartialEq)]
pub struct ServiceRow {
    pub meta: Meta,
    pub host: String,
    pub port: u16,
    pub proto: String,
    pub canon: String,
    pub name: String,
    pub product: String,
    pub version: String,
    pub extra: String,
    pub tunnel: String,
    pub cpe: Vec<String>,
    pub scripts: BTreeMap<String, String>,
    pub state: Option<String>,
}

/// `v_web_roots`
#[derive(Clone, Debug, PartialEq)]
pub struct WebRootRow {
    pub meta: Meta,
    pub base_url: String,
    pub host: String,
    pub port: Option<u16>,
    pub hostname: Option<String>,
    pub status: Option<i64>,
    pub title: Option<String>,
    pub redirect_target: Option<String>,
    pub reach: Option<String>,
}

/// `v_findings` (vuln facts)
#[derive(Clone, Debug, PartialEq)]
pub struct VulnRow {
    pub meta: Meta,
    pub host: String,
    pub port: Option<u16>,
    pub web_root: Option<String>,
    pub source: String,
    pub reference: String,
    pub title: String,
    pub cves: Vec<String>,
    pub severity: String,
    pub kev: bool,
    pub poc: bool,
    pub template: Option<String>,
    pub epss: Option<f64>,
}

/// `v_credentials`
#[derive(Clone, Debug, PartialEq)]
pub struct CredRow {
    pub meta: Meta,
    pub host: String,
    pub port: Option<u16>,
    pub service: Option<String>,
    pub principal: String,
    pub secret: String,
    pub kind: String,
}

/// `v_access`
#[derive(Clone, Debug, PartialEq)]
pub struct AccessRow {
    pub meta: Meta,
    pub host: String,
    pub port: Option<u16>,
    pub principal: String,
    pub level: String,
}

/// `v_users`
#[derive(Clone, Debug, PartialEq)]
pub struct UserRow {
    pub meta: Meta,
    pub principal: String,
    pub domain: Option<String>,
    pub display_name: Option<String>,
    pub sources: Vec<String>,
}

/// `v_domains` (domain ⋈ domain_info)
#[derive(Clone, Debug, PartialEq)]
pub struct DomainRow {
    pub meta: Meta,
    pub name: String,
    pub kind: Option<String>,
    pub has_info: bool,
    pub netbios: Option<String>,
    pub sid: Option<String>,
    pub functional_level: Option<String>,
    pub forest: Option<String>,
    pub base_dn: Option<String>,
}

/// `v_dcs`
#[derive(Clone, Debug, PartialEq)]
pub struct DcRow {
    pub meta: Meta,
    pub host: String,
    pub domain: String,
    pub roles: Vec<String>,
    pub srv_evidence: Vec<String>,
}

/// `v_password_policy`
#[derive(Clone, Debug, PartialEq)]
pub struct PolicyRow {
    pub meta: Meta,
    pub host: String,
    pub lockout_threshold: Option<i64>,
    pub lockout_window_min: Option<i64>,
    pub min_length: Option<i64>,
    pub complexity: Option<bool>,
}

/// `v_auth_surfaces` and `v_misconfigs` (same columns)
#[derive(Clone, Debug, PartialEq)]
pub struct DetailRow {
    pub meta: Meta,
    pub host: String,
    pub port: Option<u16>,
    pub kind: String,
    pub detail: String,
}

/// `v_shares`
#[derive(Clone, Debug, PartialEq)]
pub struct ShareRow {
    pub meta: Meta,
    pub host: String,
    pub proto: String,
    pub name: String,
    pub share_type: Option<String>,
    pub comment: Option<String>,
    pub access: String,
    pub via: Option<String>,
    pub entries_sample: Vec<String>,
    pub entry_count: Option<i64>,
}

/// `v_loot`
#[derive(Clone, Debug, PartialEq)]
pub struct LootRow {
    pub meta: Meta,
    pub path: String,
    pub kind: String,
    pub origin: String,
    pub size: i64,
}

/// `v_generated_files`
#[derive(Clone, Debug, PartialEq)]
pub struct GenFileRow {
    pub meta: Meta,
    pub kind: String,
    pub path: String,
}

/// `v_handoffs`
#[derive(Clone, Debug, PartialEq)]
pub struct HandoffRow {
    pub meta: Meta,
    pub subject: String,
    pub reason: String,
    pub source_fact_id: Option<i64>,
}

/// `v_approvals_pending`
#[derive(Clone, Debug, PartialEq)]
pub struct ApprovalItem {
    pub id: i64,
    pub kind: String,
    pub fact_id: Option<i64>,
    pub lane_run_id: Option<i64>,
    pub batch_key: Option<String>,
    pub summary: String,
    pub evidence: String,
    pub argv: Option<Vec<String>>,
}

/// One `runs` row, with its target host.
#[derive(Clone, Debug, PartialEq)]
pub struct RunItem {
    pub id: i64,
    pub host: Option<String>,
    pub port: Option<i64>,
    pub proto: Option<String>,
    /// `rule_id`: the lane id (a legacy rule id for migrated runs)
    pub lane: String,
    /// `finding | info | negative | failed | failed_transient | timeout | running`, or a legacy status
    pub status: String,
    pub evidence: String,
    pub exit_code: Option<i64>,
    pub secs: Option<f64>,
    pub output_path: String,
    pub argv: Vec<String>,
    /// the legacy `cmd` string, for runs without `argv_json`
    pub cmd: String,
    pub mode: Option<String>,
    pub started: Option<i64>,
    pub lane_run_id: Option<i64>,
}

/// One `lane_runs` row with the run it points at.
#[derive(Clone, Debug, PartialEq)]
pub struct LaneRunItem {
    pub id: i64,
    pub lane_id: String,
    pub trigger_fact_id: i64,
    pub mode: String,
    pub state: String,
    pub reason: String,
    pub started: Option<i64>,
    pub finished: Option<i64>,
    pub run: Option<RunItem>,
}

/// Everything the report and the bundle are built from: one engagement, read in one transaction.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EngagementData {
    pub eng: i64,
    pub label: Option<String>,
    pub hosts: Vec<HostRow>,
    pub services: Vec<ServiceRow>,
    pub web_roots: Vec<WebRootRow>,
    pub vulns: Vec<VulnRow>,
    pub creds: Vec<CredRow>,
    pub access: Vec<AccessRow>,
    pub users: Vec<UserRow>,
    pub domains: Vec<DomainRow>,
    pub dcs: Vec<DcRow>,
    pub policies: Vec<PolicyRow>,
    pub auth_surfaces: Vec<DetailRow>,
    pub misconfigs: Vec<DetailRow>,
    /// `v_relay_targets`
    pub relay_targets: Vec<String>,
    pub shares: Vec<ShareRow>,
    pub loot: Vec<LootRow>,
    pub generated_files: Vec<GenFileRow>,
    pub handoffs: Vec<HandoffRow>,
    /// hand-offs from before the engagement was reopened that this run has not seen again:
    /// known, but not ready for anyone
    pub old_handoffs: Vec<HandoffRow>,
    pub approvals: Vec<ApprovalItem>,
    /// every fact, typed (`query_facts`): the kinds without a view, and labels
    pub facts: Vec<StoredFact>,
    pub lane_runs: Vec<LaneRunItem>,
    /// runs no lane run points at: migrated legacy runs and earlier attempts of a lane run
    pub other_runs: Vec<RunItem>,
    /// `beskar teach` notes (`commands::teach::all_notes`)
    pub notes: Vec<crate::commands::teach::Note>,
    /// facts whose scope approval the operator approved
    pub approved_facts: BTreeSet<i64>,
    /// `(file, lines)` of the engagement's `/etc/hosts` block; `None` when not read
    pub hosts_block: Option<(String, Vec<String>)>,
    /// the last time this engagement was reopened
    pub recall: Option<crate::engagement::reopen::Recall>,
    /// the known engagements this one may belong to
    pub possible: Vec<String>,
    /// fact id → index into `facts`
    by_id: HashMap<i64, usize>,
}

/// Load one engagement in a single read transaction. `Err` when the engagement does not exist.
pub async fn load(store: &StoreHandle, eng: i64) -> Result<EngagementData, StoreError> {
    store
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            let data = load_on(&tx, eng);
            drop(tx);
            data
        })
        .await
}

fn load_on(c: &Connection, eng: i64) -> Result<EngagementData, StoreError> {
    let label: Option<Option<String>> = c.query_row("SELECT label FROM engagements WHERE id=?1", [eng], |r| r.get(0)).optional()?;
    let Some(label) = label else {
        return Err(StoreError::Db(format!("no engagement #{}", eng)));
    };
    let mut d = EngagementData { eng, label: label.filter(|l| !l.trim().is_empty()), ..EngagementData::default() };
    d.hosts = view(c, "v_hosts", eng, |r| {
        Ok(HostRow { meta: meta(r)?, host: text(r, "host")?, provider: r.get("provider")?, cdn: flag(r, "cdn")?.unwrap_or(false), depth: r.get("depth")?, authorized_at: r.get("authorized_at")? })
    })?;
    d.services = view(c, "v_services", eng, |r| {
        Ok(ServiceRow {
            meta: meta(r)?,
            host: text(r, "host")?,
            port: port(r, "port")?.unwrap_or(0),
            proto: text(r, "proto")?,
            canon: text(r, "canon")?,
            name: text(r, "name")?,
            product: text(r, "product")?,
            version: text(r, "version")?,
            extra: text(r, "extra")?,
            tunnel: text(r, "tunnel")?,
            cpe: list(r, "cpe_json")?,
            scripts: r.get::<_, Option<String>>("scripts_json")?.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default(),
            state: r.get("state")?,
        })
    })?;
    d.web_roots = view(c, "v_web_roots", eng, |r| {
        Ok(WebRootRow {
            meta: meta(r)?,
            base_url: text(r, "base_url")?,
            host: text(r, "host")?,
            port: port(r, "port")?,
            hostname: r.get("hostname")?,
            status: r.get("status")?,
            title: r.get("title")?,
            redirect_target: r.get("redirect_target")?,
            reach: r.get("reach")?,
        })
    })?;
    d.vulns = view(c, "v_findings", eng, |r| {
        Ok(VulnRow {
            meta: meta(r)?,
            host: text(r, "host")?,
            port: port(r, "port")?,
            web_root: r.get("web_root")?,
            source: text(r, "source")?,
            reference: text(r, "reference")?,
            title: text(r, "title")?,
            cves: list(r, "cves_json")?,
            severity: text(r, "severity")?,
            kev: flag(r, "kev")?.unwrap_or(false),
            poc: flag(r, "poc")?.unwrap_or(false),
            template: r.get("template")?,
            epss: r.get("epss")?,
        })
    })?;
    d.creds = view(c, "v_credentials", eng, |r| {
        Ok(CredRow {
            meta: meta(r)?,
            host: text(r, "host")?,
            port: port(r, "port")?,
            service: r.get("service")?,
            principal: text(r, "principal")?,
            secret: text(r, "secret")?,
            kind: text(r, "kind")?,
        })
    })?;
    d.access = view(c, "v_access", eng, |r| Ok(AccessRow { meta: meta(r)?, host: text(r, "host")?, port: port(r, "port")?, principal: text(r, "principal")?, level: text(r, "level")? }))?;
    d.users = view(c, "v_users", eng, |r| {
        Ok(UserRow { meta: meta(r)?, principal: text(r, "principal")?, domain: r.get("domain")?, display_name: r.get("display_name")?, sources: list(r, "sources_json")? })
    })?;
    d.domains = view(c, "v_domains", eng, |r| {
        Ok(DomainRow {
            meta: meta(r)?,
            name: text(r, "name")?,
            kind: r.get("kind")?,
            has_info: r.get::<_, Option<i64>>("domain_info_id")?.is_some(),
            netbios: r.get("netbios")?,
            sid: r.get("sid")?,
            functional_level: r.get("functional_level")?,
            forest: r.get("forest")?,
            base_dn: r.get("base_dn")?,
        })
    })?;
    d.dcs = view(c, "v_dcs", eng, |r| Ok(DcRow { meta: meta(r)?, host: text(r, "host")?, domain: text(r, "domain")?, roles: list(r, "roles_json")?, srv_evidence: list(r, "srv_evidence_json")? }))?;
    d.policies = view(c, "v_password_policy", eng, |r| {
        Ok(PolicyRow {
            meta: meta(r)?,
            host: text(r, "host")?,
            lockout_threshold: r.get("lockout_threshold")?,
            lockout_window_min: r.get("lockout_window_min")?,
            min_length: r.get("min_length")?,
            complexity: flag(r, "complexity")?,
        })
    })?;
    let detail = |r: &Row| -> rusqlite::Result<DetailRow> { Ok(DetailRow { meta: meta(r)?, host: text(r, "host")?, port: port(r, "port")?, kind: text(r, "kind")?, detail: text(r, "detail")? }) };
    d.auth_surfaces = view(c, "v_auth_surfaces", eng, detail)?;
    d.misconfigs = view(c, "v_misconfigs", eng, detail)?;
    d.relay_targets = {
        let mut st = c.prepare("SELECT host FROM v_relay_targets WHERE engagement_id=?1")?;
        let rows = st.query_map([eng], |r| r.get::<_, Option<String>>(0))?;
        let mut v: Vec<String> = rows.collect::<rusqlite::Result<Vec<_>>>()?.into_iter().flatten().collect();
        v.sort_by_key(|h| ip_key(h));
        v.dedup();
        v
    };
    d.shares = view(c, "v_shares", eng, |r| {
        Ok(ShareRow {
            meta: meta(r)?,
            host: text(r, "host")?,
            proto: text(r, "proto")?,
            name: text(r, "name")?,
            share_type: r.get("share_type")?,
            comment: r.get("comment")?,
            access: text(r, "access")?,
            via: r.get("via")?,
            entries_sample: list(r, "entries_sample_json")?,
            entry_count: r.get("entry_count")?,
        })
    })?;
    d.loot = view(c, "v_loot", eng, |r| Ok(LootRow { meta: meta(r)?, path: text(r, "path")?, kind: text(r, "kind")?, origin: text(r, "origin")?, size: r.get::<_, Option<i64>>("size")?.unwrap_or(0) }))?;
    d.generated_files = view(c, "v_generated_files", eng, |r| Ok(GenFileRow { meta: meta(r)?, kind: text(r, "kind")?, path: text(r, "path")? }))?;
    d.handoffs = view(c, "v_handoffs", eng, |r| Ok(HandoffRow { meta: meta(r)?, subject: text(r, "subject")?, reason: text(r, "reason")?, source_fact_id: r.get("source_fact_id")? }))?;
    (d.old_handoffs, d.handoffs) = std::mem::take(&mut d.handoffs).into_iter().partition(|h| h.meta.recalled());
    d.recall = crate::engagement::reopen::last(c, eng)?;
    d.possible = crate::engagement::recall::meta_json(c, &crate::engagement::recall::possible_key(eng))?.unwrap_or_default();
    d.approvals = {
        let mut st = c.prepare("SELECT id, kind, fact_id, lane_run_id, batch_key, summary, evidence, argv_json FROM v_approvals_pending WHERE engagement_id=?1 ORDER BY id")?;
        let rows = st.query_map([eng], |r| {
            Ok(ApprovalItem {
                id: r.get(0)?,
                kind: r.get(1)?,
                fact_id: r.get(2)?,
                lane_run_id: r.get(3)?,
                batch_key: r.get(4)?,
                summary: r.get(5)?,
                evidence: r.get(6)?,
                argv: r.get::<_, Option<String>>(7)?.and_then(|a| serde_json::from_str(&a).ok()),
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    d.facts = query_facts_on(c, &FactQuery { eng, recalled: true, ..FactQuery::default() })?;
    d.by_id = d.facts.iter().enumerate().map(|(i, f)| (f.id, i)).collect();
    d.lane_runs = {
        let sql = format!(
            "SELECT l.id, l.lane_id, l.trigger_fact_id, l.mode, l.state, l.reason, l.started, l.finished, {RUN_COLS}
             FROM lane_runs l LEFT JOIN runs r ON r.id=l.run_id LEFT JOIN targets t ON t.id=r.target_id
             WHERE l.engagement_id=?1 ORDER BY l.id"
        );
        let mut st = c.prepare(&sql)?;
        let rows = st.query_map([eng], |r| {
            Ok(LaneRunItem {
                id: r.get(0)?,
                lane_id: r.get(1)?,
                trigger_fact_id: r.get(2)?,
                mode: r.get(3)?,
                state: r.get(4)?,
                reason: r.get(5)?,
                started: r.get(6)?,
                finished: r.get(7)?,
                run: run_item(r, 8)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    d.other_runs = {
        let sql = format!(
            "SELECT {RUN_COLS} FROM runs r JOIN targets t ON t.id=r.target_id
             WHERE t.engagement_id=?1 AND r.id NOT IN (SELECT run_id FROM lane_runs WHERE engagement_id=?1 AND run_id IS NOT NULL)
             ORDER BY r.id"
        );
        let mut st = c.prepare(&sql)?;
        let rows = st.query_map([eng], |r| run_item(r, 0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?.into_iter().flatten().collect()
    };
    d.notes = crate::commands::teach::all_notes(c)?;
    d.approved_facts = {
        let mut st = c.prepare(
            "SELECT fact_id FROM approvals WHERE engagement_id=?1 AND state='approved' AND fact_id IS NOT NULL
             AND kind IN ('scope_third_party','scope_unlinked','scope_subsidiary')",
        )?;
        let rows = st.query_map([eng], |r| r.get::<_, i64>(0))?;
        rows.collect::<rusqlite::Result<BTreeSet<_>>>()?
    };
    Ok(d)
}

/// The `runs` columns `run_item` reads, from `runs r` and `targets t`.
const RUN_COLS: &str = "r.id, t.host, r.port, r.proto, r.rule_id, r.status, r.evidence, r.exit_code, r.secs, r.output_path, r.argv_json, r.cmd, r.mode, r.started, r.lane_run_id";

fn run_item(r: &Row, at: usize) -> rusqlite::Result<Option<RunItem>> {
    let Some(id) = r.get::<_, Option<i64>>(at)? else { return Ok(None) };
    let argv: Option<String> = r.get(at + 10)?;
    Ok(Some(RunItem {
        id,
        host: r.get(at + 1)?,
        port: r.get(at + 2)?,
        proto: r.get(at + 3)?,
        lane: r.get::<_, Option<String>>(at + 4)?.unwrap_or_default(),
        status: r.get::<_, Option<String>>(at + 5)?.unwrap_or_default(),
        evidence: r.get::<_, Option<String>>(at + 6)?.unwrap_or_default(),
        exit_code: r.get(at + 7)?,
        secs: r.get(at + 8)?,
        output_path: r.get::<_, Option<String>>(at + 9)?.unwrap_or_default(),
        argv: argv.and_then(|a| serde_json::from_str(&a).ok()).unwrap_or_default(),
        cmd: r.get::<_, Option<String>>(at + 11)?.unwrap_or_default(),
        mode: r.get(at + 12)?,
        started: r.get(at + 13)?,
        lane_run_id: r.get(at + 14)?,
    }))
}

/// Every row of one `v_*` view for the engagement, in fact order.
fn view<T>(c: &Connection, name: &str, eng: i64, f: impl Fn(&Row) -> rusqlite::Result<T>) -> Result<Vec<T>, StoreError> {
    let mut st = c.prepare(&format!("SELECT * FROM {} WHERE engagement_id=?1 ORDER BY fact_id", name))?;
    let rows = st.query_map([eng], |r| f(r))?;
    Ok(rows.collect::<rusqlite::Result<Vec<T>>>()?)
}

fn meta(r: &Row) -> rusqlite::Result<Meta> {
    Ok(Meta {
        fact_id: r.get("fact_id")?,
        scope: r.get("scope")?,
        scope_reason: r.get("scope_reason")?,
        evidence: r.get("evidence")?,
        source_lane: r.get("source_lane")?,
        run_id: r.get("run_id")?,
        first_seen: r.get("first_seen")?,
        last_seen: r.get("last_seen")?,
    })
}

fn text(r: &Row, col: &str) -> rusqlite::Result<String> {
    Ok(r.get::<_, Option<String>>(col)?.unwrap_or_default())
}

fn port(r: &Row, col: &str) -> rusqlite::Result<Option<u16>> {
    Ok(r.get::<_, Option<i64>>(col)?.and_then(|p| u16::try_from(p).ok()))
}

fn flag(r: &Row, col: &str) -> rusqlite::Result<Option<bool>> {
    Ok(r.get::<_, Option<i64>>(col)?.map(|v| v != 0))
}

/// A JSON array column (`json_extract` of a set) as strings.
fn list(r: &Row, col: &str) -> rusqlite::Result<Vec<String>> {
    Ok(r.get::<_, Option<String>>(col)?.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default())
}

/// Sort key for an address-like string: IPs numerically, then anything else by text.
pub(crate) fn ip_key(s: &str) -> (Option<IpAddr>, String) {
    (s.parse().ok(), s.to_string())
}

// ---------------------------------------------------------------------------------------------
// Derived sets the report and the bundle share
// ---------------------------------------------------------------------------------------------

/// One SMB service and what the hunt learned about its signing and SMBv1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmbRow {
    pub host: String,
    pub port: u16,
    /// `Some(false)` on a `smb_signing_not_required` misconfig or nmap's `smb2-security-mode`
    /// saying "not required"; `Some(true)` when a check that would have reported it ran
    /// (netexec's NTLM info on that port) or NSE says "required"; `None` when nothing checked
    pub signing_required: Option<bool>,
    /// `Some(true)` on an `smbv1*` misconfig; `Some(false)` when netexec checked that port
    pub smbv1: Option<bool>,
}

impl EngagementData {
    /// A stored fact by id.
    pub fn fact(&self, id: i64) -> Option<&StoredFact> {
        match self.by_id.get(&id) {
            Some(&i) => self.facts.get(i),
            None => self.facts.iter().find(|f| f.id == id),
        }
    }

    /// The typed facts of one kind.
    pub fn facts_of(&self, kind: FactKind) -> impl Iterator<Item = &StoredFact> {
        self.facts.iter().filter(move |f| f.rec.fact.kind() == kind)
    }

    /// The seed: the first depth-0 host, else the first depth-0 fact.
    pub fn seed(&self) -> Option<String> {
        // a reopened engagement may have another seed than before
        let seeds = || self.hosts.iter().filter(|h| h.depth == 0);
        if let Some(h) = seeds().find(|h| !h.meta.recalled()).or_else(|| seeds().next()) {
            return Some(h.host.clone());
        }
        self.facts.iter().find(|f| f.rec.depth == 0).map(|f| fact_label(&f.rec.fact))
    }

    /// The profiles lanes ran in (`lane_runs.mode`, `runs.mode`).
    pub fn modes(&self) -> Vec<String> {
        let mut m: BTreeSet<String> = self.lane_runs.iter().map(|l| l.mode.clone()).collect();
        m.extend(self.other_runs.iter().filter_map(|r| r.mode.clone()));
        m.into_iter().filter(|s| !s.is_empty()).collect()
    }

    /// Every run, the lane runs' first.
    pub fn runs(&self) -> impl Iterator<Item = &RunItem> {
        self.lane_runs.iter().filter_map(|l| l.run.as_ref()).chain(self.other_runs.iter())
    }

    /// A run by id.
    pub fn run(&self, id: i64) -> Option<&RunItem> {
        self.runs().find(|r| r.id == id)
    }

    /// Users as facts, for the naming-convention rule.
    pub fn naming(&self) -> Option<naming::NamingConvention> {
        let users: Vec<User> = self
            .users
            .iter()
            .map(|u| User { principal: u.principal.clone(), domain: u.domain.clone(), sources: u.sources.iter().cloned().collect(), display_name: u.display_name.clone() })
            .collect();
        naming::infer(&users)
    }

    /// The SMB services with their signing and SMBv1 state.
    pub fn smb(&self) -> Vec<SmbRow> {
        let netexec: BTreeSet<(String, u16)> = self
            .facts_of(FactKind::NtlmInfo)
            .filter(|f| f.rec.prov.parser.starts_with("netexec"))
            .filter_map(|f| match &f.rec.fact {
                Fact::NtlmInfo(n) => Some((n.ip.to_string(), n.port)),
                _ => None,
            })
            .collect();
        let mut out = Vec::new();
        for s in self.services.iter().filter(|s| matches!(s.canon.as_str(), "smb" | "netbios-ssn" | "microsoft-ds")) {
            let on_port = |m: &&DetailRow| m.host == s.host && (m.port == Some(s.port) || m.port.is_none());
            let unsigned = self.misconfigs.iter().filter(on_port).any(|m| m.kind == "smb_signing_not_required");
            let smbv1 = self.misconfigs.iter().filter(on_port).any(|m| m.kind.starts_with("smbv1"));
            let checked = netexec.contains(&(s.host.clone(), s.port));
            let nse = s.scripts.get("smb2-security-mode").map(|o| o.to_lowercase());
            let nse_unsigned = nse.as_deref().is_some_and(|o| o.contains("not required"));
            let nse_required = nse.as_deref().is_some_and(|o| o.contains("required")) && !nse_unsigned;
            let signing_required = if unsigned || nse_unsigned {
                Some(false)
            } else if checked || nse_required {
                Some(true)
            } else {
                None
            };
            let smbv1 = if smbv1 {
                Some(true)
            } else if checked {
                Some(false)
            } else {
                None
            };
            out.push(SmbRow { host: s.host.clone(), port: s.port, signing_required, smbv1 });
        }
        out.sort_by(|a, b| ip_key(&a.host).cmp(&ip_key(&b.host)).then(a.port.cmp(&b.port)));
        out
    }

    /// The open ports of a host (`v_services`), sorted.
    pub fn ports_of(&self, host: &str) -> Vec<u16> {
        let ports: BTreeSet<u16> = self.services.iter().filter(|s| s.host == host).map(|s| s.port).collect();
        ports.into_iter().collect()
    }

    /// The snapshot without what only an earlier run saw: the hand-off names what is there
    /// now. Hosts stay, as pending ones do; they are not authorized.
    pub fn current(&self) -> EngagementData {
        let mut d = self.clone();
        if d.recall.is_none() {
            return d;
        }
        macro_rules! drop_old {
            ($($f:ident),*) => { $( d.$f.retain(|x| !x.meta.recalled()); )* };
        }
        drop_old!(services, web_roots, vulns, creds, access, users, domains, dcs, policies, auth_surfaces, misconfigs, shares, loot, generated_files);
        d.facts.retain(|f| !f.recalled());
        d.by_id = d.facts.iter().enumerate().map(|(i, f)| (f.id, i)).collect();
        d
    }

    /// A host may be attacked by wbird: in scope, authorized by the operator, or approved.
    pub fn authorized(&self, h: &HostRow) -> bool {
        h.meta.scope == "in_scope" || h.authorized_at.is_some() || self.approved_facts.contains(&h.meta.fact_id)
    }

    /// Read the engagement's marked block from a hosts file. An unreadable file leaves
    /// `hosts_block` unset; a file without the block gives an empty list.
    pub fn set_hosts_block(&mut self, path: &Path) {
        if let Ok(bytes) = std::fs::read(path) {
            let text = String::from_utf8_lossy(&bytes);
            self.hosts_block = Some((path.display().to_string(), hosts_block(&text, self.eng)));
        }
    }
}

/// The lines between this engagement's exact markers, `# >>> beskar:<id> >>>` … `# <<< beskar <<<`.
pub fn hosts_block(text: &str, eng: i64) -> Vec<String> {
    let start = format!("# >>> beskar:{} >>>", eng);
    let mut inside = false;
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim_end_matches('\r');
        if !inside {
            inside = l == start;
        } else if l == "# <<< beskar <<<" {
            break;
        } else if !l.trim().is_empty() {
            out.push(l.trim().to_string());
        }
    }
    out
}

/// A short, secret-free label for a fact (trigger subjects, approval subjects).
pub fn fact_label(f: &Fact) -> String {
    let hp = |ip: &IpAddr, port: Option<u16>| match port {
        Some(p) if ip.is_ipv6() => format!("[{}]:{}", ip, p),
        Some(p) => format!("{}:{}", ip, p),
        None => ip.to_string(),
    };
    let proto = |p: crate::fact::model::Proto| <&'static str>::from(p);
    match f {
        Fact::Host(x) => x.ip.to_string(),
        Fact::Network(x) => x.cidr.to_string(),
        Fact::Port(x) => format!("{}/{}", hp(&x.ip, Some(x.port)), proto(x.proto)),
        Fact::Service(x) => format!("{}/{} {}", hp(&x.ip, Some(x.port)), proto(x.proto), x.canon),
        Fact::Hostname(x) => x.fqdn.clone(),
        Fact::Resolution(x) => format!("{} → {}", x.name, x.ip),
        Fact::DnsRecord(x) => format!("{} {} {}", x.name, <&'static str>::from(x.rtype).to_uppercase(), x.value),
        Fact::Nameserver(x) => format!("{} NS {}", x.domain, x.host.clone().unwrap_or_else(|| x.ip.to_string())),
        Fact::Domain(x) => x.name.clone(),
        Fact::DomainInfo(x) => x.dns_name.clone(),
        Fact::Vhost(x) => format!("{} on {}", x.hostname, hp(&x.ip, Some(x.port))),
        Fact::WebRoot(x) => x.base_url.clone(),
        Fact::Url(x) => x.url.clone(),
        Fact::Tech(x) => format!("{} on {}", x.name, x.web_root),
        Fact::Cert(x) => format!("cert {}", x.cn.clone().unwrap_or_else(|| x.sha256.chars().take(16).collect())),
        Fact::Ownership(x) => x.subject.clone(),
        Fact::Share(x) => format!("{}://{}/{}", serde_json::to_value(x.proto).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default(), x.ip, x.name),
        Fact::Loot(x) => x.path.clone(),
        Fact::User(x) => match &x.domain {
            Some(d) => format!("{}@{}", x.principal, d),
            None => x.principal.clone(),
        },
        Fact::PasswordPolicy(x) => format!("password policy on {}", x.ip),
        Fact::Vuln(x) => format!("{} on {}", x.reference, hp(&x.ip, x.port)),
        Fact::Cred(x) => format!("{} on {}", x.principal, x.ip),
        Fact::Access(x) => format!("{} on {}", x.level, hp(&x.ip, x.port)),
        Fact::AuthSurface(x) => format!("{} on {}", x.kind, hp(&x.ip, Some(x.port))),
        Fact::Misconfig(x) => format!("{} on {}", x.kind, hp(&x.ip, x.port)),
        Fact::NtlmInfo(x) => format!("NTLM info {}", hp(&x.ip, Some(x.port))),
        Fact::Dc(x) => format!("DC {} ({})", x.ip, x.domain),
        Fact::ClockSkew(x) => format!("clock skew {}", x.ip),
        Fact::GeneratedFile(x) => x.path.clone(),
        Fact::Handoff(x) => x.subject.clone(),
        Fact::Unmatched(x) => format!("{}/{} {}", hp(&x.ip, Some(x.port)), proto(x.proto), x.canon),
    }
}

/// Operator notes per subject, through `commands::teach`: every fact about a subject gives its
/// match strings (`teach::subject_strings`), and `teach::matching` picks the notes. Returns each
/// matching note with the subjects it matched, in note order.
pub fn note_hits(d: &EngagementData) -> Vec<(crate::commands::teach::Note, Vec<String>)> {
    use crate::commands::teach;
    use crate::fact::Subject;
    let mut strings: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for f in &d.facts {
        let s = teach::subject_strings(&f.rec.fact);
        if s.is_empty() {
            continue;
        }
        let subject = match f.rec.fact.subject() {
            Subject::Ip(ip) => ip.to_string(),
            Subject::Name(n) | Subject::Domain(n) => n,
            Subject::Cert(c) => format!("cert {}", c.chars().take(16).collect::<String>()),
        };
        strings.entry(subject).or_default().extend(s);
    }
    let mut hits: BTreeMap<i64, (teach::Note, BTreeSet<String>)> = BTreeMap::new();
    for (subject, s) in &strings {
        for n in teach::matching(&d.notes, s) {
            hits.entry(n.id).or_insert_with(|| (n.clone(), BTreeSet::new())).1.insert(subject.clone());
        }
    }
    hits.into_values().map(|(n, s)| {
        let mut s: Vec<String> = s.into_iter().collect();
        s.sort_by_key(|x| ip_key(x));
        (n, s)
    }).collect()
}

/// A `scope_reason` in words: one from before the engagement was reopened says what it was.
pub fn reason_words(reason: &str) -> String {
    match store::recalled_from(reason) {
        Some((s, "")) => format!("earlier run: {}", scope_words(scope_str(s))),
        Some((s, r)) => format!("earlier run: {}, {}", scope_words(scope_str(s)), r),
        None => reason.to_string(),
    }
}

/// `in_scope` → "in scope", for people.
pub fn scope_words(scope: &str) -> String {
    match scope {
        "in_scope" => "in scope".into(),
        "third_party" => "third party".into(),
        "out_of_scope" => "out of scope".into(),
        "pending_approval" => "waiting for approval".into(),
        other => other.replace('_', " "),
    }
}

/// The scope of a typed fact as the views spell it.
pub fn scope_str(s: ScopeStatus) -> &'static str {
    s.into()
}

// ---------------------------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------------------------

/// A secret as the report shows it: at most 4 characters, never more than half of it, and the
/// length.
pub fn redact(secret: &str) -> String {
    let n = secret.chars().count();
    let shown = if n >= 8 { 4 } else { n / 2 };
    let head: String = secret.chars().take(shown).collect();
    format!("{}…({} chars)", head, n)
}

/// Replaces every known secret in free text (evidence, summaries) with its redacted form.
/// Secrets shorter than 6 characters (`admin`) are left in free text: they are vendor defaults,
/// and scrubbing them would mangle ordinary words; their own column is still redacted.
#[derive(Clone, Debug, Default)]
pub struct Redactor {
    secrets: Vec<(String, String)>,
}

impl Redactor {
    pub const MIN_SCRUB: usize = 6;

    pub fn new(data: &EngagementData) -> Redactor {
        let mut secrets: Vec<(String, String)> =
            data.creds.iter().filter(|c| c.secret.chars().count() >= Self::MIN_SCRUB).map(|c| (c.secret.clone(), redact(&c.secret))).collect();
        secrets.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then(a.0.cmp(&b.0)));
        secrets.dedup_by(|a, b| a.0 == b.0);
        Redactor { secrets }
    }

    pub fn scrub(&self, s: &str) -> String {
        let mut out = s.to_string();
        for (secret, shown) in &self.secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), shown);
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------------------------

/// Whom the written files belong to: the sudo invoker when beskar runs as root.
fn file_owner() -> Option<(u32, u32)> {
    if !crate::sys::is_root() {
        return None;
    }
    crate::sys::invoking_user().ok().flatten().map(|i| (i.uid, i.gid))
}

/// Create `dir` (`0700`, handed to `owner`) when it is missing; an existing dir is left alone.
fn ensure_dir(dir: &Path, owner: Option<(u32, u32)>) -> std::io::Result<()> {
    if dir.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::lchown(dir, Some(uid), Some(gid))?;
        }
    }
    #[cfg(not(unix))]
    let _ = owner;
    Ok(())
}

/// Write `body` to `path` atomically (temp file + rename), `0600`, handed to `owner`. The temp
/// file is opened without following links.
pub(crate) fn write_private(path: &Path, body: &[u8], owner: Option<(u32, u32)>) -> std::io::Result<()> {
    use std::io::Write;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "out".into());
    let tmp = path.with_file_name(format!(".{}.tmp", name));
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(nix::libc::O_NOFOLLOW);
    }
    {
        let mut f = opts.open(&tmp)?;
        f.write_all(body)?;
        f.sync_all().ok();
    }
    #[cfg(unix)]
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::lchown(&tmp, Some(uid), Some(gid))?;
    }
    #[cfg(not(unix))]
    let _ = owner;
    std::fs::rename(&tmp, path)
}

/// Seeded engagements for the output tests. Everything goes through `create_engagement` and the
/// store's typed write APIs (foreign keys are enforced).
#[cfg(test)]
pub(crate) mod fixtures {
    use crate::event::ApprovalKind;
    use crate::fact::model::*;
    use crate::fact::store::{LaneClaim, NewApproval, RunEnd, RunStart};
    use crate::fact::StoreHandle;
    use crate::lane::model::{Mode, Risk};
    use crate::sched::{Classification, LaneState};
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::IpAddr;

    /// The snapshots' fixed clock (20:40 UTC).
    pub const NOW: i64 = 1_797_712_800;

    /// One fact to seed: its scope, the `classify()` step (empty = leave the reason unset), depth
    /// and an evidence override.
    pub struct F {
        fact: Fact,
        scope: ScopeStatus,
        reason: &'static str,
        depth: u16,
        evidence: Option<String>,
    }

    pub fn f(fact: Fact, scope: ScopeStatus, reason: &'static str, depth: u16) -> F {
        F { fact, scope, reason, depth, evidence: None }
    }

    pub fn inside(fact: Fact, depth: u16) -> F {
        f(fact, ScopeStatus::InScope, "", depth)
    }

    impl F {
        pub fn ev(mut self, e: &str) -> F {
            self.evidence = Some(e.to_string());
            self
        }
    }

    /// One lane run that executes: claim → running → run row → facts → finish → final state.
    #[derive(Clone)]
    pub struct Run<'a> {
        pub lane: &'a str,
        pub trigger: i64,
        pub target: &'a str,
        pub port: Option<u16>,
        pub tool: &'a str,
        pub parser: &'a str,
        /// `{dir}` becomes the lane dir
        pub argv: &'a [&'a str],
        pub class: Classification,
        pub state: LaneState,
        pub reason: &'a str,
        pub secs: f64,
        pub evidence: &'a str,
    }

    /// A `Run` that ends `done` with no reason.
    #[allow(clippy::too_many_arguments)]
    pub fn run<'a>(lane: &'a str, trigger: i64, target: &'a str, port: Option<u16>, tool: &'a str, parser: &'a str, argv: &'a [&'a str], class: Classification, secs: f64, evidence: &'a str) -> Run<'a> {
        Run { lane, trigger, target, port, tool, parser, argv, class, state: LaneState::Done, reason: "", secs, evidence }
    }

    pub struct Seeder {
        pub s: StoreHandle,
        pub eng: i64,
        clock: i64,
        keys: u32,
    }

    impl Seeder {
        pub async fn new(s: &StoreHandle, label: &str) -> Seeder {
            let eng = s.create_engagement(Some(label.into())).await.unwrap();
            Seeder { s: s.clone(), eng, clock: NOW - 3600, keys: 0 }
        }

        /// `/home/kali/.local/share/beskar/loot/<eng>/<lane run>`
        pub fn dir(&self, lr: i64) -> String {
            format!("/home/kali/.local/share/beskar/loot/{}/{}", self.eng, lr)
        }

        /// Upsert facts with one provenance, then record each one's `classify()` step.
        pub async fn put(&mut self, lane: &str, parser: &str, tool: &str, run: Option<i64>, evidence: &str, facts: Vec<F>) -> Vec<i64> {
            self.clock += 1;
            let recs: Vec<FactRecord> = facts
                .iter()
                .map(|x| FactRecord {
                    fact: x.fact.clone(),
                    prov: Provenance { lane_id: lane.into(), parser: parser.into(), tool: tool.into(), run_id: run, evidence: x.evidence.clone().unwrap_or_else(|| evidence.into()), ts: self.clock },
                    confidence: Confidence::Observed,
                    depth: x.depth,
                    scope: x.scope,
                })
                .collect();
            let res = self.s.upsert_facts(self.eng, recs).await.unwrap();
            for (r, x) in res.iter().zip(&facts) {
                if !x.reason.is_empty() {
                    self.s.set_scope(r.fact_id, x.scope, x.reason).await.unwrap();
                }
            }
            res.iter().map(|r| r.fact_id).collect()
        }

        async fn claim(&mut self, lane: &str, trigger: i64) -> i64 {
            self.keys += 1;
            let key = format!("{}|{}", trigger, self.keys);
            let c = LaneClaim { eng: self.eng, lane_id: lane.into(), instance_key: key.clone(), primary: key, trigger_fact_id: trigger, bound_fact_ids: vec![], mode: Mode::Loud, max_refires: 3 };
            self.s.claim_lane_run(c).await.unwrap().unwrap()
        }

        /// One attempt of a claimed lane run: the run row, its facts, its end.
        async fn attempt(&mut self, lr: i64, r: &Run<'_>, class: Classification, evidence: &str, secs: f64, facts: Vec<F>) -> (i64, Vec<i64>) {
            self.s.set_lane_state(lr, LaneState::Running, "").await.unwrap();
            self.clock += 5;
            let dir = self.dir(lr);
            let start = RunStart {
                eng: self.eng,
                target: r.target.into(),
                port: r.port,
                proto: r.port.map(|_| Proto::Tcp),
                lane_id: r.lane.into(),
                lane_run_id: lr,
                fingerprint: String::new(),
                risk: Risk::Safe,
                mode: Mode::Loud,
                parser: r.parser.into(),
                why: String::new(),
                argv: r.argv.iter().map(|a| a.replace("{dir}", &dir)).collect(),
                started: self.clock,
            };
            let run = self.s.begin_run(start).await.unwrap();
            let ids = self.put(r.lane, r.parser, r.tool, Some(run), evidence, facts).await;
            let failed = matches!(class, Classification::Failed | Classification::FailedTransient | Classification::Timeout);
            let end = RunEnd { status: class, evidence: evidence.into(), exit_code: Some(if failed { 1 } else { 0 }), secs, output_path: dir };
            self.s.finish_run(run, end).await.unwrap();
            (run, ids)
        }

        /// A lane run whose facts depend on its lane dir (loot paths).
        pub async fn run_in(&mut self, r: Run<'_>, facts: impl FnOnce(&str) -> Vec<F>) -> (i64, i64, Vec<i64>) {
            let lr = self.claim(r.lane, r.trigger).await;
            let facts = facts(&self.dir(lr));
            let (run, ids) = self.attempt(lr, &r, r.class, r.evidence, r.secs, facts).await;
            self.s.set_lane_state(lr, r.state, r.reason).await.unwrap();
            (lr, run, ids)
        }

        pub async fn run(&mut self, r: Run<'_>, facts: Vec<F>) -> Vec<i64> {
            self.run_in(r, |_| facts).await.2
        }

        /// A lane run whose first attempt failed and whose automatic fix ran it again.
        pub async fn retried(&mut self, r: Run<'_>, first_evidence: &str) -> i64 {
            let lr = self.claim(r.lane, r.trigger).await;
            self.attempt(lr, &r, Classification::Failed, first_evidence, 0.3, vec![]).await;
            self.attempt(lr, &r, r.class, r.evidence, r.secs, vec![]).await;
            self.s.set_lane_state(lr, r.state, r.reason).await.unwrap();
            lr
        }

        /// A lane run that never ran (skipped, parked on an approval).
        pub async fn parked(&mut self, lane: &str, trigger: i64, state: LaneState, reason: &str) -> i64 {
            let lr = self.claim(lane, trigger).await;
            self.s.set_lane_state(lr, state, reason).await.unwrap();
            lr
        }

        pub async fn approval(&self, kind: ApprovalKind, fact: Option<i64>, lane_run: Option<i64>, summary: &str, evidence: &str, argv: Option<&[&str]>) -> i64 {
            let a = NewApproval {
                eng: self.eng,
                kind,
                fact_id: fact,
                lane_run_id: lane_run,
                batch_key: None,
                summary: summary.into(),
                evidence: evidence.into(),
                argv: argv.map(|v| v.iter().map(|s| s.to_string()).collect()),
            };
            self.s.approval_open(a).await.unwrap().unwrap()
        }
    }

    pub fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    pub fn host(a: &str, provider: Option<&str>) -> Fact {
        Fact::Host(Host { ip: ip(a), provider: provider.map(Into::into), cdn: provider.is_some() })
    }

    pub fn port(a: &str, p: u16) -> Fact {
        Fact::Port(Port { ip: ip(a), port: p, proto: Proto::Tcp, state: PortState::Open })
    }

    pub fn svc(a: &str, p: u16, canon: &str, product: &str, version: &str, cpe: &[&str]) -> Fact {
        Fact::Service(Service {
            ip: ip(a),
            port: p,
            proto: Proto::Tcp,
            canon: canon.into(),
            name: canon.into(),
            product: product.into(),
            version: version.into(),
            extra: String::new(),
            tunnel: if matches!(canon, "https" | "ldaps") { "ssl".into() } else { String::new() },
            cpe: cpe.iter().map(|c| c.to_string()).collect(),
            scripts: BTreeMap::new(),
            fingerprint: format!("{}|{}|{}|", canon, product.to_lowercase(), version),
        })
    }

    pub fn name(fqdn: &str, via: HostnameSource) -> Fact {
        Fact::Hostname(Hostname { fqdn: fqdn.into(), via: BTreeSet::from([via]) })
    }

    pub fn resolves(name: &str, a: &str, via: ResolveVia) -> Fact {
        Fact::Resolution(Resolution { name: name.into(), ip: ip(a), via })
    }

    pub fn misconfig(a: &str, p: Option<u16>, kind: &str, detail: &str) -> Fact {
        Fact::Misconfig(Misconfig { ip: ip(a), port: p, kind: kind.into(), detail: detail.into() })
    }

    pub fn access(a: &str, p: u16, principal: &str, level: &str) -> Fact {
        Fact::Access(Access { ip: ip(a), port: Some(p), principal: principal.into(), level: level.into() })
    }

    pub fn ntlm(a: &str, p: u16, netbios: &str, dns: &str, computer: &str) -> Fact {
        Fact::NtlmInfo(NtlmInfo { ip: ip(a), port: p, netbios_domain: netbios.into(), dns_domain: dns.into(), dns_computer: computer.into(), os_build: String::new() })
    }

    pub fn share(a: &str, name: &str, access: ShareAccess, comment: &str, entries: &[&str]) -> Fact {
        Fact::Share(Share {
            ip: ip(a),
            proto: ShareProto::Smb,
            name: name.into(),
            share_type: Some("Disk".into()),
            comment: Some(comment.into()),
            access,
            via: (access >= ShareAccess::Read).then(|| "null".to_string()),
            entries_sample: entries.iter().map(|e| e.to_string()).collect(),
            entry_count: (!entries.is_empty()).then_some(entries.len() as u32),
        })
    }

    pub fn loot(path: String, origin: &str, size: u64) -> Fact {
        Fact::Loot(Loot { path, kind: LootKind::Text, origin: origin.into(), size })
    }

    pub fn cred(a: &str, service: &str, principal: &str, secret: &str, kind: CredKind) -> Fact {
        Fact::Cred(Cred { ip: ip(a), service: Some(service.into()), principal: principal.into(), secret: secret.into(), kind })
    }

    pub fn handoff(subject: &str, reason: HandoffReason, fact_id: i64) -> Fact {
        Fact::Handoff(Handoff { subject: subject.into(), reason, fact_id })
    }

    pub fn user(principal: &str, domain: &str, display: Option<&str>, source: &str) -> Fact {
        Fact::User(User { principal: principal.into(), domain: Some(domain.into()), sources: BTreeSet::from([source.to_string()]), display_name: display.map(Into::into) })
    }

    /// A vuln on `ip:port` with a PoC.
    #[allow(clippy::too_many_arguments)]
    pub fn vuln(a: &str, p: u16, source: &str, reference: &str, title: &str, cves: &[&str], sev: Severity, kev: bool, template: Option<&str>, epss: Option<f32>) -> Fact {
        Fact::Vuln(Vuln {
            ip: ip(a),
            port: Some(p),
            web_root: None,
            source: source.into(),
            reference: reference.into(),
            title: title.into(),
            cves: cves.iter().map(|c| c.to_string()).collect(),
            severity: sev,
            kev,
            poc: true,
            template: template.map(Into::into),
            epss,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn webroot(url: &str, a: &str, p: u16, hostname: Option<&str>, status: u16, title: Option<&str>, redirect: Option<&str>, reach: Reach) -> Fact {
        Fact::WebRoot(WebRoot { base_url: url.into(), ip: ip(a), port: p, hostname: hostname.map(Into::into), status: Some(status), title: title.map(Into::into), page: None, redirect_target: redirect.map(Into::into), reach })
    }

    use Classification::{Failed, Finding, Info, Negative};
    use ScopeStatus::{InScope, PendingApproval, ThirdParty};

    /// The lab after a loud hunt with `--scope 172.30.77.0/24`: the seed's services, the `www.forge.lab`
    /// vhost, the AXFR of `forge.lab`, anonymous SMB shares with `deploy.env` and the `svc_deploy`
    /// password, vsftpd 2.3.4 on `ftp.forge.lab`, and three pending approvals (CDN, its probe lane,
    /// look-alike `www.forgeworks.lab`).
    pub async fn seed_lab(s: &StoreHandle) -> i64 {
        let mut x = Seeder::new(s, "forge-lab").await;
        let (ip10, ip20, ip30) = ("172.30.77.10", "172.30.77.20", "172.30.77.30");
        let seed = x.put("", "", "", None, "operator: beskar 172.30.77.10 --scope 172.30.77.0/24", vec![f(host(ip10, None), InScope, "seed", 0)]).await[0];

        let argv = ["naabu", "-host", "172.30.77.10", "-p", "-", "-rate", "1000", "-json", "-o", "{dir}/artifact.jsonl"];
        let ports = x.run(run("tcp-sweep-loud", seed, ip10, None, "naabu", "naabu_jsonl", &argv, Info, 41.3, "4 open ports: 53, 80, 443, 41337"), [53, 80, 443, 41337].iter().map(|p| inside(port(ip10, *p), 0)).collect()).await;

        let argv = ["nmap", "-Pn", "-n", "-sV", "-p", "53,80,443,41337", "-oX", "{dir}/artifact.xml", "172.30.77.10"];
        let svcs = x
            .run(
                run("svc-version", ports[0], ip10, None, "nmap", "nmap_xml", &argv, Info, 63.0, "4 services: domain ISC BIND 9.20.30, http nginx 1.30.9 (x3)"),
                vec![
                    inside(svc(ip10, 53, "dns", "ISC BIND", "9.20.30", &["cpe:/a:isc:bind:9.20.30"]), 0),
                    inside(svc(ip10, 80, "http", "nginx", "1.30.9", &["cpe:/a:nginx:nginx:1.30.9"]), 0),
                    inside(svc(ip10, 443, "https", "nginx", "1.30.9", &["cpe:/a:nginx:nginx:1.30.9"]), 0),
                    inside(svc(ip10, 41337, "http", "nginx", "1.30.9", &["cpe:/a:nginx:nginx:1.30.9"]), 0),
                ],
            )
            .await;

        let argv = ["httpx", "-u", "http://172.30.77.10:80", "-json", "-title", "-status-code", "-tech-detect", "-o", "{dir}/artifact.jsonl"];
        let probe = x
            .run(
                run("web-probe", svcs[1], ip10, Some(80), "httpx", "httpx_jsonl", &argv, Info, 2.1, "301 -> http://www.forge.lab/"),
                vec![
                    inside(webroot("http://172.30.77.10:80", ip10, 80, None, 301, None, Some("http://www.forge.lab/"), Reach::Direct), 0),
                    f(name("www.forge.lab", HostnameSource::Redirect), InScope, "observed_on:172.30.77.10", 1),
                    f(resolves("www.forge.lab", ip10, ResolveVia::Observed(HostnameSource::Redirect)), InScope, "observed_on:172.30.77.10", 1),
                    f(Fact::Domain(Domain { name: "forge.lab".into(), kind: DomainKind::Internal }), InScope, "observed_on:172.30.77.10", 1),
                ],
            )
            .await;
        let www = probe[1];

        let cert = Fact::Cert(Cert {
            sha256: "3f".repeat(32),
            served_by: BTreeSet::from([(ip(ip10), 443)]),
            cn: Some("www.forge.lab".into()),
            sans: ["www.forge.lab", "forge.lab", "gw.forge.lab", "intranet.forge.lab"].iter().map(|s| s.to_string()).collect(),
            org: Some("Forge Industries Group".into()),
            issuer: Some("Forge Industries Group Internal CA".into()),
            not_after: Some(NOW + 300 * 86400),
            self_signed: false,
        });
        let argv = ["tlsx", "-u", "172.30.77.10:443", "-san", "-cn", "-so", "-json", "-o", "{dir}/artifact.jsonl"];
        x.run(
            run("tls-cert", svcs[2], ip10, Some(443), "tlsx", "tlsx_jsonl", &argv, Info, 0.8, "CN=www.forge.lab O=Forge Industries Group; 4 SANs"),
            vec![inside(cert, 0), f(name("gw.forge.lab", HostnameSource::CertSan), InScope, "org_domain", 1), f(name("intranet.forge.lab", HostnameSource::CertSan), InScope, "org_domain", 1)],
        )
        .await;

        // D10: the seed answers for forge.lab
        let ns_fact = Fact::Nameserver(Nameserver { domain: "forge.lab".into(), ip: ip(ip10), host: Some("ns1.forge.lab".into()) });
        let ns = x.put("", "derive", "", None, "SOA forge.lab answered by 172.30.77.10", vec![inside(ns_fact, 1)]).await[0];
        let argv = ["dig", "axfr", "forge.lab", "@172.30.77.10", "+nocookie"];
        let axfr = x
            .run(
                run("dns-axfr", ns, ip10, Some(53), "dig", "dig_axfr", &argv, Finding, 0.4, "Transfer of forge.lab: 15 records"),
                vec![
                    inside(misconfig(ip10, Some(53), "dns_axfr_allowed", "zone forge.lab: 15 records to anyone"), 0),
                    f(name("ns1.forge.lab", HostnameSource::Axfr), InScope, "org_domain", 1),
                    f(name("files.forge.lab", HostnameSource::Axfr), InScope, "org_domain", 1),
                    f(name("ftp.forge.lab", HostnameSource::Axfr), InScope, "org_domain", 1),
                    f(name("assets.forge.lab", HostnameSource::Axfr), InScope, "org_domain", 1),
                    f(resolves("files.forge.lab", ip20, ResolveVia::TargetDns), InScope, "seed_chain:axfr forge.lab", 1),
                    f(resolves("ftp.forge.lab", ip30, ResolveVia::TargetDns), InScope, "seed_chain:axfr forge.lab", 1),
                    f(host(ip20, None), InScope, "explicit", 2),
                    f(host(ip30, None), InScope, "explicit", 2),
                    inside(Fact::DnsRecord(DnsRecord { name: "assets.forge.lab".into(), rtype: RType::Cname, value: "edge-12.fastedge-cdn.lab".into() }), 1),
                ],
            )
            .await;
        let (assets, files, ftp) = (axfr[4], axfr[7], axfr[8]);

        let argv = ["dnsx", "-l", "{dir}/list.txt", "-a", "-cname", "-resp", "-j", "-o", "{dir}/artifact.jsonl", "-r", "172.30.77.10"];
        let cdn = x
            .run(
                run("dns-resolve", assets, "assets.forge.lab", None, "dnsx", "dnsx_jsonl", &argv, Info, 0.2, "assets.forge.lab CNAME edge-12.fastedge-cdn.lab A 172.30.79.10"),
                vec![
                    f(name("edge-12.fastedge-cdn.lab", HostnameSource::DnsAnswer), ThirdParty, "provider:fastedge-cdn", 2),
                    f(resolves("assets.forge.lab", "172.30.79.10", ResolveVia::TargetDns), ThirdParty, "provider:fastedge-cdn", 2),
                    f(host("172.30.79.10", Some("fastedge-cdn")), ThirdParty, "provider:fastedge-cdn", 2),
                ],
            )
            .await[2];

        let argv = ["httpx", "-u", "http://172.30.77.10:80", "-H", "Host: www.forge.lab", "-json", "-title", "-o", "{dir}/artifact.jsonl"];
        let title = "Forge Industries Group | Precision metalworks since 1962";
        let www_root = x
            .run(
                run("vhost-probe", www, ip10, Some(80), "httpx", "httpx_jsonl", &argv, Info, 1.2, "200 Forge Industries Group | Precision metalworks since 1962"),
                vec![
                    f(Fact::Vhost(Vhost { ip: ip(ip10), port: 80, hostname: "www.forge.lab".into() }), InScope, "observed_on:172.30.77.10", 1),
                    inside(webroot("http://www.forge.lab:80", ip10, 80, Some("www.forge.lab"), 200, Some(title), None, Reach::HostsBlock), 1),
                    inside(Fact::Tech(Tech { web_root: "http://www.forge.lab:80".into(), name: "nginx".into(), version: Some("1.30.9".into()) }), 1),
                ],
            )
            .await[1];

        let argv = ["katana", "-u", "http://www.forge.lab:80", "-jc", "-d", "3", "-j", "-o", "{dir}/artifact.jsonl"];
        let lookalike = x
            .run(
                run("web-crawl", www_root, "www.forge.lab", Some(80), "katana", "katana_jsonl", &argv, Info, 34.6, "4 URLs; API_BASE http://api-dev.forge.lab in app.js"),
                vec![
                    inside(Fact::Url(Url { url: "http://www.forge.lab:80/robots.txt".into(), status: Some(200), kind: UrlKind::File }), 1),
                    inside(Fact::Url(Url { url: "http://www.forge.lab:80/static/js/app.js".into(), status: Some(200), kind: UrlKind::Js }), 1),
                    f(name("api-dev.forge.lab", HostnameSource::Js), InScope, "org_domain", 2),
                    f(name("www.forgeworks.lab", HostnameSource::Body), PendingApproval, "unlinked", 2).ev("footer link on http://www.forge.lab/: \"Forgeworks Trading\""),
                ],
            )
            .await[3];

        let argv = ["nuclei", "-u", "http://www.forge.lab:80", "-ni", "-jsonl", "-o", "{dir}/artifact.jsonl"];
        x.run(run("web-nuclei", www_root, "www.forge.lab", Some(80), "nuclei", "nuclei_jsonl", &argv, Negative, 212.4, ""), vec![]).await;
        let argv = ["feroxbuster", "-u", "http://www.forge.lab:80", "-w", "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt", "--json", "-o", "{dir}/artifact.jsonl"];
        let ferox_evidence = "exit 1: Auto-filtering found 404-like response and created new filter; toggle off with --dont-filter";
        let ferox = Run { state: LaneState::Failed, reason: "exit 1 after the automatic fix", ..run("web-content-loud", www_root, "www.forge.lab", Some(80), "feroxbuster", "ferox_jsonl", &argv, Failed, 3.9, ferox_evidence) };
        x.retried(ferox, "exit 1: could not open wordlist (fixed: installed seclists)").await;
        x.parked("web-screenshot", www_root, LaneState::Skipped, "remembered").await;

        // 172.30.77.20: files.forge.lab
        let argv = ["nmap", "-Pn", "-n", "-sV", "-p", "139,445", "-oX", "{dir}/artifact.xml", "172.30.77.20"];
        let smb = x
            .run(
                run("svc-version", files, ip20, None, "nmap", "nmap_xml", &argv, Info, 11.7, "Samba smbd 4.23.14 on 139 and 445"),
                vec![inside(svc(ip20, 139, "smb", "Samba smbd", "4", &["cpe:/a:samba:samba"]), 2), inside(svc(ip20, 445, "smb", "Samba smbd", "4.23.14", &["cpe:/a:samba:samba:4.23.14"]), 2)],
            )
            .await[1];
        let argv = ["nxc", "smb", "172.30.77.20", "--port", "445", "-u", "", "-p", "", "--log", "{dir}/artifact.log"];
        let fp_evidence = "SMB 172.30.77.20 445 FILES [+] FORGE\\: (Null Auth:True) (signing:False) (SMBv1:False)";
        x.run(
            run("smb-fingerprint", smb, ip20, Some(445), "nxc", "netexec_smb", &argv, Finding, 2.6, fp_evidence),
            vec![inside(ntlm(ip20, 445, "FORGE", "", "files"), 2), inside(misconfig(ip20, Some(445), "smb_signing_not_required", "signing:False"), 2), inside(access(ip20, 445, "anonymous", "anonymous"), 2)],
        )
        .await;
        let argv = ["smbclient", "-N", "-g", "-L", "//172.30.77.20"];
        let ls_evidence = "Disk|public|Public documents Disk|deploy|Deployment bundles Disk|finance|Finance (restricted)";
        let shares = x
            .run(
                run("smb-share-ls", smb, ip20, Some(445), "smbclient", "smbclient_list", &argv, Finding, 0.9, ls_evidence),
                vec![
                    inside(share(ip20, "public", ShareAccess::Read, "Public documents", &["IT", "Welcome.txt"]), 2),
                    inside(share(ip20, "deploy", ShareAccess::Read, "Deployment bundles", &["deploy.env"]), 2),
                    inside(share(ip20, "finance", ShareAccess::Listed, "Finance (restricted)", &[]), 2),
                ],
            )
            .await;
        let argv = ["smbclient", "-N", "//172.30.77.20/public", "-c", "recurse ON; prompt OFF; lcd {dir}/files; mget *"];
        x.run_in(run("smb-spider", shares[0], ip20, Some(445), "smbclient", "loot_scan", &argv, Finding, 1.4, "2 files, 1.6 KiB"), |dir| {
            vec![inside(loot(format!("{}/files/Welcome.txt", dir), "smb://172.30.77.20/public", 611), 2), inside(loot(format!("{}/files/IT/network-notes.txt", dir), "smb://172.30.77.20/public", 1027), 2)]
        })
        .await;
        let argv = ["smbclient", "-N", "//172.30.77.20/deploy", "-c", "recurse ON; prompt OFF; lcd {dir}/files; mget *"];
        let spider = run("smb-spider", shares[1], ip20, Some(445), "smbclient", "loot_scan", &argv, Finding, 1.1, "1 file, 212 B");
        let env = x.run_in(spider, |dir| vec![inside(loot(format!("{}/files/deploy.env", dir), "smb://172.30.77.20/deploy", 212), 2)]).await.2[0];
        let argv = ["trufflehog", "filesystem", "{dir}/files", "--json", "--no-verification", "--no-update"];
        let secrets = Run { state: LaneState::ReadyForWbird, reason: "handoff: password", ..run("loot-secrets", env, ip20, None, "trufflehog", "trufflehog_json", &argv, Finding, 3.2, "deploy.env:4 DEPLOY_PASS=Anvil#Deploy2026") };
        let (_, run_id, ids) = x
            .run_in(secrets, |_| {
                vec![
                    inside(cred(ip20, "smb", "svc_deploy", "Anvil#Deploy2026", CredKind::Password), 2).ev("deploy.env:3-4 DEPLOY_USER=svc_deploy DEPLOY_PASS=Anvil#Deploy2026"),
                    inside(user("svc_deploy", "forge.lab", None, "loot"), 2),
                    inside(user("jdoe", "forge.lab", Some("Jane Doe"), "loot"), 2).ev("Welcome.txt: questions to jdoe@forge.lab"),
                    inside(user("asmith", "forge.lab", Some("Alan Smith"), "loot"), 2).ev("Welcome.txt: signed Alan Smith"),
                ]
            })
            .await;
        x.put("loot-secrets", "derive", "", Some(run_id), "D7: a real secret", vec![inside(handoff(ip20, HandoffReason::Password, ids[0]), 2)]).await;

        // 172.30.77.30: ftp.forge.lab
        let argv = ["nmap", "-Pn", "-n", "-sV", "-p", "21", "-oX", "{dir}/artifact.xml", "172.30.77.30"];
        let ftp_svc = x.run(run("svc-version", ftp, ip30, None, "nmap", "nmap_xml", &argv, Info, 7.5, "21/tcp vsftpd 2.3.4"), vec![inside(svc(ip30, 21, "ftp", "vsftpd", "2.3.4", &["cpe:/a:vsftpd:vsftpd:2.3.4"]), 2)]).await[0];
        let argv = ["nmap", "-Pn", "-n", "-p", "21", "--script", "ftp-anon,ftp-syst", "-oX", "{dir}/artifact.xml", "172.30.77.30"];
        let anon = run("ftp-anon", ftp_svc, ip30, Some(21), "nmap", "nmap_xml", &argv, Finding, 1.8, "ftp-anon: Anonymous FTP login allowed (FTP code 230)");
        x.run(anon, vec![inside(access(ip30, 21, "anonymous", "anonymous"), 2)]).await;
        let argv = ["searchsploit", "-j", "--disable-colour", "vsftpd", "2.3.4"];
        let title = "vsftpd 2.3.4 - Backdoor Command Execution";
        x.run(
            run("searchsploit", ftp_svc, ip30, Some(21), "searchsploit", "searchsploit_json", &argv, Finding, 0.6, "2 exploits: EDB-49757, EDB-17491"),
            vec![inside(vuln(ip30, 21, "searchsploit", "EDB-49757", title, &["CVE-2011-2523"], Severity::Critical, false, None, None), 2)],
        )
        .await;
        let argv = ["vulnx", "search", "--cpe", "cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*", "--json"];
        x.run(
            run("vulnx", ftp_svc, ip30, Some(21), "vulnx", "vulnx_json", &argv, Finding, 1.1, "CVE-2011-2523 critical, EPSS 0.94"),
            vec![inside(vuln(ip30, 21, "vulnx", "CVE-2011-2523", "vsftpd 2.3.4 backdoor", &["CVE-2011-2523"], Severity::Critical, false, Some("CVE-2011-2523"), Some(0.94)), 2)],
        )
        .await;
        let argv = ["searchsploit", "-j", "--disable-colour", "nginx", "1.30.9"];
        x.run(run("searchsploit", svcs[1], ip10, Some(80), "searchsploit", "searchsploit_json", &argv, Negative, 0.5, ""), vec![]).await;

        // what waits for the operator
        x.approval(ApprovalKind::ScopeThirdParty, Some(cdn), None, "cdn: fastedge-cdn 172.30.79.10", "assets.forge.lab CNAME edge-12.fastedge-cdn.lab -> 172.30.79.10", None).await;
        let parked = x.parked("web-probe-name", assets, LaneState::WaitingApproval, "endpoint: assets.forge.lab resolves to a third party").await;
        x.approval(
            ApprovalKind::Endpoint,
            Some(assets),
            Some(parked),
            "web-probe-name on assets.forge.lab: its endpoint 172.30.79.10 is a third party",
            "endpoint check: 172.30.79.10 is provider:fastedge-cdn",
            Some(&["httpx", "-u", "http://assets.forge.lab:80", "-json", "-title", "-status-code"]),
        )
        .await;
        x.approval(ApprovalKind::ScopeUnlinked, Some(lookalike), None, "www.forgeworks.lab: one footer link, no org evidence", "footer link on http://www.forge.lab/: \"Forgeworks Trading\"", None).await;
        x.eng
    }

    /// An HTB-style AD engagement (made-up `corp.htb`): a DC, a member server with SMB signing off,
    /// Tomcat default creds, a GPP password, users with display names, and one unlinked host waiting
    /// for approval. It fills every report field.
    pub async fn seed_ad(s: &StoreHandle) -> i64 {
        let mut x = Seeder::new(s, "htb-ad").await;
        let (dc, web) = ("10.129.100.10", "10.129.100.11");
        let seed = x.put("", "", "", None, "operator: beskar 10.129.100.10 --scope 10.129.100.0/24", vec![f(host(dc, None), InScope, "explicit", 0)]).await[0];
        let argv = ["nmap", "-Pn", "-n", "-sV", "-p-", "-oX", "{dir}/artifact.xml", "10.129.100.10"];
        let dc_svcs = x
            .run(
                run("svc-version", seed, dc, None, "nmap", "nmap_xml", &argv, Info, 95.0, "8 services, Windows Server 2019 DC"),
                vec![
                    inside(svc(dc, 53, "dns", "Simple DNS Plus", "", &[]), 0),
                    inside(svc(dc, 88, "kerberos", "Microsoft Windows Kerberos", "", &["cpe:/a:microsoft:kerberos"]), 0),
                    inside(svc(dc, 135, "msrpc", "Microsoft Windows RPC", "", &[]), 0),
                    inside(svc(dc, 389, "ldap", "Microsoft Windows Active Directory LDAP", "", &[]), 0),
                    inside(svc(dc, 445, "smb", "Microsoft Windows SMB", "", &[]), 0),
                    inside(svc(dc, 636, "ldaps", "Microsoft Windows Active Directory LDAP", "", &[]), 0),
                    inside(svc(dc, 3268, "ldap", "Microsoft Windows Active Directory LDAP", "", &[]), 0),
                    inside(svc(dc, 5985, "http", "Microsoft HTTPAPI httpd", "2.0", &[]), 0),
                    inside(Fact::ClockSkew(ClockSkew { ip: ip(dc), skew_secs: 7 }), 0),
                ],
            )
            .await;
        let info = DomainInfo {
            dns_name: "corp.htb".into(),
            netbios: Some("CORP".into()),
            sid: Some("S-1-5-21-1004336348-1177238915-682003330".into()),
            functional_level: Some("2016".into()),
            forest: Some("corp.htb".into()),
            base_dn: Some("DC=corp,DC=htb".into()),
        };
        let dc_fact = Dc {
            ip: ip(dc),
            domain: "corp.htb".into(),
            roles: ["gc", "kdc", "ldap"].iter().map(|s| s.to_string()).collect(),
            srv_evidence: ["_kerberos._tcp.corp.htb", "_ldap._tcp.dc._msdcs.corp.htb"].iter().map(|s| s.to_string()).collect(),
        };
        let argv = ["ldapsearch", "-x", "-H", "ldap://10.129.100.10", "-b", "", "-s", "base"];
        x.run(
            run("ldap-rootdse", dc_svcs[3], dc, Some(389), "ldapsearch", "ldif_rootdse", &argv, Info, 0.3, "defaultNamingContext: DC=corp,DC=htb"),
            vec![
                f(Fact::Domain(Domain { name: "corp.htb".into(), kind: DomainKind::Internal }), InScope, "observed_on:10.129.100.10", 1),
                inside(Fact::DomainInfo(info), 1),
                inside(Fact::Dc(dc_fact), 0),
                inside(Fact::AuthSurface(AuthSurface { ip: ip(dc), port: 5985, kind: "winrm".into(), detail: "ntlm".into() }), 0),
                inside(Fact::GeneratedFile(GeneratedFile { kind: "krb5_conf".into(), path: "/home/kali/.local/share/beskar/loot/2/krb5.conf".into() }), 0),
            ],
        )
        .await;
        let argv = ["nxc", "smb", "10.129.100.10", "-u", "", "-p", "", "--users", "--pass-pol", "--shares"];
        let fp_evidence = "SMB 10.129.100.10 445 DC01 (domain:corp.htb) (signing:True) (SMBv1:False) (Null Auth:True)";
        let policy = PasswordPolicy { ip: ip(dc), lockout_threshold: Some(5), lockout_window_min: Some(30), min_length: Some(7), complexity: Some(true) };
        let ad = x
            .run(
                run("smb-fingerprint", dc_svcs[4], dc, Some(445), "nxc", "netexec_smb", &argv, Finding, 4.4, fp_evidence),
                vec![
                    inside(ntlm(dc, 445, "CORP", "corp.htb", "dc01.corp.htb"), 0),
                    inside(access(dc, 445, "anonymous", "anonymous"), 0),
                    inside(Fact::PasswordPolicy(policy), 0),
                    inside(user("Administrator", "corp.htb", None, "rid_cycling"), 1),
                    inside(user("krbtgt", "corp.htb", None, "rid_cycling"), 1),
                    inside(user("jsmith", "corp.htb", Some("John Smith"), "ldap"), 1),
                    inside(user("mlee", "corp.htb", Some("Mary Lee"), "ldap"), 1),
                    inside(user("akhan", "corp.htb", Some("Ahmed Khan"), "ldap"), 1),
                    inside(user("sberg", "corp.htb", Some("Sofie Berg"), "ldap"), 1),
                    inside(user("lholm", "corp.htb", Some("Lars Holm"), "ldap"), 1),
                    inside(user("svc_backup", "corp.htb", None, "ldap"), 1),
                    inside(share(dc, "Replication", ShareAccess::Read, "", &["corp.htb"]), 0),
                    inside(share(dc, "SYSVOL", ShareAccess::Listed, "Logon server share", &[]), 0),
                ],
            )
            .await;
        let argv = ["smbclient", "-N", "//10.129.100.10/Replication", "-c", "recurse ON; prompt OFF; lcd {dir}/files; mget *"];
        let spider = run("smb-spider", ad[11], dc, Some(445), "smbclient", "loot_scan", &argv, Finding, 2.0, "1 file, 533 B");
        let gpp = x.run_in(spider, |dir| vec![inside(loot(format!("{}/files/Groups.xml", dir), "smb://10.129.100.10/Replication", 533), 0)]).await.2[0];
        let argv = ["trufflehog", "filesystem", "{dir}/files", "--json", "--no-verification", "--no-update"];
        let secrets = Run { state: LaneState::ReadyForWbird, reason: "handoff: password", ..run("loot-secrets", gpp, dc, None, "trufflehog", "trufflehog_json", &argv, Finding, 1.7, "Groups.xml cpassword for CORP\\svc_backup") };
        let (_, run_id, creds) = x.run_in(secrets, |_| vec![inside(cred(dc, "smb", "svc_backup", "Backup2026!", CredKind::Password), 0).ev("Groups.xml: cpassword (GPP) for svc_backup")]).await;
        x.put("loot-secrets", "derive", "", Some(run_id), "D7: a real secret", vec![inside(handoff(dc, HandoffReason::Password, creds[0]), 0)]).await;

        // the member server
        let web_host = x.put("ldap-rootdse", "ldif_rootdse", "", None, "computer object WEB01.corp.htb", vec![f(host(web, None), InScope, "explicit", 1)]).await[0];
        let argv = ["nmap", "-Pn", "-n", "-sV", "-p-", "-oX", "{dir}/artifact.xml", "10.129.100.11"];
        let web_svcs = x
            .run(
                run("svc-version", web_host, web, None, "nmap", "nmap_xml", &argv, Info, 88.0, "3 services"),
                vec![
                    inside(svc(web, 80, "http", "Apache httpd", "2.4.49", &["cpe:/a:apache:http_server:2.4.49"]), 1),
                    inside(svc(web, 445, "smb", "Microsoft Windows SMB", "", &[]), 1),
                    inside(svc(web, 8080, "http", "Apache Tomcat", "9.0.30", &["cpe:/a:apache:tomcat:9.0.30"]), 1),
                ],
            )
            .await;
        let argv = ["nxc", "smb", "10.129.100.11", "-u", "", "-p", ""];
        let fp_evidence = "SMB 10.129.100.11 445 WEB01 (domain:corp.htb) (signing:False) (SMBv1:True)";
        x.run(
            run("smb-fingerprint", web_svcs[1], web, Some(445), "nxc", "netexec_smb", &argv, Finding, 2.2, fp_evidence),
            vec![inside(ntlm(web, 445, "CORP", "corp.htb", "web01.corp.htb"), 1), inside(misconfig(web, Some(445), "smb_signing_not_required", "signing:False"), 1), inside(misconfig(web, Some(445), "smbv1_enabled", "SMBv1:True"), 1)],
        )
        .await;
        let argv = ["nuclei", "-u", "http://10.129.100.11:8080", "-ni", "-tags", "default-login", "-jsonl", "-o", "{dir}/artifact.jsonl"];
        let creds_run = Run {
            state: LaneState::ReadyForWbird,
            reason: "handoff: default_login",
            ..run("net-default-creds", web_svcs[2], web, Some(8080), "nuclei", "nuclei_jsonl", &argv, Finding, 9.8, "tomcat-default-login: tomcat:s3cret -> 200 /manager/html")
        };
        let (_, run_id, hit) = x.run_in(creds_run, |_| vec![inside(cred(web, "tomcat", "tomcat", "s3cret", CredKind::DefaultLogin), 1)]).await;
        x.put("net-default-creds", "derive", "", Some(run_id), "D7: a default login", vec![inside(handoff("10.129.100.11:8080", HandoffReason::DefaultLogin, hit[0]), 1)]).await;
        let argv = ["vulnx", "search", "--cpe", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "--json"];
        let title = "Apache 2.4.49 path traversal and RCE";
        x.run(
            run("vulnx", web_svcs[0], web, Some(80), "vulnx", "vulnx_json", &argv, Finding, 1.0, "CVE-2021-41773 critical, KEV"),
            vec![inside(vuln(web, 80, "vulnx", "CVE-2021-41773", title, &["CVE-2021-41773", "CVE-2021-42013"], Severity::Critical, true, Some("CVE-2021-41773"), Some(0.97)), 1)],
        )
        .await;
        x.put("", "derive", "", None, "beskar hosts block", vec![inside(Fact::GeneratedFile(GeneratedFile { kind: "hosts_file".into(), path: "/etc/hosts".into() }), 0)]).await;

        // a host the DC's DNS names, outside the org evidence chain
        let stray = x.put("dns-records", "dnsx_jsonl", "dnsx", None, "printer.corp.htb A 10.129.100.50", vec![f(host("10.129.100.50", None), PendingApproval, "unlinked", 1)]).await[0];
        x.approval(ApprovalKind::ScopeUnlinked, Some(stray), None, "10.129.100.50 (printer.corp.htb): no org link", "named by the DC's DNS only", None).await;
        x.eng
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{f, host, inside, run, seed_ad, seed_lab, Seeder, NOW};
    use super::*;
    use crate::event::ApprovalKind;
    use crate::fact::model::*;
    use crate::sched::{Classification, LaneState};

    fn store() -> (tempfile::TempDir, StoreHandle) {
        let d = tempfile::tempdir().unwrap();
        let s = StoreHandle::open(&d.path().join("beskar-v2.db")).unwrap();
        (d, s)
    }

    /// The report sections, in order (Pending approvals only when there are any).
    const SECTIONS: &[&str] = &[
        "## Status",
        "## Pending approvals",
        "## Summary",
        "## Scope",
        "## Hosts & services",
        "## Findings",
        "## Vulnerabilities",
        "## Shares & loot",
        "## Access & creds",
        "## Active Directory",
        "## Operator notes",
        "## Everything we tried",
    ];

    const FIELDS: &[&str] = &[
        "schema",
        "engagement",
        "hosts",
        "services",
        "domains",
        "dcs",
        "clock_skew",
        "users",
        "naming_convention",
        "password_policy",
        "smb",
        "relay_targets",
        "shares",
        "generated_files",
        "auth_surfaces",
        "credential_artifacts",
        "default_cred_hits",
        "handoffs",
        "cve_candidates",
        "pending_approvals",
    ];

    fn headings(md: &str) -> Vec<&str> {
        md.lines().filter(|l| l.starts_with("## ")).collect()
    }

    /// What only an earlier run saw is still in the report, marked and dated, and hands nothing
    /// over; what this run saw again reads as always.
    #[tokio::test]
    async fn a_reopened_engagement_marks_old_data_and_hands_over_only_what_was_seen_again() {
        use crate::engagement::{recall, reopen};
        let (_d, s) = store();
        let eng = seed_lab(&s).await;
        let before = load(&s, eng).await.unwrap();
        assert!(!before.handoffs.is_empty() && before.recall.is_none());
        let seed: IpAddr = "172.30.77.10".parse().unwrap();
        s.write(move |c| {
            let assets = recall::load_one(c, eng, None)?.assets;
            let r = reopen::Reopen { now: NOW + 240 * 86_400, seed: recall::SeedKey { ip: seed, name: None }, scope: Default::default(), assets, why: "172.30.77.10 is one of its hosts".into() };
            reopen::reopen(c, eng, &r)
        })
        .await
        .unwrap();
        let d = load(&s, eng).await.unwrap();
        assert_eq!((d.handoffs.len(), d.old_handoffs.len()), (0, before.handoffs.len()));
        assert_eq!((d.services.len(), d.creds.len(), d.vulns.len()), (before.services.len(), before.creds.len(), before.vulns.len()), "all its data is back");
        let md = report::render(&d, HuntStatus::derive(&d), NOW + 240 * 86_400);
        assert_eq!(headings(&md), SECTIONS.iter().filter(|h| **h != "## Pending approvals").copied().collect::<Vec<_>>(), "questions about old lane runs are closed");
        assert!(md.contains("**COMPLETE**"), "nothing from before is still open");
        for needle in ["- Reopened: ", "(172.30.77.10 is one of its hosts)", "Ready for wbird: nothing from this run", "- Known from an earlier run and not tested in this one: ", "**Known from an earlier run (not tested in this one)**", "| earlier run, 2026-", "- from an earlier run, last seen 2026-", "0 in scope"] {
            assert!(md.contains(needle), "{} missing:\n{}", needle, md);
        }
        assert!(!md.contains("recalled:") && !md.contains("recalled_lead:") && !md.contains("recalled\\_"), "the marker itself is never shown");
        let b = wbird::bundle(&d, HuntStatus::derive(&d), NOW);
        assert!(b.hosts.iter().all(|h| !h.authorized) && !b.hosts.is_empty(), "{:?}", b.hosts);
        assert!(b.handoffs.is_empty() && b.services.is_empty());

        // the seed is seen again: it is current, the rest stays old
        let again = crate::engagement::tests::fixtures::rec(Fact::Host(crate::fact::model::Host { ip: seed, provider: None, cdn: false }));
        s.upsert_facts(eng, vec![again]).await.unwrap();
        let d = load(&s, eng).await.unwrap();
        assert_eq!(d.seed().as_deref(), Some("172.30.77.10"));
        let b = wbird::bundle(&d, HuntStatus::derive(&d), NOW);
        assert_eq!(b.hosts.iter().filter(|h| h.authorized).map(|h| h.ip.as_str()).collect::<Vec<_>>(), vec!["172.30.77.10"]);
        assert_eq!(reason_words("recalled:third_party:provider:aws"), "earlier run: third party, provider:aws");
        assert_eq!(reason_words("seed"), "seed");
    }

    #[tokio::test]
    async fn a_possible_match_is_named_in_the_report() {
        let (_d, s) = store();
        let eng = s.create_engagement(None).await.unwrap();
        s.write(move |c| Ok(c.execute("INSERT INTO meta(key, value) VALUES(?1, ?2)", rusqlite::params![crate::engagement::recall::possible_key(eng), r#"["possible match #7 acme: 192.168.1.10 is one of its hosts"]"#])?)).await.unwrap();
        let d = load(&s, eng).await.unwrap();
        assert!(report::render(&d, HuntStatus::derive(&d), NOW).contains("- New engagement, possible match \\#7 acme: 192.168.1.10 is one of its hosts. To hunt in that one: `--engagement <id>`."));
    }

    #[tokio::test]
    async fn lab_report_and_bundle_from_a_seeded_store() {
        let (_d, s) = store();
        let eng = seed_lab(&s).await;
        // operator notes come through the teach API; only the matching one is shown
        s.write(|c| crate::commands::teach::add_note(c, "vsftpd 2.3.4", "backdoor: a USER ending in :) opens a shell on 6200; do it by hand", NOW)).await.unwrap();
        s.write(|c| crate::commands::teach::add_note(c, "openssh 7.2", "user enum, CVE-2018-15473", NOW)).await.unwrap();
        let mut data = load(&s, eng).await.unwrap();
        let hosts = "127.0.0.1 localhost\n# >>> beskar:1 >>>\n172.30.77.10 www.forge.lab forge.lab\n# <<< beskar <<<\n";
        data.hosts_block = Some(("/etc/hosts".into(), hosts_block(hosts, eng)));
        let status = HuntStatus::derive(&data);
        assert_eq!(status, HuntStatus::Done(DoneStatus::WaitingForApproval { pending: 3 }));
        let md = report::render(&data, status, NOW);

        assert_eq!(headings(&md), SECTIONS, "every section, in order, and nothing else");
        assert!(md.starts_with("# amban2 dossier: 172.30.77.10 — engagement #1 \"forge-lab\", loud, 2026-12-19 20:40 UTC\n"));
        let status_at = md.find("## Status").unwrap();
        assert!(md[status_at..].starts_with("## Status\n\n**WAITING FOR APPROVAL (3)**"), "status first");
        // each finding names its lane, its exact argv and its raw output path
        let findings = &md[md.find("## Findings").unwrap()..md.find("## Vulnerabilities").unwrap()];
        assert!(findings.contains("### 1. CRITICAL · 172.30.77.30:21/tcp"));
        assert!(findings.contains("- command: `trufflehog filesystem /home/kali/.local/share/beskar/loot/1/"));
        assert_eq!(findings.matches("- command: ").count(), findings.matches("### ").count());
        assert_eq!(findings.matches("- raw output: ").count(), findings.matches("### ").count());
        // negatives and failures are recorded
        let tried = &md[md.find("## Everything we tried").unwrap()..];
        for needle in ["| `web-nuclei` |", "| negative |", "| failed |", "earlier attempt of #", "| skipped |", "| waiting\\_approval |", "| ready\\_for\\_wbird |"] {
            assert!(tried.contains(needle), "{} missing from Everything we tried", needle);
        }
        // the secret never appears; its redacted form does
        assert!(!md.contains("Anvil#Deploy2026"));
        assert!(md.contains("`Anvi…(16 chars)`"));
        assert!(md.contains("- `172.30.77.10 www.forge.lab forge.lab`"), "the /etc/hosts block");
        assert!(md.contains("- `vsftpd 2.3.4`: backdoor: a USER ending in :) opens a shell on 6200; do it by hand (matches 172.30.77.30)"));
        assert!(!md.contains("openssh 7.2"), "a note that matches nothing stays out");
        assert!(md.contains("`vuln_meta` (1 run)"), "vulnx is the only lane with egress");
        assert!(md.contains("Services contacted besides the targets: api.securitycontext.com"));
        insta::assert_snapshot!("lab_report", md);

        let json = wbird::to_json(&wbird::bundle(&data, status, NOW));
        assert!(!json.contains("Anvil#Deploy2026"), "no secret in the bundle");
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["schema"], "beskar.wbird/1");
        assert_eq!(v["engagement"], serde_json::json!({ "id": eng, "label": "forge-lab", "exported": "2026-12-19T20:40:00Z", "status": "waiting_for_approval" }));
        assert_eq!(v["relay_targets"], serde_json::json!(["172.30.77.20"]));
        assert_eq!(v["handoffs"], serde_json::json!([{ "subject": "172.30.77.20", "reason": "password" }]));
        assert_eq!(v["naming_convention"], serde_json::json!({ "pattern": "single_token", "confidence": 0.33, "basis": 3 }));
        let cdn = v["hosts"].as_array().unwrap().iter().find(|h| h["ip"] == "172.30.79.10").unwrap();
        assert_eq!((&cdn["scope"], &cdn["authorized"], &cdn["provider"]), (&serde_json::json!("third_party"), &serde_json::json!(false), &serde_json::json!("fastedge-cdn")));
        insta::assert_snapshot!("lab_wbird", json);
    }

    #[tokio::test]
    async fn every_wbird_field_is_populated_from_a_seeded_store() {
        let (_d, s) = store();
        let lab = seed_lab(&s).await;
        let ad = seed_ad(&s).await;
        let bundle_of = |eng: i64| {
            let s = s.clone();
            async move {
                let data = load(&s, eng).await.unwrap();
                serde_json::from_str::<serde_json::Value>(&wbird::to_json(&wbird::bundle(&data, HuntStatus::derive(&data), NOW))).unwrap()
            }
        };
        let (v_ad, v_lab) = (bundle_of(ad).await, bundle_of(lab).await);
        let mut keys: Vec<&str> = v_ad.as_object().unwrap().keys().map(String::as_str).collect();
        let mut want = FIELDS.to_vec();
        keys.sort_unstable();
        want.sort_unstable();
        assert_eq!(keys, want, "exactly these fields");
        // the AD engagement alone fills every top-level field
        for k in FIELDS {
            let x = &v_ad[*k];
            let filled = match x {
                serde_json::Value::Null => false,
                serde_json::Value::Array(a) => !a.is_empty(),
                serde_json::Value::Object(o) => !o.is_empty(),
                serde_json::Value::String(s) => !s.is_empty(),
                _ => true,
            };
            assert!(filled, "{} is empty", k);
        }
        // and every sub-field is set in at least one of the two engagements
        for k in FIELDS {
            let items: Vec<&serde_json::Value> = [&v_ad[*k], &v_lab[*k]].into_iter().flat_map(|x| x.as_array().map(|a| a.iter().collect()).unwrap_or_else(|| vec![x])).collect();
            let Some(first) = items.iter().find_map(|i| i.as_object()) else { continue };
            for sub in first.keys() {
                assert!(items.iter().any(|i| !i[sub].is_null()), "{}.{} is never set", k, sub);
            }
        }
        assert_eq!(v_ad["naming_convention"], serde_json::json!({ "pattern": "flast", "confidence": 1.0, "basis": 5 }));
        assert_eq!(v_ad["relay_targets"], serde_json::json!(["10.129.100.11"]));
        assert_eq!(v_ad["dcs"][0]["ports"], serde_json::json!([53, 88, 135, 389, 445, 636, 3268, 5985]));
        assert_eq!(
            v_ad["smb"],
            serde_json::json!([
                { "host": "10.129.100.10", "port": 445, "signing_required": true, "smbv1": false },
                { "host": "10.129.100.11", "port": 445, "signing_required": false, "smbv1": true }
            ])
        );
        assert_eq!(v_ad["pending_approvals"][0]["kind"], "scope_unlinked");
        let stray = v_ad["hosts"].as_array().unwrap().iter().find(|h| h["ip"] == "10.129.100.50").unwrap();
        assert_eq!(stray["authorized"], false, "a host waiting for approval is not wbird's yet");
        let hit = &v_ad["default_cred_hits"][0];
        assert_eq!((&hit["service"], &hit["principal"]), (&serde_json::json!("tomcat"), &serde_json::json!("tomcat")));
        assert!(!hit["evidence"].as_str().unwrap().contains("s3cret"), "secrets are scrubbed from evidence");
        insta::assert_snapshot!("ad_wbird", wbird::to_json(&wbird::bundle(&load(&s, ad).await.unwrap(), HuntStatus::Done(DoneStatus::Complete), NOW)));
        let mut data = load(&s, ad).await.unwrap();
        data.hosts_block = Some(("/etc/hosts".into(), Vec::new()));
        let md = report::render(&data, HuntStatus::derive(&data), NOW);
        assert!(md.contains("Naming convention: `flast` (confidence 1.00, from 5 users with a two-word display name)."));
        assert!(!md.contains("Backup2026!") && !md.contains("s3cret"), "both secrets are redacted");
        insta::assert_snapshot!("ad_report", md);
    }

    #[tokio::test]
    async fn the_finisher_writes_report_and_bundle_into_the_engagement_loot_dir() {
        let (d, s) = store();
        let eng = seed_lab(&s).await;
        let hosts = d.path().join("hosts");
        std::fs::write(&hosts, format!("127.0.0.1 localhost\n# >>> beskar:{} >>>\n172.30.77.10 www.forge.lab\n# <<< beskar <<<\n", eng)).unwrap();
        let fin = ReportFinisher::new(s.clone()).with_hosts_file(Some(hosts));
        let dir = d.path().join("loot").join(eng.to_string());
        assert_eq!(fin.engagement_dir(eng), dir);
        let out = fin.finish(eng, &DoneStatus::WaitingForApproval { pending: 3 }).await.unwrap();
        assert_eq!(out, FinishedOutputs { report_md: Some(dir.join("report.md")), wbird_json: Some(dir.join("wbird.json")) });
        let md = std::fs::read_to_string(dir.join("report.md")).unwrap();
        assert_eq!(headings(&md), SECTIONS);
        assert!(md.contains("**WAITING FOR APPROVAL (3)**"));
        assert!(md.contains("- `172.30.77.10 www.forge.lab`"), "the block from the hosts file");
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("wbird.json")).unwrap()).unwrap();
        assert_eq!(v["engagement"]["status"], "waiting_for_approval");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for f in ["report.md", "wbird.json"] {
                assert_eq!(std::fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777, 0o600, "{}", f);
            }
        }
        // finishing again replaces both files, and leaves no temp file behind
        fin.finish(eng, &DoneStatus::Cancelled).await.unwrap();
        assert!(std::fs::read_to_string(dir.join("report.md")).unwrap().contains("**CANCELLED**"));
        let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, vec!["report.md", "wbird.json"]);
        assert!(matches!(fin.finish(4242, &DoneStatus::Complete).await, Err(FinishError::Store(_))));
    }

    #[tokio::test]
    async fn status_is_derived_from_the_store_when_no_supervisor_says() {
        let (_d, s) = store();
        let empty = s.create_engagement(None).await.unwrap();
        let data = load(&s, empty).await.unwrap();
        assert_eq!(HuntStatus::derive(&data), HuntStatus::Done(DoneStatus::Complete));
        let md = report::render(&data, HuntStatus::derive(&data), NOW);
        assert!(md.starts_with(&format!("# amban2 dossier: no target yet — engagement #{}, no lanes run,", empty)));
        assert_eq!(headings(&md), SECTIONS.iter().copied().filter(|s| *s != "## Pending approvals").collect::<Vec<_>>());

        let mut x = Seeder::new(&s, "running").await;
        let h = x.put("", "", "", None, "seed", vec![f(host("10.0.0.5", None), ScopeStatus::InScope, "seed", 0)]).await[0];
        x.parked("tcp-sweep-loud", h, LaneState::Running, "").await;
        x.parked("svc-version", h, LaneState::Pending, "").await;
        let data = load(&s, x.eng).await.unwrap();
        assert_eq!(HuntStatus::derive(&data), HuntStatus::Unfinished { open: 2 });
        assert!(report::render(&data, HuntStatus::derive(&data), NOW).contains("**UNFINISHED**: 2 lane runs have not reached an end state"));

        let wires: Vec<&str> = [
            HuntStatus::Done(DoneStatus::Complete),
            HuntStatus::Done(DoneStatus::WaitingForApproval { pending: 1 }),
            HuntStatus::Done(DoneStatus::BudgetExhausted),
            HuntStatus::Done(DoneStatus::Cancelled),
            HuntStatus::Unfinished { open: 1 },
        ]
        .iter()
        .map(|s| s.wire())
        .collect();
        assert_eq!(wires, vec!["complete", "waiting_for_approval", "budget_exhausted", "cancelled", "unfinished"]);
        assert!(matches!(load(&s, 4242).await, Err(StoreError::Db(_))));
    }

    /// Outside code spans, every `<` `>` `[` `]` `~` and every `&` that could start an entity is
    /// escaped; code spans close; table rows keep their column count; nothing hidden survives.
    fn assert_inert(md: &str) {
        assert!(!md.chars().any(|c| (c.is_control() && c != '\n') || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')), "a hidden character survived");
        let mut table_pipes: Option<usize> = None;
        for line in md.lines() {
            let chars: Vec<char> = line.chars().collect();
            let mut pipes = 0;
            let mut i = 0;
            while i < chars.len() {
                let c = chars[i];
                if c == '\\' && i + 1 < chars.len() && chars[i + 1].is_ascii_punctuation() {
                    i += 2;
                    continue;
                }
                if c == '`' {
                    let n = chars[i..].iter().take_while(|c| **c == '`').count();
                    let mut j = i + n;
                    let mut closed = false;
                    while j < chars.len() {
                        if chars[j] == '`' {
                            let m = chars[j..].iter().take_while(|c| **c == '`').count();
                            if m == n {
                                closed = true;
                                j += m;
                                break;
                            }
                            j += m;
                        } else {
                            j += 1;
                        }
                    }
                    assert!(closed, "unclosed code span in {:?}", line);
                    // GFM still splits table cells on an unescaped pipe inside a code span
                    pipes += chars[i..j].windows(2).filter(|w| w[1] == '|' && w[0] != '\\').count();
                    i = j;
                    continue;
                }
                assert!(!"<>[]~".contains(c), "unescaped {:?} in {:?}", c, line);
                if c == '&' {
                    assert!(chars.get(i + 1) == Some(&' '), "unescaped & in {:?}", line);
                }
                if c == '|' {
                    pipes += 1;
                }
                i += 1;
            }
            if line.starts_with('|') {
                match table_pipes {
                    None => table_pipes = Some(pipes),
                    Some(n) => assert_eq!(pipes, n, "a table row lost its shape: {:?}", line),
                }
            } else {
                table_pipes = None;
            }
        }
    }

    #[tokio::test]
    async fn target_controlled_strings_cannot_inject_markdown_html_or_escapes() {
        let (_d, s) = store();
        let corpus = report::INJECTION_CORPUS;
        let mut x = Seeder::new(&s, "<b>pwn</b> | # x ![a](b)").await;
        let ip = "10.0.0.5";
        let h = x.put("", "", "", None, "seed", vec![f(host(ip, None), ScopeStatus::InScope, "seed", 0)]).await[0];
        let mut facts = Vec::new();
        for (i, evil) in corpus.iter().enumerate() {
            let (i, evil): (u16, &str) = (i as u16, evil);
            facts.push(inside(
                Fact::WebRoot(WebRoot {
                    base_url: format!("http://10.0.0.5:{}", 8000 + i),
                    ip: ip.parse().unwrap(),
                    port: 8000 + i,
                    hostname: None,
                    status: Some(200),
                    title: Some(evil.to_string()),
                    page: None, redirect_target: Some(evil.to_string()),
                    reach: Reach::Direct,
                }),
                0,
            ));
            facts.push(inside(super::fixtures::share(ip, &format!("s{}{}", i, evil), ShareAccess::Read, evil, &[evil]), 0).ev(evil));
            facts.push(inside(super::fixtures::vuln(ip, 8000 + i, evil, &format!("R-{}{}", i, evil), evil, &[evil], Severity::High, true, Some(evil), Some(0.5)), 0));
            facts.push(inside(super::fixtures::user(&format!("u{}{}", i, evil), "corp.htb", Some(evil), evil), 0));
            facts.push(inside(super::fixtures::misconfig(ip, Some(8000 + i), &format!("k{}{}", i, evil), evil), 0).ev(evil));
            facts.push(inside(super::fixtures::cred(ip, evil, &format!("p{}{}", i, evil), &format!("secret{}{}", i, evil), CredKind::Password), 0).ev(evil));
        }
        let argv = ["tool", "<img src=x>", "a|b", "`x`", "\x1b[31m"];
        let evidence = corpus.join(" ");
        let r = super::fixtures::Run { state: LaneState::Failed, reason: corpus[0], ..run("evil-lane", h, ip, Some(80), "tool", "p", &argv, Classification::Finding, 1.0, &evidence) };
        facts.push(inside(super::fixtures::svc(ip, 80, "http", corpus[0], corpus[1], &[]), 0));
        let ids = x.run(r, facts).await;
        let note = corpus.join(" ");
        s.write(move |c| crate::commands::teach::add_note(c, "http", &note, NOW)).await.unwrap();
        for (i, evil) in corpus.iter().enumerate() {
            // one pending approval per fact and kind (approvals_once)
            x.approval(ApprovalKind::Llm, Some(ids[6 * i]), None, evil, evil, Some(&["nmap", evil])).await;
        }
        let mut data = load(&s, x.eng).await.unwrap();
        data.hosts_block = Some(("/etc/hosts".into(), corpus.iter().map(|s| s.to_string()).collect()));
        let md = report::render(&data, HuntStatus::derive(&data), NOW);
        assert_inert(&md);
        assert_eq!(headings(&md), SECTIONS);
        assert!(md.contains("## Operator notes\n\n- `http`: "), "the hostile note is shown, escaped");
        let json = wbird::to_json(&wbird::bundle(&data, HuntStatus::derive(&data), NOW));
        assert!(!json.chars().any(|c| c.is_control() && c != '\n'), "the bundle escapes control characters");
        serde_json::from_str::<serde_json::Value>(&json).unwrap();
    }

    #[test]
    fn hosts_block_reads_only_this_engagements_markers() {
        let text = "127.0.0.1 localhost\r\n# >>> beskar:12 >>>\r\n10.0.0.9 other.htb\r\n# <<< beskar <<<\n# >>> beskar:1 >>>\n172.30.77.10 www.forge.lab forge.lab\n\n172.30.77.20 files.forge.lab\n# <<< beskar <<<\n10.0.0.1 after\n";
        assert_eq!(hosts_block(text, 1), vec!["172.30.77.10 www.forge.lab forge.lab", "172.30.77.20 files.forge.lab"]);
        assert_eq!(hosts_block(text, 12), vec!["10.0.0.9 other.htb"]);
        assert!(hosts_block(text, 2).is_empty());
        assert!(hosts_block("#>>> beskar:1 >>>\nx\n", 1).is_empty(), "markers are exact");
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("hosts");
        let mut data = EngagementData { eng: 1, ..EngagementData::default() };
        data.set_hosts_block(&p);
        assert_eq!(data.hosts_block, None, "an unreadable file is not an empty block");
        std::fs::write(&p, text).unwrap();
        data.set_hosts_block(&p);
        assert_eq!(data.hosts_block.as_ref().map(|b| b.1.len()), Some(2));
    }

    #[test]
    fn secrets_are_redacted_everywhere() {
        let cred = |secret: &str| CredRow { meta: Meta::default(), host: "10.0.0.5".into(), port: None, service: None, principal: "p".into(), secret: secret.into(), kind: "password".into() };
        let d = EngagementData { creds: vec![cred("Anvil#Deploy2026"), cred("Anvil#Deploy"), cred("admin")], ..EngagementData::default() };
        let r = Redactor::new(&d);
        assert_eq!(r.scrub("PASS=Anvil#Deploy2026 and Anvil#Deploy"), "PASS=Anvi…(16 chars) and Anvi…(12 chars)", "longest first");
        assert_eq!(r.scrub("admin:admin"), "admin:admin", "short vendor defaults are left in free text");
        assert_eq!(redact("Anvil#Deploy2026"), "Anvi…(16 chars)");
        assert_eq!(redact("s3cret"), "s3c…(6 chars)");
        assert_eq!(redact(""), "…(0 chars)");
    }

    #[test]
    fn smb_state_follows_the_evidence() {
        let svc = |host: &str| ServiceRow {
            meta: Meta::default(),
            host: host.into(),
            port: 445,
            proto: "tcp".into(),
            canon: "smb".into(),
            name: String::new(),
            product: String::new(),
            version: String::new(),
            extra: String::new(),
            tunnel: String::new(),
            cpe: vec![],
            scripts: BTreeMap::new(),
            state: None,
        };
        let mut nse = svc("10.0.0.3");
        nse.scripts.insert("smb2-security-mode".into(), "3:1:1: Message signing enabled and required".into());
        let mut weak = svc("10.0.0.4");
        weak.scripts.insert("smb2-security-mode".into(), "3:1:1: Message signing enabled but not required".into());
        let d = EngagementData { services: vec![svc("10.0.0.2"), nse, weak], ..EngagementData::default() };
        let got: Vec<(Option<bool>, Option<bool>)> = d.smb().iter().map(|s| (s.signing_required, s.smbv1)).collect();
        assert_eq!(got, vec![(None, None), (Some(true), None), (Some(false), None)], "nothing checked → null; NSE says which");
    }
}
