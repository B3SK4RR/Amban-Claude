//! The scope engine: config and live exclusions, seeding, seed-chained org identity, the ordered `classify()`
//! decision list, subsidiaries, third-party lists, the endpoint check, approvals and the `/etc/hosts` actor.
//! The supervisor builds the config at hunt start (`ScopeSources::effective`, `save_snapshot`), classifies
//! new facts at ingest (all of them again when the org grows), and runs `endpoint(..)` before a lane.
pub mod classify;
pub mod denylist;
pub mod generic;
pub mod hosts;
pub mod operator_env;
pub mod org;
pub mod ranges;

pub use crate::fact::ScopeStatus;
pub use hosts::{ConflictSource, HoldReason, HostsHandle, HostsOutcome, HostsReq, Rejection};
pub use operator_env::OperatorEnv;
pub use org::OrgIdentity;

use crate::fact::model::{Fact, FactKind, Subject};
use crate::fact::store::{StoreError, StoreHandle, StoredFact};
use crate::fact::{validate, FactIndex};
use classify::{Approvals, Ctx, EndpointQuery, EndpointVerdict, Parts};
use denylist::Denylist;
use hosts::HostsPolicy;
use ipnet::IpNet;
use org::OrgChain;
use ranges::RangeSet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The effective scope configuration. Snapshotted into `scope_config.config_json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeConfig {
    /// explicit allow; empty = whole org of the seed
    pub entries: Vec<ScopeEntry>,
    /// explicit deny; always wins
    pub exclude: Vec<ScopeEntry>,
    /// VPN client pools / other networks never to touch
    pub operator_nets: Vec<IpNet>,
    /// Auto (default) | Confirm
    pub subsidiary_auto: SubsidiaryMode,
    /// default 8
    pub max_san_set: usize,
}

impl Default for ScopeConfig {
    fn default() -> ScopeConfig {
        ScopeConfig { entries: Vec::new(), exclude: Vec::new(), operator_nets: Vec::new(), subsidiary_auto: SubsidiaryMode::Auto, max_san_set: 8 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeEntry {
    Cidr(IpNet),
    Domain(String),
    /// `*.corp.com`
    Wildcard(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubsidiaryMode {
    #[default]
    Auto,
    Confirm,
}

/// What the TUI and report show about the scope at hunt start (`EngineEvent::HuntStarted`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeSummary {
    /// explicit entries, as typed; empty = "whole org of the seed"
    pub entries: Vec<String>,
    pub exclude: Vec<String>,
    /// operator addresses, attached networks and VPN client pools that are never touched
    pub never: Vec<String>,
}

/// One `classify()` result: the status and the step that decided it (`facts.scope_reason`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeDecision {
    pub status: ScopeStatus,
    pub reason: String,
}

// ---------------------------------------------------------------------------------------------
// Entries and config sources
// ---------------------------------------------------------------------------------------------

impl ScopeEntry {
    /// `10.0.0.0/8`, `10.129.100.177` (→ /32), `2001:db8::/32`, `corp.com`, `*.corp.com`.
    pub fn parse(s: &str) -> Result<ScopeEntry, String> {
        let t = s.trim().trim_end_matches('.');
        if t.is_empty() {
            return Err("empty scope entry".into());
        }
        if t.contains('/') {
            return t.parse::<IpNet>().map(|n| ScopeEntry::Cidr(n.trunc())).map_err(|_| format!("not a CIDR: {:?}", s));
        }
        if let Ok(ip) = t.parse::<IpAddr>() {
            return Ok(ScopeEntry::Cidr(IpNet::from(ip.to_canonical())));
        }
        if let Some(rest) = t.strip_prefix("*.") {
            return validate::domain(rest).map(|d| ScopeEntry::Wildcard(format!("*.{}", d))).map_err(|e| format!("not a wildcard domain: {:?} ({})", s, e.reason));
        }
        validate::domain(t).map(ScopeEntry::Domain).map_err(|e| format!("not a CIDR, IP or domain: {:?} ({})", s, e.reason))
    }

    /// Parse a comma-separated list (`--scope a,b,c`).
    pub fn parse_list(s: &str) -> Result<Vec<ScopeEntry>, String> {
        s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(ScopeEntry::parse).collect()
    }
}

impl fmt::Display for ScopeEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScopeEntry::Cidr(n) => write!(f, "{}", n),
            ScopeEntry::Domain(d) | ScopeEntry::Wildcard(d) => f.write_str(d),
        }
    }
}

fn push_unique<T: PartialEq>(v: &mut Vec<T>, x: T) {
    if !v.contains(&x) {
        v.push(x);
    }
}

impl ScopeConfig {
    /// `--scope` and `--exclude` values (each may be comma-separated).
    pub fn from_cli(scope: &[String], exclude: &[String]) -> Result<ScopeConfig, String> {
        let mut cfg = ScopeConfig::default();
        for s in scope {
            for e in ScopeEntry::parse_list(s)? {
                push_unique(&mut cfg.entries, e);
            }
        }
        for s in exclude {
            for e in ScopeEntry::parse_list(s)? {
                push_unique(&mut cfg.exclude, e);
            }
        }
        Ok(cfg)
    }

    /// Add everything `other` adds: entries, exclusions and operator nets are unions; `Confirm`
    /// wins over `Auto`; the smaller `max_san_set` wins. Nothing is ever removed.
    pub fn absorb(&mut self, other: &ScopeConfig) {
        for e in &other.entries {
            push_unique(&mut self.entries, e.clone());
        }
        for e in &other.exclude {
            push_unique(&mut self.exclude, e.clone());
        }
        for n in &other.operator_nets {
            push_unique(&mut self.operator_nets, *n);
        }
        if other.subsidiary_auto == SubsidiaryMode::Confirm {
            self.subsidiary_auto = SubsidiaryMode::Confirm;
        }
        self.max_san_set = self.max_san_set.min(other.max_san_set);
    }
}

/// A scope file (`--scope-file`, `~/.config/beskar/scope.toml`, `scope.d/<engagement>.toml`):
///
/// ```toml
/// scope = ["10.129.100.177/32", "box.htb"]
/// exclude = ["10.129.100.1"]
/// operator_nets = ["10.10.14.0/23"]
/// subsidiary_auto = "confirm"
/// max_san_set = 8
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScopeFile {
    pub scope: Vec<String>,
    pub exclude: Vec<String>,
    pub operator_nets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subsidiary_auto: Option<SubsidiaryMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_san_set: Option<usize>,
}

impl ScopeFile {
    /// `Ok(None)` when the file does not exist.
    pub fn load(path: &Path) -> Result<Option<ScopeFile>, String> {
        match std::fs::read_to_string(path) {
            Ok(t) => toml::from_str(&t).map(Some).map_err(|e| format!("{}: {}", path.display(), e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {}", path.display(), e)),
        }
    }

    /// Write via a temp file and rename, creating the directory.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let text = toml::to_string(self).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, format!("# beskar scope file; `beskar scope add|exclude` edits it\n{}", text))?;
        std::fs::rename(&tmp, path)
    }

    /// The config this file adds (validated).
    pub fn to_config(&self) -> Result<ScopeConfig, String> {
        let mut cfg = ScopeConfig::from_cli(&self.scope, &self.exclude)?;
        for n in &self.operator_nets {
            push_unique(&mut cfg.operator_nets, n.trim().parse::<IpNet>().map(|n| n.trunc()).map_err(|_| format!("operator_nets: not a CIDR: {:?}", n))?);
        }
        if let Some(m) = self.subsidiary_auto {
            cfg.subsidiary_auto = m;
        }
        cfg.max_san_set = self.max_san_set.unwrap_or(usize::MAX);
        Ok(cfg)
    }

    /// Add an allow entry; `false` when it was already there.
    pub fn add_scope(&mut self, e: &ScopeEntry) -> bool {
        add_text(&mut self.scope, e)
    }

    /// Add an exclusion; `false` when it was already there.
    pub fn add_exclude(&mut self, e: &ScopeEntry) -> bool {
        add_text(&mut self.exclude, e)
    }
}

fn add_text(list: &mut Vec<String>, e: &ScopeEntry) -> bool {
    let present = list.iter().any(|s| ScopeEntry::parse(s).ok().as_ref() == Some(e));
    if !present {
        list.push(e.to_string());
    }
    !present
}

/// Where the effective config comes from: the CLI flags, `--scope-file`, the operator-wide
/// `scope.toml` and the engagement's own `scope.d/<id>.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeSources {
    pub cli: ScopeConfig,
    pub scope_file: Option<PathBuf>,
    /// `~/.config/beskar` (`store::config_dir()`)
    pub config_dir: PathBuf,
    pub eng: i64,
}

impl ScopeSources {
    /// `<config>/scope.toml`
    pub fn operator_file(config_dir: &Path) -> PathBuf {
        config_dir.join("scope.toml")
    }

    /// `<config>/scope.d/<id>.toml`
    pub fn engagement_file(config_dir: &Path, eng: i64) -> PathBuf {
        config_dir.join("scope.d").join(format!("{}.toml", eng))
    }

    /// Every file, in the order they are read.
    pub fn files(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = self.scope_file.iter().cloned().collect();
        v.push(Self::operator_file(&self.config_dir));
        v.push(Self::engagement_file(&self.config_dir, self.eng));
        v
    }

    /// The effective config: the first hunt starts from the CLI flags; a reload or resume
    /// starts from the engagement's snapshot. Then every file's entries, exclusions and operator
    /// nets are added. Nothing is removed: an entry goes away only through an exclusion, and an
    /// exclusion is never lost. The built-in never-touch IPs stay, whatever a file says.
    pub fn effective(&self, snapshot: Option<&ScopeConfig>) -> Result<ScopeConfig, String> {
        let mut cfg = match snapshot {
            Some(s) => {
                let mut c = s.clone();
                c.absorb(&self.cli);
                c
            }
            None => self.cli.clone(),
        };
        for f in self.files() {
            if let Some(sf) = ScopeFile::load(&f)? {
                cfg.absorb(&sf.to_config()?);
            }
        }
        Ok(cfg)
    }
}

/// Snapshot the effective config into `scope_config`.
pub async fn save_snapshot(store: &StoreHandle, eng: i64, cfg: &ScopeConfig) -> Result<(), StoreError> {
    let json = serde_json::to_string(cfg)?;
    store
        .write(move |c| {
            c.execute(
                "INSERT INTO scope_config(engagement_id, config_json) VALUES(?1, ?2) ON CONFLICT(engagement_id) DO UPDATE SET config_json=excluded.config_json",
                rusqlite::params![eng, json],
            )?;
            Ok(())
        })
        .await
}

/// The engagement's snapshot, if it has one.
pub async fn load_snapshot(store: &StoreHandle, eng: i64) -> Result<Option<ScopeConfig>, StoreError> {
    let json: Option<String> = store
        .read(move |c| {
            use rusqlite::OptionalExtension;
            Ok(c.query_row("SELECT config_json FROM scope_config WHERE engagement_id=?1", [eng], |r| r.get(0)).optional()?)
        })
        .await?;
    match json {
        Some(j) => Ok(Some(serde_json::from_str(&j)?)),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------------------------

/// One fact whose decision changed in a re-classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeChange {
    pub fact_id: i64,
    pub kind: FactKind,
    pub subject: Subject,
    pub from: ScopeStatus,
    pub from_reason: String,
    pub to: ScopeDecision,
}

impl ScopeChange {
    /// A fact leaving InScope: cancel its running lanes (`scope_downgrade`), unclaim ready ones and
    /// remove its hosts entry.
    pub fn is_downgrade(&self) -> bool {
        self.from == ScopeStatus::InScope && self.to.status != ScopeStatus::InScope
    }

    pub fn is_upgrade(&self) -> bool {
        self.from != ScopeStatus::InScope && self.to.status == ScopeStatus::InScope
    }
}

/// The supervisor's scope state: config, operator environment and the seed-chained org identity.
#[derive(Clone, Debug)]
pub struct ScopeEngine {
    config: ScopeConfig,
    env: OperatorEnv,
    org: OrgIdentity,
    /// the seed identity `new` was given; `org` is re-derived from it
    base: OrgIdentity,
    chain: OrgChain,
    ranges: Option<Arc<RangeSet>>,
    denylist: Denylist,
    approvals: Approvals,
    endpoint_addrs: BTreeSet<IpAddr>,
    hosts_exceptions: BTreeSet<String>,
    offline: bool,
}

impl ScopeEngine {
    pub fn new(config: ScopeConfig, env: OperatorEnv, org: OrgIdentity) -> ScopeEngine {
        let chain = OrgChain { exact_domains: org.registrable_domains.clone(), ..OrgChain::default() };
        ScopeEngine {
            config,
            env,
            base: org.clone(),
            org,
            chain,
            ranges: None,
            denylist: Denylist::default(),
            approvals: Approvals::default(),
            endpoint_addrs: BTreeSet::new(),
            hosts_exceptions: BTreeSet::new(),
            offline: false,
        }
    }

    /// Use these provider ranges instead of the bundled ones (tests, `doctor`).
    pub fn with_ranges(mut self, ranges: RangeSet) -> ScopeEngine {
        self.ranges = Some(Arc::new(ranges));
        self
    }

    /// Add the runtime denylist (apt, LLM, proxy, interactsh hosts).
    pub fn with_denylist(mut self, denylist: Denylist) -> ScopeEngine {
        self.denylist = denylist;
        self
    }

    /// Addresses of beskar's own endpoints, which are never touched.
    pub fn with_endpoint_addrs(mut self, addrs: BTreeSet<IpAddr>) -> ScopeEngine {
        self.endpoint_addrs = addrs.into_iter().map(|a| a.to_canonical()).collect();
        self
    }

    /// `--offline`: the hosts actor writes only lab-suffix names.
    pub fn with_offline(mut self, offline: bool) -> ScopeEngine {
        self.offline = offline;
        self
    }

    pub fn config(&self) -> &ScopeConfig {
        &self.config
    }

    pub fn env(&self) -> &OperatorEnv {
        &self.env
    }

    /// The current (derived) org identity.
    pub fn org(&self) -> &OrgIdentity {
        &self.org
    }

    pub fn chain(&self) -> &OrgChain {
        &self.chain
    }

    pub fn approvals(&self) -> &Approvals {
        &self.approvals
    }

    fn ranges(&self) -> &RangeSet {
        match &self.ranges {
            Some(r) => r,
            None => ranges::bundled(),
        }
    }

    fn parts(&self) -> Parts<'_> {
        Parts { cfg: &self.config, env: &self.env, ranges: self.ranges(), denylist: &self.denylist, approvals: &self.approvals, endpoint_addrs: &self.endpoint_addrs }
    }

    /// A classification pass over `index` (memoised; build one per batch).
    pub fn ctx<'a>(&'a self, index: &'a FactIndex) -> Ctx<'a> {
        Ctx::new(self.parts(), &self.org, &self.chain, index)
    }

    pub fn classify(&self, fact: &StoredFact, index: &FactIndex) -> ScopeDecision {
        self.ctx(index).classify_fact(&fact.rec.fact)
    }

    /// The same for a fact that is not stored yet.
    pub fn classify_fact(&self, fact: &Fact, index: &FactIndex) -> ScopeDecision {
        self.ctx(index).classify_fact(fact)
    }

    pub fn classify_ip(&self, ip: IpAddr, index: &FactIndex) -> ScopeDecision {
        self.ctx(index).classify_ip(ip)
    }

    pub fn classify_name(&self, name: &str, index: &FactIndex) -> ScopeDecision {
        self.ctx(index).classify_name(name, false)
    }

    /// Re-derive the org identity from the seed and the index. `true` when it changed, in
    /// which case every fact must be re-classified.
    pub fn refresh_org(&mut self, index: &FactIndex) -> bool {
        let (org, chain) = classify::derive_org(self.parts(), &self.base, index);
        let changed = org != self.org || chain != self.chain;
        self.org = org;
        self.chain = chain;
        changed
    }

    /// Re-classify every fact in the index against its stored scope: refresh the org first,
    /// then return each fact whose status or reason changed. Facts may move in either direction.
    ///
    /// A lead from before the engagement was reopened (`store::RECALLED_LEAD`) moves only when
    /// this run decides it: in scope through this run's seed, scope or an approval, or out through
    /// an exclusion or a decline. Otherwise it stays as it is: nothing fires on it, and nobody is
    /// asked about it because it was once known.
    pub fn reclassify(&mut self, index: &FactIndex) -> Vec<ScopeChange> {
        self.refresh_org(index);
        let ctx = self.ctx(index);
        let mut out = Vec::new();
        for f in index.iter() {
            let to = ctx.classify_fact(&f.rec.fact);
            if f.recalled() && !decides_a_lead(&to) {
                continue;
            }
            if to.status != f.rec.scope || to.reason != f.scope_reason {
                out.push(ScopeChange { fact_id: f.id, kind: f.rec.fact.kind(), subject: f.rec.fact.subject(), from: f.rec.scope, from_reason: f.scope_reason.clone(), to });
            }
        }
        out
    }

    /// `EngineCmd::ReloadScope` and resume: the new effective config and a fresh
    /// `OperatorEnv`, then a full re-classification.
    pub fn reload(&mut self, config: ScopeConfig, env: OperatorEnv, index: &FactIndex) -> Vec<ScopeChange> {
        self.config = config;
        self.env = env;
        self.reclassify(index)
    }

    /// The operator approved a scope approval for this subject. Re-classify afterwards.
    pub fn approve(&mut self, subject: Subject) {
        self.approvals.declined.remove(&subject);
        self.approvals.approved.insert(subject);
    }

    /// The operator declined it: the subject becomes OutOfScope (`declined`).
    pub fn decline(&mut self, subject: Subject) {
        self.approvals.approved.remove(&subject);
        self.approvals.declined.insert(subject);
    }

    /// The operator approved a third-party IP for `scope = approved_third_party` lanes.
    pub fn approve_third_party(&mut self, ip: IpAddr) {
        self.approvals.third_party.insert(ip.to_canonical());
    }

    /// The operator approved a `HostsException` for this name.
    pub fn approve_hosts_exception(&mut self, name: &str) {
        if let Some(n) = org::canonical_name(name) {
            self.hosts_exceptions.insert(n);
        }
    }

    /// The endpoint check for one lane instance: every IP it connects to must be InScope,
    /// or an approved third party for `scope = approved_third_party`. A failure parks the instance
    /// on an `Endpoint` approval.
    pub fn endpoint(&self, q: &EndpointQuery<'_>, index: &FactIndex) -> EndpointVerdict {
        self.ctx(index).endpoint(q)
    }

    /// What the hosts actor needs to enforce its seed-org, denylist, scope and reserved-suffix checks.
    pub fn hosts_policy(&self, index: &FactIndex) -> HostsPolicy {
        let ctx = self.ctx(index);
        let mut in_scope = BTreeSet::new();
        for f in index.iter() {
            let pair = match &f.rec.fact {
                Fact::Resolution(r) => Some((r.name.clone(), r.ip)),
                Fact::Vhost(v) => Some((v.hostname.clone(), v.ip)),
                _ => None,
            };
            if let Some((name, ip)) = pair {
                if ctx.classify_fact(&f.rec.fact).status == ScopeStatus::InScope {
                    if let Some(n) = org::canonical_name(&name) {
                        in_scope.insert((n, ip.to_canonical()));
                    }
                }
            }
        }
        HostsPolicy {
            registrable_domains: self.org.registrable_domains.clone(),
            chain_domains: self.chain.exact_domains.clone(),
            resolver_domains: self.env.resolver_domains.clone(),
            extra_denylist: self.denylist.extra.clone(),
            in_scope,
            to_confirm: ctx.redirects_to_confirm(),
            approved_exceptions: self.hosts_exceptions.clone(),
            offline: self.offline,
        }
    }

    pub fn summary(&self) -> ScopeSummary {
        let mut never: Vec<String> = self.env.describe();
        never.extend(self.config.operator_nets.iter().map(|n| format!("{} (operator net)", n)));
        ScopeSummary {
            entries: self.config.entries.iter().map(|e| e.to_string()).collect(),
            exclude: self.config.exclude.iter().map(|e| e.to_string()).collect(),
            never,
        }
    }
}

/// Does this run's decision apply to a fact only an earlier run saw?
fn decides_a_lead(d: &ScopeDecision) -> bool {
    match d.status {
        ScopeStatus::InScope => true,
        ScopeStatus::OutOfScope => matches!(d.reason.as_str(), "excluded" | "declined"),
        ScopeStatus::ThirdParty => d.reason.starts_with(classify::APPROVED),
        ScopeStatus::PendingApproval => false,
    }
}

/// The hosts removals for facts that left InScope.
pub fn downgrade_requests(eng: i64, changes: &[ScopeChange], index: &FactIndex) -> Vec<HostsReq> {
    let mut names = BTreeSet::new();
    for c in changes.iter().filter(|c| c.is_downgrade()) {
        match index.get(c.fact_id).map(|f| &f.rec.fact) {
            Some(Fact::Resolution(r)) => {
                names.insert(r.name.to_ascii_lowercase());
            }
            Some(Fact::Vhost(v)) => {
                names.insert(v.hostname.to_ascii_lowercase());
            }
            Some(Fact::Hostname(h)) => {
                names.insert(h.fqdn.to_ascii_lowercase());
            }
            _ => {}
        }
    }
    names.into_iter().map(|name| HostsReq::Remove { eng, name }).collect()
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn entries_parse() {
        assert_eq!(ScopeEntry::parse("10.129.100.177").unwrap(), ScopeEntry::Cidr("10.129.100.177/32".parse().unwrap()));
        assert_eq!(ScopeEntry::parse("10.129.100.177/24").unwrap(), ScopeEntry::Cidr("10.129.100.0/24".parse().unwrap()));
        assert_eq!(ScopeEntry::parse("2001:db8::1").unwrap(), ScopeEntry::Cidr("2001:db8::1/128".parse().unwrap()));
        assert_eq!(ScopeEntry::parse(" Corp.COM. ").unwrap(), ScopeEntry::Domain("corp.com".into()));
        assert_eq!(ScopeEntry::parse("*.corp.com").unwrap(), ScopeEntry::Wildcard("*.corp.com".into()));
        for bad in ["", "corp", "10.0.0.0/33", "*.com x", "a b.com", "*."] {
            assert!(ScopeEntry::parse(bad).is_err(), "{:?}", bad);
        }
        assert_eq!(ScopeEntry::parse_list("10.0.0.1, box.htb,,*.box.htb").unwrap().len(), 3);
        assert_eq!(ScopeEntry::parse("*.corp.com").unwrap().to_string(), "*.corp.com");
    }

    #[test]
    fn files_and_effective_config() {
        let dir = tempfile::tempdir().unwrap();
        let cfgdir = dir.path().join("config");
        let scope_file = dir.path().join("my-scope.toml");
        std::fs::write(&scope_file, "scope = [\"172.30.77.0/24\"]\nexclude = [\"172.30.77.99\"]\noperator_nets = [\"10.10.14.0/23\"]\nmax_san_set = 4\n").unwrap();
        let cli = ScopeConfig::from_cli(&["10.129.100.177/32".into()], &[]).unwrap();
        let src = ScopeSources { cli: cli.clone(), scope_file: Some(scope_file.clone()), config_dir: cfgdir.clone(), eng: 7 };
        let eff = src.effective(None).unwrap();
        assert_eq!(eff.entries.len(), 2);
        assert_eq!(eff.exclude, vec![ScopeEntry::Cidr("172.30.77.99/32".parse().unwrap())]);
        assert_eq!(eff.operator_nets, vec!["10.10.14.0/23".parse::<IpNet>().unwrap()]);
        assert_eq!(eff.max_san_set, 4, "the smaller wins");
        assert_eq!(eff.subsidiary_auto, SubsidiaryMode::Auto);
        // unknown keys are an error, not silently ignored
        std::fs::write(&scope_file, "scop = [\"x\"]\n").unwrap();
        assert!(src.effective(None).is_err());
    }

    #[test]
    fn reload_only_adds_and_exclusions_are_never_lost() {
        let dir = tempfile::tempdir().unwrap();
        let cfgdir = dir.path().to_path_buf();
        let snapshot = ScopeConfig { exclude: vec![ScopeEntry::parse("10.0.0.66").unwrap()], ..ScopeConfig::default() };
        let src = ScopeSources { cli: ScopeConfig::default(), scope_file: None, config_dir: cfgdir.clone(), eng: 7 };
        // a per-engagement file adds an entry and an exclusion mid-hunt (S3, s4)
        let mut f = ScopeFile::default();
        assert!(f.add_scope(&ScopeEntry::parse("192.168.10.0/24").unwrap()));
        assert!(!f.add_scope(&ScopeEntry::parse("192.168.10.0/24").unwrap()), "no duplicates");
        assert!(f.add_exclude(&ScopeEntry::parse("192.168.10.1").unwrap()));
        f.save(&ScopeSources::engagement_file(&cfgdir, 7)).unwrap();
        let eff = src.effective(Some(&snapshot)).unwrap();
        assert_eq!(eff.entries, vec![ScopeEntry::parse("192.168.10.0/24").unwrap()]);
        assert_eq!(eff.exclude.len(), 2, "the snapshot's exclusion is kept: {:?}", eff.exclude);
        // engagement 8 sees none of engagement 7's file
        let other = ScopeSources { eng: 8, ..src.clone() };
        assert_eq!(other.effective(Some(&ScopeConfig::default())).unwrap(), ScopeConfig::default());
        // a Confirm anywhere wins
        let mut g = ScopeFile { subsidiary_auto: Some(SubsidiaryMode::Confirm), ..ScopeFile::default() };
        g.add_exclude(&ScopeEntry::parse("*.cdn.example.com").unwrap());
        g.save(&ScopeSources::operator_file(&cfgdir)).unwrap();
        let eff = src.effective(Some(&snapshot)).unwrap();
        assert_eq!(eff.subsidiary_auto, SubsidiaryMode::Confirm);
        assert_eq!(other.effective(Some(&ScopeConfig::default())).unwrap().exclude, vec![ScopeEntry::Wildcard("*.cdn.example.com".into())], "the operator-wide file applies to every engagement");
        // the file round-trips through TOML
        let back = ScopeFile::load(&ScopeSources::operator_file(&cfgdir)).unwrap().unwrap();
        assert_eq!(back, g);
    }

    #[tokio::test]
    async fn snapshot_round_trips_through_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = StoreHandle::open(&dir.path().join("beskar-v2.db")).unwrap();
        let eng = store.create_engagement(Some("scope".into())).await.unwrap();
        assert_eq!(load_snapshot(&store, eng).await.unwrap(), None);
        let cfg = ScopeConfig::from_cli(&["10.129.100.177/32,box.htb".into()], &["*.cdn.box.htb".into()]).unwrap();
        save_snapshot(&store, eng, &cfg).await.unwrap();
        assert_eq!(load_snapshot(&store, eng).await.unwrap(), Some(cfg.clone()));
        let mut cfg2 = cfg.clone();
        cfg2.subsidiary_auto = SubsidiaryMode::Confirm;
        save_snapshot(&store, eng, &cfg2).await.unwrap();
        assert_eq!(load_snapshot(&store, eng).await.unwrap(), Some(cfg2));
        let other = store.create_engagement(None).await.unwrap();
        assert_eq!(load_snapshot(&store, other).await.unwrap(), None);
    }
}
