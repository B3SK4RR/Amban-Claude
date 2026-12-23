//! Every shared type exists at its documented shape and can be constructed. Data types are built field by
//! field, so a renamed or missing field breaks this file. Handles that only their owner can build are
//! checked through their constructors and compile-only functions that call every method.
use beskar::event::{self, ApprovalKind, DoneInfo, DoneStatus, EngineCmd, EngineEvent, EventSink, Line, OutputRing, RingHub, Tally};
use beskar::exec::child::{self, LaneDir, LaneDirState, SpawnSpec};
use beskar::exec::procs::ProcRegistry;
use beskar::fact::model::*;
use beskar::fact::store::{
    ApprovalRow, ApprovalState, FactQuery, LaneClaim, LaneRunRow, LessonHit, NewApproval, Novelty, RunEnd, RunRow, RunStart, StoreError, StoreHandle, StoredFact,
    UpsertResult,
};
use beskar::fact::validate::{self, Validator};
use beskar::fact::FactIndex;
use beskar::install_coord::{ArgvEdit, Fix, InstallCoord, InstallError, InstallPlan, TryUpdate};
use beskar::lane::model::*;
use beskar::lane::render::{RenderCtx, RenderError};
use beskar::lane::trigger::EvalCtx;
use beskar::lane::{internal, loader};
use beskar::net::endpoints;
use beskar::parse::{self, Captured, ExitStatusKind, ParseCtx};
use beskar::sched::control;
use beskar::sched::finisher::{FinishError, FinishedOutputs, Finisher};
use beskar::sched::profile::Permits;
use beskar::sched::{Admission, BatchCollector, Budgets, Classification, FixRequest, LaneOutcome, LaneState, ParkedInstance, ReadyInstance, Supervisor, SupervisorDeps};
use beskar::scope::hosts::{HostsConfig, HostsError};
use beskar::scope::*;
use beskar::tools::profile::{Fragments, ProxyStyle, ToolProfile};
use beskar::tools::PkgManager;
use beskar::tui::anim::fx::{FrameStats, Fx, FxHandle, FxKind, Quality};
use beskar::tui::caps::{Caps, ColorTier, GlyphTier};
use beskar::tui::msg::Msg;
use beskar::tui::theme::{Role, Theme, Token as PaletteToken};
use beskar::update::{InstallRecord, UpdateError, UpdateInfo};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use strum::IntoEnumIterator;

fn ip() -> IpAddr {
    "10.129.100.177".parse().unwrap()
}

fn prov() -> Provenance {
    Provenance { lane_id: "web-probe".into(), parser: "httpx_jsonl".into(), tool: "httpx".into(), run_id: Some(7), evidence: "301 → http://box.htb/".into(), ts: 1 }
}

fn record(fact: Fact) -> FactRecord {
    FactRecord { fact, prov: prov(), confidence: Confidence::Observed, depth: 0, scope: ScopeStatus::InScope }
}

fn stored(fact: Fact) -> StoredFact {
    StoredFact { id: 1, eng: 7, rec: record(fact), scope_reason: "explicit".into(), first_seen: 1, last_seen: 2 }
}

/// One fact of every kind, in `FactKind` order.
fn one_of_each() -> Vec<Fact> {
    let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
    vec![
        Fact::Host(Host { ip: ip(), provider: None, cdn: false }),
        Fact::Network(Network { cidr: "10.129.0.0/16".parse().unwrap(), via: "snmp".into() }),
        Fact::Port(Port { ip: ip(), port: 445, proto: Proto::Tcp, state: PortState::Open }),
        Fact::Service(Service {
            ip: ip(),
            port: 445,
            proto: Proto::Tcp,
            canon: "smb".into(),
            name: "microsoft-ds".into(),
            product: "Samba smbd".into(),
            version: "4".into(),
            extra: String::new(),
            tunnel: String::new(),
            cpe: set(&["cpe:/a:samba:samba:4"]),
            scripts: BTreeMap::from([("smb2-time".to_string(), "date: …".to_string())]),
            fingerprint: "smb|samba smbd|4|".into(),
        }),
        Fact::Hostname(Hostname { fqdn: "box.htb".into(), via: BTreeSet::from([HostnameSource::Redirect, HostnameSource::CertSan]) }),
        Fact::Resolution(Resolution { name: "box.htb".into(), ip: ip(), via: ResolveVia::Observed(HostnameSource::Redirect) }),
        Fact::DnsRecord(DnsRecord { name: "box.htb".into(), rtype: RType::Ns, value: "ns1.box.htb".into() }),
        Fact::Nameserver(Nameserver { domain: "box.htb".into(), ip: ip(), host: Some("ns1.box.htb".into()) }),
        Fact::Domain(Domain { name: "box.htb".into(), kind: DomainKind::Internal }),
        Fact::DomainInfo(DomainInfo { dns_name: "ironclad.htb".into(), netbios: Some("IRONCLAD".into()), sid: None, functional_level: None, forest: None, base_dn: None }),
        Fact::Vhost(Vhost { ip: ip(), port: 80, hostname: "box.htb".into() }),
        Fact::WebRoot(WebRoot {
            base_url: "http://box.htb:80".into(),
            ip: ip(),
            port: 80,
            hostname: Some("box.htb".into()),
            status: Some(200),
            title: Some("box".into()),
            page: None,
            redirect_target: None,
            reach: Reach::HostsBlock,
        }),
        Fact::Url(Url { url: "http://box.htb:80/login".into(), status: Some(200), kind: UrlKind::Form }),
        Fact::Tech(Tech { web_root: "http://box.htb:80".into(), name: "nginx".into(), version: Some("1.24".into()) }),
        Fact::Cert(Cert {
            sha256: "ab".repeat(32),
            served_by: BTreeSet::from([(ip(), 443)]),
            cn: Some("box.htb".into()),
            sans: set(&["box.htb", "www.box.htb"]),
            org: None,
            issuer: None,
            not_after: Some(1_900_000_000),
            self_signed: true,
        }),
        Fact::Ownership(Ownership { subject: "box.htb".into(), source: OwnSource::Rdap, org: Some("Acme".into()), asn: Some(64512), netblock: None }),
        Fact::Share(Share {
            ip: ip(),
            proto: ShareProto::Smb,
            name: "Public".into(),
            share_type: Some("Disk".into()),
            comment: None,
            access: ShareAccess::Read,
            via: Some("null".into()),
            entries_sample: vec!["notes.txt".into()],
            entry_count: Some(1),
        }),
        Fact::Loot(Loot { path: "/data/loot/7/12/files/notes.txt".into(), kind: LootKind::Text, origin: "smb://10.129.100.177/Public".into(), size: 42 }),
        Fact::User(User { principal: "jsmith".into(), domain: Some("ironclad.htb".into()), sources: set(&["rid_cycling"]), display_name: Some("John Smith".into()) }),
        Fact::PasswordPolicy(PasswordPolicy { ip: ip(), lockout_threshold: Some(5), lockout_window_min: Some(30), min_length: Some(7), complexity: Some(true) }),
        Fact::Vuln(Vuln {
            ip: ip(),
            port: Some(80),
            web_root: Some("http://box.htb:80".into()),
            source: "vulnx".into(),
            reference: "CVE-2021-41773".into(),
            title: "path traversal".into(),
            cves: set(&["CVE-2021-41773"]),
            severity: Severity::Critical,
            kev: true,
            poc: true,
            template: Some("CVE-2021-41773".into()),
            epss: Some(0.97),
        }),
        Fact::Cred(Cred { ip: ip(), service: Some("tomcat".into()), principal: "admin".into(), secret: "admin".into(), kind: CredKind::DefaultLogin }),
        Fact::Access(Access { ip: ip(), port: Some(21), principal: "anonymous".into(), level: "anonymous".into() }),
        Fact::AuthSurface(AuthSurface { ip: ip(), port: 5985, kind: "winrm".into(), detail: "ntlm".into() }),
        Fact::Misconfig(Misconfig { ip: ip(), port: Some(139), kind: "smb_signing_not_required".into(), detail: "signing:False".into() }),
        Fact::NtlmInfo(NtlmInfo { ip: ip(), port: 445, netbios_domain: "IRONCLAD".into(), dns_domain: "ironclad.htb".into(), dns_computer: "dc.ironclad.htb".into(), os_build: "".into() }),
        Fact::Dc(Dc { ip: ip(), domain: "ironclad.htb".into(), roles: set(&["kdc", "ldap"]), srv_evidence: set(&["_ldap._tcp.dc._msdcs.ironclad.htb"]) }),
        Fact::ClockSkew(ClockSkew { ip: ip(), skew_secs: 7 }),
        Fact::GeneratedFile(GeneratedFile { kind: "krb5_conf".into(), path: "/data/loot/7/12/files/krb5.conf".into() }),
        Fact::Handoff(Handoff { subject: "10.129.100.177:8080".into(), reason: HandoffReason::DefaultLogin, fact_id: 9 }),
        Fact::Unmatched(Unmatched { ip: ip(), port: 9999, proto: Proto::Tcp, canon: "unknown".into() }),
    ]
}

#[test]
fn every_fact_kind_has_exactly_one_variant_in_order() {
    let facts = one_of_each();
    let kinds: Vec<FactKind> = FactKind::iter().collect();
    assert_eq!(kinds.len(), 31);
    assert_eq!(facts.iter().map(Fact::kind).collect::<Vec<_>>(), kinds);
    // the `kind` column spelling
    assert_eq!(<&'static str>::from(FactKind::DnsRecord), "dns_record");
    assert_eq!(FactKind::from_str("web_root").unwrap(), FactKind::WebRoot);
    assert_eq!(FactKind::from_str("nameserver").unwrap(), FactKind::Nameserver);
}

#[test]
fn fact_records_and_provenance() {
    let r = record(one_of_each().remove(0));
    assert_eq!(r.depth, 0);
    assert!(Confidence::Observed > Confidence::Derived && Confidence::Derived > Confidence::Reported);
    assert_eq!(Confidence::Observed as u8, 2);
    assert_eq!(<&'static str>::from(ScopeStatus::PendingApproval), "pending_approval");
    assert!(ShareAccess::Unknown < ShareAccess::Listed && ShareAccess::Read < ShareAccess::ReadWrite);
    assert!(Severity::High < Severity::Critical);
    assert_eq!(Subject::Ip(ip()).to_string(), "ip:10.129.100.177");
    assert_eq!(Subject::Name("box.htb".into()).to_string(), "name:box.htb");
    assert_eq!(Subject::Domain("box.htb".into()).to_string(), "domain:box.htb");
    // inner structs carry snake_case enums in attrs (what lane clauses compare against)
    let share = serde_json::to_value(ShareAccess::ReadWrite).unwrap();
    assert_eq!(share, serde_json::json!("read_write"));
    let via = serde_json::to_value(ResolveVia::Observed(HostnameSource::CertSan)).unwrap();
    assert_eq!(via, serde_json::json!({ "observed": "cert_san" }));
    // attrs round-trip; garbage is a typed error
    let host = one_of_each().remove(0);
    assert_eq!(Fact::from_row(FactKind::Host, &host.to_attrs()), Ok(host));
    assert!(matches!(Fact::from_row(FactKind::Host, &serde_json::Value::Null), Err(FactError::BadAttrs { .. })));
}

#[test]
fn store_shapes() {
    assert!(StoreHandle::default_path().ends_with("beskar.db"), "the canonical store");
    let dir = tempfile::tempdir().unwrap();
    assert!(StoreHandle::open(&dir.path().join("beskar-v2.db")).is_ok(), "T1: the v2 store opens");

    let up = UpsertResult { fact_id: 1, novelty: Novelty::Changed { fields: vec!["product", "version"] }, scope: ScopeStatus::InScope, depth: 0 };
    assert_ne!(up.novelty, Novelty::New);
    assert_ne!(Novelty::Unchanged, Novelty::New);
    let sf = stored(one_of_each().remove(3));
    let q = FactQuery { eng: 7, kinds: vec![FactKind::Service], subject: Some(Subject::Ip(ip())), scopes: vec![ScopeStatus::InScope], after_id: Some(0), limit: Some(10), recalled: false };
    assert!(FactQuery::default().kinds.is_empty());
    let start = RunStart {
        eng: 7,
        target: "10.129.100.177".into(),
        port: Some(445),
        proto: Some(Proto::Tcp),
        lane_id: "smb-list-fallback".into(),
        lane_run_id: 12,
        fingerprint: "smb|samba smbd|4|".into(),
        risk: Risk::Safe,
        mode: Mode::Loud,
        parser: "smbclient_list".into(),
        why: "list shares".into(),
        argv: vec!["smbclient".into(), "-N".into(), "-g".into(), "-L".into(), "//10.129.100.177".into()],
        started: 1,
    };
    let end = RunEnd { status: Classification::Finding, evidence: "Disk|Public|".into(), exit_code: Some(0), secs: 1.5, output_path: "/data/loot/7/12".into() };
    let row = RunRow {
        id: 1,
        eng: 7,
        lane_id: start.lane_id.clone(),
        fingerprint: start.fingerprint.clone(),
        status: end.status,
        evidence: end.evidence.clone(),
        started: 1,
        output_path: end.output_path.clone(),
    };
    let claim = LaneClaim {
        eng: 7,
        lane_id: "smb-share-ls".into(),
        instance_key: "10.129.100.177|smb|public#ab12".into(),
        primary: "10.129.100.177|smb|public".into(),
        trigger_fact_id: 3,
        bound_fact_ids: vec![],
        mode: Mode::Loud,
        max_refires: 3,
    };
    let lr = LaneRunRow {
        id: 12,
        eng: 7,
        lane_id: claim.lane_id.clone(),
        instance_key: claim.instance_key.clone(),
        trigger_fact_id: 3,
        bound_fact_ids: vec![],
        mode: Mode::Stealth,
        gen: 0,
        state: LaneState::WaitingApproval,
        reason: String::new(),
        run_id: None,
        attempts: 0,
        queued: 1,
        started: None,
        finished: None,
    };
    let na = NewApproval {
        eng: 7,
        kind: ApprovalKind::Endpoint,
        fact_id: Some(3),
        lane_run_id: Some(12),
        batch_key: None,
        summary: "cdn: cloudflare 104.16.0.0/13".into(),
        evidence: String::new(),
        argv: None,
    };
    let ar = ApprovalRow {
        id: 1,
        eng: 7,
        kind: na.kind,
        fact_id: na.fact_id,
        lane_run_id: na.lane_run_id,
        batch_key: na.batch_key.clone(),
        summary: na.summary.clone(),
        evidence: na.evidence.clone(),
        argv: Some(vec!["nuclei".into()]),
        state: ApprovalState::Pending,
        created: 1,
        decided: None,
    };
    assert_eq!(<&'static str>::from(ar.state), "pending");
    let lesson = LessonHit { key: "service|smb|samba smbd".into(), lane_id: "smb-share-ls".into(), class: Classification::Finding, target: "10.129.100.177".into(), evidence: "Public".into() };
    let _ = (sf, q, row, lr, lesson);

    let mut idx = FactIndex::new();
    idx.insert(stored(one_of_each().remove(0)));
    assert!(idx.get(1).is_some() && idx.len() == 1, "T1: FactIndex holds what it is fed");
    let _ = (idx.of_kind(FactKind::Host), idx.of_subject(&Subject::Ip(ip())));

    assert_eq!(validate::check(Validator::Hostname, "Box.HTB.").as_deref(), Ok("box.htb"));
    assert_eq!(validate::check(Validator::Hostname, "box.htb\n1.2.3.4 evil").unwrap_err().validator, Validator::Hostname);
    // + `url`, `redis_key`
    assert_eq!(Validator::iter().count(), 13);
    assert_eq!(beskar::fact::sanitize::clean(b"\x1b]52;c;x\x07"), "");
}

/// Compile-only: every `StoreHandle` method with its documented signature.
#[allow(dead_code)]
async fn store_handle_signatures(s: &StoreHandle) {
    let _: Result<Vec<UpsertResult>, StoreError> = s.upsert_facts(7, vec![record(one_of_each().remove(0))]).await;
    let _: Result<(), StoreError> = s.set_scope(1, ScopeStatus::OutOfScope, "excluded").await;
    let _: Result<i64, StoreError> = s.begin_run(unreachable_value()).await;
    let _: Result<(), StoreError> = s.finish_run(1, unreachable_value()).await;
    let _: Result<Option<i64>, StoreError> = s.claim_lane_run(unreachable_value()).await;
    let _: Result<(), StoreError> = s.set_lane_state(1, LaneState::Done, "").await;
    let _: Result<Option<i64>, StoreError> = s.approval_open(unreachable_value()).await;
    let _: Result<ApprovalRow, StoreError> = s.approval_decide(1, true).await;
    let _: Result<(), StoreError> = s.bump_lesson(unreachable_value()).await;
    let _: Result<Vec<StoredFact>, StoreError> = s.query_facts(FactQuery::default()).await;
    let _: Result<Option<RunRow>, StoreError> = s.finished_run(1, "svc-version", "ssh|openssh|9.6p1|").await;
    let _: Result<Vec<beskar::fact::store::LaneRunRow>, StoreError> = s.lane_runs(7, &[LaneState::Pending, LaneState::Running]).await;
    let _: Result<Vec<ApprovalRow>, StoreError> = s.open_approvals(7).await;
    let _: StoreHandle = s.clone();
}

#[allow(dead_code)]
fn unreachable_value<T>() -> T {
    unreachable!("compile-only helper")
}

fn sample_lane() -> Lane {
    Lane {
        id: "smb-share-ls".into(),
        why: "List what a readable anonymous share actually contains".into(),
        tags: vec!["smb".into(), "share".into()],
        when: FactPat {
            fact: FactKind::Share,
            attrs: vec![
                AttrClause::Eq("proto".into(), serde_json::json!("smb")),
                AttrClause::In("access".into(), vec![serde_json::json!("listed"), serde_json::json!("read"), serde_json::json!("read_write")]),
                AttrClause::NotIn("name".into(), vec![serde_json::json!("IPC$")]),
                AttrClause::Any(vec![AttrClause::Exists("comment".into()), AttrClause::Absent("comment".into())]),
                AttrClause::Ne("share_type".into(), serde_json::json!("IPC")),
                AttrClause::Matches("name".into(), regex::Regex::new("^[A-Za-z$]+$").unwrap()),
                AttrClause::PortIn(vec![139, 445]),
            ],
            same_subject: false,
            same_identity: false,
        },
        requires: vec![Binding {
            pat: FactPat { fact: FactKind::Domain, attrs: vec![], same_subject: false, same_identity: false },
            bind: "domain".into(),
            for_each: true,
            max_bindings: 16,
        }],
        absent: vec![FactPat { fact: FactKind::Service, attrs: vec![], same_subject: true, same_identity: true }],
        fallback_for: Some(Fallback { lane: "tcp-sweep-loud".into(), on: vec![LaneState::Failed, LaneState::ToolUnavailable] }),
        for_each_attr: Some("cpe".into()),
        dedup_on: DedupOn::Host,
        key_attrs: vec!["access".into()],
        max_refires: 3,
        batch: Some(Batch { max: 256, window_ms: 1500, group_by: BatchGroup::Host }),
        modes: Modes { loud: true, stealth: true },
        risk: Risk::Safe,
        scope: ScopeReq::InScope,
        evidence: false,
        target: TargetKind::Bound("domain".into()),
        egress: Egress::None,
        needs_network: false,
        needs_root: false,
        needs_name_resolution: false,
        post_access: false,
        internal: false,
        class: ConcurrencyClass::Probe,
        proto: Proto::Tcp,
        pane: false,
        once: None,
        tool: "smbclient".into(),
        cmd: vec![
            Token::Lit("smbclient".into()),
            Token::Multi(MultiPh::ShareAuth),
            Token::Parts(vec![Part::Lit("//".into()), Part::Ph(Placeholder::Host), Part::Lit("/".into()), Part::Ph(Placeholder::Share)]),
            Token::Lit("-c".into()),
            Token::Lit("recurse ON; ls".into()),
        ],
        cmd_stealth: Some(vec![Token::Parts(vec![Part::Ph(Placeholder::Req { bind: "domain".into(), attr: "name".into() }), Part::Ph(Placeholder::Wl("vhosts".into()))])]),
        ok_exit: vec![0, 1],
        timeout: Duration::from_secs(120),
        artifact: Artifact::Stdout,
        parser: "smbclient_ls".into(),
        emits: vec![FactKind::Share],
        success_when: Some(ClassPred { emitted: vec![FactKind::Share], attrs: vec![AttrClause::In("access".into(), vec![serde_json::json!("read")])] }),
    }
}

#[test]
fn lane_shapes() {
    let lane = sample_lane();
    assert!(lane.modes.has(Mode::Stealth));
    assert_eq!(lane.target, TargetKind::Bound("domain".into()));
    let _ = [TargetKind::Host, TargetKind::WebRoot, TargetKind::Name, TargetKind::Dns, TargetKind::None];
    let _ = [Egress::VulnMeta, Egress::TargetOsint, Egress::Llm];
    let _ = [ConcurrencyClass::Nmap, ConcurrencyClass::Scanner, ConcurrencyClass::Fetch, ConcurrencyClass::Osint];
    let _ = [Artifact::File, Artifact::Dir];
    let _ = [Risk::Noisy, Risk::Intrusive];
    let _ = [ScopeReq::ApprovedThirdParty];
    let _ = [DedupOn::Trigger, DedupOn::Subject];
    let _ = [BatchGroup::None, BatchGroup::LaneDir];
    let singles = [
        Placeholder::HostUrl,
        Placeholder::SnmpTarget,
        Placeholder::Port,
        Placeholder::Proto,
        Placeholder::Scheme,
        Placeholder::Hostname,
        Placeholder::Domain,
        Placeholder::BaseUrl,
        Placeholder::Community,
        Placeholder::Cpe23,
        Placeholder::Out,
        Placeholder::LootDir,
        Placeholder::List,
    ];
    let multis = [
        MultiPh::Rate,
        MultiPh::Timing,
        MultiPh::Jitter,
        MultiPh::ScanType,
        MultiPh::Ua,
        MultiPh::Proxy,
        MultiPh::Ports,
        MultiPh::ShareAuthNxc,
        MultiPh::QueryTerms,
        MultiPh::Resolvers,
    ];
    assert_eq!((singles.len(), multis.len()), (13, 10));
    assert_eq!(Mode::from_str("stealth").unwrap(), Mode::Stealth);

    let set = LaneSet { lanes: vec![lane.clone()] };
    assert_eq!(set.len(), 1);
    assert!(toml::from_str::<toml::Table>(loader::BUILTIN).is_ok(), "lanes/default.toml must be valid TOML");
    assert!(loader::load_str(loader::BUILTIN).is_ok());
    assert!(internal::is_internal("llm-suggest") && !internal::is_internal("web-probe"));

    let ctx = EvalCtx { eng: 7, mode: Mode::Loud, max_depth: 6 };
    let up = UpsertResult { fact_id: 1, novelty: Novelty::New, scope: ScopeStatus::InScope, depth: 0 };
    assert!(beskar::lane::trigger::evaluate(&set, &ctx, &up, &FactIndex::new()).is_empty());
    let trig = stored(one_of_each().remove(16));
    assert!(beskar::lane::derive::derive(&trig, &FactIndex::new()).is_empty());
    let profile = ToolProfile::NONE;
    let rctx = RenderCtx {
        lane: &lane,
        mode: Mode::Loud,
        trigger: &trig,
        bound: &[],
        lane_dir: Path::new("/data/loot/7/12"),
        profile: &profile,
        proxy: None,
        effective_root: false,
        batch_inputs: &[],
        resolvers: &[],
    };
    assert_eq!(beskar::lane::render::render(&rctx).unwrap(), vec!["smbclient", "-N", "//10.129.100.177/Public", "-c", "recurse ON; ls"]);
    let _ = RenderError::InvalidInput { placeholder: "share".into(), reason: "starts with -".into() };
    let _ = RenderError::Skip("proxy_unsupported".into());
}

const PARSER_IDS: [&str; 46] = [
    "rustscan_grep",
    "naabu_jsonl",
    "nmap_xml",
    "nerva_json",
    "httpx_jsonl",
    "tlsx_jsonl",
    "testssl_json",
    "gowitness_jsonl",
    "katana_jsonl",
    "ferox_json",
    "ffuf_json",
    "ffuf_vhost_json",
    "nuclei_jsonl",
    "wpscan_json",
    "shortscan_json",
    "searchsploit_json",
    "vulnx_json",
    "dnsx_jsonl",
    "subfinder_jsonl",
    "crtsh_json",
    "rdap_json",
    "cymru_whois",
    "dig_text",
    "dig_axfr",
    "netexec_smb",
    "netexec_ldap",
    "netexec_nfs",
    "spider_plus_json",
    "smbclient_list",
    "smbclient_ls",
    "enum4linux_json",
    "ldif_rootdse",
    "ldif_users",
    "ssh_audit_json",
    "rsync_list",
    "snmp_walk",
    "redis_info",
    "trufflehog_json",
    "exiftool_json",
    "loot_scan",
    "generic_banner",
    "redis_scan",
    "redis_type",
    "redis_value",
    "http_fetch",
    "joomla_manifest",
];

#[test]
fn parser_registry_is_complete() {
    let reg = parse::registry();
    let want: BTreeSet<&str> = PARSER_IDS.into_iter().collect();
    let have: BTreeSet<&str> = reg.keys().copied().collect();
    assert_eq!(have, want);

    // A real capture: `out`/`err` exist in a lane dir. Parsers read the files, never the 1 MiB
    // `stdout_head`, so the head below must not matter.
    let lane = sample_lane();
    let trig = stored(one_of_each().remove(16));
    let ctx = ParseCtx { lane: &lane, trigger: &trig, bound: &[], mode: Mode::Loud, run_id: 1, batch_inputs: &[] };
    let tmp = tempfile::tempdir().unwrap();
    let dir = LaneDir::new(tmp.path(), 7, 12);
    std::fs::create_dir_all(dir.files()).unwrap();
    std::fs::write(dir.out(), b"").unwrap();
    std::fs::write(dir.err(), b"").unwrap();
    let out = Captured {
        exit: Some(0),
        status: ExitStatusKind::Exited,
        stdout_path: dir.out(),
        stderr_path: dir.err(),
        stdout_head: b"Disk|Public|\n".to_vec(),
        stderr_tail: Vec::new(),
        artifact_path: None,
    };
    let _ = [ExitStatusKind::Signaled, ExitStatusKind::TimedOut, ExitStatusKind::Cancelled, ExitStatusKind::SpawnFailed];
    // an empty output on a clean exit is `negative`, so no parser may invent a fact
    for id in PARSER_IDS {
        let facts = reg[id].parse(&ctx, &out);
        assert!(facts.is_empty(), "{}: empty output, yet {:?}", id, facts);
    }
    // and the registry reaches the real bodies: the same line in the stdout file is one share
    std::fs::write(dir.out(), b"Disk|Public|\n").unwrap();
    let facts = reg["smbclient_list"].parse(&ctx, &out);
    assert_eq!(facts.len(), 1, "{:?}", facts);
    assert!(matches!(&facts[0].fact, Fact::Share(s) if s.name == "Public" && s.ip == ip() && s.access == ShareAccess::Listed));
    assert_eq!((facts[0].prov.parser.as_str(), facts[0].prov.lane_id.as_str(), facts[0].prov.run_id), ("smbclient_list", lane.id.as_str(), Some(1)), "provenance is stamped");
}

#[test]
fn event_shapes() {
    assert!(ApprovalKind::RiskNoisy.bulk_ok());
    assert_eq!(ApprovalKind::iter().filter(|k| k.bulk_ok()).collect::<Vec<_>>(), vec![ApprovalKind::RiskNoisy]);
    assert_eq!(ApprovalKind::iter().count(), 11);
    assert_eq!(<&'static str>::from(ApprovalKind::HostsException), "hosts_exception");

    let cmds = [
        EngineCmd::Approve(1),
        EngineCmd::Decline(1),
        EngineCmd::ApproveAllNoisy,
        EngineCmd::CancelLane(1),
        EngineCmd::CancelAll,
        EngineCmd::ReloadScope,
        EngineCmd::Finish,
        EngineCmd::Quit,
    ];
    assert_eq!(cmds.len(), 8);

    let done = DoneInfo { engagement: 7, status: DoneStatus::WaitingForApproval { pending: 2 }, tally: Tally::default(), outputs: vec![], secs: 1.0, silent: None };
    let _ = [DoneStatus::Complete, DoneStatus::BudgetExhausted, DoneStatus::Cancelled];
    let events = vec![
        EngineEvent::HuntStarted { target: "10.129.100.177".into(), engagement: 7, profile: Mode::Loud, scope: ScopeSummary::default() },
        EngineEvent::FactDiscovered { fact_id: 1, kind: FactKind::Share, summary: "Public".into(), subject: "ip:10.129.100.177".into(), scope: ScopeStatus::InScope, lane_run: Some(12) },
        EngineEvent::ScopeChanged { fact_id: 1, from: ScopeStatus::PendingApproval, to: ScopeStatus::InScope, reason: "observed_on:10.129.100.177".into() },
        EngineEvent::LaneQueued { id: 12, lane: "smb-share-ls".into(), subject: "ip:10.129.100.177".into() },
        EngineEvent::LaneState { id: 12, state: LaneState::Running, reason: String::new(), secs: 0.0 },
        EngineEvent::LaneArgv { id: 12, argv: vec!["smbclient".into(), "-N".into(), "-L".into(), "//10.129.100.177".into()] },
        EngineEvent::Finding { id: 12, severity: Severity::Medium, lines: vec!["Public: read".into()] },
        EngineEvent::ReadyForWbird { subject: "10.129.100.177:8080".into(), reason: "default_login".into() },
        EngineEvent::ApprovalNeeded { id: 1, kind: ApprovalKind::Fix, summary: "pipx inject".into(), evidence: String::new(), argv: Some(vec!["pipx".into()]) },
        EngineEvent::ApprovalResolved { id: 1, approved: false },
        EngineEvent::HostsFileChanged { engagement: 7, added: vec![(ip(), "box.htb".into())], removed: vec![], conflicts: vec![] },
        EngineEvent::CapReached { kind: "hostname".into(), held: 3 },
        EngineEvent::Quiescent { pending: 2 },
        EngineEvent::Tally(Tally { ran: 13, findings: 4, infos: 5, negatives: 4, failed: 0, skipped: 0, declined: 0, running: 0, queued: 0, waiting_approval: 0 }),
        EngineEvent::Progress { id: 12, done: 1, total: None, unit: event::ProgressUnit::Lines },
        EngineEvent::UpdateAvailable { current: "a".into(), latest: "b".into() },
        EngineEvent::Done(done),
    ];
    assert_eq!(events.iter().filter(|e| e.is_lossy()).count(), 2);
    assert_eq!(event::ProgressUnit::iter().map(event::ProgressUnit::word).collect::<Vec<_>>(), vec!["lines", "files", "requests", "hosts"]);
    assert_eq!((event::EVENT_CHANNEL, event::CMD_CHANNEL), (1024, 64));

    let hub = RingHub::new();
    let ring: Arc<OutputRing> = hub.ring(12);
    ring.push(Line { text: "Disk|Public|".into(), err: false });
    assert_eq!(ring.snapshot(0), (1, vec![Line { text: "Disk|Public|".into(), err: false }]));
    let _ = (hub.wake(), hub.get(12), OutputRing::new(event::ring::RING_CAP, hub.wake()));
    hub.finish(12);

    let sinks: Vec<Arc<dyn EventSink>> = vec![
        Arc::new(event::test::TestSink::new(false)),
        Arc::new(event::plain::PlainSink::new(false)),
        Arc::new(event::tui::TuiSink::new(tokio::sync::mpsc::channel(event::EVENT_CHANNEL).0, Arc::new(RingHub::new()))),
    ];
    assert_eq!(sinks.iter().filter(|s| s.interactive()).count(), 1);
    assert_eq!(event::plain::parse_command("a 3"), Some(EngineCmd::Approve(3)));
}

struct NullFinisher;

#[async_trait::async_trait]
impl Finisher for NullFinisher {
    async fn finish(&self, _eng: i64, _status: &DoneStatus) -> Result<FinishedOutputs, FinishError> {
        Ok(FinishedOutputs::default())
    }
}

#[tokio::test]
async fn sched_shapes() {
    assert_eq!(LaneState::from_str("ready_for_wbird").unwrap(), LaneState::ReadyForWbird);
    assert_eq!(<&'static str>::from(LaneState::FailedTransient), "failed_transient");
    let states = [
        LaneState::Pending,
        LaneState::WaitingApproval,
        LaneState::Running,
        LaneState::Done,
        LaneState::ReadyForWbird,
        LaneState::Failed,
        LaneState::FailedTransient,
        LaneState::Cancelled,
        LaneState::Declined,
        LaneState::ToolUnavailable,
        LaneState::InvalidInput,
        LaneState::Skipped,
    ];
    assert_eq!(states.len(), 12);
    let _ = [Classification::Failed, Classification::FailedTransient, Classification::Timeout, Classification::Info, Classification::Negative];

    let fix = FixRequest { fix: Fix::Run { why: "python module `impacket` is missing".into(), argv: vec!["pipx".into(), "inject".into()] }, evidence: "ModuleNotFoundError".into() };
    let outcome = LaneOutcome { lane_run_id: 12, state: LaneState::Failed, reason: "exit 1".into(), facts: vec![record(one_of_each().remove(2))], fix: Some(fix) };
    assert!(outcome.fix.is_some());
    let inst = ReadyInstance { lane_run_id: 12, lane_id: "smb-share-ls".into(), trigger_fact_id: 3, bound_fact_ids: vec![], mode: Mode::Loud, attempts: 0 };
    let parked = ParkedInstance { inst: inst.clone(), approval_id: 1 };
    assert_eq!(parked.inst, inst);

    let permits = Permits::for_mode(Mode::Stealth, None);
    assert_eq!(permits.global, 3, "three lanes at once in stealth, one per host");
    assert_eq!(permits.per_host, 1);
    assert_eq!(Permits::for_mode(Mode::Loud, Some(4)).global, 4);
    let adm = Admission::new(permits);
    assert_eq!(adm.next_wake(), None);
    let mut batches = BatchCollector::new();
    assert!(batches.is_empty() && batches.next_deadline().is_none());
    assert!(batches.flush_due(tokio::time::Instant::now()).is_empty() && batches.flush_all().is_empty());
    let b = Budgets::default();
    assert_eq!((b.max_depth, b.max_hostnames, b.max_hosts, b.max_lane_runs, b.max_refires), (6, 512, 64, 20_000, 3));
    assert_eq!(b.max_time, Duration::from_secs(12 * 3600));

    let data = Path::new("/home/kali/.local/share/beskar");
    assert!(control::socket_path(data, 7).ends_with("locks/engagement-7.sock"));
    assert!(control::lock_path(data, 7).ends_with("locks/engagement-7.lock"));
    assert_eq!(control::RELOAD_SCOPE, b"ReloadScope\n");

    let fin: Arc<dyn Finisher> = Arc::new(NullFinisher);
    assert_eq!(fin.finish(7, &DoneStatus::Complete).await, Ok(FinishedOutputs::default()));
}

/// Compile-only: the supervisor is assembled from these parts and runs to a `DoneInfo`.
#[allow(dead_code)]
async fn supervisor_shape(store: StoreHandle) -> DoneInfo {
    let (_tx, cmd_rx) = tokio::sync::mpsc::channel::<EngineCmd>(event::CMD_CHANNEL);
    let deps = SupervisorDeps {
        eng: 7,
        mode: Mode::Loud,
        store: store.clone(),
        scope: ScopeEngine::new(ScopeConfig::default(), OperatorEnv::default(), OrgIdentity::default()),
        hosts: HostsHandle::spawn(HostsConfig::system()),
        lanes: Arc::new(LaneSet::default()),
        admission: Admission::new(Permits::for_mode(Mode::Loud, None)),
        budgets: Budgets::default(),
        sink: Arc::new(event::test::TestSink::new(false)),
        rings: Arc::new(RingHub::new()),
        cmd_rx,
        cancel: tokio_util::sync::CancellationToken::new(),
        finisher: Arc::new(beskar::output::ReportFinisher::new(store)),
    };
    Supervisor::new(deps).run().await
}

#[tokio::test]
async fn scope_shapes() {
    let cfg = ScopeConfig {
        entries: vec![ScopeEntry::Cidr("10.129.100.177/32".parse().unwrap())],
        exclude: vec![ScopeEntry::Domain("corp.local".into()), ScopeEntry::Wildcard("*.corp.local".into())],
        operator_nets: vec!["10.10.14.0/23".parse().unwrap()],
        subsidiary_auto: SubsidiaryMode::Confirm,
        max_san_set: 8,
    };
    assert_eq!(ScopeConfig::default().max_san_set, 8);
    assert_eq!(ScopeConfig::default().subsidiary_auto, SubsidiaryMode::Auto);
    let json = serde_json::to_string(&cfg).unwrap();
    assert_eq!(serde_json::from_str::<ScopeConfig>(&json).unwrap(), cfg);

    let env = OperatorEnv {
        own_addrs: BTreeSet::from(["10.10.14.200".parse().unwrap()]),
        attached_nets: vec!["10.0.2.0/24".parse().unwrap()],
        vpn_client_pools: vec!["10.10.14.0/23".parse().unwrap()],
        resolver_domains: BTreeSet::from(["lan".to_string()]),
    };
    let org = OrgIdentity {
        seed_ips: BTreeSet::from([ip()]),
        registrable_domains: BTreeSet::from(["box.htb".to_string()]),
        cert_orgs: BTreeSet::new(),
        asn_owners: BTreeSet::new(),
        rdap_orgs: BTreeSet::new(),
    };
    let eng = ScopeEngine::new(cfg, env, org);
    let d: ScopeDecision = eng.classify(&stored(one_of_each().remove(0)), &FactIndex::new());
    // the HTB box is in the explicit /32
    assert_eq!(d, ScopeDecision { status: ScopeStatus::InScope, reason: "explicit".into() });
    let _ = ScopeSummary { entries: vec!["10.129.100.177/32".into()], exclude: vec![], never: vec!["10.10.14.200".into()] };

    let reqs = [
        HostsReq::Ensure { eng: 7, ip: ip(), name: "box.htb".into(), fact_id: 5 },
        HostsReq::Remove { eng: 7, name: "box.htb".into() },
        HostsReq::Clean { eng: 7 },
        HostsReq::List { eng: 7 },
    ];
    let outcomes = [
        HostsOutcome::Written,
        HostsOutcome::AlreadyResolves,
        HostsOutcome::Moved { from_eng: 3 },
        HostsOutcome::Rejected(Rejection::PublicLookupUnavailable),
        HostsOutcome::Conflict { existing: ip(), source: ConflictSource::OtherRunningEngagement(3) },
        HostsOutcome::HeldForApproval(HoldReason::OperatorResolverDomain),
        HostsOutcome::NoRoot,
    ];
    let _ = [Rejection::Grammar, Rejection::NotSeedOrg, Rejection::Denylisted, Rejection::NotInScope, Rejection::PublicName];
    let _ = [ConflictSource::ManualLine, ConflictSource::PublicDns, ConflictSource::OperatorDns];
    let _ = [HoldReason::ReservedSuffix];
    assert_eq!((reqs.len(), outcomes.len()), (4, 7));
    let hosts = HostsHandle::spawn(HostsConfig { hosts_path: "hosts".into(), lock_path: "hosts.lock".into(), backup_dir: "backups".into() });
    // no HostsPolicy was set for engagement 7, so nothing is seed-bound and nothing is written
    assert_eq!(hosts.request(reqs[0].clone()).await, Ok(HostsOutcome::Rejected(Rejection::NotSeedOrg)));
    assert_eq!(hosts.list(7).await, Ok(Vec::new()));
    let _ = HostsError::Closed;
    assert_eq!(HostsConfig::system().hosts_path, PathBuf::from("/etc/hosts"));
}

#[tokio::test]
async fn tools_and_fix_shapes() {
    let nmap = beskar::tools::CATALOG.iter().find(|d| d.name == "nmap").unwrap();
    let _: &ToolProfile = &nmap.profile;
    let _: bool = nmap.raw_socket;
    let _: &[&str] = nmap.elevate_on;
    let _: &[(&str, &str, PkgManager)] = nmap.dep_fixes;
    let _: &[(&str, &str)] = nmap.set_env;
    let _: &[&str] = nmap.llm_flags;
    let profile = ToolProfile {
        loud: Fragments { rate: &["-rate", "3000"], timing: &["-T4", "--min-rate", "3000"], jitter: &[], ua: &["-H", "User-Agent: B3SK4R"] },
        stealth: Fragments { rate: &["-rate", "10"], timing: &["-T2"], jitter: &["--scan-delay", "200ms"], ua: &[] },
        proxy: ProxyStyle::Flag { flag: "-proxy", scheme: "socks5://" },
    };
    assert_eq!(profile.fragments(Mode::Stealth).rate, &["-rate", "10"]);
    let _ = [ProxyStyle::HttpOnly { flag: "-proxy" }, ProxyStyle::Graftcp, ProxyStyle::Unsupported];
    let _ = [PkgManager::Apt, PkgManager::Pipx, PkgManager::Pip, PkgManager::Gem];

    let fixes = [
        Fix::Install { tool: "httpx" },
        Fix::InstallDep { tool: "netexec", package: "python3-impacket", manager: PkgManager::Apt },
        Fix::Edit(vec![ArgvEdit::InsertAfterProgram("-k"), ArgvEdit::Remove("-sS"), ArgvEdit::SetEnv("GODEBUG", "x509ignoreCN=0")]),
        Fix::Elevate,
        Fix::Run { why: "unknown module".into(), argv: vec!["pip".into(), "install".into(), "x".into()] },
        Fix::Advice("check tun0".into()),
    ];
    assert_eq!(fixes.len(), 6);
    let _ = [InstallPlan::Tool, InstallPlan::Dep { package: "python3-impacket", manager: PkgManager::Apt }];
    let coord = InstallCoord::new();
    let _guard = coord.use_tool("nmap").await;
    // with the lane's guard held, an update must wait for the lane, never race it.
    assert_eq!(coord.try_update("nmap", InstallPlan::Tool), TryUpdate::Busy);
    let _ = [TryUpdate::Updated, TryUpdate::Busy];
    let _ = [InstallError::NoRoute, InstallError::Failed("x".into())];
}

#[tokio::test]
async fn exec_shapes() {
    let dir = LaneDir::new(Path::new("/data"), 7, 12);
    assert_eq!(dir.root, PathBuf::from("/data/loot/7/12"));
    assert_eq!(dir.out(), dir.root.join("out"));
    assert_eq!(dir.err(), dir.root.join("err"));
    assert_eq!(dir.live(), dir.root.join("live"));
    assert_eq!(dir.state_json(), dir.root.join("state.json"));
    assert_eq!(dir.artifact("xml"), dir.root.join("artifact.xml"));
    assert_eq!(dir.files(), dir.root.join("files"));
    let st = LaneDirState {
        lane_run_id: 12,
        lane: "smb-share-ls".into(),
        subject: "ip:10.129.100.177".into(),
        state: LaneState::ReadyForWbird,
        reason: String::new(),
        started: 1,
        finished: None,
        lines: 0,
        facts: 0,
    };
    let json = serde_json::to_string(&st).unwrap();
    assert!(json.contains("\"ready_for_wbird\""));
    assert_eq!(serde_json::from_str::<LaneDirState>(&json).unwrap(), st);

    // A real, writable lane dir: `/data` only "worked" because non-root can't create it.
    let tmp = tempfile::tempdir().unwrap();
    let spec = SpawnSpec {
        argv: vec!["true".into()],
        engagement: 7,
        lane_run_id: 12,
        dir: LaneDir::new(tmp.path(), 7, 12),
        keep_root: false,
        sandbox: false,
        cwd: None,
        env: vec![],
        timeout: Duration::from_secs(5),
    };
    assert!(!spec.is_fetch_class() && spec.work_dir().is_none());
    let procs = Arc::new(ProcRegistry::new());
    let cap = child::run(spec, RingHub::new().ring(12), procs.clone(), tokio_util::sync::CancellationToken::new()).await;
    #[cfg(unix)]
    {
        assert_eq!(cap.status, ExitStatusKind::Exited, "T2 is merged: `true` runs in a real lane dir");
        assert_eq!(cap.exit, Some(0));
    }
    #[cfg(not(unix))]
    let _ = cap;
    procs.register(4242);
    procs.unregister(4242);
    procs.kill_all();
    assert!(ProcRegistry::orphans(7).is_empty());
    let _ = beskar::sys::is_root();
}

#[test]
fn tui_shapes() {
    let caps = Caps { color: ColorTier::TrueColor, glyphs: GlyphTier::A, tmux: true, tmux_rgb: true, tmux_passthrough: false, ssh: true };
    assert!(ColorTier::TrueColor > ColorTier::Ansi256 && ColorTier::Ansi16 > ColorTier::NoColor);
    let _ = [GlyphTier::B, GlyphTier::C];
    let _ = Caps::detect();
    let theme = Theme::new(caps.color, false);
    assert_eq!(PaletteToken::iter().count(), 29, "the token table");
    for role in Role::iter() {
        let _ = theme.style(role);
    }
    let _ = (theme.color(PaletteToken::Gold), theme.rgb(PaletteToken::Beskar3), theme.tier(), theme.calm(), theme.name());
    let _ = Theme::with_name(beskar::tui::theme::ThemeName::Phosphor, caps.color, true);
    let _g = beskar::tui::graph::ChaseGraph::new();

    let mut fx = Fx::new(false);
    let kinds = [
        FxKind::BootForge,
        FxKind::Sheen,
        FxKind::Emboss,
        FxKind::Ripple,
        FxKind::Embers,
        FxKind::Sparks,
        FxKind::Steam,
        FxKind::DecryptReveal,
        FxKind::DataRain { ports: vec![22, 139, 445] },
        FxKind::LaneStart,
        FxKind::LaneFinish,
        FxKind::LaneFail,
        FxKind::LaneReadyForWbird,
        FxKind::LaneCancelled,
        FxKind::FindingsBatch { count: 7 },
        FxKind::Screensaver,
    ];
    let area = ratatui::layout::Rect::new(0, 0, 120, 40);
    let handles: Vec<FxHandle> = kinds.into_iter().map(|k| fx.spawn(k, area)).collect();
    fx.cancel(handles[0]);
    let mut buf = ratatui::buffer::Buffer::empty(area);
    fx.render(&mut buf, area, Duration::from_millis(33));
    fx.record_frame(FrameStats { frame_time: Duration::from_millis(5), bytes: 4096 });
    assert_eq!(fx.quality(), Quality::Full);
    assert_eq!(Fx::new(true).quality(), Quality::Calm);
    let _ = [Quality::ReducedFps, Quality::ReducedColor, Quality::ReducedAmbient];
    assert!(!fx.is_animating());

    let msgs = [Msg::Resize(80, 24), Msg::Tick, Msg::RingsChanged, Msg::Paste("x".into()), Msg::Engine(EngineEvent::Quiescent { pending: 0 }), Msg::Quit];
    assert_eq!(msgs.len(), 6);

    // what the hunt hands `tui::run` besides the engine's channels
    let (feed_tx, feed_rx) = tokio::sync::mpsc::channel(1);
    let (save, _) = tokio::sync::mpsc::unbounded_channel();
    let (started, _) = tokio::sync::oneshot::channel();
    let _io = beskar::tui::TuiIo {
        events: tokio::sync::mpsc::channel(event::EVENT_CHANNEL).1,
        cmds: tokio::sync::mpsc::channel(event::CMD_CHANNEL).0,
        hub: Arc::new(RingHub::new()),
        feed: Some(feed_rx),
        layout: Some(beskar::tui::LayoutLink { engagement: 7, saved: Some(beskar::tui::graph::SavedLayout::default()), save }),
        started: Some(started),
    };
    let _ = feed_tx.try_send(beskar::tui::Feed::Graph { chase: beskar::tui::graph::ChaseModel::default(), hosts: vec![(ip(), beskar::tui::graph::NodeState::Seed, 4)] });
    let _ = feed_tx.try_send(beskar::tui::Feed::Notice { title: "TMUX PANES".into(), body: "not inside tmux".into() });
    let _ = [beskar::tui::TuiExit::Quit, beskar::tui::TuiExit::EngineDone, beskar::tui::TuiExit::NoTty];
}

#[test]
fn update_and_endpoint_shapes() {
    let rec = InstallRecord {
        checkout: PathBuf::from("/home/kali/src/amban2"),
        remote: "https://github.com/B3SK4RR/amban2.git".into(),
        branch: "main".into(),
        installed_commit: "5411975".into(),
    };
    let toml_text = toml::to_string(&rec).unwrap();
    assert_eq!(toml::from_str::<InstallRecord>(&toml_text).unwrap(), rec);
    let _ = UpdateInfo { current: "a".into(), latest: "b".into(), changelog: vec!["b fix".into()] };
    // `check()` reads ~/.config/beskar/install.toml and fetches, so only its signature is checked here.
    let _: fn() -> Result<Option<UpdateInfo>, UpdateError> = beskar::update::check;
    let _ = [UpdateError::NotInstalled, UpdateError::NotFastForward, UpdateError::Unsigned];

    assert_eq!(endpoints::get("self-update").unwrap().url, rec.remote);
    for host in ["crt.sh", "rdap.org", "whois.cymru.com", "api.securitycontext.com", "github.com"] {
        assert!(endpoints::hosts().contains(host), "{} missing from net::endpoints", host);
    }
    assert_eq!(beskar::output::wbird::SCHEMA, "beskar.wbird/1");
    assert!(beskar::output::naming::infer(&[]).is_none());
}
