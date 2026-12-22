//! Engagement recall end to end: a real store and a real supervisor on fake tools.
use super::super::{record_target, seed_facts, HuntSink, SinkMode};
use super::*;
use crate::engagement::tests::fixtures::{rec, service};
use crate::event::plain::PlainSink;
use crate::event::test::TestSink;
use crate::event::tui::TuiSink;
use crate::event::{DoneStatus, EngineCmd, EngineEvent, EventSink, OutputRing, RingHub};
use crate::exec::child::SpawnSpec;
use crate::exec::procs::ProcRegistry;
use crate::fact::model::{Domain, DomainKind, Fact, FactRecord, Host, Hostname, HostnameSource, Port, PortState, Proto, Resolution, ResolveVia, ScopeStatus};
use crate::fact::store::{approved_before_note, FactQuery, StoredFact};
use crate::install_coord::{InstallCoord, InstallError, InstallPlan, InstallPolicy, Installer};
use crate::lane::loader::load_str;
use crate::output::HuntStatus;
use crate::parse::{Captured, ExitStatusKind};
use crate::sched::finisher::{FinishError, FinishedOutputs, Finisher};
use crate::sched::lane_task::Runner;
use crate::sched::profile::Permits;
use crate::sched::{Admission, Budgets, Supervisor, SupervisorDeps, SupervisorOpts};
use crate::scope::hosts::{HostsConfig, HostsHandle, HostsOptions, StaticLocks, StaticResolver};
use crate::scope::{OperatorEnv, OrgIdentity, ScopeConfig, ScopeEngine, ScopeEntry};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const SEED: &str = "203.0.113.7";
const OTHER: &str = "203.0.113.50";
const THIRD: &str = "203.0.113.60";
const MONTHS: i64 = 8 * 30 * 86_400;
const SEEN: i64 = 1_780_000_000;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn host(a: &str) -> Fact {
    Fact::Host(Host { ip: ip(a), provider: None, cdn: false })
}

fn seed(host: &str) -> Seed {
    Seed { host: host.into(), ip: ip(host), name: None, via: ResolveVia::Operator, web: None }
}

fn opts(args: &[&str]) -> HuntOpts {
    crate::cli::parse_hunt(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
}

// --- a store with a real supervisor on fake tools -------------------------------------------------

struct Tools;

impl Installer for Tools {
    fn present(&self, _tool: &str) -> bool {
        true
    }
    fn install(&self, _tool: &str, _how: InstallPlan, _p: InstallPolicy) -> Result<(), InstallError> {
        Ok(())
    }
    fn update(&self, _tool: &str, _how: InstallPlan, _p: InstallPolicy) -> Result<(), InstallError> {
        Ok(())
    }
}

/// A port nothing answers on in these hunts.
const CLOSED: u16 = 8081;

/// Every process the engine would have started. `naabu` finds port 22, `nerva` SSH on it.
#[derive(Default)]
struct Spy(Mutex<Vec<Vec<String>>>);

impl Spy {
    /// The runs that name `host` anywhere in their argv.
    fn at(&self, host: &str) -> usize {
        self.0.lock().unwrap().iter().filter(|a| a.iter().any(|x| x.contains(host))).count()
    }
    fn all(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

#[async_trait::async_trait]
impl Runner for Spy {
    async fn run(&self, spec: SpawnSpec, _r: Arc<OutputRing>, _p: Arc<ProcRegistry>, _c: CancellationToken) -> Captured {
        let arg = |flag: &str| spec.argv.iter().position(|a| a == flag).and_then(|i| spec.argv.get(i + 1)).cloned().unwrap_or_default();
        let out = if spec.argv[0].ends_with("naabu") {
            format!("{{\"ip\":\"{}\",\"port\":22,\"protocol\":\"tcp\"}}\n", arg("-host"))
        } else {
            let t = arg("-t");
            let (h, p) = t.rsplit_once(':').unwrap();
            if p == CLOSED.to_string() { String::new() } else { format!("{{\"ip\":\"{}\",\"port\":{},\"protocol\":\"ssh\",\"transport\":\"tcp\",\"metadata\":{{\"product\":\"OpenSSH\"}}}}\n", h, p) }
        };
        self.0.lock().unwrap().push(spec.argv.clone());
        std::fs::write(spec.dir.out(), &out).unwrap();
        std::fs::write(spec.dir.err(), "").unwrap();
        Captured { exit: Some(0), status: ExitStatusKind::Exited, stdout_path: spec.dir.out(), stderr_path: spec.dir.err(), stdout_head: out.into_bytes(), stderr_tail: Vec::new(), artifact_path: None }
    }
}

struct NoReport;

#[async_trait::async_trait]
impl Finisher for NoReport {
    async fn finish(&self, _eng: i64, _s: &DoneStatus) -> Result<FinishedOutputs, FinishError> {
        Ok(FinishedOutputs::default())
    }
}

const LANES: &str = r#"
[[lane]]
id = "tcp-sweep"
why = "open ports"
when = { fact = "host" }
modes = ["loud", "stealth"]
tool = "naabu"
cmd = ["naabu", "-host", "{host}", "-j"]
parser = "naabu_jsonl"
emits = ["port"]

[[lane]]
id = "svc-id"
why = "what speaks on the port"
when = { fact = "port" }
absent = [ { fact = "service", same_identity = true } ]
modes = ["loud", "stealth"]
tool = "nerva"
cmd = ["nerva", "-t", "{host_url}:{port}", "--json"]
parser = "nerva_json"
emits = ["service"]
"#;

fn rename(a: &Path, b: &Path) -> std::io::Result<()> {
    std::fs::rename(a, b)
}

struct World {
    dir: tempfile::TempDir,
    store: StoreHandle,
}

impl World {
    fn new() -> World {
        let dir = tempfile::tempdir().unwrap();
        let store = StoreHandle::open(&dir.path().join("data").join("beskar-v2.db")).unwrap();
        std::fs::write(dir.path().join("hosts"), "127.0.0.1 localhost\n").unwrap();
        World { dir, store }
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("config")
    }

    fn archive(&self) -> Archive {
        Archive { store: self.store.clone(), config_dir: self.config() }
    }

    fn sources(&self, eng: i64, scope: &[&str]) -> ScopeSources {
        ScopeSources { cli: ScopeConfig::from_cli(&scope.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &[]).unwrap(), scope_file: None, config_dir: self.config(), eng }
    }

    /// The hunt from the engagement on, as `hunt_async` does it. `answers`: approval subjects to
    /// answer when they come up.
    async fn hunt(&self, eng: i64, seed: &Seed, extra: Vec<Fact>, resume: bool, scope: &[&str], answers: &[(&str, bool)]) -> (Arc<Spy>, Arc<TestSink>) {
        let sources = self.sources(eng, scope);
        let recalled = self.store.read(move |c| reopen::last(c, eng)).await.unwrap().is_some();
        record_target(&self.store, eng, vec![seed.host.clone()], false).await.unwrap();
        let snapshot = scope::load_snapshot(&self.store, eng).await.unwrap();
        let cfg = sources.effective(snapshot.as_ref()).unwrap();
        scope::save_snapshot(&self.store, eng, &cfg).await.unwrap();
        let sink = Arc::new(TestSink::new(!answers.is_empty()));
        let hosts = HostsHandle::spawn_with(
            HostsConfig { hosts_path: self.dir.path().join("hosts"), lock_path: self.dir.path().join("hosts.lock"), backup_dir: self.dir.path().join("backups") },
            HostsOptions { resolver: Arc::new(StaticResolver::new()), locks: Arc::new(StaticLocks::default()), require_root: false, sink: None, rename, max_backups: 3 },
        );
        let (tx, cmd_rx) = mpsc::channel(crate::event::CMD_CHANNEL);
        let spy = Arc::new(Spy::default());
        static TOOLS: OnceLock<InstallCoord> = OnceLock::new();
        let deps = SupervisorDeps {
            eng,
            mode: Mode::Loud,
            store: self.store.clone(),
            scope: ScopeEngine::new(cfg, OperatorEnv::default(), OrgIdentity::for_ip(seed.ip)),
            hosts,
            lanes: Arc::new(load_str(LANES).unwrap()),
            admission: Admission::new(Permits::for_mode(Mode::Loud, Some(4))),
            budgets: Budgets::default(),
            sink: sink.clone(),
            rings: Arc::new(RingHub::new()),
            cmd_rx,
            cancel: CancellationToken::new(),
            finisher: Arc::new(NoReport),
        };
        let mut seeds = if resume { Vec::new() } else { seed_facts(seed, ui::now()).unwrap() };
        seeds.extend(extra.into_iter().map(|f| FactRecord { fact: f, depth: 1, ..seed_facts(seed, ui::now()).unwrap().remove(0) }));
        let o = SupervisorOpts {
            data_dir: self.dir.path().join("data"),
            target: seed.host.clone(),
            seeds,
            force: recalled,
            runner: spy.clone(),
            install: TOOLS.get_or_init(|| InstallCoord::with_installer(Arc::new(Tools))),
            tool_path: Arc::new(|_: &str| None),
            control_socket: false,
            subreaper: false,
            signals: false,
            daily_heal: false,
            can_elevate: false,
            effective_root: false,
            llm: false,
            ..SupervisorOpts::default()
        };
        let run = tokio::spawn(Supervisor::new(deps).with_opts(o).run());
        let limit = Duration::from_secs(20);
        for (subject, yes) in answers {
            let want = subject.to_string();
            let ev = tokio::time::timeout(limit, sink.wait_for(move |e| matches!(e, EngineEvent::ApprovalNeeded { summary, .. } if summary.contains(&want)))).await.expect("the question comes up");
            let EngineEvent::ApprovalNeeded { id, .. } = ev else { unreachable!() };
            tx.send(if *yes { EngineCmd::Approve(id) } else { EngineCmd::Decline(id) }).await.unwrap();
            tokio::time::timeout(limit, sink.wait_for(move |e| matches!(e, EngineEvent::ApprovalResolved { id: i, .. } if *i == id))).await.expect("the answer is taken");
        }
        // with every question answered the hunt ends by itself
        tokio::time::timeout(limit, run).await.expect("the hunt ends").unwrap();
        (spy, sink)
    }

    /// The first hunt, eight months ago: the seed, a host the operator approved, one declined.
    async fn long_ago(&self) -> i64 {
        let eng = self.store.create_engagement(Some("acme".into())).await.unwrap();
        let (spy, _) = self.hunt(eng, &seed(SEED), vec![host(OTHER), host(THIRD)], false, &[], &[(OTHER, true), (THIRD, false)]).await;
        assert!(spy.at(SEED) >= 2 && spy.at(OTHER) >= 2 && spy.at(THIRD) == 0, "the first hunt tested what was approved: {:?}", spy.0);
        let times: [(&str, &[&str]); 6] = [
            ("facts", &["first_seen", "last_seen"]),
            ("approvals", &["created", "decided"]),
            ("lane_runs", &["queued", "started", "finished"]),
            ("runs", &["started"]),
            ("targets", &["first_seen", "last_seen", "authorized_at"]),
            ("engagements", &["created", "last_touched"]),
        ];
        self.store
            .write(move |c| {
                for (t, cols) in times {
                    for col in cols {
                        c.execute(&format!("UPDATE {t} SET {col}={col}-?1 WHERE {col} IS NOT NULL"), [MONTHS])?;
                    }
                }
                Ok(())
            })
            .await
            .unwrap();
        eng
    }

    async fn pick(&self, args: &[&str], s: &SeedKey, interactive: bool) -> Result<Pick, String> {
        let check = |_, _| async { panic!("no fingerprint check expected") };
        pick(&self.archive(), &opts(args), s, Mode::Loud, interactive, check, |q| panic!("no question expected: {}", q)).await
    }

    async fn fact(&self, eng: i64, f: Fact) -> StoredFact {
        let q = FactQuery { eng, kinds: vec![f.kind()], recalled: true, ..FactQuery::default() };
        self.store.query_facts(q).await.unwrap().into_iter().find(|x| x.rec.fact.identity() == f.identity()).unwrap()
    }

    /// `(subject, state, summary)`
    async fn approvals(&self, eng: i64) -> Vec<(String, String, String)> {
        self.store
            .read(move |c| {
                let mut st = c.prepare("SELECT batch_key, state, summary FROM approvals WHERE engagement_id=?1 ORDER BY batch_key")?;
                let r = st.query_map([eng], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                Ok(r.collect::<rusqlite::Result<_>>()?)
            })
            .await
            .unwrap()
    }

    async fn counts(&self, eng: i64) -> (usize, usize) {
        (self.store.query_facts(FactQuery { eng, ..FactQuery::default() }).await.unwrap().len(), self.store.lane_runs(eng, &[]).await.unwrap().len())
    }
}

// --- the rule on top: data comes back, permission does not -----------------------------------------

/// The same target eight months later. Its data is there, everything about the seed is checked again, and
/// the host approved back then gets not one lane until someone approves it now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_approved_host_gets_no_lane_until_it_is_approved_again() {
    let w = World::new();
    let eng = w.long_ago().await;
    let s = seed(SEED);
    let p = w.pick(&[SEED], &s.key(), false).await.unwrap();
    let Pick::Reopen { id, why, name } = &p else { panic!("{:?}", p) };
    assert_eq!((*id, name.as_str(), why.as_str()), (eng, format!("#{} acme", eng).as_str(), "203.0.113.7 is one of its hosts"));

    let over = open_again(&w.store, &w.sources(eng, &[]), &s.key(), None, why).await.unwrap();
    assert_eq!((over.hosts, over.services, over.asked_again), (2, 2, 1));
    assert!(recall::ago(over.last_seen, over.now).contains("8 months ago"), "{:?}", over);

    let (spy, sink) = w.hunt(eng, &s, vec![], false, &[], &[]).await;
    assert_eq!(spy.at(OTHER), 0, "an approval from an earlier run sends no packet: {:?}", spy.0);
    assert_eq!(spy.at(THIRD), 0);
    assert!(spy.at(SEED) >= 2, "the seed is checked again, not skipped as done: {:?}", spy.0);
    let gen = w.store.read(move |c| reopen::last(c, eng)).await.unwrap().unwrap().gen;
    let lanes: i64 = w.store.read(move |c| Ok(c.query_row("SELECT COUNT(*) FROM lane_runs WHERE gen>=?1 AND instance_key LIKE '%203.0.113.50%'", [gen], |r| r.get(0))?)).await.unwrap();
    assert_eq!(lanes, 0, "not even a row");

    // the seed is current again, the other host is known but untouched
    let (me, them, no) = (w.fact(eng, host(SEED)).await, w.fact(eng, host(OTHER)).await, w.fact(eng, host(THIRD)).await);
    assert!(!me.recalled() && me.rec.scope == ScopeStatus::InScope && me.last_seen - me.first_seen >= MONTHS);
    assert!(them.recalled() && them.rec.scope == ScopeStatus::PendingApproval);
    assert_eq!(no.rec.scope, ScopeStatus::OutOfScope, "a decline stays declined");

    // its approval is pending again and says when it was given
    let a = w.approvals(eng).await;
    assert_eq!(a.iter().map(|(k, s, _)| (k.as_str(), s.as_str())).collect::<Vec<_>>(), vec![("scope:ip:203.0.113.50", "pending"), ("scope:ip:203.0.113.60", "declined")]);
    assert!(a[0].2.contains(" · approved before, on "), "{}", a[0].2);
    let asked = |subject: &str| sink.events().iter().filter(|e| matches!(e, EngineEvent::ApprovalNeeded { summary, .. } if summary.contains(subject))).cloned().collect::<Vec<_>>();
    assert!(matches!(&asked(OTHER)[..], [EngineEvent::ApprovalNeeded { summary, .. }] if summary.contains("approved before, on")), "{:?}", asked(OTHER));
    assert!(asked(THIRD).is_empty(), "nobody is asked about a decline again");

    // and approving it now is enough
    let (spy, _) = w.hunt(eng, &s, vec![], true, &[], &[(OTHER, true)]).await;
    assert!(spy.at(OTHER) >= 2, "{:?}", spy.0);
    assert_eq!(spy.at(THIRD), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scope_given_now_counts_and_old_scope_does_not() {
    let w = World::new();
    let eng = w.long_ago().await;
    let s = seed(SEED);
    // the old run had an explicit scope and a scope file
    let old = ScopeConfig { entries: vec![ScopeEntry::parse("203.0.113.0/24").unwrap()], exclude: vec![ScopeEntry::parse("203.0.113.9").unwrap()], ..ScopeConfig::default() };
    scope::save_snapshot(&w.store, eng, &old).await.unwrap();
    let file = ScopeSources::engagement_file(&w.config(), eng);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, "scope = [\"198.51.100.0/24\"]\n").unwrap();

    let over = open_again(&w.store, &w.sources(eng, &[]), &s.key(), Some("other-name"), "test").await.unwrap();
    assert_eq!(over.old_scope, vec!["203.0.113.0/24", "198.51.100.0/24"]);
    assert_eq!(over.label.as_deref(), Some("acme"), "a known engagement keeps its name");
    let now = w.sources(eng, &[]).effective(scope::load_snapshot(&w.store, eng).await.unwrap().as_ref()).unwrap();
    assert!(now.entries.is_empty());
    assert_eq!(now.exclude, old.exclude, "an exclusion is never lost");
    let (spy, _) = w.hunt(eng, &s, vec![], false, &[], &[]).await;
    assert_eq!(spy.at(OTHER), 0, "{:?}", spy.0);

    // the old scope still says whose address this is
    let p = w.pick(&["198.51.100.20"], &seed("198.51.100.20").key(), false).await.unwrap();
    assert!(matches!(p, Pick::Reopen { id, .. } if id == eng), "{:?}", p);

    // the same with a scope that covers the old host now
    let scope = ["203.0.113.7,203.0.113.50"];
    let over = open_again(&w.store, &w.sources(eng, &scope), &s.key(), None, "test").await.unwrap();
    assert_eq!(over.asked_again, 0);
    let (spy, _) = w.hunt(eng, &s, vec![], false, &scope, &[]).await;
    assert!(spy.at(OTHER) >= 1 && spy.at(SEED) >= 1, "{:?}", spy.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_excluded_seed_is_an_error_and_changes_nothing() {
    let w = World::new();
    let eng = w.long_ago().await;
    let old = ScopeConfig { exclude: vec![ScopeEntry::parse(SEED).unwrap()], ..ScopeConfig::default() };
    scope::save_snapshot(&w.store, eng, &old).await.unwrap();
    let file = ScopeSources::engagement_file(&w.config(), eng);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, "scope = [\"198.51.100.0/24\"]\n").unwrap();
    let e = open_again(&w.store, &w.sources(eng, &[]), &seed(SEED).key(), None, "test").await.unwrap_err();
    assert!(e.contains("203.0.113.7 is excluded in engagement") && e.contains("--new"), "{}", e);
    assert!(std::fs::read_to_string(&file).unwrap().contains("198.51.100.0/24"), "the scope file is as it was");
    assert_eq!(w.store.read(move |c| reopen::last(c, eng)).await.unwrap(), None);
    // and it does not join by itself
    assert_eq!(w.pick(&[SEED], &seed(SEED).key(), false).await.unwrap(), Pick::New { possible: vec![] });
}

/// `--resume` is not a recall: the approval still counts, nothing is asked or done again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_keeps_scope_and_approvals_and_redoes_nothing() {
    let w = World::new();
    let eng = w.long_ago().await;
    let before = (w.approvals(eng).await, w.counts(eng).await);
    let (spy, sink) = w.hunt(eng, &seed(SEED), vec![], true, &[], &[]).await;
    assert_eq!(spy.all(), 0, "{:?}", spy.0);
    assert_eq!(sink.count(|e| matches!(e, EngineEvent::ApprovalNeeded { .. })), 0);
    assert_eq!((w.approvals(eng).await, w.counts(eng).await), before);
    let h = w.fact(eng, host(OTHER)).await;
    assert_eq!((h.rec.scope, h.scope_reason.as_str()), (ScopeStatus::InScope, "approved"));
    // a lane that had not run yet still runs on the approved host
    w.store
        .write(move |c| Ok(c.execute("UPDATE lane_runs SET state='pending' WHERE engagement_id=?1 AND lane_id='svc-id' AND instance_key LIKE '%203.0.113.50%'", [eng])?))
        .await
        .unwrap();
    let (spy, _) = w.hunt(eng, &seed(SEED), vec![], true, &[], &[]).await;
    assert_eq!((spy.all(), spy.at(OTHER)), (1, 1), "{:?}", spy.0);
}

// --- which engagement ------------------------------------------------------------------------------

fn md5_of(k: &str) -> String {
    vec![k; 16].join(":")
}

fn key(k: &str) -> Vec<Print> {
    vec![Print::SshKey { ip: ip("192.168.1.10"), port: 22, alg: "ED25519".into(), md5: md5_of(k) }]
}

/// An engagement with these facts, last seen at `seen`.
async fn known_with(w: &World, label: &str, facts: Vec<Fact>, seen: i64) -> i64 {
    let e = w.store.create_engagement(Some(label.into())).await.unwrap();
    let recs = facts.into_iter().map(|f| {
        let mut r = rec(f);
        r.prov.ts = seen;
        r
    });
    w.store.upsert_facts(e, recs.collect()).await.unwrap();
    w.store.write(move |c| Ok(c.execute("UPDATE engagements SET last_touched=?2 WHERE id=?1", [e, seen])?)).await.unwrap();
    e
}

/// An engagement on a private address, with an SSH key when `key` says so.
async fn private(w: &World, label: &str, key: Option<&str>, seen: i64) -> i64 {
    let mut ssh = service("192.168.1.10", 22, "ssh", "OpenSSH", "9.6");
    if let (Fact::Service(s), Some(k)) = (&mut ssh, key) {
        s.scripts.insert("ssh-hostkey".into(), format!("  256 {} (ED25519)", md5_of(k)));
    }
    known_with(w, label, vec![host("192.168.1.10"), ssh], seen).await
}

/// One `pick` for 192.168.1.10: what the target shows, and what the operator answers (`None`:
/// nobody may be asked). Also returns the checks that were planned.
async fn pick_private(w: &World, mode: Mode, seen: Vec<Print>, interactive: bool, answer: Option<&str>) -> (Result<Pick, String>, Vec<probe::Check>) {
    let checks = Mutex::new(Vec::new());
    let check = |plan: Vec<probe::Check>, known: Vec<Known>| {
        assert_eq!(known.len(), 2, "both clients have something to compare with");
        *checks.lock().unwrap() = plan;
        async move { seen }
    };
    let ask = |_: &str| Some(answer.expect("a question nobody expected").to_string());
    let r = pick(&w.archive(), &opts(&["192.168.1.10"]), &seed("192.168.1.10").key(), mode, interactive, check, ask).await;
    (r, checks.into_inner().unwrap())
}

#[tokio::test]
async fn a_reused_address_joins_by_its_fingerprint_only() {
    let w = World::new();
    let a = private(&w, "client-a", Some("aa"), SEEN).await;
    let b = private(&w, "client-b", Some("bb"), SEEN + 60).await;
    // the key decides, with and without an operator, loud and stealth
    for (mode, interactive) in [(Mode::Loud, true), (Mode::Loud, false), (Mode::Stealth, false)] {
        let (r, checks) = pick_private(&w, mode, key("aa"), interactive, None).await;
        assert!(matches!(&r, Ok(Pick::Reopen { id, why, .. }) if *id == a && why.contains("same ED25519 SSH host key on port 22")), "{:?}", r);
        assert_eq!(probe::describe(&checks), "ssh/22", "one connection, to the recorded port");
    }
    // no proof, nobody there: a new engagement that names both, the most recent first
    for seen in [vec![], key("cc")] {
        let (r, _) = pick_private(&w, Mode::Loud, seen, false, None).await;
        let Ok(Pick::New { possible }) = r else { panic!("{:?}", r) };
        assert_eq!(possible.iter().map(|c| c.id).collect::<Vec<_>>(), vec![b, a]);
        let lines = note_possible(&w.store, 99, &possible).await.unwrap();
        assert!(lines[0].starts_with(&format!("possible match #{} client-b: 192.168.1.10 is one of its hosts, but a private address is reused", b)), "{:?}", lines);
    }
    // no proof, an operator: asked, and Enter means a new one
    let (r, _) = pick_private(&w, Mode::Loud, vec![], true, Some("")).await;
    assert!(matches!(r, Ok(Pick::New { possible }) if possible.len() == 2));
    let (r, _) = pick_private(&w, Mode::Loud, vec![], true, Some(&format!("#{}", a))).await;
    assert!(matches!(&r, Ok(Pick::Reopen { id, why, .. }) if *id == a && why.starts_with("you chose it")), "{:?}", r);
    let (r, _) = pick_private(&w, Mode::Loud, vec![], true, Some("what?")).await;
    assert!(r.unwrap_err().contains("--engagement <id> or --new"));
}

#[tokio::test]
async fn no_connection_is_made_without_a_recorded_fingerprint_or_through_a_proxy() {
    let w = World::new();
    private(&w, "client-a", None, SEEN).await;
    let s = seed("192.168.1.10").key();
    let r = w.pick(&["192.168.1.10"], &s, false).await.unwrap();
    assert!(matches!(&r, Pick::New { possible } if possible.len() == 1), "{:?}", r);
    private(&w, "client-b", Some("bb"), SEEN).await;
    let r = w.pick(&["192.168.1.10", "--proxy", "socks5://127.0.0.1:1080"], &s, false).await.unwrap();
    assert!(matches!(&r, Pick::New { possible } if possible.iter().any(|c| c.why().contains("does not go through --proxy"))), "{:?}", r);
}

#[tokio::test]
async fn new_and_engagement_overrule_the_match() {
    let w = World::new();
    let a = private(&w, "client-a", Some("aa"), SEEN).await;
    let s = seed("192.168.1.10").key();
    assert_eq!(w.pick(&["192.168.1.10", "--new"], &s, true).await.unwrap(), Pick::New { possible: vec![] });
    let p = w.pick(&["192.168.1.10", "--engagement", "client-a"], &s, true).await.unwrap();
    assert!(matches!(&p, Pick::Reopen { id, why, .. } if *id == a && why.starts_with("chosen with --engagement; 192.168.1.10 is one of its hosts")), "{:?}", p);
    // also for a target it does not know
    let p = w.pick(&["198.51.100.9", "--engagement", &a.to_string()], &seed("198.51.100.9").key(), false).await.unwrap();
    assert!(matches!(&p, Pick::Reopen { id, .. } if *id == a));
    assert_eq!(w.pick(&["198.51.100.9", "--engagement", "nope"], &s, false).await.unwrap_err(), "no engagement labelled `nope`");
}

#[tokio::test]
async fn several_certain_matches_take_the_most_recent_or_ask() {
    let w = World::new();
    known_with(&w, "first", vec![host(SEED)], SEEN).await;
    let newest = known_with(&w, "second", vec![host(SEED)], SEEN + 120).await;
    let third = known_with(&w, "third", vec![host(SEED)], SEEN + 60).await;
    let s = seed(SEED).key();
    assert!(matches!(w.pick(&[SEED], &s, false).await.unwrap(), Pick::Reopen { id, .. } if id == newest));
    for (text, want) in [("", Some(newest)), (third.to_string().as_str(), Some(third)), ("new", None)] {
        let check = |_, _| async { panic!("a public address needs no check") };
        let p = pick(&w.archive(), &opts(&[SEED]), &s, Mode::Loud, true, check, |_| Some(text.to_string())).await.unwrap();
        let got = match p {
            Pick::Reopen { id, .. } => Some(id),
            _ => None,
        };
        assert_eq!(got, want, "{:?}", text);
    }
}

// --- the lock, the hosts line, the approval line -------------------------------------------------------

#[test]
fn a_running_hunt_in_the_same_engagement_is_named_not_duplicated() {
    let p = Pick::Reopen { id: 7, name: "#7 acme".into(), why: "203.0.113.7 is one of its hosts".into() };
    let e = p.refused(LockError::Busy { eng: 7 });
    assert!(e.contains("engagement #7 acme (203.0.113.7 is one of its hosts)") && e.contains("another hunt is running in it") && e.contains("--new"), "{}", e);
    assert_eq!(Pick::Resume(7).refused(LockError::Busy { eng: 7 }), LockError::Busy { eng: 7 }.to_string(), "--resume says what it always said");
}

/// The real flock, on the systems that have one.
#[cfg(unix)]
#[test]
fn a_held_lock_refuses_the_recall() {
    use crate::sched::control::EngagementLock;
    let d = tempfile::tempdir().unwrap();
    let _held = EngagementLock::acquire(d.path(), 1).unwrap();
    let p = Pick::Reopen { id: 1, name: "#1".into(), why: "x".into() };
    assert!(EngagementLock::acquire(d.path(), 1).map_err(|e| p.refused(e)).unwrap_err().contains("another hunt is running"));
}

#[tokio::test]
async fn an_address_from_an_old_hosts_line_is_not_trusted() {
    let file = |ip: &str, name: &str| {
        let mut f = HostsFile::parse("127.0.0.1 localhost\n198.51.100.1 mine.example.com\n");
        f.insert(&crate::scope::hosts::BlockKey::legacy(3), ip.parse().unwrap(), name);
        f
    };
    let dns = StaticResolver::new().answer("www.example.com", Lookup::Addrs(vec![ip("198.51.100.77")]));
    let none = |q: &str| -> Option<String> { panic!("{}", q) };
    // a public name: the DNS answers
    assert_eq!(current_address(&file(SEED, "www.example.com"), "www.example.com", ip(SEED), &dns, false, none).await, Ok(ip("198.51.100.77")));
    // a box name: nobody but the operator knows, and its name goes to no DNS server
    let f = file("10.129.4.4", "box.htb");
    let e = current_address(&f, "box.htb", ip("10.129.4.4"), &dns, false, none).await.unwrap_err();
    assert!(e.contains("engagement #3") && e.contains("--ip"), "{}", e);
    assert_eq!(dns.asked(), vec!["www.example.com".to_string()]);
    assert_eq!(current_address(&f, "box.htb", ip("10.129.4.4"), &dns, true, |_| Some("y".into())).await, Ok(ip("10.129.4.4")));
    assert_eq!(current_address(&f, "box.htb", ip("10.129.4.4"), &dns, true, |_| Some("10.129.9.9".into())).await, Ok(ip("10.129.9.9")));
    // the operator's own line, or no line at all
    assert_eq!(current_address(&f, "mine.example.com", ip("198.51.100.1"), &dns, false, none).await, Ok(ip("198.51.100.1")));
    assert_eq!(current_address(&f, "other.example.com", ip("198.51.100.2"), &dns, false, none).await, Ok(ip("198.51.100.2")));
}

#[tokio::test]
async fn the_sink_shows_the_stored_line_of_a_re_asked_approval() {
    let w = World::new();
    let eng = w.store.create_engagement(None).await.unwrap();
    let stored = format!("run noisy lane x{}", approved_before_note(SEEN));
    let row = stored.clone();
    w.store
        .write(move |c| Ok(c.execute("INSERT INTO approvals(id, engagement_id, kind, summary, evidence, state, created) VALUES(5, ?1, 'risk_noisy', ?2, '', 'pending', 0)", rusqlite::params![eng, row])?))
        .await
        .unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    let mut s = HuntSink::new(SinkMode::Tui, TuiSink::new(tx, Arc::new(RingHub::new())), Arc::new(PlainSink::with_writer(false, false, Box::new(std::io::sink()))));
    let ev = || EngineEvent::ApprovalNeeded { id: 5, kind: crate::event::ApprovalKind::RiskNoisy, summary: "run noisy lane x".into(), evidence: String::new(), argv: None };
    s.emit(ev()).await;
    assert_eq!(rx.recv().await, Some(ev()), "never reopened: the engine's own line");
    s.stored_summaries = Some(w.store.clone());
    s.emit(ev()).await;
    let got = rx.recv().await;
    assert!(matches!(&got, Some(EngineEvent::ApprovalNeeded { summary, .. }) if *summary == stored), "{:?}", got);
}

/// An exclusion always wins, also over the fingerprint check, which runs before the scope engine.
#[tokio::test]
async fn an_excluded_seed_gets_no_fingerprint_connection() {
    let w = World::new();
    private(&w, "client-a", Some("aa"), SEEN).await;
    std::fs::create_dir_all(w.config()).unwrap();
    let checked = |args: &'static [&'static str], file: &'static str| {
        let w = &w;
        async move {
            std::fs::write(ScopeSources::operator_file(&w.config()), file).unwrap();
            let made = Mutex::new(false);
            let check = |_: Vec<probe::Check>, _: Vec<Known>| {
                *made.lock().unwrap() = true;
                async { key("aa") }
            };
            let p = pick(&w.archive(), &opts(args), &seed("192.168.1.10").key(), Mode::Loud, false, check, |_| None).await.unwrap();
            (made.into_inner().unwrap(), matches!(p, Pick::Reopen { .. }))
        }
    };
    assert_eq!(checked(&["192.168.1.10"], "").await, (true, true));
    assert_eq!(checked(&["192.168.1.10", "--exclude", "192.168.1.0/24"], "").await, (false, false));
    assert_eq!(checked(&["192.168.1.10"], "exclude = [\"192.168.1.10\"]\n").await, (false, false));
    assert_eq!(checked(&["192.168.1.10"], "operator_nets = [\"192.168.1.0/24\"]\n").await, (false, false));
}

/// A name the operator typed long ago, what it redirected to and a sister company are data in a reopened
/// hunt: with another seed, none of them pulls a domain or an address into scope.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_name_or_company_puts_nothing_in_scope() {
    let w = World::new();
    let name = |n: &str, via| Fact::Hostname(Hostname { fqdn: n.into(), via: [via].into() });
    let res = |n: &str, a: &str, via| Fact::Resolution(Resolution { name: n.into(), ip: ip(a), via });
    let domain = |n: &str| Fact::Domain(Domain { name: n.into(), kind: DomainKind::Public });
    let facts = vec![
        host(SEED),
        host(OTHER),
        host("10.9.9.9"),
        name("www.client.com", HostnameSource::Operator),
        name("vpn.client.com", HostnameSource::Redirect),
        name("dc01.client.com", HostnameSource::Ldap),
        name("shop.sister.com", HostnameSource::Ptr),
        res("www.client.com", SEED, ResolveVia::Operator),
        res("vpn.client.com", SEED, ResolveVia::Observed(HostnameSource::Redirect)),
        res("dc01.client.com", "10.9.9.9", ResolveVia::TargetDns),
        domain("client.com"),
        domain("sister.com"),
        service(OTHER, 22, "ssh", "OpenSSH", "9.6"),
    ];
    let eng = known_with(&w, "acme", facts, SEEN).await;
    open_again(&w.store, &w.sources(eng, &[]), &seed(SEED).key(), None, "test").await.unwrap();
    let (spy, sink) = w.hunt(eng, &seed(SEED), vec![], false, &[], &[]).await;
    let all = w.store.query_facts(FactQuery { eng, recalled: true, ..FactQuery::default() }).await.unwrap();
    let inside: Vec<String> = all.iter().filter(|f| f.rec.scope == ScopeStatus::InScope).map(|f| format!("{} ({})", f.rec.fact.identity(), f.scope_reason)).collect();
    assert!(!inside.is_empty() && inside.iter().all(|s| s.starts_with(SEED) && s.ends_with("(seed)")), "{:#?}", inside);
    assert!(spy.all() >= 2 && spy.all() == spy.at(SEED), "{:?}", spy.0);
    assert_eq!(sink.count(|e| matches!(e, EngineEvent::ApprovalNeeded { .. })), 0, "nobody is asked because of old data");
}

/// A port that was open long ago and is closed now: looked at once more, dated in the report, and
/// not in the hand-off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_port_that_closed_since_is_not_reported_as_open() {
    let w = World::new();
    let port = Fact::Port(Port { ip: ip(SEED), port: CLOSED, proto: Proto::Tcp, state: PortState::Open });
    let eng = known_with(&w, "acme", vec![host(SEED), port, service(SEED, CLOSED, "http", "nginx", "1.2.3")], SEEN).await;
    open_again(&w.store, &w.sources(eng, &[]), &seed(SEED).key(), None, "test").await.unwrap();
    let (spy, _) = w.hunt(eng, &seed(SEED), vec![], false, &[], &[]).await;
    let closed = format!("{}:{}", SEED, CLOSED);
    assert_eq!(spy.at(&closed), 1, "{:?}", spy.0);
    let d = crate::output::load(&w.store, eng).await.unwrap();
    let md = crate::output::report::render(&d, HuntStatus::Done(DoneStatus::Complete), ui::now());
    let row = |port: u16| md.lines().find(|l| l.starts_with(&format!("| {} | {}/tcp |", SEED, port))).unwrap_or_else(|| panic!("no row for {}\n{}", port, md));
    assert!(row(CLOSED).contains("| earlier run, "), "{}", row(CLOSED));
    assert!(row(22).contains("| open |"), "{}", row(22));
    let wbird = serde_json::to_string(&crate::output::wbird::bundle(&d, HuntStatus::Done(DoneStatus::Complete), ui::now())).unwrap();
    assert!(wbird.contains("OpenSSH") && !wbird.contains("nginx") && !wbird.contains(&CLOSED.to_string()), "{}", wbird);
}
