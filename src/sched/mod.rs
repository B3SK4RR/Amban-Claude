//! The scheduler: one supervisor task owns the `FactIndex`, the ready queue, admission and the
//! `JoinSet`. Gates run before any task exists. Admission takes every permit at once or none and
//! never blocks the queue. With approvals pending the hunt is quiescent (interactive) or ends
//! `WaitingForApproval` (unattended).
pub mod admission;
pub mod batches;
pub mod budgets;
pub mod control;
pub mod ferox;
pub mod finisher;
pub mod lane_task;
pub mod logon;
pub mod profile;
pub mod pulse;
pub mod stealth;

pub use admission::Admission;
pub use batches::BatchCollector;
pub use budgets::Budgets;
pub use finisher::Finisher;

use crate::event::{ApprovalKind, DoneInfo, DoneStatus, EngineCmd, EngineEvent, EventSink, ProgressUnit, RingHub, Tally};
use crate::exec::procs::ProcRegistry;
use crate::fact::merge::SCHED_PARSER;
use crate::fact::model::{Confidence, Fact, FactKind, Host, Hostname, HostnameSource, Proto, RType, Reach, ResolveVia, ScopeStatus, Subject};
use crate::fact::store::{FactQuery, LaneClaim, NewApproval, Novelty, StoredFact, UpsertResult};
use crate::fact::{FactIndex, FactRecord, Provenance, StoreHandle};
use crate::install_coord::{Fix, InstallCoord};
use crate::lane::derive::{self, DeriveOpts};
use crate::lane::model::{Artifact, ConcurrencyClass, Egress, Lane, LaneSet, Mode, Part, Placeholder, Risk, TargetKind, Token};
use crate::lane::render::{self, RenderCtx, RenderError, Rendered};
use crate::lane::trigger::{self, EvalCtx};
use crate::net::gate::{self, Allowed, Gate};
use crate::scope::classify::{Ctx, EndpointQuery, EndpointVerdict};
use crate::scope::hosts::{HostsHandle, HostsOutcome, HostsReq, Rejection};
use crate::scope::{OperatorEnv, ScopeChange, ScopeConfig, ScopeDecision, ScopeEngine, ScopeEntry, ScopeSources};
use admission::{Admit, Pacing, PermitSet, SCAN_WINDOW};
use budgets::{BudgetUse, CapKind};
use lane_task::{LaneJob, Runner, TaskEnv, ToolPathFn};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// One `lane_runs` row per instance, persisted so resume is exact.
/// Stored as snake_case TEXT in `lane_runs.state` and in the lane dir's `state.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, strum::EnumString, strum::IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum LaneState {
    /// claimed, in the ready queue
    Pending,
    /// parked on an approvals row (risk, scope/endpoint, cap, fix); holds no permits
    WaitingApproval,
    Running,
    /// ran and parsed
    Done,
    /// ran; its output raised a Handoff
    ReadyForWbird,
    /// hard failure after the one automatic fix
    Failed,
    /// network/VPN/lock errors; re-runnable
    FailedTransient,
    /// re-runnable
    Cancelled,
    /// an operator declined the approval
    Declined,
    /// install failed or no route
    ToolUnavailable,
    /// a placeholder value failed validation
    InvalidInput,
    /// reason: remembered | lean | offline | proxy_unsupported | budget | handoff
    Skipped,
}

/// How one command result is classified for the report and lessons.
/// Stored as snake_case TEXT in `runs.status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::EnumString, strum::IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum Classification {
    Failed,
    FailedTransient,
    Timeout,
    /// `success_when` satisfied, or a `HIGH_VALUE` fact emitted
    Finding,
    /// other facts emitted
    Info,
    /// nothing emitted, clean exit
    Negative,
}

/// What a lane task hands back to the supervisor.
#[derive(Clone, Debug, PartialEq)]
pub struct LaneOutcome {
    pub lane_run_id: i64,
    pub state: LaneState,
    pub reason: String,
    pub facts: Vec<FactRecord>,
    pub fix: Option<FixRequest>,
}

/// A diagnosed fix for a failed lane run: automatic fixes are retried once, `Fix::Run`
/// becomes a `Fix` approval showing the exact argv.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixRequest {
    pub fix: Fix,
    /// the stderr tail the diagnosis was made from, sanitised (shown with the approval)
    pub evidence: String,
}

/// A claimed instance waiting for admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadyInstance {
    pub lane_run_id: i64,
    pub lane_id: String,
    pub trigger_fact_id: i64,
    pub bound_fact_ids: Vec<i64>,
    pub mode: Mode,
    pub attempts: u32,
}

/// An instance parked on an approval: no task, no permits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParkedInstance {
    pub inst: ReadyInstance,
    pub approval_id: i64,
}

pub struct SupervisorDeps {
    pub eng: i64,
    pub mode: Mode,
    pub store: StoreHandle,
    pub scope: ScopeEngine,
    pub hosts: HostsHandle,
    pub lanes: Arc<LaneSet>,
    pub admission: Admission,
    pub budgets: Budgets,
    pub sink: Arc<dyn EventSink>,
    /// The hunt's ring hub, the same one `TuiSink` holds. At lane spawn the supervisor hands
    /// `rings.ring(id)` to `sink.register_lane`, so lane output wakes the UI through the hub's shared
    /// `Notify`. A ring built elsewhere does not wake the App.
    pub rings: Arc<RingHub>,
    pub cmd_rx: mpsc::Receiver<EngineCmd>,
    pub cancel: CancellationToken,
    pub finisher: Arc<dyn Finisher>,
}

/// Where `EngineCmd::ReloadScope` gets the live scope config from.
#[derive(Clone)]
pub enum ScopeReload {
    /// Re-read these sources over the engagement's snapshot (`ScopeSources::effective`), save the
    /// result as the new snapshot, and re-detect the operator environment for `seed` (when given).
    Sources { sources: ScopeSources, seed: Option<IpAddr> },
    /// A function that returns the new config, and a new operator environment when it has one.
    With(ReloadFn),
}

/// A function that produces the live scope config (and maybe a fresh operator environment).
pub type ReloadFn = Arc<dyn Fn() -> Result<(ScopeConfig, Option<OperatorEnv>), String> + Send + Sync>;

/// Opens a tmux pane for a lane with `pane = true`: `(absolute lane dir, lane run id)`.
/// The supervisor calls it once per spawned pane lane.
pub type PaneFn = Arc<dyn Fn(&Path, i64) + Send + Sync>;

/// The hunt's options beyond `SupervisorDeps`. `Default` is production: real spawner, shared
/// install coordinator, tool locator, lock, control socket, subreaper, signals and daily self-heal.
pub struct SupervisorOpts {
    /// `<data>`: lane dirs `<data>/loot/<eng>/<id>/`, locks `<data>/locks/`. Empty: the store's
    /// directory.
    pub data_dir: PathBuf,
    /// what the operator typed (`HuntStarted.target`)
    pub target: String,
    /// seed facts, ingested after the resumed state is rebuilt
    pub seeds: Vec<FactRecord>,
    /// `--proxy`, validated by the renderer
    pub proxy: Option<String>,
    /// `--confirm-noisy`: noisy lanes park on `RiskNoisy`
    pub confirm_noisy: bool,
    /// `--evidence-probes`: `tls-evidence` runs without its per-item `Endpoint` approval
    pub evidence_probes: bool,
    pub lean: bool,
    pub offline: bool,
    pub no_osint: bool,
    /// `--force`: no memory-skip; `force_gen` is bumped before the hunt
    pub force: bool,
    /// the hunt's process registry (the panic hook calls `kill_all` on the same one)
    pub procs: Arc<ProcRegistry>,
    pub install: &'static InstallCoord,
    pub runner: Arc<dyn Runner>,
    /// tool binary → path (`tools::find`)
    pub tool_path: ToolPathFn,
    /// `{wl:NAME}` → path (`render::resolve_wordlist`)
    pub wordlist: ToolPathFn,
    pub reload: Option<ScopeReload>,
    /// a lock already taken (resume); `None`: `run` takes it
    pub lock: Option<control::EngagementLock>,
    /// take the engagement lock when `lock` is `None`
    pub take_lock: bool,
    /// serve `<data>/locks/engagement-<id>.sock`
    pub control_socket: bool,
    /// `sys::become_subreaper()` at start
    pub subreaper: bool,
    /// SIGINT/SIGTERM/SIGHUP cancel the hunt
    pub signals: bool,
    /// `heal::spawn_daily` at start
    pub daily_heal: bool,
    /// `diagnose::can_elevate_here()`
    pub can_elevate: bool,
    /// `sys::is_root()`: drives `{scan_type}`
    pub effective_root: bool,
    /// the LLM fallback is configured (`BESKAR_LLM_URL`)
    pub llm: bool,
    /// the operator said yes to nuclei's intrusive templates
    pub nuclei: bool,
    /// the seed to ask for a sign of life; `None`: nothing is sent and no sweep waits for it
    pub listen: Option<IpAddr>,
    /// stealth quiet time per host, after a lane against it starts and after it ends
    pub stealth_jitter: (Duration, Duration),
    /// stealth gap between two spawns that send target traffic, any host
    pub stealth_gap: (Duration, Duration),
    /// shutdown: how long running lanes get to wind down before every group is killed
    pub drain_grace: Duration,
    /// free bytes the data directory's disk must keep; below it the hunt stops and can be resumed
    pub min_free: u64,
    pub pane: Option<PaneFn>,
    /// diagnostics: incremented once per supervisor loop iteration
    pub loop_counter: Option<Arc<AtomicU64>>,
}

/// Skip reason of a nuclei scan nobody confirmed.
pub const SKIP_NUCLEI: &str = "nuclei_not_confirmed";

impl Default for SupervisorOpts {
    fn default() -> SupervisorOpts {
        SupervisorOpts {
            data_dir: PathBuf::new(),
            target: String::new(),
            seeds: Vec::new(),
            proxy: None,
            confirm_noisy: false,
            evidence_probes: false,
            lean: false,
            offline: false,
            no_osint: false,
            force: false,
            procs: Arc::new(ProcRegistry::new()),
            install: InstallCoord::global(),
            runner: Arc::new(lane_task::ChildRunner),
            tool_path: Arc::new(crate::tools::find),
            wordlist: Arc::new(render::resolve_wordlist),
            reload: None,
            lock: None,
            take_lock: true,
            control_socket: true,
            subreaper: true,
            signals: true,
            daily_heal: true,
            can_elevate: crate::diagnose::can_elevate_here(),
            effective_root: crate::sys::is_root(),
            llm: crate::llm::configured().is_some(),
            nuclei: false,
            listen: None,
            stealth_jitter: profile::STEALTH_JITTER,
            stealth_gap: profile::STEALTH_GAP,
            drain_grace: Duration::from_secs(5),
            min_free: 512 * 1024 * 1024,
            pane: None,
            loop_counter: None,
        }
    }
}

/// A running lane task.
struct Running {
    leader: ReadyInstance,
    members: Vec<ReadyInstance>,
    cancel: CancellationToken,
    /// why the supervisor cancelled it (operator, scope downgrade, shutdown)
    cancel_reason: Option<String>,
    started: Instant,
    /// the endpoint key admission used (stealth: the host gets a quiet time when the lane ends)
    host: Option<String>,
    /// stealth: the content pass this run holds (`stealth::content_key`)
    content_key: Option<String>,
}

/// What one admission pass needs to know about a ready instance.
#[derive(Clone, Debug)]
struct ReadyKey {
    tier: stealth::Tier,
    /// the endpoint key of the per-host limits
    host: Option<String>,
    class: ConcurrencyClass,
    /// it connects to the target
    traffic: bool,
    /// a long lane (stealth)
    long: bool,
    /// the site it has one pass for
    site: Option<String>,
}

/// Whom scope evidence is about: the whole domain, or the address.
fn evidence_key(s: &Subject) -> String {
    match s {
        Subject::Name(n) | Subject::Domain(n) => crate::scope::org::registrable_domain(n).unwrap_or_else(|| n.clone()),
        other => subject_str(other),
    }
}

/// What a pending approval that is not a parked lane decides.
#[derive(Clone, Debug)]
enum Asked {
    Scope { kind: ApprovalKind, subject: Subject },
    Hosts { name: String, ip: IpAddr, fact_id: i64 },
    Cap(CapKind),
}

/// One scope question to put to the operator.
struct Question {
    kind: ApprovalKind,
    subject: Subject,
    reason: String,
    /// the fact that raised it
    fact_id: i64,
}

/// At most this many scope questions wait for an answer at once. The next ones come as these are
/// answered, and the report lists everything nobody was asked about.
pub const MAX_SCOPE_QUESTIONS: usize = 20;

/// Claims or facts held behind one cap approval.
#[derive(Debug, Default)]
struct Held {
    approval: Option<i64>,
    claims: Vec<LaneClaim>,
    /// depth caps hold the facts whose lanes would fire with more depth
    facts: BTreeSet<i64>,
}

/// An approved `Fix::Run` for one lane run.
#[derive(Clone, Debug)]
struct ApprovedFix {
    argv: Vec<String>,
    /// the fix is the lane's own command, run instead (a ruby path fix); else a prerequisite
    replace: bool,
}

/// Where an instance comes from when it reaches the gates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum From {
    Claim,
    Resume,
    Approved,
}

/// How the loop ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Complete,
    Waiting(u32),
    Budget,
    Cancelled,
    Finish,
}

/// What one ingest added.
#[derive(Debug, Default)]
struct Ingested {
    handoffs: Vec<i64>,
}

/// Lane-level results kept for the tally.
#[derive(Clone, Copy, Debug)]
struct Seen {
    state: LaneState,
    class: Option<Classification>,
}

const MAX_INGEST_ROUNDS: usize = 64;

pub struct Supervisor {
    eng: i64,
    mode: Mode,
    store: StoreHandle,
    index: FactIndex,
    scope: ScopeEngine,
    hosts: HostsHandle,
    lanes: Arc<LaneSet>,
    ready: VecDeque<ReadyInstance>,
    parked: HashMap<i64 /*approval*/, ParkedInstance>,
    /// open batches, each with a flush deadline
    batches: BatchCollector,
    joinset: JoinSet<LaneOutcome>,
    admission: Admission,
    budgets: Budgets,
    sink: Arc<dyn EventSink>,
    /// lane rings: `rings.ring(id)` at spawn, then `sink.register_lane(id, ring)`
    rings: Arc<RingHub>,
    cmd_rx: mpsc::Receiver<EngineCmd>,
    cancel: CancellationToken,
    /// writes the report and wbird export
    finisher: Arc<dyn Finisher>,

    opts: SupervisorOpts,
    env: Option<Arc<TaskEnv>>,
    running: HashMap<i64, Running>,
    task_ids: HashMap<tokio::task::Id, i64>,
    /// LLM suggestion calls (`llm-suggest`)
    internal: JoinSet<(ReadyInstance, Result<Vec<crate::llm::Suggestion>, String>)>,
    asked: HashMap<i64, Asked>,
    scope_asked: HashSet<(ApprovalKind, Subject)>,
    /// facts whose question waits for room under [`MAX_SCOPE_QUESTIONS`]
    scope_waiting: BTreeSet<i64>,
    held: HashMap<CapKind, Held>,
    budget_use: BudgetUse,
    /// lane run id → instance key (`for_each` elements, LLM suggestions)
    keys: HashMap<i64, String>,
    /// (name, ip) to the hosts actor's outcome
    hosts_outcomes: HashMap<(String, IpAddr), HostsOutcome>,
    /// instances cancelled by a scope downgrade, re-gated when their subject comes back
    downgraded: HashMap<i64, ReadyInstance>,
    /// gates the operator approved per lane run
    approved_gates: HashMap<i64, HashSet<ApprovalKind>>,
    fixes: HashMap<i64, ApprovedFix>,
    /// members of a parked batch (approval → members)
    parked_members: HashMap<i64, Vec<ReadyInstance>>,
    /// approval → the fix waiting on it
    parked_fix: HashMap<i64, ApprovedFix>,
    /// approvals already shown to the UI (`ApprovalNeeded` once per row)
    announced: HashSet<i64>,
    /// lanes built at runtime: approved LLM suggestions (lane run id → lane)
    adhoc: HashMap<i64, Lane>,
    /// lessons per trigger fact, read once
    lessons: HashMap<i64, HashMap<String, crate::commands::lessons::Lesson>>,
    seen: HashMap<i64, Seen>,
    tally_sent: Tally,
    budget_out: bool,
    op_cancelled: bool,
    /// the hunt is ending: what still comes in is stored, and nothing new starts from it
    closing: bool,
    quiescent_sent: bool,
    cmd_closed: bool,
    started: Option<Instant>,
    /// default-credential attempts per service (ip, port) this hunt (`render::CRED_CAP`)
    cred_used: HashMap<(IpAddr, u16), u32>,
    /// the lane run whose outcome is being ingested: new facts name it in `FactDiscovered`
    ingesting: Option<i64>,
    /// stealth: content passes started this hunt, `stealth::content_key` to lane run
    content_passes: HashMap<String, i64>,
    /// stealth: each catalogue lane's tier, computed once
    tiers: HashMap<String, stealth::Tier>,
}

impl Supervisor {
    pub fn new(deps: SupervisorDeps) -> Supervisor {
        let mut s = Supervisor {
            eng: deps.eng,
            mode: deps.mode,
            store: deps.store,
            index: FactIndex::new(),
            scope: deps.scope,
            hosts: deps.hosts,
            lanes: deps.lanes,
            ready: VecDeque::new(),
            parked: HashMap::new(),
            batches: BatchCollector::new(),
            joinset: JoinSet::new(),
            admission: deps.admission,
            budgets: deps.budgets,
            sink: deps.sink,
            rings: deps.rings,
            cmd_rx: deps.cmd_rx,
            cancel: deps.cancel,
            finisher: deps.finisher,
            opts: SupervisorOpts::default(),
            env: None,
            running: HashMap::new(),
            task_ids: HashMap::new(),
            internal: JoinSet::new(),
            asked: HashMap::new(),
            scope_asked: HashSet::new(),
            scope_waiting: BTreeSet::new(),
            held: HashMap::new(),
            budget_use: BudgetUse::default(),
            keys: HashMap::new(),
            hosts_outcomes: HashMap::new(),
            downgraded: HashMap::new(),
            approved_gates: HashMap::new(),
            fixes: HashMap::new(),
            parked_members: HashMap::new(),
            parked_fix: HashMap::new(),
            announced: HashSet::new(),
            adhoc: HashMap::new(),
            lessons: HashMap::new(),
            seen: HashMap::new(),
            tally_sent: Tally::default(),
            budget_out: false,
            op_cancelled: false,
            closing: false,
            quiescent_sent: false,
            cmd_closed: false,
            started: None,
            cred_used: HashMap::new(),
            ingesting: None,
            content_passes: HashMap::new(),
            tiers: HashMap::new(),
        };
        s.tiers = s.lanes.lanes.iter().map(|l| (l.id.clone(), stealth::tier(l))).collect();
        s.apply_jitter();
        s
    }

    /// Replaces the defaults `new` started from.
    pub fn with_opts(mut self, opts: SupervisorOpts) -> Supervisor {
        self.opts = opts;
        self.apply_jitter();
        self
    }

    fn apply_jitter(&mut self) {
        let p = (self.mode == Mode::Stealth).then_some(Pacing { host: self.opts.stealth_jitter, gap: self.opts.stealth_gap });
        self.admission.set_pacing(p);
    }

    fn data_dir(&self) -> PathBuf {
        if !self.opts.data_dir.as_os_str().is_empty() {
            return self.opts.data_dir.clone();
        }
        self.store.path().parent().filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf).unwrap_or_else(crate::store::data_dir)
    }

    /// Seed, run the loop to the fixpoint, quiescence, budget end or cancel, write the outputs
    /// through the finisher and return the final status.
    pub async fn run(mut self) -> DoneInfo {
        let t0 = std::time::Instant::now();
        self.started = Some(Instant::now());
        let data_dir = self.data_dir();
        let _lock = match self.opts.lock.take() {
            Some(l) => Some(l),
            None if self.opts.take_lock => match control::EngagementLock::acquire(&data_dir, self.eng) {
                Ok(l) => Some(l),
                Err(e) => {
                    tracing::error!(error = %e, "the hunt does not start");
                    let info = DoneInfo { engagement: self.eng, status: DoneStatus::Cancelled, tally: Tally::default(), outputs: Vec::new(), secs: 0.0, silent: None };
                    self.sink.emit(EngineEvent::Done(info.clone())).await;
                    return info;
                }
            },
            None => None,
        };
        let gate_stop = CancellationToken::new();
        let _gate = gate_stop.clone().drop_guard();
        let pulse = self.opts.listen.map(|ip| Arc::new(pulse::Pulse::new(ip)));
        self.env = Some(Arc::new(TaskEnv {
            eng: self.eng,
            mode: self.mode,
            store: self.store.clone(),
            data_dir: data_dir.clone(),
            procs: self.opts.procs.clone(),
            install: self.opts.install,
            runner: self.opts.runner.clone(),
            tool_path: self.opts.tool_path.clone(),
            can_elevate: self.opts.can_elevate,
            offline: self.opts.offline,
            gate: Gate::new(self.opts.proxy.clone(), gate_stop.clone()),
            scans: Default::default(),
            began: std::time::Instant::now(),
            pulse: pulse.clone(),
        }));

        // background helpers, stopped when the hunt ends
        let bg = CancellationToken::new();
        let mut helpers: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let (ctl_tx, mut ctl_rx) = mpsc::channel::<EngineCmd>(8);
        if self.opts.control_socket {
            let (path, tx, c) = (control::socket_path(&data_dir, self.eng), ctl_tx.clone(), bg.clone());
            helpers.push(tokio::spawn(async move {
                if let Err(e) = control::serve(path, tx, c).await {
                    tracing::warn!(error = %e, "control socket not available");
                }
            }));
        }
        if self.opts.signals {
            helpers.push(spawn_signals(self.cancel.clone(), bg.clone()));
        }
        helpers.push(spawn_progress(self.rings.clone(), self.sink.clone(), bg.clone()));
        #[cfg(unix)]
        {
            if self.opts.subreaper {
                if let Err(e) = crate::sys::become_subreaper() {
                    tracing::warn!(error = %e, "cannot become the subreaper");
                }
            }
        }
        // the daily self-heal never holds the hunt up: it is detached at the end
        let heal = if self.opts.daily_heal { crate::heal::spawn_daily(self.opts.install, self.sink.clone()) } else { None };

        self.sink.emit(EngineEvent::HuntStarted { target: self.opts.target.clone(), engagement: self.eng, profile: self.mode, scope: self.scope.summary() }).await;
        if let Some(p) = pulse {
            helpers.push(tokio::spawn(p.listen(self.sink.clone(), bg.clone())));
        }
        self.startup().await;
        let seeds = std::mem::take(&mut self.opts.seeds);
        if !seeds.is_empty() {
            self.process(seeds, false).await;
        }
        let end = self.main_loop(&mut ctl_rx).await;
        // the helpers stop before the drain and the outputs: once `run` returns, the control
        // socket is removed and no task of this hunt is left behind
        drop(ctl_tx);
        bg.cancel();
        for h in helpers {
            if tokio::time::timeout(Duration::from_secs(3), h).await.is_err() {
                tracing::warn!("a supervisor helper did not stop in time");
            }
        }
        if let Some(h) = heal {
            // its blocking pass (if one is running) finishes on its own thread and never touches
            // this hunt; the task that would report its result through our sink goes now
            h.abort();
            let _ = h.await;
        }
        drop(ctl_rx);
        self.shutdown(end, t0).await
    }

    // -----------------------------------------------------------------------------------------
    // The loop
    // -----------------------------------------------------------------------------------------

    fn idle(&self) -> bool {
        self.ready.is_empty() && self.joinset.is_empty() && self.batches.is_empty() && self.internal.is_empty()
    }

    async fn main_loop(&mut self, ctl_rx: &mut mpsc::Receiver<EngineCmd>) -> End {
        let mut ctl_closed = false;
        let mut disk = tokio::time::interval(Duration::from_secs(5));
        loop {
            if let Some(c) = &self.opts.loop_counter {
                c.fetch_add(1, Ordering::Relaxed);
            }
            if self.cancel.is_cancelled() {
                return End::Cancelled;
            }
            let now = Instant::now();
            for leader in self.batches.flush_due(now) {
                self.enqueue(leader);
            }
            if !self.budget_out {
                while self.admit().await {}
            }
            // a batch claimed by the very last outcome is flushed, never dropped
            if self.ready.is_empty() && self.joinset.is_empty() && self.internal.is_empty() && !self.batches.is_empty() {
                for leader in self.batches.flush_all() {
                    self.enqueue(leader);
                }
                continue;
            }
            self.emit_tally();
            if self.budget_out && self.joinset.is_empty() && self.internal.is_empty() {
                return End::Budget;
            }
            if self.idle() {
                self.ask_waiting().await;
                let pending = self.pending_approvals().await;
                if pending == 0 {
                    return if self.op_cancelled { End::Cancelled } else { End::Complete };
                }
                if !self.sink.interactive() || self.cmd_closed {
                    return End::Waiting(pending);
                }
                if !self.quiescent_sent {
                    self.quiescent_sent = true;
                    self.sink.emit(EngineEvent::Quiescent { pending }).await;
                }
            } else {
                self.quiescent_sent = false;
            }
            let wake = if self.ready.is_empty() || self.budget_out { None } else { self.admission.next_wake() };
            let batch_deadline = self.batches.next_deadline();
            let budget_deadline = self.budgets.deadline_at();
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return End::Cancelled,
                cmd = self.cmd_rx.recv(), if !self.cmd_closed => match cmd {
                    Some(c) => {
                        if let Some(end) = self.apply(c).await {
                            return end;
                        }
                    }
                    None => self.cmd_closed = true,
                },
                cmd = ctl_rx.recv(), if !ctl_closed => match cmd {
                    Some(EngineCmd::ReloadScope) => {
                        self.apply(EngineCmd::ReloadScope).await;
                    }
                    Some(_) => {}
                    None => ctl_closed = true,
                },
                res = self.joinset.join_next_with_id(), if !self.joinset.is_empty() => {
                    if let Some(res) = res {
                        self.on_join(res).await;
                    }
                }
                res = self.internal.join_next(), if !self.internal.is_empty() => {
                    if let Some(Ok((inst, r))) = res {
                        self.on_suggestions(inst, r).await;
                    }
                }
                _ = disk.tick() => {
                    let dir = &self.opts.data_dir;
                    if let Some(free) = crate::sys::free_bytes(dir).filter(|f| *f < self.opts.min_free) {
                        let lines = vec![
                            format!("only {} MB free on the disk that holds {}: the hunt stops here", free / (1024 * 1024), dir.display()),
                            format!("make room, then continue with: beskar --resume {}", self.eng),
                        ];
                        self.sink.emit(EngineEvent::Finding { id: 0, severity: crate::fact::model::Severity::High, lines }).await;
                        return End::Finish;
                    }
                }
                _ = sleep_opt(wake), if wake.is_some() => {}
                _ = sleep_opt(batch_deadline), if batch_deadline.is_some() => {}
                _ = tokio::time::sleep_until(budget_deadline), if !self.budget_out => {
                    tracing::info!("the wall-clock budget ran out: no new lanes; running lanes finish");
                    self.budget_out = true;
                    self.sink.emit(EngineEvent::CapReached { kind: "time".into(), held: self.ready.len() as u32 }).await;
                }
            }
        }
    }

    async fn pending_approvals(&self) -> u32 {
        match self.store.open_approvals(self.eng).await {
            Ok(v) => v.len() as u32,
            Err(e) => {
                tracing::warn!(error = %e, "open approvals");
                self.parked.len() as u32
            }
        }
    }

    async fn shutdown(&mut self, end: End, t0: std::time::Instant) -> DoneInfo {
        let work_left = !self.ready.is_empty() || !self.joinset.is_empty() || !self.batches.is_empty();
        self.closing = true;
        if !self.joinset.is_empty() {
            let why = match end {
                End::Finish => "finish",
                _ => "shutdown",
            };
            for r in self.running.values_mut() {
                r.cancel_reason.get_or_insert_with(|| why.to_string());
                r.cancel.cancel();
            }
            let deadline = Instant::now() + self.opts.drain_grace;
            while !self.joinset.is_empty() {
                match tokio::time::timeout_at(deadline, self.joinset.join_next_with_id()).await {
                    Ok(Some(res)) => self.on_join(res).await,
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
            if !self.joinset.is_empty() {
                // every group this hunt created, then the subreaped descendants
                self.opts.procs.kill_all();
                self.joinset.abort_all();
                while let Some(res) = self.joinset.join_next_with_id().await {
                    // the time is up: the state is kept, and a resume runs the lane again
                    let res = res.map(|(tid, o)| (tid, LaneOutcome { facts: Vec::new(), state: LaneState::Cancelled, reason: "shutdown".into(), fix: None, ..o }));
                    self.on_join(res).await;
                }
            }
            self.opts.procs.kill_all();
        }
        self.internal.abort_all();
        while self.internal.join_next().await.is_some() {}
        let pending = self.pending_approvals().await;
        let status = match end {
            End::Complete => DoneStatus::Complete,
            End::Waiting(n) => DoneStatus::WaitingForApproval { pending: n },
            End::Budget => DoneStatus::BudgetExhausted,
            End::Cancelled => DoneStatus::Cancelled,
            End::Finish if pending > 0 => DoneStatus::WaitingForApproval { pending },
            End::Finish if work_left || self.op_cancelled => DoneStatus::Cancelled,
            End::Finish => DoneStatus::Complete,
        };
        if self.budget_use.urls_dropped > 0 {
            tracing::warn!(dropped = self.budget_use.urls_dropped, "url facts dropped past the storage budget");
        }
        let outputs = match self.finisher.finish(self.eng, &status).await {
            Ok(o) => o.report_md.into_iter().chain(o.wbird_json).collect(),
            Err(e) => {
                tracing::error!(error = %e, "writing the outputs failed");
                Vec::new()
            }
        };
        let silent = self.env.as_ref().and_then(|e| e.pulse.as_ref()).filter(|p| p.never_answered()).map(|p| p.ip);
        let info = DoneInfo { engagement: self.eng, status, tally: self.tally(), outputs, secs: t0.elapsed().as_secs_f64(), silent };
        self.sink.emit(EngineEvent::Done(info.clone())).await;
        info
    }

    // -----------------------------------------------------------------------------------------
    // Startup and resume
    // -----------------------------------------------------------------------------------------

    async fn startup(&mut self) {
        match self.store.query_facts(FactQuery { eng: self.eng, ..FactQuery::default() }).await {
            Ok(all) => {
                for f in all {
                    self.index.insert(f);
                }
            }
            Err(e) => tracing::error!(error = %e, "loading the engagement's facts"),
        }
        let resumed = !self.index.is_empty();
        let decided = self.replay_decided().await;
        // pending approvals that are not lane runs
        let mut open = self.store.open_approvals(self.eng).await.unwrap_or_default();
        self.drop_pointless_questions(&mut open).await;
        for a in &open {
            if a.lane_run_id.is_some() {
                continue;
            }
            match a.kind {
                ApprovalKind::Cap => {
                    if let Some(cap) = a.batch_key.as_deref().and_then(CapKind::from_batch_key) {
                        self.asked.insert(a.id, Asked::Cap(cap));
                        self.held.entry(cap).or_default().approval = Some(a.id);
                    }
                }
                ApprovalKind::HostsException => {
                    if let Some(f) = a.fact_id.and_then(|id| self.index.get(id)) {
                        if let Some((name, ip)) = name_ip(&f.rec.fact) {
                            self.asked.insert(a.id, Asked::Hosts { name, ip, fact_id: f.id });
                        }
                    }
                }
                k => {
                    if let Some(subject) = a.batch_key.as_deref().and_then(|b| b.strip_prefix("scope:")).and_then(parse_subject) {
                        self.scope_asked.insert((k, subject.clone()));
                        self.asked.insert(a.id, Asked::Scope { kind: k, subject });
                    }
                }
            }
            self.announced.insert(a.id);
            self.sink.emit(EngineEvent::ApprovalNeeded { id: a.id, kind: a.kind, summary: a.summary.clone(), evidence: a.evidence.clone(), argv: a.argv.clone() }).await;
        }
        // lane runs
        let rows = self.store.lane_runs(self.eng, &[]).await.unwrap_or_default();
        let gen = self.force_gen().await;
        self.budget_use.lane_runs = rows.len().min(u32::MAX as usize) as u32;
        let mut regate: Vec<(ReadyInstance, From)> = Vec::new();
        let mut declined: Vec<ReadyInstance> = Vec::new();
        for row in rows {
            self.keys.insert(row.id, row.instance_key.clone());
            let inst = ReadyInstance { lane_run_id: row.id, lane_id: row.lane_id.clone(), trigger_fact_id: row.trigger_fact_id, bound_fact_ids: row.bound_fact_ids.clone(), mode: row.mode, attempts: row.attempts };
            if row.gen == gen && row.attempts > 0 {
                self.count_spent_logins(&inst);
            }
            if row.mode != self.mode || row.gen != gen {
                continue;
            }
            self.seen.insert(row.id, Seen { state: row.state, class: lane_task::class_of_reason(&row.reason) });
            let lane_known = self.lanes.get(&row.lane_id).is_some();
            if row.instance_key.contains("|llm=") && row.state != LaneState::WaitingApproval {
                match (decided.get(&row.id).and_then(|d| d.2.as_ref()), self.lanes.get("llm-suggest")) {
                    (Some(argv), Some(base)) => {
                        if let Some(l) = adhoc_lane(base, argv) {
                            self.adhoc.insert(row.id, l);
                        }
                    }
                    // a suggestion nobody approved never runs
                    _ => continue,
                }
            }
            match row.state {
                LaneState::Pending | LaneState::Running | LaneState::Cancelled | LaneState::FailedTransient if lane_known || row.lane_id == "llm-suggest" => regate.push((inst, From::Resume)),
                LaneState::ToolUnavailable if lane_known => {
                    let tool = self.lanes.get(&row.lane_id).map(|l| l.tool.clone()).unwrap_or_default();
                    if self.opts.install.is_present(&tool).await {
                        regate.push((inst, From::Resume));
                    }
                }
                LaneState::Skipped if row.reason == "offline" && !self.opts.offline => regate.push((inst, From::Resume)),
                LaneState::Skipped if row.reason == SKIP_NUCLEI && self.opts.nuclei => regate.push((inst, From::Resume)),
                LaneState::WaitingApproval => {
                    let mine: Vec<_> = open.iter().filter(|a| a.lane_run_id == Some(row.id)).cloned().collect();
                    let argv = mine.first().and_then(|a| a.argv.clone()).or_else(|| decided.get(&row.id).and_then(|d| d.2.clone()));
                    let kind = mine.first().map(|a| a.kind).or_else(|| decided.get(&row.id).map(|d| d.0));
                    if kind == Some(ApprovalKind::Llm) {
                        if let (Some(argv), Some(base)) = (argv.as_ref(), self.lanes.get("llm-suggest")) {
                            if let Some(l) = adhoc_lane(base, argv) {
                                self.adhoc.insert(row.id, l);
                            }
                        }
                    }
                    match (mine.first(), decided.get(&row.id)) {
                        (Some(a), _) => {
                            if a.kind == ApprovalKind::Fix {
                                if let Some(argv) = &a.argv {
                                    let replace = self.lane_for(&inst).is_some_and(|l| is_replacement(&l, argv));
                                    self.parked_fix.insert(a.id, ApprovedFix { argv: argv.clone(), replace });
                                }
                            }
                            self.parked.insert(a.id, ParkedInstance { inst, approval_id: a.id });
                        }
                        // decided while nothing ran: apply the answer now
                        (None, Some((ApprovalKind::Fix, true, Some(argv)))) => {
                            let replace = self.lane_for(&inst).is_some_and(|l| is_replacement(&l, argv));
                            self.fixes.insert(row.id, ApprovedFix { argv: argv.clone(), replace });
                            self.enqueue(inst);
                        }
                        (None, Some((_, true, _))) => regate.push((inst, From::Approved)),
                        (None, Some((_, false, _))) => declined.push(inst),
                        (None, None) => regate.push((inst, From::Resume)),
                    }
                }
                _ => {}
            }
        }
        // re-classify everything (scope may have changed), then the re-runnable rows, then every
        // fact once more: claims are idempotent, so this only adds what a crash lost
        self.process(Vec::new(), true).await;
        if resumed {
            // a question that was dropped above may still stand for its whole domain
            let left: Vec<i64> = self.index.iter().filter(|f| f.rec.scope != ScopeStatus::InScope && !f.recalled()).map(|f| f.id).collect();
            self.ask_scope(left).await;
        }
        self.finish_state(&declined, LaneState::Declined, "declined", 0.0).await;
        for (inst, from) in regate {
            self.emit_state(inst.lane_run_id, LaneState::Pending, "resumed", 0.0).await;
            self.gate(inst, from).await;
        }
        if resumed {
            let ids: Vec<i64> = self.index.iter().map(|f| f.id).collect();
            for id in ids {
                self.evaluate_fact(id).await;
            }
            #[cfg(unix)]
            {
                let orphans = ProcRegistry::orphans(self.eng);
                if !orphans.is_empty() {
                    let mut lines = vec![format!("{} processes from an earlier run of engagement #{} are still alive:", orphans.len(), self.eng)];
                    lines.extend(orphans.iter().take(10).map(|o| format!("  pid {} {}", o.pid, o.cmdline)));
                    lines.push(format!("remove them with: beskar doctor --orphans --engagement {} --kill", self.eng));
                    self.sink.emit(EngineEvent::Finding { id: 0, severity: crate::fact::model::Severity::Medium, lines }).await;
                }
            }
        }
    }

    async fn force_gen(&self) -> i64 {
        let eng = self.eng;
        self.store
            .read(move |c| {
                use rusqlite::OptionalExtension;
                Ok(c.query_row("SELECT force_gen FROM engagements WHERE id=?1", [eng], |r| r.get::<_, i64>(0)).optional()?.unwrap_or(0))
            })
            .await
            .unwrap_or(0)
    }

    /// Replay the operator's decided answers into the scope engine, the budgets and the
    /// approved gates of lane runs. Returns the latest decided lane approval per lane run.
    async fn replay_decided(&mut self) -> HashMap<i64, (ApprovalKind, bool, Option<Vec<String>>)> {
        let eng = self.eng;
        type Row = (String, Option<i64>, Option<i64>, Option<String>, String, String, Option<String>);
        let rows: Vec<Row> = self
            .store
            .read(move |c| {
                let mut st = c.prepare("SELECT kind, fact_id, lane_run_id, batch_key, summary, state, argv_json FROM approvals WHERE engagement_id=?1 AND state IN ('approved','declined') ORDER BY id")?;
                let rows = st.query_map([eng], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await
            .unwrap_or_default();
        let mut lanes = HashMap::new();
        for (kind, fact_id, lane_run, batch_key, summary, state, argv) in rows {
            let approved = state == "approved";
            let Ok(kind) = kind.parse::<ApprovalKind>() else { continue };
            if let Some(lr) = lane_run {
                if approved && matches!(kind, ApprovalKind::RiskNoisy | ApprovalKind::RiskIntrusive | ApprovalKind::Endpoint | ApprovalKind::Llm) {
                    self.approved_gates.entry(lr).or_default().insert(kind);
                }
                lanes.insert(lr, (kind, approved, argv.and_then(|a| serde_json::from_str::<Vec<String>>(&a).ok())));
                continue;
            }
            match kind {
                ApprovalKind::ScopeThirdParty | ApprovalKind::ScopeUnlinked | ApprovalKind::ScopeSubsidiary | ApprovalKind::ScopeNetwork => {
                    if let Some(subject) = batch_key.as_deref().and_then(|b| b.strip_prefix("scope:")).and_then(parse_subject) {
                        self.scope_decide(kind, &subject, approved);
                    }
                }
                ApprovalKind::HostsException if approved => {
                    if let Some((name, _)) = fact_id.and_then(|id| self.index.get(id)).and_then(|f| name_ip(&f.rec.fact)) {
                        self.scope.approve_hosts_exception(&name);
                    }
                }
                ApprovalKind::Cap if approved => {
                    if let Some(cap) = batch_key.as_deref().and_then(CapKind::from_batch_key) {
                        let n = summary.trim_start_matches('+').split(|c: char| !c.is_ascii_digit()).next().and_then(|d| d.parse().ok()).unwrap_or(1);
                        self.budget_use.raise(cap, n);
                    }
                }
                _ => {}
            }
        }
        lanes
    }

    fn scope_decide(&mut self, kind: ApprovalKind, subject: &Subject, approved: bool) {
        match (approved, kind, subject) {
            (true, ApprovalKind::ScopeThirdParty, Subject::Ip(ip)) => self.scope.approve_third_party(*ip),
            (true, _, s) => self.scope.approve(s.clone()),
            (false, _, s) => self.scope.decline(s.clone()),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Ingest
    // -----------------------------------------------------------------------------------------

    /// The bound domains derivations may bind public names under.
    fn bound_domains(&self) -> BTreeSet<String> {
        let mut b = self.scope.org().registrable_domains.clone();
        for e in &self.scope.config().entries {
            match e {
                ScopeEntry::Domain(d) => {
                    b.insert(d.clone());
                }
                ScopeEntry::Wildcard(w) => {
                    b.insert(w.trim_start_matches("*.").to_string());
                }
                ScopeEntry::Cidr(_) => {}
            }
        }
        b
    }

    /// Url storage cap and a first, placeholder-replacing classification. The
    /// authoritative classification runs after the facts are in the index.
    fn prepare_records(&mut self, recs: Vec<FactRecord>) -> Vec<FactRecord> {
        let stored_urls = self.index.of_kind(FactKind::Url).len() as u64;
        let mut new_urls = 0u64;
        let ctx = self.scope.ctx(&self.index);
        let mut out = Vec::with_capacity(recs.len());
        for mut r in recs {
            if r.fact.kind() == FactKind::Url && self.index.find(FactKind::Url, &r.fact.identity()).is_none() {
                if stored_urls + new_urls >= u64::from(self.budgets.max_urls_stored) {
                    self.budget_use.urls_dropped += 1;
                    continue;
                }
                new_urls += 1;
            }
            r.scope = ctx.classify_fact(&r.fact).status;
            out.push(r);
        }
        out
    }

    /// Read back the stored form of these facts (merged attrs, canonical identity).
    async fn read_facts(&self, wanted: Vec<(i64, FactKind, Subject)>) -> Vec<StoredFact> {
        if wanted.is_empty() {
            return Vec::new();
        }
        let eng = self.eng;
        self.store
            .read(move |c| {
                let mut out = Vec::with_capacity(wanted.len());
                for (id, k, s) in wanted {
                    let q = FactQuery { eng, kinds: vec![k], subject: Some(s), ..FactQuery::default() };
                    if let Some(f) = crate::fact::store::query_facts_on(c, &q)?.into_iter().find(|f| f.id == id) {
                        out.push(f);
                    }
                }
                Ok(out)
            })
            .await
            .unwrap_or_default()
    }

    /// The whole ingest pipeline for `recs`; `full` forces a re-classification of every fact
    /// (approvals, reloads, startup).
    async fn process(&mut self, recs: Vec<FactRecord>, full: bool) -> Ingested {
        let mut out = Ingested::default();
        let mut queue = recs;
        let mut to_eval: BTreeSet<i64> = BTreeSet::new();
        let mut force_full = full;
        for _round in 0..MAX_INGEST_ROUNDS {
            if queue.is_empty() && !force_full {
                break;
            }
            let batch = self.prepare_records(std::mem::take(&mut queue));
            let mut touched: Vec<i64> = Vec::new();
            let mut new_ids: BTreeSet<i64> = BTreeSet::new();
            if !batch.is_empty() {
                let keys: Vec<(FactKind, Subject)> = batch
                    .iter()
                    .map(|r| {
                        let mut f = r.fact.clone();
                        f.canonicalize();
                        (f.kind(), f.subject())
                    })
                    .collect();
                let results: Vec<UpsertResult> = match self.store.upsert_facts(self.eng, batch).await {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::error!(error = %e, "upsert");
                        break;
                    }
                };
                let mut wanted = Vec::new();
                let mut seen_ids = HashSet::new();
                for (r, (k, s)) in results.iter().zip(keys) {
                    if !seen_ids.insert(r.fact_id) {
                        continue;
                    }
                    match r.novelty {
                        Novelty::Unchanged => {
                            // the depth only ever drops; a lower depth may let it fire now
                            if let Some(mut f) = self.index.get(r.fact_id).cloned() {
                                if r.depth < f.rec.depth {
                                    f.rec.depth = r.depth;
                                    self.index.insert(f);
                                    to_eval.insert(r.fact_id);
                                }
                            }
                        }
                        Novelty::New => {
                            new_ids.insert(r.fact_id);
                            wanted.push((r.fact_id, k, s));
                        }
                        Novelty::Changed { .. } => wanted.push((r.fact_id, k, s)),
                    }
                }
                let fresh = self.read_facts(wanted).await;
                for f in fresh {
                    touched.push(f.id);
                    self.index.insert(f);
                }
                if touched.iter().any(|id| self.index.get(*id).is_some_and(|f| f.rec.fact.kind() == FactKind::DomainInfo)) {
                    self.refresh_users().await;
                }
            }
            // scope
            let evidence = force_full || touched.iter().any(|id| self.index.get(*id).is_some_and(|f| affects_scope(f.rec.fact.kind())));
            force_full = false;
            let flipped = self.rescope(&touched, &new_ids, evidence).await;
            for id in &new_ids {
                if let Some(f) = self.index.get(*id) {
                    let ev = EngineEvent::FactDiscovered { fact_id: f.id, kind: f.rec.fact.kind(), summary: summary(&f.rec.fact), subject: subject_str(&f.rec.fact.subject()), scope: f.rec.scope, lane_run: self.ingesting };
                    if f.rec.fact.kind() == FactKind::Handoff {
                        out.handoffs.push(f.id);
                    }
                    self.sink.emit(ev).await;
                }
            }
            // on the way out nothing new starts; a resume derives and claims from what is stored
            if self.closing {
                return out;
            }
            // derivations, then /etc/hosts, before any claim
            let mut changed: BTreeSet<i64> = touched.iter().copied().collect();
            changed.extend(flipped.iter().copied());
            let bound = self.bound_domains();
            let dopts = DeriveOpts { max_san_set: self.scope.config().max_san_set, bound_domains: Some(&bound), lanes: Some(&self.lanes) };
            for id in &changed {
                if let Some(f) = self.index.get(*id) {
                    queue.extend(derive::derive_with(f, &self.index, &dopts));
                }
            }
            let reach = self.hosts_round(&changed, evidence).await;
            queue.extend(reach);
            to_eval.extend(changed);
        }
        if !queue.is_empty() {
            tracing::warn!(left = queue.len(), "ingest stopped after {} rounds", MAX_INGEST_ROUNDS);
        }
        for id in to_eval {
            self.evaluate_fact(id).await;
        }
        self.ask_waiting().await;
        out
    }

    /// Users may be re-keyed (or merged away) when a `DomainInfo` maps their NetBIOS domain.
    async fn refresh_users(&mut self) {
        let Ok(users) = self.store.query_facts(FactQuery { eng: self.eng, kinds: vec![FactKind::User], ..FactQuery::default() }).await else { return };
        let live: HashSet<i64> = users.iter().map(|u| u.id).collect();
        let stale: Vec<i64> = self.index.of_kind(FactKind::User).iter().map(|f| f.id).filter(|id| !live.contains(id)).collect();
        for id in stale {
            self.index.remove(id);
        }
        for u in users {
            self.index.insert(u);
        }
    }

    /// Classify and apply. `full`: every fact (the org may have grown); otherwise only the
    /// touched ones. Returns the facts whose scope (or reason) changed and that may fire now.
    async fn rescope(&mut self, touched: &[i64], new_ids: &BTreeSet<i64>, full: bool) -> Vec<i64> {
        let changes: Vec<ScopeChange> = if full {
            self.scope.reclassify(&self.index)
        } else {
            let ctx = self.scope.ctx(&self.index);
            touched
                .iter()
                .filter_map(|id| self.index.get(*id))
                .filter_map(|f| {
                    let to = ctx.classify_fact(&f.rec.fact);
                    (to.status != f.rec.scope || to.reason != f.scope_reason).then(|| ScopeChange { fact_id: f.id, kind: f.rec.fact.kind(), subject: f.rec.fact.subject(), from: f.rec.scope, from_reason: f.scope_reason.clone(), to })
                })
                .collect()
        };
        // new facts whose placeholder already matched still need their approval
        let mut ask: Vec<i64> = new_ids.iter().copied().filter(|id| self.index.get(*id).is_some_and(|f| f.rec.scope != ScopeStatus::InScope)).collect();
        let flipped = self.apply_changes(&changes, new_ids).await;
        ask.extend(changes.iter().filter(|c| c.to.status != ScopeStatus::InScope && c.to.status != c.from).map(|c| c.fact_id));
        ask.sort_unstable();
        ask.dedup();
        // answered by evidence first: that makes room for the next question
        if !changes.is_empty() {
            self.resolve_stale_scope().await;
        }
        self.scope_waiting.extend(ask);
        if full {
            self.push_hosts_policy().await;
        }
        flipped
    }

    /// A scope approval whose subject has since become InScope on its own (observed-on binding,
    /// reload, new evidence), or turned out to be somebody else's, asks for nothing any more. It is closed
    /// as resolved, so a finished hunt does not wait on it. Nobody answered it: a resume decides again from
    /// the scope and the evidence.
    async fn resolve_stale_scope(&mut self) {
        let stale: Vec<(i64, bool)> = {
            let ctx = self.scope.ctx(&self.index);
            self.asked
                .iter()
                .filter_map(|(id, a)| match a {
                    Asked::Scope { kind, subject } => settled(&ctx, *kind, subject).map(|in_scope| (*id, in_scope)),
                    _ => None,
                })
                .collect()
        };
        if stale.is_empty() {
            return;
        }
        let ids: Vec<i64> = stale.iter().map(|(id, _)| *id).collect();
        if let Err(e) = self.store.approvals_resolve(ids).await {
            tracing::warn!(error = %e, "closing scope approvals");
            return;
        }
        for (id, in_scope) in stale {
            self.asked.remove(&id);
            tracing::info!(approval = id, in_scope, "scope approval settled by evidence");
            self.sink.emit(if in_scope { EngineEvent::ApprovalResolved { id, approved: true } } else { EngineEvent::ApprovalWithdrawn { id } }).await;
        }
    }

    /// Before a resumed hunt shows its open questions: close the ones it would not ask today.
    async fn drop_pointless_questions(&mut self, open: &mut Vec<crate::fact::store::ApprovalRow>) {
        if open.iter().all(|a| a.lane_run_id.is_some()) {
            return;
        }
        self.scope.refresh_org(&self.index);
        let ctx = self.scope.ctx(&self.index);
        let mut kept: HashSet<Subject> = HashSet::new();
        let (keep, drop): (Vec<_>, Vec<_>) = std::mem::take(open).into_iter().partition(|a| {
            let Some(key) = a.batch_key.as_deref().filter(|_| a.lane_run_id.is_none()) else { return true };
            if let Some(ip) = key.strip_prefix("probe:").and_then(|x| x.parse::<IpAddr>().ok()) {
                return ctx.question(FactKind::Host, &Subject::Ip(ip), &ctx.classify_ip(ip)).is_some();
            }
            let Some(s) = key.strip_prefix("scope:").and_then(parse_subject) else { return true };
            settled(&ctx, a.kind, &s).is_none() && kept.len() < MAX_SCOPE_QUESTIONS && kept.insert(s)
        });
        *open = keep;
        if !drop.is_empty() {
            tracing::info!(dropped = drop.len(), "open questions this version would not ask");
            if let Err(e) = self.store.approvals_resolve(drop.iter().map(|a| a.id).collect()).await {
                tracing::warn!(error = %e, "closing scope approvals");
            }
        }
    }

    async fn apply_changes(&mut self, changes: &[ScopeChange], new_ids: &BTreeSet<i64>) -> Vec<i64> {
        if changes.is_empty() {
            return Vec::new();
        }
        let writes: Vec<(i64, ScopeStatus, String)> = changes.iter().map(|c| (c.fact_id, c.to.status, c.to.reason.clone())).collect();
        let res = self
            .store
            .write(move |c| {
                for (id, s, r) in &writes {
                    crate::fact::store::set_scope_tx(c, *id, *s, r)?;
                }
                Ok(())
            })
            .await;
        if let Err(e) = res {
            tracing::error!(error = %e, "set_scope");
        }
        let mut flipped = Vec::new();
        let mut downgrade = false;
        for c in changes {
            self.index.set_scope(c.fact_id, c.to.status, c.to.reason.clone());
            if !new_ids.contains(&c.fact_id) && c.from != c.to.status {
                self.sink.emit(EngineEvent::ScopeChanged { fact_id: c.fact_id, from: c.from, to: c.to.status, reason: c.to.reason.clone() }).await;
            }
            if c.is_downgrade() {
                downgrade = true;
            }
            if c.to.status != ScopeStatus::OutOfScope {
                flipped.push(c.fact_id);
            }
        }
        if downgrade {
            for req in crate::scope::downgrade_requests(self.eng, changes, &self.index) {
                if let HostsReq::Remove { name, .. } = &req {
                    let name = name.clone();
                    self.hosts_outcomes.retain(|(n, _), _| *n != name);
                }
                if let Err(e) = self.hosts.request(req).await {
                    tracing::warn!(error = %e, "hosts removal");
                }
            }
            self.revalidate("scope_downgrade").await;
        }
        // an upgrade brings instances cancelled by an earlier downgrade back
        if changes.iter().any(|c| c.is_upgrade()) && !self.downgraded.is_empty() {
            let back: Vec<ReadyInstance> = self.downgraded.values().filter(|i| self.still_valid(i)).cloned().collect();
            for inst in back {
                self.downgraded.remove(&inst.lane_run_id);
                self.emit_state(inst.lane_run_id, LaneState::Pending, "scope restored", 0.0).await;
                self.gate(inst, From::Resume).await;
            }
        }
        flipped
    }

    /// The subjects that keep a non-InScope fact from firing, with their decision.
    fn blocking(ctx: &Ctx<'_>, f: &StoredFact) -> Vec<(Subject, ScopeDecision, FactKind)> {
        let mut out = Vec::new();
        let pair = |name: &str, ip: IpAddr, out: &mut Vec<(Subject, ScopeDecision, FactKind)>| {
            let n = ctx.classify_name(name, false);
            if n.status != ScopeStatus::InScope {
                out.push((Subject::Name(crate::fact::identity::name(name)), n, FactKind::Hostname));
            }
            let i = ctx.classify_ip(ip);
            if i.status != ScopeStatus::InScope {
                out.push((Subject::Ip(ip.to_canonical()), i, FactKind::Host));
            }
        };
        match &f.rec.fact {
            Fact::Resolution(r) => pair(&r.name, r.ip, &mut out),
            Fact::Vhost(v) => pair(&v.hostname, v.ip, &mut out),
            Fact::WebRoot(w) if w.hostname.as_deref().is_some_and(|h| !h.is_empty()) => pair(w.hostname.as_deref().unwrap_or(""), w.ip, &mut out),
            Fact::Nameserver(n) => out.push((Subject::Domain(crate::fact::identity::name(&n.domain)), ScopeDecision { status: f.rec.scope, reason: f.scope_reason.clone() }, FactKind::Domain)),
            other => {
                let s = other.subject();
                let k = match (&s, other.kind()) {
                    (_, FactKind::Network) => FactKind::Network,
                    (Subject::Ip(_), _) => FactKind::Host,
                    (Subject::Name(_), _) => FactKind::Hostname,
                    (Subject::Domain(_), _) => FactKind::Domain,
                    (Subject::Cert(_), _) => FactKind::Cert,
                };
                out.push((s, ScopeDecision { status: f.rec.scope, reason: f.scope_reason.clone() }, k));
            }
        }
        out
    }

    /// Ask what waits for room, or waited for the lookups that could answer it.
    async fn ask_waiting(&mut self) {
        if !self.scope_waiting.is_empty() && !self.closing {
            let ids = std::mem::take(&mut self.scope_waiting);
            self.ask_scope(ids.into_iter().collect()).await;
        }
    }

    /// The domains and addresses a queued or running lane is still collecting scope evidence about.
    fn evidence_due(&self) -> HashSet<String> {
        let lanes: HashSet<&str> = self.lanes.lanes.iter().filter(|l| l.evidence).map(|l| l.id.as_str()).collect();
        let runs = self.running.values().flat_map(|r| &r.members);
        self.ready
            .iter()
            .chain(self.batches.instances())
            .chain(runs)
            .filter(|i| lanes.contains(i.lane_id.as_str()))
            .filter_map(|i| self.index.get(i.trigger_fact_id))
            .map(|f| evidence_key(&f.rec.fact.subject()))
            .collect()
    }

    /// Open the scope approvals these non-InScope facts need, one per subject, while there is room. A
    /// question a running lookup may still answer waits for it.
    async fn ask_scope(&mut self, facts: Vec<i64>) {
        if facts.is_empty() {
            return;
        }
        let mut hold: Vec<i64> = Vec::new();
        let questions: Vec<Question> = {
            let ctx = self.scope.ctx(&self.index);
            let due = self.evidence_due();
            let mut seen: HashSet<(ApprovalKind, Subject)> = HashSet::new();
            let mut out = Vec::new();
            for f in facts.into_iter().filter_map(|id| self.index.get(id)).filter(|f| f.rec.scope != ScopeStatus::InScope) {
                for (subject, d, kind) in Self::blocking(&ctx, f) {
                    let Some((kind, subject)) = ctx.question(kind, &subject, &d) else { continue };
                    let key = (kind, subject);
                    if self.scope_asked.contains(&key) || seen.contains(&key) {
                        continue;
                    }
                    if due.contains(&evidence_key(&key.1)) {
                        hold.push(f.id);
                        continue;
                    }
                    out.push(Question { kind, subject: key.1.clone(), reason: d.reason, fact_id: f.id });
                    seen.insert(key);
                }
            }
            out
        };
        self.scope_waiting.extend(hold);
        let mut room = MAX_SCOPE_QUESTIONS.saturating_sub(self.asked.values().filter(|a| matches!(a, Asked::Scope { .. })).count());
        for Question { kind: akind, subject, reason, fact_id } in questions {
            if room == 0 {
                self.scope_waiting.insert(fact_id);
                continue;
            }
            self.scope_asked.insert((akind, subject.clone()));
            let rep = representative(&self.index, &subject).unwrap_or(fact_id);
            let line = format!("{} {} ({})", scope_verb(akind), subject_str(&subject), reason);
            let evidence = self.index.get(rep).map(|f| format!("{}: {}", <&'static str>::from(f.rec.fact.kind()), summary(&f.rec.fact))).unwrap_or_default();
            let a = NewApproval { eng: self.eng, kind: akind, fact_id: Some(rep), lane_run_id: None, batch_key: Some(format!("scope:{}", subject)), summary: line.clone(), evidence: evidence.clone(), argv: None };
            if let Some(id) = self.open_approval(a).await {
                room -= 1;
                self.asked.insert(id, Asked::Scope { kind: akind, subject });
                if self.announced.insert(id) {
                    self.sink.emit(EngineEvent::ApprovalNeeded { id, kind: akind, summary: line, evidence, argv: None }).await;
                }
            }
        }
    }

    /// `approval_open`, or the id of the row already pending for the same thing.
    async fn open_approval(&self, a: NewApproval) -> Option<i64> {
        let (kind, fact, lr, key) = (a.kind, a.fact_id, a.lane_run_id, a.batch_key.clone());
        match self.store.approval_open(a).await {
            Ok(Some(id)) => Some(id),
            Ok(None) => self.store.open_approvals(self.eng).await.ok()?.into_iter().find(|r| r.kind == kind && r.fact_id == fact && r.lane_run_id == lr && r.batch_key == key).map(|r| r.id),
            Err(e) => {
                tracing::error!(error = %e, "approval_open");
                None
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // /etc/hosts
    // -----------------------------------------------------------------------------------------

    async fn push_hosts_policy(&mut self) {
        let policy = self.scope.hosts_policy(&self.index);
        self.open_gate(&policy.in_scope, &[]);
        if let Err(e) = self.hosts.set_policy(self.eng, policy).await {
            tracing::warn!(error = %e, "hosts policy");
        }
    }

    /// What browsers may load from now on: everything in scope, and the sites the running and `starting`
    /// lanes were admitted for.
    fn open_gate(&self, names: &BTreeSet<(String, IpAddr)>, starting: &[ReadyInstance]) {
        let Some(env) = &self.env else { return };
        let mut a = Allowed::default();
        a.ips.extend(self.index.of_kind(FactKind::Host).into_iter().filter(|f| f.rec.scope == ScopeStatus::InScope).filter_map(|f| match &f.rec.fact {
            Fact::Host(h) => Some(h.ip.to_canonical()),
            _ => None,
        }));
        a.names.extend(names.iter().cloned());
        for m in self.running.values().flat_map(|r| &r.members).chain(starting) {
            if let Some(Fact::WebRoot(w)) = self.index.get(m.trigger_fact_id).map(|f| &f.rec.fact) {
                a.ips.insert(w.ip.to_canonical());
                a.names.extend(w.hostname.iter().map(|h| (crate::fact::identity::name(h), w.ip.to_canonical())));
            }
        }
        env.gate.allow(a);
    }

    /// Ensure in-scope names (Resolution, Vhost, name-based WebRoot) and correct `WebRoot.reach`
    /// from the outcomes. Returns the reach records to ingest.
    async fn hosts_round(&mut self, changed: &BTreeSet<i64>, org_maybe_grew: bool) -> Vec<FactRecord> {
        if org_maybe_grew {
            // a name rejected before the org grew (or before it was in scope) gets another try
            self.hosts_outcomes.retain(|_, o| !matches!(o, HostsOutcome::Rejected(Rejection::NotSeedOrg | Rejection::NotInScope)));
        }
        let mut want: Vec<(String, IpAddr, i64)> = Vec::new();
        let mut wanted: HashSet<(String, IpAddr)> = HashSet::new();
        for id in changed {
            let Some(f) = self.index.get(*id) else { continue };
            if f.rec.scope != ScopeStatus::InScope {
                continue;
            }
            if let Some((name, ip)) = name_ip(&f.rec.fact) {
                if !matches!(f.rec.fact, Fact::Resolution(_) | Fact::Vhost(_) | Fact::WebRoot(_)) {
                    continue;
                }
                let key = (name, ip);
                if !self.hosts_outcomes.contains_key(&key) && wanted.insert(key.clone()) {
                    want.push((key.0, key.1, f.id));
                }
            }
        }
        let mut out = Vec::new();
        if !want.is_empty() {
            self.push_hosts_policy().await;
            let names = want.iter().map(|(n, ip, _)| (n.clone(), *ip)).collect();
            tokio::select! {
                _ = self.cancel.cancelled() => return Vec::new(),
                r = self.hosts.warm(self.eng, names) => {
                    if let Err(e) = r {
                        tracing::warn!(error = %e, "hosts actor");
                    }
                }
            }
            let to_confirm = self.scope.ctx(&self.index).redirects_to_confirm();
            for (name, ip, fact_id) in want {
                let o = self.ensure_name(&name, ip, fact_id).await;
                if o == HostsOutcome::AlreadyResolves && to_confirm.contains(&(name.clone(), ip.to_canonical())) {
                    out.push(FactRecord {
                        fact: Fact::Hostname(Hostname { fqdn: name.clone(), via: [HostnameSource::Confirmed].into_iter().collect() }),
                        prov: Provenance { lane_id: String::new(), parser: SCHED_PARSER.into(), tool: String::new(), run_id: None, evidence: format!("your DNS puts {} on {}, which redirects to it", name, ip), ts: 0 },
                        confidence: Confidence::Derived,
                        depth: self.index.get(fact_id).map(|f| f.rec.depth).unwrap_or(0),
                        scope: ScopeStatus::PendingApproval,
                    });
                }
            }
        }
        // WebRoot.reach follows the outcome; the scheduler's write wins the merge
        for f in self.index.each(FactKind::WebRoot).filter(|_| !changed.is_empty()) {
            let Fact::WebRoot(w) = &f.rec.fact else { continue };
            let Some(name) = w.hostname.as_deref().filter(|h| !h.is_empty()) else { continue };
            let name = crate::fact::identity::name(name);
            let Some(o) = self.hosts_outcomes.get(&(name, w.ip.to_canonical())) else { continue };
            let reach = reach_of(o);
            if w.reach != reach {
                let mut w2 = w.clone();
                w2.reach = reach;
                out.push(FactRecord {
                    fact: Fact::WebRoot(w2),
                    prov: Provenance { lane_id: String::new(), parser: SCHED_PARSER.into(), tool: String::new(), run_id: None, evidence: format!("/etc/hosts: {:?}", o), ts: 0 },
                    confidence: Confidence::Derived,
                    depth: f.rec.depth,
                    scope: f.rec.scope,
                });
            }
        }
        out
    }

    async fn ensure_name(&mut self, name: &str, ip: IpAddr, fact_id: i64) -> HostsOutcome {
        let outcome = match self.hosts.request(HostsReq::Ensure { eng: self.eng, ip, name: name.to_string(), fact_id }).await {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "hosts actor");
                HostsOutcome::Rejected(Rejection::PublicLookupUnavailable)
            }
        };
        if let HostsOutcome::HeldForApproval(why) = &outcome {
            let summary = format!("write {} {} into /etc/hosts", ip, name);
            let evidence = format!("held: {:?}; until approved the name is pinned", why);
            let a = NewApproval { eng: self.eng, kind: ApprovalKind::HostsException, fact_id: Some(fact_id), lane_run_id: None, batch_key: None, summary: summary.clone(), evidence: evidence.clone(), argv: None };
            if let Some(id) = self.open_approval(a).await {
                if let std::collections::hash_map::Entry::Vacant(e) = self.asked.entry(id) {
                    e.insert(Asked::Hosts { name: name.to_string(), ip, fact_id });
                    self.sink.emit(EngineEvent::ApprovalNeeded { id, kind: ApprovalKind::HostsException, summary, evidence, argv: None }).await;
                }
            }
        }
        self.hosts_outcomes.insert((name.to_string(), ip.to_canonical()), outcome.clone());
        outcome
    }

    /// How a name-resolving tool would reach `name`, ensuring it first when nothing asked yet.
    async fn reach_for(&mut self, name: &str, ip: IpAddr, fact_id: i64) -> Reach {
        let key = (crate::fact::identity::name(name), ip.to_canonical());
        // a name the operator's resolver did not answer for is asked about again; the hosts actor keeps
        // the pace
        if let Some(o) = self.hosts_outcomes.get(&key).filter(|o| self.opts.offline || **o != HostsOutcome::Rejected(Rejection::PublicLookupUnavailable)) {
            return reach_of(o);
        }
        self.push_hosts_policy().await;
        let o = self.ensure_name(&key.0, ip, fact_id).await;
        reach_of(&o)
    }

    /// the DNS answers observed for `name` all equal `ip`.
    fn dns_consistent(&self, name: &str, ip: IpAddr) -> bool {
        let n = crate::fact::identity::name(name);
        let ip = ip.to_canonical();
        let subject = Subject::Name(n.clone());
        self.index.of_subject(&subject).iter().all(|f| match &f.rec.fact {
            Fact::DnsRecord(d) if matches!(d.rtype, RType::A | RType::Aaaa) => d.value.parse::<IpAddr>().map(|a| a.to_canonical() == ip).unwrap_or(true),
            Fact::Resolution(r) if matches!(r.via, ResolveVia::TargetDns | ResolveVia::SystemDns) => r.ip.to_canonical() == ip,
            _ => true,
        })
    }

    // -----------------------------------------------------------------------------------------
    // Triggers and claims
    // -----------------------------------------------------------------------------------------

    async fn evaluate_fact(&mut self, id: i64) {
        let Some(f) = self.index.get(id).cloned() else { return };
        let kind = f.rec.fact.kind();
        let max_depth = self.budget_use.max_depth(&self.budgets, kind);
        let ctx = EvalCtx { eng: self.eng, mode: self.mode, max_depth };
        let up = UpsertResult { fact_id: id, novelty: Novelty::New, scope: f.rec.scope, depth: f.rec.depth };
        let claims = trigger::evaluate(&self.lanes, &ctx, &up, &self.index);
        if f.rec.depth > max_depth {
            // stored, fires nothing; one cap approval per kind offers +2
            let deep = trigger::evaluate(&self.lanes, &EvalCtx { max_depth: u16::MAX, ..ctx }, &up, &self.index);
            if deep.iter().any(|c| c.trigger_fact_id == id) {
                self.hold(CapKind::Depth(kind), None, Some(id)).await;
            }
        }
        for c in claims {
            self.process_claim(c).await;
        }
    }

    async fn process_claim(&mut self, claim: LaneClaim) {
        let Some(trigger) = self.index.get(claim.trigger_fact_id).cloned() else { return };
        if trigger.rec.fact.kind() == FactKind::Url && self.budget_use.urls_fired >= self.budgets.max_urls {
            return;
        }
        let subject = trigger.rec.fact.subject();
        let ip = render::ip_of(&trigger.rec.fact);
        if let Some(cap) = self.budget_use.admit_subject(&self.budgets, &subject, ip) {
            self.hold(cap, Some(claim), None).await;
            return;
        }
        if !self.budget_use.lane_run_room(&self.budgets) {
            self.hold(CapKind::LaneRuns, Some(claim), None).await;
            return;
        }
        let key = claim.instance_key.clone();
        let id = match self.store.claim_lane_run(claim.clone()).await {
            Ok(Some(id)) => id,
            Ok(None) => return,
            Err(e) => {
                tracing::error!(error = %e, "claim");
                return;
            }
        };
        self.budget_use.lane_runs += 1;
        if trigger.rec.fact.kind() == FactKind::Url {
            self.budget_use.urls_fired += 1;
        }
        self.keys.insert(id, key);
        let inst = ReadyInstance { lane_run_id: id, lane_id: claim.lane_id.clone(), trigger_fact_id: claim.trigger_fact_id, bound_fact_ids: claim.bound_fact_ids.clone(), mode: claim.mode, attempts: 0 };
        self.seen.insert(id, Seen { state: LaneState::Pending, class: None });
        self.sink.emit(EngineEvent::LaneQueued { id, lane: claim.lane_id.clone(), subject: subject_str(&subject) }).await;
        self.gate(inst, From::Claim).await;
    }

    /// Hold a claim (or a too-deep fact) behind its cap approval.
    async fn hold(&mut self, cap: CapKind, claim: Option<LaneClaim>, fact: Option<i64>) {
        let h = self.held.entry(cap).or_default();
        if let Some(c) = claim {
            if !h.claims.iter().any(|x| x.lane_id == c.lane_id && x.instance_key == c.instance_key) {
                h.claims.push(c);
            }
        }
        if let Some(f) = fact {
            h.facts.insert(f);
        }
        let n = (h.claims.len() + h.facts.len()) as u32;
        let existing = h.approval;
        let (limit, what) = match cap {
            CapKind::Depth(k) => (u64::from(self.budget_use.max_depth(&self.budgets, k)), "facts past the depth limit"),
            CapKind::Hostnames => (u64::from(self.budgets.max_hostnames) + u64::from(self.budget_use.extra_hostnames), "names past the hostname budget"),
            CapKind::Hosts => (u64::from(self.budgets.max_hosts) + u64::from(self.budget_use.extra_hosts), "hosts past the host budget"),
            CapKind::LaneRuns => (u64::from(self.budgets.max_lane_runs) + u64::from(self.budget_use.extra_lane_runs), "lane runs past the lane-run budget"),
        };
        if existing.is_none() {
            let summary = match cap {
                CapKind::Depth(_) => format!("+{} {} ({}): approve for +{} depth", n, what, cap.label(), budgets::DEPTH_STEP),
                _ => format!("+{} {} ({})", n, what, limit),
            };
            let a = NewApproval { eng: self.eng, kind: ApprovalKind::Cap, fact_id: None, lane_run_id: None, batch_key: Some(cap.batch_key()), summary: summary.clone(), evidence: format!("budget {} = {}", cap.label(), limit), argv: None };
            if let Some(id) = self.open_approval(a).await {
                self.held.entry(cap).or_default().approval = Some(id);
                self.asked.insert(id, Asked::Cap(cap));
                self.sink.emit(EngineEvent::CapReached { kind: cap.label(), held: n }).await;
                self.sink.emit(EngineEvent::ApprovalNeeded { id, kind: ApprovalKind::Cap, summary, evidence: format!("budget {} = {}", cap.label(), limit), argv: None }).await;
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Gates
    // -----------------------------------------------------------------------------------------

    fn lane_for(&self, inst: &ReadyInstance) -> Option<Lane> {
        self.adhoc.get(&inst.lane_run_id).cloned().or_else(|| self.lanes.get(&inst.lane_id).cloned())
    }

    fn approved(&self, id: i64, kind: ApprovalKind) -> bool {
        self.approved_gates.get(&id).is_some_and(|s| s.contains(&kind))
    }

    async fn gate(&mut self, inst: ReadyInstance, from: From) {
        let id = inst.lane_run_id;
        let Some(lane) = self.lane_for(&inst) else {
            self.finish_state(&[inst], LaneState::Failed, "the lane is no longer defined", 0.0).await;
            return;
        };
        let Some(trigger) = self.index.get(inst.trigger_fact_id).cloned() else {
            self.finish_state(&[inst], LaneState::Failed, "the trigger fact is gone", 0.0).await;
            return;
        };
        if from == From::Claim {
            // memory-skip: a service lane already run on this fingerprint
            if !self.opts.force {
                if let Some(fp) = memory_fingerprint(&trigger.rec.fact) {
                    if let Ok(Some(_)) = self.store.finished_run(self.eng, &lane.id, &fp).await {
                        self.finish_state(&[inst], LaneState::Skipped, "remembered", 0.0).await;
                        return;
                    }
                }
            }
            if self.opts.lean {
                let lesson = self.lesson(&trigger, &lane.id).await;
                if crate::commands::lessons::lean_skip(true, lesson.as_ref()) {
                    self.finish_state(&[inst], LaneState::Skipped, crate::commands::lessons::LEAN_REASON, 0.0).await;
                    return;
                }
            }
        }
        if lane.nuclei_scan() && !self.opts.nuclei {
            self.finish_state(&[inst], LaneState::Skipped, SKIP_NUCLEI, 0.0).await;
            return;
        }
        if let Some(reason) = self.egress_skip(&lane) {
            self.finish_state(&[inst], LaneState::Skipped, &reason, 0.0).await;
            return;
        }
        if lane.internal {
            self.internal_lane(inst, &lane, &trigger).await;
            return;
        }
        // render once: an invalid value never waits for a permit
        let rendered = match self.render_one(&inst, &lane, &trigger) {
            Ok(r) => r,
            // a member whose value is no list line (a single-label NetBIOS name for dnsx) drops out of
            // its batch; the batch itself runs on
            Err(RenderError::InvalidInput { placeholder, reason }) if lane.batch.is_some() && placeholder == "list" => {
                self.finish_state(&[inst], LaneState::Skipped, &format!("dropped_from_batch: {}", reason), 0.0).await;
                return;
            }
            Err(RenderError::InvalidInput { placeholder, reason }) => {
                self.finish_state(&[inst], LaneState::InvalidInput, &format!("{{{}}}: {}", placeholder, reason), 0.0).await;
                return;
            }
            Err(RenderError::Skip(reason)) => {
                self.finish_state(std::slice::from_ref(&inst), LaneState::Skipped, &reason, 0.0).await;
                if reason == crate::lane::render::SKIP_PROXY_UNSUPPORTED {
                    Box::pin(self.fire_fallbacks(&inst, LaneState::ToolUnavailable)).await;
                }
                return;
            }
            Err(RenderError::NotImplemented) => {
                self.finish_state(&[inst], LaneState::Failed, "renderer not implemented", 0.0).await;
                return;
            }
        };
        // stealth: no lane presents an identity to a service (`logon`)
        if self.mode == Mode::Stealth {
            if let Some(why) = logon::logon(&lane, &rendered.argv, trigger.rec.fact.port()) {
                self.finish_state(&[inst], LaneState::Skipped, &why, 0.0).await;
                return;
            }
        }
        let argv = Some(rendered.argv.clone());
        if lane.risk == Risk::Intrusive && !self.approved(id, ApprovalKind::RiskIntrusive) {
            self.park(inst, ApprovalKind::RiskIntrusive, format!("run intrusive lane {} on {}", lane.id, subject_str(&trigger.rec.fact.subject())), lane.why.clone(), argv).await;
            return;
        }
        if lane.risk == Risk::Noisy && self.opts.confirm_noisy && !self.approved(id, ApprovalKind::RiskNoisy) {
            self.park(inst, ApprovalKind::RiskNoisy, format!("run noisy lane {} on {}", lane.id, subject_str(&trigger.rec.fact.subject())), lane.why.clone(), argv).await;
            return;
        }
        // a resolution-form lane runs only where the name resolves to the endpoint IP (our hosts
        // line, or consistent DNS); never an approval to resolve freely
        if lane.needs_name_resolution && !self.resolves_safely(&inst).await {
            self.finish_state(&[inst], LaneState::Skipped, render::SKIP_PINNED_UNSUPPORTED, 0.0).await;
            return;
        }
        // an evidence probe always asks unless --evidence-probes
        if !self.approved(id, ApprovalKind::Endpoint) {
            if trigger::parks_on_endpoint(&lane, self.opts.evidence_probes) {
                // the probe touches a candidate. One Endpoint approval per candidate IP, shared by every probe
                // instance on it; on an endpoint that is already InScope the probe is an ordinary in-scope
                // connection and asks nothing
                match self.endpoint(&inst, &lane, &trigger) {
                    EndpointVerdict::Admit { .. } => {}
                    EndpointVerdict::Park { failing } => {
                        let ip = failing[0].0;
                        if self.scope.ctx(&self.index).question(FactKind::Host, &Subject::Ip(ip), &failing[0].1).is_none() {
                            self.finish_state(&[inst], LaneState::Skipped, "nothing ties the address to the target", 0.0).await;
                            return;
                        }
                        let probes = self.parked.values().filter(|p| self.lanes.get(&p.inst.lane_id).is_some_and(|l| crate::lane::loader::is_evidence_probe(&l.id))).count();
                        if probes >= MAX_SCOPE_QUESTIONS {
                            self.finish_state(&[inst], LaneState::Skipped, "enough probe questions are open", 0.0).await;
                            return;
                        }
                        let summary = format!("let evidence probes touch candidate {}", ip);
                        let evidence = format!("{} connects to {} ({:?}, {}) to read its own certificate; approving covers every probe on it", lane.id, ip, failing[0].1.status, failing[0].1.reason);
                        let a = NewApproval {
                            eng: self.eng,
                            kind: ApprovalKind::Endpoint,
                            fact_id: Some(representative(&self.index, &Subject::Ip(ip)).unwrap_or(inst.trigger_fact_id)),
                            lane_run_id: None,
                            batch_key: Some(format!("probe:{}", ip)),
                            summary,
                            evidence,
                            argv,
                        };
                        self.park_shared(inst, a).await;
                        return;
                    }
                    EndpointVerdict::NoEndpoint { reason } => {
                        self.finish_state(&[inst], LaneState::Skipped, &format!("no_endpoint: {}", reason), 0.0).await;
                        return;
                    }
                }
            }
            match self.endpoint(&inst, &lane, &trigger) {
                EndpointVerdict::Admit { .. } => {}
                EndpointVerdict::Park { failing } => {
                    let ev = failing.iter().map(|(ip, d)| format!("{} {:?} ({})", ip, d.status, d.reason)).collect::<Vec<_>>().join(", ");
                    self.park(inst, ApprovalKind::Endpoint, format!("{} would connect to {}", lane.id, ev), lane.why.clone(), argv).await;
                    return;
                }
                EndpointVerdict::NoEndpoint { reason } => {
                    self.finish_state(&[inst], LaneState::Skipped, &format!("no_endpoint: {}", reason), 0.0).await;
                    return;
                }
            }
        }
        // default credentials stay under the per-service cap, never run in stealth and never on a
        // domain-joined host (lockout)
        if let Some(pairs) = render::cred_pairs(&lane, &trigger.rec.fact) {
            if let Some(reason) = self.cred_gate(&inst, &trigger, pairs) {
                self.finish_state(&[inst], LaneState::Skipped, &reason, 0.0).await;
                return;
            }
        }
        if let Some(b) = lane.batch {
            let group = render::group_key(&lane, &trigger);
            if let Some(leader) = self.batches.add(inst, group, &b, Instant::now()) {
                self.enqueue(leader);
            }
            return;
        }
        if from == From::Claim || self.opts.lean {
            // lessons order the ready queue
            let _ = self.lesson(&trigger, &lane.id).await;
        }
        self.enqueue(inst);
    }

    /// The default-credential budget: at most `render::CRED_CAP` attempts per service (ip, port) per
    /// hunt, summed over every default-cred lane; none in stealth; none on a DC or a domain-joined
    /// host. Reserves the attempts and returns `None` when the instance may run, else the skip reason.
    fn cred_gate(&mut self, inst: &ReadyInstance, trigger: &StoredFact, pairs: u32) -> Option<String> {
        if self.mode == Mode::Stealth {
            return Some("default_creds_stealth".into());
        }
        if pairs == 0 {
            return Some(render::SKIP_NO_DEFAULT_LOGINS.into());
        }
        let Some((ip, port)) = self.login_endpoint(inst, trigger) else {
            return Some("cred_cap: no service endpoint".into());
        };
        let joined = self.index.of_subject(&Subject::Ip(ip)).iter().any(|f| match &f.rec.fact {
            Fact::Dc(_) => true,
            Fact::NtlmInfo(n) => n.dns_domain.contains('.'),
            _ => false,
        });
        if joined {
            return Some("domain_joined: no default credentials (lockout)".into());
        }
        let used = self.cred_used.entry((ip, port)).or_insert(0);
        if *used + pairs > render::CRED_CAP {
            return Some(format!("cred_cap: {} + {} attempts would pass {} on {}:{}", used, pairs, render::CRED_CAP, ip, port));
        }
        *used += pairs;
        None
    }

    /// The service a default-credential lane logs in to.
    fn login_endpoint(&self, inst: &ReadyInstance, trigger: &StoredFact) -> Option<(IpAddr, u16)> {
        let bound = self.bound_facts(inst);
        let facts: Vec<&Fact> = std::iter::once(&trigger.rec.fact).chain(bound.iter().map(|b| &b.rec.fact)).collect();
        Some((facts.iter().find_map(|f| render::ip_of(f))?.to_canonical(), facts.iter().find_map(|f| f.port())?))
    }

    /// A default-credential lane an earlier process of this hunt started: its attempts count, also when
    /// it was cut off, because nobody knows how far it got.
    fn count_spent_logins(&mut self, inst: &ReadyInstance) {
        let (Some(lane), Some(trigger)) = (self.lanes.get(&inst.lane_id), self.index.get(inst.trigger_fact_id)) else { return };
        let Some(pairs) = render::cred_pairs(lane, &trigger.rec.fact) else { return };
        let spent = pairs.saturating_mul(inst.attempts.max(1));
        if let Some(at) = self.login_endpoint(inst, trigger) {
            let used = self.cred_used.entry(at).or_insert(0);
            *used = used.saturating_add(spent);
        }
    }

    /// `--offline`, `--no-osint` and the LLM gate.
    fn egress_skip(&self, lane: &Lane) -> Option<String> {
        let o = &self.opts;
        if lane.needs_network && o.offline {
            return Some("offline".into());
        }
        match lane.egress {
            Egress::TargetOsint | Egress::VulnMeta if o.offline => return Some("offline".into()),
            Egress::TargetOsint if o.no_osint => return Some("no_osint".into()),
            Egress::Llm if !o.llm || self.mode == Mode::Stealth || o.offline => return Some("llm_off".into()),
            _ => {}
        }
        if lane.evidence && (o.no_osint || o.offline) {
            return Some(if o.offline { "offline" } else { "no_osint" }.into());
        }
        None
    }

    async fn lesson(&mut self, trigger: &StoredFact, lane_id: &str) -> Option<crate::commands::lessons::Lesson> {
        if !self.lessons.contains_key(&trigger.id) {
            let l = crate::commands::lessons::lessons_for(&self.store, &trigger.rec.fact).await.unwrap_or_default();
            self.lessons.insert(trigger.id, l);
        }
        self.lessons.get(&trigger.id).and_then(|m| m.get(lane_id)).cloned()
    }

    fn score(&self, inst: &ReadyInstance) -> i64 {
        self.lessons.get(&inst.trigger_fact_id).and_then(|m| m.get(&inst.lane_id)).map(|l| l.score()).unwrap_or(0)
    }

    /// The stealth tier of an instance's lane; every lane is `Map` in loud.
    fn tier(&self, inst: &ReadyInstance) -> stealth::Tier {
        match self.adhoc.get(&inst.lane_run_id) {
            Some(l) => stealth::tier(l),
            None => self.tiers.get(&inst.lane_id).copied().unwrap_or(stealth::Tier::Read),
        }
    }

    /// Queue order: the stealth tier first, then proven lanes first.
    fn rank(&self, inst: &ReadyInstance) -> (stealth::Tier, i64) {
        (self.tier(inst), -self.score(inst))
    }

    /// Into the ready queue, after every instance that ranks the same or better (FIFO among equals).
    fn enqueue(&mut self, inst: ReadyInstance) {
        let r = self.rank(&inst);
        let pos = self.ready.iter().position(|q| self.rank(q) > r).unwrap_or(self.ready.len());
        self.ready.insert(pos, inst);
    }

    async fn park(&mut self, inst: ReadyInstance, kind: ApprovalKind, summary: String, evidence: String, argv: Option<Vec<String>>) {
        let a = NewApproval { eng: self.eng, kind, fact_id: Some(inst.trigger_fact_id), lane_run_id: Some(inst.lane_run_id), batch_key: None, summary, evidence, argv };
        self.park_shared(inst, a).await;
    }

    /// Park an instance on an approval row. A row that is already pending (the same per-item
    /// question, e.g. one candidate IP for every evidence probe) is shared: the instance joins it,
    /// and the UI is asked once.
    async fn park_shared(&mut self, inst: ReadyInstance, a: NewApproval) {
        let (kind, summary, evidence, argv) = (a.kind, a.summary.clone(), a.evidence.clone(), a.argv.clone());
        let Some(aid) = self.open_approval(a).await else {
            self.finish_state(&[inst], LaneState::Failed, "could not open its approval", 0.0).await;
            return;
        };
        self.emit_state(inst.lane_run_id, LaneState::WaitingApproval, &format!("approval #{}: {}", aid, <&'static str>::from(kind)), 0.0).await;
        match self.parked.get(&aid) {
            Some(first) if first.inst.lane_run_id != inst.lane_run_id => {
                let first = first.inst.clone();
                let members = self.parked_members.entry(aid).or_insert_with(|| vec![first]);
                if !members.iter().any(|m| m.lane_run_id == inst.lane_run_id) {
                    members.push(inst);
                }
            }
            Some(_) => {}
            None => {
                self.parked.insert(aid, ParkedInstance { inst, approval_id: aid });
            }
        }
        if self.announced.insert(aid) {
            self.sink.emit(EngineEvent::ApprovalNeeded { id: aid, kind, summary, evidence, argv }).await;
        }
    }

    /// In-scope resolvers for `{resolvers}` and `target = dns`: IPs of InScope DNS services and of
    /// InScope nameservers for the domain at hand, each passing the IP check.
    fn resolvers_for(&self, trigger: &Fact) -> Vec<IpAddr> {
        let ctx = self.scope.ctx(&self.index);
        let name = dns_name_of(trigger);
        let mut ips: BTreeSet<IpAddr> = BTreeSet::new();
        for f in self.index.of_kind(FactKind::Service) {
            if let Fact::Service(s) = &f.rec.fact {
                if s.canon.eq_ignore_ascii_case("dns") && f.rec.scope == ScopeStatus::InScope {
                    ips.insert(s.ip.to_canonical());
                }
            }
        }
        if let Some(n) = &name {
            for f in self.index.of_kind(FactKind::Nameserver) {
                if let Fact::Nameserver(ns) = &f.rec.fact {
                    let d = crate::fact::identity::name(&ns.domain);
                    if f.rec.scope == ScopeStatus::InScope && (*n == d || n.ends_with(&format!(".{}", d))) {
                        ips.insert(ns.ip.to_canonical());
                    }
                }
            }
        }
        ips.into_iter().filter(|ip| ctx.classify_ip(*ip).status == ScopeStatus::InScope).collect()
    }

    fn bound_facts(&self, inst: &ReadyInstance) -> Vec<StoredFact> {
        inst.bound_fact_ids.iter().filter_map(|id| self.index.get(*id).cloned()).collect()
    }

    /// The trigger narrowed to its `for_each` element.
    fn narrowed(&self, inst: &ReadyInstance, lane: &Lane, trigger: &StoredFact) -> StoredFact {
        if let (Some(attr), Some(key)) = (lane.for_each_attr.as_deref(), self.keys.get(&inst.lane_run_id)) {
            if let Some(el) = trigger::for_each_element(key) {
                if let Some(t) = render::narrow_for_each(trigger, attr, &el) {
                    return t;
                }
            }
        }
        trigger.clone()
    }

    fn render_with(&self, inst: &ReadyInstance, lane: &Lane, trigger: &StoredFact, bound: &[StoredFact], batch_inputs: &[String]) -> Result<Rendered, RenderError> {
        let profile = crate::tools::def_for(&lane.tool).map(|d| d.profile).unwrap_or(crate::tools::profile::ToolProfile::NONE);
        let dir = lane_task::lane_dir(&self.data_dir(), self.eng, inst.lane_run_id);
        let resolvers = self.resolvers_for(&trigger.rec.fact);
        let ctx = RenderCtx {
            lane,
            mode: self.mode,
            trigger,
            bound,
            lane_dir: &dir.root,
            profile: &profile,
            proxy: self.opts.proxy.as_deref(),
            effective_root: lane.needs_root && self.opts.effective_root,
            batch_inputs,
            resolvers: &resolvers,
        };
        let wl = self.opts.wordlist.clone();
        // stealth content discovery reads the small quick list, written into the lane dir
        let quick = (self.mode == Mode::Stealth && stealth::is_content(lane)).then(|| dir.root.join(stealth::QUICK_FILE));
        let mut r = render::prepare_with(&ctx, &|n: &str| match &quick {
            Some(q) if n == stealth::QUICK_WORDLIST => Some(q.clone()),
            _ => wl(n),
        })?;
        if let Some(q) = quick {
            let shown = q.display().to_string();
            if r.argv.iter().any(|a| a.contains(&shown)) {
                r.files.push((q, stealth::quick_list_body()));
            }
        }
        let wrap = render::proxy_wrapper(&ctx)?;
        if !wrap.is_empty() {
            let mut v = wrap;
            v.extend(r.argv);
            r.argv = v;
        }
        Ok(r)
    }

    fn render_one(&self, inst: &ReadyInstance, lane: &Lane, trigger: &StoredFact) -> Result<Rendered, RenderError> {
        let t = self.narrowed(inst, lane, trigger);
        let bound = self.bound_facts(inst);
        if lane.batch.is_some() {
            // one member: its value must pass the list validator
            let v = render::list_value(lane, &t)?;
            return self.render_with(inst, lane, &t, &bound, &[v]);
        }
        self.render_with(inst, lane, &t, &bound, &[])
    }

    fn endpoint(&self, inst: &ReadyInstance, lane: &Lane, trigger: &StoredFact) -> EndpointVerdict {
        let bound = self.bound_facts(inst);
        let pairs: Vec<(String, Fact)> = lane.requires.iter().zip(bound.iter()).map(|(b, f)| (b.bind.clone(), f.rec.fact.clone())).collect();
        let resolvers = self.resolvers_for(&trigger.rec.fact);
        // no in-scope resolver: a public name goes to the operator's own, which is no target (`{resolvers}`
        // renders empty for it and skips any other name)
        if lane.target == TargetKind::Dns && lane.egress == Egress::TargetOsint && resolvers.is_empty() && dns_name_of(&trigger.rec.fact).is_some_and(|n| derive::is_public_name(&n)) {
            return EndpointVerdict::Admit { ips: Vec::new() };
        }
        let q = EndpointQuery::new(&lane.target, &trigger.rec.fact).req(lane.scope).bound(&pairs).resolvers(&resolvers).resolving(lane.needs_name_resolution);
        match self.scope.endpoint(&q, &self.index) {
            // with --evidence-probes an evidence probe may touch its PendingApproval candidate
            // (never an OutOfScope or ThirdParty one)
            EndpointVerdict::Park { failing }
                if self.opts.evidence_probes
                    && lane.evidence
                    && lane.target == TargetKind::Host
                    && crate::lane::loader::is_evidence_probe(&lane.id)
                    && failing.iter().all(|(_, d)| d.status == ScopeStatus::PendingApproval) =>
            {
                EndpointVerdict::Admit { ips: failing.into_iter().map(|(ip, _)| ip).collect() }
            }
            v => v,
        }
    }

    /// Is this instance still allowed to run (scope may have changed since it was queued)?
    fn still_valid(&self, inst: &ReadyInstance) -> bool {
        let Some(lane) = self.lane_for(inst) else { return false };
        let Some(trigger) = self.index.get(inst.trigger_fact_id) else { return false };
        if !trigger::fires_on(&lane, trigger) {
            return false;
        }
        if inst.bound_fact_ids.iter().any(|b| self.index.get(*b).is_none_or(|f| f.rec.scope != ScopeStatus::InScope)) {
            return false;
        }
        if lane.target == TargetKind::None || self.approved(inst.lane_run_id, ApprovalKind::Endpoint) || lane.internal {
            return true;
        }
        !matches!(self.endpoint(inst, &lane, trigger), EndpointVerdict::Park { .. })
    }

    /// Cancel every instance that may no longer run (scope downgrade, reload).
    async fn revalidate(&mut self, reason: &str) {
        let bad: Vec<i64> = self.running.iter().filter(|(_, r)| r.members.iter().any(|m| !self.still_valid(m))).map(|(id, _)| *id).collect();
        for id in bad {
            if let Some(r) = self.running.get_mut(&id) {
                r.cancel_reason = Some(reason.to_string());
                r.cancel.cancel();
            }
        }
        let ready: Vec<ReadyInstance> = self.ready.iter().filter(|i| !self.still_valid(i)).cloned().collect();
        for inst in ready {
            self.unqueue(inst.lane_run_id);
            self.downgraded.insert(inst.lane_run_id, inst.clone());
            self.finish_state(&[inst], LaneState::Cancelled, reason, 0.0).await;
        }
        let batched: Vec<ReadyInstance> = self.batches.instances().filter(|i| !self.still_valid(i)).cloned().collect();
        for inst in batched {
            self.unqueue(inst.lane_run_id);
            self.downgraded.insert(inst.lane_run_id, inst.clone());
            self.finish_state(&[inst], LaneState::Cancelled, reason, 0.0).await;
        }
    }

    /// Take an instance out of the ready queue or its batch (a batch leader's successor takes its
    /// place in the queue).
    fn unqueue(&mut self, id: i64) -> Option<ReadyInstance> {
        let pos = self.ready.iter().position(|r| r.lane_run_id == id);
        let removed = self.batches.remove(id);
        let mut out = removed.inst;
        if let Some(p) = pos {
            let inst = self.ready.remove(p);
            out = out.or(inst);
            if let Some(nl) = removed.new_leader {
                self.ready.insert(p.min(self.ready.len()), nl);
            }
        }
        out
    }

    // -----------------------------------------------------------------------------------------
    // Admission and spawning
    // -----------------------------------------------------------------------------------------

    fn admit_key(&self, inst: &ReadyInstance, lane: &Lane) -> (Option<String>, ConcurrencyClass) {
        if self.mode == Mode::Stealth {
            return (self.stealth_host(inst, lane), lane.class);
        }
        let host = if lane.target == TargetKind::None {
            None
        } else {
            self.index.get(inst.trigger_fact_id).and_then(|f| render::ip_of(&f.rec.fact)).map(|a| a.to_string()).or_else(|| self.index.get(inst.trigger_fact_id).map(|f| subject_str(&f.rec.fact.subject())))
        };
        (host, lane.class)
    }

    /// Stealth's per-host key: the address the lane's traffic actually reaches, so "one lane per host"
    /// holds across lane kinds. DNS lanes count against the in-scope resolver they query; URL and name
    /// lanes against their bound or resolved IP; lanes that send no target traffic against nothing.
    fn stealth_host(&self, inst: &ReadyInstance, lane: &Lane) -> Option<String> {
        let trigger = self.index.get(inst.trigger_fact_id)?;
        let ip = match &lane.target {
            TargetKind::None => return None,
            TargetKind::Dns => return self.resolvers_for(&trigger.rec.fact).first().map(|ip| ip.to_canonical().to_string()),
            _ => render::ip_of(&trigger.rec.fact)
                .or_else(|| inst.bound_fact_ids.iter().filter_map(|id| self.index.get(*id)).find_map(|b| render::ip_of(&b.rec.fact)))
                .or_else(|| name_ip(&trigger.rec.fact).map(|(_, ip)| ip)),
        };
        Some(ip.map(|a| a.to_canonical().to_string()).unwrap_or_else(|| subject_str(&trigger.rec.fact.subject())))
    }

    /// Stealth's content pass for an instance: `Some(key)` for a content lane on a web root
    /// (one pass per tool and site).
    fn content_key(&self, inst: &ReadyInstance, lane: &Lane) -> Option<String> {
        let Fact::WebRoot(root) = &self.index.get(inst.trigger_fact_id)?.rec.fact else { return None };
        match self.mode {
            Mode::Stealth => stealth::is_content(lane).then(|| stealth::content_key(&lane.tool, root)),
            Mode::Loud => stealth::once_key(lane, root),
        }
    }

    /// One admission pass over the head of the ready queue (bounded, no head-of-line blocking).
    /// `true` when it changed something, so the caller runs it again. Stealth orders by tier, random
    /// within a tier; a long lane never takes the last free slot, and a second content pass on a site is skipped.
    async fn admit(&mut self) -> bool {
        if self.ready.is_empty() || self.cancel.is_cancelled() {
            return false;
        }
        let stealth = self.mode == Mode::Stealth;
        let window = self.ready.len().min(SCAN_WINDOW);
        let mut order: Vec<usize> = (0..window).collect();
        let mut keys: Vec<ReadyKey> = Vec::with_capacity(window);
        for idx in 0..window {
            let inst = &self.ready[idx];
            let tier = self.tier(inst);
            keys.push(match self.lane_for(inst) {
                Some(lane) => {
                    let (host, class) = self.admit_key(inst, &lane);
                    ReadyKey { tier, host, class, traffic: lane.sends_target_traffic(), long: stealth && stealth::is_long(&lane), site: self.content_key(inst, &lane) }
                }
                None => ReadyKey { tier, host: None, class: ConcurrencyClass::Probe, traffic: false, long: false, site: None },
            });
        }
        if stealth {
            // stealth randomises the start order within each tier
            let mut i = 0;
            while i < order.len() {
                let mut j = i;
                while j + 1 < order.len() && keys[order[j + 1]].tier == keys[order[i]].tier {
                    j += 1;
                }
                for k in (i + 1..=j).rev() {
                    let m = rand::random_range(i..=k);
                    order.swap(k, m);
                }
                i = j + 1;
            }
        }
        let now = Instant::now();
        let mut go: Vec<(usize, PermitSet)> = Vec::new();
        let mut skip: Vec<(usize, String)> = Vec::new();
        let mut claimed: HashSet<String> = HashSet::new();
        for idx in order {
            let ReadyKey { tier, host, class, traffic, long, site } = keys[idx].clone();
            // a long lane leaves one global slot to the short ones
            if long && self.admission.free() <= 1 {
                continue;
            }
            if let Some(key) = &site {
                if let Some(first) = self.content_passes.get(key) {
                    // one pass per site: wait while the first runs, skip once it ran
                    if !self.running.contains_key(first) {
                        let why = if stealth { "stealth_one_pass" } else { "same_site" };
                        skip.push((idx, format!("{}: lane run #{} covered this site", why, first)));
                    }
                    continue;
                }
                if claimed.contains(key) {
                    continue;
                }
            }
            if stealth && tier == stealth::Tier::Content {
                let lower_waits = keys.iter().enumerate().any(|(i, k)| k.tier < stealth::Tier::Content && k.host == host && !go.iter().any(|(g, _)| *g == i));
                if lower_waits || !self.batches.is_empty() {
                    continue;
                }
            }
            match self.admission.try_admit(host.as_deref(), class, traffic, now) {
                Admit::Go(p) => {
                    claimed.extend(site);
                    go.push((idx, p))
                }
                Admit::Busy => continue,
                // stealth's gap holds every lane that sends target traffic; the others may go on
                Admit::Wait => continue,
            }
        }
        if go.is_empty() && skip.is_empty() {
            return false;
        }
        let mut idxs: Vec<usize> = go.iter().map(|(i, _)| *i).chain(skip.iter().map(|(i, _)| *i)).collect();
        idxs.sort_unstable_by(|a, b| b.cmp(a));
        let mut taken: HashMap<usize, ReadyInstance> = HashMap::new();
        for i in idxs {
            if let Some(inst) = self.ready.remove(i) {
                taken.insert(i, inst);
            }
        }
        for (i, why) in skip {
            if let Some(inst) = taken.remove(&i) {
                let members = self.batches.take_members(&inst);
                self.finish_state(&members, LaneState::Skipped, &why, 0.0).await;
            }
        }
        for (i, permits) in go {
            if let Some(inst) = taken.remove(&i) {
                let host = keys[i].host.clone();
                self.start(inst, permits, host).await;
            }
        }
        true
    }

    /// The last checks with permits in hand, then spawn.
    async fn start(&mut self, inst: ReadyInstance, permits: PermitSet, host: Option<String>) {
        let Some(mut lane) = self.lane_for(&inst) else {
            self.finish_state(&[inst], LaneState::Failed, "the lane is no longer defined", 0.0).await;
            return;
        };
        let mut members = if lane.batch.is_some() { self.batches.take_members(&inst) } else { vec![inst.clone()] };
        // scope may have changed since the instance was queued
        let (valid, gone): (Vec<_>, Vec<_>) = members.drain(..).partition(|m| self.still_valid(m));
        for m in gone {
            self.downgraded.insert(m.lane_run_id, m.clone());
            self.finish_state(&[m], LaneState::Cancelled, "scope_downgrade", 0.0).await;
        }
        let mut members = valid;
        // a resolution-form lane runs only where the name resolves to the endpoint IP
        if lane.needs_name_resolution {
            let mut ok = Vec::new();
            for m in members {
                if self.resolves_safely(&m).await {
                    ok.push(m);
                } else {
                    self.finish_state(&[m], LaneState::Skipped, render::SKIP_PINNED_UNSUPPORTED, 0.0).await;
                }
            }
            members = ok;
        }
        if members.is_empty() {
            return;
        }
        let leader = members[0].clone();
        let Some(trigger) = self.index.get(leader.trigger_fact_id).cloned() else {
            self.finish_state(&members, LaneState::Failed, "the trigger fact is gone", 0.0).await;
            return;
        };
        let trigger = self.narrowed(&leader, &lane, &trigger);
        // render with every member's value
        let mut bound = self.bound_facts(&leader);
        let mut inputs: Vec<String> = Vec::new();
        if lane.batch.is_some() {
            let mut keep = Vec::new();
            for m in members {
                let t = self.index.get(m.trigger_fact_id).cloned();
                match t.as_ref().map(|t| render::list_value(&lane, t)) {
                    Some(Ok(v)) => {
                        inputs.push(v);
                        keep.push(m);
                    }
                    Some(Err(e)) => self.finish_state(&[m], LaneState::InvalidInput, &e.to_string(), 0.0).await,
                    None => self.finish_state(&[m], LaneState::Failed, "the trigger fact is gone", 0.0).await,
                }
            }
            members = keep;
            if members.is_empty() {
                return;
            }
            // the other members' facts reach the parser through `bound`
            bound.extend(members.iter().skip(1).filter_map(|m| self.index.get(m.trigger_fact_id).cloned()));
        }
        let leader = members[0].clone();
        let rendered = match self.render_with(&leader, &lane, &trigger, &self.bound_facts(&leader), &inputs) {
            Ok(r) => r,
            Err(RenderError::InvalidInput { placeholder, reason }) => {
                self.finish_state(&members, LaneState::InvalidInput, &format!("{{{}}}: {}", placeholder, reason), 0.0).await;
                return;
            }
            Err(RenderError::Skip(reason)) => {
                self.finish_state(&members, LaneState::Skipped, &reason, 0.0).await;
                return;
            }
            Err(RenderError::NotImplemented) => {
                self.finish_state(&members, LaneState::Failed, "renderer not implemented", 0.0).await;
                return;
            }
        };
        let mut rendered = rendered;
        if !rendered.rejected.is_empty() && lane.batch.is_some() {
            let rejected: BTreeMap<usize, String> = rendered.rejected.iter().cloned().collect();
            let mut keep = Vec::new();
            let mut keep_inputs = Vec::new();
            for (i, m) in members.into_iter().enumerate() {
                match rejected.get(&i) {
                    Some(why) => self.finish_state(&[m], LaneState::InvalidInput, why, 0.0).await,
                    None => {
                        keep.push(m);
                        keep_inputs.push(inputs.get(i).cloned().unwrap_or_default());
                    }
                }
            }
            members = keep;
            inputs = keep_inputs;
            rendered.rejected.clear();
            if members.is_empty() {
                return;
            }
        }
        let leader = members[0].clone();
        // stealth: the content time box, and this site's one content pass
        let content_key = self.content_key(&leader, &lane);
        if self.mode == Mode::Stealth && stealth::is_content(&lane) {
            lane.timeout = lane.timeout.min(stealth::CONTENT_MAX);
        }
        if let Some(k) = &content_key {
            self.content_passes.insert(k.clone(), leader.lane_run_id);
        }
        // an approved Fix::Run
        let mut prerun = None;
        if let Some(fix) = self.fixes.remove(&leader.lane_run_id) {
            if fix.replace {
                rendered.argv = fix.argv;
            } else {
                prerun = Some(fix.argv);
            }
        }
        let ids: Vec<i64> = members.iter().map(|m| m.lane_run_id).collect();
        self.set_states(&ids, LaneState::Running, "").await;
        for id in &ids {
            self.seen.insert(*id, Seen { state: LaneState::Running, class: None });
            self.sink.emit(EngineEvent::LaneState { id: *id, state: LaneState::Running, reason: String::new(), secs: 0.0 }).await;
            self.sink.emit(EngineEvent::LaneArgv { id: *id, argv: rendered.argv.clone() }).await;
        }
        let ring = self.rings.ring(leader.lane_run_id);
        self.sink.register_lane(leader.lane_run_id, ring.clone());
        let dir = lane_task::lane_dir(&self.data_dir(), self.eng, leader.lane_run_id);
        if lane.pane {
            if let Some(p) = &self.opts.pane {
                p(&dir.root, leader.lane_run_id);
            }
        }
        let cancel = self.cancel.child_token();
        let subject = subject_target(&trigger.rec.fact);
        let job = LaneJob {
            lane: lane.clone(),
            leader: leader.clone(),
            member_ids: ids,
            trigger: trigger.clone(),
            bound,
            batch_inputs: inputs,
            subject,
            port: trigger.rec.fact.port(),
            proto: proto_of(&trigger.rec.fact),
            fingerprint: memory_fingerprint(&trigger.rec.fact).unwrap_or_else(|| self.keys.get(&leader.lane_run_id).cloned().unwrap_or_else(|| trigger.rec.fact.identity())),
            rendered,
            keep_root: lane.needs_root,
            sandbox: lane.class == ConcurrencyClass::Fetch || lane.artifact == Artifact::Dir,
            prerun,
            ring,
            cancel: cancel.clone(),
            permits,
        };
        if gate::proxy_flag(&lane.tool).is_some() {
            self.open_gate(&self.scope.hosts_policy(&self.index).in_scope, &members);
        }
        let env = self.env.clone().expect("run() built the task env");
        let h = self.joinset.spawn(lane_task::run(env, job));
        self.task_ids.insert(h.id(), leader.lane_run_id);
        self.running.insert(leader.lane_run_id, Running { leader, members, cancel, cancel_reason: None, started: Instant::now(), host, content_key });
    }

    /// The `(name, ip)` pairs a resolution-form lane would make its tool resolve for this trigger.
    /// `Some(vec![])`: no name involved (an IP root, an IP URL). An empty list for a name whose IP
    /// is unknown means the tool would resolve it to an unchecked address.
    fn names_to_resolve(&self, f: &Fact) -> Option<Vec<(String, IpAddr)>> {
        if let Some(p) = name_ip(f) {
            return Some(vec![p]);
        }
        let in_scope_ips = |n: &str| -> Vec<(String, IpAddr)> {
            let n = crate::fact::identity::name(n);
            self.index
                .of_subject(&Subject::Name(n.clone()))
                .iter()
                .filter_map(|x| match &x.rec.fact {
                    Fact::Resolution(r) if x.rec.scope == ScopeStatus::InScope => Some((n.clone(), r.ip.to_canonical())),
                    _ => None,
                })
                .collect()
        };
        let url = match f {
            Fact::WebRoot(_) => return Some(Vec::new()),
            Fact::Hostname(h) => return Some(in_scope_ips(&h.fqdn)),
            Fact::DnsRecord(d) => return Some(in_scope_ips(&d.name)),
            Fact::Tech(t) => t.web_root.clone(),
            Fact::Url(u) => u.url.clone(),
            Fact::Vuln(v) => v.web_root.clone()?,
            _ => return None,
        };
        let u = url::Url::parse(&url).ok()?;
        let host = match u.host()? {
            url::Host::Domain(d) => d.to_string(),
            _ => return Some(Vec::new()),
        };
        // the web root this URL lives under carries the IP the name was bound to
        let origin = format!("{}://{}:{}", u.scheme(), host, u.port_or_known_default().unwrap_or(0));
        let rooted: Vec<(String, IpAddr)> = self
            .index
            .of_kind(FactKind::WebRoot)
            .iter()
            .filter_map(|x| match &x.rec.fact {
                Fact::WebRoot(w) if w.base_url.trim_end_matches('/') == origin => name_ip(&x.rec.fact).or(Some((crate::fact::identity::name(&host), w.ip.to_canonical()))),
                _ => None,
            })
            .collect();
        Some(if rooted.is_empty() { in_scope_ips(&host) } else { rooted })
    }

    /// For one instance of a lane with `needs_name_resolution`: every name its tool would resolve
    /// does so to the endpoint IP, through our hosts line (`HostsBlock`) or `Direct` with consistent
    /// DNS. A `Pinned` name, differing answers or an unknown IP gives `pinned_unsupported`.
    async fn resolves_safely(&mut self, inst: &ReadyInstance) -> bool {
        let Some(t) = self.index.get(inst.trigger_fact_id).cloned() else { return false };
        let Some(pairs) = self.names_to_resolve(&t.rec.fact) else { return true };
        if pairs.is_empty() {
            // no name at all (an IP root or IP URL) is fine; a name with no known IP is not
            return self.names_to_resolve_is_ip(&t.rec.fact);
        }
        for (name, ip) in pairs {
            match self.reach_for(&name, ip, t.id).await {
                Reach::HostsBlock => {}
                Reach::Direct => {
                    if !self.dns_consistent(&name, ip) {
                        return false;
                    }
                }
                Reach::Pinned => return false,
            }
        }
        true
    }

    /// The trigger names no host by name (an IP root or a URL on an IP).
    fn names_to_resolve_is_ip(&self, f: &Fact) -> bool {
        let url = match f {
            Fact::WebRoot(w) => return w.hostname.as_deref().is_none_or(str::is_empty),
            Fact::Tech(t) => t.web_root.clone(),
            Fact::Url(u) => u.url.clone(),
            Fact::Vuln(v) => v.web_root.clone().unwrap_or_default(),
            _ => return false,
        };
        url::Url::parse(&url).ok().is_some_and(|u| matches!(u.host(), Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_))))
    }

    // -----------------------------------------------------------------------------------------
    // Outcomes
    // -----------------------------------------------------------------------------------------

    async fn on_join(&mut self, res: Result<(tokio::task::Id, LaneOutcome), tokio::task::JoinError>) {
        match res {
            Ok((tid, o)) => {
                self.task_ids.remove(&tid);
                self.on_outcome(o).await;
            }
            Err(e) => {
                let Some(id) = self.task_ids.remove(&e.id()) else { return };
                let (state, reason) = if e.is_cancelled() { (LaneState::Cancelled, "shutdown".to_string()) } else { (LaneState::Failed, "the lane task panicked".to_string()) };
                self.on_outcome(LaneOutcome { lane_run_id: id, state, reason, facts: Vec::new(), fix: None }).await;
            }
        }
    }

    async fn on_outcome(&mut self, o: LaneOutcome) {
        let Some(run) = self.running.remove(&o.lane_run_id) else { return };
        self.rings.finish(o.lane_run_id);
        // stealth: the host gets a fresh quiet time; a content pass that did not run to its end lets
        // another root of the same site have one
        if let Some(h) = &run.host {
            self.admission.cool(h, Instant::now());
        }
        // out of time: what it found is kept, and to the lanes behind it that is a failure
        let timed_out = o.state == LaneState::Cancelled && run.cancel_reason.is_none() && o.reason.starts_with(lane_task::TIMEOUT_REASON);
        if let Some(k) = &run.content_key {
            // loud: a site too slow for one pass is not started over under its next name
            let spent = timed_out && self.mode == Mode::Loud;
            if !spent && !matches!(o.state, LaneState::Done | LaneState::ReadyForWbird) {
                self.content_passes.remove(k);
            }
        }
        let secs = run.started.elapsed().as_secs_f64();
        let mut state = o.state;
        let mut reason = o.reason.clone();
        if state == LaneState::Cancelled {
            if let Some(r) = &run.cancel_reason {
                reason = r.clone();
            }
            if run.cancel_reason.as_deref() == Some("scope_downgrade") {
                for m in &run.members {
                    self.downgraded.insert(m.lane_run_id, m.clone());
                }
            }
        }
        let facts = o.facts.clone();
        self.ingesting = Some(o.lane_run_id);
        let ing = if facts.is_empty() { Ingested::default() } else { self.process(facts.clone(), false).await };
        self.ingesting = None;
        if state == LaneState::Done && !ing.handoffs.is_empty() {
            state = LaneState::ReadyForWbird;
            for h in &ing.handoffs {
                if let Some(Fact::Handoff(hf)) = self.index.get(*h).map(|f| f.rec.fact.clone()) {
                    self.sink.emit(EngineEvent::ReadyForWbird { subject: hf.subject.clone(), reason: format!("{:?}", hf.reason).to_lowercase() }).await;
                }
            }
        }
        if state == LaneState::WaitingApproval {
            if let Some(fix) = o.fix {
                self.park_fix(run.leader.clone(), run.members.clone(), fix).await;
                return;
            }
            state = LaneState::Failed;
        }
        let class = lane_task::class_of_reason(&reason);
        self.finish_state(&run.members, state, &reason, secs).await;
        // a lookup that found nothing leaves its question open
        if facts.is_empty() && self.lane_for(&run.leader).is_some_and(|l| l.evidence) {
            self.ask_waiting().await;
        }
        if let Some(c) = class {
            for m in &run.members {
                self.seen.insert(m.lane_run_id, Seen { state, class: Some(c) });
            }
            if c == Classification::Finding {
                let lane = self.lane_for(&run.leader).map(|l| l.id).unwrap_or_default();
                let mut lines: Vec<String> = vec![format!("{} on {}", lane, self.index.get(run.leader.trigger_fact_id).map(|f| subject_str(&f.rec.fact.subject())).unwrap_or_default())];
                lines.extend(facts.iter().filter(|r| lane_task::is_high_value(&r.fact)).take(8).map(|r| summary(&r.fact)));
                self.sink.emit(EngineEvent::Finding { id: run.leader.lane_run_id, severity: lane_task::severity_of(&facts), lines }).await;
            }
        }
        let after = if timed_out { LaneState::Failed } else { state };
        for m in &run.members {
            self.fire_fallbacks(m, after).await;
        }
    }

    /// The lanes that take over from this one (`fallback_for`). After `done` that is what the lane had
    /// nothing on: the fallback's `absent` drops the rest.
    async fn fire_fallbacks(&mut self, inst: &ReadyInstance, state: LaneState) {
        let ctx = EvalCtx { eng: self.eng, mode: self.mode, max_depth: self.budgets.max_depth };
        for c in trigger::fallbacks(&self.lanes, &ctx, &inst.lane_id, state, inst.trigger_fact_id, &self.index) {
            self.process_claim(c).await;
        }
    }

    /// A `Fix::Run` diagnosis: the lane waits on a `Fix` approval showing the exact argv.
    async fn park_fix(&mut self, leader: ReadyInstance, members: Vec<ReadyInstance>, fix: FixRequest) {
        let Fix::Run { why, argv } = &fix.fix else { return };
        let replace = self.lane_for(&leader).is_some_and(|l| is_replacement(&l, argv));
        let a = NewApproval { eng: self.eng, kind: ApprovalKind::Fix, fact_id: Some(leader.trigger_fact_id), lane_run_id: Some(leader.lane_run_id), batch_key: None, summary: why.clone(), evidence: fix.evidence.clone(), argv: Some(argv.clone()) };
        let Some(aid) = self.open_approval(a).await else {
            self.finish_state(&members, LaneState::Failed, why, 0.0).await;
            return;
        };
        let ids: Vec<i64> = members.iter().map(|m| m.lane_run_id).collect();
        let reason = format!("approval #{}: fix", aid);
        self.set_states(&ids, LaneState::WaitingApproval, &reason).await;
        for id in &ids {
            self.seen.insert(*id, Seen { state: LaneState::WaitingApproval, class: None });
            self.sink.emit(EngineEvent::LaneState { id: *id, state: LaneState::WaitingApproval, reason: reason.clone(), secs: 0.0 }).await;
        }
        self.parked_fix.insert(aid, ApprovedFix { argv: argv.clone(), replace });
        if members.len() > 1 {
            self.parked_members.insert(aid, members);
        }
        self.parked.insert(aid, ParkedInstance { inst: leader, approval_id: aid });
        self.sink.emit(EngineEvent::ApprovalNeeded { id: aid, kind: ApprovalKind::Fix, summary: why.clone(), evidence: fix.evidence, argv: Some(argv.clone()) }).await;
    }

    // -----------------------------------------------------------------------------------------
    // The LLM fallback
    // -----------------------------------------------------------------------------------------

    async fn internal_lane(&mut self, inst: ReadyInstance, lane: &Lane, trigger: &StoredFact) {
        if lane.id != "llm-suggest" {
            self.finish_state(&[inst], LaneState::Skipped, "unknown internal lane", 0.0).await;
            return;
        }
        let (ip, port, proto, canon) = match &trigger.rec.fact {
            Fact::Unmatched(u) => (u.ip, u.port, u.proto, u.canon.clone()),
            Fact::Service(s) => (s.ip, s.port, s.proto, s.canon.clone()),
            _ => {
                self.finish_state(&[inst], LaneState::Skipped, "llm-suggest needs a service", 0.0).await;
                return;
            }
        };
        let svc = self.index.find(FactKind::Service, &Fact::Service(crate::fact::model::Service {
            ip,
            port,
            proto,
            canon: canon.clone(),
            name: String::new(),
            product: String::new(),
            version: String::new(),
            extra: String::new(),
            tunnel: String::new(),
            cpe: BTreeSet::new(),
            scripts: BTreeMap::new(),
            fingerprint: String::new(),
        })
        .identity());
        let s = match svc.map(|f| &f.rec.fact) {
            Some(Fact::Service(s)) => s.clone(),
            _ => {
                self.finish_state(&[inst], LaneState::Skipped, "no service banner", 0.0).await;
                return;
            }
        };
        let banner = crate::llm::Svc {
            port: s.port,
            proto: <&'static str>::from(s.proto).to_string(),
            name: s.name.clone(),
            product: s.product.clone(),
            version: s.version.clone(),
            extra: s.extra.clone(),
            tunnel: s.tunnel.clone(),
            scripts: s.scripts.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        };
        self.emit_state(inst.lane_run_id, LaneState::Running, "asking the LLM", 0.0).await;
        self.set_states(&[inst.lane_run_id], LaneState::Running, "").await;
        self.internal.spawn(async move {
            let r = crate::llm::suggest("{host}", &banner, &canon).await;
            (inst, r)
        });
    }

    async fn on_suggestions(&mut self, inst: ReadyInstance, r: Result<Vec<crate::llm::Suggestion>, String>) {
        let suggestions = match r {
            Ok(s) => s,
            Err(e) => {
                self.finish_state(&[inst], LaneState::Failed, &format!("llm: {}", e), 0.0).await;
                return;
            }
        };
        let Some(base) = self.lanes.get(&inst.lane_id).cloned() else { return };
        let Some(trigger) = self.index.get(inst.trigger_fact_id).cloned() else { return };
        let key = self.keys.get(&inst.lane_run_id).cloned().unwrap_or_else(|| trigger.rec.fact.identity());
        let mut offered = 0;
        for (i, s) in suggestions.iter().enumerate() {
            let tokens = match check_llm_suggestion(&s.cmd) {
                Ok(t) => t,
                Err(why) => {
                    tracing::info!("llm suggestion dropped ({}): {}", why, crate::fact::sanitize::clean(s.cmd.as_bytes()));
                    continue;
                }
            };
            let Some(lane) = adhoc_lane_from_tokens(&base, &tokens) else { continue };
            let instance_key = format!("{}|llm={}", key, i);
            let claim = LaneClaim { eng: self.eng, lane_id: base.id.clone(), instance_key: instance_key.clone(), primary: instance_key.clone(), trigger_fact_id: trigger.id, bound_fact_ids: vec![], mode: self.mode, max_refires: 0 };
            let Ok(Some(id)) = self.store.claim_lane_run(claim).await else { continue };
            self.keys.insert(id, instance_key);
            self.budget_use.lane_runs += 1;
            let child = ReadyInstance { lane_run_id: id, lane_id: base.id.clone(), trigger_fact_id: trigger.id, bound_fact_ids: vec![], mode: self.mode, attempts: 0 };
            let argv = match self.render_with(&child, &lane, &trigger, &[], &[]) {
                Ok(r) => r.argv,
                Err(e) => {
                    self.finish_state(&[child], LaneState::InvalidInput, &e.to_string(), 0.0).await;
                    continue;
                }
            };
            self.adhoc.insert(id, lane);
            self.seen.insert(id, Seen { state: LaneState::Pending, class: None });
            self.sink.emit(EngineEvent::LaneQueued { id, lane: base.id.clone(), subject: subject_str(&trigger.rec.fact.subject()) }).await;
            let why = if s.why.is_empty() { "LLM suggestion".to_string() } else { crate::fact::sanitize::clean_max(s.why.as_bytes(), 200) };
            self.park(child, ApprovalKind::Llm, format!("run an LLM-suggested command on {}", subject_str(&trigger.rec.fact.subject())), why, Some(argv)).await;
            offered += 1;
        }
        self.finish_state(&[inst], LaneState::Done, &format!("info: {} suggestion(s) offered", offered), 0.0).await;
    }

    // -----------------------------------------------------------------------------------------
    // Commands
    // -----------------------------------------------------------------------------------------

    /// Apply one command; `Some` ends the loop.
    async fn apply(&mut self, cmd: EngineCmd) -> Option<End> {
        match cmd {
            EngineCmd::Approve(id) => self.decide(id, true).await,
            EngineCmd::Decline(id) => self.decide(id, false).await,
            EngineCmd::ApproveAllNoisy => {
                // the only bulk approval; `bulk_ok` is the single place that decides
                let rows = self.store.open_approvals(self.eng).await.unwrap_or_default();
                for r in rows.into_iter().filter(|r| r.kind.bulk_ok()) {
                    self.decide(r.id, true).await;
                }
            }
            EngineCmd::CancelLane(id) => self.cancel_lane(id).await,
            EngineCmd::CancelAll => {
                self.op_cancelled = true;
                for r in self.running.values_mut() {
                    r.cancel_reason = Some("operator".into());
                    r.cancel.cancel();
                }
                let queued: Vec<ReadyInstance> = self.ready.drain(..).collect();
                let mut all: Vec<ReadyInstance> = Vec::new();
                for q in queued {
                    all.extend(self.batches.take_members(&q));
                }
                let open: Vec<ReadyInstance> = self.batches.instances().cloned().collect();
                for o in &open {
                    self.batches.remove(o.lane_run_id);
                }
                all.extend(open);
                self.finish_state(&all, LaneState::Cancelled, "operator", 0.0).await;
            }
            EngineCmd::ReloadScope => self.reload_scope().await,
            EngineCmd::Finish => return Some(End::Finish),
            EngineCmd::Quit => return Some(End::Cancelled),
        }
        None
    }

    async fn cancel_lane(&mut self, id: i64) {
        if let Some(r) = self.running.values_mut().find(|r| r.leader.lane_run_id == id || r.members.iter().any(|m| m.lane_run_id == id)) {
            r.cancel_reason = Some("operator".into());
            r.cancel.cancel();
            return;
        }
        if let Some(inst) = self.unqueue(id) {
            self.finish_state(&[inst], LaneState::Cancelled, "operator", 0.0).await;
            return;
        }
        if let Some(aid) = self.parked_members.iter().find(|(_, ms)| ms.len() > 1 && ms.iter().any(|m| m.lane_run_id == id)).map(|(a, _)| *a) {
            // one instance of a shared row: the row stays for the others
            let ms = self.parked_members.get_mut(&aid).expect("present");
            let pos = ms.iter().position(|m| m.lane_run_id == id).expect("member");
            let inst = ms.remove(pos);
            if let Some(p) = self.parked.get_mut(&aid) {
                if p.inst.lane_run_id == id {
                    p.inst = ms[0].clone();
                }
            }
            self.finish_state(&[inst], LaneState::Cancelled, "operator", 0.0).await;
            return;
        }
        if let Some(aid) = self.parked.iter().find(|(_, p)| p.inst.lane_run_id == id).map(|(a, _)| *a) {
            // the operator answered: the parked row is declined, the lane cancelled
            let p = self.parked.remove(&aid).expect("present");
            let members = self.parked_members.remove(&aid).unwrap_or_else(|| vec![p.inst.clone()]);
            self.parked_fix.remove(&aid);
            if self.store.approval_decide(aid, false).await.is_ok() {
                self.sink.emit(EngineEvent::ApprovalResolved { id: aid, approved: false }).await;
            }
            self.finish_state(&members, LaneState::Cancelled, "operator", 0.0).await;
        }
    }

    async fn decide(&mut self, id: i64, approved: bool) {
        let row = match self.store.approval_decide(id, approved).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "approval #{}", id);
                return;
            }
        };
        // a row that was already decided before keeps its first answer
        let applied = matches!((row.state, approved), (crate::fact::store::ApprovalState::Approved, true) | (crate::fact::store::ApprovalState::Declined, false));
        if !applied {
            return;
        }
        self.sink.emit(EngineEvent::ApprovalResolved { id, approved }).await;
        if let Some(p) = self.parked.remove(&id) {
            let members = self.parked_members.remove(&id).unwrap_or_else(|| vec![p.inst.clone()]);
            let fix = self.parked_fix.remove(&id);
            if !approved {
                self.finish_state(&members, LaneState::Declined, "declined", 0.0).await;
                return;
            }
            for mut m in members {
                if let Some(f) = &fix {
                    m.attempts += 1;
                    self.fixes.insert(m.lane_run_id, f.clone());
                    // the fix re-queues the run as it was: no new gates (it already passed them)
                    self.emit_state(m.lane_run_id, LaneState::Pending, "fix approved", 0.0).await;
                    self.requeue_after_fix(m);
                    continue;
                }
                self.approved_gates.entry(m.lane_run_id).or_default().insert(row.kind);
                self.emit_state(m.lane_run_id, LaneState::Pending, "approved", 0.0).await;
                self.gate(m, From::Approved).await;
            }
            return;
        }
        match self.asked.remove(&id) {
            Some(Asked::Scope { subject, .. }) => {
                self.scope_decide(row.kind, &subject, approved);
                self.process(Vec::new(), true).await;
            }
            Some(Asked::Hosts { name, ip, fact_id }) => {
                if approved {
                    self.scope.approve_hosts_exception(&name);
                    self.push_hosts_policy().await;
                    self.hosts_outcomes.remove(&(crate::fact::identity::name(&name), ip.to_canonical()));
                    self.ensure_name(&name, ip, fact_id).await;
                    let ids: BTreeSet<i64> = self.index.of_kind(FactKind::WebRoot).iter().map(|f| f.id).collect();
                    let recs = self.hosts_round(&ids, false).await;
                    self.process(recs, false).await;
                }
            }
            Some(Asked::Cap(cap)) => {
                let held = self.held.remove(&cap).unwrap_or_default();
                if approved {
                    let n = (held.claims.len() + held.facts.len()) as u32;
                    self.budget_use.raise(cap, n);
                    for f in held.facts {
                        self.evaluate_fact(f).await;
                    }
                    for c in held.claims {
                        self.process_claim(c).await;
                    }
                }
            }
            None => {}
        }
    }

    /// An approved fix re-runs the instance through the queue (its batch members with it).
    fn requeue_after_fix(&mut self, m: ReadyInstance) {
        self.enqueue(m);
    }

    async fn reload_scope(&mut self) {
        let fresh: Result<(ScopeConfig, Option<OperatorEnv>), String> = match self.opts.reload.clone() {
            None => {
                tracing::warn!("ReloadScope: no scope sources configured; re-classifying with the current config");
                Ok((self.scope.config().clone(), None))
            }
            Some(ScopeReload::With(f)) => f(),
            Some(ScopeReload::Sources { sources, seed }) => {
                let snapshot = crate::scope::load_snapshot(&self.store, self.eng).await.ok().flatten();
                match sources.effective(snapshot.as_ref()) {
                    Ok(cfg) => {
                        if let Err(e) = crate::scope::save_snapshot(&self.store, self.eng, &cfg).await {
                            tracing::warn!(error = %e, "scope snapshot");
                        }
                        let env = match seed {
                            Some(s) => tokio::task::spawn_blocking(move || OperatorEnv::detect(s)).await.ok(),
                            None => None,
                        };
                        Ok((cfg, env))
                    }
                    Err(e) => Err(e),
                }
            }
        };
        let (cfg, env) = match fresh {
            Ok(x) => x,
            Err(e) => {
                tracing::error!(error = %e, "ReloadScope: the scope config does not load; nothing changed");
                return;
            }
        };
        let env = env.unwrap_or_else(|| self.scope.env().clone());
        let changes = self.scope.reload(cfg, env, &self.index);
        let none = BTreeSet::new();
        let flipped = self.apply_changes(&changes, &none).await;
        self.resolve_stale_scope().await;
        let ask = changes.iter().filter(|c| c.to.status != ScopeStatus::InScope && c.to.status != c.from).map(|c| c.fact_id).collect();
        self.ask_scope(ask).await;
        self.push_hosts_policy().await;
        // derivations and triggers for what came into scope
        self.process_flipped(flipped).await;
    }

    /// Derive, ensure names and evaluate facts whose scope changed outside an ingest.
    async fn process_flipped(&mut self, ids: Vec<i64>) {
        if ids.is_empty() {
            return;
        }
        let set: BTreeSet<i64> = ids.into_iter().collect();
        let bound = self.bound_domains();
        let mut recs = Vec::new();
        {
            let dopts = DeriveOpts { max_san_set: self.scope.config().max_san_set, bound_domains: Some(&bound), lanes: Some(&self.lanes) };
            for id in &set {
                if let Some(f) = self.index.get(*id) {
                    recs.extend(derive::derive_with(f, &self.index, &dopts));
                }
            }
        }
        recs.extend(self.hosts_round(&set, true).await);
        for id in &set {
            self.evaluate_fact(*id).await;
        }
        if !recs.is_empty() {
            self.process(recs, false).await;
        }
    }

    // -----------------------------------------------------------------------------------------
    // States and the tally
    // -----------------------------------------------------------------------------------------

    async fn set_states(&self, ids: &[i64], state: LaneState, reason: &str) {
        if ids.is_empty() {
            return;
        }
        if ids.len() == 1 {
            if let Err(e) = self.store.set_lane_state(ids[0], state, reason).await {
                tracing::warn!(error = %e, "lane state");
            }
            return;
        }
        let (ids, reason) = (ids.to_vec(), reason.to_string());
        let st: &'static str = state.into();
        let res = self
            .store
            .write(move |c| {
                let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
                for id in &ids {
                    match state {
                        LaneState::Running => c.execute("UPDATE lane_runs SET state=?2, reason=?3, started=?4, finished=NULL, attempts=attempts+1 WHERE id=?1", rusqlite::params![id, st, reason, t])?,
                        LaneState::Pending | LaneState::WaitingApproval => c.execute("UPDATE lane_runs SET state=?2, reason=?3 WHERE id=?1", rusqlite::params![id, st, reason])?,
                        _ => c.execute("UPDATE lane_runs SET state=?2, reason=?3, finished=?4 WHERE id=?1", rusqlite::params![id, st, reason, t])?,
                    };
                }
                Ok(())
            })
            .await;
        if let Err(e) = res {
            tracing::warn!(error = %e, "lane states");
        }
    }

    /// Record a (non-running) state for instances and tell the UI.
    async fn finish_state(&mut self, insts: &[ReadyInstance], state: LaneState, reason: &str, secs: f64) {
        let ids: Vec<i64> = insts.iter().map(|i| i.lane_run_id).collect();
        self.set_states(&ids, state, reason).await;
        for id in ids {
            let class = self.seen.get(&id).and_then(|s| s.class).or_else(|| lane_task::class_of_reason(reason));
            self.seen.insert(id, Seen { state, class });
            self.sink.emit(EngineEvent::LaneState { id, state, reason: reason.to_string(), secs }).await;
        }
    }

    /// Persist and announce a state change of one instance.
    async fn emit_state(&mut self, id: i64, state: LaneState, reason: &str, secs: f64) {
        self.set_states(&[id], state, reason).await;
        let class = self.seen.get(&id).and_then(|s| s.class);
        self.seen.insert(id, Seen { state, class });
        self.sink.emit(EngineEvent::LaneState { id, state, reason: reason.to_string(), secs }).await;
    }

    fn tally(&self) -> Tally {
        let mut t = Tally::default();
        for s in self.seen.values() {
            match s.state {
                LaneState::Done | LaneState::ReadyForWbird => {
                    t.ran += 1;
                    match s.class {
                        Some(Classification::Finding) => t.findings += 1,
                        Some(Classification::Negative) => t.negatives += 1,
                        _ => t.infos += 1,
                    }
                }
                LaneState::Failed | LaneState::FailedTransient | LaneState::ToolUnavailable | LaneState::InvalidInput => {
                    t.ran += 1;
                    t.failed += 1;
                }
                LaneState::Skipped => t.skipped += 1,
                LaneState::Declined => t.declined += 1,
                LaneState::Running => t.running += 1,
                LaneState::Pending => t.queued += 1,
                LaneState::WaitingApproval => t.waiting_approval += 1,
                LaneState::Cancelled => {}
            }
        }
        t
    }

    fn emit_tally(&mut self) {
        let t = self.tally();
        if t != self.tally_sent {
            self.tally_sent = t;
            self.sink.emit_lossy(EngineEvent::Tally(t));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// How often running lanes report their output-line count.
pub const PROGRESS_EVERY: Duration = Duration::from_secs(1);

/// Every `PROGRESS_EVERY`, a lossy `Progress` (unit: lines) for each running lane whose ring grew,
/// so the UI's counters and rate sparklines move while a tool works. Emission only: it reads the
/// hub's generations and never touches the supervisor's state.
fn spawn_progress(rings: Arc<RingHub>, sink: Arc<dyn EventSink>, stop: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut sent: HashMap<i64, u64> = HashMap::new();
        let mut tick = tokio::time::interval(PROGRESS_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tick.tick() => {}
            }
            let now = rings.running_generations();
            sent.retain(|id, _| now.iter().any(|(i, _)| i == id));
            for (id, gen) in now {
                if gen > 0 && sent.get(&id) != Some(&gen) {
                    sent.insert(id, gen);
                    sink.emit_lossy(EngineEvent::Progress { id, done: gen, total: None, unit: ProgressUnit::Lines });
                }
            }
        }
    })
}

async fn sleep_opt(t: Option<Instant>) {
    match t {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending::<()>().await,
    }
}

/// SIGINT/SIGTERM/SIGHUP cancel the hunt, in TUI and plain mode alike.
fn spawn_signals(cancel: CancellationToken, stop: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let (Ok(mut int), Ok(mut term), Ok(mut hup)) = (signal(SignalKind::interrupt()), signal(SignalKind::terminate()), signal(SignalKind::hangup())) else {
                tracing::warn!("cannot install signal handlers");
                return;
            };
            tokio::select! {
                _ = int.recv() => cancel.cancel(),
                _ = term.recv() => cancel.cancel(),
                _ = hup.recv() => cancel.cancel(),
                _ = stop.cancelled() => {}
            }
        }
        #[cfg(not(unix))]
        tokio::select! {
            r = tokio::signal::ctrl_c() => if r.is_ok() { cancel.cancel() },
            _ = stop.cancelled() => {}
        }
    })
}

/// Kinds whose arrival can change other facts' classification or the org identity.
fn affects_scope(k: FactKind) -> bool {
    matches!(
        k,
        FactKind::Host
            | FactKind::Hostname
            | FactKind::Resolution
            | FactKind::DnsRecord
            | FactKind::Nameserver
            | FactKind::Domain
            | FactKind::DomainInfo
            | FactKind::Vhost
            | FactKind::WebRoot
            | FactKind::Cert
            | FactKind::Ownership
            | FactKind::NtlmInfo
            | FactKind::Dc
            | FactKind::Network
    )
}

/// The `(name, ip)` a name-based fact binds.
fn name_ip(f: &Fact) -> Option<(String, IpAddr)> {
    match f {
        Fact::Resolution(r) => Some((crate::fact::identity::name(&r.name), r.ip.to_canonical())),
        Fact::Vhost(v) => Some((crate::fact::identity::name(&v.hostname), v.ip.to_canonical())),
        Fact::WebRoot(w) => w.hostname.as_deref().filter(|h| !h.is_empty()).map(|h| (crate::fact::identity::name(h), w.ip.to_canonical())),
        _ => None,
    }
}

/// Written/Moved gives HostsBlock, AlreadyResolves gives Direct, anything else gives Pinned.
/// The name a DNS lane asks about.
fn dns_name_of(f: &Fact) -> Option<String> {
    let n = match f {
        Fact::Domain(d) => &d.name,
        Fact::DomainInfo(d) => &d.dns_name,
        Fact::Nameserver(n) => &n.domain,
        Fact::Hostname(h) => &h.fqdn,
        Fact::Resolution(r) => &r.name,
        Fact::DnsRecord(d) => &d.name,
        Fact::Vhost(v) => &v.hostname,
        _ => return None,
    };
    Some(crate::fact::identity::name(n))
}

fn reach_of(o: &HostsOutcome) -> Reach {
    match o {
        HostsOutcome::Written | HostsOutcome::Moved { .. } => Reach::HostsBlock,
        HostsOutcome::AlreadyResolves => Reach::Direct,
        _ => Reach::Pinned,
    }
}

fn proto_of(f: &Fact) -> Option<Proto> {
    match f {
        Fact::Port(p) => Some(p.proto),
        Fact::Service(s) => Some(s.proto),
        Fact::Unmatched(u) => Some(u.proto),
        _ => None,
    }
}

/// Memory-skip key: service lanes only, per host, port and service fingerprint.
fn memory_fingerprint(f: &Fact) -> Option<String> {
    match f {
        Fact::Service(s) if !s.fingerprint.is_empty() => Some(format!("{}|{}|{}|{}", s.ip.to_canonical(), s.port, <&'static str>::from(s.proto), s.fingerprint)),
        _ => None,
    }
}

/// `ip:10.0.0.5` → `10.0.0.5`, `name:box.htb` → `box.htb`.
pub fn subject_str(s: &Subject) -> String {
    match s {
        Subject::Ip(a) => a.to_string(),
        Subject::Name(n) | Subject::Domain(n) => n.clone(),
        Subject::Cert(c) => format!("cert {}", c.get(..16).unwrap_or(c)),
    }
}

fn parse_subject(s: &str) -> Option<Subject> {
    let (k, v) = s.split_once(':')?;
    match k {
        "ip" => v.parse().ok().map(Subject::Ip),
        "name" => Some(Subject::Name(v.to_string())),
        "domain" => Some(Subject::Domain(v.to_string())),
        "cert" => Some(Subject::Cert(v.to_string())),
        _ => None,
    }
}

/// What `RunStart.target` names: the IP, else the name.
fn subject_target(f: &Fact) -> String {
    match render::ip_of(f) {
        Some(ip) => ip.to_string(),
        None => subject_str(&f.subject()),
    }
}

/// The fact a scope approval hangs on for a subject: its Host, Hostname or Domain fact.
/// Does the question about `subject` still stand? `Some(true)`: it is in scope now. `Some(false)`: it is
/// not asked any more, or it is asked for its whole domain instead.
fn settled(ctx: &Ctx<'_>, asked: ApprovalKind, subject: &Subject) -> Option<bool> {
    let (d, kind) = match subject {
        // a network waits for its key press, whatever becomes of its addresses
        _ if asked == ApprovalKind::ScopeNetwork => return None,
        Subject::Ip(ip) => (ctx.classify_ip(*ip), FactKind::Host),
        Subject::Name(n) => (ctx.classify_name(n, false), FactKind::Hostname),
        Subject::Domain(n) => (ctx.classify_name(n, true), FactKind::Domain),
        Subject::Cert(_) => return None,
    };
    if d.status == ScopeStatus::InScope {
        return Some(true);
    }
    match ctx.question(kind, subject, &d) {
        Some((_, s)) if s == *subject => None,
        _ => Some(false),
    }
}

fn representative(index: &FactIndex, s: &Subject) -> Option<i64> {
    let probe = match s {
        Subject::Ip(ip) => Fact::Host(Host { ip: *ip, provider: None, cdn: false }),
        Subject::Name(n) => Fact::Hostname(Hostname { fqdn: n.clone(), via: BTreeSet::new() }),
        Subject::Domain(d) => Fact::Domain(crate::fact::model::Domain { name: d.clone(), kind: derive::domain_kind(d) }),
        Subject::Cert(_) => return None,
    };
    index.find(probe.kind(), &probe.identity()).map(|f| f.id)
}

fn scope_verb(k: ApprovalKind) -> &'static str {
    match k {
        ApprovalKind::ScopeThirdParty => "test third-party",
        ApprovalKind::ScopeSubsidiary => "treat as subsidiary:",
        ApprovalKind::ScopeNetwork => "sweep network",
        _ => "bring into scope:",
    }
}

/// One line per fact for the UI (values are sanitised by the parsers already).
pub fn summary(f: &Fact) -> String {
    let s = match f {
        Fact::Host(h) => match &h.provider {
            Some(p) => format!("host {} ({})", h.ip, p),
            None => format!("host {}", h.ip),
        },
        Fact::Network(n) => format!("network {} via {}", n.cidr, n.via),
        Fact::Port(p) => format!("{}:{}/{} {:?}", p.ip, p.port, <&'static str>::from(p.proto), p.state).to_lowercase(),
        Fact::Service(s) => format!("{}:{}/{} {} {} {}", s.ip, s.port, <&'static str>::from(s.proto), s.canon, s.product, s.version).trim_end().to_string(),
        Fact::Hostname(h) => format!("hostname {}", h.fqdn),
        Fact::Resolution(r) => format!("{} → {}", r.name, r.ip),
        Fact::DnsRecord(d) => format!("{} {} {}", d.name, <&'static str>::from(d.rtype).to_uppercase(), d.value),
        Fact::Nameserver(n) => format!("nameserver of {}: {}", n.domain, n.ip),
        Fact::Domain(d) => format!("domain {}", d.name),
        Fact::DomainInfo(d) => format!("AD domain {}", d.dns_name),
        Fact::Vhost(v) => format!("vhost {} on {}:{}", v.hostname, v.ip, v.port),
        Fact::WebRoot(w) => match (&w.status, &w.redirect_target) {
            (Some(s), Some(r)) => format!("{} {} → {}", w.base_url, s, r),
            (Some(s), None) => format!("{} {}", w.base_url, s),
            _ => w.base_url.clone(),
        },
        Fact::Url(u) => u.url.clone(),
        Fact::Tech(t) => format!("{} {} on {}", t.name, t.version.clone().unwrap_or_default(), t.web_root),
        Fact::Cert(c) => format!("cert {} ({} SANs)", c.cn.clone().unwrap_or_default(), c.sans.len()),
        Fact::Ownership(o) => format!("{} owned by {}", o.subject, o.org.clone().unwrap_or_default()),
        Fact::Share(s) => format!("share \\\\{}\\{} ({:?})", s.ip, s.name, s.access).to_lowercase(),
        Fact::Loot(l) => format!("loot {} ({} bytes)", l.path, l.size),
        Fact::User(u) => match &u.domain {
            Some(d) => format!("user {}\\{}", d, u.principal),
            None => format!("user {}", u.principal),
        },
        Fact::PasswordPolicy(p) => format!("password policy on {}", p.ip),
        Fact::Vuln(v) => format!("{:?} {} {}", v.severity, v.reference, v.title),
        Fact::Cred(c) => format!("{:?} for {} on {}", c.kind, c.principal, c.ip),
        Fact::Access(a) => format!("{} access as {} on {}", a.level, a.principal, a.ip),
        Fact::AuthSurface(a) => format!("{} on {}:{}", a.kind, a.ip, a.port),
        Fact::Misconfig(m) => format!("{} on {}", m.kind, m.ip),
        Fact::NtlmInfo(n) => format!("NTLM {} {} on {}", n.dns_computer, n.dns_domain, n.ip),
        Fact::Dc(d) => format!("DC {} for {}", d.ip, d.domain),
        Fact::ClockSkew(c) => format!("clock skew {}s on {}", c.skew_secs, c.ip),
        Fact::GeneratedFile(g) => format!("{} {}", g.kind, g.path),
        Fact::Handoff(h) => format!("hand to wbird: {} ({:?})", h.subject, h.reason),
        Fact::Unmatched(u) => format!("unmatched {}:{} {}", u.ip, u.port, u.canon),
    };
    crate::fact::sanitize::clean_max(s.as_bytes(), 200)
}

/// A `Fix::Run` whose argv runs the lane's own tool (the system ruby on a Ruby tool) replaces the
/// lane command. A package-manager command (`pipx inject <tool> <mod>`, `gem install`, pip, apt)
/// is a prerequisite, run before the lane.
fn is_replacement(lane: &Lane, argv: &[String]) -> bool {
    let base = |a: &str| a.rsplit('/').next().unwrap_or(a).to_string();
    let first = argv.first().map(|a| base(a)).unwrap_or_default();
    if matches!(first.as_str(), "pipx" | "pip" | "pip3" | "python" | "python3" | "gem" | "apt-get" | "apt" | "dpkg" | "sudo") {
        return false;
    }
    let bins: Vec<&str> = crate::tools::def_for(&lane.tool).map(|d| d.bins.to_vec()).unwrap_or_default();
    argv.iter().any(|a| bins.contains(&base(a).as_str()))
}

/// Checks an LLM suggestion: no shell metacharacters, a catalog tool with an LLM allowlist, and
/// every other token an allowlisted flag or the literal `{host}`/`{port}`.
pub fn check_llm_suggestion(cmd: &str) -> Result<Vec<String>, String> {
    if cmd.chars().any(|c| c.is_control() || matches!(c, ';' | '|' | '&' | '>' | '<' | '$' | '`' | '\'' | '"' | '\\' | '(' | ')' | '*' | '?' | '~' | '!')) {
        return Err("shell metacharacters".into());
    }
    let toks: Vec<String> = cmd.split_whitespace().map(str::to_string).collect();
    let first = toks.first().ok_or("empty")?;
    let def = crate::tools::def_for(first).ok_or_else(|| format!("`{}` is not a catalog tool", first))?;
    if def.llm_flags.is_empty() || !def.bins.contains(&first.as_str()) {
        return Err(format!("`{}` takes no LLM suggestions", first));
    }
    for t in &toks[1..] {
        if t == "{host}" || t == "{port}" || def.llm_flags.contains(&t.as_str()) {
            continue;
        }
        return Err(format!("`{}` is not an allowed flag for `{}`", t, first));
    }
    Ok(toks)
}

/// The lane an approved LLM suggestion runs as, through the same typed renderer.
fn adhoc_lane_from_tokens(base: &Lane, toks: &[String]) -> Option<Lane> {
    let def = crate::tools::def_for(toks.first()?)?;
    let cmd: Vec<Token> = toks
        .iter()
        .map(|t| match t.as_str() {
            "{host}" => Token::Parts(vec![Part::Ph(Placeholder::Host)]),
            "{port}" => Token::Parts(vec![Part::Ph(Placeholder::Port)]),
            other => Token::Lit(other.to_string()),
        })
        .collect();
    let mut l = base.clone();
    l.internal = false;
    l.tool = def.name.to_string();
    l.cmd = cmd;
    l.cmd_stealth = None;
    l.parser = "generic_banner".into();
    l.target = TargetKind::Host;
    l.egress = Egress::None;
    l.class = ConcurrencyClass::Probe;
    l.artifact = Artifact::Stdout;
    l.needs_root = false;
    l.needs_name_resolution = false;
    l.batch = None;
    l.for_each_attr = None;
    l.pane = false;
    l.ok_exit = vec![0, 1];
    l.timeout = Duration::from_secs(120);
    l.success_when = None;
    Some(l)
}

/// The same lane rebuilt from an approval's stored (rendered) argv, on resume.
fn adhoc_lane(base: &Lane, argv: &[String]) -> Option<Lane> {
    let mut l = adhoc_lane_from_tokens(base, &[argv.first()?.clone()])?;
    l.cmd = argv.iter().map(|a| Token::Lit(a.clone())).collect();
    Some(l)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::test::TestSink;
    use crate::exec::child::SpawnSpec;
    use crate::fact::model::*;
    use crate::fact::store::ApprovalState;
    use crate::install_coord::{InstallError, InstallPlan, InstallPolicy, Installer};
    use crate::lane::loader::load_str;
    use crate::parse::{Captured, ExitStatusKind};
    use crate::scope::hosts::{HostsConfig, HostsOptions, Lookup, StaticLocks, StaticResolver};
    use crate::scope::OrgIdentity;
    use parking_lot::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::OnceLock;

    pub(super) const BOX: &str = "10.129.100.177";

    pub(super) fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    // --- the fake installer and runner ------------------------------------------------------

    pub(super) struct AllPresent;

    impl Installer for AllPresent {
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

    pub(super) fn coord() -> &'static InstallCoord {
        static C: OnceLock<InstallCoord> = OnceLock::new();
        C.get_or_init(|| InstallCoord::with_installer(Arc::new(AllPresent)))
    }

    /// What a fake tool prints.
    #[derive(Clone, Debug, Default)]
    pub(super) struct Canned {
        pub out: String,
        pub err: String,
        pub exit: i32,
        pub delay: Duration,
        /// the tool dies on a signal nobody here sent
        pub crash: bool,
        /// the runner killed it at the lane's time limit
        pub timed_out: bool,
    }

    pub(super) fn canned(out: &str) -> Canned {
        Canned { out: out.to_string(), ..Canned::default() }
    }

    pub(super) type Script = Arc<dyn Fn(&str, &[String]) -> Canned + Send + Sync>;

    /// One recorded run: the tool, its argv, when it started and ended.
    #[derive(Clone, Debug)]
    pub(super) struct Call {
        pub bin: String,
        pub argv: Vec<String>,
        pub start: Instant,
        pub end: Option<Instant>,
        pub cancelled: bool,
        /// the spawn's time limit (stealth's content time box)
        pub timeout: Duration,
    }

    /// Replays canned output in-process (no OS process), honouring cancel.
    pub(super) struct FakeRunner {
        script: Script,
        pub calls: Mutex<Vec<Call>>,
    }

    impl FakeRunner {
        pub(super) fn new(script: Script) -> Arc<FakeRunner> {
            Arc::new(FakeRunner { script, calls: Mutex::new(Vec::new()) })
        }

        pub(super) fn of(&self, bin: &str) -> Vec<Call> {
            self.calls.lock().iter().filter(|c| c.bin == bin).cloned().collect()
        }
    }

    fn bin_of(argv: &[String]) -> String {
        let first = argv.first().map(|a| a.rsplit('/').next().unwrap_or(a).to_string()).unwrap_or_default();
        if first == "graftcp" {
            return argv.get(5).cloned().unwrap_or_default();
        }
        first
    }

    #[async_trait::async_trait]
    impl Runner for FakeRunner {
        async fn run(&self, spec: SpawnSpec, _ring: Arc<crate::event::OutputRing>, _procs: Arc<ProcRegistry>, cancel: CancellationToken) -> Captured {
            let bin = bin_of(&spec.argv);
            let idx = {
                let mut c = self.calls.lock();
                c.push(Call { bin: bin.clone(), argv: spec.argv.clone(), start: Instant::now(), end: None, cancelled: false, timeout: spec.timeout });
                c.len() - 1
            };
            let c = (self.script)(&bin, &spec.argv);
            let mut cap = Captured {
                exit: (!c.crash).then_some(c.exit),
                status: if c.crash { ExitStatusKind::Signaled } else { ExitStatusKind::Exited },
                stdout_path: spec.dir.out(),
                stderr_path: spec.dir.err(),
                stdout_head: c.out.clone().into_bytes(),
                stderr_tail: c.err.clone().into_bytes(),
                artifact_path: None,
            };
            if c.timed_out {
                cap.status = ExitStatusKind::TimedOut;
                cap.exit = None;
            }
            if !c.delay.is_zero() {
                tokio::select! {
                    _ = tokio::time::sleep(c.delay) => {}
                    _ = cancel.cancelled() => {
                        cap.status = ExitStatusKind::Cancelled;
                        cap.exit = None;
                        let mut calls = self.calls.lock();
                        calls[idx].end = Some(Instant::now());
                        calls[idx].cancelled = true;
                        return cap;
                    }
                }
            }
            std::fs::write(spec.dir.out(), &c.out).unwrap();
            std::fs::write(spec.dir.err(), &c.err).unwrap();
            let root = spec.dir.root.display().to_string();
            if let Some(a) = spec.argv.iter().find(|a| a.starts_with(&root) && a.contains("artifact.")) {
                std::fs::write(a, &c.out).unwrap();
                cap.artifact_path = Some(PathBuf::from(a));
            }
            self.calls.lock()[idx].end = Some(Instant::now());
            cap
        }
    }

    // --- the finisher -------------------------------------------------------------------------

    #[derive(Default)]
    pub(super) struct Recorder {
        pub statuses: Mutex<Vec<DoneStatus>>,
    }

    #[async_trait::async_trait]
    impl Finisher for Recorder {
        async fn finish(&self, _eng: i64, status: &DoneStatus) -> Result<finisher::FinishedOutputs, finisher::FinishError> {
            self.statuses.lock().push(*status);
            Ok(finisher::FinishedOutputs::default())
        }
    }

    // --- one hunt -----------------------------------------------------------------------------

    pub(super) struct T {
        pub dir: tempfile::TempDir,
        pub store: StoreHandle,
        pub eng: i64,
        pub sink: Arc<TestSink>,
        pub runner: Arc<FakeRunner>,
        pub tx: mpsc::Sender<EngineCmd>,
        pub cancel: CancellationToken,
        pub hosts_path: PathBuf,
        pub finisher: Arc<Recorder>,
    }

    pub(super) struct Setup {
        pub lanes: String,
        pub mode: Mode,
        pub scope: ScopeConfig,
        pub org: OrgIdentity,
        pub interactive: bool,
        pub script: Script,
        pub resolver: StaticResolver,
        pub budgets: Budgets,
        pub permits: Option<profile::Permits>,
    }

    impl Setup {
        pub(super) fn new(lanes: &str, script: Script) -> Setup {
            Setup {
                lanes: lanes.to_string(),
                mode: Mode::Loud,
                scope: ScopeConfig { entries: vec![ScopeEntry::parse(&format!("{}/32", BOX)).unwrap()], ..ScopeConfig::default() },
                org: OrgIdentity::for_ip(ip(BOX)),
                interactive: false,
                script,
                resolver: StaticResolver::new(),
                budgets: Budgets::default(),
                permits: None,
            }
        }
    }

    fn rename(a: &Path, b: &Path) -> std::io::Result<()> {
        std::fs::rename(a, b)
    }

    pub(super) fn test_opts(t: &T) -> SupervisorOpts {
        SupervisorOpts {
            data_dir: t.dir.path().join("data"),
            target: BOX.into(),
            runner: t.runner.clone(),
            install: coord(),
            tool_path: Arc::new(|_: &str| None),
            wordlist: Arc::new(|n: &str| Some(PathBuf::from(format!("/wl/{}.txt", n)))),
            control_socket: false,
            subreaper: false,
            signals: false,
            daily_heal: false,
            can_elevate: false,
            effective_root: false,
            llm: false,
            stealth_jitter: (Duration::from_millis(20), Duration::from_millis(40)),
            stealth_gap: (Duration::from_millis(10), Duration::from_millis(20)),
            drain_grace: Duration::from_secs(2),
            ..SupervisorOpts::default()
        }
    }

    /// A supervisor over a fresh store with the fake runner, a temp hosts file and a static
    /// resolver. `opts` adjusts the test options.
    pub(super) async fn build(s: Setup, opts: impl FnOnce(&mut SupervisorOpts)) -> (Supervisor, T) {
        let dir = tempfile::tempdir().unwrap();
        let store = StoreHandle::open(&dir.path().join("data").join("beskar-v2.db")).unwrap();
        // every hunt in this test process gets its own engagement id: lane processes carry
        // `BESKAR_ENGAGEMENT`, and in production one process runs one hunt
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let want = NEXT.fetch_add(1, Ordering::Relaxed) as i64;
        let mut eng = store.create_engagement(Some("t5".into())).await.unwrap();
        while eng < want {
            eng = store.create_engagement(Some("t5".into())).await.unwrap();
        }
        build_on(s, dir, store, eng, opts).await
    }

    pub(super) async fn build_on(s: Setup, dir: tempfile::TempDir, store: StoreHandle, eng: i64, opts: impl FnOnce(&mut SupervisorOpts)) -> (Supervisor, T) {
        let hosts_path = dir.path().join("hosts");
        if !hosts_path.exists() {
            std::fs::write(&hosts_path, "127.0.0.1 localhost\n").unwrap();
        }
        let sink = Arc::new(TestSink::new(s.interactive));
        let hosts = HostsHandle::spawn_with(
            HostsConfig { hosts_path: hosts_path.clone(), lock_path: dir.path().join("hosts.lock"), backup_dir: dir.path().join("backups") },
            HostsOptions { resolver: Arc::new(s.resolver), locks: Arc::new(StaticLocks::default()), require_root: false, sink: None, rename, max_backups: 3 },
        );
        let (tx, cmd_rx) = mpsc::channel(crate::event::CMD_CHANNEL);
        let cancel = CancellationToken::new();
        let finisher = Arc::new(Recorder::default());
        let lanes = Arc::new(load_str(&s.lanes).unwrap_or_else(|e| panic!("test lanes: {}", e)));
        let deps = SupervisorDeps {
            eng,
            mode: s.mode,
            store: store.clone(),
            scope: ScopeEngine::new(s.scope, OperatorEnv::default(), s.org),
            hosts,
            lanes,
            admission: Admission::new(s.permits.unwrap_or_else(|| profile::Permits::for_mode(s.mode, Some(8)))),
            budgets: s.budgets,
            sink: sink.clone(),
            rings: Arc::new(RingHub::new()),
            cmd_rx,
            cancel: cancel.clone(),
            finisher: finisher.clone(),
        };
        let runner = FakeRunner::new(s.script);
        let t = T { dir, store, eng, sink, runner, tx, cancel, hosts_path, finisher };
        let mut o = test_opts(&t);
        opts(&mut o);
        (Supervisor::new(deps).with_opts(o), t)
    }

    pub(super) fn rec(fact: Fact, depth: u16) -> FactRecord {
        FactRecord { fact, prov: Provenance { lane_id: String::new(), parser: "operator".into(), tool: String::new(), run_id: None, evidence: "seed".into(), ts: 0 }, confidence: Confidence::Observed, depth, scope: ScopeStatus::PendingApproval }
    }

    pub(super) fn host(a: &str) -> Fact {
        Fact::Host(Host { ip: ip(a), provider: None, cdn: false })
    }

    pub(super) fn port(a: &str, p: u16) -> Fact {
        Fact::Port(Port { ip: ip(a), port: p, proto: Proto::Tcp, state: PortState::Open })
    }

    pub(super) fn service(a: &str, p: u16, canon: &str, product: &str) -> Fact {
        Fact::Service(Service {
            ip: ip(a),
            port: p,
            proto: Proto::Tcp,
            canon: canon.into(),
            name: canon.into(),
            product: product.into(),
            version: String::new(),
            extra: String::new(),
            tunnel: String::new(),
            cpe: BTreeSet::new(),
            scripts: BTreeMap::new(),
            fingerprint: String::new(),
        })
    }

    pub(super) fn hostname(n: &str, via: HostnameSource) -> Fact {
        Fact::Hostname(Hostname { fqdn: n.into(), via: BTreeSet::from([via]) })
    }

    pub(super) async fn run(sup: Supervisor) -> DoneInfo {
        tokio::time::timeout(Duration::from_secs(60), sup.run()).await.expect("the hunt ends")
    }

    pub(super) async fn facts(t: &T, kind: FactKind) -> Vec<StoredFact> {
        t.store.query_facts(FactQuery { eng: t.eng, kinds: vec![kind], ..FactQuery::default() }).await.unwrap()
    }

    pub(super) async fn runs(t: &T) -> Vec<crate::fact::store::LaneRunRow> {
        t.store.lane_runs(t.eng, &[]).await.unwrap()
    }

    pub(super) async fn approvals(t: &T) -> Vec<(ApprovalKind, ApprovalState, Option<String>)> {
        let eng = t.eng;
        t.store
            .read(move |c| {
                let mut st = c.prepare("SELECT kind, state, batch_key FROM approvals WHERE engagement_id=?1 ORDER BY id")?;
                let rows = st.query_map([eng], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)))?;
                let mut out = Vec::new();
                for r in rows {
                    let (k, s, b) = r?;
                    out.push((k.parse::<ApprovalKind>().unwrap(), s.parse::<ApprovalState>().unwrap(), b));
                }
                Ok(out)
            })
            .await
            .unwrap()
    }

    pub(super) fn arg_after(argv: &[String], flag: &str) -> Option<String> {
        argv.iter().position(|a| a == flag).and_then(|i| argv.get(i + 1)).cloned()
    }

    // --- canned tool output ---------------------------------------------------------------------

    pub(super) fn naabu(argv: &[String], ports: &[u16]) -> Canned {
        let h = arg_after(argv, "-host").unwrap_or_default();
        canned(&ports.iter().map(|p| format!("{{\"ip\":\"{}\",\"port\":{},\"protocol\":\"tcp\"}}\n", h, p)).collect::<String>())
    }

    pub(super) fn nerva(argv: &[String]) -> Canned {
        let t = arg_after(argv, "-t").unwrap_or_default();
        let (h, p) = t.rsplit_once(':').unwrap();
        canned(&format!("{{\"ip\":\"{}\",\"port\":{},\"protocol\":\"ssh\",\"transport\":\"tcp\",\"metadata\":{{\"product\":\"OpenSSH\"}}}}\n", h, p))
    }

    pub(super) fn nmap_xml(h: &str, ports: &[u16]) -> String {
        let ps: String = ports
            .iter()
            .map(|p| format!("<port protocol=\"tcp\" portid=\"{}\"><state state=\"open\"/><service name=\"ssh\" product=\"OpenSSH\" version=\"8.2p1\" method=\"probed\" conf=\"10\"/></port>", p))
            .collect();
        format!("<?xml version=\"1.0\"?>\n<nmaprun><host><status state=\"up\"/><address addr=\"{}\" addrtype=\"ipv4\"/><ports>{}</ports></host></nmaprun>\n", h, ps)
    }

    pub(super) const SEARCHSPLOIT: &str = "{\"SEARCH\":\"openssh\",\"RESULTS_EXPLOIT\":[{\"Title\":\"OpenSSH 2.3 < 7.7 - Username Enumeration\",\"EDB-ID\":\"45233\",\"Type\":\"remote\",\"Platform\":\"linux\",\"Codes\":\"CVE-2018-15473\",\"Path\":\"/usr/share/exploitdb/exploits/linux/remote/45233.py\"}]}\n";

    pub(super) const DISCOVERY: &str = r#"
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
absent = [ { fact = "service", same_identity = true, attrs = [ { attr = "canon", ne = "unknown" } ] } ]
modes = ["loud", "stealth"]
tool = "nerva"
cmd = ["nerva", "-t", "{host_url}:{port}", "--json"]
parser = "nerva_json"
emits = ["service"]

[[lane]]
id = "svc-version"
why = "versions"
when = { fact = "port" }
batch = { max = 64, window_ms = 30, group_by = "host" }
modes = ["loud", "stealth"]
class = "nmap"
tool = "nmap"
cmd = ["nmap", "-sV", "{ports}", "-oX", "{out}", "{host}"]
artifact = "file:{out}"
parser = "nmap_xml"
emits = ["service"]

[[lane]]
id = "searchsploit"
why = "known exploits"
when = { fact = "service", attrs = [ { attr = "product", exists = true } ] }
key_attrs = ["product", "version"]
modes = ["loud", "stealth"]
target = "none"
tool = "searchsploit"
cmd = ["searchsploit", "-j", "{query_terms}"]
parser = "searchsploit_json"
emits = ["vuln"]
"#;

    pub(super) fn discovery_script(nmap_delay: Duration) -> Script {
        Arc::new(move |bin, argv| match bin {
            "naabu" => naabu(argv, &[22]),
            "nerva" => nerva(argv),
            "nmap" => {
                let h = argv.last().cloned().unwrap_or_default();
                let ports: Vec<u16> = arg_after(argv, "-p").unwrap_or_default().split(',').filter_map(|p| p.parse::<u16>().ok()).collect();
                Canned { out: nmap_xml(&h, &ports), delay: nmap_delay, ..Canned::default() }
            }
            "searchsploit" => canned(SEARCHSPLOIT),
            _ => Canned::default(),
        })
    }

    // --- seed to fixpoint ------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn seed_to_fixpoint_and_nerva_then_nmap_refinement_fires_searchsploit_again() {
        let (sup, t) = build(Setup::new(DISCOVERY, discovery_script(Duration::from_millis(300))), |o| o.seeds = vec![rec(host(BOX), 0)]).await;
        let done = run(sup).await;
        assert_eq!(done.status, DoneStatus::Complete, "{:?}", t.sink.events());
        // nerva's service (no version) fired searchsploit; nmap's refinement fired it again
        let ss = t.runner.of("searchsploit");
        assert_eq!(ss.len(), 2, "{:?}", ss);
        assert!(ss[0].argv.contains(&"OpenSSH".to_string()) && !ss[0].argv.iter().any(|a| a == "8.2p1"), "{:?}", ss[0].argv);
        assert!(ss[1].argv.iter().any(|a| a == "8.2p1"), "{:?}", ss[1].argv);
        assert_eq!(t.runner.of("nmap").len(), 1, "one batched nmap per host");
        assert!(!facts(&t, FactKind::Vuln).await.is_empty());
        let rows = runs(&t).await;
        assert!(rows.iter().all(|r| r.state == LaneState::Done), "{:?}", rows);
        let ev = t.sink.events();
        assert!(matches!(ev.first(), Some(EngineEvent::HuntStarted { .. })));
        assert!(matches!(ev.last(), Some(EngineEvent::Done(d)) if d.status == DoneStatus::Complete));
        assert_eq!(t.finisher.statuses.lock().clone(), vec![DoneStatus::Complete]);
        // the lane rows are terminal in the store too, and the lane dirs have their state
        let first = &rows[0];
        let st = std::fs::read_to_string(lane_task::lane_dir(&t.dir.path().join("data"), t.eng, first.id).state_json()).unwrap();
        assert!(st.contains("\"done\""), "{}", st);
    }

    // --- argv, the producing lane run and progress in the events ---------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn events_carry_the_argv_and_the_producing_lane_run() {
        let (sup, t) = build(Setup::new(DISCOVERY, discovery_script(Duration::from_millis(100))), |o| o.seeds = vec![rec(host(BOX), 0)]).await;
        let done = run(sup).await;
        assert_eq!(done.status, DoneStatus::Complete, "{:?}", t.sink.events());
        let ev = t.sink.events();
        let mut lane_of: HashMap<i64, String> = HashMap::new();
        let mut argv_of: HashMap<i64, Vec<String>> = HashMap::new();
        for (i, e) in ev.iter().enumerate() {
            match e {
                EngineEvent::LaneQueued { id, lane, .. } => {
                    lane_of.insert(*id, lane.clone());
                }
                EngineEvent::LaneState { id, state: LaneState::Running, .. } => match ev.get(i + 1) {
                    Some(EngineEvent::LaneArgv { id: a, argv }) if a == id && !argv.is_empty() => {
                        argv_of.insert(*id, argv.clone());
                    }
                    other => panic!("lane run #{} has no LaneArgv right after Running: {:?}", id, other),
                },
                _ => {}
            }
        }
        // the argv is what the tool was started with
        let nmap = t.runner.of("nmap");
        let shown: Vec<&Vec<String>> = argv_of.iter().filter(|(id, _)| lane_of.get(*id).map(String::as_str) == Some("svc-version")).map(|(_, a)| a).collect();
        assert!(!shown.is_empty() && shown.iter().all(|a| a[1..] == nmap[0].argv[1..]), "{:?} vs {:?}", shown, nmap[0].argv);
        // the seed has no lane run; what nerva and nmap found names the run that found it
        let found: Vec<(FactKind, Option<i64>)> = ev
            .iter()
            .filter_map(|e| match e {
                EngineEvent::FactDiscovered { kind, lane_run, .. } => Some((*kind, *lane_run)),
                _ => None,
            })
            .collect();
        assert!(found.contains(&(FactKind::Host, None)), "{:?}", found);
        let services: Vec<Option<i64>> = found.iter().filter(|(k, _)| *k == FactKind::Service).map(|(_, r)| *r).collect();
        assert!(!services.is_empty());
        for r in services {
            let lane = r.and_then(|id| lane_of.get(&id)).map(String::as_str);
            assert!(matches!(lane, Some("svc-id" | "svc-version")), "a service fact names {:?}", lane);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn running_rings_report_their_line_count_as_progress() {
        let hub = Arc::new(RingHub::new());
        let sink = Arc::new(TestSink::new(false));
        let ring = hub.ring(7);
        for i in 0..3 {
            ring.push(crate::event::Line { text: format!("line {}", i), err: false });
        }
        let stop = CancellationToken::new();
        let task = spawn_progress(hub.clone(), sink.clone(), stop.clone());
        let progress = |sink: &TestSink| -> Vec<(i64, u64, ProgressUnit)> {
            sink.events()
                .into_iter()
                .filter_map(|e| match e {
                    EngineEvent::Progress { id, done, total: None, unit } => Some((id, done, unit)),
                    _ => None,
                })
                .collect()
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(progress(&sink), vec![(7, 3, ProgressUnit::Lines)]);
        ring.push(crate::event::Line { text: "more".into(), err: false });
        tokio::time::sleep(PROGRESS_EVERY + Duration::from_millis(300)).await;
        assert_eq!(progress(&sink).last(), Some(&(7, 4, ProgressUnit::Lines)));
        // unchanged and finished rings say nothing more
        let n = progress(&sink).len();
        hub.finish(7);
        tokio::time::sleep(PROGRESS_EVERY + Duration::from_millis(300)).await;
        assert_eq!(progress(&sink).len(), n);
        stop.cancel();
        task.await.unwrap();
    }

    // --- the observed-on binding end to end; name resolution -------------------------------------

    pub(super) const WEB: &str = r#"
[[lane]]
id = "web-probe"
why = "web roots"
when = { fact = "service", attrs = [ { attr = "canon", in = ["http", "https"] } ] }
modes = ["loud"]
tool = "httpx"
cmd = ["httpx", "-u", "{scheme}://{host_url}:{port}", "-j", "-irh"]
parser = "httpx_jsonl"
emits = ["web_root"]

[[lane]]
id = "vhost-probe"
why = "name-based roots"
when = { fact = "vhost" }
requires = [ { fact = "service", same_identity = true, bind = "svc", attrs = [ { attr = "canon", in = ["http", "https"] } ] } ]
modes = ["loud"]
target = "web_root"
tool = "httpx"
cmd = ["httpx", "-u", "{scheme}://{host_url}:{port}", "-H", "Host: {hostname}", "-sni", "{hostname}", "-j", "-irh"]
parser = "httpx_jsonl"
emits = ["web_root"]

[[lane]]
id = "web-crawl"
why = "crawl"
when = { fact = "web_root", attrs = [ { attr = "redirect_target", absent = true } ] }
modes = ["loud"]
target = "web_root"
needs_name_resolution = true
class = "scanner"
tool = "katana"
cmd = ["katana", "-u", "{base_url}", "-j"]
parser = "katana_jsonl"
emits = ["url"]
"#;

    pub(super) fn web_script() -> Script {
        Arc::new(|bin, argv| match bin {
            "httpx" if argv.iter().any(|a| a == "Host: box.htb") => canned(&format!("{{\"url\":\"http://{}:80\",\"status_code\":200,\"title\":\"Box\"}}\n", BOX)),
            "httpx" => canned(&format!("{{\"url\":\"http://{}:80\",\"status_code\":302,\"header\":{{\"location\":\"http://box.htb/\"}}}}\n", BOX)),
            _ => Canned::default(),
        })
    }

    pub(super) fn web_seeds() -> Vec<FactRecord> {
        vec![rec(host(BOX), 0), rec(port(BOX, 80), 0), rec(service(BOX, 80, "http", "nginx"), 0)]
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r1_redirect_to_box_htb_writes_hosts_and_crawls_the_name_root() {
        let (sup, t) = build(Setup::new(WEB, web_script()), |o| o.seeds = web_seeds()).await;
        let done = run(sup).await;
        assert_eq!(done.status, DoneStatus::Complete, "{:?}", approvals(&t).await);
        // the name came from the redirect only: no DNS anywhere
        let vh = facts(&t, FactKind::Vhost).await;
        assert!(vh.iter().any(|f| matches!(&f.rec.fact, Fact::Vhost(v) if v.hostname == "box.htb" && v.port == 80)), "{:?}", vh);
        let hosts = std::fs::read_to_string(&t.hosts_path).unwrap();
        assert!(hosts.contains(&format!("# >>> beskar:{} >>>", t.eng)) && hosts.contains(&format!("{} box.htb", BOX)), "{}", hosts);
        let roots = facts(&t, FactKind::WebRoot).await;
        let named = roots.iter().find_map(|f| match &f.rec.fact {
            Fact::WebRoot(w) if w.hostname.as_deref() == Some("box.htb") => Some(w.clone()),
            _ => None,
        });
        let named = named.expect("a name-based root");
        assert_eq!(named.reach, Reach::HostsBlock);
        let crawls = t.runner.of("katana");
        assert_eq!(crawls.len(), 1, "{:?}", crawls);
        assert!(crawls[0].argv.iter().any(|a| a.starts_with("http://box.htb")), "{:?}", crawls[0].argv);
        // the IP root only redirects: never crawled
        assert!(!crawls.iter().any(|c| c.argv.iter().any(|a| a.contains(BOX))));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s2_a_pinned_name_is_never_handed_to_a_resolving_tool() {
        // the operator's resolver knows box.htb elsewhere: a conflict, so the name is pinned
        let mut s = Setup::new(WEB, web_script());
        s.resolver = StaticResolver::new().answer("box.htb", Lookup::Addrs(vec![ip("10.10.10.10")]));
        let (sup, t) = build(s, |o| o.seeds = web_seeds()).await;
        let done = run(sup).await;
        assert!(matches!(done.status, DoneStatus::Complete | DoneStatus::WaitingForApproval { .. }), "{:?}", done);
        assert!(t.runner.of("katana").is_empty(), "katana would resolve box.htb itself");
        assert_eq!(t.runner.of("httpx").iter().filter(|c| c.argv.iter().any(|a| a == "Host: box.htb")).count(), 1, "the pinned form still runs");
        let rows = runs(&t).await;
        let crawl = rows.iter().find(|r| r.lane_id == "web-crawl").expect("claimed");
        assert_eq!((crawl.state, crawl.reason.as_str()), (LaneState::Skipped, "pinned_unsupported"));
        assert!(!std::fs::read_to_string(&t.hosts_path).unwrap().contains("box.htb"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s2_dns_answers_that_differ_from_the_endpoint_skip_the_resolving_lane() {
        // the operator's DNS says the same IP (Direct), but the target's own DNS said another
        let mut s = Setup::new(WEB, web_script());
        s.resolver = StaticResolver::new().answer("box.htb", Lookup::Addrs(vec![ip(BOX)]));
        let mut seeds = web_seeds();
        seeds.push(rec(Fact::DnsRecord(DnsRecord { name: "box.htb".into(), rtype: RType::A, value: "10.10.10.99".into() }), 1));
        let (sup, t) = build(s, |o| o.seeds = seeds).await;
        run(sup).await;
        assert!(t.runner.of("katana").is_empty());
        let rows = runs(&t).await;
        let crawl = rows.iter().find(|r| r.lane_id == "web-crawl").expect("claimed");
        assert_eq!((crawl.state, crawl.reason.as_str()), (LaneState::Skipped, "pinned_unsupported"));
    }

    /// Resolution-form lanes on every trigger kind that names a host: a web root, a tech (its
    /// root URL), a hostname and a resolution. The catalogue has IP/name twins for all of them.
    const NAME_LANES: &str = r#"
[[lane]]
id = "crawl-name"
why = "crawl a name root"
when = { fact = "web_root", attrs = [ { attr = "redirect_target", absent = true } ] }
modes = ["loud"]
target = "web_root"
needs_name_resolution = true
class = "scanner"
tool = "katana"
cmd = ["katana", "-u", "{base_url}", "-j"]
parser = "katana_jsonl"
emits = ["url"]

[[lane]]
id = "wp-name"
why = "a tech-triggered resolution-form lane"
when = { fact = "tech", attrs = [ { attr = "name", eq = "wordpress" } ] }
modes = ["loud"]
target = "web_root"
needs_name_resolution = true
class = "scanner"
tool = "wpscan"
cmd = ["wpscan", "--url", "{base_url}", "-f", "json"]
parser = "wpscan_json"
emits = ["vuln"]

[[lane]]
id = "shot-name"
why = "a resolution-triggered, batched resolution-form lane"
when = { fact = "resolution" }
batch = { max = 16, window_ms = 30, group_by = "none" }
modes = ["loud"]
target = "name"
needs_name_resolution = true
tool = "httpx"
cmd = ["httpx", "-l", "{list}", "-j"]
parser = "httpx_jsonl"
emits = ["web_root"]

[[lane]]
id = "host-name"
why = "a hostname-triggered resolution-form lane"
when = { fact = "hostname" }
modes = ["loud"]
target = "name"
needs_name_resolution = true
tool = "httpx"
cmd = ["httpx", "-u", "{hostname}", "-j", "--host-lane"]
parser = "httpx_jsonl"
emits = ["web_root"]
"#;

    fn name_seeds() -> Vec<FactRecord> {
        let root = Fact::WebRoot(WebRoot { base_url: "http://box.htb:80".into(), ip: ip(BOX), port: 80, hostname: Some("box.htb".into()), status: Some(200), title: None, page: None, redirect_target: None, reach: Reach::Direct });
        vec![
            rec(host(BOX), 0),
            rec(service(BOX, 80, "http", "nginx"), 0),
            rec(hostname("box.htb", HostnameSource::Redirect), 1),
            rec(Fact::Resolution(Resolution { name: "box.htb".into(), ip: ip(BOX), via: ResolveVia::Observed(HostnameSource::Redirect) }), 1),
            rec(root, 1),
            rec(Fact::Tech(Tech { web_root: "http://box.htb:80".into(), name: "wordpress".into(), version: None }), 1),
        ]
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s2_holds_for_every_resolution_form_lane_whatever_its_trigger() {
        let lanes = ["crawl-name", "wp-name", "shot-name", "host-name"];
        // pinned: the operator's resolver knows the name elsewhere → every one skips
        let mut s = Setup::new(NAME_LANES, Arc::new(|_, _| Canned::default()));
        s.resolver = StaticResolver::new().answer("box.htb", Lookup::Addrs(vec![ip("10.10.10.10")]));
        let (sup, t) = build(s, |o| o.seeds = name_seeds()).await;
        run(sup).await;
        assert!(t.runner.calls.lock().is_empty(), "no tool was handed the pinned name: {:?}", t.runner.calls.lock().iter().map(|c| c.argv.clone()).collect::<Vec<_>>());
        let rows = runs(&t).await;
        for l in lanes {
            let r = rows.iter().find(|r| r.lane_id == l).unwrap_or_else(|| panic!("{} claimed: {:?}", l, rows));
            assert_eq!((r.state, r.reason.as_str()), (LaneState::Skipped, "pinned_unsupported"), "{}", l);
        }
        // written to our hosts block → every one runs
        let (sup, t) = build(Setup::new(NAME_LANES, Arc::new(|_, _| Canned::default())), |o| o.seeds = name_seeds()).await;
        assert_eq!(run(sup).await.status, DoneStatus::Complete);
        let rows = runs(&t).await;
        for l in lanes {
            assert!(rows.iter().any(|r| r.lane_id == l && r.state == LaneState::Done), "{} ran: {:?}", l, rows);
        }
        assert!(std::fs::read_to_string(&t.hosts_path).unwrap().contains("box.htb"));
    }

    // --- helpers for interactive hunts -----------------------------------------------------------

    pub(super) async fn wait_for(t: &T, what: &str, pred: impl Fn(&EngineEvent) -> bool) -> EngineEvent {
        match tokio::time::timeout(Duration::from_secs(20), t.sink.wait_for(pred)).await {
            Ok(e) => e,
            Err(_) => panic!("timed out waiting for {}: {:?}", what, t.sink.events()),
        }
    }

    /// The approval id whose summary mentions `needle`.
    pub(super) async fn approval_for(t: &T, kind: ApprovalKind, needle: &str) -> i64 {
        let n = needle.to_string();
        match wait_for(t, needle, move |e| matches!(e, EngineEvent::ApprovalNeeded { kind: k, summary, .. } if *k == kind && summary.contains(n.as_str()))).await {
            EngineEvent::ApprovalNeeded { id, .. } => id,
            _ => unreachable!(),
        }
    }

    pub(super) async fn queued_id(t: &T, lane: &str, subject: &str) -> i64 {
        let (l, s) = (lane.to_string(), subject.to_string());
        match wait_for(t, lane, move |e| matches!(e, EngineEvent::LaneQueued { lane, subject, .. } if *lane == l && *subject == s)).await {
            EngineEvent::LaneQueued { id, .. } => id,
            _ => unreachable!(),
        }
    }

    pub(super) async fn wait_state(t: &T, id: i64, state: LaneState) -> EngineEvent {
        wait_for(t, "lane state", move |e| matches!(e, EngineEvent::LaneState { id: i, state: s, .. } if *i == id && *s == state)).await
    }

    pub(super) fn state_of(rows: &[crate::fact::store::LaneRunRow], id: i64) -> (LaneState, String) {
        let r = rows.iter().find(|r| r.id == id).unwrap();
        (r.state, r.reason.clone())
    }

    pub(super) const GATED: &str = r#"
[[lane]]
id = "noisy-a"
why = "a noisy check"
when = { fact = "host" }
modes = ["loud"]
risk = "noisy"
tool = "nmap"
cmd = ["nmap", "--noisy-a", "{host}"]
parser = "nmap_xml"
emits = ["service"]

[[lane]]
id = "noisy-b"
why = "another noisy check"
when = { fact = "host" }
modes = ["loud"]
risk = "noisy"
tool = "nmap"
cmd = ["nmap", "--noisy-b", "{host}"]
parser = "nmap_xml"
emits = ["service"]

[[lane]]
id = "quiet"
why = "a safe sweep"
when = { fact = "host" }
modes = ["loud", "stealth"]
tool = "naabu"
cmd = ["naabu", "-host", "{host}", "-j"]
parser = "naabu_jsonl"
emits = ["port"]
"#;

    /// Only the `quiet` lane, in both modes.
    pub(super) const QUIET: &str = r#"
[[lane]]
id = "quiet"
why = "a safe sweep"
when = { fact = "host" }
modes = ["loud", "stealth"]
tool = "naabu"
cmd = ["naabu", "-host", "{host}", "-j"]
parser = "naabu_jsonl"
emits = ["port"]
"#;

    pub(super) fn quiet_slow(delay_ms: u64) -> Script {
        Arc::new(move |bin, _| match bin {
            "naabu" => Canned { delay: Duration::from_millis(delay_ms), ..Canned::default() },
            _ => Canned::default(),
        })
    }

    // --- DoD: gates park without permits; unattended ends WaitingForApproval -------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn gates_park_without_permits_and_unattended_ends_waiting_with_rows_pending() {
        let mut s = Setup::new(GATED, quiet_slow(100));
        // one global permit: a parked instance that held one would block `quiet` forever
        s.permits = Some(profile::Permits { global: 1, per_host: 1, nmap_per_host: 1, scanner: 1, probe: 1, fetch: 1, osint: 1, sweep: 1, flood_per_host: 1 });
        let (sup, t) = build(s, |o| {
            o.seeds = vec![rec(host(BOX), 0)];
            o.confirm_noisy = true;
        })
        .await;
        let done = run(sup).await;
        assert_eq!(done.status, DoneStatus::WaitingForApproval { pending: 2 });
        assert_eq!(t.runner.of("naabu").len(), 1, "the safe lane ran beside the parked ones");
        assert!(t.runner.of("nmap").is_empty(), "nothing parked ever ran");
        let a = approvals(&t).await;
        assert_eq!(a.iter().filter(|(k, s, _)| *k == ApprovalKind::RiskNoisy && *s == ApprovalState::Pending).count(), 2, "{:?}", a);
        assert!(a.iter().all(|(_, s, _)| *s == ApprovalState::Pending), "nobody to ask is never a decline (call b): {:?}", a);
        let rows = runs(&t).await;
        assert_eq!(rows.iter().filter(|r| r.state == LaneState::WaitingApproval).count(), 2);
        assert_eq!(t.finisher.statuses.lock().clone(), vec![DoneStatus::WaitingForApproval { pending: 2 }]);
    }

    // --- DoD: EngineCmd approve / decline / cancel ---------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn engine_commands_approve_decline_and_cancel() {
        let mut s = Setup::new(GATED, quiet_slow(30_000));
        s.interactive = true;
        let (sup, t) = build(s, |o| {
            o.seeds = vec![rec(host(BOX), 0)];
            o.confirm_noisy = true;
        })
        .await;
        let hunt = tokio::spawn(sup.run());
        let a = approval_for(&t, ApprovalKind::RiskNoisy, "noisy-a").await;
        let b = approval_for(&t, ApprovalKind::RiskNoisy, "noisy-b").await;
        let slow = queued_id(&t, "quiet", BOX).await;
        wait_state(&t, slow, LaneState::Running).await;
        t.tx.send(EngineCmd::Approve(a)).await.unwrap();
        t.tx.send(EngineCmd::Decline(b)).await.unwrap();
        t.tx.send(EngineCmd::CancelLane(slow)).await.unwrap();
        let done = tokio::time::timeout(Duration::from_secs(20), hunt).await.expect("ends").unwrap();
        assert_eq!(done.status, DoneStatus::Complete, "{:?}", t.sink.events());
        let nmap = t.runner.of("nmap");
        assert_eq!(nmap.len(), 1);
        assert!(nmap[0].argv.iter().any(|x| x == "--noisy-a"));
        let rows = runs(&t).await;
        let by_lane = |l: &str| rows.iter().find(|r| r.lane_id == l).map(|r| (r.state, r.reason.clone())).unwrap();
        assert_eq!(by_lane("noisy-a").0, LaneState::Done);
        assert_eq!(by_lane("noisy-b"), (LaneState::Declined, "declined".into()));
        assert_eq!(by_lane("quiet"), (LaneState::Cancelled, "operator".into()));
        assert!(t.runner.of("naabu")[0].cancelled);
        assert_eq!(t.sink.count(|e| matches!(e, EngineEvent::ApprovalResolved { .. })), 2);
    }

    // --- ApproveAllNoisy never touches another kind ----------------------------------------------

    pub(super) const EVIDENCE: &str = r#"
[[lane]]
id = "tls-evidence"
why = "the candidate's own certificate"
when = { fact = "host" }
modes = ["loud"]
evidence = true
class = "osint"
tool = "tlsx"
cmd = ["tlsx", "-u", "{host_url}:443", "-j"]
parser = "tlsx_jsonl"
emits = ["cert"]

[[lane]]
id = "name-evidence"
why = "who owns the name"
when = { fact = "hostname" }
modes = ["loud"]
evidence = true
target = "none"
class = "osint"
tool = "subfinder"
cmd = ["subfinder", "-d", "{hostname}", "-json"]
parser = "subfinder_jsonl"
emits = ["hostname"]
"#;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r8_approve_all_noisy_never_touches_another_kind() {
        let mut s = Setup::new(&format!("{}{}", GATED, EVIDENCE), quiet_slow(0));
        s.interactive = true;
        let (sup, t) = build(s, |o| {
            o.seeds = vec![rec(host(BOX), 0), rec(host("10.10.10.9"), 1)];
            o.confirm_noisy = true;
        })
        .await;
        let hunt = tokio::spawn(sup.run());
        approval_for(&t, ApprovalKind::RiskNoisy, "noisy-a").await;
        approval_for(&t, ApprovalKind::RiskNoisy, "noisy-b").await;
        approval_for(&t, ApprovalKind::ScopeUnlinked, "10.10.10.9").await;
        approval_for(&t, ApprovalKind::Endpoint, "10.10.10.9").await;
        wait_for(&t, "quiescent", |e| matches!(e, EngineEvent::Quiescent { .. })).await;
        let before = approvals(&t).await;
        t.tx.send(EngineCmd::ApproveAllNoisy).await.unwrap();
        wait_for(&t, "the noisy lanes resolved", |e| matches!(e, EngineEvent::ApprovalResolved { .. })).await;
        wait_for(&t, "quiescent again", |e| matches!(e, EngineEvent::Quiescent { .. })).await;
        t.tx.send(EngineCmd::Finish).await.unwrap();
        let done = tokio::time::timeout(Duration::from_secs(20), hunt).await.expect("ends").unwrap();
        let a = approvals(&t).await;
        assert_eq!(a.len(), before.len(), "{:?}", a);
        for (k, st, _) in &a {
            if k.bulk_ok() {
                assert_eq!(*st, ApprovalState::Approved, "{:?}", a);
            } else {
                assert_eq!(*st, ApprovalState::Pending, "a bulk approval touched {:?}: {:?}", k, a);
            }
        }
        assert!(a.iter().any(|(k, _, _)| *k == ApprovalKind::Endpoint) && a.iter().any(|(k, _, _)| *k == ApprovalKind::ScopeUnlinked));
        assert_eq!(t.runner.of("nmap").len(), 2);
        let probed: Vec<String> = t.runner.of("tlsx").iter().filter_map(|c| arg_after(&c.argv, "-u")).collect();
        assert_eq!(probed, vec![format!("{}:443", BOX)], "the in-scope host needs no probe approval; the candidate is never touched");
        assert!(matches!(done.status, DoneStatus::WaitingForApproval { pending } if pending >= 2), "{:?}", done);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s1_probe_approvals_are_one_per_candidate_and_shared_by_its_instances() {
        let lanes = r#"
[[lane]]
id = "tls-evidence"
why = "the candidate's own certificate"
when = { fact = "service", attrs = [ { attr = "canon", in = ["https", "ssl"] } ] }
modes = ["loud"]
evidence = true
class = "osint"
tool = "tlsx"
cmd = ["tlsx", "-u", "{host_url}:{port}", "-j"]
parser = "tlsx_jsonl"
emits = ["cert"]
"#;
        let mut s = Setup::new(lanes, Arc::new(|_, _| Canned::default()));
        s.interactive = true;
        let cand = "10.10.10.9";
        let (sup, t) = build(s, move |o| {
            o.seeds = vec![
                rec(host(BOX), 0),
                rec(service(BOX, 443, "https", "nginx"), 0),
                rec(host(cand), 1),
                rec(service(cand, 443, "https", "nginx"), 1),
                rec(service(cand, 8443, "https", "nginx"), 1),
            ];
        })
        .await;
        let hunt = tokio::spawn(sup.run());
        let probe = approval_for(&t, ApprovalKind::Endpoint, cand).await;
        wait_for(&t, "quiescent", |e| matches!(e, EngineEvent::Quiescent { .. })).await;
        let endpoint_rows = approvals(&t).await.into_iter().filter(|(k, _, _)| *k == ApprovalKind::Endpoint).count();
        assert_eq!(endpoint_rows, 1, "one approval for both probe instances on the candidate");
        assert_eq!(t.sink.count(|e| matches!(e, EngineEvent::ApprovalNeeded { kind: ApprovalKind::Endpoint, .. })), 1, "asked once");
        let probed = |t: &T| -> Vec<String> { t.runner.of("tlsx").iter().filter_map(|c| arg_after(&c.argv, "-u")).collect() };
        assert_eq!(probed(&t), vec![format!("{}:443", BOX)], "the in-scope host runs without a prompt");
        t.sink.take();
        t.tx.send(EngineCmd::Approve(probe)).await.unwrap();
        wait_for(&t, "both probes ran", |e| matches!(e, EngineEvent::Quiescent { .. })).await;
        t.tx.send(EngineCmd::Finish).await.unwrap();
        let done = tokio::time::timeout(Duration::from_secs(20), hunt).await.unwrap().unwrap();
        let mut got = probed(&t);
        got.sort();
        assert_eq!(got, vec![format!("{}:443", cand), format!("{}:8443", cand), format!("{}:443", BOX)]);
        // the candidate's ScopeUnlinked question stays: approving the probe is not approving scope
        assert!(matches!(done.status, DoneStatus::WaitingForApproval { .. }), "{:?}", done);
    }

    // --- ReloadScope with a new exclusion cancels running lanes on that subject ------------------

    pub(super) fn slow_per_host() -> Script {
        Arc::new(|bin, argv| match bin {
            "naabu" if arg_after(argv, "-host").as_deref() == Some(BOX) => Canned { delay: Duration::from_secs(30), ..Canned::default() },
            "naabu" => Canned { delay: Duration::from_millis(400), ..Canned::default() },
            _ => Canned::default(),
        })
    }

    pub(super) fn net24() -> ScopeConfig {
        ScopeConfig { entries: vec![ScopeEntry::parse("10.129.100.0/24").unwrap()], ..ScopeConfig::default() }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r11_reload_scope_with_a_new_exclusion_cancels_running_lanes_on_that_subject() {
        let mut s = Setup::new(QUIET, slow_per_host());
        s.interactive = true;
        s.scope = net24();
        let excluded = ScopeConfig { exclude: vec![ScopeEntry::parse(BOX).unwrap()], ..net24() };
        let (sup, t) = build(s, move |o| {
            o.seeds = vec![rec(host(BOX), 0), rec(host("10.129.100.178"), 0)];
            o.reload = Some(ScopeReload::With(Arc::new(move || Ok((excluded.clone(), None)))));
        })
        .await;
        let hunt = tokio::spawn(sup.run());
        let a = queued_id(&t, "quiet", BOX).await;
        let b = queued_id(&t, "quiet", "10.129.100.178").await;
        wait_state(&t, a, LaneState::Running).await;
        wait_state(&t, b, LaneState::Running).await;
        let t0 = Instant::now();
        t.tx.send(EngineCmd::ReloadScope).await.unwrap();
        let ev = wait_state(&t, a, LaneState::Cancelled).await;
        assert!(matches!(&ev, EngineEvent::LaneState { reason, .. } if reason == "scope_downgrade"), "{:?}", ev);
        assert!(t0.elapsed() < Duration::from_secs(5), "the exclusion took effect at once");
        let done = tokio::time::timeout(Duration::from_secs(20), hunt).await.expect("ends").unwrap();
        assert_eq!(done.status, DoneStatus::Complete, "{:?}", approvals(&t).await);
        assert_eq!(state_of(&runs(&t).await, b).0, LaneState::Done, "the other host's lane finished");
        assert!(t.sink.count(|e| matches!(e, EngineEvent::ScopeChanged { to: ScopeStatus::OutOfScope, .. })) >= 1);
        let h = facts(&t, FactKind::Host).await;
        assert!(h.iter().any(|f| f.rec.fact == host(BOX) && f.rec.scope == ScopeStatus::OutOfScope && f.scope_reason == "excluded"));
    }

    // --- DoD: quiescence waits for a command ----------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn quiescence_waits_for_a_command() {
        let mut s = Setup::new(GATED, quiet_slow(0));
        s.interactive = true;
        let (sup, t) = build(s, |o| {
            o.seeds = vec![rec(host(BOX), 0)];
            o.confirm_noisy = true;
        })
        .await;
        let hunt = tokio::spawn(sup.run());
        let a = approval_for(&t, ApprovalKind::RiskNoisy, "noisy-a").await;
        let b = approval_for(&t, ApprovalKind::RiskNoisy, "noisy-b").await;
        wait_for(&t, "quiescent", |e| matches!(e, EngineEvent::Quiescent { pending: 2 })).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!hunt.is_finished(), "quiescent is not done");
        assert!(t.runner.of("nmap").is_empty());
        t.tx.send(EngineCmd::Approve(a)).await.unwrap();
        t.tx.send(EngineCmd::Approve(b)).await.unwrap();
        let done = tokio::time::timeout(Duration::from_secs(20), hunt).await.expect("ends").unwrap();
        assert_eq!(done.status, DoneStatus::Complete);
        assert_eq!(t.runner.of("nmap").len(), 2);
    }

    // --- timers ----------------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r3_stealth_with_one_lane_neither_spins_nor_stalls() {
        let mut s = Setup::new(QUIET, quiet_slow(0));
        s.mode = Mode::Stealth;
        s.scope = net24();
        let loops = Arc::new(AtomicU64::new(0));
        let l2 = loops.clone();
        let (sup, t) = build(s, move |o| {
            o.seeds = vec![rec(host(BOX), 0), rec(host("10.129.100.178"), 0)];
            // two hosts: the global gap separates their sweeps (the quiet time is per host)
            o.stealth_gap = (Duration::from_millis(400), Duration::from_millis(450));
            o.loop_counter = Some(l2);
        })
        .await;
        let t0 = Instant::now();
        let done = run(sup).await;
        let took = t0.elapsed();
        assert_eq!(done.status, DoneStatus::Complete);
        let calls = t.runner.of("naabu");
        assert_eq!(calls.len(), 2);
        let gap = calls[1].start.duration_since(calls[0].start);
        // the gap runs from the first lane's admission, and the fake tool notes its start a little
        // later on a busy machine: 400 ms minus that lag, and far from the 0 ms of no gap
        assert!(gap >= Duration::from_millis(300), "the gap separates the spawns: {:?}", gap);
        assert!(took < Duration::from_secs(3), "the gap timer woke the loop on time: {:?}", took);
        let n = loops.load(Ordering::Relaxed);
        assert!(n < 40, "the loop spun {} times", n);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r3_a_batch_claimed_by_the_last_outcome_runs_before_done() {
        let lanes = DISCOVERY.replace("window_ms = 30", "window_ms = 60000");
        let script: Script = Arc::new(|bin, argv| match bin {
            "naabu" => naabu(argv, &[22, 80]),
            "nmap" => canned(&nmap_xml(argv.last().unwrap(), &[22])),
            _ => Canned::default(),
        });
        let (sup, t) = build(Setup::new(&lanes, script), |o| o.seeds = vec![rec(host(BOX), 0)]).await;
        let t0 = Instant::now();
        let done = run(sup).await;
        assert_eq!(done.status, DoneStatus::Complete);
        assert!(t0.elapsed() < Duration::from_secs(10), "the 60 s window did not hold the fixpoint");
        let nmap = t.runner.of("nmap");
        assert_eq!(nmap.len(), 1, "one process for both ports");
        assert_eq!(arg_after(&nmap[0].argv, "-p").as_deref(), Some("22,80"));
        let rows = runs(&t).await;
        let batched: Vec<_> = rows.iter().filter(|r| r.lane_id == "svc-version").collect();
        assert_eq!(batched.len(), 2);
        assert!(batched.iter().all(|r| r.state == LaneState::Done && r.run_id.is_some() && r.run_id == batched[0].run_id), "{:?}", batched);
    }

    // --- approvals and endpoint probes -----------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r5_evidence_lanes_never_fire_on_out_of_scope_or_third_party_and_s1_probes_park() {
        for probes in [false, true] {
            let mut s = Setup::new(EVIDENCE, Arc::new(|_, _| Canned::default()));
            s.scope.exclude = vec![ScopeEntry::parse("bad.example.org").unwrap(), ScopeEntry::parse("10.10.10.66").unwrap()];
            let (sup, t) = build(s, move |o| {
                o.evidence_probes = probes;
                o.seeds = vec![
                    rec(hostname("other.example.org", HostnameSource::CertSan), 1),
                    rec(hostname("x.bad.example.org", HostnameSource::Passive), 1),
                    rec(hostname("shop.cloudfront.net", HostnameSource::Passive), 1),
                    rec(host("10.10.10.9"), 1),
                    rec(host("10.10.10.66"), 1),
                    rec(host("104.16.0.1"), 1),
                ];
            })
            .await;
            run(sup).await;
            let names: Vec<String> = t.runner.of("subfinder").iter().filter_map(|c| arg_after(&c.argv, "-d")).collect();
            assert_eq!(names, vec!["other.example.org".to_string()], "only the PendingApproval name (probes={})", probes);
            let hs = facts(&t, FactKind::Host).await;
            let scope_of = |a: &str| hs.iter().find(|f| f.rec.fact == host(a)).map(|f| f.rec.scope).unwrap();
            assert_eq!((scope_of("10.10.10.9"), scope_of("10.10.10.66"), scope_of("104.16.0.1")), (ScopeStatus::PendingApproval, ScopeStatus::OutOfScope, ScopeStatus::ThirdParty));
            let tls: Vec<String> = t.runner.of("tlsx").iter().filter_map(|c| arg_after(&c.argv, "-u")).collect();
            let rows = runs(&t).await;
            let tls_rows: Vec<_> = rows.iter().filter(|r| r.lane_id == "tls-evidence").collect();
            assert_eq!(tls_rows.len(), 1, "never on OutOfScope or ThirdParty: {:?}", tls_rows);
            if probes {
                assert_eq!(tls, vec!["10.10.10.9:443".to_string()]);
            } else {
                assert!(tls.is_empty(), "the probe parks");
                assert_eq!(tls_rows[0].state, LaneState::WaitingApproval);
                assert!(approvals(&t).await.iter().any(|(k, s, _)| *k == ApprovalKind::Endpoint && *s == ApprovalState::Pending));
            }
        }
    }

    /// The built-in loud chain: rustscan finds the ports, one nerva run names what it can, and nmap gets
    /// only the port nerva had nothing on. With a proxy naabu does the sweep, rustscan can't.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nmap_gets_only_the_ports_nerva_could_not_name() {
        const IDS: &[&str] = &["tcp-sweep-loud", "tcp-sweep-fallback", "svc-id-loud", "svc-id-deep", "svc-version-loud"];
        let toml = crate::lane::loader::BUILTIN.replace('\r', "");
        let lanes: String = toml.split("[[lane]]\n").filter(|b| IDS.iter().any(|id| b.starts_with(&format!("id = \"{}\"\n", id)))).map(|b| format!("[[lane]]\n{}", b)).collect();
        for proxy in [None, Some("socks5://127.0.0.1:1080".to_string())] {
            let through = proxy.is_some();
            let script: Script = Arc::new(|bin, argv| match bin {
                "rustscan" => canned(&format!("{} -> [22,139]\n", arg_after(argv, "-a").unwrap())),
                "naabu" => naabu(argv, &[22, 139]),
                "nerva" if argv.iter().any(|a| a == "--fast") => canned(&format!("{{\"ip\":\"{}\",\"port\":22,\"protocol\":\"ssh\",\"transport\":\"tcp\",\"metadata\":{{\"banner\":\"SSH-2.0-OpenSSH_9.6p1\"}}}}\n", BOX)),
                "nmap" => canned(&nmap_xml(BOX, &[139])),
                _ => Canned::default(),
            });
            let (sup, t) = build(Setup::new(&lanes, script), move |o| {
                o.proxy = proxy;
                o.seeds = vec![rec(host(BOX), 0)];
            })
            .await;
            assert_eq!(run(sup).await.status, DoneStatus::Complete);
            assert_eq!((t.runner.of("rustscan").len(), t.runner.of("naabu").len()), if through { (0, 1) } else { (1, 0) });
            assert_eq!(t.runner.of("nerva").len(), 2, "one run for all ports, one deeper run for the rest");
            let nmap = t.runner.of("nmap");
            assert_eq!(nmap.len(), 1);
            assert_eq!(arg_after(&nmap[0].argv, "-p").as_deref(), Some("139"), "{:?}", nmap[0].argv);
        }
    }

    /// The built-in chain when a tool lets it down: rustscan ends well on a network that dropped everything,
    /// and nerva runs out of time. The next tool in line takes over in both.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_empty_sweep_and_a_timeout_both_hand_over() {
        const IDS: &[&str] = &["tcp-sweep-loud", "tcp-sweep-fallback", "svc-id-loud", "svc-version-loud"];
        let toml = crate::lane::loader::BUILTIN.replace('\r', "");
        let lanes: String = toml.split("[[lane]]\n").filter(|b| IDS.iter().any(|id| b.starts_with(&format!("id = \"{}\"\n", id)))).map(|b| format!("[[lane]]\n{}", b)).collect();
        let script: Script = Arc::new(|bin, argv| match bin {
            "naabu" => naabu(argv, &[22]),
            "nerva" => Canned { timed_out: true, ..Canned::default() },
            "nmap" => canned(&nmap_xml(BOX, &[22])),
            _ => Canned::default(),
        });
        let (sup, t) = build(Setup::new(&lanes, script), |o| o.seeds = vec![rec(host(BOX), 0)]).await;
        run(sup).await;
        let count = |tool: &str| t.runner.of(tool).len();
        assert_eq!((count("rustscan"), count("naabu"), count("nerva"), count("nmap")), (1, 1, 1, 1));
    }

    /// Two names, one site, and a directory scan the site is too slow for: it is not started over.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_site_too_slow_for_one_pass_gets_no_second_one() {
        const LANE: &str = r#"
[[lane]]
id = "web-content-loud"
why = "folders"
when = { fact = "web_root", attrs = [{ attr = "hostname", absent = true }] }
modes = ["loud"]
risk = "noisy"
target = "web_root"
class = "flood"
once = "site"
tool = "feroxbuster"
cmd = ["feroxbuster", "-u", "{base_url}", "--json", "-o", "{out}"]
timeout = 900
artifact = "file:{out}"
parser = "ferox_json"
emits = ["url"]
"#;
        let root = |port: u16| {
            let scheme = if port == 443 { "https" } else { "http" };
            Fact::WebRoot(WebRoot { base_url: format!("{}://{}:{}", scheme, BOX, port), ip: ip(BOX), port, hostname: None, status: Some(200), title: None, page: Some("aa".into()), redirect_target: None, reach: Reach::Direct })
        };
        for (timed_out, runs_wanted) in [(true, 1), (false, 1)] {
            let script: Script = Arc::new(move |_, _| Canned { timed_out, ..Canned::default() });
            let (sup, t) = build(Setup::new(LANE, script), |o| o.seeds = vec![rec(root(80), 0), rec(root(443), 0)]).await;
            run(sup).await;
            assert_eq!(t.runner.of("feroxbuster").len(), runs_wanted, "timed out: {}", timed_out);
        }
    }

    /// The first pass loses /admin. It's asked again, searched, and what every pass found is kept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_directory_scan_asks_again_and_keeps_every_pass() {
        const LANE: &str = r#"
[[lane]]
id = "web-content-loud"
why = "folders"
when = { fact = "web_root", attrs = [{ attr = "hostname", absent = true }] }
modes = ["loud"]
risk = "noisy"
target = "web_root"
class = "flood"
tool = "feroxbuster"
cmd = ["feroxbuster", "-u", "{base_url}", "-w", "WORDS", "-t", "120", "-d", "2", "--debug-log", "{loot_dir}/requests.log", "--json", "-o", "{out}"]
timeout = 900
artifact = "file:{out}"
parser = "ferox_json"
emits = ["url"]
"#;
        let web = format!("http://{}", BOX);
        let words = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(words.path(), "admin\nstatic\npanel\n").unwrap();
        let lane = LANE.replace("WORDS", &words.path().display().to_string().replace('\\', "/"));
        let found = |path: &str, status: u16| {
            let headers = if status == 301 { serde_json::json!({ "location": format!("{}{}/", web, path) }) } else { serde_json::json!({}) };
            let v = serde_json::json!({ "type": "response", "url": format!("{}{}", web, path), "path": path, "wildcard": false, "status": status, "method": "GET", "content_length": 10, "line_count": 1, "word_count": 2, "headers": headers });
            format!("{}\n", v)
        };
        let (first, folder, below) = (found("/static", 301), found("/admin", 301), found("/admin/panel", 200));
        let lost = format!("{}\n", serde_json::json!({ "type": "log", "message": format!("Requester encountered an error: error sending request for url ({}/admin)", web) }));
        let script: Script = Arc::new(move |_, argv| {
            let arg = |f: &str| argv.iter().position(|a| a == f).map(|i| argv[i + 1].clone()).unwrap();
            let asked = std::fs::read_to_string(arg("-w")).unwrap();
            if arg("-u").ends_with("/admin/") {
                canned(&below)
            } else if asked == "admin\n" {
                canned(&folder)
            } else if asked.contains("static") && arg("-u").ends_with(":80") {
                std::fs::write(arg("--debug-log"), &lost).unwrap();
                canned(&first)
            } else {
                canned("")
            }
        });
        let seed = Fact::WebRoot(WebRoot { base_url: format!("{}:80", web), ip: ip(BOX), port: 80, hostname: None, status: Some(200), title: None, page: None, redirect_target: None, reach: Reach::Direct });
        let (sup, t) = build(Setup::new(&lane, script), |o| o.seeds = vec![rec(seed, 0)]).await;
        run(sup).await;
        assert!(t.runner.of("feroxbuster").len() >= 3);
        let urls: Vec<String> = facts(&t, FactKind::Url).await.into_iter().filter_map(|f| if let Fact::Url(u) = f.rec.fact { Some(u.url) } else { None }).collect();
        for path in ["/static", "/admin", "/admin/panel"] {
            assert!(urls.iter().any(|u| u.ends_with(path)), "{} in {:?}", path, urls);
        }
    }

    /// A question waits while a lookup may still answer it, and is asked when the lookup had nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_scope_question_waits_for_the_lookups_about_it() {
        let (mut sup, t) = build(Setup::new(EVIDENCE, Arc::new(|_, _| Canned::default())), |_| {}).await;
        sup.process(vec![rec(hostname("www.sister.example.org", HostnameSource::Redirect), 1)], false).await;
        assert!(approvals(&t).await.is_empty(), "subfinder is still to run");
        assert!(!sup.scope_waiting.is_empty());
        run(sup).await;
        assert!(!t.runner.of("subfinder").is_empty());
        let open: Vec<String> = approvals(&t).await.into_iter().filter(|a| a.1 == ApprovalState::Pending).filter_map(|a| a.2).collect();
        assert_eq!(open, vec!["scope:domain:example.org".to_string()]);
    }

    // --- DoD: budgets and the fresh-CNAME DNS terminate --------------------------------------------

    const CNAME: &str = r#"
[[lane]]
id = "dns-chase"
why = "follow names"
when = { fact = "hostname" }
modes = ["loud"]
target = "none"
tool = "dnsx"
cmd = ["dnsx", "-d", "{hostname}", "-cname", "-j"]
parser = "dnsx_jsonl"
emits = ["hostname", "dns_record"]
"#;

    fn fresh_cname() -> Script {
        Arc::new(|bin, argv| match bin {
            "dnsx" => {
                let n = arg_after(argv, "-d").unwrap_or_default();
                let k: u64 = n.trim_start_matches('a').split('.').next().and_then(|d| d.parse().ok()).unwrap_or(0);
                canned(&format!("{{\"host\":\"{}\",\"cname\":[\"a{}.box.htb\"]}}\n", n, k + 1))
            }
            _ => Canned::default(),
        })
    }

    fn cname_setup(budgets: Budgets) -> Setup {
        let mut s = Setup::new(CNAME, fresh_cname());
        s.scope = ScopeConfig::default();
        s.org = OrgIdentity::for_name("box.htb", Some(ip(BOX)));
        s.budgets = budgets;
        s
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn budgets_and_a_fresh_cname_chain_terminate_with_a_cap_open() {
        let (sup, t) = build(cname_setup(Budgets { max_depth: 4, ..Budgets::default() }), |o| o.seeds = vec![rec(hostname("a1.box.htb", HostnameSource::Operator), 0)]).await;
        let done = run(sup).await;
        assert!(matches!(done.status, DoneStatus::WaitingForApproval { .. }), "{:?}", done);
        assert_eq!(t.runner.of("dnsx").len(), 5, "depths 0..=4 fire, depth 5 is stored and held");
        let a = approvals(&t).await;
        assert!(a.iter().any(|(k, s, b)| *k == ApprovalKind::Cap && *s == ApprovalState::Pending && b.as_deref() == Some("depth:hostname")), "{:?}", a);
        assert!(facts(&t, FactKind::Hostname).await.iter().any(|f| matches!(&f.rec.fact, Fact::Hostname(h) if h.fqdn == "a6.box.htb")));

        // the hostname budget holds the chain too, with depth to spare
        let (sup, t) = build(cname_setup(Budgets { max_depth: 1000, max_hostnames: 3, ..Budgets::default() }), |o| o.seeds = vec![rec(hostname("a1.box.htb", HostnameSource::Operator), 0)]).await;
        let done = run(sup).await;
        assert!(matches!(done.status, DoneStatus::WaitingForApproval { .. }), "{:?}", done);
        assert_eq!(t.runner.of("dnsx").len(), 3);
        assert!(approvals(&t).await.iter().any(|(k, _, b)| *k == ApprovalKind::Cap && b.as_deref() == Some("hostname-cap")));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_approved_depth_cap_lets_the_held_facts_fire() {
        let mut s = cname_setup(Budgets { max_depth: 2, ..Budgets::default() });
        s.interactive = true;
        let (sup, t) = build(s, |o| o.seeds = vec![rec(hostname("a1.box.htb", HostnameSource::Operator), 0)]).await;
        let hunt = tokio::spawn(sup.run());
        let cap = approval_for(&t, ApprovalKind::Cap, "depth").await;
        wait_for(&t, "quiescent", |e| matches!(e, EngineEvent::Quiescent { .. })).await;
        assert_eq!(t.runner.of("dnsx").len(), 3);
        t.sink.take();
        t.tx.send(EngineCmd::Approve(cap)).await.unwrap();
        // +2 depth: two more names run, then the next cap opens
        wait_for(&t, "a second cap", move |e| matches!(e, EngineEvent::ApprovalNeeded { kind: ApprovalKind::Cap, id, .. } if *id != cap)).await;
        wait_for(&t, "quiescent again", |e| matches!(e, EngineEvent::Quiescent { .. })).await;
        assert_eq!(t.runner.of("dnsx").len(), 5);
        t.tx.send(EngineCmd::Quit).await.unwrap();
        let done = tokio::time::timeout(Duration::from_secs(20), hunt).await.unwrap().unwrap();
        assert_eq!(done.status, DoneStatus::Cancelled);
    }

    // --- DoD: admission without head-of-line blocking -----------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn admission_has_no_head_of_line_blocking() {
        let lanes = r#"
[[lane]]
id = "nmap-a"
why = "first"
when = { fact = "host" }
modes = ["loud"]
class = "nmap"
tool = "nmap"
cmd = ["nmap", "--a", "{host}"]
parser = "nmap_xml"
emits = ["service"]

[[lane]]
id = "nmap-b"
why = "second, same host"
when = { fact = "host" }
modes = ["loud"]
class = "nmap"
tool = "nmap"
cmd = ["nmap", "--b", "{host}"]
parser = "nmap_xml"
emits = ["service"]

[[lane]]
id = "probe-c"
why = "queued behind both"
when = { fact = "host" }
modes = ["loud"]
tool = "naabu"
cmd = ["naabu", "-host", "{host}", "-j"]
parser = "naabu_jsonl"
emits = ["port"]
"#;
        let script: Script = Arc::new(|bin, _| match bin {
            "nmap" => Canned { delay: Duration::from_millis(400), ..Canned::default() },
            _ => Canned::default(),
        });
        let mut s = Setup::new(lanes, script);
        s.permits = Some(profile::Permits { global: 4, per_host: 3, nmap_per_host: 1, scanner: 2, probe: 8, fetch: 2, osint: 2, sweep: 1, flood_per_host: 1 });
        let (sup, t) = build(s, |o| o.seeds = vec![rec(host(BOX), 0)]).await;
        assert_eq!(run(sup).await.status, DoneStatus::Complete);
        let nmap = t.runner.of("nmap");
        let probe = t.runner.of("naabu");
        assert_eq!((nmap.len(), probe.len()), (2, 1));
        let first_end = nmap[0].end.unwrap();
        assert!(probe[0].start < first_end, "the probe did not wait behind the blocked nmap lane");
        assert!(nmap[1].start >= first_end, "nmap is one per host");
    }

    // --- DoD: resume re-runs only re-runnable states -------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn resume_reruns_only_re_runnable_states() {
        let hosts: Vec<String> = (1..=12).map(|i| format!("10.129.100.{}", i)).collect();
        let mut s = Setup::new(QUIET, quiet_slow(0));
        s.scope = net24();
        let seeds: Vec<FactRecord> = hosts.iter().map(|h| rec(host(h), 0)).collect();
        let (sup, t) = build(s, move |o| o.seeds = seeds).await;
        assert_eq!(run(sup).await.status, DoneStatus::Complete);
        assert_eq!(t.runner.of("naabu").len(), 12);
        let rows = runs(&t).await;
        let row_of = |h: &str| rows.iter().find(|r| r.lane_id == "quiet" && r.instance_key == *h).map(|r| r.id).unwrap_or_else(|| panic!("{} in {:?}", h, rows));
        let plan: Vec<(usize, LaneState, &str, bool)> = vec![
            (1, LaneState::Pending, "", true),
            (2, LaneState::Running, "", true),
            (3, LaneState::Cancelled, "shutdown", true),
            (4, LaneState::FailedTransient, "no route", true),
            (5, LaneState::Done, "negative", false),
            (6, LaneState::Failed, "exit 2", false),
            (7, LaneState::Declined, "declined", false),
            (8, LaneState::InvalidInput, "bad", false),
            (9, LaneState::Skipped, "remembered", false),
            (10, LaneState::Skipped, "offline", true),
            (11, LaneState::ToolUnavailable, "no route", true),
            (12, LaneState::ReadyForWbird, "finding", false),
        ];
        for (i, st, why, _) in &plan {
            t.store.set_lane_state(row_of(&hosts[i - 1]), *st, why).await.unwrap();
        }
        let T { dir, store, eng, .. } = t;
        let mut s = Setup::new(QUIET, quiet_slow(0));
        s.scope = net24();
        let (sup, t2) = build_on(s, dir, store, eng, |_| {}).await;
        assert_eq!(run(sup).await.status, DoneStatus::Complete);
        let mut again: Vec<String> = t2.runner.of("naabu").iter().filter_map(|c| arg_after(&c.argv, "-host")).collect();
        again.sort();
        let mut want: Vec<String> = plan.iter().filter(|p| p.3).map(|p| hosts[p.0 - 1].clone()).collect();
        want.sort();
        assert_eq!(again, want);
        assert_eq!(runs(&t2).await.len(), 12, "no new claims on resume: every instance already had its row");
    }

    const NUCLEI_SCAN: &str = r#"
[[lane]]
id = "scan"
why = "nuclei picks the templates"
when = { fact = "host" }
modes = ["loud"]
risk = "noisy"
tool = "nuclei"
cmd = ["nuclei", "-u", "{host_url}", "-as", "-ni", "-j"]
parser = "nuclei_jsonl"
"#;

    /// Every nuclei template stays, behind a warning and a y/N. Without a yes the scan is skipped and
    /// the rest of the hunt goes on; a resume with a yes runs it after all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nuclei_scans_only_after_a_yes_and_a_resume_can_still_say_it() {
        let lanes = format!("{}{}", QUIET, NUCLEI_SCAN);
        let (sup, t) = build(Setup::new(&lanes, quiet_slow(0)), |o| o.seeds = vec![rec(host(BOX), 0)]).await;
        assert_eq!(run(sup).await.status, DoneStatus::Complete, "an unanswered question holds nothing up");
        assert!(t.runner.of("nuclei").is_empty());
        assert_eq!(t.runner.of("naabu").len(), 1, "the rest of the hunt runs");
        let row = runs(&t).await.into_iter().find(|r| r.lane_id == "scan").unwrap();
        assert_eq!((row.state, row.reason.as_str()), (LaneState::Skipped, SKIP_NUCLEI));

        let T { dir, store, eng, .. } = t;
        let (sup, t) = build_on(Setup::new(&lanes, quiet_slow(0)), dir, store, eng, |o| o.nuclei = true).await;
        assert_eq!(run(sup).await.status, DoneStatus::Complete);
        let scans = t.runner.of("nuclei");
        assert_eq!(scans.len(), 1);
        assert!(scans[0].argv.iter().any(|a| a == "-as"));
        let resolvers = arg_after(&scans[0].argv, "-r").expect("the target's address never reaches a public resolver");
        assert_eq!(std::fs::read_to_string(resolvers).unwrap(), "127.0.0.1:9\n");
        assert_eq!(t.runner.of("naabu").len(), 0, "what was done stays done");
    }

    // --- the SMB chain, replaying the captures ---------------------------------------------------

    const SMB: &str = r#"
[[lane]]
id = "smb-list"
why = "list the shares"
when = { fact = "service", attrs = [ { attr = "canon", eq = "smb" } ] }
dedup_on = "host"
modes = ["loud"]
tool = "smbclient"
cmd = ["smbclient", "-N", "-g", "-L", "//{host}"]
parser = "smbclient_list"
emits = ["share"]

[[lane]]
id = "smb-anon-null"
why = "share access with a null session"
when = { fact = "service", attrs = [ { attr = "canon", eq = "smb" } ] }
dedup_on = "host"
modes = ["loud"]
tool = "netexec"
cmd = ["nxc", "smb", "{host}", "-u", "", "-p", "", "--shares"]
parser = "netexec_smb"
emits = ["share", "ntlm_info", "domain_info", "misconfig"]

[[lane]]
id = "smb-share-ls"
why = "list what a share holds"
when = { fact = "share", attrs = [ { attr = "proto", eq = "smb" }, { attr = "access", in = ["listed", "read", "read_write"] }, { attr = "name", not_in = ["IPC$"] } ] }
modes = ["loud"]
tool = "smbclient"
cmd = ["smbclient", "{share_auth}", "//{host}/{share}", "-c", "recurse ON; ls"]
parser = "smbclient_ls"
emits = ["share"]
success_when = { emitted = ["share"], attr = "access", in = ["read", "read_write"] }

[[lane]]
id = "smb-spider"
why = "fetch a readable disk share"
when = { fact = "share", attrs = [ { attr = "proto", eq = "smb" }, { attr = "access", in = ["read", "read_write"] }, { attr = "share_type", eq = "disk" }, { attr = "name", not_in = ["IPC$"] } ] }
modes = ["loud"]
class = "fetch"
tool = "netexec"
cmd = ["nxc", "smb", "{host}", "-u", "", "-p", "", "--share", "{share}", "-M", "spider_plus", "-o", "DOWNLOAD_FLAG=True", "OUTPUT_FOLDER={loot_dir}"]
artifact = "dir:{loot_dir}"
parser = "spider_plus_json"
emits = ["loot"]
"#;

    fn fixture(rel: &str) -> String {
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/parse").join(rel)).unwrap_or_else(|e| panic!("{}: {}", rel, e))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn smb_chain_fires_share_listing_and_spider_with_host_level_lanes_once() {
        let script: Script = Arc::new(|bin, argv| {
            let a = |x: &str| argv.iter().any(|v| v == x);
            match bin {
                "smbclient" if a("-L") => canned(&fixture("smbclient_list/box-smbclient-g-L.txt")),
                "smbclient" if argv.iter().any(|v| v.ends_with("/projects")) => canned(&fixture("smbclient_ls/lab-public-recurse.txt")),
                "smbclient" => canned(&fixture("smbclient_ls/lab-finance-denied.txt")),
                "nxc" if a("--shares") => canned(&fixture("netexec_smb/box-nxc-shares-null.txt")),
                "nxc" => canned(&fixture("spider_plus_json/nxc-spider-plus-stdout.txt")),
                _ => Canned::default(),
            }
        });
        let seeds = vec![rec(host(BOX), 0), rec(port(BOX, 139), 0), rec(port(BOX, 445), 0), rec(service(BOX, 139, "smb", "Samba smbd"), 0), rec(service(BOX, 445, "smb", "Samba smbd"), 0)];
        let (sup, t) = build(Setup::new(SMB, script), move |o| o.seeds = seeds).await;
        let done = run(sup).await;
        assert!(matches!(done.status, DoneStatus::Complete | DoneStatus::WaitingForApproval { .. }), "{:?}", done);
        // host-level lanes run once per host, not once per port
        let list: Vec<Call> = t.runner.of("smbclient").into_iter().filter(|c| c.argv.iter().any(|v| v == "-L")).collect();
        assert_eq!(list.len(), 1);
        assert_eq!(t.runner.of("nxc").iter().filter(|c| c.argv.iter().any(|v| v == "--shares")).count(), 1);
        // smb-share-ls per non-IPC share
        let mut listed: Vec<String> = t.runner.of("smbclient").iter().filter(|c| c.argv.iter().any(|v| v == "-c")).filter_map(|c| c.argv.iter().find(|v| v.starts_with("//")).map(|v| v.rsplit('/').next().unwrap().to_string())).collect();
        listed.sort();
        assert_eq!(listed, vec!["HP-Frontdesk".to_string(), "projects".to_string(), "transfer".to_string()]);
        // the listing worked only on projects: read access, and the spider runs there alone
        let shares = facts(&t, FactKind::Share).await;
        let access = |n: &str| shares.iter().find_map(|f| match &f.rec.fact {
            Fact::Share(s) if s.name == n => Some(s.access),
            _ => None,
        });
        assert_eq!(access("projects"), Some(ShareAccess::Read));
        assert!(shares.iter().all(|f| !matches!(&f.rec.fact, Fact::Share(s) if s.name == "Sharename")), "the header is never a share");
        let spider: Vec<String> = t.runner.of("nxc").iter().filter_map(|c| arg_after(&c.argv, "--share")).collect();
        assert_eq!(spider, vec!["projects".to_string()]);
        let rows = runs(&t).await;
        let ls = rows.iter().filter(|r| r.lane_id == "smb-share-ls").count();
        assert_eq!(ls, 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_external_cancel_shuts_the_hunt_down() {
        let mut s = Setup::new(QUIET, quiet_slow(30_000));
        s.interactive = true;
        let (sup, t) = build(s, |o| o.seeds = vec![rec(host(BOX), 0)]).await;
        let hunt = tokio::spawn(sup.run());
        let id = queued_id(&t, "quiet", BOX).await;
        wait_state(&t, id, LaneState::Running).await;
        t.cancel.cancel();
        let done = tokio::time::timeout(Duration::from_secs(10), hunt).await.expect("drained in time").unwrap();
        assert_eq!(done.status, DoneStatus::Cancelled);
        assert_eq!(state_of(&runs(&t).await, id), (LaneState::Cancelled, "shutdown".into()));
        assert_eq!(t.finisher.statuses.lock().clone(), vec![DoneStatus::Cancelled], "outputs are written on shutdown too");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_run_fix_waits_on_its_approval_then_the_lane_reruns() {
        let lanes = r#"
[[lane]]
id = "git-dump"
why = "fetch an exposed .git"
when = { fact = "host" }
modes = ["loud"]
class = "fetch"
tool = "git-dumper"
cmd = ["git-dumper", "{host}"]
parser = "generic_banner"
emits = ["auth_surface"]
"#;
        let tries = Arc::new(AtomicU64::new(0));
        let tr = tries.clone();
        let script: Script = Arc::new(move |bin, _| match bin {
            "git-dumper" if tr.fetch_add(1, Ordering::SeqCst) == 0 => Canned { exit: 1, err: "Traceback (most recent call last):\nModuleNotFoundError: No module named 'evilmod'\n".into(), ..Canned::default() },
            _ => Canned::default(),
        });
        let mut s = Setup::new(lanes, script);
        s.interactive = true;
        let (sup, t) = build(s, |o| o.seeds = vec![rec(host(BOX), 0)]).await;
        let hunt = tokio::spawn(sup.run());
        let id = queued_id(&t, "git-dump", BOX).await;
        let fix = match wait_for(&t, "a fix approval", |e| matches!(e, EngineEvent::ApprovalNeeded { kind: ApprovalKind::Fix, .. })).await {
            EngineEvent::ApprovalNeeded { id, argv, .. } => {
                assert_eq!(argv, Some(vec!["pipx".to_string(), "inject".into(), "git-dumper".into(), "evilmod".into()]), "the exact argv is shown");
                id
            }
            _ => unreachable!(),
        };
        wait_state(&t, id, LaneState::WaitingApproval).await;
        wait_for(&t, "quiescent", |e| matches!(e, EngineEvent::Quiescent { pending: 1 })).await;
        assert!(t.runner.of("pipx").is_empty(), "a parsed module name is never installed by itself");
        t.tx.send(EngineCmd::Approve(fix)).await.unwrap();
        let done = tokio::time::timeout(Duration::from_secs(20), hunt).await.unwrap().unwrap();
        assert_eq!(done.status, DoneStatus::Complete);
        assert_eq!(t.runner.of("pipx").len(), 1, "the approved fix ran once");
        assert_eq!(t.runner.of("git-dumper").len(), 2, "then the lane re-ran");
        assert_eq!(state_of(&runs(&t).await, id).0, LaneState::Done);
    }

    // --- default credentials, stale approvals, odd names, batch members --------------------------

    const CREDS: &str = r#"
[[lane]]
id = "web-default-creds"
why = "allowlisted default logins of an identified product"
tags = ["web", "default-creds"]
when = { fact = "tech", attrs = [{ attr = "name", in = ["jenkins", "phpmyadmin", "weblogic"] }] }
requires = [{ fact = "web_root", same_identity = true, bind = "root" }]
modes = ["loud"]
target = "bound:root"
tool = "nuclei"
cmd = ["nuclei", "-u", "{scheme}://{host_url}:{port}", "{default_logins}", "-c", "1", "-rl", "2", "-ni", "-j"]
parser = "nuclei_jsonl"
emits = ["cred"]
"#;

    fn tech(root: &str, name: &str) -> Fact {
        Fact::Tech(Tech { web_root: root.into(), name: name.into(), version: None })
    }

    fn root(base: &str, port: u16) -> Fact {
        Fact::WebRoot(WebRoot { base_url: base.into(), ip: ip(BOX), port, hostname: None, status: Some(200), title: None, page: None, redirect_target: None, reach: Reach::Direct })
    }

    /// Three products on one service would be 1 + 8 + 8 attempts; the hunt stays under 10 per
    /// service, and a product on another port has its own budget.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn default_creds_stay_under_the_per_service_cap() {
        let (sup, t) = build(Setup::new(CREDS, Arc::new(|_, _| Canned::default())), |o| {
            let r = format!("http://{}:8080", BOX);
            let r2 = format!("http://{}:9090", BOX);
            o.seeds = vec![
                rec(host(BOX), 0),
                rec(root(&r, 8080), 1),
                rec(tech(&r, "jenkins"), 1),
                rec(tech(&r, "phpmyadmin"), 1),
                rec(tech(&r, "weblogic"), 1),
                rec(root(&r2, 9090), 1),
                rec(tech(&r2, "weblogic"), 1),
            ];
        })
        .await;
        let done = run(sup).await;
        assert_eq!(done.status, DoneStatus::Complete);
        let calls = t.runner.of("nuclei");
        let mut per_port: BTreeMap<String, u32> = BTreeMap::new();
        for c in &calls {
            let ids = arg_after(&c.argv, "-id").unwrap();
            let pairs: u32 = ids.split(',').map(|id| crate::lane::render::DEFAULT_LOGINS_WEB.iter().flat_map(|d| d.templates.iter()).find(|t| t.0 == id).unwrap().1).sum();
            *per_port.entry(arg_after(&c.argv, "-u").unwrap()).or_default() += pairs;
        }
        assert!(per_port.values().all(|n| *n <= crate::lane::render::CRED_CAP), "{:?}", per_port);
        assert_eq!(per_port.get(&format!("http://{}:9090", BOX)), Some(&8), "another port has its own budget");
        let capped: Vec<_> = runs(&t).await.into_iter().filter(|r| r.state == LaneState::Skipped && r.reason.starts_with("cred_cap")).collect();
        assert_eq!(capped.len(), 1, "one of the two 8-attempt products on :8080 waits for nothing: it is skipped");
        assert_eq!(calls.len(), 3);
    }

    /// nmap's script engine segfaulted and the seed's whole version scan was gone. In loud a tool
    /// that crashed runs once more; one that crashes again fails, and stealth never sends its
    /// packets twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_crashed_tool_runs_once_more_in_loud() {
        for (crashes, mode, want_runs, want) in [
            (1, Mode::Loud, 2, LaneState::Done),
            (9, Mode::Loud, 2, LaneState::Failed),
            (1, Mode::Stealth, 1, LaneState::Failed),
        ] {
            let started = AtomicU64::new(0);
            let disc = discovery_script(Duration::ZERO);
            let script: Script = Arc::new(move |bin, argv| {
                if bin == "nmap" && started.fetch_add(1, Ordering::SeqCst) < crashes {
                    return Canned { err: "nse_restore: WAITING_TO_RUNNING error!\n(null)\nQUITTING!\n".into(), crash: true, ..Canned::default() };
                }
                disc(bin, argv)
            });
            let mut s = Setup::new(DISCOVERY, script);
            s.mode = mode;
            let (sup, t) = build(s, |o| o.seeds = vec![rec(host(BOX), 0)]).await;
            run(sup).await;
            let calls = t.runner.of("nmap");
            assert_eq!(calls.len(), want_runs, "{} crashes in {:?}: {:?}", crashes, mode, calls);
            assert!(calls.iter().all(|c| c.argv == calls[0].argv), "the same argv, nothing changed: {:?}", calls);
            let row = runs(&t).await.into_iter().find(|r| r.lane_id == "svc-version").unwrap();
            assert_eq!(row.state, want, "{:?}", row);
            assert_eq!(row.reason.contains("killed by a signal twice"), crashes == 9, "{}", row.reason);
        }
    }

    /// A default-credential lane never re-runs after a crash: nobody knows how many attempts the
    /// first run made, and the per-service cap counted it once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_crashed_login_lane_never_runs_twice() {
        let script: Script = Arc::new(|_, _| Canned { crash: true, ..Canned::default() });
        let (sup, t) = build(Setup::new(CREDS, script), |o| {
            let r = format!("http://{}:8080", BOX);
            o.seeds = vec![rec(host(BOX), 0), rec(root(&r, 8080), 1), rec(tech(&r, "jenkins"), 1)];
        })
        .await;
        run(sup).await;
        assert_eq!(t.runner.of("nuclei").len(), 1);
    }

    const NO_LANES: &str = "";

    /// A scope approval whose subject turns InScope on its own (here the observed-on binding of a
    /// redirect) is closed, so a finished hunt does not wait on it; a single label and an SRV owner
    /// name never get one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_scope_approvals_close_and_odd_names_are_never_asked_about() {
        let (mut sup, t) = build(Setup::new(NO_LANES, Arc::new(|_, _| Canned::default())), |_| {}).await;
        sup.process(
            vec![
                rec(host(BOX), 0),
                rec(hostname("www.box.htb", HostnameSource::Passive), 1),
                rec(hostname("ironclad", HostnameSource::Ntlm), 1),
                rec(Fact::DomainInfo(DomainInfo { dns_name: "workgroup".into(), netbios: Some("WORKGROUP".into()), sid: None, functional_level: None, forest: None, base_dn: None }), 1),
                rec(Fact::DnsRecord(DnsRecord { name: "_ldap._tcp.corp.example".into(), rtype: RType::Srv, value: "0 100 389 dc.corp.example".into() }), 1),
            ],
            false,
        )
        .await;
        let a = approvals(&t).await;
        let keys: Vec<String> = a.iter().filter_map(|x| x.2.clone()).collect();
        assert!(keys.iter().any(|k| k == "scope:domain:box.htb"), "{:?}", keys);
        for odd in ["ironclad", "workgroup", "_ldap"] {
            assert!(!keys.iter().any(|k| k.contains(odd)), "{} must not be asked about: {:?}", odd, keys);
        }
        // the box redirects to www.box.htb: the name is observed on the in-scope seed
        sup.process(vec![rec(Fact::Resolution(Resolution { name: "www.box.htb".into(), ip: ip(BOX), via: ResolveVia::Observed(HostnameSource::Redirect) }), 1)], false).await;
        let a = approvals(&t).await;
        let www = a.iter().find(|x| x.2.as_deref() == Some("scope:domain:box.htb")).unwrap();
        assert_eq!(www.1, ApprovalState::Resolved, "closed once the name is in scope, and nobody approved it");
        assert_eq!(sup.pending_approvals().await, 0);
    }

    /// A page on the target links one site of another company, whose own records and certificate log
    /// name thousands of hosts.
    fn linked_site(names: usize) -> Vec<FactRecord> {
        let mut v = vec![
            rec(host(BOX), 0),
            rec(hostname("www.big-campus.edu", HostnameSource::Body), 1),
            rec(Fact::Domain(Domain { name: "big-campus.edu".into(), kind: DomainKind::Public }), 1),
            rec(Fact::DnsRecord(DnsRecord { name: "big-campus.edu".into(), rtype: RType::Ns, value: "ns1.big-campus.edu".into() }), 2),
            rec(hostname("ns1.big-campus.edu", HostnameSource::DnsAnswer), 2),
        ];
        v.extend((0..names).map(|i| rec(hostname(&format!("h{}.big-campus.edu", i), HostnameSource::Passive), 2)));
        v
    }

    /// An engagement from a version that asked name by name: a resume closes those questions before
    /// anyone sees them, and asks what is left once per domain.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_resume_drops_thousands_of_old_questions() {
        const N: usize = 10_000;
        let (mut sup, t) = build(Setup::new(NO_LANES, Arc::new(|_, _| Canned::default())), |_| {}).await;
        sup.process(linked_site(N), false).await;
        sup.process((0..3).map(|i| rec(hostname(&format!("s{}.sister.htb", i), HostnameSource::Redirect), 1)).collect(), false).await;
        drop(sup);
        let T { dir, store, eng, .. } = t;
        store
            .write(move |c| {
                c.execute("DELETE FROM approvals", [])?;
                let names = (0..N).map(|i| format!("h{}.big-campus.edu", i)).chain((0..3).map(|i| format!("s{}.sister.htb", i)));
                for n in names {
                    c.execute(
                        "INSERT INTO approvals(engagement_id,kind,batch_key,summary,evidence,state,created) VALUES(?1,'scope_unlinked',?2,?3,'',?4,1)",
                        rusqlite::params![eng, format!("scope:name:{}", n), format!("bring into scope: {} (unlinked)", n), "pending"],
                    )?;
                }
                Ok(())
            })
            .await
            .unwrap();
        let (sup, t) = build_on(Setup::new(NO_LANES, Arc::new(|_, _| Canned::default())), dir, store, eng, |_| {}).await;
        run(sup).await;
        let shown = t.sink.count(|e| matches!(e, EngineEvent::ApprovalNeeded { .. }));
        let open: Vec<String> = approvals(&t).await.into_iter().filter(|a| a.1 == ApprovalState::Pending).filter_map(|a| a.2).collect();
        assert_eq!((shown, open), (1, vec!["scope:domain:sister.htb".to_string()]));
    }

    /// Lots of real questions at once: a handful is asked, and the next ones come as those are answered.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scope_questions_never_pile_up() {
        let (mut sup, t) = build(Setup::new(NO_LANES, Arc::new(|_, _| Canned::default())), |_| {}).await;
        sup.process((0..200).map(|i| rec(hostname(&format!("www.d{}.htb", i), HostnameSource::Redirect), 1)).collect(), false).await;
        let open = |v: Vec<(ApprovalKind, ApprovalState, Option<String>)>| v.into_iter().filter(|a| a.1 == ApprovalState::Pending).count();
        assert_eq!(open(approvals(&t).await), MAX_SCOPE_QUESTIONS);
        let first = t.store.open_approvals(t.eng).await.unwrap()[0].id;
        sup.decide(first, false).await;
        assert_eq!(open(approvals(&t).await), MAX_SCOPE_QUESTIONS, "the answered one makes room for the next");
        assert_eq!(approvals(&t).await.len(), MAX_SCOPE_QUESTIONS + 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_linked_site_with_thousands_of_names_asks_nothing_and_stays_quick() {
        let (mut sup, t) = build(Setup::new(NO_LANES, Arc::new(|_, _| Canned::default())), |_| {}).await;
        sup.process(linked_site(10_000), false).await;
        sup.process((0..200u32).map(|i| rec(Fact::Resolution(Resolution { name: format!("h{}.big-campus.edu", i), ip: ip(&format!("203.0.113.{}", i + 1)), via: ResolveVia::SystemDns }), 3)).collect(), false).await;
        let t0 = std::time::Instant::now();
        sup.process(vec![rec(Fact::Ownership(Ownership { subject: "203.0.113.1".into(), source: OwnSource::Rdap, org: Some("Big Campus".into()), asn: None, netblock: None }), 3)], false).await;
        assert!(t0.elapsed() < Duration::from_secs(4), "one more fact took {:?}: some decision reads every fact again", t0.elapsed());
        let asked: Vec<_> = approvals(&t).await;
        assert!(asked.is_empty(), "{} questions, such as {:?}", asked.len(), &asked[..asked.len().min(3)]);
    }

    const BATCH: &str = r#"
[[lane]]
id = "resolve"
why = "resolve names in a batch"
when = { fact = "hostname" }
batch = { max = 8, window_ms = 20 }
modes = ["loud", "stealth"]
evidence = true
class = "osint"
target = "none"
tool = "dnsx"
cmd = ["dnsx", "-l", "{list}", "-j"]
parser = "dnsx_jsonl"
emits = ["resolution"]
"#;

    /// A member whose value is no list line drops out of its batch; the batch runs on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_single_label_drops_out_of_its_batch_not_the_batch() {
        let (sup, t) = build(Setup::new(BATCH, Arc::new(|_, _| Canned::default())), |o| {
            o.seeds = vec![rec(host(BOX), 0), rec(hostname("ironclad", HostnameSource::Operator), 0), rec(hostname("www.box.htb", HostnameSource::Operator), 0)];
        })
        .await;
        run(sup).await;
        let rs = runs(&t).await;
        assert!(rs.iter().any(|r| r.state == LaneState::Skipped && r.reason.starts_with("dropped_from_batch")), "{:?}", rs.iter().map(|r| (&r.state, &r.reason)).collect::<Vec<_>>());
        assert_eq!(t.runner.of("dnsx").len(), 1, "the batch still ran");
    }

    #[test]
    fn llm_suggestions_pass_only_the_checks() {
        assert_eq!(check_llm_suggestion("httpx -u {host} -td -j").unwrap(), vec!["httpx", "-u", "{host}", "-td", "-j"]);
        for bad in ["httpx -u {host} -o /tmp/x", "nmap --script vuln {host}", "httpx -u {host}; id", "curl http://{host}/$(id)", "rm -rf /", "httpx -u 'x'"] {
            assert!(check_llm_suggestion(bad).is_err(), "{}", bad);
        }
    }

    /// A lane killed at its time limit is cancelled, keeps what the tool had written, and runs again
    /// on resume.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lane_at_its_time_limit_keeps_its_facts_and_runs_again() {
        let script: Script = Arc::new(|bin, argv| match bin {
            "naabu" => Canned { timed_out: true, ..naabu(argv, &[22, 80]) },
            _ => Canned::default(),
        });
        let (sup, t) = build(Setup::new(QUIET, script), |o| o.seeds = vec![rec(host(BOX), 0)]).await;
        run(sup).await;
        let row = runs(&t).await.into_iter().find(|r| r.lane_id == "quiet").unwrap();
        assert_eq!(row.state, LaneState::Cancelled, "{}", row.reason);
        assert!(row.reason.starts_with("timeout after"), "{}", row.reason);
        assert_eq!(facts(&t, FactKind::Port).await.len(), 2, "the ports it had found");
        let T { dir, store, eng, .. } = t;
        let (sup, t2) = build_on(Setup::new(QUIET, quiet_slow(0)), dir, store, eng, |_| {}).await;
        run(sup).await;
        assert_eq!(t2.runner.of("naabu").len(), 1);
    }

    /// The shipped screenshot lane: Chrome starts behind the scope gate, and the stored argv has no trace
    /// of it, since its port changes from hunt to hunt.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_browser_starts_behind_the_scope_gate() {
        let r = format!("http://{}:8080", BOX);
        let seeds = vec![rec(host(BOX), 0), rec(root(&r, 8080), 1)];
        let (sup, t) = build(Setup::new(include_str!("../../lanes/default.toml"), Arc::new(|_, _| Canned::default())), |o| o.seeds = seeds).await;
        run(sup).await;
        let shots = t.runner.of("gowitness");
        assert!(!shots.is_empty());
        for c in &shots {
            assert!(arg_after(&c.argv, "--chrome-proxy").is_some_and(|p| p.starts_with("http://127.0.0.1:")), "{:?}", c.argv);
        }
        let stored: Vec<String> = t.store.read(|c| Ok(c.prepare("SELECT argv_json FROM runs WHERE argv_json LIKE '%gowitness%'")?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?)).await.unwrap();
        assert!(!stored.is_empty() && stored.iter().all(|a| !a.contains("--chrome-proxy")), "{:?}", stored);
    }

    /// Default logins a set of nuclei runs sent.
    fn logins(calls: &[Call]) -> u32 {
        let of = |id: &str| crate::lane::render::DEFAULT_LOGINS_WEB.iter().flat_map(|d| d.templates.iter()).find(|t| t.0 == id).unwrap().1;
        calls.iter().map(|c| arg_after(&c.argv, "-id").unwrap().split(',').map(of).sum::<u32>()).sum()
    }

    /// The cap is per service and hunt, not per process: the lane was cut off, and its lane runs again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_resume_does_not_reset_the_login_cap() {
        let r = format!("http://{}:8080", BOX);
        let seeds = vec![rec(host(BOX), 0), rec(root(&r, 8080), 1), rec(tech(&r, "weblogic"), 1), rec(tech(&r, "phpmyadmin"), 1)];
        let (sup, t) = build(Setup::new(CREDS, Arc::new(|_, _| Canned::default())), |o| o.seeds = seeds).await;
        run(sup).await;
        let first = logins(&t.runner.calls.lock());
        let row = runs(&t).await.into_iter().find(|r| r.state != LaneState::Skipped && r.lane_id == "web-default-creds").unwrap();
        t.store.set_lane_state(row.id, LaneState::Running, "").await.unwrap();
        let T { dir, store, eng, .. } = t;
        let (sup, t2) = build_on(Setup::new(CREDS, Arc::new(|_, _| Canned::default())), dir, store, eng, |_| {}).await;
        run(sup).await;
        let second = logins(&t2.runner.calls.lock());
        assert!(first > 0 && first + second <= crate::lane::render::CRED_CAP, "{} + {}", first, second);
    }

    /// The same, when the first process finished and the resume finds another product on that port.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_new_product_on_resume_shares_the_login_cap() {
        let r = format!("http://{}:8080", BOX);
        let seeds = vec![rec(host(BOX), 0), rec(root(&r, 8080), 1), rec(tech(&r, "weblogic"), 1)];
        let (sup, t) = build(Setup::new(CREDS, Arc::new(|_, _| Canned::default())), |o| o.seeds = seeds).await;
        run(sup).await;
        let first = logins(&t.runner.calls.lock());
        let T { dir, store, eng, .. } = t;
        let (sup, t2) = build_on(Setup::new(CREDS, Arc::new(|_, _| Canned::default())), dir, store, eng, |o| o.seeds = vec![rec(tech(&r, "phpmyadmin"), 1)]).await;
        run(sup).await;
        let second = logins(&t2.runner.calls.lock());
        assert!(first > 0 && first + second <= crate::lane::render::CRED_CAP, "{} + {}", first, second);
    }

    const SVC_PORTS: &str = r#"
[[lane]]
id = "svc-ports"
why = "x"
when = { fact = "service" }
modes = ["loud"]
tool = "naabu"
cmd = ["naabu", "-host", "{host}", "-j"]
parser = "naabu_jsonl"
emits = ["port"]
"#;

    /// Another engagement meets the same private address and banner: another client's machine.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_new_engagement_remembers_nothing_of_another() {
        let svc = || match service(BOX, 22, "ssh", "OpenSSH") {
            Fact::Service(mut s) => {
                s.version = "9.6p1".into();
                s.fingerprint = "ssh|openssh|9.6p1|".into();
                Fact::Service(s)
            }
            _ => unreachable!(),
        };
        let script: Script = Arc::new(|bin, argv| if bin == "naabu" { naabu(argv, &[8443]) } else { Canned::default() });
        let (sup, t) = build(Setup::new(SVC_PORTS, script.clone()), |o| o.seeds = vec![rec(host(BOX), 0), rec(svc(), 1)]).await;
        run(sup).await;
        assert_eq!(t.runner.of("naabu").len(), 1);
        let T { dir, store, .. } = t;
        let other = store.create_engagement(Some("another client".into())).await.unwrap();
        let (sup, t2) = build_on(Setup::new(SVC_PORTS, script), dir, store, other, |o| o.seeds = vec![rec(host(BOX), 0), rec(svc(), 1)]).await;
        run(sup).await;
        assert_eq!(t2.runner.of("naabu").len(), 1, "a new engagement does its own work");
    }

    struct NotThere(Mutex<Vec<String>>);
    impl Installer for NotThere {
        fn present(&self, _tool: &str) -> bool {
            false
        }
        fn install(&self, tool: &str, _how: InstallPlan, _p: InstallPolicy) -> Result<(), InstallError> {
            self.0.lock().push(tool.to_string());
            Err(InstallError::Failed("x".into()))
        }
        fn update(&self, _tool: &str, _how: InstallPlan, _p: InstallPolicy) -> Result<(), InstallError> {
            Ok(())
        }
    }

    /// Here at first, then gone until it's installed.
    #[derive(Default)]
    struct Misfit {
        asked: AtomicUsize,
        replaced: AtomicBool,
    }
    impl Installer for Misfit {
        fn present(&self, _tool: &str) -> bool {
            self.asked.fetch_add(1, Ordering::SeqCst) == 0 || self.replaced.load(Ordering::SeqCst)
        }
        fn install(&self, _tool: &str, _how: InstallPlan, _p: InstallPolicy) -> Result<(), InstallError> {
            self.replaced.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn update(&self, _tool: &str, _how: InstallPlan, _p: InstallPolicy) -> Result<(), InstallError> {
            Ok(())
        }
    }

    /// The install waits for every lane using the tool, and the lane asking for it is one of them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_tool_that_refuses_our_options_is_replaced_and_the_lane_runs_again() {
        let inst = Arc::new(Misfit::default());
        let c: &'static InstallCoord = Box::leak(Box::new(InstallCoord::with_installer(inst.clone())));
        let script: Script = Arc::new(|_, argv| match argv[0].as_str() {
            "/usr/bin/naabu" => Canned { err: "flag provided but not defined: -j\n".into(), exit: 2, ..Canned::default() },
            _ => naabu(argv, &[22]),
        });
        let (sup, t) = build(Setup::new(QUIET, script), |o| {
            o.seeds = vec![rec(host(BOX), 0)];
            o.install = c;
            let inst = inst.clone();
            o.tool_path = Arc::new(move |_| Some(if inst.replaced.load(Ordering::SeqCst) { "/home/k/.pdtm/go/bin/naabu" } else { "/usr/bin/naabu" }.into()));
        })
        .await;
        run(sup).await;
        let row = runs(&t).await.into_iter().find(|r| r.lane_id == "quiet").unwrap();
        assert_eq!(row.state, LaneState::Done, "{}", row.reason);
        assert!(row.reason.contains("doesn't take -j"), "{}", row.reason);
        let ran: Vec<String> = t.runner.of("naabu").iter().map(|c| c.argv[0].clone()).collect();
        assert_eq!(ran, ["/usr/bin/naabu", "/home/k/.pdtm/go/bin/naabu"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn offline_never_installs_a_missing_tool() {
        let inst = Arc::new(NotThere(Mutex::new(Vec::new())));
        let c: &'static InstallCoord = Box::leak(Box::new(InstallCoord::with_installer(inst.clone())));
        let (sup, t) = build(Setup::new(QUIET, quiet_slow(0)), |o| {
            o.seeds = vec![rec(host(BOX), 0)];
            o.offline = true;
            o.install = c;
        })
        .await;
        run(sup).await;
        assert!(inst.0.lock().is_empty(), "{:?}", inst.0.lock());
        let row = runs(&t).await.into_iter().find(|r| r.lane_id == "quiet").unwrap();
        assert_eq!(row.state, LaneState::ToolUnavailable, "{}", row.reason);
        assert!(row.reason.starts_with("offline"), "{}", row.reason);
    }

    /// Shipped lanes, empty scope: the seed's web root redirects to another company, and the seed's own
    /// DNS service answers for it. The hunt asks public registries about it, reports it and asks the operator.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_redirect_to_another_company_is_never_followed_unasked() {
        const SEED: &str = "192.0.2.10";
        const OTHER: &str = "203.0.113.50";
        let lanes = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("lanes/default.toml")).unwrap();
        let script: Script = Arc::new(|bin, argv| {
            let has = |x: &str| argv.iter().any(|a| a.contains(x));
            let rdap = |about: &str| canned(&format!("{{{},\"entities\":[{{\"roles\":[\"registrant\"],\"vcardArray\":[\"vcard\",[[\"version\",{{}},\"text\",\"4.0\"],[\"fn\",{{}},\"text\",\"Other Bank Plc\"],[\"org\",{{}},\"text\",\"Other Bank Plc\"]]]}}]}}", about));
            match bin {
                "dnsx" if has("-aaaa") => {
                    let list = std::fs::read_to_string(arg_after(argv, "-l").unwrap()).unwrap_or_default();
                    canned(&list.lines().filter(|l| l.ends_with("other-bank.com")).map(|l| format!("{{\"host\":\"{}\",\"resolver\":[\"{}:53\"],\"a\":[\"{}\"],\"status_code\":\"NOERROR\"}}\n", l, SEED, OTHER)).collect::<String>())
                }
                "curl" if has("rdap.org/domain/other-bank.com") => rdap("\"objectClassName\":\"domain\",\"ldhName\":\"other-bank.com\""),
                "curl" if has(&format!("rdap.org/ip/{}", OTHER)) => {
                    rdap("\"objectClassName\":\"ip network\",\"startAddress\":\"203.0.113.0\",\"endAddress\":\"203.0.113.255\",\"cidr0_cidrs\":[{\"v4prefix\":\"203.0.113.0\",\"length\":24}]")
                }
                _ => Canned::default(),
            }
        });
        let mut s = Setup::new(&lanes, script);
        s.scope = ScopeConfig::default();
        s.org = OrgIdentity::for_ip(ip(SEED));
        // the operator's DNS knows where the bank really is
        s.resolver.answers.insert("www.other-bank.com".into(), Lookup::Addrs(vec![ip(OTHER)]));
        let mut wr = root(&format!("http://{}:80", SEED), 80);
        if let Fact::WebRoot(w) = &mut wr {
            w.ip = ip(SEED);
            w.redirect_target = Some("https://www.other-bank.com/".into());
        }
        let (sup, t) = build(s, |o| {
            o.seeds = vec![rec(host(SEED), 0), rec(service(SEED, 53, "dns", "bind"), 1), rec(wr, 1), rec(hostname("www.other-bank.com", HostnameSource::Redirect), 1)];
        })
        .await;
        run(sup).await;
        let other = facts(&t, FactKind::Host).await.into_iter().find(|f| f.rec.fact.identity() == OTHER).expect("the address is reported");
        assert_eq!(other.rec.scope, ScopeStatus::PendingApproval, "{}", other.scope_reason);
        let domain = facts(&t, FactKind::Domain).await.into_iter().find(|f| f.rec.fact.identity() == "other-bank.com").unwrap();
        assert_eq!(domain.rec.scope, ScopeStatus::PendingApproval, "{}", domain.scope_reason);
        for (bin, line) in t.runner.calls.lock().iter().map(|c| (c.bin.clone(), c.argv.join(" "))) {
            if line.contains(OTHER) || line.contains("other-bank.com") {
                let registry = line.contains("https://crt.sh/") || line.contains("https://rdap.org/") || line.contains("-h whois.cymru.com ");
                assert!(registry && matches!(bin.as_str(), "curl" | "whois"), "{}", line);
            }
        }
        // one question for the site, not one per name and address
        let asked: Vec<String> = approvals(&t).await.into_iter().filter(|a| a.1 == ApprovalState::Pending).filter_map(|a| a.2).collect();
        assert_eq!(asked, ["scope:domain:other-bank.com"]);
    }

    /// A public name the box redirects to joins the org once the operator's DNS puts it on the box.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_operators_dns_confirms_a_redirect() {
        for (at, joins) in [(BOX, true), ("203.0.113.50", false)] {
            let mut s = Setup::new(NO_LANES, Arc::new(|_, _| Canned::default()));
            s.scope = ScopeConfig::default();
            s.resolver.answers.insert("www.client-site.com".into(), Lookup::Addrs(vec![ip(at)]));
            let mut wr = root(&format!("http://{}:80", BOX), 80);
            if let Fact::WebRoot(w) = &mut wr {
                w.redirect_target = Some("https://www.client-site.com/".into());
            }
            let (mut sup, t) = build(s, |_| {}).await;
            sup.process(vec![rec(host(BOX), 0), rec(wr, 1), rec(hostname("vpn.client-site.com", HostnameSource::Passive), 1)], false).await;
            let vpn = facts(&t, FactKind::Hostname).await.into_iter().find(|f| f.rec.fact.identity() == "vpn.client-site.com").unwrap();
            assert_eq!(vpn.rec.scope == ScopeStatus::InScope, joins, "{}: {}", at, vpn.scope_reason);
            assert!(!std::fs::read_to_string(&t.hosts_path).unwrap().contains("client-site"), "a public name is never written");
        }
    }

    /// Evidence closed the question, nobody approved it: under a narrower scope it is a question again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn evidence_is_not_replayed_as_an_approval() {
        let (mut sup, t) = build(Setup::new(NO_LANES, Arc::new(|_, _| Canned::default())), |_| {}).await;
        sup.process(vec![rec(host(BOX), 0), rec(hostname("www.box.htb", HostnameSource::Passive), 1)], false).await;
        sup.process(vec![rec(Fact::Resolution(Resolution { name: "www.box.htb".into(), ip: ip(BOX), via: ResolveVia::Observed(HostnameSource::Redirect) }), 1)], false).await;
        assert!(approvals(&t).await.iter().any(|a| a.1 == ApprovalState::Resolved));
        drop(sup);
        let T { dir, store, eng, .. } = t;
        let mut s = Setup::new(NO_LANES, Arc::new(|_, _| Canned::default()));
        s.scope = ScopeConfig { entries: vec![ScopeEntry::parse("10.9.9.9/32").unwrap()], ..ScopeConfig::default() };
        s.org = OrgIdentity::for_ip(ip("10.9.9.9"));
        let (sup, t2) = build_on(s, dir, store, eng, |_| {}).await;
        run(sup).await;
        let www = facts(&t2, FactKind::Hostname).await.into_iter().find(|f| f.rec.fact.identity() == "www.box.htb").unwrap();
        assert_eq!(www.rec.scope, ScopeStatus::PendingApproval, "{}", www.scope_reason);
    }
    /// Shipped lanes, a public domain in scope and no DNS server of the target's known: the operator's
    /// own resolver answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn public_names_resolve_without_a_dns_server_at_the_target() {
        let lanes = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("lanes/default.toml")).unwrap();
        let mut s = Setup::new(&lanes, Arc::new(|_, _| Canned::default()));
        s.scope = ScopeConfig { entries: vec![ScopeEntry::parse("acme-widgets.com").unwrap(), ScopeEntry::parse("acme.lab").unwrap()], ..ScopeConfig::default() };
        s.org = OrgIdentity::for_name("acme-widgets.com", None);
        let (sup, t) = build(s, |o| {
            o.seeds = vec![
                rec(hostname("acme-widgets.com", HostnameSource::Operator), 0),
                rec(hostname("vpn.acme-widgets.com", HostnameSource::Passive), 1),
                rec(hostname("dc.acme.lab", HostnameSource::Operator), 0),
            ];
        })
        .await;
        run(sup).await;
        let asked = t.runner.of("dnsx");
        assert!(!asked.is_empty() && asked.iter().all(|c| arg_after(&c.argv, "-r").is_none()), "{:?}", asked);
        let lab = runs(&t).await.into_iter().find(|r| r.lane_id == "dns-resolve" && r.instance_key.contains("dc.acme.lab")).unwrap();
        assert_eq!(lab.state, LaneState::Skipped, "a lab name never goes there: {}", lab.reason);
    }

    /// A dead or slow resolver costs one round of lookups, not one wait per name, and a cancel does
    /// not wait for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dead_resolver_does_not_hold_the_hunt() {
        for cancel in [true, false] {
            let mut s = Setup::new(QUIET, quiet_slow(0));
            s.interactive = cancel;
            s.org = OrgIdentity::for_name("acme-widgets.com", Some(ip(BOX)));
            s.resolver.delay = Duration::from_millis(400);
            s.resolver.default = Some(Lookup::Unavailable("timed out".into()));
            let (sup, t) = build(s, |o| {
                let name = |i| rec(Fact::Resolution(Resolution { name: format!("h{}.acme-widgets.com", i), ip: ip(BOX), via: ResolveVia::TargetDns }), 1);
                o.seeds = std::iter::once(rec(host(BOX), 0)).chain((0..100).map(name)).collect();
            })
            .await;
            let hunt = tokio::spawn(sup.run());
            tokio::time::sleep(Duration::from_millis(200)).await;
            let t0 = Instant::now();
            if cancel {
                t.cancel.cancel();
            }
            tokio::time::timeout(Duration::from_secs(60), hunt).await.expect("ends").unwrap();
            assert!(t0.elapsed() < Duration::from_secs(5), "cancel {}: {:?}", cancel, t0.elapsed());
        }
    }
    /// A full disk breaks more than this hunt, so it stops first and can go on later.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_nearly_full_disk_stops_the_hunt() {
        let (sup, t) = build(Setup::new(QUIET, quiet_slow(5000)), |o| {
            o.seeds = vec![rec(host(BOX), 0)];
            o.min_free = u64::MAX;
        })
        .await;
        let done = run(sup).await;
        assert_eq!(done.status, DoneStatus::Cancelled);
        assert!(runs(&t).await.iter().all(|r| r.state != LaneState::Done), "a resume runs them");
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    //! The same engine with real processes: fake tools are small shell scripts in a temp dir,
    //! run directly as argv[0] through the real spawner (`exec::child`).
    use super::tests::*;
    use super::*;
    use crate::fact::model::*;
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &Path, name: &str, body: &str) {
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{}\n", body)).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn real(o: &mut SupervisorOpts, bin: PathBuf) {
        o.runner = Arc::new(lane_task::ChildRunner);
        o.tool_path = Arc::new(move |b: &str| Some(bin.join(b)).filter(|p| p.is_file()));
    }

    /// Live processes carrying this engagement's marker.
    fn marked(eng: i64) -> Vec<i32> {
        crate::sys::proc_table().into_iter().filter(|p| crate::sys::proc_env_var(p.pid, crate::exec::child::ENV_ENGAGEMENT).as_deref() == Some(eng.to_string().as_str())).map(|p| p.pid).collect()
    }

    async fn gone(eng: i64) -> bool {
        for _ in 0..50 {
            if marked(eng).is_empty() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn real_fake_tools_run_the_discovery_chain_to_the_fixpoint() {
        let bin = tempfile::tempdir().unwrap();
        script(bin.path(), "naabu", r#"while [ $# -gt 0 ]; do [ "$1" = "-host" ] && h="$2"; shift; done
printf '{"ip":"%s","port":22,"protocol":"tcp"}\n' "$h""#);
        script(bin.path(), "nerva", r#"while [ $# -gt 0 ]; do [ "$1" = "-t" ] && t="$2"; shift; done
printf '{"ip":"%s","port":%s,"protocol":"ssh","transport":"tcp","metadata":{"product":"OpenSSH"}}\n' "${t%:*}" "${t##*:}""#);
        script(bin.path(), "nmap", r#"sleep 0.4
prev=""; for a in "$@"; do [ "$prev" = "-oX" ] && out="$a"; prev="$a"; last="$a"; done
printf '<?xml version="1.0"?>\n<nmaprun><host><status state="up"/><address addr="%s" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2p1" method="probed" conf="10"/></port></ports></host></nmaprun>\n' "$last" > "$out""#);
        script(bin.path(), "searchsploit", &format!("cat <<'X'\n{}X", SEARCHSPLOIT));
        let path = bin.path().to_path_buf();
        let (sup, t) = build(Setup::new(DISCOVERY, Arc::new(|_, _| Canned::default())), move |o| {
            real(o, path);
            o.seeds = vec![rec(host(BOX), 0)];
        })
        .await;
        let done = run(sup).await;
        assert_eq!(done.status, DoneStatus::Complete, "{:?}", t.sink.events());
        let rows = runs(&t).await;
        assert!(rows.iter().all(|r| r.state == LaneState::Done), "{:?}", rows);
        assert_eq!(rows.iter().filter(|r| r.lane_id == "searchsploit").count(), 2, "B5 with real processes");
        assert!(!facts(&t, FactKind::Vuln).await.is_empty());
        let out = lane_task::lane_dir(&t.dir.path().join("data"), t.eng, rows[0].id).out();
        assert!(std::fs::read_to_string(out).unwrap().contains("\"port\":22"), "raw output kept in the lane dir");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cancel_and_quit_leave_no_processes() {
        let bin = tempfile::tempdir().unwrap();
        // a tool that leaves a background child behind, and one that setsid's away
        script(bin.path(), "naabu", "sleep 60 &\nexec sleep 60");
        script(bin.path(), "nmap", "setsid sleep 60 &\nexec sleep 60");
        let path = bin.path().to_path_buf();
        let mut s = Setup::new(&format!("{}{}", QUIET, GATED.replace("risk = \"noisy\"", "risk = \"safe\"").split("[[lane]]\nid = \"quiet\"").next().unwrap()), Arc::new(|_, _| Canned::default()));
        s.interactive = true;
        let (sup, t) = build(s, move |o| {
            real(o, path);
            o.seeds = vec![rec(host(BOX), 0)];
            o.drain_grace = Duration::from_secs(3);
        })
        .await;
        let hunt = tokio::spawn(sup.run());
        let q = queued_id(&t, "quiet", BOX).await;
        let a = queued_id(&t, "noisy-a", BOX).await;
        wait_state(&t, q, LaneState::Running).await;
        wait_state(&t, a, LaneState::Running).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!marked(t.eng).is_empty(), "the tools are running");
        t.tx.send(EngineCmd::CancelLane(q)).await.unwrap();
        wait_state(&t, q, LaneState::Cancelled).await;
        let qs = q.to_string();
        let left: Vec<i32> = marked(t.eng).into_iter().filter(|p| crate::sys::proc_env_var(*p, crate::exec::child::ENV_LANE_RUN).as_deref() == Some(qs.as_str())).collect();
        assert!(left.is_empty(), "the cancelled lane left {:?}", left);
        t.tx.send(EngineCmd::Quit).await.unwrap();
        let done = tokio::time::timeout(Duration::from_secs(20), hunt).await.unwrap().unwrap();
        assert_eq!(done.status, DoneStatus::Cancelled);
        assert!(gone(t.eng).await, "processes left after Quit: {:?}", marked(t.eng));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r11_reload_through_the_control_socket() {
        let mut s = Setup::new(QUIET, slow_per_host());
        s.interactive = true;
        s.scope = net24();
        let excluded = ScopeConfig { exclude: vec![ScopeEntry::parse(BOX).unwrap()], ..net24() };
        let (sup, t) = build(s, move |o| {
            o.control_socket = true;
            o.seeds = vec![rec(host(BOX), 0), rec(host("10.129.100.178"), 0)];
            o.reload = Some(ScopeReload::With(Arc::new(move || Ok((excluded.clone(), None)))));
        })
        .await;
        let sock = control::socket_path(&t.dir.path().join("data"), t.eng);
        let hunt = tokio::spawn(sup.run());
        let a = queued_id(&t, "quiet", BOX).await;
        wait_state(&t, a, LaneState::Running).await;
        for _ in 0..100 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        control::send_reload(&sock).await.unwrap();
        let ev = wait_state(&t, a, LaneState::Cancelled).await;
        assert!(matches!(&ev, EngineEvent::LaneState { reason, .. } if reason == "scope_downgrade"));
        let done = tokio::time::timeout(Duration::from_secs(20), hunt).await.unwrap().unwrap();
        assert_eq!(done.status, DoneStatus::Complete);
        assert!(!sock.exists(), "the socket is removed on exit");
    }
}

#[cfg(test)]
mod stealth_tests;
