//! One spawned lane instance. Lane tasks never decide gates, never ask questions and touch the DB
//! only through `StoreHandle`; the supervisor renders the argv and decides every gate first. A failed
//! run is diagnosed from stderr only: an automatic fix is retried once, a `Fix::Run` goes back as a
//! `Fix` approval. The process runs from this worker task, never from `spawn_blocking`.
use super::admission::PermitSet;
use super::{ferox, logon, pulse::Pulse, Classification, FixRequest, LaneOutcome, LaneState, ReadyInstance};
use crate::bootstrap;
use crate::diagnose::{self, Diagnosis};
use crate::event::OutputRing;
use crate::exec::child::{self, LaneDir, LaneDirState, SpawnSpec};
use crate::exec::procs::ProcRegistry;
use crate::fact::model::{Fact, FactKind, PortState, Proto, Severity, ShareAccess};
use crate::fact::store::{FactQuery, RunEnd, RunStart, StoreHandle, StoredFact};
use crate::fact::FactRecord;
use crate::install_coord::{Fix, InstallCoord, InstallError};
use crate::lane::model::{Lane, Mode};
use crate::lane::render::{self, Rendered};
use crate::lane::trigger;
use crate::net::gate::Gate;
use crate::parse::{self, Captured, ExitStatusKind, ParseCtx};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Resolves a tool binary to the path that runs (`tools::find` in production).
pub type ToolPathFn = Arc<dyn Fn(&str) -> Option<PathBuf> + Send + Sync>;

/// Runs one prepared process. Production: [`ChildRunner`] (`exec::child::run`); tests may plug in
/// a fake that writes a canned capture.
#[async_trait::async_trait]
pub trait Runner: Send + Sync {
    async fn run(&self, spec: SpawnSpec, ring: Arc<OutputRing>, procs: Arc<ProcRegistry>, cancel: CancellationToken) -> Captured;
}

/// The real spawner: process group, privilege drop then PDEATHSIG, capped capture.
pub struct ChildRunner;

#[async_trait::async_trait]
impl Runner for ChildRunner {
    async fn run(&self, spec: SpawnSpec, ring: Arc<OutputRing>, procs: Arc<ProcRegistry>, cancel: CancellationToken) -> Captured {
        child::run(spec, ring, procs, cancel).await
    }
}

/// What every lane task of one hunt shares.
pub struct TaskEnv {
    pub eng: i64,
    pub mode: Mode,
    pub store: StoreHandle,
    pub data_dir: PathBuf,
    pub procs: Arc<ProcRegistry>,
    pub install: &'static InstallCoord,
    pub runner: Arc<dyn Runner>,
    pub tool_path: ToolPathFn,
    /// beskar is root and drops lanes to `SUDO_UID`: `Fix::Elevate` may re-run a raw-socket lane
    /// as root
    pub can_elevate: bool,
    /// `--offline`: a missing tool stays missing, and no fix may install anything
    pub offline: bool,
    /// what tools that pick their own next address connect through
    pub gate: Gate,
    /// seconds of directory scans so far, by host: its sites share the time
    pub scans: Mutex<HashMap<String, f64>>,
    /// when this hunt began
    pub began: std::time::Instant,
    /// whether the seed answers at all, when somebody listens
    pub pulse: Option<Arc<Pulse>>,
}

/// The last lane that looks for open TCP ports.
const LAST_LOOK: &str = "tcp-sweep-fallback";

/// The reason of a sweep of a box that never said anything.
pub const NO_ANSWER: &str = "negative (no answer)";

/// The pulse of the box this lane looks for ports on. `None` for every other lane.
fn pulse_of<'a>(env: &'a TaskEnv, job: &LaneJob) -> Option<&'a Arc<Pulse>> {
    let Fact::Host(h) = &job.trigger.rec.fact else { return None };
    let sweep = job.lane.tags.iter().any(|t| t == "ports");
    env.pulse.as_ref().filter(|p| sweep && p.ip == h.ip.to_canonical())
}

/// The paths every tool has found so far on the site a job is about. Two names that show the same page are one
/// site, and the crawler may have read the other one.
async fn known_paths(env: &TaskEnv, job: &LaneJob) -> Vec<(String, Option<u16>)> {
    let Fact::WebRoot(own) = &job.trigger.rec.fact else { return Vec::new() };
    let of = |kind: FactKind| FactQuery { eng: env.eng, kinds: vec![kind], ..FactQuery::default() };
    let (Ok(roots), Ok(urls)) = (env.store.query_facts(of(FactKind::WebRoot)).await, env.store.query_facts(of(FactKind::Url)).await) else { return Vec::new() };
    let mut site = vec![own.base_url.clone()];
    site.extend(roots.into_iter().filter_map(|f| match f.rec.fact {
        Fact::WebRoot(w) if w.ip == own.ip && w.page.is_some() && w.page == own.page => Some(w.base_url),
        _ => None,
    }));
    urls.into_iter()
        .filter_map(|f| match f.rec.fact {
            Fact::Url(u) => site.iter().find_map(|b| u.url.strip_prefix(b.trim_end_matches('/'))).filter(|p| p.starts_with('/')).map(|p| (p.to_string(), u.status)),
            _ => None,
        })
        .collect()
}

/// How the reason of a lane that ran out of time starts.
pub const TIMEOUT_REASON: &str = "timeout after ";

/// Every start of a lane's tool, reruns included: a tool that needs the scope gate never runs without it.
async fn start_tool(env: &TaskEnv, job: &LaneJob, mut spec: SpawnSpec) -> Captured {
    match env.gate.wrap(&job.lane.tool, std::mem::take(&mut spec.argv)).await {
        Ok(argv) => spec.argv = argv,
        Err(e) => return child::failed(&spec, format!("scope gate: {}", e)),
    }
    // Some nuclei templates look the target's URL up as a name, at Google and Cloudflare. Its target is an
    // address, so it needs no DNS.
    if job.lane.tool == "nuclei" && !job.lane.needs_name_resolution && !spec.argv.iter().any(|a| a == "-r" || a == "-resolvers") {
        match spec.dir.prepare().and_then(|()| spec.dir.write_dead_resolver()) {
            Ok(p) => spec.argv.extend(["-r".into(), p.display().to_string()]),
            Err(e) => return child::failed(&spec, format!("no-dns.txt: {}", e)),
        }
    }
    env.runner.run(spec, job.ring.clone(), env.procs.clone(), job.cancel.clone()).await
}

/// One admitted instance, rendered, with its permits.
pub struct LaneJob {
    pub lane: Lane,
    pub leader: ReadyInstance,
    /// every `lane_runs` row this process runs for, leader first (a batch shares one run)
    pub member_ids: Vec<i64>,
    pub trigger: StoredFact,
    /// the bound facts in `requires` order, then the other batch members' triggers
    pub bound: Vec<StoredFact>,
    pub batch_inputs: Vec<String>,
    /// the subject shown in the pane and stored as the run's target
    pub subject: String,
    pub port: Option<u16>,
    pub proto: Option<Proto>,
    pub fingerprint: String,
    pub rendered: Rendered,
    pub keep_root: bool,
    pub sandbox: bool,
    /// an approved `Fix::Run` prerequisite (an install command), run before the lane
    pub prerun: Option<Vec<String>>,
    pub ring: Arc<OutputRing>,
    pub cancel: CancellationToken,
    pub permits: PermitSet,
}

/// Kinds that make a run a finding by themselves: `share` only with access of read or more.
pub fn is_high_value(f: &Fact) -> bool {
    match f {
        Fact::Share(s) => s.access >= ShareAccess::Read,
        other => matches!(
            other.kind(),
            FactKind::Cred | FactKind::Access | FactKind::Vuln | FactKind::Loot | FactKind::Misconfig | FactKind::User | FactKind::Handoff | FactKind::PasswordPolicy
        ),
    }
}

/// Classifies a clean run.
pub fn classify_run(lane: &Lane, facts: &[FactRecord]) -> Classification {
    let success = lane.success_when.as_ref().is_some_and(|p| facts.iter().any(|r| p.emitted.contains(&r.fact.kind()) && trigger::attrs_match(&p.attrs, &r.fact)));
    if success || facts.iter().any(|r| is_high_value(&r.fact)) {
        Classification::Finding
    } else if !facts.is_empty() {
        Classification::Info
    } else {
        Classification::Negative
    }
}

/// How loud a finding is, for `EngineEvent::Finding`.
pub fn severity_of(facts: &[FactRecord]) -> Severity {
    facts
        .iter()
        .map(|r| match &r.fact {
            Fact::Vuln(v) => v.severity.max(Severity::Low),
            Fact::Cred(_) | Fact::Handoff(_) => Severity::High,
            Fact::Access(_) | Fact::Loot(_) => Severity::Medium,
            Fact::Share(s) if s.access >= ShareAccess::Read => Severity::Medium,
            Fact::Misconfig(_) | Fact::User(_) => Severity::Low,
            Fact::PasswordPolicy(_) => Severity::Info,
            _ => Severity::Info,
        })
        .max()
        .unwrap_or(Severity::Info)
}

/// Whether a tool that crashed may run once more with the same argv. Loud only (stealth paid for its
/// packets already), and never a lane that logs in: a second run would spend login attempts that the
/// credential budget did not count. The logon guard fails closed on tools it does not know.
fn may_rerun_after_crash(job: &LaneJob, mode: Mode, argv: &[String]) -> bool {
    mode == Mode::Loud
        && !job.lane.tags.iter().any(|t| t == "default-creds")
        && render::cred_pairs(&job.lane, &job.trigger.rec.fact).is_none()
        && logon::logon(&job.lane, argv, job.port).is_none()
}

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Offline there's no better build to get.
async fn make_do(tool: &str) -> bool {
    let tool = tool.to_string();
    tokio::task::spawn_blocking(move || crate::tools::make_do(&tool)).await.unwrap_or(false)
}

fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

/// The argv with the tool's binary (and a graftcp wrapper in front of it) resolved to the paths
/// that run. Elements are replaced, never joined or split.
pub fn resolve_argv(lane: &Lane, argv: &[String], tool_path: &ToolPathFn) -> Vec<String> {
    let mut v = argv.to_vec();
    let bins: Vec<&str> = crate::tools::def_for(&lane.tool).map(|d| d.bins.to_vec()).unwrap_or_else(|| vec![lane.tool.as_str()]);
    let def = crate::tools::def_for(&lane.tool);
    let at = if v.first().map(|a| basename(a)) == Some("graftcp") {
        if let Some(p) = tool_path("graftcp") {
            v[0] = p.display().to_string();
        }
        v.iter().position(|a| bins.contains(&basename(a)))
    } else {
        Some(0)
    };
    if let Some(i) = at.filter(|i| *i < v.len()) {
        if !v[i].contains('/') {
            if let Some(p) = tool_path(&v[i]) {
                v[i] = p.display().to_string();
            }
        }
        if let Some(d) = def {
            crate::tools::fit::trim(d, &mut v, i);
        }
    }
    v
}

/// An approved `Fix::Run` command that installs something runs as root only for apt.
pub fn prerun_needs_root(argv: &[String]) -> bool {
    argv.first().is_some_and(|a| matches!(basename(a), "apt-get" | "apt" | "dpkg"))
}

struct Run<'a> {
    env: &'a TaskEnv,
    job: &'a LaneJob,
    dir: LaneDir,
    started: i64,
    t0: std::time::Instant,
    run_id: Option<i64>,
}

impl Run<'_> {
    fn state(&self, state: LaneState, reason: &str, facts: u32) {
        let st = LaneDirState {
            lane_run_id: self.job.leader.lane_run_id,
            lane: self.job.lane.id.clone(),
            subject: self.job.subject.clone(),
            state,
            reason: reason.to_string(),
            started: self.started,
            finished: (state != LaneState::Running).then(now_unix),
            lines: self.job.ring.generation(),
            facts,
        };
        if let Err(e) = self.dir.write_state(&st) {
            tracing::debug!(error = %e, "state.json for lane run {}", self.job.leader.lane_run_id);
        }
    }

    async fn close(&self, status: Classification, evidence: &str, exit: Option<i32>) {
        if let Some(run_id) = self.run_id {
            let end = RunEnd { status, evidence: evidence.to_string(), exit_code: exit, secs: self.t0.elapsed().as_secs_f64(), output_path: self.dir.root.display().to_string() };
            if let Err(e) = self.env.store.finish_run(run_id, end).await {
                tracing::warn!(error = %e, "finish_run #{}", run_id);
            }
        }
    }

    fn outcome(&self, state: LaneState, reason: impl Into<String>, facts: Vec<FactRecord>, fix: Option<FixRequest>) -> LaneOutcome {
        let reason = reason.into();
        self.state(state, &reason, facts.len() as u32);
        LaneOutcome { lane_run_id: self.job.leader.lane_run_id, state, reason, facts, fix }
    }
}

/// Run one lane instance to its outcome. Permits are held until it returns.
pub async fn run(env: Arc<TaskEnv>, job: LaneJob) -> LaneOutcome {
    let dir = LaneDir::new(&env.data_dir, env.eng, job.leader.lane_run_id);
    let mut r = Run { env: &env, job: &job, dir, started: now_unix(), t0: std::time::Instant::now(), run_id: None };
    if let Err(e) = r.dir.prepare() {
        return r.outcome(LaneState::Failed, format!("lane dir {}: {}", r.dir.root.display(), e), Vec::new(), None);
    }
    if let Err(e) = job.rendered.write_files() {
        return r.outcome(LaneState::Failed, format!("list files: {}", e), Vec::new(), None);
    }
    r.state(LaneState::Running, "", 0);

    if env.offline && !env.install.is_present(&job.lane.tool).await && !make_do(&job.lane.tool).await {
        return r.outcome(LaneState::ToolUnavailable, format!("offline: `{}` is not installed", job.lane.tool), Vec::new(), None);
    }
    // the tool, installed once when missing, guarded while it runs
    let mut guard = match bootstrap::ensure_tool(env.install, &job.lane.tool).await {
        Ok(g) => Some(g),
        Err(e) => {
            let why = match e {
                InstallError::NoRoute => format!("`{}` has no install route", job.lane.tool),
                other => format!("`{}`: {}", job.lane.tool, other),
            };
            return r.outcome(LaneState::ToolUnavailable, why, Vec::new(), None);
        }
    };
    let argv = resolve_argv(&job.lane, &job.rendered.argv, &env.tool_path);

    let start = RunStart {
        eng: env.eng,
        target: job.subject.clone(),
        port: job.port,
        proto: job.proto,
        lane_id: job.lane.id.clone(),
        lane_run_id: job.leader.lane_run_id,
        fingerprint: job.fingerprint.clone(),
        risk: job.lane.risk,
        mode: env.mode,
        parser: job.lane.parser.clone(),
        why: job.lane.why.clone(),
        argv: job.rendered.argv.clone(),
        started: r.started,
    };
    let run_id = match env.store.begin_run(start).await {
        Ok(id) => id,
        Err(e) => return r.outcome(LaneState::Failed, format!("store: {}", e), Vec::new(), None),
    };
    r.run_id = Some(run_id);
    if job.member_ids.len() > 1 {
        let ids = job.member_ids.clone();
        let res = env
            .store
            .write(move |c| {
                for id in &ids {
                    c.execute("UPDATE lane_runs SET run_id=?2 WHERE id=?1", rusqlite::params![id, run_id])?;
                }
                Ok(())
            })
            .await;
        if let Err(e) = res {
            tracing::warn!(error = %e, "batch members' run id");
        }
    }

    let mut spec = SpawnSpec {
        argv,
        engagement: env.eng,
        lane_run_id: job.leader.lane_run_id,
        dir: r.dir.clone(),
        keep_root: job.keep_root,
        sandbox: job.sandbox,
        cwd: None,
        env: Vec::new(),
        timeout: job.lane.timeout,
    };

    // an approved prerequisite fix (an install command), with its exact argv
    if let Some(pre) = &job.prerun {
        let mut pspec = spec.clone();
        pspec.argv = pre.clone();
        pspec.keep_root = prerun_needs_root(pre);
        pspec.sandbox = false;
        pspec.timeout = Duration::from_secs(600);
        let cap = env.runner.run(pspec, job.ring.clone(), env.procs.clone(), job.cancel.clone()).await;
        if cap.status == ExitStatusKind::Cancelled {
            r.close(Classification::Failed, "cancelled during the approved fix", None).await;
            return r.outcome(LaneState::Cancelled, "cancelled", Vec::new(), None);
        }
        if !(cap.status == ExitStatusKind::Exited && cap.exit == Some(0)) {
            let ev = diagnose::evidence(&cap);
            r.close(Classification::Failed, &format!("the approved fix failed: {}", ev), cap.exit).await;
            return r.outcome(LaneState::Failed, format!("the approved fix failed: {}", ev), Vec::new(), None);
        }
    }

    // a directory scan runs in pieces, sized to how fast the server is
    let scan_host = render::ip_of(&job.trigger.rec.fact).map(|ip| ip.to_string()).unwrap_or_else(|| job.subject.clone());
    let mut scan = match job.lane.tool.as_str() {
        "feroxbuster" => {
            let used = env.scans.lock().get(&scan_host).copied().unwrap_or(0.0);
            // the time it waited for the box doesn't count
            let at = env.pulse.as_ref().and_then(|p| p.up_for()).unwrap_or_else(|| env.began.elapsed());
            ferox::Scan::new(&spec.argv, &r.dir.root.join("files"), ferox::budget(used, at.as_secs_f64()))
        }
        _ => None,
    };
    if let Some(s) = scan.as_mut() {
        if let Some(argv) = s.next_run() {
            spec.argv = argv;
            spec.timeout = s.patience();
        }
    }

    let mut begun = std::time::Instant::now();
    let mut swept = tokio::time::Instant::now();
    let mut cap = start_tool(&env, &job, spec.clone()).await;
    let mut fixed: Option<String> = None;
    let mut crashed = false;
    loop {
        if cap.status == ExitStatusKind::Cancelled || job.cancel.is_cancelled() {
            r.close(Classification::Failed, "cancelled", cap.exit).await;
            return r.outcome(LaneState::Cancelled, "cancelled", Vec::new(), None);
        }
        let clean = cap.status == ExitStatusKind::Exited && cap.exit.is_some_and(|c| job.lane.ok_exit.contains(&c));
        // at its time limit a lane keeps what the tool had written, and a resume runs it again
        if clean || matches!(cap.status, ExitStatusKind::TimedOut | ExitStatusKind::TooBig) {
            break;
        }
        let ev = diagnose::evidence(&cap);
        // nmap's script engine dies on a segfault now and then, and it takes the whole
        // host's version scan with it
        if cap.status == ExitStatusKind::Signaled && !crashed && fixed.is_none() && may_rerun_after_crash(&job, env.mode, &spec.argv) {
            tracing::warn!(lane = %job.lane.id, "crashed, running it once more: {}", ev);
            crashed = true;
            cap = start_tool(&env, &job, spec.clone()).await;
            continue;
        }
        let what = match cap.status {
            ExitStatusKind::SpawnFailed => "did not start".to_string(),
            ExitStatusKind::Signaled if crashed => "killed by a signal twice".to_string(),
            ExitStatusKind::Signaled => "killed by a signal".to_string(),
            _ => format!("exit {}", cap.exit.map(|c| c.to_string()).unwrap_or_else(|| "?".into())),
        };
        let diagnosis = if fixed.is_none() { diagnose::diagnose_lane(&job.lane, &spec, &cap, env.can_elevate) } else { None };
        match diagnosis {
            // the tool answered "nothing known" (vulnx "No results"): a clean negative result, `empty` in
            // the summary, not a failure; nothing to parse
            Some(Diagnosis::Negative(why)) => {
                r.close(Classification::Negative, &why, cap.exit).await;
                return r.outcome(LaneState::Done, format!("negative ({})", why), Vec::new(), None);
            }
            Some(Diagnosis::Transient(why)) => {
                r.close(Classification::FailedTransient, &format!("{}: {}", what, why), cap.exit).await;
                return r.outcome(LaneState::FailedTransient, format!("{}: {}", what, why), Vec::new(), None);
            }
            Some(Diagnosis::Fix { fix, why }) if fix.is_automatic() => {
                if let Some((tool, plan)) = fix.install_plan() {
                    if env.offline {
                        let reason = format!("{} ({}); offline: `{}` is not installed or updated", what, why, tool);
                        r.close(Classification::Failed, &reason, cap.exit).await;
                        return r.outcome(LaneState::ToolUnavailable, reason, Vec::new(), None);
                    }
                    if let Fix::Replace { path, option, .. } = &fix {
                        crate::tools::fit::reject(path, option);
                    }
                    // an install waits for every guard on the tool, ours too
                    drop(guard.take());
                    let done = env.install.install(tool, plan).await;
                    guard = Some(env.install.use_tool(&job.lane.tool).await);
                    if let Err(e) = done {
                        let state = if matches!(fix, Fix::Install { .. }) { LaneState::ToolUnavailable } else { LaneState::Failed };
                        let reason = format!("{} ({}); the fix failed: {}", what, why, e);
                        r.close(Classification::Failed, &reason, cap.exit).await;
                        return r.outcome(state, reason, Vec::new(), None);
                    }
                }
                let mut retry = diagnose::retry_spec(&job.lane.tool, &spec, &fix);
                if matches!(fix, Fix::Replace { .. }) {
                    let argv = resolve_argv(&job.lane, &job.rendered.argv, &env.tool_path);
                    let argv = match scan.as_mut() {
                        Some(s) => s.refit(&argv),
                        None => argv,
                    };
                    // the same command again would fail the same way
                    retry = retry.filter(|r| r.argv != argv).map(|r| SpawnSpec { argv, ..r });
                }
                let Some(retry) = retry else {
                    let reason = format!("{} ({}); the fix does not apply to this run", what, why);
                    r.close(Classification::Failed, &reason, cap.exit).await;
                    return r.outcome(LaneState::Failed, reason, Vec::new(), None);
                };
                tracing::info!(lane = %job.lane.id, "automatic fix: {}", why);
                fixed = Some(why);
                begun = std::time::Instant::now();
                swept = tokio::time::Instant::now();
                spec = retry;
                cap = start_tool(&env, &job, spec.clone()).await;
                continue;
            }
            Some(Diagnosis::Fix { fix: Fix::Run { why, argv }, .. }) => {
                let reason = format!("{}: needs an approved fix ({})", what, why);
                r.close(Classification::Failed, &reason, cap.exit).await;
                return r.outcome(LaneState::WaitingApproval, reason, Vec::new(), Some(FixRequest { fix: Fix::Run { why, argv }, evidence: ev }));
            }
            Some(Diagnosis::Fix { fix: Fix::Advice(text), .. }) => {
                let reason = format!("{}: {}", what, text);
                r.close(Classification::Failed, &reason, cap.exit).await;
                return r.outcome(LaneState::Failed, reason, Vec::new(), None);
            }
            _ => {
                let state = if cap.status == ExitStatusKind::SpawnFailed && fixed.is_none() { LaneState::ToolUnavailable } else { LaneState::Failed };
                let mut reason = if ev.is_empty() { what.clone() } else { format!("{}: {}", what, ev.lines().last().unwrap_or("")) };
                if let Some(f) = &fixed {
                    reason = format!("{} (after the automatic fix: {})", reason, f);
                }
                r.close(Classification::Failed, &reason, cap.exit).await;
                return r.outcome(state, reason, Vec::new(), None);
            }
        }
    }

    // the rest of a directory scan. What it has found stands, whatever becomes of the later runs.
    let mut scan_note = None;
    if let Some(mut s) = scan {
        let (until, mut secs) = (r.t0 + job.lane.timeout, begun.elapsed().as_secs_f64());
        loop {
            let ended = s.ended(secs, cap.status == ExitStatusKind::TimedOut);
            for (path, status) in known_paths(&env, &job).await {
                s.hint(&path, status);
            }
            let left = until.saturating_duration_since(std::time::Instant::now());
            let next = if ended.is_ok() && !left.is_zero() { s.next_run() } else { None };
            let Some(argv) = next else {
                if let Err(e) = ended.and_then(|()| s.finish()) {
                    r.close(Classification::Failed, "the results of the scan", cap.exit).await;
                    return r.outcome(LaneState::Failed, format!("the results of the scan: {}", e), Vec::new(), None);
                }
                break;
            };
            let at = std::time::Instant::now();
            let more = start_tool(&env, &job, SpawnSpec { argv, timeout: s.patience().min(left), ..spec.clone() }).await;
            secs = at.elapsed().as_secs_f64();
            if more.status == ExitStatusKind::Cancelled || job.cancel.is_cancelled() {
                r.close(Classification::Failed, "cancelled", more.exit).await;
                return r.outcome(LaneState::Cancelled, "cancelled", Vec::new(), None);
            }
            if !matches!(more.status, ExitStatusKind::Exited | ExitStatusKind::TimedOut) || more.exit.is_some_and(|c| c != 0) {
                tracing::warn!(lane = %job.lane.id, "a later run of the scan: {}", diagnose::evidence(&more));
                let _ = s.finish();
                break;
            }
            cap.status = more.status;
        }
        (cap.status, cap.exit) = (ExitStatusKind::Exited, Some(0));
        cap.artifact_path = Some(s.output().to_path_buf()).filter(|p| p.is_file());
        *env.scans.lock().entry(scan_host).or_default() += s.spent();
        scan_note = s.note();
    }

    let Some(parser) = parse::registry().get(job.lane.parser.as_str()).copied() else {
        r.close(Classification::Failed, "unknown parser", cap.exit).await;
        return r.outcome(LaneState::Failed, format!("unknown parser `{}`", job.lane.parser), Vec::new(), None);
    };
    let pulse = pulse_of(&env, &job);
    let (mut facts, timed_out, too_big, exit) = loop {
        let (timed_out, too_big, exit) = (cap.status == ExitStatusKind::TimedOut, cap.status == ExitStatusKind::TooBig, cap.exit);
        // parse on the blocking pool: parsers stream large files and must not stall the runtime
        let (lane, trig, bound, inputs, mode) = (job.lane.clone(), job.trigger.clone(), job.bound.clone(), job.batch_inputs.clone(), env.mode);
        let parsed = tokio::task::spawn_blocking(move || {
            let ctx = ParseCtx { lane: &lane, trigger: &trig, bound: &bound, mode, run_id, batch_inputs: &inputs };
            parser.parse(&ctx, &cap)
        })
        .await;
        let facts = match parsed {
            Ok(f) => f,
            Err(e) => {
                r.close(Classification::Failed, "parser panicked", exit).await;
                return r.outcome(LaneState::Failed, format!("parser `{}` failed: {}", job.lane.parser, e), Vec::new(), None);
            }
        };
        let end = (facts, timed_out, too_big, exit);
        let Some(p) = pulse else { break end };
        if end.0.iter().any(|f| matches!(&f.fact, Fact::Port(p) if p.state == PortState::Open)) {
            p.heard();
            break end;
        }
        // no port: the box may be off or still starting, and then this sweep counts for nothing
        if timed_out || !p.again(swept, job.lane.id == LAST_LOOK, &job.cancel).await {
            break end;
        }
        swept = tokio::time::Instant::now();
        let more = start_tool(&env, &job, spec.clone()).await;
        let clean = more.status == ExitStatusKind::Exited && more.exit.is_some_and(|c| job.lane.ok_exit.contains(&c));
        if !clean && !job.cancel.is_cancelled() {
            let ev = diagnose::evidence(&more);
            r.close(Classification::Failed, &ev, more.exit).await;
            return r.outcome(LaneState::Failed, format!("scanning again: {}", ev.lines().last().unwrap_or("")), Vec::new(), None);
        }
        cap = more;
    };
    if pulse.is_some() && facts.is_empty() && job.cancel.is_cancelled() {
        r.close(Classification::Failed, "cancelled", exit).await;
        return r.outcome(LaneState::Cancelled, "cancelled", Vec::new(), None);
    }
    for f in &mut facts {
        if f.prov.run_id.is_none() {
            f.prov.run_id = Some(run_id);
        }
        if f.prov.lane_id.is_empty() {
            f.prov.lane_id = job.lane.id.clone();
        }
    }
    let evidence = evidence_line(&facts);
    if timed_out {
        let what = format!("{}{}s", TIMEOUT_REASON, job.lane.timeout.as_secs());
        r.close(Classification::Timeout, &format!("{}; {}", what, evidence), exit).await;
        return r.outcome(LaneState::Cancelled, what, facts, None);
    }
    let class = classify_run(&job.lane, &facts);
    r.close(class, &evidence, exit).await;
    let hits = crate::commands::lessons::lesson_hits(&job.trigger.rec.fact, &job.lane.id, class, &job.subject, &evidence);
    for h in hits {
        if let Err(e) = env.store.bump_lesson(h).await {
            tracing::debug!(error = %e, "lesson");
        }
    }
    let mut reason: &'static str = class.into();
    if facts.is_empty() && pulse.is_some_and(|p| p.never_answered()) {
        reason = NO_ANSWER;
    }
    let reason = match &fixed {
        Some(f) => format!("{} (after the automatic fix: {})", reason, f),
        None => reason.to_string(),
    };
    let reason = match scan_note {
        Some(n) => format!("{} ({})", reason, n),
        None => reason,
    };
    let reason = if too_big { format!("{} (stopped at the download limit)", reason) } else { reason };
    r.outcome(LaneState::Done, reason, facts, None)
}

/// The run's evidence line: the first few high-value facts' evidence, else the first fact's.
fn evidence_line(facts: &[FactRecord]) -> String {
    let mut v: Vec<&str> = facts.iter().filter(|r| is_high_value(&r.fact)).map(|r| r.prov.evidence.as_str()).filter(|e| !e.is_empty()).take(3).collect();
    if v.is_empty() {
        v = facts.iter().map(|r| r.prov.evidence.as_str()).filter(|e| !e.is_empty()).take(1).collect();
    }
    let s = v.join(" | ");
    if facts.is_empty() {
        "nothing found".into()
    } else if s.is_empty() {
        format!("{} facts", facts.len())
    } else {
        s
    }
}

/// The classification a finished lane's `reason` starts with (`finding`, `info`, `negative`).
pub fn class_of_reason(reason: &str) -> Option<Classification> {
    let head = reason.split([' ', ':']).next().unwrap_or("");
    head.parse::<Classification>().ok()
}

/// The lane directory a lane run writes.
pub fn lane_dir(data_dir: &Path, eng: i64, lane_run_id: i64) -> LaneDir {
    LaneDir::new(data_dir, eng, lane_run_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fact::model::*;
    use crate::fact::Provenance;
    use crate::lane::loader::load_str;
    use std::net::IpAddr;

    fn rec(f: Fact) -> FactRecord {
        FactRecord { fact: f, prov: Provenance::default(), confidence: Confidence::Observed, depth: 0, scope: ScopeStatus::PendingApproval }
    }

    fn ip() -> IpAddr {
        "10.0.0.5".parse().unwrap()
    }

    fn share(access: ShareAccess) -> Fact {
        Fact::Share(Share { ip: ip(), proto: ShareProto::Smb, name: "Public".into(), share_type: None, comment: None, access, via: None, entries_sample: vec![], entry_count: None })
    }

    const LANE: &str = r#"
[[lane]]
id = "smb-share-ls"
why = "list a share"
when = { fact = "share", attrs = [ { attr = "proto", eq = "smb" } ] }
modes = ["loud"]
tool = "smbclient"
cmd = ["smbclient", "{share_auth}", "//{host}/{share}", "-c", "ls"]
parser = "smbclient_ls"
emits = ["share"]
success_when = { emitted = ["share"], attr = "access", in = ["read", "read_write"] }
"#;

    #[test]
    fn classification_follows_the_table() {
        let set = load_str(LANE).unwrap();
        let lane = &set.lanes[0];
        assert_eq!(classify_run(lane, &[]), Classification::Negative);
        assert_eq!(classify_run(lane, &[rec(share(ShareAccess::Listed))]), Classification::Info, "a listed share is not a finding");
        assert_eq!(classify_run(lane, &[rec(share(ShareAccess::Read))]), Classification::Finding);
        let mut plain = lane.clone();
        plain.success_when = None;
        let cred = Fact::Cred(Cred { ip: ip(), service: None, principal: "admin".into(), secret: "x".into(), kind: CredKind::Password });
        assert_eq!(classify_run(&plain, &[rec(Fact::Host(Host { ip: ip(), provider: None, cdn: false })), rec(cred.clone())]), Classification::Finding);
        assert_eq!(severity_of(&[rec(cred), rec(share(ShareAccess::Read))]), Severity::High);
        assert_eq!(class_of_reason("finding (after the automatic fix: x)"), Some(Classification::Finding));
        assert_eq!(class_of_reason("negative"), Some(Classification::Negative));
        assert_eq!(class_of_reason("exit 1: boom"), None);
    }

    #[test]
    fn argv_resolution_replaces_whole_elements() {
        let set = load_str(LANE).unwrap();
        let lane = &set.lanes[0];
        let tp: ToolPathFn = Arc::new(|b: &str| Some(PathBuf::from(format!("/opt/fake/{}", b))));
        let argv: Vec<String> = ["smbclient", "-N", "//10.0.0.5/Public Share", "-c", "ls"].iter().map(|s| s.to_string()).collect();
        let out = resolve_argv(lane, &argv, &tp);
        assert_eq!(out[0], "/opt/fake/smbclient");
        assert_eq!(&out[1..], &argv[1..]);
        let wrapped: Vec<String> = ["graftcp", "--select_proxy_mode", "only_socks5", "--socks5", "127.0.0.1:9050", "smbclient", "-N"].iter().map(|s| s.to_string()).collect();
        let out = resolve_argv(lane, &wrapped, &tp);
        assert_eq!((out[0].as_str(), out[5].as_str()), ("/opt/fake/graftcp", "/opt/fake/smbclient"));
        assert!(prerun_needs_root(&["apt-get".into(), "install".into()]));
        assert!(!prerun_needs_root(&["pipx".into(), "inject".into()]));
    }
}
