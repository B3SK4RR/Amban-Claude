//! Boot self-heal: check each tool for updates; on failure diagnose and retry with a catalog fix, then
//! clone the tool's repo, then skip and keep the old one. Updates go through the install coordinator, so
//! a busy tool is skipped. The unattended 24 h pass runs on a detached thread, never blocks a hunt, never
//! installs on-demand tools, never runs release or source routes as root, and checks for a beskar update.
use crate::diagnose::{self, Diagnosis, End, Failure, RunClass};
use crate::event::{EngineEvent, EventSink};
use crate::exec;
use crate::install_coord::{self as ic, Fix, InstallCoord, InstallError, InstallPlan, InstallPolicy, TryUpdate};
use crate::out::{Ask, AskKind, Kind, Out};
use crate::tools::{self, Route, ToolDef};
use crate::update::{self, UpdateError, UpdateInfo};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default cadence: a full version-update pass runs at most once per this many seconds.
/// Missing tools are checked every call (no network); updating and installing only happen
/// this often, or when `--heal` forces it.
pub const DEFAULT_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// `install.log` outcome of a fix heal skipped because it needs an approval. `beskar doctor` lists
/// these lines (`commands::doctor::SKIPPED_FIX_OUTCOME`, the same string); `cmd` holds the suggested
/// command and `stderr_tail` the reason.
pub const NEEDS_APPROVAL: &str = "needs_approval";

/// Hard wall-clock budget for one heal pass. Checked between tools (and between the extra DB
/// refreshers), never mid-command. A stuck command is still bounded by its own `exec::run` timeout.
const BUDGET_SECS: u64 = 180;
/// The same for `beskar doctor --heal`, where somebody asked for the whole pass and is watching.
const ATTENDED_BUDGET_SECS: u64 = 1800;

// ---------------------------------------------------------------------------------------------
// cadence state
// ---------------------------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct HealState {
    last_heal: u64,
}

fn state_path() -> PathBuf {
    tools::data_dir().join("heal_state.json")
}

fn read_state() -> HealState {
    std::fs::read_to_string(state_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn write_state(st: &HealState) {
    let path = state_path();
    if let Some(p) = path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    if let Ok(s) = serde_json::to_string(st) {
        let _ = std::fs::write(path, s);
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Pure so cadence logic is unit-testable without touching the real data dir.
fn due(last_heal: u64, now: u64, interval_secs: u64) -> bool {
    now.saturating_sub(last_heal) >= interval_secs
}

/// Is a full pass due right now, per the on-disk `last_heal` timestamp? Cheap: one file read.
pub fn is_due(interval_secs: u64) -> bool {
    due(read_state().last_heal, now_secs(), interval_secs)
}

fn mark_healed() {
    write_state(&HealState { last_heal: now_secs() });
}

// ---------------------------------------------------------------------------------------------
// decision table: present/missing/outdated -> action
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolState {
    Missing,
    Outdated,
    Current,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Noop,
    Install,
    Update,
}

/// The decision table in one place, independent of how a tool's state was determined.
/// [`bring_up_to_date`] makes the same branch against live state: missing installs through the
/// catalog routes, present runs the update command of the route it was installed with.
pub fn decide(state: ToolState) -> Action {
    match state {
        ToolState::Missing => Action::Install,
        ToolState::Outdated => Action::Update,
        ToolState::Current => Action::Noop,
    }
}

// ---------------------------------------------------------------------------------------------
// mockable command execution, so tests never touch the network
// ---------------------------------------------------------------------------------------------

/// One command outcome, trimmed to what the decision logic needs. `Executor` is the seam tests
/// hook into: `RealExecutor` shells out via `exec::run` (and logs to the install log); tests
/// supply a scripted `Executor` with canned outcomes, so the failure, diagnose, retry, fallback,
/// skip order is provable with no real installs or network calls.
pub struct CmdOutcome {
    pub ok: bool,
    pub out: String,
    pub err: String,
    pub code: Option<i32>,
    pub timed_out: bool,
    pub spawn_err: Option<String>,
}

impl CmdOutcome {
    pub fn success() -> Self {
        CmdOutcome { ok: true, out: String::new(), err: String::new(), code: Some(0), timed_out: false, spawn_err: None }
    }
    pub fn failed(err: &str) -> Self {
        CmdOutcome { ok: false, out: String::new(), err: err.to_string(), code: Some(1), timed_out: false, spawn_err: None }
    }
}

pub trait Executor {
    /// Run `argv` (argv[0] is the program), time-boxed to `timeout_s`, labeled `label` for logs.
    fn run(&mut self, argv: &[String], timeout_s: u64, label: &str) -> CmdOutcome;

    /// [`run`](Self::run) as the invoking user in a root hunt: every non-apt install or update
    /// command. Mocks that don't care inherit `run`.
    fn run_as_user(&mut self, argv: &[String], timeout_s: u64, label: &str) -> CmdOutcome {
        self.run(argv, timeout_s, label)
    }

    /// One `install.log` line per attempt. Tests override it, so they never write the real log.
    fn log(&mut self, tool: &str, method: &str, cmd: &str, code: Option<i32>, outcome: &str, stderr_tail: &str) {
        tools::log_heal_attempt(tool, method, cmd, code, outcome, stderr_tail);
    }
}

/// The production executor: shells out for real via `exec::run`, time-boxed, and appends one
/// line to the install log per attempt (reusing the same log the normal install path writes to,
/// so `beskar doctor --log` shows heal activity too).
pub struct RealExecutor<'a> {
    pub out: &'a Out,
}

impl<'a> Executor for RealExecutor<'a> {
    fn run(&mut self, argv: &[String], timeout_s: u64, label: &str) -> CmdOutcome {
        self.exec(argv, timeout_s, label, false)
    }

    fn run_as_user(&mut self, argv: &[String], timeout_s: u64, label: &str) -> CmdOutcome {
        self.exec(argv, timeout_s, label, true)
    }
}

impl RealExecutor<'_> {
    fn exec(&mut self, argv: &[String], timeout_s: u64, label: &str, as_user: bool) -> CmdOutcome {
        if argv.is_empty() {
            return CmdOutcome::failed("empty command");
        }
        let res = tools::run_install_cmd(argv, timeout_s, label, self.out, as_user);
        tools::forget();
        match res.status {
            exec::ExecStatus::Done if res.code == Some(0) => CmdOutcome { ok: true, out: res.out, err: res.err, code: res.code, timed_out: false, spawn_err: None },
            exec::ExecStatus::Done => CmdOutcome { ok: false, out: res.out, err: res.err, code: res.code, timed_out: false, spawn_err: None },
            exec::ExecStatus::Timeout => CmdOutcome { ok: false, out: res.out, err: res.err, code: res.code, timed_out: true, spawn_err: None },
            exec::ExecStatus::Cancelled => CmdOutcome { ok: false, out: res.out, err: res.err, code: res.code, timed_out: false, spawn_err: None },
            exec::ExecStatus::SpawnFail(e) => CmdOutcome { ok: false, out: res.out, err: res.err, code: None, timed_out: false, spawn_err: Some(e) },
        }
    }
}

// ---------------------------------------------------------------------------------------------
// failure chain: diagnose, retry, fallback, skip; one tool and one command at a time
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepResult {
    /// worked on the first try
    SucceededDirect,
    /// first try failed, diagnosed, retried with an automatic catalog fix, that worked
    SucceededAfterRetry,
    /// everything above failed, fell through to the last-resort route, that worked
    SucceededViaFallback,
    /// nothing worked, and why the first try didn't: keep whatever was there (or stay absent) and move on
    Skipped(String),
}

/// One attempt of the full chain for a single command: run it; on failure diagnose (stderr only)
/// and retry once with an **automatic catalog fix** (`InstallDep` from the tool's allowlist, or a
/// typed `Edit`); a fix that needs an approval is logged `needs_approval` and never run; if it
/// fails again, try `fallback`, else skip. Never panics. `as_user`: the command, its retry and
/// its fallback run as the invoking user in a root hunt (`tools::route_as_user`).
#[allow(clippy::too_many_arguments)]
pub fn run_chain<E: Executor>(
    exec: &mut E,
    tool: &str,
    argv: &[String],
    label: &str,
    as_user: bool,
    timeout_s: u64,
    fallback: Option<(&[String], &str)>,
    out: &Out,
) -> StepResult {
    let go = |exec: &mut E, a: &[String], t: u64, l: &str| if as_user { exec.run_as_user(a, t, l) } else { exec.run(a, t, l) };
    let primary = go(exec, argv, timeout_s, label);
    if primary.ok {
        exec.log(tool, label, &argv.join(" "), primary.code, "success", &tail(&primary.err));
        return StepResult::SucceededDirect;
    }
    exec.log(tool, label, &argv.join(" "), primary.code, outcome_str(&primary), &tail(&primary.err));

    // stderr only: stdout is never read
    let stderr = primary.spawn_err.clone().unwrap_or_else(|| primary.err.clone());
    let end = if primary.spawn_err.is_some() {
        End::SpawnFailed
    } else if primary.timed_out {
        End::TimedOut
    } else {
        End::Exited(primary.code)
    };
    let failure = Failure { tool, argv, stderr_tail: &stderr, end, class: RunClass::Heal, ran_as_root: crate::sys::is_root(), can_elevate: false };
    let retry_with: Option<(Vec<String>, String)> = match diagnose::diagnose_failure(&failure, &diagnose::HostProbe) {
        Some(Diagnosis::Fix { fix, why }) => match fix {
            Fix::InstallDep { tool: t, package, manager } => {
                out.log(Kind::Fix, 2, &format!("self-heal: {} — installing it from the catalog, then retrying", why));
                let fix_argv = diagnose::dep_argv(t, package, manager, crate::sys::is_root());
                let fix_res = if tools::manager_as_user(manager) { exec.run_as_user(&fix_argv, timeout_s, "self-heal fix") } else { exec.run(&fix_argv, timeout_s, "self-heal fix") };
                exec.log(tool, "self-heal fix", &fix_argv.join(" "), fix_res.code, if fix_res.ok { "success" } else { outcome_str(&fix_res) }, &tail(&fix_res.err));
                Some((argv.to_vec(), argv.join(" ")))
            }
            Fix::Edit(edits) => match diagnose::apply_edits(tool, argv, &edits) {
                Ok(ed) => {
                    out.log(Kind::Fix, 2, &format!("self-heal: {} — retrying with the edited command", why));
                    let cmd = ed.command();
                    let shown = cmd.join(" ");
                    Some((cmd, shown))
                }
                Err(e) => {
                    out.log(Kind::Meh, 2, &format!("self-heal: `{}` — fix refused: {}", tool, e));
                    None
                }
            },
            // the caller goes through the tool's routes itself
            Fix::Replace { .. } => None,
            Fix::Install { tool: missing } => {
                out.log(Kind::Meh, 2, &format!("self-heal: `{}` is blocked on missing `{}` - no automated fetch mid-retry, falling through", tool, missing));
                None
            }
            Fix::Elevate => {
                // unreachable for heal runs (RunClass::Heal never elevates); kept explicit
                out.log(Kind::Meh, 2, &format!("self-heal: `{}` — {}; heal never elevates", tool, why));
                None
            }
            Fix::Run { why, argv: fix_argv } => {
                // heal is unattended, so a fix that is not from the catalog is
                // skipped and logged for `beskar doctor`, never run.
                out.log(Kind::Meh, 2, &format!("self-heal: `{}` needs approval: {} ({}) - skipped, never run by heal", tool, why, fix_argv.join(" ")));
                exec.log(tool, "needs approval", &fix_argv.join(" "), None, NEEDS_APPROVAL, &why);
                None
            }
            // written for lanes that talk to a target; the caller shows the error itself
            Fix::Advice(_) => None,
        },
        Some(Diagnosis::Transient(why)) => {
            out.log(Kind::Meh, 2, &format!("self-heal: `{}` — {}; the next pass tries again", tool, why));
            None
        }
        // the tool ran and answered "nothing known"; there is nothing to fix or retry
        Some(Diagnosis::Negative(why)) => {
            out.log(Kind::Info, 2, &format!("self-heal: `{}` — {}", tool, why));
            None
        }
        None => None,
    };
    if let Some((retry_argv, shown)) = retry_with {
        let retry = go(exec, &retry_argv, timeout_s, label);
        if retry.ok {
            exec.log(tool, label, &shown, retry.code, "success", &tail(&retry.err));
            return StepResult::SucceededAfterRetry;
        }
        exec.log(tool, label, &shown, retry.code, outcome_str(&retry), &tail(&retry.err));
    }

    // last resort
    if let Some((fargv, flabel)) = fallback {
        out.log(Kind::Info, 2, &format!("self-heal: `{}` — last resort, {}", tool, flabel));
        let fres = go(exec, fargv, timeout_s.max(300), flabel);
        if fres.ok {
            exec.log(tool, flabel, &fargv.join(" "), fres.code, "success", &tail(&fres.err));
            return StepResult::SucceededViaFallback;
        }
        exec.log(tool, flabel, &fargv.join(" "), fres.code, outcome_str(&fres), &tail(&fres.err));
    }

    exec.log(tool, "-", "-", None, "skipped_using_old", "");
    StepResult::Skipped(if primary.timed_out { format!("no answer in {}s", timeout_s) } else { ic::tail(&stderr, 1) })
}

fn outcome_str(c: &CmdOutcome) -> &'static str {
    if c.timed_out {
        "timeout"
    } else if c.spawn_err.is_some() {
        "spawn_error"
    } else {
        "failed"
    }
}

fn tail(s: &str) -> String {
    ic::tail(s, 6)
}

// ---------------------------------------------------------------------------------------------
// per-tool update command: the route the tool was installed with
// ---------------------------------------------------------------------------------------------

/// The catalog route a present tool was installed with, from where its binary lives (canonical
/// path). `None`: installed some other way (`/opt`, `/usr/local`, someone else's pipx), which heal leaves
/// alone. Every route but apt installs under `home`.
pub fn installed_route(d: &ToolDef, home: &Path, path: &str) -> Option<Route> {
    let routes = tools::routes(d);
    let has = |r: Route| routes.contains(&r);
    let system = ["/usr/", "/bin/", "/sbin/"].iter().any(|p| path.starts_with(p)) && !path.starts_with("/usr/local/");
    if system && has(Route::Apt) {
        return Some(Route::Apt);
    }
    if !Path::new(path).starts_with(home) {
        return None;
    }
    if path.contains("/.pdtm/") && has(Route::Pdtm) {
        return Some(Route::Pdtm);
    }
    if path.contains("/pipx/venvs/") && has(Route::Pipx) {
        return Some(Route::Pipx);
    }
    if path.contains("/go/bin/") && has(Route::Go) {
        return Some(Route::Go);
    }
    if path.contains("/.cargo/bin/") && has(Route::Cargo) {
        return Some(Route::Cargo);
    }
    if path.contains("/.local/bin/") {
        return [Route::Pipx, Route::Release, Route::Source].into_iter().find(|r| has(*r));
    }
    None
}

/// The update command for a tool installed through `route`. Release binaries have none
/// ([`tools::update_release`]), and source builds stay as they are.
pub fn update_argv(d: &ToolDef, route: Route, root: bool, which: &dyn Fn(&str) -> Option<PathBuf>) -> Option<(Vec<String>, String)> {
    let path = |bin: &str| which(bin).map(|p| p.display().to_string());
    match route {
        Route::Apt if !d.apt.is_empty() => {
            if !root && which("sudo").is_none() {
                return None;
            }
            Some((ic::privileged(root, &["apt-get", "install", "--only-upgrade", "-y", "-qq", d.apt]), format!("apt-get install --only-upgrade {}", d.apt)))
        }
        Route::Pdtm => Some((vec![path("pdtm")?, "-update".into(), d.name.into(), "-disable-update-check".into(), "-no-color".into()], format!("pdtm -update {}", d.name))),
        Route::Go if !d.go.is_empty() => Some((vec![path("go")?, "install".into(), d.go.into()], format!("go install {}", d.go))),
        Route::Pipx if !d.pipx.is_empty() => {
            let venv = if d.pipx.contains(['/', ':', '+']) { d.name } else { d.pipx };
            Some((vec![path("pipx")?, "upgrade".into(), venv.into()], format!("pipx upgrade {}", venv)))
        }
        Route::Cargo if !d.cargo.is_empty() => Some((vec![path("cargo")?, "install".into(), d.cargo.into()], format!("cargo install {}", d.cargo))),
        _ => None,
    }
}

/// The real installer's `update` (called by the coordinator with the tool's write guard and the
/// package-manager mutex held): missing → install through the catalog routes the policy allows;
/// present → the update command of the route it was installed with, through [`run_chain`].
pub(crate) fn bring_up_to_date(d: &'static ToolDef, policy: InstallPolicy, out: &Out, apt_updated: &AtomicBool) -> Result<(), InstallError> {
    tools::forget();
    let Some(path) = tools::find(d.name) else {
        return ic::install_routes(d, policy, out, apt_updated);
    };
    let root = crate::sys::is_root();
    let canon = std::fs::canonicalize(&path).unwrap_or(path);
    let shown = canon.display().to_string();
    let Some(route) = installed_route(d, &tools::home(), &shown) else {
        tools::log_heal_attempt(d.name, "-", &shown, None, "left_alone", "installed outside the catalog routes");
        return Ok(());
    };
    if route == Route::Release && policy.allows(route, root) {
        return tools::update_release(d, out).map_err(InstallError::Failed);
    }
    let Some((argv, label)) = update_argv(d, route, root, &|b| tools::find(b)) else {
        tools::log_heal_attempt(d.name, &format!("{:?}", route), &shown, None, "left_alone", "no update command for this route");
        return Ok(());
    };
    let mut rx = RealExecutor { out };
    match run_chain(&mut rx, d.name, &argv, &label, tools::route_as_user(route), 120, None, out) {
        StepResult::Skipped(why) => Err(InstallError::Failed(format!("{}: {}", label, why))),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------------------------
// the full pass
// ---------------------------------------------------------------------------------------------

/// The whole catalog, with pdtm first: other tools install through it.
fn heal_targets() -> Vec<&'static ToolDef> {
    let mut v: Vec<_> = tools::CATALOG.iter().collect();
    v.sort_by_key(|d| d.name != "pdtm");
    v
}

/// How one heal pass behaves.
#[derive(Clone, Copy, Debug)]
pub struct HealOpts {
    pub policy: InstallPolicy,
    pub budget: Duration,
    /// ask before installing a missing tool (attended, without `--yes`)
    pub ask_before_install: bool,
    /// run `update::check()` once at the end of the pass
    pub check_update: bool,
}

impl HealOpts {
    /// The 24 h background pass: no on-demand tools, no release/source route as root, no
    /// prompts; it also checks for a beskar update.
    pub fn unattended() -> HealOpts {
        HealOpts { policy: InstallPolicy::UNATTENDED_HEAL, budget: Duration::from_secs(BUDGET_SECS), ask_before_install: false, check_update: true }
    }

    /// `beskar doctor --heal`: the operator is watching.
    pub fn attended(yes: bool) -> HealOpts {
        HealOpts { policy: InstallPolicy::ATTENDED_HEAL, budget: Duration::from_secs(ATTENDED_BUDGET_SECS), ask_before_install: !yes, check_update: false }
    }
}

/// What one pass did.
#[derive(Clone, Debug, Default)]
pub struct HealReport {
    /// installed or brought up to date (or left alone on purpose; `install.log` says which)
    pub updated: Vec<&'static str>,
    /// a lane was using it (or the package manager was busy): skipped, never touched
    pub busy: Vec<&'static str>,
    /// on-demand tools no lane has needed yet
    pub on_demand: Vec<&'static str>,
    /// the operator said no
    pub declined: Vec<&'static str>,
    pub failed: Vec<(&'static str, String)>,
    /// the budget ran out before every tool was visited
    pub stopped_early: bool,
    /// a newer beskar commit, from the daily `update::check()`
    pub update: Option<UpdateInfo>,
}

impl HealReport {
    /// `UpdateAvailable` for the engine to emit.
    pub fn update_event(&self) -> Option<EngineEvent> {
        self.update.as_ref().map(UpdateInfo::to_event)
    }
}

/// One pass over `targets` through the coordinator. Pure orchestration: every install and update
/// is the coordinator's installer, so tests drive it with a fake one.
pub fn heal_pass(coord: &InstallCoord, targets: &[&'static ToolDef], opts: HealOpts, out: &Out) -> HealReport {
    let start = Instant::now();
    let mut rep = HealReport::default();
    for (i, d) in targets.iter().enumerate() {
        if start.elapsed() >= opts.budget {
            rep.stopped_early = true;
            out.log(Kind::Warn, 1, &format!("self-heal: hit its {}s time box after {} tool(s), stopping early for this pass", opts.budget.as_secs(), i));
            break;
        }
        // an on-demand tool is fetched by the first lane that needs it, and from then on kept up to date
        let mut policy = opts.policy;
        if !policy.allows_tool(d.name) {
            if !coord.present(d.name) {
                rep.on_demand.push(d.name);
                continue;
            }
            policy.skip_on_demand = false;
        }
        if opts.ask_before_install && !coord.present(d.name) {
            let go = out.ask(Ask {
                kind: AskKind::Install,
                title: format!("fetch `{}`", d.name),
                why: "self-heal: missing tool".into(),
                cmd: tools::methods_for(d.name).into_iter().map(|m| m.label).collect::<Vec<_>>().join("  →  then  "),
                risk: "safe".into(),
            });
            if !go {
                tools::log_heal_attempt(d.name, "-", "-", None, "declined", "");
                rep.declined.push(d.name);
                continue;
            }
        }
        match coord.try_update_with(d.name, InstallPlan::Tool, policy) {
            TryUpdate::Updated => rep.updated.push(d.name),
            TryUpdate::Busy => {
                out.log(Kind::Skip, 2, &format!("self-heal: `{}` is in use by a lane, skipped this pass", d.name));
                rep.busy.push(d.name);
            }
            TryUpdate::Failed(e) => {
                out.log(Kind::Meh, 2, &format!("self-heal: `{}` — {}", d.name, e));
                rep.failed.push((d.name, e));
            }
        }
    }
    rep
}

/// One `update::check()`. Never installs. Up to date, or not installed through install.sh gives
/// `None`; other errors are logged and give `None`.
pub fn daily_update_check(check: impl FnOnce() -> Result<Option<UpdateInfo>, UpdateError>, out: &Out) -> Option<UpdateInfo> {
    match check() {
        Ok(Some(info)) => {
            out.log(Kind::Info, 1, &format!("beskar update available: {} → {} ({} commit(s)); run `beskar update`", update::short(&info.current), update::short(&info.latest), info.changelog.len()));
            Some(info)
        }
        Ok(None) | Err(UpdateError::NotInstalled) => None,
        Err(e) => {
            out.log(Kind::Meh, 1, &format!("beskar update check: {}", e));
            None
        }
    }
}

pub async fn emit_update(rep: &HealReport, sink: &dyn EventSink) -> bool {
    match rep.update_event() {
        Some(ev) => {
            sink.emit(ev).await;
            true
        }
        None => false,
    }
}

/// A full pass: every catalog tool, the DB refreshers, the update check when `opts` asks for it,
/// then the cadence stamp.
pub fn self_heal_with(coord: &InstallCoord, opts: HealOpts, out: &Out) -> HealReport {
    let start = Instant::now();
    out.log(Kind::Info, 1, "self-heal: checking every tool");
    let mut rep = heal_pass(coord, &heal_targets(), opts, out);
    refresh_dbs(coord, out, start, opts.budget);
    if opts.check_update {
        rep.update = daily_update_check(update::check, out);
        if let Some(info) = &rep.update {
            // the legacy engine has no event sink: `beskar doctor --log` shows it instead
            tools::log_heal_attempt("beskar", "update --check", "beskar update --check", None, "update_available", &info.changelog.join("\n"));
        }
    }
    mark_healed();
    out.log(Kind::Win, 1, "self-heal: done");
    rep
}

/// `beskar doctor --heal`: an attended pass with its own (verbose) coordinator, asking before an
/// install unless `yes`.
pub fn self_heal(out: &Out, yes: bool) -> HealReport {
    let coord = InstallCoord::with_installer(Arc::new(ic::RealInstaller::new(out.clone())));
    let rep = self_heal_with(&coord, HealOpts::attended(yes), out);
    if !rep.on_demand.is_empty() {
        out.log(Kind::Meh, 1, &format!("fetched later, when a lane needs them: {}", rep.on_demand.join(", ")));
    }
    rep
}

/// What keeps exploit-db and the nuclei templates fresh: tool, log label, commands, run as the user?
/// Never `searchsploit -u`: it also installs `exploitdb-papers`, 2.9 GB of PDFs nothing here reads.
fn db_refreshers(root: bool) -> [(&'static str, &'static str, Vec<Vec<String>>, bool); 2] {
    let apt = |args: &[&str]| ic::privileged(root, &[&["env", "DEBIAN_FRONTEND=noninteractive", "apt-get"], args].concat());
    [
        ("searchsploit", "exploit-db refresh", vec![apt(&["update", "-qq"]), apt(&["install", "-y", "-qq", "--only-upgrade", "exploitdb"])], false),
        // in the user's home, where the lanes read them
        ("nuclei", "nuclei templates refresh", vec![vec!["nuclei".into(), "-update-templates".into()]], true),
    ]
}

/// Best effort: logged, time-boxed, and skipped while a lane uses the tool.
fn refresh_dbs(coord: &InstallCoord, out: &Out, pass_start: Instant, budget: Duration) {
    for (tool, label, cmds, as_user) in db_refreshers(crate::sys::is_root()) {
        if pass_start.elapsed() >= budget {
            return;
        }
        let Some(bin) = tools::find(tool) else { continue };
        if !as_user && tools::find("apt-get").is_none() {
            continue;
        }
        let ran = coord.try_exclusive(tool, || {
            let mut rx = RealExecutor { out };
            for mut argv in cmds {
                if argv[0] == tool {
                    argv[0] = bin.display().to_string();
                }
                // apt gets time to finish: cutting it off can leave a half-installed package
                let res = if as_user { rx.run_as_user(&argv, 120, label) } else { rx.run(&argv, 300, label) };
                rx.log(&format!("{}-db", tool), label, &argv.join(" "), res.code, if res.ok { "success" } else { "failed" }, &tail(&res.err));
            }
        });
        if ran.is_none() {
            out.log(Kind::Skip, 2, &format!("self-heal: `{}` is in use by a lane, its refresh waits for the next pass", tool));
        }
    }
}

/// Fixes heal skipped because they need an approval, newest first, one per tool and command
/// (`beskar doctor` lists them).
pub fn pending_fixes() -> Vec<tools::LogEntry> {
    pending_in(tools::read_log())
}

fn pending_in(log: Vec<tools::LogEntry>) -> Vec<tools::LogEntry> {
    let mut seen = std::collections::HashSet::new();
    log.into_iter().rev().filter(|e| e.outcome == NEEDS_APPROVAL).filter(|e| seen.insert((e.tool.clone(), e.cmd.clone()))).collect()
}

/// Entry point for normal startup: spawn and forget. The cadence check (`is_due`, one file read)
/// runs on the calling thread; the pass itself (network, installs) runs on a detached thread under
/// the unattended rules, through the process-wide coordinator, and writes only to `install.log`,
/// never over the hunt's output.
pub fn maybe_background_heal() {
    if !is_due(DEFAULT_INTERVAL_SECS) {
        return;
    }
    std::thread::spawn(|| {
        let out = ic::quiet_out();
        self_heal_with(InstallCoord::global(), HealOpts::unattended(), &out);
    });
}

/// The engine's entry point, called once at hunt start: when the daily cadence is due, run the
/// unattended pass on a blocking thread and emit `UpdateAvailable` through `sink` when
/// `update::check()` found a newer commit. `None` when not due. A hunt never waits.
pub fn spawn_daily(coord: &'static InstallCoord, sink: Arc<dyn EventSink>) -> Option<tokio::task::JoinHandle<()>> {
    if !is_due(DEFAULT_INTERVAL_SECS) {
        return None;
    }
    Some(tokio::spawn(async move {
        let pass = tokio::task::spawn_blocking(move || self_heal_with(coord, HealOpts::unattended(), &ic::quiet_out())).await;
        if let Ok(rep) = pass {
            emit_update(&rep, sink.as_ref()).await;
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install_coord::Installer;
    use crate::tools::PkgManager;
    use std::collections::VecDeque;

    // --- cadence ---------------------------------------------------------------------------

    #[test]
    fn cadence_not_due_right_after_a_heal() {
        assert!(!due(1000, 1000 + 60, 24 * 60 * 60), "60s after a heal, a 24h cadence must not be due");
    }

    #[test]
    fn cadence_due_once_interval_elapses() {
        assert!(due(1000, 1000 + 24 * 60 * 60, 24 * 60 * 60), "exactly at the interval boundary, it should be due");
        assert!(due(1000, 1000 + 999_999, 24 * 60 * 60), "well past the interval, it should be due");
    }

    #[test]
    fn cadence_due_when_never_healed() {
        assert!(due(0, 1_700_000_000, DEFAULT_INTERVAL_SECS));
    }

    // --- decision table ----------------------------------------------------------------------

    #[test]
    fn decision_table_matches_spec() {
        assert_eq!(decide(ToolState::Missing), Action::Install);
        assert_eq!(decide(ToolState::Outdated), Action::Update);
        assert_eq!(decide(ToolState::Current), Action::Noop);
    }

    // --- mock executor for the failure/retry/fallback chain --------------------------------

    enum Script {
        Ok,
        Fail(&'static str),
    }

    struct MockExec {
        scripted: VecDeque<Script>,
        pub calls: Vec<String>,
        /// install.log lines (tool, method, cmd, code, outcome, stderr tail), kept in memory: tests
        /// never write the real log
        pub logged: Vec<(String, String, String, Option<i32>, String, String)>,
    }

    impl MockExec {
        fn new(scripted: Vec<Script>) -> Self {
            MockExec { scripted: scripted.into(), calls: vec![], logged: vec![] }
        }
    }

    impl MockExec {
        /// Calls run as the invoking user are recorded with a `user:` prefix.
        fn exec(&mut self, who: &str, argv: &[String], label: &str) -> CmdOutcome {
            self.calls.push(format!("{}{}::{}", who, label, argv.join(" ")));
            match self.scripted.pop_front() {
                Some(Script::Ok) => CmdOutcome::success(),
                Some(Script::Fail(e)) => CmdOutcome::failed(e),
                None => CmdOutcome::failed("mock exhausted"),
            }
        }
    }

    impl Executor for MockExec {
        fn run(&mut self, argv: &[String], _timeout_s: u64, label: &str) -> CmdOutcome {
            self.exec("", argv, label)
        }
        fn run_as_user(&mut self, argv: &[String], _timeout_s: u64, label: &str) -> CmdOutcome {
            self.exec("user:", argv, label)
        }
        fn log(&mut self, tool: &str, method: &str, cmd: &str, code: Option<i32>, outcome: &str, stderr_tail: &str) {
            self.logged.push((tool.to_string(), method.to_string(), cmd.to_string(), code, outcome.to_string(), stderr_tail.to_string()));
        }
    }

    fn out_for_tests() -> Out {
        ic::quiet_out()
    }

    fn fallback() -> (Vec<String>, String) {
        (vec!["source-fallback".to_string()], "source build demo".to_string())
    }

    #[test]
    fn chain_succeeds_direct_when_first_try_works() {
        let mut m = MockExec::new(vec![Script::Ok]);
        let out = out_for_tests();
        let argv = vec!["true".to_string()];
        let r = run_chain(&mut m, "demo", &argv, "demo update", false, 5, None, &out);
        assert_eq!(r, StepResult::SucceededDirect);
        assert_eq!(m.calls.len(), 1, "must not call anything else once the primary succeeds");
    }

    #[test]
    fn chain_retries_with_diagnosed_fix_on_module_not_found() {
        // ModuleNotFoundError for a module in the tool's catalog allowlist triggers an automatic
        // InstallDep, which must run before the primary is retried; the retry succeeding ends the
        // chain there, without touching the fallback.
        let mut m = MockExec::new(vec![
            Script::Fail("Traceback...\nModuleNotFoundError: No module named 'impacket'"),
            Script::Ok, // the catalog's dependency install
            Script::Ok, // the retried primary command
        ]);
        let out = out_for_tests();
        let argv = vec!["nxc".to_string(), "--version".to_string()];
        let fb = fallback();
        let r = run_chain(&mut m, "netexec", &argv, "netexec update", true, 5, Some((fb.0.as_slice(), fb.1.as_str())), &out);
        assert_eq!(r, StepResult::SucceededAfterRetry);
        assert_eq!(m.calls.len(), 3);
        assert!(m.calls[1].contains("apt-get install -y -qq python3-impacket"), "the catalog's package installs before the retry: {:?}", m.calls);
        // the (pipx) update and its retry run as the invoking user, the apt fix as root
        assert!(m.calls[0].starts_with("user:") && m.calls[2].starts_with("user:"), "{:?}", m.calls);
        assert!(!m.calls[1].starts_with("user:"), "apt stays root: {:?}", m.calls);
        assert!(!m.calls.iter().any(|c| c.contains("pip install")), "never a parsed name: {:?}", m.calls);
        assert!(!m.calls.iter().any(|c| c.contains("source-fallback")), "must not reach the fallback once the retry succeeds");
    }

    #[test]
    fn chain_never_runs_a_fix_that_needs_approval() {
        // a module outside the tool's allowlist → Fix::Run → logged as needs_approval, never run
        let mut m = MockExec::new(vec![Script::Fail("ModuleNotFoundError: No module named 'evilpkg'"), Script::Ok]);
        let out = out_for_tests();
        let argv = vec!["nxc".to_string(), "--version".to_string()];
        let fb = fallback();
        let r = run_chain(&mut m, "netexec", &argv, "netexec update", true, 5, Some((fb.0.as_slice(), fb.1.as_str())), &out);
        assert_eq!(r, StepResult::SucceededViaFallback);
        assert_eq!(m.calls.len(), 2, "primary, then straight to the fallback: {:?}", m.calls);
        assert!(!m.calls.iter().any(|c| c.contains("evilpkg")), "the parsed name is never run: {:?}", m.calls);
        // logged for `beskar doctor`: outcome `needs_approval`, the suggested command in `cmd`
        let skipped: Vec<_> = m.logged.iter().filter(|l| l.4 == NEEDS_APPROVAL).collect();
        assert_eq!(skipped.len(), 1, "{:?}", m.logged);
        let (tool, _method, cmd, code, outcome, why) = skipped[0];
        assert_eq!((tool.as_str(), outcome.as_str(), *code), ("netexec", "needs_approval", None));
        assert_eq!(cmd, "python3 -m pip install --break-system-packages evilpkg");
        assert!(why.contains("evilpkg") && why.contains("allowlist"), "{}", why);
    }

    #[test]
    fn a_pipx_dependency_fix_runs_as_the_user() {
        let mut m = MockExec::new(vec![Script::Fail("ModuleNotFoundError: No module named 'dulwich'"), Script::Ok, Script::Ok]);
        let argv = vec!["git-dumper".to_string(), "--version".to_string()];
        let r = run_chain(&mut m, "git-dumper", &argv, "pipx upgrade git-dumper", true, 5, None, &out_for_tests());
        assert_eq!(r, StepResult::SucceededAfterRetry);
        assert_eq!(m.calls[1], "user:self-heal fix::pipx inject git-dumper dulwich", "{:?}", m.calls);
    }

    #[test]
    fn chain_falls_through_to_fallback_when_retry_also_fails() {
        let mut m = MockExec::new(vec![
            Script::Fail("ModuleNotFoundError: No module named 'impacket'"),
            Script::Fail("E: Unable to locate package python3-impacket"), // the fix command fails
            Script::Fail("still no module"),                             // retry of the primary fails too
            Script::Ok,                                                  // last resort
        ]);
        let out = out_for_tests();
        let argv = vec!["nxc".to_string()];
        let fb = fallback();
        let r = run_chain(&mut m, "netexec", &argv, "netexec update", true, 5, Some((fb.0.as_slice(), fb.1.as_str())), &out);
        assert_eq!(r, StepResult::SucceededViaFallback);
        assert_eq!(m.calls.len(), 4);
        assert!(m.calls[3].contains("source-fallback"), "the 4th call must be the fallback: {:?}", m.calls);
    }

    #[test]
    fn chain_skips_when_even_fallback_fails() {
        let mut m = MockExec::new(vec![
            Script::Fail("connection refused"), // no recognized fix -> Advice, no retry possible
            Script::Fail("git clone also failed: no route to host"),
        ]);
        let out = out_for_tests();
        let argv = vec!["some-tool".to_string()];
        let fb = fallback();
        let r = run_chain(&mut m, "demo", &argv, "demo update", false, 5, Some((fb.0.as_slice(), fb.1.as_str())), &out);
        assert!(matches!(r, StepResult::Skipped(_)));
        assert_eq!(m.calls.len(), 2, "advice-only diagnosis must not retry the primary, only fall through to the fallback");
    }

    #[test]
    fn chain_skips_without_fallback_when_none_configured() {
        let mut m = MockExec::new(vec![Script::Fail("connection refused")]);
        let out = out_for_tests();
        let argv = vec!["some-tool".to_string()];
        let r = run_chain(&mut m, "demo", &argv, "demo update", false, 5, None, &out);
        assert!(matches!(r, StepResult::Skipped(_)));
        assert_eq!(m.calls.len(), 1, "with no fallback configured, there is nothing left to call after the first failure");
    }

    #[test]
    fn chain_rewrite_fix_retries_with_the_rewritten_command_not_the_original() {
        // "ssl certificate verify failed" against curl triggers a typed Edit (insert -k), which
        // must be what gets retried, not the original argv.
        let mut m = MockExec::new(vec![Script::Fail("curl: SSL certificate problem: self signed certificate"), Script::Ok]);
        let out = out_for_tests();
        let argv = vec!["curl".to_string(), "-H".to_string(), "Host: a b".to_string(), "https://example.test".to_string()];
        let r = run_chain(&mut m, "curl", &argv, "curl update", false, 5, None, &out);
        assert_eq!(r, StepResult::SucceededAfterRetry);
        assert_eq!(m.calls.len(), 2);
        assert_eq!(m.calls[1], "curl update::curl -k -H Host: a b https://example.test", "retry must use the edited (-k) argv: {:?}", m.calls);
        assert!(m.calls.iter().all(|c| !c.starts_with("user:")), "an apt-route chain stays root: {:?}", m.calls);
    }

    #[test]
    fn chain_uses_stderr_only() {
        // the same module error on stdout is not a diagnosis
        struct StdoutExec(usize);
        impl Executor for StdoutExec {
            fn run(&mut self, _argv: &[String], _t: u64, _l: &str) -> CmdOutcome {
                self.0 += 1;
                CmdOutcome { ok: false, out: "ModuleNotFoundError: No module named 'impacket'".into(), err: String::new(), code: Some(1), timed_out: false, spawn_err: None }
            }
            fn log(&mut self, _: &str, _: &str, _: &str, _: Option<i32>, _: &str, _: &str) {}
        }
        let mut e = StdoutExec(0);
        let r = run_chain(&mut e, "netexec", &["nxc".to_string()], "netexec update", true, 5, None, &out_for_tests());
        assert!(matches!(r, StepResult::Skipped(_)));
        assert_eq!(e.0, 1, "no fix, no retry");
    }

    #[test]
    fn a_package_manager_failure_is_not_a_tool_fix() {
        // apt failing with a dpkg lock while updating netexec: transient, no fix, no retry
        let mut m = MockExec::new(vec![Script::Fail("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 99 (apt)")]);
        let argv: Vec<String> = ["sudo", "-n", "apt-get", "install", "--only-upgrade", "-y", "-qq", "netexec"].iter().map(|s| s.to_string()).collect();
        assert!(matches!(run_chain(&mut m, "netexec", &argv, "apt-get install --only-upgrade netexec", false, 5, None, &out_for_tests()), StepResult::Skipped(_)));
        assert_eq!(m.calls.len(), 1);
    }

    // --- routes and update commands ------------------------------------------------------------

    fn def(name: &str) -> &'static ToolDef {
        tools::def_for(name).unwrap()
    }

    #[test]
    fn installed_route_follows_the_binary() {
        let k = Path::new("/home/k");
        assert_eq!(installed_route(def("nmap"), k, "/usr/bin/nmap"), Some(Route::Apt));
        assert_eq!(installed_route(def("naabu"), k, "/home/k/.pdtm/go/bin/naabu"), Some(Route::Pdtm));
        assert_eq!(installed_route(def("httpx"), k, "/home/k/go/bin/httpx"), Some(Route::Go));
        assert_eq!(installed_route(def("ssh-audit"), k, "/home/k/.local/share/pipx/venvs/ssh-audit/bin/ssh-audit"), Some(Route::Pipx));
        assert_eq!(installed_route(def("ssh-audit"), k, "/home/k/.local/bin/ssh-audit"), Some(Route::Pipx));
        assert_eq!(installed_route(def("graftcp"), k, "/home/k/.local/bin/graftcp"), Some(Route::Release));
        assert_eq!(installed_route(def("nerva"), k, "/home/k/.local/bin/nerva"), Some(Route::Release));
        assert_eq!(installed_route(def("nmap"), k, "/opt/nmap/bin/nmap"), None, "a manual install is left alone");
        assert_eq!(installed_route(def("nuclei"), k, "/usr/local/bin/nuclei"), None, "so is one in /usr/local");
        for shared in ["/opt/pipx/venvs/netexec/bin/netexec", "/root/.local/share/pipx/venvs/netexec/bin/netexec"] {
            assert_eq!(installed_route(def("netexec"), k, shared), None, "not ours to upgrade: {shared}");
        }
        assert_eq!(installed_route(def("shortscan"), k, "/usr/bin/shortscan"), None, "shortscan has no apt route");
    }

    #[test]
    fn update_commands_per_route() {
        let which = |b: &str| Some(PathBuf::from(format!("/x/{}", b)));
        let (argv, _) = update_argv(def("nmap"), Route::Apt, true, &which).unwrap();
        assert_eq!(argv, vec!["apt-get", "install", "--only-upgrade", "-y", "-qq", "nmap"]);
        let (argv, _) = update_argv(def("nmap"), Route::Apt, false, &which).unwrap();
        assert_eq!(&argv[..2], ["sudo", "-n"]);
        let (argv, _) = update_argv(def("naabu"), Route::Pdtm, false, &which).unwrap();
        assert_eq!(argv, vec!["/x/pdtm", "-update", "naabu", "-disable-update-check", "-no-color"]);
        let (argv, _) = update_argv(def("netexec"), Route::Pipx, false, &which).unwrap();
        assert_eq!(argv, vec!["/x/pipx", "upgrade", "netexec"], "a git+ spec upgrades the tool's venv");
        assert_eq!(update_argv(def("graftcp"), Route::Release, true, &which), None, "release binaries are left alone");
        assert_eq!(update_argv(def("graftcp"), Route::Source, false, &which), None);
        assert_eq!(update_argv(def("nmap"), Route::Apt, false, &|_| None), None, "no sudo, not root: no apt");
    }

    // --- the pass, with a fake installer ---------------------------------------------------------

    #[derive(Default)]
    struct FakeInstaller {
        updates: parking_lot::Mutex<Vec<String>>,
        present: bool,
    }

    impl Installer for FakeInstaller {
        fn present(&self, _tool: &str) -> bool {
            self.present
        }
        fn install(&self, tool: &str, _how: InstallPlan, _policy: InstallPolicy) -> Result<(), InstallError> {
            self.updates.lock().push(format!("install {}", tool));
            Ok(())
        }
        fn update(&self, tool: &str, _how: InstallPlan, policy: InstallPolicy) -> Result<(), InstallError> {
            assert!(policy.allows_tool(tool), "the coordinator let an on-demand tool through");
            self.updates.lock().push(tool.to_string());
            if tool == "dnsx" {
                return Err(InstallError::Failed("no route".into()));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn the_unattended_pass_updates_what_is_here_and_skips_busy_tools() {
        let fake = Arc::new(FakeInstaller { present: true, ..FakeInstaller::default() });
        let coord = InstallCoord::with_installer(fake.clone());
        let lane = coord.use_tool("nmap").await;
        let targets: Vec<&'static ToolDef> = ["nmap", "ffuf", "wpscan", "git-dumper", "exiftool", "dnsx", "graftcp"].iter().map(|n| def(n)).collect();
        let rep = heal_pass(&coord, &targets, HealOpts::unattended(), &out_for_tests());
        assert_eq!(rep.busy, vec!["nmap"], "a tool a lane is using is never updated");
        assert!(rep.on_demand.is_empty(), "they're here, so they get updates like the rest");
        assert_eq!(rep.updated, vec!["ffuf", "wpscan", "git-dumper", "exiftool", "graftcp"]);
        assert_eq!(rep.failed.len(), 1);
        assert_eq!(*fake.updates.lock(), vec!["ffuf", "wpscan", "git-dumper", "exiftool", "dnsx", "graftcp"]);
        drop(lane);
        let rep = heal_pass(&coord, &[def("nmap")], HealOpts::unattended(), &out_for_tests());
        assert_eq!(rep.updated, vec!["nmap"]);
    }

    #[test]
    fn the_pass_stops_at_its_budget() {
        let coord = InstallCoord::with_installer(Arc::new(FakeInstaller { present: true, ..FakeInstaller::default() }));
        let opts = HealOpts { budget: Duration::ZERO, ..HealOpts::unattended() };
        let rep = heal_pass(&coord, &[def("nmap"), def("ffuf")], opts, &out_for_tests());
        assert!(rep.stopped_early && rep.updated.is_empty());
    }

    #[test]
    fn a_pass_never_fetches_an_on_demand_tool() {
        let fake = Arc::new(FakeInstaller::default());
        let coord = InstallCoord::with_installer(fake.clone());
        let rep = heal_pass(&coord, &[def("wpscan"), def("nmap")], HealOpts::attended(true), &out_for_tests());
        assert_eq!(rep.on_demand, vec!["wpscan"]);
        assert_eq!(*fake.updates.lock(), vec!["nmap"]);
    }


    #[tokio::test]
    async fn the_daily_check_emits_update_available() {
        let info = UpdateInfo { current: "a".repeat(40), latest: "b".repeat(40), changelog: vec!["bbbbbbb fix".into()] };
        let found = daily_update_check(|| Ok(Some(info.clone())), &out_for_tests());
        assert_eq!(found.as_ref(), Some(&info));
        let rep = HealReport { update: found, ..HealReport::default() };
        let sink = crate::event::test::TestSink::new(false);
        assert!(emit_update(&rep, &sink).await);
        assert_eq!(sink.events(), vec![info.to_event()]);
        // up to date / not installed / failing → nothing to emit
        assert_eq!(daily_update_check(|| Ok(None), &out_for_tests()), None);
        assert_eq!(daily_update_check(|| Err(UpdateError::NotInstalled), &out_for_tests()), None);
        assert_eq!(daily_update_check(|| Err(UpdateError::Failed("offline".into())), &out_for_tests()), None);
        assert!(!emit_update(&HealReport::default(), &sink).await);
        assert_eq!(sink.events().len(), 1);
    }

    #[test]
    fn pending_fixes_lists_each_skipped_fix_once_newest_first() {
        let e = |tool: &str, cmd: &str, outcome: &str, ts: &str| tools::LogEntry {
            ts: ts.into(),
            tool: tool.into(),
            method: "needs approval".into(),
            cmd: cmd.into(),
            exit_code: None,
            outcome: outcome.into(),
            stderr_tail: String::new(),
        };
        let log = vec![
            e("netexec", "python3 -m pip install x", "needs_approval", "1"),
            e("netexec", "apt-get install netexec", "success", "2"),
            e("wpscan", "gem install y", "needs_approval", "3"),
            e("netexec", "python3 -m pip install x", "needs_approval", "4"),
        ];
        let p = pending_in(log);
        assert_eq!(p.iter().map(|e| e.ts.as_str()).collect::<Vec<_>>(), vec!["4", "3"]);
    }

    // --- heal targets ----------------------------------------------------------------------------

    #[test]
    fn the_exploit_db_refresh_upgrades_one_package_and_never_runs_searchsploit_u() {
        for root in [true, false] {
            let [(_, _, db, as_user), (_, _, nuclei, _)] = db_refreshers(root);
            assert!(!as_user);
            assert!(db.iter().all(|c| (c[0] == "sudo") != root && !c.contains(&"searchsploit".to_string())), "{:?}", db);
            assert_eq!(db[1].iter().rev().take(2).collect::<Vec<_>>(), ["exploitdb", "--only-upgrade"]);
            assert_eq!(nuclei, [["nuclei", "-update-templates"]]);
        }
    }

    #[test]
    fn heal_targets_are_the_catalog() {
        let targets = heal_targets();
        assert_eq!(targets.len(), tools::CATALOG.len());
        assert!(targets.iter().all(|d| tools::def_for(d.name).is_some()), "catalog tools only");
        assert_eq!(targets[0].name, "pdtm", "httpx, tlsx and katana install through it");
    }

    #[test]
    fn dep_fixes_in_the_chain_are_catalog_rows() {
        // every package an automatic heal fix can install is a catalog dep_fixes row
        let mut checked = 0;
        for d in tools::CATALOG {
            for (module, package, manager) in d.dep_fixes {
                let Some(bin) = d.bins.first() else { continue };
                let argv = vec![bin.to_string()];
                let err = if *manager == PkgManager::Apt && package.starts_with("ruby-") {
                    format!("cannot load such file -- {} (LoadError)", module)
                } else {
                    format!("ModuleNotFoundError: No module named '{}'", module)
                };
                let f = Failure { tool: d.name, argv: &argv, stderr_tail: &err, end: End::Exited(Some(1)), class: RunClass::Heal, ran_as_root: true, can_elevate: false };
                let fix = match diagnose::diagnose_failure(&f, &NoProbe) {
                    Some(Diagnosis::Fix { fix, .. }) => fix,
                    other => panic!("{} {}: {:?}", d.name, module, other),
                };
                assert_eq!(fix, Fix::InstallDep { tool: d.name, package, manager: *manager }, "{} {}", d.name, module);
                checked += 1;
            }
        }
        assert!(checked > 30, "{}", checked);
    }

    struct NoProbe;
    impl diagnose::Probe for NoProbe {
        fn find(&self, _bin: &str) -> Option<PathBuf> {
            None
        }
        fn exists(&self, _path: &std::path::Path) -> bool {
            false
        }
    }
}
