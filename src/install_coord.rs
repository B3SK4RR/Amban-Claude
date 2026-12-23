//! The install coordinator: serialises every package-manager operation for heal, auto-fix and
//! `beskar doctor` in one process. An install takes the write guard, so lanes never spawn a
//! half-written binary. Heal never upgrades a tool in use ([`InstallCoord::try_update`] returns
//! [`TryUpdate::Busy`]). Only catalog tools are installed, a dependency only if its `dep_fixes` row names it.
use crate::exec;
use crate::out::{Kind, Out};
use crate::tools::{self, PkgManager, Route, ToolDef};
use dashmap::DashMap;
use std::collections::VecDeque;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::{Mutex, OwnedRwLockReadGuard, RwLock};

/// A diagnosed fix. Automatic: `Install`, `InstallDep`, `Replace`, `Edit` and the narrow `Elevate`.
/// Approval: `Run`. `Advice` is logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fix {
    /// a catalog entry, never a parsed name
    Install { tool: &'static str },
    /// from the tool's catalog allowlist
    InstallDep { tool: &'static str, package: &'static str, manager: PkgManager },
    /// the binary at `path` doesn't take `option`: get a build that does
    Replace { tool: &'static str, path: PathBuf, option: String },
    /// typed edits to the argv vector
    Edit(Vec<ArgvEdit>),
    /// re-run this lane as root: raw-socket tools only
    Elevate,
    /// anything else: needs an approval
    Run { why: String, argv: Vec<String> },
    Advice(String),
}

impl Fix {
    /// Applied and retried once without asking. `Run` needs an approval; `Advice` is logged.
    pub fn is_automatic(&self) -> bool {
        matches!(self, Fix::Install { .. } | Fix::InstallDep { .. } | Fix::Replace { .. } | Fix::Edit(_) | Fix::Elevate)
    }

    /// The coordinator call an install fix makes: `(tool, plan)` for [`InstallCoord::install`].
    pub fn install_plan(&self) -> Option<(&'static str, InstallPlan)> {
        match self {
            Fix::Install { tool } | Fix::Replace { tool, .. } => Some((tool, InstallPlan::Tool)),
            Fix::InstallDep { tool, package, manager } => Some((tool, InstallPlan::Dep { package, manager: *manager })),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArgvEdit {
    /// e.g. "-k"
    InsertAfterProgram(&'static str),
    Remove(&'static str),
    /// both halves come from the tool's catalog `set_env` table
    SetEnv(&'static str, &'static str),
}

/// How to install: the tool's own catalog routes in order, or one allowlisted dependency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallPlan {
    Tool,
    Dep { package: &'static str, manager: PkgManager },
}

/// Heal's non-blocking update attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TryUpdate {
    Updated,
    /// a lane is using the tool right now (or the package manager is busy); heal skips it
    Busy,
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallError {
    NotImplemented,
    /// the catalog has no route for this tool on this box
    NoRoute,
    Failed(String),
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InstallError::NotImplemented => f.write_str("not implemented yet"),
            InstallError::NoRoute => f.write_str("no install route"),
            InstallError::Failed(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for InstallError {}

/// Which routes one install or update may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallPolicy {
    /// Leave on-demand tools (testssl.sh, wpscan, shortscan, git-dumper, exiftool) alone. They are
    /// fetched when a lane first needs them, never up front.
    pub skip_on_demand: bool,
    /// Never run a release-binary or source (git clone + make) route while beskar is root: both
    /// download and run code from the internet.
    pub no_root_downloads: bool,
}

impl InstallPolicy {
    /// A lane's auto-fix or bootstrap: every catalog route. On-demand tools are installed here,
    /// when a lane first needs them.
    pub const LANE: InstallPolicy = InstallPolicy { skip_on_demand: false, no_root_downloads: false };
    /// `beskar doctor --heal`: the operator is watching, but on-demand tools still are not fetched
    /// up front.
    pub const ATTENDED_HEAL: InstallPolicy = InstallPolicy { skip_on_demand: true, no_root_downloads: false };
    /// The 24 h unattended heal: no on-demand tools, no release/source route as root.
    pub const UNATTENDED_HEAL: InstallPolicy = InstallPolicy { skip_on_demand: true, no_root_downloads: true };

    /// May `route` run now, with beskar root or not?
    pub fn allows(&self, route: Route, is_root: bool) -> bool {
        !(self.no_root_downloads && is_root && matches!(route, Route::Release | Route::Source))
    }

    /// May this policy touch `tool` at all?
    pub fn allows_tool(&self, tool: &str) -> bool {
        !(self.skip_on_demand && tools::on_demand(tool))
    }
}

/// What actually installs. Called with the tool's write guard and the package-manager mutex held,
/// from a blocking thread. `tool` is always a catalog name and a `Dep` plan is always one of the
/// tool's own `dep_fixes` rows: the coordinator checks both before calling.
pub trait Installer: Send + Sync {
    /// Is the tool usable on this box right now?
    fn present(&self, tool: &str) -> bool;
    /// Install the tool through its catalog routes (`Tool`), or one allowlisted dependency.
    fn install(&self, tool: &str, how: InstallPlan, policy: InstallPolicy) -> Result<(), InstallError>;
    /// Heal: bring the tool up to date (installing it when it is missing).
    fn update(&self, tool: &str, how: InstallPlan, policy: InstallPolicy) -> Result<(), InstallError>;
}

/// Held while a lane runs a tool: an install of that tool waits until every guard is dropped.
///
/// **Drop it before asking for an install of the same tool**: the install waits for every guard.
pub struct ToolGuard {
    _guard: OwnedRwLockReadGuard<()>,
}

/// The outcome of the last completed install attempt for one `(tool, plan)`.
#[derive(Clone, Debug)]
struct Attempt {
    /// completed attempts so far; a waiter that sees it change reuses `result`
    n: u64,
    result: Result<(), InstallError>,
    /// a non-transient failure: later callers get it without a new attempt
    sticky: bool,
}

pub struct InstallCoord {
    pm: Mutex<()>,
    tools: DashMap<String, Arc<RwLock<()>>>,
    installer: Arc<dyn Installer>,
    attempts: DashMap<String, Attempt>,
}

impl Default for InstallCoord {
    fn default() -> InstallCoord {
        InstallCoord::new()
    }
}

/// The catalog name of a tool or one of its binaries (`nxc` → `netexec`), so a lane's guard and an
/// install of the same tool always share one lock.
fn canonical(tool: &str) -> Option<&'static str> {
    tools::def_for(tool).map(|d| d.name)
}

fn attempt_key(tool: &str, how: InstallPlan) -> String {
    match how {
        InstallPlan::Tool => tool.to_string(),
        InstallPlan::Dep { package, manager } => format!("{}|{:?}|{}", tool, manager, package),
    }
}

impl InstallCoord {
    /// A coordinator with the real installer, quiet (it writes only to `install.log`).
    pub fn new() -> InstallCoord {
        InstallCoord::with_installer(Arc::new(RealInstaller::quiet()))
    }

    pub fn with_installer(installer: Arc<dyn Installer>) -> InstallCoord {
        InstallCoord { pm: Mutex::new(()), tools: DashMap::new(), installer, attempts: DashMap::new() }
    }

    /// One coordinator per process: heal, auto-fix and the legacy engine's installs share it.
    pub fn global() -> &'static InstallCoord {
        static G: OnceLock<InstallCoord> = OnceLock::new();
        G.get_or_init(InstallCoord::new)
    }

    fn lock_for(&self, tool: &str) -> Arc<RwLock<()>> {
        let key = canonical(tool).unwrap_or(tool);
        self.tools.entry(key.to_string()).or_default().clone()
    }

    /// read guard, held while a lane runs it
    pub async fn use_tool(&self, tool: &str) -> ToolGuard {
        let lock = self.lock_for(tool);
        ToolGuard { _guard: lock.read_owned().await }
    }

    /// Is the tool usable right now? Blocking (the locator may scan a few directories).
    pub fn present(&self, tool: &str) -> bool {
        self.installer.present(canonical(tool).unwrap_or(tool))
    }

    /// [`present`](Self::present) on a blocking thread.
    pub async fn is_present(&self, tool: &str) -> bool {
        let inst = self.installer.clone();
        let name = canonical(tool).unwrap_or(tool).to_string();
        tokio::task::spawn_blocking(move || inst.present(&name)).await.unwrap_or(false)
    }

    /// Catalog-only: the tool must be a catalog entry and a `Dep` plan one of its rows.
    fn check(&self, tool: &str, how: InstallPlan, policy: InstallPolicy) -> Result<&'static ToolDef, InstallError> {
        let Some(d) = tools::def_for(tool) else {
            tracing::warn!("install refused: `{}` is not a catalog tool", tool);
            return Err(InstallError::NoRoute);
        };
        if let InstallPlan::Dep { package, manager } = how {
            if !d.dep_fixes.iter().any(|(_, p, m)| *p == package && *m == manager) {
                tracing::warn!("install refused: `{}` ({:?}) is not in `{}`'s dep_fixes allowlist", package, manager, d.name);
                return Err(InstallError::NoRoute);
            }
        }
        if !policy.allows_tool(d.name) {
            return Err(InstallError::Failed(format!("`{}` is installed on demand, not by this pass", d.name)));
        }
        Ok(d)
    }

    /// write guard + pm mutex
    pub async fn install(&self, tool: &str, how: InstallPlan) -> Result<(), InstallError> {
        self.install_with(tool, how, InstallPolicy::LANE).await
    }

    /// [`install`](Self::install) under an explicit route policy.
    pub async fn install_with(&self, tool: &str, how: InstallPlan, policy: InstallPolicy) -> Result<(), InstallError> {
        let d = self.check(tool, how, policy)?;
        let key = attempt_key(d.name, how);
        let seen = match self.attempts.get(&key) {
            Some(a) if a.sticky => return a.result.clone(),
            Some(a) => a.n,
            None => 0,
        };
        let lock = self.lock_for(d.name);
        let _write = lock.write_owned().await;
        if let Some(a) = self.attempts.get(&key) {
            if a.n != seen {
                // someone else's attempt finished while we waited: one install, shared outcome
                return a.result.clone();
            }
        }
        let _pm = self.pm.lock().await;
        let inst = self.installer.clone();
        let name = d.name;
        let result = tokio::task::spawn_blocking(move || {
            if how == InstallPlan::Tool && inst.present(name) {
                return Ok(());
            }
            inst.install(name, how, policy)
        })
        .await
        .unwrap_or_else(|e| Err(InstallError::Failed(format!("installer task ended: {}", e))));
        self.record(key, &result);
        result
    }

    fn record(&self, key: String, result: &Result<(), InstallError>) {
        let sticky = match result {
            Ok(()) => false,
            Err(InstallError::Failed(m)) => crate::diagnose::transient(m).is_none(),
            Err(_) => true,
        };
        let mut a = self.attempts.entry(key).or_insert(Attempt { n: 0, result: Ok(()), sticky: false });
        a.n += 1;
        a.result = result.clone();
        a.sticky = sticky;
    }

    /// Forget remembered install failures (`beskar doctor` after the operator fixed something).
    pub fn forget_failures(&self) {
        self.attempts.retain(|_, a| !a.sticky);
    }

    /// Heal: skip if any lane uses it. Never waits, but blocks otherwise, so call it from heal's own
    /// thread (or `spawn_blocking`), never from async code directly.
    pub fn try_update(&self, tool: &str, how: InstallPlan) -> TryUpdate {
        self.try_update_with(tool, how, InstallPolicy::UNATTENDED_HEAL)
    }

    /// [`try_update`](Self::try_update) under an explicit route policy.
    pub fn try_update_with(&self, tool: &str, how: InstallPlan, policy: InstallPolicy) -> TryUpdate {
        let d = match self.check(tool, how, policy) {
            Ok(d) => d,
            Err(e) => return TryUpdate::Failed(e.to_string()),
        };
        match self.try_exclusive(d.name, || self.installer.update(d.name, how, policy)) {
            None => TryUpdate::Busy,
            Some(Ok(())) => TryUpdate::Updated,
            Some(Err(e)) => TryUpdate::Failed(e.to_string()),
        }
    }

    /// Run `f` with `tool`'s write guard and the package-manager mutex held, or return `None` at once
    /// when a lane uses the tool or another install holds the package manager. Heal's database
    /// refreshes (exploit-db, nuclei templates) go through here too.
    pub fn try_exclusive<R>(&self, tool: &str, f: impl FnOnce() -> R) -> Option<R> {
        let lock = self.lock_for(tool);
        let _write = lock.try_write_owned().ok()?;
        let _pm = self.pm.try_lock().ok()?;
        Some(f())
    }

    /// `beskar doctor`'s interactive installs ([`crate::bootstrap::Boot`]). From a plain thread, never
    /// async code: runs `install` under `tool`'s write guard and the package-manager mutex, unless
    /// `present` says another install put it there while this one waited.
    pub fn install_blocking(&self, tool: &str, present: impl FnOnce() -> bool, install: impl FnOnce() -> bool) -> bool {
        let lock = self.lock_for(tool);
        let _write = lock.blocking_write();
        if present() {
            return true;
        }
        let _pm = self.pm.blocking_lock();
        install()
    }
}

// ---------------------------------------------------------------------------------------------
// the real installer: the catalog's routes, argv only
// ---------------------------------------------------------------------------------------------

/// An `Out` whose UI events go nowhere: install progress lands only in `install.log`, so a
/// background install never draws over a TUI.
pub fn quiet_out() -> Out {
    Out::quiet()
}

/// Runs the catalog's routes (`tools::methods_for` / `tools::run_method`), logging every attempt to
/// `install.log`. Never asks: the coordinator's callers decided already.
pub struct RealInstaller {
    out: Out,
    apt_updated: AtomicBool,
}

impl RealInstaller {
    pub fn new(out: Out) -> RealInstaller {
        RealInstaller { out, apt_updated: AtomicBool::new(false) }
    }

    /// Writes only to `install.log`.
    pub fn quiet() -> RealInstaller {
        RealInstaller::new(quiet_out())
    }
}

impl Installer for RealInstaller {
    fn present(&self, tool: &str) -> bool {
        tools::forget();
        tools::find(tool).is_some()
    }

    fn install(&self, tool: &str, how: InstallPlan, policy: InstallPolicy) -> Result<(), InstallError> {
        let d = tools::def_for(tool).ok_or(InstallError::NoRoute)?;
        match how {
            InstallPlan::Tool => install_routes(d, policy, &self.out, &self.apt_updated),
            InstallPlan::Dep { package, manager } => install_dep(d, package, manager, &self.out),
        }
    }

    fn update(&self, tool: &str, how: InstallPlan, policy: InstallPolicy) -> Result<(), InstallError> {
        let d = tools::def_for(tool).ok_or(InstallError::NoRoute)?;
        match how {
            InstallPlan::Tool => crate::heal::bring_up_to_date(d, policy, &self.out, &self.apt_updated),
            InstallPlan::Dep { package, manager } => install_dep(d, package, manager, &self.out),
        }
    }
}

/// `argv` prefixed with `sudo -n` unless beskar is root.
pub(crate) fn privileged(root: bool, argv: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = if root { vec![] } else { vec!["sudo".into(), "-n".into()] };
    v.extend(argv.iter().map(|s| s.to_string()));
    v
}

/// The last non-empty lines of `s`, for the install log.
pub(crate) fn tail(s: &str, n: usize) -> String {
    let mut lines: Vec<&str> = s.lines().rev().filter(|l| !l.trim().is_empty()).take(n).collect();
    lines.reverse();
    lines.join("\n")
}

fn outcome_of(res: &exec::ExecRes) -> &'static str {
    match res.status {
        exec::ExecStatus::Timeout => "timeout",
        exec::ExecStatus::Cancelled => "cancelled",
        exec::ExecStatus::SpawnFail(_) => "spawn_error",
        exec::ExecStatus::Done => "failed",
    }
}

/// argv[0] resolved through the locator, so a tool living off PATH (pipx in ~/.local/bin) runs.
fn resolved(mut argv: Vec<String>) -> Vec<String> {
    if let Some(first) = argv.first_mut() {
        if !first.contains('/') {
            if let Some(p) = tools::find(first) {
                *first = p.display().to_string();
            }
        }
    }
    argv
}

/// The catalog's routes for `d` in order, filtered by `policy`, until the tool can be found in a build
/// that takes our options. When none has one, the build that's here will do.
pub(crate) fn install_routes(d: &'static ToolDef, policy: InstallPolicy, out: &Out, apt_updated: &AtomicBool) -> Result<(), InstallError> {
    let root = crate::sys::is_root();
    let mut methods: VecDeque<tools::Method> = tools::methods_for(d.name).into_iter().filter(|m| policy.allows(m.route, root)).collect();
    if methods.is_empty() && !tools::lacks_pdtm(d) {
        tools::log_no_route(d.name);
        out.log(Kind::Meh, 2, &format!("`{}`: no install route this pass may take here", d.name));
        return Err(InstallError::NoRoute);
    }
    let mut failed = vec![];
    let mut pdtm_tried = false;
    loop {
        // the last route left needs pdtm: get that first
        if methods.is_empty() && !pdtm_tried && tools::lacks_pdtm(d) {
            pdtm_tried = true;
            let pdtm = tools::def_for("pdtm").ok_or(InstallError::NoRoute)?;
            if install_routes(pdtm, policy, out, apt_updated).is_ok() {
                methods.extend(tools::methods_for(d.name).into_iter().filter(|m| m.route == Route::Pdtm));
            }
        }
        let Some(m) = methods.pop_front() else { break };
        let cmd = if m.argv.is_empty() { m.label.clone() } else { m.argv.join(" ") };
        if out.cancelled() {
            tools::log_heal_attempt(d.name, &m.label, &cmd, None, "cancelled", "");
            return Err(InstallError::Failed("cancelled".into()));
        }
        if m.route == Route::Apt && !apt_updated.swap(true, Ordering::SeqCst) {
            let _ = exec::run(&privileged(root, &["apt-get", "update", "-qq"]), 300, "apt-get update", out);
        }
        out.log(Kind::Info, 1, &format!("trying: {}", m.label));
        let res = tools::run_method(d.name, &m, out);
        tools::forget();
        let err_tail = tail(&res.err, 6);
        if tools::find(d.name).is_some() {
            tools::log_heal_attempt(d.name, &m.label, &cmd, res.code, "success", &err_tail);
            out.log(Kind::Win, 1, &format!("`{}` installed via {}", d.name, m.label));
            return Ok(());
        }
        if let (Some(0), Some((path, lacks))) = (res.code, tools::misfit(d.name)) {
            let why = format!("{} doesn't take {}", path.display(), lacks.join(" "));
            tools::log_heal_attempt(d.name, &m.label, &cmd, res.code, "misfit", &why);
            out.log(Kind::Meh, 2, &why);
            failed.push(why);
            continue;
        }
        tools::log_heal_attempt(d.name, &m.label, &cmd, res.code, outcome_of(&res), &err_tail);
        failed.push(format!("{}: {}", m.label, tail(&res.err, 1)));
    }
    if tools::make_do(d.name) {
        out.log(Kind::Meh, 1, &format!("no better `{}` to get, using the one that's here", d.name));
        return Ok(());
    }
    Err(InstallError::Failed(failed.join(" · ")))
}

/// One allowlisted dependency: the package and manager come from the catalog row. apt runs as
/// root; pipx/pip/gem as the invoking user in a root hunt (`tools::manager_as_user`).
fn install_dep(d: &'static ToolDef, package: &'static str, manager: PkgManager, out: &Out) -> Result<(), InstallError> {
    if !d.dep_fixes.iter().any(|(_, p, m)| *p == package && *m == manager) {
        return Err(InstallError::NoRoute);
    }
    let argv = resolved(crate::diagnose::dep_argv(d.name, package, manager, crate::sys::is_root()));
    let label = format!("{:?} dependency {} for {}", manager, package, d.name);
    out.log(Kind::Fix, 1, &format!("installing `{}` for `{}` (catalog allowlist)", package, d.name));
    let res = tools::run_install_cmd(&argv, 600, &label, out, tools::manager_as_user(manager));
    let ok = matches!(res.status, exec::ExecStatus::Done) && res.code == Some(0);
    tools::log_heal_attempt(d.name, &label, &argv.join(" "), res.code, if ok { "success" } else { outcome_of(&res) }, &tail(&res.err, 6));
    if ok {
        Ok(())
    } else {
        Err(InstallError::Failed(format!("{}: {}", label, tail(&res.err, 1))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    /// Counts calls; installs take `delay` and then make the tool present (or fail).
    #[derive(Default)]
    struct Fake {
        present: parking_lot::Mutex<HashSet<String>>,
        installs: AtomicUsize,
        updates: AtomicUsize,
        delay: Duration,
        fail_with: Option<String>,
    }

    impl Fake {
        fn slow(ms: u64) -> Fake {
            Fake { delay: Duration::from_millis(ms), ..Fake::default() }
        }
    }

    impl Installer for Fake {
        fn present(&self, tool: &str) -> bool {
            self.present.lock().contains(tool)
        }
        fn install(&self, tool: &str, _how: InstallPlan, _policy: InstallPolicy) -> Result<(), InstallError> {
            self.installs.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.delay);
            match &self.fail_with {
                Some(e) => Err(InstallError::Failed(e.clone())),
                None => {
                    self.present.lock().insert(tool.to_string());
                    Ok(())
                }
            }
        }
        fn update(&self, _tool: &str, _how: InstallPlan, _policy: InstallPolicy) -> Result<(), InstallError> {
            self.updates.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn coord(fake: Fake) -> (Arc<InstallCoord>, Arc<Fake>) {
        let fake = Arc::new(fake);
        (Arc::new(InstallCoord::with_installer(fake.clone())), fake)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_concurrent_misses_trigger_one_install() {
        let (c, fake) = coord(Fake::slow(150));
        let a = tokio::spawn({
            let c = c.clone();
            async move { c.install("httpx", InstallPlan::Tool).await }
        });
        let b = tokio::spawn({
            let c = c.clone();
            async move { c.install("httpx", InstallPlan::Tool).await }
        });
        assert_eq!(a.await.unwrap(), Ok(()));
        assert_eq!(b.await.unwrap(), Ok(()));
        assert_eq!(fake.installs.load(Ordering::SeqCst), 1, "two misses of the same tool → one install");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_install_is_shared_and_remembered() {
        let (c, fake) = coord(Fake { delay: Duration::from_millis(100), fail_with: Some("E: Unable to locate package httpx".into()), ..Fake::default() });
        let (a, b) = tokio::join!(c.install("httpx", InstallPlan::Tool), c.install("httpx", InstallPlan::Tool));
        assert!(matches!(a, Err(InstallError::Failed(_))) && a == b, "{:?} {:?}", a, b);
        assert_eq!(fake.installs.load(Ordering::SeqCst), 1);
        // a later miss in the same hunt gets the remembered failure, not another install
        assert_eq!(c.install("httpx", InstallPlan::Tool).await, a);
        assert_eq!(fake.installs.load(Ordering::SeqCst), 1);
        c.forget_failures();
        let _ = c.install("httpx", InstallPlan::Tool).await;
        assert_eq!(fake.installs.load(Ordering::SeqCst), 2, "forget_failures allows a fresh attempt");
    }

    #[tokio::test]
    async fn a_transient_failure_is_not_remembered() {
        let (c, fake) = coord(Fake { fail_with: Some("E: Could not get lock /var/lib/dpkg/lock-frontend".into()), ..Fake::default() });
        let _ = c.install("ffuf", InstallPlan::Tool).await;
        let _ = c.install("ffuf", InstallPlan::Tool).await;
        assert_eq!(fake.installs.load(Ordering::SeqCst), 2, "a dpkg lock held elsewhere is retried by the next miss");
    }

    #[tokio::test]
    async fn binary_names_share_the_tools_lock() {
        let (c, fake) = coord(Fake::default());
        let guard = c.use_tool("nxc").await;
        assert_eq!(c.try_update("netexec", InstallPlan::Tool), TryUpdate::Busy, "nxc and netexec are one tool");
        drop(guard);
        assert_eq!(c.try_update("netexec", InstallPlan::Tool), TryUpdate::Updated);
        assert_eq!(fake.updates.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn heal_never_updates_a_tool_a_lane_is_using() {
        let (c, fake) = coord(Fake::default());
        let guard = c.use_tool("nmap").await;
        assert_eq!(c.try_update("nmap", InstallPlan::Tool), TryUpdate::Busy);
        assert_eq!(fake.updates.load(Ordering::SeqCst), 0, "busy → skipped, never run");
        // another tool is free
        assert_eq!(c.try_update("ffuf", InstallPlan::Tool), TryUpdate::Updated);
        drop(guard);
        assert_eq!(c.try_update("nmap", InstallPlan::Tool), TryUpdate::Updated);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lane_waits_for_an_in_flight_install() {
        let (c, fake) = coord(Fake::slow(300));
        let installing = tokio::spawn({
            let c = c.clone();
            async move { c.install("katana", InstallPlan::Tool).await }
        });
        // wait until the install is really in flight (no fixed sleep: under load the spawned task
        // may not have started yet, and then the lane may rightly go first)
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while fake.installs.load(Ordering::SeqCst) == 0 {
            assert!(std::time::Instant::now() < deadline, "the install never started");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let _guard = c.use_tool("katana").await;
        // the lane got the tool only after the in-flight install finished
        assert!(c.present("katana"), "use_tool returned during the install");
        assert_eq!(installing.await.unwrap(), Ok(()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_install_waits_for_running_lanes() {
        let (c, fake) = coord(Fake::default());
        let guard = c.use_tool("nuclei").await;
        let installing = tokio::spawn({
            let c = c.clone();
            async move { c.install("nuclei", InstallPlan::Tool).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(fake.installs.load(Ordering::SeqCst), 0, "no install while a lane runs the tool");
        drop(guard);
        assert_eq!(installing.await.unwrap(), Ok(()));
        assert_eq!(fake.installs.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn only_catalog_tools_and_allowlisted_deps_install() {
        let (c, fake) = coord(Fake::default());
        assert_eq!(c.install("evil-tool", InstallPlan::Tool).await, Err(InstallError::NoRoute));
        assert_eq!(c.install("gobuster", InstallPlan::Tool).await, Err(InstallError::NoRoute), "legacy shim entries are not catalog tools");
        let bad = InstallPlan::Dep { package: "python3-evil", manager: PkgManager::Apt };
        assert_eq!(c.install("netexec", bad).await, Err(InstallError::NoRoute));
        let wrong_manager = InstallPlan::Dep { package: "python3-impacket", manager: PkgManager::Pip };
        assert_eq!(c.install("netexec", wrong_manager).await, Err(InstallError::NoRoute));
        assert_eq!(fake.installs.load(Ordering::SeqCst), 0);
        let good = InstallPlan::Dep { package: "python3-impacket", manager: PkgManager::Apt };
        assert_eq!(c.install("nxc", good).await, Ok(()));
        assert_eq!(fake.installs.load(Ordering::SeqCst), 1);
        assert!(matches!(c.try_update("evil-tool", InstallPlan::Tool), TryUpdate::Failed(_)));
    }

    #[tokio::test]
    async fn a_present_tool_is_not_installed_again() {
        let (c, fake) = coord(Fake::default());
        fake.present.lock().insert("ffuf".into());
        assert_eq!(c.install("ffuf", InstallPlan::Tool).await, Ok(()));
        assert_eq!(fake.installs.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn unattended_heal_skips_on_demand_tools_and_root_downloads() {
        let p = InstallPolicy::UNATTENDED_HEAL;
        for t in ["testssl.sh", "wpscan", "shortscan", "git-dumper", "exiftool"] {
            assert!(!p.allows_tool(t), "{} is on demand", t);
            assert!(InstallPolicy::LANE.allows_tool(t), "a lane installs {} when it first needs it", t);
        }
        assert!(p.allows_tool("nmap"));
        assert!(!p.allows(Route::Release, true) && !p.allows(Route::Source, true), "no release/source route as root");
        assert!(p.allows(Route::Release, false) && p.allows(Route::Source, false));
        assert!(p.allows(Route::Apt, true) && p.allows(Route::Pdtm, true) && p.allows(Route::Go, true));
        assert!(InstallPolicy::ATTENDED_HEAL.allows(Route::Source, true));
        assert!(!InstallPolicy::ATTENDED_HEAL.allows_tool("wpscan"));
        let (c, fake) = coord(Fake::default());
        assert!(matches!(c.try_update("wpscan", InstallPlan::Tool), TryUpdate::Failed(_)));
        assert_eq!(fake.updates.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn try_exclusive_is_busy_while_the_package_manager_is_held() {
        let (c, _fake) = coord(Fake::default());
        let pm = c.pm.try_lock().unwrap();
        assert_eq!(c.try_exclusive("nuclei", || 1), None);
        drop(pm);
        assert_eq!(c.try_exclusive("nuclei", || 1), Some(1));
    }

    #[test]
    fn blocking_installs_are_serialised_and_deduplicated() {
        let c = Arc::new(InstallCoord::with_installer(Arc::new(Fake::default())));
        let present = Arc::new(AtomicBool::new(false));
        let ran = Arc::new(AtomicUsize::new(0));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let (c, present, ran) = (c.clone(), present.clone(), ran.clone());
                std::thread::spawn(move || {
                    c.install_blocking(
                        "enum4linux-ng",
                        || present.load(Ordering::SeqCst),
                        || {
                            ran.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(100));
                            present.store(true, Ordering::SeqCst);
                            true
                        },
                    )
                })
            })
            .collect();
        for h in handles {
            assert!(h.join().unwrap());
        }
        assert_eq!(ran.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn fix_classes() {
        assert!(Fix::Install { tool: "httpx" }.is_automatic());
        assert!(Fix::Elevate.is_automatic());
        assert!(Fix::Edit(vec![]).is_automatic());
        assert!(!Fix::Run { why: String::new(), argv: vec![] }.is_automatic());
        assert!(!Fix::Advice(String::new()).is_automatic());
        assert_eq!(Fix::Install { tool: "httpx" }.install_plan(), Some(("httpx", InstallPlan::Tool)));
        let dep = Fix::InstallDep { tool: "netexec", package: "python3-impacket", manager: PkgManager::Apt };
        assert_eq!(dep.install_plan(), Some(("netexec", InstallPlan::Dep { package: "python3-impacket", manager: PkgManager::Apt })));
        assert_eq!(Fix::Elevate.install_plan(), None);
    }

    #[test]
    fn privileged_prefixes_sudo_only_when_not_root() {
        assert_eq!(privileged(true, &["apt-get", "update"]), vec!["apt-get", "update"]);
        assert_eq!(privileged(false, &["apt-get", "update"]), vec!["sudo", "-n", "apt-get", "update"]);
    }
}
