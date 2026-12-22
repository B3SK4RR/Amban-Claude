//! `ProcRegistry`: the process groups this hunt spawned, plus descendants re-parented to it as subreaper.
//! Cancellation, shutdown and the panic hook kill only "ours": a registered group's members, a child carrying
//! the `BESKAR_ENGAGEMENT`/`BESKAR_LANE_RUN` pair of a lane registered here, and their descendants. Nothing
//! else is signalled: another beskar may hunt next door with the same markers.
use parking_lot::Mutex;
use std::collections::BTreeSet;
use std::path::Path;
#[cfg(unix)]
use std::time::Duration;

#[derive(Debug, Default)]
pub struct ProcRegistry {
    groups: Mutex<BTreeSet<i32>>,
    /// `(engagement, lane_run_id)` of every lane registered here; never forgotten, so a straggler of
    /// a finished lane that re-parented to us is still recognised at shutdown.
    lanes: Mutex<BTreeSet<(i64, i64)>>,
}

/// A process left behind by an earlier run of an engagement, found by its `BESKAR_ENGAGEMENT`
/// marker. Only listed on resume; `beskar doctor --orphans --engagement <id> --kill` removes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Orphan {
    pub pid: i32,
    pub cmdline: String,
}

/// Why `kill_orphans` did nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrphanKillError {
    /// The engagement's lock is held: its hunt is alive and owns those processes.
    LockHeld,
    Io(String),
}

impl std::fmt::Display for OrphanKillError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OrphanKillError::LockHeld => write!(f, "the engagement is running (its lock is held); its processes are not orphans"),
            OrphanKillError::Io(e) => write!(f, "{}", e),
        }
    }
}

impl ProcRegistry {
    pub fn new() -> ProcRegistry {
        ProcRegistry::default()
    }

    /// Record a process group this hunt created. Refuses 0, 1 and beskar's own group.
    pub fn register(&self, pgid: i32) {
        if pgid <= 1 || is_own_group(pgid) {
            return;
        }
        self.groups.lock().insert(pgid);
    }

    /// Record a lane's process group together with the marker its processes carry, so descendants
    /// that leave the group (`setsid`) and re-parent to us are still ours.
    pub fn register_lane(&self, pgid: i32, engagement: i64, lane_run_id: i64) {
        self.lanes.lock().insert((engagement, lane_run_id));
        self.register(pgid);
    }

    /// Forget a group whose leader was reaped.
    pub fn unregister(&self, pgid: i32) {
        self.groups.lock().remove(&pgid);
    }

    /// The groups registered right now.
    pub fn groups(&self) -> Vec<i32> {
        self.groups.lock().iter().copied().collect()
    }

    /// SIGKILL every registered group, then every subreaped descendant. Safe to call from the panic hook.
    ///
    /// "Subreaped descendants" are only those that belong to this registry, never
    /// every child of the process: install-coordinator and tmux children are not lanes, and a second
    /// registry in the same process (tests) must not be touched. Blocks for at most ~100 ms.
    pub fn kill_all(&self) {
        let groups: BTreeSet<i32> = match self.groups.try_lock_for(std::time::Duration::from_millis(500)) {
            Some(g) => g.clone(),
            None => return,
        };
        let lanes: BTreeSet<(i64, i64)> = match self.lanes.try_lock_for(std::time::Duration::from_millis(500)) {
            Some(l) => l.clone(),
            None => BTreeSet::new(),
        };
        #[cfg(unix)]
        kill_owned(&groups, &lanes);
        #[cfg(not(unix))]
        let _ = (groups, lanes);
    }

    /// Processes still carrying `BESKAR_ENGAGEMENT=<engagement>`.
    ///
    /// For the resume listing: beskar itself and its own descendants are left out, so a hunt that is
    /// already running never lists its own lanes.
    pub fn orphans(engagement: i64) -> Vec<Orphan> {
        #[cfg(unix)]
        {
            orphans_where(engagement, true).into_iter().map(|(o, _)| o).collect()
        }
        #[cfg(not(unix))]
        {
            let _ = engagement;
            Vec::new()
        }
    }

    /// `beskar doctor --orphans --engagement <id> --kill`: SIGTERM, a grace period, then SIGKILL for
    /// every orphan of `engagement`, **only while that engagement's lock is free** (its owner is
    /// dead). The lock is held for the whole kill, so a resume cannot start in between and have its
    /// fresh lanes taken for orphans. Returns what was found and signalled.
    pub fn kill_orphans(data_dir: &Path, engagement: i64) -> Result<Vec<Orphan>, OrphanKillError> {
        #[cfg(unix)]
        {
            kill_orphans_where(data_dir, engagement, true)
        }
        #[cfg(not(unix))]
        {
            let _ = (data_dir, engagement);
            Err(OrphanKillError::Io("process control needs Linux".into()))
        }
    }
}

#[cfg(unix)]
fn is_own_group(pgid: i32) -> bool {
    pgid == crate::sys::my_pgid() || pgid == crate::sys::my_pid()
}

#[cfg(not(unix))]
fn is_own_group(_pgid: i32) -> bool {
    false
}

/// The `(engagement, lane_run)` marker a process was exec'd with, if any.
#[cfg(unix)]
pub(crate) fn lane_marker(pid: i32) -> Option<(i64, i64)> {
    use crate::exec::child::{ENV_ENGAGEMENT, ENV_LANE_RUN};
    let raw = std::fs::read(format!("/proc/{}/environ", pid)).ok()?;
    let eng = crate::sys::env_var_in(&raw, ENV_ENGAGEMENT)?.parse().ok()?;
    let lane = crate::sys::env_var_in(&raw, ENV_LANE_RUN)?.parse().ok()?;
    Some((eng, lane))
}

/// Everything owned by `groups` + `lanes` (module docs) that is still alive.
#[cfg(unix)]
pub(crate) fn owned_targets(
    table: &[crate::sys::ProcInfo],
    groups: &BTreeSet<i32>,
    lanes: &BTreeSet<(i64, i64)>,
) -> Vec<crate::sys::ProcInfo> {
    let me = crate::sys::my_pid();
    let mut roots: Vec<i32> = table
        .iter()
        .filter(|p| p.pid > 1 && p.pid != me)
        .filter(|p| groups.contains(&p.pgid) || (p.ppid == me && lane_marker(p.pid).is_some_and(|m| lanes.contains(&m))))
        .map(|p| p.pid)
        .collect();
    let below = crate::sys::descendants(table, &roots);
    roots.extend(below);
    table.iter().filter(|p| p.pid > 1 && p.pid != me && p.alive() && roots.contains(&p.pid)).copied().collect()
}

#[cfg(unix)]
fn kill_owned(groups: &BTreeSet<i32>, lanes: &BTreeSet<(i64, i64)>) {
    use crate::sys::{self, Sig};
    let me = sys::my_pid();
    let mut adopted: BTreeSet<(i32, u64)> = BTreeSet::new();
    // A few rounds: killing a parent re-parents its children to us, where the lane marker finds them.
    for _ in 0..4 {
        let table = sys::proc_table();
        let targets = owned_targets(&table, groups, lanes);
        for &g in groups {
            let _ = sys::signal_group(g, Some(Sig::SIGKILL));
        }
        for t in &targets {
            if !groups.contains(&t.pgid) {
                let _ = sys::signal_pid(t.pid, t.start, Some(Sig::SIGKILL));
            }
            if !groups.contains(&t.pid) {
                adopted.insert((t.pid, t.start));
            }
        }
        if targets.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    // Reap what re-parented to us. Group leaders are left to the tokio child that spawned them.
    for _ in 0..4 {
        adopted.retain(|&(pid, start)| match sys::proc_info(pid) {
            // still ours and not yet reaped: try now, keep it if it is not a zombie yet
            Some(p) if p.start == start && p.ppid == me => p.alive() || !sys::reap_pid(pid),
            // gone, reaped, or someone else's child (its parent reaps it)
            _ => false,
        });
        if adopted.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Orphans of `engagement`, with their start times (for the verified kill).
#[cfg(unix)]
fn orphans_where(engagement: i64, skip_own_tree: bool) -> Vec<(Orphan, u64)> {
    use crate::exec::child::ENV_ENGAGEMENT;
    use crate::sys;
    let me = sys::my_pid();
    let table = sys::proc_table();
    let own: BTreeSet<i32> = if skip_own_tree { sys::descendants(&table, &[me]) } else { BTreeSet::new() };
    let want = engagement.to_string();
    let mut out: Vec<(Orphan, u64)> = table
        .iter()
        .filter(|p| p.pid > 1 && p.pid != me && p.alive() && !own.contains(&p.pid))
        .filter(|p| sys::proc_env_var(p.pid, ENV_ENGAGEMENT).as_deref() == Some(want.as_str()))
        .map(|p| (Orphan { pid: p.pid, cmdline: sys::proc_cmdline(p.pid) }, p.start))
        .collect();
    out.sort_by_key(|(o, _)| o.pid);
    out
}

#[cfg(unix)]
fn kill_orphans_where(data_dir: &Path, engagement: i64, skip_own_tree: bool) -> Result<Vec<Orphan>, OrphanKillError> {
    use crate::exec::child::{ENV_ENGAGEMENT, KILL_GRACE};
    use crate::sys::{self, Sig};
    let lock_path = crate::sched::control::lock_path(data_dir, engagement);
    let _lock = match sys::try_lock_exclusive(&lock_path) {
        Ok(Some(l)) => l,
        Ok(None) => return Err(OrphanKillError::LockHeld),
        Err(e) => return Err(OrphanKillError::Io(format!("{}: {}", lock_path.display(), e))),
    };
    let found = orphans_where(engagement, skip_own_tree);
    let want = engagement.to_string();
    // Re-check the marker right before each signal: the pid must still be that process.
    let still_ours = |pid: i32, start: u64| {
        sys::proc_info(pid).is_some_and(|p| p.start == start && p.alive())
            && sys::proc_env_var(pid, ENV_ENGAGEMENT).as_deref() == Some(want.as_str())
    };
    for (o, start) in &found {
        if still_ours(o.pid, *start) {
            let _ = sys::signal_pid(o.pid, *start, Some(Sig::SIGTERM));
        }
    }
    let deadline = std::time::Instant::now() + KILL_GRACE;
    while std::time::Instant::now() < deadline && found.iter().any(|(o, s)| still_ours(o.pid, *s)) {
        std::thread::sleep(Duration::from_millis(50));
    }
    for (o, start) in &found {
        if still_ours(o.pid, *start) {
            let _ = sys::signal_pid(o.pid, *start, Some(Sig::SIGKILL));
        }
    }
    Ok(found.into_iter().map(|(o, _)| o).collect())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::exec::child::{ENV_ENGAGEMENT, ENV_LANE_RUN};
    use crate::sys;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command};

    /// Other tests in this binary swap `PATH` process-wide (tools::tests); don't depend on that race.
    const TEST_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

    /// Engagement ids no real hunt uses, unique per test process and per test.
    fn eng(n: i64) -> i64 {
        8_000_000_000 + i64::from(sys::my_pid()) * 100 + n
    }

    fn marked(engagement: i64, lane: i64, script: &str) -> Child {
        Command::new("sh")
            .args(["-c", script])
            .env("PATH", TEST_PATH)
            .env(ENV_ENGAGEMENT, engagement.to_string())
            .env(ENV_LANE_RUN, lane.to_string())
            .process_group(0)
            .spawn()
            .expect("spawn sh")
    }

    fn alive_with(engagement: i64) -> Vec<i32> {
        let want = engagement.to_string();
        sys::proc_table()
            .into_iter()
            .filter(|p| p.alive() && sys::proc_env_var(p.pid, ENV_ENGAGEMENT).as_deref() == Some(want.as_str()))
            .map(|p| p.pid)
            .collect()
    }

    fn wait_until(mut f: impl FnMut() -> bool) -> bool {
        for _ in 0..100 {
            if f() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        f()
    }

    #[test]
    fn register_refuses_init_and_own_group() {
        let r = ProcRegistry::new();
        r.register(0);
        r.register(1);
        r.register(sys::my_pgid());
        r.register(sys::my_pid());
        assert!(r.groups().is_empty());
        r.register(4_000_000);
        r.unregister(4_000_000);
        assert!(r.groups().is_empty());
        r.kill_all(); // nothing registered: nothing to do
    }

    /// Two engagements side by side; killing everything of one never touches the other.
    #[test]
    fn kill_all_spares_another_registry() {
        sys::become_subreaper().expect("subreaper");
        let (ea, eb) = (eng(1), eng(2));
        let (a, b) = (ProcRegistry::new(), ProcRegistry::new());
        let script = "sleep 30 & setsid sleep 30 & sleep 30 & wait";
        let mut ca = marked(ea, 1, script);
        let mut cb = marked(eb, 1, script);
        a.register_lane(ca.id() as i32, ea, 1);
        b.register_lane(cb.id() as i32, eb, 1);
        assert!(wait_until(|| alive_with(ea).len() == 4 && alive_with(eb).len() == 4), "sh + 3 sleeps each");
        let b_before = alive_with(eb);

        a.kill_all();
        let _ = ca.wait();
        assert!(wait_until(|| alive_with(ea).is_empty()), "A's group and its setsid child are gone: {:?}", alive_with(ea));
        assert_eq!(alive_with(eb), b_before, "B untouched");

        b.kill_all();
        let _ = cb.wait();
        assert!(wait_until(|| alive_with(eb).is_empty()), "B gone after its own kill_all");
    }

    #[test]
    fn orphans_list_and_kill_only_with_a_free_lock() {
        let e = eng(3);
        let data = tempfile::tempdir().expect("tempdir");
        let mut c = marked(e, 9, "exec sleep 30");
        let pid = c.id() as i32;
        assert!(wait_until(|| alive_with(e) == vec![pid]));

        // Our own child is never listed by the public resume listing…
        assert!(ProcRegistry::orphans(e).is_empty());
        // …but it is what a later process would see.
        let listed: Vec<i32> = orphans_where(e, false).into_iter().map(|(o, _)| o.pid).collect();
        assert_eq!(listed, vec![pid]);
        assert!(orphans_where(e, false)[0].0.cmdline.contains("sleep 30"));

        // The engagement is "running": its lock is held, so nothing is killed.
        let held = sys::try_lock_exclusive(&crate::sched::control::lock_path(data.path(), e)).unwrap().unwrap();
        assert_eq!(kill_orphans_where(data.path(), e, false), Err(OrphanKillError::LockHeld));
        assert_eq!(alive_with(e), vec![pid]);
        drop(held);

        // Its owner is dead: the lock is free and the orphan goes.
        let killed = kill_orphans_where(data.path(), e, false).expect("kill");
        assert_eq!(killed.iter().map(|o| o.pid).collect::<Vec<_>>(), vec![pid]);
        let st = c.wait().expect("reap");
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(st.signal(), Some(15), "SIGTERM was enough");
        assert!(alive_with(e).is_empty());
    }

    #[test]
    fn other_engagements_are_never_orphans() {
        let (e, other) = (eng(4), eng(5));
        let data = tempfile::tempdir().expect("tempdir");
        let mut c = marked(other, 1, "exec sleep 30");
        assert!(wait_until(|| alive_with(other).len() == 1));
        assert!(orphans_where(e, false).is_empty());
        assert_eq!(kill_orphans_where(data.path(), e, false), Ok(vec![]));
        assert_eq!(alive_with(other).len(), 1, "another engagement's process survives");
        let _ = c.kill();
        let _ = c.wait();
    }
}
