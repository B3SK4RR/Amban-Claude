//! OS-level process plumbing: privilege drop, `PR_SET_PDEATHSIG`, subreaper, guarded signalling,
//! `/proc` scans and the engagement `flock`, all behind `cfg(unix)`. Signals never go to pid/pgid 0
//! or 1 or our own pid or group, and a single pid is signalled only after re-reading its
//! `/proc/<pid>/stat` start time, so a reused pid is left alone.
use std::path::PathBuf;

/// Is this process running with an effective uid of 0?
#[cfg(unix)]
pub fn is_root() -> bool {
    nix::unistd::geteuid().is_root()
}

/// Is this process running with an effective uid of 0? Never on non-Unix dev builds.
#[cfg(not(unix))]
pub fn is_root() -> bool {
    false
}

/// Let a closed stdout end the process, as other command-line tools do. Rust ignores SIGPIPE, and then
/// `println!` panics. Only for commands that just print: a hunt must outlive its reader.
pub fn end_on_closed_pipe() {
    #[cfg(unix)]
    // SAFETY: called first thing in `main`, with no other thread, and SIG_DFL installs no handler.
    unsafe {
        let _ = nix::sys::signal::signal(nix::sys::signal::Signal::SIGPIPE, nix::sys::signal::SigHandler::SigDfl);
    }
}

/// The user who ran `sudo beskar ...`: lanes without `needs_root` run as this user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invoker {
    pub uid: u32,
    pub gid: u32,
    /// login name, for `USER`/`LOGNAME`
    pub name: Option<String>,
    /// home directory, for `HOME` (pdtm/go/pipx tools and nuclei templates resolve through it)
    pub home: Option<PathBuf>,
}

/// Parse `SUDO_UID`/`SUDO_GID`. `Ok(None)` when there is nobody to drop to: the variable is
/// unset, empty, or names root. A set but malformed value is an error, so a broken environment
/// fails closed instead of running every lane as root.
pub fn parse_sudo_ids(uid: Option<&str>, gid: Option<&str>) -> Result<Option<(u32, Option<u32>)>, String> {
    let uid = match uid.map(str::trim) {
        None | Some("") => return Ok(None),
        Some(u) => u.parse::<u32>().map_err(|_| format!("SUDO_UID is not a uid: {:?}", u))?,
    };
    if uid == 0 {
        return Ok(None);
    }
    let gid = match gid.map(str::trim) {
        None | Some("") => None,
        Some(g) => Some(g.parse::<u32>().map_err(|_| format!("SUDO_GID is not a gid: {:?}", g))?),
    };
    Ok(Some((uid, gid)))
}

/// The invoking user from `SUDO_UID`/`SUDO_GID` and the password database. `Ok(None)` without
/// `SUDO_UID` (a real root login: lanes keep root and the UI warns).
#[cfg(unix)]
pub fn invoking_user() -> Result<Option<Invoker>, String> {
    let uid = std::env::var("SUDO_UID").ok();
    let gid = std::env::var("SUDO_GID").ok();
    let Some((uid, gid)) = parse_sudo_ids(uid.as_deref(), gid.as_deref())? else {
        return Ok(None);
    };
    let pw = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok().flatten();
    let gid = match (gid, &pw) {
        (Some(g), _) => g,
        (None, Some(pw)) => pw.gid.as_raw(),
        (None, None) => return Err(format!("SUDO_UID={} has no SUDO_GID and no passwd entry", uid)),
    };
    Ok(Some(Invoker {
        uid,
        gid,
        name: pw.as_ref().map(|p| p.name.clone()),
        home: pw.map(|p| p.dir).filter(|d| d.is_absolute()),
    }))
}

/// Never on non-Unix dev builds.
#[cfg(not(unix))]
pub fn invoking_user() -> Result<Option<Invoker>, String> {
    Ok(None)
}

#[cfg(not(unix))]
pub fn free_bytes(_path: &std::path::Path) -> Option<u64> {
    None
}

#[cfg(unix)]
pub use unix::*;

#[cfg(unix)]
mod unix {
    use nix::errno::Errno;
    use nix::fcntl::{Flock, FlockArg};
    use nix::sys::signal::{self, Signal};
    use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
    use nix::unistd::{self, Gid, Pid, Uid};
    use std::collections::{BTreeSet, HashMap};
    use std::fs::File;
    use std::io;
    use std::path::Path;

    /// The forked child's setup between `fork` and `exec`: drop to `drop_to` and prove root cannot be
    /// regained, **then** `PR_SET_PDEATHSIG = SIGKILL` (a credential change clears it), and bail out if
    /// `parent` already died. Only async-signal-safe calls, no allocation.
    pub fn lane_child_setup(drop_to: Option<(u32, u32)>, parent: i32) -> io::Result<()> {
        if let Some((uid, gid)) = drop_to {
            unistd::setgroups(&[])?;
            unistd::setgid(Gid::from_raw(gid))?;
            unistd::setuid(Uid::from_raw(uid))?;
            let regained = uid != 0 && unistd::setuid(Uid::from_raw(0)).is_ok();
            if regained || unistd::getuid().as_raw() != uid || unistd::geteuid().as_raw() != uid {
                return Err(io::Error::from_raw_os_error(nix::libc::EPERM));
            }
        }
        nix::sys::prctl::set_pdeathsig(Signal::SIGKILL)?;
        if unistd::getppid().as_raw() != parent {
            return Err(io::Error::from_raw_os_error(nix::libc::ESRCH));
        }
        Ok(())
    }

    /// Bytes an unprivileged user can still write on the disk that holds `path`.
    pub fn free_bytes(path: &Path) -> Option<u64> {
        let s = nix::sys::statvfs::statvfs(path).ok()?;
        Some((s.blocks_available() as u64).saturating_mul(s.fragment_size() as u64))
    }

    /// Make this process the subreaper of its descendants (`PR_SET_CHILD_SUBREAPER`): tools that
    /// `setsid` away from their group re-parent to beskar and can still be found. Idempotent.
    pub fn become_subreaper() -> io::Result<()> {
        nix::sys::prctl::set_child_subreaper(true)?;
        Ok(())
    }

    pub fn is_subreaper() -> bool {
        nix::sys::prctl::get_child_subreaper().unwrap_or(false)
    }

    pub fn my_pid() -> i32 {
        unistd::getpid().as_raw()
    }

    pub fn my_pgid() -> i32 {
        unistd::getpgrp().as_raw()
    }

    /// One `/proc/<pid>/stat` row.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ProcInfo {
        pub pid: i32,
        pub ppid: i32,
        pub pgid: i32,
        pub sid: i32,
        /// `R`, `S`, `D`, `Z`, …
        pub state: char,
        /// start time in clock ticks after boot: (pid, start) names one process for its lifetime
        pub start: u64,
    }

    impl ProcInfo {
        /// Still running (not a zombie waiting to be reaped).
        pub fn alive(&self) -> bool {
            !matches!(self.state, 'Z' | 'X' | 'x')
        }
    }

    /// Parse a `/proc/<pid>/stat` line. The command name may contain spaces and parentheses, so
    /// the fields are read after the **last** `)`.
    pub fn parse_stat(line: &str) -> Option<ProcInfo> {
        let pid = line.split_whitespace().next()?.parse().ok()?;
        let rest = &line[line.rfind(')')? + 1..];
        let f: Vec<&str> = rest.split_whitespace().collect();
        Some(ProcInfo {
            pid,
            state: f.first()?.chars().next()?,
            ppid: f.get(1)?.parse().ok()?,
            pgid: f.get(2)?.parse().ok()?,
            sid: f.get(3)?.parse().ok()?,
            start: f.get(19)?.parse().ok()?,
        })
    }

    pub fn proc_info(pid: i32) -> Option<ProcInfo> {
        if pid <= 0 {
            return None;
        }
        parse_stat(&std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?)
    }

    /// Every process visible in `/proc`.
    pub fn proc_table() -> Vec<ProcInfo> {
        let Ok(rd) = std::fs::read_dir("/proc") else { return Vec::new() };
        rd.flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
            .filter_map(proc_info)
            .collect()
    }

    /// The pids below `roots` in `table` (not the roots themselves), following ppid links.
    pub fn descendants(table: &[ProcInfo], roots: &[i32]) -> BTreeSet<i32> {
        let mut kids: HashMap<i32, Vec<i32>> = HashMap::new();
        for p in table {
            kids.entry(p.ppid).or_default().push(p.pid);
        }
        let mut out = BTreeSet::new();
        let mut stack: Vec<i32> = roots.to_vec();
        while let Some(pid) = stack.pop() {
            for &k in kids.get(&pid).map(Vec::as_slice).unwrap_or(&[]) {
                if !roots.contains(&k) && out.insert(k) {
                    stack.push(k);
                }
            }
        }
        out
    }

    /// One variable from `/proc/<pid>/environ` (the environment the process was exec'd with).
    /// `None` for zombies, other users' processes (without root) and processes that are gone.
    pub fn proc_env_var(pid: i32, key: &str) -> Option<String> {
        let raw = std::fs::read(format!("/proc/{}/environ", pid)).ok()?;
        env_var_in(&raw, key)
    }

    /// Look `key` up in a NUL-separated environment block.
    pub fn env_var_in(raw: &[u8], key: &str) -> Option<String> {
        raw.split(|&b| b == 0).find_map(|kv| {
            let rest = kv.strip_prefix(key.as_bytes())?.strip_prefix(b"=")?;
            Some(String::from_utf8_lossy(rest).into_owned())
        })
    }

    /// `/proc/<pid>/cmdline` for display: arguments joined by spaces, control characters replaced,
    /// capped at 512 characters (it carries target-derived values).
    pub fn proc_cmdline(pid: i32) -> String {
        let raw = std::fs::read(format!("/proc/{}/cmdline", pid)).unwrap_or_default();
        printable_cmdline(&raw)
    }

    pub fn printable_cmdline(raw: &[u8]) -> String {
        let s = String::from_utf8_lossy(raw);
        let mut out: String = s
            .trim_end_matches('\0')
            .chars()
            .map(|c| if c == '\0' { ' ' } else if c.is_control() { '?' } else { c })
            .take(512)
            .collect();
        if s.chars().count() > 512 {
            out.push('…');
        }
        out
    }

    fn refuse() -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, "refusing to signal pid/pgid 0, 1, or beskar itself")
    }

    /// Signal a whole process group (`None` only probes). Refuses 0, 1 and **our own group**, so a bug
    /// can never take down beskar, its terminal or the cargo that runs the tests.
    pub fn signal_group(pgid: i32, sig: Option<Signal>) -> io::Result<()> {
        if pgid <= 1 || pgid == my_pgid() || pgid == my_pid() {
            return Err(refuse());
        }
        signal::killpg(Pid::from_raw(pgid), sig)?;
        Ok(())
    }

    /// Signal one process, but only if it is still the process the caller saw: its start time
    /// must still be `start`. `Ok(false)` when it is gone or the pid was reused.
    pub fn signal_pid(pid: i32, start: u64, sig: Option<Signal>) -> io::Result<bool> {
        if pid <= 1 || pid == my_pid() {
            return Err(refuse());
        }
        match proc_info(pid) {
            Some(p) if p.start == start => match signal::kill(Pid::from_raw(pid), sig) {
                Ok(()) => Ok(true),
                Err(Errno::ESRCH) => Ok(false),
                Err(e) => Err(e.into()),
            },
            _ => Ok(false),
        }
    }

    /// Reap every exited child of ours in group `pgid` without blocking. Call it only after the group
    /// leader was reaped by whoever spawned it, or it would steal the leader's status.
    pub fn reap_group(pgid: i32) {
        if pgid <= 1 || pgid == my_pgid() {
            return;
        }
        while let Ok(st) = waitpid(Pid::from_raw(-pgid), Some(WaitPidFlag::WNOHANG)) {
            if st == WaitStatus::StillAlive {
                break;
            }
        }
    }

    /// Reap one exited child of ours, without blocking. Only for processes nobody else waits on
    /// (descendants that re-parented to us as subreaper). `true` once it is reaped.
    pub fn reap_pid(pid: i32) -> bool {
        if pid <= 1 || pid == my_pid() {
            return false;
        }
        matches!(waitpid(Pid::from_raw(pid), Some(WaitPidFlag::WNOHANG)), Ok(st) if st != WaitStatus::StillAlive)
    }

    /// An exclusive `flock` (the engagement lock). Released on drop.
    #[derive(Debug)]
    pub struct FileLock {
        _lock: Flock<File>,
    }

    /// Try to take an exclusive `flock` on `path` without blocking, creating the file (and its
    /// directory) when missing. `Ok(None)`: someone else holds it.
    pub fn try_lock_exclusive(path: &Path) -> io::Result<Option<FileLock>> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(lock) => Ok(Some(FileLock { _lock: lock })),
            Err((_, Errno::EWOULDBLOCK)) => Ok(None),
            Err((_, e)) => Err(e.into()),
        }
    }

    pub use nix::sys::signal::Signal as Sig;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudo_ids_parse_and_fail_closed() {
        assert_eq!(parse_sudo_ids(None, None), Ok(None));
        assert_eq!(parse_sudo_ids(Some(""), Some("1000")), Ok(None));
        assert_eq!(parse_sudo_ids(Some("0"), Some("0")), Ok(None), "sudo from root: nobody to drop to");
        assert_eq!(parse_sudo_ids(Some("1000"), Some("1001")), Ok(Some((1000, Some(1001)))));
        assert_eq!(parse_sudo_ids(Some(" 1000 "), None), Ok(Some((1000, None))));
        assert!(parse_sudo_ids(Some("kali"), Some("1000")).is_err());
        assert!(parse_sudo_ids(Some("1000"), Some("-1")).is_err());
        assert!(parse_sudo_ids(Some("4294967296"), None).is_err());
    }

    #[cfg(unix)]
    mod unix {
        use super::super::*;

        #[test]
        fn stat_parsing_survives_hostile_comm() {
            let line = "4242 (a) b (c) ) S 17 4242 4242 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 987654 1 2 3";
            let p = parse_stat(line).expect("parses");
            assert_eq!((p.pid, p.ppid, p.pgid, p.sid, p.state, p.start), (4242, 17, 4242, 4242, 'S', 987654));
            assert!(p.alive());
            assert!(parse_stat("garbage").is_none());
            assert!(parse_stat("12 (x) Z 1").is_none(), "truncated rows are rejected");
        }

        #[test]
        fn own_process_is_visible() {
            let me = proc_info(my_pid()).expect("own stat");
            assert_eq!(me.pid, my_pid());
            assert!(me.alive());
            assert!(proc_table().iter().any(|p| p.pid == my_pid()));
        }

        #[test]
        fn descendants_follow_ppid_links() {
            let p = |pid, ppid| ProcInfo { pid, ppid, pgid: pid, sid: pid, state: 'S', start: 1 };
            let table = [p(10, 1), p(11, 10), p(12, 11), p(13, 1), p(14, 12)];
            let d = descendants(&table, &[10]);
            assert_eq!(d.into_iter().collect::<Vec<_>>(), vec![11, 12, 14]);
            assert!(descendants(&table, &[13]).is_empty());
        }

        #[test]
        fn env_blocks_match_whole_keys_only() {
            let raw = b"PATH=/bin\0BESKAR_ENGAGEMENT_X=1\0BESKAR_ENGAGEMENT=7\0BESKAR_LANE_RUN=12\0";
            assert_eq!(env_var_in(raw, "BESKAR_ENGAGEMENT").as_deref(), Some("7"));
            assert_eq!(env_var_in(raw, "BESKAR_LANE_RUN").as_deref(), Some("12"));
            assert_eq!(env_var_in(raw, "BESKAR"), None);
            assert_eq!(env_var_in(b"", "PATH"), None);
        }

        #[test]
        fn cmdline_is_printable_and_capped() {
            assert_eq!(printable_cmdline(b"nmap\0-sV\0\x1b]52;c;x\x07\0"), "nmap -sV ?]52;c;x?");
            let long = vec![b'a'; 2000];
            let s = printable_cmdline(&long);
            assert_eq!(s.chars().count(), 513);
            assert!(s.ends_with('…'));
        }

        /// Signal 0 only probes, so even a broken guard could not hurt anything here.
        #[test]
        fn guards_refuse_init_self_and_own_group() {
            assert!(signal_group(0, None).is_err());
            assert!(signal_group(1, None).is_err());
            assert!(signal_group(my_pgid(), None).is_err());
            assert!(signal_group(my_pid(), None).is_err());
            assert!(signal_pid(1, 0, None).is_err());
            assert!(signal_pid(my_pid(), 0, None).is_err());
            assert!(!reap_pid(1));
        }

        #[test]
        fn signal_pid_skips_a_reused_pid() {
            let mut child = std::process::Command::new("/bin/sleep").arg("30").spawn().expect("sleep");
            let pid = child.id() as i32;
            let info = proc_info(pid).expect("child stat");
            assert_eq!(signal_pid(pid, info.start + 1, None).ok(), Some(false), "wrong start time: untouched");
            assert_eq!(signal_pid(pid, info.start, Some(Sig::SIGKILL)).ok(), Some(true));
            let st = child.wait().expect("wait");
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(st.signal(), Some(9));
        }

        #[test]
        fn flock_is_exclusive_across_open_files() {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("locks").join("engagement-1.lock");
            let held = try_lock_exclusive(&path).expect("lock").expect("free");
            assert!(try_lock_exclusive(&path).expect("lock").is_none(), "second taker must see it held");
            drop(held);
            assert!(try_lock_exclusive(&path).expect("lock").is_some(), "released on drop");
        }

        #[test]
        fn subreaper_can_be_set() {
            become_subreaper().expect("prctl");
            assert!(is_subreaper());
        }
    }
}
