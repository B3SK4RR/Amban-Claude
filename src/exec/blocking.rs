//! The blocking runner for one-shot commands outside a hunt's lanes: tool installs (apt, pdtm, go,
//! pipx, release binaries), the self-heal pass and `beskar doctor`. Lanes never come here: they run
//! through [`super::child`] (process groups, capped capture, cancel).
use parking_lot::Mutex;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

pub enum ExecStatus {
    Done,
    Timeout,
    Cancelled,
    SpawnFail(String),
}

pub struct ExecRes {
    pub status: ExecStatus,
    pub code: Option<i32>,
    pub out: String,
    pub err: String,
    pub secs: f64,
}

/// Split a command line into argv, honoring simple single/double quotes and backslashes.
pub fn shell_split(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut in_tok = false;
    let mut quote: Option<char> = None;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    in_tok = true;
                }
                '\\' => {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                        in_tok = true;
                    }
                }
                c if c.is_whitespace() => {
                    if in_tok {
                        out.push(std::mem::take(&mut cur));
                        in_tok = false;
                    }
                }
                _ => {
                    cur.push(c);
                    in_tok = true;
                }
            },
        }
    }
    if in_tok {
        out.push(cur);
    }
    out
}

pub fn run(argv: &[String], timeout_s: u64, label: &str, out: &crate::out::Out) -> ExecRes {
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]);
    run_command(cmd, timeout_s, label, out)
}

/// [`run`] for a prepared `Command` (an install that drops to the invoking user needs one). At the
/// time limit or on cancel everything the command started is stopped with it.
pub fn run_command(mut cmd: Command, timeout_s: u64, label: &str, out: &crate::out::Out) -> ExecRes {
    let start = Instant::now();
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return ExecRes { status: ExecStatus::SpawnFail(e.to_string()), code: None, out: String::new(), err: String::new(), secs: 0.0 },
    };
    // installs and updates run beside a hunt: they step back when both want the CPU
    #[cfg(unix)]
    // SAFETY: setpriority takes plain integers; the group is the child's own, made above
    unsafe {
        nix::libc::setpriority(nix::libc::PRIO_PGRP, child.id(), 10);
    }
    let so = Capture::start(child.stdout.take(), 16 * 1024 * 1024);
    let se = Capture::start(child.stderr.take(), 4 * 1024 * 1024);
    out.run_start(label);
    let (mut tick, mut timed_out, mut cancelled) = (0usize, false, false);
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code(),
            Ok(None) => {}
            Err(_) => break None,
        }
        if out.cancelled() || start.elapsed().as_secs() >= timeout_s {
            cancelled = out.cancelled();
            timed_out = !cancelled;
            break stop(&mut child);
        }
        out.tick(label, start.elapsed().as_secs(), tick);
        tick += 1;
        thread::sleep(Duration::from_millis(90));
    };
    out.run_end();
    let status = if cancelled {
        ExecStatus::Cancelled
    } else if timed_out {
        ExecStatus::Timeout
    } else {
        ExecStatus::Done
    };
    ExecRes { status, code, out: so.finish(), err: se.finish(), secs: start.elapsed().as_secs_f64() }
}

/// How long a stopped command gets to end by itself: apt leaves a clean package state on SIGTERM.
#[cfg(unix)]
const GRACE: Duration = Duration::from_secs(10);

/// TERM to the command's own process group, KILL after [`GRACE`].
#[cfg(unix)]
fn stop(child: &mut Child) -> Option<i32> {
    use nix::sys::signal::Signal;
    let pgid = child.id() as i32;
    let signal = |sig: Signal| {
        let refused = crate::sys::signal_group(pgid, Some(sig)).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        // a command under sudo belongs to root
        if refused && !crate::sys::is_root() {
            let name = format!("-{}", sig.as_str().trim_start_matches("SIG"));
            let _ = Command::new("sudo").args(["-n", "kill", &name, "--", &format!("-{}", pgid)]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
    };
    signal(Signal::SIGTERM);
    let end = Instant::now() + GRACE;
    while Instant::now() < end {
        match child.try_wait() {
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            // the leader is gone; whatever it left behind goes too
            Ok(Some(st)) => {
                signal(Signal::SIGKILL);
                return st.code();
            }
            Err(_) => break,
        }
    }
    signal(Signal::SIGKILL);
    let _ = child.kill();
    child.wait().ok().and_then(|s| s.code())
}

#[cfg(not(unix))]
fn stop(child: &mut Child) -> Option<i32> {
    let _ = child.kill();
    child.wait().ok().and_then(|s| s.code())
}

/// A pipe read on its own thread. Something the command left running may hold the pipe open, so the
/// end is never waited for longer than [`Capture::DRAIN`].
struct Capture {
    buf: Arc<Mutex<Vec<u8>>>,
    done: mpsc::Receiver<()>,
}

impl Capture {
    const DRAIN: Duration = Duration::from_secs(2);

    fn start<R: Read + Send + 'static>(pipe: Option<R>, cap: usize) -> Capture {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let (tx, done) = mpsc::channel();
        let to = buf.clone();
        thread::spawn(move || {
            let Some(mut p) = pipe else { return };
            let mut chunk = [0u8; 16 * 1024];
            while let Ok(n) = p.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                let mut b = to.lock();
                let room = cap.saturating_sub(b.len()).min(n);
                b.extend_from_slice(&chunk[..room]);
            }
            let _ = tx.send(());
        });
        Capture { buf, done }
    }

    fn finish(self) -> String {
        let _ = self.done.recv_timeout(Self::DRAIN);
        String::from_utf8_lossy(&self.buf.lock()).into_owned()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// An install's time limit ends everything the install started, and nothing waits for a pipe a
    /// left-over process holds.
    #[test]
    fn a_time_limit_stops_the_whole_group() {
        let argv: Vec<String> = ["sh", "-c", "echo early; sleep 300 & echo $!; wait"].iter().map(|s| s.to_string()).collect();
        let r = run(&argv, 1, "x", &crate::out::Out::quiet());
        assert!(matches!(r.status, ExecStatus::Timeout));
        assert!(r.secs < 8.0, "{}", r.secs);
        let mut lines = r.out.lines();
        assert_eq!(lines.next(), Some("early"));
        let pid: i32 = lines.next().unwrap().parse().unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while crate::sys::proc_info(pid).is_some_and(|p| p.state != 'Z') {
            assert!(Instant::now() < end, "the install's child {} is still running", pid);
            thread::sleep(Duration::from_millis(50));
        }
    }
}
