//! The terminal window goes full screen while the TUI runs, and back when it ends. X11: the window manager
//! is asked directly (EWMH `_NET_WM_STATE`), for the window that belongs to this process or to the attached
//! tmux client. Anywhere else the terminal gets the xterm sequence, which it may ignore.
use std::io::Write;

/// Full screen until dropped.
pub enum FullScreen {
    #[cfg(unix)]
    X11(u32),
    Sequence,
}

/// Go full screen. `None`: it already was, or there is nobody to ask.
pub fn enter() -> Option<FullScreen> {
    #[cfg(unix)]
    match x11::enter() {
        x11::Asked::Done(window) => return Some(FullScreen::X11(window)),
        x11::Asked::Already => return None,
        x11::Asked::NoWindow => {}
    }
    // tmux swallows it and the Linux console has no window
    if std::env::var_os("TMUX").is_some() || std::env::var("TERM").is_ok_and(|t| t == "linux") {
        return None;
    }
    sequence(b"\x1b[10;1t").then_some(FullScreen::Sequence)
}

fn sequence(s: &[u8]) -> bool {
    let mut out = std::io::stdout();
    out.write_all(s).and_then(|_| out.flush()).is_ok()
}

impl Drop for FullScreen {
    fn drop(&mut self) {
        match self {
            #[cfg(unix)]
            FullScreen::X11(window) => x11::leave(*window),
            FullScreen::Sequence => {
                sequence(b"\x1b[10;0t");
            }
        }
    }
}

#[cfg(unix)]
mod x11 {
    use ratatui::crossterm::terminal;
    use std::collections::HashSet;
    use std::time::{Duration, Instant};
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{Atom, AtomEnum, ClientMessageEvent, ConnectionExt, EventMask, Window};
    use x11rb::rust_connection::RustConnection;

    pub enum Asked {
        Done(u32),
        Already,
        NoWindow,
    }

    /// How long the window manager and the terminal get to answer.
    const PATIENCE: Duration = Duration::from_millis(700);
    const REMOVE: u32 = 0;
    const ADD: u32 = 1;

    struct Wm {
        conn: RustConnection,
        root: Window,
        state: Atom,
        full: Atom,
    }

    impl Wm {
        /// Only a display on this machine: behind `ssh -X` the terminal is someone else's window.
        fn connect() -> Option<Wm> {
            let display = std::env::var("DISPLAY").ok()?;
            if !display.starts_with(':') && !display.starts_with("unix:") {
                return None;
            }
            let (conn, screen) = RustConnection::connect(None).ok()?;
            let root = conn.setup().roots.get(screen)?.root;
            let mut wm = Wm { conn, root, state: 0, full: 0 };
            wm.state = wm.atom("_NET_WM_STATE")?;
            wm.full = wm.atom("_NET_WM_STATE_FULLSCREEN")?;
            Some(wm)
        }

        fn atom(&self, name: &str) -> Option<Atom> {
            Some(self.conn.intern_atom(false, name.as_bytes()).ok()?.reply().ok()?.atom)
        }

        fn list(&self, window: Window, prop: Atom, kind: AtomEnum) -> Vec<u32> {
            let reply = self.conn.get_property(false, window, prop, kind, 0, 4096).ok().and_then(|c| c.reply().ok());
            reply.and_then(|r| r.value32().map(|v| v.collect())).unwrap_or_default()
        }

        fn is_full(&self, window: Window) -> bool {
            self.list(window, self.state, AtomEnum::ATOM).contains(&self.full)
        }

        /// The terminal's window: the active one if it is ours, else the first of ours.
        fn terminal(&self) -> Option<Window> {
            let (active, clients, pid) = (self.atom("_NET_ACTIVE_WINDOW")?, self.atom("_NET_CLIENT_LIST")?, self.atom("_NET_WM_PID")?);
            let clients = self.list(self.root, clients, AtomEnum::WINDOW);
            let mut order = self.list(self.root, active, AtomEnum::WINDOW);
            order.extend(&clients);
            let ours = super::owners();
            let owned = |w: &Window| self.list(*w, pid, AtomEnum::CARDINAL).first().is_some_and(|p| ours.contains(p));
            order.into_iter().filter(|w| clients.contains(w)).find(owned).or_else(|| self.by_window_id(&clients))
        }

        /// `WINDOWID`, for a terminal that sets no pid. tmux keeps the value of the terminal it started in.
        fn by_window_id(&self, clients: &[Window]) -> Option<Window> {
            if std::env::var_os("TMUX").is_some() {
                return None;
            }
            let mut w: Window = std::env::var("WINDOWID").ok()?.trim().parse().ok()?;
            for _ in 0..16 {
                if clients.contains(&w) {
                    return Some(w);
                }
                w = self.conn.query_tree(w).ok()?.reply().ok()?.parent;
            }
            None
        }

        fn ask(&self, window: Window, action: u32) -> Option<()> {
            let ev = ClientMessageEvent::new(32, window, self.state, [action, self.full, 0, 1, 0]);
            self.conn.send_event(false, self.root, EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY, ev).ok()?;
            self.conn.flush().ok()
        }
    }

    fn wait(mut done: impl FnMut() -> bool) -> bool {
        let start = Instant::now();
        while !done() {
            if start.elapsed() > PATIENCE {
                return false;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        true
    }

    pub fn enter() -> Asked {
        let Some(wm) = Wm::connect() else { return Asked::NoWindow };
        let Some(window) = wm.terminal() else { return Asked::NoWindow };
        if wm.is_full(window) {
            return Asked::Already;
        }
        let before = terminal::size().ok();
        if wm.ask(window, ADD).is_none() || !wait(|| wm.is_full(window)) {
            return Asked::NoWindow;
        }
        // the first frame should already have the new size
        wait(|| terminal::size().ok() != before);
        Asked::Done(window)
    }

    pub fn leave(window: Window) {
        if let Some(wm) = Wm::connect() {
            if wm.ask(window, REMOVE).is_some() {
                wait(|| !wm.is_full(window));
            }
        }
    }

    /// `pids` and all their ancestors.
    pub fn ancestors(pids: impl IntoIterator<Item = u32>, parent: impl Fn(u32) -> Option<u32>) -> HashSet<u32> {
        let mut out = HashSet::new();
        for mut pid in pids {
            while pid > 1 && out.insert(pid) {
                pid = parent(pid).unwrap_or(0);
            }
        }
        out
    }
}

/// This process and the attached tmux client, with every process above them: the terminal is one of these.
#[cfg(unix)]
fn owners() -> std::collections::HashSet<u32> {
    let mut pids = vec![std::process::id()];
    if let Some(socket) = std::env::var("TMUX").ok().and_then(|t| t.split(',').next().map(str::to_string)) {
        let client = std::process::Command::new("tmux").args(["-S", &socket, "display-message", "-p", "#{client_pid}"]).output();
        pids.extend(client.ok().and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().ok()));
    }
    x11::ancestors(pids, |pid| {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        status.lines().find_map(|l| l.strip_prefix("PPid:")).and_then(|v| v.trim().parse().ok())
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn ancestors_stop_at_init_and_at_a_loop() {
        let up = |p: u32| match p {
            50 => Some(40),
            40 => Some(1),
            7 => Some(8),
            8 => Some(7),
            _ => None,
        };
        let mut got: Vec<u32> = x11::ancestors([50, 7, 99], up).into_iter().collect();
        got.sort();
        assert_eq!(got, [7, 8, 40, 50, 99]);
    }

    #[test]
    fn this_process_has_its_parent_among_the_owners() {
        let o = owners();
        assert!(o.contains(&std::process::id()) && o.contains(&std::os::unix::process::parent_id()));
    }
}
