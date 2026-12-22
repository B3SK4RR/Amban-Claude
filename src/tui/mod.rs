//! The TUI: one `App` task owns all UI state (`update(Msg) -> Vec<Cmd>`), views are pure render
//! functions, input is read in one place, and every effect goes through `anim::fx`. Commands leave
//! through `CmdOutbox`, never awaited. Frame policy: a key draws at once, lane data at most 30 times a
//! second, the animation clock steps 30/20/12 fps by load, idle at 1 Hz.
pub mod anim;
pub mod app;
pub mod caps;
pub mod graph;
pub mod input;
pub mod keymap;
pub mod modal;
pub mod msg;
pub mod terminal;
pub mod theme;
pub mod view;
pub mod widgets;
pub mod window;

use crate::event::{CmdOutbox, EngineCmd, EngineEvent, RingHub};
use app::{App, Cmd, TuiOpts};
use msg::Msg;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// The engine side of the TUI: the event receiver of `TuiSink`'s channel, the command sender, and
/// the hub the lane rings live in; plus what the hunt feeds it from the store.
pub struct TuiIo {
    pub events: mpsc::Receiver<EngineEvent>,
    pub cmds: mpsc::Sender<EngineCmd>,
    pub hub: Arc<RingHub>,
    /// the store-built graph and map, and notices; `None`: the App builds both from events
    pub feed: Option<mpsc::Receiver<Feed>>,
    /// the engagement's saved graph layout, and where changes go
    pub layout: Option<LayoutLink>,
    /// fired once the TUI holds the terminal; dropped unsent when it returns `NoTty` or fails to set
    /// the terminal up, so the caller can start the engine with the plain sink instead
    pub started: Option<tokio::sync::oneshot::Sender<()>>,
}

/// What the hunt hands the App besides engine events.
#[derive(Clone, Debug, PartialEq)]
pub enum Feed {
    /// the chase graph (`graph::chase_model`) and the network map (`graph::netmap_hosts`), rebuilt
    /// from the fact store's rows
    Graph { chase: graph::ChaseModel, hosts: Vec<(IpAddr, graph::NodeState, u16)> },
    /// a one-off notice from outside the engine (the tmux pane opener), shown as a toast
    Notice { title: String, body: String },
    /// a line for the log, where it stays readable after the toast is gone (engagement recall)
    Log(String),
}

/// The chase graph's dragged positions for one engagement: restored before the first event, and
/// sent back whenever they change (at most every `LAYOUT_SAVE_EVERY`) and when the TUI closes.
pub struct LayoutLink {
    pub engagement: i64,
    pub saved: Option<graph::SavedLayout>,
    pub save: mpsc::UnboundedSender<graph::SavedLayout>,
}

/// How often a changed graph layout is sent back to the hunt.
pub const LAYOUT_SAVE_EVERY: Duration = Duration::from_secs(5);

/// How the TUI ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TuiExit {
    /// the operator left (the engine got `Finish` or `Quit` first when the hunt was running)
    Quit,
    /// the engine finished or went away and the operator left afterwards
    EngineDone,
    /// no terminal: run the hunt with the plain sink instead
    NoTty,
}

/// Lane data redraws at most this often.
pub const DATA_FRAME: Duration = Duration::from_millis(33);
/// The idle heartbeat (elapsed-time counters).
pub const IDLE_FRAME: Duration = Duration::from_secs(1);

/// When to draw. Pure: tested without a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FramePolicy {
    pub fps: u32,
    last: Option<Instant>,
    urgent: bool,
    dirty: bool,
}

impl FramePolicy {
    pub fn new(fps: u32) -> FramePolicy {
        FramePolicy { fps: fps.max(1), last: None, urgent: true, dirty: false }
    }
    /// A key, click or resize: draw now.
    pub fn input(&mut self) {
        self.urgent = true;
    }
    /// New lane data: draw within `DATA_FRAME`.
    pub fn data(&mut self) {
        self.dirty = true;
    }
    fn frame(&self) -> Duration {
        Duration::from_millis(1000 / self.fps as u64)
    }
    pub fn should_draw(&self, now: Instant, animating: bool) -> bool {
        let Some(last) = self.last else { return true };
        let since = now.saturating_duration_since(last);
        self.urgent || (self.dirty && since >= DATA_FRAME) || (animating && since >= self.frame()) || since >= IDLE_FRAME
    }
    /// The next moment a frame may be due.
    pub fn next_deadline(&self, now: Instant, animating: bool) -> Instant {
        let Some(last) = self.last else { return now };
        if self.urgent {
            return now;
        }
        let mut wait = IDLE_FRAME;
        if animating {
            wait = wait.min(self.frame());
        }
        if self.dirty {
            wait = wait.min(DATA_FRAME);
        }
        last + wait
    }
    pub fn drew(&mut self, now: Instant) {
        self.last = Some(now);
        self.urgent = false;
        self.dirty = false;
    }
}

#[cfg(unix)]
async fn term_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match (signal(SignalKind::terminate()), signal(SignalKind::hangup())) {
        (Ok(mut t), Ok(mut h)) => {
            tokio::select! {
                _ = t.recv() => {}
                _ = h.recv() => {}
            }
        }
        _ => std::future::pending::<()>().await,
    }
}

#[cfg(not(unix))]
async fn term_signal() {
    std::future::pending::<()>().await
}

/// How long a stopping UI waits for the engine's `Done` before it leaves anyway.
pub const LEAVE_GRACE: Duration = Duration::from_secs(20);

/// Run the TUI until the operator leaves. Without a TTY it returns `TuiExit::NoTty` at once and
/// the caller runs the hunt with the plain sink. `log_dir` receives `tui.log` (file-only tracing).
pub async fn run(io: TuiIo, opts: TuiOpts, log_dir: Option<PathBuf>) -> io::Result<TuiExit> {
    let TuiIo { events: mut engine, cmds, hub, feed, layout, started } = io;
    let mut opts = opts;
    // before the screen is taken, so the first frame has the full size; dropped after it is given back
    let window = if opts.windowed || !terminal::available() { None } else { window::enter() };
    let mut guard = match terminal::try_init(opts.mouse) {
        Ok(g) => g,
        Err(e) if e.kind() == io::ErrorKind::Unsupported => return Ok(TuiExit::NoTty),
        Err(e) => return Err(e),
    };
    // the braille check reads the cursor reply from stdin: before the EventStream starts
    opts.caps = opts.caps.with_braille(caps::braille_check().unwrap_or(true));
    if let Some(tx) = started {
        let _ = tx.send(());
    }
    let _log = log_dir.as_deref().and_then(terminal::init_logging);
    let start = Instant::now();
    let mut app = App::new(opts).with_hub(hub.clone());
    if let Some(l) = &layout {
        if let Some(saved) = l.saved.clone() {
            app.restore_graph_layout(l.engagement, saved);
        }
    }
    let mut last_layout = app.graph_layout();
    let mut layout_checked = start;
    let (mut feed, mut feed_open) = match feed {
        Some(rx) => (rx, true),
        None => (mpsc::channel(1).1, false),
    };
    let size = guard.term.size()?;
    app.update(Msg::Resize(size.width, size.height));
    let mut outbox = CmdOutbox::new(cmds);
    let mut input = input::Input::new();
    let wake = hub.wake();
    let mut policy = FramePolicy::new(app.fx.fps());
    let mut resize = input::ResizeCoalescer::default();
    let mut last_frame = start;
    let mut engine_open = true;
    let mut leaving_since: Option<Instant> = None;
    let mut input_open = true;
    // SIGTERM / SIGHUP: registered once, for the whole run
    let (sig_tx, mut sig_rx) = mpsc::channel::<()>(1);
    let sig_task = tokio::spawn(async move {
        term_signal().await;
        let _ = sig_tx.send(()).await;
    });
    let mut sig_open = true;
    let ms = |t: Instant| t.saturating_duration_since(start).as_millis() as u64;
    let exit = loop {
        let now = Instant::now();
        app.now = ms(now);
        let mut deadline = policy.next_deadline(now, app.animating());
        if let Some(w) = app.fx.wake_in() {
            deadline = deadline.min(now + w);
        }
        if let Some(d) = resize.deadline() {
            deadline = deadline.min(d);
        }
        let mut out: Vec<Cmd> = Vec::new();
        tokio::select! {
            biased;
            ev = input.next(), if input_open => match ev {
                Some(ev) => {
                    app.now = ms(Instant::now());
                    match input::to_msg(ev) {
                        Some(Msg::Resize(w, h)) => resize.push(w, h, Instant::now()),
                        Some(m) => {
                            out.extend(app.update(m));
                            policy.input();
                        }
                        None => {}
                    }
                }
                None => {
                    input_open = false;
                    out.extend(app.update(Msg::Quit));
                }
            },
            sig = sig_rx.recv(), if sig_open => match sig {
                Some(()) => out.extend(app.update(Msg::Quit)),
                None => sig_open = false,
            },
            ev = engine.recv(), if engine_open => match ev {
                Some(ev) => {
                    app.now = ms(Instant::now());
                    out.extend(app.update(Msg::Engine(ev)));
                    // drain what else is waiting, without drawing per event
                    let mut n = 0;
                    while n < 512 {
                        match engine.try_recv() {
                            Ok(ev) => out.extend(app.update(Msg::Engine(ev))),
                            Err(_) => break,
                        }
                        n += 1;
                    }
                    policy.data();
                }
                None => {
                    engine_open = false;
                    app.engine_closed = true;
                    policy.data();
                }
            },
            f = feed.recv(), if feed_open => match f {
                Some(Feed::Graph { chase, hosts }) => {
                    app.set_chase_model(&chase);
                    app.set_netmap(&hosts);
                    policy.data();
                }
                Some(Feed::Notice { title, body }) => {
                    app.toast(widgets::feedback::ToastKind::Info, &title, &body, "");
                    policy.data();
                }
                Some(Feed::Log(text)) => {
                    app.logline("hunt", text);
                    policy.data();
                }
                None => feed_open = false,
            },
            _ = wake.notified() => {
                app.update(Msg::RingsChanged);
                policy.data();
            }
            _ = tokio::time::sleep_until(deadline.into()) => {}
        }
        let now = Instant::now();
        app.now = ms(now);
        if let Some((w, h)) = resize.take(now) {
            app.update(Msg::Resize(w, h));
            policy.input();
        }
        app.update(Msg::Tick);
        for c in out {
            match c {
                Cmd::Engine(cmd) => {
                    if outbox.send(cmd).is_err() {
                        app.engine_closed = true;
                    }
                }
                Cmd::Mouse(on) => {
                    if let Err(e) = guard.set_mouse(on) {
                        tracing::warn!("mouse capture: {}", e);
                    }
                }
                Cmd::Quit => app.exit = true,
            }
        }
        if outbox.flush().is_err() {
            app.engine_closed = true;
        }
        if let Some(l) = &layout {
            if now.saturating_duration_since(layout_checked) >= LAYOUT_SAVE_EVERY {
                layout_checked = now;
                let cur = app.graph_layout();
                if cur != last_layout {
                    let _ = l.save.send(cur.clone());
                    last_layout = cur;
                }
            }
        }
        if app.leaving && leaving_since.is_none() {
            leaving_since = Some(now);
        }
        if app.exit || (app.leaving && (!engine_open || leaving_since.is_some_and(|t| now.duration_since(t) > LEAVE_GRACE))) {
            break if app.hunt.done.is_some() || !engine_open { TuiExit::EngineDone } else { TuiExit::Quit };
        }
        if policy.should_draw(now, app.animating()) {
            let since = now.saturating_duration_since(last_frame);
            let stats = guard.draw(|f| {
                let area = f.area();
                view::draw(&mut app, f.buffer_mut(), area, since);
            })?;
            app.record_frame(stats);
            policy.fps = app.fx.fps();
            policy.drew(now);
            last_frame = now;
        }
    };
    sig_task.abort();
    if let Some(l) = &layout {
        let cur = app.graph_layout();
        if cur != last_layout {
            let _ = l.save.send(cur);
        }
    }
    drop(guard);
    drop(window);
    Ok(exit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_draw_now_data_at_30_fps_idle_at_1_hz() {
        let t0 = Instant::now();
        let mut p = FramePolicy::new(30);
        assert!(p.should_draw(t0, false), "the first frame");
        p.drew(t0);
        let ms = |n| t0 + Duration::from_millis(n);
        assert!(!p.should_draw(ms(5), false));
        p.input();
        assert!(p.should_draw(ms(5), false), "a key draws at once");
        p.drew(ms(5));
        p.data();
        assert!(!p.should_draw(ms(20), false), "data is coalesced");
        assert!(p.should_draw(ms(40), false));
        p.drew(ms(40));
        assert_eq!(p.next_deadline(ms(40), false), ms(1040), "idle: 1 Hz");
        assert_eq!(p.next_deadline(ms(40), true), ms(73), "animating: 30 fps");
        assert!(p.should_draw(ms(1041), false));
    }
}
