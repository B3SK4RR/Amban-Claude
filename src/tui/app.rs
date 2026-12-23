//! The single-owner `App`: all UI state, and `update(Msg)` returning `Vec<Cmd>`. It never awaits,
//! touches the store or writes to the terminal, so it is unit-tested without one. Every animation is
//! a function of time (`App::now`), never of a frame count. Every target-controlled string is cleaned
//! with `fact::sanitize` and `safe` (OSC 52 and title spoofs render inert).
use crate::commands::teach::{self, Note};
use crate::event::{ApprovalKind, DoneInfo, DoneStatus, EngineCmd, EngineEvent, ProgressUnit, RingHub, Tally};
use crate::fact::model::{FactKind, ScopeStatus, Severity};
use crate::fact::sanitize;
use crate::lane::model::Mode;
use crate::sched::LaneState;
use crate::tui::anim::fx::{FrameStats, Fx, FxKey, FxKind};
use crate::tui::caps::{Caps, ColorTier, GlyphTier};
use crate::tui::graph::{ChaseGraph, EdgeState, GraphEdge, GraphNode, NetMap, NodeState, SavedLayout};
use crate::tui::keymap::{Action, Keymap};
use crate::tui::modal::{self, EvidenceOf, Modal};
use crate::tui::msg::Msg;
use crate::tui::theme::{Theme, ThemeName};
use crate::tui::view::{self, Hit};
use crate::tui::widgets::feedback::ToastKind;
use crate::tui::widgets::rows::LaneLook;
use crate::tui::widgets::spinner::{self, SpinKind};
use crate::tui::widgets::Paint;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// Lines of a lane's ring kept for the detail view.
pub const TAIL_LINES: usize = 500;
/// Event log entries kept.
pub const LOG_LINES: usize = 500;
/// Toasts auto-hide after this long unless they need a key.
pub const TOAST_MS: u64 = 6000;
/// Display cap for one target-controlled string.
pub const SAFE_CHARS: usize = 512;

/// A target-controlled string made safe to show on one line: escape sequences and controls
/// stripped (`fact::sanitize`), newlines and tabs as spaces, capped.
pub fn safe(s: &str) -> String {
    let c = sanitize::clean_max(s.as_bytes(), SAFE_CHARS);
    c.chars().map(|ch| if ch == '\n' || ch == '\t' { ' ' } else { ch }).collect()
}

/// What `update` asks the loop to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cmd {
    /// to the supervisor, through `CmdOutbox` (never awaited)
    Engine(EngineCmd),
    /// mouse capture on/off
    Mouse(bool),
    /// leave the UI
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pane {
    Lanes,
    Detail,
    Findings,
    Approvals,
    Graph,
}

/// The full-screen views.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Screen {
    /// Layout A (or its compact form)
    Deck,
    /// the lane detail, full screen (Enter; Esc returns)
    Detail,
    /// findings by severity (accordions)
    Findings,
    /// the chase graph (`g`)
    Graph,
    /// the network map of the seed's /24 (`M`)
    Map,
    /// everything we tried, paged
    Log,
    /// host dossiers (carousel of cards)
    Dossier,
    /// the facts tree
    Facts,
}

/// How the terminal is reached (performance policy and the F12 overlay).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Link {
    #[default]
    Local,
    Ssh,
    Tmux,
}

impl Link {
    pub fn from_caps(c: &Caps) -> Link {
        if c.ssh {
            Link::Ssh
        } else if c.tmux {
            Link::Tmux
        } else {
            Link::Local
        }
    }
    pub fn word(self) -> &'static str {
        match self {
            Link::Local => "local",
            Link::Ssh => "ssh",
            Link::Tmux => "tmux",
        }
    }
}

/// Startup options (from the CLI and config).
#[derive(Clone, Debug, Default)]
pub struct TuiOpts {
    pub calm: bool,
    pub no_splash: bool,
    /// leave the terminal window at its size
    pub windowed: bool,
    /// mouse capture at start (on by default)
    pub mouse: bool,
    pub theme: ThemeName,
    pub caps: Caps,
    pub easter_eggs: bool,
    /// operator notes (`commands::teach::all_notes`), matched against what the hunt finds
    pub notes: Vec<Note>,
    /// a user keymap file (`~/.config/beskar/keys.toml`)
    pub keymap: Option<std::path::PathBuf>,
}

impl TuiOpts {
    pub fn new(caps: Caps) -> TuiOpts {
        TuiOpts { caps, mouse: true, easter_eggs: true, ..TuiOpts::default() }
    }
}

/// Runtime settings (the `s` overlay).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub calm: bool,
    pub mouse: bool,
    pub rain: bool,
    pub eggs: bool,
    pub theme: ThemeName,
    pub color: ColorTier,
    pub glyphs: GlyphTier,
    pub link: Link,
}

/// One lane run as the UI knows it.
#[derive(Clone, Debug, PartialEq)]
pub struct LaneView {
    pub id: i64,
    pub lane: String,
    pub subject: String,
    pub state: LaneState,
    pub reason: String,
    pub secs: f64,
    /// app ms when it started running
    pub started: Option<u64>,
    /// app ms of the last state change (sort: newest first)
    pub changed: u64,
    /// arrival order (the lane log)
    pub seq: u64,
    pub progress: Option<(u64, Option<u64>)>,
    /// recent rates (per second), newest last
    pub rate: Vec<f32>,
    rate_last: Option<(u64, u64)>,
    pub findings: u32,
    /// argv, when known (shape request: the engine does not send it yet)
    pub argv: Option<String>,
    /// the progress unit ("files"), when known
    pub unit: Option<String>,
    pub looted: Option<u32>,
    pub secrets: Option<u32>,
    /// the approval this lane waits on
    pub approval: Option<(i64, String)>,
    pub tail: VecDeque<String>,
    pub ring_gen: u64,
    /// app ms when the newest ring line arrived (it flashes for 300 ms)
    pub last_line: Option<u64>,
    /// stealth profile or throttled: the idle (breath) spinner
    pub throttled: bool,
}

impl LaneView {
    pub fn new(id: i64, lane: &str, subject: &str, now: u64, seq: u64) -> LaneView {
        LaneView {
            id,
            lane: safe(lane),
            subject: safe(subject),
            state: LaneState::Pending,
            reason: String::new(),
            secs: 0.0,
            started: None,
            changed: now,
            seq,
            progress: None,
            rate: Vec::new(),
            rate_last: None,
            findings: 0,
            argv: None,
            unit: None,
            looted: None,
            secrets: None,
            approval: None,
            tail: VecDeque::new(),
            ring_gen: 0,
            last_line: None,
            throttled: false,
        }
    }

    /// How the lane looks.
    pub fn look(&self) -> LaneLook {
        look_of(self.state, &self.reason)
    }

    /// The time column: running lanes tick, finished ones show their duration.
    pub fn time_secs(&self, now: u64) -> Option<u64> {
        match self.state {
            LaneState::Running => self.started.map(|s| now.saturating_sub(s) / 1000),
            LaneState::Pending | LaneState::WaitingApproval => None,
            _ => Some(self.secs.max(0.0) as u64),
        }
    }

    pub fn age_ms(&self, now: u64) -> u64 {
        self.started.map(|s| now.saturating_sub(s)).unwrap_or(0)
    }

    pub fn spin(&self) -> SpinKind {
        if self.throttled {
            SpinKind::Idle
        } else {
            SpinKind::for_lane(&self.lane)
        }
    }

    pub fn phase(&self) -> u64 {
        spinner::phase(&self.lane, &self.subject)
    }

    /// The progress fraction and its count label (`14/23`), when known.
    pub fn progress_label(&self) -> Option<(f32, String)> {
        let (done, total) = self.progress?;
        let total = total?;
        if total == 0 {
            return None;
        }
        Some(((done as f32 / total as f32).clamp(0.0, 1.0), format!("{}/{}", short(done), short(total))))
    }

    /// The note column.
    pub fn note(&self) -> String {
        match self.look() {
            LaneLook::Ready => String::new(),
            LaneLook::Waiting => match &self.approval {
                Some((id, kind)) => format!("{} #{}", kind, id),
                None => self.reason.clone(),
            },
            LaneLook::Running => match self.progress {
                Some((done, None)) => format!("{} {}", short(done), self.unit.as_deref().unwrap_or("done")),
                _ => String::new(),
            },
            LaneLook::Done if self.findings > 0 => format!("+{} finding{}", self.findings, if self.findings == 1 { "" } else { "s" }),
            LaneLook::Done if self.reason.starts_with("info") => "+ intel".to_string(),
            LaneLook::Empty if self.state == LaneState::Skipped => format!("skipped: {}", crate::lane::render::skip_words(&self.reason)),
            LaneLook::Empty if self.reason == crate::sched::lane_task::NO_ANSWER => "no answer".to_string(),
            LaneLook::Empty if self.reason.starts_with("negative") => "nothing found".to_string(),
            _ => self.reason.clone(),
        }
    }
}

/// Short counts: `1.2k`, `30k`.
pub fn short(n: u64) -> String {
    if n < 1000 {
        n.to_string()
    } else if n < 10_000 {
        format!("{:.1}k", n as f64 / 1000.0)
    } else if n < 1_000_000 {
        format!("{}k", n / 1000)
    } else {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    }
}

/// A lane state as one of the eight looks.
pub fn look_of(state: LaneState, reason: &str) -> LaneLook {
    match state {
        LaneState::Pending => LaneLook::Queued,
        LaneState::WaitingApproval => LaneLook::Waiting,
        LaneState::Running => LaneLook::Running,
        LaneState::ReadyForWbird => LaneLook::Ready,
        LaneState::Done if reason.starts_with("negative") => LaneLook::Empty,
        LaneState::Done => LaneLook::Done,
        LaneState::Skipped => LaneLook::Empty,
        LaneState::Failed | LaneState::FailedTransient | LaneState::ToolUnavailable | LaneState::InvalidInput => LaneLook::Failed,
        LaneState::Cancelled | LaneState::Declined => LaneLook::Cancelled,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FindingView {
    pub seq: u64,
    pub lane_run: i64,
    pub lane: String,
    pub severity: Severity,
    pub location: String,
    pub text: String,
    /// every line, for the evidence popover
    pub lines: Vec<String>,
    pub at: u64,
    pub bounty: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ApprovalView {
    pub id: i64,
    pub kind: ApprovalKind,
    pub summary: String,
    pub evidence: String,
    pub argv: Option<String>,
    pub at: u64,
    /// `Some(true)`: approve sent, `Some(false)`: decline sent; waiting for the engine
    pub sent: Option<bool>,
}

impl ApprovalView {
    /// The short kind word and its colour family: SCOPE (ion), FIX (ember), …
    pub fn kind_word(&self) -> &'static str {
        kind_word(self.kind)
    }
}

pub fn kind_word(k: ApprovalKind) -> &'static str {
    match k {
        ApprovalKind::ScopeThirdParty | ApprovalKind::ScopeUnlinked | ApprovalKind::ScopeSubsidiary | ApprovalKind::ScopeNetwork => "SCOPE",
        ApprovalKind::RiskNoisy | ApprovalKind::RiskIntrusive => "RISK",
        ApprovalKind::Endpoint => "ENDPOINT",
        ApprovalKind::Fix => "FIX",
        ApprovalKind::Llm => "LLM",
        ApprovalKind::Cap => "BUDGET",
        ApprovalKind::HostsException => "HOSTS",
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FactView {
    pub id: i64,
    pub kind: FactKind,
    pub summary: String,
    pub subject: String,
    pub scope: ScopeStatus,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Toast {
    pub kind: ToastKind,
    pub title: String,
    pub body: String,
    /// a toast that needs a key stays until it is answered
    pub key: String,
    pub at: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LogEntry {
    /// hunt seconds
    pub at: u64,
    pub kind: &'static str,
    pub text: String,
}

/// The hunt header.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hunt {
    pub target: String,
    pub engagement: i64,
    pub mode: Option<Mode>,
    pub scope: String,
    pub host: Option<String>,
    /// app ms when the hunt started
    pub started: Option<u64>,
    pub done: Option<DoneInfo>,
    pub tally: Tally,
    pub open_ports: usize,
    pub quiescent: Option<u32>,
    /// approvals the operator said no to
    pub declined: u32,
}

/// UI state.
#[derive(Clone, Debug)]
pub struct Ui {
    pub size: (u16, u16),
    pub screen: Screen,
    pub focus: Pane,
    pub sel_lane: Option<i64>,
    pub lanes_off: usize,
    /// index in newest-first order
    pub sel_finding: usize,
    pub findings_off: usize,
    pub sel_approval: Option<i64>,
    pub approvals_off: usize,
    /// ring lines scrolled up from the newest (0 = follow)
    pub detail_off: usize,
    pub hover: Option<Hit>,
    /// pressed element and when (active state: one frame, or while held)
    pub pressed: Option<(Hit, u64, bool)>,
    pub modals: Vec<Modal>,
    /// lanes shown per look
    pub filter: [bool; 8],
    pub log_page: usize,
    /// (current host, previous host, switched at)
    pub dossier: (usize, usize, u64),
    pub facts_sel: usize,
    pub facts_off: usize,
    /// accordion open per severity group (CRIT, HIGH, MED, LOW, INFO)
    pub sev_open: [bool; 5],
    pub sev_cursor: usize,
}

impl Default for Ui {
    fn default() -> Ui {
        Ui {
            size: (120, 40),
            screen: Screen::Deck,
            focus: Pane::Lanes,
            sel_lane: None,
            lanes_off: 0,
            sel_finding: 0,
            findings_off: 0,
            sel_approval: None,
            approvals_off: 0,
            detail_off: 0,
            hover: None,
            pressed: None,
            modals: Vec::new(),
            filter: [true; 8],
            log_page: 0,
            dossier: (0, 0, 0),
            facts_sel: 0,
            facts_off: 0,
            sev_open: [true, true, true, false, false],
            sev_cursor: 0,
        }
    }
}

pub struct App {
    pub hunt: Hunt,
    pub lanes: Vec<LaneView>,
    lane_ix: HashMap<i64, usize>,
    /// oldest first; views show newest first
    pub findings: Vec<FindingView>,
    pub approvals: Vec<ApprovalView>,
    pub facts: Vec<FactView>,
    pub log: VecDeque<LogEntry>,
    /// oldest first
    pub toasts: Vec<Toast>,
    pub notes: Vec<Note>,
    pub ui: Ui,
    pub settings: Settings,
    /// wall clock, ms since the App started (set by the loop)
    pub now: u64,
    pub fx: Fx,
    pub graph: RefCell<ChaseGraph>,
    /// the seed's /24 (`M`), fed like the graph
    pub netmap: RefCell<NetMap>,
    graph_dirty: bool,
    /// the caller feeds the graph from the store (`graph::chase_model`); the event-built
    /// approximation stops
    graph_external: bool,
    pub keymap: Keymap,
    /// the terminal's capabilities (effects and the graph are set up from them)
    pub caps: Caps,
    hub: Option<Arc<RingHub>>,
    seq: u64,
    /// the operator asked to leave once the engine is done
    pub leaving: bool,
    pub exit: bool,
    /// the supervisor stopped taking commands
    pub engine_closed: bool,
    finding_times: VecDeque<u64>,
    no_splash: bool,
    booted: bool,
    /// one-shot eggs already shown (wanted notice, long haul)
    eggs_shown: (bool, bool),
    hunt_words: Vec<String>,
}

impl App {
    pub fn new(opts: TuiOpts) -> App {
        let calm = opts.calm || opts.caps.color == ColorTier::NoColor;
        let (keymap, kerr) = Keymap::load(opts.keymap.as_deref());
        let theme = Theme::with_name(opts.theme, opts.caps.color, calm);
        let mut fx = Fx::for_terminal(calm, &theme, opts.caps);
        fx.set_easter_eggs(opts.easter_eggs);
        let mut app = App {
            hunt: Hunt::default(),
            lanes: Vec::new(),
            lane_ix: HashMap::new(),
            findings: Vec::new(),
            approvals: Vec::new(),
            facts: Vec::new(),
            log: VecDeque::new(),
            toasts: Vec::new(),
            notes: opts.notes.clone(),
            ui: Ui::default(),
            settings: Settings {
                calm,
                mouse: opts.mouse,
                rain: true,
                eggs: opts.easter_eggs && !calm,
                theme: opts.theme,
                color: opts.caps.color,
                glyphs: opts.caps.glyphs,
                link: Link::from_caps(&opts.caps),
            },
            now: 0,
            fx,
            graph: RefCell::new(ChaseGraph::new()),
            netmap: RefCell::new(NetMap::new()),
            graph_dirty: false,
            graph_external: false,
            keymap,
            caps: opts.caps,
            hub: None,
            seq: 0,
            leaving: false,
            exit: false,
            engine_closed: false,
            finding_times: VecDeque::new(),
            no_splash: opts.no_splash || calm,
            booted: false,
            eggs_shown: (false, false),
            hunt_words: Vec::new(),
        };
        if let Some(e) = kerr {
            app.toast(ToastKind::Warn, "KEYMAP", &e, "");
        }
        app.graph.borrow_mut().set_glyph_tier(app.settings.glyphs);
        app.netmap.borrow_mut().set_glyph_tier(app.settings.glyphs);
        app
    }

    /// Feed the chase graph from the store (`graph::chase_model` over the fact and lane-run rows).
    /// From then on the App stops building its own model from events.
    pub fn set_graph(&mut self, nodes: &[GraphNode], edges: &[GraphEdge]) {
        self.graph_external = true;
        self.graph.borrow_mut().sync(nodes, edges);
    }

    /// `set_graph` from `graph::chase_model`'s output, lane names included.
    pub fn set_chase_model(&mut self, model: &crate::tui::graph::ChaseModel) {
        self.set_graph(&model.nodes, &model.edges);
        self.graph.borrow_mut().set_lane_names(model.lane_names.iter().cloned());
    }

    /// Feed the network map from the store (`graph::netmap_hosts`). From then on the App stops
    /// building it from events, as with [`App::set_graph`].
    pub fn set_netmap(&mut self, hosts: &[(std::net::IpAddr, NodeState, u16)]) {
        self.graph_external = true;
        self.netmap.borrow_mut().sync(hosts);
    }

    /// Put back the node positions saved for this engagement (kept in the store's `meta` under
    /// `graph_layout:<engagement>`). Call before the first event: the graph is moved to the
    /// engagement here, so `HuntStarted` keeps the restored layout.
    pub fn restore_graph_layout(&mut self, engagement: i64, saved: SavedLayout) {
        let mut g = self.graph.borrow_mut();
        g.set_engagement(engagement, &format!("#{}", engagement));
        g.restore_layout(saved);
    }

    /// The graph's layout now (what the hunt persists).
    pub fn graph_layout(&self) -> SavedLayout {
        self.graph.borrow().saved_layout()
    }

    /// Read lane output from this hub (`RingsChanged` pulls the visible ring).
    pub fn with_hub(mut self, hub: Arc<RingHub>) -> App {
        self.hub = Some(hub);
        self
    }

    pub fn theme(&self) -> Theme {
        Theme::with_name(self.settings.theme, self.settings.color, self.settings.calm)
    }

    /// The paint for a frame at the current clock.
    pub fn paint(&self) -> Paint {
        Paint::new(self.theme(), self.settings.glyphs, self.now)
    }

    pub fn calm(&self) -> bool {
        self.settings.calm || self.settings.color == ColorTier::NoColor
    }

    /// Hunt seconds now.
    pub fn elapsed(&self) -> u64 {
        if let Some(d) = &self.hunt.done {
            return d.secs.max(0.0) as u64;
        }
        match self.hunt.started {
            Some(s) => self.now.saturating_sub(s) / 1000,
            None => 0,
        }
    }

    /// Is something moving (the loop runs the animation clock rather than the idle one)?
    pub fn animating(&self) -> bool {
        if self.fx.is_animating() {
            return true;
        }
        if self.calm() {
            return false;
        }
        // the forge rail, spinners, beacons and marquees are always on screen in the deck
        true
    }

    // ---------------------------------------------------------------------------------------
    // update

    pub fn update(&mut self, msg: Msg) -> Vec<Cmd> {
        let mut out = Vec::new();
        match msg {
            Msg::Key(k) => {
                if matches!(k.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                    self.on_key(k, &mut out);
                }
            }
            Msg::Mouse(m) => self.on_mouse(m, &mut out),
            Msg::Paste(_) => {}
            Msg::Resize(w, h) => {
                self.ui.size = (w, h);
                self.graph.borrow_mut().set_glyph_tier(self.settings.glyphs);
                self.netmap.borrow_mut().set_glyph_tier(self.settings.glyphs);
                self.clamp_scroll();
            }
            Msg::Engine(ev) => self.on_engine(ev, &mut out),
            Msg::RingsChanged => self.pull_rings(),
            Msg::Tick => self.tick(),
            Msg::Quit => {
                if !self.engine_closed && self.hunt.done.is_none() {
                    out.push(Cmd::Engine(EngineCmd::Quit));
                }
                out.push(Cmd::Quit);
                self.exit = true;
            }
        }
        out
    }

    /// Housekeeping on the clock: toasts expire, a one-frame press releases.
    pub fn tick(&mut self) {
        let now = self.now;
        self.toasts.retain(|t| !t.key.is_empty() || now.saturating_sub(t.at) < TOAST_MS);
        if let Some((_, at, held)) = self.ui.pressed {
            if !held && now.saturating_sub(at) > 60 {
                self.ui.pressed = None;
            }
        }
        if !self.booted {
            self.booted = true;
            if !self.no_splash {
                let (w, h) = self.ui.size;
                self.fx.spawn(FxKind::BootForge, Rect::new(0, 0, w, h));
            }
        }
        self.ambient();
        if self.graph_dirty {
            self.sync_graph();
        }
    }

    /// Feed the loop's frame measurement to the effects governor (step-down, F12 overlay).
    pub fn record_frame(&mut self, stats: FrameStats) {
        self.fx.record_frame(stats);
    }

    /// The ambient effects that follow the state: the animated grid on the first screen before any
    /// lane runs, data rain behind an empty findings pane, the long-haul mug after an hour.
    fn ambient(&mut self) {
        let deck = self.ui.screen == Screen::Deck;
        match view::detail_rect(self) {
            Some(r) if deck && self.lanes.is_empty() => {
                self.fx.ensure(FxKey::from("first-screen"), FxKind::AnimatedGrid, r);
            }
            _ => self.fx.cancel_key(&FxKey::from("first-screen")),
        }
        match view::findings_rect(self) {
            Some(r) if deck && self.settings.rain && self.findings.is_empty() && !self.lanes.is_empty() => {
                let ports = self.ports();
                self.fx.ensure(FxKey::from("rain"), FxKind::DataRain { ports }, r);
            }
            _ => self.fx.cancel_key(&FxKey::from("rain")),
        }
        if !self.eggs_shown.1 && self.hunt.done.is_none() && self.elapsed() >= 3600 {
            self.eggs_shown.1 = true;
            let (w, h) = self.ui.size;
            if w >= 40 && h >= 12 {
                self.fx.spawn_keyed(FxKey::from("egg:long-haul"), FxKind::LongHaul, Rect::new(w - 34, h - 10, 32, 8));
            }
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    pub(crate) fn logline(&mut self, kind: &'static str, text: String) {
        let at = self.elapsed();
        self.log.push_back(LogEntry { at, kind, text });
        while self.log.len() > LOG_LINES {
            self.log.pop_front();
        }
    }

    pub fn toast(&mut self, kind: ToastKind, title: &str, body: &str, key: &str) {
        self.toasts.push(Toast { kind, title: title.to_string(), body: safe(body), key: key.to_string(), at: self.now });
        while self.toasts.len() > 20 {
            self.toasts.remove(0);
        }
    }

    /// The newest status entry.
    pub fn status(&self) -> Option<&LogEntry> {
        self.log.back()
    }

    // ---------------------------------------------------------------------------------------
    // engine events

    fn on_engine(&mut self, ev: EngineEvent, out: &mut Vec<Cmd>) {
        match ev {
            EngineEvent::HuntStarted { target, engagement, profile, scope } => {
                self.hunt.target = safe(&target);
                self.hunt.engagement = engagement;
                self.hunt.mode = Some(profile);
                self.hunt.scope = if scope.entries.is_empty() { "whole org of the seed".to_string() } else { safe(&scope.entries.join(", ")) };
                self.hunt.started = Some(self.now);
                self.graph.borrow_mut().set_engagement(engagement, &format!("#{}", engagement));
                self.logline("hunt", format!("engagement #{} on {}", engagement, self.hunt.target));
            }
            EngineEvent::FactDiscovered { fact_id, kind, summary, subject, scope, lane_run } => {
                let summary = safe(&summary);
                let subject = safe(&subject);
                // per-lane loot and secret counts for the detail pane (`↓ 9 looted`, `◆ 1 secret`)
                if let Some(l) = lane_run.and_then(|id| self.lane_mut(id)) {
                    match kind {
                        FactKind::Loot => *l.looted.get_or_insert(0) += 1,
                        FactKind::Cred => *l.secrets.get_or_insert(0) += 1,
                        _ => {}
                    }
                }
                if self.hunt.host.is_none() {
                    self.hunt.host = host_label(kind, &summary);
                }
                if kind == FactKind::Port && summary.ends_with(" open") {
                    self.hunt.open_ports += 1;
                    if self.hunt.open_ports > 100 && !self.eggs_shown.0 {
                        self.eggs_shown.0 = true;
                        let (w, h) = self.ui.size;
                        let r = Rect::new(w.saturating_sub(56) / 2, h.saturating_sub(11) / 2, 56.min(w), 11.min(h));
                        self.fx.spawn_keyed(FxKey::from("egg:wanted"), FxKind::Wanted { target: self.hunt.target.clone(), open_ports: self.hunt.open_ports as u32 }, r);
                    }
                }
                if kind == FactKind::Access && (summary.contains("anonymous") || summary.contains("null")) {
                    if let Some(r) = view::findings_rect(self) {
                        self.fx.spawn_keyed(FxKey::from("egg:open-lock"), FxKind::OpenLock, r);
                    }
                }
                if matches!(kind, FactKind::Service | FactKind::Hostname | FactKind::Vhost | FactKind::Share) {
                    if let Some(word) = summary.split_whitespace().last().filter(|w| w.len() <= 24) {
                        if !self.hunt_words.iter().any(|x| x == word) && self.hunt_words.len() < 48 {
                            self.hunt_words.push(word.to_string());
                            self.fx.set_hunt_words(self.hunt_words.clone());
                        }
                    }
                }
                let strings = vec![summary.to_lowercase(), subject.to_lowercase()];
                for n in teach::matching(&self.notes, &strings) {
                    self.toast(ToastKind::Info, "OPERATOR NOTE", &format!("{}: {}", n.key, n.note), "");
                }
                self.logline("fact", summary.clone());
                self.facts.push(FactView { id: fact_id, kind, summary, subject, scope });
                self.graph_dirty = true;
            }
            EngineEvent::ScopeChanged { fact_id, from: _, to, reason } => {
                if let Some(f) = self.facts.iter_mut().find(|f| f.id == fact_id) {
                    f.scope = to;
                }
                let what = self.facts.iter().find(|f| f.id == fact_id).map(|f| f.summary.clone()).unwrap_or_else(|| format!("fact #{}", fact_id));
                self.logline("scope", format!("{} → {} ({})", what, scope_word(to), safe(&reason)));
                self.graph_dirty = true;
            }
            EngineEvent::LaneQueued { id, lane, subject } => {
                let seq = self.next_seq();
                match self.lane_ix.get(&id) {
                    Some(&i) => {
                        let l = &mut self.lanes[i];
                        l.lane = safe(&lane);
                        l.subject = safe(&subject);
                        l.state = LaneState::Pending;
                        l.changed = self.now;
                    }
                    None => {
                        self.lane_ix.insert(id, self.lanes.len());
                        self.lanes.push(LaneView::new(id, &lane, &subject, self.now, seq));
                    }
                }
                if self.ui.sel_lane.is_none() {
                    self.ui.sel_lane = Some(id);
                }
            }
            EngineEvent::LaneState { id, state, reason, secs } => self.on_lane_state(id, state, &reason, secs),
            EngineEvent::LaneArgv { id, argv } => {
                if let Some(l) = self.lane_mut(id) {
                    l.argv = Some(argv.iter().map(|a| safe(a)).collect::<Vec<_>>().join(" "));
                }
            }
            EngineEvent::Finding { id, severity, lines } => self.on_finding(id, severity, &lines),
            EngineEvent::ReadyForWbird { subject, reason } => {
                let s = safe(&subject);
                self.logline("handoff", format!("{} → wbird ({})", s, safe(&reason)));
                self.toast(ToastKind::Bounty, "BOUNTY", &format!("{}: {} → hand to wbird", s, safe(&reason)), "");
            }
            EngineEvent::ApprovalNeeded { id, kind, summary, evidence, argv } => {
                let argv = argv.map(|a| a.iter().map(|s| safe(s)).collect::<Vec<_>>().join(" "));
                self.approvals.retain(|a| a.id != id);
                self.approvals.push(ApprovalView { id, kind, summary: safe(&summary), evidence: safe(&evidence), argv, at: self.now, sent: None });
                if self.ui.sel_approval.is_none() {
                    self.ui.sel_approval = Some(id);
                }
                self.logline("approval", format!("#{} {} {}", id, kind_word(kind), safe(&summary)));
            }
            EngineEvent::ApprovalResolved { .. } | EngineEvent::ApprovalWithdrawn { .. } => {
                let (id, word) = match ev {
                    EngineEvent::ApprovalResolved { id, approved: true } => (id, "approved"),
                    EngineEvent::ApprovalResolved { id, approved: false } => (id, "declined"),
                    EngineEvent::ApprovalWithdrawn { id } => (id, "needs no answer any more"),
                    _ => return,
                };
                self.hunt.declined += u32::from(word == "declined");
                let pos = self.approvals.iter().position(|a| a.id == id);
                if let Some(p) = pos {
                    self.approvals.remove(p);
                    if self.ui.sel_approval == Some(id) {
                        self.ui.sel_approval = self.approvals.get(p.min(self.approvals.len().saturating_sub(1))).map(|a| a.id);
                    }
                }
                self.ui.modals.retain(|m| !matches!(m, Modal::Approval { id: x, .. } | Modal::Evidence { of: EvidenceOf::Approval(x), .. } if *x == id));
                self.logline("approval", format!("#{} {}", id, word));
            }
            EngineEvent::HostsFileChanged { engagement: _, added, removed, conflicts } => {
                let mut parts: Vec<String> = added.iter().map(|(ip, n)| format!("+ {} {}", ip, safe(n))).collect();
                parts.extend(removed.iter().map(|n| format!("- {}", safe(n))));
                parts.extend(conflicts.iter().map(|(n, w)| format!("! {} ({})", safe(n), safe(w))));
                let body = parts.join(" · ");
                self.logline("hosts", format!("/etc/hosts {}", body));
                self.toast(if conflicts.is_empty() { ToastKind::Info } else { ToastKind::Warn }, "/ETC/HOSTS UPDATED", &body, "");
            }
            EngineEvent::CapReached { kind, held } => {
                let k = safe(&kind);
                self.logline("budget", format!("{} budget reached; {} lanes held", k, held));
                self.toast(ToastKind::Warn, &format!("BUDGET {}", k.to_uppercase()), &format!("{} lanes held until you approve more", held), "");
            }
            EngineEvent::Target { ip, answers: true, .. } => {
                self.logline("target", format!("{} answers now: scanning it", ip));
                self.toast(ToastKind::Ok, "IT ANSWERS", &format!("scanning {} now", ip), "");
            }
            EngineEvent::Target { ip, hint, .. } => {
                let hint = safe(&hint);
                self.logline("target", format!("{} doesn't answer, waiting for it. {}", ip, hint));
                self.toast(ToastKind::Warn, "NO ANSWER", &format!("{} says nothing. {}", ip, hint), "");
            }
            EngineEvent::Quiescent { pending } => {
                self.hunt.quiescent = Some(pending);
                self.logline("quiet", if pending > 0 { format!("nothing left to run; {} approvals wait for you", pending) } else { "nothing left to run".to_string() });
            }
            EngineEvent::Tally(t) => self.hunt.tally = t,
            EngineEvent::Progress { id, done, total, unit } => self.on_progress(id, done, total, unit),
            EngineEvent::UpdateAvailable { current, latest } => {
                self.toast(ToastKind::Info, "UPDATE", &format!("beskar {} is out (you run {}): beskar update", safe(&latest), safe(&current)), "");
            }
            EngineEvent::Done(info) => {
                let status = match info.status {
                    DoneStatus::Complete => "complete".to_string(),
                    DoneStatus::WaitingForApproval { pending } => format!("waiting for {} approvals", pending),
                    DoneStatus::BudgetExhausted => "budget exhausted".to_string(),
                    DoneStatus::Cancelled => "cancelled".to_string(),
                };
                self.hunt.tally = info.tally;
                let (w, h) = self.ui.size;
                if self.bounties() > 0 {
                    self.fx.spawn_keyed(FxKey::from("contract-closed"), FxKind::Confetti, Rect::new(0, 0, w, h));
                } else if self.findings.is_empty() {
                    if let Some(r) = view::findings_rect(self) {
                        self.fx.spawn_keyed(FxKey::from("egg:tumbleweed"), FxKind::Tumbleweed, r);
                    }
                }
                let line = match info.silence() {
                    Some(s) if info.status == DoneStatus::Complete => s,
                    _ => format!("hunt {} in {}", status, crate::tui::widgets::rows::mmss(info.secs.max(0.0) as u64)),
                };
                self.logline("done", line);
                self.hunt.done = Some(info);
                if self.leaving {
                    self.exit = true;
                    out.push(Cmd::Quit);
                } else if !self.ui.modals.iter().any(|m| matches!(m, Modal::Done { .. })) {
                    self.ui.modals.push(Modal::Done { focus: 0 });
                }
            }
        }
    }

    fn on_lane_state(&mut self, id: i64, state: LaneState, reason: &str, secs: f64) {
        let now = self.now;
        if !self.lane_ix.contains_key(&id) {
            let seq = self.next_seq();
            self.lane_ix.insert(id, self.lanes.len());
            self.lanes.push(LaneView::new(id, &format!("#{}", id), "", now, seq));
        }
        let i = self.lane_ix[&id];
        let before = self.lanes[i].look();
        {
            let l = &mut self.lanes[i];
            l.state = state;
            l.reason = safe(reason);
            l.secs = secs;
            l.changed = now;
            if state == LaneState::Running {
                l.started = Some(now);
            }
            l.approval = if state == LaneState::WaitingApproval { parse_approval(&l.reason) } else { None };
        }
        let after = self.lanes[i].look();
        let name = self.lanes[i].lane.clone();
        if before != after {
            let kind = match after {
                LaneLook::Running => Some(FxKind::LaneStart),
                LaneLook::Done => Some(FxKind::LaneFinish),
                LaneLook::Failed => Some(FxKind::LaneFail),
                LaneLook::Ready => Some(FxKind::LaneReadyForWbird),
                LaneLook::Cancelled => Some(FxKind::LaneCancelled),
                _ => None,
            };
            if let Some(k) = kind {
                if let Some((row, note)) = view::lane_row_rects(self, id) {
                    self.fx.lane(&id.to_string(), k, row, note);
                }
            }
            match after {
                LaneLook::Failed => self.logline("lane", format!("{} failed: {}", name, safe(reason))),
                LaneLook::Ready => self.logline("handoff", format!("{} → wbird", name)),
                LaneLook::Done | LaneLook::Empty | LaneLook::Cancelled => self.logline("lane", format!("{} {}", name, after.word())),
                LaneLook::Running => self.logline("lane", format!("{} started", name)),
                _ => {}
            }
            if after == LaneLook::Failed && reason.contains("not installed") {
                self.toast(ToastKind::Error, "TOOL MISSING", &format!("{}: {}", name, reason), "");
            }
        }
        if self.ui.sel_lane.is_none() {
            self.ui.sel_lane = Some(id);
        }
        if self.ui.sel_lane == Some(id) {
            self.pull_ring(id);
        }
        self.graph_dirty = true;
    }

    fn on_finding(&mut self, id: i64, severity: Severity, lines: &[String]) {
        let lines: Vec<String> = lines.iter().map(|l| safe(l)).collect();
        let lane_name = self.lane_ix.get(&id).map(|&i| self.lanes[i].lane.clone());
        let (lane, location) = match (&lane_name, lines.first()) {
            (Some(name), Some(first)) => match first.split_once(" on ") {
                Some((l, s)) if l == name => (name.clone(), s.to_string()),
                _ => (name.clone(), String::new()),
            },
            (None, _) => ("engine".to_string(), String::new()),
            (Some(name), None) => (name.clone(), String::new()),
        };
        let text = if lane_name.is_some() && lines.len() > 1 { lines[1..].join(" · ") } else { lines.join(" · ") };
        let bounty = self.lane_ix.get(&id).map(|&i| self.lanes[i].look() == LaneLook::Ready).unwrap_or(false);
        if let Some(&i) = self.lane_ix.get(&id) {
            self.lanes[i].findings += (lines.len().saturating_sub(1)).max(1) as u32;
        }
        let seq = self.next_seq();
        self.findings.push(FindingView { seq, lane_run: id, lane: lane.clone(), severity, location, text: text.clone(), lines, at: self.now, bounty });
        if self.ui.sel_finding > 0 {
            self.ui.sel_finding += 1; // keep the same finding selected as a new one lands on top
        }
        let tag = crate::tui::widgets::rows::severity(severity).0;
        self.logline("finding", format!("{} {} {}", tag, lane, text));
        // effects: a batch for > 3 within 1 s, otherwise a decrypt reveal; a ripple for HIGH/CRIT
        self.finding_times.push_back(self.now);
        while self.finding_times.front().is_some_and(|t| self.now.saturating_sub(*t) > 1000) {
            self.finding_times.pop_front();
        }
        self.fx.cancel_key(&FxKey::from("rain"));
        if let Some(pane) = view::findings_rect(self) {
            if self.finding_times.len() > 3 {
                self.fx.spawn(FxKind::FindingsBatch { count: self.finding_times.len() as u32 }, pane);
            } else if let Some(r) = view::newest_finding_rect(self) {
                self.fx.spawn(FxKind::DecryptReveal, r);
            }
            if severity >= Severity::High {
                self.fx.spawn(FxKind::Ripple, pane);
            }
        }
    }

    fn on_progress(&mut self, id: i64, done: u64, total: Option<u64>, unit: ProgressUnit) {
        let now = self.now;
        if let Some(&i) = self.lane_ix.get(&id) {
            let l = &mut self.lanes[i];
            l.progress = Some((done, total));
            l.unit = Some(unit.word().to_string());
            if let Some((t0, d0)) = l.rate_last {
                let dt = now.saturating_sub(t0);
                if dt >= 250 {
                    let r = done.saturating_sub(d0) as f32 * 1000.0 / dt as f32;
                    l.rate.push(r);
                    if l.rate.len() > 32 {
                        l.rate.remove(0);
                    }
                    l.rate_last = Some((now, done));
                }
            } else {
                l.rate_last = Some((now, done));
            }
        }
    }

    /// Read the selected lane's new ring lines.
    pub fn pull_rings(&mut self) {
        if let Some(id) = self.ui.sel_lane {
            self.pull_ring(id);
        }
    }

    fn pull_ring(&mut self, id: i64) {
        let Some(hub) = self.hub.clone() else { return };
        let Some(&i) = self.lane_ix.get(&id) else { return };
        let Some(ring) = hub.get(id) else { return };
        let since = self.lanes[i].ring_gen;
        if ring.generation() == since {
            return;
        }
        let (gen, lines) = ring.snapshot(since);
        let l = &mut self.lanes[i];
        l.ring_gen = gen;
        if !lines.is_empty() {
            l.last_line = Some(self.now);
        }
        for line in lines {
            // the ring holds trusted tool output with SGR; the view paints its own colours
            l.tail.push_back(safe(&line.text));
            if l.tail.len() > TAIL_LINES {
                l.tail.pop_front();
            }
        }
    }

    /// Push a ring line into a lane directly (fixtures and `beskar pane`).
    pub fn push_line(&mut self, id: i64, line: &str) {
        if let Some(&i) = self.lane_ix.get(&id) {
            let l = &mut self.lanes[i];
            l.tail.push_back(safe(line));
            if l.tail.len() > TAIL_LINES {
                l.tail.pop_front();
            }
            l.last_line = Some(self.now);
        }
    }

    pub fn lane(&self, id: i64) -> Option<&LaneView> {
        self.lane_ix.get(&id).map(|&i| &self.lanes[i])
    }

    pub fn lane_mut(&mut self, id: i64) -> Option<&mut LaneView> {
        self.lane_ix.get(&id).copied().map(move |i| &mut self.lanes[i])
    }

    // ---------------------------------------------------------------------------------------
    // derived lists

    /// The lanes in sort order (ready, waiting, failed, running, done, empty, queued, cancelled;
    /// newest first within a group), filtered by the state filter.
    pub fn sorted_lanes(&self) -> Vec<&LaneView> {
        let mut v: Vec<&LaneView> = self.lanes.iter().filter(|l| self.ui.filter[l.look().index()]).collect();
        v.sort_by(|a, b| a.look().cmp(&b.look()).then(b.changed.cmp(&a.changed)).then(b.seq.cmp(&a.seq)));
        v
    }

    pub fn selected_lane(&self) -> Option<&LaneView> {
        self.ui.sel_lane.and_then(|id| self.lane(id))
    }

    /// Findings, newest first.
    pub fn findings_newest(&self) -> Vec<&FindingView> {
        self.findings.iter().rev().collect()
    }

    pub fn selected_approval(&self) -> Option<&ApprovalView> {
        self.ui.sel_approval.and_then(|id| self.approvals.iter().find(|a| a.id == id)).or_else(|| self.approvals.first())
    }

    pub fn counts(&self) -> [usize; 8] {
        let looks: Vec<LaneLook> = self.lanes.iter().map(|l| l.look()).collect();
        crate::tui::widgets::chrome::count_looks(looks.iter())
    }

    pub fn bounties(&self) -> usize {
        self.lanes.iter().filter(|l| l.look() == LaneLook::Ready).count()
    }

    /// Hosts for the dossier: (ip, label, facts about it).
    pub fn hosts(&self) -> Vec<(String, Vec<&FactView>)> {
        let mut out: Vec<(String, Vec<&FactView>)> = Vec::new();
        for f in &self.facts {
            let key = host_of(&f.subject);
            match out.iter_mut().find(|(k, _)| *k == key) {
                Some((_, v)) => v.push(f),
                None => out.push((key, vec![f])),
            }
        }
        out
    }

    // ---------------------------------------------------------------------------------------
    // keys

    fn on_key(&mut self, k: KeyEvent, out: &mut Vec<Cmd>) {
        // a node note being edited inline takes every key (`q`, `a`, `/` are text there)
        let graph_shown = self.ui.screen == Screen::Graph || (self.ui.screen == Screen::Deck && self.ui.focus == Pane::Graph);
        if graph_shown && self.ui.modals.is_empty() && self.graph.borrow().is_editing() {
            let ga = self.graph.borrow_mut().on_key(k);
            self.graph_action(ga);
            return;
        }
        if self.ui.modals.last().is_some() && modal::on_key(self, k, out) {
            return;
        }
        // the minimum screen only quits
        if view::is_minimum(self.ui.size) {
            if matches!(k.code, KeyCode::Char('q')) || (k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL)) {
                self.quit_now(out);
            }
            return;
        }
        if self.fx.boot_running() {
            self.fx.skip_boot();
            return;
        }
        if let KeyCode::Char(c) = k.code {
            if self.settings.eggs && k.modifiers.difference(KeyModifiers::SHIFT).is_empty() {
                let logo = view::logo_rect(self).unwrap_or_default();
                self.fx.key(c, logo);
            }
        }
        if self.ui.screen == Screen::Graph {
            if let Some(a) = self.keymap.action(k) {
                if matches!(a, Action::Back | Action::Graph | Action::Quit | Action::Help | Action::Interrupt | Action::Mouse) {
                    self.act(a, out);
                    return;
                }
            }
            let ga = self.graph.borrow_mut().on_key(k);
            self.graph_action(ga);
            return;
        }
        if let Some(a) = self.keymap.action(k) {
            self.act(a, out);
        }
    }

    fn graph_action(&mut self, a: crate::tui::graph::GraphAction) {
        use crate::tui::graph::GraphAction;
        match a {
            GraphAction::None => {}
            GraphAction::Back => self.ui.screen = Screen::Deck,
            GraphAction::OpenLane(id) => {
                if self.lane(id).is_some() {
                    self.ui.sel_lane = Some(id);
                    self.ui.screen = Screen::Detail;
                    self.pull_ring(id);
                }
            }
            GraphAction::OpenHost(ip) => {
                let host = ip.to_string();
                if let Some(i) = self.hosts().iter().position(|(h, _)| *h == host) {
                    self.ui.dossier = (i, self.ui.dossier.0, self.now);
                }
                self.ui.screen = Screen::Dossier;
            }
            // later actions
            #[allow(unreachable_patterns)]
            _ => {}
        }
    }

    /// The panes Tab cycles through on the current layout.
    pub fn panes(&self) -> Vec<Pane> {
        match view::layout_kind(self.ui.size) {
            view::LayoutKind::Wide => vec![Pane::Lanes, Pane::Detail, Pane::Findings, Pane::Approvals, Pane::Graph],
            view::LayoutKind::Deck => vec![Pane::Lanes, Pane::Detail, Pane::Findings, Pane::Approvals],
            _ => vec![Pane::Lanes, Pane::Findings, Pane::Approvals],
        }
    }

    /// Do one action (keys, clicks on key hints).
    pub fn act(&mut self, a: Action, out: &mut Vec<Cmd>) {
        match a {
            Action::Up => self.move_cursor(-1),
            Action::Down => self.move_cursor(1),
            Action::PageUp => self.move_cursor(-(self.page_rows() as i32)),
            Action::PageDown => self.move_cursor(self.page_rows() as i32),
            Action::Top => self.move_cursor(i32::MIN / 2),
            Action::Bottom => self.move_cursor(i32::MAX / 2),
            Action::Left | Action::Right => {
                let d: i32 = if a == Action::Left { -1 } else { 1 };
                match self.ui.screen {
                    Screen::Dossier => self.dossier_step(d),
                    Screen::Log => self.page_step(d),
                    _ => {}
                }
            }
            Action::PrevPage => self.page_step(-1),
            Action::NextPage => self.page_step(1),
            Action::NextPane | Action::PrevPane => {
                if self.ui.screen != Screen::Deck {
                    return;
                }
                let panes = self.panes();
                let i = panes.iter().position(|p| *p == self.ui.focus).unwrap_or(0) as i32;
                let d = if a == Action::NextPane { 1 } else { -1 };
                self.ui.focus = panes[((i + d).rem_euclid(panes.len() as i32)) as usize];
            }
            Action::Open => self.open(),
            Action::Back => {
                if self.ui.screen != Screen::Deck {
                    self.ui.screen = Screen::Deck;
                }
            }
            Action::Approve => self.answer(true, out),
            Action::Decline => self.answer(false, out),
            Action::Evidence => {
                let of = if self.ui.focus == Pane::Findings || self.ui.screen == Screen::Findings {
                    self.findings_newest().get(self.ui.sel_finding).map(|f| EvidenceOf::Finding(f.seq))
                } else {
                    self.selected_approval().map(|a| EvidenceOf::Approval(a.id))
                };
                if let Some(of) = of {
                    self.ui.modals.push(Modal::Evidence { of, scroll: 0 });
                }
            }
            Action::ApproveAllNoisy => {
                if self.engine_closed {
                    return;
                }
                let mut n = 0;
                for ap in self.approvals.iter_mut().filter(|a| a.kind.bulk_ok() && a.sent.is_none()) {
                    ap.sent = Some(true);
                    n += 1;
                }
                if n > 0 {
                    out.push(Cmd::Engine(EngineCmd::ApproveAllNoisy));
                    self.logline("approval", format!("approve all noisy ({} rows)", n));
                } else {
                    self.logline("approval", "no noisy lanes wait for approval".to_string());
                }
            }
            Action::Cancel => {
                let Some(l) = self.selected_lane() else { return };
                let (id, name, look) = (l.id, l.lane.clone(), l.look());
                if matches!(look, LaneLook::Running | LaneLook::Queued | LaneLook::Waiting) && !self.engine_closed {
                    out.push(Cmd::Engine(EngineCmd::CancelLane(id)));
                    self.logline("lane", format!("cancel sent: {}", name));
                } else {
                    self.logline("lane", format!("{} is {}; nothing to cancel", name, look.word()));
                }
            }
            Action::Graph => {
                self.ui.screen = if self.ui.screen == Screen::Graph { Screen::Deck } else { Screen::Graph };
                if self.ui.screen == Screen::Graph {
                    self.sync_graph();
                }
            }
            Action::NetMap => {
                self.ui.screen = if self.ui.screen == Screen::Map { Screen::Deck } else { Screen::Map };
                if self.ui.screen == Screen::Map && self.graph_dirty {
                    self.sync_graph();
                }
            }
            Action::Filter => self.ui.modals.push(Modal::Filter { cursor: 0, picks: self.ui.filter, hover: None }),
            Action::Help => self.ui.modals.push(Modal::Help { tab: 0, prev: 0, since: self.now, scroll: 0 }),
            Action::Settings => self.ui.modals.push(Modal::Settings { cursor: 0, toggled: None }),
            Action::Mouse => {
                self.settings.mouse = !self.settings.mouse;
                if !self.settings.mouse {
                    self.ui.hover = None;
                }
                out.push(Cmd::Mouse(self.settings.mouse));
                self.logline("ui", format!("mouse {}", if self.settings.mouse { "on" } else { "off: the terminal selects text" }));
            }
            Action::Rain => self.toggle_rain(),
            Action::ReloadScope => {
                if !self.engine_closed {
                    out.push(Cmd::Engine(EngineCmd::ReloadScope));
                    self.logline("scope", "reload sent".to_string());
                }
            }
            Action::Finish => {
                if !self.engine_closed && self.hunt.done.is_none() {
                    out.push(Cmd::Engine(EngineCmd::Finish));
                    self.logline("hunt", "finishing: writing outputs; approvals stay pending".to_string());
                }
            }
            Action::Quit => {
                if self.hunt.done.is_some() || self.engine_closed {
                    self.quit_now(out);
                } else if !self.ui.modals.iter().any(|m| matches!(m, Modal::Quit { .. })) {
                    self.ui.modals.push(Modal::Quit { focus: 0 });
                }
            }
            Action::Interrupt => {
                if self.hunt.done.is_some() || self.engine_closed {
                    self.quit_now(out);
                } else {
                    self.ui.modals.push(Modal::Quit { focus: 2 });
                }
            }
            Action::LaneLog => self.ui.screen = if self.ui.screen == Screen::Log { Screen::Deck } else { Screen::Log },
            Action::Dossier => self.ui.screen = if self.ui.screen == Screen::Dossier { Screen::Deck } else { Screen::Dossier },
            Action::Facts => self.ui.screen = if self.ui.screen == Screen::Facts { Screen::Deck } else { Screen::Facts },
            Action::Perf => self.fx.toggle_overlay(),
        }
    }

    /// Leave now (the hunt is over, or the operator stops it).
    pub fn quit_now(&mut self, out: &mut Vec<Cmd>) {
        self.exit = true;
        out.push(Cmd::Quit);
    }

    /// Stop the hunt: cancel everything, write outputs, then leave when the engine is done.
    pub fn stop_hunt(&mut self, out: &mut Vec<Cmd>) {
        if self.engine_closed || self.hunt.done.is_some() {
            return self.quit_now(out);
        }
        out.push(Cmd::Engine(EngineCmd::Quit));
        self.leaving = true;
        self.logline("hunt", "stopping: cancelling lanes, writing outputs".to_string());
    }

    /// Finish and leave once the engine is done.
    pub fn finish_and_leave(&mut self, out: &mut Vec<Cmd>) {
        if self.engine_closed || self.hunt.done.is_some() {
            return self.quit_now(out);
        }
        out.push(Cmd::Engine(EngineCmd::Finish));
        self.leaving = true;
        self.logline("hunt", "finishing: writing outputs, then leaving".to_string());
    }

    /// One key answers one row.
    pub fn answer(&mut self, approve: bool, out: &mut Vec<Cmd>) {
        let Some(id) = self.selected_approval().map(|a| a.id) else {
            self.logline("approval", "nothing needs you".to_string());
            return;
        };
        if self.engine_closed {
            self.logline("approval", "the engine has stopped; approvals stay pending for --resume".to_string());
            return;
        }
        let Some(ap) = self.approvals.iter_mut().find(|a| a.id == id) else { return };
        if ap.sent.is_some() {
            return;
        }
        ap.sent = Some(approve);
        out.push(Cmd::Engine(if approve { EngineCmd::Approve(id) } else { EngineCmd::Decline(id) }));
        self.ui.pressed = Some((Hit::Approval(id), self.now, false));
        self.logline("approval", format!("#{} {} sent", id, if approve { "approve" } else { "decline" }));
        // the next unanswered row becomes the selection
        if let Some(next) = self.approvals.iter().find(|a| a.sent.is_none()) {
            self.ui.sel_approval = Some(next.id);
        }
    }

    fn open(&mut self) {
        if self.ui.screen != Screen::Deck {
            match self.ui.screen {
                Screen::Findings => {
                    let i = self.ui.sev_cursor.min(4);
                    self.ui.sev_open[i] = !self.ui.sev_open[i];
                }
                Screen::Log => {
                    let rows = view::log_rows(self.ui.size);
                    let lanes = self.log_lanes();
                    if let Some(l) = lanes.get(self.ui.log_page * rows) {
                        self.ui.sel_lane = Some(l.id);
                        self.ui.screen = Screen::Detail;
                    }
                }
                _ => {}
            }
            return;
        }
        match self.ui.focus {
            Pane::Lanes | Pane::Detail => {
                if let Some(id) = self.ui.sel_lane {
                    self.pull_ring(id);
                    self.ui.screen = Screen::Detail;
                }
            }
            Pane::Findings => self.ui.screen = Screen::Findings,
            Pane::Approvals => {
                if let Some(a) = self.selected_approval() {
                    let id = a.id;
                    self.ui.modals.push(Modal::Approval { id, focus: 0 });
                }
            }
            Pane::Graph => {
                self.sync_graph();
                self.ui.screen = Screen::Graph;
            }
        }
    }

    /// Lanes in run order (the lane log).
    pub fn log_lanes(&self) -> Vec<&LaneView> {
        let mut v: Vec<&LaneView> = self.lanes.iter().collect();
        v.sort_by_key(|l| l.seq);
        v
    }

    fn page_rows(&self) -> usize {
        match self.ui.focus {
            Pane::Lanes => view::lane_rows(self.ui.size).max(1),
            Pane::Findings => view::finding_rows(self.ui.size).max(1),
            _ => 10,
        }
    }

    fn page_step(&mut self, d: i32) {
        if self.ui.screen != Screen::Log {
            return;
        }
        let rows = view::log_rows(self.ui.size).max(1);
        let pages = self.lanes.len().div_ceil(rows).max(1);
        self.ui.log_page = (self.ui.log_page as i32 + d).clamp(0, pages as i32 - 1) as usize;
    }

    fn dossier_step(&mut self, d: i32) {
        let n = self.hosts().len();
        if n == 0 {
            return;
        }
        let cur = self.ui.dossier.0 as i32;
        let next = (cur + d).clamp(0, n as i32 - 1) as usize;
        if next != self.ui.dossier.0 {
            self.ui.dossier = (next, self.ui.dossier.0, self.now);
        }
    }

    /// Move the cursor of the focused pane (or the full-screen view) by `d` rows.
    pub fn move_cursor(&mut self, d: i32) {
        match self.ui.screen {
            Screen::Facts => {
                let n = view::fact_tree_len(self);
                self.ui.facts_sel = step(self.ui.facts_sel, d, n);
                let rows = view::facts_rows(self.ui.size).max(1);
                self.ui.facts_off = keep_visible(self.ui.facts_off, self.ui.facts_sel, rows);
                return;
            }
            Screen::Findings => {
                self.ui.sev_cursor = step(self.ui.sev_cursor, d, 5);
                return;
            }
            Screen::Detail => {
                self.scroll_detail(-d);
                return;
            }
            Screen::Log => {
                self.page_step(d.signum());
                return;
            }
            Screen::Dossier => {
                self.dossier_step(d.signum());
                return;
            }
            Screen::Graph | Screen::Map => return,
            Screen::Deck => {}
        }
        match self.ui.focus {
            Pane::Lanes => {
                let ids: Vec<i64> = self.sorted_lanes().iter().map(|l| l.id).collect();
                if ids.is_empty() {
                    return;
                }
                let cur = self.ui.sel_lane.and_then(|id| ids.iter().position(|x| *x == id)).unwrap_or(0);
                let next = step(cur, d, ids.len());
                self.ui.sel_lane = Some(ids[next]);
                self.ui.detail_off = 0;
                let rows = view::lane_rows(self.ui.size).max(1);
                self.ui.lanes_off = keep_visible(self.ui.lanes_off, next, rows);
                self.pull_ring(ids[next]);
            }
            Pane::Detail => self.scroll_detail(-d),
            Pane::Findings => {
                let n = self.findings.len();
                if n == 0 {
                    return;
                }
                self.ui.sel_finding = step(self.ui.sel_finding, d, n);
                let rows = view::finding_rows(self.ui.size).max(1);
                self.ui.findings_off = keep_visible(self.ui.findings_off, self.ui.sel_finding, rows);
            }
            Pane::Approvals => {
                let ids: Vec<i64> = self.approvals.iter().map(|a| a.id).collect();
                if ids.is_empty() {
                    return;
                }
                let cur = self.selected_approval().and_then(|a| ids.iter().position(|x| *x == a.id)).unwrap_or(0);
                let next = step(cur, d, ids.len());
                self.ui.sel_approval = Some(ids[next]);
                let rows = view::approval_rows(self.ui.size).max(1);
                self.ui.approvals_off = keep_visible(self.ui.approvals_off, next, rows);
            }
            Pane::Graph => {
                let code = if d < 0 { KeyCode::Up } else { KeyCode::Down };
                let ga = self.graph.borrow_mut().on_key(KeyEvent::new(code, KeyModifiers::NONE));
                self.graph_action(ga);
            }
        }
    }

    fn scroll_detail(&mut self, d: i32) {
        let n = self.selected_lane().map(|l| l.tail.len()).unwrap_or(0);
        self.ui.detail_off = (self.ui.detail_off as i32 + d).clamp(0, n as i32) as usize;
    }

    /// Scroll a pane's view by `d` rows without moving its cursor (the wheel).
    pub fn scroll_pane(&mut self, pane: Pane, d: i32) {
        let size = self.ui.size;
        match pane {
            Pane::Lanes => {
                let n = self.sorted_lanes().len();
                let rows = view::lane_rows(size);
                self.ui.lanes_off = (self.ui.lanes_off as i32 + d).clamp(0, n.saturating_sub(rows) as i32) as usize;
            }
            Pane::Findings => {
                let rows = view::finding_rows(size);
                self.ui.findings_off = (self.ui.findings_off as i32 + d).clamp(0, self.findings.len().saturating_sub(rows) as i32) as usize;
            }
            Pane::Approvals => {
                let rows = view::approval_rows(size);
                self.ui.approvals_off = (self.ui.approvals_off as i32 + d).clamp(0, self.approvals.len().saturating_sub(rows) as i32) as usize;
            }
            Pane::Detail => self.scroll_detail(-d),
            Pane::Graph => {}
        }
    }

    fn clamp_scroll(&mut self) {
        let size = self.ui.size;
        let n = self.sorted_lanes().len();
        self.ui.lanes_off = self.ui.lanes_off.min(n.saturating_sub(view::lane_rows(size)));
        self.ui.findings_off = self.ui.findings_off.min(self.findings.len().saturating_sub(view::finding_rows(size)));
        self.ui.approvals_off = self.ui.approvals_off.min(self.approvals.len().saturating_sub(view::approval_rows(size)));
        if !self.panes().contains(&self.ui.focus) {
            self.ui.focus = Pane::Lanes;
        }
    }

    fn toggle_rain(&mut self) {
        self.settings.rain = !self.settings.rain;
        self.ambient();
        self.logline("ui", format!("data rain {}", if self.settings.rain { "on" } else { "off" }));
    }

    /// The hunt's open ports (data rain is built from them).
    pub fn ports(&self) -> Vec<u16> {
        self.facts
            .iter()
            .filter(|f| f.kind == FactKind::Port)
            .filter_map(|f| f.summary.split(':').nth(1).and_then(|p| p.split('/').next()).and_then(|p| p.parse::<u16>().ok()))
            .collect()
    }

    /// Apply a settings change (from the overlay).
    pub fn set_setting(&mut self, i: usize, out: &mut Vec<Cmd>) {
        match i {
            0 => {
                if self.settings.color == ColorTier::NoColor {
                    return; // no colour forces calm
                }
                self.settings.calm = !self.settings.calm;
                if self.settings.calm {
                    self.settings.eggs = false;
                }
                self.fx = Fx::for_terminal(self.settings.calm, &self.theme(), self.caps);
                self.fx.set_easter_eggs(self.settings.eggs);
                self.fx.set_hunt_words(self.hunt_words.clone());
            }
            1 => self.act(Action::Mouse, out),
            2 => self.toggle_rain(),
            3 if !self.calm() => {
                self.settings.eggs = !self.settings.eggs;
                self.fx.set_easter_eggs(self.settings.eggs);
            }
            _ => {}
        }
    }

    // ---------------------------------------------------------------------------------------
    // mouse

    fn on_mouse(&mut self, m: MouseEvent, out: &mut Vec<Cmd>) {
        if !self.settings.mouse {
            return;
        }
        let (x, y) = (m.column as i32, m.row as i32);
        let hit = if self.ui.modals.is_empty() { view::hit(self, x, y) } else { modal::hit(self, x, y) };
        match m.kind {
            MouseEventKind::Moved => {
                self.ui.hover = hit;
                if self.ui.screen == Screen::Map {
                    self.mouse_map(m);
                }
            }
            MouseEventKind::Down(MouseButton::Left) => {
                self.ui.hover = hit;
                if let Some(h) = hit {
                    self.ui.pressed = Some((h, self.now, true));
                    self.click(h, out);
                } else if !self.ui.modals.is_empty() && modal::outside(self, x, y) {
                    self.ui.modals.pop();
                }
                if self.ui.screen == Screen::Graph || matches!(hit, Some(Hit::Pane(Pane::Graph))) {
                    self.mouse_graph(m);
                }
                if self.ui.screen == Screen::Map {
                    self.mouse_map(m);
                }
            }
            MouseEventKind::Up(_) => {
                if let Some((h, at, true)) = self.ui.pressed {
                    self.ui.pressed = Some((h, at, false));
                }
                if self.ui.screen == Screen::Graph {
                    self.mouse_graph(m);
                }
            }
            MouseEventKind::Drag(_) => {
                if self.ui.screen == Screen::Graph || matches!(self.ui.hover, Some(Hit::Pane(Pane::Graph))) {
                    self.mouse_graph(m);
                }
            }
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                let d = if m.kind == MouseEventKind::ScrollUp { -3 } else { 3 };
                if !self.ui.modals.is_empty() {
                    modal::scroll(self, d);
                    return;
                }
                if self.ui.screen == Screen::Graph {
                    self.mouse_graph(m);
                    return;
                }
                match self.ui.screen {
                    Screen::Deck => {
                        if let Some(p) = view::pane_at(self, x, y) {
                            if p == Pane::Graph {
                                self.mouse_graph(m);
                            } else {
                                self.scroll_pane(p, d);
                            }
                        }
                    }
                    Screen::Detail => self.scroll_detail(-d),
                    Screen::Facts => {
                        let n = view::fact_tree_len(self);
                        let rows = view::facts_rows(self.ui.size);
                        self.ui.facts_off = (self.ui.facts_off as i32 + d).clamp(0, n.saturating_sub(rows) as i32) as usize;
                    }
                    Screen::Log => self.page_step(d.signum()),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn mouse_map(&mut self, m: MouseEvent) {
        if let Some(area) = view::map_rect(self) {
            let ga = self.netmap.borrow_mut().on_mouse(m, area);
            self.graph_action(ga);
        }
    }

    fn mouse_graph(&mut self, m: MouseEvent) {
        if let Some(area) = view::graph_rect(self) {
            let ga = self.graph.borrow_mut().on_mouse_at(m, area, self.now);
            self.graph_action(ga);
        }
    }

    /// A click on something.
    pub fn click(&mut self, h: Hit, out: &mut Vec<Cmd>) {
        if !self.ui.modals.is_empty() {
            modal::click(self, h, out);
            return;
        }
        match h {
            Hit::Pane(p) => {
                if self.ui.screen == Screen::Deck && self.panes().contains(&p) {
                    self.ui.focus = p;
                }
            }
            Hit::LaneRow(id) => {
                self.ui.focus = Pane::Lanes;
                if self.ui.sel_lane == Some(id) {
                    self.open();
                } else {
                    self.ui.sel_lane = Some(id);
                    self.ui.detail_off = 0;
                    self.pull_ring(id);
                }
            }
            Hit::Finding(i) => {
                self.ui.focus = Pane::Findings;
                self.ui.sel_finding = i;
            }
            Hit::Approval(id) => {
                self.ui.focus = Pane::Approvals;
                self.ui.sel_approval = Some(id);
            }
            Hit::ApprovalChip(id, k) => {
                self.ui.focus = Pane::Approvals;
                self.ui.sel_approval = Some(id);
                match k {
                    0 => self.answer(true, out),
                    1 => self.answer(false, out),
                    _ => self.act(Action::Evidence, out),
                }
            }
            Hit::Hint(i) => {
                if let Some(a) = view::hint_action(self, i) {
                    self.act(a, out);
                }
            }
            Hit::Accordion(i) => {
                self.ui.sev_cursor = i;
                self.ui.sev_open[i] = !self.ui.sev_open[i];
            }
            Hit::Tree(i) => {
                self.ui.facts_sel = i;
            }
            Hit::CarouselPrev => self.dossier_step(-1),
            Hit::CarouselNext => self.dossier_step(1),
            Hit::Page(p) => self.ui.log_page = p,
            Hit::Tab(_) | Hit::Toggle(_) | Hit::Menu(_) | Hit::Button(_) => {}
        }
    }

    // ---------------------------------------------------------------------------------------
    // chase graph model

    /// Facts as nodes, lanes as edges. The events carry no lane-to-fact links yet, so a fact hangs off
    /// the host fact of its subject, with the edge state from the lanes on it.
    pub fn sync_graph(&mut self) {
        self.graph_dirty = false;
        if self.graph_external {
            return;
        }
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        let mut host_node: HashMap<String, i64> = HashMap::new();
        for f in &self.facts {
            if f.kind == FactKind::Host {
                host_node.insert(host_of(&f.subject), f.id);
            }
        }
        for f in &self.facts {
            let state = match f.scope {
                ScopeStatus::PendingApproval => NodeState::Pending,
                ScopeStatus::OutOfScope | ScopeStatus::ThirdParty => NodeState::Denied,
                _ if matches!(f.kind, FactKind::Cred | FactKind::Handoff) => NodeState::Bounty,
                _ if f.kind == FactKind::Host && self.hunt.target.contains(host_of(&f.subject).as_str()) => NodeState::Seed,
                _ => NodeState::Normal,
            };
            let kind: &'static str = f.kind.into();
            let (label, sub) = match f.summary.split_once(' ') {
                Some((a, b)) if f.kind == FactKind::Host => (b.to_string(), a.to_string()),
                _ => (f.summary.clone(), kind.to_string()),
            };
            nodes.push(GraphNode { fact_id: f.id, kind: kind.to_string(), label, sub, state });
            if f.kind != FactKind::Host {
                if let Some(&h) = host_node.get(&host_of(&f.subject)) {
                    let es = match state {
                        NodeState::Pending => EdgeState::PendingScope,
                        NodeState::Bounty => EdgeState::Bounty,
                        _ => EdgeState::Done,
                    };
                    edges.push(GraphEdge { from: h, to: f.id, lane_run: None, lane: None, state: es });
                }
            }
        }
        let mut g = self.graph.borrow_mut();
        g.sync(&nodes, &edges);
        g.set_lane_names(self.lanes.iter().map(|l| (l.id, l.lane.clone())));
        drop(g);
        // the map from the same events: every host fact with its open-port count
        let mut hosts = Vec::new();
        for f in self.facts.iter().filter(|f| f.kind == FactKind::Host) {
            let h = host_of(&f.subject);
            let Ok(ip) = h.parse::<std::net::IpAddr>() else { continue };
            let ports = self.facts.iter().filter(|p| p.kind == FactKind::Port && host_of(&p.subject) == h && p.summary.ends_with(" open")).count();
            let state = match f.scope {
                ScopeStatus::PendingApproval => NodeState::Pending,
                ScopeStatus::OutOfScope | ScopeStatus::ThirdParty => NodeState::Denied,
                _ if self.hunt.target.contains(h.as_str()) => NodeState::Seed,
                _ => NodeState::Normal,
            };
            hosts.push((ip, state, u16::try_from(ports).unwrap_or(u16::MAX)));
        }
        self.netmap.borrow_mut().sync(&hosts);
    }
}

fn step(cur: usize, d: i32, n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    (cur as i64 + d as i64).clamp(0, n as i64 - 1) as usize
}

/// Keep `cursor` inside the window `[off, off + rows)`.
pub fn keep_visible(off: usize, cursor: usize, rows: usize) -> usize {
    if cursor < off {
        cursor
    } else if cursor >= off + rows {
        cursor + 1 - rows
    } else {
        off
    }
}

/// `approval #12: scope_unlinked` → (12, "scope").
fn parse_approval(reason: &str) -> Option<(i64, String)> {
    let rest = reason.strip_prefix("approval #")?;
    let (num, kind) = rest.split_once(':').unwrap_or((rest, ""));
    let id = num.trim().parse().ok()?;
    let k = kind.trim();
    let word = k.split('_').next().unwrap_or(k);
    Some((id, if word.is_empty() { "approval".to_string() } else { word.to_string() }))
}

fn scope_word(s: ScopeStatus) -> &'static str {
    match s {
        ScopeStatus::InScope => "in scope",
        ScopeStatus::ThirdParty => "third party",
        ScopeStatus::OutOfScope => "out of scope",
        ScopeStatus::PendingApproval => "pending approval",
    }
}

/// The host part of a subject (`ip:10.0.0.5` → `10.0.0.5`, `name:box.htb` → `box.htb`).
pub fn host_of(subject: &str) -> String {
    let s = subject.split_once(':').map(|(_, v)| v).unwrap_or(subject);
    s.to_string()
}

/// A short host label from an NTLM or hostname fact (`· IRONCLAD` in the header).
fn host_label(kind: FactKind, summary: &str) -> Option<String> {
    match kind {
        FactKind::NtlmInfo => summary.split_whitespace().nth(1).map(|c| c.split('.').next().unwrap_or(c).to_uppercase()),
        FactKind::DomainInfo => summary.strip_prefix("AD domain ").map(|d| d.split('.').next().unwrap_or(d).to_uppercase()),
        _ => None,
    }
}

#[cfg(test)]
#[path = "view/app_tests.rs"]
mod tests;
