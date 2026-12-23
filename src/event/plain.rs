//! `PlainSink`: glyph rendering on stdout, prints approvals; when interactive, a stdin task parses
//! `a <id>` / `d <id>` / `N` / `r` / `f` / `q` into `EngineCmd`s. Every event string passes
//! `display_safe`. Writes are synchronous: a slow stdout slows the engine down, it never loses a
//! line.
use super::{display_safe, ApprovalKind, CmdOutbox, DoneInfo, DoneStatus, EngineCmd, EngineEvent, EventSink, OutputRing};
use crate::fact::model::{FactKind, ScopeStatus, Severity};
use crate::lane::model::Mode;
use crate::sched::LaneState;
use crate::scope::operator_env::OWN_ADDRESS;
use crate::ui::trunc;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// How often the stdin task retries commands the full command channel refused.
const CMD_RETRY: Duration = Duration::from_millis(100);
/// Finding lines shown per finding; the dossier has all of them.
const FINDING_LINES: usize = 3;
/// Findings listed under SUMMARY; the dossier has all of them.
const SUMMARY_BOUNTIES: usize = 100;

const HELP: &str = "a <id> approve · d <id> decline · N approve all noisy · r reload scope · f finish · q quit";
const QUIPS_HIT: [&str; 4] = ["BOUNTY SPOTTED. W.", "that's bussin fr.", "it's giving vulnerable.", "caught in 4k."];
const QUIPS_EMPTY: [&str; 4] = ["nothing. lowkey mid.", "empty. skill issue (theirs).", "clean. ratio'd.", "zero. touch grass."];
const QUIPS_END: [&str; 3] = ["bounty collected.", "target logged. it'll remember this next time.", "W hunt."];

pub struct PlainSink {
    interactive: bool,
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    r: Renderer,
    out: Box<dyn Write + Send>,
}

impl Inner {
    fn print(&mut self, lines: &[String]) {
        if lines.is_empty() {
            return;
        }
        let mut buf = String::new();
        for l in lines {
            buf.push_str(l);
            buf.push('\n');
        }
        // a closed pipe must not take the engine down; the lines are in the report anyway
        let _ = self.out.write_all(buf.as_bytes());
        let _ = self.out.flush();
    }
}

impl PlainSink {
    /// `interactive`: stdin is a TTY and the hunt is not `--unattended`.
    pub fn new(interactive: bool) -> PlainSink {
        PlainSink::with_writer(interactive, crate::ui::color(), Box::new(std::io::stdout()))
    }

    /// `new`, deciding `interactive`: stdin is a TTY and not `--unattended`.
    pub fn detect(unattended: bool) -> PlainSink {
        use std::io::IsTerminal;
        PlainSink::new(!unattended && std::io::stdin().is_terminal())
    }

    /// Any writer, with or without the legacy colours (tests, `--plain` into a file).
    pub fn with_writer(interactive: bool, color: bool, out: Box<dyn Write + Send>) -> PlainSink {
        PlainSink { interactive, inner: Arc::new(Mutex::new(Inner { r: Renderer::new(Paint { color }, interactive), out })) }
    }

    /// Start the stdin command task. Returns `None`, and reads nothing, unless interactive. Call it
    /// inside the tokio runtime. stdin is read by a plain thread (a blocked tokio stdin read would hold
    /// up runtime shutdown); the task ends when the supervisor drops its receiver.
    pub fn spawn_stdin(&self, cmd_tx: mpsc::Sender<EngineCmd>) -> Option<JoinHandle<()>> {
        if !self.interactive {
            return None;
        }
        let (line_tx, line_rx) = mpsc::channel::<String>(16);
        let reader = std::thread::Builder::new().name("beskar-stdin".into()).spawn(move || {
            let stdin = std::io::stdin();
            let mut buf = String::new();
            loop {
                buf.clear();
                match stdin.read_line(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if line_tx.blocking_send(std::mem::take(&mut buf)).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        if let Err(e) = reader {
            tracing::error!("could not start the stdin reader: {}", e);
            return None;
        }
        Some(tokio::spawn(run_commands(line_rx, CmdOutbox::new(cmd_tx), self.inner.clone())))
    }

    fn print(&self, ev: &EngineEvent) {
        let mut inner = self.inner.lock();
        let lines = inner.r.render(ev);
        inner.print(&lines);
    }
}

/// Parse one stdin line: `a`/`approve <id>`, `d`/`decline <id>` (id may be `#3`), `N` (approve every
/// pending noisy lane: upper case only, so a stray "n" never bulk-approves), `r`, `f`, `q`.
/// Anything else, including extra words, is `None`.
pub fn parse_command(line: &str) -> Option<EngineCmd> {
    let mut words = line.split_whitespace();
    let verb = words.next()?;
    let arg = words.next();
    if words.next().is_some() {
        return None;
    }
    match arg {
        None if verb == "N" => Some(EngineCmd::ApproveAllNoisy),
        None => match verb.to_ascii_lowercase().as_str() {
            "r" | "reload" => Some(EngineCmd::ReloadScope),
            "f" | "finish" => Some(EngineCmd::Finish),
            "q" | "quit" => Some(EngineCmd::Quit),
            _ => None,
        },
        Some(arg) => {
            let id: i64 = arg.strip_prefix('#').unwrap_or(arg).parse().ok().filter(|id| *id > 0)?;
            match verb.to_ascii_lowercase().as_str() {
                "a" | "approve" => Some(EngineCmd::Approve(id)),
                "d" | "decline" => Some(EngineCmd::Decline(id)),
                _ => None,
            }
        }
    }
}

/// The stdin command loop: parse, answer on stdout, `try_send` through the outbox, retry on a tick.
async fn run_commands(mut lines: mpsc::Receiver<String>, mut outbox: CmdOutbox, inner: Arc<Mutex<Inner>>) {
    let mut tick = tokio::time::interval(CMD_RETRY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut eof = false;
    loop {
        if eof && outbox.pending() == 0 {
            return;
        }
        let waiting = outbox.pending() > 0;
        tokio::select! {
            line = lines.recv(), if !eof => match line {
                Some(line) => {
                    let cmd = {
                        let mut inner = inner.lock();
                        let (cmd, reply) = inner.r.command(&line);
                        inner.print(&reply);
                        cmd
                    };
                    if let Some(cmd) = cmd {
                        if outbox.send(cmd).is_err() {
                            return;
                        }
                    }
                }
                None => eof = true,
            },
            _ = tick.tick(), if waiting => {
                if outbox.flush().is_err() {
                    return;
                }
            }
            _ = outbox.closed() => return,
        }
    }
}

#[async_trait::async_trait]
impl EventSink for PlainSink {
    async fn emit(&self, ev: EngineEvent) {
        self.print(&ev);
    }

    /// `Tally`/`Progress` print nothing in plain mode; anything else is printed like `emit` (never dropped).
    fn emit_lossy(&self, ev: EngineEvent) {
        self.print(&ev);
    }

    fn register_lane(&self, _id: i64, _ring: Arc<OutputRing>) {}

    fn interactive(&self) -> bool {
        self.interactive
    }
}

/// The legacy palette, code for code (`src/ui.rs`).
#[derive(Clone, Copy)]
struct Paint {
    color: bool,
}

impl Paint {
    fn paint(self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{}m{}\x1b[0m", code, s)
        } else {
            s.to_string()
        }
    }
    fn steel(self, s: &str) -> String {
        self.paint("38;5;110", s)
    }
    fn gold(self, s: &str) -> String {
        self.paint("1;38;5;179", s)
    }
    fn red(self, s: &str) -> String {
        self.paint("38;5;167", s)
    }
    fn green(self, s: &str) -> String {
        self.paint("38;5;78", s)
    }
    fn orange(self, s: &str) -> String {
        self.paint("38;5;208", s)
    }
    fn dim(self, s: &str) -> String {
        self.paint("2", s)
    }
    fn bold(self, s: &str) -> String {
        self.paint("1", s)
    }
}

/// The legacy `out::Kind` glyphs, plus the ask glyphs.
#[derive(Clone, Copy)]
enum Glyph {
    Info,
    Win,
    Hit,
    Meh,
    Warn,
    Fail,
    Intel,
    Neg,
    Skip,
    Fix,
    Next,
    Handoff,
    Park,
    Held,
    Gate,
    Ask,
}

impl Paint {
    /// (glyph, body) styled like `out::Out::log`.
    fn glyph(self, g: Glyph, body: &str) -> (String, String) {
        let plain = body.to_string();
        match g {
            Glyph::Info => (self.steel("›"), plain),
            Glyph::Win => (self.gold("◆"), plain),
            Glyph::Hit => (self.gold("◆"), self.gold(body)),
            Glyph::Meh => (self.dim("·"), self.dim(body)),
            Glyph::Warn => (self.orange("⚠"), plain),
            Glyph::Fail => (self.red("✗"), self.red(body)),
            Glyph::Intel => (self.steel("●"), self.steel(body)),
            Glyph::Neg => (self.dim("○"), self.dim(body)),
            Glyph::Skip => (self.dim("↺"), self.dim(body)),
            Glyph::Fix => (self.green("✚"), self.green(body)),
            Glyph::Next => (self.steel("➜"), self.steel(body)),
            Glyph::Handoff => (self.gold("➜"), plain),
            Glyph::Park => (self.dim("⏸"), self.dim(body)),
            Glyph::Held => (self.orange("◌"), plain),
            Glyph::Gate => (self.red("☠"), plain),
            Glyph::Ask => (self.orange("?"), plain),
        }
    }
}

struct LaneInfo {
    lane: String,
    subject: String,
}

/// Event to printed lines. Pure apart from the little it remembers: lane names (from `LaneQueued`),
/// pending approvals, the engagement id and the findings for the SUMMARY list.
struct Renderer {
    p: Paint,
    interactive: bool,
    engagement: Option<i64>,
    lanes: HashMap<i64, LaneInfo>,
    approvals: HashMap<i64, ApprovalKind>,
    /// one summary line each, and how many findings said the same
    bounties: Vec<(String, u32)>,
    bounty_count: usize,
}

fn words(s: &'static str) -> String {
    s.replace('_', " ")
}

fn pick(id: i64, quips: &[&'static str]) -> &'static str {
    quips[id.rem_euclid(quips.len() as i64) as usize]
}

fn fmt_secs(secs: f64) -> String {
    let s = if secs.is_finite() && secs > 0.0 { secs.round() as u64 } else { 0 };
    match s {
        0..=59 => format!("{}s", s),
        60..=3599 => format!("{}m {}s", s / 60, s % 60),
        _ => format!("{}h {}m", s / 3600, (s % 3600) / 60),
    }
}

/// argv for display: plain words as they are, anything else single-quoted the POSIX way.
fn shell_join(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            let a = display_safe(a);
            if !a.is_empty() && a.chars().all(|c| c.is_ascii_alphanumeric() || "_-./:=@%+,".contains(c)) {
                a
            } else {
                format!("'{}'", a.replace('\'', r"'\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn approval_label(kind: ApprovalKind) -> &'static str {
    match kind {
        ApprovalKind::ScopeThirdParty => "third party",
        ApprovalKind::ScopeUnlinked => "no org link",
        ApprovalKind::ScopeSubsidiary => "subsidiary?",
        ApprovalKind::ScopeNetwork => "subnet sweep",
        ApprovalKind::RiskNoisy => "noisy",
        ApprovalKind::RiskIntrusive => "intrusive",
        ApprovalKind::Endpoint => "endpoint check failed",
        ApprovalKind::Fix => "fix",
        ApprovalKind::Llm => "llm suggestion",
        ApprovalKind::Cap => "budget cap",
        ApprovalKind::HostsException => "/etc/hosts exception",
    }
}

/// " (why)" or "".
fn paren(s: &str) -> String {
    if s.is_empty() {
        String::new()
    } else {
        format!(" ({})", s)
    }
}

/// ": why" or "".
fn colon(s: &str) -> String {
    if s.is_empty() {
        String::new()
    } else {
        format!(": {}", s)
    }
}

impl Renderer {
    fn new(p: Paint, interactive: bool) -> Renderer {
        Renderer { p, interactive, engagement: None, lanes: HashMap::new(), approvals: HashMap::new(), bounties: Vec::new(), bounty_count: 0 }
    }

    /// The legacy gutter: two spaces at depth 0, a gold `┃` under a lane, then the lane tag.
    fn prefix(&self, depth: u8, lane: Option<i64>) -> String {
        let mut pre = if depth > 0 { format!("  {}   ", self.p.gold("┃")) } else { "  ".to_string() };
        if let Some(id) = lane {
            pre.push_str(&self.p.dim(&format!("[#{}]", id)));
            pre.push(' ');
        }
        pre
    }

    /// One log line; `body` is plain text and gets the glyph's body style.
    fn line(&self, depth: u8, lane: Option<i64>, g: Glyph, body: &str) -> String {
        let (glyph, body) = self.p.glyph(g, body);
        format!("{}{} {}", self.prefix(depth, lane), glyph, body)
    }

    /// One log line whose body is already styled.
    fn styled(&self, depth: u8, lane: Option<i64>, g: Glyph, body: &str) -> String {
        let (glyph, _) = self.p.glyph(g, "");
        format!("{}{} {}", self.prefix(depth, lane), glyph, body)
    }

    /// A continuation line under an ask, like the legacy gate's `why:` and command lines.
    fn cont(&self, body: &str) -> String {
        format!("{}  {}", self.prefix(1, None), body)
    }

    fn lane_name(&self, id: i64) -> String {
        self.lanes.get(&id).map(|l| l.lane.clone()).unwrap_or_else(|| format!("lane #{}", id))
    }

    fn resume_hint(&self, eng: i64) -> String {
        format!("continue: beskar --resume {}", eng)
    }

    fn render(&mut self, ev: &EngineEvent) -> Vec<String> {
        let p = self.p;
        match ev {
            EngineEvent::HuntStarted { target, engagement, profile, scope } => {
                self.engagement = Some(*engagement);
                let profile = match profile {
                    Mode::Loud => "loud profile: speed over subtlety.",
                    Mode::Stealth => "stealth profile: low rate, jitter, one tool at a time. patience is a weapon.",
                };
                let list = |v: &[String]| v.iter().map(|s| display_safe(s)).collect::<Vec<_>>().join(", ");
                let mut out = vec![
                    String::new(),
                    self.line(0, None, Glyph::Win, &format!("locking onto {}. no cap, we ride at dawn.", display_safe(target))),
                    self.line(0, None, Glyph::Info, &format!("engagement #{} · {}", engagement, profile)),
                ];
                let entries = if scope.entries.is_empty() { "the seed's whole org (no explicit scope)".to_string() } else { list(&scope.entries) };
                out.push(self.line(0, None, Glyph::Info, &format!("scope: {}", entries)));
                if !scope.exclude.is_empty() {
                    out.push(self.line(0, None, Glyph::Info, &format!("excluded: {}", list(&scope.exclude))));
                }
                let (own, never): (Vec<_>, Vec<_>) = scope.never.iter().cloned().partition(|n| n.ends_with(OWN_ADDRESS));
                let mut never = never;
                if !own.is_empty() {
                    never.insert(0, format!("your own {} address(es)", own.len()));
                }
                if !never.is_empty() {
                    out.push(self.line(0, None, Glyph::Meh, &format!("hands off: {}", list(&never))));
                }
                if self.interactive {
                    out.push(self.line(0, None, Glyph::Meh, &format!("type any time: {}", HELP)));
                }
                out
            }
            EngineEvent::FactDiscovered { kind, summary, subject, scope, .. } => {
                let summary = trunc(&display_safe(summary), 200);
                let subject = display_safe(subject);
                if *kind == FactKind::Service && *scope == ScopeStatus::InScope {
                    return vec![String::new(), format!("  {} {}  {}", p.gold("┣━"), p.bold(&summary), p.dim(&subject))];
                }
                let text = format!("{}: {}", words((*kind).into()), summary);
                let tag = if *scope == ScopeStatus::InScope { String::new() } else { format!("  {}", p.dim(&format!("[{}]", words((*scope).into())))) };
                let (g, text) = match scope {
                    ScopeStatus::InScope => (Glyph::Intel, p.steel(&text)),
                    ScopeStatus::PendingApproval => (Glyph::Held, text),
                    ScopeStatus::ThirdParty | ScopeStatus::OutOfScope => (Glyph::Neg, p.dim(&text)),
                };
                vec![self.styled(1, None, g, &format!("{}  {}{}", text, p.dim(&subject), tag))]
            }
            EngineEvent::ScopeChanged { fact_id, from, to, reason } => {
                let body = format!("scope: fact #{} {} → {}{}", fact_id, words((*from).into()), words((*to).into()), paren(&display_safe(reason)));
                vec![self.line(1, None, Glyph::Next, &body)]
            }
            EngineEvent::LaneQueued { id, lane, subject } => {
                self.lanes.insert(*id, LaneInfo { lane: display_safe(lane), subject: display_safe(subject) });
                Vec::new()
            }
            EngineEvent::LaneState { id, state, reason, secs } => self.lane_state(*id, *state, &trunc(&display_safe(reason), 160), *secs),
            // the plain view keeps its one line per lane; the argv is in the lane dir and report
            EngineEvent::LaneArgv { .. } => Vec::new(),
            EngineEvent::Finding { id, severity, lines } => {
                let name = self.lane_name(*id);
                let sev = match severity {
                    Severity::Unknown | Severity::Info => String::new(),
                    Severity::Low | Severity::Medium => format!(" {}", p.dim(&format!("[{}]", words((*severity).into())))),
                    Severity::High | Severity::Critical => format!(" {}", p.red(&format!("[{}]", words((*severity).into())))),
                };
                let mut out = vec![self.styled(1, Some(*id), Glyph::Hit, &format!("{}{}", p.gold(&format!("{} — {}", name, pick(*id, &QUIPS_HIT))), sev))];
                // the engine's first line repeats the lane and the subject
                let echo = self.lanes.get(id).map(|l| format!("{} on {}", l.lane, l.subject));
                let lines: Vec<String> = lines.iter().map(|l| display_safe(l)).filter(|l| Some(l) != echo.as_ref()).collect();
                for l in lines.iter().take(FINDING_LINES) {
                    out.push(self.line(1, Some(*id), Glyph::Hit, &format!("↳ {}", trunc(l, 200))));
                }
                if lines.len() > FINDING_LINES {
                    out.push(self.line(1, Some(*id), Glyph::Meh, &format!("↳ +{} more in the dossier", lines.len() - FINDING_LINES)));
                }
                self.bounty_count += 1;
                let at = self.lanes.get(id).map(|l| format!("{} {}", l.lane, l.subject)).unwrap_or(name);
                let first = lines.first().map(|l| trunc(l, 110)).unwrap_or_default();
                let line = format!("{}{}  {}", p.bold(&at), sev, first).trim_end().to_string();
                if let Some((_, n)) = self.bounties.iter_mut().find(|(l, _)| *l == line) {
                    *n += 1;
                } else if self.bounties.len() < SUMMARY_BOUNTIES {
                    self.bounties.push((line, 1));
                }
                out
            }
            EngineEvent::ReadyForWbird { subject, reason } => {
                vec![self.line(1, None, Glyph::Handoff, &format!("hand to wbird: {}{}", display_safe(subject), paren(&display_safe(reason))))]
            }
            EngineEvent::ApprovalNeeded { id, kind, summary, evidence, argv } => {
                self.approvals.insert(*id, *kind);
                let (g, tail) = match kind {
                    ApprovalKind::RiskIntrusive | ApprovalKind::Llm => (Glyph::Gate, p.red("MANUAL GATE. this one's spicy.")),
                    ApprovalKind::Fix => (Glyph::Fix, p.dim(&format!("[{}]", approval_label(*kind)))),
                    _ => (Glyph::Held, p.dim(&format!("[{}]", approval_label(*kind)))),
                };
                let mut out = vec![self.styled(1, None, g, &format!("#{} {} {}", id, p.bold(&trunc(&display_safe(summary), 160)), tail))];
                if !evidence.is_empty() {
                    out.push(self.cont(&p.dim(&format!("why: {}", trunc(&display_safe(evidence), 300)))));
                }
                if let Some(argv) = argv {
                    out.push(self.cont(&p.steel(&shell_join(argv))));
                }
                let hint = if self.interactive {
                    let noisy = if *kind == ApprovalKind::RiskNoisy { " · N approves every noisy one" } else { "" };
                    format!("a {} approve · d {} decline{}", id, id, noisy)
                } else {
                    match self.engagement {
                        Some(eng) => format!("stays pending (unattended). {}", self.resume_hint(eng)),
                        None => "stays pending (unattended)".to_string(),
                    }
                };
                out.push(self.cont(&p.dim(&hint)));
                out
            }
            EngineEvent::ApprovalResolved { id, approved } => {
                self.approvals.remove(id);
                if *approved {
                    vec![self.line(1, None, Glyph::Next, &format!("#{} approved", id))]
                } else {
                    vec![self.line(1, None, Glyph::Meh, &format!("#{} declined. you passed.", id))]
                }
            }
            EngineEvent::ApprovalWithdrawn { id } => {
                self.approvals.remove(id);
                vec![self.line(1, None, Glyph::Info, &format!("#{} needs no answer any more", id))]
            }
            EngineEvent::HostsFileChanged { added, removed, conflicts, .. } => {
                if added.is_empty() && removed.is_empty() && conflicts.is_empty() {
                    return Vec::new();
                }
                let mut head = format!("/etc/hosts: +{} −{}", added.len(), removed.len());
                if !conflicts.is_empty() {
                    head.push_str(&format!(" · {} conflict(s)", conflicts.len()));
                }
                let mut out = vec![self.line(0, None, Glyph::Info, &head)];
                for (ip, name) in added {
                    out.push(self.line(1, None, Glyph::Fix, &format!("{}  {}", ip, display_safe(name))));
                }
                for name in removed {
                    out.push(self.line(1, None, Glyph::Skip, &format!("removed {}", display_safe(name))));
                }
                for (name, why) in conflicts {
                    out.push(self.line(1, None, Glyph::Warn, &format!("conflict: {}{}", display_safe(name), colon(&display_safe(why)))));
                }
                out
            }
            EngineEvent::CapReached { kind, held } => {
                vec![self.line(0, None, Glyph::Warn, &format!("cap reached: {}. {} held for approval.", display_safe(kind), held))]
            }
            EngineEvent::Target { ip, answers: true, .. } => vec![self.line(0, None, Glyph::Info, &format!("{} answers now: scanning it.", ip))],
            EngineEvent::Target { ip, hint, .. } => vec![self.line(0, None, Glyph::Warn, &format!("{} doesn't answer. {} Waiting for it.", ip, display_safe(hint)))],
            EngineEvent::Quiescent { pending } => {
                let mut ids: Vec<i64> = self.approvals.keys().copied().collect();
                ids.sort_unstable();
                let ids = ids.iter().map(|i| format!("#{}", i)).collect::<Vec<_>>().join(" ");
                let mut out = vec![self.line(0, None, Glyph::Warn, &format!("quiet: nothing left to run. {} approval(s) pending{}.", pending, colon(&ids)))];
                if self.interactive {
                    out.push(self.line(0, None, Glyph::Meh, HELP));
                }
                out
            }
            EngineEvent::Tally(_) | EngineEvent::Progress { .. } => Vec::new(),
            EngineEvent::UpdateAvailable { current, latest } => {
                vec![self.line(0, None, Glyph::Next, &format!("update available: {} → {}. run: beskar update", display_safe(current), display_safe(latest)))]
            }
            EngineEvent::Done(info) => self.done(info),
        }
    }

    fn lane_state(&self, id: i64, state: LaneState, reason: &str, secs: f64) -> Vec<String> {
        let n = self.lane_name(id);
        let t = fmt_secs(secs);
        let (g, body) = match state {
            LaneState::Pending => return Vec::new(),
            LaneState::WaitingApproval => (Glyph::Park, format!("{} parked: waiting for approval{}", n, paren(reason))),
            LaneState::Running => {
                let subject = self.lanes.get(&id).map(|l| l.subject.clone()).unwrap_or_default();
                (Glyph::Info, if subject.is_empty() { format!("firing {}", n) } else { format!("firing {} → {}", n, subject) })
            }
            LaneState::Done => match reason {
                // the Finding event already printed the bounty
                "finding" => return Vec::new(),
                "info" => (Glyph::Intel, format!("{} — intel ({})", n, t)),
                "negative" => (Glyph::Neg, format!("{} — {} ({})", n, pick(id, &QUIPS_EMPTY), t)),
                r if r == crate::sched::lane_task::NO_ANSWER => (Glyph::Neg, format!("{} — no answer ({})", n, t)),
                "" => (Glyph::Intel, format!("{} — done ({})", n, t)),
                other => (Glyph::Intel, format!("{} — {} ({})", n, other, t)),
            },
            LaneState::ReadyForWbird => (Glyph::Handoff, format!("{} — ready for wbird{} ({})", n, colon(reason), t)),
            LaneState::Failed => (Glyph::Fail, format!("{} — failed{}", n, colon(reason))),
            LaneState::FailedTransient => (Glyph::Warn, format!("{} — transient failure, re-runs on resume{}", n, colon(reason))),
            LaneState::Cancelled => (Glyph::Skip, format!("{} — cancelled{}", n, paren(reason))),
            LaneState::Declined => (Glyph::Meh, format!("{}: you passed. declined.", n)),
            LaneState::ToolUnavailable => (Glyph::Fail, format!("{} — tool unavailable{}", n, colon(reason))),
            LaneState::InvalidInput => (Glyph::Warn, format!("{} — invalid input{}", n, colon(reason))),
            LaneState::Skipped if reason == "remembered" => (Glyph::Skip, format!("{} already ran for this fingerprint", n)),
            LaneState::Skipped => (Glyph::Skip, format!("{} skipped{}", n, paren(reason))),
        };
        vec![self.line(1, Some(id), g, &body)]
    }

    fn done(&self, info: &DoneInfo) -> Vec<String> {
        let p = self.p;
        let t = &info.tally;
        let mut summary = format!(
            "{} ran {} · bounties {} · intel {} · empty {} · remembered/skipped {} · passed {} · failed {}",
            p.gold("SUMMARY"),
            t.ran,
            p.gold(&t.findings.to_string()),
            t.infos,
            t.negatives,
            t.skipped,
            t.declined,
            t.failed
        );
        if t.waiting_approval > 0 {
            summary.push_str(&format!(" · waiting {}", t.waiting_approval));
        }
        let mut out = vec![String::new(), format!("  {}", p.steel(&"═".repeat(66))), format!("  {}", summary)];
        if self.bounty_count == 0 {
            out.push(self.line(0, None, Glyph::Meh, "no bounties on this target. clean, or we need the spicy rules."));
        }
        for (b, n) in &self.bounties {
            let times = if *n > 1 { format!("  {}", p.dim(&format!("×{}", n))) } else { String::new() };
            out.push(self.styled(0, None, Glyph::Win, &format!("{}{}", b, times)));
        }
        let shown: usize = self.bounties.iter().map(|(_, n)| *n as usize).sum();
        if self.bounty_count > shown {
            out.push(self.line(0, None, Glyph::Meh, &format!("+{} more in the dossier", self.bounty_count - shown)));
        }
        let eng = info.engagement;
        let took = fmt_secs(info.secs);
        let silence = info.silence();
        out.push(match info.status {
            DoneStatus::Complete if silence.is_some() => self.line(0, None, Glyph::Warn, &silence.unwrap_or_default()),
            DoneStatus::Complete => self.line(0, None, Glyph::Win, &format!("hunt complete in {}.", took)),
            DoneStatus::WaitingForApproval { pending } => {
                self.line(0, None, Glyph::Warn, &format!("WAITING FOR APPROVAL: {} pending. {}", pending, self.resume_hint(eng)))
            }
            DoneStatus::BudgetExhausted => self.line(0, None, Glyph::Warn, &format!("budget exhausted after {}. {}", took, self.resume_hint(eng))),
            DoneStatus::Cancelled => self.line(0, None, Glyph::Fail, &format!("hunt cancelled after {}. {}", took, self.resume_hint(eng))),
        });
        for path in &info.outputs {
            let label = match path.file_name().and_then(|n| n.to_str()) {
                Some("report.md") => "dossier",
                Some("wbird.json") => "wbird",
                _ => "output",
            };
            out.push(self.line(0, None, Glyph::Info, &format!("{}: {}", label, display_safe(&path.display().to_string()))));
        }
        if matches!(info.status, DoneStatus::Complete | DoneStatus::WaitingForApproval { .. }) {
            out.push(format!("  {}", p.gold(pick(eng, &QUIPS_END))));
        }
        out.push(String::new());
        out
    }

    /// One stdin line → the command to send, and what to print back.
    fn command(&self, line: &str) -> (Option<EngineCmd>, Vec<String>) {
        if line.trim().is_empty() {
            return (None, Vec::new());
        }
        let Some(cmd) = parse_command(line) else {
            let shown = trunc(&display_safe(line), 40);
            return (None, vec![self.line(0, None, Glyph::Ask, &format!("unknown command `{}`. {}", shown, HELP))]);
        };
        let reply = match cmd {
            EngineCmd::Approve(id) | EngineCmd::Decline(id) if !self.approvals.contains_key(&id) => {
                vec![self.line(0, None, Glyph::Warn, &format!("#{} isn't a pending approval this run has shown; sent anyway.", id))]
            }
            EngineCmd::Approve(_) | EngineCmd::Decline(_) => Vec::new(),
            EngineCmd::ApproveAllNoisy => {
                let n = self.approvals.values().filter(|k| k.bulk_ok()).count();
                vec![self.line(0, None, Glyph::Info, &format!("approving every pending noisy lane ({} shown so far)", n))]
            }
            EngineCmd::ReloadScope => vec![self.line(0, None, Glyph::Info, "reloading scope…")],
            EngineCmd::Finish => vec![self.line(0, None, Glyph::Info, "finishing: writing outputs now, pending approvals stay pending.")],
            EngineCmd::Quit => vec![self.line(0, None, Glyph::Info, "quitting: cancelling lanes, writing outputs.")],
            EngineCmd::CancelLane(_) | EngineCmd::CancelAll => Vec::new(),
        };
        (Some(cmd), reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Tally;
    use crate::scope::ScopeSummary;
    use std::path::PathBuf;

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);

    impl Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Buf {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().clone()).unwrap()
        }
    }

    fn mk(interactive: bool, color: bool) -> (PlainSink, Buf) {
        let buf = Buf::default();
        (PlainSink::with_writer(interactive, color, Box::new(buf.clone())), buf)
    }

    fn s(v: &str) -> String {
        v.to_string()
    }

    fn ip() -> std::net::IpAddr {
        "10.129.100.177".parse().unwrap()
    }

    fn state(id: i64, state: LaneState, reason: &str, secs: f64) -> EngineEvent {
        EngineEvent::LaneState { id, state, reason: s(reason), secs }
    }

    fn queued(id: i64, lane: &str, subject: &str) -> EngineEvent {
        EngineEvent::LaneQueued { id, lane: s(lane), subject: s(subject) }
    }

    fn fact(fact_id: i64, kind: FactKind, summary: &str, subject: &str, scope: ScopeStatus) -> EngineEvent {
        EngineEvent::FactDiscovered { fact_id, kind, summary: s(summary), subject: s(subject), scope, lane_run: None }
    }

    /// An interactive loud hunt against the HTB box, touching every event kind.
    fn htb_hunt() -> Vec<EngineEvent> {
        let scope = ScopeSummary { entries: vec![s("10.129.100.177/32")], exclude: vec![], never: vec![s("10.10.14.200"), s("10.10.14.0/23")] };
        vec![
            EngineEvent::HuntStarted { target: s("10.129.100.177"), engagement: 7, profile: Mode::Loud, scope },
            fact(1, FactKind::Host, "10.129.100.177", "ip:10.129.100.177", ScopeStatus::InScope),
            fact(2, FactKind::Service, "22/tcp  ssh  OpenSSH 9.6p1", "ip:10.129.100.177", ScopeStatus::InScope),
            fact(3, FactKind::Service, "445/tcp  smb  Samba smbd 4", "ip:10.129.100.177", ScopeStatus::InScope),
            queued(12, "smb-share-ls", "ip:10.129.100.177"),
            state(12, LaneState::Pending, "", 0.0),
            state(12, LaneState::Running, "", 0.0),
            queued(13, "ssh-audit", "10.129.100.177:22"),
            state(13, LaneState::Running, "", 0.0),
            EngineEvent::Tally(Tally { ran: 1, running: 2, ..Tally::default() }),
            EngineEvent::Progress { id: 12, done: 1, total: Some(4), unit: crate::event::ProgressUnit::Files },
            EngineEvent::LaneArgv { id: 12, argv: vec![s("smbclient"), s("-N"), s("-L"), s("//10.129.100.177")] },
            EngineEvent::Finding { id: 12, severity: Severity::Medium, lines: vec![s("Public: READ"), s("print$: READ"), s("Users: READ"), s("IPC$: no access")] },
            state(12, LaneState::Done, "finding", 3.2),
            state(13, LaneState::Done, "negative", 7.4),
            fact(4, FactKind::Vhost, "box.htb", "name:box.htb", ScopeStatus::PendingApproval),
            EngineEvent::ScopeChanged { fact_id: 4, from: ScopeStatus::PendingApproval, to: ScopeStatus::InScope, reason: s("observed_on:10.129.100.177") },
            EngineEvent::HostsFileChanged { engagement: 7, added: vec![(ip(), s("box.htb"))], removed: vec![], conflicts: vec![] },
            fact(5, FactKind::Url, "https://cdn.jsdelivr.net/npm/x.js", "name:cdn.jsdelivr.net", ScopeStatus::ThirdParty),
            fact(6, FactKind::Tech, "\x1b]52;c;ZXZpbA==\x07nginx\r\n\x1b[2Jowned", "ip:10.129.100.177", ScopeStatus::InScope),
            EngineEvent::ApprovalNeeded { id: 3, kind: ApprovalKind::ScopeThirdParty, summary: s("cdn.jsdelivr.net"), evidence: s("script src on https://box.htb/"), argv: None },
            queued(14, "nuclei-web", "https://box.htb/"),
            EngineEvent::ApprovalNeeded {
                id: 4,
                kind: ApprovalKind::RiskNoisy,
                summary: s("nuclei-web on https://box.htb/"),
                evidence: s("noisy lane under --confirm-noisy"),
                argv: Some(vec![s("nuclei"), s("-u"), s("https://box.htb/"), s("-H"), s("User-Agent: beskar")]),
            },
            state(14, LaneState::WaitingApproval, "risk_noisy", 0.0),
            EngineEvent::ApprovalNeeded {
                id: 5,
                kind: ApprovalKind::Llm,
                summary: s("llm suggestion for 8080/http"),
                evidence: s("banner: Jetty 9.4.z"),
                argv: Some(vec![s("curl"), s("-s"), s("http://10.129.100.177:8080/$(id)"), s("it's")]),
            },
            EngineEvent::ApprovalResolved { id: 4, approved: true },
            state(14, LaneState::Running, "", 0.0),
            state(14, LaneState::Done, "info", 64.0),
            EngineEvent::ApprovalResolved { id: 5, approved: false },
            queued(15, "smb-spider", "ip:10.129.100.177"),
            state(15, LaneState::ReadyForWbird, "password", 12.0),
            EngineEvent::ReadyForWbird { subject: s("10.129.100.177:445"), reason: s("password") },
            queued(16, "vhost-fuzz", "name:box.htb"),
            state(16, LaneState::Skipped, "remembered", 0.0),
            queued(17, "searchsploit", "ip:10.129.100.177"),
            state(17, LaneState::Failed, "exit 2: bad args", 1.0),
            state(18, LaneState::ToolUnavailable, "nxc: install failed", 0.0),
            state(19, LaneState::Cancelled, "operator", 2.0),
            EngineEvent::CapReached { kind: s("hostname"), held: 3 },
            EngineEvent::Quiescent { pending: 1 },
            EngineEvent::UpdateAvailable { current: s("0.4.0"), latest: s("0.5.0") },
            EngineEvent::Done(DoneInfo {
                engagement: 7,
                status: DoneStatus::WaitingForApproval { pending: 1 },
                tally: Tally { ran: 6, findings: 1, infos: 1, negatives: 1, failed: 2, skipped: 1, declined: 1, running: 0, queued: 0, waiting_approval: 1 },
                outputs: vec![PathBuf::from("/root/.local/share/beskar/loot/7/report.md"), PathBuf::from("/root/.local/share/beskar/loot/7/wbird.json")],
                secs: 754.0,
                silent: None,
            }),
        ]
    }

    async fn play(sink: &PlainSink, events: Vec<EngineEvent>) {
        for ev in events {
            if ev.is_lossy() {
                sink.emit_lossy(ev);
            } else {
                sink.emit(ev).await;
            }
        }
    }

    #[tokio::test]
    async fn golden_interactive_htb_hunt() {
        let (sink, buf) = mk(true, false);
        play(&sink, htb_hunt()).await;
        insta::assert_snapshot!("plain_interactive_htb_hunt", buf.text());
    }

    /// The same hunt with colours on; ESC shown as `␛` so the snapshot stays readable.
    #[tokio::test]
    async fn golden_interactive_htb_hunt_color() {
        let (sink, buf) = mk(true, true);
        play(&sink, htb_hunt()).await;
        insta::assert_snapshot!("plain_interactive_htb_hunt_color", buf.text().replace('\x1b', "␛"));
    }

    #[tokio::test]
    async fn golden_unattended_stealth() {
        let (sink, buf) = mk(false, false);
        play(
            &sink,
            vec![
                EngineEvent::HuntStarted { target: s("172.30.77.10"), engagement: 9, profile: Mode::Stealth, scope: ScopeSummary::default() },
                queued(40, "tls-evidence", "ip:172.30.79.20"),
                EngineEvent::ApprovalNeeded { id: 11, kind: ApprovalKind::Endpoint, summary: s("tls-evidence on 172.30.79.20:443"), evidence: s("endpoint is not in scope"), argv: None },
                state(40, LaneState::WaitingApproval, "endpoint", 0.0),
                EngineEvent::Done(DoneInfo { engagement: 9, status: DoneStatus::WaitingForApproval { pending: 1 }, tally: Tally { waiting_approval: 1, ..Tally::default() }, outputs: vec![], secs: 3725.0, silent: None }),
            ],
        )
        .await;
        insta::assert_snapshot!("plain_unattended_stealth", buf.text());
    }

    /// Glyph and colour codes are exactly the legacy `out::Out::log` / `ui.rs` ones.
    #[test]
    fn legacy_glyph_codes() {
        let r = Renderer::new(Paint { color: true }, false);
        let gutter = "  \x1b[1;38;5;179m┃\x1b[0m   ";
        assert_eq!(r.line(0, None, Glyph::Info, "x"), "  \x1b[38;5;110m›\x1b[0m x");
        assert_eq!(r.line(0, None, Glyph::Win, "x"), "  \x1b[1;38;5;179m◆\x1b[0m x");
        assert_eq!(r.line(1, None, Glyph::Hit, "x"), format!("{}\x1b[1;38;5;179m◆\x1b[0m \x1b[1;38;5;179mx\x1b[0m", gutter));
        assert_eq!(r.line(1, None, Glyph::Meh, "x"), format!("{}\x1b[2m·\x1b[0m \x1b[2mx\x1b[0m", gutter));
        assert_eq!(r.line(0, None, Glyph::Warn, "x"), "  \x1b[38;5;208m⚠\x1b[0m x");
        assert_eq!(r.line(0, None, Glyph::Fail, "x"), "  \x1b[38;5;167m✗\x1b[0m \x1b[38;5;167mx\x1b[0m");
        assert_eq!(r.line(0, None, Glyph::Intel, "x"), "  \x1b[38;5;110m●\x1b[0m \x1b[38;5;110mx\x1b[0m");
        assert_eq!(r.line(0, None, Glyph::Neg, "x"), "  \x1b[2m○\x1b[0m \x1b[2mx\x1b[0m");
        assert_eq!(r.line(0, None, Glyph::Skip, "x"), "  \x1b[2m↺\x1b[0m \x1b[2mx\x1b[0m");
        assert_eq!(r.line(0, None, Glyph::Fix, "x"), "  \x1b[38;5;78m✚\x1b[0m \x1b[38;5;78mx\x1b[0m");
        assert_eq!(r.line(0, None, Glyph::Next, "x"), "  \x1b[38;5;110m➜\x1b[0m \x1b[38;5;110mx\x1b[0m");
        assert_eq!(r.line(1, Some(2), Glyph::Info, "x"), format!("{}\x1b[2m[#2]\x1b[0m \x1b[38;5;110m›\x1b[0m x", gutter));
        let plain = Renderer::new(Paint { color: false }, false);
        assert_eq!(plain.line(1, Some(2), Glyph::Info, "firing ssh-audit → ip:10.129.100.177"), "  ┃   [#2] › firing ssh-audit → ip:10.129.100.177");
    }

    #[tokio::test]
    async fn every_done_status_and_lossy_prints_nothing() {
        for (status, want) in [
            (DoneStatus::Complete, "◆ hunt complete in 1m 5s."),
            (DoneStatus::BudgetExhausted, "⚠ budget exhausted after 1m 5s. continue: beskar --resume 3"),
            (DoneStatus::Cancelled, "✗ hunt cancelled after 1m 5s. continue: beskar --resume 3"),
        ] {
            let (sink, buf) = mk(false, false);
            sink.emit_lossy(EngineEvent::Tally(Tally::default()));
            sink.emit_lossy(EngineEvent::Progress { id: 1, done: 1, total: None, unit: crate::event::ProgressUnit::Lines });
            assert_eq!(buf.text(), "");
            sink.emit(EngineEvent::Done(DoneInfo { engagement: 3, status, tally: Tally::default(), outputs: vec![], secs: 65.0, silent: None })).await;
            let text = buf.text();
            assert!(text.contains(want), "{}", text);
            assert!(text.contains("no bounties on this target."), "{}", text);
        }
    }

    #[test]
    fn must_not_lose_via_emit_lossy_is_still_printed() {
        let (sink, buf) = mk(false, false);
        sink.emit_lossy(EngineEvent::CapReached { kind: s("urls"), held: 2 });
        assert_eq!(buf.text(), "  ⚠ cap reached: urls. 2 held for approval.\n");
        assert!(!sink.interactive());
        assert!(mk(true, false).0.interactive());
    }

    #[test]
    fn helpers() {
        assert_eq!(fmt_secs(3.4), "3s");
        assert_eq!(fmt_secs(f64::NAN), "0s");
        assert_eq!(fmt_secs(3725.0), "1h 2m");
        assert_eq!(shell_join(&[s("nmap"), s("-p"), s("1-1000"), s("a b"), s(""), s("it's")]), r"nmap -p 1-1000 'a b' '' 'it'\''s'");
        assert_eq!(pick(-1, &QUIPS_END), QUIPS_END[2]);
    }

    #[test]
    fn parses_the_command_language() {
        use EngineCmd::*;
        for (line, want) in [
            ("a 3", Some(Approve(3))),
            ("  a   3  \n", Some(Approve(3))),
            ("A #3", Some(Approve(3))),
            ("approve 12", Some(Approve(12))),
            ("d 4", Some(Decline(4))),
            ("decline #4\r\n", Some(Decline(4))),
            ("N", Some(ApproveAllNoisy)),
            (" N \n", Some(ApproveAllNoisy)),
            ("r", Some(ReloadScope)),
            ("reload", Some(ReloadScope)),
            ("f", Some(Finish)),
            ("F", Some(Finish)),
            ("q", Some(Quit)),
            ("quit", Some(Quit)),
            ("n", None),
            ("N 3", None),
            ("a", None),
            ("a x", None),
            ("a 0", None),
            ("a -3", None),
            ("a 3 4", None),
            ("a3", None),
            ("q now", None),
            ("", None),
            ("x 3", None),
            ("a 99999999999999999999", None),
        ] {
            assert_eq!(parse_command(line), want, "{:?}", line);
        }
    }

    proptest::proptest! {
        #[test]
        fn parse_never_panics_and_bulk_needs_exactly_n(line in "(?s).{0,24}") {
            let cmd = parse_command(&line);
            if cmd == Some(EngineCmd::ApproveAllNoisy) {
                proptest::prop_assert_eq!(line.trim(), "N");
            }
            proptest::prop_assert!(!matches!(cmd, Some(EngineCmd::CancelLane(_)) | Some(EngineCmd::CancelAll)));
        }
    }

    #[tokio::test]
    async fn stdin_task_parses_replies_and_sends() {
        let (sink, buf) = mk(true, false);
        sink.emit(EngineEvent::ApprovalNeeded { id: 3, kind: ApprovalKind::RiskNoisy, summary: s("x"), evidence: String::new(), argv: None }).await;
        let before = buf.text().len();
        let (line_tx, line_rx) = mpsc::channel(16);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(crate::event::CMD_CHANNEL);
        let task = tokio::spawn(run_commands(line_rx, CmdOutbox::new(cmd_tx), sink.inner.clone()));
        for l in ["a 3\n", "\n", "bogus\n", "d 9\n", "N\n", "r\n", "f\n", "q\n"] {
            line_tx.send(s(l)).await.unwrap();
        }
        drop(line_tx);
        tokio::time::timeout(Duration::from_secs(2), task).await.unwrap().unwrap();
        let got: Vec<_> = std::iter::from_fn(|| cmd_rx.try_recv().ok()).collect();
        use EngineCmd::*;
        assert_eq!(got, vec![Approve(3), Decline(9), ApproveAllNoisy, ReloadScope, Finish, Quit]);
        let replies = &buf.text()[before..];
        assert_eq!(
            replies,
            "  ? unknown command `bogus`. a <id> approve · d <id> decline · N approve all noisy · r reload scope · f finish · q quit\n  \
             ⚠ #9 isn't a pending approval this run has shown; sent anyway.\n  \
             › approving every pending noisy lane (1 shown so far)\n  \
             › reloading scope…\n  \
             › finishing: writing outputs now, pending approvals stay pending.\n  \
             › quitting: cancelling lanes, writing outputs.\n"
        );
    }

    /// A full command channel never blocks the stdin task; the commands wait locally, in order.
    #[tokio::test]
    async fn stdin_task_queues_when_the_channel_is_full() {
        let (sink, _buf) = mk(true, false);
        let (line_tx, line_rx) = mpsc::channel(16);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(1);
        let task = tokio::spawn(run_commands(line_rx, CmdOutbox::new(cmd_tx), sink.inner.clone()));
        for id in 1..=5 {
            line_tx.send(format!("a {}", id)).await.unwrap();
        }
        drop(line_tx);
        let mut got = Vec::new();
        while got.len() < 5 {
            got.push(tokio::time::timeout(Duration::from_secs(5), cmd_rx.recv()).await.unwrap().unwrap());
        }
        assert_eq!(got, (1..=5).map(EngineCmd::Approve).collect::<Vec<_>>());
        tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stdin_task_stops_when_the_supervisor_is_gone() {
        let (sink, _buf) = mk(true, false);
        let (_line_tx, line_rx) = mpsc::channel::<String>(16);
        let (cmd_tx, cmd_rx) = mpsc::channel(1);
        let task = tokio::spawn(run_commands(line_rx, CmdOutbox::new(cmd_tx), sink.inner.clone()));
        drop(cmd_rx);
        tokio::time::timeout(Duration::from_secs(2), task).await.unwrap().unwrap();
    }

    #[test]
    fn no_stdin_task_unless_interactive() {
        let (sink, _) = mk(false, false);
        let (tx, _rx) = mpsc::channel(1);
        assert!(sink.spawn_stdin(tx).is_none());
    }
}
