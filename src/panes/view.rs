//! `beskar pane --dir <abs lane dir> <lane_run_id>`: a themed ratatui view of one lane, run by tmux as the
//! tmux server's user. It reads no database, only the lane dir's `live`, `state.json`, `argv.json`,
//! `progress.json` and `heartbeat`. Every string is target data, so it is cleaned with `fact::sanitize`
//! and files are opened without following symlinks. A stale heartbeat is drawn as "hunt not responding".
use crate::exec::child::heartbeat_stale;
use crate::fact::sanitize;
use crate::sched::LaneState;
use crate::tui::anim::fx::{Fx, FxKey, FxKind};
use crate::tui::app::look_of;
use crate::tui::caps::{self, Caps, CapsOpts, Detection, GlyphTier};
use crate::tui::terminal;
use crate::tui::theme::{Theme, ThemeName, Token};
use crate::tui::widgets::canvas::{width, Area, Canvas};
use crate::tui::widgets::rows::{self, LaneLook};
use crate::tui::widgets::spinner::{self, SpinKind};
use crate::tui::widgets::{chrome, controls, feedback, logo, marquee, Paint};
use crate::tui::FramePolicy;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::Modifier;
use serde::Deserialize;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// How long a finished pane stays open by default (configurable).
pub const CLOSE_AFTER: Duration = Duration::from_secs(30);
/// The smallest pane the view is designed for.
pub const MIN_W: u16 = 40;
pub const MIN_H: u16 = 12;
/// Lines of the ring kept for scrolling back.
pub const RING_CAP: usize = 2000;
/// Display cap for one line, in characters (the lane task caps lines at 8 KiB).
pub const LINE_CHARS: usize = 512;
/// A partial line longer than this is shown as it is.
pub const PENDING_CAP: usize = 16 * 1024;
/// On start, only this much of the end of a long `live` is read.
pub const INITIAL_TAIL: u64 = 256 * 1024;
/// At most this much of `live` is read per poll, so a flood never stalls the frame.
pub const READ_MAX: u64 = 256 * 1024;
/// A `state.json` bigger than this is refused.
pub const STATE_MAX: u64 = 64 * 1024;
/// How often the files are looked at.
pub const POLL: Duration = Duration::from_millis(100);
/// A lane dir that never shows up: the pane gives up after this and counts down.
pub const START_TIMEOUT: Duration = Duration::from_secs(120);
/// Rate samples kept (two per sparkline cell, 14 cells).
pub const RATE_SAMPLES: usize = 28;
/// The newest ring line flashes `ember-hot` and fades to its colour over this long.
pub const FLASH_MS: u64 = 300;

// ---------------------------------------------------------------------------------------------
// the lane dir

/// The lane-dir shape the pane accepts: an absolute path with no `.`, `..` or control characters, ending
/// `loot/<engagement>/<lane_run_id>`, and no symlink at any of those three (each checked when it exists:
/// the pane may start a moment before the lane makes its dir).
pub fn check_dir(dir: &Path, lane_run_id: i64) -> Result<(), String> {
    if lane_run_id <= 0 {
        return Err(format!("{} is not a lane run id", lane_run_id));
    }
    let shown = dir.display().to_string().escape_debug().to_string();
    if !dir.is_absolute() {
        return Err(format!("--dir `{}` is not an absolute path", shown));
    }
    match dir.to_str() {
        None => return Err("--dir is not UTF-8".into()),
        Some(s) if s.chars().any(char::is_control) => return Err("--dir has control characters".into()),
        Some(_) => {}
    }
    if super::has_dot_segment(dir) {
        return Err(format!("--dir `{}` has `.` or `..` in it", shown));
    }
    let names: Vec<&str> = dir.components().rev().take(3).filter_map(|c| if let Component::Normal(n) = c { n.to_str() } else { None }).collect();
    let id = lane_run_id.to_string();
    let shape_ok = names.len() == 3 && names[0] == id && !names[1].is_empty() && names[1].bytes().all(|b| b.is_ascii_digit()) && names[2] == "loot";
    if !shape_ok {
        return Err(format!("--dir `{}` is not a lane dir `…/loot/<engagement>/{}`", shown, id));
    }
    let eng = dir.parent().unwrap_or(dir);
    let loot = eng.parent().unwrap_or(eng);
    for p in [loot, eng, dir] {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_symlink() => return Err(format!("`{}` is a symlink", p.display().to_string().escape_debug())),
            Ok(m) if !m.is_dir() => return Err(format!("`{}` is not a directory", p.display().to_string().escape_debug())),
            _ => {}
        }
    }
    Ok(())
}

/// Open a file for reading without following a symlink at its last component; it must be a
/// regular file.
fn open_plain(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    let f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits() | nix::fcntl::OFlag::O_NONBLOCK.bits()).open(path)?
    };
    #[cfg(not(unix))]
    let f = {
        if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "a symlink"));
        }
        File::open(path)?
    };
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    Ok(f)
}

/// One line of `live` made safe to draw: `fact::sanitize` (escapes, controls, bidi, OSC 52 and title
/// spoofs out), capped at [`LINE_CHARS`], tabs expanded to 8-column stops.
pub fn clean_line(bytes: &[u8]) -> String {
    let c = sanitize::clean_max(bytes, LINE_CHARS);
    let mut out = String::with_capacity(c.len());
    let mut col = 0usize;
    for ch in c.chars() {
        match ch {
            '\t' => {
                let n = 8 - col % 8;
                out.extend(std::iter::repeat_n(' ', n));
                col += n;
            }
            '\n' => {}
            ch => {
                out.push(ch);
                col += 1;
            }
        }
    }
    out
}

/// A string from `state.json` made safe for one line.
fn one_line(s: &str, cap: usize) -> String {
    sanitize::clean_max(s.as_bytes(), cap).chars().map(|c| if c == '\n' || c == '\t' { ' ' } else { c }).collect()
}

/// Follows `live`: complete lines since the last call, sanitised. A truncated file starts over;
/// a long one is read from its last [`INITIAL_TAIL`] bytes.
#[derive(Debug, Default)]
pub struct Tail {
    pos: u64,
    pending: Vec<u8>,
    started: bool,
    /// drop bytes up to the first newline (the read started mid-line)
    skip_partial: bool,
}

impl Tail {
    /// Read what `path` gained. A missing file is no lines.
    pub fn poll(&mut self, path: &Path) -> io::Result<Vec<String>> {
        let mut f = match open_plain(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let len = f.metadata()?.len();
        if !self.started {
            self.started = true;
            if len > INITIAL_TAIL {
                self.pos = len - INITIAL_TAIL;
                self.skip_partial = true;
            }
        }
        if len < self.pos {
            // truncated (or replaced): start over
            self.pos = 0;
            self.pending.clear();
            self.skip_partial = false;
        }
        if len == self.pos {
            return Ok(Vec::new());
        }
        f.seek(SeekFrom::Start(self.pos))?;
        let mut buf = Vec::new();
        f.take(READ_MAX.min(len - self.pos)).read_to_end(&mut buf)?;
        self.pos += buf.len() as u64;
        Ok(self.feed(&buf))
    }

    /// Split `bytes` (appended to what was pending) into clean lines.
    pub fn feed(&mut self, mut bytes: &[u8]) -> Vec<String> {
        if self.skip_partial {
            match bytes.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    bytes = &bytes[i + 1..];
                    self.skip_partial = false;
                }
                None => return Vec::new(),
            }
        }
        self.pending.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut start = 0;
        while let Some(i) = self.pending[start..].iter().position(|&b| b == b'\n') {
            out.push(clean_line(&self.pending[start..start + i]));
            start += i + 1;
        }
        self.pending.drain(..start);
        if self.pending.len() > PENDING_CAP {
            out.push(clean_line(&self.pending));
            self.pending.clear();
        }
        out
    }
}

/// What `state.json` says, made safe to draw. Read leniently: unknown fields are ignored and missing ones
/// default, so the pane keeps working when the lane task adds fields.
#[derive(Clone, Debug, PartialEq)]
pub struct LaneInfo {
    pub lane_run_id: i64,
    pub lane: String,
    pub subject: String,
    /// `None`: a state word this build does not know (shown as the word)
    pub state: Option<LaneState>,
    pub state_word: String,
    pub reason: String,
    pub started: i64,
    pub finished: Option<i64>,
    pub lines: u64,
    pub facts: u32,
    pub argv: Option<String>,
    /// (done, total) and its unit, when the lane reports progress
    pub progress: Option<(u64, Option<u64>)>,
    pub unit: Option<String>,
    /// the newest heartbeat the state was written with (unix seconds)
    pub heartbeat: Option<i64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ArgvField {
    List(Vec<String>),
    Line(String),
}

#[derive(Deserialize)]
struct RawState {
    lane_run_id: i64,
    #[serde(default)]
    lane: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    started: i64,
    #[serde(default)]
    finished: Option<i64>,
    #[serde(default)]
    lines: u64,
    #[serde(default)]
    facts: u32,
    #[serde(default)]
    argv: Option<ArgvField>,
    #[serde(default)]
    progress: Option<(u64, Option<u64>)>,
    #[serde(default)]
    unit: Option<String>,
    #[serde(default)]
    heartbeat: Option<i64>,
}

/// `progress.json`.
#[derive(Deserialize)]
struct RawProgress {
    #[serde(default)]
    progress: Option<(u64, Option<u64>)>,
    #[serde(default)]
    unit: Option<String>,
}

fn argv_line(a: ArgvField) -> String {
    match a {
        ArgvField::List(v) => v.iter().map(|s| one_line(s, LINE_CHARS)).collect::<Vec<_>>().join(" "),
        ArgvField::Line(s) => one_line(&s, LINE_CHARS),
    }
}

impl LaneInfo {
    /// Parse and sanitise a `state.json` body for lane run `lane_run_id`.
    pub fn parse(body: &[u8], lane_run_id: i64) -> Result<LaneInfo, String> {
        let raw: RawState = serde_json::from_slice(body).map_err(|e| format!("state.json: {}", one_line(&e.to_string(), 120)))?;
        if raw.lane_run_id != lane_run_id {
            return Err(format!("state.json belongs to lane run {}, not {}", raw.lane_run_id, lane_run_id));
        }
        let state_word = one_line(&raw.state, 32);
        let argv = raw.argv.map(argv_line);
        Ok(LaneInfo {
            lane_run_id,
            lane: one_line(&raw.lane, 128),
            subject: one_line(&raw.subject, LINE_CHARS),
            state: state_word.parse::<LaneState>().ok(),
            state_word,
            reason: one_line(&raw.reason, LINE_CHARS),
            started: raw.started,
            finished: raw.finished,
            lines: raw.lines,
            facts: raw.facts,
            argv: argv.filter(|a| !a.is_empty()),
            progress: raw.progress,
            unit: raw.unit.map(|u| one_line(&u, 24)).filter(|u| !u.is_empty()),
            heartbeat: raw.heartbeat,
        })
    }

    /// How the lane looks, when the state is known.
    pub fn look(&self) -> Option<LaneLook> {
        self.state.map(|s| look_of(s, &self.reason))
    }

    /// The lane has ended: anything but queued, waiting and running. An unknown state word has
    /// not ended (the pane keeps showing it).
    pub fn ended(&self) -> bool {
        matches!(self.look(), Some(l) if !matches!(l, LaneLook::Running | LaneLook::Queued | LaneLook::Waiting))
    }
}

/// Read `state.json`: `Ok(None)` while it does not exist.
pub fn read_state(path: &Path, lane_run_id: i64) -> Result<Option<LaneInfo>, String> {
    let f = match open_plain(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("state.json: {}", e)),
    };
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    if len > STATE_MAX {
        return Err(format!("state.json is {} bytes, more than {}", len, STATE_MAX));
    }
    let mut body = Vec::new();
    f.take(STATE_MAX).read_to_end(&mut body).map_err(|e| format!("state.json: {}", e))?;
    LaneInfo::parse(&body, lane_run_id).map(Some)
}

/// Everything one poll of the lane dir found.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reading {
    /// a new `state.json` (only when it changed)
    pub info: Option<LaneInfo>,
    pub lines: Vec<String>,
    /// why the dir cannot be read (cleared once it can)
    pub problem: Option<String>,
    /// the side files, as far as they exist
    pub side: Side,
}

/// What the lane dir's side files say: `argv.json`, `progress.json`, `heartbeat`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Side {
    pub argv: Option<String>,
    pub progress: Option<(u64, Option<u64>)>,
    pub unit: Option<String>,
    pub heartbeat: Option<i64>,
}

/// A small side file of the lane dir, read without following a link.
fn read_small(path: &Path) -> Option<Vec<u8>> {
    let f = open_plain(path).ok()?;
    let mut b = Vec::new();
    f.take(STATE_MAX).read_to_end(&mut b).ok()?;
    Some(b)
}

/// Read the side files of `dir`.
pub fn read_side(dir: &Path) -> Side {
    let argv = read_small(&dir.join("argv.json")).and_then(|b| serde_json::from_slice::<ArgvField>(&b).ok()).map(argv_line).filter(|a| !a.is_empty());
    let prog = read_small(&dir.join("progress.json")).and_then(|b| serde_json::from_slice::<RawProgress>(&b).ok());
    let heartbeat = read_small(&dir.join("heartbeat")).and_then(|b| std::str::from_utf8(&b).ok()?.trim().parse::<i64>().ok());
    Side {
        argv,
        progress: prog.as_ref().and_then(|p| p.progress),
        unit: prog.and_then(|p| p.unit).map(|u| one_line(&u, 24)).filter(|u| !u.is_empty()),
        heartbeat,
    }
}

/// The lane dir as the pane reads it.
#[derive(Debug)]
pub struct Source {
    pub dir: PathBuf,
    pub lane_run_id: i64,
    tail: Tail,
    state_sig: Option<StateSig>,
}

/// What tells a rewritten `state.json` apart: the atomic rename gives it a new inode.
type StateSig = (Option<SystemTime>, u64, u64);

fn state_sig(path: &Path) -> Option<StateSig> {
    let m = std::fs::symlink_metadata(path).ok()?;
    #[cfg(unix)]
    let ino = std::os::unix::fs::MetadataExt::ino(&m);
    #[cfg(not(unix))]
    let ino = 0u64;
    Some((m.modified().ok(), m.len(), ino))
}

impl Source {
    pub fn new(dir: &Path, lane_run_id: i64) -> Source {
        Source { dir: dir.to_path_buf(), lane_run_id, tail: Tail::default(), state_sig: None }
    }

    /// Look at the dir once: a changed `state.json`, new lines of `live`.
    pub fn read(&mut self) -> Reading {
        let mut r = Reading::default();
        match std::fs::symlink_metadata(&self.dir) {
            Ok(m) if m.file_type().is_symlink() => {
                r.problem = Some("the lane dir is a symlink; nothing is read".into());
                return r;
            }
            Ok(m) if !m.is_dir() => {
                r.problem = Some("the lane dir is not a directory".into());
                return r;
            }
            Ok(_) => {}
            Err(_) => return r,
        }
        let state = self.dir.join("state.json");
        let sig = state_sig(&state);
        if sig.is_some() && sig != self.state_sig {
            match read_state(&state, self.lane_run_id) {
                Ok(Some(info)) => {
                    self.state_sig = sig;
                    r.info = Some(info);
                }
                Ok(None) => {}
                Err(e) => r.problem = Some(e),
            }
        }
        match self.tail.poll(&self.dir.join("live")) {
            Ok(lines) => r.lines = lines,
            Err(e) => r.problem = Some(format!("live: {}", e)),
        }
        r.side = read_side(&self.dir);
        r
    }
}

// ---------------------------------------------------------------------------------------------
// the model

/// Whether a key closed the pane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyOutcome {
    Close,
    Redraw,
    Ignored,
}

/// The pane's state: pure apart from the clock it is given.
#[derive(Clone, Debug)]
pub struct Model {
    pub lane_run_id: i64,
    pub dir: PathBuf,
    pub info: Option<LaneInfo>,
    /// the ring, oldest first
    pub lines: VecDeque<String>,
    /// lines this pane has read
    pub seen: u64,
    /// pane ms of the newest line
    pub last_line: Option<u64>,
    /// lines per second, one sample a second
    pub rate: VecDeque<f32>,
    rate_mark: Option<(u64, u64)>,
    /// `Some(n)`: scrolling is paused, `n` lines up from the newest
    pub scroll: Option<usize>,
    /// lines that arrived while paused
    pub unread: usize,
    /// pane ms when the end was first seen
    pub ended_at: Option<u64>,
    /// why the dir cannot be read, if it cannot
    pub problem: Option<String>,
    /// what the side files said last
    pub side: Side,
    /// ms since the pane started
    pub now: u64,
    pub now_unix: i64,
    pub close_after: Duration,
}

impl Model {
    pub fn new(dir: &Path, lane_run_id: i64, close_after: Duration) -> Model {
        Model {
            lane_run_id,
            dir: dir.to_path_buf(),
            info: None,
            lines: VecDeque::new(),
            seen: 0,
            last_line: None,
            rate: VecDeque::new(),
            rate_mark: None,
            scroll: None,
            unread: 0,
            ended_at: None,
            problem: None,
            side: Side::default(),
            now: 0,
            now_unix: 0,
            close_after,
        }
    }

    /// The argv: `state.json`'s, else `argv.json`'s (the state is written before the spawn).
    pub fn argv(&self) -> Option<&str> {
        self.info.as_ref().and_then(|i| i.argv.as_deref()).or(self.side.argv.as_deref())
    }

    /// Progress and its unit: the live `progress.json`, else what `state.json` said.
    pub fn progress(&self) -> (Option<(u64, Option<u64>)>, Option<&str>) {
        match (self.side.progress, &self.info) {
            (Some(p), _) => (Some(p), self.side.unit.as_deref()),
            (None, Some(i)) => (i.progress, i.unit.as_deref()),
            (None, None) => (None, None),
        }
    }

    /// The newest heartbeat, from the `heartbeat` file or `state.json`.
    pub fn heartbeat(&self) -> Option<i64> {
        self.side.heartbeat.max(self.info.as_ref().and_then(|i| i.heartbeat))
    }

    /// A running lane whose hunt stopped renewing the heartbeat (a SIGKILLed hunt leaves `running` in
    /// `state.json` forever).
    pub fn stalled(&self) -> bool {
        self.running() && heartbeat_stale(self.heartbeat(), self.now_unix)
    }

    pub fn look(&self) -> Option<LaneLook> {
        self.info.as_ref().and_then(LaneInfo::look)
    }

    pub fn running(&self) -> bool {
        self.look() == Some(LaneLook::Running)
    }

    /// Take a new `state.json`. Returns the new look when it changed.
    pub fn set_info(&mut self, info: LaneInfo) -> Option<LaneLook> {
        let before = self.look();
        let ended = info.ended();
        self.info = Some(info);
        self.problem = None;
        if ended && self.ended_at.is_none() {
            self.ended_at = Some(self.now);
        } else if !ended {
            // a retry after an automatic fix runs on: the countdown stops
            self.ended_at = None;
        }
        let after = self.look();
        (after != before).then_some(after).flatten()
    }

    /// Take new lines of `live`.
    pub fn push_lines(&mut self, lines: Vec<String>) {
        if lines.is_empty() {
            return;
        }
        let n = lines.len();
        self.seen += n as u64;
        self.last_line = Some(self.now);
        for l in lines {
            self.lines.push_back(l);
        }
        let over = self.lines.len().saturating_sub(RING_CAP);
        self.lines.drain(..over);
        if let Some(off) = self.scroll.as_mut() {
            // a paused view stays on the lines it shows
            *off = (*off + n).min(self.lines.len().saturating_sub(1));
            self.unread += n;
        }
    }

    /// Advance the clock: the rate sample every second, the start timeout.
    pub fn tick(&mut self, now_ms: u64, now_unix: i64) {
        self.now = now_ms;
        self.now_unix = now_unix;
        match self.rate_mark {
            None => self.rate_mark = Some((now_ms, self.seen)),
            Some((t0, s0)) if now_ms >= t0 + 1000 => {
                let r = (self.seen - s0) as f32 * 1000.0 / (now_ms - t0) as f32;
                if !self.info.as_ref().is_some_and(LaneInfo::ended) {
                    self.rate.push_back(r);
                    while self.rate.len() > RATE_SAMPLES {
                        self.rate.pop_front();
                    }
                }
                self.rate_mark = Some((now_ms, self.seen));
            }
            _ => {}
        }
        if self.info.is_none() && self.ended_at.is_none() && now_ms >= START_TIMEOUT.as_millis() as u64 {
            self.problem.get_or_insert_with(|| "the lane never started here".into());
            self.ended_at = Some(now_ms);
        }
    }

    /// Time left before the pane closes, once the lane has ended.
    pub fn close_in(&self) -> Option<Duration> {
        let at = self.ended_at?;
        Some(self.close_after.saturating_sub(Duration::from_millis(self.now.saturating_sub(at))))
    }

    pub fn should_close(&self) -> bool {
        self.close_in().is_some_and(|d| d.is_zero())
    }

    /// The lane's time: running ticks, ended shows its duration.
    pub fn elapsed(&self) -> u64 {
        let Some(i) = &self.info else { return 0 };
        if i.started <= 0 {
            return 0;
        }
        let end = match (i.finished, self.running()) {
            (Some(f), false) => f,
            // a stalled lane's clock stops at its last heartbeat
            _ if self.stalled() => self.heartbeat().unwrap_or(self.now_unix),
            _ => self.now_unix,
        };
        end.saturating_sub(i.started).max(0) as u64
    }

    /// Lines the lane has written: what `state.json` counts, or what this pane read.
    pub fn line_count(&self) -> u64 {
        self.info.as_ref().map(|i| i.lines).unwrap_or(0).max(self.seen)
    }

    /// A key. `rows` is the ring's height (for paging).
    pub fn key(&mut self, k: KeyEvent, rows: usize) -> KeyOutcome {
        if k.kind == KeyEventKind::Release {
            return KeyOutcome::Ignored;
        }
        let page = rows.max(1);
        let max = self.lines.len().saturating_sub(page);
        let up = |m: &mut Model, d: usize| {
            let off = m.scroll.unwrap_or(0);
            m.scroll = Some((off + d).min(max));
        };
        match k.code {
            KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => KeyOutcome::Close,
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => KeyOutcome::Close,
            KeyCode::Char('p') | KeyCode::Char('P') | KeyCode::Char(' ') => {
                if self.scroll.is_some() {
                    self.scroll = None;
                    self.unread = 0;
                } else {
                    self.scroll = Some(0);
                }
                KeyOutcome::Redraw
            }
            KeyCode::Up | KeyCode::Char('k') => {
                up(self, 1);
                KeyOutcome::Redraw
            }
            KeyCode::PageUp => {
                up(self, page);
                KeyOutcome::Redraw
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.scroll = Some(max);
                KeyOutcome::Redraw
            }
            KeyCode::Down | KeyCode::Char('j') | KeyCode::PageDown => {
                let d = if k.code == KeyCode::PageDown { page } else { 1 };
                if let Some(off) = self.scroll.as_mut() {
                    *off = off.saturating_sub(d);
                }
                KeyOutcome::Redraw
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.scroll = None;
                self.unread = 0;
                KeyOutcome::Redraw
            }
            _ => KeyOutcome::Ignored,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// the view

/// Rows of the pane, relative to its top.
pub const ROW_HEADER: i32 = 0;
pub const ROW_RAIL: i32 = 1;
pub const ROW_SUBJECT: i32 = 3;
pub const ROW_ARGV: i32 = 4;
pub const ROW_PROGRESS: i32 = 6;
pub const ROW_SPARK: i32 = 7;
pub const ROW_RULE: i32 = 8;
pub const ROW_RING: i32 = 9;

/// The ring's rows at height `h` (rows 9 to h−3).
pub fn ring_rows(h: u16) -> usize {
    (h as i32 - 11).max(0) as usize
}

/// The outcome row's note: where the reason, `+N` or the READY chip goes (the lane transitions type into
/// it, float from it and slide into it). After `<glyph> <word> · `, or right after the word for the chip.
pub fn note_x(look: LaneLook) -> i32 {
    4 + width(look.word()) + if look == LaneLook::Ready { 1 } else { 3 }
}

/// The header's right label: (glyph, glyph style token, text, text token, bold).
fn header_right(m: &Model) -> (Option<char>, Token, String, Token, bool) {
    let t = rows::mmss(m.elapsed());
    if m.stalled() {
        return (Some('✗'), Token::Alarm, "hunt not responding".into(), Token::Alarm, true);
    }
    match m.look() {
        None if m.problem.is_some() => (Some('✗'), Token::Alarm, "unreadable".into(), Token::Alarm, false),
        None => (None, Token::TextDim, "starting".into(), Token::TextDim, false),
        Some(LaneLook::Running) => (None, Token::Ember, format!("running {}", t), Token::Text, false),
        Some(LaneLook::Queued) => (Some('·'), Token::TextDim, "queued".into(), Token::TextDim, false),
        Some(LaneLook::Waiting) => (Some('?'), Token::Ion, format!("waiting {}", t), Token::Ion, false),
        Some(LaneLook::Done) => (Some('✓'), Token::SignalHi, format!("finished {}", t), Token::SignalHi, true),
        Some(l) => {
            let (g, tok) = l.glyph();
            (Some(g), tok, format!("{} {}", l.word(), t), tok, l != LaneLook::Empty && l != LaneLook::Cancelled)
        }
    }
}

/// The outcome note of an ended lane.
fn outcome_note(i: &LaneInfo, look: LaneLook) -> String {
    match look {
        LaneLook::Done if i.facts > 0 => format!("+{} fact{}", i.facts, if i.facts == 1 { "" } else { "s" }),
        LaneLook::Done if i.reason.starts_with("info") => "+ intel".into(),
        LaneLook::Empty if i.state == Some(LaneState::Skipped) => format!("skipped: {}", crate::lane::render::skip_words(&i.reason)),
        LaneLook::Empty if i.reason == crate::sched::lane_task::NO_ANSWER => "no answer".into(),
        LaneLook::Empty => "nothing found".into(),
        LaneLook::Ready => String::new(),
        _ => i.reason.clone(),
    }
}

fn look_token(l: LaneLook) -> Token {
    match l {
        LaneLook::Failed => Token::Alarm,
        LaneLook::Done => Token::SignalHi,
        LaneLook::Ready => Token::Gold,
        LaneLook::Waiting => Token::Ion,
        LaneLook::Running => Token::Ember,
        _ => Token::TextDim,
    }
}

/// Draw the pane (widgets only; [`Pane::draw`] adds the effects and the palette finaliser).
pub fn render(m: &Model, p: &Paint, buf: &mut Buffer, area: Rect) {
    let mut cv = Canvas::new(buf);
    cv.fill(Area::from(area), p.bg(Token::Void));
    let (x0, y0, w, h) = (area.x as i32, area.y as i32, area.width as i32, area.height as i32);
    if w <= 0 || h <= 0 {
        return;
    }
    if area.width < MIN_W || area.height < MIN_H {
        minimum(&mut cv, p, m, area);
        return;
    }
    header(&mut cv, p, m, x0, y0, w);
    // row 1: the forge rail while running, a plain rule otherwise (calm draws the rule too)
    if m.running() && !m.stalled() {
        chrome::forge_rail(&mut cv, p, x0, y0 + ROW_RAIL, w);
    } else {
        cv.hline(x0, y0 + ROW_RAIL, w, '─', p.fg(Token::Beskar2));
    }
    let iw = w - 4;
    let ix = x0 + 2;
    let info = m.info.as_ref();
    // rows 3–4: subject and argv
    match info {
        Some(i) => {
            let st = p.bold(Token::Text);
            let subject = if i.subject.is_empty() { format!("lane run #{}", m.lane_run_id) } else { i.subject.clone() };
            marquee::draw(&mut cv, p, ix, y0 + ROW_SUBJECT, iw, &subject, st, false);
            let second = match m.argv() {
                Some(a) => format!("$ {}", a),
                None => format!("#{} · {}", m.lane_run_id, m.dir.display()),
            };
            marquee::draw(&mut cv, p, ix, y0 + ROW_ARGV, iw, &one_line(&second, LINE_CHARS), p.fg(Token::Beskar4), false);
        }
        None => {
            let msg = match &m.problem {
                Some(pr) => pr.clone(),
                None => format!("waiting for lane run #{} to start", m.lane_run_id),
            };
            marquee::draw(&mut cv, p, ix, y0 + ROW_SUBJECT, iw, &msg, p.fg(if m.problem.is_some() { Token::Alarm } else { Token::TextDim }), false);
            marquee::draw(&mut cv, p, ix, y0 + ROW_ARGV, iw, &one_line(&m.dir.display().to_string(), LINE_CHARS), p.fg(Token::Beskar4), false);
        }
    }
    progress_row(&mut cv, p, m, ix, y0 + ROW_PROGRESS, iw);
    spark_row(&mut cv, p, m, ix, y0 + ROW_SPARK, iw);
    cv.hline(x0 + 1, y0 + ROW_RULE, w - 2, '┄', p.fg(Token::Beskar2));
    ring(&mut cv, p, m, ix, y0 + ROW_RING, iw, ring_rows(area.height));
    cv.hline(x0, y0 + h - 2, w, '─', p.fg(Token::Beskar2));
    footer(&mut cv, p, m, x0 + 2, y0 + h - 1, w - 4);
}

fn header(cv: &mut Canvas, p: &Paint, m: &Model, x0: i32, y: i32, w: i32) {
    let ground = Token::Beskar1;
    cv.fill(Area::new(x0, y, w, 1), p.bg(ground));
    let after_bar = logo::bar(cv, p, x0, y);
    let (glyph, gtok, right, rtok, bold) = header_right(m);
    let rx = x0 + w - width(&right) - 2;
    let mut rst = p.on(rtok, ground);
    if bold {
        rst = rst.add_modifier(Modifier::BOLD);
    }
    cv.text(rx, y, &right, rst);
    let gx = rx - 2;
    match (glyph, m.look()) {
        (None, Some(LaneLook::Running)) => {
            let i = m.info.as_ref().expect("running has info");
            spinner::draw(cv, p, gx, y, SpinKind::for_lane(&i.lane), spinner::phase(&i.lane, &i.subject), m.elapsed() * 1000, Some(p.c(ground)));
        }
        (Some(g), _) => cv.set(gx, y, g, p.on(gtok, ground).add_modifier(Modifier::BOLD)),
        _ => {}
    }
    // the lane id between `pane` and the right label; a narrow pane drops the word `pane` before
    // it lets the id glide
    let (id, mut st) = match (&m.info, m.look()) {
        (Some(i), Some(LaneLook::Ready)) => (i.lane.clone(), p.on(Token::Gold, ground).add_modifier(Modifier::BOLD)),
        (Some(i), Some(LaneLook::Failed)) => (i.lane.clone(), p.on(Token::Alarm, ground).add_modifier(Modifier::BOLD)),
        (Some(i), _) if !i.lane.is_empty() => (i.lane.clone(), p.on(Token::Text, ground).add_modifier(Modifier::BOLD)),
        _ => (format!("#{}", m.lane_run_id), p.on(Token::Text, ground).add_modifier(Modifier::BOLD)),
    };
    if m.look() == Some(LaneLook::Cancelled) {
        st = p.on(Token::TextDim, ground).add_modifier(Modifier::CROSSED_OUT);
    }
    let mut id_x = after_bar + 6;
    if gx - 2 - id_x >= width(&id) {
        cv.text(after_bar + 1, y, "pane", p.on(Token::Beskar4, ground));
    } else {
        id_x = after_bar + 1;
    }
    let id_w = gx - 2 - id_x;
    if id_w > 0 {
        marquee::draw(cv, p, id_x, y, id_w, &id, st, false);
    }
}

fn progress_row(cv: &mut Canvas, p: &Paint, m: &Model, x: i32, y: i32, w: i32) {
    let Some(i) = &m.info else { return };
    let Some(look) = m.look() else {
        cv.text_w(x, y, w, &format!("state `{}`", i.state_word), p.fg(Token::TextDim));
        return;
    };
    if m.stalled() {
        let age = m.now_unix.saturating_sub(m.heartbeat().unwrap_or(m.now_unix)).max(0) as u64;
        cv.set(x, y, '✗', p.bold(Token::Alarm));
        let note = format!("no heartbeat for {}: the hunt was killed or froze", rows::mmss(age));
        marquee::draw(cv, p, x + 2, y, w - 2, &note, p.fg(Token::Alarm), false);
        return;
    }
    let (progress, unit) = m.progress();
    match look {
        LaneLook::Running => match progress {
            Some((done, Some(total))) if total > 0 => {
                let unit = unit.map(|u| format!(" {}", u)).unwrap_or_default();
                let label = format!("{}/{}{}", crate::tui::app::short(done), crate::tui::app::short(total), unit);
                feedback::progress(cv, p, x, y, w - width(&label) - 2, (done as f32 / total as f32).clamp(0.0, 1.0), None);
                cv.rtext(x + w - 1, y, &label, p.fg(Token::Text));
            }
            Some((done, _)) => {
                let unit = unit.unwrap_or("done");
                cv.text_w(x, y, w, &format!("{} {}", crate::tui::app::short(done), unit), p.fg(Token::TextDim));
            }
            None => {
                cv.text_w(x, y, w, &format!("{} lines so far", crate::tui::app::short(m.line_count())), p.fg(Token::TextDim));
            }
        },
        look => {
            let (g, gt) = look.glyph();
            cv.set(x, y, g, p.bold(gt));
            let tok = look_token(look);
            cv.text(x + 2, y, look.word(), p.bold(tok));
            let nx = x - 2 + note_x(look);
            if look == LaneLook::Ready {
                let cx = rows::ready_chip(cv, p, nx, y);
                cv.text(cx, y, " ⇢ wbird", p.bold(Token::Gold));
                return;
            }
            let note = outcome_note(i, look);
            if !note.is_empty() {
                cv.text(nx - 2, y, "·", p.fg(Token::TextDim));
                let nst = if note.starts_with('+') { p.bold(tok) } else { p.fg(tok) };
                marquee::draw(cv, p, nx, y, x + w - nx, &note, nst, false);
            }
        }
    }
}

fn spark_row(cv: &mut Canvas, p: &Paint, m: &Model, x: i32, y: i32, w: i32) {
    if m.info.is_none() {
        return;
    }
    let max = m.rate.iter().cloned().fold(0.0f32, f32::max);
    if !m.rate.is_empty() {
        let pad = RATE_SAMPLES.saturating_sub(m.rate.len());
        let series: Vec<f32> = std::iter::repeat_n(0.0, pad).chain(m.rate.iter().map(|r| if max > 0.0 { 0.15 + 0.85 * r / max } else { 0.0 })).collect();
        feedback::sparkline(cv, p, x, y, 14, &series, Token::Signal, None);
    }
    let rate = if m.running() {
        format!("{:.1}/s", m.rate.back().copied().unwrap_or(0.0))
    } else {
        let secs = m.elapsed().max(1) as f32;
        format!("avg {:.1}/s", m.line_count() as f32 / secs)
    };
    let rx = cv.text(x + 15, y, &rate, p.fg(Token::TextDim));
    // once it ends, the line count (the outcome row has the facts); while running, facts as they come
    let facts = m.info.as_ref().map(|i| i.facts).unwrap_or(0);
    let (label, st) = match (m.running(), facts) {
        (true, 0) => return,
        (true, n) => (format!("+{} fact{}", n, if n == 1 { "" } else { "s" }), p.bold(Token::SignalHi)),
        (false, _) => (format!("{} lines", crate::tui::app::short(m.line_count())), p.fg(Token::TextDim)),
    };
    if x + w - width(&label) > rx + 1 {
        cv.rtext(x + w - 1, y, &label, st);
    }
}

/// The ring rows: the newest at the bottom, or where the paused scroll left them.
pub fn visible(m: &Model, rows: usize) -> (usize, usize) {
    let n = m.lines.len();
    let off = m.scroll.unwrap_or(0).min(n.saturating_sub(rows));
    let first = n.saturating_sub(rows + off);
    (first, (first + rows).min(n))
}

fn ring(cv: &mut Canvas, p: &Paint, m: &Model, x: i32, mut y: i32, w: i32, mut rows: usize) {
    if rows == 0 {
        return;
    }
    // something the pane refused to read (a symlinked `live`, a bad state.json) heads the ring
    if let (Some(pr), Some(_)) = (&m.problem, &m.info) {
        marquee::draw(cv, p, x, y, w, &format!("✗ {}", pr), p.fg(Token::Alarm), false);
        y += 1;
        rows -= 1;
        if rows == 0 {
            return;
        }
    }
    if m.lines.is_empty() {
        let msg = match (&m.info, m.look()) {
            (None, _) => "",
            (Some(_), Some(LaneLook::Running)) => "waiting for output…",
            (Some(_), Some(LaneLook::Queued | LaneLook::Waiting)) => "no output yet",
            _ => "no output kept for this lane",
        };
        cv.text_w(x, y, w, msg, p.fg(Token::TextDim));
        return;
    }
    let (first, end) = visible(m, rows);
    let following = m.scroll.is_none();
    for (k, idx) in (first..end).enumerate() {
        let line = &m.lines[idx];
        let own = line.starts_with("beskar: ");
        let base = if own { Token::Beskar4 } else { Token::Signal };
        let newest = following && idx + 1 == m.lines.len();
        let colour = match m.last_line {
            Some(t) if newest && !p.calm() && m.now.saturating_sub(t) < FLASH_MS => p.mix(Token::EmberHot, base, m.now.saturating_sub(t) as f32 / FLASH_MS as f32),
            _ => p.c(base),
        };
        marquee::draw(cv, p, x, y + k as i32, w, line, p.fg_c(colour), false);
    }
}

fn footer(cv: &mut Canvas, p: &Paint, m: &Model, x: i32, y: i32, w: i32) {
    let mut items: Vec<(&str, String)> = vec![("q", "close".into())];
    match (m.close_in(), m.scroll) {
        (Some(left), paused) => {
            if paused.is_some() {
                items.push(("p", "resume".into()));
            }
            items.push(("", format!("closes in {}", rows::mmss(left.as_secs() + u64::from(left.subsec_millis() > 0)))));
        }
        (None, Some(_)) => {
            items.push(("p", "resume".into()));
            if m.unread > 0 {
                items.push(("", format!("+{} new", m.unread)));
            }
        }
        (None, None) if m.info.is_some() => items.push(("p", "pause scroll".into())),
        (None, None) => items.push(("", format!("lane run #{}", m.lane_run_id))),
    }
    let refs: Vec<(&str, &str)> = items.iter().map(|(k, l)| (*k, l.as_str())).collect();
    controls::key_hints(cv, p, x, y, w, &refs, None);
}

/// Below 40×12: the bar, what it needs, and the close key.
fn minimum(cv: &mut Canvas, p: &Paint, m: &Model, area: Rect) {
    let (x0, y0, w, h) = (area.x as i32, area.y as i32, area.width as i32, area.height as i32);
    cv.fill(Area::new(x0, y0, w, 1), p.bg(Token::Beskar1));
    let bx = logo::bar(cv, p, x0, y0);
    if let Some(i) = &m.info {
        cv.text_w(bx + 1, y0, w - (bx - x0) - 1, &i.lane, p.on(Token::Text, Token::Beskar1).add_modifier(Modifier::BOLD));
    }
    let cx = x0 + w / 2;
    let mid = y0 + (h / 2).max(1);
    cv.ctext(cx, mid - 1, &format!("pane {}×{}", w, h), p.bold(Token::Text));
    if mid < y0 + h - 1 {
        cv.ctext(cx, mid, &format!("needs {}×{}", MIN_W, MIN_H), p.fg(Token::TextDim));
    }
    if h >= 3 {
        controls::key_hints(cv, p, x0 + 1, y0 + h - 1, w - 2, &[("q", "close")], None);
    }
}

// ---------------------------------------------------------------------------------------------
// the pane: model, effects, theme

/// The pane view with its effects.
pub struct Pane {
    pub m: Model,
    pub fx: Fx,
    pub theme: Theme,
    pub glyphs: GlyphTier,
    pub calm: bool,
    pub size: (u16, u16),
}

impl Pane {
    pub fn new(dir: &Path, lane_run_id: i64, theme: Theme, caps: Caps, calm: bool, close_after: Duration) -> Pane {
        let fx = Fx::for_terminal(calm, &theme, caps);
        Pane { m: Model::new(dir, lane_run_id, close_after), fx, theme, glyphs: caps.glyphs, calm, size: (MIN_W, MIN_H) }
    }

    pub fn paint(&self) -> Paint {
        Paint::new(self.theme, self.glyphs, self.m.now)
    }

    /// Take one reading of the lane dir. Returns whether anything changed.
    pub fn apply(&mut self, r: Reading) -> bool {
        let mut changed = false;
        if let Some(info) = r.info {
            changed = true;
            if let Some(look) = self.m.set_info(info) {
                self.transition(look);
            }
        }
        if r.problem.is_some() && r.problem != self.m.problem {
            self.m.problem = r.problem;
            changed = true;
        }
        if !r.lines.is_empty() {
            self.m.push_lines(r.lines);
            changed = true;
        }
        if r.side != self.m.side {
            self.m.side = r.side;
            changed = true;
        }
        changed
    }

    /// The lane transition effect for a new look, over the outcome row.
    fn transition(&mut self, look: LaneLook) {
        let (w, h) = self.size;
        if w < MIN_W || h < MIN_H {
            return;
        }
        let id = self.m.lane_run_id.to_string();
        let row = Rect::new(0, ROW_PROGRESS as u16, w, 1);
        let nx = (note_x(look).max(0) as u16).min(w);
        let note = Rect::new(nx, ROW_PROGRESS as u16, w.saturating_sub(nx + 2), 1);
        let kind = match look {
            LaneLook::Running => {
                self.fx.lane(&id, FxKind::LaneStart, Rect::new(0, ROW_SUBJECT as u16, w, 2), note);
                return;
            }
            LaneLook::Done => FxKind::LaneFinish,
            LaneLook::Failed => FxKind::LaneFail,
            LaneLook::Ready => FxKind::LaneReadyForWbird,
            LaneLook::Cancelled => FxKind::LaneCancelled,
            _ => return,
        };
        self.fx.lane(&id, kind, row, note);
        if look == LaneLook::Done {
            self.fx.spawn_keyed(FxKey::from("pane:sheen"), FxKind::Sheen, Rect::new(0, ROW_HEADER as u16, w, 1));
        }
    }

    /// The ambient effects that follow the state: the breathing grid over the empty ring while
    /// the pane waits for the lane or its first line.
    fn ambient(&mut self) {
        let (w, h) = self.size;
        let key = FxKey::from("pane:grid");
        let waiting = self.m.lines.is_empty() && (self.m.info.is_none() || self.m.running()) && self.m.problem.is_none();
        if waiting && w >= MIN_W && h >= MIN_H && ring_rows(h) > 1 {
            let r = Rect::new(2, (ROW_RING + 1) as u16, w - 4, ring_rows(h) as u16 - 1);
            self.fx.ensure(key, FxKind::AnimatedGrid, r);
        } else {
            self.fx.cancel_key(&key);
        }
    }

    /// Advance the clock.
    pub fn tick(&mut self, now_ms: u64, now_unix: i64) {
        self.m.tick(now_ms, now_unix);
    }

    pub fn resize(&mut self, w: u16, h: u16) {
        self.size = (w, h);
    }

    /// Does the loop need the animation clock? The rail, spinner, marquee and flashes move
    /// whenever the view is not calm.
    pub fn animating(&self) -> bool {
        self.fx.is_animating() || (!self.calm && !self.fx.effective_calm())
    }

    pub fn key(&mut self, k: KeyEvent) -> KeyOutcome {
        if k.code == KeyCode::F(12) {
            self.fx.toggle_overlay();
            return KeyOutcome::Redraw;
        }
        self.m.key(k, ring_rows(self.size.1))
    }

    /// The whole frame: widgets, effects (advanced by `since`), then the palette finaliser.
    pub fn draw(&mut self, buf: &mut Buffer, area: Rect, since: Duration) {
        self.size = (area.width, area.height);
        self.ambient();
        render(&self.m, &self.paint(), buf, area);
        self.fx.render(buf, area, since);
        self.theme.finalize(buf, area, self.glyphs);
    }
}

// ---------------------------------------------------------------------------------------------
// the process

/// `beskar pane`'s options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOpts {
    pub caps: CapsOpts,
    pub theme: ThemeName,
    pub close_after: Duration,
}

impl Default for RunOpts {
    fn default() -> Self {
        RunOpts { caps: CapsOpts::default(), theme: ThemeName::default(), close_after: CLOSE_AFTER }
    }
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Run the pane view until the lane finishes and `close_after` passes, or the operator presses `q`.
/// Returns the process exit code.
pub fn run(dir: &Path, lane_run_id: i64, opts: &RunOpts) -> i32 {
    if let Err(e) = check_dir(dir, lane_run_id) {
        eprintln!("beskar pane: {}", e);
        return 2;
    }
    let det = Detection::detect(&opts.caps);
    let calm = det.calm.is_some();
    let mut guard = match terminal::try_init(false) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("beskar pane: {} (it draws in a terminal; a hunt inside tmux opens it in a pane)", e);
            return 1;
        }
    };
    let caps = det.caps.with_braille(caps::braille_check().unwrap_or(true));
    let theme = Theme::with_name(opts.theme, caps.color, calm);
    let mut pane = Pane::new(dir, lane_run_id, theme, caps, calm, opts.close_after);
    let mut src = Source::new(dir, lane_run_id);
    match loop_pane(&mut guard, &mut pane, &mut src) {
        Ok(()) => 0,
        Err(e) => {
            drop(guard);
            eprintln!("beskar pane: {}", e);
            1
        }
    }
}

fn loop_pane(guard: &mut terminal::TermGuard, pane: &mut Pane, src: &mut Source) -> io::Result<()> {
    let start = Instant::now();
    let ms = |t: Instant| t.saturating_duration_since(start).as_millis() as u64;
    let size = guard.term.size()?;
    pane.resize(size.width, size.height);
    let mut policy = FramePolicy::new(pane.fx.fps());
    let mut last_poll: Option<Instant> = None;
    let mut last_frame = start;
    loop {
        let now = Instant::now();
        pane.tick(ms(now), unix_now());
        if last_poll.is_none_or(|t| now.duration_since(t) >= POLL) {
            if pane.apply(src.read()) {
                policy.data();
            }
            last_poll = Some(now);
        }
        if pane.m.should_close() {
            return Ok(());
        }
        if policy.should_draw(now, pane.animating()) {
            let since = now.saturating_duration_since(last_frame);
            let stats = guard.draw(|f| {
                let area = f.area();
                pane.draw(f.buffer_mut(), area, since);
            })?;
            pane.fx.record_frame(stats);
            policy.fps = pane.fx.fps();
            policy.drew(now);
            last_frame = now;
        }
        let mut deadline = policy.next_deadline(Instant::now(), pane.animating()).min(last_poll.unwrap_or(now) + POLL);
        if let Some(w) = pane.fx.wake_in() {
            deadline = deadline.min(Instant::now() + w);
        }
        if let Some(left) = pane.m.close_in() {
            deadline = deadline.min(Instant::now() + left.min(Duration::from_secs(1)));
        }
        let timeout = deadline.saturating_duration_since(Instant::now());
        if event::poll(timeout)? {
            match event::read()? {
                Event::Key(k) => match pane.key(k) {
                    KeyOutcome::Close => return Ok(()),
                    KeyOutcome::Redraw => policy.input(),
                    KeyOutcome::Ignored => {}
                },
                Event::Resize(w, h) => {
                    pane.resize(w, h);
                    policy.input();
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
