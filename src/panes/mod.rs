//! tmux lane panes. A lane with `pane = true` gets a split running `beskar pane --dir <abs lane dir>
//! <id>`: a themed view, never raw tool output. Every tmux call is an argv list, so there is no shell.
//! The lane dir is checked before tmux and again by the pane. Only panes recorded by id and pid are
//! killed, so a restarted tmux server reusing ids is never touched; at most [`MAX_PANES`] at once.
pub mod view;

use parking_lot::Mutex;
use std::fmt;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

/// At most this many lane panes are open at once.
pub const MAX_PANES: usize = 12;
/// The hunt's TUI keeps this many columns beside the panes when the window has room.
pub const MAIN_COLS: u16 = 120;
/// ...and never fewer than this (the TUI's compact layout).
pub const MAIN_MIN_COLS: u16 = 80;
/// The TUI's rows when the strip goes under it.
pub const MAIN_ROWS: u16 = 40;
pub const MAIN_MIN_ROWS: u16 = 24;
/// The smallest pane the view is designed for.
pub const PANE_MIN_COLS: u16 = view::MIN_W;
pub const PANE_MIN_ROWS: u16 = view::MIN_H;
/// One tmux call (and its answer) must fit in this, so a hung server never stalls the hunt.
pub const TMUX_BUDGET: Duration = Duration::from_millis(1500);

/// Close every pane this process opened (only ours: id and pid must still match), e.g. from a
/// panic or signal path; the hunt calls [`Panes::close_all`] on its own `Panes`.
pub fn stop_all() -> usize {
    let live: Vec<Arc<Mutex<Inner>>> = registry().iter().filter_map(Weak::upgrade).collect();
    live.iter().map(|inner| close_where(inner, |_| true)).sum()
}

static REGISTRY: std::sync::Mutex<Vec<Weak<Mutex<Inner>>>> = std::sync::Mutex::new(Vec::new());

fn registry() -> std::sync::MutexGuard<'static, Vec<Weak<Mutex<Inner>>>> {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner())
}

/// Why a pane did not open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaneError {
    /// not inside tmux, or `$TMUX`/`$TMUX_PANE` are not what tmux sets
    NoTmux(String),
    /// [`MAX_PANES`] are open
    Full,
    /// the window has no room for another 40×12 pane
    NoRoom(String),
    /// the lane dir failed the checks of [`check_lane_dir`]
    BadDir(String),
    /// the pane command could not be built (the beskar executable)
    BadExe(String),
    /// tmux refused or did not answer
    Tmux(String),
}

impl fmt::Display for PaneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PaneError::NoTmux(why) => write!(f, "tmux panes are off: {}; the lanes run as usual", why),
            PaneError::Full => write!(f, "{} lane panes are open already; this lane runs without one", MAX_PANES),
            PaneError::NoRoom(why) => write!(f, "no room for a lane pane ({}); this lane runs without one", why),
            PaneError::BadDir(why) => write!(f, "refused to open a pane on the lane dir: {}", why),
            PaneError::BadExe(why) => write!(f, "can't name the beskar executable for the pane: {}", why),
            PaneError::Tmux(why) => write!(f, "tmux did not open the pane: {}", why),
        }
    }
}

impl std::error::Error for PaneError {}

/// The tmux the hunt runs under: the server socket (the first field of `$TMUX`) and the hunt's
/// own pane (`$TMUX_PANE`, `%N`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TmuxEnv {
    pub socket: PathBuf,
    pub pane: String,
}

impl TmuxEnv {
    /// From `$TMUX` and `$TMUX_PANE`.
    pub fn from_env() -> Result<TmuxEnv, PaneError> {
        TmuxEnv::parse(std::env::var("TMUX").ok().as_deref(), std::env::var("TMUX_PANE").ok().as_deref())
    }

    /// `TMUX=<socket>,<server pid>,<session>` and `TMUX_PANE=%<n>`. The socket must be an
    /// absolute path; the pane must be `%` and digits.
    pub fn parse(tmux: Option<&str>, tmux_pane: Option<&str>) -> Result<TmuxEnv, PaneError> {
        let tmux = tmux.filter(|v| !v.is_empty()).ok_or_else(|| PaneError::NoTmux("not inside tmux ($TMUX is not set)".into()))?;
        let socket = tmux.split(',').next().unwrap_or("");
        if !Path::new(socket).is_absolute() || socket.chars().any(char::is_control) {
            return Err(PaneError::NoTmux("$TMUX does not start with an absolute socket path".into()));
        }
        let pane = tmux_pane.filter(|v| !v.is_empty()).ok_or_else(|| PaneError::NoTmux("$TMUX_PANE is not set".into()))?;
        if !valid_pane_id(pane) {
            return Err(PaneError::NoTmux("$TMUX_PANE is not a tmux pane id".into()));
        }
        Ok(TmuxEnv { socket: PathBuf::from(socket), pane: pane.to_string() })
    }
}

/// A tmux pane id: `%` and one or more digits.
pub fn valid_pane_id(s: &str) -> bool {
    s.len() > 1 && s.len() < 12 && s.starts_with('%') && s[1..].bytes().all(|b| b.is_ascii_digit())
}

/// How the pane view is started: the executable and the flags it gets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaneOpts {
    /// the beskar executable (absolute); the pane runs it as the tmux server's user
    pub exe: PathBuf,
    /// `--calm` (the hunt's `--calm`; the pane's own environment comes from the tmux server)
    pub calm: bool,
    /// `--color <tier>` (the hunt's `--color`, when not auto)
    pub color: Option<String>,
    /// `--ascii`
    pub ascii: bool,
    /// `--theme <name>` (when not the default)
    pub theme: Option<String>,
    /// how long a finished pane stays (`--close-after <secs>` when not the default 30 s)
    pub close_after: Duration,
}

impl PaneOpts {
    /// This executable, default flags.
    pub fn current() -> Result<PaneOpts, PaneError> {
        let exe = std::env::current_exe().map_err(|e| PaneError::BadExe(e.to_string()))?;
        Ok(PaneOpts::with_exe(exe))
    }

    pub fn with_exe(exe: PathBuf) -> PaneOpts {
        // a rebuilt binary leaves `/proc/self/exe` pointing at "<path> (deleted)": the new one
        // at the same path is what the pane should start
        let exe = match exe.to_str().and_then(|s| s.strip_suffix(" (deleted)")) {
            Some(s) => PathBuf::from(s),
            None => exe,
        };
        PaneOpts { exe, calm: false, color: None, ascii: false, theme: None, close_after: view::CLOSE_AFTER }
    }
}

/// The pane command, after tmux's `--`: `<exe> pane [flags] --dir <abs lane dir> <id>`.
pub fn pane_command(opts: &PaneOpts, lane_dir: &Path, lane_run_id: i64) -> Result<Vec<String>, PaneError> {
    let exe = opts.exe.to_str().ok_or_else(|| PaneError::BadExe("the path is not UTF-8".into()))?;
    if !opts.exe.is_absolute() || exe.chars().any(char::is_control) {
        return Err(PaneError::BadExe(format!("`{}` is not an absolute path", exe.escape_debug())));
    }
    let dir = lane_dir.to_str().ok_or_else(|| PaneError::BadDir("the path is not UTF-8".into()))?;
    let mut v = vec![exe.to_string(), "pane".to_string()];
    if opts.calm {
        v.push("--calm".into());
    }
    if let Some(c) = &opts.color {
        if crate::tui::caps::ColorChoice::parse(c).is_none() {
            return Err(PaneError::BadExe(format!("--color `{}` is not a colour tier", c.escape_debug())));
        }
        v.extend(["--color".to_string(), c.clone()]);
    }
    if opts.ascii {
        v.push("--ascii".into());
    }
    if let Some(t) = &opts.theme {
        if crate::tui::theme::ThemeName::parse(t).is_none() {
            return Err(PaneError::BadExe(format!("--theme `{}` is not a theme", t.escape_debug())));
        }
        v.extend(["--theme".to_string(), t.clone()]);
    }
    if opts.close_after != view::CLOSE_AFTER {
        v.extend(["--close-after".to_string(), opts.close_after.as_secs().to_string()]);
    }
    v.extend(["--dir".to_string(), dir.to_string(), lane_run_id.to_string()]);
    Ok(v)
}

/// Which way a split goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Axis {
    /// the new pane to the right (`-h`); size in columns
    Beside,
    /// the new pane below (`-v`); size in rows
    Below,
}

/// One planned split: first resize each pane of `even` to `size` (along `axis`), so the space
/// they give up gathers in `target`; then split `target` along `axis`, the new pane `size` cells
/// across.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Split {
    pub target: String,
    pub axis: Axis,
    pub size: u16,
    pub even: Vec<String>,
}

/// The format of `split-window -P` and `list-panes`.
pub const SPLIT_FORMAT: &str = "#{pane_id} #{pane_pid}";
pub const LIST_FORMAT: &str = "#{pane_id} #{pane_pid} #{pane_dead} #{pane_left} #{pane_top} #{pane_width} #{pane_height}";

fn with_socket(env: &TmuxEnv, rest: &[&str]) -> Vec<String> {
    let mut v = vec!["-S".to_string(), env.socket.display().to_string()];
    v.extend(rest.iter().map(|s| s.to_string()));
    v
}

/// `tmux -S <socket> split-window -d -P -F … -t <target> -h|-v -l <size> -- <command…>`.
/// `-d` keeps the focus on the hunt's TUI.
pub fn split_argv(env: &TmuxEnv, split: &Split, command: &[String]) -> Vec<String> {
    let size = split.size.to_string();
    let dir = match split.axis {
        Axis::Beside => "-h",
        Axis::Below => "-v",
    };
    let mut v = with_socket(env, &["split-window", "-d", "-P", "-F", SPLIT_FORMAT, "-t", &split.target, dir, "-l", &size, "--"]);
    v.extend(command.iter().cloned());
    v
}

/// `tmux -S <socket> list-panes -a -F …`: every pane of the server, for the cap and the layout.
pub fn list_argv(env: &TmuxEnv) -> Vec<String> {
    with_socket(env, &["list-panes", "-a", "-F", LIST_FORMAT])
}

/// `tmux -S <socket> kill-pane -t <id>`.
pub fn kill_argv(env: &TmuxEnv, pane: &str) -> Vec<String> {
    with_socket(env, &["kill-pane", "-t", pane])
}

/// `tmux -S <socket> set-option -p -t <id> remain-on-exit off`: a pane whose view exits closes,
/// even when the user's config keeps dead panes. A pane option: nothing else changes.
pub fn remain_off_argv(env: &TmuxEnv, pane: &str) -> Vec<String> {
    with_socket(env, &["set-option", "-p", "-t", pane, "remain-on-exit", "off"])
}

/// `tmux -S <socket> resize-pane -t <id> -y|-x <size>`: equal heights (a column of panes split
/// `Below`) or widths (a row split `Beside`) in the strip.
pub fn resize_argv(env: &TmuxEnv, pane: &str, axis: Axis, size: u16) -> Vec<String> {
    let flag = match axis {
        Axis::Below => "-y",
        Axis::Beside => "-x",
    };
    with_socket(env, &["resize-pane", "-t", pane, flag, &size.to_string()])
}

/// One line of `list-panes` ([`LIST_FORMAT`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaneInfo {
    pub id: String,
    pub pid: u32,
    pub dead: bool,
    pub left: u16,
    pub top: u16,
    pub width: u16,
    pub height: u16,
}

/// Parse `list-panes` output; malformed lines are skipped.
pub fn parse_list(out: &str) -> Vec<PaneInfo> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() != 7 || !valid_pane_id(f[0]) {
                return None;
            }
            Some(PaneInfo { id: f[0].to_string(), pid: f[1].parse().ok()?, dead: f[2] == "1", left: f[3].parse().ok()?, top: f[4].parse().ok()?, width: f[5].parse().ok()?, height: f[6].parse().ok()? })
        })
        .collect()
}

/// Parse `split-window -P -F '#{pane_id} #{pane_pid}'`.
pub fn parse_split(out: &str) -> Option<(String, u32)> {
    let mut f = out.split_whitespace();
    let id = f.next().filter(|s| valid_pane_id(s))?;
    let pid = f.next()?.parse().ok()?;
    f.next().is_none().then(|| (id.to_string(), pid))
}

/// Where the next lane pane goes (pure). `main` is the hunt's pane; `strip` the live lane panes;
/// `axis` the side the first took. First pane: beside the TUI (it keeps 120 columns, 80 at least),
/// else under it. Then the strip shares its length: `share = (length - n) / (n + 1)`, each at least 40x12.
/// When it has no room left, the strip becomes a grid: the biggest pane that still fits two is halved.
pub fn plan(main: &PaneInfo, strip: &[PaneInfo], axis: Option<Axis>) -> Result<Split, PaneError> {
    let n = strip.len();
    if n >= MAX_PANES {
        return Err(PaneError::Full);
    }
    let Some(axis) = axis.filter(|_| n > 0) else {
        return first_split(main);
    };
    // the strip is a column for panes beside the TUI (each split goes downwards) and a row of
    // panes under it (each split goes right)
    let (split_axis, min) = match axis {
        Axis::Beside => (Axis::Below, PANE_MIN_ROWS),
        Axis::Below => (Axis::Beside, PANE_MIN_COLS),
    };
    let len = |p: &PaneInfo| match split_axis {
        Axis::Below => p.height,
        Axis::Beside => p.width,
    };
    let mut order: Vec<&PaneInfo> = strip.iter().collect();
    order.sort_by_key(|p| (p.top, p.left));
    let line = order.iter().all(|p| match split_axis {
        Axis::Below => (p.left, p.width) == (order[0].left, order[0].width),
        Axis::Beside => (p.top, p.height) == (order[0].top, order[0].height),
    });
    if !line {
        return halve(&order);
    }
    let total: u32 = order.iter().map(|p| len(p) as u32).sum::<u32>() + (n as u32 - 1);
    let share = (total.saturating_sub(n as u32) / (n as u32 + 1)).min(u16::MAX as u32) as u16;
    if share < min {
        return halve(&order);
    }
    let last = order[n - 1];
    Ok(Split { target: last.id.clone(), axis: split_axis, size: share, even: order[..n - 1].iter().map(|p| p.id.clone()).collect() })
}

/// Halve the biggest lane pane that has room for two, across the side with the most to spare.
fn halve(strip: &[&PaneInfo]) -> Result<Split, PaneError> {
    // the new pane's size, once the one-cell border is taken off
    let half = |len: u16, min: u16| Some(len.saturating_sub(1) / 2).filter(|h| *h >= min);
    let best = strip.iter().filter_map(|p| {
        let below = half(p.height, PANE_MIN_ROWS).map(|h| (Axis::Below, h, h as u32 * 100 / PANE_MIN_ROWS as u32));
        let beside = half(p.width, PANE_MIN_COLS).map(|w| (Axis::Beside, w, w as u32 * 100 / PANE_MIN_COLS as u32));
        let (axis, size, _) = below.into_iter().chain(beside).max_by_key(|x| x.2)?;
        Some((p.width as u32 * p.height as u32, p, axis, size))
    });
    match best.max_by_key(|b| b.0) {
        Some((_, p, axis, size)) => Ok(Split { target: p.id.clone(), axis, size, even: Vec::new() }),
        None => Err(PaneError::NoRoom(format!("{} lane panes fill the window", strip.len()))),
    }
}

fn first_split(main: &PaneInfo) -> Result<Split, PaneError> {
    let fits = |len: u16, keep: u16, keep_min: u16, min: u16| -> Option<u16> {
        let max = len.checked_sub(keep_min + 1)?;
        (max >= min).then(|| len.saturating_sub(keep + 1).clamp(min, max))
    };
    if let Some(cols) = fits(main.width, MAIN_COLS, MAIN_MIN_COLS, PANE_MIN_COLS) {
        if main.height >= PANE_MIN_ROWS {
            return Ok(Split { target: main.id.clone(), axis: Axis::Beside, size: cols, even: Vec::new() });
        }
    }
    if let Some(rows) = fits(main.height, MAIN_ROWS, MAIN_MIN_ROWS, PANE_MIN_ROWS) {
        if main.width >= PANE_MIN_COLS {
            return Ok(Split { target: main.id.clone(), axis: Axis::Below, size: rows, even: Vec::new() });
        }
    }
    Err(PaneError::NoRoom(format!("the hunt's pane is {}×{}; a lane pane needs {}×{} beside or under it", main.width, main.height, PANE_MIN_COLS, PANE_MIN_ROWS)))
}

/// Does a path have a `.` or `..` segment anywhere? Checked on the string, because
/// `Path::components` drops a `.` in the middle and Windows' `std::path::absolute` resolves `..`.
pub fn has_dot_segment(p: &Path) -> bool {
    p.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || p.to_str().is_some_and(|s| s.split(['/', std::path::MAIN_SEPARATOR]).any(|seg| seg == "." || seg == ".."))
}

/// Check a lane dir before it goes to tmux: no `.`, `..` or control characters; absolute; exactly
/// `<loot_eng>/<lane_run_id>`; no symlink at `loot/`, `loot/<eng>/` or the lane dir (each only when
/// it exists: a pane may open a moment before its lane dir is made).
pub fn check_lane_dir(loot_eng: &Path, lane_dir: &Path, lane_run_id: i64) -> Result<PathBuf, PaneError> {
    let bad = |why: String| Err(PaneError::BadDir(why));
    if lane_run_id <= 0 {
        return bad(format!("lane run id {} is not a lane run", lane_run_id));
    }
    for p in [loot_eng, lane_dir] {
        if has_dot_segment(p) {
            return bad(format!("`{}` has `.` or `..` in it", p.display().to_string().escape_debug()));
        }
        match p.to_str() {
            None => return bad("the path is not UTF-8".into()),
            Some(s) if s.chars().any(char::is_control) => return bad("the path has control characters".into()),
            Some(_) => {}
        }
    }
    if !loot_eng.is_absolute() {
        return bad(format!("`{}` is not an absolute path", loot_eng.display()));
    }
    let lane_dir = if lane_dir.is_absolute() { lane_dir.to_path_buf() } else { std::env::current_dir().map(|c| c.join(lane_dir)).unwrap_or_else(|_| lane_dir.to_path_buf()) };
    let want = loot_eng.join(lane_run_id.to_string());
    if lane_dir.components().ne(want.components()) {
        return bad(format!("`{}` is not lane run {} of this engagement (`{}`)", lane_dir.display().to_string().escape_debug(), lane_run_id, want.display()));
    }
    let loot = loot_eng.parent().filter(|l| l.file_name().is_some_and(|n| n == "loot"));
    let Some(loot) = loot else {
        return bad(format!("`{}` is not under a `loot` dir", loot_eng.display()));
    };
    for p in [loot, loot_eng, want.as_path()] {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_symlink() => return bad(format!("`{}` is a symlink", p.display())),
            Ok(m) if !m.is_dir() => return bad(format!("`{}` is not a directory", p.display())),
            _ => {}
        }
    }
    Ok(want)
}

/// Runs one tmux command (argv after `tmux`); its stdout, or what went wrong.
pub trait TmuxRun: Send + Sync {
    fn run(&self, args: &[String]) -> Result<String, String>;
}

/// The real tmux: `Command::new("tmux").args(args)`, stdin closed, killed after [`TMUX_BUDGET`].
#[derive(Clone, Copy, Debug, Default)]
pub struct RealTmux;

impl TmuxRun for RealTmux {
    fn run(&self, args: &[String]) -> Result<String, String> {
        let deadline = Instant::now() + TMUX_BUDGET;
        let mut child = Command::new("tmux").args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("tmux: {}", e))?;
        let (mut so, mut se) = (child.stdout.take(), child.stderr.take());
        // tmux answers are tiny; read them on threads so a chatty error can't fill a pipe
        let out = std::thread::spawn(move || {
            let mut s = Vec::new();
            if let Some(o) = so.as_mut() {
                let _ = o.take(64 * 1024).read_to_end(&mut s);
            }
            s
        });
        let err = std::thread::spawn(move || {
            let mut s = Vec::new();
            if let Some(e) = se.as_mut() {
                let _ = e.take(64 * 1024).read_to_end(&mut s);
            }
            s
        });
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let out = out.join().unwrap_or_default();
        let err = err.join().unwrap_or_default();
        match status {
            Some(st) if st.success() => Ok(String::from_utf8_lossy(&out).trim().to_string()),
            Some(st) => {
                let msg = crate::fact::sanitize::clean_max(&err, 200);
                let msg = msg.trim();
                Err(if msg.is_empty() { format!("tmux exited with {}", st) } else { msg.to_string() })
            }
            None => Err(format!("tmux did not answer within {} ms", TMUX_BUDGET.as_millis())),
        }
    }
}

/// One pane we opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub id: String,
    pub pid: u32,
    pub lane_run_id: i64,
}

struct Inner {
    tmux: Result<TmuxEnv, PaneError>,
    loot_eng: PathBuf,
    opts: Result<PaneOpts, PaneError>,
    runner: Arc<dyn TmuxRun>,
    open: Vec<Opened>,
    axis: Option<Axis>,
    notices: Vec<String>,
    told: Vec<&'static str>,
}

impl Inner {
    fn tell(&mut self, kind: &'static str, msg: String) {
        if !self.told.contains(&kind) {
            self.told.push(kind);
            tracing::info!("{}", msg);
            self.notices.push(msg);
        }
    }
}

/// The lane panes of one engagement. Cloning shares them.
#[derive(Clone)]
pub struct Panes {
    inner: Arc<Mutex<Inner>>,
}

impl fmt::Debug for Panes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let i = self.inner.lock();
        f.debug_struct("Panes").field("tmux", &i.tmux).field("loot_eng", &i.loot_eng).field("open", &i.open).finish()
    }
}

impl Panes {
    /// The panes of engagement `engagement`, whose lane dirs are `<data_dir>/loot/<engagement>/<id>`,
    /// under the tmux of `$TMUX`/`$TMUX_PANE`, started with this executable.
    pub fn new(data_dir: &Path, engagement: i64) -> Panes {
        let panes = Panes::with(data_dir, engagement, TmuxEnv::from_env(), PaneOpts::current(), Arc::new(RealTmux));
        panes.register();
        panes
    }

    /// Everything given (tests, and the hunt's `--calm`/`--color` through `opts`).
    pub fn with(data_dir: &Path, engagement: i64, tmux: Result<TmuxEnv, PaneError>, opts: Result<PaneOpts, PaneError>, runner: Arc<dyn TmuxRun>) -> Panes {
        let data = std::path::absolute(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        let mut inner = Inner { tmux, loot_eng: data.join("loot").join(engagement.to_string()), opts, runner, open: Vec::new(), axis: None, notices: Vec::new(), told: Vec::new() };
        if let Err(e) = inner.tmux.clone() {
            inner.tell("no-tmux", e.to_string());
        }
        Panes { inner: Arc::new(Mutex::new(inner)) }
    }

    /// Put these panes in the process-wide list [`stop_all`] closes (done by [`Panes::new`]).
    pub fn register(&self) {
        let mut reg = registry();
        reg.retain(|w| w.strong_count() > 0);
        reg.push(Arc::downgrade(&self.inner));
    }

    /// Replace the pane options (the hunt's `--calm`, `--color`, `--ascii`, theme, close delay).
    pub fn set_opts(&self, opts: PaneOpts) {
        self.inner.lock().opts = Ok(opts);
    }

    /// Inside tmux, so panes can open.
    pub fn available(&self) -> bool {
        self.inner.lock().tmux.is_ok()
    }

    /// Messages for the operator, each said once (no tmux, the cap, a refusal). The TUI shows them
    /// as toasts; plain mode prints them.
    pub fn take_notices(&self) -> Vec<String> {
        std::mem::take(&mut self.inner.lock().notices)
    }

    /// Why panes are off, if they are.
    pub fn notice(&self) -> Option<String> {
        self.inner.lock().tmux.as_ref().err().map(|e| e.to_string())
    }

    /// The panes open now (as last seen).
    pub fn opened(&self) -> Vec<Opened> {
        self.inner.lock().open.clone()
    }

    /// Open a pane for lane run `lane_run_id`, whose lane dir is `lane_dir`. Blocks for the few
    /// tmux calls it makes (each inside [`TMUX_BUDGET`]); the supervisor uses [`Panes::pane_fn`],
    /// which does this off its loop.
    pub fn open(&self, lane_dir: &Path, lane_run_id: i64) -> Result<Opened, PaneError> {
        let mut i = self.inner.lock();
        let env = i.tmux.clone()?;
        let opts = i.opts.clone()?;
        let dir = check_lane_dir(&i.loot_eng, lane_dir, lane_run_id)?;
        let command = pane_command(&opts, &dir, lane_run_id)?;
        let runner = i.runner.clone();
        let all = parse_list(&runner.run(&list_argv(&env)).map_err(PaneError::Tmux)?);
        prune(&mut i, &all);
        // a lane re-spawned after an automatic fix keeps the pane it has (its `live` goes on)
        if let Some(o) = i.open.iter().find(|o| o.lane_run_id == lane_run_id) {
            return Ok(o.clone());
        }
        let main = all.iter().find(|p| p.id == env.pane).ok_or_else(|| PaneError::Tmux(format!("the hunt's pane {} is gone", env.pane)))?;
        let strip: Vec<PaneInfo> = all.iter().filter(|p| i.open.iter().any(|o| o.id == p.id)).cloned().collect();
        if i.open.is_empty() {
            i.axis = None;
        }
        let split = plan(main, &strip, i.axis)?;
        for p in &split.even {
            let _ = runner.run(&resize_argv(&env, p, split.axis, split.size));
        }
        let out = runner.run(&split_argv(&env, &split, &command)).map_err(PaneError::Tmux)?;
        let (id, pid) = parse_split(&out).ok_or_else(|| PaneError::Tmux(format!("unexpected answer `{}`", out.escape_debug())))?;
        let _ = runner.run(&remain_off_argv(&env, &id));
        if i.axis.is_none() {
            i.axis = Some(split.axis);
        }
        let opened = Opened { id, pid, lane_run_id };
        i.open.push(opened.clone());
        Ok(opened)
    }

    /// [`Panes::open`], with failures said once as notices instead of returned.
    pub fn open_logged(&self, lane_dir: &Path, lane_run_id: i64) -> Option<Opened> {
        match self.open(lane_dir, lane_run_id) {
            Ok(o) => {
                tracing::info!("lane run {}: tmux pane {}", lane_run_id, o.id);
                Some(o)
            }
            Err(e) => {
                let kind = match &e {
                    PaneError::NoTmux(_) => "no-tmux",
                    PaneError::Full => "full",
                    PaneError::NoRoom(_) => "no-room",
                    PaneError::BadDir(_) => "bad-dir",
                    PaneError::BadExe(_) => "bad-exe",
                    PaneError::Tmux(_) => "tmux",
                };
                tracing::debug!("lane run {}: {}", lane_run_id, e);
                self.inner.lock().tell(kind, e.to_string());
                None
            }
        }
    }

    /// The supervisor's hook (`SupervisorOpts.pane`): opens the pane on a short-lived thread, so the
    /// supervisor's loop never waits on tmux. Opens are serialised by the lock, so the first lane
    /// still gets the first (beside) split.
    pub fn pane_fn(&self) -> crate::sched::PaneFn {
        let me = self.clone();
        Arc::new(move |dir: &Path, id: i64| {
            if !me.available() {
                me.open_logged(dir, id);
                return;
            }
            let (me, dir) = (me.clone(), dir.to_path_buf());
            let spawned = std::thread::Builder::new().name("beskar-pane".into()).spawn(move || {
                me.open_logged(&dir, id);
            });
            if let Err(e) = spawned {
                tracing::warn!("lane run {}: no thread for the pane: {}", id, e);
            }
        })
    }

    /// Close lane run `lane_run_id`'s pane now, if it is ours and still open.
    pub fn close(&self, lane_run_id: i64) -> bool {
        close_where(&self.inner, |o| o.lane_run_id == lane_run_id) > 0
    }

    /// Close every pane this engagement opened (the operator quit or cancelled the hunt). Only
    /// ours: a pane is killed only while tmux still reports the id with the pid we recorded.
    pub fn close_all(&self) -> usize {
        close_where(&self.inner, |_| true)
    }
}

/// Drop the records tmux no longer has (the pane closed itself), or whose pid changed.
fn prune(i: &mut Inner, all: &[PaneInfo]) {
    i.open.retain(|o| all.iter().any(|p| p.id == o.id && p.pid == o.pid && !p.dead));
}

fn close_where(inner: &Mutex<Inner>, pick: impl Fn(&Opened) -> bool) -> usize {
    let mut i = inner.lock();
    let Ok(env) = i.tmux.clone() else { return 0 };
    if !i.open.iter().any(&pick) {
        return 0;
    }
    let runner = i.runner.clone();
    let Ok(all) = runner.run(&list_argv(&env)).map(|o| parse_list(&o)) else { return 0 };
    let mut killed = 0;
    let (gone, keep): (Vec<Opened>, Vec<Opened>) = i.open.drain(..).partition(|o| pick(o));
    i.open = keep;
    for o in gone {
        if all.iter().any(|p| p.id == o.id && p.pid == o.pid) && runner.run(&kill_argv(&env, &o.id)).is_ok() {
            killed += 1;
        }
    }
    killed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// An absolute path on this platform (`/x` on Unix, `C:/x` on Windows).
    fn abs(p: &str) -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(format!("C:{}", p))
        } else {
            PathBuf::from(p)
        }
    }

    fn env() -> TmuxEnv {
        TmuxEnv { socket: PathBuf::from("/tmp/tmux-1000/default"), pane: "%3".into() }
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    // --- tmux environment ------------------------------------------------------------------

    #[test]
    fn tmux_env_comes_from_tmux_and_tmux_pane() {
        let sock = abs("/tmp/tmux-1000/default");
        let tmux = format!("{},1234,0", sock.display());
        let e = TmuxEnv::parse(Some(&tmux), Some("%3")).unwrap();
        assert_eq!(e, TmuxEnv { socket: sock, pane: "%3".into() });
        for (t, p) in [(None, Some("%3")), (Some(""), Some("%3")), (Some(tmux.as_str()), None), (Some(tmux.as_str()), Some(""))] {
            assert!(matches!(TmuxEnv::parse(t, p), Err(PaneError::NoTmux(_))), "{:?} {:?}", t, p);
        }
        assert!(matches!(TmuxEnv::parse(Some("relative/sock,1,0"), Some("%3")), Err(PaneError::NoTmux(_))));
        for bad in ["3", "%", "%3;kill-server", "%3 ", "% 3", "%-1", "%12345678901"] {
            assert!(matches!(TmuxEnv::parse(Some(&tmux), Some(bad)), Err(PaneError::NoTmux(_))), "{:?}", bad);
        }
    }

    #[test]
    fn without_tmux_the_message_is_clear() {
        let e = TmuxEnv::parse(None, None).unwrap_err();
        assert_eq!(e.to_string(), "tmux panes are off: not inside tmux ($TMUX is not set); the lanes run as usual");
    }

    // --- argv (golden) ---------------------------------------------------------------------

    #[test]
    fn the_pane_command_is_exe_pane_dir_id() {
        let exe = abs("/usr/local/bin/beskar");
        let dir = abs("/home/kali/.local/share/beskar/loot/7/4123");
        let o = PaneOpts::with_exe(exe.clone());
        let v = pane_command(&o, &dir, 4123).unwrap();
        assert_eq!(v, vec![exe.display().to_string(), "pane".into(), "--dir".into(), dir.display().to_string(), "4123".into()]);
        let o = PaneOpts { calm: true, color: Some("256".into()), ascii: true, theme: Some("phosphor".into()), close_after: Duration::from_secs(10), ..PaneOpts::with_exe(exe.clone()) };
        let v = pane_command(&o, &dir, 4123).unwrap();
        let want: Vec<String> = [exe.display().to_string()]
            .into_iter()
            .chain(s(&["pane", "--calm", "--color", "256", "--ascii", "--theme", "phosphor", "--close-after", "10", "--dir"]))
            .chain([dir.display().to_string(), "4123".into()])
            .collect();
        assert_eq!(v, want);
    }

    #[test]
    fn the_pane_command_refuses_what_it_cannot_pass_safely() {
        let dir = abs("/d/loot/7/42");
        assert!(matches!(pane_command(&PaneOpts::with_exe(PathBuf::from("beskar")), &dir, 42), Err(PaneError::BadExe(_))));
        assert!(matches!(pane_command(&PaneOpts::with_exe(abs("/usr/bin/bes\nkar")), &dir, 42), Err(PaneError::BadExe(_))));
        let o = PaneOpts { color: Some("256; rm -rf /".into()), ..PaneOpts::with_exe(abs("/usr/bin/beskar")) };
        assert!(matches!(pane_command(&o, &dir, 42), Err(PaneError::BadExe(_))));
        let o = PaneOpts { theme: Some("$(id)".into()), ..PaneOpts::with_exe(abs("/usr/bin/beskar")) };
        assert!(matches!(pane_command(&o, &dir, 42), Err(PaneError::BadExe(_))));
        assert_eq!(PaneOpts::with_exe(abs("/usr/bin/beskar (deleted)")).exe, abs("/usr/bin/beskar"));
    }

    #[test]
    fn split_window_is_one_argv_with_the_command_after_double_dash() {
        let cmd = s(&["/usr/local/bin/beskar", "pane", "--dir", "/home/kali/.local/share/beskar/loot/7/4123", "4123"]);
        let split = Split { target: "%3".into(), axis: Axis::Beside, size: 79, even: vec![] };
        assert_eq!(
            split_argv(&env(), &split, &cmd),
            s(&[
                "-S",
                "/tmp/tmux-1000/default",
                "split-window",
                "-d",
                "-P",
                "-F",
                "#{pane_id} #{pane_pid}",
                "-t",
                "%3",
                "-h",
                "-l",
                "79",
                "--",
                "/usr/local/bin/beskar",
                "pane",
                "--dir",
                "/home/kali/.local/share/beskar/loot/7/4123",
                "4123"
            ])
        );
        let below = Split { target: "%9".into(), axis: Axis::Below, size: 12, even: vec![] };
        let v = split_argv(&env(), &below, &cmd);
        assert_eq!(&v[7..12], &s(&["-t", "%9", "-v", "-l", "12"])[..]);
        // tmux runs a lone argument through `sh -c`; ours is never alone and never a shell
        let after = &v[v.iter().position(|a| a == "--").unwrap() + 1..];
        assert!(after.len() >= 4);
        assert!(!v.iter().any(|a| a == "sh" || a == "bash" || a == "-c" || a == "-lc"));
    }

    #[test]
    fn the_other_tmux_calls_are_argv_too() {
        assert_eq!(list_argv(&env()), s(&["-S", "/tmp/tmux-1000/default", "list-panes", "-a", "-F", LIST_FORMAT]));
        assert_eq!(kill_argv(&env(), "%7"), s(&["-S", "/tmp/tmux-1000/default", "kill-pane", "-t", "%7"]));
        assert_eq!(remain_off_argv(&env(), "%7"), s(&["-S", "/tmp/tmux-1000/default", "set-option", "-p", "-t", "%7", "remain-on-exit", "off"]));
        assert_eq!(resize_argv(&env(), "%7", Axis::Below, 12), s(&["-S", "/tmp/tmux-1000/default", "resize-pane", "-t", "%7", "-y", "12"]));
        assert_eq!(resize_argv(&env(), "%7", Axis::Beside, 40), s(&["-S", "/tmp/tmux-1000/default", "resize-pane", "-t", "%7", "-x", "40"]));
    }

    #[test]
    fn tmux_answers_parse_strictly() {
        assert_eq!(parse_split("%12 4321\n"), Some(("%12".into(), 4321)));
        for bad in ["", "%12", "12 4321", "%12 x", "%12 4321 extra", "%1;2 3"] {
            assert_eq!(parse_split(bad), None, "{:?}", bad);
        }
        let out = "%0 100 0 0 0 200 50\n%4 200 1 121 0 79 50\ngarbage\n%x 1 0 0 0 1 1\n%5 300 0 121 26 79 24 extra\n";
        assert_eq!(parse_list(out), vec![PaneInfo { id: "%0".into(), pid: 100, dead: false, left: 0, top: 0, width: 200, height: 50 }, PaneInfo { id: "%4".into(), pid: 200, dead: true, left: 121, top: 0, width: 79, height: 50 }]);
    }

    // --- layout ----------------------------------------------------------------------------

    fn pi(id: &str, left: u16, top: u16, width: u16, height: u16) -> PaneInfo {
        PaneInfo { id: id.into(), pid: 1, dead: false, left, top, width, height }
    }

    #[test]
    fn the_first_pane_goes_beside_a_120_column_tui() {
        let first = |w, h| plan(&pi("%3", 0, 0, w, h), &[], None);
        assert_eq!(first(200, 50).unwrap(), Split { target: "%3".into(), axis: Axis::Beside, size: 79, even: vec![] });
        assert_eq!(first(161, 40).unwrap().size, 40);
        // narrower: the pane keeps its 40 columns and the TUI goes compact, never below 80
        assert_eq!(first(150, 40).unwrap().size, 40);
        assert_eq!(first(121, 40).unwrap().size, 40);
        // too narrow beside it: under it, the TUI keeping 24 rows at least
        assert_eq!(first(120, 50).unwrap(), Split { target: "%3".into(), axis: Axis::Below, size: 12, even: vec![] });
        assert_eq!(first(100, 70).unwrap(), Split { target: "%3".into(), axis: Axis::Below, size: 29, even: vec![] });
        assert!(matches!(first(100, 30), Err(PaneError::NoRoom(_))));
        assert!(matches!(first(200, 11), Err(PaneError::NoRoom(_))));
    }

    #[test]
    fn later_panes_share_the_strip_equally() {
        let main = pi("%3", 0, 0, 120, 40);
        let p = plan(&main, &[pi("%4", 121, 0, 79, 40)], Some(Axis::Beside)).unwrap();
        assert_eq!(p, Split { target: "%4".into(), axis: Axis::Below, size: 19, even: vec![] });
        // three fit in 40 rows: the top one is evened out first, the bottom one is split
        let p = plan(&main, &[pi("%5", 121, 20, 79, 20), pi("%4", 121, 0, 79, 19)], Some(Axis::Beside)).unwrap();
        assert_eq!(p, Split { target: "%5".into(), axis: Axis::Below, size: 12, even: vec!["%4".into()] });
        // a fourth does not (9 rows each)
        let three = [pi("%4", 121, 0, 79, 12), pi("%5", 121, 13, 79, 12), pi("%6", 121, 26, 79, 14)];
        assert!(matches!(plan(&main, &three, Some(Axis::Beside)), Err(PaneError::NoRoom(_))));
        // in 60 rows it does
        let three = [pi("%4", 121, 0, 79, 19), pi("%5", 121, 20, 79, 19), pi("%6", 121, 40, 79, 20)];
        let p = plan(&pi("%3", 0, 0, 120, 60), &three, Some(Axis::Beside)).unwrap();
        assert_eq!(p, Split { target: "%6".into(), axis: Axis::Below, size: 14, even: vec!["%4".into(), "%5".into()] });
        // a strip under the TUI grows sideways
        let p = plan(&pi("%3", 0, 0, 100, 45), &[pi("%4", 0, 46, 100, 20)], Some(Axis::Below)).unwrap();
        assert_eq!(p, Split { target: "%4".into(), axis: Axis::Beside, size: 49, even: vec![] });
    }

    #[test]
    fn a_full_strip_becomes_a_grid_and_never_more_than_the_cap() {
        let main = pi("%3", 0, 0, 120, 83);
        // six share an 83-row column; a seventh would leave each under 12 rows, so the biggest is halved
        let six: Vec<PaneInfo> = (0..6).map(|i| pi(&format!("%{}", i + 4), 121, i * 14, 179, 13)).collect();
        let s = plan(&main, &six, Some(Axis::Beside)).unwrap();
        assert_eq!((s.axis, s.size, s.even.len()), (Axis::Beside, 89, 0));
        // the strip is a grid now: the next split takes the biggest pane that is left
        let mut grid = six.clone();
        grid[5].width = 89;
        grid.push(pi("%10", 211, 70, 89, 13));
        let s = plan(&main, &grid, Some(Axis::Beside)).unwrap();
        assert!(s.axis == Axis::Beside && s.size == 89 && !["%9", "%10"].contains(&s.target.as_str()), "{:?}", s);
        // nothing left that fits two
        let narrow: Vec<PaneInfo> = (0..6).map(|i| pi(&format!("%{}", i + 4), 121, i * 14, 79, 13)).collect();
        assert!(matches!(plan(&main, &narrow, Some(Axis::Beside)), Err(PaneError::NoRoom(_))));
        let many: Vec<PaneInfo> = (0..MAX_PANES as u16).map(|i| pi(&format!("%{}", i + 4), 121, i * 30, 179, 29)).collect();
        assert_eq!(plan(&pi("%3", 0, 0, 120, 400), &many, Some(Axis::Beside)), Err(PaneError::Full));
    }

    // --- the lane dir (adversarial) --------------------------------------------------------

    #[test]
    fn the_lane_dir_must_be_this_engagements_lane_run() {
        let t = tempfile::tempdir().unwrap();
        let loot_eng = t.path().join("loot").join("7");
        let good = loot_eng.join("42");
        assert_eq!(check_lane_dir(&loot_eng, &good, 42).unwrap(), good);
        // it may not exist yet: the pane opens a moment before the lane makes it
        std::fs::create_dir_all(&good).unwrap();
        assert_eq!(check_lane_dir(&loot_eng, &good, 42).unwrap(), good);
        let bad = |dir: PathBuf, id: i64| check_lane_dir(&loot_eng, &dir, id).unwrap_err();
        for (dir, id) in [
            (PathBuf::from("loot/7/42"), 42),
            (loot_eng.join("..").join("7").join("42"), 42),
            (loot_eng.join(".").join("42"), 42),
            (loot_eng.join("42").join(".."), 42),
            (loot_eng.join("43"), 42),
            (loot_eng.join("42").join("files"), 42),
            (t.path().join("loot").join("8").join("42"), 42),
            (t.path().join("42"), 42),
            (loot_eng.join("42\n"), 42),
            (loot_eng.join("0"), 0),
            (loot_eng.join("-1"), -1),
        ] {
            assert!(matches!(bad(dir.clone(), id), PaneError::BadDir(_)), "{}", dir.display());
        }
        // a file where the lane dir should be
        std::fs::write(loot_eng.join("44"), b"x").unwrap();
        assert!(matches!(check_lane_dir(&loot_eng, &loot_eng.join("44"), 44), Err(PaneError::BadDir(_))));
        // the engagement dir has to sit in `loot`
        let elsewhere = t.path().join("elsewhere").join("7");
        assert!(matches!(check_lane_dir(&elsewhere, &elsewhere.join("42"), 42), Err(PaneError::BadDir(_))));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_anywhere_in_loot_eng_lane_are_refused() {
        use std::os::unix::fs::symlink;
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("real");
        std::fs::create_dir_all(real.join("42")).unwrap();
        // the lane dir is a symlink
        let loot_eng = t.path().join("a").join("loot").join("7");
        std::fs::create_dir_all(&loot_eng).unwrap();
        symlink(real.join("42"), loot_eng.join("42")).unwrap();
        assert!(matches!(check_lane_dir(&loot_eng, &loot_eng.join("42"), 42), Err(PaneError::BadDir(m)) if m.contains("symlink")));
        // the engagement dir is a symlink
        let loot = t.path().join("b").join("loot");
        std::fs::create_dir_all(&loot).unwrap();
        symlink(&real, loot.join("7")).unwrap();
        assert!(matches!(check_lane_dir(&loot.join("7"), &loot.join("7").join("42"), 42), Err(PaneError::BadDir(m)) if m.contains("symlink")));
        // `loot` is a symlink
        let c = t.path().join("c");
        std::fs::create_dir_all(real.join("7").join("42")).unwrap();
        std::fs::create_dir_all(&c).unwrap();
        symlink(&real, c.join("loot")).unwrap();
        let le = c.join("loot").join("7");
        assert!(matches!(check_lane_dir(&le, &le.join("42"), 42), Err(PaneError::BadDir(m)) if m.contains("symlink")));
    }

    // --- Panes against a simulated tmux ------------------------------------------------------

    /// A tmux server in miniature: panes with geometry, ids and pids; splits, resizes and kills
    /// change them the way tmux does for one window. Every call is recorded.
    struct FakeTmux {
        state: Mutex<FakeState>,
    }

    struct FakeState {
        panes: BTreeMap<u32, PaneInfo>,
        next: u32,
        calls: Vec<Vec<String>>,
        refuse_split: bool,
    }

    impl FakeTmux {
        fn new(w: u16, h: u16) -> Arc<FakeTmux> {
            let mut panes = BTreeMap::new();
            panes.insert(3, PaneInfo { id: "%3".into(), pid: 3000, dead: false, left: 0, top: 0, width: w, height: h });
            Arc::new(FakeTmux { state: Mutex::new(FakeState { panes, next: 10, calls: Vec::new(), refuse_split: false }) })
        }
        fn calls(&self) -> Vec<Vec<String>> {
            self.state.lock().calls.clone()
        }
        fn verbs(&self) -> Vec<String> {
            self.calls().iter().map(|c| c[2].clone()).collect()
        }
        fn pane(&self, id: &str) -> Option<PaneInfo> {
            self.state.lock().panes.values().find(|p| p.id == id).cloned()
        }
        fn add(&self, p: PaneInfo) {
            let n: u32 = p.id[1..].parse().unwrap();
            self.state.lock().panes.insert(n, p);
        }
        fn remove(&self, id: &str) {
            self.state.lock().panes.retain(|_, p| p.id != id);
        }
        /// A pane exits: like tmux, the pane above it (else below) takes its rows.
        fn close_pane(&self, id: &str) {
            let mut st = self.state.lock();
            let gone = st.panes.values().find(|p| p.id == id).cloned().unwrap();
            st.panes.retain(|_, p| p.id != id);
            if let Some(q) = st.panes.values_mut().find(|q| q.left == gone.left && q.top + q.height + 1 == gone.top) {
                q.height += gone.height + 1;
            } else if let Some(q) = st.panes.values_mut().find(|q| q.left == gone.left && q.top == gone.top + gone.height + 1) {
                q.top = gone.top;
                q.height += gone.height + 1;
            }
        }
    }

    impl TmuxRun for FakeTmux {
        fn run(&self, args: &[String]) -> Result<String, String> {
            let mut st = self.state.lock();
            st.calls.push(args.to_vec());
            assert_eq!(&args[..2], &["-S".to_string(), "/tmp/tmux-1000/default".to_string()]);
            let arg = |flag: &str| args.iter().position(|a| a == flag).map(|i| args[i + 1].clone());
            match args[2].as_str() {
                "list-panes" => Ok(st.panes.values().map(|p| format!("{} {} {} {} {} {} {}", p.id, p.pid, p.dead as u8, p.left, p.top, p.width, p.height)).collect::<Vec<_>>().join("\n")),
                "split-window" => {
                    if st.refuse_split {
                        return Err("create pane failed: pane too small".into());
                    }
                    let target = arg("-t").unwrap();
                    let size: u16 = arg("-l").unwrap().parse().unwrap();
                    let n = st.next;
                    st.next += 1;
                    let t = st.panes.values_mut().find(|p| p.id == target).ok_or("can't find pane")?;
                    let new = if args.contains(&"-h".to_string()) {
                        t.width -= size + 1;
                        PaneInfo { id: format!("%{}", n), pid: 9000 + n, dead: false, left: t.left + t.width + 1, top: t.top, width: size, height: t.height }
                    } else {
                        t.height -= size + 1;
                        PaneInfo { id: format!("%{}", n), pid: 9000 + n, dead: false, left: t.left, top: t.top + t.height + 1, width: t.width, height: size }
                    };
                    let out = format!("{} {}", new.id, new.pid);
                    st.panes.insert(n, new);
                    Ok(out)
                }
                "resize-pane" => {
                    let id = arg("-t").unwrap();
                    let size: u16 = arg("-y").unwrap().parse().unwrap();
                    let p = st.panes.values().find(|p| p.id == id).cloned().ok_or("can't find pane")?;
                    let delta = size as i32 - p.height as i32;
                    // the neighbour below absorbs the change
                    let below = st.panes.values().find(|q| q.left == p.left && q.top == p.top + p.height + 1).map(|q| q.id.clone());
                    if let Some(b) = below {
                        for q in st.panes.values_mut() {
                            if q.id == b {
                                q.top = (q.top as i32 + delta) as u16;
                                q.height = (q.height as i32 - delta) as u16;
                            }
                            if q.id == id {
                                q.height = size;
                            }
                        }
                    }
                    Ok(String::new())
                }
                "kill-pane" => {
                    let id = arg("-t").unwrap();
                    st.panes.retain(|_, p| p.id != id);
                    Ok(String::new())
                }
                "set-option" => Ok(String::new()),
                other => panic!("unexpected tmux call {}", other),
            }
        }
    }

    struct Rig {
        _t: tempfile::TempDir,
        data: PathBuf,
        fake: Arc<FakeTmux>,
        panes: Panes,
    }

    impl Rig {
        fn lane(&self, id: i64) -> PathBuf {
            self.data.join("loot").join("7").join(id.to_string())
        }
    }

    fn rig(w: u16, h: u16) -> Rig {
        let t = tempfile::tempdir().unwrap();
        let data = t.path().to_path_buf();
        let fake = FakeTmux::new(w, h);
        let opts = PaneOpts::with_exe(abs("/usr/local/bin/beskar"));
        let panes = Panes::with(&data, 7, Ok(env()), Ok(opts), fake.clone());
        Rig { _t: t, data, fake, panes }
    }

    #[test]
    fn the_first_open_lists_splits_and_keeps_the_pane_closing() {
        let r = rig(200, 50);
        let o = r.panes.open(&r.lane(4123), 4123).unwrap();
        assert_eq!(o, Opened { id: "%10".into(), pid: 9010, lane_run_id: 4123 });
        let calls = r.fake.calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0], list_argv(&env()));
        let cmd = pane_command(&PaneOpts::with_exe(abs("/usr/local/bin/beskar")), &r.lane(4123), 4123).unwrap();
        assert_eq!(calls[1], split_argv(&env(), &Split { target: "%3".into(), axis: Axis::Beside, size: 79, even: vec![] }, &cmd));
        assert_eq!(calls[2], remain_off_argv(&env(), "%10"));
        assert_eq!(r.fake.pane("%3").unwrap().width, 120, "the TUI keeps 120 columns");
        assert_eq!(r.panes.opened(), vec![o]);
    }

    #[test]
    fn three_panes_stack_evenly_beside_the_tui_and_the_fourth_waits() {
        let r = rig(200, 40);
        for id in [1, 2, 3] {
            r.panes.open(&r.lane(id), id).unwrap();
        }
        let heights: Vec<u16> = ["%10", "%11", "%12"].iter().map(|id| r.fake.pane(id).unwrap().height).collect();
        assert_eq!(heights, vec![12, 14, 12]);
        assert_eq!(r.fake.pane("%3").unwrap().width, 120);
        assert!(matches!(r.panes.open(&r.lane(4), 4), Err(PaneError::NoRoom(_))));
        assert_eq!(r.panes.opened().len(), 3);
    }

    #[test]
    fn a_full_window_says_so_and_closed_panes_free_their_slot() {
        let r = rig(200, 60);
        for id in 1..=4 {
            r.panes.open(&r.lane(id), id).unwrap();
        }
        assert!(matches!(r.panes.open(&r.lane(5), 5), Err(PaneError::NoRoom(_))));
        // a pane closed itself 30 s after its lane ended: tmux no longer lists it
        r.fake.close_pane("%11");
        assert_eq!(r.panes.open(&r.lane(5), 5).unwrap().lane_run_id, 5);
        assert_eq!(r.panes.opened().len(), 4);
        assert!(matches!(r.panes.open(&r.lane(6), 6), Err(PaneError::NoRoom(_))));
    }

    #[test]
    fn a_bad_lane_dir_never_reaches_tmux() {
        let r = rig(200, 50);
        for (dir, id) in [(r.lane(9), 8), (r.data.join("loot").join("8").join("9"), 9), (r.lane(9).join("..").join("9"), 9), (PathBuf::from("rel/loot/7/9"), 9)] {
            assert!(matches!(r.panes.open(&dir, id), Err(PaneError::BadDir(_))), "{}", dir.display());
        }
        assert!(r.fake.calls().is_empty());
    }

    #[test]
    fn a_lane_gets_one_pane_and_a_retry_keeps_it() {
        let r = rig(200, 50);
        let a = r.panes.open(&r.lane(1), 1).unwrap();
        assert_eq!(r.panes.open(&r.lane(1), 1).unwrap(), a);
        assert_eq!(r.fake.verbs().iter().filter(|v| *v == "split-window").count(), 1);
        // once it closed itself, a later run of the same lane gets a new one
        r.fake.close_pane(&a.id);
        assert_ne!(r.panes.open(&r.lane(1), 1).unwrap().id, a.id);
    }

    #[test]
    fn close_all_kills_only_panes_we_opened_with_their_pid() {
        let r = rig(200, 60);
        let a = r.panes.open(&r.lane(1), 1).unwrap();
        let b = r.panes.open(&r.lane(2), 2).unwrap();
        // the user's own pane, and one of ours whose id came back with another process (a
        // restarted server reuses ids)
        r.fake.add(pi("%99", 0, 0, 10, 10));
        r.fake.remove(&b.id);
        r.fake.add(PaneInfo { pid: 777, ..pi(&b.id, 121, 30, 79, 29) });
        assert_eq!(r.panes.close_all(), 1);
        let kills: Vec<Vec<String>> = r.fake.calls().into_iter().filter(|c| c[2] == "kill-pane").collect();
        assert_eq!(kills, vec![kill_argv(&env(), &a.id)]);
        assert!(r.fake.pane("%99").is_some() && r.fake.pane(&b.id).is_some() && r.fake.pane("%3").is_some());
        assert!(r.panes.opened().is_empty());
        assert_eq!(r.panes.close_all(), 0);
    }

    #[test]
    fn close_one_lane() {
        let r = rig(200, 60);
        let a = r.panes.open(&r.lane(1), 1).unwrap();
        r.panes.open(&r.lane(2), 2).unwrap();
        assert!(r.panes.close(1));
        assert!(r.fake.pane(&a.id).is_none());
        assert_eq!(r.panes.opened().len(), 1);
        assert!(!r.panes.close(1));
    }

    #[test]
    fn a_refused_split_is_said_once_and_records_nothing() {
        let r = rig(200, 50);
        r.fake.state.lock().refuse_split = true;
        assert!(r.panes.open_logged(&r.lane(1), 1).is_none());
        assert!(r.panes.open_logged(&r.lane(2), 2).is_none());
        let n = r.panes.take_notices();
        assert_eq!(n, vec!["tmux did not open the pane: create pane failed: pane too small".to_string()]);
        assert!(r.panes.opened().is_empty());
    }

    #[test]
    fn without_tmux_nothing_runs_and_the_notice_says_so() {
        let t = tempfile::tempdir().unwrap();
        let fake = FakeTmux::new(200, 50);
        let p = Panes::with(t.path(), 7, TmuxEnv::parse(None, None), Ok(PaneOpts::with_exe(abs("/usr/local/bin/beskar"))), fake.clone());
        assert!(!p.available());
        assert!(p.notice().unwrap().contains("not inside tmux"));
        let lane = t.path().join("loot").join("7").join("1");
        assert!(matches!(p.open(&lane, 1), Err(PaneError::NoTmux(_))));
        (p.pane_fn())(&lane, 1);
        assert!(fake.calls().is_empty());
        assert_eq!(p.take_notices().len(), 1, "said once");
        assert_eq!(p.close_all(), 0);
    }

    #[test]
    fn the_supervisor_hook_opens_off_its_thread() {
        let r = rig(200, 50);
        let f = r.panes.pane_fn();
        f(&r.lane(5), 5);
        let t0 = Instant::now();
        while r.panes.opened().is_empty() && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(r.panes.opened()[0].lane_run_id, 5);
    }
}
