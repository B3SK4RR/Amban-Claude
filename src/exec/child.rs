//! Async lane processes: spawn in a process group, drop privileges, then set PDEATHSIG; cancel with
//! SIGTERM, a grace period, SIGKILL and reap, including descendants and children that re-parented to us.
//! `BESKAR_ENGAGEMENT`/`BESKAR_LANE_RUN` are set last, so `SpawnSpec.env` cannot spoof another lane's marker.
//! The lane-directory layout below is fixed: the lane task writes it and `beskar pane` reads it.
use crate::event::{Line, OutputRing};
use crate::exec::procs::ProcRegistry;
use crate::fact::sanitize::clean_keep_sgr;
use crate::parse::{Captured, ExitStatusKind};
use crate::sched::LaneState;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
// process-wrap does the spawning on Unix; the Windows dev build only type-checks.
#[cfg(not(unix))]
use process_wrap as _;

/// Raw stdout/stderr are capped at this size each; truncation is recorded.
pub const RAW_CAP_BYTES: u64 = 256 * 1024 * 1024;
/// What one fetch lane may download. The tools' own limits are per file or checked between files, and a
/// server can serve an endless one.
pub const DOWNLOAD_CAP_BYTES: u64 = 1024 * 1024 * 1024;
/// Head of stdout and tail of stderr kept in memory for classification and diagnosis.
pub const HEAD_TAIL_BYTES: usize = 1024 * 1024;
/// Chunked reader: 64 KiB reads, lines capped at 8 KiB.
pub const READ_CHUNK_BYTES: usize = 64 * 1024;
pub const LINE_CAP_BYTES: usize = 8 * 1024;
/// SIGTERM, then this grace, then SIGKILL.
pub const KILL_GRACE: Duration = Duration::from_secs(2);

/// Set on every lane process: the engagement id. Orphan listing keys on it.
pub const ENV_ENGAGEMENT: &str = "BESKAR_ENGAGEMENT";
/// Set on every lane process: the lane run id.
pub const ENV_LANE_RUN: &str = "BESKAR_LANE_RUN";

/// How often a running lane renews its heartbeat.
pub const HEARTBEAT_EVERY: Duration = Duration::from_secs(2);
/// A running lane whose newest heartbeat is older than this: the hunt that runs it stopped
/// answering (SIGKILLed, frozen); the pane says so instead of spinning forever.
pub const HEARTBEAT_STALE_SECS: i64 = 20;
/// The side files are small; anything bigger is not read.
const SIDE_FILE_MAX: u64 = 64 * 1024;

/// `<data>/loot/<engagement>/<lane_run_id>/`, one per lane run:
///
/// ```text
///   out, err        raw stdout/stderr
///   live            clean_keep_sgr lines, for the tmux pane (0644)
///   state.json      LaneStateFile: the lane task's LaneDirState plus argv, progress and the
///                   heartbeat, rewritten atomically on change (0644)
///   argv.json       the argv as spawned (0644), written when the process starts
///   progress.json   optional `{progress: [done, total], unit}` from a lane that counts (0644)
///   heartbeat       unix seconds, renewed every HEARTBEAT_EVERY while the process runs (0644)
///   artifact.*      the machine-readable output ({out})
///   files/          {loot_dir}: everything the tool downloads
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaneDir {
    pub root: PathBuf,
}

impl LaneDir {
    pub fn new(data_dir: &Path, engagement: i64, lane_run_id: i64) -> LaneDir {
        LaneDir { root: data_dir.join("loot").join(engagement.to_string()).join(lane_run_id.to_string()) }
    }
    pub fn out(&self) -> PathBuf {
        self.root.join("out")
    }
    pub fn err(&self) -> PathBuf {
        self.root.join("err")
    }
    pub fn live(&self) -> PathBuf {
        self.root.join("live")
    }
    pub fn state_json(&self) -> PathBuf {
        self.root.join("state.json")
    }
    pub fn argv_json(&self) -> PathBuf {
        self.root.join("argv.json")
    }
    pub fn progress_json(&self) -> PathBuf {
        self.root.join("progress.json")
    }
    pub fn heartbeat(&self) -> PathBuf {
        self.root.join("heartbeat")
    }
    /// `artifact.<ext>`, the path `{out}` renders to.
    pub fn artifact(&self, ext: &str) -> PathBuf {
        self.root.join(format!("artifact.{}", ext))
    }
    /// `files/`, the path `{loot_dir}` renders to.
    pub fn files(&self) -> PathBuf {
        self.root.join("files")
    }

    /// Create the lane dir and `files/` (`0700`, owned by `SUDO_UID` when beskar runs as root under
    /// sudo). `loot/` and `loot/<engagement>/` are created the same way when missing, so the dropped
    /// user can reach its own lane dir. Refuses a lane dir or `files/` that is a symlink. Idempotent:
    /// an existing lane dir gets its mode and owner enforced again.
    pub fn prepare(&self) -> io::Result<()> {
        let eng_dir = self.root.parent();
        let loot_dir = eng_dir.and_then(Path::parent);
        if let Some(data) = loot_dir.and_then(Path::parent) {
            if !data.as_os_str().is_empty() {
                std::fs::create_dir_all(data)?;
            }
        }
        let owner = lane_owner();
        let files = self.files();
        for (dir, own) in [(loot_dir, false), (eng_dir, false), (Some(self.root.as_path()), true), (Some(files.as_path()), true)] {
            let Some(dir) = dir else { continue };
            match std::fs::symlink_metadata(dir) {
                Ok(m) if m.file_type().is_symlink() && own => {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is a symlink", dir.display())));
                }
                Ok(_) if own => restrict_dir(dir, owner)?,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    make_dir(dir)?;
                    restrict_dir(dir, owner)?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Rewrite `state.json` atomically (temp file + rename), `0644`, owned like the lane dir, so the
    /// pane process can read it. It is the lane task's `st` plus what the lane dir holds itself: the
    /// argv the process was spawned with, a lane's progress, and the newest heartbeat ([`LaneStateFile`]).
    pub fn write_state(&self, st: &LaneDirState) -> io::Result<()> {
        let (progress, unit) = self.read_progress().map(|p| (p.progress, p.unit)).unwrap_or_default();
        let file = LaneStateFile { state: st.clone(), argv: self.read_argv().unwrap_or_default(), progress, unit, heartbeat: self.read_heartbeat() };
        self.put(".state.json.tmp", &self.state_json(), &serde_json::to_vec(&file).map_err(io::Error::other)?)
    }

    /// Record the argv a process was spawned with (`argv.json`), for the pane and `state.json`.
    pub fn write_argv(&self, argv: &[String]) -> io::Result<()> {
        self.put(".argv.json.tmp", &self.argv_json(), &serde_json::to_vec(argv).map_err(io::Error::other)?)
    }

    /// A resolver list where nobody answers, for a tool whose target is an address already.
    pub fn write_dead_resolver(&self) -> io::Result<PathBuf> {
        let path = self.root.join("no-dns.txt");
        self.put(".no-dns.txt.tmp", &path, b"127.0.0.1:9\n")?;
        Ok(path)
    }

    /// A lane's progress: `done` of `total` (when known) in `unit` (`files`, `requests`, `hosts`).
    pub fn set_progress(&self, done: u64, total: Option<u64>, unit: Option<&str>) -> io::Result<()> {
        let p = Progress { progress: Some((done, total)), unit: unit.map(str::to_string) };
        self.put(".progress.json.tmp", &self.progress_json(), &serde_json::to_vec(&p).map_err(io::Error::other)?)
    }

    /// Renew the heartbeat: now, in unix seconds.
    pub fn beat(&self) -> io::Result<()> {
        self.beat_at(unix_now())
    }

    pub fn beat_at(&self, unix: i64) -> io::Result<()> {
        self.put(".heartbeat.tmp", &self.heartbeat(), unix.to_string().as_bytes())
    }

    /// The recorded argv, if any.
    pub fn read_argv(&self) -> Option<Vec<String>> {
        serde_json::from_slice(&read_side(&self.argv_json())?).ok()
    }

    fn read_progress(&self) -> Option<Progress> {
        serde_json::from_slice(&read_side(&self.progress_json())?).ok()
    }

    /// The newest heartbeat, if the process has started.
    pub fn read_heartbeat(&self) -> Option<i64> {
        std::str::from_utf8(&read_side(&self.heartbeat())?).ok()?.trim().parse().ok()
    }

    /// Write `body` to `dest` atomically through `tmp` in the lane dir, `0644`, owned like it.
    fn put(&self, tmp: &str, dest: &Path, body: &[u8]) -> io::Result<()> {
        let tmp = self.root.join(tmp);
        {
            let mut f = create_file(&tmp, true, 0o644)?;
            f.write_all(body)?;
            f.sync_data().ok();
        }
        give_file(&tmp, 0o644, lane_owner())?;
        std::fs::rename(&tmp, dest)
    }
}

/// A small regular file of the lane dir (never through a link), at most [`SIDE_FILE_MAX`].
fn read_side(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let m = std::fs::symlink_metadata(path).ok()?;
    if !m.file_type().is_file() || m.len() > SIDE_FILE_MAX {
        return None;
    }
    let mut b = Vec::new();
    File::open(path).ok()?.take(SIDE_FILE_MAX).read_to_end(&mut b).ok()?;
    Some(b)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// `progress.json`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Progress {
    #[serde(default)]
    progress: Option<(u64, Option<u64>)>,
    #[serde(default)]
    unit: Option<String>,
}

/// What `state.json` holds: the lane task's [`LaneDirState`] (flattened) plus what the lane dir
/// knows itself. The new keys are optional, so an older pane, or a state written before the
/// process started, still reads.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LaneStateFile {
    #[serde(flatten)]
    pub state: LaneDirState,
    /// the argv as spawned (empty before the process starts)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<String>,
    /// (done, total) when the lane counts
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<(u64, Option<u64>)>,
    /// what it counts: `files`, `requests`, `hosts`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// the newest heartbeat (unix seconds) of the running process; `None` before it started
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<i64>,
}

/// Is a running lane's heartbeat stale at `now` (unix seconds)? Without one there is nothing to
/// judge: the process has not started yet, or an older hunt wrote the state.
pub fn heartbeat_stale(heartbeat: Option<i64>, now: i64) -> bool {
    heartbeat.is_some_and(|hb| now.saturating_sub(hb) > HEARTBEAT_STALE_SECS)
}

/// Contents of `state.json`: what the pane shows (state, lane, subject, started, counters).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LaneDirState {
    pub lane_run_id: i64,
    pub lane: String,
    pub subject: String,
    pub state: LaneState,
    pub reason: String,
    pub started: i64,
    pub finished: Option<i64>,
    pub lines: u64,
    pub facts: u32,
}

/// One process to run for a lane instance. The argv is already rendered; nothing here
/// ever goes through a shell.
#[derive(Clone, Debug, PartialEq)]
pub struct SpawnSpec {
    pub argv: Vec<String>,
    pub engagement: i64,
    pub lane_run_id: i64,
    pub dir: LaneDir,
    /// Keep root (only lanes with `needs_root`); otherwise drop to `SUDO_UID`/`SUDO_GID`.
    pub keep_root: bool,
    /// Fetch-class: the lane writes into `files/`, so it runs with its lane dir as working directory,
    /// under `bwrap` (only the lane dir writable) when bwrap works here. The supervisor sets it from
    /// the lane (`class = "fetch"` or a `{loot_dir}` artifact); it is never inferred from `cwd`.
    pub sandbox: bool,
    /// Working directory. `None`: the lane dir for a `sandbox` spec, else beskar's own.
    pub cwd: Option<PathBuf>,
    /// Extra environment (`SetEnv` fixes from the catalog only). `BESKAR_ENGAGEMENT` and
    /// `BESKAR_LANE_RUN` are always set by the spawner.
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
}

impl SpawnSpec {
    pub fn is_fetch_class(&self) -> bool {
        self.sandbox
    }

    /// Where the tool runs: `cwd`, or the lane dir for a fetch-class spec without one.
    pub fn work_dir(&self) -> Option<&Path> {
        self.cwd.as_deref().or(self.sandbox.then_some(self.dir.root.as_path()))
    }
}

/// Run one lane process to completion (or cancel/timeout), streaming cleaned lines into `ring`
/// and the lane dir. Must be called from a runtime worker task, never from `spawn_blocking`
/// (PDEATHSIG fires when the forking thread exits).
pub async fn run(spec: SpawnSpec, ring: Arc<OutputRing>, procs: Arc<ProcRegistry>, cancel: CancellationToken) -> Captured {
    #[cfg(unix)]
    {
        let creds = drop_target(spec.keep_root);
        unix::run_with(spec, ring, procs, cancel, Limits::default(), creds).await
    }
    #[cfg(not(unix))]
    {
        let _ = (ring, procs, cancel);
        failed(&spec, "process execution needs Linux".into())
    }
}

/// Build `bwrap` argv around `argv`: the whole filesystem read-only, `/dev` usable, a fresh
/// `/tmp`, `home` behind a throw-away overlay (tools such as nxc keep state there; their writes
/// vanish at exit), and only `lane_root` writable. The sandbox dies with its parent. `None` when a
/// path is not UTF-8 (the argv is a `Vec<String>`), in which case the lane runs unsandboxed.
pub fn sandbox_argv(bwrap: &Path, argv: &[String], lane_root: &Path, cwd: &Path, home: Option<&Path>) -> Option<Vec<String>> {
    let s = |p: &Path| p.to_str().map(str::to_owned);
    let mut out = vec![s(bwrap)?];
    for a in ["--die-with-parent", "--ro-bind", "/", "/", "--dev-bind", "/dev", "/dev", "--tmpfs", "/tmp"] {
        out.push(a.into());
    }
    if let Some(h) = home.filter(|h| h.is_absolute() && *h != Path::new("/") && *h != lane_root) {
        if let Some(h) = s(h) {
            out.extend(["--overlay-src".into(), h.clone(), "--tmp-overlay".into(), h]);
        }
    }
    let root = s(lane_root)?;
    out.extend(["--bind".into(), root.clone(), root, "--chdir".into(), s(cwd)?, "--".into()]);
    out.extend(argv.iter().cloned());
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// Line splitting and capture (platform-independent)
// ---------------------------------------------------------------------------------------------

/// Caps for one run; [`run`] uses the real constants, tests use small ones.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
struct Limits {
    raw_cap: u64,
    keep: usize,
    chunk: usize,
    line_cap: usize,
    grace: Duration,
    download_cap: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { raw_cap: RAW_CAP_BYTES, keep: HEAD_TAIL_BYTES, chunk: READ_CHUNK_BYTES, line_cap: LINE_CAP_BYTES, grace: KILL_GRACE, download_cap: DOWNLOAD_CAP_BYTES }
    }
}

/// One display line before cleaning.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SplitLine {
    bytes: Vec<u8>,
    /// longer than the cap; the rest of the line was dropped
    truncated: bool,
}

/// Bytes → display lines. `\n` ends a line (`\r\n` too); a bare `\r` starts the line over, so a
/// progress bar collapses to its last state. Memory is bounded by the line cap, whatever comes in.
#[derive(Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
struct LineSplitter {
    cap: usize,
    cur: Vec<u8>,
    truncated: bool,
    pending_cr: bool,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl LineSplitter {
    fn new(cap: usize) -> LineSplitter {
        LineSplitter { cap, cur: Vec::new(), truncated: false, pending_cr: false }
    }

    fn feed(&mut self, mut buf: &[u8], out: &mut Vec<SplitLine>) {
        while let Some(&first) = buf.first() {
            if self.pending_cr {
                match first {
                    b'\n' => {
                        self.pending_cr = false;
                        self.emit(out);
                        buf = &buf[1..];
                        continue;
                    }
                    b'\r' => {
                        buf = &buf[1..];
                        continue;
                    }
                    _ => {
                        self.pending_cr = false;
                        self.cur.clear();
                        self.truncated = false;
                    }
                }
            }
            match buf.iter().position(|&b| b == b'\n' || b == b'\r') {
                Some(i) => {
                    self.append(&buf[..i]);
                    if buf[i] == b'\n' {
                        self.emit(out);
                    } else {
                        self.pending_cr = true;
                    }
                    buf = &buf[i + 1..];
                }
                None => {
                    self.append(buf);
                    break;
                }
            }
        }
    }

    /// End of stream: the unterminated last line, if any.
    fn finish(&mut self, out: &mut Vec<SplitLine>) {
        self.pending_cr = false;
        if !self.cur.is_empty() || self.truncated {
            self.emit(out);
        }
    }

    fn append(&mut self, s: &[u8]) {
        let n = self.cap.saturating_sub(self.cur.len()).min(s.len());
        self.cur.extend_from_slice(&s[..n]);
        if n < s.len() {
            self.truncated = true;
        }
    }

    fn emit(&mut self, out: &mut Vec<SplitLine>) {
        out.push(SplitLine { bytes: std::mem::take(&mut self.cur), truncated: std::mem::replace(&mut self.truncated, false) });
    }
}

/// `live` plus the ring: where display lines and beskar's own notices go.
#[cfg_attr(not(unix), allow(dead_code))]
struct LaneSink {
    live: Mutex<Option<BufWriter<File>>>,
    ring: Arc<OutputRing>,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl LaneSink {
    fn lines(&self, texts: Vec<String>, err: bool) {
        if texts.is_empty() {
            return;
        }
        {
            let mut live = self.live.lock();
            if let Some(w) = live.as_mut() {
                let ok = texts.iter().try_for_each(|t| w.write_all(t.as_bytes()).and_then(|_| w.write_all(b"\n"))).and_then(|_| w.flush());
                if let Err(e) = ok {
                    tracing::warn!("live file write failed, the pane stops updating: {}", e);
                    *live = None;
                }
            }
        }
        for text in texts {
            self.ring.push(Line { text, err });
        }
    }

    /// beskar's own line (trusted text, not cleaned), shown as stderr.
    fn notice(&self, text: &str) {
        tracing::info!("lane notice: {}", text);
        self.lines(vec![format!("beskar: {}", text)], true);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
enum Keep {
    Head,
    Tail,
}

/// What one pump kept.
#[derive(Debug, Default)]
#[cfg_attr(not(unix), allow(dead_code))]
struct PumpOut {
    kept: Vec<u8>,
    total: u64,
    dropped: u64,
}

/// One stream's sink: raw file (capped), head or tail, display lines.
#[cfg_attr(not(unix), allow(dead_code))]
struct Pump {
    name: &'static str,
    raw: Option<File>,
    raw_cap: u64,
    written: u64,
    keep: Keep,
    keep_cap: usize,
    out: PumpOut,
    split: LineSplitter,
    display: Arc<LaneSink>,
    err: bool,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl Pump {
    fn chunk(&mut self, buf: &[u8]) {
        self.out.total += buf.len() as u64;
        let room = self.raw_cap.saturating_sub(self.written);
        let n = (room.min(buf.len() as u64)) as usize;
        if let Some(f) = self.raw.as_mut() {
            if n > 0 {
                match f.write_all(&buf[..n]) {
                    Ok(()) => self.written += n as u64,
                    Err(e) => {
                        self.raw = None;
                        self.display.notice(&format!("could not write `{}` ({}); the rest of {} is not kept", self.name, e, self.name));
                    }
                }
            }
        }
        if n < buf.len() {
            if self.out.dropped == 0 {
                self.display.notice(&format!("{} passed the {} cap; the rest is not kept in `{}`", self.stream(), human(self.raw_cap), self.name));
            }
            self.out.dropped += (buf.len() - n) as u64;
        }
        match self.keep {
            Keep::Head => {
                let take = self.keep_cap.saturating_sub(self.out.kept.len()).min(buf.len());
                self.out.kept.extend_from_slice(&buf[..take]);
            }
            Keep::Tail => {
                self.out.kept.extend_from_slice(buf);
                if self.out.kept.len() > self.keep_cap.saturating_mul(2).max(READ_CHUNK_BYTES) {
                    let cut = self.out.kept.len() - self.keep_cap;
                    self.out.kept.drain(..cut);
                }
            }
        }
        let mut lines = Vec::new();
        self.split.feed(buf, &mut lines);
        self.display.lines(lines.into_iter().map(display_text).collect(), self.err);
    }

    fn finish(mut self) -> PumpOut {
        let mut lines = Vec::new();
        self.split.finish(&mut lines);
        self.display.lines(lines.into_iter().map(display_text).collect(), self.err);
        if self.keep == Keep::Tail && self.out.kept.len() > self.keep_cap {
            let cut = self.out.kept.len() - self.keep_cap;
            self.out.kept.drain(..cut);
        }
        if self.out.dropped > 0 {
            tracing::warn!("{}: {} bytes over the cap were not kept", self.name, self.out.dropped);
            self.display.notice(&format!("{} bytes of {} were not kept (cap {})", self.out.dropped, self.stream(), human(self.raw_cap)));
        }
        self.out
    }

    fn stream(&self) -> &'static str {
        if self.err {
            "stderr"
        } else {
            "stdout"
        }
    }
}

/// `256 MiB`, `64 KiB`, `1000 bytes`.
fn human(n: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    if n >= MIB && n.is_multiple_of(MIB) {
        format!("{} MiB", n / MIB)
    } else if n >= KIB && n.is_multiple_of(KIB) {
        format!("{} KiB", n / KIB)
    } else {
        format!("{} bytes", n)
    }
}

fn display_text(l: SplitLine) -> String {
    let mut t = clean_keep_sgr(&l.bytes);
    if l.truncated {
        t.push('…');
    }
    t
}

/// Read `r` in chunks into `p` until EOF or `stop`.
#[cfg_attr(not(unix), allow(dead_code))]
async fn pump<R: tokio::io::AsyncRead + Unpin>(mut r: R, mut p: Pump, chunk: usize, stop: CancellationToken) -> PumpOut {
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0u8; chunk.max(1)];
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            res = r.read(&mut buf) => match res {
                Ok(0) => break,
                Ok(n) => p.chunk(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    p.display.notice(&format!("reading {} failed: {}", p.stream(), e));
                    break;
                }
            },
        }
    }
    p.finish()
}

// ---------------------------------------------------------------------------------------------
// Files, ownership, credentials
// ---------------------------------------------------------------------------------------------

/// A `Captured` for a run that never started; the reason goes to `err` and `stderr_tail`.
pub(crate) fn failed(spec: &SpawnSpec, why: String) -> Captured {
    tracing::warn!("lane run {} did not start: {}", spec.lane_run_id, why);
    if spec.dir.root.is_dir() {
        let _ = std::fs::write(spec.dir.err(), format!("{}\n", why));
    }
    Captured {
        exit: None,
        status: ExitStatusKind::SpawnFailed,
        stdout_path: spec.dir.out(),
        stderr_path: spec.dir.err(),
        stdout_head: Vec::new(),
        stderr_tail: why.into_bytes(),
        artifact_path: None,
    }
}

/// The first `artifact.*` regular file in the lane dir (never a symlink).
#[cfg_attr(not(unix), allow(dead_code))]
fn find_artifact(dir: &LaneDir) -> Option<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(&dir.root)
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("artifact.")))
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .collect();
    found.sort();
    found.into_iter().next()
}

/// Remove `artifact.*` left by an earlier attempt of this lane run.
#[cfg_attr(not(unix), allow(dead_code))]
fn remove_stale_artifacts(dir: &LaneDir) {
    let Ok(rd) = std::fs::read_dir(&dir.root) else { return };
    for e in rd.flatten() {
        if e.file_name().to_str().is_some_and(|n| n.starts_with("artifact.")) && e.file_type().is_ok_and(|t| !t.is_dir()) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Whom lane dirs belong to: the sudo invoker when beskar runs as root, else nobody in particular.
fn lane_owner() -> Option<(u32, u32)> {
    if !crate::sys::is_root() {
        return None;
    }
    invoker().ok().flatten().map(|i| (i.uid, i.gid))
}

/// `SUDO_UID`/`SUDO_GID` and the passwd entry, read once.
fn invoker() -> Result<Option<crate::sys::Invoker>, String> {
    static INVOKER: std::sync::OnceLock<Result<Option<crate::sys::Invoker>, String>> = std::sync::OnceLock::new();
    INVOKER.get_or_init(crate::sys::invoking_user).clone()
}

/// Whom a lane runs as: nobody to drop to unless beskar is root and was started through sudo,
/// and never for `needs_root` lanes.
#[cfg_attr(not(unix), allow(dead_code))]
fn drop_target(keep_root: bool) -> Result<Option<crate::sys::Invoker>, String> {
    if keep_root || !crate::sys::is_root() {
        return Ok(None);
    }
    invoker()
}

#[cfg(unix)]
fn make_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        r => r,
    }
}

#[cfg(not(unix))]
fn make_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(unix)]
fn restrict_dir(dir: &Path, owner: Option<(u32, u32)>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::lchown(dir, Some(uid), Some(gid))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_dir(_dir: &Path, _owner: Option<(u32, u32)>) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn create_file(path: &Path, truncate: bool, mode: u32) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(truncate)
        .append(!truncate)
        .mode(mode)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
fn create_file(path: &Path, truncate: bool, _mode: u32) -> io::Result<File> {
    std::fs::OpenOptions::new().write(true).create(true).truncate(truncate).append(!truncate).open(path)
}

/// Enforce `mode` (the umask may have narrowed it) and the owner.
#[cfg(unix)]
fn give_file(path: &Path, mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn give_file(_path: &Path, _mode: u32, _owner: Option<(u32, u32)>) -> io::Result<()> {
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Unix: spawn, wait, cancel, clean up
// ---------------------------------------------------------------------------------------------

#[cfg(unix)]
mod unix {
    use super::*;
    use crate::sys::{self, Invoker, ProcInfo, Sig};
    use process_wrap::tokio::{ChildWrapper, CommandWrap, CommandWrapper, KillOnDrop, ProcessGroup};
    use std::collections::BTreeSet;
    use std::process::{ExitStatus, Stdio};
    use std::time::Instant;

    /// How often the wind-down checks whether the lane is gone.
    const POLL: Duration = Duration::from_millis(50);

    /// The pre-exec half of the spawner: see [`sys::lane_child_setup`].
    #[derive(Debug)]
    struct LaneSetup {
        drop_to: Option<(u32, u32)>,
        parent: i32,
    }

    impl CommandWrapper for LaneSetup {
        fn pre_spawn(&mut self, command: &mut tokio::process::Command, _core: &CommandWrap) -> io::Result<()> {
            let (drop_to, parent) = (self.drop_to, self.parent);
            // SAFETY: the closure runs between fork and exec and only makes async-signal-safe
            // system calls (setgroups/setgid/setuid/prctl/getppid); it does not allocate.
            unsafe {
                command.pre_exec(move || sys::lane_child_setup(drop_to, parent));
            }
            Ok(())
        }
    }

    /// The command for one lane process, wrapped (group, kill-on-drop, pre-exec setup).
    pub(super) fn command(spec: &SpawnSpec, argv: &[String], invoker: Option<&Invoker>) -> CommandWrap {
        let mut cmd = tokio::process::Command::new(&argv[0]);
        cmd.args(&argv[1..]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(inv) = invoker {
            if let Some(home) = &inv.home {
                cmd.env("HOME", home);
            }
            if let Some(name) = &inv.name {
                cmd.env("USER", name).env("LOGNAME", name);
            }
        }
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        // Last, so nothing in `spec.env` can pose as another lane.
        cmd.env(ENV_ENGAGEMENT, spec.engagement.to_string()).env(ENV_LANE_RUN, spec.lane_run_id.to_string());
        if let Some(cwd) = spec.work_dir() {
            cmd.current_dir(cwd);
        }
        let mut wrap = CommandWrap::from(cmd);
        wrap.wrap(ProcessGroup::leader())
            .wrap(KillOnDrop)
            .wrap(LaneSetup { drop_to: invoker.map(|i| (i.uid, i.gid)), parent: sys::my_pid() });
        wrap
    }

    /// beskar is the subreaper of its lanes. The hunt sets it at start; this makes sure.
    fn ensure_subreaper() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            if let Err(e) = sys::become_subreaper() {
                tracing::warn!("PR_SET_CHILD_SUBREAPER failed: {}; setsid'd tools may escape cleanup", e);
            }
        });
    }

    /// Everything of one lane run (module docs): its group, children of ours carrying its marker,
    /// and the descendants of both. Never beskar itself, never pid 0/1.
    #[derive(Clone, Copy, Debug)]
    pub(super) struct LaneProcs {
        pub pgid: i32,
        pub engagement: i64,
        pub lane_run_id: i64,
    }

    impl LaneProcs {
        pub fn targets(&self) -> Vec<ProcInfo> {
            let groups: BTreeSet<i32> = [self.pgid].into();
            let lanes: BTreeSet<(i64, i64)> = [(self.engagement, self.lane_run_id)].into();
            crate::exec::procs::owned_targets(&sys::proc_table(), &groups, &lanes)
        }

        /// `sig` to the group and to every target outside it (each pid re-verified).
        pub fn signal(&self, targets: &[ProcInfo], sig: Sig) {
            let _ = sys::signal_group(self.pgid, Some(sig));
            for t in targets.iter().filter(|t| t.pgid != self.pgid) {
                let _ = sys::signal_pid(t.pid, t.start, Some(sig));
            }
        }

        /// Reap what re-parented to us. The leader is reaped by its tokio child, so the group
        /// sweep runs only once that happened.
        pub fn reap(&self, seen: &BTreeSet<(i32, u64)>, leader_reaped: bool) {
            if leader_reaped {
                sys::reap_group(self.pgid);
            }
            let me = sys::my_pid();
            for &(pid, start) in seen {
                if pid == self.pgid {
                    continue;
                }
                if sys::proc_info(pid).is_some_and(|p| p.start == start && p.ppid == me && !p.alive()) {
                    sys::reap_pid(pid);
                }
            }
        }
    }

    /// Kills the lane if `run` is dropped mid-flight (e.g. its task is aborted).
    struct RunGuard {
        lane: LaneProcs,
        procs: Arc<ProcRegistry>,
        stop: CancellationToken,
        armed: bool,
    }

    impl Drop for RunGuard {
        fn drop(&mut self) {
            self.stop.cancel();
            if !self.armed {
                return;
            }
            let mut seen = BTreeSet::new();
            for _ in 0..3 {
                let t = self.lane.targets();
                if t.is_empty() {
                    break;
                }
                seen.extend(t.iter().map(|p| (p.pid, p.start)));
                self.lane.signal(&t, Sig::SIGKILL);
                std::thread::sleep(Duration::from_millis(10));
            }
            self.lane.reap(&seen, false);
            self.procs.unregister(self.lane.pgid);
        }
    }

    /// TERM → wait for the lane to go (up to `grace`) → KILL → status of the leader.
    async fn wind_down(
        lane: &LaneProcs,
        child: &mut Box<dyn ChildWrapper>,
        mut status: Option<ExitStatus>,
        grace: Duration,
        display: &LaneSink,
        seen: &mut BTreeSet<(i32, u64)>,
    ) -> Option<ExitStatus> {
        let targets = lane.targets();
        if status.is_some() && targets.is_empty() {
            return status;
        }
        seen.extend(targets.iter().map(|p| (p.pid, p.start)));
        lane.signal(&targets, Sig::SIGTERM);
        let deadline = Instant::now() + grace;
        loop {
            if status.is_none() {
                if let Ok(Some(st)) = child.inner_mut().try_wait() {
                    status = Some(st);
                }
            }
            let left = lane.targets();
            seen.extend(left.iter().map(|p| (p.pid, p.start)));
            if status.is_some() && left.is_empty() {
                return status;
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(POLL).await;
        }
        display.notice(&format!("still running {:.0} s after SIGTERM: SIGKILL", grace.as_secs_f64()));
        for _ in 0..4 {
            let left = lane.targets();
            if left.is_empty() {
                break;
            }
            seen.extend(left.iter().map(|p| (p.pid, p.start)));
            lane.signal(&left, Sig::SIGKILL);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if status.is_none() {
            status = tokio::time::timeout(grace, child.inner_mut().wait()).await.ok().and_then(Result::ok);
        }
        status
    }

    /// Is `bwrap` installed and working for this user? Probed once per process.
    async fn bwrap(dir: &Path, home: Option<&Path>, invoker: Option<&Invoker>) -> Option<PathBuf> {
        static BWRAP: tokio::sync::OnceCell<Option<PathBuf>> = tokio::sync::OnceCell::const_new();
        BWRAP
            .get_or_init(|| async {
                let path = std::env::var_os("PATH")
                    .map(|p| std::env::split_paths(&p).map(|d| d.join("bwrap")).collect::<Vec<_>>())
                    .unwrap_or_default()
                    .into_iter()
                    .find(|p| is_executable(p))?;
                let argv = sandbox_argv(&path, &["true".to_string()], dir, dir, home)?;
                let mut cmd = tokio::process::Command::new(&argv[0]);
                cmd.args(&argv[1..]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
                let drop_to = invoker.map(|i| (i.uid, i.gid));
                let parent = sys::my_pid();
                // SAFETY: as in `LaneSetup`: async-signal-safe system calls only.
                unsafe {
                    cmd.pre_exec(move || sys::lane_child_setup(drop_to, parent));
                }
                let ok = match cmd.spawn() {
                    Ok(mut c) => matches!(tokio::time::timeout(Duration::from_secs(10), c.wait()).await, Ok(Ok(st)) if st.success()),
                    Err(_) => false,
                };
                if ok {
                    Some(path)
                } else {
                    tracing::warn!("bwrap is installed but does not work here; fetch lanes run unsandboxed");
                    None
                }
            })
            .await
            .clone()
    }

    fn is_executable(p: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }

    /// Whether `bwrap` sandboxes fetch-class lanes in this process (for `beskar doctor`).
    pub async fn sandbox_available(dir: &Path) -> bool {
        let inv = drop_target(false).ok().flatten();
        let home = home_for(inv.as_ref());
        bwrap(dir, home.as_deref(), inv.as_ref()).await.is_some()
    }

    fn home_for(invoker: Option<&Invoker>) -> Option<PathBuf> {
        match invoker {
            Some(i) => i.home.clone(),
            None => std::env::var_os("HOME").map(PathBuf::from),
        }
        .filter(|h| h.is_absolute() && h.is_dir())
    }

    enum Why {
        Exit,
        Cancel,
        Timeout,
        TooBig,
    }

    /// Returns once the files under `dir` hold more than `cap` bytes.
    async fn grown_past(dir: PathBuf, cap: u64) {
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let d = dir.clone();
            if tokio::task::spawn_blocking(move || bytes_under(&d, cap) > cap).await.unwrap_or(false) {
                return;
            }
        }
    }

    /// Bytes on disk under `dir`, links not followed; stops counting past `cap`.
    fn bytes_under(dir: &Path, cap: u64) -> u64 {
        use std::os::unix::fs::MetadataExt;
        let (mut n, mut dirs) = (0u64, vec![dir.to_path_buf()]);
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let Ok(m) = e.metadata() else { continue };
                n = n.saturating_add(m.blocks().saturating_mul(512));
                if n > cap {
                    return n;
                }
                if m.is_dir() {
                    dirs.push(e.path());
                }
            }
        }
        n
    }

    pub(super) async fn run_with(
        spec: SpawnSpec,
        ring: Arc<OutputRing>,
        procs: Arc<ProcRegistry>,
        cancel: CancellationToken,
        lim: Limits,
        creds: Result<Option<Invoker>, String>,
    ) -> Captured {
        if spec.argv.first().is_none_or(|a| a.is_empty()) {
            return failed(&spec, "empty argv".into());
        }
        if cancel.is_cancelled() {
            return Captured {
                exit: None,
                status: ExitStatusKind::Cancelled,
                stdout_path: spec.dir.out(),
                stderr_path: spec.dir.err(),
                stdout_head: Vec::new(),
                stderr_tail: Vec::new(),
                artifact_path: None,
            };
        }
        let invoker = match creds {
            Ok(i) => i,
            Err(e) => return failed(&spec, format!("cannot drop privileges: {}", e)),
        };
        if let Err(e) = spec.dir.prepare() {
            return failed(&spec, format!("lane dir {}: {}", spec.dir.root.display(), e));
        }
        remove_stale_artifacts(&spec.dir);
        let owner = lane_owner();
        let open = |path: PathBuf, truncate: bool, mode: u32| -> io::Result<File> {
            let f = create_file(&path, truncate, mode)?;
            give_file(&path, mode, owner)?;
            Ok(f)
        };
        let (out_f, err_f, live_f) = match (open(spec.dir.out(), true, 0o600), open(spec.dir.err(), true, 0o600), open(spec.dir.live(), false, 0o644)) {
            (Ok(o), Ok(e), Ok(l)) => (o, e, l),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return failed(&spec, format!("lane dir {}: {}", spec.dir.root.display(), e)),
        };
        let display = Arc::new(LaneSink { live: Mutex::new(Some(BufWriter::new(live_f))), ring });
        ensure_subreaper();

        let mut argv = spec.argv.clone();
        if spec.is_fetch_class() {
            let home = home_for(invoker.as_ref());
            let cwd = spec.work_dir().unwrap_or(&spec.dir.root);
            match bwrap(&spec.dir.root, home.as_deref(), invoker.as_ref()).await {
                Some(bw) => match sandbox_argv(&bw, &argv, &spec.dir.root, cwd, home.as_deref()) {
                    Some(wrapped) => argv = wrapped,
                    None => display.notice("lane dir path is not UTF-8; running without the bwrap sandbox"),
                },
                None => display.notice("bwrap unavailable; fetch lane runs without a sandbox (only loot_scan contains it)"),
            }
        }

        let mut child = match command(&spec, &argv, invoker.as_ref()).spawn() {
            Ok(c) => c,
            Err(e) => return failed(&spec, format!("{}: {}", spec.argv[0], e)),
        };
        let Some(pid) = child.id().and_then(|p| i32::try_from(p).ok()) else {
            return failed(&spec, "spawned process has no pid".into());
        };
        let lane = LaneProcs { pgid: pid, engagement: spec.engagement, lane_run_id: spec.lane_run_id };
        procs.register_lane(lane.pgid, lane.engagement, lane.lane_run_id);
        // the argv for the pane, and a heartbeat while the process runs. The beat task
        // ends with this run (also when the run is aborted: the drop guard cancels it), and with
        // the hunt, so a pane can tell a dead hunt from a quiet lane.
        if let Err(e) = spec.dir.write_argv(&spec.argv) {
            tracing::debug!(error = %e, "argv.json for lane run {}", spec.lane_run_id);
        }
        let beat = CancellationToken::new();
        let _beat_guard = beat.clone().drop_guard();
        {
            let (dir, beat) = (spec.dir.clone(), beat.clone());
            tokio::spawn(async move {
                loop {
                    let _ = dir.beat();
                    tokio::select! {
                        _ = beat.cancelled() => break,
                        _ = tokio::time::sleep(HEARTBEAT_EVERY) => {}
                    }
                }
            });
        }
        let stop = CancellationToken::new();
        let mut guard = RunGuard { lane, procs: procs.clone(), stop: stop.clone(), armed: true };

        let mk = |name, raw, keep, err| Pump {
            name,
            raw: Some(raw),
            raw_cap: lim.raw_cap,
            written: 0,
            keep,
            keep_cap: lim.keep,
            out: PumpOut::default(),
            split: LineSplitter::new(lim.line_cap),
            display: display.clone(),
            err,
        };
        let mut handles = [
            child.stdout().take().map(|r| tokio::spawn(pump(r, mk("out", out_f, Keep::Head, false), lim.chunk, stop.clone()))),
            child.stderr().take().map(|r| tokio::spawn(pump(r, mk("err", err_f, Keep::Tail, true), lim.chunk, stop.clone()))),
        ];

        let (why, status) = {
            let wait = child.inner_mut().wait();
            tokio::select! {
                biased;
                st = wait => (Why::Exit, st.ok()),
                _ = cancel.cancelled() => (Why::Cancel, None),
                _ = tokio::time::sleep(spec.timeout) => (Why::Timeout, None),
                _ = grown_past(spec.dir.files(), lim.download_cap), if spec.sandbox => (Why::TooBig, None),
            }
        };
        match why {
            Why::Exit => {}
            Why::Cancel => display.notice("cancelled: SIGTERM to the lane's processes"),
            Why::TooBig => display.notice(&format!("downloaded more than {}: SIGTERM to the lane's processes", human(lim.download_cap))),
            Why::Timeout => display.notice(&format!("timed out after {} s: SIGTERM to the lane's processes", spec.timeout.as_secs())),
        }
        let mut seen = BTreeSet::new();
        let status = wind_down(&lane, &mut child, status, lim.grace, &display, &mut seen).await;
        lane.reap(&seen, status.is_some());
        // Killed processes turn into zombies a moment later; a few short rounds to reap them.
        let me = sys::my_pid();
        for _ in 0..10 {
            let waiting = seen
                .iter()
                .any(|&(p, s)| p != lane.pgid && sys::proc_info(p).is_some_and(|i| i.start == s && i.ppid == me));
            if !waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            lane.reap(&seen, status.is_some());
        }

        // Output already in the pipes is still read; a writer we could not attribute can't hang us.
        let mut outs: [Option<PumpOut>; 2] = [None, None];
        let drained = tokio::time::timeout(lim.grace, async {
            for (h, o) in handles.iter_mut().zip(outs.iter_mut()) {
                if let Some(h) = h {
                    *o = Some(h.await.unwrap_or_default());
                }
            }
        })
        .await;
        if drained.is_err() {
            display.notice("output pipes still open after the lane ended (a process escaped); stopped reading");
            stop.cancel();
        }
        for (h, o) in handles.iter_mut().zip(outs.iter_mut()) {
            if let (None, Some(h)) = (o.as_ref(), h) {
                *o = Some(h.await.unwrap_or_default());
            }
        }
        let [out, err] = outs.map(Option::unwrap_or_default);
        procs.unregister(lane.pgid);
        guard.armed = false;
        drop(guard);

        let code = status.and_then(|s| s.code());
        let kind = match why {
            Why::Cancel => ExitStatusKind::Cancelled,
            Why::Timeout => ExitStatusKind::TimedOut,
            Why::TooBig => ExitStatusKind::TooBig,
            Why::Exit if code.is_some() => ExitStatusKind::Exited,
            Why::Exit => {
                use std::os::unix::process::ExitStatusExt;
                match status.and_then(|s| s.signal()) {
                    Some(sig) => display.notice(&format!("killed by signal {}", sig)),
                    None => display.notice("lost the exit status"),
                }
                ExitStatusKind::Signaled
            }
        };
        Captured {
            exit: code,
            status: kind,
            stdout_path: spec.dir.out(),
            stderr_path: spec.dir.err(),
            stdout_head: out.kept,
            stderr_tail: err.kept,
            artifact_path: find_artifact(&spec.dir),
        }
    }
}

#[cfg(unix)]
pub use unix::sandbox_available;

#[cfg(test)]
mod tests {
    use super::*;

    fn split(chunks: &[&[u8]], cap: usize) -> Vec<(String, bool)> {
        let mut s = LineSplitter::new(cap);
        let mut out = Vec::new();
        for c in chunks {
            s.feed(c, &mut out);
        }
        s.finish(&mut out);
        out.into_iter().map(|l| (String::from_utf8_lossy(&l.bytes).into_owned(), l.truncated)).collect()
    }

    fn texts(chunks: &[&[u8]], cap: usize) -> Vec<String> {
        split(chunks, cap).into_iter().map(|(t, _)| t).collect()
    }

    #[test]
    fn splitter_lines_crlf_and_progress() {
        assert_eq!(texts(&[b"a\nb\r\nc"], 64), ["a", "b", "c"]);
        assert_eq!(texts(&[b"10%\r20%\r100%\ndone\n"], 64), ["100%", "done"], "a bare \\r overwrites");
        assert_eq!(texts(&[b"abc\r\r\n"], 64), ["abc"], "\\r\\r\\n still ends the line");
        assert_eq!(texts(&[b"progress 9%\r"], 64), ["progress 9%"], "trailing \\r at EOF keeps the segment");
        assert_eq!(texts(&[b"\n\n"], 64), ["", ""], "empty lines are lines");
        assert!(texts(&[b""], 64).is_empty());
        assert!(texts(&[b"\r"], 64).is_empty());
    }

    #[test]
    fn splitter_is_chunk_boundary_independent() {
        let input: &[u8] = b"one\r\ntwo\rTWO\nthree\r\r\nfour\x1b[31m red\n\xff\xfe raw\r";
        let whole = split(&[input], 8);
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(split(&bytes, 8), whole);
        let threes: Vec<&[u8]> = input.chunks(3).collect();
        assert_eq!(split(&threes, 8), whole);
        assert_eq!(whole.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>()[..3], ["one", "TWO", "three"]);
    }

    #[test]
    fn splitter_caps_long_lines() {
        let long = vec![b'x'; 100];
        let got = split(&[&long, b"\nshort\n"], 16);
        assert_eq!(got, vec![("x".repeat(16), true), ("short".into(), false)]);
        // a capped segment overwritten by \r is not reported as truncated
        assert_eq!(split(&[&long, b"\rok\n"], 16), vec![("ok".into(), false)]);
        // never-terminated output stays bounded
        let mut s = LineSplitter::new(16);
        let mut out = Vec::new();
        for _ in 0..1000 {
            s.feed(&long, &mut out);
        }
        assert!(out.is_empty() && s.cur.len() == 16);
    }

    #[test]
    fn invalid_utf8_survives_splitting() {
        let got = split(&[b"\xff\xfe ok\n"], 64);
        assert_eq!(got.len(), 1);
        assert!(got[0].0.ends_with(" ok"));
    }

    /// Unix paths (`/home/k` is not absolute on Windows); bwrap is Linux-only anyway.
    #[cfg(unix)]
    #[test]
    fn sandbox_argv_binds_only_the_lane_dir_writable() {
        let argv = vec!["wget".to_string(), "-P".into(), "/d/loot/1/2/files".into(), "ftp://x/".into()];
        let got = sandbox_argv(Path::new("/usr/bin/bwrap"), &argv, Path::new("/d/loot/1/2"), Path::new("/d/loot/1/2"), Some(Path::new("/home/k")))
            .expect("utf-8");
        let joined = got.join(" ");
        assert!(joined.starts_with("/usr/bin/bwrap --die-with-parent --ro-bind / / --dev-bind /dev /dev --tmpfs /tmp"));
        assert!(joined.contains("--overlay-src /home/k --tmp-overlay /home/k --bind /d/loot/1/2 /d/loot/1/2 --chdir /d/loot/1/2 -- wget"));
        let dd = got.iter().position(|a| a == "--").expect("--");
        assert_eq!(&got[dd + 1..], &argv[..], "the tool argv is passed through untouched");
        // the lane dir inside home still gets its own writable bind, after the overlay
        let inside = sandbox_argv(Path::new("/usr/bin/bwrap"), &argv, Path::new("/home/k/.local/share/beskar/loot/1/2"), Path::new("/home/k/.local/share/beskar/loot/1/2"), Some(Path::new("/home/k")))
            .expect("utf-8")
            .join(" ");
        let (ov, bind) = (inside.find("--tmp-overlay").expect("overlay"), inside.find("--bind ").expect("bind"));
        assert!(ov < bind);
        // no overlay for a missing or root home
        let none = sandbox_argv(Path::new("/usr/bin/bwrap"), &argv, Path::new("/d/x"), Path::new("/d/x"), Some(Path::new("/"))).unwrap();
        assert!(!none.iter().any(|a| a == "--tmp-overlay"));
    }

    /// Fetch-class is the explicit flag, never inferred from `cwd`.
    #[test]
    fn fetch_class_is_the_sandbox_flag() {
        let dir = LaneDir::new(Path::new("/d"), 1, 2);
        let mut spec = SpawnSpec { argv: vec!["x".into()], engagement: 1, lane_run_id: 2, dir: dir.clone(), keep_root: false, sandbox: false, cwd: None, env: vec![], timeout: Duration::from_secs(1) };
        assert!(!spec.is_fetch_class());
        assert_eq!(spec.work_dir(), None);
        spec.cwd = Some(dir.root.clone());
        assert!(!spec.is_fetch_class(), "cwd = lane dir alone is not fetch-class any more");
        assert_eq!(spec.work_dir(), Some(dir.root.as_path()));
        spec.cwd = None;
        spec.sandbox = true;
        assert!(spec.is_fetch_class());
        assert_eq!(spec.work_dir(), Some(dir.root.as_path()), "a fetch lane runs in its lane dir");
        spec.cwd = Some(dir.files());
        assert!(spec.is_fetch_class());
        assert_eq!(spec.work_dir(), Some(dir.files().as_path()));
    }

    /// `run` is spawned into a `JoinSet`, so its future must be `Send`.
    #[test]
    fn run_future_is_send() {
        fn is_send<T: Send>(_: &T) {}
        let dir = LaneDir::new(Path::new("/nonexistent"), 1, 1);
        let spec = SpawnSpec { argv: vec!["true".into()], engagement: 1, lane_run_id: 1, dir, keep_root: false, sandbox: false, cwd: None, env: vec![], timeout: Duration::from_secs(1) };
        let fut = run(spec, crate::event::RingHub::new().ring(1), Arc::new(ProcRegistry::new()), CancellationToken::new());
        is_send(&fut);
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human(256 * 1024 * 1024), "256 MiB");
        assert_eq!(human(64 * 1024), "64 KiB");
        assert_eq!(human(1000), "1000 bytes");
    }

    /// Real processes, so Linux only. Every test uses its own engagement ids
    /// and signals only what it spawned.
    #[cfg(unix)]
    mod unix_runs {
        use super::super::*;
        use crate::event::RingHub;
        use crate::sys::{self, ProcInfo};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::time::Instant;

        /// Other tests in this binary swap `PATH`/`HOME` process-wide (tools::tests); the tools
        /// these tests run must not depend on that race.
        const TEST_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

        /// Engagement ids no real hunt uses, unique per test process and per test.
        fn eng(n: i64) -> i64 {
            9_000_000_000 + i64::from(sys::my_pid()) * 100 + n
        }

        fn spec(data: &Path, engagement: i64, lane: i64, argv: &[&str]) -> SpawnSpec {
            SpawnSpec {
                argv: argv.iter().map(|s| s.to_string()).collect(),
                engagement,
                lane_run_id: lane,
                dir: LaneDir::new(data, engagement, lane),
                keep_root: false,
                sandbox: false,
                cwd: None,
                env: vec![("PATH".into(), TEST_PATH.into())],
                timeout: Duration::from_secs(60),
            }
        }

        async fn go(spec: SpawnSpec) -> Captured {
            run(spec, RingHub::new().ring(1), Arc::new(ProcRegistry::new()), CancellationToken::new()).await
        }

        fn read(p: &Path) -> Vec<u8> {
            std::fs::read(p).unwrap_or_default()
        }

        fn live_lines(s: &SpawnSpec) -> usize {
            read(&s.dir.live()).iter().filter(|&&b| b == b'\n').count()
        }

        fn live_text(s: &SpawnSpec) -> String {
            String::from_utf8_lossy(&read(&s.dir.live())).into_owned()
        }

        fn mode(p: &Path) -> u32 {
            std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777
        }

        /// Live (non-zombie) processes carrying `BESKAR_ENGAGEMENT=<engagement>`.
        fn marked(engagement: i64) -> Vec<ProcInfo> {
            let want = engagement.to_string();
            sys::proc_table()
                .into_iter()
                .filter(|p| p.alive() && sys::proc_env_var(p.pid, ENV_ENGAGEMENT).as_deref() == Some(want.as_str()))
                .collect()
        }

        /// Fully gone: not running and not a zombie either (reaped), or the pid now names another process.
        fn gone(p: &ProcInfo) -> bool {
            sys::proc_info(p.pid).is_none_or(|now| now.start != p.start)
        }

        async fn wait_for(mut f: impl FnMut() -> bool) -> bool {
            for _ in 0..200 {
                if f() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            f()
        }

        #[tokio::test]
        async fn exit_code_streams_and_files() {
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(1), 1, &["sh", "-c", "echo hi; echo oops >&2; exit 3"]);
            let ring = RingHub::new().ring(1);
            let cap = run(s.clone(), ring.clone(), Arc::new(ProcRegistry::new()), CancellationToken::new()).await;
            let (gen, lines) = ring.snapshot(0);
            assert_eq!(gen, 2, "one ring line per output line");
            let mut errs: Vec<bool> = lines.iter().map(|l| l.err).collect();
            errs.sort();
            assert_eq!(errs, [false, true], "stdout and stderr lines are told apart");
            assert_eq!((cap.status, cap.exit), (ExitStatusKind::Exited, Some(3)));
            assert_eq!(read(&s.dir.out()), b"hi\n");
            assert_eq!(read(&s.dir.err()), b"oops\n");
            assert_eq!(cap.stdout_head, b"hi\n");
            assert_eq!(cap.stderr_tail, b"oops\n");
            assert_eq!((cap.stdout_path, cap.stderr_path), (s.dir.out(), s.dir.err()));
            assert_eq!(live_lines(&s), 2);
            assert_eq!(cap.artifact_path, None);
            assert_eq!(mode(&s.dir.root), 0o700);
            assert_eq!(mode(&s.dir.files()), 0o700);
            assert_eq!(mode(&s.dir.live()), 0o644);
            assert_eq!(mode(&s.dir.out()), 0o600);
            assert!(marked(eng(1)).is_empty());
        }

        /// The argv is recorded at spawn and the heartbeat renewed while the process
        /// runs; it stops with the run, so the last beat dates the end.
        #[tokio::test]
        async fn argv_and_heartbeat_while_the_process_runs() {
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(40), 40, &["sleep", "3"]);
            let dir = s.dir.clone();
            let t0 = unix_now();
            let task = tokio::spawn(go(s.clone()));
            let mut beats = std::collections::BTreeSet::new();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !task.is_finished() && Instant::now() < deadline {
                if let Some(b) = dir.read_heartbeat() {
                    beats.insert(b);
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let cap = task.await.unwrap();
            assert_eq!((cap.status, cap.exit), (ExitStatusKind::Exited, Some(0)));
            assert_eq!(dir.read_argv(), Some(vec!["sleep".to_string(), "3".to_string()]));
            assert!(beats.len() >= 2, "renewed while running: {:?}", beats);
            assert!(beats.iter().all(|b| (t0..=t0 + 5).contains(b)), "{:?} from {}", beats, t0);
            assert_eq!(mode(&dir.heartbeat()), 0o644);
            assert_eq!(mode(&dir.argv_json()), 0o644);
            // after the run nothing renews it
            let last = dir.read_heartbeat();
            tokio::time::sleep(HEARTBEAT_EVERY + Duration::from_millis(500)).await;
            assert_eq!(dir.read_heartbeat(), last);
        }

        #[tokio::test]
        async fn markers_are_set_last_and_extra_env_passes() {
            let d = tempfile::tempdir().unwrap();
            let e = eng(2);
            let mut s = spec(d.path(), e, 4, &["sh", "-c", "echo \"$BESKAR_ENGAGEMENT $BESKAR_LANE_RUN $FOO\""]);
            s.env.extend([("FOO".into(), "bar".into()), (ENV_LANE_RUN.into(), "999".into())]);
            let cap = go(s.clone()).await;
            assert_eq!(cap.exit, Some(0));
            assert_eq!(String::from_utf8_lossy(&read(&s.dir.out())), format!("{} 4 bar\n", e), "spec.env cannot spoof the marker");
        }

        #[tokio::test]
        async fn spawn_failures_are_reported() {
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(3), 1, &["/nonexistent/beskar-test-tool"]);
            let cap = go(s.clone()).await;
            assert_eq!(cap.status, ExitStatusKind::SpawnFailed);
            let why = String::from_utf8_lossy(&cap.stderr_tail).into_owned();
            assert!(why.contains("No such file"), "{}", why);
            assert!(String::from_utf8_lossy(&read(&s.dir.err())).contains("No such file"));

            let cap = go(spec(d.path(), eng(3), 2, &[])).await;
            assert_eq!((cap.status, cap.stderr_tail), (ExitStatusKind::SpawnFailed, b"empty argv".to_vec()));

            let cancel = CancellationToken::new();
            cancel.cancel();
            let s = spec(d.path(), eng(3), 3, &["sleep", "30"]);
            let cap = run(s.clone(), RingHub::new().ring(1), Arc::new(ProcRegistry::new()), cancel).await;
            assert_eq!(cap.status, ExitStatusKind::Cancelled);
            assert!(!s.dir.root.exists(), "nothing was started");
        }

        #[tokio::test]
        async fn death_by_signal_is_signaled() {
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(4), 1, &["sh", "-c", "kill -USR1 $$"]);
            let cap = go(s.clone()).await;
            assert_eq!((cap.status, cap.exit), (ExitStatusKind::Signaled, None));
            assert!(live_text(&s).contains("killed by signal 10"));
        }

        #[tokio::test]
        async fn artifact_is_found_and_stale_ones_removed() {
            let d = tempfile::tempdir().unwrap();
            let s0 = spec(d.path(), eng(5), 1, &[]);
            s0.dir.prepare().unwrap();
            std::fs::write(s0.dir.artifact("old"), b"stale").unwrap();
            let target = s0.dir.artifact("json");
            let script = format!("printf '{{}}' > '{}'", target.display());
            let s = spec(d.path(), eng(5), 1, &["sh", "-c", &script]);
            let cap = go(s.clone()).await;
            assert_eq!(cap.artifact_path, Some(target));
            assert!(!s.dir.artifact("old").exists());
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn burst_of_100k_lines() {
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(6), 1, &["seq", "1", "100000"]);
            let ring = RingHub::new().ring(1);
            let t0 = Instant::now();
            let cap = run(s.clone(), ring.clone(), Arc::new(ProcRegistry::new()), CancellationToken::new()).await;
            assert_eq!(ring.generation(), 100_000, "every line reached the ring");
            assert_eq!(ring.snapshot(0).1.len(), ring.capacity(), "which keeps only the newest");
            let expected: String = (1..=100_000).map(|i| format!("{}\n", i)).collect();
            assert_eq!(cap.exit, Some(0));
            assert_eq!(read(&s.dir.out()), expected.as_bytes());
            assert_eq!(live_lines(&s), 100_000);
            assert_eq!(cap.stdout_head, &expected.as_bytes()[..expected.len().min(HEAD_TAIL_BYTES)]);
            assert!(t0.elapsed() < Duration::from_secs(60), "took {:?}", t0.elapsed());
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn hundred_mib_without_a_newline() {
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(7), 1, &["sh", "-c", "tr '\\000' a < /dev/zero | head -c 104857600"]);
            let t0 = Instant::now();
            let cap = go(s.clone()).await;
            assert_eq!(cap.exit, Some(0));
            assert_eq!(std::fs::metadata(s.dir.out()).unwrap().len(), 104_857_600);
            assert_eq!(cap.stdout_head.len(), HEAD_TAIL_BYTES);
            assert!(cap.stdout_head.iter().all(|&b| b == b'a'));
            assert_eq!(live_lines(&s), 1, "one capped display line");
            assert!(std::fs::metadata(s.dir.live()).unwrap().len() <= (LINE_CAP_BYTES + 8) as u64);
            assert!(t0.elapsed() < Duration::from_secs(120), "took {:?}", t0.elapsed());
        }

        #[tokio::test]
        async fn invalid_utf8_and_progress_lines() {
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(8), 1, &["sh", "-c", "printf '\\377\\376 ok\\n10%%\\r20%%\\r100%%\\ndone\\n'"]);
            let cap = go(s.clone()).await;
            assert_eq!(cap.exit, Some(0));
            assert_eq!(read(&s.dir.out()), b"\xff\xfe ok\n10%\r20%\r100%\ndone\n", "raw output is byte-exact");
            assert_eq!(live_lines(&s), 3, "the \\r progress collapses to one line");
        }

        #[tokio::test]
        async fn raw_cap_and_head_tail_limits() {
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(9), 1, &["sh", "-c", "head -c 200000 /dev/zero | tr '\\000' b; seq 1 5000 >&2"]);
            let lim = Limits { raw_cap: 64 * 1024, keep: 1024, ..Limits::default() };
            let cap = unix::run_with(s.clone(), RingHub::new().ring(1), Arc::new(ProcRegistry::new()), CancellationToken::new(), lim, Ok(None)).await;
            assert_eq!(cap.exit, Some(0));
            assert_eq!(std::fs::metadata(s.dir.out()).unwrap().len(), 64 * 1024, "out stops at the cap");
            assert_eq!(cap.stdout_head, vec![b'b'; 1024]);
            let seq: String = (1..=5000).map(|i| format!("{}\n", i)).collect();
            assert_eq!(cap.stderr_tail, &seq.as_bytes()[seq.len() - 1024..], "the last 1024 bytes of stderr");
            let live = live_text(&s);
            assert!(live.contains("stdout passed the 64 KiB cap"), "{}", live);
            assert!(live.contains("134464 bytes of stdout were not kept"), "{}", live);
        }

        #[tokio::test]
        async fn cancel_terms_first() {
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(10), 1, &["sleep", "30"]);
            let cancel = CancellationToken::new();
            let c2 = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                c2.cancel();
            });
            let t0 = Instant::now();
            let cap = run(s.clone(), RingHub::new().ring(1), Arc::new(ProcRegistry::new()), cancel).await;
            assert_eq!(cap.status, ExitStatusKind::Cancelled);
            let live = live_text(&s);
            assert!(live.contains("cancelled: SIGTERM") && !live.contains("SIGKILL"), "SIGTERM was enough: {}", live);
            assert!(t0.elapsed() < Duration::from_millis(300) + KILL_GRACE, "no grace wait: {:?}", t0.elapsed());
            assert!(marked(eng(10)).is_empty());
        }

        #[tokio::test]
        async fn cancel_kills_after_the_grace_when_term_is_ignored() {
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(11), 1, &["sh", "-c", "trap '' TERM; sleep 30"]);
            let cancel = CancellationToken::new();
            let c2 = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                c2.cancel();
            });
            let t0 = Instant::now();
            let cap = run(s.clone(), RingHub::new().ring(1), Arc::new(ProcRegistry::new()), cancel).await;
            let took = t0.elapsed();
            assert_eq!(cap.status, ExitStatusKind::Cancelled);
            assert!(took >= Duration::from_millis(300) + KILL_GRACE, "waited the grace: {:?}", took);
            assert!(took < Duration::from_secs(10), "then SIGKILL: {:?}", took);
            assert!(live_text(&s).contains("SIGKILL"));
            assert!(marked(eng(11)).is_empty());
        }

        /// An endless download is stopped, and what came down stays.
        #[tokio::test]
        async fn a_fetch_lane_stops_at_the_download_limit() {
            let d = tempfile::tempdir().unwrap();
            let mut s = spec(d.path(), eng(23), 1, &["sh", "-c", "while :; do head -c 65536 /dev/zero >> \"$0\"; sleep 0.01; done"]);
            s.argv.push(s.dir.files().join("endless").display().to_string());
            s.sandbox = true;
            let lim = Limits { download_cap: 256 * 1024, ..Limits::default() };
            let cap = unix::run_with(s.clone(), RingHub::new().ring(1), Arc::new(ProcRegistry::new()), CancellationToken::new(), lim, Ok(None)).await;
            assert_eq!(cap.status, ExitStatusKind::TooBig, "{}", live_text(&s));
            assert!(std::fs::metadata(s.dir.files().join("endless")).unwrap().len() > 256 * 1024);
            assert!(live_text(&s).contains("downloaded more than"), "{}", live_text(&s));
        }

        #[tokio::test]
        async fn timeout_is_timed_out() {
            let d = tempfile::tempdir().unwrap();
            let mut s = spec(d.path(), eng(12), 1, &["sleep", "30"]);
            s.timeout = Duration::from_millis(300);
            let t0 = Instant::now();
            let cap = go(s.clone()).await;
            assert_eq!(cap.status, ExitStatusKind::TimedOut);
            let live = live_text(&s);
            assert!(live.contains("timed out after") && !live.contains("SIGKILL"), "{}", live);
            assert!(t0.elapsed() < Duration::from_millis(300) + KILL_GRACE, "{:?}", t0.elapsed());
        }

        /// DoD: `sh -c 'sleep 60 & sleep 60'` and a `setsid` child leave no survivors (not even zombies).
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn group_and_setsid_children_leave_no_survivors() {
            for (n, script) in [(13, "sleep 60 & sleep 60"), (14, "setsid sleep 60 & sleep 60")] {
                let d = tempfile::tempdir().unwrap();
                let e = eng(n);
                let procs = Arc::new(ProcRegistry::new());
                let cancel = CancellationToken::new();
                let h = tokio::spawn(run(spec(d.path(), e, 1, &["sh", "-c", script]), RingHub::new().ring(1), procs.clone(), cancel.clone()));
                assert!(wait_for(|| marked(e).len() >= 2).await, "{}: processes started", script);
                let before = marked(e);
                if script.starts_with("setsid") {
                    assert!(before.iter().any(|p| p.sid == p.pid), "the setsid child left the session: {:?}", before);
                }
                assert_eq!(procs.groups().len(), 1);
                cancel.cancel();
                let cap = h.await.unwrap();
                assert_eq!(cap.status, ExitStatusKind::Cancelled);
                for p in &before {
                    assert!(gone(p), "{}: {:?} survived ({:?})", script, p, sys::proc_info(p.pid));
                }
                assert!(procs.groups().is_empty(), "unregistered");
            }
        }

        /// A lane whose leader exits normally but leaves a background and a `setsid` child behind:
        /// the run still ends promptly and leaves nothing.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn leftovers_of_a_finished_lane_are_removed() {
            if sys::is_root() {
                eprintln!("skipped as root: the dropped child cannot write its pid files into root's temp dir");
                return;
            }
            let d = tempfile::tempdir().unwrap();
            let pids = tempfile::tempdir().unwrap();
            let (p1, p2) = (pids.path().join("p1"), pids.path().join("p2"));
            let script = format!("setsid sleep 60 & echo $! > '{}'; sleep 60 & echo $! > '{}'; echo started", p1.display(), p2.display());
            let s = spec(d.path(), eng(15), 1, &["sh", "-c", &script]);
            let t0 = Instant::now();
            let cap = go(s.clone()).await;
            assert_eq!((cap.status, cap.exit), (ExitStatusKind::Exited, Some(0)));
            assert_eq!(read(&s.dir.out()), b"started\n");
            assert!(t0.elapsed() < Duration::from_secs(10), "no hang on the inherited pipes: {:?}", t0.elapsed());
            assert!(!live_text(&s).contains("SIGKILL"), "the leftovers went on SIGTERM");
            for p in [p1, p2] {
                let pid: i32 = String::from_utf8_lossy(&read(&p)).trim().parse().expect("pid file");
                assert!(sys::proc_info(pid).is_none(), "{} survived: {:?}", pid, sys::proc_info(pid));
            }
            assert!(marked(eng(15)).is_empty());
        }

        /// A lane task aborted mid-run (the run future is dropped) still takes its processes with it.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn aborting_the_run_kills_the_lane() {
            let d = tempfile::tempdir().unwrap();
            let e = eng(22);
            let procs = Arc::new(ProcRegistry::new());
            let h = tokio::spawn(run(spec(d.path(), e, 1, &["sh", "-c", "sleep 60 & setsid sleep 60 & sleep 60 & wait"]), RingHub::new().ring(1), procs.clone(), CancellationToken::new()));
            assert!(wait_for(|| marked(e).len() == 4).await, "started");
            h.abort();
            assert!(h.await.unwrap_err().is_cancelled());
            assert!(wait_for(|| marked(e).is_empty()).await, "survivors: {:?}", marked(e));
            assert!(procs.groups().is_empty(), "unregistered by the guard");
        }

        /// Two engagements side by side; one's shutdown never touches the other.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn two_engagements_side_by_side() {
            let d = tempfile::tempdir().unwrap();
            let (ea, eb) = (eng(16), eng(17));
            let (pa, pb) = (Arc::new(ProcRegistry::new()), Arc::new(ProcRegistry::new()));
            let (ca, cb) = (CancellationToken::new(), CancellationToken::new());
            let script = "sleep 30 & setsid sleep 30 & sleep 30 & wait";
            let ha = tokio::spawn(run(spec(d.path(), ea, 1, &["sh", "-c", script]), RingHub::new().ring(1), pa.clone(), ca.clone()));
            let hb = tokio::spawn(run(spec(d.path(), eb, 1, &["sh", "-c", script]), RingHub::new().ring(2), pb.clone(), cb.clone()));
            assert!(wait_for(|| marked(ea).len() == 4 && marked(eb).len() == 4).await, "sh + 3 sleeps each");
            let b_before = marked(eb);

            pa.kill_all(); // A's shutdown / panic hook
            let cap_a = ha.await.unwrap();
            assert_eq!(cap_a.status, ExitStatusKind::Signaled, "killed by A's registry, not cancelled");
            assert!(wait_for(|| marked(ea).is_empty()).await, "A left nothing: {:?}", marked(ea));
            assert_eq!(marked(eb), b_before, "B untouched");

            ca.cancel(); // a cancel of A's (finished) work still does nothing to B
            assert_eq!(marked(eb), b_before);
            cb.cancel();
            assert_eq!(hb.await.unwrap().status, ExitStatusKind::Cancelled);
            assert!(b_before.iter().all(gone), "B gone after its own cancel");
        }

        fn python3() -> bool {
            std::process::Command::new("python3").env("PATH", TEST_PATH).arg("-c").arg("pass").status().is_ok_and(|s| s.success())
        }

        /// Prints uid, gid, supplementary groups and the parent-death signal of the exec'd tool.
        const PY_CREDS: &str = "import os,ctypes; l=ctypes.CDLL(None); s=ctypes.c_int(); l.prctl(2, ctypes.byref(s), 0, 0, 0); print(os.getuid(), os.getgid(), os.getgroups(), s.value)";

        #[tokio::test]
        async fn pdeathsig_is_armed_in_the_tool() {
            if sys::is_root() {
                eprintln!("skipped as root: the child drops to SUDO_UID (privileges_drop_before_pdeathsig_as_root covers it)");
                return;
            }
            if !python3() {
                eprintln!("skipped: no python3");
                return;
            }
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(18), 1, &["python3", "-c", PY_CREDS]);
            let cap = go(s.clone()).await;
            assert_eq!(cap.exit, Some(0), "{}", String::from_utf8_lossy(&cap.stderr_tail));
            let out = String::from_utf8_lossy(&read(&s.dir.out())).into_owned();
            assert!(out.starts_with(&format!("{} ", nix::unistd::getuid())), "{}", out);
            assert!(out.trim_end().ends_with(" 9"), "PR_SET_PDEATHSIG = SIGKILL: {}", out);
        }

        /// Needs root: `sudo -n <test binary> exec::child::tests::unix_runs::privileges --nocapture`.
        /// Without root it only says it was skipped.
        #[tokio::test]
        async fn privileges_drop_before_pdeathsig_as_root() {
            if !sys::is_root() {
                eprintln!("skipped: needs root (run the test binary with sudo -n)");
                return;
            }
            let Ok(Some(inv)) = sys::invoking_user() else {
                eprintln!("skipped: no SUDO_UID");
                return;
            };
            if !python3() {
                eprintln!("skipped: no python3");
                return;
            }
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(19), 1, &["python3", "-c", PY_CREDS]);
            let cap = go(s.clone()).await;
            assert_eq!(cap.exit, Some(0), "{}", String::from_utf8_lossy(&cap.stderr_tail));
            assert_eq!(String::from_utf8_lossy(&read(&s.dir.out())), format!("{} {} [] 9\n", inv.uid, inv.gid), "dropped, no groups, then pdeathsig");
            for p in [s.dir.root.clone(), s.dir.files(), s.dir.out(), s.dir.live()] {
                assert_eq!(std::fs::metadata(&p).unwrap().uid(), inv.uid, "{} owned by SUDO_UID", p.display());
            }

            let mut s = spec(d.path(), eng(19), 2, &["python3", "-c", PY_CREDS]);
            s.keep_root = true;
            let cap = go(s.clone()).await;
            assert_eq!(cap.exit, Some(0));
            let out = String::from_utf8_lossy(&read(&s.dir.out())).into_owned();
            assert!(out.starts_with("0 0 ") && out.trim_end().ends_with(" 9"), "needs_root keeps root, pdeathsig armed: {}", out);
            assert_eq!(std::fs::metadata(&s.dir.root).unwrap().uid(), inv.uid, "the lane dir still belongs to SUDO_UID");
        }

        /// PDEATHSIG fires when the forking thread exits, which is why lanes never spawn from
        /// `spawn_blocking` threads.
        #[test]
        fn pdeathsig_fires_when_the_spawning_thread_exits() {
            let d = tempfile::tempdir().unwrap();
            let s = spec(d.path(), eng(20), 1, &["sleep", "30"]);
            s.dir.prepare().unwrap();
            let pid = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                rt.block_on(async {
                    let child = unix::command(&s, &s.argv, None).spawn().expect("spawn");
                    let pid = child.id().expect("pid") as i32;
                    std::mem::forget(child); // no kill-on-drop: only the kernel's death signal remains
                    pid
                })
            })
            .join()
            .unwrap();
            use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
            let pid = nix::unistd::Pid::from_raw(pid);
            let mut status = WaitStatus::StillAlive;
            for _ in 0..200 {
                status = waitpid(pid, Some(WaitPidFlag::WNOHANG)).expect("our child");
                if status != WaitStatus::StillAlive {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            assert_eq!(status, WaitStatus::Signaled(pid, nix::sys::signal::Signal::SIGKILL, false));
        }

        #[tokio::test]
        async fn fetch_lanes_are_confined_by_bwrap() {
            let d = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let e = eng(21);
            let base = spec(d.path(), e, 1, &[]);
            base.dir.prepare().unwrap();
            if !sandbox_available(&base.dir.root).await {
                eprintln!("skipped: bwrap is not installed or not usable here");
                return;
            }
            let home = PathBuf::from(std::env::var_os("HOME").expect("HOME"));
            let home_probe = home.join(format!(".beskar-bwrap-probe-{}", e));
            let escape = outside.path().join("escape");
            let script = format!(
                "touch inside && mkdir -p files/a && echo x > files/a/b; touch '{}' 2>/dev/null; touch '{}' 2>/dev/null; pwd",
                escape.display(),
                home_probe.display()
            );
            // the flag alone makes it fetch-class; no `cwd` needed, it runs in its lane dir
            let mut s = spec(d.path(), e, 1, &["sh", "-c", &script]);
            s.sandbox = true;
            let cap = go(s.clone()).await;
            let leaked = home_probe.exists();
            let _ = std::fs::remove_file(&home_probe);
            assert_eq!(cap.exit, Some(0), "{}", String::from_utf8_lossy(&cap.stderr_tail));
            assert_eq!(String::from_utf8_lossy(&read(&s.dir.out())).trim_end(), s.dir.root.to_str().unwrap(), "runs in its lane dir");
            assert!(s.dir.root.join("inside").exists() && s.dir.files().join("a/b").exists(), "the lane dir is writable");
            assert!(!escape.exists(), "nothing outside the lane dir is writable");
            assert!(!leaked, "HOME writes stay in the throw-away overlay");
        }

        /// `cwd` = lane dir without the flag is an ordinary lane (no bwrap), so nothing
        /// but the flag can sandbox a run.
        #[tokio::test]
        async fn cwd_in_the_lane_dir_without_the_flag_is_not_sandboxed() {
            if sys::is_root() {
                eprintln!("skipped: as root the dropped child cannot reach root's temp dirs");
                return;
            }
            let d = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let e = eng(22);
            let base = spec(d.path(), e, 1, &[]);
            base.dir.prepare().unwrap();
            if !sandbox_available(&base.dir.root).await {
                eprintln!("skipped: bwrap is not installed or not usable here");
                return;
            }
            let escape = outside.path().join("written");
            let mut s = spec(d.path(), e, 1, &["sh", "-c", &format!("touch '{}' && pwd", escape.display())]);
            s.cwd = Some(s.dir.root.clone());
            assert!(!s.sandbox);
            let cap = go(s.clone()).await;
            assert_eq!(cap.exit, Some(0), "{}", String::from_utf8_lossy(&cap.stderr_tail));
            assert_eq!(String::from_utf8_lossy(&read(&s.dir.out())).trim_end(), s.dir.root.to_str().unwrap());
            assert!(escape.exists(), "not under bwrap: the rest of the filesystem stays writable");
        }

        #[test]
        fn lane_dir_prepare_and_state_json() {
            let d = tempfile::tempdir().unwrap();
            let dir = LaneDir::new(d.path(), 5, 6);
            dir.prepare().unwrap();
            for p in [d.path().join("loot"), d.path().join("loot/5"), dir.root.clone(), dir.files()] {
                assert_eq!(mode(&p), 0o700, "{}", p.display());
            }
            std::fs::set_permissions(&dir.root, std::fs::Permissions::from_mode(0o755)).unwrap();
            dir.prepare().unwrap();
            assert_eq!(mode(&dir.root), 0o700, "re-enforced");
            let st = LaneDirState {
                lane_run_id: 6,
                lane: "smb-share-ls".into(),
                subject: "ip:10.129.100.177".into(),
                state: LaneState::Running,
                reason: String::new(),
                started: 1,
                finished: None,
                lines: 3,
                facts: 0,
            };
            dir.write_state(&st).unwrap();
            assert_eq!(serde_json::from_slice::<LaneDirState>(&read(&dir.state_json())).unwrap(), st);
            assert_eq!(mode(&dir.state_json()), 0o644);
            assert!(!dir.root.join(".state.json.tmp").exists());

            let link = LaneDir::new(d.path(), 5, 7);
            std::os::unix::fs::symlink(d.path(), &link.root).unwrap();
            assert!(link.prepare().is_err(), "a symlinked lane dir is refused");
        }
    }
}

/// The side files and `state.json`, on any platform.
#[cfg(test)]
mod side_files {
    use super::*;

    fn st(state: LaneState) -> LaneDirState {
        LaneDirState { lane_run_id: 9, lane: "web-probe".into(), subject: "10.0.0.5:80".into(), state, reason: String::new(), started: 1, finished: None, lines: 0, facts: 0 }
    }

    #[test]
    fn state_json_carries_argv_progress_and_the_heartbeat() {
        let t = tempfile::tempdir().unwrap();
        let d = LaneDir::new(t.path(), 3, 9);
        d.prepare().unwrap();
        // before the spawn: the old keys only, and an old reader still parses it
        d.write_state(&st(LaneState::Running)).unwrap();
        let body = std::fs::read(d.state_json()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        for k in ["argv", "progress", "unit", "heartbeat"] {
            assert!(v.get(k).is_none(), "{} before the process starts", k);
        }
        assert_eq!(serde_json::from_slice::<LaneDirState>(&body).unwrap(), st(LaneState::Running));
        // the process runs
        let argv: Vec<String> = ["httpx", "-u", "http://10.0.0.5:80"].iter().map(|s| s.to_string()).collect();
        d.write_argv(&argv).unwrap();
        d.beat_at(1_766_250_000).unwrap();
        d.set_progress(3, None, Some("hosts")).unwrap();
        assert_eq!(d.read_argv().as_deref(), Some(argv.as_slice()));
        assert_eq!(d.read_heartbeat(), Some(1_766_250_000));
        d.write_state(&st(LaneState::Done)).unwrap();
        let f: LaneStateFile = serde_json::from_slice(&std::fs::read(d.state_json()).unwrap()).unwrap();
        assert_eq!(f, LaneStateFile { state: st(LaneState::Done), argv, progress: Some((3, None)), unit: Some("hosts".into()), heartbeat: Some(1_766_250_000) });
        // the flattened keys stay where they were
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(d.state_json()).unwrap()).unwrap();
        assert_eq!((v["state"].as_str(), v["lane_run_id"].as_i64(), v["heartbeat"].as_i64()), (Some("done"), Some(9), Some(1_766_250_000)));
        for tmp in [".state.json.tmp", ".argv.json.tmp", ".progress.json.tmp", ".heartbeat.tmp"] {
            assert!(!d.root.join(tmp).exists(), "{}", tmp);
        }
        // a garbage heartbeat is no heartbeat
        std::fs::write(d.heartbeat(), b"soon").unwrap();
        assert_eq!(d.read_heartbeat(), None);
    }

    #[test]
    fn staleness() {
        assert!(!heartbeat_stale(None, 1_000));
        assert!(!heartbeat_stale(Some(1_000 - HEARTBEAT_STALE_SECS), 1_000));
        assert!(heartbeat_stale(Some(1_000 - HEARTBEAT_STALE_SECS - 1), 1_000));
        assert!(!heartbeat_stale(Some(2_000), 1_000), "a clock step back is not a dead hunt");
        assert!(HEARTBEAT_EVERY.as_secs() as i64 * 5 <= HEARTBEAT_STALE_SECS, "several missed beats before the alarm");
    }
}
