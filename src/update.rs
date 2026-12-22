//! `beskar update [--check] [--rollback]`: fetch the recorded remote, fast-forward only (anything
//! else aborts with nothing changed), rebuild via `install.sh --build-only` and swap the binary in,
//! keeping `beskar.prev`. The `GITHUB_TOKEN` never appears in argv, a URL, a log or an error. Git and
//! the build run as `SUDO_UID`; only the copy into `/usr/local/bin` runs as root.
use serde::{Deserialize, Serialize};
use std::cell::OnceCell;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

use crate::net::endpoints;

/// `~/.config/beskar/install.toml`, written by `install.sh`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallRecord {
    /// the clone install.sh ran from
    pub checkout: PathBuf,
    pub remote: String,
    pub branch: String,
    pub installed_commit: String,
}

/// What `--check` found, or what an update did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    /// `git log --oneline <old>..<new>`
    pub changelog: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateError {
    NotImplemented,
    /// no `install.toml`: beskar was not installed through install.sh
    NotInstalled,
    /// the remote history was rewritten; fast-forward only
    NotFastForward,
    /// `update.require_signed` is on and the new HEAD's signature did not verify
    Unsigned,
    Failed(String),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::NotImplemented => f.write_str("not implemented yet"),
            UpdateError::NotInstalled => f.write_str("no install record (~/.config/beskar/install.toml)"),
            UpdateError::NotFastForward => f.write_str("the remote is not a fast-forward of this install; aborting"),
            UpdateError::Unsigned => f.write_str("the new HEAD is not signed by an allowed key"),
            UpdateError::Failed(e) => write!(f, "update failed: {}", e),
        }
    }
}

impl std::error::Error for UpdateError {}

impl UpdateInfo {
    /// What the heal-cadence `--check` emits. Never installs anything.
    pub fn to_event(&self) -> crate::event::EngineEvent {
        crate::event::EngineEvent::UpdateAvailable { current: self.current.clone(), latest: self.latest.clone() }
    }
}

/// `Ok(None)` when up to date. Runs on the heal cadence and emits `UpdateAvailable`; never installs.
pub fn check() -> Result<Option<UpdateInfo>, UpdateError> {
    Updater::from_env()?.check()
}

/// Fetch, fast-forward, rebuild and install, with the build's output captured. `beskar update` uses
/// [`Updater`] directly so the build output and each step reach the terminal.
pub fn update() -> Result<UpdateInfo, UpdateError> {
    Updater::from_env()?.update(&mut |_| {})
}

/// Restore `/usr/local/bin/beskar.prev`.
pub fn rollback() -> Result<(), UpdateError> {
    Updater::from_env()?.rollback().map(|_| ())
}

// --- paths ------------------------------------------------------------------------------------

/// Where install.sh puts the binary.
pub const INSTALL_BIN: &str = "/usr/local/bin/beskar";
/// The private ref every fetch lands in; the checkout's own branches and remotes are never touched.
const TIP_REF: &str = "refs/beskar/update-tip";
/// The token header is scoped to github.com, so git never sends it anywhere else.
const GITHUB_HEADER_KEY: &str = "http.https://github.com/.extraHeader";
#[cfg(unix)]
const SH: &str = "/bin/sh";
#[cfg(not(unix))]
const SH: &str = "sh";

/// Variables that would point git somewhere else, switch TLS verification off, or make git trace
/// its HTTP traffic (headers included) into a log.
const SCRUB_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_SSL_NO_VERIFY",
    "GIT_CURL_VERBOSE",
    "GIT_TRACE",
    "GIT_TRACE2",
    "GIT_TRACE2_EVENT",
    "GIT_TRACE2_PERF",
    "GIT_TRACE_CURL",
    "GIT_TRACE_CURL_NO_DATA",
    "GIT_TRACE_PACKET",
    "GIT_TRACE_PACK_ACCESS",
    "GIT_TRACE_PACKFILE",
    "GIT_TRACE_PERFORMANCE",
    "GIT_TRACE_REDACT",
    "GIT_TRACE_REFS",
    "GIT_TRACE_SETUP",
    "GIT_TRACE_SHALLOW",
];

/// Never handed to the build (dependency build scripts run arbitrary code), nor to git unless the
/// `gh` helper needs them.
const TOKEN_ENV: &[&str] = &["GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"];

/// `~/.config/beskar` for the given home (the same place `store::config_dir` uses).
pub fn config_dir(home: &Path) -> PathBuf {
    home.join(".config").join("beskar")
}

pub fn record_path(home: &Path) -> PathBuf {
    config_dir(home).join("install.toml")
}

/// The record that belongs to `beskar.prev`; `--rollback` swaps it with `install.toml`.
pub fn prev_record_path(home: &Path) -> PathBuf {
    config_dir(home).join("install.prev.toml")
}

/// `/usr/local/bin/beskar` → `/usr/local/bin/beskar.prev`.
pub fn prev_bin(bin: &Path) -> PathBuf {
    let mut s = bin.as_os_str().to_owned();
    s.push(".prev");
    PathBuf::from(s)
}

/// `https://github.com/B3SK4RR/amban2.git`
pub fn official_remote() -> &'static str {
    endpoints::get("self-update").map_or("https://github.com/B3SK4RR/amban2.git", |e| e.url)
}

/// Is this the official repo (ignoring a trailing `.git` or `/`, and case, as GitHub does)?
pub fn is_official(remote: &str) -> bool {
    fn norm(r: &str) -> String {
        let r = r.trim_end_matches('/');
        r.strip_suffix(".git").unwrap_or(r).to_ascii_lowercase()
    }
    norm(remote) == norm(official_remote())
}

/// The first 7 characters of a commit id, for display.
pub fn short(sha: &str) -> &str {
    sha.get(..7).unwrap_or(sha)
}

fn failed(msg: impl Into<String>) -> UpdateError {
    UpdateError::Failed(msg.into())
}

// --- install.toml -----------------------------------------------------------------------------

impl InstallRecord {
    /// `Ok(None)` when the file does not exist.
    pub fn load(path: &Path) -> Result<Option<Self>, UpdateError> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(failed(format!("{}: {e}", path.display()))),
        };
        let rec: Self = toml::from_str(&text).map_err(|e| failed(format!("{}: {e}", path.display())))?;
        rec.validate().map_err(|e| failed(format!("{}: {e}", path.display())))?;
        Ok(Some(rec))
    }

    /// The file is the user's to edit, so nothing in it is trusted blindly.
    pub fn validate(&self) -> Result<(), String> {
        if !self.checkout.is_absolute() {
            return Err("`checkout` must be an absolute path".into());
        }
        classify_remote(&self.remote).map_err(|e| format!("`remote`: {e}"))?;
        if !valid_branch(&self.branch) {
            return Err(format!("`branch` {:?} is not a valid branch name", self.branch));
        }
        if !is_commit_id(&self.installed_commit) {
            return Err(format!("`installed_commit` {:?} is not a commit id", self.installed_commit));
        }
        Ok(())
    }

    fn to_toml(&self) -> Result<String, UpdateError> {
        let body = toml::to_string(self).map_err(|e| failed(format!("install.toml: {e}")))?;
        Ok(format!("# written by beskar update; read by `beskar update`\n{body}"))
    }
}

/// `[update]` in `~/.config/beskar/config.toml`. Signing is off by default; the path is tested so
/// it can be switched on once a key exists.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdatePolicy {
    pub require_signed: bool,
    /// An ssh `allowed_signers` file (`ssh-keygen(1)`, ALLOWED SIGNERS). Relative paths and `~/` are
    /// resolved against the config dir and the home dir.
    pub allowed_signers: Option<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ConfigFile {
    update: UpdatePolicy,
}

impl UpdatePolicy {
    pub fn load(home: &Path) -> Result<Self, UpdateError> {
        let path = config_dir(home).join("config.toml");
        match fs::read_to_string(&path) {
            Ok(text) => toml::from_str::<ConfigFile>(&text).map(|c| c.update).map_err(|e| failed(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(failed(format!("{}: {e}", path.display()))),
        }
    }

    fn signers_path(&self, home: &Path) -> Option<PathBuf> {
        let p = self.allowed_signers.as_ref()?;
        if let Some(rest) = p.to_str().and_then(|s| s.strip_prefix("~/")) {
            return Some(home.join(rest));
        }
        Some(if p.is_absolute() { p.clone() } else { config_dir(home).join(p) })
    }
}

// --- auth -------------------------------------------------------------------------------------

/// How the fetch authenticates. `Debug` never prints the token.
#[derive(Clone, PartialEq, Eq)]
pub enum Auth {
    /// `gh` is installed and logged in to github.com: it becomes git's only credential helper.
    Gh(PathBuf),
    /// `GITHUB_TOKEN`, sent as an `http.extraHeader` scoped to github.com, passed through env.
    Token(String),
    /// Nothing extra (works once the repo is public; the user's own git setup still applies).
    Anonymous,
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Auth::Gh(p) => f.debug_tuple("Gh").field(p).finish(),
            Auth::Token(_) => f.write_str("Token(***)"),
            Auth::Anonymous => f.write_str("Anonymous"),
        }
    }
}

impl Auth {
    pub fn label(&self) -> &'static str {
        match self {
            Auth::Gh(_) => "gh",
            Auth::Token(_) => "GITHUB_TOKEN",
            Auth::Anonymous => "anonymous",
        }
    }
}

/// `Authorization: Basic base64("x-access-token:<token>")`, the form GitHub takes for git over https.
fn token_header(token: &str) -> String {
    format!("Authorization: Basic {}", base64(format!("x-access-token:{token}").as_bytes()))
}

fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(chunk[0]) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(char::from(T[(n >> 18) as usize & 63]));
        out.push(char::from(T[(n >> 12) as usize & 63]));
        out.push(if chunk.len() > 1 { char::from(T[(n >> 6) as usize & 63]) } else { '=' });
        out.push(if chunk.len() > 2 { char::from(T[n as usize & 63]) } else { '=' });
    }
    out
}

/// Single-quote for the `sh -c` that runs a `!` credential helper.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Anything shaped like a GitHub token, whoever printed it.
fn redact_token_shapes(s: &str) -> String {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"(gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})").expect("static regex"));
    re.replace_all(s, "***").into_owned()
}

// --- remote and branch validation ---------------------------------------------------------------

/// What kind of remote install.toml names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteKind {
    /// `https://github.com/…`: the only kind gh / GITHUB_TOKEN auth is used for.
    GitHub,
    Https,
    Ssh,
    /// An absolute path or `file://` (tests, local mirrors).
    Local,
}

/// Only transports with TLS or SSH (or a local path), and never credentials in the URL. Error
/// messages never repeat the remote, since it could carry a credential.
pub fn classify_remote(remote: &str) -> Result<RemoteKind, String> {
    if remote.is_empty() || remote.starts_with('-') || remote.chars().any(char::is_control) {
        return Err("not a usable remote".into());
    }
    if remote.contains("::") {
        return Err("git transport helpers (`<transport>::<address>`) are not allowed".into());
    }
    if let Some((scheme, _)) = remote.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        return match scheme.as_str() {
            "https" | "ssh" => {
                let url = url::Url::parse(remote).map_err(|_| "not a valid URL".to_string())?;
                if url.password().is_some() || (scheme == "https" && !url.username().is_empty()) {
                    return Err("credentials in the remote URL are not allowed; use gh or GITHUB_TOKEN".into());
                }
                Ok(match (scheme.as_str(), url.host_str(), url.port()) {
                    ("https", Some("github.com"), None) => RemoteKind::GitHub,
                    ("https", _, _) => RemoteKind::Https,
                    _ => RemoteKind::Ssh,
                })
            }
            "file" => Ok(RemoteKind::Local),
            "http" | "git" | "ftp" | "ftps" => Err(format!("{scheme}:// is not allowed (no TLS); use https://")),
            _ => Err(format!("unsupported remote scheme {scheme}://")),
        };
    }
    if Path::new(remote).is_absolute() {
        return Ok(RemoteKind::Local);
    }
    match remote.split_once(':') {
        // scp-like `git@github.com:owner/repo.git`
        Some((host, path)) if !host.is_empty() && !host.contains('/') && !path.is_empty() => Ok(RemoteKind::Ssh),
        _ => Err("the remote must be an https:// URL, an ssh remote or an absolute path".into()),
    }
}

fn valid_branch(b: &str) -> bool {
    !b.is_empty()
        && b.len() <= 255
        && !b.starts_with(['-', '/', '.'])
        && !b.ends_with(['/', '.'])
        && !b.ends_with(".lock")
        && !b.contains("..")
        && !b.contains("//")
        && !b.contains("/.")
        && b.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
}

fn is_commit_id(s: &str) -> bool {
    (4..=64).contains(&s.len()) && s.chars().all(|c| c.is_ascii_hexdigit())
}

// --- privileges -------------------------------------------------------------------------------

/// The user git and the build run as when beskar itself runs as root through sudo.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RunAs {
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub name: String,
}

/// `Some` when running as root with a non-root `SUDO_UID` that names a real user.
#[cfg(unix)]
pub fn sudo_run_as() -> Option<RunAs> {
    use nix::unistd::{geteuid, Uid, User};
    if !geteuid().is_root() {
        return None;
    }
    let uid: u32 = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    if uid == 0 {
        return None;
    }
    let user = User::from_uid(Uid::from_raw(uid)).ok()??;
    let gid = std::env::var("SUDO_GID").ok().and_then(|g| g.parse().ok()).unwrap_or_else(|| user.gid.as_raw());
    Some(RunAs { uid, gid, home: user.dir, name: user.name })
}

#[cfg(not(unix))]
pub fn sudo_run_as() -> Option<RunAs> {
    None
}

fn home_from_env() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .or_else(|| directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()))
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(name)).find(|p| is_executable(p))
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

#[cfg(unix)]
fn dir_writable(dir: &Path) -> bool {
    nix::unistd::access(dir, nix::unistd::AccessFlags::W_OK).is_ok()
}

#[cfg(not(unix))]
fn dir_writable(dir: &Path) -> bool {
    fs::metadata(dir).is_ok_and(|m| !m.permissions().readonly())
}

#[cfg(unix)]
fn set_exec(p: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(0o755))
}

#[cfg(not(unix))]
fn set_exec(_p: &Path) -> io::Result<()> {
    Ok(())
}

/// Copy `src` next to `dst`, make it 0755, then rename it over `dst`, so a running binary is never
/// overwritten in place and a half-written file never sits at `dst`.
fn copy_atomic(src: &Path, dst: &Path) -> Result<(), UpdateError> {
    let tmp = sibling(dst, "tmp");
    let r = fs::copy(src, &tmp).and_then(|_| set_exec(&tmp)).and_then(|()| fs::rename(&tmp, dst));
    if let Err(e) = r {
        let _ = fs::remove_file(&tmp);
        return Err(failed(format!("installing {}: {e}", dst.display())));
    }
    Ok(())
}

fn write_atomic(path: &Path, text: &str) -> Result<(), UpdateError> {
    let tmp = sibling(path, "tmp");
    let r = fs::write(&tmp, text).and_then(|()| fs::rename(&tmp, path));
    if let Err(e) = r {
        let _ = fs::remove_file(&tmp);
        return Err(failed(format!("writing {}: {e}", path.display())));
    }
    Ok(())
}

/// `/dir/name` → `/dir/.name.<tag>-<pid>`.
fn sibling(path: &Path, tag: &str) -> PathBuf {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    path.with_file_name(format!(".{name}.{tag}-{}", std::process::id()))
}

fn remove_if_exists(path: &Path) -> Result<(), UpdateError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(failed(format!("removing {}: {e}", path.display()))),
    }
}

fn last_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().map(str::trim_end).filter(|l| !l.is_empty()).collect();
    lines[lines.len().saturating_sub(n)..].join(" | ")
}

// --- the updater ------------------------------------------------------------------------------

/// Where the build's output goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildOutput {
    /// Straight to the terminal (`beskar update`): install.sh's spinner, cargo's errors.
    Inherit,
    /// Captured; the tail lands in the error when the build fails.
    Capture,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Elevate {
    /// beskar is root, or can write the bin dir itself.
    Direct,
    /// `sudo install` / `sudo mv`, the only commands that run as root.
    Sudo,
}

/// One step of an update, for the progress display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Fetch { remote: String, branch: String, auth: &'static str },
    UpToDate { commit: String },
    Verify { commit: String },
    FastForward { from: String, to: String },
    Build { checkout: PathBuf },
    Install { bin: PathBuf, sudo: bool },
    Record { path: PathBuf },
}

/// Everything an update needs, resolved once. Tests build one by hand around a local bare repo.
pub struct Updater {
    /// The invoking user's home: install.toml and config.toml live under it.
    home: PathBuf,
    record: Option<InstallRecord>,
    policy: UpdatePolicy,
    /// Resolved on first use (`gh auth status` costs a round trip), or set by tests.
    auth: OnceCell<Auth>,
    run_as: Option<RunAs>,
    bin: PathBuf,
    /// `CARGO_TARGET_DIR` as the build will see it; `None` → `<checkout>/target`.
    target_dir: Option<PathBuf>,
    git: PathBuf,
    sudo: PathBuf,
    build_output: BuildOutput,
}

impl Updater {
    /// The real thing: `SUDO_UID`'s home when running as root through sudo, else `$HOME`.
    pub fn from_env() -> Result<Self, UpdateError> {
        let run_as = sudo_run_as();
        let home = match &run_as {
            Some(r) => r.home.clone(),
            None => home_from_env().ok_or_else(|| failed("HOME is not set"))?,
        };
        Ok(Self {
            record: InstallRecord::load(&record_path(&home))?,
            policy: UpdatePolicy::load(&home)?,
            home,
            auth: OnceCell::new(),
            run_as,
            bin: PathBuf::from(INSTALL_BIN),
            target_dir: std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()).map(PathBuf::from),
            git: PathBuf::from("git"),
            sudo: PathBuf::from("sudo"),
            build_output: BuildOutput::Capture,
        })
    }

    pub fn with_build_output(mut self, out: BuildOutput) -> Self {
        self.build_output = out;
        self
    }

    pub fn record(&self) -> Result<&InstallRecord, UpdateError> {
        self.record.as_ref().ok_or(UpdateError::NotInstalled)
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }

    /// The user git and the build drop to, when beskar runs as root through sudo.
    pub fn run_as_user(&self) -> Option<&str> {
        self.run_as.as_ref().map(|r| r.name.as_str())
    }

    pub fn auth(&self) -> &Auth {
        self.auth.get_or_init(|| self.detect_auth(find_in_path("gh").as_deref(), std::env::var("GITHUB_TOKEN").ok()))
    }

    /// gh → GITHUB_TOKEN → anonymous, and only for a github.com https remote: a token is never
    /// offered to any other host.
    fn detect_auth(&self, gh: Option<&Path>, token: Option<String>) -> Auth {
        let Some(rec) = &self.record else { return Auth::Anonymous };
        if classify_remote(&rec.remote) != Ok(RemoteKind::GitHub) {
            return Auth::Anonymous;
        }
        if let Some(gh) = gh {
            let mut cmd = self.user_cmd(gh);
            cmd.args(["auth", "status", "--hostname", "github.com"]).stdout(Stdio::null()).stderr(Stdio::null());
            if cmd.status().is_ok_and(|s| s.success()) {
                return Auth::Gh(gh.to_path_buf());
            }
        }
        match token {
            Some(t) if !t.trim().is_empty() => Auth::Token(t.trim().to_string()),
            _ => Auth::Anonymous,
        }
    }

    // --- the three operations -----------------------------------------------------------------

    /// Fetch and compare; never touches the checkout's branch, the binary or the record.
    pub fn check(&self) -> Result<Option<UpdateInfo>, UpdateError> {
        let rec = self.record()?;
        let tip = self.fetch(rec)?;
        let installed = self.installed_commit(rec)?;
        if installed == tip {
            return Ok(None);
        }
        let head = self.rev_parse(rec, "HEAD")?;
        if !self.is_ancestor(rec, &installed, &tip)? || !self.is_ancestor(rec, &head, &tip)? {
            return Err(UpdateError::NotFastForward);
        }
        if self.policy.require_signed {
            self.verify_signature(rec, &tip)?;
        }
        let changelog = self.changelog(rec, &installed, &tip)?;
        Ok(Some(UpdateInfo { current: installed, latest: tip, changelog }))
    }

    /// The whole update. Up to date → `changelog` is empty and `current == latest`.
    pub fn update(&self, progress: &mut dyn FnMut(Step)) -> Result<UpdateInfo, UpdateError> {
        let rec = self.record()?.clone();
        progress(Step::Fetch { remote: rec.remote.clone(), branch: rec.branch.clone(), auth: self.auth().label() });
        let tip = self.fetch(&rec)?;
        let installed = self.installed_commit(&rec)?;
        if installed == tip {
            progress(Step::UpToDate { commit: tip.clone() });
            return Ok(UpdateInfo { current: installed, latest: tip, changelog: Vec::new() });
        }
        let head = self.rev_parse(&rec, "HEAD")?;
        if !self.is_ancestor(&rec, &installed, &tip)? || !self.is_ancestor(&rec, &head, &tip)? {
            return Err(UpdateError::NotFastForward);
        }
        self.ensure_clean_on_branch(&rec)?;
        if self.policy.require_signed {
            progress(Step::Verify { commit: tip.clone() });
            self.verify_signature(&rec, &tip)?;
        }
        if head != tip {
            progress(Step::FastForward { from: head.clone(), to: tip.clone() });
            let mut cmd = self.git(&rec);
            cmd.args(["merge", "--ff-only", "--quiet", "--no-edit"]).arg(&tip);
            self.run(cmd, "git merge --ff-only")?;
        }
        progress(Step::Build { checkout: rec.checkout.clone() });
        let built = self.build(&rec)?;
        progress(Step::Install { bin: self.bin.clone(), sudo: self.elevation() == Elevate::Sudo });
        let had_prev = self.install(&built)?;
        let new_rec = InstallRecord { installed_commit: tip.clone(), ..rec.clone() };
        progress(Step::Record { path: record_path(&self.home) });
        self.write_records(&rec, &new_rec, had_prev)?;
        let changelog = self.changelog(&rec, &installed, &tip)?;
        Ok(UpdateInfo { current: installed, latest: tip, changelog })
    }

    /// Swap `beskar` and `beskar.prev`, and their records. Returns the commit now installed, when
    /// the previous build has a record. Running it twice undoes it.
    pub fn rollback(&self) -> Result<Option<String>, UpdateError> {
        let prev = prev_bin(&self.bin);
        if !prev.is_file() {
            return Err(failed(format!("no previous binary at {}; nothing to roll back to", prev.display())));
        }
        let swap = sibling(&self.bin, "swap");
        let had_bin = self.bin.exists();
        match self.elevation() {
            Elevate::Direct => {
                if had_bin {
                    copy_atomic(&self.bin, &swap)?;
                }
                fs::rename(&prev, &self.bin).map_err(|e| failed(format!("restoring {}: {e}", prev.display())))?;
                if had_bin {
                    fs::rename(&swap, &prev).map_err(|e| failed(format!("keeping {}: {e}", prev.display())))?;
                }
            }
            Elevate::Sudo => {
                if had_bin {
                    self.sudo(&[OsStr::new("install"), OsStr::new("-m"), OsStr::new("0755"), self.bin.as_os_str(), swap.as_os_str()])?;
                }
                self.sudo(&[OsStr::new("mv"), OsStr::new("-f"), prev.as_os_str(), self.bin.as_os_str()])?;
                if had_bin {
                    self.sudo(&[OsStr::new("mv"), OsStr::new("-f"), swap.as_os_str(), prev.as_os_str()])?;
                }
            }
        }
        let rec_path = record_path(&self.home);
        let prev_rec_path = prev_record_path(&self.home);
        let Some(prev_rec) = InstallRecord::load(&prev_rec_path)? else { return Ok(None) };
        let current = InstallRecord::load(&rec_path)?;
        self.save_record(&prev_rec, &rec_path)?;
        match current {
            Some(c) => self.save_record(&c, &prev_rec_path)?,
            None => remove_if_exists(&prev_rec_path)?,
        }
        Ok(Some(prev_rec.installed_commit))
    }

    // --- git ----------------------------------------------------------------------------------

    /// A command that runs as the invoking user: `SUDO_UID`/`SUDO_GID` when beskar is root through
    /// sudo, with that user's `HOME`; a scrubbed environment; no stdin.
    fn user_cmd(&self, program: impl AsRef<OsStr>) -> Command {
        let mut cmd = Command::new(program);
        for k in SCRUB_ENV {
            cmd.env_remove(k);
        }
        cmd.env("HOME", &self.home).stdin(Stdio::null());
        #[cfg(unix)]
        if let Some(r) = &self.run_as {
            use std::os::unix::process::CommandExt;
            cmd.uid(r.uid).gid(r.gid).env("USER", &r.name).env("LOGNAME", &r.name);
            for k in ["XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR"] {
                cmd.env_remove(k);
            }
            // sudo's secure_path lacks the user's rustup toolchain
            let mut paths = vec![r.home.join(".cargo").join("bin")];
            paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
            if let Ok(p) = std::env::join_paths(paths) {
                cmd.env("PATH", p);
            }
        }
        cmd
    }

    fn git(&self, rec: &InstallRecord) -> Command {
        let mut cmd = self.user_cmd(&self.git);
        cmd.arg("-C").arg(&rec.checkout).env("GIT_TERMINAL_PROMPT", "0").env("GCM_INTERACTIVE", "never");
        cmd
    }

    /// The `-c` arguments for the fetch. They name the helper, never a credential.
    fn auth_args(&self) -> Vec<String> {
        match self.auth() {
            Auth::Gh(gh) => vec![
                "-c".into(),
                "credential.helper=".into(),
                "-c".into(),
                format!("credential.helper=!{} auth git-credential", sh_quote(&gh.to_string_lossy())),
            ],
            Auth::Token(_) | Auth::Anonymous => Vec::new(),
        }
    }

    /// The token reaches git only through `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n`
    /// (git 2.31 or newer), appended after any the user already set.
    fn auth_env(&self, cmd: &mut Command) -> Result<(), UpdateError> {
        match self.auth() {
            Auth::Gh(_) => {}
            Auth::Token(token) => {
                for k in TOKEN_ENV {
                    cmd.env_remove(k);
                }
                apply_token_env(cmd, token)?;
            }
            Auth::Anonymous => {
                for k in TOKEN_ENV {
                    cmd.env_remove(k);
                }
            }
        }
        Ok(())
    }

    fn fetch_cmd(&self, rec: &InstallRecord) -> Result<Command, UpdateError> {
        let kind = classify_remote(&rec.remote).map_err(|e| failed(format!("install.toml `remote`: {e}")))?;
        if !valid_branch(&rec.branch) {
            return Err(failed(format!("install.toml: {:?} is not a valid branch name", rec.branch)));
        }
        let mut cmd = self.git(rec);
        cmd.args(self.auth_args());
        self.auth_env(&mut cmd)?;
        if kind == RemoteKind::Ssh && std::env::var_os("GIT_SSH_COMMAND").is_none() {
            cmd.env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes");
        }
        cmd.args(["-c", "http.sslVerify=true", "-c", "protocol.ext.allow=never"])
            .args(["fetch", "--no-tags", "--no-recurse-submodules", "--quiet"])
            .arg(&rec.remote)
            .arg(format!("+refs/heads/{}:{TIP_REF}", rec.branch));
        Ok(cmd)
    }

    fn fetch(&self, rec: &InstallRecord) -> Result<String, UpdateError> {
        let cmd = self.fetch_cmd(rec)?;
        self.run(cmd, "git fetch")?;
        self.rev_parse(rec, TIP_REF)
    }

    fn rev_parse(&self, rec: &InstallRecord, spec: &str) -> Result<String, UpdateError> {
        let mut cmd = self.git(rec);
        cmd.args(["rev-parse", "--verify", "--quiet"]).arg(format!("{spec}^{{commit}}"));
        let sha = self.run(cmd, &format!("git rev-parse {spec}"))?;
        if is_commit_id(&sha) {
            Ok(sha)
        } else {
            Err(failed(format!("git rev-parse {spec}: unexpected output")))
        }
    }

    fn installed_commit(&self, rec: &InstallRecord) -> Result<String, UpdateError> {
        self.rev_parse(rec, &rec.installed_commit).map_err(|_| {
            failed(format!(
                "the installed commit {} is not in {}; run ./install.sh there once to re-record the install",
                short(&rec.installed_commit),
                rec.checkout.display()
            ))
        })
    }

    fn is_ancestor(&self, rec: &InstallRecord, a: &str, b: &str) -> Result<bool, UpdateError> {
        let mut cmd = self.git(rec);
        cmd.args(["merge-base", "--is-ancestor", a, b]);
        let out = self.output(cmd, "git merge-base")?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(self.cmd_failed("git merge-base --is-ancestor", &out)),
        }
    }

    /// The build runs from the working tree, so it must be exactly the commit being installed.
    fn ensure_clean_on_branch(&self, rec: &InstallRecord) -> Result<(), UpdateError> {
        let mut cmd = self.git(rec);
        cmd.args(["status", "--porcelain", "--untracked-files=no"]);
        if !self.run(cmd, "git status")?.is_empty() {
            return Err(failed(format!(
                "{} has local changes to tracked files; commit or stash them, then run `beskar update` again",
                rec.checkout.display()
            )));
        }
        let mut cmd = self.git(rec);
        cmd.args(["symbolic-ref", "--quiet", "--short", "HEAD"]);
        let branch = self
            .run(cmd, "git symbolic-ref HEAD")
            .map_err(|_| failed(format!("{} is on a detached HEAD; check out {} first", rec.checkout.display(), rec.branch)))?;
        if branch != rec.branch {
            return Err(failed(format!(
                "{} is on branch {branch:?}, but install.toml tracks {:?}; switch back, or re-run ./install.sh on this branch",
                rec.checkout.display(),
                rec.branch
            )));
        }
        Ok(())
    }

    /// Only an SSH signature from `allowed_signers` passes: GPG is pointed at `false`, and
    /// `gpg.minTrustLevel=fully` rejects a valid signature from a key that isn't listed.
    fn verify_signature(&self, rec: &InstallRecord, sha: &str) -> Result<(), UpdateError> {
        let signers = self
            .policy
            .signers_path(&self.home)
            .ok_or_else(|| failed("update.require_signed is on but update.allowed_signers is not set in ~/.config/beskar/config.toml"))?;
        if !signers.is_file() {
            return Err(failed(format!("update.allowed_signers: {} does not exist", signers.display())));
        }
        let mut cmd = self.git(rec);
        cmd.args(["-c", "gpg.program=false", "-c", "gpg.x509.program=false", "-c", "gpg.ssh.program=ssh-keygen", "-c", "gpg.minTrustLevel=fully"])
            .arg("-c")
            .arg(format!("gpg.ssh.allowedSignersFile={}", signers.display()))
            .args(["verify-commit", sha]);
        let out = self.output(cmd, "git verify-commit")?;
        if out.status.success() {
            Ok(())
        } else {
            Err(UpdateError::Unsigned)
        }
    }

    fn changelog(&self, rec: &InstallRecord, from: &str, to: &str) -> Result<Vec<String>, UpdateError> {
        let mut cmd = self.git(rec);
        cmd.args(["-c", "log.showSignature=false", "log", "--no-color", "--format=%h %s"]).arg(format!("{from}..{to}"));
        Ok(self.run(cmd, "git log")?.lines().map(str::to_string).collect())
    }

    // --- build and install --------------------------------------------------------------------

    fn target_dir(&self, rec: &InstallRecord) -> PathBuf {
        match &self.target_dir {
            Some(p) if p.is_absolute() => p.clone(),
            Some(p) => rec.checkout.join(p),
            None => rec.checkout.join("target"),
        }
    }

    /// `install.sh --build-only` from the (now fast-forwarded) checkout, as the user, without any
    /// token in its environment.
    fn build_cmd(&self, rec: &InstallRecord, target: &Path) -> Command {
        let mut cmd = self.user_cmd(SH);
        cmd.arg(rec.checkout.join("install.sh")).arg("--build-only").current_dir(&rec.checkout).env("CARGO_TARGET_DIR", target);
        for k in TOKEN_ENV {
            cmd.env_remove(k);
        }
        cmd
    }

    fn build(&self, rec: &InstallRecord) -> Result<PathBuf, UpdateError> {
        let script = rec.checkout.join("install.sh");
        if !script.is_file() {
            return Err(failed(format!("{} is missing", script.display())));
        }
        let target = self.target_dir(rec);
        let mut cmd = self.build_cmd(rec, &target);
        match self.build_output {
            BuildOutput::Inherit => {
                cmd.stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit());
                let status = cmd.status().map_err(|e| failed(format!("install.sh --build-only: could not start: {e}")))?;
                if !status.success() {
                    return Err(failed("install.sh --build-only failed; its output is above. Nothing was installed"));
                }
            }
            BuildOutput::Capture => {
                self.run(cmd, "install.sh --build-only")?;
            }
        }
        let built = target.join("release").join(format!("beskar{}", std::env::consts::EXE_SUFFIX));
        if !built.is_file() {
            return Err(failed(format!("the build finished but {} is missing", built.display())));
        }
        Ok(built)
    }

    fn elevation(&self) -> Elevate {
        let dir = self.bin.parent().unwrap_or_else(|| Path::new("/"));
        if crate::sys::is_root() || dir_writable(dir) {
            Elevate::Direct
        } else {
            Elevate::Sudo
        }
    }

    /// Keep the current binary as `.prev`, then rename the new one into place. Returns whether a
    /// previous binary was kept. This is the only step that runs as root.
    fn install(&self, built: &Path) -> Result<bool, UpdateError> {
        let prev = prev_bin(&self.bin);
        let had_prev = self.bin.is_file();
        match self.elevation() {
            Elevate::Direct => {
                if had_prev {
                    copy_atomic(&self.bin, &prev)?;
                }
                copy_atomic(built, &self.bin)?;
            }
            Elevate::Sudo => {
                let staged = sibling(&self.bin, "new");
                if had_prev {
                    let staged_prev = sibling(&prev, "new");
                    self.sudo(&[OsStr::new("install"), OsStr::new("-m"), OsStr::new("0755"), self.bin.as_os_str(), staged_prev.as_os_str()])?;
                    self.sudo(&[OsStr::new("mv"), OsStr::new("-f"), staged_prev.as_os_str(), prev.as_os_str()])?;
                }
                self.sudo(&[OsStr::new("install"), OsStr::new("-m"), OsStr::new("0755"), built.as_os_str(), staged.as_os_str()])?;
                self.sudo(&[OsStr::new("mv"), OsStr::new("-f"), staged.as_os_str(), self.bin.as_os_str()])?;
            }
        }
        Ok(had_prev)
    }

    /// `sudo` for one coreutils command; `-n` when there is no terminal to ask a password on.
    fn sudo(&self, args: &[&OsStr]) -> Result<(), UpdateError> {
        let mut cmd = Command::new(&self.sudo);
        if !io::stdin().is_terminal() {
            cmd.arg("-n");
        }
        cmd.args(args).stdin(Stdio::inherit());
        for k in TOKEN_ENV {
            cmd.env_remove(k);
        }
        let what = format!("sudo {}", args.first().map(|a| a.to_string_lossy()).unwrap_or_default());
        self.run(cmd, &what).map(|_| ())
    }

    fn write_records(&self, old: &InstallRecord, new: &InstallRecord, had_prev: bool) -> Result<(), UpdateError> {
        self.ensure_config_dir()?;
        let prev_path = prev_record_path(&self.home);
        if had_prev {
            self.save_record(old, &prev_path)?;
        } else {
            remove_if_exists(&prev_path)?;
        }
        self.save_record(new, &record_path(&self.home))
    }

    fn save_record(&self, rec: &InstallRecord, path: &Path) -> Result<(), UpdateError> {
        write_atomic(path, &rec.to_toml()?)?;
        self.give_to_user(path)
    }

    fn ensure_config_dir(&self) -> Result<(), UpdateError> {
        for dir in [self.home.join(".config"), config_dir(&self.home)] {
            if !dir.is_dir() {
                fs::create_dir(&dir).map_err(|e| failed(format!("creating {}: {e}", dir.display())))?;
                self.give_to_user(&dir)?;
            }
        }
        Ok(())
    }

    /// Files beskar writes in the user's home while root stay the user's.
    #[cfg(unix)]
    fn give_to_user(&self, path: &Path) -> Result<(), UpdateError> {
        if let Some(r) = &self.run_as {
            use nix::unistd::{chown, Gid, Uid};
            chown(path, Some(Uid::from_raw(r.uid)), Some(Gid::from_raw(r.gid))).map_err(|e| failed(format!("chown {}: {e}", path.display())))?;
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn give_to_user(&self, _path: &Path) -> Result<(), UpdateError> {
        Ok(())
    }

    // --- process plumbing ---------------------------------------------------------------------

    fn output(&self, mut cmd: Command, what: &str) -> Result<Output, UpdateError> {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.output().map_err(|e| failed(format!("{what}: could not start: {e}")))
    }

    fn run(&self, cmd: Command, what: &str) -> Result<String, UpdateError> {
        let out = self.output(cmd, what)?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(self.cmd_failed(what, &out))
        }
    }

    fn cmd_failed(&self, what: &str, out: &Output) -> UpdateError {
        let mut text = String::from_utf8_lossy(&out.stderr).into_owned();
        if text.trim().is_empty() {
            text = String::from_utf8_lossy(&out.stdout).into_owned();
        }
        let code = out.status.code().map_or_else(|| "killed by a signal".to_string(), |c| format!("exit code {c}"));
        let tail = last_lines(&text, 12);
        let msg = if tail.is_empty() { format!("{what} failed ({code})") } else { format!("{what} failed ({code}): {tail}") };
        failed(self.redact(&msg))
    }

    /// Defence in depth: git never prints the header, but nothing that could echo the token
    /// reaches an error message unredacted.
    fn redact(&self, s: &str) -> String {
        let mut out = s.to_string();
        if let Some(Auth::Token(t)) = self.auth.get() {
            if !t.is_empty() {
                out = out.replace(&base64(format!("x-access-token:{t}").as_bytes()), "***").replace(t.as_str(), "***");
            }
        }
        redact_token_shapes(&out)
    }
}

/// Append the token header to whatever `GIT_CONFIG_*` entries the environment already carries.
fn apply_token_env(cmd: &mut Command, token: &str) -> Result<(), UpdateError> {
    if token.chars().any(char::is_control) {
        return Err(failed("GITHUB_TOKEN contains control characters; refusing to use it"));
    }
    let n: usize = std::env::var("GIT_CONFIG_COUNT").ok().and_then(|c| c.parse().ok()).unwrap_or(0);
    cmd.env("GIT_CONFIG_COUNT", (n + 1).to_string())
        .env(format!("GIT_CONFIG_KEY_{n}"), GITHUB_HEADER_KEY)
        .env(format!("GIT_CONFIG_VALUE_{n}"), token_header(token));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_info_becomes_the_update_available_event() {
        let info = UpdateInfo { current: "aaa".into(), latest: "bbb".into(), changelog: vec!["bbb new".into()] };
        assert_eq!(info.to_event(), crate::event::EngineEvent::UpdateAvailable { current: "aaa".into(), latest: "bbb".into() });
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (input, want) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(input.as_bytes()), want, "{input}");
        }
        assert_eq!(token_header("abc"), "Authorization: Basic eC1hY2Nlc3MtdG9rZW46YWJj");
    }

    #[test]
    fn remotes_need_tls_ssh_or_a_local_path_and_never_carry_credentials() {
        use RemoteKind::*;
        assert_eq!(classify_remote("https://github.com/B3SK4RR/amban2.git"), Ok(GitHub));
        assert_eq!(classify_remote("https://github.com:8443/B3SK4RR/amban2.git"), Ok(Https));
        assert_eq!(classify_remote("https://example.com/mirror.git"), Ok(Https));
        assert_eq!(classify_remote("git@github.com:B3SK4RR/amban2.git"), Ok(Ssh));
        assert_eq!(classify_remote("ssh://git@github.com/B3SK4RR/amban2.git"), Ok(Ssh));
        assert_eq!(classify_remote("file:///srv/amban.git"), Ok(Local));
        #[cfg(unix)]
        assert_eq!(classify_remote("/srv/amban.git"), Ok(Local));
        for bad in [
            "http://github.com/B3SK4RR/amban2.git",
            "git://github.com/B3SK4RR/amban2.git",
            "ext::sh -c touch% /tmp/pwned",
            "-uhelp",
            "--upload-pack=touch /tmp/pwned",
            "relative/path.git",
            "",
            "https://github.com/x\n.git",
            "ftp://example.com/x.git",
        ] {
            assert!(classify_remote(bad).is_err(), "{bad:?} should be rejected");
        }
        // a credential in the URL is refused, and the error never repeats it
        for leaky in ["https://x-access-token:ghp_SECRETSECRETSECRET1234@github.com/B3SK4RR/amban2.git", "https://ghp_SECRETSECRETSECRET1234@github.com/B3SK4RR/amban2.git", "ssh://git:hunter2@example.com/x.git"] {
            let err = classify_remote(leaky).unwrap_err();
            assert!(!err.contains("SECRET") && !err.contains("hunter2"), "{err}");
        }
        assert!(is_official("https://github.com/B3SK4RR/amban2.git"));
        assert!(is_official("https://github.com/b3sk4rr/AMBAN2"));
        assert!(!is_official("https://github.com/someone/amban2.git"));
        assert_eq!(official_remote(), "https://github.com/B3SK4RR/amban2.git");
    }

    #[test]
    fn branch_names_are_validated() {
        for ok in ["main", "release/v1", "feature/self-update", "v1.2_x"] {
            assert!(valid_branch(ok), "{ok}");
        }
        for bad in ["", "-x", "/x", "x/", "a..b", "x.lock", "a//b", "a b", "a~1", "a^", "a:b", "@{-1}", ".hidden", "a/.b"] {
            assert!(!valid_branch(bad), "{bad:?}");
        }
    }

    #[test]
    fn install_record_round_trips_and_rejects_bad_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("install.toml");
        assert_eq!(InstallRecord::load(&path), Ok(None));
        let rec = InstallRecord {
            checkout: dir.path().join("amban2"),
            remote: official_remote().into(),
            branch: "main".into(),
            installed_commit: "0123456789abcdef0123456789abcdef01234567".into(),
        };
        write_atomic(&path, &rec.to_toml().unwrap()).unwrap();
        assert_eq!(InstallRecord::load(&path), Ok(Some(rec.clone())));
        for bad in [
            InstallRecord { installed_commit: "HEAD".into(), ..rec.clone() },
            InstallRecord { branch: "--force".into(), ..rec.clone() },
            InstallRecord { remote: "http://github.com/B3SK4RR/amban2.git".into(), ..rec.clone() },
            InstallRecord { checkout: PathBuf::from("relative"), ..rec.clone() },
        ] {
            fs::write(&path, toml::to_string(&bad).unwrap()).unwrap();
            assert!(matches!(InstallRecord::load(&path), Err(UpdateError::Failed(_))), "{bad:?}");
        }
    }

    #[test]
    fn policy_defaults_off_and_reads_the_update_table() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(UpdatePolicy::load(home.path()), Ok(UpdatePolicy::default()));
        fs::create_dir_all(config_dir(home.path())).unwrap();
        let cfg = config_dir(home.path()).join("config.toml");
        fs::write(&cfg, "[scope]\nanything = 1\n\n[update]\nrequire_signed = true\nallowed_signers = \"allowed_signers\"\n").unwrap();
        let p = UpdatePolicy::load(home.path()).unwrap();
        assert!(p.require_signed);
        assert_eq!(p.signers_path(home.path()), Some(config_dir(home.path()).join("allowed_signers")));
        fs::write(&cfg, "[update]\nallowed_signers = \"~/keys/signers\"\n").unwrap();
        assert_eq!(UpdatePolicy::load(home.path()).unwrap().signers_path(home.path()), Some(home.path().join("keys/signers")));
        // a typo in a security setting is an error, not a silent "off"
        fs::write(&cfg, "[update]\nrequire_signd = true\n").unwrap();
        assert!(UpdatePolicy::load(home.path()).is_err());
    }

    #[test]
    fn auth_debug_and_errors_never_show_the_token() {
        let token = "ghp_TESTTOKENtesttoken0123456789";
        assert_eq!(format!("{:?}", Auth::Token(token.into())), "Token(***)");
        let up = Updater {
            home: PathBuf::from("/nonexistent"),
            record: None,
            policy: UpdatePolicy::default(),
            auth: OnceCell::from(Auth::Token(token.into())),
            run_as: None,
            bin: PathBuf::from("/nonexistent/beskar"),
            target_dir: None,
            git: PathBuf::from("git"),
            sudo: PathBuf::from("sudo"),
            build_output: BuildOutput::Capture,
        };
        let b64 = base64(format!("x-access-token:{token}").as_bytes());
        let msg = up.redact(&format!("fatal: header {b64} token {token} and another ghp_abcdefghijklmnopqrstuvwxyz"));
        assert!(!msg.contains(token) && !msg.contains(&b64) && !msg.contains("ghp_abcdefghij"), "{msg}");
        let mut cmd = Command::new("git");
        assert!(apply_token_env(&mut cmd, "bad\ntoken").is_err());
        let err = apply_token_env(&mut cmd, "bad\ntoken").unwrap_err().to_string();
        assert!(!err.contains("bad\ntoken"));
    }

    /// Everything below drives real git against a local bare repo standing in for GitHub.
    #[cfg(unix)]
    mod repo {
        use super::*;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use tempfile::TempDir;

        /// Builds what `install.sh --build-only` would: a "binary" naming the commit it came from,
        /// plus the uid it ran as and its environment, for the privilege and token checks.
        const FAKE_INSTALL_SH: &str = r#"#!/bin/sh
set -e
cd "$(dirname "$0")"
if [ "${1:-}" != "--build-only" ]; then echo "fake install.sh wants --build-only" >&2; exit 2; fi
out="${CARGO_TARGET_DIR:-target}/release"
mkdir -p "$out"
printf 'beskar-build %s\n' "$(git rev-parse HEAD)" > "$out/beskar"
id -u > "$out/build-uid"
env > "$out/build-env"
"#;

        fn git_in(dir: &Path, args: &[&str]) -> String {
            let out = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false"])
                .args(["-c", "init.defaultBranch=main", "-c", "safe.directory=*", "-c", "advice.detachedHead=false"])
                .args(args)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .output()
                .expect("git runs");
            assert!(out.status.success(), "git {args:?} in {}: {}", dir.display(), String::from_utf8_lossy(&out.stderr));
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        }

        fn write_script(path: &Path, body: &str) {
            fs::write(path, body).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn read(p: &Path) -> String {
            fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
        }

        struct Fixture {
            _tmp: TempDir,
            root: PathBuf,
            bare: PathBuf,
            dev: PathBuf,
            checkout: PathBuf,
            home: PathBuf,
            bin: PathBuf,
            first: String,
        }

        impl Fixture {
            fn new() -> Self {
                let tmp = tempfile::tempdir().unwrap();
                let root = tmp.path().to_path_buf();
                let bare = root.join("remote.git");
                git_in(&root, &["init", "--quiet", "--bare", "--initial-branch=main", bare.to_str().unwrap()]);
                let dev = root.join("dev");
                git_in(&root, &["clone", "--quiet", bare.to_str().unwrap(), dev.to_str().unwrap()]);
                write_script(&dev.join("install.sh"), FAKE_INSTALL_SH);
                fs::write(dev.join(".gitignore"), "target/\n").unwrap();
                fs::write(dev.join("README"), "v1\n").unwrap();
                git_in(&dev, &["add", "-A"]);
                git_in(&dev, &["commit", "--quiet", "-m", "first"]);
                git_in(&dev, &["push", "--quiet", "origin", "HEAD:refs/heads/main"]);
                let checkout = root.join("checkout");
                git_in(&root, &["clone", "--quiet", bare.to_str().unwrap(), checkout.to_str().unwrap()]);
                let first = git_in(&checkout, &["rev-parse", "HEAD"]);
                let home = root.join("home");
                fs::create_dir_all(config_dir(&home)).unwrap();
                let bin_dir = root.join("bin");
                fs::create_dir(&bin_dir).unwrap();
                let bin = bin_dir.join("beskar");
                fs::write(&bin, "old\n").unwrap();
                let rec = InstallRecord { checkout: checkout.clone(), remote: bare.to_str().unwrap().into(), branch: "main".into(), installed_commit: first.clone() };
                write_atomic(&record_path(&home), &rec.to_toml().unwrap()).unwrap();
                Fixture { _tmp: tmp, root, bare, dev, checkout, home, bin, first }
            }

            /// A new upstream commit, optionally signed with an ssh key.
            fn push_commit(&self, msg: &str, signing_key: Option<&Path>) -> String {
                let readme = self.dev.join("README");
                fs::write(&readme, format!("{}{msg}\n", read(&readme))).unwrap();
                git_in(&self.dev, &["add", "-A"]);
                match signing_key {
                    Some(k) => git_in(&self.dev, &["-c", "gpg.format=ssh", "-c", &format!("user.signingkey={}", k.display()), "commit", "--quiet", "-S", "-m", msg]),
                    None => git_in(&self.dev, &["commit", "--quiet", "-m", msg]),
                };
                git_in(&self.dev, &["push", "--quiet", "--force", "origin", "HEAD:refs/heads/main"]);
                git_in(&self.dev, &["rev-parse", "HEAD"])
            }

            fn updater(&self) -> Updater {
                Updater {
                    home: self.home.clone(),
                    record: InstallRecord::load(&record_path(&self.home)).unwrap(),
                    policy: UpdatePolicy::default(),
                    auth: OnceCell::from(Auth::Anonymous),
                    run_as: None,
                    bin: self.bin.clone(),
                    target_dir: None,
                    git: PathBuf::from("git"),
                    sudo: PathBuf::from("sudo"),
                    build_output: BuildOutput::Capture,
                }
            }

            fn head(&self) -> String {
                git_in(&self.checkout, &["rev-parse", "HEAD"])
            }

            fn record(&self) -> InstallRecord {
                InstallRecord::load(&record_path(&self.home)).unwrap().unwrap()
            }

            fn prev_record(&self) -> Option<InstallRecord> {
                InstallRecord::load(&prev_record_path(&self.home)).unwrap()
            }
        }

        fn update(up: &Updater) -> Result<UpdateInfo, UpdateError> {
            up.update(&mut |_| {})
        }

        #[test]
        fn fast_forward_update_installs_keeps_prev_and_records() {
            let fx = Fixture::new();
            let second = fx.push_commit("second", None);
            let mut steps = Vec::new();
            let info = fx.updater().update(&mut |s| steps.push(s)).unwrap();
            assert_eq!(info.current, fx.first);
            assert_eq!(info.latest, second);
            assert_eq!(info.changelog.len(), 1);
            assert!(info.changelog[0].ends_with(" second"), "{:?}", info.changelog);
            assert_eq!(fx.head(), second);
            assert_eq!(read(&fx.bin), format!("beskar-build {second}\n"));
            assert_eq!(read(&prev_bin(&fx.bin)), "old\n");
            assert_eq!(fs::metadata(&fx.bin).unwrap().permissions().mode() & 0o777, 0o755);
            assert_eq!(fx.record().installed_commit, second);
            assert_eq!(fx.prev_record().unwrap().installed_commit, fx.first);
            assert!(matches!(steps.first(), Some(Step::Fetch { auth: "anonymous", .. })), "{steps:?}");
            assert!(steps.iter().any(|s| matches!(s, Step::FastForward { .. })));
            assert!(steps.iter().any(|s| matches!(s, Step::Install { sudo: false, .. })));
            // the checkout's own branches and remotes are not touched by the fetch
            assert_eq!(git_in(&fx.checkout, &["rev-parse", "origin/main"]), fx.first);

            // a second run is a no-op
            let again = update(&fx.updater()).unwrap();
            assert_eq!((again.current.as_str(), again.latest.as_str(), again.changelog.len()), (second.as_str(), second.as_str(), 0));
            assert_eq!(read(&prev_bin(&fx.bin)), "old\n");
        }

        #[test]
        fn check_reports_and_never_installs() {
            let fx = Fixture::new();
            assert_eq!(fx.updater().check(), Ok(None));
            let second = fx.push_commit("second", None);
            let third = fx.push_commit("third", None);
            let info = fx.updater().check().unwrap().expect("an update");
            assert_eq!((info.current.as_str(), info.latest.as_str()), (fx.first.as_str(), third.as_str()));
            assert_eq!(info.changelog.len(), 2);
            assert!(info.changelog[0].ends_with(" third") && info.changelog[1].ends_with(" second"));
            assert_eq!(fx.head(), fx.first);
            assert_eq!(read(&fx.bin), "old\n");
            assert!(!prev_bin(&fx.bin).exists());
            assert_eq!(fx.record().installed_commit, fx.first);
            assert!(!second.is_empty());
        }

        #[test]
        fn non_fast_forward_aborts_with_nothing_changed() {
            let fx = Fixture::new();
            let second = fx.push_commit("second", None);
            update(&fx.updater()).unwrap();
            // upstream rewrites history: drop "second", push something else in its place
            git_in(&fx.dev, &["reset", "--quiet", "--hard", &fx.first]);
            let rewritten = fx.push_commit("rewritten", None);
            assert_ne!(rewritten, second);
            assert_eq!(update(&fx.updater()), Err(UpdateError::NotFastForward));
            assert_eq!(fx.updater().check(), Err(UpdateError::NotFastForward));
            assert_eq!(fx.head(), second);
            assert_eq!(read(&fx.bin), format!("beskar-build {second}\n"));
            assert_eq!(read(&prev_bin(&fx.bin)), "old\n");
            assert_eq!(fx.record().installed_commit, second);
        }

        #[test]
        fn local_commits_in_the_checkout_abort_too() {
            let fx = Fixture::new();
            fs::write(fx.checkout.join("LOCAL"), "mine\n").unwrap();
            git_in(&fx.checkout, &["add", "LOCAL"]);
            git_in(&fx.checkout, &["commit", "--quiet", "-m", "local"]);
            let local = fx.head();
            fx.push_commit("second", None);
            assert_eq!(update(&fx.updater()), Err(UpdateError::NotFastForward));
            assert_eq!(fx.head(), local);
            assert_eq!(read(&fx.bin), "old\n");
        }

        #[test]
        fn dirty_or_switched_checkouts_abort() {
            let fx = Fixture::new();
            fx.push_commit("second", None);
            fs::write(fx.checkout.join("README"), "edited locally\n").unwrap();
            let err = update(&fx.updater()).unwrap_err().to_string();
            assert!(err.contains("local changes"), "{err}");
            assert_eq!(fx.head(), fx.first);
            git_in(&fx.checkout, &["checkout", "--quiet", "--", "README"]);
            git_in(&fx.checkout, &["checkout", "--quiet", "-b", "experiment"]);
            let err = update(&fx.updater()).unwrap_err().to_string();
            assert!(err.contains("experiment"), "{err}");
            assert_eq!(read(&fx.bin), "old\n");
        }

        #[test]
        fn rollback_swaps_binary_and_record_and_undoes_itself() {
            let fx = Fixture::new();
            let err = fx.updater().rollback().unwrap_err().to_string();
            assert!(err.contains("nothing to roll back"), "{err}");
            let second = fx.push_commit("second", None);
            update(&fx.updater()).unwrap();

            assert_eq!(fx.updater().rollback(), Ok(Some(fx.first.clone())));
            assert_eq!(read(&fx.bin), "old\n");
            assert_eq!(read(&prev_bin(&fx.bin)), format!("beskar-build {second}\n"));
            assert_eq!(fx.record().installed_commit, fx.first);
            assert_eq!(fx.prev_record().unwrap().installed_commit, second);
            // after a rollback, update offers the newer build again
            assert_eq!(fx.updater().check().unwrap().map(|i| i.latest), Some(second.clone()));

            assert_eq!(fx.updater().rollback(), Ok(Some(second.clone())));
            assert_eq!(read(&fx.bin), format!("beskar-build {second}\n"));
            assert_eq!(fx.record().installed_commit, second);
        }

        #[test]
        fn token_never_reaches_argv_the_build_or_an_error() {
            let fx = Fixture::new();
            let token = "ghp_ARGVCHECKtoken0123456789abcdef";
            let b64 = base64(format!("x-access-token:{token}").as_bytes());
            // a git that logs its argv (what /proc/<pid>/cmdline shows) and whether the header
            // arrived through the environment, then runs the real git
            let log = fx.root.join("argv.log");
            let shim = fx.root.join("git-shim");
            write_script(
                &shim,
                &format!(
                    "#!/bin/sh\nprintf 'argv:' >> '{log}'\nfor a in \"$@\"; do printf ' %s' \"$a\" >> '{log}'; done\nprintf '\\n' >> '{log}'\nenv | grep -q '^GIT_CONFIG_VALUE_.*Authorization' && echo 'header-via-env' >> '{log}'\nexec git \"$@\"\n",
                    log = log.display()
                ),
            );
            let second = fx.push_commit("second", None);
            let mut up = fx.updater();
            up.git = shim.clone();
            up.auth = OnceCell::from(Auth::Token(token.into()));
            let info = up.update(&mut |_| {}).unwrap();
            assert_eq!(info.latest, second);
            let logged = read(&log);
            assert!(logged.contains(" fetch "), "{logged}");
            assert!(logged.contains("header-via-env"), "the fetch got its header from the environment: {logged}");
            assert!(!logged.contains(token) && !logged.contains(&b64), "token in argv: {logged}");
            let build_env = read(&fx.checkout.join("target/release/build-env"));
            assert!(!build_env.contains(token) && !build_env.contains(&b64), "token in the build env");

            // a failing fetch: the error carries git's message, never the token
            let mut up = fx.updater();
            up.git = shim;
            up.auth = OnceCell::from(Auth::Token(token.into()));
            up.record.as_mut().unwrap().remote = fx.root.join("missing.git").to_str().unwrap().into();
            let err = up.check().unwrap_err().to_string();
            assert!(err.contains("git fetch failed"), "{err}");
            assert!(!err.contains(token) && !err.contains(&b64), "{err}");
        }

        #[test]
        fn token_header_reaches_git_through_env_config() {
            let token = "ghp_ENVCHECKtoken0123456789abcdef";
            let home = tempfile::tempdir().unwrap();
            let mut cmd = Command::new("git");
            cmd.env("HOME", home.path()).env("GIT_CONFIG_NOSYSTEM", "1").env_remove("GIT_CONFIG_COUNT");
            apply_token_env(&mut cmd, token).unwrap();
            cmd.args(["config", "--get", GITHUB_HEADER_KEY]);
            assert!(cmd.get_args().all(|a| !a.to_string_lossy().contains(token)));
            let out = cmd.output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), token_header(token));
            // scoped to github.com: another host never gets it
            let mut cmd = Command::new("git");
            cmd.env("HOME", home.path()).env("GIT_CONFIG_NOSYSTEM", "1").env_remove("GIT_CONFIG_COUNT");
            apply_token_env(&mut cmd, token).unwrap();
            cmd.args(["config", "--get-urlmatch", "http.extraHeader", "https://example.com/x.git"]);
            assert_eq!(String::from_utf8_lossy(&cmd.output().unwrap().stdout).trim(), "");
        }

        fn envs(cmd: &Command) -> Vec<(String, Option<String>)> {
            cmd.get_envs().map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|v| v.to_string_lossy().into_owned()))).collect()
        }

        #[test]
        fn fetch_and_build_commands_keep_the_token_out_of_argv() {
            let fx = Fixture::new();
            let token = "ghp_CMDCHECKtoken0123456789abcdef";
            let mut up = fx.updater();
            up.record.as_mut().unwrap().remote = official_remote().into();
            up.auth = OnceCell::from(Auth::Token(token.into()));
            let rec = up.record.clone().unwrap();

            let fetch = up.fetch_cmd(&rec).unwrap();
            let args: Vec<String> = fetch.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
            assert!(args.iter().all(|a| !a.contains(token) && !a.contains("Authorization")), "{args:?}");
            assert!(args.contains(&official_remote().to_string()), "the URL is the bare remote, no credential in it: {args:?}");
            let env = envs(&fetch);
            let header = token_header(token);
            assert!(env.iter().any(|(k, v)| k.starts_with("GIT_CONFIG_VALUE_") && v.as_deref() == Some(header.as_str())), "{env:?}");
            for k in TOKEN_ENV.iter().chain(&["GIT_TRACE_CURL", "GIT_CURL_VERBOSE", "GIT_SSL_NO_VERIFY"]) {
                assert!(env.iter().any(|(n, v)| n == k && v.is_none()), "{k} must be removed from git's environment");
            }

            let build = up.build_cmd(&rec, &fx.checkout.join("target"));
            let env = envs(&build);
            for k in TOKEN_ENV {
                assert!(env.iter().any(|(n, v)| n == k && v.is_none()), "{k} must be removed from the build's environment");
            }
            assert!(env.iter().all(|(_, v)| !v.as_deref().is_some_and(|v| v.contains(token) || v.contains("Authorization"))));
            assert!(build.get_args().all(|a| !a.to_string_lossy().contains(token)));
        }

        #[test]
        fn auth_order_is_gh_then_token_then_anonymous_and_github_only() {
            let fx = Fixture::new();
            let gh_ok = fx.root.join("gh-ok");
            write_script(&gh_ok, "#!/bin/sh\n[ \"$1 $2\" = \"auth status\" ] && exit 0\nexit 1\n");
            let gh_out = fx.root.join("gh-out");
            write_script(&gh_out, "#!/bin/sh\nexit 1\n");
            let mut up = fx.updater();
            up.record.as_mut().unwrap().remote = official_remote().into();
            let tok = || Some("ghp_ORDERtoken0123456789abcdef".to_string());
            assert_eq!(up.detect_auth(Some(&gh_ok), tok()), Auth::Gh(gh_ok.clone()));
            assert_eq!(up.detect_auth(Some(&gh_out), tok()), Auth::Token(tok().unwrap()));
            assert_eq!(up.detect_auth(None, tok()), Auth::Token(tok().unwrap()));
            assert_eq!(up.detect_auth(Some(&gh_out), None), Auth::Anonymous);
            assert_eq!(up.detect_auth(None, Some("   ".into())), Auth::Anonymous);
            // any remote that isn't github.com over https never gets gh or the token
            for other in ["https://example.com/mirror.git", "git@github.com:B3SK4RR/amban2.git", fx.bare.to_str().unwrap()] {
                up.record.as_mut().unwrap().remote = other.into();
                assert_eq!(up.detect_auth(Some(&gh_ok), tok()), Auth::Anonymous, "{other}");
            }
        }

        #[test]
        fn gh_becomes_the_only_credential_helper() {
            let fx = Fixture::new();
            let gh_log = fx.root.join("gh.log");
            let gh = fx.root.join("fake gh"); // a space in the path, to exercise the quoting
            write_script(&gh, &format!("#!/bin/sh\necho \"$*\" >> '{}'\nprintf 'username=x-access-token\\npassword=from-gh\\n'\n", gh_log.display()));
            let mut up = fx.updater();
            up.auth = OnceCell::from(Auth::Gh(gh.clone()));
            let mut cmd = up.git(&up.record.clone().unwrap());
            cmd.args(up.auth_args()).args(["credential", "fill"]).env("GIT_CONFIG_NOSYSTEM", "1").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            {
                use std::io::Write;
                child.stdin.take().unwrap().write_all(b"protocol=https\nhost=github.com\npath=B3SK4RR/amban2.git\n\n").unwrap();
            }
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let filled = String::from_utf8_lossy(&out.stdout);
            assert!(filled.contains("password=from-gh"), "{filled}");
            assert_eq!(read(&gh_log).trim(), "auth git-credential get");
        }

        fn ssh_keygen(path: &Path) -> bool {
            Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f"]).arg(path).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
        }

        #[test]
        fn signature_check_accepts_only_allowed_ssh_keys() {
            let fx = Fixture::new();
            let (good, rogue) = (fx.root.join("good_key"), fx.root.join("rogue_key"));
            if !ssh_keygen(&good) || !ssh_keygen(&rogue) {
                eprintln!("skipped: ssh-keygen is not available");
                return;
            }
            let signers = config_dir(&fx.home).join("allowed_signers");
            fs::write(&signers, format!("fixture@example.invalid namespaces=\"git\" {}", read(&good.with_extension("pub")))).unwrap();
            let policy = UpdatePolicy { require_signed: true, allowed_signers: Some(PathBuf::from("allowed_signers")) };
            let signed = |fx: &Fixture| {
                let mut up = fx.updater();
                up.policy = policy.clone();
                up
            };

            fx.push_commit("unsigned", None);
            assert_eq!(update(&signed(&fx)), Err(UpdateError::Unsigned));
            assert_eq!(signed(&fx).check(), Err(UpdateError::Unsigned));
            fx.push_commit("signed by a key nobody allowed", Some(&rogue));
            assert_eq!(update(&signed(&fx)), Err(UpdateError::Unsigned));
            assert_eq!((fx.head(), read(&fx.bin)), (fx.first.clone(), "old\n".to_string()));

            let good_tip = fx.push_commit("signed by the release key", Some(&good));
            assert_eq!(update(&signed(&fx)).unwrap().latest, good_tip);
            assert_eq!(fx.head(), good_tip);

            // switched on but pointing nowhere: refuse rather than skip the check
            let mut up = fx.updater();
            up.policy = UpdatePolicy { require_signed: true, allowed_signers: None };
            fx.push_commit("later", Some(&good));
            assert!(matches!(update(&up), Err(UpdateError::Failed(m)) if m.contains("allowed_signers")));
            // signing off (v1 default): the same unsigned history updates fine
            fx.push_commit("unsigned again", None);
            assert!(update(&fx.updater()).is_ok());
        }

        #[test]
        fn without_root_only_install_and_mv_go_through_sudo() {
            if crate::sys::is_root() {
                eprintln!("skipped: as root the install is done in-process");
                return;
            }
            let fx = Fixture::new();
            let second = fx.push_commit("second", None);
            let ro = fx.root.join("ro-bin");
            fs::create_dir(&ro).unwrap();
            let bin = ro.join("beskar");
            fs::write(&bin, "old\n").unwrap();
            fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).unwrap();
            let log = fx.root.join("sudo.log");
            let fake_sudo = fx.root.join("fake-sudo");
            write_script(
                &fake_sudo,
                &format!("#!/bin/sh\nchmod u+w '{ro}'\nprintf '%s\\n' \"$*\" >> '{log}'\n[ \"$1\" = \"-n\" ] && shift\nexec \"$@\"\n", ro = ro.display(), log = log.display()),
            );
            let mut up = fx.updater();
            up.bin = bin.clone();
            up.sudo = fake_sudo;
            let mut steps = Vec::new();
            up.update(&mut |s| steps.push(s)).unwrap();
            fs::set_permissions(&ro, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(steps.iter().any(|s| matches!(s, Step::Install { sudo: true, .. })));
            let calls: Vec<String> = read(&log).lines().map(|l| l.trim_start_matches("-n ").to_string()).collect();
            assert_eq!(calls.len(), 4, "{calls:?}");
            assert!(calls.iter().all(|c| c.starts_with("install -m 0755 ") || c.starts_with("mv -f ")), "{calls:?}");
            assert_eq!(read(&bin), format!("beskar-build {second}\n"));
            assert_eq!(read(&prev_bin(&bin)), "old\n");
        }

        #[test]
        fn install_sh_records_its_source() {
            let src = Path::new(env!("CARGO_MANIFEST_DIR"));
            let real_install = src.join("install.sh");
            if !src.join(".git").exists() {
                eprintln!("skipped: the source tree is not a git checkout");
                return;
            }
            let home = tempfile::tempdir().unwrap();
            let run = |extra: &[(&str, &str)]| {
                let mut cmd = Command::new("/bin/sh");
                cmd.arg(&real_install).arg("--record-only").env("HOME", home.path()).env_remove("BESKAR_UPDATE_REMOTE").env_remove("BESKAR_UPDATE_BRANCH");
                for (k, v) in extra {
                    cmd.env(k, v);
                }
                let out = cmd.output().unwrap();
                assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            };
            run(&[]);
            let rec = InstallRecord::load(&record_path(home.path())).unwrap().expect("install.sh wrote install.toml");
            assert_eq!(rec.checkout, src.canonicalize().unwrap());
            assert_eq!(rec.remote, official_remote());
            assert_eq!(rec.installed_commit, git_in(src, &["rev-parse", "HEAD"]));
            assert!(valid_branch(&rec.branch));
            run(&[("BESKAR_UPDATE_REMOTE", "/srv/mirror \"of\" amban.git"), ("BESKAR_UPDATE_BRANCH", "release/v1")]);
            let rec = InstallRecord::load(&record_path(home.path())).unwrap().unwrap();
            assert_eq!((rec.remote.as_str(), rec.branch.as_str()), ("/srv/mirror \"of\" amban.git", "release/v1"));
            assert!(!prev_record_path(home.path()).exists(), "--record-only never rotates the previous record");
        }

        #[test]
        fn install_sh_lists_every_apt_first_tool() {
            let sh = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh")).unwrap();
            let list = sh.split_once("TOOLS_APT=\"").and_then(|(_, r)| r.split_once('"')).expect("TOOLS_APT").0;
            let have: Vec<&str> = list.split_whitespace().collect();
            for d in crate::tools::CATALOG.iter().filter(|d| !crate::tools::on_demand(d.name)) {
                if crate::tools::routes(d).first() == Some(&crate::tools::Route::Apt) {
                    assert!(have.contains(&d.apt), "install.sh lacks {} ({})", d.apt, d.name);
                }
            }
        }

        /// Privilege drop end to end. Needs real root through sudo, so it is ignored by default; run it
        /// on the VM under `sudo -n` with `--ignored`.
        #[test]
        #[ignore = "needs root through sudo (SUDO_UID set)"]
        fn r15_git_and_build_run_as_sudo_uid_only_the_install_as_root() {
            let Some(run_as) = sudo_run_as() else {
                eprintln!("skipped: run me as root through sudo");
                return;
            };
            let fx = Fixture::new();
            let second = fx.push_commit("second", None);
            // the clone and the home belong to the user, as they would after a normal install
            let status = Command::new("chown").arg("-R").arg(format!("{}:{}", run_as.uid, run_as.gid)).arg(&fx.root).status().unwrap();
            assert!(status.success());
            // and the bin dir to root, like /usr/local/bin
            let root_bin = fx.root.join("root-bin");
            fs::create_dir(&root_bin).unwrap();
            let bin = root_bin.join("beskar");
            fs::write(&bin, "old\n").unwrap();
            let mut up = fx.updater();
            up.bin = bin.clone();
            up.run_as = Some(run_as.clone());
            let info = up.update(&mut |_| {}).unwrap();
            assert_eq!(info.latest, second);

            let owner = |p: &Path| fs::metadata(p).unwrap_or_else(|e| panic!("{}: {e}", p.display())).uid();
            let built = fx.checkout.join("target/release");
            assert_eq!(read(&built.join("build-uid")).trim(), run_as.uid.to_string(), "the build ran as SUDO_UID");
            assert_eq!(owner(&built.join("beskar")), run_as.uid);
            for p in [fx.checkout.join(".git/FETCH_HEAD"), fx.checkout.join(".git/ORIG_HEAD"), fx.checkout.join("README")] {
                assert_eq!(owner(&p), run_as.uid, "git ran as SUDO_UID: {}", p.display());
            }
            assert_eq!(owner(&bin), 0, "the installed binary is root's");
            assert_eq!(owner(&prev_bin(&bin)), 0);
            assert_eq!(owner(&record_path(&fx.home)), run_as.uid, "install.toml stays the user's");
            assert_eq!(owner(&prev_record_path(&fx.home)), run_as.uid);
            assert_eq!(read(&bin), format!("beskar-build {second}\n"));
        }
    }
}
