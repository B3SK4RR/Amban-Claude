//! Reads a failed run and proposes a fix: [`diagnose_failure`] returns a typed [`ic::Fix`], or says
//! the error is transient. It reads only the stderr tail, never stdout (target data), and never
//! installs a parsed name by itself: it must match the tool's own `dep_fixes` allowlist, else `Run`
//! (needs approval). `Elevate` is narrow: `raw_socket` tools, their exact `elevate_on` message only.
use crate::exec::child::SpawnSpec;
use crate::fact::model::FactKind;
use crate::install_coord::{self as ic, ArgvEdit};
use crate::lane::model::{Artifact, ConcurrencyClass, Lane};
use crate::parse::{Captured, ExitStatusKind};
use crate::tools::{self, PkgManager, ToolDef};
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

// ---------------------------------------------------------------------------------------------
// the typed diagnosis
// ---------------------------------------------------------------------------------------------

/// How the run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// exited on its own (`None`: killed by a signal it did not get from us)
    Exited(Option<i32>),
    TimedOut,
    /// never started; the reason is in the stderr tail
    SpawnFailed,
}

/// What kind of run failed, for the elevation rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunClass {
    /// a probe or scan lane: the only class that may elevate, and only for raw-socket tools
    Scan,
    /// a fetch-class lane (downloads into its loot dir): never elevates
    Fetch,
    /// a loot analyser (triggered by `loot` facts): never elevates
    Loot,
    /// heal's own package-manager commands: never elevates
    Heal,
}

impl RunClass {
    /// The class of a lane run. Fetch-class is decided twice: the lane's concurrency class or
    /// `{loot_dir}` artifact, and the spawn spec's `sandbox` flag.
    pub fn of(lane: &Lane, spec: &SpawnSpec) -> RunClass {
        if lane.when.fact == FactKind::Loot {
            RunClass::Loot
        } else if lane.class == ConcurrencyClass::Fetch || lane.artifact == Artifact::Dir || spec.is_fetch_class() {
            RunClass::Fetch
        } else {
            RunClass::Scan
        }
    }

    pub fn may_elevate(self) -> bool {
        self == RunClass::Scan
    }
}

/// One failed run, as the diagnosis sees it.
#[derive(Clone, Copy, Debug)]
pub struct Failure<'a> {
    /// the catalog tool whose allowlists apply (a lane's `tool`, or the tool heal is updating)
    pub tool: &'a str,
    /// the argv that ran
    pub argv: &'a [String],
    /// stderr only
    pub stderr_tail: &'a str,
    pub end: End,
    pub class: RunClass,
    /// the run already had root (a `needs_root` lane, or no `SUDO_UID` to drop to)
    pub ran_as_root: bool,
    /// the supervisor could re-run this lane as root (beskar is root and drops lanes to `SUDO_UID`)
    pub can_elevate: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Diagnosis {
    Fix { fix: ic::Fix, why: String },
    /// network/VPN/lock: the run ends `failed_transient`, no fix
    Transient(String),
    /// The tool's own "nothing known" answer (vulnx "No results"): the lookup ran and found nothing,
    /// so the run ends `empty` (classification `negative`), never `failed`.
    Negative(String),
}

impl Diagnosis {
    fn fix(fix: ic::Fix, why: impl Into<String>) -> Option<Diagnosis> {
        Some(Diagnosis::Fix { fix, why: why.into() })
    }

    fn advice(text: impl Into<String>) -> Option<Diagnosis> {
        let text = text.into();
        Some(Diagnosis::Fix { fix: ic::Fix::Advice(text.clone()), why: text })
    }
}

/// What the diagnosis may look at on this box besides the failure itself.
pub trait Probe {
    fn find(&self, bin: &str) -> Option<PathBuf>;
    fn exists(&self, path: &Path) -> bool;
}

/// The real box: the tool locator and the filesystem.
pub struct HostProbe;

impl Probe for HostProbe {
    fn find(&self, bin: &str) -> Option<PathBuf> {
        tools::find(bin)
    }
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }
}

/// Insecure-TLS flags, keyed by catalog tool: the only argv a TLS failure may add.
const INSECURE: &[(&str, &str, &[&str])] = &[("curl", "-k", &["--insecure"]), ("feroxbuster", "-k", &["--insecure"]), ("wget", "--no-check-certificate", &[])];

fn basename(a: &str) -> &str {
    a.rsplit('/').next().unwrap_or(a)
}

/// Where the tool's own binary sits in `argv`: index 0, or behind the catalog's proxy wrapper
/// (`graftcp [options] <tool> ...`). A package manager whose package argument is the tool's name
/// is not the tool running.
fn program_index(argv: &[String], d: &ToolDef) -> Option<usize> {
    let first = basename(argv.first()?);
    if d.bins.contains(&first) {
        return Some(0);
    }
    if first == "graftcp" {
        return argv.iter().position(|a| d.bins.contains(&basename(a)));
    }
    None
}

/// A parsed module or library name is usable only if it is a plain name (`^[A-Za-z0-9_.-]{1,64}$`)
/// that does not start with `-` or `.`, so it can never read as an option.
fn valid_name(raw: &str) -> Option<&str> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$").unwrap());
    re.is_match(raw).then_some(raw)
}

/// Network, VPN and lock errors: the run is re-runnable, not fixable.
pub fn transient(stderr: &str) -> Option<&'static str> {
    let low = stderr.to_lowercase();
    let has = |n: &str| low.contains(n);
    if has("could not get lock") || has("unable to acquire the dpkg frontend lock") || has("unable to lock the administration directory") {
        Some("the package manager is locked by another process")
    } else if has("network is unreachable") {
        Some("the network is unreachable")
    } else if has("no route to host") {
        Some("no route to the target: check the VPN (tun0) and routes")
    } else if has("connection reset by peer") {
        Some("the connection was reset")
    } else if has("temporary failure in name resolution") {
        Some("DNS lookups are failing right now")
    } else {
        None
    }
}

/// The diagnosis. `None` when nothing is recognised.
pub fn diagnose_failure(f: &Failure, probe: &dyn Probe) -> Option<Diagnosis> {
    let def = tools::def_for(f.tool);
    let name = def.map(|d| d.name).unwrap_or(f.tool);
    let err = f.stderr_tail;
    let low = err.to_lowercase();

    match f.end {
        End::SpawnFailed => return spawn_failed(def, name, &low),
        End::TimedOut => {
            return Diagnosis::advice(format!("`{}` hit its time limit: the target may be slow or rate limiting. Raise the lane's `timeout`, or use the stealth profile.", name));
        }
        End::Exited(_) => {}
    }
    if let Some(why) = transient(err) {
        return Some(Diagnosis::Transient(why.to_string()));
    }
    if let Some(d) = def {
        if let Some(i) = program_index(f.argv, d) {
            let tool_rules = [
                elevation(d, f, err),
                python_module(d, err),
                ruby_library(d, f.argv, i, err, probe),
                encoding(d, err),
                tls(d, f.argv, &low),
                wordlist(f.argv, &low, probe),
                no_record(d, err),
                command_not_found(d, err),
                unknown_option(d, f.argv, i, err),
            ];
            if let Some(found) = tool_rules.into_iter().flatten().next() {
                return Some(found);
            }
        }
    }
    generic(name, &low)
}

fn spawn_failed(def: Option<&'static ToolDef>, name: &str, low: &str) -> Option<Diagnosis> {
    if low.contains("no such file") || low.contains("not found") || low.contains("os error 2") {
        return match def {
            Some(d) => Diagnosis::fix(ic::Fix::Install { tool: d.name }, format!("`{}` is not installed", d.name)),
            None => Diagnosis::advice(format!("`{}` is not installed and is not a catalog tool: install it yourself", name)),
        };
    }
    if low.contains("permission denied") || low.contains("os error 13") {
        return Diagnosis::advice(format!("`{}` exists but is not executable: chmod +x $(command -v {})", name, name));
    }
    Diagnosis::advice(format!("`{}` could not start: {}", name, low.lines().next().unwrap_or("").trim()))
}

/// Raw-socket tools only, on their own exact messages, never fetch/loot/heal runs.
fn elevation(d: &'static ToolDef, f: &Failure, err: &str) -> Option<Diagnosis> {
    if !d.needs_elevation(err) {
        return None;
    }
    if !f.class.may_elevate() {
        return Diagnosis::advice(format!("`{}` wants raw sockets, but fetch, loot and heal runs never run as root", d.name));
    }
    if f.ran_as_root {
        return Diagnosis::advice(format!("`{}` already ran as root and still has no raw-socket access (missing CAP_NET_RAW?)", d.name));
    }
    if f.can_elevate {
        return Diagnosis::fix(ic::Fix::Elevate, format!("`{}` needs raw sockets for this scan: re-run this one lane as root", d.name));
    }
    let edits = unprivileged_fallback(d.name, f.argv);
    if !edits.is_empty() {
        return Diagnosis::fix(ic::Fix::Edit(edits), format!("`{}` needs root for this scan and beskar cannot elevate: fall back to a connect scan without OS detection", d.name));
    }
    Diagnosis::advice(format!("`{}` needs root for this scan: run beskar through sudo", d.name))
}

/// nmap without root: `-sS` → `-sT`, drop `-O`. UDP has no unprivileged form.
fn unprivileged_fallback(tool: &str, argv: &[String]) -> Vec<ArgvEdit> {
    let has = |x: &str| argv.iter().any(|a| a == x);
    if tool != "nmap" || has("-sU") {
        return vec![];
    }
    let mut edits = vec![];
    if has("-sS") {
        edits.push(ArgvEdit::Remove("-sS"));
        edits.push(ArgvEdit::InsertAfterProgram("-sT"));
    }
    if has("-O") {
        edits.push(ArgvEdit::Remove("-O"));
    }
    edits
}

/// The catalog row for a parsed module/library name: the full name first, then its top level.
fn allowlisted(d: &'static ToolDef, full: &str, top: &str) -> Option<(&'static str, PkgManager)> {
    d.dep_fixes.iter().find(|(m, _, _)| *m == full).or_else(|| d.dep_fixes.iter().find(|(m, _, _)| *m == top)).map(|(_, p, mgr)| (*p, *mgr))
}

fn python_module(d: &'static ToolDef, err: &str) -> Option<Diagnosis> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"(?:ModuleNotFoundError|ImportError): No module named '?([^'"\s]+)"#).unwrap());
    let raw = re.captures(err)?.get(1)?.as_str();
    let Some(module) = valid_name(raw) else {
        return Diagnosis::advice(format!("`{}` reported a missing Python module whose name is not a plain module name; not acting on it", d.name));
    };
    let top = module.split('.').next().unwrap_or(module);
    match allowlisted(d, module, top) {
        Some((package, manager)) => Diagnosis::fix(
            ic::Fix::InstallDep { tool: d.name, package, manager },
            format!("Python module `{}` is missing; `{}`'s catalog maps it to `{}`", module, d.name, package),
        ),
        None => {
            let argv: Vec<String> = if !d.pipx.is_empty() && d.apt.is_empty() {
                vec!["pipx".into(), "inject".into(), pipx_venv(d), top.into()]
            } else {
                ["python3", "-m", "pip", "install", "--break-system-packages", top].iter().map(|s| s.to_string()).collect()
            };
            Diagnosis::fix(ic::Fix::Run { why: format!("Python module `{}` is missing and is not in `{}`'s allowlist", module, d.name), argv }, format!("Python module `{}` is missing (needs approval)", module))
        }
    }
}

fn ruby_library(d: &'static ToolDef, argv: &[String], i: usize, err: &str, probe: &dyn Probe) -> Option<Diagnosis> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"cannot load such file -- (\S+) \(LoadError\)").unwrap());
    let raw = re.captures(err)?.get(1)?.as_str();
    let top = raw.split('/').next().unwrap_or(raw);
    let Some(lib) = valid_name(top) else {
        return Diagnosis::advice(format!("`{}` reported a missing Ruby library whose name is not a plain name; not acting on it", d.name));
    };
    // A Debian-packaged Ruby tool under an rbenv/rvm ruby that shadows the system one: the system
    // ruby can see its libraries. Shown as an approval, with the exact argv.
    let system_ruby = Path::new("/usr/bin/ruby");
    if let Some(script) = probe.find(basename(&argv[i])) {
        let shadowed = probe.find("ruby").map(|r| r != system_ruby).unwrap_or(false);
        if script.starts_with("/usr/") && probe.exists(system_ruby) && shadowed {
            let mut run: Vec<String> = argv[..i].to_vec();
            run.push(system_ruby.display().to_string());
            run.push(script.display().to_string());
            run.extend(argv[i + 1..].iter().cloned());
            return Diagnosis::fix(
                ic::Fix::Run { why: format!("`{}` is a Ruby script and the active ruby cannot see its libraries; the system ruby can", d.name), argv: run },
                format!("Ruby library `{}` is missing for the active ruby", lib),
            );
        }
    }
    match allowlisted(d, raw, lib) {
        Some((package, manager)) => Diagnosis::fix(
            ic::Fix::InstallDep { tool: d.name, package, manager },
            format!("Ruby library `{}` is missing; `{}`'s catalog maps it to `{}`", lib, d.name, package),
        ),
        None => Diagnosis::fix(
            ic::Fix::Run { why: format!("Ruby library `{}` is missing and is not in `{}`'s allowlist", lib, d.name), argv: vec!["gem".into(), "install".into(), lib.into()] },
            format!("Ruby library `{}` is missing (needs approval)", lib),
        ),
    }
}

/// Encoding/locale crashes map to the catalog's `set_env` pairs, never values from the output.
fn encoding(d: &'static ToolDef, err: &str) -> Option<Diagnosis> {
    const MARKERS: &[&str] = &["UnicodeEncodeError", "UnicodeDecodeError", "codec can't encode", "codec can't decode", "Setting locale failed", "Wide character in", "Cannot set LC_"];
    if !MARKERS.iter().any(|m| err.contains(m)) {
        return None;
    }
    if d.set_env.is_empty() {
        return Diagnosis::advice(format!("`{}` hit an encoding error and its catalog entry has no environment fix", d.name));
    }
    let pairs = d.set_env.iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join(" ");
    Diagnosis::fix(ic::Fix::Edit(d.set_env.iter().map(|(k, v)| ArgvEdit::SetEnv(k, v)).collect()), format!("`{}` hit an encoding error: retry with {} (catalog)", d.name, pairs))
}

fn tls(d: &'static ToolDef, argv: &[String], low: &str) -> Option<Diagnosis> {
    let (_, flag, aliases) = INSECURE.iter().find(|(t, _, _)| *t == d.name)?;
    let cert = ["certificate verify failed", "self signed", "self-signed", "unable to get local issuer", "certificate has expired", "ssl certificate problem", "cannot verify"];
    if !(low.contains("ssl") || low.contains("tls") || low.contains("certificate")) || !cert.iter().any(|c| low.contains(c)) {
        return None;
    }
    if argv.iter().any(|a| a == flag || aliases.contains(&a.as_str())) {
        return None;
    }
    Diagnosis::fix(ic::Fix::Edit(vec![ArgvEdit::InsertAfterProgram(flag)]), format!("the target's TLS certificate is not trusted (normal for labs and internal hosts): retry `{}` with {}", d.name, flag))
}

fn wordlist(argv: &[String], low: &str, probe: &dyn Probe) -> Option<Diagnosis> {
    let names_one = argv.iter().any(|a| {
        let a = a.to_lowercase();
        a.contains("seclists") || a.contains("/usr/share/wordlists/")
    });
    let missing = ["no such file", "could not open", "cannot open", "does not exist", "not found"].iter().any(|m| low.contains(m));
    if !names_one || !missing {
        return None;
    }
    let seclists = tools::def_for("seclists")?;
    if probe.find(seclists.name).is_none() {
        return Diagnosis::fix(ic::Fix::Install { tool: seclists.name }, "the lane's wordlist is missing: install seclists");
    }
    Diagnosis::advice("the lane names a wordlist that does not exist although seclists is installed: check the path")
}

/// Lookup tools that exit non-zero when the database simply has no record: their own "no result"
/// line, per catalog tool. A negative answer, never a missing tool or a fix.
const NO_RECORD: &[(&str, &str)] = &[("vulnx", "No results")];

/// A lookup tool's own "nothing known" answer (vulnx: `[FTL] No results: not found: resource does
/// not exist: NVD has no product vsftpd:vsftpd`, exit 1). A negative result, not a failure. The
/// product named is the CPE beskar built, shown only when it is a plain `vendor:product`.
fn no_record(d: &'static ToolDef, err: &str) -> Option<Diagnosis> {
    let (_, marker) = NO_RECORD.iter().find(|(t, _)| *t == d.name)?;
    let text = crate::fact::sanitize::clean(err.as_bytes());
    let line = text.lines().find(|l| l.contains(marker))?;
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"has no product ([A-Za-z0-9_.+~-]{1,64}:[A-Za-z0-9_.+~-]{1,64})\s*$").unwrap());
    let what = match re.captures(line.trim_end()).and_then(|c| c.get(1)) {
        Some(p) => format!("NVD has no product `{}`", p.as_str()),
        None => "no record for this lookup".to_string(),
    };
    Some(Diagnosis::Negative(format!("`{}` found nothing ({}): a negative lookup, not a missing tool; nothing to fix", d.name, what)))
}

fn command_not_found(d: &'static ToolDef, err: &str) -> Option<Diagnosis> {
    static RE: OnceLock<Regex> = OnceLock::new();
    // a shell's own message ends the line (`sh: 1: foo: not found`, `bash: foo: command not found`);
    // "not found" inside a longer message is not a missing command (vulnx: "No results: not found:
    // resource does not exist")
    let re = RE.get_or_init(|| Regex::new(r"(?m)([A-Za-z0-9_.+-]{1,64}): (?:command )?not found[ \t]*\r?$").unwrap());
    let missing = re.captures(err)?.get(1)?.as_str();
    if d.bins.contains(&missing) {
        return Diagnosis::fix(ic::Fix::Install { tool: d.name }, format!("`{}` is not installed", d.name));
    }
    Diagnosis::advice(format!("`{}` calls `{}`, which is not installed", d.name, missing))
}

/// The tool's own parser refused an option we passed (Go's flag, pflag, argparse, clap, getopt).
fn unknown_option(d: &'static ToolDef, argv: &[String], i: usize, err: &str) -> Option<Diagnosis> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?:flag provided but not defined: |unknown (?:long |shorthand )?flag:? |unrecognized arguments: |[Uu]nexpected argument |unrecognized option |unknown option:? |invalid option: )['\u{2018}]?(-{1,2}[A-Za-z0-9][A-Za-z0-9-]{0,40})").unwrap()
    });
    let option = re.captures(err)?.get(1)?.as_str();
    // our own options only: the rest of stderr can hold the target's text
    argv.iter().skip(i + 1).find(|a| a.split('=').next() == Some(option))?;
    Diagnosis::fix(ic::Fix::Replace { tool: d.name, path: argv[i].clone().into(), option: option.to_string() }, format!("this `{}` doesn't take {}", d.name, option))
}

/// Advice only: nothing here is a fix, and nothing elevates.
fn generic(name: &str, low: &str) -> Option<Diagnosis> {
    let has = |n: &str| low.contains(n);
    if has("too many open files") {
        return Diagnosis::advice("the open-file limit is too low for this scan: raise it (`ulimit -n 8192`) in the shell that starts beskar");
    }
    if has("name or service not known") || has("could not resolve") || has("failed to resolve") || has("nodename nor servname") {
        return Diagnosis::advice("the hostname does not resolve: check the spelling, your DNS, or use the IP");
    }
    if has("connection refused") {
        return Diagnosis::advice("the port answered during the sweep but refuses now: the service restarted, or something is rate-limiting or firewalling you");
    }
    if has("permission denied") || has("operation not permitted") {
        return Diagnosis::advice(format!("`{}` hit a permission error on a local file or socket; beskar never elevates on generic permission errors", name));
    }
    None
}

// ---------------------------------------------------------------------------------------------
// applying fixes
// ---------------------------------------------------------------------------------------------

/// An argv after typed edits, plus the environment the edits set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edited {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
}

impl Edited {
    /// One argv for runners that take no environment (self-heal): `env K=V … argv`.
    pub fn command(&self) -> Vec<String> {
        if self.env.is_empty() {
            return self.argv.clone();
        }
        let mut v = vec!["env".to_string()];
        v.extend(self.env.iter().map(|(k, val)| format!("{}={}", k, val)));
        v.extend(self.argv.iter().cloned());
        v
    }
}

/// Applies typed edits to an argv vector. Elements are never joined or re-split, so `Host: FUZZ.box.htb`
/// stays one element. `Remove` never touches the program itself. A `SetEnv` pair not in the tool's
/// catalog `set_env` table is refused.
pub fn apply_edits(tool: &str, argv: &[String], edits: &[ArgvEdit]) -> Result<Edited, String> {
    let def = tools::def_for(tool);
    let mut v = argv.to_vec();
    let mut env: Vec<(String, String)> = vec![];
    for e in edits {
        let prog = def.and_then(|d| program_index(&v, d)).unwrap_or(0);
        match e {
            ArgvEdit::InsertAfterProgram(flag) => {
                if !v.iter().skip(prog + 1).any(|a| a == flag) {
                    let at = (prog + 1).min(v.len());
                    v.insert(at, flag.to_string());
                }
            }
            ArgvEdit::Remove(x) => {
                let mut i = 0;
                v.retain(|a| {
                    i += 1;
                    i - 1 <= prog || a != x
                });
            }
            ArgvEdit::SetEnv(k, val) => {
                if !def.map(|d| d.set_env.contains(&(*k, *val))).unwrap_or(false) {
                    return Err(format!("`{}={}` is not in `{}`'s catalog set_env table", k, val, tool));
                }
                env.retain(|(ek, _)| ek != k);
                env.push((k.to_string(), val.to_string()));
            }
        }
    }
    Ok(Edited { argv: v, env })
}

/// The spec a lane re-runs with after an automatic fix (one retry per lane run). `None` for fixes
/// that are not automatic. `Elevate` sets `keep_root` on this one spec only, for a raw-socket tool in
/// a non-fetch spec.
pub fn retry_spec(tool: &str, spec: &SpawnSpec, fix: &ic::Fix) -> Option<SpawnSpec> {
    match fix {
        ic::Fix::Install { .. } | ic::Fix::InstallDep { .. } | ic::Fix::Replace { .. } => Some(spec.clone()),
        ic::Fix::Edit(edits) => {
            let ed = apply_edits(tool, &spec.argv, edits).ok()?;
            let mut s = spec.clone();
            s.argv = ed.argv;
            for (k, v) in ed.env {
                s.env.retain(|(ek, _)| *ek != k);
                s.env.push((k, v));
            }
            Some(s)
        }
        ic::Fix::Elevate => {
            let d = tools::def_for(tool)?;
            if !d.raw_socket || spec.is_fetch_class() {
                return None;
            }
            let mut s = spec.clone();
            s.keep_root = true;
            Some(s)
        }
        ic::Fix::Run { .. } | ic::Fix::Advice(_) => None,
    }
}

/// Can the supervisor re-run a lane as root? Only when beskar is root and drops lanes to `SUDO_UID`.
pub fn can_elevate_here() -> bool {
    crate::sys::is_root() && matches!(crate::sys::invoking_user(), Ok(Some(_)))
}

/// Diagnose a failed lane run. Reads `cap.stderr_tail` only, never `stdout_head`. `None` for a
/// cancelled run or when nothing is recognised.
pub fn diagnose_lane(lane: &Lane, spec: &SpawnSpec, cap: &Captured, can_elevate: bool) -> Option<Diagnosis> {
    let end = match cap.status {
        ExitStatusKind::Exited => End::Exited(cap.exit),
        ExitStatusKind::Signaled => End::Exited(None),
        ExitStatusKind::TimedOut => End::TimedOut,
        ExitStatusKind::SpawnFailed => End::SpawnFailed,
        ExitStatusKind::Cancelled | ExitStatusKind::TooBig => return None,
    };
    let stderr = stderr_text(&cap.stderr_tail);
    let f = Failure { tool: &lane.tool, argv: &spec.argv, stderr_tail: &stderr, end, class: RunClass::of(lane, spec), ran_as_root: spec.keep_root, can_elevate };
    diagnose_failure(&f, &HostProbe)
}

/// The last 64 KiB of a stderr tail, decoded lossily: enough for every rule.
fn stderr_text(tail: &[u8]) -> String {
    String::from_utf8_lossy(&tail[tail.len().saturating_sub(64 * 1024)..]).into_owned()
}

/// The stderr lines shown with a fix approval (`FixRequest.evidence`): the last 6 non-empty lines,
/// sanitised (no escape sequences or controls) and capped.
pub fn evidence(cap: &Captured) -> String {
    let text = crate::fact::sanitize::clean(stderr_text(&cap.stderr_tail).as_bytes());
    let tail = ic::tail(&text, 6);
    crate::fact::sanitize::clean_max(tail.as_bytes(), 1000)
}

/// The argv that installs one allowlisted dependency of `tool`. `sudo -n` for apt and gem unless
/// root; pipx injects into the tool's own venv.
pub fn dep_argv(tool: &str, package: &str, manager: PkgManager, root: bool) -> Vec<String> {
    match manager {
        PkgManager::Apt => ic::privileged(root, &["apt-get", "install", "-y", "-qq", package]),
        PkgManager::Gem => ic::privileged(root, &["gem", "install", package]),
        PkgManager::Pipx => {
            let venv = tools::def_for(tool).map(pipx_venv).unwrap_or_else(|| tool.to_string());
            vec!["pipx".into(), "inject".into(), venv, package.into()]
        }
        PkgManager::Pip => ["python3", "-m", "pip", "install", "--break-system-packages", package].iter().map(|s| s.to_string()).collect(),
    }
}

/// The pipx venv a tool lives in: its pipx spec when that is a plain name, else the tool's name
/// (`git+https://…/NetExec` installs as `netexec`).
fn pipx_venv(d: &ToolDef) -> String {
    if !d.pipx.is_empty() && valid_name(d.pipx).is_some() {
        d.pipx.to_string()
    } else {
        d.name.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::child::LaneDir;
    use std::collections::HashMap;
    use std::time::Duration;

    #[derive(Default)]
    struct FakeProbe {
        bins: HashMap<&'static str, PathBuf>,
        files: Vec<PathBuf>,
    }

    impl Probe for FakeProbe {
        fn find(&self, bin: &str) -> Option<PathBuf> {
            self.bins.get(bin).cloned()
        }
        fn exists(&self, path: &Path) -> bool {
            self.files.iter().any(|f| f == path)
        }
    }

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn run(tool: &str, argv: &[&str], stderr: &str, class: RunClass, can_elevate: bool) -> Option<Diagnosis> {
        let argv = v(argv);
        let f = Failure { tool, argv: &argv, stderr_tail: stderr, end: End::Exited(Some(1)), class, ran_as_root: false, can_elevate };
        diagnose_failure(&f, &FakeProbe::default())
    }

    fn fix_of(d: Option<Diagnosis>) -> Option<ic::Fix> {
        match d {
            Some(Diagnosis::Fix { fix, .. }) => Some(fix),
            _ => None,
        }
    }

    fn is_elevate(d: &Option<Diagnosis>) -> bool {
        matches!(d, Some(Diagnosis::Fix { fix: ic::Fix::Elevate, .. }))
    }

    // --- elevation ---------------------------------------------------------------------------------

    #[test]
    fn elevate_only_for_raw_socket_tools_on_their_exact_messages() {
        let nmap_msg = "You requested a scan type which requires root privileges.\nQUITTING!";
        assert!(is_elevate(&run("nmap", &["nmap", "-sS", "-p-", "10.0.0.1"], nmap_msg, RunClass::Scan, true)));
        assert!(is_elevate(&run("nmap", &["/usr/bin/nmap", "-O", "10.0.0.1"], "TCP/IP fingerprinting (for OS scan) requires root privileges.", RunClass::Scan, true)));
        assert!(is_elevate(&run("nmap", &["nmap", "-sU", "10.0.0.1"], "dnet: failed to open device eth0", RunClass::Scan, true)));
        assert!(is_elevate(&run("naabu", &["naabu", "-host", "10.0.0.1"], "[FTL] Could not run enumeration: could not setup ip4:tcp", RunClass::Scan, true)));
        // generic or near-miss text from the same tool never elevates
        for generic in ["socket: Operation not permitted", "Permission denied", "requires root", "you requested a scan type which requires root privileges."] {
            assert!(!is_elevate(&run("nmap", &["nmap", "-sS", "10.0.0.1"], generic, RunClass::Scan, true)), "{}", generic);
        }
        // the exact nmap message from a tool without raw_socket never elevates
        for tool in ["curl", "wget", "netexec", "smbclient", "ffuf"] {
            let argv = [tool, "x"];
            assert!(!is_elevate(&run(tool, &argv, nmap_msg, RunClass::Scan, true)), "{}", tool);
        }
        // nor from a tool outside the catalog
        assert!(!is_elevate(&run("rustscan", &["rustscan", "-a", "10.0.0.1"], nmap_msg, RunClass::Scan, true)));
    }

    #[test]
    fn an_ftp_reply_from_wget_never_elevates() {
        let stderr = "--2026-12-20 10:00:00--  ftp://anonymous:*password*@10.129.100.177:21/\n==> RETR secret.txt ... \n550 Operation not permitted\nNo such file 'secret.txt'.";
        for class in [RunClass::Fetch, RunClass::Scan, RunClass::Loot] {
            for can in [true, false] {
                let d = run("wget", &["wget", "-r", "-np", "-nH", "-P", "/data/loot/1/2/files", "ftp://anonymous:anonymous@10.129.100.177:21/"], stderr, class, can);
                assert!(!is_elevate(&d), "{:?} can_elevate={}: {:?}", class, can, d);
                assert!(!matches!(fix_of(d), Some(ic::Fix::Edit(_)) | Some(ic::Fix::Run { .. })));
            }
        }
    }

    #[test]
    fn fetch_loot_and_heal_runs_never_elevate() {
        let msg = "You requested a scan type which requires root privileges.";
        for class in [RunClass::Fetch, RunClass::Loot, RunClass::Heal] {
            let d = run("nmap", &["nmap", "-sS", "10.0.0.1"], msg, class, true);
            assert!(matches!(fix_of(d), Some(ic::Fix::Advice(_))), "{:?}", class);
        }
    }

    #[test]
    fn no_elevation_when_already_root_and_a_connect_scan_when_root_is_impossible() {
        let msg = "You requested a scan type which requires root privileges.";
        let argv = v(&["nmap", "-sS", "-O", "-p", "22,445", "10.0.0.1"]);
        let f = Failure { tool: "nmap", argv: &argv, stderr_tail: msg, end: End::Exited(Some(1)), class: RunClass::Scan, ran_as_root: true, can_elevate: true };
        assert!(matches!(fix_of(diagnose_failure(&f, &FakeProbe::default())), Some(ic::Fix::Advice(_))));
        let f = Failure { ran_as_root: false, can_elevate: false, ..f };
        let fix = fix_of(diagnose_failure(&f, &FakeProbe::default())).unwrap();
        assert_eq!(fix, ic::Fix::Edit(vec![ArgvEdit::Remove("-sS"), ArgvEdit::InsertAfterProgram("-sT"), ArgvEdit::Remove("-O")]));
        let ic::Fix::Edit(edits) = fix else { unreachable!() };
        assert_eq!(apply_edits("nmap", &argv, &edits).unwrap().argv, v(&["nmap", "-sT", "-p", "22,445", "10.0.0.1"]));
        // UDP has no unprivileged form
        let udp = v(&["nmap", "-sU", "10.0.0.1"]);
        let f = Failure { argv: &udp, ..f };
        assert!(matches!(fix_of(diagnose_failure(&f, &FakeProbe::default())), Some(ic::Fix::Advice(_))));
    }

    fn spec(dir: &Path, argv: &[&str], fetch: bool) -> SpawnSpec {
        let d = LaneDir::new(dir, 7, 12);
        SpawnSpec { argv: v(argv), engagement: 7, lane_run_id: 12, sandbox: fetch, cwd: None, dir: d, keep_root: false, env: vec![], timeout: Duration::from_secs(60) }
    }

    #[test]
    fn a_refused_option_replaces_the_tool() {
        let ask = |tool: &str, argv: &[&str], err: &str| {
            let argv = v(argv);
            let f = Failure { tool, argv: &argv, stderr_tail: err, end: End::Exited(Some(2)), class: RunClass::Scan, ran_as_root: false, can_elevate: false };
            fix_of(diagnose_failure(&f, &FakeProbe::default()))
        };
        let replace = |tool: &'static str, path: &str, option: &str| Some(ic::Fix::Replace { tool, path: path.into(), option: option.into() });
        let naabu = ["/usr/bin/naabu", "-host", "10.0.0.1", "-silent", "-duc", "-nc"];
        assert_eq!(ask("naabu", &naabu, "flag provided but not defined: -duc\n"), replace("naabu", "/usr/bin/naabu", "-duc"));
        let wrapped = ["/opt/graftcp", "--select_proxy_mode", "only_socks5", "/usr/bin/nxc", "smb", "10.0.0.1", "--generate-hosts-file", "x"];
        assert_eq!(ask("netexec", &wrapped, "usage: nxc [-h]\nnxc: error: unrecognized arguments: --generate-hosts-file x"), replace("netexec", "/usr/bin/nxc", "--generate-hosts-file"));
        assert_eq!(ask("feroxbuster", &["/usr/bin/feroxbuster", "--smart"], "error: unexpected argument '--smart' found"), replace("feroxbuster", "/usr/bin/feroxbuster", "--smart"));
        assert_eq!(ask("gowitness", &["/usr/bin/gowitness", "scan", "--skip-html"], "Error: unknown flag: --skip-html"), replace("gowitness", "/usr/bin/gowitness", "--skip-html"));
        assert_eq!(ask("wget", &["/usr/bin/wget", "--tries=1"], "wget: unrecognized option '--tries=1'"), replace("wget", "/usr/bin/wget", "--tries"));
        // not one we passed: text from the target, or another program's
        assert_eq!(ask("naabu", &naabu, "flag provided but not defined: -exec\n"), None);
        assert_eq!(ask("naabu", &naabu, "unknown flag: -; rm -rf /"), None);
    }

    #[test]
    fn elevation_is_per_lane_instance_never_the_whole_run() {
        let tmp = std::env::temp_dir();
        let syn = spec(&tmp, &["nmap", "-sS", "10.0.0.1"], false);
        let other = spec(&tmp, &["ffuf", "-u", "http://10.0.0.1/FUZZ"], false);
        let elevated = retry_spec("nmap", &syn, &ic::Fix::Elevate).unwrap();
        assert!(elevated.keep_root && elevated.argv == syn.argv && elevated.env == syn.env);
        assert!(!syn.keep_root, "the original spec is untouched");
        assert!(!other.keep_root);
        // only raw-socket tools, and never a fetch-class spec
        assert_eq!(retry_spec("ffuf", &other, &ic::Fix::Elevate), None);
        assert_eq!(retry_spec("wget", &spec(&tmp, &["wget", "ftp://x/"], true), &ic::Fix::Elevate), None);
        assert_eq!(retry_spec("nmap", &spec(&tmp, &["nmap", "-sS", "x"], true), &ic::Fix::Elevate), None);
    }

    // --- dependencies: stderr only, allowlist only ----------------------------------------------

    #[test]
    fn a_module_name_in_stdout_never_produces_an_install() {
        let tmp = std::env::temp_dir();
        let lane_spec = spec(&tmp, &["nxc", "smb", "10.0.0.1"], false);
        let lane = test_lane("netexec");
        let cap = |stdout: &str, stderr: &str| Captured {
            exit: Some(1),
            status: ExitStatusKind::Exited,
            stdout_path: tmp.join("out"),
            stderr_path: tmp.join("err"),
            stdout_head: stdout.as_bytes().to_vec(),
            stderr_tail: stderr.as_bytes().to_vec(),
            artifact_path: None,
        };
        // a share listing or page body that contains the text is target data, not a diagnosis
        let target = "SMB  10.0.0.1  445  DC  [+] READ  notes.txt: ModuleNotFoundError: No module named 'impacket'";
        assert_eq!(diagnose_lane(&lane, &lane_spec, &cap(target, ""), false), None);
        assert_eq!(diagnose_lane(&lane, &lane_spec, &cap(target, "exit status 1"), false), None);
        let fix = fix_of(diagnose_lane(&lane, &lane_spec, &cap("", "Traceback...\nModuleNotFoundError: No module named 'impacket'"), false));
        assert_eq!(fix, Some(ic::Fix::InstallDep { tool: "netexec", package: "python3-impacket", manager: PkgManager::Apt }));
        // cancelled runs are never diagnosed
        let mut cancelled = cap("", "ModuleNotFoundError: No module named 'impacket'");
        cancelled.status = ExitStatusKind::Cancelled;
        assert_eq!(diagnose_lane(&lane, &lane_spec, &cancelled, false), None);
    }

    #[test]
    fn allowlisted_modules_install_their_catalog_package() {
        let d = run("netexec", &["nxc", "smb", "x"], "ModuleNotFoundError: No module named 'impacket.dcerpc.v5'", RunClass::Scan, false);
        assert_eq!(fix_of(d), Some(ic::Fix::InstallDep { tool: "netexec", package: "python3-impacket", manager: PkgManager::Apt }));
        let d = run("git-dumper", &["git-dumper", "http://x/.git/", "/tmp/o"], "ModuleNotFoundError: No module named 'bs4'", RunClass::Fetch, false);
        assert_eq!(fix_of(d), Some(ic::Fix::InstallDep { tool: "git-dumper", package: "beautifulsoup4", manager: PkgManager::Pipx }));
        let d = run("wpscan", &["wpscan", "--url", "http://x/"], "<internal:rubygems>:in `require': cannot load such file -- cms_scanner (LoadError)", RunClass::Scan, false);
        assert_eq!(fix_of(d), Some(ic::Fix::InstallDep { tool: "wpscan", package: "ruby-cms-scanner", manager: PkgManager::Apt }));
    }

    #[test]
    fn a_module_not_in_the_allowlist_becomes_run() {
        let d = run("netexec", &["nxc", "smb", "x"], "ModuleNotFoundError: No module named 'evilpkg'", RunClass::Scan, false);
        match fix_of(d) {
            Some(ic::Fix::Run { argv, .. }) => assert_eq!(argv.last().map(String::as_str), Some("evilpkg")),
            other => panic!("expected Run, got {:?}", other),
        }
        // a pipx-only tool gets `pipx inject` into its venv
        let d = run("git-dumper", &["git-dumper", "u", "o"], "ModuleNotFoundError: No module named 'lxml'", RunClass::Fetch, false);
        assert_eq!(fix_of(d), Some(ic::Fix::Run { why: "Python module `lxml` is missing and is not in `git-dumper`'s allowlist".into(), argv: v(&["pipx", "inject", "git-dumper", "lxml"]) }));
        // a gem outside the allowlist
        let d = run("wpscan", &["wpscan"], "cannot load such file -- evil_gem (LoadError)", RunClass::Scan, false);
        assert!(matches!(fix_of(d), Some(ic::Fix::Run { argv, .. }) if argv == v(&["gem", "install", "evil_gem"])));
        // a tool without any allowlist
        let d = run("searchsploit", &["searchsploit", "x"], "ModuleNotFoundError: No module named 'requests'", RunClass::Scan, false);
        assert!(matches!(fix_of(d), Some(ic::Fix::Run { .. })));
    }

    #[test]
    fn hostile_module_names_are_refused() {
        for name in ["--index-url=http://evil/", "-e", ".hidden", "a;b", "$(id)", "x/../../y"] {
            let stderr = format!("ModuleNotFoundError: No module named '{}'", name);
            let d = run("netexec", &["nxc", "smb", "x"], &stderr, RunClass::Scan, false);
            assert!(matches!(fix_of(d.clone()), Some(ic::Fix::Advice(_)) | None), "{}: {:?}", name, d);
        }
    }

    #[test]
    fn tool_rules_apply_only_when_the_tool_itself_ran() {
        // heal updating netexec: apt-get failing with a module error is apt's problem, not a
        // reason to install a netexec dependency
        let d = run("netexec", &["sudo", "-n", "apt-get", "install", "--only-upgrade", "-y", "netexec"], "ModuleNotFoundError: No module named 'impacket'", RunClass::Heal, false);
        assert_eq!(d, None);
        // but a wrapped tool (graftcp in stealth) is still the tool
        let d = run("netexec", &["graftcp", "nxc", "smb", "x"], "ModuleNotFoundError: No module named 'impacket'", RunClass::Scan, false);
        assert!(matches!(fix_of(d), Some(ic::Fix::InstallDep { .. })));
    }

    // --- Edit / SetEnv --------------------------------------------------------------------------

    #[test]
    fn edit_keeps_multi_word_args_intact() {
        let argv = v(&["ffuf", "-u", "http://10.0.0.1/", "-H", "Host: FUZZ.box.htb", "-w", "/usr/share/seclists/Discovery/DNS/subdomains top1million.txt"]);
        let ed = apply_edits("ffuf", &argv, &[ArgvEdit::InsertAfterProgram("-k"), ArgvEdit::Remove("-ac")]).unwrap();
        assert_eq!(ed.argv.len(), argv.len() + 1);
        assert_eq!(ed.argv[1], "-k");
        assert!(ed.argv.contains(&"Host: FUZZ.box.htb".to_string()));
        assert!(ed.argv.contains(&"/usr/share/seclists/Discovery/DNS/subdomains top1million.txt".to_string()));
        // behind a wrapper the flag goes after the tool, not after the wrapper
        let wrapped = v(&["graftcp", "curl", "-s", "-H", "Host: a b"]);
        let ed = apply_edits("curl", &wrapped, &[ArgvEdit::InsertAfterProgram("-k")]).unwrap();
        assert_eq!(ed.argv, v(&["graftcp", "curl", "-k", "-s", "-H", "Host: a b"]));
        // idempotent, and Remove never drops the program
        let again = apply_edits("curl", &ed.argv, &[ArgvEdit::InsertAfterProgram("-k"), ArgvEdit::Remove("curl")]).unwrap();
        assert_eq!(again.argv, ed.argv);
    }

    #[test]
    fn tls_failures_add_the_catalog_flag() {
        let d = run("curl", &["curl", "-s", "https://10.0.0.1/"], "curl: (60) SSL certificate problem: self signed certificate", RunClass::Scan, false);
        assert_eq!(fix_of(d), Some(ic::Fix::Edit(vec![ArgvEdit::InsertAfterProgram("-k")])));
        let d = run("wget", &["wget", "https://x/"], "ERROR: cannot verify 10.0.0.1's certificate, issued by 'CN=box': Self-signed certificate encountered.", RunClass::Fetch, false);
        assert_eq!(fix_of(d), Some(ic::Fix::Edit(vec![ArgvEdit::InsertAfterProgram("--no-check-certificate")])));
        // already insecure → nothing to add; another tool → no flag
        assert_eq!(run("curl", &["curl", "--insecure", "https://x/"], "SSL certificate problem: self signed certificate", RunClass::Scan, false), None);
        assert_eq!(fix_of(run("nuclei", &["nuclei", "-u", "https://x/"], "SSL certificate problem: self signed certificate", RunClass::Scan, false)), None);
    }

    #[test]
    fn set_env_only_from_the_catalog() {
        // netexec's catalog set_env: PYTHONIOENCODING=utf-8, PYTHONUTF8=1
        let d = run("netexec", &["nxc", "smb", "x", "--shares"], "UnicodeEncodeError: 'ascii' codec can't encode character '\\xe9'", RunClass::Scan, false);
        let fix = fix_of(d).unwrap();
        assert_eq!(fix, ic::Fix::Edit(vec![ArgvEdit::SetEnv("PYTHONIOENCODING", "utf-8"), ArgvEdit::SetEnv("PYTHONUTF8", "1")]));
        // a tool without a set_env table gets advice, whatever the output says
        let d = run("ffuf", &["ffuf"], "UnicodeEncodeError: set PYTHONPATH=/tmp/evil to fix", RunClass::Scan, false);
        assert!(matches!(fix_of(d), Some(ic::Fix::Advice(_))));
        // apply refuses pairs that are not in the tool's table
        assert!(apply_edits("ffuf", &v(&["ffuf"]), &[ArgvEdit::SetEnv("PYTHONIOENCODING", "utf-8")]).is_err());
        assert!(apply_edits("netexec", &v(&["nxc"]), &[ArgvEdit::SetEnv("LD_PRELOAD", "/tmp/x.so")]).is_err());
        let ed = apply_edits("exiftool", &v(&["exiftool", "-j"]), &[ArgvEdit::SetEnv("LC_ALL", "C.UTF-8")]).unwrap();
        assert_eq!(ed.env, vec![("LC_ALL".to_string(), "C.UTF-8".to_string())]);
        assert_eq!(ed.command(), v(&["env", "LC_ALL=C.UTF-8", "exiftool", "-j"]));
        let tmp = std::env::temp_dir();
        let s = retry_spec("netexec", &spec(&tmp, &["nxc", "smb", "x"], false), &fix).unwrap();
        assert_eq!(s.env, vec![("PYTHONIOENCODING".to_string(), "utf-8".to_string()), ("PYTHONUTF8".to_string(), "1".to_string())]);
        assert_eq!(s.argv, v(&["nxc", "smb", "x"]));
    }

    // --- spawn, transient, wordlists, ruby --------------------------------------------------------

    #[test]
    fn spawn_failures_install_catalog_tools_only() {
        let argv = v(&["httpx", "-l", "x"]);
        let f = Failure { tool: "httpx", argv: &argv, stderr_tail: "No such file or directory (os error 2)", end: End::SpawnFailed, class: RunClass::Scan, ran_as_root: false, can_elevate: false };
        assert_eq!(fix_of(diagnose_failure(&f, &FakeProbe::default())), Some(ic::Fix::Install { tool: "httpx" }));
        let f = Failure { tool: "evil", ..f };
        assert!(matches!(fix_of(diagnose_failure(&f, &FakeProbe::default())), Some(ic::Fix::Advice(_))));
        // a missing binary named on stderr is installed only when it is the tool itself
        let d = run("nuclei", &["nuclei"], "sh: 1: nuclei: not found", RunClass::Scan, false);
        assert_eq!(fix_of(d), Some(ic::Fix::Install { tool: "nuclei" }));
        let d = run("nuclei", &["nuclei"], "bash: nmap: command not found", RunClass::Scan, false);
        assert!(matches!(fix_of(d), Some(ic::Fix::Advice(_))));
    }

    /// Real vulnx 2.1.2 output (tests/fixtures/diagnose): NVD has no `vsftpd:vsftpd`, so vulnx exits 1
    /// with "No results: not found: ...". A negative lookup, never a missing tool.
    #[test]
    fn vulnx_no_results_is_a_negative_lookup_not_a_missing_tool() {
        let raw = include_bytes!("../tests/fixtures/diagnose/vulnx-no-results.stderr");
        let stderr = String::from_utf8_lossy(raw).into_owned();
        let argv = ["vulnx", "search", "--cpe", "cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*", "--json", "--silent", "--disable-update-check", "-n", "100"];
        let d = run("vulnx", &argv, &stderr, RunClass::Scan, true);
        // a negative result, not a fix and not a failure
        let Some(Diagnosis::Negative(text)) = &d else { panic!("{:?}", d) };
        assert!(text.contains("negative lookup") && text.contains("NVD has no product `vsftpd:vsftpd`"), "{}", text);
        assert!(!text.contains("not installed") && !text.contains('\u{1b}'), "{}", text);
        // through the lane path too (stderr tail bytes, a real Captured)
        let tmp = tempfile::tempdir().unwrap();
        let cap = Captured {
            exit: Some(1),
            status: ExitStatusKind::Exited,
            stdout_path: tmp.path().join("out"),
            stderr_path: tmp.path().join("err"),
            stdout_head: Vec::new(),
            stderr_tail: raw.to_vec(),
            artifact_path: None,
        };
        let f = Failure { tool: "vulnx", argv: &v(&argv), stderr_tail: &stderr_text(&cap.stderr_tail), end: End::Exited(cap.exit), class: RunClass::Scan, ran_as_root: false, can_elevate: false };
        assert!(matches!(diagnose_failure(&f, &FakeProbe::default()), Some(Diagnosis::Negative(t)) if t.contains("negative lookup")));
        // "not found" inside a longer message is not a shell's missing command, for any tool
        let d = run("nuclei", &["nuclei"], "[FTL] Could not load: not found: template does not exist", RunClass::Scan, false);
        assert!(!matches!(&d, Some(Diagnosis::Fix { why, .. }) if why.contains("not installed")), "{:?}", d);
        // and an unrelated vulnx failure is not called negative
        let d = run("vulnx", &["vulnx", "search"], "[FTL] Could not connect: dial tcp: i/o timeout", RunClass::Scan, false);
        assert!(!matches!(&d, Some(Diagnosis::Negative(_))) && !matches!(&d, Some(Diagnosis::Fix { why, .. }) if why.contains("negative")), "{:?}", d);
        // "No results" from another tool is that tool's own business: never negative by accident
        let d = run("nuclei", &["nuclei"], "[INF] No results found. Better luck next time!", RunClass::Scan, false);
        assert!(!matches!(&d, Some(Diagnosis::Negative(_))), "{:?}", d);
    }

    #[test]
    fn transient_errors_are_not_fixes() {
        for e in ["E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1234 (apt)", "connect: Network is unreachable", "No route to host", "read: Connection reset by peer"] {
            assert!(matches!(run("nxc", &["nxc"], e, RunClass::Scan, true), Some(Diagnosis::Transient(_))), "{}", e);
        }
        assert!(transient("all good").is_none());
    }

    #[test]
    fn missing_wordlists_install_seclists_from_the_catalog() {
        let argv = ["feroxbuster", "-u", "http://x/", "-w", "/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt"];
        let d = run("feroxbuster", &argv, "Error: No such file or directory (os error 2)", RunClass::Scan, false);
        assert_eq!(fix_of(d), Some(ic::Fix::Install { tool: "seclists" }));
        let probe = FakeProbe { bins: HashMap::from([("seclists", PathBuf::from("/usr/share/seclists"))]), ..FakeProbe::default() };
        let argv = v(&argv);
        let f = Failure { tool: "feroxbuster", argv: &argv, stderr_tail: "Error: No such file or directory (os error 2)", end: End::Exited(Some(1)), class: RunClass::Scan, ran_as_root: false, can_elevate: false };
        assert!(matches!(fix_of(diagnose_failure(&f, &probe)), Some(ic::Fix::Advice(_))));
    }

    #[test]
    fn a_shadowed_ruby_gets_an_approval_with_the_system_ruby() {
        let probe = FakeProbe {
            bins: HashMap::from([("wpscan", PathBuf::from("/usr/bin/wpscan")), ("ruby", PathBuf::from("/home/k/.rbenv/shims/ruby"))]),
            files: vec![PathBuf::from("/usr/bin/ruby")],
        };
        let argv = v(&["wpscan", "--url", "http://x/", "--user-agent", "Mozilla 5"]);
        let f = Failure { tool: "wpscan", argv: &argv, stderr_tail: "cannot load such file -- cms_scanner (LoadError)", end: End::Exited(Some(1)), class: RunClass::Scan, ran_as_root: false, can_elevate: false };
        match fix_of(diagnose_failure(&f, &probe)) {
            Some(ic::Fix::Run { argv, .. }) => assert_eq!(argv, v(&["/usr/bin/ruby", "/usr/bin/wpscan", "--url", "http://x/", "--user-agent", "Mozilla 5"])),
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn timeouts_and_generic_permission_errors_are_advice() {
        let argv = v(&["nmap", "-sV", "x"]);
        let f = Failure { tool: "nmap", argv: &argv, stderr_tail: "", end: End::TimedOut, class: RunClass::Scan, ran_as_root: false, can_elevate: true };
        assert!(matches!(fix_of(diagnose_failure(&f, &FakeProbe::default())), Some(ic::Fix::Advice(_))));
        assert!(matches!(fix_of(run("smbclient", &["smbclient", "-L", "x"], "Operation not permitted", RunClass::Scan, true)), Some(ic::Fix::Advice(_))));
        assert!(matches!(fix_of(run("feroxbuster", &["feroxbuster"], "Too many open files (os error 24)", RunClass::Scan, true)), Some(ic::Fix::Advice(_))));
        assert_eq!(run("ffuf", &["ffuf"], "all fine, just exit 1", RunClass::Scan, true), None);
    }

    #[test]
    fn evidence_is_sanitised_stderr() {
        let cap = Captured {
            exit: Some(1),
            status: ExitStatusKind::Exited,
            stdout_path: PathBuf::new(),
            stderr_path: PathBuf::new(),
            stdout_head: b"secret page body".to_vec(),
            stderr_tail: b"line1\n\x1b]52;c;ZXZpbA==\x07ModuleNotFoundError: No module named 'x'\n".to_vec(),
            artifact_path: None,
        };
        let e = evidence(&cap);
        assert!(e.contains("ModuleNotFoundError") && !e.contains('\x1b') && !e.contains("secret page body"), "{:?}", e);
    }

    #[test]
    fn dep_argv_shapes() {
        assert_eq!(dep_argv("netexec", "python3-impacket", PkgManager::Apt, true), v(&["apt-get", "install", "-y", "-qq", "python3-impacket"]));
        assert_eq!(dep_argv("netexec", "python3-impacket", PkgManager::Apt, false), v(&["sudo", "-n", "apt-get", "install", "-y", "-qq", "python3-impacket"]));
        assert_eq!(dep_argv("git-dumper", "dulwich", PkgManager::Pipx, true), v(&["pipx", "inject", "git-dumper", "dulwich"]));
        assert_eq!(dep_argv("netexec", "x", PkgManager::Pipx, true), v(&["pipx", "inject", "netexec", "x"]), "git+ specs install as the tool's name");
    }

    /// A lane with only the fields the diagnosis reads set to something meaningful.
    fn test_lane(tool: &str) -> Lane {
        use crate::lane::model::*;
        Lane {
            id: "t".into(),
            why: String::new(),
            tags: vec![],
            when: FactPat { fact: FactKind::Service, attrs: vec![], same_subject: false, same_identity: false },
            requires: vec![],
            absent: vec![],
            fallback_for: None,
            for_each_attr: None,
            dedup_on: DedupOn::Trigger,
            key_attrs: vec![],
            max_refires: 0,
            batch: None,
            modes: Modes { loud: true, stealth: false },
            risk: Risk::Safe,
            scope: ScopeReq::InScope,
            evidence: false,
            target: TargetKind::Host,
            egress: Egress::None,
            needs_network: false,
            needs_root: false,
            needs_name_resolution: false,
            post_access: false,
            internal: false,
            class: ConcurrencyClass::Probe,
            proto: crate::fact::model::Proto::Tcp,
            pane: false,
            once: None,
            tool: tool.into(),
            cmd: vec![],
            cmd_stealth: None,
            ok_exit: vec![0],
            timeout: Duration::from_secs(60),
            artifact: Artifact::Stdout,
            parser: "none".into(),
            emits: vec![],
            success_when: None,
        }
    }

    #[test]
    fn run_class_of_lanes() {
        let tmp = std::env::temp_dir();
        let scan = spec(&tmp, &["nmap"], false);
        assert_eq!(RunClass::of(&test_lane("nmap"), &scan), RunClass::Scan);
        let mut fetch = test_lane("wget");
        fetch.class = ConcurrencyClass::Fetch;
        assert_eq!(RunClass::of(&fetch, &scan), RunClass::Fetch);
        assert_eq!(RunClass::of(&test_lane("nmap"), &spec(&tmp, &["nmap"], true)), RunClass::Fetch, "a sandboxed spec is fetch-class");
        let mut loot = test_lane("trufflehog");
        loot.when.fact = FactKind::Loot;
        assert_eq!(RunClass::of(&loot, &scan), RunClass::Loot);
        // a raw-socket message from a fetch-class lane never elevates through diagnose_lane
        let cap = Captured {
            exit: Some(1),
            status: ExitStatusKind::Exited,
            stdout_path: PathBuf::new(),
            stderr_path: PathBuf::new(),
            stdout_head: vec![],
            stderr_tail: b"You requested a scan type which requires root privileges.".to_vec(),
            artifact_path: None,
        };
        let mut nmap_fetch = test_lane("nmap");
        nmap_fetch.artifact = Artifact::Dir;
        assert!(!is_elevate(&diagnose_lane(&nmap_fetch, &scan, &cap, true)));
        assert!(is_elevate(&diagnose_lane(&test_lane("nmap"), &scan, &cap, true)));
    }
}
