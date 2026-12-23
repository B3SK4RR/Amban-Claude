//! Does the binary on this box take the options our lanes pass? Its version can't tell: Parrot's naabu is
//! the newest one with `-duc` taken out. A binary that doesn't fit counts as missing, so the next install
//! route brings one that does.
use super::{def_for, run_install_cmd, ToolDef};
use crate::lane::model::Token;
use crate::out::Out;
use parking_lot::Mutex;
use regex::Regex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;

/// Tools whose `-h` lists every option they take. Any other tool is found out when a run fails on one
/// ([`reject`]).
const LISTS_ITS_OPTIONS: &[&str] =
    &["rustscan", "naabu", "nerva", "httpx", "tlsx", "katana", "feroxbuster", "ffuf", "nuclei", "dnsx", "subfinder", "enum4linux-ng", "ssh-audit"];

/// Options a lane can do without: no update check, no colour.
const OPTIONAL: &[&str] = &["-duc", "-disable-update-check", "--disable-update-check", "-nc"];

/// One file on disk. An upgrade changes it, and the new one is asked again.
type File = (PathBuf, u64, Option<SystemTime>);

#[derive(Default)]
struct Seen {
    unknown: HashMap<File, Vec<String>>,
    kept: HashSet<&'static str>,
}

fn seen() -> &'static Mutex<Seen> {
    static S: OnceLock<Mutex<Seen>> = OnceLock::new();
    S.get_or_init(Default::default)
}

fn file(path: &Path) -> Option<File> {
    let m = path.metadata().ok()?;
    Some((path.to_path_buf(), m.len(), m.modified().ok()))
}

/// The options in an argv, without their values.
fn options<'a>(argv: impl IntoIterator<Item = &'a str>) -> impl Iterator<Item = &'a str> {
    argv.into_iter().filter(|a| a.trim_start_matches('-').starts_with(|c: char| c.is_ascii_alphabetic()) && a.starts_with('-')).map(|a| a.split('=').next().unwrap_or(a))
}

/// Every option the built-in lanes and the tool's profile pass to it.
fn needed(d: &ToolDef) -> BTreeSet<String> {
    static LANES: OnceLock<HashMap<String, BTreeSet<String>>> = OnceLock::new();
    let lanes = LANES.get_or_init(|| {
        let mut m: HashMap<String, BTreeSet<String>> = HashMap::new();
        for l in crate::lane::loader::load_str(crate::lane::loader::BUILTIN).map(|s| s.lanes).unwrap_or_default() {
            let argv = l.cmd.iter().chain(l.cmd_stealth.iter().flatten()).filter_map(|t| match t {
                Token::Lit(s) => Some(s.as_str()),
                _ => None,
            });
            m.entry(l.tool.clone()).or_default().extend(options(argv).map(String::from));
        }
        m
    });
    let mut v = lanes.get(d.name).cloned().unwrap_or_default();
    for f in [d.profile.loud, d.profile.stealth] {
        for frag in [f.rate, f.timing, f.jitter, f.ua] {
            v.extend(options(frag.iter().copied()).map(String::from));
        }
    }
    if let super::profile::ProxyStyle::Flag { flag, .. } | super::profile::ProxyStyle::HttpOnly { flag } = d.profile.proxy {
        v.insert(flag.to_string());
    }
    v
}

/// The options a help text names.
fn listed(help: &str) -> BTreeSet<String> {
    static RE: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (colour, option) = RE.get_or_init(|| (Regex::new(r"\x1b\[[0-9;]*m").unwrap(), Regex::new(r"(?m)(?:^|[\s,\[(|/])(-{1,2}[A-Za-z0-9][A-Za-z0-9_-]*)").unwrap()));
    let plain = colour.replace_all(help, "");
    option.captures_iter(&plain).map(|c| c[1].to_string()).collect()
}

/// The options in `need` that a help text doesn't name. None at all when it names not one of them: then
/// it isn't a help text we can read.
fn absent(need: &BTreeSet<String>, help: &str) -> Vec<String> {
    let have = listed(help);
    if need.is_disjoint(&have) {
        return Vec::new();
    }
    need.difference(&have).cloned().collect()
}

/// The options we pass that the binary at `path` doesn't take. Asks it once per file, as the user.
pub fn unknown(d: &ToolDef, path: &Path) -> Vec<String> {
    let Some(f) = file(path) else { return Vec::new() };
    if let Some(v) = seen().lock().unknown.get(&f) {
        return v.clone();
    }
    if !LISTS_ITS_OPTIONS.contains(&d.name) {
        return Vec::new();
    }
    let r = run_install_cmd(&[path.display().to_string(), "-h".into()], 10, "", &Out::quiet(), true);
    let v = absent(&needed(d), &format!("{}\n{}", r.out, r.err));
    if !v.is_empty() {
        tracing::info!(tool = d.name, path = %path.display(), "doesn't take {}", v.join(" "));
    }
    seen().lock().unknown.entry(f).or_insert(v).clone()
}

/// A run died on `option`: the binary at `path` doesn't take it.
pub fn reject(path: &Path, option: &str) {
    let Some(f) = file(path) else { return };
    let mut s = seen().lock();
    let v = s.unknown.entry(f).or_default();
    if !v.iter().any(|o| o == option) {
        v.push(option.to_string());
    }
}

/// Is `path` good enough to run as `bin`?
pub fn fits(bin: &str, path: &Path) -> bool {
    let Some(d) = def_for(bin) else { return true };
    seen().lock().kept.contains(d.name) || unknown(d, path).is_empty()
}

/// No route has a build that fits: use the one that's here until beskar starts again.
pub fn keep(d: &'static ToolDef) {
    seen().lock().kept.insert(d.name);
}

/// Take out the optional options the binary at `argv[at]` doesn't take.
pub fn trim(d: &ToolDef, argv: &mut Vec<String>, at: usize) {
    let gone = argv.get(at).map(|p| unknown(d, Path::new(p))).unwrap_or_default();
    let mut i = 0;
    argv.retain(|a| {
        i += 1;
        i - 1 <= at || !(OPTIONAL.contains(&a.as_str()) && gone.contains(a))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAABU: &str = "   -s, -scan-type string  type of port scan (SYN/CONNECT) (default \"c\")\n   -Pn  skip host discovery\n   \x1b[32m-j, -json\x1b[0m  write output in JSON lines format\n   -host string[]  hosts to scan\n";

    fn need(o: &[&str]) -> BTreeSet<String> {
        o.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_help_text_says_what_is_missing() {
        assert!(absent(&need(&["-s", "-Pn", "-j", "-host"]), NAABU).is_empty());
        assert_eq!(absent(&need(&["-Pn", "-duc"]), NAABU), ["-duc"]);
        // no help at all, or another program's: no verdict
        assert!(absent(&need(&["-duc"]), "").is_empty());
        assert!(absent(&need(&["-duc", "-Pn"]), "usage: httpx [OPTIONS] URL\n  --json TEXT").is_empty());
    }

    #[test]
    fn the_lanes_say_what_a_tool_needs() {
        let naabu = needed(def_for("naabu").unwrap());
        for o in ["-host", "-Pn", "-verify", "-duc", "-top-ports", "-rate", "-proxy"] {
            assert!(naabu.contains(o), "{o}: {naabu:?}");
        }
        assert!(!naabu.contains("-"), "`-p -` is a value");
        assert!(needed(def_for("wget").unwrap()).contains("--timeout"), "the value after = is cut");
        for t in LISTS_ITS_OPTIONS {
            assert!(!needed(def_for(t).unwrap()).is_empty(), "{t}");
        }
    }

    #[test]
    fn a_rejected_option_is_trimmed_only_when_optional() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("naabu");
        std::fs::write(&bin, "x").unwrap();
        let d = def_for("naabu").unwrap();
        reject(&bin, "-duc");
        reject(&bin, "-verify");
        assert_eq!(unknown(d, &bin), ["-duc", "-verify"]);
        assert!(!fits("naabu", &bin));
        let mut argv: Vec<String> = ["graftcp", &bin.display().to_string(), "-host", "-duc.example", "-verify", "-duc", "-nc"].iter().map(|s| s.to_string()).collect();
        trim(d, &mut argv, 1);
        assert_eq!(argv[2..], ["-host", "-duc.example", "-verify", "-nc"]);
        // an upgrade is a new file: asked again
        std::fs::write(&bin, "a newer build").unwrap();
        assert!(!seen().lock().unknown.contains_key(&file(&bin).unwrap()));
    }
}
