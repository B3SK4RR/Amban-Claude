//! `beskar scope reload|add|exclude|show [--engagement <id>]`: edit scope files and poke the running
//! hunt's control socket with `ReloadScope`. A hunt that is not running picks the change up on
//! `--resume`. Own addresses, VPN client pools and special addresses cannot be changed from here.
use crate::sched::control;
use crate::scope::{ScopeEntry, ScopeFile, ScopeSources};
use crate::store;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Where the command reads and writes (injected in tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dirs {
    /// `~/.config/beskar`
    pub config: PathBuf,
    /// `~/.local/share/beskar` (the control sockets live under `locks/`)
    pub data: PathBuf,
}

pub fn run(args: &[String]) -> i32 {
    let dirs = Dirs { config: store::config_dir(), data: store::data_dir() };
    run_with(args, &dirs, &mut io::stdout())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Cmd {
    Reload,
    Add(ScopeEntry),
    Exclude(ScopeEntry),
    Show,
}

const USAGE: &str = "usage: beskar scope add <cidr|ip|domain|*.domain> --engagement <id>\n       beskar scope exclude <entry> [--engagement <id>]\n       beskar scope reload [--engagement <id>]\n       beskar scope show [--engagement <id>]";

fn engagement_id(v: &str) -> Result<i64, String> {
    v.parse::<i64>().ok().filter(|n| *n > 0).ok_or_else(|| format!("not an engagement id: {:?}", v))
}

fn parse(args: &[String]) -> Result<(Cmd, Option<i64>), String> {
    let mut eng = None;
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--engagement" || a == "-e" {
            eng = Some(engagement_id(it.next().ok_or("--engagement needs an id")?)?);
        } else if let Some(v) = a.strip_prefix("--engagement=") {
            eng = Some(engagement_id(v)?);
        } else if a.starts_with('-') {
            return Err(format!("unknown flag {}\n{}", a, USAGE));
        } else {
            rest.push(a.as_str());
        }
    }
    let cmd = match rest.as_slice() {
        ["reload"] => Cmd::Reload,
        ["show"] | [] => Cmd::Show,
        ["add", e] => Cmd::Add(ScopeEntry::parse(e)?),
        ["exclude", e] => Cmd::Exclude(ScopeEntry::parse(e)?),
        _ => return Err(USAGE.into()),
    };
    if matches!(cmd, Cmd::Add(_)) && eng.is_none() {
        return Err("`scope add` needs --engagement <id>: an allow entry belongs to one engagement".into());
    }
    Ok((cmd, eng))
}

/// The body, with injected directories and output.
pub fn run_with(args: &[String], dirs: &Dirs, out: &mut dyn Write) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        let _ = writeln!(out, "{}", USAGE);
        return 0;
    }
    let (cmd, eng) = match parse(args) {
        Ok(x) => x,
        Err(e) => {
            let _ = writeln!(out, "{}", e);
            return 2;
        }
    };
    let file = match eng {
        Some(id) => ScopeSources::engagement_file(&dirs.config, id),
        None => ScopeSources::operator_file(&dirs.config),
    };
    let (entry, allow) = match cmd {
        Cmd::Show => return show(dirs, eng, out),
        Cmd::Reload => return poke_all(dirs, eng, out),
        Cmd::Add(e) => (e, true),
        Cmd::Exclude(e) => (e, false),
    };
    let mut f = match ScopeFile::load(&file) {
        Ok(f) => f.unwrap_or_default(),
        Err(err) => {
            let _ = writeln!(out, "cannot read {}: {}", file.display(), err);
            return 1;
        }
    };
    let (changed, list) = if allow { (f.add_scope(&entry), "scope") } else { (f.add_exclude(&entry), "exclude") };
    if changed {
        if let Err(err) = f.save(&file) {
            let _ = writeln!(out, "cannot write {}: {}", file.display(), err);
            return 1;
        }
        give_back(&file);
        let _ = writeln!(out, "added {} to `{}` in {}", entry, list, file.display());
    } else {
        let _ = writeln!(out, "{} is already in `{}` in {}", entry, list, file.display());
    }
    poke_all(dirs, eng, out)
}

fn show(dirs: &Dirs, eng: Option<i64>, out: &mut dyn Write) -> i32 {
    let mut files = vec![ScopeSources::operator_file(&dirs.config)];
    if let Some(id) = eng {
        files.push(ScopeSources::engagement_file(&dirs.config, id));
    }
    for f in files {
        match ScopeFile::load(&f) {
            Ok(Some(sf)) => {
                let _ = writeln!(out, "{}", f.display());
                let _ = writeln!(out, "  scope:   {}", if sf.scope.is_empty() { "(none)".to_string() } else { sf.scope.join(", ") });
                let _ = writeln!(out, "  exclude: {}", if sf.exclude.is_empty() { "(none)".to_string() } else { sf.exclude.join(", ") });
                if !sf.operator_nets.is_empty() {
                    let _ = writeln!(out, "  operator_nets: {}", sf.operator_nets.join(", "));
                }
            }
            Ok(None) => {
                let _ = writeln!(out, "{} (absent)", f.display());
            }
            Err(e) => {
                let _ = writeln!(out, "{}", e);
                return 1;
            }
        }
    }
    0
}

/// Under `sudo`, hand a file we created back to the invoking user (the scope files live in their
/// config directory).
fn give_back(path: &Path) {
    #[cfg(unix)]
    if crate::sys::is_root() {
        if let Ok(Some(inv)) = crate::sys::invoking_user() {
            let _ = std::os::unix::fs::chown(path, Some(inv.uid), Some(inv.gid));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// What a poke found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Poke {
    /// `ReloadScope` was delivered
    Sent,
    /// no hunt is listening on that socket
    NotRunning,
}

/// Send `ReloadScope` to one control socket.
#[cfg(unix)]
pub fn poke(sock: &Path) -> io::Result<Poke> {
    use std::os::unix::net::UnixStream;
    match UnixStream::connect(sock) {
        Ok(mut s) => {
            s.write_all(control::RELOAD_SCOPE)?;
            let _ = s.shutdown(std::net::Shutdown::Write);
            Ok(Poke::Sent)
        }
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => Ok(Poke::NotRunning),
        Err(e) => Err(e),
    }
}

/// The control socket is a Unix socket; other platforms have no running hunt to poke.
#[cfg(not(unix))]
pub fn poke(sock: &Path) -> io::Result<Poke> {
    let _ = (sock, control::RELOAD_SCOPE);
    Ok(Poke::NotRunning)
}

/// Every `<data>/locks/engagement-<id>.sock`.
pub fn sockets(data: &Path) -> Vec<(i64, PathBuf)> {
    let mut v: Vec<(i64, PathBuf)> = std::fs::read_dir(data.join("locks"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let id = name.strip_prefix("engagement-")?.strip_suffix(".sock")?.parse::<i64>().ok()?;
            Some((id, control::socket_path(data, id)))
        })
        .collect();
    v.sort();
    v
}

fn poke_all(dirs: &Dirs, eng: Option<i64>, out: &mut dyn Write) -> i32 {
    let targets: Vec<(i64, PathBuf)> = match eng {
        Some(id) => vec![(id, control::socket_path(&dirs.data, id))],
        None => sockets(&dirs.data),
    };
    if targets.is_empty() {
        let _ = writeln!(out, "no running hunt to reload; the change applies on the next --resume");
        return 0;
    }
    let mut code = 0;
    for (id, sock) in targets {
        match poke(&sock) {
            Ok(Poke::Sent) => {
                let _ = writeln!(out, "engagement #{}: scope reload sent", id);
            }
            Ok(Poke::NotRunning) => {
                let _ = writeln!(out, "engagement #{} is not running; the change applies on `beskar --resume {}`", id, id);
            }
            Err(e) => {
                let _ = writeln!(out, "engagement #{}: cannot reach {}: {}", id, sock.display(), e);
                code = 1;
            }
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::ScopeConfig;

    fn dirs() -> (tempfile::TempDir, Dirs) {
        let d = tempfile::tempdir().unwrap();
        let dirs = Dirs { config: d.path().join("config"), data: d.path().join("data") };
        (d, dirs)
    }

    fn run(args: &[&str], dirs: &Dirs) -> (i32, String) {
        let mut out = Vec::new();
        let code = run_with(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>(), dirs, &mut out);
        (code, String::from_utf8(out).unwrap())
    }

    #[test]
    fn usage_errors() {
        let (_d, dirs) = dirs();
        assert_eq!(run(&["add", "10.0.0.0/8"], &dirs).0, 2, "add needs an engagement");
        assert_eq!(run(&["add", "not a scope", "--engagement", "7"], &dirs).0, 2);
        assert_eq!(run(&["exclude"], &dirs).0, 2);
        assert_eq!(run(&["reload", "--engagement", "x"], &dirs).0, 2);
        assert_eq!(run(&["reload", "--engagement", "0"], &dirs).0, 2);
        assert_eq!(run(&["frobnicate"], &dirs).0, 2);
        assert_eq!(run(&["reload", "--bogus"], &dirs).0, 2);
        assert!(!dirs.config.exists(), "a usage error writes nothing");
    }

    #[test]
    fn s4_per_engagement_exclude_never_affects_another_engagement() {
        let (_d, dirs) = dirs();
        let (code, out) = run(&["exclude", "10.129.100.1", "--engagement", "7"], &dirs);
        assert_eq!(code, 0, "{}", out);
        assert!(out.contains("not running"), "{}", out);
        let f7 = ScopeSources::engagement_file(&dirs.config, 7);
        assert_eq!(ScopeFile::load(&f7).unwrap().unwrap().exclude, vec!["10.129.100.1/32".to_string()]);
        assert!(!ScopeSources::operator_file(&dirs.config).exists());
        let eff = |eng| ScopeSources { cli: ScopeConfig::default(), scope_file: None, config_dir: dirs.config.clone(), eng }.effective(Some(&ScopeConfig::default())).unwrap();
        assert_eq!(eff(7).exclude.len(), 1);
        assert!(eff(8).exclude.is_empty(), "engagement 8 is untouched");
        // without --engagement, exclude is operator-wide
        assert_eq!(run(&["exclude", "*.cdn.example.com"], &dirs).0, 0);
        assert_eq!(eff(8).exclude.len(), 1);
        assert_eq!(eff(7).exclude.len(), 2);
        // add is per engagement and idempotent
        assert_eq!(run(&["add", "192.168.10.0/24", "-e", "7"], &dirs).0, 0);
        let (_, out) = run(&["add", "192.168.10.0/24", "--engagement=7"], &dirs);
        assert!(out.contains("already"), "{}", out);
        assert_eq!(eff(7).entries.len(), 1);
        assert!(eff(8).entries.is_empty());
        let (code, out) = run(&["show", "--engagement", "7"], &dirs);
        assert_eq!(code, 0);
        assert!(out.contains("192.168.10.0/24") && out.contains("10.129.100.1/32"), "{}", out);
        // reload with nothing running
        let (code, out) = run(&["reload"], &dirs);
        assert_eq!(code, 0);
        assert!(out.contains("no running hunt"), "{}", out);
    }

    /// The client delivers exactly `ReloadScope` to the running hunt's socket.
    #[cfg(unix)]
    #[test]
    fn the_control_socket_client_sends_reload_scope() {
        use std::io::Read;
        use std::os::unix::net::UnixListener;
        let (_d, dirs) = dirs();
        let sock = control::socket_path(&dirs.data, 7);
        std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).unwrap();
            buf
        });
        let (code, out) = run(&["exclude", "10.129.100.66", "--engagement", "7"], &dirs);
        assert_eq!(code, 0, "{}", out);
        assert!(out.contains("scope reload sent"), "{}", out);
        assert_eq!(server.join().unwrap(), control::RELOAD_SCOPE);
        // the listener is gone: a stale socket file is "not running", as is a missing one
        assert_eq!(sockets(&dirs.data), vec![(7, sock.clone())]);
        assert_eq!(poke(&sock).unwrap(), Poke::NotRunning);
        assert_eq!(poke(&dirs.data.join("locks/engagement-9.sock")).unwrap(), Poke::NotRunning);
    }
}
