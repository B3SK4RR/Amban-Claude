//! feroxbuster asks for every path once. A busy server closes idle connections, a request on its way to one
//! is lost, and a lost request is a missed folder with everything under it. Its log names those requests, so
//! they are asked again, and a folder that turns up then gets the whole wordlist too.

use serde_json::Value;
use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Rounds of asking again. A request is lost far less often than one time in a hundred.
const ROUNDS: usize = 3;
/// Folders that turned up late and get the whole wordlist.
const LATE_FOLDERS: usize = 16;
/// More lost requests than this is a server that is down or blocks us: asking again doesn't help.
const MAX_LOST: usize = 5000;
/// Few connections: the first pass lost these because there were too many.
const THREADS: &str = "20";

/// The passes after the first one.
#[derive(Debug)]
pub struct Again {
    argv: Vec<String>,
    log: PathBuf,
    /// what one pass writes. The runner clears it before every start.
    out: PathBuf,
    /// what all passes so far have written
    all: PathBuf,
    /// where the words to ask again go
    words: PathBuf,
    base: String,
    log_at: u64,
    all_at: u64,
    first: bool,
    rounds: usize,
    folders: BTreeSet<String>,
    queue: Vec<String>,
}

fn after<'a>(argv: &'a [String], flag: &str) -> Option<&'a str> {
    argv.iter().position(|a| a == flag).and_then(|i| argv.get(i + 1)).map(String::as_str)
}

/// What `path` holds past `at`, whole lines only; moves `at` along.
fn news(path: &Path, at: &mut u64) -> Vec<Value> {
    let mut buf = Vec::new();
    let read = std::fs::File::open(path).and_then(|mut f| {
        f.seek(SeekFrom::Start(*at))?;
        f.read_to_end(&mut buf)
    });
    if read.is_err() {
        return Vec::new();
    }
    let end = buf.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    *at += end as u64;
    buf[..end].split(|b| *b == b'\n').filter_map(|l| serde_json::from_slice(l).ok()).collect()
}

impl Again {
    /// `None` for a run without `--debug-log`.
    pub fn new(argv: &[String], dir: &Path) -> Option<Again> {
        Some(Again {
            argv: argv.to_vec(),
            log: after(argv, "--debug-log")?.into(),
            out: after(argv, "-o")?.into(),
            all: dir.join("all.json"),
            words: dir.join("again.txt"),
            base: format!("{}/", after(argv, "-u")?.trim_end_matches('/')),
            log_at: 0,
            all_at: 0,
            first: true,
            rounds: 0,
            folders: BTreeSet::new(),
            queue: Vec::new(),
        })
    }

    /// `url` as a path below the base. feroxbuster drops a scheme's own port, the base may name it.
    fn below(&self, url: &str) -> Option<String> {
        let (base, u) = (url::Url::parse(&self.base).ok()?, url::Url::parse(url).ok()?);
        if (base.scheme(), base.host(), base.port_or_known_default()) != (u.scheme(), u.host(), u.port_or_known_default()) {
            return None;
        }
        let path = u.path().strip_prefix(base.path())?;
        let path = match u.query() {
            Some(q) => format!("{}?{}", path, q),
            None => path.to_string(),
        };
        (!path.is_empty()).then_some(path)
    }

    /// Moves what the last pass wrote over to the rest.
    fn keep(&self) -> std::io::Result<()> {
        if !self.out.is_file() {
            return Ok(());
        }
        if !self.all.exists() {
            return std::fs::rename(&self.out, &self.all);
        }
        let mut all = std::fs::OpenOptions::new().append(true).open(&self.all)?;
        // a pass that was stopped can end in the middle of a line
        all.write_all(b"\n")?;
        std::io::copy(&mut std::fs::File::open(&self.out)?, &mut all)?;
        std::fs::remove_file(&self.out)
    }

    /// Puts the results of every pass where the first one had its own.
    pub fn finish(self) -> std::io::Result<()> {
        self.keep()?;
        if self.all.exists() {
            std::fs::rename(&self.all, &self.out)?;
        }
        Ok(())
    }

    /// The folders right under the base in the new results: a redirect to the same path with a slash.
    fn new_folders(&mut self) -> Vec<String> {
        let mut found = Vec::new();
        for v in news(&self.all, &mut self.all_at) {
            let Some(url) = v.get("url").and_then(Value::as_str) else { continue };
            let slash = v.pointer("/headers/location").and_then(Value::as_str).is_some_and(|l| l.split(['?', '#']).next().unwrap_or(l).ends_with('/'));
            let redirect = v.get("status").and_then(Value::as_u64).is_some_and(|s| (300..400).contains(&s));
            let Some(p) = self.below(url) else { continue };
            let name = p.trim_end_matches('/').to_string();
            if redirect && slash && !name.contains(['/', '?']) && self.folders.insert(name.clone()) {
                found.push(name);
            }
        }
        found
    }

    fn lost(&mut self) -> BTreeSet<String> {
        let log = news(&self.log, &mut self.log_at);
        log.iter()
            .filter_map(|v| v.get("message").and_then(Value::as_str))
            .filter(|m| m.contains("error sending request"))
            .filter_map(|m| m.split_once("url (")?.1.rsplit_once(')'))
            .filter_map(|(url, _)| self.below(url))
            .collect()
    }

    /// The same command on another URL and wordlist, without going deeper by itself.
    fn pass(&self, url: &str, words: Option<&str>) -> Vec<String> {
        let mut v = self.argv.clone();
        let mut set = |flag: &str, to: &str| {
            if let Some(i) = v.iter().position(|a| a == flag) {
                if let Some(x) = v.get_mut(i + 1) {
                    *x = to.to_string();
                }
            }
        };
        set("-u", url);
        set("-d", "1");
        if let Some(w) = words {
            set("-w", w);
            set("-t", THREADS);
        }
        v
    }
}

/// The command to run next, now that the last one has ended. The end is when nothing is missing.
impl Iterator for Again {
    type Item = Vec<String>;

    fn next(&mut self) -> Option<Vec<String>> {
        if let Err(e) = self.keep() {
            tracing::warn!(error = %e, "{}", self.all.display());
            return None;
        }
        let first = std::mem::take(&mut self.first);
        let late = self.new_folders();
        if !first {
            let room = LATE_FOLDERS.saturating_sub(self.queue.len());
            self.queue.extend(late.into_iter().take(room));
        }
        if let Some(f) = self.queue.pop() {
            return Some(self.pass(&format!("{}{}/", self.base, f), None));
        }
        let lost = self.lost();
        if lost.is_empty() || lost.len() > MAX_LOST || self.rounds == ROUNDS {
            return None;
        }
        self.rounds += 1;
        let text = lost.into_iter().collect::<Vec<_>>().join("\n") + "\n";
        if let Err(e) = std::fs::write(&self.words, text) {
            tracing::debug!(error = %e, "{}", self.words.display());
            return None;
        }
        Some(self.pass(self.base.trim_end_matches('/'), Some(&self.words.display().to_string())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add(p: &str, lines: &[String]) {
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p).unwrap();
        for l in lines {
            writeln!(f, "{}", l).unwrap();
        }
    }

    fn lost(url: &str) -> String {
        serde_json::json!({ "type": "log", "level": "WARN", "message": format!("Requester encountered an error: error sending request for url ({})", url) }).to_string()
    }

    fn folder(url: &str) -> String {
        serde_json::json!({ "type": "response", "url": url, "status": 301, "headers": { "location": format!("{}/", url) } }).to_string()
    }

    fn start(base: &str) -> (tempfile::TempDir, String, String, Again) {
        let dir = tempfile::tempdir().unwrap();
        let (log, out) = (dir.path().join("requests.log").display().to_string(), dir.path().join("artifact.json").display().to_string());
        let argv: Vec<String> = ["feroxbuster", "-u", base, "-w", "/wl.txt", "-t", "120", "-d", "2", "--debug-log", &log, "-o", &out].iter().map(|s| s.to_string()).collect();
        let a = Again::new(&argv, dir.path()).unwrap();
        (dir, log, out, a)
    }

    #[test]
    fn a_lost_folder_is_asked_again_and_then_searched() {
        let (dir, log, out, mut a) = start("http://box.htb:80");
        // the first pass found /static by itself and lost /admin and one file below /static
        add(&out, &[folder("http://box.htb/static")]);
        add(&log, &[lost("http://box.htb/admin"), lost("http://box.htb/static/a%20b?x=1"), lost("http://other.htb/no"), serde_json::json!({ "message": "auto-tune: errors increased" }).to_string()]);
        let v = a.next().unwrap();
        let words = after(&v, "-w").unwrap();
        assert_eq!(std::fs::read_to_string(words).unwrap(), "admin\nstatic/a%20b?x=1\n");
        assert_eq!((after(&v, "-u"), after(&v, "-t"), after(&v, "-d")), (Some("http://box.htb:80"), Some(THREADS), Some("1")));
        // /admin is there after all
        add(&out, &[folder("http://box.htb/admin")]);
        let v = a.next().unwrap();
        assert_eq!((after(&v, "-u"), after(&v, "-w"), after(&v, "-t"), after(&v, "-d")), (Some("http://box.htb:80/admin/"), Some("/wl.txt"), Some("120"), Some("1")));
        // a folder below it is as deep as it goes
        std::fs::write(&out, folder("http://box.htb/admin/img") + "\n{\"half").unwrap();
        assert_eq!(a.next(), None);
        a.finish().unwrap();
        let all = std::fs::read_to_string(&out).unwrap();
        for url in ["http://box.htb/static", "http://box.htb/admin", "http://box.htb/admin/img"] {
            assert_eq!(all.lines().filter(|l| *l == folder(url)).count(), 1, "{} in {}", url, all);
        }
        drop(dir);
    }

    #[test]
    fn it_ends() {
        let (_dir, log, _, mut a) = start("https://10.0.0.5:8443");
        assert_eq!(a.next(), None, "nothing lost, no second pass");
        let mut runs = 0;
        loop {
            add(&log, &[lost("https://10.0.0.5:8443/x")]);
            if a.next().is_none() {
                break;
            }
            runs += 1;
        }
        assert_eq!(runs, ROUNDS);
        let (_dir, log, _, mut a) = start("https://10.0.0.5:8443");
        add(&log, &(0..=MAX_LOST).map(|i| lost(&format!("https://10.0.0.5:8443/{}", i))).collect::<Vec<_>>());
        assert_eq!(a.next(), None, "a server that answers nothing is left alone");
        assert!(Again::new(&["feroxbuster".into(), "-u".into(), "http://a".into(), "-o".into(), "x".into()], Path::new("/x")).is_none());
    }

    #[test]
    fn half_a_line_waits_for_its_end() {
        let (_dir, log, _, mut a) = start("http://box.htb");
        std::fs::write(&log, &lost("http://box.htb/x")[..40]).unwrap();
        assert_eq!(a.next(), None);
        std::fs::write(&log, [0xff, 0xfe, b'\n', b'{', b'\n']).unwrap();
        assert_eq!(a.next(), None);
    }
}
