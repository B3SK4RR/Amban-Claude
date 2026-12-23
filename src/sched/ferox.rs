//! The directory scan in loud, as a row of short feroxbuster runs.
//!
//! A small app on a box answers a few hundred requests a second, whatever asks. One run with 30,000 names,
//! and as many again for every folder, takes such a box ten minutes. So the first run asks 300 names and
//! tells how fast the server is. A fast one then gets every name everywhere. A slow one gets the names that
//! turn up most, in every folder, and as many of the rest as fit in the time.
//!
//! feroxbuster asks for every path once. A busy server closes idle connections, a request on its way to one is
//! lost, and a lost request is a missed folder with everything under it. Its log names those, and they are
//! asked again.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Seconds for one site, and for all sites of one host together.
const SITE: f64 = 90.0;
const HOST: f64 = 160.0;
/// Seconds into the hunt when the scans should be done.
const HUNT: f64 = 200.0;
/// What a site gets when that time is used up.
const LEAST: f64 = 20.0;
/// Names in the first run: enough to tell how fast the server is.
const FIRST: usize = 300;
/// Names that every folder of a slow server gets before any folder gets more.
const PROBE: usize = 1000;
/// The front of the big list, which is sorted by how often a name turns up. Further back it is alphabetical.
const FRONT: usize = 2000;
/// One run takes about this long, so a server that slows down is noticed.
const RUN: f64 = 20.0;
/// What starting feroxbuster costs: it asks a few made-up paths first.
const START: f64 = 0.7;
/// How often one lost request is asked again.
const TRIES: u8 = 3;
/// More lost requests than this is a server that is down or blocks us: asking again doesn't help.
const MAX_LOST: usize = 5000;
const MAX_FOLDERS: usize = 32;
const MAX_FILES: usize = 60;
/// Connections: at first, and at most. A server that answers ten requests a second lets the ones behind 40
/// others wait until feroxbuster gives up on them.
const SOFT: usize = 40;
const THREADS: usize = 120;
/// Few connections, for what got lost because there were too many.
const FEW: usize = 20;

/// Names today's apps use and SecLists' directory lists (2011) don't have.
const MODERN: &[&str] = &[
    "graphql", "graphiql", "swagger", "swagger-ui", "swagger-ui.html", "swagger.json", "openapi.json", "api", "api-docs", "docs", "redoc", "api/v1", "api/v2", "api/docs", "api/users", "api/health", "v1", "v2", "v3",
    "actuator", "actuator/env", "actuator/health", "actuator/mappings", "health", "healthz", "metrics", "status", "ready", "version", "debug", "console", "trace", "env", ".env", ".env.local", ".env.bak",
    ".git", ".git/HEAD", ".git/config", ".svn", ".hg", ".DS_Store", ".vscode", ".idea", ".well-known/security.txt", ".well-known/openid-configuration", "robots.txt", "sitemap.xml", "security.txt",
    "grafana", "prometheus", "kibana", "jenkins", "gitea", "gitlab", "git", "gogs", "nexus", "sonarqube", "portainer", "rancher", "minio", "vault", "consul", "traefik", "adminer", "pgadmin", "phpmyadmin",
    "airflow", "jupyter", "notebook", "n8n", "nodered", "superset", "metabase", "rabbitmq", "solr", "tomcat", "manager", "manager/html", "keycloak", "auth", "oauth", "sso", "saml", "oidc",
    "dashboard", "portal", "panel", "internal", "staff", "employee", "employees", "customer", "customers", "client", "clients", "billing", "invoice", "invoices", "orders", "tickets", "ticket", "helpdesk", "support",
    "upload", "uploads", "uploader", "download", "downloads", "files", "file", "export", "import", "convert", "preview", "render", "report", "reports", "webhook", "webhooks", "proxy", "fetch", "cdn", "storage",
    "backup", "backups", "backup.zip", "backup.tar.gz", "db.sql", "dump.sql", "database.sql", "old", "dev", "test", "staging", "beta", "demo", "sandbox", "legacy", "archive", "private", "secret", "secrets",
    "config", "config.json", "config.php", "config.yml", "settings", "setup", "install", "logs", "log", "tmp", "ws", "websocket", "socket.io", "chat", "bot", "ai", "llm", "models", "ollama", "queue", "jobs", "tasks",
    "wp-json", "wp-login.php", "wp-content", "xmlrpc.php", "server-status", "server-info", "phpinfo.php", "info.php", "index.php", "login.php", "package.json", "composer.json", "Dockerfile", "docker-compose.yml",
    "profile", "account", "accounts", "users", "user", "me", "register", "signup", "signin", "login", "logout", "forgot", "reset", "verify", "invite", "search", "admin", "administrator", "root", "system", "monitoring", "monitor",
];

/// Folders with styles, scripts and pictures. They come last.
const ASSETS: &[&str] = &["static", "assets", "asset", "css", "js", "img", "images", "image", "fonts", "font", "media", "styles", "scripts", "icons", "icon", "dist", "vendor", "node_modules", "_next", "lib", "libs", "themes", "webfonts", "favicon"];

/// A directory scan of one site.
#[derive(Debug)]
pub struct Scan {
    argv: Vec<String>,
    log: PathBuf,
    /// what one run writes. The runner clears it before every start.
    out: PathBuf,
    /// what all runs so far have written
    all: PathBuf,
    /// the names of the next run
    list: PathBuf,
    base: String,
    log_at: u64,
    all_at: u64,
    /// every name, the likely ones first
    words: Vec<String>,
    /// where the likely ones end
    core: usize,
    /// the root first, then the folders in the order they turned up
    places: Vec<Place>,
    known: BTreeSet<String>,
    /// path parts of what was found: `/movies` is worth a try as `/api/movies`
    seen: BTreeSet<String>,
    /// lost requests: how often, and whether it still has to be asked again
    lost: BTreeMap<String, (u8, bool)>,
    /// pictures, styles and scripts that were fetched: the front page links them, and every run on the root
    /// reads it. Never `robots.txt` or a page: feroxbuster takes paths from those.
    files: BTreeSet<String>,
    now: Option<Run>,
    budget: f64,
    spent: f64,
    /// requests a second
    rate: Option<f64>,
    threads: usize,
    /// how often the server stopped keeping up
    trouble: u8,
}

#[derive(Debug)]
struct Place {
    /// `""` or `admin/`
    path: String,
    /// how many names were asked here
    at: usize,
    assets: bool,
}

#[derive(Debug, Clone, Copy)]
struct Run {
    /// `None`: lost requests
    place: Option<usize>,
    names: usize,
}

fn after<'a>(argv: &'a [String], flag: &str) -> Option<&'a str> {
    argv.iter().position(|a| a == flag).and_then(|i| argv.get(i + 1)).map(String::as_str)
}

fn set(argv: &mut [String], flag: &str, to: &str) {
    if let Some(x) = argv.iter().position(|a| a == flag).and_then(|i| argv.get_mut(i + 1)) {
        *x = to.to_string();
    }
}

/// A file that names no paths, or that the crawler reads anyway.
fn heavy(path: &str) -> bool {
    let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    matches!(ext.as_str(), "js" | "css" | "map" | "png" | "jpg" | "jpeg" | "gif" | "svg" | "webp" | "ico" | "woff" | "woff2" | "ttf" | "eot" | "mp4" | "webm" | "mp3" | "pdf" | "zip")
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

fn names(path: &Path) -> Vec<String> {
    let bytes = std::fs::read(path).unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    text.lines().map(|l| l.trim().trim_start_matches('/')).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string).collect()
}

/// The big list with the likely names moved to the front: today's, its own most common ones and SecLists'
/// `common.txt`. The number says how many those are.
fn sorted(list: &Path) -> (Vec<String>, usize) {
    let big = names(list);
    let common = list.with_file_name("common.txt");
    let common = if common == list { Vec::new() } else { names(&common) };
    let front = big.len().min(FRONT);
    let mut had = HashSet::new();
    let (mut words, mut core) = (Vec::with_capacity(big.len() + common.len()), 0);
    if big.is_empty() {
        return (words, core);
    }
    let likely = big[..front.min(700)].iter().cloned().chain(MODERN.iter().map(|s| s.to_string())).chain(big[front.min(700)..front].iter().cloned()).chain(common);
    for w in likely {
        if had.insert(w.clone()) {
            words.push(w);
        }
    }
    core += words.len();
    for w in &big[front..] {
        if had.insert(w.clone()) {
            words.push(w.clone());
        }
    }
    (words, core)
}

/// The seconds a site gets when its host's sites have used `used` already, `at` seconds into the hunt.
pub fn budget(used: f64, at: f64) -> f64 {
    (HOST - used).min(HUNT - at).clamp(LEAST, SITE)
}

impl Scan {
    /// `None` for a command without `--debug-log`, or with a word list that can't be read: it runs as it is.
    pub fn new(argv: &[String], dir: &Path, budget: f64) -> Option<Scan> {
        let (words, core) = sorted(Path::new(after(argv, "-w")?));
        if words.is_empty() {
            return None;
        }
        Some(Scan {
            argv: argv.to_vec(),
            log: after(argv, "--debug-log")?.into(),
            out: after(argv, "-o")?.into(),
            all: dir.join("all.json"),
            list: dir.join("names.txt"),
            base: format!("{}/", after(argv, "-u")?.trim_end_matches('/')),
            log_at: 0,
            all_at: 0,
            words,
            core,
            places: vec![Place { path: String::new(), at: 0, assets: false }],
            known: BTreeSet::new(),
            seen: BTreeSet::new(),
            lost: BTreeMap::new(),
            files: BTreeSet::new(),
            now: None,
            budget,
            spent: 0.0,
            rate: None,
            threads: SOFT,
            trouble: 0,
        })
    }

    /// The command that runs now, on another build of the tool.
    pub fn refit(&mut self, argv: &[String]) -> Vec<String> {
        self.argv = argv.to_vec();
        let url = self.now.and_then(|r| r.place).map(|p| self.url(p)).unwrap_or_else(|| self.url(0));
        self.command(&url, self.threads)
    }

    fn url(&self, place: usize) -> String {
        match self.places[place].path.as_str() {
            "" => self.base.trim_end_matches('/').to_string(),
            p => format!("{}{}", self.base, p),
        }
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

    /// Moves what the last run wrote over to the rest.
    fn keep(&self) -> std::io::Result<()> {
        if !self.out.is_file() {
            return Ok(());
        }
        if !self.all.exists() {
            return std::fs::rename(&self.out, &self.all);
        }
        let mut all = std::fs::OpenOptions::new().append(true).open(&self.all)?;
        // a run that was stopped can end in the middle of a line
        all.write_all(b"\n")?;
        std::io::copy(&mut std::fs::File::open(&self.out)?, &mut all)?;
        std::fs::remove_file(&self.out)
    }

    /// Puts the results of every run where the parser looks for them.
    pub fn finish(&self) -> std::io::Result<()> {
        self.keep()?;
        if self.all.exists() {
            std::fs::rename(&self.all, &self.out)?;
        }
        Ok(())
    }

    pub fn output(&self) -> &Path {
        &self.out
    }

    pub fn spent(&self) -> f64 {
        self.spent
    }

    /// Says so when the server was too slow for every name.
    pub fn note(&self) -> Option<String> {
        let (asked, all) = (self.places.iter().map(|p| p.at.min(self.words.len())).sum::<usize>(), self.places.len() * self.words.len());
        (asked < all).then(|| match self.rate {
            Some(r) if self.trouble < 2 => format!("the server answers {:.0} requests a second: asked the {} likeliest of {} names", r, asked, all),
            _ => format!("the server stopped answering: asked {} of {} names", asked, all),
        })
    }

    /// The run is over. `secs`: how long it took; `stopped`: it hung and was stopped.
    pub fn ended(&mut self, secs: f64, stopped: bool) -> std::io::Result<()> {
        self.keep()?;
        self.spent += secs;
        let Some(run) = self.now.take() else { return Ok(()) };
        let (mut requests, mut runtime, mut refused) = (0.0, 0.0, 0usize);
        for v in news(&self.all, &mut self.all_at) {
            if v.get("type").and_then(Value::as_str) == Some("statistics") {
                requests += v.get("requests").and_then(Value::as_f64).unwrap_or(0.0);
                runtime += v.get("total_runtime").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_f64).sum()).unwrap_or(0.0);
                continue;
            }
            refused += usize::from(matches!(v.get("status").and_then(Value::as_u64), Some(429 | 503)));
            self.learn(&v);
        }
        let mut lost = 0;
        for path in self.lost_now() {
            lost += 1;
            let (tries, open) = self.lost.entry(path).or_insert((0, false));
            *tries += 1;
            *open = *tries <= TRIES;
        }
        if stopped || refused > 20.max(run.names / 20) || lost > 50.max(run.names / 5) {
            self.trouble += 1;
            self.threads = (self.threads / 4).max(10);
            let rate = run.names as f64 / secs.max(1.0);
            self.rate = Some((self.rate.unwrap_or(rate).min(rate) / 2.0).max(1.0));
            // the same names again, more slowly
            if self.trouble < 2 {
                return Ok(());
            }
        } else if requests > 0.0 && runtime > 0.0 && run.place.is_some() {
            self.rate = Some((requests / runtime).max(1.0));
        } else if run.place.is_some() {
            self.rate = Some((run.names as f64 / secs.max(0.1)).max(1.0));
        }
        if self.trouble == 0 {
            self.threads = self.rate.map_or(SOFT, |r| ((r * 2.0) as usize).clamp(10, THREADS));
        }
        if let Some(p) = run.place {
            self.places[p].at += run.names;
        }
        Ok(())
    }

    /// A path another tool found on this site.
    pub fn hint(&mut self, path: &str, status: Option<u16>) {
        self.learn(&serde_json::json!({ "url": format!("{}{}", self.base, path.trim_start_matches('/')), "status": status.unwrap_or(200) }));
    }

    /// New folders and path parts in one result.
    fn learn(&mut self, v: &Value) {
        let Some(path) = v.get("url").and_then(Value::as_str).and_then(|u| self.below(u)) else { return };
        let status = v.get("status").and_then(Value::as_u64).unwrap_or(0);
        if matches!(status, 0 | 404 | 429 | 503) {
            return;
        }
        let clean = path.split('?').next().unwrap_or_default();
        for part in clean.split('/').filter(|p| (2..=40).contains(&p.len()) && !p.contains(['.', '%', '~'])) {
            if self.seen.len() < 300 {
                self.seen.insert(part.to_string());
            }
        }
        // a folder: a redirect to itself with a slash, or a page or a refusal that has one
        let own = v.pointer("/headers/location").and_then(Value::as_str).is_some_and(|l| {
            let l = l.split(['?', '#']).next().unwrap_or(l);
            let l = l.split_once("://").and_then(|(_, r)| r.split_once('/')).map_or(l, |(_, p)| p);
            l.strip_suffix('/').is_some_and(|l| l.trim_start_matches('/').ends_with(clean.trim_end_matches('/')))
        });
        let folder = match status {
            300..=399 => own,
            200..=299 | 401 | 403 => clean.ends_with('/'),
            _ => false,
        };
        if status == 200 && heavy(clean) && self.files.len() < MAX_FILES {
            self.files.insert(format!("{}{}", self.base, clean));
        }
        // `/static/js/app.js` is there, so `/static/` is too
        let name = match clean.split_once('/') {
            Some((top, below)) if !below.is_empty() && status < 404 => top,
            _ if folder && !path.contains('?') => clean.trim_end_matches('/'),
            _ => return,
        };
        if !name.is_empty() && self.known.len() < MAX_FOLDERS && self.known.insert(name.to_string()) {
            self.places.push(Place { path: format!("{}/", name), at: 0, assets: ASSETS.contains(&name.to_ascii_lowercase().as_str()) });
        }
    }

    fn lost_now(&mut self) -> BTreeSet<String> {
        let log = news(&self.log, &mut self.log_at);
        log.iter()
            .filter_map(|v| v.get("message").and_then(Value::as_str))
            .filter(|m| m.contains("error sending request"))
            .filter_map(|m| m.split_once("url (")?.1.rsplit_once(')'))
            .filter_map(|(url, _)| self.below(url))
            .collect()
    }

    /// The place to ask next, and how far.
    fn goal(&self) -> Option<(usize, usize)> {
        let all = self.words.len();
        let left = (self.budget - self.spent).max(0.0);
        let todo: usize = self.places.iter().map(|p| all.saturating_sub(p.at)).sum();
        let roomy = self.rate.is_some_and(|r| todo as f64 / r + START * self.places.len() as f64 * 2.0 <= left);
        let root = |to: usize| (self.places[0].at < to).then_some((0, to));
        let folder = |assets: bool, to: usize| self.places.iter().enumerate().skip(1).find(|(_, p)| p.assets == assets && p.at < to).map(|(i, _)| (i, to));
        if roomy {
            return root(all).or_else(|| folder(false, all)).or_else(|| folder(true, all));
        }
        let (probe, core) = (PROBE.min(all), self.core.min(all));
        root(probe)
            .or_else(|| root(core))
            .or_else(|| folder(false, probe))
            .or_else(|| folder(true, probe))
            .or_else(|| folder(false, core))
            .or_else(|| root(all))
            .or_else(|| folder(false, all))
            .or_else(|| folder(true, all))
    }

    /// The command to run now. `None` when it's done.
    pub fn next_run(&mut self) -> Option<Vec<String>> {
        let left = self.budget - self.spent;
        if self.trouble >= 2 || (self.rate.is_some() && left < 2.0) {
            return None;
        }
        let fits = |secs: f64| self.rate.map_or(FIRST, |r| (r * secs) as usize).max(50);
        let again: Vec<String> = self.lost.iter().filter(|(_, (_, open))| *open).map(|(p, _)| p.clone()).collect();
        if !again.is_empty() && again.len() <= MAX_LOST {
            let take: Vec<String> = again.into_iter().take(fits(RUN)).collect();
            self.now = Some(Run { place: None, names: take.len() });
            for p in &take {
                if let Some((_, open)) = self.lost.get_mut(p) {
                    *open = false;
                }
            }
            self.write(&take)?;
            return Some(self.command(&self.url(0), self.threads.min(FEW)));
        }
        let (place, to) = self.goal()?;
        let at = self.places[place].at;
        let n = (to - at).min(fits(RUN.min(left)));
        let mut list: Vec<String> = Vec::with_capacity(n + 300);
        if at == 0 && place > 0 {
            list.extend(self.seen.iter().cloned());
        }
        list.extend_from_slice(&self.words[at..at + n]);
        self.now = Some(Run { place: Some(place), names: n });
        self.write(&list)?;
        Some(self.command(&self.url(place), self.threads))
    }

    /// The longest the run made last may take before it counts as hanging.
    pub fn patience(&self) -> Duration {
        let names = self.now.map_or(FIRST, |r| r.names) as f64;
        Duration::from_secs_f64((names / self.rate.unwrap_or(10.0) * 3.0).clamp(20.0, 60.0))
    }

    fn write(&self, names: &[String]) -> Option<()> {
        let text = names.join("\n") + "\n";
        std::fs::write(&self.list, text).map_err(|e| tracing::warn!(error = %e, "{}", self.list.display())).ok()
    }

    fn command(&self, url: &str, threads: usize) -> Vec<String> {
        let mut v = self.argv.clone();
        set(&mut v, "-u", url);
        set(&mut v, "-w", &self.list.display().to_string());
        set(&mut v, "-t", &threads.to_string());
        set(&mut v, "-d", "1");
        // words from the pages: once, on the front page
        if self.places[0].at > 0 || self.trouble > 0 {
            v.retain(|a| a != "--collect-words");
        }
        if self.trouble > 0 {
            v.retain(|a| a != "--collect-backups");
        }
        // it takes any number of values, so another option has to follow
        if !self.files.is_empty() && v.get(1).is_some_and(|a| a.starts_with('-')) {
            v.splice(1..1, std::iter::once("--dont-scan".to_string()).chain(self.files.iter().cloned()));
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server and the feroxbuster that scans it: `rate` answers a second, folders and pages, and what it
    /// does to the first requests for some paths.
    struct Fake {
        dir: tempfile::TempDir,
        rate: f64,
        folders: Vec<&'static str>,
        pages: Vec<&'static str>,
        /// lost the first time
        drops: BTreeSet<String>,
        hangs: bool,
        asked: BTreeSet<String>,
        runs: Vec<Vec<String>>,
        secs: f64,
    }

    impl Fake {
        fn new(rate: f64, folders: &[&'static str], pages: &[&'static str]) -> Fake {
            let dir = tempfile::tempdir().unwrap();
            let big: String = (0..30_000).map(|i| ["admin", "api", "static"].get(i).map_or(format!("w{}\n", i), |s| format!("{}\n", s))).collect();
            std::fs::write(dir.path().join("big.txt"), format!("# a comment\n{}", big)).unwrap();
            let common: String = (0..4000).map(|i| format!("c{}\n", i)).collect();
            std::fs::write(dir.path().join("common.txt"), common).unwrap();
            Fake { dir, rate, folders: folders.to_vec(), pages: pages.to_vec(), drops: BTreeSet::new(), hangs: false, asked: BTreeSet::new(), runs: Vec::new(), secs: 0.0 }
        }

        fn path(&self, n: &str) -> String {
            self.dir.path().join(n).display().to_string()
        }

        fn scan(&self, budget: f64) -> Scan {
            let argv: Vec<String> = ["feroxbuster", "-u", "http://box.htb:80", "-w", &self.path("big.txt"), "--collect-words", "--collect-backups", "-t", "120", "-d", "2", "--debug-log", &self.path("requests.log"), "-o", &self.path("artifact.json")]
                .iter()
                .map(|s| s.to_string())
                .collect();
            Scan::new(&argv, self.dir.path(), budget).unwrap()
        }

        /// One run: seconds, and whether it hung.
        fn run(&mut self, argv: &[String], patience: Duration) -> (f64, bool) {
            self.runs.push(argv.to_vec());
            let below = after(argv, "-u").unwrap().strip_prefix("http://box.htb:80").unwrap().trim_matches('/').to_string();
            let list = std::fs::read_to_string(after(argv, "-w").unwrap()).unwrap();
            let (mut out, mut log, mut n) = (String::new(), String::new(), 0);
            for w in list.lines() {
                n += 1;
                let p = format!("{}/{}", below, w).trim_start_matches('/').to_string();
                if self.drops.remove(&p) {
                    let l = serde_json::json!({ "message": format!("Requester encountered an error: error sending request for url (http://box.htb/{})", p) });
                    log += &format!("{}\n", l);
                    continue;
                }
                let v = if self.folders.contains(&p.as_str()) {
                    serde_json::json!({ "type": "response", "url": format!("http://box.htb/{}", p), "status": 301, "headers": { "location": format!("http://box.htb/{}/", p) } })
                } else if self.pages.contains(&p.as_str()) {
                    serde_json::json!({ "type": "response", "url": format!("http://box.htb/{}", p), "status": 200, "headers": {} })
                } else {
                    serde_json::json!({ "type": "response", "url": format!("http://box.htb/{}", p), "status": 404 })
                };
                if v["status"] != 404 {
                    out += &format!("{}\n", v);
                }
                self.asked.insert(p);
            }
            let secs = n as f64 / self.rate + 0.5;
            let hung = self.hangs || secs > patience.as_secs_f64();
            if !hung {
                out += &format!("{}\n", serde_json::json!({ "type": "statistics", "requests": n, "total_runtime": [n as f64 / self.rate] }));
            }
            std::fs::write(after(argv, "-o").unwrap(), out).unwrap();
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(after(argv, "--debug-log").unwrap()).unwrap();
            f.write_all(log.as_bytes()).unwrap();
            let secs = secs.min(patience.as_secs_f64());
            self.secs += secs;
            (secs, hung)
        }

        fn all(&mut self, budget: f64) -> Scan {
            let mut s = self.scan(budget);
            while let Some(argv) = s.next_run() {
                let (secs, hung) = self.run(&argv, s.patience());
                s.ended(secs, hung).unwrap();
                assert!(self.runs.len() < 100, "it doesn't end");
            }
            s.finish().unwrap();
            s
        }

        fn found(&self, path: &str) -> bool {
            let all = std::fs::read_to_string(self.path("artifact.json")).unwrap();
            all.contains(&format!("\"http://box.htb/{}\"", path))
        }
    }

    #[test]
    fn a_fast_server_gets_every_name_everywhere() {
        let mut f = Fake::new(1500.0, &["admin", "static"], &["w29999", "admin/w29998", "static/w29997"]);
        let s = f.all(SITE);
        assert_eq!(s.note(), None);
        assert!(f.found("w29999") && f.found("admin/w29998") && f.found("static/w29997"));
        assert!(f.asked.contains("graphql") && f.asked.contains("c3999"));
        assert!(f.secs < 85.0, "{} s", f.secs);
        assert_eq!(f.runs.iter().filter(|r| r.iter().any(|a| a == "--collect-words")).count(), 1);
    }

    /// 180 a second, as measured on a small Python app: the old scan took ten minutes there.
    #[test]
    fn a_slow_server_gets_the_likely_names_first() {
        let mut f = Fake::new(180.0, &["admin", "api", "static"], &["graphql", "c3999", "w1999", "api/graphql", "admin/w500", "api/admin"]);
        let s = f.all(SITE);
        for p in ["graphql", "c3999", "w1999", "api/graphql", "admin/w500", "api/admin"] {
            assert!(f.found(p), "{} missed; {} s", p, f.secs);
        }
        assert!(f.secs < SITE + 5.0, "{} s", f.secs);
        assert!(s.note().unwrap().starts_with("the server answers 180 requests a second"), "{:?}", s.note());
        // the host's next site gets what is left
        assert_eq!((budget(0.0, 5.0), budget(100.0, 110.0), budget(100.0, 150.0), budget(400.0, 500.0)), (SITE, 60.0, 50.0, LEAST));
    }

    /// Ten a second: few names, but the likeliest, and never more connections than it can take.
    #[test]
    fn a_very_slow_server_still_gets_the_top_of_the_list() {
        let mut f = Fake::new(10.0, &["admin"], &["graphql", "api"]);
        let s = f.all(SITE);
        assert!(f.found("admin") && f.found("api") && f.secs < SITE + 5.0, "{} s", f.secs);
        assert!(f.runs.iter().all(|r| after(r, "-t").unwrap().parse::<usize>().unwrap() <= SOFT));
        assert!(s.note().unwrap().starts_with("the server answers 10 requests a second"), "{:?}", s.note());
    }

    #[test]
    fn a_lost_folder_is_asked_again_and_then_searched() {
        let mut f = Fake::new(1500.0, &["admin"], &["admin/panel"]);
        f.drops.insert("admin".into());
        f.all(SITE);
        assert!(f.found("admin") && f.found("admin/panel"));
        assert_eq!(after(&f.runs[1], "-t"), Some("20"));
        // lost every time: three tries, then it's over
        let mut s = f.scan(SITE);
        let mut asked = 0;
        while let Some(argv) = s.next_run() {
            f.drops.insert("w7".into());
            asked += usize::from(after(&argv, "-t") == Some("20"));
            let (secs, hung) = f.run(&argv, s.patience());
            s.ended(secs, hung).unwrap();
        }
        assert_eq!(asked, usize::from(TRIES));
    }

    #[test]
    fn a_server_that_hangs_is_asked_gently_once_and_then_left_alone() {
        let mut f = Fake::new(1500.0, &[], &[]);
        f.hangs = true;
        let s = f.all(SITE);
        assert_eq!(f.runs.len(), 2);
        assert_eq!(after(&f.runs[1], "-t"), Some("10"));
        assert!(!f.runs[1].iter().any(|a| a.starts_with("--collect")));
        assert!(s.note().unwrap().starts_with("the server stopped answering"), "{:?}", s.note());
    }

    #[test]
    fn what_counts_as_a_folder() {
        let f = Fake::new(1.0, &[], &[]);
        let mut s = f.scan(SITE);
        let mut see = |url: &str, status: u16, to: &str| s.learn(&serde_json::json!({ "url": url, "status": status, "headers": { "location": to } }));
        see("http://box.htb/a", 301, "/a/");
        see("http://box.htb/b", 301, "http://box.htb/b/?x=1");
        see("http://box.htb/c", 302, "/login/");
        see("http://box.htb/d/", 403, "");
        see("http://box.htb/e", 200, "");
        see("http://box.htb/f/g", 301, "/f/g/");
        see("http://box.htb/js/app.js", 200, "");
        see("http://box.htb/no/such.js", 404, "");
        see("http://box.htb/robots.txt", 200, "");
        see("http://box.htb/about.html", 200, "");
        see("http://other.htb/h", 301, "/h/");
        see("http://box.htb/Static", 301, "/Static/");
        let got: Vec<(&str, bool)> = s.places.iter().skip(1).map(|p| (p.path.as_str(), p.assets)).collect();
        assert_eq!(got, vec![("a/", false), ("b/", false), ("d/", false), ("f/", false), ("js/", true), ("Static/", true)]);
        s.next_run().unwrap();
        let v = s.command("http://box.htb:80", 120);
        assert_eq!(v[..4], ["feroxbuster", "--dont-scan", "http://box.htb:80/js/app.js", "-u"], "not fetched in every run");
    }

    /// The crawler knows `/portal/`, no list has the name.
    #[test]
    fn a_folder_another_tool_found_is_searched_too() {
        let mut f = Fake::new(1500.0, &[], &["zz-portal/admin"]);
        let mut s = f.scan(SITE);
        while let Some(argv) = s.next_run() {
            let (secs, hung) = f.run(&argv, s.patience());
            s.hint("/zz-portal/", Some(200));
            s.hint("/gone/", Some(404));
            s.ended(secs, hung).unwrap();
        }
        s.finish().unwrap();
        assert!(f.found("zz-portal/admin"));
        assert_eq!(s.places.len(), 2);
    }

    #[test]
    fn half_a_line_waits_for_its_end() {
        let f = Fake::new(1.0, &[], &[]);
        let (p, mut at) = (f.dir.path().join("x"), 0);
        std::fs::write(&p, "{\"a\":1}\n{\"b\"").unwrap();
        assert_eq!(news(&p, &mut at).len(), 1);
        std::fs::write(&p, "{\"a\":1}\n{\"b\":2}\n\u{0}{\n").unwrap();
        assert_eq!(news(&p, &mut at).len(), 1);
        let argv: Vec<String> = ["feroxbuster", "-u", "http://a", "-w", "/none", "--debug-log", "x", "-o", "y"].iter().map(|s| s.to_string()).collect();
        assert!(Scan::new(&argv, f.dir.path(), SITE).is_none(), "no list, no scan in pieces");
    }
}
