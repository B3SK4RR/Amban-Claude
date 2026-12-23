//! Web tool parsers. They run on lanes fired by a `web_root` (or an IP root for the vhost fuzz) and map
//! records back onto that root. A record that cannot be tied to a root it belongs to is dropped, not
//! guessed.
use super::pd::{
    cves_in, get_bool, get_f64, get_str, get_strs, get_u64, has_controls, hostname, hostname_fact, http_url, ip, kind_id, known_root, line, opt_line, origin,
    port_of, read_doc, salvage_array, severity, severity_of_cvss, tech_fact, trigger_ip, trigger_root, url_host, url_ip, url_kind_by_path, json_lines, Emit, Root,
};
use super::{Captured, ParseCtx, Parser};
use crate::fact::model::{HostnameSource, Misconfig, Severity, Url, User, Vhost, Vuln, WebRoot};
use crate::fact::{Confidence, Fact, FactRecord};
use serde_json::Value;
use std::collections::BTreeSet;

/// `testssl_json`: testssl `-oJ` to vuln, misconfig. Reads both JSON shapes; a truncated file keeps every
/// complete finding. No false bounties: "not vulnerable"/"not offered" findings are dropped, CVE findings
/// need LOW or worse, others MEDIUM or worse (LOW for SSLv2/SSLv3/TLS1/TLS1_1).
pub struct TestsslJson;

impl Parser for TestsslJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "testssl_json");
        let bytes = read_doc(out);
        let mut findings = Vec::new();
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(v) => collect_findings(&v, &mut findings, 0),
            Err(_) => salvage_findings(&bytes, &mut findings),
        }
        let root = trigger_root(ctx);
        for f in &findings {
            testssl_finding(ctx, root.as_ref(), &mut e, f);
        }
        e.finish()
    }
}

fn is_finding(v: &Value) -> bool {
    v.get("id").is_some_and(Value::is_string) && v.get("finding").is_some_and(Value::is_string)
}

fn collect_findings(v: &Value, out: &mut Vec<Value>, depth: usize) {
    if depth > 16 {
        return;
    }
    match v {
        Value::Object(_) if is_finding(v) => out.push(v.clone()),
        Value::Object(m) => m.values().for_each(|x| collect_findings(x, out, depth + 1)),
        Value::Array(a) => a.iter().for_each(|x| collect_findings(x, out, depth + 1)),
        _ => {}
    }
}

/// Every complete finding object in a truncated document.
fn salvage_findings(bytes: &[u8], out: &mut Vec<Value>) {
    let mut pos = 0;
    while let Some(off) = bytes[pos..].iter().position(|b| *b == b'{') {
        let at = pos + off;
        let mut it = serde_json::Deserializer::from_slice(&bytes[at..]).into_iter::<Value>();
        match it.next() {
            Some(Ok(v)) if is_finding(&v) => {
                out.push(v);
                pos = at + it.byte_offset();
            }
            _ => pos = at + 1,
        }
    }
}

const DEPRECATED_PROTOCOLS: &[&str] = &["SSLv2", "SSLv3", "TLS1", "TLS1_1"];

fn testssl_finding(ctx: &ParseCtx, root: Option<&Root>, e: &mut Emit, f: &Value) {
    let Some(id_raw) = get_str(f, "id") else { return };
    if has_controls(id_raw) {
        return;
    }
    let id = line(id_raw, 64);
    // a note on servers that choke on a long greeting; a busy server gets it too
    if id == "pre_128cipher" {
        return;
    }
    let sev_word = get_str(f, "severity").unwrap_or("").trim().to_ascii_uppercase();
    let sev = match sev_word.as_str() {
        "CRITICAL" => Severity::Critical,
        "HIGH" => Severity::High,
        "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ => return, // OK, INFO, WARN, FATAL, DEBUG: not findings
    };
    let finding = line(get_str(f, "finding").unwrap_or(""), 300);
    let lower = finding.to_ascii_lowercase();
    if lower.starts_with("not vulnerable") || lower.starts_with("not offered") || lower.contains("not vulnerable") {
        return;
    }
    let addr = root.map(|r| r.ip).or_else(|| get_str(f, "ip").and_then(|s| ip(s.rsplit('/').next().unwrap_or(s)))).or_else(|| trigger_ip(ctx));
    let Some(addr) = addr else { return };
    let port = root.map(|r| r.port).or_else(|| port_of(f.get("port")));
    let cves = cves_in(get_str(f, "cve").unwrap_or(""));
    let ev = format!("testssl {} [{}] {}", id, sev_word, finding);
    if !cves.is_empty() {
        e.push(
            Fact::Vuln(Vuln {
                ip: addr,
                port,
                web_root: root.map(|r| r.base_url.clone()),
                source: "testssl".into(),
                reference: id.clone(),
                title: format!("{}: {}", id, finding),
                cves,
                severity: sev,
                kev: false,
                poc: false,
                template: None,
                epss: None,
            }),
            Confidence::Observed,
            &ev,
        );
    } else if sev >= Severity::Medium || DEPRECATED_PROTOCOLS.contains(&id.as_str()) {
        let kind = format!("tls_{}", kind_id(&id));
        e.push(Fact::Misconfig(Misconfig { ip: addr, port, kind, detail: finding }), Confidence::Observed, &ev);
    }
}

/// `gowitness_jsonl`: gowitness v3 JSONL to web_root.title (screenshot path in evidence). Only the title
/// is taken, and only when the final page is still on the root (after a redirect away it is the other
/// site's). Other root attributes are copied from the known fact.
pub struct GowitnessJsonl;

impl Parser for GowitnessJsonl {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "gowitness_jsonl");
        json_lines(out, |v| {
            if get_bool(v, "failed") {
                return;
            }
            let Some(u) = get_str(v, "url").and_then(http_url) else { return };
            let Some(base) = origin(&u) else { return };
            let final_same = get_str(v, "final_url").and_then(http_url).and_then(|f| origin(&f)).is_none_or(|f| f == base);
            let Some(title) = opt_line(get_str(v, "title"), 256).filter(|_| final_same) else { return };
            let shot = opt_line(get_str(v, "file_name"), 120).unwrap_or_else(|| "-".into());
            let root = match known_root(ctx, &base) {
                Some(w) => WebRoot { title: Some(title.clone()), status: None, redirect_target: None, ..w.clone() },
                None => {
                    // an IP root needs nothing the hosts actor owns; a name root does
                    let Some(addr) = url_ip(&u) else { return };
                    let Some(port) = u.port_or_known_default() else { return };
                    WebRoot { base_url: base.clone(), ip: addr, port, hostname: None, status: None, title: Some(title.clone()), page: None, redirect_target: None, reach: crate::fact::model::Reach::Direct }
                }
            };
            e.push(Fact::WebRoot(root), Confidence::Observed, &format!("gowitness {} \"{}\" screenshot {}", base, title, shot));
        });
        e.finish()
    }
}

/// `ferox_json`: feroxbuster `--json` to url. Only `"type":"response"` records count; wildcard responses
/// and 404s are dropped.
pub struct FeroxJson;

impl Parser for FeroxJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "ferox_json");
        let status_of = |v: &Value| get_u64(v, "status").and_then(|s| u16::try_from(s).ok()).filter(|s| (100..=599).contains(s));
        // many "too many requests" say something about our pace, not about the paths
        let mut refused = 0;
        json_lines(out, |v| refused += usize::from(matches!(status_of(v), Some(429 | 503))));
        json_lines(out, |v| {
            if get_str(v, "type") != Some("response") || get_bool(v, "wildcard") {
                return;
            }
            let status = status_of(v);
            if status == Some(404) || refused > 20 && matches!(status, Some(429 | 503)) {
                return;
            }
            push_url(&mut e, get_str(v, "url").unwrap_or(""), status, "feroxbuster");
        });
        e.finish()
    }
}

fn push_url(e: &mut Emit, raw: &str, status: Option<u16>, tool: &str) {
    let Some(u) = http_url(raw) else { return };
    let kind = url_kind_by_path(u.as_str());
    let ev = format!("{} {} {}", tool, status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()), u.as_str());
    e.push(Fact::Url(Url { url: u.as_str().to_string(), status, kind }), Confidence::Observed, &ev);
}

/// ffuf `-of json` results (a truncated file keeps its complete results).
fn ffuf_results(out: &Captured) -> (Vec<Value>, Option<Value>) {
    let bytes = read_doc(out);
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) => {
            let results = match v.get("results") {
                Some(Value::Array(a)) => a.clone(),
                _ => Vec::new(),
            };
            (results, v.get("config").cloned())
        }
        Err(_) => (salvage_array(&bytes, Some("results")), None),
    }
}

/// `ffuf_json`: ffuf JSON → url.
pub struct FfufJson;

impl Parser for FfufJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "ffuf_json");
        let (results, _) = ffuf_results(out);
        for r in &results {
            let status = get_u64(r, "status").and_then(|s| u16::try_from(s).ok()).filter(|s| (100..=599).contains(s));
            if status == Some(404) {
                continue;
            }
            push_url(&mut e, get_str(r, "url").unwrap_or(""), status, "ffuf");
        }
        e.finish()
    }
}

/// `ffuf_vhost_json`: ffuf JSON (Host fuzz) to vhost, hostname. Each result's `host` is the `Host:` that
/// produced a distinct answer; when it is missing the name is rebuilt from the `Host: FUZZ.<domain>`
/// header and the `FUZZ` word (ffuf 2.x writes it as is).
pub struct FfufVhostJson;

impl Parser for FfufVhostJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "ffuf_vhost_json");
        let (results, config) = ffuf_results(out);
        let root = trigger_root(ctx);
        let host_tpl = config.as_ref().and_then(|c| c.get("headers")).and_then(|h| h.as_object()).and_then(|h| h.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")).and_then(|(_, v)| v.as_str()));
        for r in &results {
            let u = get_str(r, "url").and_then(http_url);
            let addr = u.as_ref().and_then(url_ip).or_else(|| root.as_ref().map(|r| r.ip));
            let port = u.as_ref().and_then(url::Url::port_or_known_default).or_else(|| root.as_ref().map(|r| r.port));
            let (Some(addr), Some(port)) = (addr, port) else { continue };
            let name_raw = get_str(r, "host").filter(|h| !h.is_empty() && ip(h).is_none()).map(str::to_string).or_else(|| {
                let input = r.get("input")?.get("FUZZ")?.as_str()?;
                Some(host_tpl?.replace("FUZZ", input))
            });
            let Some(name_raw) = name_raw else { continue };
            // ffuf may print `name:port`
            let name_only = name_raw.rsplit_once(':').filter(|(_, p)| p.parse::<u16>().is_ok()).map_or(name_raw.as_str(), |(h, _)| h);
            let Ok(name) = hostname(name_only) else { continue };
            let status = get_u64(r, "status").unwrap_or(0);
            let len = get_u64(r, "length").unwrap_or(0);
            let ev = format!("ffuf vhost: Host: {} → {} ({} bytes) on {}:{}", name, status, len, url_host(addr), port);
            e.push(Fact::Vhost(Vhost { ip: addr, port, hostname: name.clone() }), Confidence::Observed, &ev);
            e.push(hostname_fact(name, HostnameSource::VhostFuzz), Confidence::Observed, &ev);
        }
        e.finish()
    }
}

/// `wpscan_json`: wpscan JSON to user, tech, vuln. Version, plugins and themes become `Tech`, `users`
/// become `User`, and every `vulnerabilities[]` entry becomes `Vuln{source: wpscan}` with CVEs from
/// `references.cve` and severity from `cvss.score`.
pub struct WpscanJson;

impl Parser for WpscanJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "wpscan_json");
        let Ok(v) = serde_json::from_slice::<Value>(&read_doc(out)) else { return e.finish() };
        let root = trigger_root(ctx).or_else(|| {
            let u = get_str(&v, "target_url").and_then(http_url)?;
            let addr = get_str(&v, "target_ip").and_then(ip).or_else(|| url_ip(&u))?;
            Some(Root { base_url: origin(&u)?, ip: addr, port: u.port_or_known_default()?, hostname: None })
        });
        let Some(root) = root else { return e.finish() };
        let wp = |e: &mut Emit, name: &str, ver: Option<&Value>, what: &str| {
            let version = ver.and_then(|x| get_str(x, "number"));
            if let Some(t) = tech_fact(&root.base_url, name, version) {
                e.push(t, Confidence::Observed, &format!("wpscan {}: {} {}", root.base_url, what, version.map(|v| line(v, 40)).unwrap_or_default()));
            }
        };
        if let Some(ver) = v.get("version").filter(|x| x.is_object()) {
            wp(&mut e, "wordpress", Some(ver), "WordPress");
            wp_vulns(&mut e, &root, ver, "WordPress core");
        }
        if let Some(t) = v.get("main_theme").filter(|x| x.is_object()) {
            if let Some(slug) = get_str(t, "slug").filter(|s| !has_controls(s)) {
                wp(&mut e, &format!("wp-theme-{}", line(slug, 40)), t.get("version"), "theme");
                wp_vulns(&mut e, &root, t, &format!("theme {}", line(slug, 40)));
            }
        }
        for (section, prefix) in [("plugins", "wp-plugin-"), ("themes", "wp-theme-")] {
            if let Some(Value::Object(m)) = v.get(section) {
                for (slug, p) in m {
                    if has_controls(slug) {
                        continue;
                    }
                    let slug = line(slug, 40);
                    wp(&mut e, &format!("{}{}", prefix, slug), p.get("version"), section);
                    wp_vulns(&mut e, &root, p, &format!("{} {}", section, slug));
                }
            }
        }
        if let Some(Value::Object(users)) = v.get("users") {
            let dom = root.hostname.clone();
            for login in users.keys() {
                if has_controls(login) {
                    continue;
                }
                let principal = line(login, 64);
                if principal.is_empty() {
                    continue;
                }
                e.push(
                    Fact::User(User { principal: principal.clone(), domain: dom.clone(), sources: BTreeSet::from(["wpscan".to_string()]), display_name: None }),
                    Confidence::Observed,
                    &format!("wpscan {}: user {}", root.base_url, principal),
                );
            }
        }
        e.finish()
    }
}

fn wp_vulns(e: &mut Emit, root: &Root, node: &Value, what: &str) {
    let Some(Value::Array(vs)) = node.get("vulnerabilities") else { return };
    for x in vs {
        let title = opt_line(get_str(x, "title"), 200).unwrap_or_else(|| format!("{} vulnerability", what));
        let refs = x.get("references");
        let mut cves = BTreeSet::new();
        for c in refs.map(|r| get_strs(r, "cve")).unwrap_or_default() {
            let c = c.trim();
            cves.extend(cves_in(c));
            if c.bytes().all(|b| b.is_ascii_digit() || b == b'-') && c.contains('-') {
                cves.extend(cves_in(&format!("CVE-{}", c)));
            }
        }
        let reference = refs
            .map(|r| get_strs(r, "wpvulndb"))
            .unwrap_or_default()
            .into_iter()
            .map(|id| line(id, 64))
            .find(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            .map(|id| format!("wpvulndb:{}", id))
            .unwrap_or_else(|| title.clone());
        let sev = x.get("cvss").and_then(|c| get_f64(c, "score")).map(severity_of_cvss).unwrap_or_else(|| severity(get_str(x, "severity").unwrap_or("")));
        e.push(
            Fact::Vuln(Vuln {
                ip: root.ip,
                port: Some(root.port),
                web_root: Some(root.base_url.clone()),
                source: "wpscan".into(),
                reference,
                title: title.clone(),
                cves,
                severity: sev,
                kev: false,
                poc: false,
                template: None,
                epss: None,
            }),
            Confidence::Derived,
            &format!("wpscan {}: {}: {}", root.base_url, what, title),
        );
    }
}

/// `shortscan_json`: shortscan `-o json` to url. Only full matches name a real path; partial 8.3 short
/// names cannot be requested and are not URLs.
pub struct ShortscanJson;

impl Parser for ShortscanJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "shortscan_json");
        let root = trigger_root(ctx);
        json_lines(out, |v| {
            if get_str(v, "type") != Some("result") || !get_bool(v, "fullmatch") {
                return;
            }
            let Some(full) = get_str(v, "fullname").filter(|f| !f.is_empty() && !has_controls(f)) else { return };
            let base = get_str(v, "baseurl").and_then(http_url).or_else(|| root.as_ref().and_then(|r| http_url(&format!("{}/", r.base_url))));
            let Some(base) = base else { return };
            let Ok(u) = base.join(full.trim_start_matches('/')) else { return };
            push_url(&mut e, u.as_str(), None, "shortscan");
        });
        e.finish()
    }
}

// http_fetch

/// Content types `http_fetch` keeps besides `text/*` and `+json`/`+xml`.
const TEXT_TYPES: &[&str] = &[
    "application/json",
    "application/xml",
    "application/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "application/x-sh",
    "application/x-shellscript",
    "application/yaml",
    "application/x-yaml",
    "application/toml",
    "application/x-httpd-php",
    "application/sql",
    "application/x-sql",
    "application/x-pem-file",
    "application/x-ndjson",
];

/// `http_fetch`: one small file fetched by a pinned curl, kept as loot plus what `loot_scan` reads from it.
/// Only a 200 with a text content type is kept (`text/*`, `+json`/`+xml`, [`TEXT_TYPES`], or no type /
/// octet-stream when every byte is plain UTF-8 without NUL); anything else is deleted unread.
pub struct HttpFetch;

impl Parser for HttpFetch {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        use super::net_text::kit;
        let mut em = kit::Emitter::new(ctx, "http_fetch");
        let Fact::Url(u) = &ctx.trigger.rec.fact else { return Vec::new() };
        let Ok(url) = crate::fact::validate::url(&u.url) else { return Vec::new() };
        let (Some(files), Some(parsed)) = (kit::lane_files(out), http_url(&url)) else { return Vec::new() };
        let wo = kit::lines(kit::primary(out)).filter_map(|l| fetch_writeout(&l)).last();
        // a URL nobody had requested (a robots.txt katana read, an endpoint a script names) gets the status
        // curl saw
        if let (Some((code, _)), None) = (&wo, u.status) {
            em.push(Fact::Url(Url { url: u.url.clone(), status: Some(*code), kind: u.kind }), Confidence::Observed, &format!("curl: {} {}", code, url));
        }
        let keep = match &wo {
            Some((200, ctype)) => text_type(ctype) || (matches!(ctype.as_str(), "" | "application/octet-stream") && plain_text(&files)),
            _ => false,
        };
        if !keep {
            drop_fetched(&files);
            return em.finish();
        }
        // the URL's own root, else its IP, else any known root or resolution of the URL's host name: the pin
        // (`--resolve`) used that binding too
        let Some(ip) = known_root(ctx, &url).map(|w| w.ip.to_canonical()).or_else(|| url_ip(&parsed)).or_else(|| name_ip(ctx, &parsed)) else {
            tracing::debug!(url = %url, "http_fetch: no IP for the URL's host; nothing kept");
            return Vec::new();
        };
        let mut bare = parsed.clone();
        bare.set_query(None);
        bare.set_fragment(None);
        let s = bare.as_str();
        let base = s[..s.rfind('/').unwrap_or(s.len())].to_string();
        super::loot::scan_into(&mut em, ctx, &files, &super::loot::Origin::Base(base), ip);
        // what a robots.txt or a script says about other URLs of the site
        let is_js = wo.as_ref().is_some_and(|(_, t)| t.contains("javascript") || t.contains("ecmascript")) || matches!(super::pd::path_ext(bare.as_str()).as_deref(), Some("js" | "mjs"));
        if bare.path() == "/robots.txt" || is_js {
            if let Some(text) = fetched_text(&files, &bare) {
                if bare.path() == "/robots.txt" {
                    robots_urls(&mut em, &bare, &text);
                } else {
                    js_endpoints(&mut em, &bare, &text);
                }
            }
        }
        em.finish()
    }
}

/// The text curl `-O` wrote for `u` (the URL's last path segment, a regular file in `files/`),
/// read up to 1 MiB.
fn fetched_text(files: &std::path::Path, u: &url::Url) -> Option<String> {
    // curl -O names the file after the last segment as written in the URL (not decoded)
    let seg = u.path_segments()?.next_back().filter(|s| !s.is_empty() && *s != "." && *s != "..")?;
    if seg.contains(['/', '\\', '\0']) {
        return None;
    }
    // a regular file only (read_capped refuses links and specials)
    let b = super::net_text::kit::read_capped(&files.join(seg), 1 << 20)?;
    (!b.contains(&0)).then(|| String::from_utf8_lossy(&b).into_owned())
}

/// robots.txt: every `Allow`/`Disallow` path (a pattern keeps its literal prefix: `/b/*.php` gives `/b/`)
/// and every same-origin `Sitemap` becomes a `url` fact, unrequested.
fn robots_urls(em: &mut super::net_text::kit::Emitter, robots: &url::Url, text: &str) {
    let mut n = 0;
    for raw in text.lines().take(5000) {
        let l = raw.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = l.split_once(':') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        if has_controls(v) {
            continue;
        }
        let target = match k.as_str() {
            "disallow" | "allow" if v.starts_with('/') => {
                let lit = v.split(['*', '$']).next().unwrap_or("");
                if lit.len() <= 1 {
                    continue;
                }
                robots.join(lit).ok().and_then(|u| http_url(u.as_str()))
            }
            "sitemap" => http_url(v).filter(|u| origin(u) == origin(robots)),
            _ => None,
        };
        let Some(t) = target else { continue };
        if t.as_str() == robots.as_str() {
            continue;
        }
        let ev = format!("{} {}: {}", robots.as_str(), k, line(v, 120));
        em.push(Fact::Url(Url { url: t.as_str().to_string(), status: None, kind: url_kind_by_path(t.as_str()) }), Confidence::Observed, &ev);
        n += 1;
        if n >= 200 {
            break;
        }
    }
}

/// Names of JS constants that hold an API base (`API_BASE`, `apiUrl`, `BACKEND_HOST`, …).
const JS_BASE_WORDS: &[&str] = &["api", "base", "url", "uri", "endpoint", "host", "server", "backend", "root", "prefix", "gateway", "origin"];
/// Path words of calls that change state: such a join is recorded as a `form` URL, which no fetch lane
/// ever requests.
const JS_WRITE_WORDS: &[&str] = &["delete", "remove", "destroy", "drop", "logout", "signout", "reset", "shutdown", "restart", "reboot", "kill", "purge", "wipe", "update", "create", "upload", "write", "exec", "run", "set", "add", "edit", "save", "post"];

/// API base constants in JavaScript, each with its value: `const API_BASE = "http://api-dev.forge.lab/v2/"`,
/// `apiUrl: '/api/'`, `window.BACKEND_URL = "//api.x"`.
fn js_bases(text: &str) -> Vec<(String, String)> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r#"([A-Za-z_$][\w$]{0,63})\s*[:=]\s*(?:"((?:https?:)?//[^"\s<>\\]{1,400}|/[^"\s<>\\]{0,400})"|'((?:https?:)?//[^'\s<>\\]{1,400}|/[^'\s<>\\]{0,400})'|`((?:https?:)?//[^`\s<>\\$]{1,400}|/[^`\s<>\\$]{0,400})`)"#).unwrap()
    });
    let mut out: Vec<(String, String)> = Vec::new();
    for c in re.captures_iter(text) {
        let name = c[1].to_string();
        let low = name.to_ascii_lowercase();
        if !JS_BASE_WORDS.iter().any(|w| low.contains(w)) {
            continue;
        }
        // `a == "x"`, `a => "x"`: comparisons and arrows are not assignments
        let at = c.get(0).map(|m| m.start() + name.len()).unwrap_or(0);
        let rest = text[at..].trim_start();
        if rest.starts_with("==") || rest.starts_with("=>") {
            continue;
        }
        let Some(v) = c.get(2).or(c.get(3)).or(c.get(4)).map(|m| m.as_str().to_string()) else { continue };
        if !out.iter().any(|(n, _)| *n == name) {
            out.push((name, v));
        }
        if out.len() >= 16 {
            break;
        }
    }
    out
}

/// A JS string value made absolute against the script's own URL.
fn js_absolute(js: &url::Url, s: &str) -> Option<url::Url> {
    let abs = if s.starts_with("//") { format!("{}:{}", js.scheme(), s) } else if s.starts_with('/') { js.join(s).ok()?.to_string() } else { s.to_string() };
    http_url(&abs)
}

/// The statement around `at..end` reads as a request that is not a plain GET.
fn js_not_get(text: &str, at: usize, end: usize) -> bool {
    let from = text[..at].rfind([';', '\n', '{']).map(|i| i + 1).unwrap_or(0).max(at.saturating_sub(160));
    let to = text[end..].find([';', '\n']).map(|i| end + i).unwrap_or(text.len()).min(end + 200);
    let (Some(before), Some(after)) = (text.get(from..at), text.get(end..to)) else { return true };
    let b = before.to_ascii_lowercase();
    let a = after.to_ascii_lowercase();
    [".post", ".put", ".patch", ".delete"].iter().any(|m| b.contains(m)) || a.contains("method") && ["post", "put", "patch", "delete"].iter().any(|m| a.contains(m))
}

/// API base constant + the relative path a script calls gives `url` facts on the base's host. A plain GET
/// is an `endpoint`; a call or path that writes is a `form` (recorded, never requested). At most 100 per
/// script.
fn js_endpoints(em: &mut super::net_text::kit::Emitter, js: &url::Url, text: &str) {
    let mut n = 0;
    let own = super::pd::url_name(js);
    for (name, value) in js_bases(text) {
        let Some(base) = js_absolute(js, &value) else { continue };
        let ev_base = format!("{}: {} = {}", js.as_str(), name, line(&value, 120));
        if !base.path().trim_end_matches('/').is_empty() {
            em.push(Fact::Url(Url { url: base.as_str().to_string(), status: None, kind: crate::fact::model::UrlKind::Endpoint }), Confidence::Observed, &ev_base);
        }
        if let Some(h) = super::pd::url_name(&base).filter(|h| Some(h) != own.as_ref()).and_then(|h| hostname(&h).ok()) {
            em.push(hostname_fact(h, HostnameSource::Js), Confidence::Observed, &ev_base);
        }
        let b = regex::escape(&name);
        let quoted = r#"(?:"([^"\s<>\\]{1,200})"|'([^'\s<>\\]{1,200})'|`([^`\s<>\\$]{1,200})`)"#;
        let pats = [
            (format!(r"(?:^|[^\w$.]){}\s*\+\s*{}", b, quoted), false),
            (format!(r"`\$\{{\s*{}\s*\}}([^`\s<>\\$]{{1,200}})", b), false),
            (format!(r#"new\s+URL\(\s*(?:"([^"\s<>\\]{{1,200}})"|'([^'\s<>\\]{{1,200}})')\s*,\s*{}\s*\)"#, b), true),
        ];
        for (p, url_ctor) in pats {
            let Ok(re) = regex::Regex::new(&p) else { continue };
            for c in re.captures_iter(text) {
                let Some(rel) = (1..=3).find_map(|i| c.get(i)).map(|m| m.as_str()) else { continue };
                if has_controls(rel) || rel.contains("${") {
                    continue;
                }
                let joined = if url_ctor { base.join(rel).ok().and_then(|u| http_url(u.as_str())) } else { js_absolute(js, &format!("{}{}", value, rel)) };
                let Some(u) = joined else { continue };
                let whole = c.get(0).map(|m| (m.start(), m.end())).unwrap_or((0, 0));
                let path_low = u.path().to_ascii_lowercase();
                let writes = js_not_get(text, whole.0, whole.1) || path_low.split(|ch: char| !ch.is_ascii_alphanumeric()).any(|w| JS_WRITE_WORDS.contains(&w));
                let kind = if writes { crate::fact::model::UrlKind::Form } else { crate::fact::model::UrlKind::Endpoint };
                let ev = format!("{}: {} + {:?} → {}", js.as_str(), name, line(rel, 80), u.as_str());
                em.push(Fact::Url(Url { url: u.as_str().to_string(), status: None, kind }), Confidence::Observed, &ev);
                n += 1;
                if n >= 100 {
                    return;
                }
            }
        }
    }
}

/// The IP a URL's host name is bound to in what the lane knows: a web root of that name (any
/// port), else a `Resolution` of it.
fn name_ip(ctx: &ParseCtx, u: &url::Url) -> Option<std::net::IpAddr> {
    let host = crate::fact::identity::name(u.host_str()?);
    let mut res = None;
    for f in super::pd::known(ctx) {
        match f {
            Fact::WebRoot(w) if w.hostname.as_deref().map(crate::fact::identity::name).as_deref() == Some(host.as_str()) => return Some(w.ip.to_canonical()),
            Fact::Resolution(r) if crate::fact::identity::name(&r.name) == host => res = res.or(Some(r.ip.to_canonical())),
            _ => {}
        }
    }
    res
}

/// curl's write-out line: `<http_code> <size_download> <content_type>` → (code, the lowercase
/// media type without parameters).
fn fetch_writeout(l: &str) -> Option<(u16, String)> {
    let mut it = l.split_whitespace();
    let code = it.next().filter(|c| c.len() == 3)?.parse::<u16>().ok()?;
    it.next()?.parse::<u64>().ok()?;
    let rest = it.collect::<Vec<_>>().join(" ");
    let media = rest.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    Some((code, media))
}

fn text_type(media: &str) -> bool {
    media.starts_with("text/") || media.ends_with("+json") || media.ends_with("+xml") || TEXT_TYPES.contains(&media)
}

/// Every regular file directly in `files` starts as UTF-8 text without NUL (first 8 KiB).
fn plain_text(files: &std::path::Path) -> bool {
    use super::net_text::kit;
    let Ok(rd) = std::fs::read_dir(files) else { return false };
    let mut any = false;
    for e in rd.flatten() {
        let Some(b) = kit::read_capped(&e.path(), 8192) else { return false };
        let utf8 = match std::str::from_utf8(&b) {
            Ok(_) => true,
            // a multi-byte character cut at the 8 KiB mark is still text
            Err(err) => err.error_len().is_none(),
        };
        if b.contains(&0) || !utf8 {
            return false;
        }
        any = true;
    }
    any
}

// joomla_manifest

/// The write-out line `joomla-version` asks curl for after every transfer:
/// `-w '\n#beskar-fetch %{http_code} %{url_effective}\n'`.
pub const FETCH_MARK: &str = "#beskar-fetch ";

/// Joomla's public manifests, by path suffix, best first: the `files_joomla` extension manifest (Joomla
/// 1.6 to 5) and the site language's metadata file (3.x: `language/en-GB/en-GB.xml`).
const JOOMLA_MANIFESTS: &[(&str, &str, &str)] = &[
    ("/administrator/manifests/files/joomla.xml", "<extension", "<name>files_joomla</name>"),
    ("/language/en-GB/en-GB.xml", "<metafile", "<metafile"),
];

/// `joomla_manifest`: Joomla's version from its public XML manifests (two read-only GETs), as the
/// trigger's `tech` with `Observed`. A body counts only on a 200, only when it is that manifest, and only
/// with a plain dotted version (`3.7.0`); `joomla.xml` wins over the language file.
pub struct JoomlaManifest;

impl Parser for JoomlaManifest {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        use super::net_text::kit;
        let mut e = Emit::new(ctx, "joomla_manifest");
        let web_root = match &ctx.trigger.rec.fact {
            Fact::Tech(t) => t.web_root.clone(),
            _ => match trigger_root(ctx) {
                Some(r) => r.base_url,
                None => return e.finish(),
            },
        };
        let mut found: Vec<(usize, String, String)> = Vec::new();
        let mut body = String::new();
        for l in kit::lines(kit::primary(out)) {
            let Some(rest) = l.strip_prefix(FETCH_MARK) else {
                if body.len() < 256 * 1024 {
                    body.push_str(&l);
                    body.push('\n');
                }
                continue;
            };
            let mut it = rest.split_whitespace();
            let (code, url) = (it.next().and_then(|c| c.parse::<u16>().ok()), it.next().unwrap_or(""));
            if code == Some(200) {
                if let Some((rank, v)) = joomla_version(url, &body) {
                    found.push((rank, v, url.to_string()));
                }
            }
            body.clear();
        }
        found.sort();
        if let Some((_, v, url)) = found.into_iter().next() {
            let path = url::Url::parse(&url).map(|u| u.path().to_string()).unwrap_or_default();
            if let Some(f) = tech_fact(&web_root, "joomla", Some(&v)) {
                e.push(f, Confidence::Observed, &format!("{} <version>{}</version>", line(&path, 80), v));
            }
        }
        e.finish()
    }
}

/// `(rank, version)` when `body`, fetched from `url`, is one of [`JOOMLA_MANIFESTS`].
fn joomla_version(url: &str, body: &str) -> Option<(usize, String)> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"<version>\s*([0-9]{1,3}(?:\.[0-9]{1,4}){1,3})\s*</version>").expect("static regex"));
    let path = url::Url::parse(url).ok()?.path().to_string();
    let (rank, (_, root_el, marker)) = JOOMLA_MANIFESTS.iter().enumerate().find(|(_, (p, ..))| path.ends_with(p))?;
    let low = body.to_ascii_lowercase();
    if !low.contains(root_el) || !low.contains(marker) {
        return None;
    }
    let v = re.captures(body)?.get(1)?.as_str().to_string();
    Some((rank, v))
}

/// Delete what a refused fetch left in `files/` (links and regular files; never followed).
fn drop_fetched(files: &std::path::Path) {
    let Ok(rd) = std::fs::read_dir(files) else { return };
    for e in rd.flatten() {
        if e.file_type().is_ok_and(|t| t.is_file() || t.is_symlink()) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::pd::testkit::*;
    use super::*;
    use crate::fact::model::*;
    use crate::fact::FactKind;
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    const SEED: &str = "172.30.77.10";

    /// The pinned curl fetch of `/backup/notes.txt`, captured on Kali.
    #[test]
    fn http_fetch_keeps_text_and_drops_the_rest() {
        use crate::parse::net_text::testkit::assert_clean as clean;
        let tmp = tempfile::tempdir().unwrap();
        let mut n = 0;
        let mut fetch = |url: &str, stdout: &[u8], file: Option<(&str, &[u8])>| {
            n += 1;
            let d = tmp.path().join("loot").join("1").join(n.to_string());
            std::fs::create_dir_all(d.join("files")).unwrap();
            std::fs::write(d.join("out"), stdout).unwrap();
            if let Some((name, body)) = file {
                std::fs::write(d.join("files").join(name), body).unwrap();
            }
            let trig = Fact::Url(Url { url: url.into(), status: Some(200), kind: UrlKind::File });
            let job = Job::new("http_fetch", trig)
                .bound(web_root("http://www.forge.lab:80", SEED, 80, Some("www.forge.lab"), Reach::Pinned))
                .bound(web_root("https://www.forge.lab:443", SEED, 443, Some("www.forge.lab"), Reach::Pinned));
            let recs = job.on_file(&d.join("out"));
            clean(&recs);
            (recs, d)
        };
        let notes = fixture("http_fetch", "notes.txt");
        let (recs, _) = fetch("http://www.forge.lab/backup/notes.txt", &fixture("http_fetch", "notes.stdout"), Some(("notes.txt", &notes)));
        let loot: Vec<&Loot> = recs.iter().filter_map(|r| if let Fact::Loot(l) = &r.fact { Some(l) } else { None }).collect();
        assert_eq!(loot.len(), 1);
        assert_eq!((loot[0].origin.as_str(), loot[0].kind, loot[0].size), ("http://www.forge.lab/backup/notes.txt", LootKind::Text, notes.len() as u64));
        let names: BTreeSet<String> = recs.iter().filter_map(|r| if let Fact::Hostname(h) = &r.fact { Some(h.fqdn.clone()) } else { None }).collect();
        assert!(names.contains("legacy.anvilworks.lab"), "C05 hop 4: {:?}", names);
        // a JavaScript file is text too
        let (recs, _) = fetch("https://www.forge.lab/static/js/app.js", &fixture("http_fetch", "appjs.stdout"), Some(("app.js", &fixture("http_fetch", "app.js"))));
        assert_eq!(of_kind(&recs, FactKind::Loot).len(), 1);
        // 404 and the max-filesize abort leave nothing; a binary type is deleted unread
        for stdout in [fixture("http_fetch", "missing.stdout"), fixture("http_fetch", "big.stdout")] {
            let (recs, d) = fetch("http://www.forge.lab/backup/notes.txt", &stdout, None);
            assert!(recs.is_empty() && std::fs::read_dir(d.join("files")).unwrap().count() == 0);
        }
        let (recs, d) = fetch("http://www.forge.lab/logo.png", b"200 5 image/png\n", Some(("logo.png", b"\x89PNG\r")));
        assert!(recs.is_empty());
        assert_eq!(std::fs::read_dir(d.join("files")).unwrap().count(), 0, "non-text is deleted");
        // octet-stream: kept only when it is plainly text
        let (recs, _) = fetch("http://www.forge.lab/backup/.env", b"200 20 application/octet-stream\n", Some((".env", b"DB_PASSWORD=Sup3rS3cret\n")));
        assert!(recs.iter().any(|r| matches!(&r.fact, Fact::Cred(c) if c.secret == "Sup3rS3cret")));
        let (recs, _) = fetch("http://www.forge.lab/backup/x.bin", b"200 4 application/octet-stream\n", Some(("x.bin", b"a\0b\n")));
        assert!(recs.is_empty());
        // an IP URL attributes the loot to its own IP
        let (recs, _) = fetch("http://172.30.77.10/backup/notes.txt", b"200 293 text/plain; charset=utf-8\n", Some(("notes.txt", &notes)));
        assert_eq!(of_kind(&recs, FactKind::Loot).len(), 1);
        // the server controls only the content type: escapes in it are gone before it is read
        let (recs, _) = fetch("http://www.forge.lab/backup/notes.txt", b"200 293 text/plain\x1b]52;c;x\x07\n", Some(("notes.txt", &notes)));
        assert_eq!(of_kind(&recs, FactKind::Loot).len(), 1);
        let (recs, _) = fetch("http://www.forge.lab/backup/notes.txt", b"200 293 image/svg\x1b]0;text/plain\x07\n", Some(("notes.txt", &notes)));
        assert!(recs.is_empty(), "a spoofed type is still image/svg");
        assert_eq!(fetch_writeout("200 293 text/plain; charset=utf-8"), Some((200, "text/plain".into())));
        assert_eq!(fetch_writeout("200 x text/plain"), None);

        // the port-80 URL arrived with only the name's :41337 root bound; the name's IP still comes from that
        // root, so the loot and its names are kept
        let d = tmp.path().join("loot").join("1").join("41337");
        std::fs::create_dir_all(d.join("files")).unwrap();
        std::fs::write(d.join("out"), b"200 293 text/plain\n").unwrap();
        std::fs::write(d.join("files").join("notes.txt"), &notes).unwrap();
        let trig = Fact::Url(Url { url: "http://www.forge.lab:80/backup/notes.txt".into(), status: Some(200), kind: UrlKind::File });
        let recs = Job::new("http_fetch", trig).bound(web_root("http://www.forge.lab:41337", SEED, 41337, Some("www.forge.lab"), Reach::HostsBlock)).on_file(&d.join("out"));
        assert_eq!(of_kind(&recs, FactKind::Loot).len(), 1);
        assert!(recs.iter().any(|r| matches!(&r.fact, Fact::Hostname(h) if h.fqdn == "legacy.anvilworks.lab")), "C05 hop 4");
    }

    /// Real captures: robots.txt gives its entries; app.js gives the `API_BASE` + `"health"` join; the
    /// joined endpoint's own GET gives its status and the name it leaks (dir.forge.lab).
    #[test]
    fn http_fetch_robots_entries_and_script_api_joins() {
        let tmp = tempfile::tempdir().unwrap();
        let mut n = 0;
        let mut fetch = |trig: Url, root: Fact, stdout: &[u8], file: Option<(&str, &[u8])>| {
            n += 1;
            let d = tmp.path().join("loot").join("1").join(n.to_string());
            std::fs::create_dir_all(d.join("files")).unwrap();
            std::fs::write(d.join("out"), stdout).unwrap();
            if let Some((name, body)) = file {
                std::fs::write(d.join("files").join(name), body).unwrap();
            }
            let recs = Job::new("http_fetch", Fact::Url(trig)).bound(root).on_file(&d.join("out"));
            crate::parse::net_text::testkit::assert_clean(&recs);
            recs
        };
        let www = || web_root("http://www.forge.lab:80", SEED, 80, Some("www.forge.lab"), Reach::Pinned);
        // robots.txt as katana left it: no status
        let trig = Url { url: "http://www.forge.lab/robots.txt".into(), status: None, kind: UrlKind::File };
        let recs = fetch(trig, www(), &fixture("http_fetch", "robots.stdout"), Some(("robots.txt", &fixture("http_fetch", "robots.txt"))));
        let u = urls(&recs);
        assert_eq!(u["http://www.forge.lab/robots.txt"], (Some(200), UrlKind::File), "C01 hop 5: {:?}", u);
        assert_eq!(u["http://www.forge.lab/old-portal/"], (None, UrlKind::Page), "C01 hop 6");
        assert_eq!(of_kind(&recs, FactKind::Loot).len(), 1);
        // app.js: the base and the joined endpoint, on the API's own name
        let trig = Url { url: "https://www.forge.lab/static/js/app.js".into(), status: Some(200), kind: UrlKind::Js };
        let root = web_root("https://www.forge.lab:443", SEED, 443, Some("www.forge.lab"), Reach::Pinned);
        let recs = fetch(trig, root, &fixture("http_fetch", "appjs.stdout"), Some(("app.js", &fixture("http_fetch", "app.js"))));
        let u = urls(&recs);
        assert_eq!(u.get("http://api-dev.forge.lab/v2/health"), Some(&(None, UrlKind::Endpoint)), "C03 hop 5: {:?}", u);
        assert_eq!(u.get("http://api-dev.forge.lab/v2/"), Some(&(None, UrlKind::Endpoint)));
        assert!(recs.iter().any(|r| r.fact == hostname_fact("api-dev.forge.lab".into(), HostnameSource::Js)));
        assert!(!u.contains_key("https://www.forge.lab/static/js/app.js"), "a script with a status keeps it");
        // the endpoint's GET (web-fetch-endpoint): 200 JSON naming the directory
        let trig = Url { url: "http://api-dev.forge.lab/v2/health".into(), status: None, kind: UrlKind::Endpoint };
        let api = web_root("http://api-dev.forge.lab:80", SEED, 80, Some("api-dev.forge.lab"), Reach::Pinned);
        let recs = fetch(trig.clone(), api.clone(), &fixture("http_fetch", "health.stdout"), Some(("health", &fixture("http_fetch", "health.body"))));
        assert_eq!(urls(&recs)["http://api-dev.forge.lab/v2/health"], (Some(200), UrlKind::Endpoint));
        assert_eq!(of_kind(&recs, FactKind::Loot).len(), 1);
        assert!(recs.iter().any(|r| matches!(&r.fact, Fact::Hostname(h) if h.fqdn == "dir.forge.lab")), "leaks dir.forge.lab");
        // a 404 is recorded on the unrequested URL, and nothing else
        let recs = fetch(trig, api, &fixture("http_fetch", "missing.stdout"), None);
        assert_eq!(recs.len(), 1);
        assert_eq!(urls(&recs)["http://api-dev.forge.lab/v2/health"], (Some(404), UrlKind::Endpoint));
    }

    /// The JS join beyond the captured shape: template literals, `new URL`, root-relative bases, object
    /// properties; writes and write-named paths are forms (never fetched); a constant that is not base-like,
    /// comparisons and odd values join nothing.
    #[test]
    fn js_api_joins_generalise_and_never_mark_writes_fetchable() {
        let tmp = tempfile::tempdir().unwrap();
        let mut n = 0;
        let mut run = |text: &str| {
            n += 1;
            let d = tmp.path().join("loot").join("1").join(n.to_string());
            std::fs::create_dir_all(d.join("files")).unwrap();
            std::fs::write(d.join("out"), format!("200 {} application/javascript\n", text.len())).unwrap();
            std::fs::write(d.join("files").join("app.js"), text).unwrap();
            let trig = Fact::Url(Url { url: "https://shop.client.com/assets/app.js".into(), status: Some(200), kind: UrlKind::Js });
            let root = web_root("https://shop.client.com:443", "198.51.100.10", 443, Some("shop.client.com"), Reach::Direct);
            let recs = Job::new("http_fetch", trig).bound(root).on_file(&d.join("out"));
            crate::parse::net_text::testkit::assert_clean(&recs);
            recs
        };
        let text = r#"
            var cfg = { apiUrl: "/api/v1/", cdn: "https://cdn.example.net/" };
            window.BACKEND_HOST = '//backend.client.com/rest/';
            const STATUS_PAGE = "https://status.client.com";
            let label = "/not/a/base/";
            if (apiUrl == "/x/") {}
            fetch(apiUrl + "version");
            axios.get(`${BACKEND_HOST}health`);
            const u = new URL("status", BACKEND_HOST);
            fetch(apiUrl + "orders", { method: "POST", body: x });
            axios.post(BACKEND_HOST + "feedback");
            fetch(apiUrl + "users/delete");
            fetch(label + "health");
        "#;
        let text = format!("{}fetch(apiUrl + \"a\x1b]52;c;x\x07\");\n", text);
        let recs = run(&text);
        let u = urls(&recs);
        assert_eq!(u.get("https://shop.client.com/api/v1/version"), Some(&(None, UrlKind::Endpoint)), "{:?}", u);
        assert_eq!(u.get("https://backend.client.com/rest/health"), Some(&(None, UrlKind::Endpoint)));
        assert_eq!(u.get("https://backend.client.com/rest/status"), Some(&(None, UrlKind::Endpoint)), "new URL(rel, base)");
        assert_eq!(u.get("https://backend.client.com/rest/feedback"), Some(&(None, UrlKind::Form)), "axios.post");
        assert_eq!(u.get("https://shop.client.com/api/v1/orders"), Some(&(None, UrlKind::Form)), "method: POST");
        assert_eq!(u.get("https://shop.client.com/api/v1/users/delete"), Some(&(None, UrlKind::Form)), "a write-named path");
        assert!(!u.keys().any(|k| k.contains("/not/a/base/")), "`label` is not a base: {:?}", u);
        assert!(!u.keys().any(|k| k.contains("\u{1b}") || k.contains("52;c")), "{:?}", u);
        assert!(recs.iter().any(|r| r.fact == hostname_fact("backend.client.com".into(), HostnameSource::Js)));
        assert!(!recs.iter().any(|r| matches!(&r.fact, Fact::Hostname(h) if h.fqdn == "shop.client.com")), "the script's own host is not news");
        // bounded
        let many: String = (0..300).map(|i| format!("fetch(apiUrl + \"p{}\");\n", i)).collect();
        let recs = run(&format!("const apiUrl = \"/api/\";\n{}", many));
        assert!(of_kind(&recs, FactKind::Url).len() <= 101, "{}", of_kind(&recs, FactKind::Url).len());
    }

    fn seed_root() -> Fact {
        web_root("http://172.30.77.10:80", SEED, 80, None, Reach::Direct)
    }

    fn urls(recs: &[FactRecord]) -> BTreeMap<String, (Option<u16>, UrlKind)> {
        recs.iter()
            .filter_map(|r| match &r.fact {
                Fact::Url(u) => Some((u.url.clone(), (u.status, u.kind))),
                _ => None,
            })
            .collect()
    }

    // --- testssl ---------------------------------------------------------------------------

    #[test]
    fn testssl_seed_443_pretty_json() {
        let job = Job::new("testssl_json", web_root("https://172.30.77.10:443", SEED, 443, None, Reach::Direct));
        let recs = check(&job, "seed-443.json");
        let vulns: Vec<&Vuln> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Vuln(v) => Some(v),
                _ => None,
            })
            .collect();
        assert_eq!(vulns.len(), 1, "\"not vulnerable\" findings are never vulns");
        assert_eq!((vulns[0].reference.as_str(), vulns[0].severity), ("LUCKY13", Severity::Low));
        assert_eq!(vulns[0].cves, BTreeSet::from(["CVE-2013-0169".to_string()]));
        assert_eq!(vulns[0].web_root.as_deref(), Some("https://172.30.77.10:443"));
        let kinds: BTreeSet<String> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Misconfig(m) => Some(m.kind.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            kinds,
            ["tls_cert_chain_of_trust", "tls_cert_extlifespan", "tls_cert_revocation", "tls_cert_trust"].iter().map(|s| s.to_string()).collect(),
            "a LOW non-protocol finding (DNS CAA) is not a misconfig"
        );
        store_roundtrip(&recs);
    }

    #[test]
    fn testssl_flat_json_and_deprecated_protocols() {
        let flat = br#"[{"id":"SSLv3","ip":"10.0.0.5/10.0.0.5","port":"443","severity":"HIGH","finding":"offered (NOT ok)"},
{"id":"TLS1","ip":"10.0.0.5/10.0.0.5","port":"443","severity":"LOW","finding":"offered (deprecated)"},
{"id":"TLS1_3","ip":"10.0.0.5/10.0.0.5","port":"443","severity":"OK","finding":"offered with final"},
{"id":"heartbleed","ip":"10.0.0.5/10.0.0.5","port":"443","severity":"OK","cve":"CVE-2014-0160","finding":"not vulnerable, no heartbeat extension"},
{"id":"ROBOT","ip":"10.0.0.5/10.0.0.5","port":"443","severity":"HIGH","cve":"CVE-2017-17382","finding":"not vulnerable (OK)"},
{"id":"scanProblem","ip":"10.0.0.5/10.0.0.5","port":"443","severity":"WARN","finding":"timeout"}]"#;
        let recs = Job::new("testssl_json", host("10.0.0.5")).on(flat);
        assert_clean("testssl_json", &recs);
        let kinds: BTreeSet<(Option<u16>, String)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Misconfig(m) => Some((m.port, m.kind.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(kinds, BTreeSet::from([(Some(443), "tls_sslv3".to_string()), (Some(443), "tls_tls1".to_string())]));
        assert!(of_kind(&recs, FactKind::Vuln).is_empty());
    }

    #[test]
    fn testssl_fuzz_and_hostile() {
        let job = Job::new("testssl_json", web_root("https://172.30.77.10:443", SEED, 443, None, Reach::Direct));
        let fx = fixture("testssl_json", "seed-443.json");
        fuzz(&job, &fx);
        assert_clean("testssl_json", &job.on(&hostile_json(&fx)));
        let recs = job.on(&hostile_keys(&fx, &["finding"]));
        assert_clean("testssl_json", &recs);
        let Fact::Vuln(v) = &of_kind(&recs, FactKind::Vuln)[0].fact else { panic!() };
        assert_eq!(v.title, "LUCKY13: potentially vulnerable, uses obsolete TLS CBC ciphers");
    }

    // --- gowitness -------------------------------------------------------------------------

    #[test]
    fn gowitness_titles_only_from_the_root_itself() {
        let anvil = web_root("http://172.30.77.70:80", "172.30.77.70", 80, None, Reach::Direct);
        let job = Job::new("gowitness_jsonl", anvil);
        let recs = check(&job, "lab.jsonl");
        assert_eq!(recs.len(), 1, "the telemetry API has no title: {:?}", recs);
        let Fact::WebRoot(w) = &recs[0].fact else { panic!() };
        assert_eq!((w.base_url.as_str(), w.title.as_deref(), w.status, w.reach), ("http://172.30.77.70:80", Some("Anvil Works ApS | Tooling and repair"), None, Reach::Direct));
        assert!(recs[0].prov.evidence.contains("http---172.30.77.70-80.jpeg"), "screenshot path in evidence");
        store_roundtrip(&recs);
        // a name root gowitness was not fired on is not invented; a known one keeps its reach
        let line = br#"{"url":"http://www.corp.local","final_url":"http://www.corp.local/","response_code":200,"title":"Corp","file_name":"x.jpeg","failed":false}
{"url":"http://www.forge.lab","final_url":"http://www.forge.lab/","response_code":200,"title":"Forge","file_name":"y.jpeg","failed":false}
{"url":"http://10.0.0.9","final_url":"http://elsewhere.example/","response_code":200,"title":"Elsewhere","failed":false}"#;
        let job = Job::new("gowitness_jsonl", web_root("http://www.forge.lab:80", SEED, 80, Some("www.forge.lab"), Reach::HostsBlock));
        let recs = job.on(line);
        assert_clean("gowitness_jsonl", &recs);
        assert_eq!(recs.len(), 1);
        let Fact::WebRoot(w) = &recs[0].fact else { panic!() };
        assert_eq!((w.hostname.as_deref(), w.reach, w.title.as_deref()), (Some("www.forge.lab"), Reach::HostsBlock, Some("Forge")));
    }

    #[test]
    fn gowitness_fuzz_and_hostile() {
        let job = Job::new("gowitness_jsonl", web_root("http://172.30.77.70:80", "172.30.77.70", 80, None, Reach::Direct));
        let fx = fixture("gowitness_jsonl", "lab.jsonl");
        fuzz(&job, &fx);
        assert_clean("gowitness_jsonl", &job.on(&hostile_json(&fx)));
        let recs = job.on(&hostile_keys(&fx, &["title", "file_name"]));
        assert_clean("gowitness_jsonl", &recs);
        let Fact::WebRoot(w) = &recs[0].fact else { panic!() };
        assert_eq!(w.title.as_deref(), Some("Anvil Works ApS | Tooling and repair"), "the title survives, the spoof does not");
    }

    // --- feroxbuster / ffuf ----------------------------------------------------------------

    #[test]
    fn ferox_content_discovery_on_the_www_vhost() {
        let recs = check(&Job::new("ferox_json", seed_root()), "www.json");
        let u = urls(&recs);
        assert_eq!(u.len(), 8);
        assert_eq!(u["http://172.30.77.10/old-portal"], (Some(301), UrlKind::Page), "C01/C05: old-portal and backup are found");
        assert_eq!(u["http://172.30.77.10/backup"].0, Some(301));
        assert_eq!(u["http://172.30.77.10/robots.txt"], (Some(200), UrlKind::File));
        assert_eq!(u["http://172.30.77.10/static/js/app.js"].1, UrlKind::Js);
        store_roundtrip(&recs);
        let extra = br#"{"type":"response","url":"http://172.30.77.10/nope","status":404,"wildcard":false}
{"type":"response","url":"http://172.30.77.10/wild","status":200,"wildcard":true}"#;
        assert!(Job::new("ferox_json", seed_root()).on(extra).is_empty(), "404s and wildcards are dropped");
    }

    #[test]
    fn ffuf_content_discovery() {
        let recs = check(&Job::new("ffuf_json", seed_root()), "www.json");
        let u = urls(&recs);
        assert_eq!(u.len(), 5);
        assert_eq!(u["http://172.30.77.10/backup"], (Some(301), UrlKind::Page));
        store_roundtrip(&recs);
    }

    #[test]
    fn ffuf_vhost_fuzz_finds_the_seed_vhosts() {
        let recs = check(&Job::new("ffuf_vhost_json", seed_root()), "seed-80.json");
        let vh: BTreeSet<(IpAddr, u16, String)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Vhost(v) => Some((v.ip, v.port, v.hostname.clone())),
                _ => None,
            })
            .collect();
        let want: BTreeSet<(IpAddr, u16, String)> = ["api-dev.forge.lab", "intranet.forge.lab", "www.forge.lab"].iter().map(|n| (addr(SEED), 80, n.to_string())).collect();
        assert_eq!(vh, want);
        assert!(of_kind(&recs, FactKind::Hostname).iter().all(|r| matches!(&r.fact, Fact::Hostname(h) if h.via == BTreeSet::from([HostnameSource::VhostFuzz]))));
        assert!(recs.iter().all(|r| r.depth == 2), "vhost names are new subjects");
        store_roundtrip(&recs);
    }

    #[test]
    fn ffuf_vhost_without_a_host_field() {
        // no `host` field: the name comes from the Host template and the FUZZ word
        let doc = br#"{"results":[{"input":{"FUZZ":"dev"},"status":200,"length":10,"url":"http://10.0.0.5:80/"},{"input":{"FUZZ":"staging"},"status":200,"length":11,"url":"http://10.0.0.5:80/"}],"config":{"headers":{"Host":"FUZZ.corp.local"}}}"#;
        let recs = Job::new("ffuf_vhost_json", web_root("http://10.0.0.5:80", "10.0.0.5", 80, None, Reach::Direct)).on(doc);
        assert_clean("ffuf_vhost_json", &recs);
        let names: BTreeSet<String> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Vhost(v) => Some(v.hostname.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(names, BTreeSet::from(["dev.corp.local".to_string(), "staging.corp.local".to_string()]));
    }

    #[test]
    fn ferox_ffuf_fuzz_and_hostile() {
        for (parser, name) in [("ferox_json", "www.json"), ("ffuf_json", "www.json"), ("ffuf_vhost_json", "seed-80.json")] {
            let job = Job::new(parser, seed_root());
            let fx = fixture(parser, name);
            fuzz(&job, &fx);
            let recs = job.on(&hostile_json(&fx));
            assert_clean(parser, &recs);
            let recs = job.on(&hostile_keys(&fx, &["url", "host"]));
            assert_clean(parser, &recs);
            assert!(recs.is_empty(), "{}: URLs and names carrying escapes are dropped: {:?}", parser, recs);
        }
    }

    // --- wpscan ----------------------------------------------------------------------------

    fn wp() -> Job {
        Job::new("wpscan_json", web_root("http://10.10.10.8:80", "10.10.10.8", 80, None, Reach::Direct))
    }

    #[test]
    fn wpscan_tech_users_and_vulns() {
        let recs = check(&wp(), "synthetic.json");
        let techs: BTreeMap<String, Option<String>> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Tech(t) => Some((t.name.clone(), t.version.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(techs["wordpress"].as_deref(), Some("5.8.1"));
        assert_eq!(techs["wp-plugin-wp-file-manager"].as_deref(), Some("6.0"));
        assert_eq!(techs["wp-theme-twentytwentyone"].as_deref(), Some("1.4"));
        assert_eq!(techs.len(), 4);
        let users: BTreeSet<String> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::User(u) => Some(u.principal.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(users, BTreeSet::from(["admin".to_string(), "editor-jane".to_string()]));
        let vulns: BTreeMap<String, (Severity, BTreeSet<String>)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Vuln(v) => Some((v.reference.clone(), (v.severity, v.cves.clone()))),
                _ => None,
            })
            .collect();
        assert_eq!(vulns.len(), 3);
        assert_eq!(vulns["wpvulndb:e528ae38-72f0-49ff-9878-922eff59ace9"], (Severity::Critical, BTreeSet::from(["CVE-2020-25213".to_string()])));
        assert_eq!(vulns["wpvulndb:7f768bcf-ed33-4b22-b432-d1e7f95c1317"].0, Severity::High);
        store_roundtrip(&recs);
    }

    #[test]
    fn wpscan_fuzz_and_hostile() {
        let fx = fixture("wpscan_json", "synthetic.json");
        fuzz(&wp(), &fx);
        assert_clean("wpscan_json", &wp().on(&hostile_json(&fx)));
        let recs = wp().on(&hostile_keys(&fx, &["title", "number"]));
        assert_clean("wpscan_json", &recs);
        assert!(recs.iter().any(|r| matches!(&r.fact, Fact::Vuln(v) if v.title == "WordPress < 5.8.3 - SQL Injection via WP_Query")));
        assert!(recs.iter().any(|r| matches!(&r.fact, Fact::Tech(t) if t.name == "wordpress" && t.version.as_deref() == Some("5.8.1"))));
        // a login carrying escapes is not a user
        let poisoned = String::from_utf8(fx).unwrap().replace("\"editor-jane\"", &serde_json::to_string(&format!("editor{}", payload())).unwrap());
        let recs = wp().on(poisoned.as_bytes());
        assert_clean("wpscan_json", &recs);
        assert_eq!(of_kind(&recs, FactKind::User).len(), 1);
    }

    // --- shortscan -------------------------------------------------------------------------

    #[test]
    fn shortscan_full_matches_only() {
        let job = Job::new("shortscan_json", web_root("http://10.10.10.6:80", "10.10.10.6", 80, None, Reach::Direct));
        let recs = check(&job, "synthetic.jsonl");
        let u = urls(&recs);
        assert_eq!(u.keys().cloned().collect::<Vec<_>>(), vec!["http://10.10.10.6/aspnet_client".to_string(), "http://10.10.10.6/web.config".to_string()]);
        assert_eq!(u["http://10.10.10.6/web.config"].1, UrlKind::File);
        store_roundtrip(&recs);
        fuzz(&job, &fixture("shortscan_json", "synthetic.jsonl"));
        let recs = job.on(&hostile_keys(&fixture("shortscan_json", "synthetic.jsonl"), &["fullname"]));
        assert_clean("shortscan_json", &recs);
        assert!(recs.is_empty());
    }
    // joomla_manifest

    fn joomla(root: &str, a: &str, port: u16, name: Option<&str>) -> Job {
        Job::new("joomla_manifest", Fact::Tech(Tech { web_root: root.into(), name: "joomla".into(), version: None })).bound(web_root(root, a, port, name, Reach::HostsBlock))
    }

    fn techs(recs: &[FactRecord]) -> Vec<(String, String, Option<String>)> {
        recs.iter().filter_map(|r| if let Fact::Tech(t) = &r.fact { Some((t.web_root.clone(), t.name.clone(), t.version.clone())) } else { None }).collect()
    }

    /// Captured on Kali: the legacy vhost's `joomla.xml` names 3.7.0, the language file is a 404; the
    /// refinement keeps the trigger's own web root and is Observed.
    #[test]
    fn joomla_manifest_reads_the_lab_legacy_vhost() {
        let job = joomla("http://legacy.anvilworks.lab:80", "172.30.77.70", 80, Some("legacy.anvilworks.lab"));
        let recs = check(&job, "legacy-anvilworks.stdout");
        assert_eq!(techs(&recs), vec![("http://legacy.anvilworks.lab:80".to_string(), "joomla".to_string(), Some("3.7.0".to_string()))]);
        assert!(recs.iter().all(|r| r.confidence == Confidence::Observed && r.prov.evidence.contains("/administrator/manifests/files/joomla.xml")));
        store_roundtrip(&recs);
        // the default vhost answers 404 to both
        assert!(check(&joomla("http://172.30.77.70:80", "172.30.77.70", 80, None), "not-joomla.stdout").is_empty());
    }

    #[test]
    fn joomla_manifest_language_file_and_soft_404s() {
        let job = joomla("https://cms.example.test:443", "10.0.0.8", 443, Some("cms.example.test"));
        assert_eq!(techs(&check(&job, "language-only.stdout"))[0].2.as_deref(), Some("3.9.28"));
        // a 200 that is not the manifest (a login page with a <version> tag) is nothing
        assert!(check(&job, "soft-404.stdout").is_empty());
        // joomla.xml wins over the language file, whatever the order
        let both = b"<metafile><name>English (en-GB)</name><version>3.9.27</version></metafile>\n#beskar-fetch 200 https://cms.example.test:443/language/en-GB/en-GB.xml\n<extension type=\"file\"><name>files_joomla</name><version>3.9.28</version></extension>\n#beskar-fetch 200 https://cms.example.test:443/administrator/manifests/files/joomla.xml\n";
        assert_eq!(techs(&job.on(both))[0].2.as_deref(), Some("3.9.28"));
        // a version that is not a plain dotted number, or a body without its write-out line
        for bad in [
            &b"<extension><name>files_joomla</name><version>3.7.0; rm -rf</version></extension>\n#beskar-fetch 200 http://x.test:80/administrator/manifests/files/joomla.xml\n"[..],
            b"<extension><name>files_joomla</name><version>-3</version></extension>\n#beskar-fetch 200 http://x.test:80/administrator/manifests/files/joomla.xml\n",
            b"<extension><name>files_joomla</name><version>3.7.0</version></extension>\n",
            b"<extension><name>files_joomla</name><version>3.7.0</version></extension>\n#beskar-fetch 500 http://x.test:80/administrator/manifests/files/joomla.xml\n",
            b"<extension><name>files_joomla</name><version>3.7.0</version></extension>\n#beskar-fetch 200 http://x.test:80/joomla.xml\n",
        ] {
            assert!(job.on(bad).is_empty(), "{}", String::from_utf8_lossy(bad));
        }
        let fx = fixture("joomla_manifest", "legacy-anvilworks.stdout");
        fuzz(&job, &fx);
        let mut hostile = fx.clone();
        hostile.extend_from_slice(payload().as_bytes());
        assert_clean("joomla_manifest", &job.on(&hostile));
    }
}
