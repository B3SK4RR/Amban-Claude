//! Loot parsers. [`contain`] is the containment step every fetch lane's output goes through: it walks
//! `files/` without following symlinks, deletes symlinks and special files, never touches anything whose
//! canonical path leaves the lane dir, and enforces the caps (50 MiB per file, 500 MiB per lane, 5 GiB per
//! engagement). Secrets found in small text loot are redacted to 4 chars + length in evidence strings.
use super::net_text::kit::{self, Emitter};
use super::{Captured, ParseCtx, Parser};
use crate::fact::model::{Cred, CredKind, Fact, Host, Hostname, HostnameSource, Loot, LootKind, ShareProto, User};
use crate::fact::{validate, Confidence, FactRecord};
use regex::Regex;
use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Containment caps.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Caps {
    pub file: u64,
    pub lane: u64,
    pub engagement: u64,
}

pub(crate) const CAPS: Caps = Caps { file: 50 * 1024 * 1024, lane: 500 * 1024 * 1024, engagement: 5 * 1024 * 1024 * 1024 };
const MAX_DEPTH: usize = 32;
const MAX_ENTRIES: usize = 100_000;
/// Text loot up to this size is read for secrets, names and addresses.
const TEXT_SCAN: u64 = 1024 * 1024;
/// Per-file cap on what one text file can contribute.
const PER_FILE_FACTS: usize = 64;

/// A file that survived containment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Kept {
    /// canonical
    pub path: PathBuf,
    /// `/`-joined, relative to `files/`, sanitised
    pub rel: String,
    pub size: u64,
}

/// Something containment refused, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Dropped {
    pub rel: String,
    pub why: &'static str,
}

#[derive(Debug, Default)]
pub(crate) struct Contained {
    pub kept: Vec<Kept>,
    pub dropped: Vec<Dropped>,
}

/// Walk `files` without following symlinks and contain it. `None` when `files` is missing, not a
/// directory, or itself a symlink.
pub(crate) fn contain(files: &Path, caps: &Caps) -> Option<Contained> {
    let md = fs::symlink_metadata(files).ok()?;
    if !md.file_type().is_dir() {
        return None;
    }
    let root = fs::canonicalize(files).ok()?;
    let mut c = Contained::default();
    let mut candidates: Vec<(PathBuf, String, u64)> = Vec::new();
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(files.to_path_buf(), String::new(), 0)];
    let mut seen = 0usize;
    'walk: while let Some((dir, rel, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut items: Vec<fs::DirEntry> = rd.filter_map(Result::ok).collect();
        items.sort_by_key(|e| e.file_name());
        for e in items {
            seen += 1;
            if seen > MAX_ENTRIES {
                c.dropped.push(Dropped { rel: rel.clone(), why: "too many entries; the rest is not scanned" });
                break 'walk;
            }
            let name = kit::text(&e.file_name().to_string_lossy(), 255);
            let r = if rel.is_empty() { name } else { format!("{}/{}", rel, name) };
            let p = e.path();
            // DirEntry::file_type never follows a symlink
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                // removes the link itself, never its target
                let _ = fs::remove_file(&p);
                c.dropped.push(Dropped { rel: r, why: "symlink removed" });
                continue;
            }
            if ft.is_dir() {
                if depth + 1 > MAX_DEPTH {
                    c.dropped.push(Dropped { rel: r, why: "too deep" });
                } else {
                    stack.push((p, r, depth + 1));
                }
                continue;
            }
            if !ft.is_file() {
                let _ = fs::remove_file(&p);
                c.dropped.push(Dropped { rel: r, why: "special file removed" });
                continue;
            }
            let Ok(md) = fs::symlink_metadata(&p) else { continue };
            if hard_linked(&md) {
                // unlinking our own name never touches the other link
                let _ = fs::remove_file(&p);
                c.dropped.push(Dropped { rel: r, why: "hard link removed" });
                continue;
            }
            let Ok(canon) = fs::canonicalize(&p) else {
                c.dropped.push(Dropped { rel: r, why: "unresolvable" });
                continue;
            };
            if !canon.starts_with(&root) {
                // never deleted: it resolves outside the lane dir
                c.dropped.push(Dropped { rel: r, why: "escapes the lane dir" });
                continue;
            }
            if md.len() > caps.file {
                let _ = fs::remove_file(&p);
                c.dropped.push(Dropped { rel: r, why: "over the per-file cap; removed" });
                continue;
            }
            candidates.push((canon, r, md.len()));
        }
    }
    candidates.sort_by(|a, b| a.1.cmp(&b.1));
    let others = engagement_usage(files);
    let mut lane_total: u64 = 0;
    for (canon, r, size) in candidates {
        if lane_total.saturating_add(size) > caps.lane {
            let _ = fs::remove_file(&canon);
            c.dropped.push(Dropped { rel: r, why: "over the per-lane cap; removed" });
            continue;
        }
        if others.saturating_add(lane_total).saturating_add(size) > caps.engagement {
            let _ = fs::remove_file(&canon);
            c.dropped.push(Dropped { rel: r, why: "over the per-engagement cap; removed" });
            continue;
        }
        lane_total += size;
        c.kept.push(Kept { path: canon, rel: r, size });
    }
    Some(c)
}

#[cfg(unix)]
fn hard_linked(md: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    md.nlink() > 1
}

#[cfg(not(unix))]
fn hard_linked(_md: &fs::Metadata) -> bool {
    false
}

/// Bytes already kept by the engagement's other lanes: `<data>/loot/<eng>/<run>/files/**`. Only computed
/// for that exact layout; anything else counts as 0.
fn engagement_usage(files: &Path) -> u64 {
    let Some(lane) = files.parent() else { return 0 };
    let Some(eng) = lane.parent() else { return 0 };
    let numeric = |p: &Path| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.parse::<i64>().is_ok());
    if !numeric(lane) || !numeric(eng) || eng.parent().and_then(|l| l.file_name()) != Some("loot".as_ref()) {
        return 0;
    }
    let Ok(rd) = fs::read_dir(eng) else { return 0 };
    let mut total: u64 = 0;
    let mut seen = 0usize;
    for e in rd.filter_map(Result::ok) {
        if e.path() == lane || !e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let mut stack = vec![(e.path().join("files"), 0usize)];
        while let Some((d, depth)) = stack.pop() {
            let Ok(rd) = fs::read_dir(&d) else { continue };
            for f in rd.filter_map(Result::ok) {
                seen += 1;
                if seen > MAX_ENTRIES {
                    return total;
                }
                match f.file_type() {
                    Ok(t) if t.is_dir() && depth < MAX_DEPTH => stack.push((f.path(), depth + 1)),
                    Ok(t) if t.is_file() => total = total.saturating_add(f.metadata().map(|m| m.len()).unwrap_or(0)),
                    _ => {}
                }
            }
        }
    }
    total
}

/// A relative path from tool metadata (spider_plus keys, listings): `\` folded to `/`, no absolute path,
/// no drive, no `..` or `.` component, no empty component. `None` if unsafe.
pub(crate) fn safe_rel(p: &str) -> Option<String> {
    let t = kit::text(p, 1024).replace('\\', "/");
    if t.is_empty() || t.starts_with('/') || t.contains(':') {
        return None;
    }
    let parts: Vec<&str> = t.split('/').collect();
    if parts.iter().any(|c| c.is_empty() || *c == "." || *c == "..") {
        return None;
    }
    Some(parts.join("/"))
}

/// One file name from a listing: not `.`/`..`, no separator.
pub(crate) fn safe_component(name: &str) -> Option<String> {
    let t = kit::text(name, 255);
    (!t.is_empty() && t != "." && t != ".." && !t.contains(['/', '\\'])).then_some(t)
}

/// How a path under `files/` maps to where it came from (`Loot.origin`).
pub(crate) enum Origin {
    /// spider_plus: `files/<host>/<share>/<path>` → `smb://<host>/<share>/<path>`; anything else
    /// under `files/` (the metadata JSON) is not loot.
    SpiderPlus { host: String },
    /// `<base>/<rel>`
    Base(String),
}

impl Origin {
    fn of(&self, rel: &str) -> Option<String> {
        match self {
            Origin::SpiderPlus { host } => {
                let rest = rel.strip_prefix(host.as_str())?.strip_prefix('/')?;
                let (share, path) = rest.split_once('/')?;
                validate::share(share).ok()?;
                Some(format!("smb://{}/{}/{}", url_host(host), share, path))
            }
            Origin::Base(b) => Some(format!("{}/{}", b.trim_end_matches('/'), rel)),
        }
    }

    /// The origin base for a loot lane, from its trigger: a share names its own URL; otherwise the lane's
    /// tool says the scheme (wget gives ftp, rsync gives rsync, git-dumper gives http).
    pub(crate) fn for_trigger(ctx: &ParseCtx, ip: IpAddr) -> Origin {
        let host = url_host(&ip.to_string());
        if let Fact::Share(s) = &ctx.trigger.rec.fact {
            let scheme = match s.proto {
                ShareProto::Smb => "smb",
                ShareProto::Nfs => "nfs",
                ShareProto::Rsync => "rsync",
                ShareProto::Ftp => "ftp",
            };
            return Origin::Base(format!("{}://{}/{}", scheme, host, s.name.trim_matches('/')));
        }
        let (scheme, suffix, default) = match ctx.lane.tool.as_str() {
            "wget" => ("ftp", "", 21),
            "rsync" => ("rsync", "", 873),
            "git-dumper" => ("http", "/.git", 80),
            "nxc" | "netexec" | "smbclient" => ("smb", "", 445),
            _ => ("file", "", 0),
        };
        let port = kit::trigger_port(ctx).filter(|p| *p != default).map(|p| format!(":{}", p)).unwrap_or_default();
        Origin::Base(format!("{}://{}{}{}", scheme, host, port, suffix))
    }
}

fn url_host(h: &str) -> String {
    match h.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => format!("[{}]", v6),
        _ => h.to_string(),
    }
}

/// `LootKind` from the extension, else from content (no NUL in the first 8 KiB → text).
pub(crate) fn loot_kind(path: &Path) -> LootKind {
    let ext = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    match ext.as_str() {
        "pdf" | "doc" | "docx" | "docm" | "xls" | "xlsx" | "xlsm" | "ppt" | "pptx" | "odt" | "ods" | "odp" | "rtf" | "msg" | "eml" | "vsd" | "vsdx" => LootKind::Document,
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "tif" | "tiff" | "webp" | "heic" | "svg" | "ico" => LootKind::Image,
        "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "7z" | "rar" | "zst" | "cab" | "jar" | "war" => LootKind::Archive,
        "txt" | "csv" | "log" | "md" | "conf" | "cfg" | "ini" | "env" | "xml" | "json" | "yml" | "yaml" | "sh" | "ps1" | "bat" | "cmd" | "py" | "sql" | "pem" | "key" | "pub"
        | "properties" | "toml" | "html" | "htm" | "js" | "php" | "config" => LootKind::Text,
        _ => match kit::read_capped(path, 8192) {
            Some(b) if !b.contains(&0) && std::str::from_utf8(&b).is_ok() => LootKind::Text,
            _ => LootKind::Other,
        },
    }
}

/// Contain `files`, emit one `Loot` per surviving file, and read small text loot for secrets, hosts,
/// names and mail users (attributed to `ip`, the host the loot came from).
pub(crate) fn scan_into(em: &mut Emitter, ctx: &ParseCtx, files: &Path, origin: &Origin, ip: IpAddr) {
    let Some(c) = contain(files, &CAPS) else { return };
    for d in &c.dropped {
        tracing::warn!(lane = %ctx.lane.id, run = ctx.run_id, path = %d.rel, "loot_scan dropped: {}", d.why);
    }
    for k in &c.kept {
        let Some(url) = origin.of(&k.rel) else { continue };
        let kind = loot_kind(&k.path);
        let ev = format!("{} ({} bytes, {})", url, k.size, crate::fact::identity::snake(&kind));
        em.push(Fact::Loot(Loot { path: k.path.to_string_lossy().to_string(), kind, origin: url.clone(), size: k.size }), Confidence::Observed, &ev);
        if k.size <= TEXT_SCAN && kind == LootKind::Text {
            if let Some(bytes) = kit::read_capped(&k.path, TEXT_SCAN) {
                scan_text(em, ip, &bytes, &url, &k.rel);
            }
        }
    }
}

static PEM_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----").unwrap());
static ASSIGN_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)^\s*(?:export\s+|set\s+)?["']?(?P<key>[A-Za-z0-9_.-]*?(?:password|passwd|pass|pwd|secret|token|api[_-]?key|apikey|access[_-]?key)[A-Za-z0-9_.-]*)["']?\s*[:=]\s*(?P<val>"[^"]*"|'[^']*'|\S+)"#).unwrap()
});
static ASSIGN_USER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)^\s*(?:export\s+|set\s+)?["']?[A-Za-z0-9_.-]*?(?:user(?:name)?|login|account|uid)["']?\s*[:=]\s*(?P<val>"[^"]*"|'[^']*'|\S+)"#).unwrap()
});
static URL_CRED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://(?P<user>[^:/@\s]+):(?P<pass>[^@/\s]+)@(?P<host>\[[0-9a-f:]+\]|[A-Za-z0-9.-]+)").unwrap());
static EMAIL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?P<local>[a-z0-9][a-z0-9._%+-]{0,63})@(?P<dom>(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})\b").unwrap());
static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b").unwrap());
static IPV4: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b((?:\d{1,3}\.){3}\d{1,3})\b").unwrap());

/// Extensions that look like TLDs in prose (`deploy.env`, `notes.txt`).
const FILE_TLDS: &[&str] = &[
    "txt", "env", "csv", "conf", "cfg", "ini", "log", "json", "xml", "yml", "yaml", "md", "sh", "py", "exe", "dll", "zip", "pdf", "doc", "docx", "xls", "xlsx", "png", "jpg", "gif",
    "html", "htm", "php", "js", "css", "bak", "old", "key", "pem", "sql", "tar", "gz", "ps1", "bat", "cmd", "msi", "iso", "img", "db", "jar", "war", "so", "rb", "go", "rs", "ts",
];
/// TLDs that are not in the public suffix list but are what labs and internal networks use.
const INTERNAL_TLDS: &[&str] = &["lab", "htb", "local", "corp", "internal", "lan", "home", "intranet", "test", "localdomain", "ad", "thm", "vl", "example"];

fn plausible_name(n: &str) -> bool {
    let tld = n.rsplit('.').next().unwrap_or_default();
    if FILE_TLDS.contains(&tld) {
        return false;
    }
    INTERNAL_TLDS.contains(&tld) || psl::suffix(n.as_bytes()).is_some_and(|s| s.is_known())
}

/// `"x"`/`'x'` → `x`; an unquoted value loses a trailing `;` or `,` (statement separators).
fn unquote(v: &str) -> &str {
    let v = v.trim();
    if !v.starts_with(['"', '\'']) {
        return v.trim_end_matches([';', ',']);
    }
    for q in ['"', '\''] {
        if let Some(inner) = v.strip_prefix(q).and_then(|x| x.strip_suffix(q)) {
            return inner;
        }
    }
    v
}

/// Values that are not secrets: booleans, placeholders, template variables.
fn placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    v.is_empty()
        || v.len() > 256
        || matches!(l.as_str(), "true" | "false" | "yes" | "no" | "null" | "none" | "nil" | "undefined" | "required" | "optional" | "<redacted>" | "redacted")
        || v.starts_with(['$', '<', '%', '{'])
        || v.chars().all(|c| c == '*' || c == 'x' || c == 'X')
}

/// `id_rsa_backup` gives `backup`: the owner a private key's file name names, if any.
fn key_owner(rel: &str) -> String {
    let file = rel.rsplit('/').next().unwrap_or(rel);
    let stem = file.split('.').next().unwrap_or(file);
    for p in ["id_rsa_", "id_ecdsa_", "id_ed25519_", "id_dsa_", "id_rsa-", "id_ed25519-"] {
        if let Some(rest) = stem.strip_prefix(p).filter(|r| !r.is_empty()) {
            return kit::text(rest, 64);
        }
    }
    String::new()
}

/// Read one text loot file for secrets, IPv4 addresses, host names and mail users.
fn scan_text(em: &mut Emitter, ip: IpAddr, bytes: &[u8], url: &str, rel: &str) {
    if bytes.contains(&0) {
        return;
    }
    let text = String::from_utf8_lossy(bytes);
    let at = |n: usize| format!("{} line {}", url, n + 1);
    let mut budget = PER_FILE_FACTS;
    let mut push = |em: &mut Emitter, f: Fact, c: Confidence, ev: String| {
        if budget > 0 {
            budget -= 1;
            em.push(f, c, &ev);
        }
    };
    let name_source = if url.starts_with("smb://") { HostnameSource::Smb } else { HostnameSource::Body };
    let script = super::script::is_script(rel);
    let mut last_user = String::new();
    let mut pem_seen = false;
    for (n, raw) in text.lines().take(20_000).enumerate() {
        let line = kit::text(raw, 2048);
        if line.is_empty() {
            continue;
        }
        if !pem_seen && PEM_KEY.is_match(&line) {
            pem_seen = true;
            let ev = format!("{}: private key ({})", at(n), kit::text(&line, 60));
            push(em, Fact::Cred(Cred { ip, service: None, principal: key_owner(rel), secret: url.to_string(), kind: CredKind::PrivateKey }), Confidence::Observed, ev);
            continue;
        }
        let secret_m = ASSIGN_SECRET.captures(&line);
        if let Some(m) = ASSIGN_USER.captures(&line) {
            if secret_m.is_none() {
                last_user = kit::text(unquote(&m["val"]), 128);
            }
        }
        if let Some(m) = secret_m {
            let secret = kit::text(unquote(&m["val"]), 512);
            if !placeholder(&secret) {
                let key = kit::text(&m["key"], 64);
                let low = key.to_ascii_lowercase();
                let kind = if low.contains("pass") || low.contains("pwd") { CredKind::Password } else { CredKind::ApiKey };
                let ev = format!("{}: {}={}", at(n), key, kit::redact(&secret));
                push(em, Fact::Cred(Cred { ip, service: None, principal: last_user.clone(), secret, kind }), Confidence::Observed, ev);
            }
        }
        for m in URL_CRED.captures_iter(&line) {
            let secret = kit::text(&m["pass"], 512);
            if placeholder(&secret) {
                continue;
            }
            let host = m["host"].trim_matches(|c| c == '[' || c == ']');
            let cip = host.parse::<IpAddr>().unwrap_or(ip);
            let ev = format!("{}: {}:{}@{}", at(n), kit::text(&m["user"], 64), kit::redact(&secret), kit::text(host, 100));
            push(em, Fact::Cred(Cred { ip: cip, service: None, principal: kit::text(&m["user"], 128), secret, kind: CredKind::Password }), Confidence::Observed, ev);
        }
        let mut email_spans: Vec<(usize, usize)> = Vec::new();
        for m in EMAIL.captures_iter(&line) {
            if let Some(g) = m.get(0) {
                email_spans.push((g.start(), g.end()));
            }
            if let Ok(dom) = validate::domain(&m["dom"]) {
                let local = m["local"].to_ascii_lowercase();
                push(
                    em,
                    Fact::User(User { principal: local, domain: Some(dom), sources: BTreeSet::from(["loot".to_string()]), display_name: None }),
                    Confidence::Derived,
                    format!("{}: {}", at(n), kit::text(&m[0], 120)),
                );
            }
        }
        for m in NAME.find_iter(&line) {
            let inside_email = email_spans.iter().any(|(a, b)| m.start() >= *a && m.end() <= *b);
            if inside_email || line[m.end()..].starts_with('@') {
                continue;
            }
            let Ok(h) = validate::hostname(m.as_str(), false) else { continue };
            if plausible_name(&h) && super::script::is_host_here(&line, m.start(), m.end(), script) {
                push(em, Fact::Hostname(Hostname { fqdn: h, via: BTreeSet::from([name_source]) }), Confidence::Derived, format!("{}: {}", at(n), kit::text(m.as_str(), 120)));
            }
        }
        for m in IPV4.captures_iter(&line) {
            let Ok(IpAddr::V4(v4)) = m[1].parse::<IpAddr>() else { continue };
            let start = m.get(1).map(|g| g.start()).unwrap_or(0);
            let end = m.get(1).map(|g| g.end()).unwrap_or(0);
            // `1.2.3.4.5` and `v1.2.3.4` are versions, not addresses
            if line[..start].ends_with('.') || line[end..].starts_with(|c: char| c == '.' && line[end + 1..].starts_with(|d: char| d.is_ascii_digit())) {
                continue;
            }
            if v4.is_loopback() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || v4.is_link_local() || v4.octets()[0] == 0 || IpAddr::V4(v4) == ip {
                continue;
            }
            push(em, Fact::Host(Host { ip: IpAddr::V4(v4), provider: None, cdn: false }), Confidence::Derived, format!("{}: {}", at(n), v4));
        }
    }
}

// trufflehog_json

/// `trufflehog_json`: trufflehog JSON to cred, one object per line. A secret's host is the origin of the
/// `Loot` fact whose path the finding names, else the trigger's subject. A private key's `secret` is the
/// loot URL (the key stays on disk).
pub struct TrufflehogJson;

impl Parser for TrufflehogJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "trufflehog_json");
        let loots: Vec<&Loot> = std::iter::once(&ctx.trigger.rec.fact)
            .chain(ctx.bound.iter().map(|b| &b.rec.fact))
            .filter_map(|f| if let Fact::Loot(l) = f { Some(l) } else { None })
            .collect();
        let fallback = kit::trigger_ip(ctx);
        for line in kit::lines(kit::primary(out)) {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
            let detector = v.get("DetectorName").and_then(|d| d.as_str()).map(|d| kit::text(d, 40)).unwrap_or_default();
            if detector.is_empty() {
                continue;
            }
            let fs_meta = v.pointer("/SourceMetadata/Data/Filesystem");
            let file = fs_meta.and_then(|f| f.get("file")).and_then(|f| f.as_str()).unwrap_or_default();
            let line_no = fs_meta.and_then(|f| f.get("line")).and_then(|l| l.as_u64()).unwrap_or(0);
            let loot = match_loot(&loots, file);
            let ip = loot.and_then(|l| crate::fact::identity::url_subject(&l.origin)).and_then(|s| match s {
                crate::fact::Subject::Ip(a) => Some(a),
                _ => None,
            });
            let Some(ip) = ip.or(fallback) else { continue };
            let raw = v.get("RawV2").and_then(|r| r.as_str()).filter(|r| !r.is_empty()).or_else(|| v.get("Raw").and_then(|r| r.as_str())).unwrap_or_default();
            let where_ = loot.map(|l| l.origin.clone()).unwrap_or_else(|| kit::text(file, 200));
            let mut ip = ip;
            let (kind, principal, secret) = match detector.as_str() {
                "PrivateKey" => (CredKind::PrivateKey, key_owner(&where_), loot.map(|l| l.origin.clone()).unwrap_or_else(|| format!("file://{}", kit::text(file, 512)))),
                "URI" | "FTP" | "LDAP" | "Redis" | "JDBC" | "SQLServer" | "Postgres" | "MongoDB" => match url::Url::parse(raw) {
                    Ok(u) if u.password().is_some() => {
                        // a URL credential belongs to the host it names, when that is an address
                        if let Some(a) = u.host_str().map(|h| h.trim_matches(|c| c == '[' || c == ']')).and_then(|h| h.parse::<IpAddr>().ok()) {
                            ip = a;
                        }
                        (CredKind::Password, kit::text(u.username(), 128), kit::text(u.password().unwrap_or_default(), 512))
                    }
                    _ => (CredKind::Password, String::new(), kit::text(raw, 512)),
                },
                _ => (CredKind::ApiKey, detector.to_ascii_lowercase(), kit::text(raw, 512)),
            };
            if secret.is_empty() {
                continue;
            }
            let shown = if kind == CredKind::PrivateKey { String::from("key file") } else { kit::redact(&secret) };
            let ev = format!("trufflehog {} in {}:{} {}", detector, where_, line_no, shown);
            em.push(Fact::Cred(Cred { ip, service: None, principal, secret, kind }), Confidence::Observed, &ev);
        }
        em.finish()
    }
}

/// The loot fact a reported file path belongs to (canonical paths compared).
fn match_loot<'l>(loots: &[&'l Loot], file: &str) -> Option<&'l Loot> {
    if file.is_empty() {
        return None;
    }
    let canon = fs::canonicalize(file).ok();
    loots.iter().copied().find(|l| {
        let lp = Path::new(&l.path);
        lp == Path::new(file) || canon.as_deref().is_some_and(|c| fs::canonicalize(lp).ok().as_deref() == Some(c))
    })
}

// exiftool_json

/// `exiftool_json`: exiftool JSON to user. Author-type tags only (`Author`, `Creator`, `LastModifiedBy`,
/// ...); values naming software (`Microsoft® Word 2016`) are skipped. `DOMAIN\user` and `user@domain` keep
/// their domain.
pub struct ExiftoolJson;

const AUTHOR_TAGS: &[&str] = &["Author", "Creator", "LastModifiedBy", "Artist", "OwnerName", "XPAuthor", "Manager", "By-line"];
const SOFTWARE_HINTS: &[&str] = &[
    "microsoft", "word", "excel", "powerpoint", "adobe", "acrobat", "libreoffice", "openoffice", "writer", "pdf", "office", "itext", "ghostscript", "latex", "quartz", "printer", "scanner",
];

impl Parser for ExiftoolJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "exiftool_json");
        let Some(serde_json::Value::Array(items)) = kit::json(kit::primary(out)) else { return Vec::new() };
        for item in &items {
            let file = item.get("SourceFile").and_then(|f| f.as_str()).map(|f| kit::text(f, 200)).unwrap_or_default();
            for tag in AUTHOR_TAGS {
                let vals: Vec<&str> = match item.get(*tag) {
                    Some(serde_json::Value::String(s)) => vec![s.as_str()],
                    Some(serde_json::Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).collect(),
                    _ => continue,
                };
                for v in vals {
                    if let Some(u) = metadata_user(v) {
                        let ev = format!("exiftool {}: {}={}", file, tag, kit::text(v, 80));
                        em.push(Fact::User(u), Confidence::Observed, &ev);
                    }
                }
            }
        }
        em.finish()
    }
}

fn metadata_user(v: &str) -> Option<User> {
    let t = kit::text(v, 128);
    let low = t.to_ascii_lowercase();
    let versioned = t.contains('.') && t.chars().any(|c| c.is_ascii_digit());
    if t.chars().count() < 2 || versioned || SOFTWARE_HINTS.iter().any(|h| low.contains(h)) {
        return None;
    }
    let src = BTreeSet::from(["exiftool".to_string()]);
    if let Some((dom, user)) = t.split_once('\\') {
        let p = user.trim();
        return (!p.is_empty() && !p.contains(char::is_whitespace)).then(|| User { principal: p.to_string(), domain: validate::word(dom.trim()).ok(), sources: src, display_name: None });
    }
    if let Some((user, dom)) = t.split_once('@') {
        let d = validate::domain(dom.trim()).ok()?;
        return Some(User { principal: user.trim().to_ascii_lowercase(), domain: Some(d), sources: src, display_name: None });
    }
    if t.contains(char::is_whitespace) {
        return Some(User { principal: t.clone(), domain: None, sources: src, display_name: Some(t) });
    }
    Some(User { principal: t, domain: None, sources: src, display_name: None })
}

// loot_scan

/// `loot_scan`: a lane loot dir to loot (rejects symlinks and paths escaping the dir). Also `cred`, `host`,
/// `hostname` and `user` from small text loot; lanes using it must list those kinds in `emits`.
pub struct LootScan;

impl Parser for LootScan {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "loot_scan");
        let Some(files) = kit::lane_files(out) else { return Vec::new() };
        let Some(ip) = kit::trigger_ip(ctx) else { return Vec::new() };
        let origin = Origin::for_trigger(ctx, ip);
        scan_into(&mut em, ctx, &files, &origin, ip);
        em.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::super::net_text::testkit::*;
    use super::*;
    use crate::fact::model::{Proto, Share, ShareAccess};

    /// `<tmp>/loot/<eng>/<run>/{out,files}`.
    fn lane_dir(tmp: &Path, eng: i64, run: i64) -> PathBuf {
        let d = tmp.join("loot").join(eng.to_string()).join(run.to_string());
        fs::create_dir_all(d.join("files")).unwrap();
        fs::write(d.join("out"), b"").unwrap();
        d
    }

    fn share_trigger(ip_s: &str, proto: ShareProto, name: &str) -> Fact {
        Fact::Share(Share {
            ip: ip(ip_s),
            proto,
            name: name.into(),
            share_type: Some("Disk".into()),
            comment: None,
            access: ShareAccess::Read,
            via: Some("null".into()),
            entries_sample: vec![],
            entry_count: None,
        })
    }

    fn copy_tree(from: &Path, to: &Path) {
        for e in fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let t = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                fs::create_dir_all(&t).unwrap();
                copy_tree(&e.path(), &t);
            } else {
                fs::copy(e.path(), t).unwrap();
            }
        }
    }

    fn loot_origins(recs: &[FactRecord]) -> BTreeSet<String> {
        recs.iter().filter_map(|r| if let Fact::Loot(l) = &r.fact { Some(l.origin.clone()) } else { None }).collect()
    }

    #[test]
    fn loot_scan_deploy_env_cred_redacted() {
        let tmp = tempfile::tempdir().unwrap();
        let d = lane_dir(tmp.path(), 1, 10);
        copy_tree(&fixture("loot_scan", "deploy-share"), &d.join("files"));
        let l = lane("smb-get", "smbclient", "loot_scan", vec![]);
        let recs = run("loot_scan", &l, share_trigger("172.30.77.20", ShareProto::Smb, "deploy"), &d.join("out"), None);
        let f = facts(&recs);
        assert_eq!(loot_origins(&recs), BTreeSet::from(["smb://172.30.77.20/deploy/deploy.env".to_string()]));
        assert!(f.iter().any(|f| matches!(f, Fact::Loot(l) if l.kind == LootKind::Text && l.size > 0)));
        let cred = recs.iter().find(|r| matches!(&r.fact, Fact::Cred(c) if c.kind == CredKind::Password)).expect("deploy.env password");
        assert_eq!(cred.fact.identity(), "172.30.77.20|svc_deploy|Anvil#Deploy2026", "lab cred.svc_deploy identity");
        for r in &recs {
            assert!(!r.prov.evidence.contains("Anvil#Deploy2026"), "secret leaked into evidence: {}", r.prov.evidence);
        }
        assert!(cred.prov.evidence.contains("DEPLOY_PASS=Anvi…(16 chars)"), "{}", cred.prov.evidence);
        assert!(f.iter().any(|f| matches!(f, Fact::Hostname(h) if h.fqdn == "intranet.forge.lab" && h.via.contains(&HostnameSource::Smb))));
        assert!(!f.iter().any(|f| matches!(f, Fact::Hostname(h) if h.fqdn.ends_with(".env"))));
        assert_clean(&recs);
    }

    #[test]
    fn loot_scan_network_notes_chase_c07() {
        let tmp = tempfile::tempdir().unwrap();
        let d = lane_dir(tmp.path(), 1, 11);
        copy_tree(&fixture("loot_scan", "public-share"), &d.join("files"));
        let l = lane("smb-get", "smbclient", "loot_scan", vec![]);
        let recs = run("loot_scan", &l, share_trigger("172.30.77.20", ShareProto::Smb, "public"), &d.join("out"), None);
        let f = facts(&recs);
        assert_eq!(
            loot_origins(&recs),
            BTreeSet::from(["smb://172.30.77.20/public/IT/network-notes.txt".to_string(), "smb://172.30.77.20/public/Welcome.txt".to_string()])
        );
        assert!(f.iter().any(|f| matches!(f, Fact::Host(h) if h.ip == ip("172.30.77.40"))), "mon01's IP from the note");
        assert!(f.iter().any(|f| matches!(f, Fact::Hostname(h) if h.fqdn == "mon01.ops.forge.lab")));
        assert!(!f.iter().any(|f| matches!(f, Fact::Host(h) if h.ip == ip("172.30.77.20"))), "the share's own host is not new");
        assert!(f.iter().any(|f| matches!(f, Fact::User(u) if u.principal == "jdoe" && u.domain.as_deref() == Some("forge.lab"))), "{:?}", f);
        assert!(recs.iter().filter(|r| matches!(r.fact, Fact::Host(_) | Fact::Hostname(_) | Fact::User(_))).all(|r| r.confidence == Confidence::Derived));
    }

    #[test]
    fn loot_scan_private_key_matches_trufflehog_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let d = lane_dir(tmp.path(), 1, 12);
        fs::create_dir_all(d.join("files/keys")).unwrap();
        // PEM framing around placeholder bytes: no real key material
        fs::write(d.join("files/keys/id_rsa_backup"), "-----BEGIN PRIVATE KEY-----\nTUlJRXZRSUJBREFOQmdrcWhraUc5dzBCQVFFRkFBU0NCS2N3Z2dTakFnRUFBb0lCQVFD\n-----END PRIVATE KEY-----\n").unwrap();
        let l = lane("rsync-loot", "rsync", "loot_scan", vec![]);
        let recs = run("loot_scan", &l, share_trigger("172.30.77.80", ShareProto::Rsync, "backups"), &d.join("out"), None);
        let ks: Vec<&Cred> = recs.iter().filter_map(|r| if let Fact::Cred(c) = &r.fact { Some(c) } else { None }).collect();
        assert_eq!(ks.len(), 1);
        assert_eq!((ks[0].kind, ks[0].principal.as_str(), ks[0].secret.as_str()), (CredKind::PrivateKey, "backup", "rsync://172.30.77.80/backups/keys/id_rsa_backup"));
        assert!(!recs.iter().any(|r| r.prov.evidence.contains("TUlJ")));
        // trufflehog on the same file names the same cred
        let loot = recs.iter().find_map(|r| if let Fact::Loot(l) = &r.fact { Some(l.clone()) } else { None }).unwrap();
        let th = format!(
            "{{\"SourceMetadata\":{{\"Data\":{{\"Filesystem\":{{\"file\":{},\"line\":1}}}}}},\"DetectorName\":\"PrivateKey\",\"Verified\":false,\"Raw\":\"-----BEGIN PRIVATE KEY-----\\nTUlJ\\n-----END PRIVATE KEY-----\\n\",\"Redacted\":\"\"}}\n",
            serde_json::to_string(&loot.path).unwrap()
        );
        let tl = lane("loot-secrets", "trufflehog", "trufflehog_json", vec![]);
        let recs2 = run_bytes("trufflehog_json", &tl, Fact::Loot(loot), th.as_bytes());
        let Some(Fact::Cred(c2)) = recs2.first().map(|r| &r.fact) else { panic!("{:?}", recs2) };
        assert_eq!(Fact::Cred(c2.clone()).identity(), Fact::Cred(ks[0].clone()).identity());
        assert!(!recs2[0].prov.evidence.contains("TUlJ"));
    }

    #[test]
    fn loot_scan_oversize_file_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let d = lane_dir(tmp.path(), 1, 13);
        let big = d.join("files/huge.bin");
        fs::File::create(&big).unwrap().set_len(CAPS.file + 1).unwrap();
        fs::write(d.join("files/ok.txt"), "fine\n").unwrap();
        let l = lane("ftp-loot", "wget", "loot_scan", vec![]);
        let recs = run("loot_scan", &l, service("172.30.77.30", 21, Proto::Tcp, "ftp"), &d.join("out"), None);
        assert_eq!(loot_origins(&recs), BTreeSet::from(["ftp://172.30.77.30/ok.txt".to_string()]));
        assert!(!big.exists(), "an oversize file is removed from the lane dir");
    }

    #[test]
    fn contain_caps_lane_and_engagement() {
        let tmp = tempfile::tempdir().unwrap();
        let other = lane_dir(tmp.path(), 4, 1);
        fs::write(other.join("files/prev.bin"), vec![1u8; 60]).unwrap();
        let d = lane_dir(tmp.path(), 4, 2);
        for (n, size) in [("a", 30usize), ("b", 30), ("c", 30), ("d", 5)] {
            fs::write(d.join("files").join(n), vec![7u8; size]).unwrap();
        }
        let c = contain(&d.join("files"), &Caps { file: 40, lane: 70, engagement: 1000 }).unwrap();
        assert_eq!(c.kept.iter().map(|k| k.rel.as_str()).collect::<Vec<_>>(), vec!["a", "b", "d"]);
        assert!(c.dropped.iter().any(|x| x.rel == "c" && x.why.contains("per-lane")));
        let d2 = lane_dir(tmp.path(), 4, 3);
        fs::write(d2.join("files/e"), vec![7u8; 30]).unwrap();
        let c2 = contain(&d2.join("files"), &Caps { file: 40, lane: 70, engagement: 150 }).unwrap();
        // the engagement already holds 60 + 65 bytes; 30 more would pass 150
        assert!(c2.kept.is_empty() && c2.dropped.iter().any(|x| x.why.contains("per-engagement")), "{:?}", c2);
        assert_eq!(CAPS.file, 50 << 20);
        assert_eq!(CAPS.lane, 500 << 20);
        assert_eq!(CAPS.engagement, 5 << 30);
    }

    #[test]
    fn safe_rel_rejects_escapes() {
        assert_eq!(safe_rel("IT\\network-notes.txt").as_deref(), Some("IT/network-notes.txt"));
        for bad in ["../../etc/passwd", "a/../../b", "/etc/passwd", "C:\\Windows\\x", "a//b", "./a", "", "a/.."] {
            assert_eq!(safe_rel(bad), None, "{:?}", bad);
        }
        assert_eq!(safe_component(".."), None);
        assert_eq!(safe_component("a/b"), None);
    }

    #[test]
    fn text_scan_versions_and_placeholders() {
        let tmp = tempfile::tempdir().unwrap();
        let d = lane_dir(tmp.path(), 1, 14);
        fs::write(
            d.join("files/notes.txt"),
            "version 1.2.3.4.5 and v10.0.0.1.2\npassword=changeme-later\nPASSWORD=${DB_PASS}\nenabled=true\ntoken: \"\"\nsee http://admin:Sup3rPw@10.20.30.40/x\n",
        )
        .unwrap();
        let l = lane("ftp-loot", "wget", "loot_scan", vec![]);
        let recs = run("loot_scan", &l, service("172.30.77.30", 21, Proto::Tcp, "ftp"), &d.join("out"), None);
        let f = facts(&recs);
        let hosts: Vec<String> = f.iter().filter_map(|f| if let Fact::Host(h) = f { Some(h.ip.to_string()) } else { None }).collect();
        assert_eq!(hosts, vec!["10.20.30.40".to_string()], "versions are not hosts");
        let creds: BTreeSet<(String, String)> = f.iter().filter_map(|f| if let Fact::Cred(c) = f { Some((c.principal.clone(), c.secret.clone())) } else { None }).collect();
        assert_eq!(creds, BTreeSet::from([(String::new(), "changeme-later".to_string()), ("admin".to_string(), "Sup3rPw".to_string())]));
    }

    #[cfg(unix)]
    #[test]
    fn loot_scan_drops_symlinks_escapes_and_specials() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "password=OutsideSecret1\n").unwrap();
        let d = lane_dir(tmp.path(), 2, 20);
        let files = d.join("files");
        fs::write(files.join("real.txt"), "hello\n").unwrap();
        symlink(outside.join("secret.txt"), files.join("link.txt")).unwrap();
        symlink("../../../../outside", files.join("escape")).unwrap();
        symlink("/etc/passwd", files.join("passwd")).unwrap();
        nix::unistd::mkfifo(&files.join("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        fs::hard_link(outside.join("secret.txt"), files.join("hard.txt")).unwrap();
        let l = lane("ftp-loot", "wget", "loot_scan", vec![]);
        let recs = run("loot_scan", &l, service("172.30.77.30", 21, Proto::Tcp, "ftp"), &d.join("out"), None);
        assert_eq!(loot_origins(&recs), BTreeSet::from(["ftp://172.30.77.30/real.txt".to_string()]));
        assert!(!recs.iter().any(|r| matches!(&r.fact, Fact::Cred(_))), "nothing is read through a link");
        for gone in ["link.txt", "escape", "passwd", "pipe", "hard.txt"] {
            assert!(fs::symlink_metadata(files.join(gone)).is_err(), "{} removed", gone);
        }
        assert!(outside.join("secret.txt").exists(), "link targets are never touched");
        assert!(Path::new("/etc/passwd").exists());
        // a files/ that is itself a symlink is refused outright
        let d2 = lane_dir(tmp.path(), 2, 21);
        fs::remove_dir(d2.join("files")).unwrap();
        symlink(&outside, d2.join("files")).unwrap();
        assert!(contain(&d2.join("files"), &CAPS).is_none());
        assert!(run("loot_scan", &l, service("172.30.77.30", 21, Proto::Tcp, "ftp"), &d2.join("out"), None).is_empty());
        assert!(outside.join("secret.txt").exists());
    }

    #[test]
    fn spider_plus_metadata_and_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let d = lane_dir(tmp.path(), 3, 30);
        copy_tree(&fixture("spider_plus_json", "files"), &d.join("files"));
        let l = lane("smb-spider", "nxc", "spider_plus_json", vec![]);
        let recs = run("spider_plus_json", &l, share_trigger("172.30.77.20", ShareProto::Smb, "public"), &d.join("out"), None);
        let f = facts(&recs);
        let shares: Vec<&Share> = f.iter().filter_map(|f| if let Fact::Share(s) = f { Some(s) } else { None }).collect();
        assert!(
            shares.iter().any(|s| s.name == "public" && s.access == ShareAccess::Read && s.entry_count == Some(2) && s.entries_sample.contains(&"IT/network-notes.txt".to_string())),
            "{:?}",
            shares
        );
        let origins = loot_origins(&recs);
        assert!(origins.contains("smb://172.30.77.20/deploy/deploy.env"), "{:?}", origins);
        assert!(origins.contains("smb://172.30.77.20/public/IT/network-notes.txt"));
        assert!(!origins.iter().any(|o| o.ends_with(".json")), "the metadata file is not loot");
        assert!(f.iter().any(|f| matches!(f, Fact::Cred(c) if c.principal == "svc_deploy")));
        assert_clean(&recs);
        // a metadata path with `..` never becomes an entry
        let tmp2 = tempfile::tempdir().unwrap();
        let d2 = lane_dir(tmp2.path(), 3, 31);
        fs::write(d2.join("files/172.30.77.20.json"), r#"{"public":{"../../etc/passwd":{"size":"1 B"},"ok.txt":{"size":"2 B"}},"a;b":{"x":{}}}"#).unwrap();
        let recs = run("spider_plus_json", &l, share_trigger("172.30.77.20", ShareProto::Smb, "public"), &d2.join("out"), None);
        let shares: Vec<Share> = recs.iter().filter_map(|r| if let Fact::Share(s) = &r.fact { Some(s.clone()) } else { None }).collect();
        assert_eq!(shares.len(), 1);
        assert_eq!((shares[0].entries_sample.clone(), shares[0].entry_count), (vec!["ok.txt".to_string()], Some(1)));
    }

    #[test]
    fn trufflehog_and_exiftool() {
        let tl = lane("loot-secrets", "trufflehog", "trufflehog_json", vec![]);
        let trig = Fact::Loot(Loot { path: "/data/loot/1/5/files/x/app.cfg".into(), kind: LootKind::Text, origin: "ftp://172.30.77.30/x/app.cfg".into(), size: 10 });
        let p = fixture("trufflehog_json", "findings.jsonl");
        let recs = run("trufflehog_json", &tl, trig.clone(), &p, None);
        let creds: Vec<&Cred> = recs.iter().filter_map(|r| if let Fact::Cred(c) = &r.fact { Some(c) } else { None }).collect();
        assert_eq!(creds.len(), 3, "{:?}", creds);
        assert!(creds.iter().any(|c| c.kind == CredKind::Password && c.principal == "dbuser" && c.secret == "Pg-Secret-42" && c.ip == ip("10.0.0.9")), "{:?}", creds);
        assert!(creds.iter().any(|c| c.kind == CredKind::ApiKey && c.principal == "aws" && c.ip == ip("172.30.77.30")));
        assert!(creds.iter().any(|c| c.kind == CredKind::PrivateKey && c.principal == "deploy" && c.secret == "file:///data/loot/1/5/files/x/id_ed25519_deploy"));
        for r in &recs {
            for c in &creds {
                assert!(c.secret.len() < 8 || !r.prov.evidence.contains(&c.secret), "secret in evidence: {}", r.prov.evidence);
            }
        }
        fuzz("trufflehog_json", &tl, trig, &std::fs::read(&p).unwrap());

        let el = lane("loot-metadata", "exiftool", "exiftool_json", vec![]);
        let p = fixture("exiftool_json", "docs.json");
        let recs = run("exiftool_json", &el, share_trigger("172.30.77.20", ShareProto::Smb, "public"), &p, None);
        let users: BTreeSet<(String, Option<String>)> = recs.iter().filter_map(|r| if let Fact::User(u) = &r.fact { Some((u.principal.clone(), u.domain.clone())) } else { None }).collect();
        assert!(users.contains(&("jdoe".to_string(), Some("FORGE".to_string()))), "{:?}", users);
        assert!(users.contains(&("Alan Smith".to_string(), None)));
        assert!(!users.iter().any(|(p, _)| p.to_lowercase().contains("word")), "software is not a user");
        fuzz("exiftool_json", &el, share_trigger("172.30.77.20", ShareProto::Smb, "public"), &std::fs::read(&p).unwrap());
    }
}
