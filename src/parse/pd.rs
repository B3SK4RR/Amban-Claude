//! ProjectDiscovery JSONL parsers, plus the helpers `nmap.rs`, `web.rs` and `vuln.rs` share.
//! Target-controlled strings go through `fact::sanitize` and are validated; a value that fails is
//! dropped, never "cleaned" into a different valid value. Malformed input never panics. `scope` is a
//! fail-closed placeholder (`OutOfScope`): only `scope::classify` sets it.
use super::{Captured, ParseCtx, Parser};
use crate::fact::model::{
    Cert, Dc, DnsRecord, Host, Hostname, HostnameSource, Port, PortState, Proto, RType, Reach, ResolveVia, Resolution, Severity, Url, UrlKind,
};
use crate::fact::{sanitize, validate, Confidence, Fact, FactKind, FactRecord, Provenance, ScopeStatus, Subject};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;
use std::sync::OnceLock;

// =============================================================================================
// Shared helpers
// =============================================================================================

/// Whole-document parsers (nmap XML, ffuf, testssl, wpscan, searchsploit, vulnx) read at most this.
pub(super) const MAX_DOC: u64 = 64 << 20;
/// A JSONL line longer than this is skipped (httpx/katana lines carry no bodies with our flags).
pub(super) const MAX_LINE: usize = 4 << 20;
/// One run never yields more facts than this; the rest is dropped (the raw output stays on disk).
pub(super) const MAX_FACTS: usize = 50_000;
/// Cap for a URL we keep (`Url.url`, `redirect_target`).
pub(super) const MAX_URL: usize = 2048;

/// The input stream: the artifact file if it exists and is non-empty, else stdout, else the
/// in-memory stdout head.
fn open_input(out: &Captured) -> Box<dyn Read + '_> {
    for p in [out.artifact_path.as_deref(), Some(out.stdout_path.as_path())].into_iter().flatten() {
        if let Ok(md) = std::fs::metadata(p) {
            if md.is_file() && md.len() > 0 {
                if let Ok(f) = std::fs::File::open(p) {
                    return Box::new(f);
                }
            }
        }
    }
    Box::new(&out.stdout_head[..])
}

/// The whole input, capped at [`MAX_DOC`] (a longer file is read as if truncated there).
pub(super) fn read_doc(out: &Captured) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = open_input(out).take(MAX_DOC).read_to_end(&mut buf);
    buf
}

/// Calls `f` for every line (without the line ending), streaming. Lines over [`MAX_LINE`] are
/// skipped whole.
pub(super) fn for_each_line(out: &Captured, mut f: impl FnMut(&[u8])) {
    let mut r = BufReader::new(open_input(out));
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match (&mut r).take(MAX_LINE as u64 + 1).read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if buf.len() > MAX_LINE && buf.last() != Some(&b'\n') {
                    // oversize line: drain it in bounded chunks, then go on with the next one
                    loop {
                        buf.clear();
                        match (&mut r).take(MAX_LINE as u64).read_until(b'\n', &mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(_) if buf.last() == Some(&b'\n') => break,
                            Ok(_) => {}
                        }
                    }
                    continue;
                }
                let mut line = &buf[..];
                while let Some((&last, rest)) = line.split_last() {
                    if last == b'\n' || last == b'\r' {
                        line = rest;
                    } else {
                        break;
                    }
                }
                f(line);
            }
        }
    }
}

/// Calls `f` for every JSON value in JSONL output. Non-JSON lines (banners, progress, truncated
/// tails) are skipped; a line holding a JSON array yields each element.
pub(super) fn json_lines(out: &Captured, mut f: impl FnMut(&Value)) {
    for_each_line(out, |line| {
        let t = trim_ascii(line);
        match t.first() {
            Some(b'{') => {
                if let Ok(v) = serde_json::from_slice::<Value>(t) {
                    f(&v);
                }
            }
            Some(b'[') => {
                for v in salvage_array(t, None) {
                    f(&v);
                }
            }
            _ => {}
        }
    });
}

fn trim_ascii(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(b.len());
    let end = b.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(start, |e| e + 1);
    &b[start..end.max(start)]
}

/// The complete JSON values of an array: the top-level array when `key` is `None`, else the first
/// array after `"key"`. Parsing stops at the first incomplete or malformed value, so a truncated
/// document keeps every element written before the cut.
pub(super) fn salvage_array(bytes: &[u8], key: Option<&str>) -> Vec<Value> {
    let mut pos = match key {
        None => match trim_ascii(bytes).first() {
            Some(b'[') => bytes.iter().position(|b| *b == b'[').map_or(bytes.len(), |p| p + 1),
            _ => return Vec::new(),
        },
        Some(k) => {
            let needle = format!("\"{}\"", k);
            let Some(at) = find(bytes, needle.as_bytes()) else { return Vec::new() };
            let after = at + needle.len();
            let rest = &bytes[after..];
            let mut i = 0;
            while i < rest.len() && (rest[i].is_ascii_whitespace() || rest[i] == b':') {
                i += 1;
            }
            if rest.get(i) != Some(&b'[') {
                return Vec::new();
            }
            after + i + 1
        }
    };
    let mut out = Vec::new();
    loop {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] == b']' {
            break;
        }
        let mut it = serde_json::Deserializer::from_slice(&bytes[pos..]).into_iter::<Value>();
        match it.next() {
            Some(Ok(v)) => {
                pos += it.byte_offset();
                out.push(v);
            }
            _ => break,
        }
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if bytes.get(pos) == Some(&b',') {
            pos += 1;
        } else {
            break;
        }
    }
    out
}

pub(super) fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

// --- JSON field access (tolerant: numbers may arrive as strings and vice versa) ---------------

pub(super) fn get_str<'v>(v: &'v Value, k: &str) -> Option<&'v str> {
    v.get(k)?.as_str()
}

/// A string array, or a single string, or a comma-separated string.
pub(super) fn get_strs<'v>(v: &'v Value, k: &str) -> Vec<&'v str> {
    match v.get(k) {
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        Some(Value::String(s)) => s.split(',').map(str::trim).filter(|s| !s.is_empty()).collect(),
        _ => Vec::new(),
    }
}

pub(super) fn get_u64(v: &Value, k: &str) -> Option<u64> {
    match v.get(k)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

pub(super) fn get_f64(v: &Value, k: &str) -> Option<f64> {
    match v.get(k)? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

pub(super) fn get_bool(v: &Value, k: &str) -> bool {
    match v.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "yes" | "1"),
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        _ => false,
    }
}

/// A port from a JSON number or numeric string, 1–65535.
pub(super) fn port_of(v: Option<&Value>) -> Option<u16> {
    let n = match v? {
        Value::Number(n) => n.as_u64()?,
        Value::String(s) => s.trim().parse().ok()?,
        _ => return None,
    };
    u16::try_from(n).ok().filter(|p| *p > 0)
}

// --- text, names, addresses ----------------------------------------------------------------

/// True when `s` holds a control character, escape introducer or bidi control. Such a value is
/// never turned into a name, IP or URL (stripping would make a different valid value).
pub(super) fn has_controls(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

/// One display line: sanitised, whitespace collapsed, at most `max` characters.
pub(super) fn line(s: &str, max: usize) -> String {
    let c = sanitize::clean_max(s.as_bytes(), max);
    c.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Multi-line text: sanitised, trimmed, at most `max` characters.
pub(super) fn text(s: &str, max: usize) -> String {
    sanitize::clean_max(s.as_bytes(), max).trim().to_string()
}

/// `Some(line)` when the sanitised line is not empty.
pub(super) fn opt_line(s: Option<&str>, max: usize) -> Option<String> {
    s.map(|s| line(s, max)).filter(|s| !s.is_empty())
}

/// A hostname from target output: no controls, not an IP, not a wildcard, at least one dot.
/// Returns the canonical A-label or why it was dropped.
pub(super) fn hostname(raw: &str) -> Result<String, String> {
    if has_controls(raw) {
        return Err(format!("control characters in {:?}", line(raw, 60)));
    }
    let t = raw.trim().trim_end_matches('.');
    if t.parse::<IpAddr>().is_ok() {
        return Err(format!("{} is an IP", t));
    }
    validate::hostname(t, false).map_err(|e| e.to_string())
}

/// A domain name (`hostname` with ≥ 2 labels).
pub(super) fn domain(raw: &str) -> Result<String, String> {
    hostname(raw).and_then(|h| validate::domain(&h).map_err(|e| e.to_string()))
}

/// An IP address from target output (canonical: IPv4-mapped IPv6 folded).
pub(super) fn ip(raw: &str) -> Option<IpAddr> {
    let t = raw.trim();
    let t = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(t);
    t.parse::<IpAddr>().ok().map(|a| a.to_canonical())
}

/// `ip` or `ip:port` / `[v6]:port` → the IP.
pub(super) fn ip_of_endpoint(raw: &str) -> Option<IpAddr> {
    let t = raw.trim();
    ip(t).or_else(|| {
        let (h, p) = t.rsplit_once(':')?;
        p.parse::<u16>().ok()?;
        ip(h)
    })
}

/// `[v6]` for URL contexts, plain IPv4.
pub(super) fn url_host(a: IpAddr) -> String {
    match a {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{}]", v6),
    }
}

/// The `base_url` of `scheme://host:port`, or `None`.
pub(super) fn base_url(scheme: &str, host: &str, port: u16) -> Option<String> {
    validate::base_url(&format!("{}://{}:{}", scheme, host, port)).ok()
}

/// A target-supplied absolute http(s) URL, re-serialised by the `url` crate (percent-encoded,
/// fragment dropped). Rejected: controls, other schemes, userinfo, a host that is neither an IP nor
/// a valid hostname (single labels allowed), longer than [`MAX_URL`].
pub(super) fn http_url(raw: &str) -> Option<url::Url> {
    if has_controls(raw) || raw.len() > MAX_URL {
        return None;
    }
    let mut u = url::Url::parse(raw.trim()).ok()?;
    if !matches!(u.scheme(), "http" | "https") || !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    match u.host()? {
        url::Host::Domain(d) => {
            validate::hostname(d, true).ok()?;
        }
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => {}
    }
    u.set_fragment(None);
    (u.as_str().len() <= MAX_URL).then_some(u)
}

/// The host of a URL as an IP, if it is one.
pub(super) fn url_ip(u: &url::Url) -> Option<IpAddr> {
    match u.host()? {
        url::Host::Ipv4(a) => Some(IpAddr::V4(a)),
        url::Host::Ipv6(a) => Some(IpAddr::V6(a).to_canonical()),
        url::Host::Domain(d) => ip(d),
    }
}

/// The host of a URL as a name, if it is one.
pub(super) fn url_name(u: &url::Url) -> Option<String> {
    match u.host()? {
        url::Host::Domain(d) if ip(d).is_none() => Some(d.to_ascii_lowercase()),
        _ => None,
    }
}

/// `scheme://host:port` of a URL (the web-root form).
pub(super) fn origin(u: &url::Url) -> Option<String> {
    let host = match u.host()? {
        url::Host::Domain(d) => match ip(d) {
            Some(a) => url_host(a),
            None => d.to_ascii_lowercase(),
        },
        url::Host::Ipv4(a) => a.to_string(),
        url::Host::Ipv6(a) => url_host(IpAddr::V6(a).to_canonical()),
    };
    Some(format!("{}://{}:{}", u.scheme(), host, u.port_or_known_default()?))
}

/// `CVE-YYYY-NNNN…` ids found in `s`, upper-cased.
pub(super) fn cves_in(s: &str) -> BTreeSet<String> {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"(?i)\bCVE-(\d{4})-(\d{4,7})\b").expect("static regex"));
    re.captures_iter(s).map(|c| format!("CVE-{}-{}", &c[1], &c[2])).collect()
}

/// Severity words of nuclei, testssl, vulnx, nmap's vuln library (`Risk factor`), wpscan.
pub(super) fn severity(s: &str) -> Severity {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" | "moderate" => Severity::Medium,
        "low" => Severity::Low,
        "info" | "informational" | "none" => Severity::Info,
        _ => Severity::Unknown,
    }
}

/// A CVSS score's severity band (v3).
pub(super) fn severity_of_cvss(score: f64) -> Severity {
    match score {
        s if s >= 9.0 => Severity::Critical,
        s if s >= 7.0 => Severity::High,
        s if s >= 4.0 => Severity::Medium,
        s if s > 0.0 => Severity::Low,
        _ => Severity::Unknown,
    }
}

/// A short machine kind for misconfig/auth-surface ids: lowercase `[a-z0-9_]`, ≤ 64 chars.
pub(super) fn kind_id(s: &str) -> String {
    let mut k: String = s.trim().to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    while k.contains("__") {
        k = k.replace("__", "_");
    }
    k.trim_matches('_').chars().take(64).collect()
}

/// RFC 3339 / ISO 8601 (`2027-12-19T21:00:00Z`, `+02:00`, `.123Z`, nmap's offset-less form as UTC)
/// to Unix seconds.
pub(super) fn unix_time(s: &str) -> Option<i64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(r) = rest.strip_prefix('.') {
        rest = r.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let offset = match rest {
        "" | "Z" | "z" => 0,
        r if r.len() == 6 && (r.starts_with('+') || r.starts_with('-')) && &r[3..4] == ":" => {
            let sign = if r.starts_with('-') { -1 } else { 1 };
            sign * (r[1..3].parse::<i64>().ok()? * 3600 + r[4..6].parse::<i64>().ok()? * 60)
        }
        _ => return None,
    };
    // days from civil (Howard Hinnant)
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + se - offset)
}

/// Standard base64 (whitespace ignored, padding optional) → bytes.
pub(super) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            c if c.is_ascii_whitespace() => continue,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

// --- context: what the lane was fired on -----------------------------------------------------

/// The trigger fact and the bound facts, trigger first.
pub(super) fn known<'c>(ctx: &'c ParseCtx<'c>) -> impl Iterator<Item = &'c Fact> + 'c {
    std::iter::once(&ctx.trigger.rec.fact).chain(ctx.bound.iter().map(|b| &b.rec.fact))
}

/// The IP the lane was fired on (the trigger's IP, else the first bound fact with one).
pub(super) fn trigger_ip(ctx: &ParseCtx) -> Option<IpAddr> {
    known(ctx).find_map(fact_ip)
}

pub(super) fn fact_ip(f: &Fact) -> Option<IpAddr> {
    match f {
        Fact::WebRoot(w) => Some(w.ip),
        Fact::Vhost(v) => Some(v.ip),
        Fact::Resolution(r) => Some(r.ip),
        Fact::Nameserver(n) => Some(n.ip),
        f => match f.subject() {
            Subject::Ip(a) => Some(a),
            _ => None,
        },
    }
}

/// The web root a web lane was fired on (trigger first, then bound), as
/// `(base_url, ip, port, hostname, reach)`.
pub(super) struct Root {
    pub base_url: String,
    pub ip: IpAddr,
    pub port: u16,
    pub hostname: Option<String>,
}

pub(super) fn trigger_root(ctx: &ParseCtx) -> Option<Root> {
    known(ctx).find_map(|f| match f {
        Fact::WebRoot(w) => Some(Root { base_url: crate::fact::identity::web_root(&w.base_url), ip: w.ip, port: w.port, hostname: w.hostname.clone() }),
        _ => None,
    })
}

/// The known web root whose identity is `base` (trigger and bound facts).
pub(super) fn known_root<'c>(ctx: &'c ParseCtx, base: &str) -> Option<&'c crate::fact::model::WebRoot> {
    let id = crate::fact::identity::web_root(base);
    known(ctx).find_map(|f| match f {
        Fact::WebRoot(w) if crate::fact::identity::web_root(&w.base_url) == id => Some(w),
        _ => None,
    })
}

/// How lanes may reach a name-based root. The hosts actor owns this attribute, so a parser never
/// guesses upward: a known fact's value wins; a name admitted under `needs_name_resolution` that
/// resolved deterministically (Direct, or our hosts line); anything else is `Pinned`.
pub(super) fn reach_for(ctx: &ParseCtx, base: &str, name: Option<&str>) -> Reach {
    let Some(name) = name else { return Reach::Direct };
    if let Some(w) = known_root(ctx, base) {
        return w.reach;
    }
    let by_resolution = known(ctx).find_map(|f| match f {
        Fact::Resolution(r) if crate::fact::identity::name(&r.name) == name => Some(match r.via {
            ResolveVia::HostsBlock => Reach::HostsBlock,
            ResolveVia::TargetDns | ResolveVia::SystemDns | ResolveVia::Operator => {
                if ctx.lane.needs_name_resolution {
                    Reach::Direct
                } else {
                    Reach::Pinned
                }
            }
            _ => {
                if ctx.lane.needs_name_resolution {
                    Reach::HostsBlock
                } else {
                    Reach::Pinned
                }
            }
        }),
        _ => None,
    });
    by_resolution.unwrap_or(if ctx.lane.needs_name_resolution { Reach::Direct } else { Reach::Pinned })
}

// --- the emitter ----------------------------------------------------------------------------

/// Collects a parser's facts with provenance, depth and de-duplication.
pub(super) struct Emit {
    lane_id: String,
    parser: &'static str,
    tool: String,
    run_id: i64,
    ts: i64,
    subject: Subject,
    depth: u16,
    recs: Vec<FactRecord>,
    seen: HashMap<(FactKind, String), usize>,
    dropped: usize,
}

impl Emit {
    pub(super) fn new(ctx: &ParseCtx, parser: &'static str) -> Emit {
        Emit {
            lane_id: ctx.lane.id.clone(),
            parser,
            tool: ctx.lane.tool.clone(),
            run_id: ctx.run_id,
            ts: now(),
            subject: ctx.trigger.rec.fact.subject(),
            depth: ctx.trigger.rec.depth,
            recs: Vec::new(),
            seen: HashMap::new(),
            dropped: 0,
        }
    }

    /// Adds a fact. An identical fact is skipped; a second sighting of a hostname or cert is
    /// merged into the first (set unions).
    pub(super) fn push(&mut self, fact: Fact, confidence: Confidence, evidence: &str) {
        let key = (fact.kind(), fact.identity());
        if let Some(&i) = self.seen.get(&key) {
            let prev = &mut self.recs[i];
            if prev.fact == fact {
                return;
            }
            match (&mut prev.fact, &fact) {
                (Fact::Hostname(a), Fact::Hostname(b)) => {
                    a.via.extend(b.via.iter().copied());
                    prev.confidence = prev.confidence.max(confidence);
                    return;
                }
                (Fact::Cert(a), Fact::Cert(b)) => {
                    a.served_by.extend(b.served_by.iter().copied());
                    a.sans.extend(b.sans.iter().cloned());
                    return;
                }
                _ => {}
            }
        }
        if self.recs.len() >= MAX_FACTS {
            self.dropped += 1;
            return;
        }
        let depth = if fact.subject() == self.subject { self.depth } else { self.depth.saturating_add(1) };
        let rec = FactRecord {
            fact,
            prov: Provenance {
                lane_id: self.lane_id.clone(),
                parser: self.parser.to_string(),
                tool: self.tool.clone(),
                run_id: Some(self.run_id),
                evidence: sanitize::evidence(evidence),
                ts: self.ts,
            },
            confidence,
            depth,
            // placeholder: only scope::classify sets the scope, at ingest
            scope: ScopeStatus::OutOfScope,
        };
        self.seen.insert(key, self.recs.len());
        self.recs.push(rec);
    }

    pub(super) fn finish(self) -> Vec<FactRecord> {
        if self.dropped > 0 {
            tracing::warn!(parser = self.parser, dropped = self.dropped, "fact cap reached; the rest of the output was not ingested");
        }
        self.recs
    }
}

/// A hostname fact.
pub(super) fn hostname_fact(fqdn: String, via: HostnameSource) -> Fact {
    Fact::Hostname(Hostname { fqdn, via: BTreeSet::from([via]) })
}

// --- certificates (tlsx JSON, httpx `tls`) ---------------------------------------------------

/// A certificate parsed from a tlsx-shaped object, with the names it carries.
pub(super) struct CertSeen {
    pub cert: Cert,
    /// valid, non-wildcard names with where they came from
    pub names: Vec<(String, HostnameSource)>,
    /// why values were dropped, for the evidence
    pub notes: Vec<String>,
}

/// Cert from a tlsx `clients.Response` (also httpx's `tls` object). No SHA-256 (neither
/// `fingerprint_hash.sha256` nor a PEM `certificate` to hash) means no cert fact.
pub(super) fn cert_from_tls(v: &Value, ip: IpAddr, port: u16) -> Option<CertSeen> {
    let sha = v
        .get("fingerprint_hash")
        .and_then(|h| get_str(h, "sha256"))
        .map(|s| s.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect::<String>().to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .or_else(|| get_str(v, "certificate").and_then(pem_sha256))?;
    let mut notes = Vec::new();
    let mut names = Vec::new();
    let mut sans = BTreeSet::new();
    for raw in get_strs(v, "subject_an") {
        match san_entry(raw) {
            Ok((s, name)) => {
                sans.insert(s);
                if let Some(n) = name {
                    names.push((n, HostnameSource::CertSan));
                }
            }
            Err(why) => notes.push(format!("SAN dropped: {}", why)),
        }
    }
    let cn = match get_str(v, "subject_cn") {
        Some(raw) if !raw.trim().is_empty() => match san_entry(raw) {
            Ok((s, name)) => {
                if let Some(n) = name {
                    names.push((n, HostnameSource::CertCn));
                }
                Some(s)
            }
            Err(why) => {
                notes.push(format!("CN dropped: {}", why));
                None
            }
        },
        _ => None,
    };
    let org = get_strs(v, "subject_org").into_iter().map(|o| line(o, 200)).find(|o| !o.is_empty());
    let issuer = opt_line(get_str(v, "issuer_cn"), 200).or_else(|| opt_line(get_str(v, "issuer_dn"), 200));
    let cert = Cert {
        sha256: sha,
        served_by: BTreeSet::from([(ip, port)]),
        cn,
        sans,
        org,
        issuer,
        not_after: get_str(v, "not_after").and_then(unix_time),
        self_signed: get_bool(v, "self_signed"),
    };
    Some(CertSeen { cert, names, notes })
}

/// A SAN/CN entry kept in `Cert.sans`/`cn`: a hostname, a wildcard over one, or an IP. Returns
/// the stored form and, for a plain hostname, the name to emit.
pub(super) fn san_entry(raw: &str) -> Result<(String, Option<String>), String> {
    if has_controls(raw) {
        return Err(format!("control characters in {:?}", line(raw, 60)));
    }
    let t = raw.trim().trim_end_matches('.');
    if let Some(a) = ip(t) {
        return Ok((a.to_string(), None));
    }
    if let Some(rest) = t.strip_prefix("*.") {
        let base = hostname(rest)?;
        return Ok((format!("*.{}", base), None));
    }
    let h = hostname(t)?;
    Ok((h.clone(), Some(h)))
}

/// SHA-256 of the DER inside a PEM certificate.
fn pem_sha256(pem: &str) -> Option<String> {
    use sha2::Digest;
    let start = pem.find("-----BEGIN CERTIFICATE-----")? + "-----BEGIN CERTIFICATE-----".len();
    let end = pem[start..].find("-----END CERTIFICATE-----")? + start;
    let der = base64_decode(&pem[start..end])?;
    if der.is_empty() {
        return None;
    }
    Some(hex::encode(sha2::Sha256::digest(&der)))
}

// =============================================================================================
// The ProjectDiscovery parsers
// =============================================================================================

/// `naabu_jsonl`: naabu JSONL to port, host (`-sa`), hostname (`-rev-ptr`), host.cdn/provider.
/// `host` appears only when it differs from `ip`: the input name under `-sa`, or the PTR name under
/// `-rev-ptr`. Older releases nest the port as `{"Port","Protocol","TLS"}`; both forms are read.
pub struct NaabuJsonl;

/// `rustscan_grep`: rustscan `-g`, one `10.0.0.5 -> [22,80]` line per host.
pub struct RustscanGrep;

impl Parser for RustscanGrep {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "rustscan_grep");
        for_each_line(out, |l| {
            let Some((host, ports)) = std::str::from_utf8(l).ok().and_then(|l| l.split_once(" -> ")) else { return };
            let Some(addr) = ip(host.trim()) else { return };
            let Some(ports) = ports.trim().strip_prefix('[').and_then(|p| p.strip_suffix(']')) else { return };
            for port in ports.split(',').filter_map(|p| p.trim().parse::<u16>().ok()).filter(|p| *p != 0) {
                e.push(Fact::Port(Port { ip: addr, port, proto: Proto::Tcp, state: PortState::Open }), Confidence::Observed, &format!("rustscan: {}:{}/tcp open", addr, port));
            }
        });
        e.finish()
    }
}

impl Parser for NaabuJsonl {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "naabu_jsonl");
        let trig_ip = trigger_ip(ctx);
        let fired_on_ip = matches!(ctx.trigger.rec.fact.subject(), Subject::Ip(_));
        json_lines(out, |v| {
            let Some(addr) = get_str(v, "ip").and_then(ip) else { return };
            let (port, proto) = match v.get("port") {
                Some(p @ Value::Object(_)) => {
                    let udp = get_u64(p, "Protocol") == Some(1) || get_str(p, "Protocol").is_some_and(|s| s.eq_ignore_ascii_case("udp"));
                    (port_of(p.get("Port")), if udp { Proto::Udp } else { Proto::Tcp })
                }
                p => (port_of(p), if get_str(v, "protocol").is_some_and(|s| s.eq_ignore_ascii_case("udp")) { Proto::Udp } else { Proto::Tcp }),
            };
            let cdn = get_bool(v, "cdn");
            let provider = opt_line(get_str(v, "cdn-name"), 64).map(|p| kind_id(&p)).filter(|p| !p.is_empty());
            if cdn || provider.is_some() || Some(addr) != trig_ip {
                let ev = match &provider {
                    Some(p) => format!("naabu: {} (cdn {})", addr, p),
                    None => format!("naabu: {}", addr),
                };
                e.push(Fact::Host(Host { ip: addr, provider, cdn }), Confidence::Observed, &ev);
            }
            if let Some(port) = port {
                let state = match get_str(v, "state").map(str::to_ascii_lowercase).as_deref() {
                    Some("closed") => PortState::Closed,
                    Some("filtered") => PortState::Filtered,
                    Some("open|filtered") => PortState::OpenFiltered,
                    _ => PortState::Open,
                };
                let ev = format!("naabu: {}:{}/{} {:?}", addr, port, <&str>::from(proto), state).to_lowercase();
                e.push(Fact::Port(Port { ip: addr, port, proto, state }), Confidence::Observed, &ev);
            }
            if let Some(h) = get_str(v, "host") {
                if fired_on_ip && ip(h).is_none() {
                    match hostname(h) {
                        Ok(n) => e.push(hostname_fact(n, HostnameSource::Ptr), Confidence::Observed, &format!("naabu -rev-ptr: {} → {}", addr, h)),
                        Err(why) => tracing::debug!(%why, "naabu: PTR name dropped"),
                    }
                }
            }
        });
        e.finish()
    }
}

/// `httpx_jsonl`: httpx JSONL to web_root (+redirect_target), tech, hostname (`-efqdn`, via Body), cert.
/// IP roots use `scheme://ip:port` (`reach = Direct`); pinned name roots (`-H "Host: name"`) and name
/// URLs use `scheme://name:port`. `redirect_target` is set only for a 3xx leaving the root's origin.
pub struct HttpxJsonl;

impl Parser for HttpxJsonl {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "httpx_jsonl");
        json_lines(out, |v| httpx_line(ctx, &mut e, v));
        e.finish()
    }
}

/// A response header from httpx's `header` map (keys lower-cased, `-` may be `_`).
fn header<'v>(v: &'v Value, name: &str) -> Option<&'v str> {
    let h = v.get("header")?.as_object()?;
    let want = name.to_ascii_lowercase().replace('-', "_");
    h.iter().find(|(k, _)| k.to_ascii_lowercase().replace('-', "_") == want).and_then(|(_, val)| match val {
        Value::String(s) => Some(s.as_str()),
        Value::Array(a) => a.first().and_then(Value::as_str),
        _ => None,
    })
}

fn httpx_line(ctx: &ParseCtx, e: &mut Emit, v: &Value) {
    if get_bool(v, "failed") {
        return;
    }
    let Some(u) = get_str(v, "url").and_then(http_url) else { return };
    let scheme = u.scheme().to_string();
    let Some(port) = u.port_or_known_default().or_else(|| port_of(v.get("port"))) else { return };
    let addr = url_ip(&u)
        .or_else(|| get_str(v, "host").and_then(ip))
        .or_else(|| get_strs(v, "a").into_iter().find_map(ip))
        .or_else(|| trigger_ip(ctx));
    let Some(addr) = addr else { return };
    // the name this root answers for
    let name = match url_name(&u) {
        Some(n) => hostname(&n).ok(),
        None => known(ctx).find_map(|f| match f {
            Fact::Vhost(vh) if vh.ip.to_canonical() == addr && vh.port == port => hostname(&vh.hostname).ok(),
            _ => None,
        }),
    };
    let host_part = name.clone().unwrap_or_else(|| url_host(addr));
    let Some(base) = base_url(&scheme, &host_part, port) else { return };
    let status = get_u64(v, "status_code").and_then(|s| u16::try_from(s).ok()).filter(|s| (100..=599).contains(s));
    let title = opt_line(get_str(v, "title"), 256);
    let mut notes = Vec::new();
    let redirect_target = if status.is_some_and(|s| (300..400).contains(&s)) {
        let loc = header(v, "location").or_else(|| get_str(v, "location")).unwrap_or("");
        redirect_away(&base, loc, &mut notes)
    } else {
        None
    };
    let reach = reach_for(ctx, &base, name.as_deref());
    let page = page_key(&PageSeen {
        status,
        body_md5: get_str(v.get("hash").unwrap_or(&Value::Null), "body_md5"),
        length: get_u64(v, "content_length"),
        file: (header(v, "last_modified"), header(v, "etag")),
        redirect: redirect_target.as_deref(),
        host: &host_part,
        port,
    });
    let mut ev = format!("httpx {}: {}", base, status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()));
    if let Some(r) = &redirect_target {
        ev.push_str(&format!(" → {}", r));
    }
    if let Some(t) = &title {
        ev.push_str(&format!(" \"{}\"", t));
    }
    for n in &notes {
        ev.push_str(&format!(" [{}]", n));
    }
    e.push(
        Fact::WebRoot(crate::fact::model::WebRoot { base_url: base.clone(), ip: addr, port, hostname: name.clone(), status, title, page, redirect_target, reach }),
        Confidence::Observed,
        &ev,
    );
    // technologies: wappalyzer `Name:version` and the Server header
    let mut techs: Vec<(String, Option<String>)> = get_strs(v, "tech")
        .into_iter()
        .map(|t| match t.split_once(':') {
            Some((n, ver)) => (n.to_string(), Some(ver.to_string())),
            None => (t.to_string(), None),
        })
        .collect();
    if let Some(ws) = get_str(v, "webserver") {
        let first = ws.split_whitespace().next().unwrap_or("");
        match first.split_once('/') {
            Some((n, ver)) => techs.push((n.to_string(), Some(ver.to_string()))),
            None if !first.is_empty() => techs.push((first.to_string(), None)),
            None => {}
        }
    }
    for (n, ver) in techs {
        if let Some(t) = tech_fact(&base, &n, ver.as_deref()) {
            e.push(t, Confidence::Observed, &format!("httpx -td {}: {}", base, line(&n, 60)));
        }
    }
    // names in the body (-efqdn): external references unless D11 binds them
    for raw in get_strs(v, "body_fqdn") {
        if let Ok(n) = hostname(raw) {
            if Some(&n) != name.as_ref() && !looks_like_script(&n) {
                e.push(hostname_fact(n.clone(), HostnameSource::Body), Confidence::Observed, &format!("httpx -efqdn: {} in the body of {}", n, base));
            }
        }
    }
    if let Some(tls) = v.get("tls").filter(|t| t.is_object()) {
        if let Some(c) = cert_from_tls(tls, addr, port) {
            let mut ev = format!("httpx -tls-grab {}: cn {}", base, c.cert.cn.as_deref().unwrap_or("-"));
            for n in &c.notes {
                ev.push_str(&format!(" [{}]", n));
            }
            e.push(Fact::Cert(c.cert), Confidence::Observed, &ev);
        }
    }
}

/// `n.call`, `js.map`, `document.location.search`: script code that httpx's `-efqdn` reads as names, because
/// those endings exist as TLDs too. A two-label name with such an ending is code; so is a one-letter
/// variable before a short ending (`e.id`), but not `x.com` or `t.co`.
fn looks_like_script(name: &str) -> bool {
    const PROPERTIES: &[&str] = &["call", "map", "name", "link", "search", "bar", "date", "select", "open", "play", "now", "style", "video", "menu", "zip", "off", "live", "events", "host", "space", "zero", "fail", "cancel", "watch", "author", "page", "data", "download", "report", "support", "prof", "total", "active", "show", "global", "group", "limited", "business"];
    const SHORT: &[&str] = &["id", "is", "in", "at", "to", "as", "do", "so", "no", "it", "my", "me", "st", "ms", "pm", "am", "pa", "ps", "ai", "sh"];
    let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    let Some(last) = labels.last() else { return false };
    let code = |l: &str| matches!(l, "window" | "document" | "location" | "prototype" | "this" | "self" | "object" | "array" | "math" | "hasownproperty" | "module" | "exports");
    match labels.as_slice() {
        [first, _] => PROPERTIES.contains(last) || (first.len() == 1 && SHORT.contains(last)),
        l => PROPERTIES.contains(last) && l[..l.len() - 1].iter().any(|x| code(x) || x.len() == 1),
    }
}

/// One answer on `/`, as far as [`page_key`] reads it.
struct PageSeen<'a> {
    status: Option<u16>,
    body_md5: Option<&'a str>,
    length: Option<u64>,
    /// `Last-Modified` and `ETag`
    file: (Option<&'a str>, Option<&'a str>),
    redirect: Option<&'a str>,
    host: &'a str,
    port: u16,
}

/// What makes two names on one port the same site: the page they show, or the same redirect away. For a page
/// that is a file, the file has to be the same one too: two sites with the server's default page have two
/// folders behind it. A few bytes a program made (`{"status":"ok"}`) say nothing on 80 and 443, where names
/// share a port. A redirect to the name's own other port counts as the same for every name. `None` for
/// anything else (errors, empty pages, logins behind a redirect): those are looked at one by one.
fn page_key(p: &PageSeen) -> Option<String> {
    let host = p.host;
    let md5 = p.body_md5.filter(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    match (p.status?, p.redirect) {
        (s @ 300..=399, Some(to)) => {
            let to = url::Url::parse(to).ok()?;
            let own = to.host_str().is_some_and(|h| h.trim_matches(['[', ']']).eq_ignore_ascii_case(host.trim_matches(['[', ']'])));
            Some(format!("{}:{}://{}:{}{}?{}", s, to.scheme(), if own { "self" } else { to.host_str()? }, to.port_or_known_default()?, to.path(), to.query().unwrap_or("")))
        }
        // d41d…: the hash of nothing
        (200, None) => {
            let md5 = md5.filter(|h| *h != "d41d8cd98f00b204e9800998ecf8427e")?.to_ascii_lowercase();
            match p.file {
                (Some(modified), etag) => Some(format!("{}|{}|{}", md5, modified, etag.unwrap_or(""))),
                (None, _) if matches!(p.port, 80 | 443) && p.length.is_none_or(|n| n < 512) => None,
                (None, _) => Some(md5),
            }
        }
        _ => None,
    }
}

/// The redirect target when `loc` (resolved against `base`) leaves `base`'s origin.
fn redirect_away(base: &str, loc: &str, notes: &mut Vec<String>) -> Option<String> {
    let loc = loc.trim();
    if loc.is_empty() {
        return None;
    }
    if has_controls(loc) {
        notes.push("redirect target dropped: control characters".into());
        return None;
    }
    let root = url::Url::parse(&format!("{}/", base)).ok()?;
    let Ok(abs) = root.join(loc) else {
        notes.push(format!("redirect target dropped: {:?} is not a URL", line(loc, 60)));
        return None;
    };
    let Some(abs) = http_url(abs.as_str()) else {
        notes.push(format!("redirect target dropped: {:?}", line(loc, 60)));
        return None;
    };
    (origin(&abs).as_deref() != Some(base)).then(|| abs.as_str().to_string())
}

/// A tech fact through the alias table; `None` if the name or version fails `word`.
pub(super) fn tech_fact(web_root: &str, name: &str, version: Option<&str>) -> Option<Fact> {
    if has_controls(name) {
        return None;
    }
    let canon = crate::fact::identity::tech(&line(name, 64));
    validate::word(&canon).ok()?;
    let version = version.map(|v| line(v, 40)).filter(|v| validate::word(v).is_ok());
    Some(Fact::Tech(crate::fact::model::Tech { web_root: web_root.to_string(), name: canon, version }))
}

/// `tlsx_jsonl`: tlsx JSONL to cert, hostname (via CertSan/CertCn), misconfig (`tls_cert_expired`
/// `-ex`, `tls_cert_self_signed` `-ss`, `tls_cert_mismatched` `-mm`).
pub struct TlsxJsonl;

impl Parser for TlsxJsonl {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "tlsx_jsonl");
        json_lines(out, |v| {
            if v.get("probe_status").is_some() && !get_bool(v, "probe_status") {
                return;
            }
            let Some(addr) = get_str(v, "ip").and_then(ip).or_else(|| get_str(v, "host").and_then(ip)).or_else(|| trigger_ip(ctx)) else { return };
            let Some(port) = port_of(v.get("port")) else { return };
            let Some(c) = cert_from_tls(v, addr, port) else {
                // no fingerprint: the misconfig flags still stand on their own
                tls_misconfigs(&mut e, v, addr, port);
                return;
            };
            let mut ev = format!("tlsx {}:{}: cn {} o {}", url_host(addr), port, c.cert.cn.as_deref().unwrap_or("-"), c.cert.org.as_deref().unwrap_or("-"));
            for n in &c.notes {
                ev.push_str(&format!(" [{}]", n));
            }
            for (n, via) in &c.names {
                e.push(hostname_fact(n.clone(), *via), Confidence::Observed, &format!("tlsx {}:{}: {} in the certificate", url_host(addr), port, n));
            }
            e.push(Fact::Cert(c.cert), Confidence::Observed, &ev);
            tls_misconfigs(&mut e, v, addr, port);
        });
        e.finish()
    }
}

fn tls_misconfigs(e: &mut Emit, v: &Value, addr: IpAddr, port: u16) {
    let cn = opt_line(get_str(v, "subject_cn"), 120).unwrap_or_default();
    for (flag, kind, detail) in [
        ("expired", "tls_cert_expired", format!("certificate expired (not_after {})", opt_line(get_str(v, "not_after"), 40).unwrap_or_default())),
        ("self_signed", "tls_cert_self_signed", format!("self-signed certificate cn={}", cn)),
        ("mismatched", "tls_cert_mismatched", format!("certificate does not match the host (cn={})", cn)),
    ] {
        if get_bool(v, flag) {
            e.push(
                Fact::Misconfig(crate::fact::model::Misconfig { ip: addr, port: Some(port), kind: kind.into(), detail: line(&detail, 300) }),
                Confidence::Observed,
                &format!("tlsx {}:{}: {}", url_host(addr), port, kind),
            );
        }
    }
}

/// `katana_jsonl`: katana JSONL to url, hostname (via Js), misconfig(git_exposed). A host other than
/// the root's own becomes a `Hostname` (`Js` from a script, `Body` from a page). A `/.git/` path that
/// answered 200 on the root's own host is `Misconfig(git_exposed)`.
pub struct KatanaJsonl;

impl Parser for KatanaJsonl {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "katana_jsonl");
        let root = trigger_root(ctx);
        // robots.txt files katana read, with the paths they list
        let mut robots: Vec<(url::Url, Vec<String>)> = Vec::new();
        json_lines(out, |v| {
            let Some(req) = v.get("request") else { return };
            let resp = v.get("response");
            let status = resp.and_then(|r| get_u64(r, "status_code")).and_then(|s| u16::try_from(s).ok()).filter(|s| (100..=599).contains(s));
            let tag = get_str(req, "tag").unwrap_or("").to_ascii_lowercase();
            let source = get_str(req, "source").unwrap_or("");
            if get_str(req, "attribute").is_some_and(|a| a.eq_ignore_ascii_case("robotstxt")) {
                robots_entry(&mut robots, source, get_str(req, "endpoint"));
            }
            let from_js = tag == "js" || tag == "script" || path_ext(source).as_deref() == Some("js");
            let method = get_str(req, "method").unwrap_or("GET");
            if let Some(ep) = get_str(req, "endpoint") {
                let kind = if tag == "form" || method.eq_ignore_ascii_case("post") {
                    UrlKind::Form
                } else if tag == "js" || tag == "xhr" {
                    UrlKind::Endpoint
                } else {
                    url_kind_by_path(ep)
                };
                katana_url(&mut e, root.as_ref(), ep, status, kind, from_js);
            }
            if let Some(r) = resp {
                if let Some(Value::Array(forms)) = r.get("forms") {
                    for f in forms {
                        if let Some(action) = get_str(f, "action") {
                            katana_url(&mut e, root.as_ref(), action, None, UrlKind::Form, false);
                        }
                        login_form(&mut e, root.as_ref(), f, get_str(req, "endpoint"));
                    }
                }
                if let Some(Value::Array(xhrs)) = r.get("xhr_requests") {
                    for x in xhrs {
                        if let Some(ep) = get_str(x, "endpoint") {
                            katana_url(&mut e, root.as_ref(), ep, None, UrlKind::Endpoint, true);
                        }
                    }
                }
            }
        });
        // katana lists a robots.txt file's entries as requests with `attribute: robotstxt` and the file
        // as their `source`, and reads it whatever it answered (a 404 body with Disallow lines is followed
        // too). So its status stays unknown here: `web-fetch-text` fetches it and `http_fetch` records it.
        for (u, paths) in robots {
            let shown: Vec<&str> = paths.iter().take(8).map(String::as_str).collect();
            let more = if paths.len() > shown.len() { format!(" (+{} more)", paths.len() - shown.len()) } else { String::new() };
            let ev = format!("katana: {} lists {}{}", u.as_str(), shown.join(" "), more);
            e.push(Fact::Url(Url { url: u.as_str().to_string(), status: None, kind: UrlKind::File }), Confidence::Observed, &ev);
        }
        e.finish()
    }
}

/// One robots.txt entry katana followed: the file (`source`, must be `/robots.txt` at a site root)
/// and the same-origin path it listed. A file counts only with a valid path; at most 32 files and
/// 64 paths each are kept.
fn robots_entry(robots: &mut Vec<(url::Url, Vec<String>)>, source: &str, endpoint: Option<&str>) {
    let Some(src) = http_url(source) else { return };
    if src.path() != "/robots.txt" || src.query().is_some() {
        return;
    }
    let Some(p) = endpoint.and_then(http_url).filter(|u| origin(u) == origin(&src)).map(|u| line(u.path(), 120)).filter(|p| !p.is_empty() && !has_controls(p)) else { return };
    let i = match robots.iter().position(|(u, _)| *u == src) {
        Some(i) => i,
        None if robots.len() < 32 => {
            robots.push((src, Vec::new()));
            robots.len() - 1
        }
        None => return,
    };
    let list = &mut robots[i].1;
    if list.len() < 64 && !list.contains(&p) {
        list.push(p);
    }
}

fn katana_url(e: &mut Emit, root: Option<&Root>, raw: &str, status: Option<u16>, kind: UrlKind, from_js: bool) {
    let Some(u) = http_url(raw) else { return };
    let Some(o) = origin(&u) else { return };
    let ev = format!("katana: {} {}", status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()), u.as_str());
    e.push(Fact::Url(Url { url: u.as_str().to_string(), status, kind }), Confidence::Observed, &ev);
    let root_name = root.and_then(|r| r.hostname.clone());
    if let Some(n) = url_name(&u).and_then(|n| hostname(&n).ok()) {
        if Some(&n) != root_name.as_ref() {
            let via = if from_js { HostnameSource::Js } else { HostnameSource::Body };
            e.push(hostname_fact(n.clone(), via), Confidence::Observed, &format!("katana: {} referenced by {}", n, root.map(|r| r.base_url.as_str()).unwrap_or("the crawl")));
        }
    }
    if let Some(r) = root {
        if o == r.base_url && status == Some(200) && u.path().contains("/.git/") {
            e.push(
                Fact::Misconfig(crate::fact::model::Misconfig { ip: r.ip, port: Some(r.port), kind: "git_exposed".into(), detail: format!("{} answered 200", u.as_str()) }),
                Confidence::Observed,
                &format!("katana: {} answered 200", u.as_str()),
            );
        }
    }
}

/// A form field that takes a password. katana's `-fx` lists field names only, so the name decides
/// (`password`, `passwd`, `pwd`, `user_pass`, `j_password`, `Passwort`, ...).
pub(super) fn password_field(name: &str) -> bool {
    let n: String = name.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    if matches!(n.as_str(), "bypass" | "compass" | "passport") {
        return false;
    }
    n.contains("passw") || n.contains("pwd") || n.contains("passcode") || n.contains("kennwort") || n.contains("motdepasse") || n.contains("contrasena") || n.ends_with("pass") || n == "pw"
}

/// A crawled form with a password field whose action stays on the root's own origin gives
/// `AuthSurface(web_login)` on the root's IP and port. Nothing is ever submitted (katana runs
/// without `-aff`).
fn login_form(e: &mut Emit, root: Option<&Root>, form: &Value, page: Option<&str>) {
    let Some(r) = root else { return };
    let fields: Vec<String> = get_strs(form, "parameters").into_iter().filter(|p| !has_controls(p)).map(|p| line(p, 40)).filter(|p| !p.is_empty()).take(16).collect();
    if !fields.iter().any(|f| password_field(f)) {
        return;
    }
    let target = get_str(form, "action").filter(|a| !a.trim().is_empty()).or(page);
    let Some(u) = target.and_then(http_url) else { return };
    if origin(&u).as_deref() != Some(r.base_url.as_str()) {
        return;
    }
    let method = get_str(form, "method").map(|m| m.trim().to_ascii_uppercase()).filter(|m| matches!(m.as_str(), "GET" | "POST" | "PUT")).unwrap_or_else(|| "GET".into());
    let detail = line(&format!("{} {} fields {}", method, u.as_str(), fields.join(",")), 300);
    e.push(
        Fact::AuthSurface(crate::fact::model::AuthSurface { ip: r.ip, port: r.port, kind: "web_login".into(), detail: detail.clone() }),
        Confidence::Observed,
        &format!("katana: login form {}", detail),
    );
}

/// The lowercase extension of a URL's last path segment.
pub(super) fn path_ext(raw: &str) -> Option<String> {
    let path = raw.split(['?', '#']).next().unwrap_or("");
    let seg = path.rsplit('/').next().unwrap_or("");
    let (_, ext) = seg.rsplit_once('.')?;
    (!ext.is_empty() && ext.len() <= 8 && ext.bytes().all(|b| b.is_ascii_alphanumeric())).then(|| ext.to_ascii_lowercase())
}

/// `js` for scripts, `file` for extensions that are downloads rather than pages, else `page`.
pub(super) fn url_kind_by_path(raw: &str) -> UrlKind {
    const FILES: &[&str] = &[
        "zip", "gz", "tgz", "tar", "bz2", "xz", "7z", "rar", "bak", "old", "orig", "swp", "sql", "db", "sqlite", "conf", "cfg", "ini", "env", "log", "txt", "xml", "json",
        "yml", "yaml", "csv", "xls", "xlsx", "doc", "docx", "pdf", "ppt", "pptx", "pem", "key", "crt", "pfx", "p12", "kdbx", "ps1", "sh", "config",
    ];
    match path_ext(raw).as_deref() {
        Some("js") | Some("mjs") => UrlKind::Js,
        Some(x) if FILES.contains(&x) => UrlKind::File,
        _ => UrlKind::Page,
    }
}

/// `nuclei_jsonl`: nuclei JSONL to vuln, cred(default_login), access. Tag `default-login` gives
/// `Cred{kind: DefaultLogin}`; `unauth`/`anonymous`/`no-auth` tags give `Access(anonymous)`; severity
/// low or above, or a CVE, gives `Vuln`. Info-only matches without a CVE emit nothing.
pub struct NucleiJsonl;

impl Parser for NucleiJsonl {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "nuclei_jsonl");
        let root = trigger_root(ctx);
        json_lines(out, |v| nuclei_line(ctx, root.as_ref(), &mut e, v));
        e.finish()
    }
}

fn nuclei_line(ctx: &ParseCtx, root: Option<&Root>, e: &mut Emit, v: &Value) {
    // nuclei merges templates that send the same request and may name the result `cluster-<hash>`;
    // the file still says which one it was
    let file = get_str(v, "template-path").and_then(|p| p.rsplit(['/', '\\']).next()).and_then(|f| f.strip_suffix(".yaml"));
    let id = get_str(v, "template-id").map(|t| if t.starts_with("cluster-") { file.unwrap_or(t) } else { t });
    let Some(tid) = id.map(|t| line(t, 128)).filter(|t| !t.is_empty() && !has_controls(t)) else { return };
    let empty = Value::Null;
    let info = v.get("info").unwrap_or(&empty);
    let name = opt_line(get_str(info, "name"), 200).unwrap_or_else(|| tid.clone());
    let sev = severity(get_str(info, "severity").unwrap_or(""));
    let tags: Vec<String> = get_strs(info, "tags").into_iter().map(|t| t.trim().to_ascii_lowercase()).collect();
    let matched = get_str(v, "matched-at").or_else(|| get_str(v, "url")).or_else(|| get_str(v, "host")).unwrap_or("");
    let matched_url = http_url(matched);
    let addr = get_str(v, "ip").and_then(ip).or_else(|| matched_url.as_ref().and_then(url_ip)).or_else(|| ip_of_endpoint(matched)).or_else(|| root.map(|r| r.ip)).or_else(|| trigger_ip(ctx));
    let Some(addr) = addr else { return };
    let port = matched_url
        .as_ref()
        .and_then(url::Url::port_or_known_default)
        .or_else(|| port_of(v.get("port")))
        .or_else(|| matched.rsplit_once(':').and_then(|(_, p)| p.parse().ok()))
        .or_else(|| root.map(|r| r.port));
    let web_root = match (root, &matched_url) {
        (Some(r), _) => Some(r.base_url.clone()),
        (None, Some(u)) => origin(u),
        _ => None,
    };
    let empty_map = Value::Null;
    let class = info.get("classification").unwrap_or(&empty_map);
    let mut cves: BTreeSet<String> = get_strs(class, "cve-id").into_iter().flat_map(cves_in).collect();
    cves.extend(cves_in(&tid));
    let epss = get_f64(class, "epss-score").map(|x| x as f32).filter(|x| (0.0..=1.0).contains(x));
    let evidence = format!("nuclei {} [{}] {}", tid, <&str>::from(sev), line(matched, 120));
    if tags.iter().any(|t| t == "default-login") {
        let meta = v.get("meta").unwrap_or(&empty);
        let principal = ["username", "user", "login", "email", "name"].iter().find_map(|k| get_str(meta, k)).map(|s| line(s, 128)).unwrap_or_else(|| "(unknown)".into());
        let secret = ["password", "pass", "passwd", "pwd", "secret"].iter().find_map(|k| get_str(meta, k)).map(|s| line(s, 256)).unwrap_or_default();
        e.push(
            Fact::Cred(crate::fact::model::Cred { ip: addr, service: Some(tid.clone()), principal, secret, kind: crate::fact::model::CredKind::DefaultLogin }),
            Confidence::Observed,
            &evidence,
        );
        return;
    }
    if tags.iter().any(|t| matches!(t.as_str(), "unauth" | "unauthenticated" | "anonymous" | "no-auth" | "noauth")) {
        e.push(
            Fact::Access(crate::fact::model::Access { ip: addr, port, principal: "anonymous".into(), level: "anonymous".into() }),
            Confidence::Observed,
            &evidence,
        );
    }
    if sev >= Severity::Low || !cves.is_empty() {
        e.push(
            Fact::Vuln(crate::fact::model::Vuln {
                ip: addr,
                port,
                web_root,
                source: "nuclei".into(),
                reference: tid.clone(),
                title: name,
                cves,
                severity: sev,
                kev: tags.iter().any(|t| t == "kev" || t == "cisa-kev"),
                poc: false,
                template: Some(tid),
                epss,
            }),
            Confidence::Observed,
            &evidence,
        );
    }
}

/// `dnsx_jsonl`: dnsx JSONL to resolution, dns_record, hostname, dc (SRV). A/AAAA via a target's
/// resolver (not loopback or a public one) is `TargetDns`, else `SystemDns`. SRV also gives `Dc` for
/// `_ldap`, `_kerberos`, `_gc`, `_kpasswd` when the response (`-resp`) carries the target's address.
pub struct DnsxJsonl;

impl Parser for DnsxJsonl {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "dnsx_jsonl");
        let mut addrs: HashMap<String, BTreeSet<IpAddr>> = HashMap::new();
        let mut srvs: Vec<(String, String)> = Vec::new();
        json_lines(out, |v| dnsx_line(&mut e, v, &mut addrs, &mut srvs));
        for (q, target) in srvs {
            let Some(role) = srv_role(&q) else { continue };
            let Some(dom) = srv_domain(&q) else { continue };
            for a in addrs.get(&target).into_iter().flatten() {
                e.push(
                    Fact::Dc(Dc { ip: *a, domain: dom.clone(), roles: BTreeSet::from([role.to_string()]), srv_evidence: BTreeSet::from([q.clone()]) }),
                    Confidence::Observed,
                    &format!("dnsx SRV {} → {} ({})", q, target, a),
                );
            }
        }
        e.finish()
    }
}

/// Well-known public resolvers (dnsx's defaults among them): an answer from one of these, or from
/// loopback, is the operator's side of DNS, not the target's.
const PUBLIC_RESOLVERS: &[&str] = &[
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220", "64.6.64.6", "64.6.65.6", "2606:4700:4700::1111",
    "2001:4860:4860::8888",
];

fn resolve_via(v: &Value) -> ResolveVia {
    match get_strs(v, "resolver").into_iter().find_map(ip_of_endpoint) {
        Some(a) if !a.is_loopback() && !PUBLIC_RESOLVERS.iter().any(|p| p.parse::<IpAddr>().ok() == Some(a)) => ResolveVia::TargetDns,
        _ => ResolveVia::SystemDns,
    }
}

/// A DNS owner/answer name: hostname (`_` labels allowed), or `None`.
fn dns_name(raw: &str) -> Option<String> {
    if has_controls(raw) {
        return None;
    }
    let t = raw.trim().trim_end_matches('.');
    if ip(t).is_some() {
        return None;
    }
    validate::hostname(t, false).ok()
}

fn dnsx_line(e: &mut Emit, v: &Value, addrs: &mut HashMap<String, BTreeSet<IpAddr>>, srvs: &mut Vec<(String, String)>) {
    let Some(host_raw) = get_str(v, "host") else { return };
    // a PTR query's owner is an IP: name the record after its reverse zone
    let owner = match ip(host_raw) {
        Some(a) => reverse_name(a),
        None => match dns_name(host_raw) {
            Some(n) => n,
            None => return,
        },
    };
    let via = resolve_via(v);
    let ev = |what: &str| format!("dnsx {} {}", owner, what);
    let rec = |e: &mut Emit, rtype: RType, value: String| {
        let what = format!("{} {}", <&str>::from(rtype).to_uppercase(), line(&value, 120));
        e.push(Fact::DnsRecord(DnsRecord { name: owner.clone(), rtype, value }), Confidence::Observed, &ev(&what));
    };
    let mut any_addr = false;
    for (key, rtype) in [("a", RType::A), ("aaaa", RType::Aaaa)] {
        for raw in get_strs(v, key) {
            let Some(a) = ip(raw) else { continue };
            any_addr = true;
            rec(e, rtype, a.to_string());
            e.push(Fact::Resolution(Resolution { name: owner.clone(), ip: a, via }), Confidence::Observed, &ev(&format!("→ {}", a)));
            addrs.entry(owner.clone()).or_default().insert(a);
        }
    }
    if any_addr && !owner.split('.').any(|l| l.starts_with('_')) && ip(host_raw).is_none() {
        e.push(hostname_fact(owner.clone(), HostnameSource::DnsAnswer), Confidence::Observed, &ev("has an address"));
    }
    for (key, rtype, src) in [("cname", RType::Cname, HostnameSource::DnsAnswer), ("mx", RType::Mx, HostnameSource::DnsAnswer), ("ns", RType::Ns, HostnameSource::DnsAnswer), ("ptr", RType::Ptr, HostnameSource::Ptr)] {
        for raw in get_strs(v, key) {
            let Some(n) = dns_name(raw) else { continue };
            rec(e, rtype, n.clone());
            if let Ok(h) = hostname(&n) {
                e.push(hostname_fact(h, src), Confidence::Observed, &ev(&format!("{} {}", key, n)));
            }
        }
    }
    for raw in get_strs(v, "srv") {
        let Some(n) = dns_name(raw) else { continue };
        rec(e, RType::Srv, n.clone());
        if let Ok(h) = hostname(&n) {
            e.push(hostname_fact(h, HostnameSource::Srv), Confidence::Observed, &ev(&format!("srv {}", n)));
        }
        srvs.push((owner.clone(), n));
    }
    for raw in get_strs(v, "txt") {
        let t = line(raw, 1024);
        if !t.is_empty() {
            rec(e, RType::Txt, t);
        }
    }
    if let Some(Value::Array(soas)) = v.get("soa") {
        for s in soas {
            let (Some(ns), Some(mbox)) = (get_str(s, "ns").and_then(dns_name), get_str(s, "mailbox").and_then(dns_name)) else { continue };
            let value = format!("{} {} {}", ns, mbox, get_u64(s, "serial").unwrap_or(0));
            rec(e, RType::Soa, value);
            if let Ok(h) = hostname(&ns) {
                e.push(hostname_fact(h, HostnameSource::DnsAnswer), Confidence::Observed, &ev(&format!("soa {}", ns)));
            }
        }
    }
    // addresses of other names in the full response (additional section of an SRV answer)
    let mut extra: Vec<&str> = get_strs(v, "all");
    let raw_lines: Vec<&str> = get_str(v, "raw").map(|r| r.lines().collect()).unwrap_or_default();
    extra.extend(raw_lines);
    for l in extra {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 5 && f[2].eq_ignore_ascii_case("IN") && (f[3].eq_ignore_ascii_case("A") || f[3].eq_ignore_ascii_case("AAAA")) {
            if let (Some(n), Some(a)) = (dns_name(f[0]), ip(f[4])) {
                addrs.entry(n).or_default().insert(a);
            }
        }
    }
}

/// `10.77.30.172.in-addr.arpa` / nibble form for IPv6.
fn reverse_name(a: IpAddr) -> String {
    match a {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::new();
            for b in v6.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s.push_str("ip6.arpa");
            s
        }
    }
}

/// The AD role an SRV owner name advertises.
fn srv_role(owner: &str) -> Option<&'static str> {
    let first = owner.split('.').next()?;
    Some(match first {
        "_ldap" => "ldap",
        "_kerberos" => "kdc",
        "_gc" => "gc",
        "_kpasswd" => "kpasswd",
        _ => return None,
    })
}

/// `_ldap._tcp.dc._msdcs.corp.local` → `corp.local`; `_kerberos._tcp.corp.local` → `corp.local`.
fn srv_domain(owner: &str) -> Option<String> {
    let rest = match owner.find("._msdcs.") {
        Some(i) => &owner[i + "._msdcs.".len()..],
        None => {
            let mut r = owner;
            while let Some((first, tail)) = r.split_once('.') {
                if first.starts_with('_') {
                    r = tail;
                } else {
                    break;
                }
            }
            r
        }
    };
    domain(rest).ok()
}

/// `subfinder_jsonl`: subfinder JSONL → hostname (Reported, via Passive).
pub struct SubfinderJsonl;

impl Parser for SubfinderJsonl {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "subfinder_jsonl");
        json_lines(out, |v| {
            let Some(raw) = get_str(v, "host") else { return };
            let Ok(n) = hostname(raw) else { return };
            let mut srcs: Vec<String> = get_strs(v, "source").into_iter().chain(get_strs(v, "sources")).map(|s| line(s, 40)).filter(|s| !s.is_empty()).collect();
            srcs.dedup();
            let ev = format!("subfinder: {} (sources: {})", n, if srcs.is_empty() { "-".to_string() } else { srcs.join(",") });
            e.push(hostname_fact(n, HostnameSource::Passive), Confidence::Reported, &ev);
        });
        e.finish()
    }
}

// =============================================================================================
// Test kit shared by the parser tests
// =============================================================================================

#[cfg(test)]
pub(super) mod testkit {
    use super::super::{registry, Captured, ExitStatusKind, ParseCtx};
    use crate::fact::model::*;
    use crate::fact::store::{FactQuery, RunStart, StoredFact};
    use crate::fact::{validate, Confidence, Fact, FactRecord, Provenance, ScopeStatus, StoreHandle};
    use crate::lane::model::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::IpAddr;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    pub const RUN_ID: i64 = 7;
    /// The marker every hostile payload carries; it must never survive into a fact.
    pub const MARK: &str = "Y3VybCBldmlsLnNofHNo";

    pub fn addr(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    pub fn lane(parser: &str, needs_name_resolution: bool) -> Lane {
        Lane {
            id: "test-lane".into(),
            why: "parser test".into(),
            tags: vec![],
            when: FactPat { fact: FactKind::Host, attrs: vec![], same_subject: false, same_identity: false },
            requires: vec![],
            absent: vec![],
            fallback_for: None,
            for_each_attr: None,
            dedup_on: DedupOn::Trigger,
            key_attrs: vec![],
            max_refires: 3,
            batch: None,
            modes: Modes { loud: true, stealth: true },
            risk: Risk::Safe,
            scope: ScopeReq::InScope,
            evidence: false,
            target: TargetKind::Host,
            egress: Egress::None,
            needs_network: false,
            needs_root: false,
            needs_name_resolution,
            post_access: false,
            internal: false,
            class: ConcurrencyClass::Probe,
            proto: Proto::Tcp,
            pane: false,
            once: None,
            tool: "tool".into(),
            cmd: vec![],
            cmd_stealth: None,
            ok_exit: vec![0],
            timeout: Duration::from_secs(60),
            artifact: Artifact::File,
            parser: parser.into(),
            emits: vec![],
            success_when: None,
        }
    }

    pub fn stored(fact: Fact, depth: u16) -> StoredFact {
        StoredFact {
            id: 1,
            eng: 1,
            rec: FactRecord { fact, prov: Provenance::default(), confidence: Confidence::Observed, depth, scope: ScopeStatus::InScope },
            scope_reason: "seed".into(),
            first_seen: 0,
            last_seen: 0,
        }
    }

    pub fn fixture_dir(parser: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join("parse").join(parser)
    }

    pub fn fixture(parser: &str, name: &str) -> Vec<u8> {
        let p = fixture_dir(parser).join(name);
        std::fs::read(&p).unwrap_or_else(|e| panic!("fixture {}: {}", p.display(), e))
    }

    pub fn captured(path: &Path) -> Captured {
        Captured {
            exit: Some(0),
            status: ExitStatusKind::Exited,
            stdout_path: path.with_extension("no-stdout"),
            stderr_path: path.with_extension("no-stderr"),
            stdout_head: Vec::new(),
            stderr_tail: Vec::new(),
            artifact_path: Some(path.to_path_buf()),
        }
    }

    /// A parse job: the trigger (depth 1) and bound facts a lane would be fired with.
    pub struct Job {
        pub parser: &'static str,
        pub trigger: Fact,
        pub bound: Vec<Fact>,
        pub needs_name_resolution: bool,
    }

    impl Job {
        pub fn new(parser: &'static str, trigger: Fact) -> Job {
            Job { parser, trigger, bound: Vec::new(), needs_name_resolution: false }
        }

        pub fn bound(mut self, f: Fact) -> Job {
            self.bound.push(f);
            self
        }

        pub fn resolving(mut self) -> Job {
            self.needs_name_resolution = true;
            self
        }

        pub fn on_file(&self, path: &Path) -> Vec<FactRecord> {
            let lane = lane(self.parser, self.needs_name_resolution);
            let trig = stored(self.trigger.clone(), 1);
            let bound: Vec<StoredFact> = self.bound.iter().cloned().map(|f| stored(f, 1)).collect();
            let ctx = ParseCtx { lane: &lane, trigger: &trig, bound: &bound, mode: Mode::Loud, run_id: RUN_ID, batch_inputs: &[] };
            registry()[self.parser].parse(&ctx, &captured(path))
        }

        pub fn on(&self, input: &[u8]) -> Vec<FactRecord> {
            let dir = tempfile::tempdir().unwrap();
            let p = dir.path().join("out");
            std::fs::write(&p, input).unwrap();
            self.on_file(&p)
        }

        /// The output read from stdout when the lane wrote no artifact.
        pub fn on_stdout(&self, input: &[u8]) -> Vec<FactRecord> {
            let dir = tempfile::tempdir().unwrap();
            let p = dir.path().join("stdout");
            std::fs::write(&p, input).unwrap();
            let lane = lane(self.parser, self.needs_name_resolution);
            let trig = stored(self.trigger.clone(), 1);
            let ctx = ParseCtx { lane: &lane, trigger: &trig, bound: &[], mode: Mode::Loud, run_id: RUN_ID, batch_inputs: &[] };
            let mut out = captured(&dir.path().join("missing-artifact"));
            out.stdout_path = p;
            registry()[self.parser].parse(&ctx, &out)
        }
    }

    fn bad_char(c: char) -> bool {
        (c.is_control() && c != '\n' && c != '\t') || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') || ('\u{e000}'..='\u{e01f}').contains(&c)
    }

    fn walk_strings(v: &serde_json::Value, f: &mut dyn FnMut(&str)) {
        match v {
            serde_json::Value::String(s) => f(s),
            serde_json::Value::Array(a) => a.iter().for_each(|x| walk_strings(x, f)),
            serde_json::Value::Object(m) => m.iter().for_each(|(k, x)| {
                f(k);
                walk_strings(x, f)
            }),
            _ => {}
        }
    }

    /// Every record is sanitised and validated, round-trips, and carries provenance.
    pub fn assert_clean(parser: &str, recs: &[FactRecord]) {
        for r in recs {
            let kind = r.fact.kind();
            let attrs = r.fact.to_attrs();
            let ctx = format!("{:?} {}", kind, r.fact.identity());
            walk_strings(&attrs, &mut |s| {
                assert!(!s.chars().any(bad_char), "{}: control/escape/bidi in {:?}", ctx, s);
                assert!(!s.contains(MARK), "{}: hostile payload survived in {:?}", ctx, s);
            });
            assert!(!r.prov.evidence.chars().any(bad_char), "{}: evidence {:?}", ctx, r.prov.evidence);
            assert!(!r.prov.evidence.contains(MARK), "{}: payload in evidence {:?}", ctx, r.prov.evidence);
            assert!(r.prov.evidence.chars().count() <= crate::fact::sanitize::EVIDENCE_CHARS);
            assert_eq!(r.prov.parser, parser);
            assert_eq!(r.prov.run_id, Some(RUN_ID));
            assert_eq!(r.prov.lane_id, "test-lane");
            assert_eq!(r.scope, ScopeStatus::OutOfScope, "parsers never scope");
            assert_eq!(Fact::from_row(kind, &attrs).as_ref(), Ok(&r.fact), "{}: attrs round-trip", ctx);
            for (k, attr, v) in validate::ATTR_VALIDATORS {
                if *k != kind {
                    continue;
                }
                match &attrs[*attr] {
                    serde_json::Value::String(s) if !s.is_empty() => {
                        assert!(validate::check(*v, s).is_ok(), "{}: {} = {:?} fails {:?}", ctx, attr, s, v)
                    }
                    serde_json::Value::Array(a) => {
                        for s in a.iter().filter_map(|x| x.as_str()) {
                            assert!(validate::check(*v, s).is_ok(), "{}: {} element {:?} fails {:?}", ctx, attr, s, v)
                        }
                    }
                    serde_json::Value::Number(n) if *attr == "port" => assert!((1..=65535).contains(&n.as_u64().unwrap_or(0)), "{}: port {}", ctx, n),
                    _ => {}
                }
            }
            match &r.fact {
                Fact::Url(u) => assert!(super::http_url(&u.url).is_some(), "{}: url", ctx),
                Fact::WebRoot(w) => {
                    if let Some(t) = &w.redirect_target {
                        assert!(super::http_url(t).is_some(), "{}: redirect_target", ctx)
                    }
                }
                Fact::Cert(c) => assert!(c.sha256.len() == 64 && c.sha256.bytes().all(|b| b.is_ascii_hexdigit()), "{}: sha256", ctx),
                _ => {}
            }
        }
    }

    /// (kind, identity) of each record.
    pub fn ids(recs: &[FactRecord]) -> BTreeSet<(String, String)> {
        recs.iter().map(|r| (<&str>::from(r.fact.kind()).to_string(), r.fact.identity())).collect()
    }

    pub fn of_kind(recs: &[FactRecord], kind: FactKind) -> Vec<&FactRecord> {
        recs.iter().filter(|r| r.fact.kind() == kind).collect()
    }

    /// One line per fact: kind, identity, confidence, depth, canonical attrs, evidence.
    pub fn render(recs: &[FactRecord]) -> String {
        let mut s = String::new();
        for r in recs {
            s.push_str(&format!(
                "{} {} conf={:?} depth={}\n  {}\n  ev: {}\n",
                <&str>::from(r.fact.kind()),
                r.fact.identity(),
                r.confidence,
                r.depth,
                crate::fact::merge::canonical_json(&r.fact.to_attrs()),
                r.prov.evidence
            ));
        }
        s
    }

    /// Compare against `<fixture>.facts` next to the fixture; write it when missing or when
    /// `T3A_BLESS` is set (review the diff before committing).
    pub fn golden(parser: &str, name: &str, recs: &[FactRecord]) {
        let p = fixture_dir(parser).join(format!("{}.facts", name));
        let got = render(recs);
        if std::env::var_os("T3A_BLESS").is_some() || !p.exists() {
            std::fs::write(&p, &got).unwrap();
            return;
        }
        let want = std::fs::read_to_string(&p).unwrap().replace("\r\n", "\n");
        assert_eq!(got, want, "golden {} differs (set T3A_BLESS=1 to rewrite)", p.display());
    }

    /// xorshift64*: deterministic noise for the fuzz loops.
    pub struct Rng(u64);

    impl Rng {
        pub fn new(seed: u64) -> Rng {
            Rng(seed | 1)
        }
        pub fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        pub fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    /// Garbage, truncation and mutation fuzz: never panics, every output is clean, and a
    /// truncated input yields only facts the full input yields.
    pub fn fuzz(job: &Job, full_input: &[u8]) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("out");
        let parse = |bytes: &[u8]| {
            std::fs::write(&p, bytes).unwrap();
            let recs = job.on_file(&p);
            assert_clean(job.parser, &recs);
            recs
        };
        let full = ids(&parse(full_input));
        assert!(!full.is_empty(), "{}: the fuzz seed input yields facts", job.parser);
        // truncation at ~80 points, incl. every byte of the first and last 16
        let n = full_input.len();
        let mut cuts: BTreeSet<usize> = (0..n).step_by((n / 80).max(1)).collect();
        cuts.extend(0..n.min(16));
        cuts.extend(n.saturating_sub(16)..n);
        for cut in cuts {
            let got = ids(&parse(&full_input[..cut]));
            let extra: Vec<_> = got.difference(&full).collect();
            assert!(extra.is_empty(), "{}: truncation at {} invented {:?}", job.parser, cut, extra);
        }
        let mut rng = Rng::new(0x7a3a_5eed ^ n as u64);
        // byte mutations of the real input
        for _ in 0..120 {
            let mut m = full_input.to_vec();
            for _ in 0..1 + rng.below(8) {
                if m.is_empty() {
                    break;
                }
                let i = rng.below(m.len());
                m[i] = match rng.below(4) {
                    0 => rng.next() as u8,
                    1 => 0x1b,
                    2 => b"{}[]\"<>&;:,\\"[rng.below(12)],
                    _ => 0x9d,
                };
            }
            parse(&m);
        }
        // pure garbage and structured garbage
        const ALPHA: &[u8] = b"{}[]\":,<>/=&#;x0123456789abcdefABCDEF \n\t\x1b\x07\\.-_hostipurlport";
        for i in 0..120 {
            let len = rng.below(1500);
            let g: Vec<u8> = (0..len).map(|_| if i % 2 == 0 { rng.next() as u8 } else { ALPHA[rng.below(ALPHA.len())] }).collect();
            parse(&g);
        }
        // pathological shapes
        for g in [&b""[..], b"\n\n\n", b"{", b"[", b"[{", b"<", b"<nmaprun><host>", b"null", b"[]", b"{}", b"\"\\u0000\"", &[0xff; 64][..], b"{\"results\":[{\"url\":"] {
            parse(g);
        }
        let deep = "[".repeat(10_000);
        parse(deep.as_bytes());
        let long = format!("{{\"host\":\"{}\"}}\n", "a".repeat(200_000));
        parse(long.as_bytes());
    }

    /// The OSC 52 clipboard write, two title spoofs (7-bit OSC with ST, 8-bit C1 OSC) and a bidi
    /// override, each carrying [`MARK`].
    pub fn payload() -> String {
        format!("\u{1b}]52;c;{m}\u{7}\u{1b}]0;{m}\u{1b}\\\u{9d}2;{m}\u{9c}\u{202e}", m = MARK)
    }

    /// Run a fixture: clean, golden-compared, and returned for specific assertions.
    pub fn check(job: &Job, name: &str) -> Vec<FactRecord> {
        let recs = job.on(&fixture(job.parser, name));
        assert_clean(job.parser, &recs);
        golden(job.parser, name, &recs);
        recs
    }

    /// Append [`payload`] to the string values (and string-array elements) under `keys`, at any
    /// depth, in a JSON document or in every JSONL line.
    pub fn hostile_keys(input: &[u8], keys: &[&str]) -> Vec<u8> {
        fn inject(v: &mut serde_json::Value, keys: &[&str], hit: bool) {
            match v {
                serde_json::Value::String(s) if hit => s.push_str(&payload()),
                serde_json::Value::Array(a) => a.iter_mut().for_each(|x| inject(x, keys, hit)),
                serde_json::Value::Object(m) => m.iter_mut().for_each(|(k, x)| inject(x, keys, keys.contains(&k.as_str()))),
                _ => {}
            }
        }
        if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(input) {
            inject(&mut v, keys, false);
            return serde_json::to_vec(&v).unwrap();
        }
        let mut out = Vec::new();
        for l in input.split(|b| *b == b'\n') {
            match serde_json::from_slice::<serde_json::Value>(l) {
                Ok(mut v) => {
                    inject(&mut v, keys, false);
                    out.extend(serde_json::to_vec(&v).unwrap());
                }
                Err(_) => out.extend_from_slice(l),
            }
            out.push(b'\n');
        }
        out
    }

    /// Append [`payload`] to every string of a JSON document or of every JSONL line.
    pub fn hostile_json(input: &[u8]) -> Vec<u8> {
        fn inject(v: &mut serde_json::Value) {
            match v {
                serde_json::Value::String(s) => s.push_str(&payload()),
                serde_json::Value::Array(a) => a.iter_mut().for_each(inject),
                serde_json::Value::Object(m) => m.values_mut().for_each(inject),
                _ => {}
            }
        }
        if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(input) {
            inject(&mut v);
            return serde_json::to_vec(&v).unwrap();
        }
        let mut out = Vec::new();
        for l in input.split(|b| *b == b'\n') {
            match serde_json::from_slice::<serde_json::Value>(l) {
                Ok(mut v) => {
                    inject(&mut v);
                    out.extend(serde_json::to_vec(&v).unwrap());
                }
                Err(_) => out.extend_from_slice(l),
            }
            out.push(b'\n');
        }
        out
    }

    /// Store the records for real: an engagement and a run row (foreign keys are enforced), then
    /// one stored fact per distinct identity.
    pub fn store_roundtrip(recs: &[FactRecord]) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let d = tempfile::tempdir().unwrap();
            let s = StoreHandle::open(&d.path().join("beskar-v2.db")).unwrap();
            let eng = s.create_engagement(Some("t3a-parsers".into())).await.unwrap();
            let parser = recs.first().map(|r| r.prov.parser.clone()).unwrap_or_default();
            let run_id = s
                .begin_run(RunStart {
                    eng,
                    target: "172.30.77.10".into(),
                    port: None,
                    proto: None,
                    lane_id: "test-lane".into(),
                    lane_run_id: 0,
                    fingerprint: String::new(),
                    risk: Risk::Safe,
                    mode: Mode::Loud,
                    parser,
                    why: "parser test".into(),
                    argv: vec!["tool".into()],
                    started: 1_700_000_000,
                })
                .await
                .unwrap();
            let recs: Vec<FactRecord> = recs
                .iter()
                .cloned()
                .map(|mut r| {
                    r.prov.run_id = Some(run_id);
                    r.scope = ScopeStatus::InScope;
                    r
                })
                .collect();
            let res = s.upsert_facts(eng, recs.clone()).await.unwrap();
            assert_eq!(res.len(), recs.len());
            let got = s.query_facts(FactQuery { eng, ..FactQuery::default() }).await.unwrap();
            let want: BTreeMap<(&'static str, String), ()> = recs.iter().map(|r| ((<&str>::from(r.fact.kind()), r.fact.identity()), ())).collect();
            assert_eq!(got.len(), want.len(), "one stored fact per identity");
            for g in &got {
                assert!(want.contains_key(&(<&str>::from(g.rec.fact.kind()), g.rec.fact.identity())), "stored {:?}", g.rec.fact.identity());
                assert_eq!(g.rec.prov.run_id, Some(run_id));
            }
        });
    }

    // --- trigger builders ---

    pub fn host(a: &str) -> Fact {
        Fact::Host(Host { ip: addr(a), provider: None, cdn: false })
    }

    pub fn service(a: &str, port: u16, canon: &str, product: &str, version: &str) -> Fact {
        Fact::Service(Service {
            ip: addr(a),
            port,
            proto: Proto::Tcp,
            canon: canon.into(),
            name: canon.into(),
            product: product.into(),
            version: version.into(),
            extra: String::new(),
            tunnel: String::new(),
            cpe: BTreeSet::new(),
            scripts: BTreeMap::new(),
            fingerprint: String::new(),
        })
    }

    pub fn web_root(base: &str, a: &str, port: u16, name: Option<&str>, reach: Reach) -> Fact {
        Fact::WebRoot(WebRoot { base_url: base.into(), ip: addr(a), port, hostname: name.map(str::to_string), status: None, title: None, page: None, redirect_target: None, reach })
    }

    pub fn name_fact(n: &str) -> Fact {
        Fact::Hostname(Hostname { fqdn: n.into(), via: BTreeSet::from([HostnameSource::Operator]) })
    }

    pub fn domain_fact(n: &str, kind: DomainKind) -> Fact {
        Fact::Domain(Domain { name: n.into(), kind })
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;
    use crate::fact::model::*;

    const SEED: &str = "172.30.77.10";

    fn web(f: &FactRecord) -> &WebRoot {
        match &f.fact {
            Fact::WebRoot(w) => w,
            other => panic!("not a web root: {:?}", other),
        }
    }

    // --- helpers ---------------------------------------------------------------------------

    #[test]
    fn helpers_parse_time_base64_and_arrays() {
        assert_eq!(unix_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_time("2029-03-23T21:40:34Z"), Some(1_868_996_434));
        assert_eq!(unix_time("2029-03-23T21:40:34"), Some(1_868_996_434), "nmap's offset-less form is UTC");
        assert_eq!(unix_time("2029-03-23T23:40:34.123+02:00"), Some(1_868_996_434));
        assert_eq!(unix_time("2029-13-23T21:40:34Z"), None);
        assert_eq!(unix_time("garbage"), None);
        assert_eq!(base64_decode("aGVsbG8="), Some(b"hello".to_vec()));
        assert_eq!(base64_decode("aGVs\nbG8"), Some(b"hello".to_vec()));
        assert_eq!(base64_decode("not base64!"), None);
        let a = salvage_array(br#"{"results":[{"a":1},{"b":2},{"c":"#, Some("results"));
        assert_eq!(a.len(), 2, "a truncated document keeps its complete elements");
        assert_eq!(salvage_array(br#"[1, 2 ,{"x":[3]}]"#, None).len(), 3);
        assert!(salvage_array(b"{}", Some("results")).is_empty());
        assert!(salvage_array(br#"{"results":"x"}"#, Some("results")).is_empty());
        assert_eq!(cves_in("cve-2021-41773; CVE-2011-2523 CVE-21-1"), BTreeSet::from(["CVE-2011-2523".to_string(), "CVE-2021-41773".to_string()]));
        assert_eq!(kind_id("smb-signing-not-required"), "smb_signing_not_required");
        assert_eq!(path_ext("http://x/a/app.JS?v=1"), Some("js".into()));
        assert_eq!(url_kind_by_path("http://x/backup.zip"), UrlKind::File);
        assert_eq!(url_kind_by_path("http://x/old-portal/"), UrlKind::Page);
    }

    #[test]
    fn names_with_controls_are_rejected_not_cleaned() {
        assert_eq!(hostname("WWW.Forge.Lab.").unwrap(), "www.forge.lab");
        // stripping the escape would turn this into a *different* valid name
        assert!(hostname("intra\u{1b}[31mnet.corp").is_err());
        assert!(hostname("intranet.corp\u{202e}").is_err());
        assert!(hostname("*.forge.lab").is_err());
        assert!(hostname("172.30.77.10").is_err());
        assert!(hostname("box").is_err(), "a single label is not a hostname here");
        assert!(hostname("a b.corp").is_err());
        assert!(http_url("http://www.forge.lab/\u{1b}]52;c;x\u{7}").is_none());
        assert!(http_url("http://user:pw@www.forge.lab/").is_none());
        assert!(http_url("ftp://www.forge.lab/").is_none());
        assert_eq!(http_url("HTTP://WWW.forge.lab/a#frag").unwrap().as_str(), "http://www.forge.lab/a");
        assert_eq!(san_entry("*.forge.lab").unwrap(), ("*.forge.lab".to_string(), None));
        assert_eq!(san_entry("10.0.0.1").unwrap(), ("10.0.0.1".to_string(), None));
        assert!(san_entry("bad\u{7}.lab").is_err());
    }

    #[test]
    fn reach_never_guesses_upward() {
        let pinning = lane("httpx_jsonl", false);
        let trig = stored(Fact::Vhost(Vhost { ip: addr(SEED), port: 80, hostname: "www.forge.lab".into() }), 1);
        let ctx = ParseCtx { lane: &pinning, trigger: &trig, bound: &[], mode: crate::lane::model::Mode::Loud, run_id: RUN_ID, batch_inputs: &[] };
        assert_eq!(reach_for(&ctx, "http://172.30.77.10:80", None), Reach::Direct, "an IP root is direct");
        assert_eq!(reach_for(&ctx, "http://www.forge.lab:80", Some("www.forge.lab")), Reach::Pinned, "an unchecked name is pinned");
        let resolving = lane("httpx_jsonl", true);
        let res = stored(Fact::Resolution(Resolution { name: "www.forge.lab".into(), ip: addr(SEED), via: ResolveVia::HostsBlock }), 1);
        let ctx = ParseCtx { lane: &resolving, trigger: &res, bound: &[], mode: crate::lane::model::Mode::Loud, run_id: RUN_ID, batch_inputs: &[] };
        assert_eq!(reach_for(&ctx, "http://www.forge.lab:80", Some("www.forge.lab")), Reach::HostsBlock);
        let known = stored(web_root("http://www.forge.lab:80", SEED, 80, Some("www.forge.lab"), Reach::HostsBlock), 1);
        let ctx = ParseCtx { lane: &pinning, trigger: &known, bound: &[], mode: crate::lane::model::Mode::Loud, run_id: RUN_ID, batch_inputs: &[] };
        assert_eq!(reach_for(&ctx, "http://www.forge.lab:80", Some("www.forge.lab")), Reach::HostsBlock, "a known root keeps its reach");
    }

    #[test]
    fn stdout_is_read_when_no_artifact_was_written() {
        let recs = Job::new("naabu_jsonl", host(SEED)).on_stdout(&fixture("naabu_jsonl", "seed.jsonl"));
        assert_eq!(of_kind(&recs, FactKind::Port).len(), 4);
    }

    // --- naabu -----------------------------------------------------------------------------

    #[test]
    fn rustscan_ports_of_every_line_and_nothing_else() {
        let recs = Job::new("rustscan_grep", host(SEED)).on(b"10.0.0.5 -> [22,80,41337]\nfe80::5 -> [443]\n10.0.0.6 -> []\nnot an address -> [1]\n10.0.0.7 -> [0,70000,x, 25]\nOpen 10.0.0.8:21\n");
        assert_clean("rustscan_grep", &recs);
        let got: Vec<String> = recs.into_iter().map(|r| match r.fact {
            Fact::Port(p) => format!("{} {} {:?} {:?}", p.ip, p.port, p.proto, p.state),
            f => panic!("{:?}", f),
        }).collect();
        assert_eq!(got, ["10.0.0.5 22 Tcp Open", "10.0.0.5 80 Tcp Open", "10.0.0.5 41337 Tcp Open", "fe80::5 443 Tcp Open", "10.0.0.7 25 Tcp Open"]);
    }

    fn naabu() -> Job {
        Job::new("naabu_jsonl", host(SEED))
    }

    #[test]
    fn naabu_lab_seed() {
        let recs = check(&naabu(), "seed.jsonl");
        let ports: Vec<(u16, PortState)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Port(p) => Some((p.port, p.state)),
                _ => None,
            })
            .collect();
        assert_eq!(ports, vec![(53, PortState::Open), (80, PortState::Open), (443, PortState::Open), (41337, PortState::Open)]);
        assert!(of_kind(&recs, FactKind::Host).is_empty(), "the swept host itself is not re-emitted");
        assert!(recs.iter().all(|r| r.depth == 1 && r.confidence == Confidence::Observed), "same subject as the trigger: same depth");
        store_roundtrip(&recs);
    }

    #[test]
    fn naabu_cdn_ptr_udp_closed_and_the_old_port_object() {
        let recs = check(&naabu(), "synthetic-cdn-ptr.jsonl");
        let names = of_kind(&recs, FactKind::Hostname);
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].fact, hostname_fact("gw.forge.lab".into(), HostnameSource::Ptr));
        assert_eq!(names[0].depth, 2, "a name is a new subject");
        let cdn = of_kind(&recs, FactKind::Host);
        assert_eq!(cdn.len(), 1);
        assert_eq!(cdn[0].fact, Fact::Host(Host { ip: addr("203.0.113.7"), provider: Some("cloudflare".into()), cdn: true }));
        let ports: BTreeSet<(u16, Proto, PortState)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Port(p) => Some((p.port, p.proto, p.state)),
                _ => None,
            })
            .collect();
        assert!(ports.contains(&(161, Proto::Udp, PortState::Open)));
        assert!(ports.contains(&(8080, Proto::Tcp, PortState::Closed)));
        assert!(ports.contains(&(8443, Proto::Tcp, PortState::Open)), "naabu ≤ 2.1 nests the port");
        assert!(!ports.iter().any(|p| p.0 == 0), "port 0 is not a port");
    }

    #[test]
    fn naabu_fuzz_and_hostile() {
        let fx = fixture("naabu_jsonl", "synthetic-cdn-ptr.jsonl");
        fuzz(&naabu(), &fx);
        assert_clean("naabu_jsonl", &naabu().on(&hostile_json(&fx)));
        let recs = naabu().on(&hostile_keys(&fx, &["cdn-name"]));
        assert_clean("naabu_jsonl", &recs);
        assert!(recs.iter().any(|r| r.fact == Fact::Host(Host { ip: addr("203.0.113.7"), provider: Some("cloudflare".into()), cdn: true })), "the provider survives, cleaned");
        let recs = naabu().on(&hostile_keys(&fx, &["host"]));
        assert!(of_kind(&recs, FactKind::Hostname).is_empty(), "a PTR name with escapes is dropped");
    }

    // --- httpx -----------------------------------------------------------------------------

    #[test]
    fn httpx_web_probe_on_the_lab_seed() {
        let job = Job::new("httpx_jsonl", service(SEED, 80, "http", "nginx", "1.30.9"));
        let recs = check(&job, "web-probe.jsonl");
        let roots = of_kind(&recs, FactKind::WebRoot);
        assert_eq!(roots.len(), 3);
        let r80 = web(roots[0]);
        assert_eq!(r80.base_url, "http://172.30.77.10:80");
        assert_eq!((r80.status, r80.redirect_target.as_deref(), r80.reach), (Some(301), Some("http://www.forge.lab/"), Reach::Direct), "the redirect target is recorded");
        assert_eq!(web(roots[1]).redirect_target.as_deref(), Some("https://www.forge.lab/"));
        let r41337 = web(roots[2]);
        assert_eq!((r41337.status, r41337.redirect_target.as_deref()), (Some(200), None));
        let techs: BTreeSet<(String, Option<String>)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Tech(t) => Some((t.name.clone(), t.version.clone())),
                _ => None,
            })
            .collect();
        assert!(techs.contains(&("nginx".into(), Some("1.30.9".into()))));
        assert!(techs.contains(&("forgetelemetry".into(), Some("0.9.3".into()))), "the Server header names the 41337 service (C12)");
        let certs = of_kind(&recs, FactKind::Cert);
        assert_eq!(certs.len(), 1);
        let Fact::Cert(c) = &certs[0].fact else { unreachable!() };
        assert_eq!(c.sha256, "7c59fbc0fabdbe07baf3fbdf91ff4e2d9f9328a42164940b7d81ec83af4b3e9c");
        assert_eq!(c.org.as_deref(), Some("Forge Industries Group"), "C02: the cert O= is parsed");
        assert_eq!(c.sans, ["forge.lab", "gw.forge.lab", "intranet.forge.lab", "www.forge.lab"].iter().map(|s| s.to_string()).collect());
        assert_eq!(c.served_by, BTreeSet::from([(addr(SEED), 443)]));
        assert!(c.self_signed);
        assert_eq!(c.not_after, Some(1_868_996_434));
        assert!(of_kind(&recs, FactKind::Hostname).is_empty(), "httpx leaves SAN names to D8 and redirect names to D4");
        store_roundtrip(&recs);
    }

    #[test]
    fn httpx_vhost_probe_builds_pinned_name_roots() {
        let job = Job::new("httpx_jsonl", Fact::Vhost(Vhost { ip: addr(SEED), port: 80, hostname: "www.forge.lab".into() }))
            .bound(Fact::Vhost(Vhost { ip: addr(SEED), port: 443, hostname: "intranet.forge.lab".into() }));
        let recs = check(&job, "vhost-probe.jsonl");
        let roots = of_kind(&recs, FactKind::WebRoot);
        assert_eq!(roots.len(), 2);
        let www = web(roots[0]);
        assert_eq!((www.base_url.as_str(), www.hostname.as_deref(), www.reach), ("http://www.forge.lab:80", Some("www.forge.lab"), Reach::Pinned));
        assert_eq!(www.title.as_deref(), Some("Forge Industries Group | Precision metalworks since 1962"));
        assert_eq!(roots[0].depth, 1, "same subject as the vhost trigger");
        let intra = web(roots[1]);
        assert_eq!((intra.base_url.as_str(), intra.title.as_deref()), ("https://intranet.forge.lab:443", Some("Forge Intranet | Sign in")));
        assert_eq!(intra.ip, addr(SEED));
    }

    #[test]
    fn httpx_efqdn_names_same_origin_redirects_and_failures() {
        let job = Job::new("httpx_jsonl", host("10.10.10.5")).resolving();
        let recs = check(&job, "synthetic-efqdn.jsonl");
        let roots = of_kind(&recs, FactKind::WebRoot);
        assert_eq!(roots.len(), 3, "the failed probe emits nothing");
        assert_eq!(web(roots[0]).redirect_target, None, "a same-origin redirect (/login) is the root's own content");
        let name_root = web(roots[1]);
        assert_eq!((name_root.base_url.as_str(), name_root.ip, name_root.reach), ("http://www.corp.local:80", addr("10.10.10.6"), Reach::Direct));
        assert_eq!(web(roots[2]).redirect_target.as_deref(), Some("https://10.10.10.7/"), "http → https leaves the origin");
        let names: Vec<&Fact> = of_kind(&recs, FactKind::Hostname).into_iter().map(|r| &r.fact).collect();
        assert_eq!(names, vec![&hostname_fact("intranet.corp.local".into(), HostnameSource::Body), &hostname_fact("cdn.jsdelivr.net".into(), HostnameSource::Body)]);
        let techs: BTreeSet<String> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Tech(t) => Some(t.name.clone()),
                _ => None,
            })
            .collect();
        assert!(techs.contains("jenkins") && techs.contains("iis") && techs.contains("aspnet"), "{:?}", techs);
    }

    #[test]
    fn script_code_is_not_a_name() {
        for n in ["n.call", "js.map", "hasownproperty.call", "e.id", "t.is", "window.location.search", "object.prototype.hasownproperty.call"] {
            assert!(looks_like_script(n), "{}", n);
        }
        for n in ["x.com", "t.co", "www.box.htb", "a.box.htb", "intranet.corp.local", "forge.lab", "shop.example.name", "cdn.jsdelivr.net", "example.id", "box.htb"] {
            assert!(!looks_like_script(n), "{}", n);
        }
    }

    #[test]
    fn the_page_key_tells_one_site_from_another() {
        let md5 = "672550aaefc210a0db06dc489ecc0921";
        let seen = |s: u16, m: Option<&'static str>| PageSeen { status: Some(s), body_md5: m, length: Some(4000), file: (None, None), redirect: None, host: "a.htb", port: 443 };
        let k = |s: u16, m: Option<&'static str>, to: Option<&str>, host: &str| page_key(&PageSeen { redirect: to, host, ..seen(s, m) });
        assert_eq!(k(200, Some(md5), None, "a.htb").as_deref(), Some(md5));
        // the same default page in two folders: two sites
        let file = |modified, etag| page_key(&PageSeen { file: (Some(modified), Some(etag)), length: Some(615), ..seen(200, Some(md5)) });
        assert_eq!(file("Sat, 19 Dec 2026 21:08:13 GMT", "a-1"), file("Sat, 19 Dec 2026 21:08:13 GMT", "a-1"));
        assert_ne!(file("Sat, 19 Dec 2026 21:08:13 GMT", "a-1"), file("Sun, 20 Dec 2026 10:00:00 GMT", "b-1"));
        // `{"status":"ok"}`: two APIs behind one web port, or one program that ignores the name
        let tiny = |port| page_key(&PageSeen { length: Some(15), port, ..seen(200, Some(md5)) });
        assert_eq!((tiny(80), tiny(443), tiny(41337).as_deref()), (None, None, Some(md5)));
        assert_ne!(k(302, None, Some("https://sso.htb:8443/"), "a"), k(302, None, Some("https://sso.htb:9443/"), "a"));
        assert_eq!(k(301, Some(md5), Some("https://a.htb/"), "a.htb"), k(301, None, Some("https://b.htb/"), "b.htb"), "each name to its own https");
        assert_ne!(k(301, None, Some("https://a.htb/"), "b.htb"), k(301, None, Some("https://b.htb/"), "b.htb"));
        // an error page, an empty page, a login behind a redirect or no hash says nothing about the site
        assert_eq!((k(404, Some(md5), None, "a"), k(302, Some(md5), None, "a"), k(200, None, None, "a")), (None, None, None));
        assert_eq!((k(200, Some("d41d8cd98f00b204e9800998ecf8427e"), None, "a"), k(200, Some("x|y"), None, "a")), (None, None));
    }

    #[test]
    fn httpx_fuzz_and_hostile() {
        let job = Job::new("httpx_jsonl", service(SEED, 443, "https", "nginx", "1.30.9"));
        let fx = fixture("httpx_jsonl", "web-probe.jsonl");
        fuzz(&job, &fx);
        assert_clean("httpx_jsonl", &job.on(&hostile_json(&fx)));
        let vh = Job::new("httpx_jsonl", Fact::Vhost(Vhost { ip: addr(SEED), port: 80, hostname: "www.forge.lab".into() }));
        let recs = vh.on(&hostile_keys(&fixture("httpx_jsonl", "vhost-probe.jsonl"), &["title", "webserver", "subject_org", "tech"]));
        assert_clean("httpx_jsonl", &recs);
        assert_eq!(web(of_kind(&recs, FactKind::WebRoot)[0]).title.as_deref(), Some("Forge Industries Group | Precision metalworks since 1962"), "the title survives without the OSC/title spoof");
        let recs = job.on(&hostile_keys(&fx, &["location", "subject_an"]));
        assert_clean("httpx_jsonl", &recs);
        assert!(of_kind(&recs, FactKind::WebRoot).iter().all(|r| web(r).redirect_target.is_none()), "a Location with escapes is dropped, not cleaned");
        let certs = of_kind(&recs, FactKind::Cert);
        let Fact::Cert(c) = &certs[0].fact else { unreachable!() };
        assert!(c.sans.is_empty(), "SANs with escapes are dropped");
        assert!(certs[0].prov.evidence.contains("SAN dropped"));
    }

    // --- tlsx ------------------------------------------------------------------------------

    #[test]
    fn tlsx_lab_cert_names_and_misconfigs() {
        let job = Job::new("tlsx_jsonl", service(SEED, 443, "https", "nginx", "1.30.9"));
        let recs = check(&job, "seed-443.jsonl");
        let Fact::Cert(c) = &of_kind(&recs, FactKind::Cert)[0].fact else { panic!("no cert") };
        assert_eq!((c.cn.as_deref(), c.org.as_deref(), c.issuer.as_deref()), (Some("www.forge.lab"), Some("Forge Industries Group"), Some("www.forge.lab")));
        let names: BTreeSet<(String, BTreeSet<HostnameSource>)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Hostname(h) => Some((h.fqdn.clone(), h.via.clone())),
                _ => None,
            })
            .collect();
        let san = BTreeSet::from([HostnameSource::CertSan]);
        assert_eq!(
            names,
            BTreeSet::from([
                ("forge.lab".into(), san.clone()),
                ("gw.forge.lab".into(), san.clone()),
                ("intranet.forge.lab".into(), san.clone()),
                ("www.forge.lab".into(), BTreeSet::from([HostnameSource::CertSan, HostnameSource::CertCn])),
            ]),
            "C02: every SAN becomes a hostname; the CN merges into its SAN sighting"
        );
        let kinds: BTreeSet<String> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Misconfig(m) => Some(m.kind.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(kinds, BTreeSet::from(["tls_cert_mismatched".to_string(), "tls_cert_self_signed".to_string()]));
        store_roundtrip(&recs);
    }

    #[test]
    fn tlsx_wildcards_expired_and_missing_fingerprint() {
        let line = r#"{"host":"10.0.0.9","ip":"10.0.0.9","port":"8443","probe_status":true,"expired":true,"subject_cn":"*.corp.local","subject_an":["*.corp.local","corp.local","10.0.0.9"],"subject_org":["Corp"],"fingerprint_hash":{"sha256":"AB:CD"}}
{"host":"10.0.0.9","port":"8443","probe_status":false,"error":"timeout"}"#;
        let recs = Job::new("tlsx_jsonl", host("10.0.0.9")).on(line.as_bytes());
        assert_clean("tlsx_jsonl", &recs);
        assert!(of_kind(&recs, FactKind::Cert).is_empty(), "no SHA-256, no cert fact");
        assert_eq!(of_kind(&recs, FactKind::Misconfig).len(), 1, "the expiry still stands");
        let ok = line.replacen("AB:CD", &"ab".repeat(32), 1);
        let recs = Job::new("tlsx_jsonl", host("10.0.0.9")).on(ok.as_bytes());
        let Fact::Cert(c) = &of_kind(&recs, FactKind::Cert)[0].fact else { panic!() };
        assert_eq!(c.sans, BTreeSet::from(["*.corp.local".to_string(), "10.0.0.9".to_string(), "corp.local".to_string()]));
        let names: Vec<&Fact> = of_kind(&recs, FactKind::Hostname).into_iter().map(|r| &r.fact).collect();
        assert_eq!(names, vec![&hostname_fact("corp.local".into(), HostnameSource::CertSan)], "wildcards and IPs are not hostnames");
    }

    #[test]
    fn tlsx_fuzz_and_hostile() {
        let job = Job::new("tlsx_jsonl", service(SEED, 443, "https", "nginx", "1.30.9"));
        let fx = fixture("tlsx_jsonl", "seed-443.jsonl");
        fuzz(&job, &fx);
        assert_clean("tlsx_jsonl", &job.on(&hostile_json(&fx)));
        let recs = job.on(&hostile_keys(&fx, &["subject_org", "issuer_cn"]));
        assert_clean("tlsx_jsonl", &recs);
        let Fact::Cert(c) = &of_kind(&recs, FactKind::Cert)[0].fact else { panic!() };
        assert_eq!(c.org.as_deref(), Some("Forge Industries Group"), "O= survives without the payload");
    }

    // --- katana ----------------------------------------------------------------------------

    fn katana() -> Job {
        Job::new("katana_jsonl", web_root("http://www.forge.lab:80", SEED, 80, Some("www.forge.lab"), Reach::HostsBlock)).resolving()
    }

    #[test]
    fn katana_crawl_of_the_www_vhost() {
        let recs = check(&katana(), "www.jsonl");
        let urls: Vec<(String, UrlKind)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Url(u) => Some((u.url.clone(), u.kind)),
                _ => None,
            })
            .collect();
        assert!(urls.contains(&("http://www.forge.lab/old-portal/".into(), UrlKind::Page)), "C01: robots.txt → old-portal");
        assert!(urls.contains(&("http://www.forge.lab/static/js/app.js".into(), UrlKind::Js)));
        assert!(urls.contains(&("http://api-dev.forge.lab/v2/".into(), UrlKind::Endpoint)));
        let names: Vec<&Fact> = of_kind(&recs, FactKind::Hostname).into_iter().map(|r| &r.fact).collect();
        assert_eq!(names, vec![&hostname_fact("api-dev.forge.lab".into(), HostnameSource::Js)], "C03: the JS names api-dev; the root's own name is not re-emitted");
        assert!(of_kind(&recs, FactKind::Misconfig).is_empty());
        store_roundtrip(&recs);
    }

    #[test]
    fn katana_git_forms_and_xhr() {
        let input = r#"{"request":{"method":"GET","endpoint":"http://www.forge.lab/.git/config","tag":"file","attribute":"robotstxt","source":"http://www.forge.lab/robots.txt"},"response":{"status_code":200}}
{"request":{"method":"GET","endpoint":"http://www.forge.lab/login"},"response":{"status_code":200,"forms":[{"method":"POST","action":"http://www.forge.lab/login.php","parameters":["user","pass"]}],"xhr_requests":[{"method":"GET","endpoint":"http://www.forge.lab/api/me"}]}}
{"request":{"method":"GET","endpoint":"http://other.example/.git/config","tag":"a","attribute":"href","source":"http://www.forge.lab/"},"response":{"status_code":200}}
{"request":{"method":"GET","endpoint":"http://www.forge.lab/.git/HEAD"},"response":{"status_code":404}}"#;
        let recs = katana().on(input.as_bytes());
        assert_clean("katana_jsonl", &recs);
        let mis = of_kind(&recs, FactKind::Misconfig);
        assert_eq!(mis.len(), 1, "only a 200 on the root's own host is an exposed repository");
        let Fact::Misconfig(m) = &mis[0].fact else { unreachable!() };
        assert_eq!((m.ip, m.port, m.kind.as_str()), (addr(SEED), Some(80), "git_exposed"));
        let kinds: BTreeSet<UrlKind> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Url(u) => Some(u.kind),
                _ => None,
            })
            .collect();
        assert!(kinds.contains(&UrlKind::Form) && kinds.contains(&UrlKind::Endpoint));
        assert!(recs.iter().any(|r| r.fact == hostname_fact("other.example".into(), HostnameSource::Body)), "a page link names a host via Body");
    }

    /// katana `-fx` on the lab intranet vhost: the login form is a `web_login` surface on the root's
    /// IP and port. Nothing is submitted.
    #[test]
    fn katana_login_form_of_the_intranet_vhost() {
        for (fx, base, port) in [("intranet-443.jsonl", "https://intranet.forge.lab:443", 443), ("intranet-80.jsonl", "http://intranet.forge.lab:80", 80)] {
            let job = Job::new("katana_jsonl", web_root(base, SEED, port, Some("intranet.forge.lab"), Reach::HostsBlock)).resolving();
            let recs = check(&job, fx);
            let auth = of_kind(&recs, FactKind::AuthSurface);
            assert_eq!(auth.len(), 1, "{}", fx);
            assert_eq!(auth[0].fact.identity(), format!("172.30.77.10|{}|web_login", port), "auth_surface.intranet.login");
            let Fact::AuthSurface(a) = &auth[0].fact else { unreachable!() };
            assert_eq!(a.detail, format!("POST {}://intranet.forge.lab/login fields username,password", if port == 443 { "https" } else { "http" }));
            assert!(recs.iter().any(|r| matches!(&r.fact, Fact::Url(u) if u.kind == UrlKind::Form && u.url.ends_with("/login"))));
            assert!(of_kind(&recs, FactKind::Hostname).is_empty(), "the root's own name is not re-emitted");
            store_roundtrip(&recs);
        }
        // no password field, or a form posting to another origin: no login surface of this root
        let other = r#"{"request":{"method":"GET","endpoint":"http://www.forge.lab/"},"response":{"status_code":200,"forms":[{"method":"GET","action":"http://www.forge.lab/search","parameters":["q"]},{"method":"POST","action":"https://sso.example/login","parameters":["user","password"]}]}}"#;
        assert!(of_kind(&katana().on(other.as_bytes()), FactKind::AuthSurface).is_empty());
        // no action: the form posts to the page itself
        let page = r#"{"request":{"method":"GET","endpoint":"http://www.forge.lab/admin/"},"response":{"status_code":200,"forms":[{"method":"post","parameters":["login","passwd"]}]}}"#;
        let recs = katana().on(page.as_bytes());
        assert_clean("katana_jsonl", &recs);
        let Fact::AuthSurface(a) = &of_kind(&recs, FactKind::AuthSurface)[0].fact else { panic!("no login surface") };
        assert_eq!((a.port, a.detail.as_str()), (80, "POST http://www.forge.lab/admin/ fields login,passwd"));
        for (n, want) in [("password", true), ("Passwort", true), ("user_pass", true), ("j_password", true), ("pwd", true), ("q", false), ("bypass", false), ("username", false), ("passport", false)] {
            assert_eq!(password_field(n), want, "{}", n);
        }
        // hostile field names never reach the fact
        let hostile = hostile_keys(&fixture("katana_jsonl", "intranet-443.jsonl"), &["parameters", "action"]);
        let recs = katana().on(&hostile);
        assert_clean("katana_jsonl", &recs);
    }

    #[test]
    fn katana_fuzz_and_hostile() {
        let fx = fixture("katana_jsonl", "www.jsonl");
        fuzz(&katana(), &fx);
        assert_clean("katana_jsonl", &katana().on(&hostile_json(&fx)));
        let recs = katana().on(&hostile_keys(&fx, &["endpoint"]));
        assert_clean("katana_jsonl", &recs);
        assert!(of_kind(&recs, FactKind::Url).is_empty(), "URLs with escapes are dropped");
    }

    // --- nuclei ----------------------------------------------------------------------------

    #[test]
    fn nuclei_unauth_redis_is_access_and_a_vuln() {
        let job = Job::new("nuclei_jsonl", service("172.30.77.50", 6379, "redis", "", "8.8.1"));
        let recs = check(&job, "redis-unauth.jsonl");
        let acc = of_kind(&recs, FactKind::Access);
        assert_eq!(acc.len(), 1);
        assert_eq!(acc[0].fact, Fact::Access(Access { ip: addr("172.30.77.50"), port: Some(6379), principal: "anonymous".into(), level: "anonymous".into() }));
        let Fact::Vuln(v) = &of_kind(&recs, FactKind::Vuln)[0].fact else { panic!() };
        assert_eq!((v.source.as_str(), v.reference.as_str(), v.severity, v.web_root.as_deref()), ("nuclei", "exposed-redis", Severity::High, None));
        assert!(of_kind(&recs, FactKind::Cred).is_empty());
        store_roundtrip(&recs);
    }

    #[test]
    fn nuclei_info_matches_are_not_findings() {
        let job = Job::new("nuclei_jsonl", web_root("http://www.forge.lab:80", SEED, 80, Some("www.forge.lab"), Reach::Pinned));
        let recs = check(&job, "www-info.jsonl");
        assert!(recs.is_empty(), "nginx-version (info) is not a vulnerability: {:?}", recs);
    }

    #[test]
    fn nuclei_default_login_and_cves() {
        let job = Job::new("nuclei_jsonl", web_root("http://10.10.10.5:8080", "10.10.10.5", 8080, None, Reach::Direct));
        let recs = check(&job, "synthetic-default-login.jsonl");
        let cred = of_kind(&recs, FactKind::Cred);
        assert_eq!(cred.len(), 1);
        assert_eq!(
            cred[0].fact,
            Fact::Cred(Cred { ip: addr("10.10.10.5"), service: Some("tomcat-default-login".into()), principal: "tomcat".into(), secret: "s3cret".into(), kind: CredKind::DefaultLogin })
        );
        let vulns = of_kind(&recs, FactKind::Vuln);
        assert_eq!(vulns.len(), 1, "the default login is a cred, not also a vuln; tech-detect is info");
        let Fact::Vuln(v) = &vulns[0].fact else { unreachable!() };
        assert_eq!(v.cves, BTreeSet::from(["CVE-2021-41773".to_string()]));
        assert!(v.kev);
        assert_eq!(v.epss, Some(0.97337));
        assert_eq!(v.port, Some(80));
    }

    /// A merged request is reported as `cluster-<hash>`: the finding gets the template's own name.
    #[test]
    fn a_nuclei_cluster_result_is_named_after_its_template() {
        let job = Job::new("nuclei_jsonl", web_root("http://10.10.10.5:80", "10.10.10.5", 80, None, Reach::Direct));
        let recs = check(&job, "synthetic-cluster.jsonl");
        let Fact::Vuln(v) = &of_kind(&recs, FactKind::Vuln)[0].fact else { panic!() };
        assert_eq!((v.reference.as_str(), v.template.as_deref()), ("CVE-2026-109619", Some("CVE-2026-109619")));
        assert_eq!(v.cves, BTreeSet::from(["CVE-2026-109619".to_string()]));
    }

    /// nuclei 3.11.1 running a Tomcat template against a mock manager on 127.0.0.1 (pair 5 of 10
    /// matched, 5 requests): the matched pair is a default-login credential, not a vuln.
    #[test]
    fn nuclei_beskar_tomcat_template_hit_is_a_default_login_cred() {
        let job = Job::new("nuclei_jsonl", web_root("http://127.0.0.1:18090", "127.0.0.1", 18090, None, Reach::Direct));
        let recs = check(&job, "beskar-tomcat-mock.jsonl");
        assert_eq!(recs.len(), 1);
        assert_eq!(
            recs[0].fact,
            Fact::Cred(Cred { ip: addr("127.0.0.1"), service: Some("beskar-tomcat-manager-default-login".into()), principal: "admin".into(), secret: "s3cret".into(), kind: CredKind::DefaultLogin })
        );
    }

    #[test]
    fn nuclei_fuzz_and_hostile() {
        let job = Job::new("nuclei_jsonl", web_root("http://10.10.10.5:8080", "10.10.10.5", 8080, None, Reach::Direct));
        let fx = fixture("nuclei_jsonl", "synthetic-default-login.jsonl");
        fuzz(&job, &fx);
        assert_clean("nuclei_jsonl", &job.on(&hostile_json(&fx)));
        let recs = job.on(&hostile_keys(&fx, &["name", "username"]));
        assert_clean("nuclei_jsonl", &recs);
        let Fact::Vuln(v) = &of_kind(&recs, FactKind::Vuln)[0].fact else { panic!() };
        assert_eq!(v.title, "Apache 2.4.49 - Path Traversal");
        let Fact::Cred(c) = &of_kind(&recs, FactKind::Cred)[0].fact else { panic!() };
        assert_eq!(c.principal, "tomcat");
    }

    // --- dnsx ------------------------------------------------------------------------------

    fn dnsx() -> Job {
        Job::new("dnsx_jsonl", name_fact("www.forge.lab"))
    }

    #[test]
    fn dnsx_resolution_at_the_target_dns() {
        let recs = check(&dnsx(), "resolve.jsonl");
        let res: BTreeSet<(String, IpAddr, ResolveVia)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Resolution(x) => Some((x.name.clone(), x.ip, x.via)),
                _ => None,
            })
            .collect();
        assert!(res.contains(&("files.forge.lab".into(), addr("172.30.77.20"), ResolveVia::TargetDns)), "{:?}", res);
        assert_eq!(res.len(), 4);
        assert_eq!(of_kind(&recs, FactKind::DnsRecord).len(), 4);
        store_roundtrip(&recs);
    }

    #[test]
    fn dnsx_records_ptr_and_srv() {
        let recs = check(&Job::new("dnsx_jsonl", domain_fact("forge.lab", DomainKind::Internal)), "records.jsonl");
        let rec: BTreeSet<(RType, String)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::DnsRecord(d) => Some((d.rtype, d.value.clone())),
                _ => None,
            })
            .collect();
        assert!(rec.contains(&(RType::Ns, "ns1.forge.lab".into())));
        assert!(rec.contains(&(RType::Mx, "mx.mailguard-saas.lab".into())));
        assert!(rec.contains(&(RType::Txt, "v=spf1 include:_spf.mailguard-saas.lab -all".into())));
        assert!(rec.iter().any(|(t, v)| *t == RType::Soa && v.starts_with("ns1.forge.lab hostmaster.forge.lab")));
        let recs = check(&Job::new("dnsx_jsonl", host(SEED)), "ptr.jsonl");
        assert!(recs.iter().any(|r| r.fact == hostname_fact("gw.forge.lab".into(), HostnameSource::Ptr)), "C04: the PTR of the seed");
        assert!(recs.iter().any(|r| matches!(&r.fact, Fact::DnsRecord(d) if d.name == "10.77.30.172.in-addr.arpa" && d.rtype == RType::Ptr)));
        let recs = check(&dnsx(), "srv.jsonl");
        assert!(recs.iter().any(|r| r.fact == hostname_fact("dir.forge.lab".into(), HostnameSource::Srv)));
        assert!(of_kind(&recs, FactKind::Dc).is_empty(), "no address for the SRV target, no DC");
    }

    #[test]
    fn dnsx_ad_srv_with_addresses_names_the_dc() {
        let recs = check(&Job::new("dnsx_jsonl", domain_fact("corp.local", DomainKind::Internal)), "synthetic-ad-srv.jsonl");
        let dcs: Vec<&Dc> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Dc(d) => Some(d),
                _ => None,
            })
            .collect();
        assert!(!dcs.is_empty());
        assert!(dcs.iter().all(|d| d.ip == addr("10.10.10.5") && d.domain == "corp.local"));
        let roles: BTreeSet<String> = dcs.iter().flat_map(|d| d.roles.iter().cloned()).collect();
        assert_eq!(roles, BTreeSet::from(["kdc".to_string(), "ldap".to_string()]));
        let via: BTreeSet<ResolveVia> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Resolution(x) => Some(x.via),
                _ => None,
            })
            .collect();
        assert_eq!(via, BTreeSet::from([ResolveVia::SystemDns]), "an answer from a public resolver is the operator's side");
        assert!(recs.iter().any(|r| matches!(&r.fact, Fact::DnsRecord(d) if d.rtype == RType::Aaaa)));
        assert!(recs.iter().any(|r| r.fact == hostname_fact("www.example.com-v4.edgesuite.net".into(), HostnameSource::DnsAnswer)));
    }

    #[test]
    fn dnsx_fuzz_and_hostile() {
        let fx = fixture("dnsx_jsonl", "records.jsonl");
        fuzz(&dnsx(), &fx);
        fuzz(&dnsx(), &fixture("dnsx_jsonl", "synthetic-ad-srv.jsonl"));
        assert_clean("dnsx_jsonl", &dnsx().on(&hostile_json(&fx)));
        let recs = dnsx().on(&hostile_keys(&fx, &["txt", "ns"]));
        assert_clean("dnsx_jsonl", &recs);
        assert!(recs.iter().any(|r| matches!(&r.fact, Fact::DnsRecord(d) if d.rtype == RType::Txt && d.value == "v=spf1 include:_spf.mailguard-saas.lab -all")), "TXT survives, cleaned");
        assert!(!recs.iter().any(|r| matches!(&r.fact, Fact::DnsRecord(d) if d.rtype == RType::Ns)), "an NS name with escapes is dropped");
    }

    // --- subfinder -------------------------------------------------------------------------

    #[test]
    fn subfinder_names_are_reported_passive() {
        let job = Job::new("subfinder_jsonl", domain_fact("example.com", DomainKind::Public));
        let recs = check(&job, "synthetic.jsonl");
        assert_eq!(recs.len(), 2, "the wildcard is dropped, the repeat merged");
        assert!(recs.iter().all(|r| r.confidence == Confidence::Reported && r.depth == 2));
        assert_eq!(recs[0].fact, hostname_fact("www.example.com".into(), HostnameSource::Passive));
        store_roundtrip(&recs);
        fuzz(&job, &fixture("subfinder_jsonl", "synthetic.jsonl"));
        let recs = job.on(&hostile_json(&fixture("subfinder_jsonl", "synthetic.jsonl")));
        assert_clean("subfinder_jsonl", &recs);
        assert!(recs.is_empty(), "every name carried escapes");
    }
}
