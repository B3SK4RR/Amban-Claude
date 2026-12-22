//! Typed validators for every value that can reach argv, `/etc/hosts` or a path. A value that fails is
//! dropped from the fact; the renderer re-runs the validator for every placeholder. Every check fails
//! closed and returns the value's canonical form.
use super::model::FactKind;
use std::fmt;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::EnumString, strum::IntoStaticStr, strum::EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum Validator {
    Ip,
    Port,
    Hostname,
    /// `hostname` and no `_` (strict LDH, for `/etc/hosts`)
    HostnameHosts,
    Domain,
    BaseUrl,
    Share,
    Community,
    /// for `{query_terms}`
    Word,
    Cpe,
    /// an LDAP base DN, RFC 4514 shape (`{base_dn}`)
    BaseDn,
    /// a full http(s) URL to fetch (`{url}`)
    Url,
    /// one Redis key, a whole argv element after a read command (`{redis_key}`)
    RedisKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invalid {
    pub validator: Validator,
    pub reason: String,
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", <&'static str>::from(self.validator), self.reason)
    }
}

impl std::error::Error for Invalid {}

fn bad(validator: Validator, reason: impl Into<String>) -> Invalid {
    Invalid { validator, reason: reason.into() }
}

/// Validate `value` and return its canonical form (e.g. a lowercase A-label hostname).
pub fn check(validator: Validator, value: &str) -> Result<String, Invalid> {
    match validator {
        Validator::Ip => ip(value),
        Validator::Port => port(value),
        Validator::Hostname => hostname(value, false),
        Validator::HostnameHosts => hostname_hosts(value, false),
        Validator::Domain => domain(value),
        Validator::BaseUrl => base_url(value),
        Validator::Share => share(value),
        Validator::Community => community(value),
        Validator::Word => word(value),
        Validator::Cpe => cpe(value),
        Validator::BaseDn => base_dn(value),
        Validator::Url => url(value),
        Validator::RedisKey => redis_key(value),
    }
}

/// `IpAddr::from_str`, nothing else (no whitespace, no zone id). Canonical form: IPv4-mapped IPv6
/// folded to IPv4, IPv6 compressed lowercase.
pub fn ip(value: &str) -> Result<String, Invalid> {
    value
        .parse::<IpAddr>()
        .map(|a| a.to_canonical().to_string())
        .map_err(|_| bad(Validator::Ip, format!("not an IP address: {:?}", truncate(value))))
}

/// A decimal `u16` in 1–65535, digits only.
pub fn port(value: &str) -> Result<String, Invalid> {
    if value.is_empty() || value.len() > 5 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(Validator::Port, format!("not a port: {:?}", truncate(value))));
    }
    match value.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p.to_string()),
        _ => Err(bad(Validator::Port, format!("port out of range: {}", value))),
    }
}

/// Characters that never appear in a hostname, checked before IDNA so a hostile value is named in
/// the reason rather than mangled by the mapping.
fn forbidden_in_name(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(
            c,
            '#' | ',' | '=' | '"' | '\'' | '`' | '/' | '\\' | '@' | ':' | ';' | '%' | '<' | '>' | '|' | '?' | '*' | '[' | ']' | '{' | '}' | '(' | ')' | '!' | '$' | '&' | '+' | '~' | '^'
        )
}

/// `hostname` with the single-label exception for NetBIOS/NTLM sources: at most 253 chars; labels
/// `[a-z0-9_-]{1,63}` after IDNA to A-label and lowercasing; no label starts or ends with `-`; at
/// least one dot (unless `allow_single_label`); a multi-label name's last label is not all digits,
/// so an IPv4 literal is never a hostname. One trailing dot is accepted and removed.
pub fn hostname(value: &str, allow_single_label: bool) -> Result<String, Invalid> {
    let v = Validator::Hostname;
    if value.is_empty() {
        return Err(bad(v, "empty"));
    }
    if let Some(c) = value.chars().find(|c| forbidden_in_name(*c)) {
        return Err(bad(v, format!("forbidden character {:?} in {:?}", c, truncate(value))));
    }
    let trimmed = value.strip_suffix('.').unwrap_or(value);
    let lower = trimmed.to_ascii_lowercase();
    let ascii = if trimmed.is_ascii() && !lower.contains("xn--") {
        lower
    } else {
        // IDNA (UTS 46) maps and validates, incl. any punycode labels
        idna::domain_to_ascii(trimmed).map_err(|_| bad(v, format!("not a valid IDN: {:?}", truncate(value))))?
    };
    if ascii.is_empty() || ascii.len() > 253 {
        return Err(bad(v, format!("length {} out of 1–253", ascii.len())));
    }
    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2 && !allow_single_label {
        return Err(bad(v, format!("needs at least one dot: {:?}", truncate(value))));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(bad(v, format!("label length {} out of 1–63", label.len())));
        }
        if !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
            return Err(bad(v, format!("label {:?} has characters outside [a-z0-9_-]", label)));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(bad(v, format!("label {:?} starts or ends with '-'", label)));
        }
    }
    if labels.len() >= 2 && labels.last().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return Err(bad(v, format!("numeric last label (an IP is not a hostname): {:?}", truncate(value))));
    }
    Ok(ascii)
}

/// `hostname` and **no `_`** (strict LDH, for `/etc/hosts`).
pub fn hostname_hosts(value: &str, allow_single_label: bool) -> Result<String, Invalid> {
    let h = hostname(value, allow_single_label).map_err(|e| bad(Validator::HostnameHosts, e.reason))?;
    if h.contains('_') {
        return Err(bad(Validator::HostnameHosts, format!("'_' is not allowed in /etc/hosts names: {:?}", h)));
    }
    Ok(h)
}

/// Longest base DN `base_dn` accepts.
pub const BASE_DN_MAX: usize = 256;

/// Attribute types a base DN may name; any other must be ASCII alphanumeric (no OIDs).
const DN_ATTR_TYPES: &[&str] = &["dc", "ou", "o", "cn", "c", "l", "st"];

/// RFC 4514 specials that a DN value may carry only escaped (`\,`), plus `#` and space.
const DN_ESCAPABLE: &[char] = &[',', '+', '"', '\\', '<', '>', ';', '=', '#', ' '];

/// An LDAP base DN for `ldapsearch -b`, one argv element (RFC 4514 shape): at most 256 chars;
/// comma-separated `attr=value` RDNs (no multi-valued `+` RDNs); `attr` is `dc`/`ou`/`o`/`cn`/
/// `c`/`l`/`st` or ASCII alphanumeric starting with a letter; a value is 1+ letters, digits,
/// spaces (not leading or trailing), `-`, `_`, `.`, or an escaped special (`\,` … or `\XX` hex
/// that is not a control character). No controls anywhere and no leading `-`. The value comes
/// back unchanged.
pub fn base_dn(value: &str) -> Result<String, Invalid> {
    let v = Validator::BaseDn;
    let n = value.chars().count();
    if n == 0 || n > BASE_DN_MAX {
        return Err(bad(v, format!("length {} out of 1–{}", n, BASE_DN_MAX)));
    }
    if value.starts_with('-') {
        return Err(bad(v, "starts with '-'"));
    }
    if let Some(c) = value.chars().find(|c| c.is_control()) {
        return Err(bad(v, format!("control character {:?}", c)));
    }
    // split into RDNs on unescaped commas
    let mut rdns: Vec<&str> = Vec::new();
    let (mut start, mut escaped) = (0, false);
    for (i, c) in value.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            ',' => {
                rdns.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    rdns.push(&value[start..]);
    for rdn in rdns {
        let (attr, val) = rdn.split_once('=').ok_or_else(|| bad(v, format!("RDN {:?} is not attr=value", truncate(rdn))))?;
        let known = DN_ATTR_TYPES.iter().any(|t| t.eq_ignore_ascii_case(attr));
        let alnum = attr.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && attr.chars().all(|c| c.is_ascii_alphanumeric());
        if !(known || alnum) {
            return Err(bad(v, format!("attribute type {:?} is not allowed", truncate(attr))));
        }
        dn_value(val).map_err(|why| bad(v, format!("value {:?}: {}", truncate(val), why)))?;
    }
    Ok(value.to_string())
}

/// One RDN value of [`base_dn`].
fn dn_value(val: &str) -> Result<(), String> {
    if val.is_empty() {
        return Err("empty".into());
    }
    if val.starts_with(' ') || (val.ends_with(' ') && !val.ends_with("\\ ")) {
        return Err("leading or trailing space must be escaped".into());
    }
    let mut it = val.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some(e) if DN_ESCAPABLE.contains(&e) => {}
                Some(h1) if h1.is_ascii_hexdigit() => {
                    let h2 = it.next().filter(char::is_ascii_hexdigit).ok_or("a hex escape needs two hex digits")?;
                    let byte = u8::from_str_radix(&format!("{}{}", h1, h2), 16).map_err(|e| e.to_string())?;
                    if byte < 0x20 || byte == 0x7f {
                        return Err(format!("escaped control character \\{}{}", h1, h2));
                    }
                }
                Some(e) => return Err(format!("{:?} cannot be escaped", e)),
                None => return Err("dangling backslash".into()),
            }
        } else if !(c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.')) {
            return Err(format!("forbidden character {:?}", c));
        }
    }
    Ok(())
}

/// `hostname` with ≥ 2 labels.
pub fn domain(value: &str) -> Result<String, Invalid> {
    hostname(value, false).map_err(|e| bad(Validator::Domain, e.reason))
}

/// `url::Url`; scheme `http`/`https`; no userinfo, query or fragment; the host passes `ip` or
/// `hostname` (single labels allowed: `http://dc01`); canonical form spells the port out:
/// `scheme://host:port[/path]`.
pub fn base_url(value: &str) -> Result<String, Invalid> {
    let v = Validator::BaseUrl;
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad(v, format!("whitespace or control in {:?}", truncate(value))));
    }
    let u = url::Url::parse(value).map_err(|e| bad(v, format!("{}: {:?}", e, truncate(value))))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(bad(v, format!("scheme {:?} is not http/https", u.scheme())));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(bad(v, "userinfo is not allowed"));
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err(bad(v, "a base URL has no query or fragment"));
    }
    let host = match u.host() {
        Some(url::Host::Domain(d)) => match d.parse::<IpAddr>() {
            Ok(a) => a.to_canonical().to_string(),
            Err(_) => hostname(d, true).map_err(|e| bad(v, e.reason))?,
        },
        Some(url::Host::Ipv4(a)) => a.to_string(),
        Some(url::Host::Ipv6(a)) => match IpAddr::V6(a).to_canonical() {
            IpAddr::V4(v4) => v4.to_string(),
            v6 => format!("[{}]", v6),
        },
        None => return Err(bad(v, "no host")),
    };
    let port = u.port_or_known_default().ok_or_else(|| bad(v, "no port"))?;
    let path = match u.path() {
        "/" | "" => "",
        p => p,
    };
    Ok(format!("{}://{}:{}{}", u.scheme(), host, port, path))
}

/// Longest URL `url` accepts.
pub const URL_MAX: usize = 2048;

/// A URL to fetch, one argv element (`{url}`): at most 2048 bytes; no whitespace or controls;
/// no leading `-`; `url::Url`; scheme `http`/`https`; no userinfo; the host passes `ip` or
/// `hostname` (single labels allowed). The fragment is dropped; the query is kept. Canonical form:
/// the `url` crate's serialisation (lowercase scheme and host, default port omitted).
pub fn url(value: &str) -> Result<String, Invalid> {
    let v = Validator::Url;
    if value.is_empty() || value.len() > URL_MAX {
        return Err(bad(v, format!("length {} out of 1–{}", value.len(), URL_MAX)));
    }
    if value.starts_with('-') {
        return Err(bad(v, "starts with '-'"));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad(v, format!("whitespace or control in {:?}", truncate(value))));
    }
    let mut u = url::Url::parse(value).map_err(|e| bad(v, format!("{}: {:?}", e, truncate(value))))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(bad(v, format!("scheme {:?} is not http/https", u.scheme())));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(bad(v, "userinfo is not allowed"));
    }
    match u.host() {
        Some(url::Host::Domain(d)) => {
            if d.parse::<IpAddr>().is_err() {
                hostname(d, true).map_err(|e| bad(v, e.reason))?;
            }
        }
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => {}
        None => return Err(bad(v, "no host")),
    }
    u.set_fragment(None);
    let s = u.to_string();
    if s.len() > URL_MAX || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad(v, "the canonical form is too long or not clean"));
    }
    Ok(s)
}

/// Longest Redis key `redis_key` accepts.
pub const REDIS_KEY_MAX: usize = 256;

/// One Redis key for a read command (`{redis_key}`): 1 to 256 printable ASCII characters
/// (`!`-`~`), none of `"` `'` `` ` `` `\`, and no leading `-`. Spaces, controls, quotes and
/// non-ASCII bytes are refused: such a key is listed but never fetched. The value comes back
/// unchanged.
pub fn redis_key(value: &str) -> Result<String, Invalid> {
    let v = Validator::RedisKey;
    if value.is_empty() || value.len() > REDIS_KEY_MAX {
        return Err(bad(v, format!("length {} out of 1–{}", value.len(), REDIS_KEY_MAX)));
    }
    if value.starts_with('-') {
        return Err(bad(v, "starts with '-'"));
    }
    if let Some(c) = value.chars().find(|c| !(c.is_ascii_graphic() && !matches!(c, '"' | '\'' | '`' | '\\'))) {
        return Err(bad(v, format!("forbidden character {:?}", c)));
    }
    Ok(value.to_string())
}

/// 1–80 chars; no controls; none of `/ \ [ ] : | < > + = ; , * ? "`; must not start with `-`.
pub fn share(value: &str) -> Result<String, Invalid> {
    let v = Validator::Share;
    let n = value.chars().count();
    if n == 0 || n > 80 {
        return Err(bad(v, format!("length {} out of 1–80", n)));
    }
    if value.starts_with('-') {
        return Err(bad(v, "starts with '-'"));
    }
    if let Some(c) = value.chars().find(|c| c.is_control() || matches!(c, '/' | '\\' | '[' | ']' | ':' | '|' | '<' | '>' | '+' | '=' | ';' | ',' | '*' | '?' | '"')) {
        return Err(bad(v, format!("forbidden character {:?}", c)));
    }
    Ok(value.to_string())
}

fn charset(validator: Validator, value: &str, max: usize, ok: impl Fn(char) -> bool) -> Result<String, Invalid> {
    let n = value.chars().count();
    if n == 0 || n > max {
        return Err(bad(validator, format!("length {} out of 1–{}", n, max)));
    }
    if value.starts_with('-') {
        return Err(bad(validator, "starts with '-'"));
    }
    if let Some(c) = value.chars().find(|c| !ok(*c)) {
        return Err(bad(validator, format!("forbidden character {:?}", c)));
    }
    Ok(value.to_string())
}

/// `[A-Za-z0-9_.-]{1,32}`, not starting with `-` (it would read as a flag).
pub fn community(value: &str) -> Result<String, Invalid> {
    charset(Validator::Community, value, 32, |c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// `[A-Za-z0-9._+-]{1,40}`, not starting with `-`.
pub fn word(value: &str) -> Result<String, Invalid> {
    charset(Validator::Word, value, 40, |c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

/// `cpe:/…` or `cpe:2.3:…`, chars `[A-Za-z0-9._:/*~%-]`, ≤ 200 chars.
pub fn cpe(value: &str) -> Result<String, Invalid> {
    let v = Validator::Cpe;
    if !(value.starts_with("cpe:/") || value.starts_with("cpe:2.3:")) {
        return Err(bad(v, format!("not a CPE: {:?}", truncate(value))));
    }
    if value.len() > 200 {
        return Err(bad(v, format!("length {} over 200", value.len())));
    }
    if let Some(c) = value.chars().find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '*' | '~' | '%' | '-'))) {
        return Err(bad(v, format!("forbidden character {:?}", c)));
    }
    Ok(value.to_string())
}

/// Attributes that have a registered validator. `{req.<bind>.<attr>}` is legal only for these.
/// Set-valued attributes (`cpe`) are validated per element.
pub static ATTR_VALIDATORS: &[(FactKind, &str, Validator)] = &[
    (FactKind::Host, "ip", Validator::Ip),
    (FactKind::Port, "ip", Validator::Ip),
    (FactKind::Port, "port", Validator::Port),
    (FactKind::Service, "ip", Validator::Ip),
    (FactKind::Service, "port", Validator::Port),
    (FactKind::Service, "canon", Validator::Word),
    (FactKind::Service, "cpe", Validator::Cpe),
    (FactKind::Hostname, "fqdn", Validator::Hostname),
    (FactKind::Resolution, "name", Validator::Hostname),
    (FactKind::Resolution, "ip", Validator::Ip),
    (FactKind::DnsRecord, "name", Validator::Hostname),
    (FactKind::Nameserver, "domain", Validator::Domain),
    (FactKind::Nameserver, "ip", Validator::Ip),
    (FactKind::Nameserver, "host", Validator::Hostname),
    (FactKind::Domain, "name", Validator::Domain),
    (FactKind::DomainInfo, "dns_name", Validator::Domain),
    (FactKind::DomainInfo, "netbios", Validator::Word),
    (FactKind::DomainInfo, "forest", Validator::Domain),
    (FactKind::DomainInfo, "base_dn", Validator::BaseDn),
    (FactKind::Vhost, "ip", Validator::Ip),
    (FactKind::Vhost, "port", Validator::Port),
    (FactKind::Vhost, "hostname", Validator::Hostname),
    (FactKind::WebRoot, "base_url", Validator::BaseUrl),
    (FactKind::WebRoot, "ip", Validator::Ip),
    (FactKind::WebRoot, "port", Validator::Port),
    (FactKind::WebRoot, "hostname", Validator::Hostname),
    (FactKind::Tech, "web_root", Validator::BaseUrl),
    (FactKind::Tech, "name", Validator::Word),
    (FactKind::Tech, "version", Validator::Word),
    (FactKind::Share, "ip", Validator::Ip),
    (FactKind::Share, "name", Validator::Share),
    (FactKind::User, "domain", Validator::Domain),
    (FactKind::PasswordPolicy, "ip", Validator::Ip),
    (FactKind::Vuln, "ip", Validator::Ip),
    (FactKind::Vuln, "port", Validator::Port),
    (FactKind::Vuln, "web_root", Validator::BaseUrl),
    (FactKind::Cred, "ip", Validator::Ip),
    (FactKind::Access, "ip", Validator::Ip),
    (FactKind::Access, "port", Validator::Port),
    (FactKind::AuthSurface, "ip", Validator::Ip),
    (FactKind::AuthSurface, "port", Validator::Port),
    (FactKind::Misconfig, "ip", Validator::Ip),
    (FactKind::Misconfig, "port", Validator::Port),
    (FactKind::NtlmInfo, "ip", Validator::Ip),
    (FactKind::NtlmInfo, "port", Validator::Port),
    (FactKind::NtlmInfo, "dns_domain", Validator::Domain),
    (FactKind::NtlmInfo, "dns_computer", Validator::Hostname),
    (FactKind::Dc, "ip", Validator::Ip),
    (FactKind::Dc, "domain", Validator::Domain),
    (FactKind::ClockSkew, "ip", Validator::Ip),
    (FactKind::Unmatched, "ip", Validator::Ip),
    (FactKind::Unmatched, "port", Validator::Port),
    (FactKind::Unmatched, "canon", Validator::Word),
];

/// The validator registered for an attribute of a fact kind, if any. `{req.<bind>.<attr>}` is
/// legal only for attributes that have one.
pub fn for_attr(kind: FactKind, attr: &str) -> Option<Validator> {
    ATTR_VALIDATORS.iter().find(|(k, a, _)| *k == kind && *a == attr).map(|(_, _, v)| *v)
}

fn truncate(s: &str) -> String {
    s.chars().take(80).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use strum::IntoEnumIterator;

    fn ok(v: Validator, s: &str) -> String {
        check(v, s).unwrap_or_else(|e| panic!("{} should accept {:?}: {}", <&str>::from(v), s, e))
    }

    fn no(v: Validator, s: &str) {
        assert!(check(v, s).is_err(), "{} must reject {:?}", <&str>::from(v), s);
    }

    #[test]
    fn ip_and_port() {
        assert_eq!(ok(Validator::Ip, "10.129.100.177"), "10.129.100.177");
        assert_eq!(ok(Validator::Ip, "FE80::0:1"), "fe80::1");
        assert_eq!(ok(Validator::Ip, "::ffff:10.0.0.1"), "10.0.0.1", "IPv4-mapped folds to IPv4");
        for s in ["", " 10.0.0.1", "10.0.0.1 ", "10.0.0.256", "10.0.0.1;id", "fe80::1%eth0", "-1", "10.0.0.1\n", "localhost"] {
            no(Validator::Ip, s);
        }
        assert_eq!(ok(Validator::Port, "445"), "445");
        assert_eq!(ok(Validator::Port, "0080"), "80");
        for s in ["0", "65536", "", "-1", "+80", "80 ", "8o", "99999999999", "1e3"] {
            no(Validator::Port, s);
        }
    }

    #[test]
    fn hostname_grammar() {
        assert_eq!(ok(Validator::Hostname, "box.htb"), "box.htb");
        assert_eq!(ok(Validator::Hostname, "DC01.Ironclad.HTB."), "dc01.ironclad.htb");
        assert_eq!(ok(Validator::Hostname, "_ldap._tcp.dc._msdcs.box.htb"), "_ldap._tcp.dc._msdcs.box.htb");
        assert_eq!(ok(Validator::Hostname, "bücher.example"), "xn--bcher-kva.example");
        assert_eq!(ok(Validator::Hostname, "xn--bcher-kva.example"), "xn--bcher-kva.example");
        assert_eq!(hostname("DC01", true).unwrap(), "dc01", "NetBIOS single label");
        no(Validator::Hostname, "dc01");
        let label63 = "a".repeat(63);
        ok(Validator::Hostname, &format!("{label63}.htb"));
        no(Validator::Hostname, &format!("{}a.htb", label63));
        let long = format!("{}.htb", vec!["abcdefghi"; 30].join("."));
        assert!(long.len() > 253);
        no(Validator::Hostname, &long);
    }

    #[test]
    fn hostname_rejects_adversarial_values() {
        for s in [
            "",
            ".",
            "box..htb",
            ".box.htb",
            "-box.htb",
            "box-.htb",
            "box.htb\n10.0.0.1 evil.htb",
            "box.htb #comment",
            "box htb.htb",
            "box.htb\tx",
            "a,b.htb",
            "a=b.htb",
            "\"box.htb\"",
            "'box.htb'",
            "box.htb;id",
            "$(id).htb",
            "`id`.htb",
            "box.htb/../../etc",
            "user@box.htb",
            "box.htb:80",
            "10.0.0.1",
            "1.2.3.4.5",
            "box.htb\u{0}",
            "box\u{202e}.htb",
            "*.box.htb",
            "--help.htb",
        ] {
            no(Validator::Hostname, s);
        }
    }

    #[test]
    fn hosts_and_domain() {
        assert_eq!(ok(Validator::HostnameHosts, "www.box.htb"), "www.box.htb");
        no(Validator::HostnameHosts, "_ldap._tcp.box.htb");
        no(Validator::HostnameHosts, "box.htb\n1.2.3.4 google.com");
        assert_eq!(hostname_hosts("dc01", true).unwrap(), "dc01");
        assert_eq!(ok(Validator::Domain, "Ironclad.HTB"), "ironclad.htb");
        no(Validator::Domain, "ironclad");
        no(Validator::Domain, "ironclad.htb evil");
    }

    #[test]
    fn base_url_canonical_and_adversarial() {
        assert_eq!(ok(Validator::BaseUrl, "http://box.htb"), "http://box.htb:80");
        assert_eq!(ok(Validator::BaseUrl, "HTTPS://Box.HTB/"), "https://box.htb:443");
        assert_eq!(ok(Validator::BaseUrl, "http://10.129.100.177:8080/app"), "http://10.129.100.177:8080/app");
        assert_eq!(ok(Validator::BaseUrl, "http://[FE80::1]:8443"), "http://[fe80::1]:8443");
        assert_eq!(ok(Validator::BaseUrl, "http://dc01:80"), "http://dc01:80");
        for s in [
            "ftp://box.htb",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://user:pw@box.htb",
            "http://user@box.htb",
            "http://box.htb/?q=1",
            "http://box.htb/#frag",
            "http://box.htb/a b",
            "http://box.htb\n-o/tmp/x",
            " http://box.htb",
            "-ohttp://box.htb",
            "http://",
            "box.htb",
            "http://box.htb:99999",
        ] {
            no(Validator::BaseUrl, s);
        }
    }

    #[test]
    fn share_community_word_cpe() {
        for s in ["Public", "IPC$", "C$", "Shared Docs", "backup-2024"] {
            assert_eq!(ok(Validator::Share, s), s);
        }
        let long_share = "x".repeat(81);
        for s in ["", "-c", "a/b", "a\\b", "a;b", "a|b", "a\"b", "a*", "a?", "a\nb", "a\x1b[2Jb", long_share.as_str()] {
            no(Validator::Share, s);
        }
        assert_eq!(ok(Validator::Community, "public"), "public");
        let long_community = "c".repeat(33);
        for s in ["", "-v", "pub lic", "a;b", long_community.as_str()] {
            no(Validator::Community, s);
        }
        assert_eq!(ok(Validator::Word, "OpenSSH"), "OpenSSH");
        assert_eq!(ok(Validator::Word, "9.6p1"), "9.6p1");
        let long_word = "w".repeat(41);
        for s in ["", "--exec", "-x", "a b", "a;b", "$(id)", "a\nb", long_word.as_str()] {
            no(Validator::Word, s);
        }
        assert_eq!(ok(Validator::Cpe, "cpe:/a:samba:samba:4"), "cpe:/a:samba:samba:4");
        ok(Validator::Cpe, "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*");
        let long_cpe = format!("cpe:/{}", "a".repeat(200));
        for s in ["samba", "cpe:/a b", "cpe:/a;id", "cpe:2.3:a:$(id)", long_cpe.as_str()] {
            no(Validator::Cpe, s);
        }
    }

    /// The base DN reaches `ldapsearch -b` as one argv element.
    #[test]
    fn base_dn_rfc4514_shape() {
        for good in [
            "dc=forge,dc=lab",
            "DC=ironclad,DC=htb",
            "OU=Domain Controllers,DC=corp,DC=local",
            "ou=People,o=Forge Industries,c=DE",
            "cn=Doe\\, Jane,ou=Users,dc=corp,dc=local",
            "o=A\\+B,dc=x",
            "cn=x\\2Cy,dc=x",
            "cn=trailing\\ ,dc=x",
            "uid=svc_deploy,ou=People,dc=forge,dc=lab",
            "ou=Benutzer Übersee,dc=corp,dc=de",
            "dc=a",
        ] {
            assert_eq!(ok(Validator::BaseDn, good), good, "unchanged");
        }
        let long = format!("dc={}", "a".repeat(10_000));
        let at_cap = format!("dc={}", "a".repeat(BASE_DN_MAX - 3));
        ok(Validator::BaseDn, &at_cap);
        for bad in [
            "",
            "-oX /tmp/x",
            "-dc=x",
            "dc=forge\n,dc=lab",
            "dc=forge,dc=lab\n",
            "dc=forge\r,dc=lab",
            "dc=forge\u{0},dc=lab",
            "dc=x)(uid=*",
            "(objectClass=*)",
            "dc=*",
            "cn=a*b,dc=x",
            "dc=forge;dc=lab",
            "dc=forge,,dc=lab",
            "dc=forge,",
            "dc=",
            "=forge",
            "forge.lab",
            "dc=a+cn=b",
            "dc=a=b",
            "dc=a\"b",
            "cn=x\\",
            "cn=x\\q",
            "cn=x\\0A,dc=y",
            "cn=x\\4",
            "cn= lead,dc=x",
            "cn=trail ,dc=x",
            "2.5.4.3=x,dc=y",
            "d-c=x",
            "dc=$(id)",
            "dc=a`b`",
            "dc=a/b",
            long.as_str(),
        ] {
            no(Validator::BaseDn, bad);
        }
        assert!(check(Validator::BaseDn, &format!("dc={}", "a".repeat(BASE_DN_MAX - 2))).is_err(), "one over the cap");
        assert_eq!(for_attr(FactKind::DomainInfo, "base_dn"), Some(Validator::BaseDn));
    }

    /// `{url}` is one argv element a fetcher reads; anything a shell or an option parser
    /// could take apart is refused.
    #[test]
    fn url_for_fetching() {
        assert_eq!(ok(Validator::Url, "http://www.forge.lab/backup/notes.txt"), "http://www.forge.lab/backup/notes.txt");
        assert_eq!(ok(Validator::Url, "HTTP://WWW.Forge.LAB:80/backup/notes.txt#top"), "http://www.forge.lab/backup/notes.txt", "default port and fragment dropped");
        assert_eq!(ok(Validator::Url, "https://intranet.forge.lab:8443/a/b.txt?x=1&y=2"), "https://intranet.forge.lab:8443/a/b.txt?x=1&y=2");
        assert_eq!(ok(Validator::Url, "http://10.0.0.5/x"), "http://10.0.0.5/x");
        assert_eq!(ok(Validator::Url, "http://[FE80::1]:8080/x"), "http://[fe80::1]:8080/x");
        assert_eq!(ok(Validator::Url, "http://dc01/x"), "http://dc01/x");
        let long = format!("http://a.lab/{}", "a".repeat(URL_MAX));
        for s in [
            "",
            "-ohttp://a.lab/",
            "--url=http://a.lab/",
            "ftp://a.lab/x",
            "file:///etc/passwd",
            "redis://10.0.0.5:6379/0/k",
            "gopher://a.lab/",
            "http://user:pw@a.lab/x",
            "http://user@a.lab/x",
            "http://a.lab/a b",
            "http://a.lab/x\n-o/tmp/p",
            "http://a.lab/x\r",
            "http://a.lab/\u{1b}]52;c;x\u{7}",
            " http://a.lab/",
            "http://box.htb --script=/tmp/x.nse/",
            "http://$(id).lab/",
            "http://a,b=c.lab/",
            "http://",
            "a.lab/x",
            long.as_str(),
        ] {
            no(Validator::Url, s);
        }
    }

    /// A Redis key reaches `redis-cli` as one element after a read command.
    #[test]
    fn redis_key_strict() {
        for good in ["forge:sso:backend", "session:7f3a9c", "user:{1000}:profile", "cache/a.b_c", "a,b=c", "$(id)", "x"] {
            assert_eq!(ok(Validator::RedisKey, good), good);
        }
        let long = "k".repeat(REDIS_KEY_MAX + 1);
        for bad in ["", "-dash", "--rdb", "weird key", "nl\nkey", "tab\tkey", "a'b\"c", "back\\slash", "tick`", "\u{fffd}x", "ü", "x\u{1b}]52;c;y\u{7}", long.as_str()] {
            no(Validator::RedisKey, bad);
        }
        ok(Validator::RedisKey, &"k".repeat(REDIS_KEY_MAX));
    }

    #[test]
    fn attr_validators_cover_every_validator_and_known_attrs() {
        assert_eq!(for_attr(FactKind::Share, "name"), Some(Validator::Share));
        assert_eq!(for_attr(FactKind::WebRoot, "base_url"), Some(Validator::BaseUrl));
        assert_eq!(for_attr(FactKind::Cred, "secret"), None, "secrets never reach argv");
        assert_eq!(for_attr(FactKind::Service, "product"), None);
        // `{url}` and `{redis_key}` are validated where they render, not as `{req.*}` attributes:
        // a `url` fact may also carry a redis:// key, which `Url` rejects
        assert_eq!(for_attr(FactKind::Url, "url"), None);
        for v in Validator::iter().filter(|v| !matches!(v, Validator::HostnameHosts | Validator::Community | Validator::Url | Validator::RedisKey)) {
            assert!(ATTR_VALIDATORS.iter().any(|(_, _, x)| *x == v), "{:?} unused", v);
        }
        for (kind, attr, _) in ATTR_VALIDATORS {
            assert!(super::super::model::fields(*kind).contains(attr), "{:?}.{} is not a field", kind, attr);
        }
    }
}
