//! Canonical identity keys per kind: IPv6 compressed lowercase, hostnames as lowercase IDNA A-labels without
//! the trailing dot, web roots as `scheme://host:port`, the tech alias table, and so on. Every helper is
//! total: a value that does not parse keeps a trimmed (for names, lowercased) form instead of failing,
//! because identity is computed for whatever a parser emitted. Rejecting bad values is the validators' job.
use super::model::{Fact, Proto, RType, ShareProto, Subject};
use serde::Serialize;
use std::net::IpAddr;

/// IPv4-mapped IPv6 folded to IPv4 (`::ffff:10.0.0.1` → `10.0.0.1`), so two parsers that print
/// one host differently produce one identity.
pub fn ip(addr: IpAddr) -> IpAddr {
    addr.to_canonical()
}

/// `IpAddr` display after [`ip`]: IPv6 compressed lowercase (RFC 5952).
pub fn ip_str(addr: IpAddr) -> String {
    ip(addr).to_string()
}

/// Lowercase IDNA A-label without the trailing dot.
pub fn name(s: &str) -> String {
    let t = s.trim().trim_end_matches('.');
    if t.is_ascii() {
        return t.to_ascii_lowercase();
    }
    idna::domain_to_ascii(t).unwrap_or_else(|_| t.to_lowercase())
}

fn host_of(u: &url::Url) -> Option<String> {
    Some(match u.host()? {
        url::Host::Domain(d) => match d.parse::<IpAddr>() {
            Ok(a) => bracket(ip(a)),
            Err(_) => name(d),
        },
        url::Host::Ipv4(a) => a.to_string(),
        url::Host::Ipv6(a) => bracket(ip(IpAddr::V6(a))),
    })
}

fn bracket(a: IpAddr) -> String {
    match a {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{}]", v6),
    }
}

fn origin(u: &url::Url) -> Option<String> {
    let host = host_of(u)?;
    Some(match u.port_or_known_default() {
        Some(p) => format!("{}://{}:{}", u.scheme(), host, p),
        None => format!("{}://{}", u.scheme(), host),
    })
}

/// Web root identity: `scheme://host:port`, lowercase scheme and host, explicit port, no path.
pub fn web_root(base: &str) -> String {
    let t = base.trim();
    match url::Url::parse(t).ok().as_ref().and_then(origin) {
        Some(o) => o,
        None => t.trim_end_matches('/').to_ascii_lowercase(),
    }
}

/// Full URL identity: lowercase scheme and host, explicit port, no userinfo, no fragment; path and
/// query kept as given (query order kept).
pub fn url(s: &str) -> String {
    let t = s.trim();
    match url::Url::parse(t) {
        Ok(u) => match origin(&u) {
            Some(mut o) => {
                o.push_str(u.path());
                if let Some(q) = u.query() {
                    o.push('?');
                    o.push_str(q);
                }
                o
            }
            None => {
                let mut u = u;
                u.set_fragment(None);
                u.to_string()
            }
        },
        Err(_) => t.split('#').next().unwrap_or_default().to_string(),
    }
}

/// The entity a URL is about: its host as `Ip` or `Name`.
pub fn url_subject(s: &str) -> Option<Subject> {
    let u = url::Url::parse(s.trim()).ok()?;
    Some(match u.host()? {
        url::Host::Domain(d) => match d.parse::<IpAddr>() {
            Ok(a) => Subject::Ip(ip(a)),
            Err(_) => Subject::Name(name(d)),
        },
        url::Host::Ipv4(a) => Subject::Ip(IpAddr::V4(a)),
        url::Host::Ipv6(a) => Subject::Ip(ip(IpAddr::V6(a))),
    })
}

/// Tech alias table: every spelling a parser may emit maps to one canonical name.
pub static TECH_ALIASES: &[(&str, &str)] = &[
    ("nginx", "nginx"),
    ("openresty", "openresty"),
    ("iis", "iis"),
    ("microsoft-iis", "iis"),
    ("microsoft iis", "iis"),
    ("microsoft iis httpd", "iis"),
    ("microsoft-iis httpd", "iis"),
    ("apache", "apache-httpd"),
    ("apache httpd", "apache-httpd"),
    ("apache-httpd", "apache-httpd"),
    ("apache http server", "apache-httpd"),
    ("httpd", "apache-httpd"),
    ("wordpress", "wordpress"),
    ("wp", "wordpress"),
    ("tomcat", "tomcat"),
    ("apache tomcat", "tomcat"),
    ("apache-tomcat", "tomcat"),
    ("apache-coyote", "tomcat"),
    ("apache tomcat/coyote jsp engine", "tomcat"),
    ("jetty", "jetty"),
    ("lighttpd", "lighttpd"),
    ("caddy", "caddy"),
    ("php", "php"),
    ("asp.net", "aspnet"),
    ("microsoft asp.net", "aspnet"),
    ("aspnet", "aspnet"),
    ("node.js", "nodejs"),
    ("nodejs", "nodejs"),
    ("express", "express"),
    ("werkzeug", "werkzeug"),
    ("gunicorn", "gunicorn"),
    ("drupal", "drupal"),
    ("joomla", "joomla"),
    ("jenkins", "jenkins"),
    ("gitlab", "gitlab"),
    ("grafana", "grafana"),
    ("atlassian confluence", "confluence"),
    ("confluence", "confluence"),
    ("atlassian jira", "jira"),
    ("jira", "jira"),
];

/// Canonical tech name: the alias table on the lowercased, whitespace-collapsed name, then on the
/// part before a `/` or `:` version suffix (`nginx/1.24`, wappalyzer's `Nginx:1.24`), else the
/// lowercased name with whitespace replaced by `-`.
pub fn tech(n: &str) -> String {
    let lower = n.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let lookup = |k: &str| TECH_ALIASES.iter().find(|(a, _)| *a == k).map(|(_, c)| c.to_string());
    if let Some(c) = lookup(&lower) {
        return c;
    }
    if let Some(head) = lower.split(['/', ':']).next().map(str::trim) {
        if let Some(c) = lookup(head) {
            return c;
        }
    }
    lower.replace(' ', "-")
}

/// Certificate identity: lowercase hex of the DER's SHA-256, separators removed.
pub fn sha256(s: &str) -> String {
    s.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect::<String>().to_ascii_lowercase()
}

/// DNS record value: A/AAAA as canonical IPs, TXT trimmed, names lowercased without trailing dots
/// (each token of MX/SRV/SOA values).
pub fn dns_value(rtype: RType, v: &str) -> String {
    match rtype {
        RType::Txt => v.trim().to_string(),
        RType::A | RType::Aaaa => v.trim().parse::<IpAddr>().map(ip_str).unwrap_or_else(|_| v.trim().to_ascii_lowercase()),
        _ => v.split_whitespace().map(name).collect::<Vec<_>>().join(" "),
    }
}

/// Lexical path form: repeated `/` and `.` components collapsed. `..` is kept as written.
pub fn path(p: &str) -> String {
    let t = p.trim();
    let abs = t.starts_with('/');
    let parts: Vec<&str> = t.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
    format!("{}{}", if abs { "/" } else { "" }, parts.join("/"))
}

/// An ownership subject (ip or domain).
pub fn ip_or_name(s: &str) -> String {
    match s.trim().parse::<IpAddr>() {
        Ok(a) => ip_str(a),
        Err(_) => name(s),
    }
}

/// A hand-off subject, `ip` or `ip:port` (`[v6]:port`), with the IP canonical.
pub fn handoff_subject(s: &str) -> String {
    let t = s.trim();
    if let Ok(a) = t.parse::<IpAddr>() {
        return ip_str(a);
    }
    if let Some((h, p)) = split_ip_port(t) {
        return match ip(h) {
            IpAddr::V4(v4) => format!("{}:{}", v4, p),
            IpAddr::V6(v6) => format!("[{}]:{}", v6, p),
        };
    }
    t.to_string()
}

fn split_ip_port(t: &str) -> Option<(IpAddr, u16)> {
    let (h, p) = match t.strip_prefix('[') {
        Some(rest) => rest.split_once("]:")?,
        None => t.rsplit_once(':')?,
    };
    Some((h.parse().ok()?, p.parse().ok()?))
}

/// The IP of a hand-off subject, if it has one.
pub fn handoff_ip(s: &str) -> Option<IpAddr> {
    let t = s.trim();
    t.parse::<IpAddr>().ok().or_else(|| split_ip_port(t).map(|(a, _)| a)).map(ip)
}

fn proto(p: Proto) -> &'static str {
    p.into()
}

fn opt_port(p: Option<u16>) -> String {
    p.map(|p| p.to_string()).unwrap_or_default()
}

/// snake_case form of a serde unit enum.
pub(crate) fn snake<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|x| x.as_str().map(str::to_string)).unwrap_or_default()
}

/// Share identity name: SMB names are case-insensitive, so they are case-folded.
pub fn share_name(p: ShareProto, n: &str) -> String {
    match p {
        ShareProto::Smb => n.to_lowercase(),
        _ => n.to_string(),
    }
}

/// The canonical identity of `fact`.
///
/// `access` keys on `ip|port|principal|level`, not `ip|port|principal`: the legacy engine writes
/// several levels for one principal (`(unspecified)` with `admin` and `domain_admin`), and without
/// the level those rows would collapse into one fact and the compat view could not show each
/// migrated row once.
pub fn of(fact: &Fact) -> String {
    match fact {
        Fact::Host(h) => ip_str(h.ip),
        Fact::Network(n) => n.cidr.trunc().to_string(),
        Fact::Port(p) => format!("{}|{}|{}", ip_str(p.ip), p.port, proto(p.proto)),
        Fact::Service(s) => format!("{}|{}|{}", ip_str(s.ip), s.port, proto(s.proto)),
        Fact::Hostname(h) => name(&h.fqdn),
        Fact::Resolution(r) => format!("{}|{}", name(&r.name), ip_str(r.ip)),
        Fact::DnsRecord(d) => format!("{}|{}|{}", name(&d.name), <&str>::from(d.rtype), dns_value(d.rtype, &d.value)),
        Fact::Nameserver(n) => format!("{}|{}", name(&n.domain), ip_str(n.ip)),
        Fact::Domain(d) => name(&d.name),
        Fact::DomainInfo(d) => name(&d.dns_name),
        Fact::Vhost(v) => format!("{}|{}|{}", ip_str(v.ip), v.port, name(&v.hostname)),
        Fact::WebRoot(w) => web_root(&w.base_url),
        Fact::Url(u) => url(&u.url),
        Fact::Tech(t) => format!("{}|{}", web_root(&t.web_root), tech(&t.name)),
        Fact::Cert(c) => sha256(&c.sha256),
        Fact::Ownership(o) => format!("{}|{}", ip_or_name(&o.subject), snake(&o.source)),
        Fact::Share(s) => format!("{}|{}|{}", ip_str(s.ip), snake(&s.proto), share_name(s.proto, &s.name)),
        Fact::Loot(l) => path(&l.path),
        Fact::User(u) => format!("{}|{}", u.domain.as_deref().map(name).unwrap_or_default(), u.principal.trim().to_lowercase()),
        Fact::PasswordPolicy(p) => ip_str(p.ip),
        Fact::Vuln(v) => format!(
            "{}|{}|{}|{}|{}",
            ip_str(v.ip),
            opt_port(v.port),
            v.web_root.as_deref().map(web_root).unwrap_or_default(),
            v.source.trim(),
            v.reference.trim()
        ),
        Fact::Cred(c) => format!("{}|{}|{}", ip_str(c.ip), c.principal, c.secret),
        Fact::Access(a) => format!("{}|{}|{}|{}", ip_str(a.ip), opt_port(a.port), a.principal, a.level),
        Fact::AuthSurface(a) => format!("{}|{}|{}", ip_str(a.ip), a.port, a.kind.trim()),
        Fact::Misconfig(m) => format!("{}|{}|{}", ip_str(m.ip), opt_port(m.port), m.kind.trim()),
        Fact::NtlmInfo(n) => format!("{}|{}", ip_str(n.ip), n.port),
        Fact::Dc(d) => ip_str(d.ip),
        Fact::ClockSkew(c) => ip_str(c.ip),
        Fact::GeneratedFile(g) => format!("{}|{}", g.kind.trim(), path(&g.path)),
        Fact::Handoff(h) => format!("{}|{}", handoff_subject(&h.subject), snake(&h.reason)),
        Fact::Unmatched(u) => format!("{}|{}|{}", ip_str(u.ip), u.port, proto(u.proto)),
    }
}

pub fn subject(fact: &Fact) -> Subject {
    let sip = |a: IpAddr| Subject::Ip(ip(a));
    match fact {
        Fact::Host(h) => sip(h.ip),
        Fact::Network(n) => sip(n.cidr.trunc().network()),
        Fact::Port(p) => sip(p.ip),
        Fact::Service(s) => sip(s.ip),
        Fact::Hostname(h) => Subject::Name(name(&h.fqdn)),
        Fact::Resolution(r) => Subject::Name(name(&r.name)),
        Fact::DnsRecord(d) => Subject::Name(name(&d.name)),
        Fact::Nameserver(n) => sip(n.ip),
        Fact::Domain(d) => Subject::Domain(name(&d.name)),
        Fact::DomainInfo(d) => Subject::Domain(name(&d.dns_name)),
        Fact::Vhost(v) => Subject::Name(name(&v.hostname)),
        Fact::WebRoot(w) => match &w.hostname {
            Some(h) if !h.trim().is_empty() => Subject::Name(name(h)),
            _ => sip(w.ip),
        },
        Fact::Url(u) => url_subject(&u.url).unwrap_or_else(|| Subject::Name(String::new())),
        Fact::Tech(t) => url_subject(&t.web_root).unwrap_or_else(|| Subject::Name(String::new())),
        Fact::Cert(c) => Subject::Cert(sha256(&c.sha256)),
        Fact::Ownership(o) => match o.subject.trim().parse::<IpAddr>() {
            Ok(a) => sip(a),
            Err(_) => Subject::Domain(name(&o.subject)),
        },
        Fact::Share(s) => sip(s.ip),
        Fact::Loot(l) => url_subject(&l.origin).unwrap_or_else(|| Subject::Name(String::new())),
        Fact::User(u) => Subject::Domain(u.domain.as_deref().map(name).unwrap_or_default()),
        Fact::PasswordPolicy(p) => sip(p.ip),
        Fact::Vuln(v) => sip(v.ip),
        Fact::Cred(c) => sip(c.ip),
        Fact::Access(a) => sip(a.ip),
        Fact::AuthSurface(a) => sip(a.ip),
        Fact::Misconfig(m) => sip(m.ip),
        Fact::NtlmInfo(n) => sip(n.ip),
        Fact::Dc(d) => sip(d.ip),
        Fact::ClockSkew(c) => sip(c.ip),
        // a generated file is about nothing on the target; its path keeps it unique
        Fact::GeneratedFile(g) => Subject::Name(path(&g.path)),
        Fact::Handoff(h) => match handoff_ip(&h.subject) {
            Some(a) => Subject::Ip(a),
            None => Subject::Name(h.subject.trim().to_string()),
        },
        Fact::Unmatched(u) => sip(u.ip),
    }
}

/// The port a fact is about, for the `facts.port` column.
pub fn port(fact: &Fact) -> Option<u16> {
    match fact {
        Fact::Port(p) => Some(p.port),
        Fact::Service(s) => Some(s.port),
        Fact::Vhost(v) => Some(v.port),
        Fact::WebRoot(w) => Some(w.port),
        Fact::AuthSurface(a) => Some(a.port),
        Fact::NtlmInfo(n) => Some(n.port),
        Fact::Unmatched(u) => Some(u.port),
        Fact::Vuln(v) => v.port,
        Fact::Access(a) => a.port,
        Fact::Misconfig(m) => m.port,
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::model::*;
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn v4() -> IpAddr {
        "10.129.100.177".parse().unwrap()
    }

    fn mapped() -> IpAddr {
        "::ffff:10.129.100.177".parse().unwrap()
    }

    fn set(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn svc(ip: IpAddr, product: &str) -> Fact {
        Fact::Service(Service {
            ip,
            port: 445,
            proto: Proto::Tcp,
            canon: "smb".into(),
            name: "microsoft-ds".into(),
            product: product.into(),
            version: String::new(),
            extra: String::new(),
            tunnel: String::new(),
            cpe: BTreeSet::new(),
            scripts: BTreeMap::new(),
            fingerprint: String::new(),
        })
    }

    #[test]
    fn identity_per_arm() {
        let ip = v4();
        let cases: Vec<(Fact, &str)> = vec![
            (Fact::Host(Host { ip: mapped(), provider: None, cdn: false }), "10.129.100.177"),
            (Fact::Network(Network { cidr: "10.129.100.177/16".parse().unwrap(), via: "snmp".into() }), "10.129.0.0/16"),
            (Fact::Port(Port { ip, port: 445, proto: Proto::Tcp, state: PortState::Open }), "10.129.100.177|445|tcp"),
            (svc(ip, "Samba smbd"), "10.129.100.177|445|tcp"),
            (Fact::Hostname(Hostname { fqdn: "Box.HTB.".into(), via: BTreeSet::new() }), "box.htb"),
            (Fact::Resolution(Resolution { name: "BOX.htb".into(), ip, via: ResolveVia::SystemDns }), "box.htb|10.129.100.177"),
            (Fact::DnsRecord(DnsRecord { name: "box.htb".into(), rtype: RType::Ns, value: "NS1.Box.HTB.".into() }), "box.htb|ns|ns1.box.htb"),
            (Fact::DnsRecord(DnsRecord { name: "box.htb".into(), rtype: RType::Txt, value: "  v=spf1 -all ".into() }), "box.htb|txt|v=spf1 -all"),
            (Fact::DnsRecord(DnsRecord { name: "box.htb".into(), rtype: RType::Mx, value: "10 Mail.Box.htb.".into() }), "box.htb|mx|10 mail.box.htb"),
            (Fact::Nameserver(Nameserver { domain: "Box.htb".into(), ip, host: Some("ns1.box.htb".into()) }), "box.htb|10.129.100.177"),
            (Fact::Domain(Domain { name: "BOX.HTB".into(), kind: DomainKind::Internal }), "box.htb"),
            (
                Fact::DomainInfo(DomainInfo { dns_name: "Ironclad.htb".into(), netbios: Some("IRONCLAD".into()), sid: None, functional_level: None, forest: None, base_dn: None }),
                "ironclad.htb",
            ),
            (Fact::Vhost(Vhost { ip, port: 80, hostname: "WWW.box.htb".into() }), "10.129.100.177|80|www.box.htb"),
            (
                Fact::WebRoot(WebRoot { base_url: "HTTP://Box.htb/".into(), ip, port: 80, hostname: Some("box.htb".into()), status: None, title: None, page: None, redirect_target: None, reach: Reach::HostsBlock }),
                "http://box.htb:80",
            ),
            (Fact::Url(Url { url: "HTTP://Box.htb/login?b=2&a=1#top".into(), status: None, kind: UrlKind::Form }), "http://box.htb:80/login?b=2&a=1"),
            (Fact::Tech(Tech { web_root: "https://box.htb".into(), name: "Microsoft IIS httpd".into(), version: None }), "https://box.htb:443|iis"),
            (
                Fact::Cert(Cert { sha256: "AB:CD:EF".into(), served_by: BTreeSet::new(), cn: None, sans: BTreeSet::new(), org: None, issuer: None, not_after: None, self_signed: false }),
                "abcdef",
            ),
            (Fact::Ownership(Ownership { subject: "Box.htb".into(), source: OwnSource::Rdap, org: None, asn: None, netblock: None }), "box.htb|rdap"),
            (
                Fact::Share(Share {
                    ip,
                    proto: ShareProto::Smb,
                    name: "PUBLIC".into(),
                    share_type: None,
                    comment: None,
                    access: ShareAccess::Listed,
                    via: None,
                    entries_sample: vec![],
                    entry_count: None,
                }),
                "10.129.100.177|smb|public",
            ),
            (Fact::Loot(Loot { path: "/data//loot/./7/notes.txt".into(), kind: LootKind::Text, origin: "smb://10.129.100.177/Public".into(), size: 1 }), "/data/loot/7/notes.txt"),
            (Fact::User(User { principal: "JSmith".into(), domain: Some("Ironclad.HTB".into()), sources: BTreeSet::new(), display_name: None }), "ironclad.htb|jsmith"),
            (Fact::PasswordPolicy(PasswordPolicy { ip, lockout_threshold: None, lockout_window_min: None, min_length: None, complexity: None }), "10.129.100.177"),
            (
                Fact::Vuln(Vuln {
                    ip,
                    port: Some(80),
                    web_root: Some("http://box.htb/".into()),
                    source: "vulnx".into(),
                    reference: "CVE-2021-41773".into(),
                    title: "t".into(),
                    cves: BTreeSet::new(),
                    severity: Severity::High,
                    kev: false,
                    poc: false,
                    template: None,
                    epss: None,
                }),
                "10.129.100.177|80|http://box.htb:80|vulnx|CVE-2021-41773",
            ),
            (Fact::Cred(Cred { ip, service: None, principal: "admin".into(), secret: "Admin!".into(), kind: CredKind::DefaultLogin }), "10.129.100.177|admin|Admin!"),
            (Fact::Access(Access { ip, port: Some(21), principal: "anonymous".into(), level: "read".into() }), "10.129.100.177|21|anonymous|read"),
            (Fact::Access(Access { ip, port: None, principal: "(unspecified)".into(), level: "admin".into() }), "10.129.100.177||(unspecified)|admin"),
            (Fact::AuthSurface(AuthSurface { ip, port: 5985, kind: "winrm".into(), detail: "ntlm".into() }), "10.129.100.177|5985|winrm"),
            (Fact::Misconfig(Misconfig { ip, port: None, kind: "smb_signing_not_required".into(), detail: String::new() }), "10.129.100.177||smb_signing_not_required"),
            (
                Fact::NtlmInfo(NtlmInfo { ip, port: 445, netbios_domain: "A".into(), dns_domain: "a.htb".into(), dns_computer: "dc.a.htb".into(), os_build: String::new() }),
                "10.129.100.177|445",
            ),
            (Fact::Dc(Dc { ip, domain: "a.htb".into(), roles: BTreeSet::new(), srv_evidence: BTreeSet::new() }), "10.129.100.177"),
            (Fact::ClockSkew(ClockSkew { ip, skew_secs: 3 }), "10.129.100.177"),
            (Fact::GeneratedFile(GeneratedFile { kind: "krb5_conf".into(), path: "/data//krb5.conf".into() }), "krb5_conf|/data/krb5.conf"),
            (Fact::Handoff(Handoff { subject: "::ffff:10.129.100.177:8080".into(), reason: HandoffReason::DefaultLogin, fact_id: 9 }), "10.129.100.177:8080|default_login"),
            (Fact::Unmatched(Unmatched { ip, port: 9999, proto: Proto::Udp, canon: "unknown".into() }), "10.129.100.177|9999|udp"),
        ];
        for (fact, want) in &cases {
            assert_eq!(of(fact), *want, "{:?}", fact.kind());
        }
        // every kind is covered
        let kinds: BTreeSet<&str> = cases.iter().map(|(f, _)| <&str>::from(f.kind())).collect();
        assert_eq!(kinds.len(), <FactKind as strum::IntoEnumIterator>::iter().count());
    }

    #[test]
    fn cross_parser_same_entity_has_one_identity() {
        // nerva prints the mapped form, nmap the plain one
        assert_eq!(of(&svc(mapped(), "")), of(&svc(v4(), "Samba smbd")));
        // a redirect parser and a cert parser spell the name differently
        let h = |s: &str| of(&Fact::Hostname(Hostname { fqdn: s.into(), via: BTreeSet::new() }));
        assert_eq!(h("BOX.HTB."), h("box.htb"));
        assert_eq!(h("bücher.example"), h("xn--bcher-kva.example"));
        // httpx gives an origin, a crawler a URL with a trailing slash
        let w = |s: &str| of(&Fact::WebRoot(WebRoot { base_url: s.into(), ip: v4(), port: 443, hostname: None, status: None, title: None, page: None, redirect_target: None, reach: Reach::Direct }));
        assert_eq!(w("https://box.htb"), w("HTTPS://BOX.htb:443/"));
        // whatweb and wappalyzer name the same server differently
        let t = |s: &str| of(&Fact::Tech(Tech { web_root: "http://box.htb".into(), name: s.into(), version: None }));
        assert_eq!(t("Apache httpd"), t("apache"));
        assert_eq!(t("Apache/2.4.58"), t("apache-httpd"));
        assert_eq!(t("Nginx:1.24.0"), t("nginx"));
        // tlsx prints the fingerprint plain, nmap with colons and upper case; sightings differ
        let c = |sha: &str, by: (IpAddr, u16)| {
            of(&Fact::Cert(Cert { sha256: sha.into(), served_by: BTreeSet::from([by]), cn: None, sans: set(&[]), org: None, issuer: None, not_after: None, self_signed: true }))
        };
        assert_eq!(c("AB:CD:EF:01", (v4(), 443)), c("abcdef01", (v4(), 8443)), "served_by is not part of the identity");
        // a Nameserver: one per (zone, ip), whatever the NS host name
        let ns = |d: &str, host: Option<&str>| of(&Fact::Nameserver(Nameserver { domain: d.into(), ip: v4(), host: host.map(Into::into) }));
        assert_eq!(ns("Box.HTB.", Some("ns1.box.htb")), ns("box.htb", None));
        assert_ne!(ns("box.htb", None), ns("other.htb", None));
        // SMB share names are case-insensitive, NFS paths are not
        let sh = |p: ShareProto, n: &str| {
            of(&Fact::Share(Share { ip: v4(), proto: p, name: n.into(), share_type: None, comment: None, access: ShareAccess::Unknown, via: None, entries_sample: vec![], entry_count: None }))
        };
        assert_eq!(sh(ShareProto::Smb, "Public"), sh(ShareProto::Smb, "PUBLIC"));
        assert_ne!(sh(ShareProto::Nfs, "/Export"), sh(ShareProto::Nfs, "/export"));
    }

    #[test]
    fn subjects() {
        let ip = v4();
        assert_eq!(subject(&svc(mapped(), "")), Subject::Ip(ip));
        assert_eq!(subject(&Fact::Resolution(Resolution { name: "Box.htb".into(), ip, via: ResolveVia::TargetDns })), Subject::Name("box.htb".into()));
        assert_eq!(subject(&Fact::Nameserver(Nameserver { domain: "box.htb".into(), ip, host: None })), Subject::Ip(ip));
        assert_eq!(subject(&Fact::Domain(Domain { name: "box.htb".into(), kind: DomainKind::Internal })), Subject::Domain("box.htb".into()));
        assert_eq!(subject(&Fact::Cert(Cert { sha256: "AB".into(), served_by: BTreeSet::new(), cn: None, sans: set(&[]), org: None, issuer: None, not_after: None, self_signed: false })), Subject::Cert("ab".into()));
        let root = |h: Option<&str>| subject(&Fact::WebRoot(WebRoot { base_url: "http://x:80".into(), ip, port: 80, hostname: h.map(Into::into), status: None, title: None, page: None, redirect_target: None, reach: Reach::Direct }));
        assert_eq!(root(None), Subject::Ip(ip));
        assert_eq!(root(Some("Box.htb")), Subject::Name("box.htb".into()));
        assert_eq!(subject(&Fact::Url(Url { url: "http://10.129.100.177:8080/x".into(), status: None, kind: UrlKind::Page })), Subject::Ip(ip));
        assert_eq!(subject(&Fact::Loot(Loot { path: "/l/a".into(), kind: LootKind::Text, origin: "smb://10.129.100.177/Public".into(), size: 0 })), Subject::Ip(ip));
        assert_eq!(subject(&Fact::Handoff(Handoff { subject: "10.129.100.177:8080".into(), reason: HandoffReason::Password, fact_id: 1 })), Subject::Ip(ip));
        assert_eq!(subject(&Fact::Handoff(Handoff { subject: "[fe80::1]:22".into(), reason: HandoffReason::Password, fact_id: 1 })), Subject::Ip("fe80::1".parse().unwrap()));
        assert_eq!(Subject::Name("box.htb".into()).to_string(), "name:box.htb");
    }

    #[test]
    fn helpers() {
        assert_eq!(web_root("not a url"), "not a url");
        assert_eq!(url("http://u:p@Box.htb:8080/a/../b?x=1&y=2#f"), "http://box.htb:8080/b?x=1&y=2", "userinfo and fragment dropped, query order kept");
        assert_eq!(dns_value(RType::A, " 10.0.0.1 "), "10.0.0.1");
        assert_eq!(dns_value(RType::Aaaa, "FE80::0:1"), "fe80::1");
        assert_eq!(dns_value(RType::Srv, "0 5 389 DC.Box.htb."), "0 5 389 dc.box.htb");
        assert_eq!(handoff_subject("10.0.0.1"), "10.0.0.1");
        assert_eq!(handoff_subject("fe80::1:80"), "fe80::1:80", "a bare IPv6 is read as an address, not ip:port");
        assert_eq!(tech("Some  New   Thing"), "some-new-thing");
        assert_eq!(path("rel//a/./b"), "rel/a/b");
    }
}
