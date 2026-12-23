//! Nmap XML (one handler per NSE script id) and nerva service identification. nmap XML is read
//! whole (capped) after two repairs so a hostile banner can't cost the document: control characters
//! are parked in the private-use plane and restored before sanitising, and a truncated file is cut
//! back to its last complete `<host>`.
use super::pd::{
    cves_in, get_bool, http_url, url_name, get_str, get_strs, has_controls, hostname, hostname_fact, ip, kind_id, line, port_of, read_doc, severity, text, json_lines, trigger_ip,
    domain, Emit,
};
use super::{Captured, ParseCtx, Parser};
use crate::fact::model::{
    Access, AuthSurface, ClockSkew, Cred, CredKind, DomainInfo, HostnameSource, Misconfig, NtlmInfo, Port, PortState, Proto, Service, Severity, Vuln,
};
use crate::fact::{validate, Confidence, Fact, FactRecord};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::OnceLock;

/// Map nmap's (and nerva's) service names onto the short `canon` names lanes key on.
pub(super) fn canon(name: &str, tunnel: &str) -> String {
    let n = name.trim().to_ascii_lowercase();
    let tls = tunnel.eq_ignore_ascii_case("ssl") || tunnel.eq_ignore_ascii_case("tls") || n.starts_with("ssl/");
    let n = n.trim_start_matches("ssl/");
    if (n.starts_with("http") && n != "http-rpc-epmap" && !n.starts_with("http-proxy")) || n == "www" {
        return if tls || n.starts_with("https") { "https".into() } else { "http".into() };
    }
    match n {
        "microsoft-ds" | "netbios-ssn" | "smb" | "smb2" => "smb".into(),
        "domain" | "dns" => "dns".into(),
        "ms-wbt-server" | "rdp" => "rdp".into(),
        "ldap" | "ldaps" | "ldapssl" => "ldap".into(),
        "rpcbind" | "sunrpc" | "rpc" => "rpc".into(),
        "mongod" | "mongodb" => "mongodb".into(),
        "postgres" | "postgresql" => "postgresql".into(),
        "mariadb" | "mysql" => "mysql".into(),
        "mssql" | "ms-sql-s" | "ms-sql" => "ms-sql-s".into(),
        "kerberos-sec" | "kerberos" => "kerberos".into(),
        "oracledb" | "oracle" | "oracle-tns" => "oracle-tns".into(),
        "ssl" | "tls" | "tcpwrapped" | "unknown" | "" => "unknown".into(),
        other => {
            let k: String = other.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).take(40).collect();
            if validate::word(&k).is_ok() {
                k
            } else {
                "unknown".into()
            }
        }
    }
}

fn fingerprint(canon: &str, product: &str, version: &str, tunnel: &str) -> String {
    format!("{}|{}|{}|{}", canon, product, version, tunnel).to_lowercase()
}

// =============================================================================================
// nmap XML
// =============================================================================================

/// `nmap_xml`: nmap XML incl. NSE to port, service, misconfig, auth_surface, ntlm_info, clock_skew,
/// access, cred, vuln, domain_info, hostname. A `-sV` probe is Observed; a port-table guess
/// (`method="table"`) is Derived, so it never overrides nerva's probe.
pub struct NmapXml;

impl Parser for NmapXml {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "nmap_xml");
        let xml = prepare_xml(&read_doc(out));
        let opts = || roxmltree::ParsingOptions { allow_dtd: true, nodes_limit: 4_000_000, ..Default::default() };
        let doc = match roxmltree::Document::parse_with_options(&xml, opts()) {
            Ok(d) => d,
            Err(_) => {
                let Some(cut) = xml.rfind("</host>") else { return e.finish() };
                let salvaged = format!("{}\n</nmaprun>\n", &xml[..cut + "</host>".len()]);
                match roxmltree::Document::parse_with_options(&salvaged, opts()) {
                    Ok(d) => {
                        // the salvaged document borrows `salvaged`: parse the hosts before it drops
                        for host in d.descendants().filter(|n| n.has_tag_name("host")) {
                            nmap_host(&mut e, host);
                        }
                        return e.finish();
                    }
                    Err(_) => return e.finish(),
                }
            }
        };
        for host in doc.descendants().filter(|n| n.has_tag_name("host")) {
            nmap_host(&mut e, host);
        }
        e.finish()
    }
}

const PUA: u32 = 0xE000;

/// Park control characters (raw, or as character references XML 1.0 forbids) in U+E000–U+E01F so
/// the document parses; [`unpark`] restores them before sanitising.
fn prepare_xml(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let u = c as u32;
        if u < 0x20 && !matches!(c, '\t' | '\n' | '\r') {
            out.push(char::from_u32(PUA + u).unwrap_or('\u{fffd}'));
        } else {
            out.push(c);
        }
    }
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"&#(?:[xX]([0-9a-fA-F]{1,6})|([0-9]{1,7}));").expect("static regex"));
    re.replace_all(&out, |c: &regex::Captures| {
        let v = c.get(1).and_then(|h| u32::from_str_radix(h.as_str(), 16).ok()).or_else(|| c.get(2).and_then(|d| d.as_str().parse().ok())).unwrap_or(0xfffd);
        if v < 0x20 && !matches!(v, 0x9 | 0xa | 0xd) {
            format!("&#x{:X};", PUA + v)
        } else if v > 0x10ffff || (0xd800..0xe000).contains(&v) || v == 0xfffe || v == 0xffff {
            "&#xFFFD;".to_string()
        } else {
            c[0].to_string()
        }
    })
    .into_owned()
}

fn unpark(s: &str) -> String {
    s.chars()
        .map(|c| {
            let u = c as u32;
            if (PUA..PUA + 0x20).contains(&u) {
                char::from_u32(u - PUA).unwrap_or('\u{fffd}')
            } else {
                c
            }
        })
        .collect()
}

/// An attribute of an nmap element as one sanitised display line.
fn attr(n: roxmltree::Node, k: &str, max: usize) -> String {
    n.attribute(k).map(|v| line(&unpark(v), max)).unwrap_or_default()
}

/// The raw (control characters restored, not yet sanitised) attribute, for validators.
fn attr_raw(n: roxmltree::Node, k: &str) -> Option<String> {
    n.attribute(k).map(unpark)
}

fn nmap_host(e: &mut Emit, host: roxmltree::Node) {
    let Some(addr) = host
        .children()
        .filter(|c| c.has_tag_name("address") && matches!(c.attribute("addrtype"), Some("ipv4") | Some("ipv6")))
        .find_map(|c| c.attribute("addr").and_then(ip))
    else {
        return;
    };
    for hn in host.descendants().filter(|n| n.has_tag_name("hostname") && n.attribute("type") == Some("PTR")) {
        if let Some(Ok(n)) = attr_raw(hn, "name").map(|r| hostname(&r)) {
            e.push(hostname_fact(n.clone(), HostnameSource::Ptr), Confidence::Observed, &format!("nmap PTR {} → {}", addr, n));
        }
    }
    let ports: Vec<roxmltree::Node> = host.children().filter(|c| c.has_tag_name("ports")).flat_map(|p| p.children().filter(|c| c.has_tag_name("port"))).collect();
    let open_tcp = |p: u16| {
        ports.iter().any(|n| {
            n.attribute("protocol") == Some("tcp")
                && n.attribute("portid").and_then(|x| x.parse::<u16>().ok()) == Some(p)
                && n.children().any(|s| s.has_tag_name("state") && s.attribute("state") == Some("open"))
        })
    };
    let smb_port = if open_tcp(445) {
        Some(445)
    } else if open_tcp(139) {
        Some(139)
    } else {
        None
    };
    let mut services: Vec<(Service, Confidence, String)> = Vec::new();
    for pn in &ports {
        let proto = if pn.attribute("protocol") == Some("udp") { Proto::Udp } else { Proto::Tcp };
        let Some(port) = pn.attribute("portid").and_then(|p| p.parse::<u16>().ok()).filter(|p| *p > 0) else { continue };
        let st = pn.children().find(|c| c.has_tag_name("state")).and_then(|s| s.attribute("state")).unwrap_or("");
        let state = match st {
            "open" => PortState::Open,
            "open|filtered" => PortState::OpenFiltered,
            "filtered" | "closed|filtered" => PortState::Filtered,
            "closed" => PortState::Closed,
            _ => continue,
        };
        let pstr: &str = proto.into();
        e.push(Fact::Port(Port { ip: addr, port, proto, state }), Confidence::Observed, &format!("nmap {}/{} {}", port, pstr, st));
        if !matches!(state, PortState::Open | PortState::OpenFiltered) {
            continue;
        }
        let svc_node = pn.children().find(|c| c.has_tag_name("service"));
        let scripts: Vec<roxmltree::Node> = pn.children().filter(|c| c.has_tag_name("script")).collect();
        if svc_node.is_none() && scripts.is_empty() {
            continue;
        }
        let (name, product, version, extra, tunnel, probed) = match svc_node {
            Some(s) => (attr(s, "name", 64), attr(s, "product", 128), attr(s, "version", 64), attr(s, "extrainfo", 256), attr(s, "tunnel", 16), s.attribute("method") == Some("probed")),
            None => Default::default(),
        };
        let mut cpe = BTreeSet::new();
        if let Some(s) = svc_node {
            for c in s.children().filter(|c| c.has_tag_name("cpe")) {
                if let Some(t) = c.text().map(unpark) {
                    if let Ok(v) = validate::cpe(t.trim()) {
                        cpe.insert(v);
                    }
                }
            }
        }
        let mut svc = Service {
            ip: addr,
            port,
            proto,
            canon: canon(&name, &tunnel),
            name,
            product,
            version,
            extra,
            tunnel,
            cpe,
            scripts: BTreeMap::new(),
            fingerprint: String::new(),
        };
        let mut conf = if probed { Confidence::Observed } else { Confidence::Derived };
        for sn in &scripts {
            let Some(hit) = Hit::new(*sn, addr, Some(port), smb_port) else { continue };
            if hit.id == "banner" && svc.canon == "unknown" {
                if let Some((c, product)) = banner_canon(&hit.out) {
                    svc.canon = c.into();
                    if svc.product.is_empty() {
                        svc.product = product;
                    }
                    conf = Confidence::Observed;
                }
            }
            svc.scripts.insert(hit.id.clone(), hit.out.clone());
            script(e, &hit);
        }
        svc.fingerprint = fingerprint(&svc.canon, &svc.product, &svc.version, &svc.tunnel);
        let ev = format!("nmap {}/{} {} {} {} {}", port, pstr, svc.name, svc.product, svc.version, svc.extra);
        services.push((svc, conf, ev));
    }
    for hs in host.children().filter(|c| c.has_tag_name("hostscript")) {
        for sn in hs.children().filter(|c| c.has_tag_name("script")) {
            let Some(hit) = Hit::new(sn, addr, None, smb_port) else { continue };
            if let Some(p) = smb_port {
                if let Some((svc, _, _)) = services.iter_mut().find(|(s, _, _)| s.port == p && s.proto == Proto::Tcp) {
                    svc.scripts.insert(hit.id.clone(), hit.out.clone());
                }
            }
            script(e, &hit);
        }
    }
    for (svc, conf, ev) in services {
        e.push(Fact::Service(svc), conf, &ev);
    }
}

/// One NSE result: where it ran and its sanitised output.
struct Hit<'a, 'i> {
    ip: IpAddr,
    port: Option<u16>,
    smb_port: Option<u16>,
    node: roxmltree::Node<'a, 'i>,
    id: String,
    /// sanitised multi-line output
    out: String,
}

impl<'a, 'i> Hit<'a, 'i> {
    fn new(node: roxmltree::Node<'a, 'i>, ip: IpAddr, port: Option<u16>, smb_port: Option<u16>) -> Option<Hit<'a, 'i>> {
        let id = node.attribute("id").map(|s| line(&unpark(s), 64)).filter(|s| !s.is_empty() && validate::word(s).is_ok())?;
        let out = text(&unpark(node.attribute("output").unwrap_or("")), 4096);
        Some(Hit { ip, port, smb_port, node, id, out })
    }

    /// A field by key: a structured `<elem key=…>` anywhere in the result, else a `key: value`
    /// line of the output.
    fn field(&self, key: &str) -> Option<String> {
        let from_elem = self
            .node
            .descendants()
            .find(|n| n.has_tag_name("elem") && n.attribute("key").is_some_and(|k| k.eq_ignore_ascii_case(key)))
            .and_then(|n| n.text())
            .map(|t| line(&unpark(t), 512))
            .filter(|t| !t.is_empty());
        from_elem.or_else(|| {
            self.out.lines().find_map(|l| {
                let (k, v) = l.trim().split_once(':')?;
                (k.trim().eq_ignore_ascii_case(key) && !v.trim().is_empty()).then(|| line(v, 512))
            })
        })
    }

    /// The raw elem text (controls restored, unsanitised) for values that must be validated.
    fn field_raw(&self, key: &str) -> Option<String> {
        self.node
            .descendants()
            .find(|n| n.has_tag_name("elem") && n.attribute("key").is_some_and(|k| k.eq_ignore_ascii_case(key)))
            .and_then(|n| n.text())
            .map(unpark)
            .or_else(|| {
                let raw = unpark(self.node.attribute("output").unwrap_or(""));
                raw.lines().find_map(|l| {
                    let (k, v) = l.trim().split_once(':')?;
                    k.trim().eq_ignore_ascii_case(key).then(|| v.trim().to_string())
                })
            })
    }

    fn has(&self, needle: &str) -> bool {
        self.out.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
    }

    fn ev(&self, what: &str) -> String {
        match self.port {
            Some(p) => format!("nmap {} {}:{}: {}", self.id, self.ip, p, what),
            None => format!("nmap {} {}: {}", self.id, self.ip, what),
        }
    }

    fn misconfig(&self, e: &mut Emit, port: Option<u16>, kind: &str, detail: &str) {
        e.push(Fact::Misconfig(Misconfig { ip: self.ip, port, kind: kind.into(), detail: line(detail, 300) }), Confidence::Observed, &self.ev(kind));
    }

    fn anonymous(&self, e: &mut Emit, what: &str) {
        e.push(Fact::Access(Access { ip: self.ip, port: self.port, principal: "anonymous".into(), level: "anonymous".into() }), Confidence::Observed, &self.ev(what));
    }
}

/// Script ids whose output is kept only in `Service.scripts` (no fact of their own): version and
/// inventory detail that `searchsploit`/`vulnx`, the report and the LLM read from there.
pub(super) const TEXT_ONLY_SCRIPTS: &[&str] = &[
    "ssh-hostkey",
    "ftp-syst",
    "imap-capabilities",
    "pop3-capabilities",
    "ms-sql-info",
    "mysql-info",
    "mongodb-info",
    "oracle-tns-version",
    "rmi-dumpregistry",
    "ipmi-version",
    "smb2-time",
    "cassandra-info",
    "banner",
];

/// One handler per NSE script id (plus the `-sC` defaults that carry facts).
fn script(e: &mut Emit, h: &Hit) {
    let id = h.id.as_str();
    match id {
        "ssl-cert" => ssl_cert(e, h),
        "http-title" => {
            // `Did not follow redirect to http://www.forge.lab/`: the name the root redirects to
            if let Some(u) = h.field_raw("redirect_url").and_then(|r| http_url(r.trim())) {
                if let Some(n) = url_name(&u).and_then(|n| hostname(&n).ok()) {
                    let ev = h.ev(&format!("redirects to {}", u.as_str()));
                    e.push(hostname_fact(n, HostnameSource::Redirect), Confidence::Observed, &ev);
                }
            }
        }
        "smb-os-discovery" => smb_os_discovery(e, h),
        "smb2-security-mode" | "smb-security-mode" => {
            let not_required = h.has("not required") || h.has("message_signing: disabled") || h.has("signing disabled");
            if not_required {
                let port = h.port.or(h.smb_port);
                h.misconfig(e, port, "smb_signing_not_required", &format!("{}: {}", id, h.out));
            }
        }
        "smb-protocols" => {
            if h.has("SMBv1") || h.has("NT LM 0.12") {
                h.misconfig(e, h.port.or(h.smb_port), "smbv1_enabled", "SMBv1 (NT LM 0.12) dialect offered");
            }
        }
        "clock-skew" => clock_skew(e, h),
        "ntp-info" => ntp_info(e, h),
        // the script's portrule is UDP-only (`-sU -p 53`); its one positive output
        "dns-recursion" => {
            if h.has("Recursion appears to be enabled") {
                h.misconfig(e, h.port, "dns_open_recursion", "answers recursive queries for third-party names (RA set)");
            }
        }
        "ssh-auth-methods" => {
            let methods: Vec<String> = h.out.lines().map(str::trim).filter(|l| !l.is_empty() && !l.contains(':')).map(|l| line(l, 40)).collect();
            if let Some(port) = h.port {
                if methods.iter().any(|m| m == "password" || m == "keyboard-interactive") {
                    e.push(
                        Fact::AuthSurface(AuthSurface { ip: h.ip, port, kind: "ssh_password".into(), detail: methods.join(",") }),
                        Confidence::Observed,
                        &h.ev(&format!("methods {}", methods.join(","))),
                    );
                }
            }
        }
        "ftp-anon" => {
            if h.has("Anonymous FTP login allowed") {
                h.anonymous(e, "anonymous FTP login allowed");
                if h.has("[NSE: writeable]") {
                    h.misconfig(e, h.port, "ftp_anon_writable", "anonymous FTP has a writeable directory");
                }
            }
        }
        "rdp-enum-encryption" => {
            if let Some(port) = h.port {
                let layers: Vec<String> = h.out.lines().filter(|l| l.contains("SUCCESS")).map(|l| line(l, 60)).collect();
                e.push(Fact::AuthSurface(AuthSurface { ip: h.ip, port, kind: "rdp".into(), detail: layers.join("; ") }), Confidence::Observed, &h.ev("security layers"));
                if h.has("Native RDP: SUCCESS") || h.has("RDP Protocol: SUCCESS") || h.has("SSL: SUCCESS") {
                    h.misconfig(e, Some(port), "rdp_nla_not_required", "RDP accepts a security layer without NLA (CredSSP)");
                }
            }
        }
        "vnc-info" => {
            if let Some(port) = h.port {
                let types: Vec<String> = h.out.lines().map(str::trim).filter(|l| l.ends_with(')')).map(|l| line(l, 60)).collect();
                e.push(Fact::AuthSurface(AuthSurface { ip: h.ip, port, kind: "vnc".into(), detail: types.join(",") }), Confidence::Observed, &h.ev("security types"));
                if types.iter().any(|t| t.starts_with("None (")) {
                    h.anonymous(e, "VNC security type None");
                    h.misconfig(e, Some(port), "vnc_no_auth", "VNC offers security type None");
                }
            }
        }
        "x11-access" => {
            if h.has("X server access is granted") {
                h.anonymous(e, "X server access is granted");
            }
        }
        "telnet-encryption" => {
            if h.has("does not support encryption") {
                h.misconfig(e, h.port, "telnet_no_encryption", "Telnet server does not support encryption");
            }
        }
        "smtp-commands" => {
            let words: BTreeSet<String> = h.out.split([',', ' ', '\n']).map(|w| w.trim().to_ascii_uppercase()).collect();
            if words.contains("VRFY") {
                h.misconfig(e, h.port, "smtp_vrfy", "SMTP advertises VRFY (capability only; guessing users is wbird's)");
            }
            if words.contains("EXPN") {
                h.misconfig(e, h.port, "smtp_expn", "SMTP advertises EXPN (capability only)");
            }
        }
        "smtp-open-relay" => {
            if h.has("is an open relay") {
                h.misconfig(e, h.port, "smtp_open_relay", &h.out);
            }
        }
        "mysql-empty-password" | "ms-sql-empty-password" => empty_password(e, h),
        "mongodb-databases" => {
            let denied = ["requires authentication", "authentication required", "unauthorized", "not authorized", "errmsg"].iter().any(|d| h.has(d));
            if !denied && (h.has("databases") || h.has("totalSize")) {
                h.anonymous(e, "databases listed without authentication");
            }
        }
        "memcached-info" => {
            if h.has("Process ID") || h.has("Uptime") {
                h.anonymous(e, "memcached stats without authentication");
            }
        }
        "couchdb-databases" => {
            if !h.has("unauthorized") && !h.has("error") && !h.out.trim().is_empty() {
                h.anonymous(e, "CouchDB databases listed without authentication");
            }
        }
        "redis-info" => {
            if h.has("Version") && !h.has("NOAUTH") && !h.has("Authentication required") {
                h.anonymous(e, "redis INFO without authentication");
            }
        }
        "docker-version" => {
            if h.has("Version") || h.has("ApiVersion") {
                h.anonymous(e, "Docker API answered /version without authentication");
            }
        }
        "ipmi-cipher-zero" => {
            if vulnerable(&h.out) {
                h.misconfig(e, h.port, "ipmi_cipher0", "IPMI 2.0 cipher suite 0 (authentication bypass) enabled");
            }
        }
        "http-open-proxy" => {
            if h.has("Potentially OPEN proxy") || h.has("proxy might be redirecting") {
                h.misconfig(e, h.port, "open_proxy", &h.out);
            }
        }
        "http-webdav-scan" => {
            if h.has("WebDAV type") || h.has("PROPFIND") {
                h.misconfig(e, h.port, "webdav_enabled", &h.out);
            }
        }
        "http-git" => {
            if h.has("Git repository found") {
                h.misconfig(e, h.port, "git_exposed", &h.out);
            }
        }
        "ajp-methods" => {
            if let Some(risky) = h.field("Potentially risky methods") {
                h.misconfig(e, h.port, "ajp_risky_methods", &risky);
            }
        }
        "ldap-rootdse" => ldap_rootdse(e, h),
        _ if id.ends_with("-ntlm-info") => ntlm_info(e, h),
        _ if TEXT_ONLY_SCRIPTS.contains(&id) => {}
        _ => {
            if vulnerable(&h.out) || h.node.descendants().any(|n| n.has_tag_name("elem") && n.attribute("key") == Some("state")) {
                vuln_lib(e, h);
            }
        }
    }
}

/// nmap's vuln library marks results `State: VULNERABLE` / `LIKELY VULNERABLE`.
fn vulnerable(out: &str) -> bool {
    out.lines().any(|l| {
        let t = l.trim().to_ascii_uppercase();
        t.starts_with("STATE:") && t.contains("VULNERABLE") && !t.contains("NOT VULNERABLE")
    })
}

/// Results written through nmap's `vulns` library: one `Vuln` per vulnerable table.
fn vuln_lib(e: &mut Emit, h: &Hit) {
    let mut any = false;
    for t in h.node.children().filter(|n| n.has_tag_name("table")) {
        let elem = |k: &str| t.children().find(|n| n.has_tag_name("elem") && n.attribute("key") == Some(k)).and_then(|n| n.text()).map(|s| line(&unpark(s), 300));
        let state = elem("state").unwrap_or_default().to_ascii_uppercase();
        if !state.contains("VULNERABLE") || state.contains("NOT VULNERABLE") {
            continue;
        }
        any = true;
        let mut cves = BTreeSet::new();
        for n in t.descendants().filter(|n| n.has_tag_name("elem")) {
            if let Some(s) = n.text() {
                cves.extend(cves_in(&unpark(s)));
            }
        }
        if let Some(k) = t.attribute("key") {
            cves.extend(cves_in(k));
        }
        let title = elem("title").unwrap_or_else(|| h.id.clone());
        let sev = elem("risk factor").map(|r| severity(&r)).filter(|s| *s != Severity::Unknown).unwrap_or(Severity::High);
        let reference = t.attribute("key").map(|k| line(&unpark(k), 80)).filter(|k| !k.is_empty() && !has_controls(k)).map(|k| format!("{}:{}", h.id, k)).unwrap_or_else(|| h.id.clone());
        push_vuln(e, h, reference, title, cves, sev);
    }
    if !any && vulnerable(&h.out) {
        let title = h.out.lines().map(str::trim).find(|l| !l.is_empty() && !l.to_ascii_uppercase().starts_with("VULNERABLE")).map(|l| line(l, 200)).unwrap_or_else(|| h.id.clone());
        push_vuln(e, h, h.id.clone(), title, cves_in(&h.out), Severity::High);
    }
}

fn push_vuln(e: &mut Emit, h: &Hit, reference: String, title: String, cves: BTreeSet<String>, sev: Severity) {
    let ev = h.ev(&format!("VULNERABLE {}", title));
    e.push(
        Fact::Vuln(Vuln { ip: h.ip, port: h.port, web_root: None, source: "nmap".into(), reference, title, cves, severity: sev, kev: false, poc: true, template: None, epss: None }),
        Confidence::Observed,
        &ev,
    );
}

/// SAN and CN names from `ssl-cert` as `hostname` (the cert fact itself comes from tlsx).
fn ssl_cert(e: &mut Emit, h: &Hit) {
    let raw = unpark(h.node.attribute("output").unwrap_or(""));
    let mut names: Vec<(String, HostnameSource)> = Vec::new();
    for l in raw.lines() {
        if let Some(rest) = l.trim().strip_prefix("Subject Alternative Name:") {
            for part in rest.split(',') {
                if let Some(n) = part.trim().strip_prefix("DNS:") {
                    if let Ok(n) = hostname(n) {
                        names.push((n, HostnameSource::CertSan));
                    }
                }
            }
        }
    }
    let cn = h
        .node
        .descendants()
        .find(|n| n.has_tag_name("table") && n.attribute("key") == Some("subject"))
        .and_then(|t| t.children().find(|n| n.has_tag_name("elem") && n.attribute("key") == Some("commonName")))
        .and_then(|n| n.text())
        .map(unpark)
        .or_else(|| {
            raw.lines().find_map(|l| {
                let rest = l.trim().strip_prefix("Subject:")?;
                rest.split('/').find_map(|kv| kv.trim().strip_prefix("commonName=").map(str::to_string))
            })
        });
    if let Some(Ok(n)) = cn.map(|c| hostname(&c)) {
        names.push((n, HostnameSource::CertCn));
    }
    for (n, via) in names {
        let ev = h.ev(&format!("{} in the certificate", n));
        e.push(hostname_fact(n, via), Confidence::Observed, &ev);
    }
}

/// `smb-os-discovery`: the FQDN as a hostname (via Smb); NTLM-style identity and the AD domain.
fn smb_os_discovery(e: &mut Emit, h: &Hit) {
    let fqdn = h.field_raw("fqdn").and_then(|f| hostname(&f).ok());
    let dns_domain = h.field_raw("domain_dns").or_else(|| h.field_raw("Domain name")).and_then(|d| domain(&d).ok());
    let forest = h.field_raw("forest_dns").or_else(|| h.field_raw("Forest name")).and_then(|d| domain(&d).ok());
    let netbios = h.field("domain").or_else(|| h.field("workgroup")).or_else(|| h.field("Workgroup")).map(|n| n.trim_end_matches("\\x00").to_string()).filter(|n| validate::word(n).is_ok());
    if let Some(f) = &fqdn {
        e.push(hostname_fact(f.clone(), HostnameSource::Smb), Confidence::Observed, &h.ev(&format!("FQDN {}", f)));
    }
    let port = h.port.or(h.smb_port);
    if let (Some(port), true) = (port, fqdn.is_some() || dns_domain.is_some()) {
        e.push(
            Fact::NtlmInfo(NtlmInfo {
                ip: h.ip,
                port,
                netbios_domain: netbios.clone().unwrap_or_default(),
                dns_domain: dns_domain.clone().unwrap_or_default(),
                dns_computer: fqdn.clone().unwrap_or_default(),
                os_build: h.field("os").unwrap_or_default(),
            }),
            Confidence::Observed,
            &h.ev("SMB OS discovery"),
        );
    }
    if let Some(d) = dns_domain {
        e.push(
            Fact::DomainInfo(DomainInfo { dns_name: d.clone(), netbios, sid: None, functional_level: None, forest, base_dn: None }),
            Confidence::Observed,
            &h.ev(&format!("domain {}", d)),
        );
    }
}

/// `*-ntlm-info` (rdp, http/winrm, smtp, imap, pop3, telnet, ms-sql, nntp): NTLM challenge identity.
fn ntlm_info(e: &mut Emit, h: &Hit) {
    let Some(port) = h.port else { return };
    let dns_domain = h.field_raw("DNS_Domain_Name").and_then(|d| domain(&d).ok()).unwrap_or_default();
    let dns_computer = h.field_raw("DNS_Computer_Name").and_then(|d| hostname(&d).ok()).unwrap_or_default();
    let netbios_domain = h.field("NetBIOS_Domain_Name").or_else(|| h.field("Target_Name")).filter(|n| validate::word(n).is_ok()).unwrap_or_default();
    if dns_domain.is_empty() && dns_computer.is_empty() && netbios_domain.is_empty() {
        return;
    }
    let os_build = h.field("Product_Version").unwrap_or_default();
    let ev = h.ev(&format!("{} {} {}", netbios_domain, dns_domain, dns_computer));
    e.push(Fact::NtlmInfo(NtlmInfo { ip: h.ip, port, netbios_domain, dns_domain, dns_computer, os_build }), Confidence::Observed, &ev);
    let kind = match h.id.trim_end_matches("-ntlm-info") {
        "rdp" => "rdp".to_string(),
        "http" if matches!(port, 5985 | 5986) => "winrm".to_string(),
        "http" => "http_ntlm".to_string(),
        other => format!("{}_ntlm", kind_id(other)),
    };
    e.push(Fact::AuthSurface(AuthSurface { ip: h.ip, port, kind, detail: "ntlm".into() }), Confidence::Observed, &h.ev("NTLM authentication offered"));
}

/// `clock-skew` (nmap's host-level summary of every time-reporting script).
fn clock_skew(e: &mut Emit, h: &Hit) {
    let elem = |k: &str| h.node.descendants().find(|n| n.has_tag_name("elem") && n.attribute("key") == Some(k)).and_then(|n| n.text()).and_then(|t| t.trim().parse::<f64>().ok());
    let secs = elem("median").or_else(|| elem("mean")).map(|s| s.round() as i64).or_else(|| {
        let first = h.out.split(',').next().unwrap_or("");
        let v = first.split_once(':').map_or(first, |(_, v)| v);
        duration_secs(v.trim())
    });
    if let Some(skew_secs) = secs {
        e.push(Fact::ClockSkew(ClockSkew { ip: h.ip, skew_secs }), Confidence::Observed, &h.ev(&format!("skew {}s", skew_secs)));
    }
}

/// `ntp-info`: the server's clock against the scan's own window (host `starttime`..`endtime`). Inside
/// the window the skew is 0 s; outside it, the distance to the nearer edge, so it is never overstated.
/// Kerberos needs it within 5 minutes. nmap's own `clock-skew` script wins when it ran.
fn ntp_info(e: &mut Emit, h: &Hit) {
    let host = h.node.ancestors().find(|n| n.has_tag_name("host"));
    if host.is_some_and(|x| x.descendants().any(|n| n.has_tag_name("script") && n.attribute("id") == Some("clock-skew"))) {
        return;
    }
    let Some(raw) = h.field_raw("receive time stamp") else { return };
    let Some(server) = iso_utc_secs(raw.trim()) else { return };
    let num = |n: Option<roxmltree::Node>, k: &str| n.and_then(|n| n.attribute(k)).and_then(|v| v.trim().parse::<i64>().ok());
    let run = h.node.ancestors().find(|n| n.has_tag_name("nmaprun"));
    let finished = run.and_then(|r| r.descendants().find(|n| n.has_tag_name("finished")));
    let Some(start) = num(host, "starttime").or_else(|| num(run, "start")) else { return };
    let end = num(host, "endtime").or_else(|| num(finished, "time")).unwrap_or(start).max(start);
    let skew_secs = if server < start {
        server - start
    } else if server > end {
        server - end
    } else {
        0
    };
    let ev = h.ev(&format!("server time {} vs scan {}..{}: skew {}s", line(raw.trim(), 40), start, end, skew_secs));
    e.push(Fact::ClockSkew(ClockSkew { ip: h.ip, skew_secs }), Confidence::Observed, &ev);
}

/// NSE's structured timestamp (`datetime.format_timestamp`): `YYYY-MM-DDTHH:MM:SS`, optional
/// fraction, optional `Z` or `±HH:MM` → Unix seconds (UTC).
fn iso_utc_secs(s: &str) -> Option<i64> {
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let (y, m, day): (i64, i64, i64) = (d.next()?.parse().ok()?, d.next()?.parse().ok()?, d.next()?.parse().ok()?);
    if d.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&day) || !(1900..=9999).contains(&y) {
        return None;
    }
    let (clock, offset) = match time.find(['Z', '+', '-']) {
        Some(i) => (&time[..i], &time[i..]),
        None => (time, ""),
    };
    let offset_secs = match offset {
        "" | "Z" => 0,
        o => {
            let sign = if o.starts_with('-') { -1 } else { 1 };
            let (hh, mm) = o[1..].split_once(':').unwrap_or((&o[1..], "0"));
            let (hh, mm): (i64, i64) = (hh.parse().ok()?, mm.parse().ok()?);
            if hh > 23 || mm > 59 {
                return None;
            }
            sign * (hh * 3600 + mm * 60)
        }
    };
    let clock = clock.split('.').next()?;
    let mut c = clock.split(':');
    let (hh, mm, ss): (i64, i64, i64) = (c.next()?.parse().ok()?, c.next()?.parse().ok()?, c.next()?.parse().ok()?);
    if c.next().is_some() || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // days from 1970-01-01 (Howard Hinnant's days_from_civil)
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss - offset_secs)
}

/// nmap durations: `-1s`, `7h00m01s`, `1d02h`, `-3m`.
fn duration_secs(s: &str) -> Option<i64> {
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    if s.is_empty() {
        return None;
    }
    let (mut total, mut num) = (0i64, String::new());
    for c in s.chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let n: i64 = num.parse().ok()?;
        num.clear();
        total += n * match c {
            'd' => 86_400,
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => return None,
        };
    }
    if !num.is_empty() {
        return None;
    }
    Some(if neg { -total } else { total })
}

/// `mysql-empty-password` / `ms-sql-empty-password` → `Cred{DefaultLogin}` with an empty secret.
fn empty_password(e: &mut Emit, h: &Hit) {
    static MY: OnceLock<regex::Regex> = OnceLock::new();
    static MS: OnceLock<regex::Regex> = OnceLock::new();
    let my = MY.get_or_init(|| regex::Regex::new(r"(?m)^\s*([A-Za-z0-9_.$-]{1,64}) account has empty password").expect("static regex"));
    let ms = MS.get_or_init(|| regex::Regex::new(r"(?m)([A-Za-z0-9_.$\\-]{1,64}):<empty> => Login Success").expect("static regex"));
    let (re, service) = if h.id.starts_with("mysql") { (my, "mysql") } else { (ms, "ms-sql-s") };
    for c in re.captures_iter(&h.out) {
        let principal = c[1].to_string();
        e.push(
            Fact::Cred(Cred { ip: h.ip, service: Some(service.into()), principal: principal.clone(), secret: String::new(), kind: CredKind::DefaultLogin }),
            Confidence::Observed,
            &h.ev(&format!("{} has an empty password", principal)),
        );
    }
}

/// `ldap-rootdse`: the AD domain and the DC's DNS name (via Ldap).
fn ldap_rootdse(e: &mut Emit, h: &Hit) {
    let dn_to_domain = |dn: &str| -> Option<String> {
        let labels: Vec<&str> = dn.split(',').filter_map(|p| p.trim().get(3..).filter(|_| p.trim().get(..3).is_some_and(|k| k.eq_ignore_ascii_case("dc=")))).collect();
        (labels.len() >= 2).then(|| labels.join(".")).and_then(|d| domain(&d).ok())
    };
    // AD names its domain in defaultNamingContext; OpenLDAP and others only in namingContexts
    let base_raw = h.field_raw("defaultNamingContext").or_else(|| h.field_raw("namingContexts"));
    if let Some(dns_name) = base_raw.as_deref().and_then(dn_to_domain) {
        let forest = h.field_raw("rootDomainNamingContext").as_deref().and_then(dn_to_domain);
        let functional_level = h.field("domainFunctionality").filter(|f| validate::word(f).is_ok());
        e.push(
            Fact::DomainInfo(DomainInfo { dns_name: dns_name.clone(), netbios: None, sid: None, functional_level, forest, base_dn: base_raw.as_deref().map(|b| line(b, 200)) }),
            Confidence::Observed,
            &h.ev(&format!("defaultNamingContext → {}", dns_name)),
        );
    }
    if let Some(Ok(n)) = h.field_raw("dnsHostName").map(|n| hostname(&n)) {
        e.push(hostname_fact(n.clone(), HostnameSource::Ldap), Confidence::Observed, &h.ev(&format!("dnsHostName {}", n)));
    }
}

/// What a raw banner says the service is (for `canon = unknown` only).
fn banner_canon(b: &str) -> Option<(&'static str, String)> {
    let t = b.trim_start();
    let u = t.to_ascii_uppercase();
    if let Some(rest) = t.strip_prefix("SSH-") {
        let soft = rest.split_once('-').map(|(_, s)| s).unwrap_or("");
        let product = soft.split(['_', ' ']).next().unwrap_or("").to_string();
        return Some(("ssh", line(&product, 64)));
    }
    if u.starts_with("HTTP/") {
        return Some(("http", String::new()));
    }
    if u.starts_with("RFB ") {
        return Some(("vnc", String::new()));
    }
    if u.starts_with("* OK") {
        return Some(("imap", String::new()));
    }
    if u.starts_with("+OK") {
        return Some(("pop3", String::new()));
    }
    if u.starts_with("220") && u.contains("FTP") {
        return Some(("ftp", String::new()));
    }
    if u.starts_with("220") && (u.contains("SMTP") || u.contains("ESMTP")) {
        return Some(("smtp", String::new()));
    }
    if u.starts_with("-ERR") || u.starts_with("-NOAUTH") || u.contains("REDIS_VERSION") {
        return Some(("redis", String::new()));
    }
    None
}

// =============================================================================================
// nerva
// =============================================================================================

/// `nerva_json`: nerva JSON to service, misconfig, access. Each `security_findings` id becomes a
/// misconfig kind (`smb-signing-not-required` is `smb_signing_not_required`, same as nmap and
/// netexec); `anonymous_access` becomes `Access(anonymous)`.
pub struct NervaJson;

impl Parser for NervaJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "nerva_json");
        let trig = trigger_ip(ctx);
        json_lines(out, |v| {
            let Some(addr) = get_str(v, "ip").and_then(ip).or_else(|| get_str(v, "host").and_then(ip)).or(trig) else { return };
            let Some(port) = port_of(v.get("port")) else { return };
            let proto = if get_str(v, "transport").is_some_and(|t| t.eq_ignore_ascii_case("udp")) { Proto::Udp } else { Proto::Tcp };
            let protocol = line(get_str(v, "protocol").unwrap_or(""), 64);
            let tunnel = if get_bool(v, "tls") { "ssl".to_string() } else { String::new() };
            let c = canon(&protocol, &tunnel);
            let meta = v.get("metadata");
            // nerva's HTTP fingerprinters add version-less CPEs of products they merely
            // suspect (firewalls, gateways); only a CPE that names a version is kept
            let (borrowed, mut cpe): (BTreeSet<String>, BTreeSet<String>) = meta
                .map(|m| get_strs(m, "cpes"))
                .unwrap_or_default()
                .into_iter()
                .filter_map(|c| validate::cpe(c.trim()).ok())
                .filter(|c| cpe_has_version(c))
                .partition(|c| borrows_version(get_str(v, "version").unwrap_or(""), c));
            // a finding is named after the product it is about: `flowise:0.9.3-anon-access`
            let about_borrowed = |id: &str| id.split_once(':').is_some_and(|(n, _)| borrowed.iter().any(|c| letters(n).contains(&letters(cpe_fields(c).get(2).unwrap_or(&"")))));
            let Named { product, version, extra, cpe: known } = nerva_names(&c, get_str(v, "version").unwrap_or(""), meta, &cpe);
            cpe.extend(known);
            let fp = fingerprint(&c, &product, &version, &tunnel);
            let pstr: &str = proto.into();
            let ev = format!("nerva {}:{}/{} {} {}", addr, port, pstr, protocol, version);
            e.push(
                Fact::Service(Service { ip: addr, port, proto, canon: c, name: protocol, product, version, extra, tunnel, cpe, scripts: BTreeMap::new(), fingerprint: fp }),
                Confidence::Observed,
                &ev,
            );
            let ids: Vec<&str> = v.get("security_findings").and_then(|f| f.as_array()).into_iter().flatten().filter_map(|f| get_str(f, "id")).filter(|id| id.contains("anon")).collect();
            let anon_is_borrowed = !ids.is_empty() && ids.iter().all(|id| about_borrowed(id));
            if get_bool(v, "anonymous_access") && !anon_is_borrowed {
                e.push(Fact::Access(Access { ip: addr, port: Some(port), principal: "anonymous".into(), level: "anonymous".into() }), Confidence::Observed, &format!("nerva {}:{} anonymous access", addr, port));
            }
            if let Some(serde_json::Value::Array(fs)) = v.get("security_findings") {
                for f in fs {
                    let kind = kind_id(get_str(f, "id").unwrap_or(""));
                    if NERVA_UNRELIABLE.contains(&kind.as_str()) {
                        continue;
                    }
                    if kind.is_empty() || has_controls(get_str(f, "id").unwrap_or("")) || about_borrowed(get_str(f, "id").unwrap_or("")) {
                        continue;
                    }
                    let detail = format!("{} {}", line(get_str(f, "description").unwrap_or(""), 160), line(get_str(f, "evidence").unwrap_or(""), 120));
                    e.push(
                        Fact::Misconfig(Misconfig { ip: addr, port: Some(port), kind: kind.clone(), detail: detail.trim().to_string() }),
                        Confidence::Observed,
                        &format!("nerva {}:{} {} ({})", addr, port, kind, line(get_str(f, "severity").unwrap_or(""), 16)),
                    );
                }
            }
        });
        e.finish()
    }
}

/// nerva's `version` is sometimes a server header (`nginx/1.30.9`); its HTTP fingerprints name
/// the product with the version they detected.
/// What nerva says a service is, in nmap's words.
struct Named {
    product: String,
    version: String,
    extra: String,
    /// a CPE nerva leaves out
    cpe: Option<String>,
}

/// The exploit search works on names: "Apache httpd 2.4.49" finds the path traversal, "Apache 2.4.49 Unix"
/// finds four wrong ones, and a service without a product isn't searched at all. So nerva's answer is read
/// into the words nmap uses.
fn nerva_names(canon: &str, raw_version: &str, meta: Option<&serde_json::Value>, cpes: &BTreeSet<String>) -> Named {
    let v = line(raw_version, 64);
    let mut n = Named { product: meta.and_then(|m| get_str(m, "product")).map(|p| line(p, 128)).unwrap_or_default(), version: v.clone(), extra: String::new(), cpe: None };
    match canon {
        // the number in the NTLM answer: Windows' build, or 6.1.0 from any Samba
        "smb" => (n.version, n.extra) = (String::new(), if v.is_empty() { v } else { format!("NTLM version {}", v) }),
        // the protocol's version and its hashes, not the server's
        "rsync" => (n.version, n.extra) = (String::new(), v.split(['.', ' ']).next().filter(|p| !p.is_empty()).map(|p| format!("protocol version {}", p)).unwrap_or_default()),
        "dns" => {
            if let Some((product, version)) = super::dns_text::dns_product(&v) {
                n.cpe = super::dns_text::dns_cpe(&product, &version);
                (n.product, n.version) = (product, version);
            }
        }
        // `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`
        "ssh" => {
            let banner = meta.and_then(|m| get_str(m, "banner")).map(|b| line(b, 128)).unwrap_or_default();
            let software = banner.strip_prefix("SSH-").and_then(|b| b.split_once('-')).map(|(_, s)| s).unwrap_or("");
            let (name, comment) = software.split_once(' ').unwrap_or((software, ""));
            if let Some((name, ver)) = name.split_once('_').filter(|(_, ver)| ver.starts_with(|c: char| c.is_ascii_digit())) {
                n.cpe = (name == "OpenSSH").then(|| format!("cpe:/a:openbsd:openssh:{}", ver)).and_then(|c| validate::cpe(&c).ok());
                n.product = if name.eq_ignore_ascii_case("dropbear") { "Dropbear sshd".into() } else { name.to_string() };
                n.version = line(&format!("{} {}", ver, comment.replacen('-', " ", 1)), 64).trim().to_string();
            }
        }
        _ => {
            if n.product.is_empty() {
                if let Some(serde_json::Value::Object(fps)) = meta.and_then(|m| m.get("fingerprint_metadata")) {
                    n.product = fps.values().find(|f| get_str(f, "version").is_some_and(|x| !x.trim().is_empty())).and_then(|f| get_str(f, "product")).map(|p| line(p, 128)).unwrap_or_default();
                }
            }
            // a Server header: `Apache/2.4.49 (Unix)`
            if let Some((p, rest)) = v.split_once('/').filter(|(_, rest)| !rest.is_empty()) {
                let (ver, extra) = rest.split_once(' ').unwrap_or((rest, ""));
                (n.version, n.extra) = (ver.to_string(), extra.trim().to_string());
                if n.product.is_empty() {
                    n.product = p.to_string();
                }
            }
        }
    }
    // only the CPE knows the name: vsftpd, MySQL, PostgreSQL, SQL Server
    if n.product.is_empty() && !n.version.is_empty() {
        let mut named: Vec<(&str, &str)> = cpes.iter().map(|c| cpe_fields(c)).filter(|f| f.get(3).is_some_and(|ver| n.version.starts_with(*ver))).map(|f| (f[1], f[2])).collect();
        named.dedup();
        if let [(vendor, product)] = named[..] {
            n.product = if vendor == "microsoft" { format!("Microsoft {}", product.replace('_', " ")) } else { product.replace('_', " ") };
        }
    }
    let nmap_says = [("apache", "Apache httpd"), ("http server", "Apache httpd"), ("nginx", "nginx"), ("microsoft-iis", "Microsoft IIS")];
    if let Some((_, name)) = nmap_says.iter().find(|(theirs, _)| n.product.eq_ignore_ascii_case(theirs)) {
        n.product = name.to_string();
    }
    n
}

/// Findings nerva gets wrong on any Samba. It takes every answer to its SMB1 greeting for SMBv1
/// (nmap's `smb-protocols` lists the real dialects, `smbv1_enabled`), and reads an end-of-life
/// Windows 7 from NTLM version 6.1.0, which Samba always sends.
const NERVA_UNRELIABLE: &[&str] = &["smb_v1_enabled", "os_eol"];

/// nerva's path probes match a server that answers every path alike, and take its version for the
/// product they look for. True when `cpe` carries exactly the version of a server header
/// (`ForgeTelemetry/0.9.3`) that names neither its vendor nor its product.
fn borrows_version(header: &str, cpe: &str) -> bool {
    let Some((name, rest)) = header.split_once('/') else { return false };
    let version = rest.split_whitespace().next().unwrap_or("");
    let f = cpe_fields(cpe);
    let (Some(vendor), Some(product), Some(v)) = (f.get(1), f.get(2), f.get(3)) else { return false };
    let (name, vendor, product) = (letters(name), letters(vendor), letters(product));
    let same = |a: &str, b: &str| !a.is_empty() && !b.is_empty() && (a.contains(b) || b.contains(a));
    !version.is_empty() && *v == version && !product.is_empty() && !same(&name, &vendor) && !same(&name, &product)
}

/// Lower-case letters and digits only, to compare product names.
fn letters(s: &str) -> String {
    s.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
}

/// `part`, `vendor`, `product`, `version`, … of a CPE (2.2 URI or 2.3).
fn cpe_fields(c: &str) -> Vec<&str> {
    c.strip_prefix("cpe:2.3:").unwrap_or_else(|| c.trim_start_matches("cpe:/")).split(':').collect()
}

/// A CPE whose version field is set (not empty, `*` or `-`).
fn cpe_has_version(c: &str) -> bool {
    cpe_fields(c).get(3).is_some_and(|v| !v.is_empty() && *v != "*" && *v != "-")
}

#[cfg(test)]
mod tests {
    use super::super::pd::testkit::*;
    use super::*;
    use crate::fact::model::*;
    use crate::fact::FactKind;

    const SEED: &str = "172.30.77.10";

    fn nmap(trigger: &str) -> Job {
        Job::new("nmap_xml", host(trigger))
    }

    fn svc(recs: &[FactRecord], port: u16) -> &Service {
        recs.iter()
            .find_map(|r| match &r.fact {
                Fact::Service(s) if s.port == port => Some(s),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no service on {}", port))
    }

    fn misconfigs(recs: &[FactRecord]) -> BTreeSet<(Option<u16>, String)> {
        recs.iter()
            .filter_map(|r| match &r.fact {
                Fact::Misconfig(m) => Some((m.port, m.kind.clone())),
                _ => None,
            })
            .collect()
    }

    fn names(recs: &[FactRecord]) -> BTreeMap<String, BTreeSet<HostnameSource>> {
        recs.iter()
            .filter_map(|r| match &r.fact {
                Fact::Hostname(h) => Some((h.fqdn.clone(), h.via.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn canon_names() {
        assert_eq!(canon("http", "ssl"), "https");
        assert_eq!(canon("ssl/http", ""), "https");
        assert_eq!(canon("http-proxy", ""), "http-proxy");
        assert_eq!(canon("netbios-ssn", ""), "smb");
        assert_eq!(canon("domain", ""), "dns");
        assert_eq!(canon("ms-wbt-server", ""), "rdp");
        assert_eq!(canon("tcpwrapped", ""), "unknown");
        assert_eq!(canon("mssql", ""), "ms-sql-s");
        assert_eq!(canon("we ird$name", ""), "weirdname");
        assert_eq!(duration_secs("7h00m01s"), Some(25_201));
        assert_eq!(duration_secs("-1s"), Some(-1));
        assert_eq!(duration_secs("1d02h"), Some(93_600));
        assert_eq!(duration_secs("x"), None);
        assert!(cpe_has_version("cpe:2.3:a:f5:nginx:1.30.9:*:*:*:*:*:*:*"));
        assert!(!cpe_has_version("cpe:2.3:o:zyxel:zld_firmware:*:*:*:*:*:*:*:*"));
        assert!(cpe_has_version("cpe:/a:samba:samba:4"));
        assert!(!cpe_has_version("cpe:/o:linux:linux_kernel"));
    }

    #[test]
    fn nmap_baseline_fingerprint_of_the_seed() {
        let recs = check(&nmap(SEED), "baseline-fingerprint.xml");
        assert_eq!(of_kind(&recs, FactKind::Port).len(), 4);
        let dns = svc(&recs, 53);
        assert_eq!((dns.canon.as_str(), dns.product.as_str(), dns.version.as_str()), ("dns", "ISC BIND", "9.20.30"));
        assert_eq!(dns.cpe, BTreeSet::from(["cpe:/a:isc:bind:9.20.30".to_string()]));
        assert!(dns.scripts.contains_key("dns-nsid"));
        let tls = svc(&recs, 443);
        assert_eq!((tls.canon.as_str(), tls.tunnel.as_str()), ("https", "ssl"));
        assert_eq!(tls.fingerprint, "https|nginx|1.30.9|ssl");
        assert!(tls.scripts["ssl-cert"].contains("Forge Industries Group"));
        assert_eq!(svc(&recs, 80).canon, "http");
        let n = names(&recs);
        assert_eq!(n["www.forge.lab"], BTreeSet::from([HostnameSource::CertSan, HostnameSource::CertCn, HostnameSource::Redirect]), "C01 + C02: redirect and cert both name www");
        assert_eq!(n["intranet.forge.lab"], BTreeSet::from([HostnameSource::CertSan]));
        assert_eq!(n.len(), 4, "{:?}", n);
        assert!(recs.iter().filter(|r| r.fact.kind() == FactKind::Service).all(|r| r.confidence == Confidence::Observed && r.depth == 1));
        assert!(recs.iter().filter(|r| r.fact.kind() == FactKind::Hostname).all(|r| r.depth == 2));
        store_roundtrip(&recs);
    }

    #[test]
    fn nmap_lab_smb_ftp_redis_ldap_banner() {
        let recs = check(&nmap("172.30.77.20"), "files-smb.xml");
        assert_eq!((svc(&recs, 139).canon.as_str(), svc(&recs, 445).canon.as_str()), ("smb", "smb"));
        assert_eq!(misconfigs(&recs), BTreeSet::from([(Some(445), "smb_signing_not_required".to_string())]));
        assert!(svc(&recs, 445).scripts.contains_key("smb2-time"), "host scripts are attached to the SMB service");

        let recs = check(&nmap("172.30.77.30"), "ftp-anon.xml");
        assert_eq!(of_kind(&recs, FactKind::Access)[0].fact, Fact::Access(Access { ip: addr("172.30.77.30"), port: Some(21), principal: "anonymous".into(), level: "anonymous".into() }));
        assert!(misconfigs(&recs).is_empty(), "pub is not writeable");
        assert_eq!(svc(&recs, 21).cpe, BTreeSet::from(["cpe:/a:vsftpd:vsftpd:2.3.4".to_string()]));

        let recs = check(&nmap("172.30.77.50"), "redis-info.xml");
        assert_eq!(of_kind(&recs, FactKind::Access).len(), 1, "redis INFO answered without auth");

        let recs = check(&nmap("172.30.77.60"), "ldap-rootdse.xml");
        let Fact::DomainInfo(d) = &of_kind(&recs, FactKind::DomainInfo)[0].fact else { panic!() };
        assert_eq!((d.dns_name.as_str(), d.base_dn.as_deref()), ("forge.lab", Some("dc=forge,dc=lab")), "OpenLDAP names the domain in namingContexts");

        let recs = check(&nmap(SEED), "banner.xml");
        assert_eq!(recs.len(), 1, "a silent banner leaves only the port: {:?}", recs);
        store_roundtrip(&recs);
    }

    /// `nmap -sU -p 53 --script dns-recursion` against the lab seed (captured on Kali).
    #[test]
    fn nmap_dns_recursion_is_a_misconfig() {
        let recs = check(&nmap(SEED), "dns-recursion.xml");
        assert_eq!(misconfigs(&recs), BTreeSet::from([(Some(53), "dns_open_recursion".to_string())]), "misconfig.10.recursion");
        assert_eq!(of_kind(&recs, FactKind::Misconfig)[0].fact.identity(), "172.30.77.10|53|dns_open_recursion");
        assert!(recs.iter().any(|r| matches!(&r.fact, Fact::Port(p) if p.port == 53 && p.proto == Proto::Udp && p.state == PortState::Open)));
        // no output, no finding
        let xml = String::from_utf8(fixture("nmap_xml", "dns-recursion.xml")).unwrap().replace(r#"<script id="dns-recursion" output="Recursion appears to be enabled"/>"#, "");
        assert!(misconfigs(&nmap(SEED).on(xml.as_bytes())).is_empty());
        store_roundtrip(&recs);
    }

    /// ntp-info's server time against the scan window gives clock_skew (synthetic: the lab serves no
    /// NTP). nmap's own clock-skew wins when it ran (`nmap_every_nse_handler`).
    #[test]
    fn nmap_ntp_info_is_a_clock_skew() {
        let recs = check(&nmap("10.10.10.123"), "synthetic-ntp-info.xml");
        let skews: BTreeMap<IpAddr, i64> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::ClockSkew(c) => Some((c.ip, c.skew_secs)),
                _ => None,
            })
            .collect();
        assert_eq!(skews, BTreeMap::from([(addr("10.10.10.123"), 25_201), (addr("10.10.10.124"), 0), (addr("10.10.10.125"), -5)]));
        assert_eq!(iso_utc_secs("2026-12-20T16:47:17"), Some(1_797_785_237));
        assert_eq!(iso_utc_secs("2026-12-20T18:47:17+02:00"), Some(1_797_785_237));
        assert_eq!(iso_utc_secs("2026-12-20T16:47:17.25Z"), Some(1_797_785_237));
        assert_eq!(iso_utc_secs("1970-01-01T00:00:00"), Some(0));
        assert_eq!(iso_utc_secs("2000-02-29T12:00:00"), Some(951_825_600));
        for bad in ["Sat Dec 12 16:22:41 2009", "2026-13-01T00:00:00", "2026-12-20 16:47:17", "2026-12-20T25:00:00", "2026-12-20T16:47", "x", ""] {
            assert_eq!(iso_utc_secs(bad), None, "{}", bad);
        }
        fuzz(&nmap("10.10.10.123"), &fixture("nmap_xml", "synthetic-ntp-info.xml"));
        store_roundtrip(&recs);
    }

    #[test]
    fn nmap_htb_box_smb_and_ssh() {
        let recs = check(&nmap("10.129.100.177"), "htb-smb-ssh.xml");
        let auth: Vec<&Fact> = of_kind(&recs, FactKind::AuthSurface).into_iter().map(|r| &r.fact).collect();
        assert_eq!(auth, vec![&Fact::AuthSurface(AuthSurface { ip: addr("10.129.100.177"), port: 22, kind: "ssh_password".into(), detail: "publickey,password".into() })]);
        assert_eq!(misconfigs(&recs), BTreeSet::from([(Some(445), "smb_signing_not_required".to_string())]), "SMB2+ only: no SMBv1 finding");
        assert!(recs.iter().filter(|r| r.fact.kind() == FactKind::Service).all(|r| r.confidence == Confidence::Derived), "port-table guesses never outrank a probe");
        assert_eq!(svc(&recs, 445).canon, "smb");
        store_roundtrip(&recs);
    }

    #[test]
    fn nmap_every_nse_handler() {
        let recs = check(&nmap("10.10.10.5"), "synthetic-nse.xml");
        let ip5 = addr("10.10.10.5");
        assert_eq!(
            misconfigs(&recs),
            BTreeSet::from([
                (Some(21), "ftp_anon_writable".to_string()),
                (Some(23), "telnet_no_encryption".to_string()),
                (Some(25), "smtp_open_relay".to_string()),
                (Some(25), "smtp_vrfy".to_string()),
                (Some(80), "git_exposed".to_string()),
                (Some(80), "webdav_enabled".to_string()),
                (Some(445), "smb_signing_not_required".to_string()),
                (Some(445), "smbv1_enabled".to_string()),
                (Some(623), "ipmi_cipher0".to_string()),
                (Some(3128), "open_proxy".to_string()),
                (Some(3389), "rdp_nla_not_required".to_string()),
                (Some(5900), "vnc_no_auth".to_string()),
                (Some(8009), "ajp_risky_methods".to_string()),
            ])
        );
        let access: BTreeSet<Option<u16>> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Access(a) => Some(a.port),
                _ => None,
            })
            .collect();
        assert_eq!(access, BTreeSet::from([Some(21), Some(2375), Some(5900), Some(6000), Some(11211), Some(27017)]));
        let creds: BTreeSet<(String, String)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Cred(c) => Some((c.service.clone().unwrap_or_default(), c.principal.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(creds, BTreeSet::from([("ms-sql-s".to_string(), "sa".to_string()), ("mysql".to_string(), "root".to_string())]));
        let Fact::Vuln(v) = &of_kind(&recs, FactKind::Vuln)[0].fact else { panic!("no vuln") };
        assert_eq!((v.reference.as_str(), v.severity, v.port), ("realvnc-auth-bypass:CVE-2006-2369", Severity::High, Some(5900)));
        assert_eq!(v.cves, BTreeSet::from(["CVE-2006-2369".to_string()]));
        assert_eq!(of_kind(&recs, FactKind::Vuln).len(), 1, "ipmi-cipher-zero is a misconfig, not also a vuln");
        let ntlm: BTreeSet<u16> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::NtlmInfo(n) => Some(n.port),
                _ => None,
            })
            .collect();
        assert_eq!(ntlm, BTreeSet::from([445, 1433, 3389, 5985]));
        let auth: BTreeSet<(u16, String)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::AuthSurface(a) => Some((a.port, a.kind.clone())),
                _ => None,
            })
            .collect();
        assert!(auth.contains(&(5985, "winrm".to_string())) && auth.contains(&(3389, "rdp".to_string())) && auth.contains(&(1433, "ms_sql_ntlm".to_string())) && auth.contains(&(5900, "vnc".to_string())), "{:?}", auth);
        assert_eq!(of_kind(&recs, FactKind::ClockSkew).iter().map(|r| &r.fact).collect::<Vec<_>>(), vec![&Fact::ClockSkew(ClockSkew { ip: ip5, skew_secs: 25_201 })], "nmap's clock-skew, not a second guess from ntp-info");
        // version-less CPEs stay on the service (vulnx skips them at render)
        for no_version in ["cpe:/a:postfix:postfix", "cpe:/o:linux:linux_kernel"] {
            assert!(recs.iter().any(|r| matches!(&r.fact, Fact::Service(s) if s.cpe.contains(no_version))), "{} is kept", no_version);
        }
        let info: Vec<&DomainInfo> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::DomainInfo(d) => Some(d),
                _ => None,
            })
            .collect();
        assert!(info.iter().any(|d| d.dns_name == "corp.local" && d.netbios.as_deref() == Some("CORP") && d.forest.as_deref() == Some("corp.local")));
        assert!(info.iter().any(|d| d.functional_level.as_deref() == Some("7")), "ldap-rootdse");
        let n = names(&recs);
        assert_eq!(n["dc01.corp.local"], BTreeSet::from([HostnameSource::Ptr, HostnameSource::Smb, HostnameSource::Ldap]));
        assert_eq!(n["intranet.corp.local"], BTreeSet::from([HostnameSource::Redirect]));
        assert!(!n.contains_key("10.10.10.5"), "a user-typed target is not a name");
        let unknown = svc(&recs, 9999);
        assert_eq!((unknown.canon.as_str(), unknown.product.as_str()), ("ssh", "dropbear"), "the banner identifies an unknown service");
        assert_eq!(svc(&recs, 445).scripts.len(), 4, "the SMB host scripts ride on the SMB service");
        let ports: BTreeSet<(u16, Proto, PortState)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Port(p) => Some((p.port, p.proto, p.state)),
                _ => None,
            })
            .collect();
        assert!(ports.contains(&(8080, Proto::Tcp, PortState::Closed)) && ports.contains(&(161, Proto::Udp, PortState::OpenFiltered)));
        assert!(!recs.iter().any(|r| matches!(&r.fact, Fact::Service(s) if s.port == 8080)), "no service on a closed port");
        store_roundtrip(&recs);
    }

    #[test]
    fn nmap_truncated_xml_keeps_complete_hosts() {
        let xml = String::from_utf8(fixture("nmap_xml", "synthetic-nse.xml")).unwrap();
        let second = xml.replace("10.10.10.5", "10.10.10.6");
        let start = second.find("<host ").unwrap();
        let end = second.rfind("</host>").unwrap() + "</host>".len();
        // two hosts, then a cut in the middle of a third
        let two = xml.replacen("</host>", &format!("</host>\n{}\n{}", &second[start..end], &second[start..start + 400]), 1);
        let cut = &two[..two.rfind("<runstats>").unwrap()];
        let recs = nmap("10.10.10.5").on(cut.as_bytes());
        assert_clean("nmap_xml", &recs);
        let hosts: BTreeSet<IpAddr> = recs.iter().filter_map(|r| super::super::pd::fact_ip(&r.fact)).collect();
        assert_eq!(hosts, BTreeSet::from([addr("10.10.10.5"), addr("10.10.10.6")]));
    }

    #[test]
    fn nmap_fuzz() {
        fuzz(&nmap("10.10.10.5"), &fixture("nmap_xml", "synthetic-nse.xml"));
        fuzz(&nmap(SEED), &fixture("nmap_xml", "baseline-fingerprint.xml"));
    }

    #[test]
    fn nmap_osc52_and_title_spoof_come_out_clean() {
        let xml = String::from_utf8(fixture("nmap_xml", "baseline-fingerprint.xml")).unwrap();
        // as character references (nmap's escaping), in the service product, the cert output
        // and a SAN; then as raw control bytes in extrainfo
        let refs = format!("&#x1b;]52;c;{m}&#x7;&#x1b;]0;{m}&#x1b;\\&#x9d;2;{m}&#x9c;", m = MARK);
        let hostile = xml
            .replace("product=\"nginx\"", &format!("product=\"nginx{}\"", refs))
            .replace("Did not follow redirect", &format!("Did not follow{} redirect", refs))
            .replace("DNS:gw.forge.lab", &format!("DNS:gw{}.forge.lab", refs))
            .replace("//www.forge.lab/</elem>", &format!("//www{}.forge.lab/</elem>", refs))
            .replace("method=\"probed\" conf=\"10\"><cpe>cpe:/a:isc", &format!("extrainfo=\"x\u{1b}]52;c;{m}\u{7}y\" method=\"probed\" conf=\"10\"><cpe>cpe:/a:isc", m = MARK));
        let recs = nmap(SEED).on(hostile.as_bytes());
        assert_clean("nmap_xml", &recs);
        assert_eq!(svc(&recs, 80).product, "nginx", "the product survives without the payload");
        assert_eq!(svc(&recs, 53).extra, "xy", "raw escape bytes are removed with their payload");
        let n = names(&recs);
        assert!(!n.keys().any(|k| k.starts_with("gw")), "a SAN carrying escapes is dropped, not cleaned into gw.forge.lab: {:?}", n);
        assert_eq!(n["www.forge.lab"], BTreeSet::from([HostnameSource::CertSan, HostnameSource::CertCn]), "the poisoned redirect name is dropped");
        assert!(svc(&recs, 80).scripts["http-title"].starts_with("Did not follow redirect"));
    }

    // --- nerva ---------------------------------------------------------------------------

    #[test]
    fn nerva_lab_services() {
        let job = Job::new("nerva_json", Fact::Port(Port { ip: addr(SEED), port: 443, proto: Proto::Tcp, state: PortState::Open }));
        let recs = check(&job, "lab.jsonl");
        assert_eq!(of_kind(&recs, FactKind::Service).len(), 5);
        let https = svc(&recs, 443);
        assert_eq!((https.canon.as_str(), https.product.as_str(), https.version.as_str(), https.tunnel.as_str()), ("https", "nginx", "1.30.9", "ssl"));
        assert_eq!(https.cpe, BTreeSet::from(["cpe:2.3:a:f5:nginx:1.30.9:*:*:*:*:*:*:*".to_string()]), "nerva's version-less guesses (zyxel, checkpoint) are dropped");
        assert_eq!(svc(&recs, 445).canon, "smb");
        assert_eq!(svc(&recs, 21).cpe, BTreeSet::from(["cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*".to_string()]));
        let m = misconfigs(&recs);
        for want in [(Some(445), "smb_signing_not_required"), (Some(6379), "redis_no_auth"), (Some(389), "ldap_anonymous_bind"), (Some(443), "tls_self_signed")] {
            assert!(m.contains(&(want.0, want.1.to_string())), "{:?} missing from {:?}", want, m);
        }
        // the lab's Samba has SMB1 off and is no Windows 7
        assert!(!m.iter().any(|(_, k)| k == "smb_v1_enabled" || k == "os_eol"), "{:?}", m);
        let access: BTreeSet<(IpAddr, Option<u16>)> = recs
            .iter()
            .filter_map(|r| match &r.fact {
                Fact::Access(a) => Some((a.ip, a.port)),
                _ => None,
            })
            .collect();
        assert_eq!(access, BTreeSet::from([(addr("172.30.77.30"), Some(21)), (addr("172.30.77.50"), Some(6379))]));
        store_roundtrip(&recs);
    }

    /// nmap's words for nerva's answers. The exploit search lost vsftpd 2.3.4 and Apache 2.4.49 without them.
    #[test]
    fn nerva_names_services_the_way_nmap_does() {
        let job = Job::new("nerva_json", Fact::Port(Port { ip: addr(SEED), port: 80, proto: Proto::Tcp, state: PortState::Open }));
        let cpe = |c: &str| format!("cpe:2.3:a:{}:*:*:*:*:*:*:*", c);
        for (protocol, version, meta, want) in [
            ("http", "Apache/2.4.49 (Unix)", serde_json::json!({}), ("Apache httpd", "2.4.49", "(Unix)", None)),
            ("http", "nginx/1.30.9", serde_json::json!({}), ("nginx", "1.30.9", "", None)),
            ("http", "Microsoft-IIS/7.5", serde_json::json!({}), ("Microsoft IIS", "7.5", "", None)),
            ("http", "Werkzeug/2.0.1 Python/3.8.10", serde_json::json!({}), ("Werkzeug", "2.0.1", "Python/3.8.10", None)),
            ("ftp", "2.3.4", serde_json::json!({"cpes": [cpe("vsftpd:vsftpd:2.3.4")]}), ("vsftpd", "2.3.4", "", Some(cpe("vsftpd:vsftpd:2.3.4")))),
            ("mysql", "10.6.12-MariaDB-log", serde_json::json!({"cpes": [cpe("mariadb:mariadb:10.6.12")]}), ("mariadb", "10.6.12-MariaDB-log", "", Some(cpe("mariadb:mariadb:10.6.12")))),
            ("mssql", "15.0.2000", serde_json::json!({"cpes": [cpe("microsoft:sql_server:15.0.2000")]}), ("Microsoft sql server", "15.0.2000", "", Some(cpe("microsoft:sql_server:15.0.2000")))),
            ("ssh", "", serde_json::json!({"banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"}), ("OpenSSH", "9.6p1 Ubuntu 3ubuntu13.5", "", Some("cpe:/a:openbsd:openssh:9.6p1".into()))),
            ("ssh", "", serde_json::json!({"banner": "SSH-2.0-dropbear_2019.78"}), ("Dropbear sshd", "2019.78", "", None)),
            ("ssh", "", serde_json::json!({"banner": "SSH-2.0-Go"}), ("", "", "", None)),
            ("dns", "9.20.30", serde_json::json!({}), ("ISC BIND", "9.20.30", "", Some(cpe("isc:bind:9.20.30")))),
            ("smb", "6.1.0", serde_json::json!({}), ("", "", "NTLM version 6.1.0", None)),
            ("rsync", "33.0 md5 md4", serde_json::json!({}), ("", "", "protocol version 33", None)),
        ] {
            let line = serde_json::json!({"ip": SEED, "port": 80, "protocol": protocol, "transport": "tcp", "version": version, "metadata": meta});
            let recs = job.on(line.to_string().as_bytes());
            let s = svc(&recs, 80);
            assert_eq!((s.product.as_str(), s.version.as_str(), s.extra.as_str(), s.cpe.first().cloned()), want, "{} {}", protocol, version);
        }
    }

    /// ForgeTelemetry 0.9.3 became "Flowise 0.9.3" and "MiCollab 0.9.3", and vulnx
    /// listed 162 CVEs for them.
    #[test]
    fn nerva_products_that_borrow_the_servers_version_are_dropped() {
        let job = Job::new("nerva_json", Fact::Port(Port { ip: addr(SEED), port: 41337, proto: Proto::Tcp, state: PortState::Open }));
        let recs = check(&job, "borrowed-version.jsonl");
        let s = svc(&recs, 41337);
        assert_eq!((s.canon.as_str(), s.product.as_str(), s.version.as_str()), ("http", "ForgeTelemetry", "0.9.3"));
        assert_eq!(s.cpe, BTreeSet::new());
        let m = misconfigs(&recs);
        assert!(!m.iter().any(|(_, k)| k.contains("flowise")), "{:?}", m);
        assert!(m.contains(&(Some(41337), "http_server_version".into())), "what the header itself shows stays: {:?}", m);
        assert!(of_kind(&recs, FactKind::Access).is_empty(), "the anonymous access was Flowise's");

        let of = |version: &str, cpe: &str| {
            let line = serde_json::json!({"ip": SEED, "port": 80, "protocol": "http", "transport": "tcp", "version": version, "metadata": {"cpes": [cpe]}});
            svc(&job.on(line.to_string().as_bytes()), 80).cpe.len()
        };
        for (version, cpe, kept) in [
            ("nginx/1.30.9", "cpe:2.3:a:f5:nginx:1.30.9:*:*:*:*:*:*:*", 1),
            ("Apache/2.4.49 (Unix)", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", 1),
            ("Microsoft-IIS/10.0", "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*", 1),
            // its own version, behind another server: that is what the probe read
            ("nginx/1.30.9", "cpe:2.3:a:flowiseai:flowise:1.4.3:*:*:*:*:*:*:*", 1),
            ("Apache/2.4.49 (Unix)", "cpe:2.3:a:flowiseai:flowise:2.4.49:*:*:*:*:*:*:*", 0),
            // no server header to borrow from
            ("2.3.4", "cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*", 1),
        ] {
            assert_eq!(of(version, cpe), kept, "{} {}", version, cpe);
        }
    }

    #[test]
    fn nerva_fuzz_and_hostile() {
        let job = Job::new("nerva_json", host(SEED));
        let fx = fixture("nerva_json", "lab.jsonl");
        fuzz(&job, &fx);
        assert_clean("nerva_json", &job.on(&hostile_json(&fx)));
        let recs = job.on(&hostile_keys(&fx, &["version", "description", "evidence", "product", "id"]));
        assert_clean("nerva_json", &recs);
        assert_eq!(svc(&recs, 6379).version, "8.8.1");
        assert!(of_kind(&recs, FactKind::Misconfig).is_empty(), "finding ids carrying escapes are dropped");
    }
}
