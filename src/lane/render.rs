//! Renders a lane's token array into argv. Every single-value placeholder is re-validated and stays one argv
//! element; multi-token placeholders come only from trusted tables. No shell, no string concatenation.
//! Lists (`{list}`, `{resolvers}`) are files in the lane dir, one validated value per line ([`prepare`]).
//! A name URL or root is pinned with curl `--resolve`, else the instance is skipped.
use super::derive;
use super::model::{BatchGroup, Lane, Mode, MultiPh, Part, Placeholder, Token};
use crate::fact::identity;
use crate::fact::model::{CredKind, Fact, FactKind, Proto};
use crate::fact::store::StoredFact;
use crate::fact::validate::{self, Validator};
use crate::tools::profile::{ProxyStyle, ToolProfile};
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Everything rendering one instance needs.
#[derive(Clone, Copy, Debug)]
pub struct RenderCtx<'a> {
    pub lane: &'a Lane,
    pub mode: Mode,
    pub trigger: &'a StoredFact,
    pub bound: &'a [StoredFact],
    /// the lane run's directory: `{out}`, `{loot_dir}` and `{list}` render inside it
    pub lane_dir: &'a Path,
    /// the lane tool's catalog profile (`{rate}`, `{timing}`, `{jitter}`, `{ua}`, `{proxy}`)
    pub profile: &'a ToolProfile,
    /// `--proxy`, already validated
    pub proxy: Option<&'a str>,
    /// the lane keeps root at spawn time: drives `{scan_type}`
    pub effective_root: bool,
    /// batched lanes: the member values written to `{list}`
    pub batch_inputs: &'a [String],
    /// in-scope resolvers for `{resolvers}`
    pub resolvers: &'a [IpAddr],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenderError {
    NotImplemented,
    /// A placeholder value failed its validator: the instance ends `invalid_input`.
    InvalidInput { placeholder: String, reason: String },
    /// The instance is skipped with this reason (`proxy_unsupported`, `no_inscope_resolver`,
    /// `pinned_unsupported`, …).
    Skip(String),
}

impl fmt::Display for RenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RenderError::NotImplemented => f.write_str("not implemented yet"),
            RenderError::InvalidInput { placeholder, reason } => write!(f, "invalid input for {{{}}}: {}", placeholder, reason),
            RenderError::Skip(reason) => write!(f, "skipped: {}", reason),
        }
    }
}

impl std::error::Error for RenderError {}

/// Skip reasons (the lane state is `skipped`).
pub const SKIP_PROXY_UNSUPPORTED: &str = "proxy_unsupported";
pub const SKIP_NO_INSCOPE_RESOLVER: &str = "no_inscope_resolver";
pub const SKIP_PINNED_UNSUPPORTED: &str = "pinned_unsupported";
pub const SKIP_NO_WORDLIST: &str = "no_wordlist";
/// `{cpe23}` names no version (`cpe:/o:linux:linux_kernel`): a CVE lookup by product alone is
/// noise, so vulnx never runs on it. The CPE stays on the service fact.
pub const SKIP_CPE_NO_VERSION: &str = "cpe_no_version";
/// `{cpe23}` names only a major version (`cpe:/a:samba:samba:4`): the tool saw "some 4.x", and the
/// lookup would answer for 4.0. The CPE stays on the service fact.
pub const SKIP_CPE_MAJOR_ONLY: &str = "cpe_major_only";
/// `{redis_read}` on a key whose type has no read command here (stream, module types, `none`).
pub const SKIP_REDIS_TYPE_UNSUPPORTED: &str = "redis_type_unsupported";
/// `{default_logins}` for a product with no allowlisted template: no default-cred attempt at all
/// (a generic or unknown login form gets none).
pub const SKIP_NO_DEFAULT_LOGINS: &str = "no_default_login_templates";

/// A skip reason in words, for the screen. The store keeps the short one.
pub fn skip_words(reason: &str) -> &str {
    match reason {
        SKIP_PROXY_UNSUPPORTED => "can't use the proxy",
        SKIP_NO_INSCOPE_RESOLVER => "no DNS server in scope",
        SKIP_PINNED_UNSUPPORTED => "name isn't in /etc/hosts",
        SKIP_NO_WORDLIST => "word list missing",
        SKIP_CPE_NO_VERSION => "version unknown",
        SKIP_CPE_MAJOR_ONLY => "exact version unknown",
        SKIP_REDIS_TYPE_UNSUPPORTED => "can't read this key type",
        SKIP_NO_DEFAULT_LOGINS => "no default login known",
        "same_site" => "same site, already done",
        "nuclei_not_confirmed" => "nuclei wasn't confirmed",
        "remembered" => "done in an earlier hunt",
        r => r,
    }
}

// ---------------------------------------------------------------------------------------------
// Default credentials
// ---------------------------------------------------------------------------------------------

/// The most credential pairs (attempts) any one service may receive in one hunt, loud only.
/// Stealth tries none. The supervisor sums every default-cred lane on a service against it.
pub const CRED_CAP: u32 = 10;

/// A product's nuclei default-login allowlist: its names (`tech.name`, or `service.canon`) and each
/// template with its attempt count, an upper bound counted on Kali. The sum stays within [`CRED_CAP`].
///
/// Left out as over the cap: tomcat-default-login (28; see [`BUNDLED_TEMPLATES`]), couchdb-default-login
/// (16), jmx-default-login (14), mssql-default-logins (12), ftp-weak-credentials (24), and the
/// wordlist-driven ssh-default-logins, mysql-default-login, wordpress-weak-credentials.
pub struct DefaultLogin {
    pub names: &'static [&'static str],
    pub templates: &'static [(&'static str, u32)],
}

/// Web products (trigger `tech`, matched on `tech.name`).
pub static DEFAULT_LOGINS_WEB: &[DefaultLogin] = &[
    DefaultLogin { names: &["jenkins"], templates: &[("jenkins-weak-password", 1)] },
    DefaultLogin { names: &["grafana"], templates: &[("grafana-default-login", 2)] },
    DefaultLogin { names: &["gitlab"], templates: &[("gitlab-weak-login", 6)] },
    DefaultLogin { names: &["activemq", "apache-activemq", "activemq-artemis"], templates: &[("activemq-default-login", 2), ("activemq-artemis-default-login", 1)] },
    DefaultLogin { names: &["airflow", "apache-airflow"], templates: &[("airflow-default-login", 1), ("airflow-v3-default-login", 1)] },
    DefaultLogin { names: &["jboss", "jboss-application-server", "jboss-eap", "jboss-web"], templates: &[("jboss-admin-console-default-login", 9)] },
    DefaultLogin { names: &["wildfly"], templates: &[("wildfly-default-login", 1)] },
    DefaultLogin { names: &["minio"], templates: &[("minio-default-login", 1)] },
    DefaultLogin { names: &["nagios", "nagios-xi", "nagiosxi"], templates: &[("nagios-default-login", 2), ("nagiosxi-default-login", 2)] },
    DefaultLogin { names: &["nexus", "sonatype-nexus", "nexus-repository", "sonatype-nexus-repository"], templates: &[("nexus-default-login", 1)] },
    DefaultLogin { names: &["pfsense"], templates: &[("pfsense-default-login", 2)] },
    DefaultLogin { names: &["phpmyadmin"], templates: &[("phpmyadmin-default-login", 8)] },
    DefaultLogin { names: &["rabbitmq"], templates: &[("rabbitmq-default-login", 1)] },
    DefaultLogin { names: &["sonarqube"], templates: &[("sonarqube-default-login", 4)] },
    DefaultLogin { names: &["weblogic", "oracle-weblogic", "oracle-weblogic-server"], templates: &[("weblogic-weak-login", 8)] },
    DefaultLogin { names: &["webmin"], templates: &[("webmin-default-login", 1)] },
    DefaultLogin { names: &["zabbix"], templates: &[("zabbix-default-login", 2)] },
    DefaultLogin { names: &["crushftp"], templates: &[("crushftp-default-login", 1)] },
    DefaultLogin { names: &["redis-commander"], templates: &[("redis-commander-default-login", 1)] },
    // beskar's own template, 10 pairs (upstream's has 28)
    DefaultLogin { names: &["tomcat"], templates: &[("beskar-tomcat-manager-default-login", 10)] },
];

/// Default-login templates beskar ships (`lanes/templates/<id>.yaml`) for products whose upstream
/// template is over [`CRED_CAP`]. `{default_logins}` writes the template into the lane dir and passes
/// it with `-t`; upstream ids go through `-id`.
pub static BUNDLED_TEMPLATES: &[(&str, &str)] = &[("beskar-tomcat-manager-default-login", include_str!("../../lanes/templates/beskar-tomcat-manager-default-login.yaml"))];

/// nuclei templates that can take a target down, each with the one beskar runs instead:
/// (nuclei's id, beskar's id, its text).
pub static SAFE_TEMPLATES: &[(&str, &str, &str)] = &[("CVE-2026-109618", "beskar-php2shell-version", include_str!("../../lanes/templates/beskar-php2shell-version.yaml"))];

/// The shipped template text for `id`, if beskar ships it.
pub fn bundled_template(id: &str) -> Option<&'static str> {
    BUNDLED_TEMPLATES.iter().find(|(i, _)| *i == id).map(|(_, y)| *y)
}

/// Network services (trigger `service`, matched on `service.canon`), nuclei javascript templates.
pub static DEFAULT_LOGINS_NET: &[DefaultLogin] = &[
    DefaultLogin { names: &["postgresql"], templates: &[("postgres-default-logins", 8)] },
    DefaultLogin { names: &["redis"], templates: &[("redis-default-logins", 5)] },
    DefaultLogin { names: &["amqp"], templates: &[("rabbitmq-amqp-default-login", 6)] },
    DefaultLogin { names: &["ldap"], templates: &[("ldap-default-login", 1)] },
    DefaultLogin { names: &["vnc"], templates: &[("vnc-default-login", 5)] },
];

/// Default-cred lanes that are not nuclei, with their attempts per service: nxc's one guest
/// logon, nmap's `mysql-empty-password` (root and anonymous) / `ms-sql-empty-password` (sa).
pub static CRED_LANES: &[(&str, u32)] = &[("smb-anon-guest", 1), ("db-empty-pass", 2)];

/// The allowlist entry for a product: `tech` triggers look in the web table, `service` triggers
/// in the network table.
pub fn default_logins_for(kind: FactKind, name: &str) -> Option<&'static DefaultLogin> {
    let table = match kind {
        FactKind::Tech => DEFAULT_LOGINS_WEB,
        FactKind::Service => DEFAULT_LOGINS_NET,
        _ => return None,
    };
    let n = name.trim().to_ascii_lowercase();
    table.iter().find(|d| d.names.contains(&n.as_str()))
}

/// The product a default-cred trigger names (`tech.name` or `service.canon`).
fn default_login_product(f: &Fact) -> Option<(FactKind, String)> {
    match f {
        Fact::Tech(t) => Some((FactKind::Tech, crate::fact::identity::tech(&t.name))),
        Fact::Service(s) => Some((FactKind::Service, s.canon.to_ascii_lowercase())),
        _ => None,
    }
}

/// The credential attempts one instance of `lane` makes on its service, if it is a default-cred
/// lane: the allowlisted templates of the trigger's product for `{default_logins}` lanes,
/// [`CRED_LANES`] for the others. `None` for every other lane.
pub fn cred_pairs(lane: &Lane, trigger: &Fact) -> Option<u32> {
    if lane.multis().any(|m| m == MultiPh::DefaultLogins) {
        let (kind, name) = default_login_product(trigger)?;
        return Some(default_logins_for(kind, &name).map(|d| d.templates.iter().map(|t| t.1).sum()).unwrap_or(0));
    }
    CRED_LANES.iter().find(|(id, _)| *id == lane.id).map(|(_, n)| *n)
}

/// The most a Redis value read may return, in bytes: `GETRANGE k 0 65535` stops there at the
/// server, and `redis_value` cuts every other type there when it writes the value.
pub const REDIS_VALUE_CAP: usize = 64 * 1024;

/// `{list}` and `{resolvers}` file names inside the lane dir.
pub const LIST_FILE: &str = "list.txt";
pub const RESOLVERS_FILE: &str = "resolvers.txt";

/// Wordlists `{wl:NAME}` may name, with candidate paths (the first that exists wins). There are
/// no user, password or SNMP-community lists: brute force is out of scope.
pub const WORDLISTS: &[(&str, &[&str])] = &[
    ("quickhits", &["/usr/share/seclists/Discovery/Web-Content/quickhits.txt"]),
    (
        "web_dirs",
        &[
            "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
            "/usr/share/seclists/Discovery/Web-Content/common.txt",
            "/usr/share/wordlists/dirb/common.txt",
            "/usr/share/dirb/wordlists/common.txt",
        ],
    ),
    ("vhosts", &["/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt", "/usr/share/seclists/Discovery/DNS/namelist.txt"]),
    ("subdomains", &["/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt", "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"]),
];

/// The candidate paths of a known wordlist.
pub fn wordlist_candidates(name: &str) -> Option<&'static [&'static str]> {
    WORDLISTS.iter().find(|(n, _)| *n == name).map(|(_, c)| *c)
}

/// The first candidate of `name` that exists on this box.
pub fn resolve_wordlist(name: &str) -> Option<PathBuf> {
    wordlist_candidates(name)?.iter().map(PathBuf::from).find(|p| p.is_file())
}

/// A rendered instance: the argv plus the files it reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    pub argv: Vec<String>,
    /// files to write into the lane dir before spawning (`{list}`, `{resolvers}`)
    pub files: Vec<(PathBuf, String)>,
    /// batch members (indices into `batch_inputs`) left out of the list, with the reason: each
    /// ends `invalid_input`
    pub rejected: Vec<(usize, String)>,
}

impl Rendered {
    /// Write `files` (the lane dir exists: `LaneDir::prepare`).
    pub fn write_files(&self) -> std::io::Result<()> {
        for (path, body) in &self.files {
            std::fs::write(path, body)?;
        }
        Ok(())
    }
}

/// The final argv for `ctx.mode` (`cmd` or `cmd_stealth`). The scheduler may prepend trusted
/// elements (graftcp, [`proxy_wrapper`]) afterwards; nothing else touches the vector.
///
/// This is the argv only: a lane with `{list}` or `{resolvers}` must be run through [`prepare`],
/// whose `files` the lane task writes before it spawns.
pub fn render(ctx: &RenderCtx<'_>) -> Result<Vec<String>, RenderError> {
    prepare(ctx).map(|r| r.argv)
}

/// Render the argv and the list files, resolving `{wl:NAME}` on this box.
pub fn prepare(ctx: &RenderCtx<'_>) -> Result<Rendered, RenderError> {
    prepare_with(ctx, &resolve_wordlist)
}

/// [`prepare`] with an injected wordlist resolver (tests).
pub fn prepare_with(ctx: &RenderCtx<'_>, wordlist: &dyn Fn(&str) -> Option<PathBuf>) -> Result<Rendered, RenderError> {
    let lane = ctx.lane;
    if lane.internal {
        return Err(RenderError::Skip("internal lane: no process".into()));
    }
    let toks = lane.cmd_for(ctx.mode);
    let proxy = match ctx.proxy {
        Some(p) => Some(Proxy::parse(p)?),
        None => None,
    };
    if let Some(p) = &proxy {
        check_proxy(lane, toks, ctx.profile, p)?;
    }
    let mut r = Renderer { ctx, wordlist, proxy, files: Vec::new(), rejected: Vec::new(), list: None, ports: None };
    let mut argv = Vec::with_capacity(toks.len() + 8);
    for t in toks {
        match t {
            Token::Lit(s) => argv.push(s.clone()),
            Token::Multi(m) => argv.extend(r.multi(*m)?),
            Token::Parts(parts) => {
                let mut el = String::new();
                for p in parts {
                    match p {
                        Part::Lit(s) => el.push_str(s),
                        Part::Ph(ph) => el.push_str(&r.single(ph)?),
                    }
                }
                if matches!(parts.first(), Some(Part::Ph(_))) && el.starts_with('-') {
                    return Err(invalid("element", format!("{:?} would read as an option", el)));
                }
                argv.push(el);
            }
        }
    }
    if let Some(bad) = argv.iter().find(|a| a.chars().any(|c| c == '\0' || c == '\n' || c == '\r')) {
        return Err(invalid("element", format!("control character in {:?}", bad)));
    }
    r.check_whole_dir_members(toks)?;
    Ok(Rendered { argv, files: r.files, rejected: r.rejected })
}

/// The token array passes batch members by value: `{list}` or `{ports}`.
pub fn lists_members(toks: &[Token]) -> bool {
    toks.iter().any(|t| match t {
        Token::Multi(MultiPh::Ports) => true,
        Token::Parts(parts) => parts.contains(&Part::Ph(Placeholder::List)),
        _ => false,
    })
}

/// The trusted prefix put before a graftcp tool's argv when a proxy is set and the lane sends
/// target traffic: `["graftcp", "--select_proxy_mode", "only_socks5", "--socks5", "<addr>"]`.
/// Empty otherwise.
pub fn proxy_wrapper(ctx: &RenderCtx<'_>) -> Result<Vec<String>, RenderError> {
    let (Some(p), true) = (ctx.proxy, ctx.lane.sends_target_traffic()) else { return Ok(Vec::new()) };
    if ctx.profile.proxy != ProxyStyle::Graftcp {
        return Ok(Vec::new());
    }
    match Proxy::parse(p)? {
        Proxy::Socks(addr) => Ok(vec!["graftcp".into(), "--select_proxy_mode".into(), "only_socks5".into(), "--socks5".into(), addr]),
        Proxy::Http(_) => Err(RenderError::Skip(SKIP_PROXY_UNSUPPORTED.into())),
    }
}

fn invalid(placeholder: &str, reason: impl Into<String>) -> RenderError {
    RenderError::InvalidInput { placeholder: placeholder.to_string(), reason: reason.into() }
}

fn skip(reason: &str) -> RenderError {
    RenderError::Skip(reason.to_string())
}

// ---------------------------------------------------------------------------------------------
// Proxy
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Proxy {
    /// `host:port` of a SOCKS5 proxy (`socks5://` stripped)
    Socks(String),
    /// an `http(s)://` proxy URL, for HTTP-only tools
    Http(String),
}

impl Proxy {
    fn parse(p: &str) -> Result<Proxy, RenderError> {
        let p = p.trim();
        if p.is_empty() || p.starts_with('-') || p.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(invalid("proxy", format!("bad proxy {:?}", p)));
        }
        if p.starts_with("http://") || p.starts_with("https://") {
            validate::base_url(p).map_err(|e| invalid("proxy", e.to_string()))?;
            return Ok(Proxy::Http(p.to_string()));
        }
        let addr = ["socks5h://", "socks5://", "socks://"].iter().find_map(|s| p.strip_prefix(s)).unwrap_or(p);
        // host:port, the host an IP, [v6] or a name
        let ok = url::Url::parse(&format!("socks5://{}", addr)).ok().is_some_and(|u| u.host().is_some() && u.port().is_some() && u.path().is_empty() && u.username().is_empty());
        if !ok {
            return Err(invalid("proxy", format!("expected host:port, got {:?}", p)));
        }
        Ok(Proxy::Socks(addr.to_string()))
    }
}

/// With a proxy set, a lane that sends target traffic must be able to send all of it through the
/// proxy; otherwise it is skipped `proxy_unsupported`. Lanes without target traffic (OSINT, vuln
/// metadata) never consult the proxy style.
fn check_proxy(lane: &Lane, toks: &[Token], profile: &ToolProfile, p: &Proxy) -> Result<(), RenderError> {
    if !lane.sends_target_traffic() {
        return Ok(());
    }
    if lane.proto == Proto::Udp {
        return Err(skip(SKIP_PROXY_UNSUPPORTED));
    }
    let has_proxy_el = toks.contains(&Token::Multi(MultiPh::Proxy));
    match (profile.proxy, p) {
        (ProxyStyle::Unsupported, _) => Err(skip(SKIP_PROXY_UNSUPPORTED)),
        (ProxyStyle::Graftcp, Proxy::Socks(_)) => Ok(()),
        (ProxyStyle::Graftcp, Proxy::Http(_)) => Err(skip(SKIP_PROXY_UNSUPPORTED)),
        (ProxyStyle::HttpOnly { .. }, Proxy::Socks(_)) => Err(skip(SKIP_PROXY_UNSUPPORTED)),
        (ProxyStyle::Flag { scheme: "", .. }, Proxy::Http(_)) => Err(skip(SKIP_PROXY_UNSUPPORTED)),
        (ProxyStyle::Flag { .. } | ProxyStyle::HttpOnly { .. }, _) if !has_proxy_el => Err(skip(SKIP_PROXY_UNSUPPORTED)),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------------------------

/// The IP a fact is about, when it names one.
pub(crate) fn ip_of(f: &Fact) -> Option<IpAddr> {
    Some(match f {
        Fact::Host(x) => x.ip,
        Fact::Port(x) => x.ip,
        Fact::Service(x) => x.ip,
        Fact::Resolution(x) => x.ip,
        Fact::Nameserver(x) => x.ip,
        Fact::Vhost(x) => x.ip,
        Fact::WebRoot(x) => x.ip,
        Fact::Share(x) => x.ip,
        Fact::PasswordPolicy(x) => x.ip,
        Fact::Vuln(x) => x.ip,
        Fact::Cred(x) => x.ip,
        Fact::Access(x) => x.ip,
        Fact::AuthSurface(x) => x.ip,
        Fact::Misconfig(x) => x.ip,
        Fact::NtlmInfo(x) => x.ip,
        Fact::Dc(x) => x.ip,
        Fact::ClockSkew(x) => x.ip,
        Fact::Unmatched(x) => x.ip,
        // a URL names an IP only when its host is one (redis:// keys always do)
        Fact::Url(x) => url_host_ip(&x.url)?,
        _ => return None,
    }
    .to_canonical())
}

/// The port a URL names, explicitly or by its scheme's default.
fn url_port(u: &str) -> Option<u16> {
    if let Some(r) = RedisKeyRef::parse(u) {
        return Some(r.port);
    }
    url::Url::parse(u.trim()).ok()?.port_or_known_default()
}

/// The host of a URL when it is an IP literal (`http://10.0.0.5/`, `redis://[fe80::1]:6379/0/k`).
fn url_host_ip(u: &str) -> Option<IpAddr> {
    if let Some(r) = RedisKeyRef::parse(u) {
        return Some(r.ip);
    }
    match url::Url::parse(u.trim()).ok()?.host()? {
        url::Host::Ipv4(a) => Some(IpAddr::V4(a)),
        url::Host::Ipv6(a) => Some(IpAddr::V6(a)),
        url::Host::Domain(d) => d.parse().ok(),
    }
}

fn proto_of(f: &Fact) -> Option<Proto> {
    match f {
        Fact::Port(x) => Some(x.proto),
        Fact::Service(x) => Some(x.proto),
        Fact::Unmatched(x) => Some(x.proto),
        _ => None,
    }
}

fn url_scheme(u: &str) -> Option<String> {
    let s = url::Url::parse(u.trim()).ok()?.scheme().to_string();
    matches!(s.as_str(), "http" | "https").then_some(s)
}

fn scheme_of(f: &Fact) -> Option<String> {
    match f {
        Fact::WebRoot(w) => url_scheme(&w.base_url),
        Fact::Tech(t) => url_scheme(&t.web_root),
        Fact::Url(u) => url_scheme(&u.url),
        Fact::Vuln(v) => v.web_root.as_deref().and_then(url_scheme),
        Fact::Service(s) => {
            let canon = s.canon.to_ascii_lowercase();
            let tls = matches!(s.tunnel.to_ascii_lowercase().as_str(), "ssl" | "tls");
            if canon == "https" || (canon.starts_with("http") && tls) {
                Some("https".into())
            } else if canon.starts_with("http") {
                Some("http".into())
            } else {
                None
            }
        }
        _ => None,
    }
}

fn hostname_of(f: &Fact) -> Option<String> {
    match f {
        Fact::WebRoot(w) => w.hostname.clone().filter(|h| !h.is_empty()),
        Fact::Vhost(v) => Some(v.hostname.clone()),
        Fact::Hostname(h) => Some(h.fqdn.clone()),
        Fact::Resolution(r) => Some(r.name.clone()),
        Fact::DnsRecord(d) => Some(d.name.clone()),
        Fact::Nameserver(n) => n.host.clone(),
        Fact::NtlmInfo(n) => Some(n.dns_computer.clone()).filter(|h| !h.is_empty()),
        _ => None,
    }
}

fn domain_of(f: &Fact) -> Option<String> {
    match f {
        Fact::Domain(d) => Some(d.name.clone()),
        Fact::Nameserver(n) => Some(n.domain.clone()),
        Fact::DomainInfo(d) => Some(d.dns_name.clone()),
        Fact::Dc(d) => Some(d.domain.clone()).filter(|x| !x.is_empty()),
        Fact::NtlmInfo(n) => Some(n.dns_domain.clone()).filter(|x| !x.is_empty()),
        _ => None,
    }
}

fn base_url_of(f: &Fact) -> Option<String> {
    match f {
        Fact::WebRoot(w) => Some(w.base_url.clone()),
        Fact::Tech(t) => Some(t.web_root.clone()),
        Fact::Vuln(v) => v.web_root.clone(),
        _ => None,
    }
}

/// What one batch member contributes to `{list}` (or `{ports}`), and the validator every line is
/// re-checked with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListKind {
    Hostname,
    Domain,
    BaseUrl,
    Ip,
    Port,
    /// `ip:port`, an IPv6 address in brackets
    HostPort,
    /// a loot path inside a lane dir (beskar-generated, still checked)
    LootPath,
}

/// The list kind of a lane: `{ports}` lanes list ports; otherwise by the trigger kind.
pub fn list_kind(lane: &Lane) -> ListKind {
    if lane.multis().any(|m| m == MultiPh::Ports) {
        return ListKind::Port;
    }
    match lane.when.fact {
        FactKind::Hostname | FactKind::Resolution | FactKind::Vhost | FactKind::DnsRecord => ListKind::Hostname,
        FactKind::Domain | FactKind::DomainInfo | FactKind::Nameserver => ListKind::Domain,
        FactKind::WebRoot | FactKind::Tech => ListKind::BaseUrl,
        FactKind::Loot => ListKind::LootPath,
        FactKind::Port => ListKind::HostPort,
        _ => ListKind::Ip,
    }
}

/// Re-validate one list line. A newline (or any control character) is always rejected.
pub fn check_list_value(lane: &Lane, kind: ListKind, value: &str) -> Result<String, String> {
    if value.chars().any(|c| c.is_control()) {
        return Err("a list value holds a newline or control character".into());
    }
    let v = match kind {
        ListKind::Hostname => validate::check(Validator::Hostname, value),
        ListKind::Domain => validate::check(Validator::Domain, value),
        ListKind::BaseUrl => validate::check(Validator::BaseUrl, value),
        ListKind::Ip => validate::check(Validator::Ip, value),
        ListKind::Port => validate::check(Validator::Port, value),
        ListKind::HostPort => return value.parse::<std::net::SocketAddr>().map(|a| a.to_string()).map_err(|_| format!("`{}` is not ip:port", value)),
        ListKind::LootPath => return loot_path(value).map(|_| value.to_string()),
    }
    .map_err(|e| e.to_string())?;
    // a name-based URL in a list is a name the tool would resolve
    if kind == ListKind::BaseUrl && !lane.needs_name_resolution && !url_host_is_ip(&v) {
        return Err(format!("{} names a host by name and the lane is not resolution-form ({})", v, SKIP_PINNED_UNSUPPORTED));
    }
    Ok(v)
}

/// The value one instance contributes to its batch list.
pub fn list_value(lane: &Lane, trigger: &StoredFact) -> Result<String, RenderError> {
    let f = &trigger.rec.fact;
    let kind = list_kind(lane);
    let raw = match kind {
        ListKind::Hostname => hostname_of(f),
        ListKind::Domain => domain_of(f),
        ListKind::BaseUrl => base_url_of(f),
        ListKind::Ip => ip_of(f).map(|a| a.to_string()),
        ListKind::Port => f.port().map(|p| p.to_string()),
        ListKind::HostPort => ip_of(f).zip(f.port()).map(|(ip, p)| std::net::SocketAddr::new(ip, p).to_string()),
        ListKind::LootPath => match f {
            Fact::Loot(l) => Some(l.path.clone()),
            _ => None,
        },
    };
    let raw = raw.ok_or_else(|| invalid("list", format!("a {} fact has no {:?} value", <&str>::from(f.kind()), kind)))?;
    check_list_value(lane, kind, &raw).map_err(|e| invalid("list", e))
}

/// The batch group of an instance (`batch.group_by`): `""` for none, the subject IP for
/// host, the source lane dir for loot.
pub fn group_key(lane: &Lane, trigger: &StoredFact) -> String {
    let f = &trigger.rec.fact;
    match lane.batch.map(|b| b.group_by).unwrap_or_default() {
        BatchGroup::None => String::new(),
        BatchGroup::Host => ip_of(f).map(|a| a.to_string()).unwrap_or_else(|| f.subject().to_string()),
        BatchGroup::LaneDir => match f {
            Fact::Loot(l) => loot_path(&l.path).unwrap_or_default(),
            _ => String::new(),
        },
    }
}

/// The batch list after per-line re-validation: the accepted lines (deduplicated, in member
/// order) and the members left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListAssembly {
    pub lines: Vec<String>,
    pub rejected: Vec<(usize, String)>,
}

pub fn assemble_list(lane: &Lane, values: &[String]) -> ListAssembly {
    let kind = list_kind(lane);
    let mut out = ListAssembly::default();
    let mut seen = BTreeSet::new();
    for (i, v) in values.iter().enumerate() {
        match check_list_value(lane, kind, v) {
            Ok(ok) => {
                if seen.insert(ok.clone()) {
                    out.lines.push(ok);
                }
            }
            Err(e) => out.rejected.push((i, e)),
        }
    }
    out
}

fn url_host_is_ip(u: &str) -> bool {
    url::Url::parse(u).ok().is_some_and(|u| matches!(u.host(), Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_))))
}

/// A loot path's lane `files/` dir: `<data>/loot/<eng>/<lane_run>/files`. Loot paths are the
/// target platform's (Linux) absolute paths: `/`-separated, no `..`, no controls, under a `files`
/// component.
fn loot_path(p: &str) -> Result<String, String> {
    if !p.starts_with('/') || p.chars().any(|c| c.is_control()) {
        return Err(format!("not an absolute loot path: {:?}", p));
    }
    let segs: Vec<&str> = p.split('/').collect();
    if segs.contains(&"..") {
        return Err(format!("`..` in loot path {:?}", p));
    }
    match segs.iter().position(|s| *s == "files") {
        Some(i) if i >= 2 => Ok(segs[..=i].join("/")),
        _ => Err(format!("{:?} is not inside a lane files/ dir", p)),
    }
}

fn path_str(p: &Path, what: &str) -> Result<String, RenderError> {
    let s = p.to_str().ok_or_else(|| invalid(what, "path is not UTF-8"))?;
    if s.chars().any(|c| c.is_control()) || s.starts_with('-') {
        return Err(invalid(what, format!("unsafe path {:?}", s)));
    }
    Ok(s.to_string())
}

/// `{out}`'s extension from the parser id.
fn artifact_ext(parser: &str) -> &'static str {
    if parser.ends_with("_jsonl") {
        "jsonl"
    } else if parser.ends_with("_json") {
        "json"
    } else if parser.ends_with("_xml") {
        "xml"
    } else {
        "txt"
    }
}

/// CPE 2.2 URI to CPE 2.3 formatted string. 2.3 input is returned as is.
pub fn cpe23(cpe: &str) -> Option<String> {
    if cpe.starts_with("cpe:2.3:") {
        return Some(cpe.to_string());
    }
    let rest = cpe.strip_prefix("cpe:/")?;
    let mut f: Vec<String> = rest.split(':').map(|s| s.to_string()).collect();
    if f.is_empty() || f.len() > 7 || f[0].len() != 1 || !matches!(f[0].as_str(), "a" | "o" | "h") {
        return None;
    }
    // a packed edition `~edition~sw_edition~target_sw~target_hw~other`
    let mut extra: Vec<String> = Vec::new();
    if let Some(ed) = f.get(5).cloned() {
        if let Some(packed) = ed.strip_prefix('~') {
            let parts: Vec<String> = packed.split('~').map(|s| s.to_string()).collect();
            f[5] = parts.first().cloned().unwrap_or_default();
            extra = parts.into_iter().skip(1).collect();
        }
    }
    let mut out: Vec<String> = Vec::with_capacity(11);
    for i in 0..7 {
        out.push(f.get(i).cloned().unwrap_or_default());
    }
    for i in 0..4 {
        out.push(extra.get(i).cloned().unwrap_or_default());
    }
    let out: Vec<String> = out
        .into_iter()
        .map(|c| {
            let d = c.replace("%21", "!").replace("%7e", "~").replace("%7E", "~").replace("%2d", "-").replace("%2D", "-");
            if d.is_empty() {
                "*".to_string()
            } else {
                d.to_lowercase()
            }
        })
        .collect();
    Some(format!("cpe:2.3:{}", out.join(":")))
}

/// vulnx lists versions whole and refuses a CPE that sets the update field. An OpenSSH-style
/// portable release (`p1`) is folded into the version (`9.6` + `p1` becomes `9.6p1`, which vulnx
/// knows); any other update becomes `*`. Verified with vulnx on Kali: both forms answer for 9.6p1.
pub fn cpe23_fold_update(cpe23: &str) -> String {
    let Some(rest) = cpe23.strip_prefix("cpe:2.3:") else { return cpe23.to_string() };
    let mut f: Vec<String> = rest.split(':').map(str::to_string).collect();
    if f.len() < 5 {
        return cpe23.to_string();
    }
    let upd = f[4].clone();
    if upd.is_empty() || upd == "*" || upd == "-" {
        return cpe23.to_string();
    }
    let portable = upd.len() > 1 && upd.starts_with('p') && upd[1..].chars().all(|c| c.is_ascii_digit());
    if portable && !f[3].is_empty() && f[3] != "*" && f[3] != "-" {
        f[3] = format!("{}{}", f[3], upd);
    }
    f[4] = "*".into();
    format!("cpe:2.3:{}", f.join(":"))
}

/// The version field of a CPE 2.3 formatted string (`cpe:2.3:part:vendor:product:version:…`),
/// unless it is empty, `*` (any) or `-` (not applicable).
pub fn cpe23_version(cpe23: &str) -> Option<&str> {
    let v = cpe23.strip_prefix("cpe:2.3:")?.split(':').nth(3)?;
    (!v.is_empty() && v != "*" && v != "-").then_some(v)
}

/// `4`, `16`: a release line, not a version. Longer numbers (systemd `255`) are whole versions.
fn major_only(version: &str) -> bool {
    let v = version.trim();
    (1..=2).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit())
}

/// A Redis key as a `url` fact: `redis://<ip>:<port>/<db>/<key>`, the key percent-encoded, plus
/// `?type=<t>` once `TYPE` has answered. `redis_scan` emits the untyped form, `redis_type` the
/// typed one; `{redis_key}` and `{redis_read}` read it back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedisKeyRef {
    pub ip: IpAddr,
    pub port: u16,
    pub db: u32,
    pub key: String,
    /// `string`, `hash`, `list`, `set`, `zset`, … as `TYPE` printed it
    pub rtype: Option<String>,
}

impl RedisKeyRef {
    pub fn to_url(&self) -> String {
        let host = match self.ip.to_canonical() {
            IpAddr::V6(a) => format!("[{}]", a),
            a => a.to_string(),
        };
        let mut s = format!("redis://{}:{}/{}/{}", host, self.port, self.db, pct_encode(&self.key));
        if let Some(t) = &self.rtype {
            s.push_str("?type=");
            s.push_str(t);
        }
        s
    }

    /// The inverse of [`RedisKeyRef::to_url`]; `None` for anything else (strict: an explicit
    /// port, a decimal db, a percent-decoded UTF-8 key, a `[a-z0-9_-]` type).
    pub fn parse(u: &str) -> Option<RedisKeyRef> {
        let rest = u.strip_prefix("redis://")?;
        let (authority, rest) = rest.split_once('/')?;
        let (path, query) = match rest.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (rest, None),
        };
        let (db, key) = path.split_once('/')?;
        if db.is_empty() || db.len() > 9 || !db.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let (host, port) = authority.rsplit_once(':')?;
        let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
        let ip: IpAddr = match host.strip_prefix('[') {
            Some(h) => IpAddr::V6(h.strip_suffix(']')?.parse().ok()?),
            None => IpAddr::V4(host.parse().ok()?),
        };
        let key = pct_decode(key)?;
        if key.is_empty() {
            return None;
        }
        let rtype = match query {
            None => None,
            Some(q) => {
                let t = q.strip_prefix("type=")?;
                if t.is_empty() || t.len() > 16 || !t.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
                    return None;
                }
                Some(t.to_string())
            }
        };
        Some(RedisKeyRef { ip: ip.to_canonical(), port, db: db.parse().ok()?, key, rtype })
    }
}

/// Percent-encode everything but `A-Za-z0-9 - . _ ~`: the encoded key is also the loot file name
/// `redis_value` writes, so it holds no `/`, and no `:` either (Windows dev boxes).
fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Strict percent-decoding to UTF-8: a `%` needs two hex digits.
fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The read-only command `{redis_read}` expands to for a key of type `rtype`, or `None` for a
/// type with no read here. Each is bounded: a string is read up to [`REDIS_VALUE_CAP`] bytes at
/// the server, a list or sorted set to its first 100 elements.
pub fn redis_read_argv(rtype: &str, key: &str) -> Option<Vec<String>> {
    let k = key.to_string();
    let last = (REDIS_VALUE_CAP - 1).to_string();
    Some(match rtype {
        "string" => vec!["GETRANGE".into(), k, "0".into(), last],
        "hash" => vec!["HGETALL".into(), k],
        "list" => vec!["LRANGE".into(), k, "0".into(), "99".into()],
        "set" => vec!["SMEMBERS".into(), k],
        "zset" => vec!["ZRANGE".into(), k, "0".into(), "99".into()],
        _ => return None,
    })
}

/// For a `for_each_attr` instance: the trigger with that set attribute narrowed to the one element
/// this instance is about (`trigger::for_each_element` reads it back from the instance key).
/// Rendering a `{cpe23}` lane with `for_each_attr = "cpe"` requires the narrowed trigger.
pub fn narrow_for_each(trigger: &StoredFact, attr: &str, element: &str) -> Option<StoredFact> {
    let mut attrs = trigger.rec.fact.to_attrs();
    let slot = attrs.get_mut(attr)?;
    match slot {
        serde_json::Value::Array(a) => {
            let keep: Vec<serde_json::Value> = a.iter().filter(|v| v.as_str() == Some(element)).cloned().collect();
            if keep.is_empty() {
                return None;
            }
            *a = keep;
        }
        _ => return None,
    }
    let fact = Fact::from_row(trigger.rec.fact.kind(), &attrs).ok()?;
    let mut t = trigger.clone();
    t.rec.fact = fact;
    Some(t)
}

// ---------------------------------------------------------------------------------------------
// The renderer
// ---------------------------------------------------------------------------------------------

struct Renderer<'c, 'a> {
    ctx: &'c RenderCtx<'a>,
    wordlist: &'c dyn Fn(&str) -> Option<PathBuf>,
    proxy: Option<Proxy>,
    files: Vec<(PathBuf, String)>,
    rejected: Vec<(usize, String)>,
    /// `{list}` rendered once per instance
    list: Option<String>,
    /// the batch's ports, once
    ports: Option<Vec<u16>>,
}

impl Renderer<'_, '_> {
    /// trigger first, then the bound facts
    fn sources(&self) -> impl Iterator<Item = &Fact> {
        std::iter::once(&self.ctx.trigger.rec.fact).chain(self.ctx.bound.iter().map(|b| &b.rec.fact))
    }

    fn find<T>(&self, name: &str, get: impl Fn(&Fact) -> Option<T>) -> Result<T, RenderError> {
        self.sources().find_map(get).ok_or_else(|| invalid(name, format!("no value: the trigger ({}) and its bindings carry none", <&str>::from(self.ctx.trigger.rec.fact.kind()))))
    }

    fn ip(&self, name: &str) -> Result<IpAddr, RenderError> {
        self.find(name, ip_of)
    }

    fn port(&self) -> Result<u16, RenderError> {
        // a url fact has no port column; its URL names one (a redis:// key always does)
        let p = self.find("port", |f| {
            f.port().or_else(|| match f {
                Fact::Url(u) => url_port(&u.url),
                _ => None,
            })
        })?;
        validate::port(&p.to_string()).map_err(|e| invalid("port", e.to_string()))?;
        Ok(p)
    }

    fn single(&mut self, ph: &Placeholder) -> Result<String, RenderError> {
        let ctx = self.ctx;
        let lane = ctx.lane;
        let check = |name: &str, v: Validator, value: &str| validate::check(v, value).map_err(|e| invalid(name, e.to_string()));
        Ok(match ph {
            Placeholder::Host => check("host", Validator::Ip, &self.ip("host")?.to_string())?,
            Placeholder::HostUrl => match self.ip("host_url")? {
                IpAddr::V4(a) => a.to_string(),
                IpAddr::V6(a) => format!("[{}]", a),
            },
            Placeholder::SnmpTarget => {
                let ip = self.ip("snmp_target")?;
                let port = self.sources().find_map(|f| f.port()).unwrap_or(161);
                let port = check("snmp_target", Validator::Port, &port.to_string())?;
                match ip {
                    IpAddr::V4(a) => format!("udp:{}:{}", a, port),
                    IpAddr::V6(a) => format!("udp6:[{}]:{}", a, port),
                }
            }
            Placeholder::Port => self.port()?.to_string(),
            Placeholder::Proto => <&str>::from(self.find("proto", proto_of)?).to_string(),
            Placeholder::Scheme => self.find("scheme", scheme_of)?,
            Placeholder::Hostname => check("hostname", Validator::Hostname, &self.find("hostname", hostname_of)?)?,
            Placeholder::Domain => check("domain", Validator::Domain, &self.find("domain", domain_of)?)?,
            Placeholder::BaseUrl => {
                let u = check("base_url", Validator::BaseUrl, &self.find("base_url", base_url_of)?)?;
                // `{root_pin}` makes curl connect to the root's own IP
                let pinned = lane.cmd_for(ctx.mode).contains(&Token::Multi(MultiPh::RootPin));
                if !lane.needs_name_resolution && !pinned && !url_host_is_ip(&u) {
                    return Err(skip(SKIP_PINNED_UNSUPPORTED));
                }
                u
            }
            Placeholder::Share => check(
                "share",
                Validator::Share,
                &self.find("share", |f| match f {
                    Fact::Share(s) => Some(s.name.clone()),
                    _ => None,
                })?,
            )?,
            Placeholder::Community => check(
                "community",
                Validator::Community,
                &self.find("community", |f| match f {
                    Fact::Cred(c) if c.kind == CredKind::CommunityString => Some(c.secret.clone()),
                    _ => None,
                })?,
            )?,
            // a tech trigger maps through the static TECH_CPE table (`joomla\!` is NVD's product name, which
            // the service CPE validator would refuse); the version is checked by `tech_version`, the vendor
            // and product are constants
            Placeholder::Cpe23 if matches!(ctx.trigger.rec.fact, Fact::Tech(_)) => {
                let Fact::Tech(t) = &ctx.trigger.rec.fact else { unreachable!() };
                let Some(v) = t.version.as_deref().filter(|v| !v.trim().is_empty()) else { return Err(skip(SKIP_CPE_NO_VERSION)) };
                if major_only(v) {
                    return Err(skip(SKIP_CPE_MAJOR_ONLY));
                }
                tech_cpe23(&t.name, v).ok_or_else(|| invalid("cpe23", format!("no CPE for tech {:?} version {:?}", t.name, v)))?
            }
            Placeholder::Cpe23 => {
                let cpes: Vec<String> = self.find("cpe23", |f| match f {
                    Fact::Service(s) if !s.cpe.is_empty() => Some(s.cpe.iter().cloned().collect()),
                    _ => None,
                })?;
                if lane.for_each_attr.as_deref() == Some("cpe") && cpes.len() != 1 {
                    return Err(invalid("cpe23", "a for_each_attr = \"cpe\" instance renders one CPE: narrow the trigger first (render::narrow_for_each)"));
                }
                let one = check("cpe23", Validator::Cpe, &cpes[0])?;
                let v23 = cpe23(&one).ok_or_else(|| invalid("cpe23", format!("cannot convert {:?} to CPE 2.3", one)))?;
                let v23 = check("cpe23", Validator::Cpe, &v23)?;
                // a product without a version is not a CVE lookup
                match cpe23_version(&v23) {
                    None => return Err(skip(SKIP_CPE_NO_VERSION)),
                    Some(v) if major_only(v) => return Err(skip(SKIP_CPE_MAJOR_ONLY)),
                    Some(_) => {}
                }
                // vulnx refuses an update field (`9.6:p1`); see `cpe23_fold_update`
                check("cpe23", Validator::Cpe, &cpe23_fold_update(&v23))?
            }
            Placeholder::BaseDn => check("base_dn", Validator::BaseDn, &self.base_dn()?)?,
            Placeholder::Url => self.fetch_url()?,
            Placeholder::RedisKey => self.redis_ref()?.key,
            Placeholder::Req { bind, attr } => self.req(bind, attr)?,
            Placeholder::Out => path_str(&ctx.lane_dir.join(format!("artifact.{}", artifact_ext(&lane.parser))), "out")?,
            Placeholder::LootDir => match &ctx.trigger.rec.fact {
                // loot analysers read the source lane's files/ dir
                Fact::Loot(l) => loot_path(&l.path).map_err(|e| invalid("loot_dir", e))?,
                _ => path_str(&ctx.lane_dir.join("files"), "loot_dir")?,
            },
            Placeholder::List => self.list()?,
            Placeholder::Wl(name) => match (self.wordlist)(name) {
                Some(p) => path_str(&p, "wl")?,
                None => return Err(RenderError::Skip(format!("{}:{}", SKIP_NO_WORDLIST, name))),
            },
        })
    }

    /// `{base_dn}`: `DomainInfo.base_dn` of the trigger when it is a `domain_info`, else of the first
    /// `domain_info` binding in `requires` order (`bound` follows it). Validated by the caller.
    fn base_dn(&self) -> Result<String, RenderError> {
        let of = |f: &Fact| match f {
            Fact::DomainInfo(d) => Some(d.base_dn.clone().unwrap_or_default()),
            _ => None,
        };
        let lane = self.ctx.lane;
        let dn = match of(&self.ctx.trigger.rec.fact) {
            Some(dn) => dn,
            None => {
                let i = lane.requires.iter().position(|b| b.pat.fact == FactKind::DomainInfo).ok_or_else(|| invalid("base_dn", "no domain_info trigger or binding"))?;
                let fact = match self.ctx.bound.get(i) {
                    Some(f) if self.ctx.bound.len() == lane.requires.len() && f.rec.fact.kind() == FactKind::DomainInfo => f,
                    _ => self.ctx.bound.iter().find(|f| f.rec.fact.kind() == FactKind::DomainInfo).ok_or_else(|| invalid("base_dn", "the domain_info binding is not bound"))?,
                };
                of(&fact.rec.fact).unwrap_or_default()
            }
        };
        if dn.is_empty() {
            return Err(invalid("base_dn", "the domain_info has no base_dn"));
        }
        Ok(dn)
    }

    /// `{url}`: the trigger's (else a bound) `Url.url`, re-validated (http/https, no userinfo, no
    /// controls, no leading `-`, at most 2048 bytes) into its canonical form.
    fn fetch_url(&self) -> Result<String, RenderError> {
        let raw = self.find("url", |f| match f {
            Fact::Url(u) => Some(u.url.clone()),
            _ => None,
        })?;
        validate::check(Validator::Url, &raw).map_err(|e| invalid("url", e.to_string()))
    }

    /// `{url_pin}`: nothing for an IP URL; for a name URL curl's `--resolve <host>:<port>:<ip>` with the
    /// IP of the URL's own web root (same `scheme://host:port`), else of a bound root of the same name
    /// on another port, so curl never asks DNS. No such root: `pinned_unsupported`. An HTTP proxy would
    /// resolve the name itself: `proxy_unsupported`.
    fn url_pin(&self) -> Result<Vec<String>, RenderError> {
        let u = self.fetch_url()?;
        self.pin_for(&u, "url_pin")
    }

    /// `{root_pin}`: `{url_pin}` for the `{base_url}` of the trigger (else a binding): nothing for an
    /// IP root; for a name root curl's `--resolve` with that root's IP (same origin), else of a bound
    /// root of the same name. No such root: `pinned_unsupported`; an HTTP proxy: `proxy_unsupported`.
    fn root_pin(&self) -> Result<Vec<String>, RenderError> {
        let u = validate::check(Validator::BaseUrl, &self.find("root_pin", base_url_of)?).map_err(|e| invalid("root_pin", e.to_string()))?;
        self.pin_for(&u, "root_pin")
    }

    fn pin_for(&self, u: &str, name: &str) -> Result<Vec<String>, RenderError> {
        let parsed = url::Url::parse(u).map_err(|e| invalid(name, e.to_string()))?;
        let host = match parsed.host() {
            Some(url::Host::Domain(d)) if d.parse::<IpAddr>().is_err() => d.to_string(),
            Some(_) => return Ok(Vec::new()),
            None => return Err(invalid(name, "the URL has no host")),
        };
        if matches!(self.proxy, Some(Proxy::Http(_))) && self.ctx.lane.sends_target_traffic() {
            return Err(skip(SKIP_PROXY_UNSUPPORTED));
        }
        let port = parsed.port_or_known_default().ok_or_else(|| invalid(name, "the URL has no port"))?;
        let origin = identity::web_root(u);
        let roots: Vec<&crate::fact::model::WebRoot> = self
            .sources()
            .filter_map(|f| match f {
                Fact::WebRoot(w) => Some(w),
                _ => None,
            })
            .collect();
        let same_name = |w: &&crate::fact::model::WebRoot| w.hostname.as_deref().map(identity::name).as_deref() == Some(host.as_str());
        let ip = roots
            .iter()
            .copied()
            .find(|w| identity::web_root(&w.base_url) == origin)
            .or_else(|| roots.iter().copied().find(same_name))
            .map(|w| w.ip.to_canonical())
            .ok_or_else(|| skip(SKIP_PINNED_UNSUPPORTED))?;
        validate::check(Validator::Hostname, &host).map_err(|e| invalid(name, e.to_string()))?;
        let addr = match ip {
            IpAddr::V6(a) => format!("[{}]", a),
            a => a.to_string(),
        };
        Ok(vec!["--resolve".into(), format!("{}:{}:{}", host, port, addr)])
    }

    /// The `redis://` key of the trigger (else a binding), with its key re-validated.
    /// Only db 0 is listed (`SCAN` without `-n`), so only db 0 is read.
    fn redis_ref(&self) -> Result<RedisKeyRef, RenderError> {
        let raw = self.find("redis_key", |f| match f {
            Fact::Url(u) if u.url.starts_with("redis://") => Some(u.url.clone()),
            _ => None,
        })?;
        let r = RedisKeyRef::parse(&raw).ok_or_else(|| invalid("redis_key", format!("not a redis:// key URL: {:?}", raw.chars().take(80).collect::<String>())))?;
        if r.db != 0 {
            return Err(invalid("redis_key", format!("db {} is never listed; only db 0 is read", r.db)));
        }
        validate::check(Validator::RedisKey, &r.key).map_err(|e| invalid("redis_key", e.to_string()))?;
        Ok(r)
    }

    /// A `group_by = "lane_dir"` batch that does not list its members (it scans `{loot_dir}` whole)
    /// still re-validates them: each must be a loot path inside the trigger's lane dir; the rest end
    /// `invalid_input`.
    fn check_whole_dir_members(&mut self, toks: &[Token]) -> Result<(), RenderError> {
        let lane = self.ctx.lane;
        if !lane.batch.is_some_and(|b| b.group_by == BatchGroup::LaneDir) || !self.batched() || lists_members(toks) {
            return Ok(());
        }
        let Fact::Loot(l) = &self.ctx.trigger.rec.fact else { return Ok(()) };
        let dir = loot_path(&l.path).map_err(|e| invalid("loot_dir", e))?;
        let mut ok = 0;
        for (i, v) in self.ctx.batch_inputs.iter().enumerate() {
            match check_list_value(lane, ListKind::LootPath, v).and_then(|p| loot_path(&p)) {
                Ok(d) if d == dir => ok += 1,
                Ok(d) => self.rejected.push((i, format!("{} is not in the batch's lane dir {}", d, dir))),
                Err(e) => self.rejected.push((i, e)),
            }
        }
        if ok == 0 {
            return Err(invalid("loot_dir", format!("no batch member is inside {}", dir)));
        }
        Ok(())
    }

    /// `{req.<bind>.<attr>}`: the bound fact for that binding (`bound` is in `requires` order),
    /// re-validated with the attribute's registered validator.
    fn req(&self, bind: &str, attr: &str) -> Result<String, RenderError> {
        let name = format!("req.{}.{}", bind, attr);
        let lane = self.ctx.lane;
        let (i, b) = lane.requires.iter().enumerate().find(|(_, b)| b.bind == bind).ok_or_else(|| invalid(&name, "no such binding"))?;
        let fact = match self.ctx.bound.get(i) {
            Some(f) if self.ctx.bound.len() == lane.requires.len() && f.rec.fact.kind() == b.pat.fact => f,
            _ => self.ctx.bound.iter().find(|f| f.rec.fact.kind() == b.pat.fact).ok_or_else(|| invalid(&name, "the binding is not bound"))?,
        };
        let validator = validate::for_attr(b.pat.fact, attr).ok_or_else(|| invalid(&name, "no registered validator"))?;
        let attrs = fact.rec.fact.to_attrs();
        let value = match attrs.get(attr) {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Number(n)) => n.to_string(),
            Some(serde_json::Value::Array(a)) if a.len() == 1 => a[0].as_str().map(str::to_string).ok_or_else(|| invalid(&name, "not a string"))?,
            Some(serde_json::Value::Array(_)) => return Err(invalid(&name, "a set with more than one element is not one value")),
            _ => return Err(invalid(&name, "missing or empty")),
        };
        validate::check(validator, &value).map_err(|e| invalid(&name, e.to_string()))
    }

    fn batched(&self) -> bool {
        self.ctx.lane.batch.is_some() && !self.ctx.batch_inputs.is_empty()
    }

    /// `{list}`: the batch members' values (or the trigger's own) re-validated per line into
    /// `<lane_dir>/list.txt`.
    fn list(&mut self) -> Result<String, RenderError> {
        if let Some(p) = &self.list {
            return Ok(p.clone());
        }
        let lines = if self.batched() {
            let a = assemble_list(self.ctx.lane, self.ctx.batch_inputs);
            self.rejected.extend(a.rejected.iter().cloned());
            if a.lines.is_empty() {
                return Err(invalid("list", format!("every batch member failed validation ({})", a.rejected.first().map(|r| r.1.as_str()).unwrap_or("empty"))));
            }
            a.lines
        } else {
            vec![list_value(self.ctx.lane, self.ctx.trigger)?]
        };
        let path = self.ctx.lane_dir.join(LIST_FILE);
        let s = path_str(&path, "list")?;
        self.files.push((path, lines.join("\n") + "\n"));
        self.list = Some(s.clone());
        Ok(s)
    }

    fn ports(&mut self) -> Result<Vec<u16>, RenderError> {
        if let Some(p) = &self.ports {
            return Ok(p.clone());
        }
        let ports: Vec<u16> = if self.batched() {
            let a = assemble_list(self.ctx.lane, self.ctx.batch_inputs);
            self.rejected.extend(a.rejected.iter().cloned());
            let mut v: Vec<u16> = a.lines.iter().filter_map(|l| l.parse::<u16>().ok()).collect();
            v.sort_unstable();
            v.dedup();
            v
        } else {
            vec![self.port()?]
        };
        if ports.is_empty() {
            return Err(invalid("ports", "no valid port"));
        }
        self.ports = Some(ports.clone());
        Ok(ports)
    }

    fn multi(&mut self, m: MultiPh) -> Result<Vec<String>, RenderError> {
        let ctx = self.ctx;
        let lane = ctx.lane;
        let frag = ctx.profile.fragments(ctx.mode);
        let own = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        Ok(match m {
            MultiPh::Rate => own(frag.rate),
            MultiPh::Timing => own(frag.timing),
            MultiPh::Jitter => own(frag.jitter),
            MultiPh::Ua => own(frag.ua),
            // SYN only when the lane keeps root at spawn time (and no proxy: SYN can't go
            // through one)
            MultiPh::ScanType => {
                let syn = lane.needs_root && ctx.effective_root && self.proxy.is_none();
                vec!["-s".into(), if syn { "s" } else { "c" }.into()]
            }
            MultiPh::Proxy => match (&self.proxy, lane.sends_target_traffic(), ctx.profile.proxy) {
                (None, _, _) | (_, false, _) => Vec::new(),
                (Some(Proxy::Socks(addr)), true, ProxyStyle::Flag { flag, scheme }) => {
                    // a pinned fetch resolves from `--resolve` locally; socks5h would hand
                    // the name to the proxy to resolve, so it sends the pinned IP instead
                    let cmd = lane.cmd_for(ctx.mode);
                    let pinned = cmd.contains(&Token::Multi(MultiPh::UrlPin)) || cmd.contains(&Token::Multi(MultiPh::RootPin));
                    let scheme = if pinned && scheme == "socks5h://" { "socks5://" } else { scheme };
                    vec![flag.to_string(), format!("{}{}", scheme, addr)]
                }
                (Some(Proxy::Http(u)), true, ProxyStyle::Flag { flag, .. } | ProxyStyle::HttpOnly { flag }) => vec![flag.to_string(), u.clone()],
                // graftcp wraps the whole process (proxy_wrapper); the rest skipped in check_proxy
                _ => Vec::new(),
            },
            MultiPh::Ports => {
                let p = self.ports()?;
                vec!["-p".into(), p.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",")]
            }
            MultiPh::ShareAuth | MultiPh::ShareAuthNxc => {
                let via = self.find("share_auth", |f| match f {
                    Fact::Share(s) => Some(s.via.clone().unwrap_or_default()),
                    _ => None,
                })?;
                let guest = via.eq_ignore_ascii_case("guest");
                match (m, guest) {
                    (MultiPh::ShareAuth, false) => vec!["-N".into()],
                    (MultiPh::ShareAuth, true) => vec!["-U".into(), "guest%".into()],
                    (_, false) => vec!["-u".into(), String::new(), "-p".into(), String::new()],
                    (_, true) => vec!["-u".into(), "guest".into(), "-p".into(), String::new()],
                }
            }
            MultiPh::QueryTerms => {
                // a tech names its product and (once refined) its version too
                let (product, version) = self.find("query_terms", |f| match f {
                    Fact::Service(s) => Some((s.product.clone(), s.version.clone())),
                    Fact::Tech(t) => Some((t.name.clone(), t.version.clone().unwrap_or_default())),
                    _ => None,
                })?;
                let terms = query_terms(&product, &version);
                if terms.is_empty() {
                    return Err(invalid("query_terms", format!("no searchable word in {:?} {:?}", product, version)));
                }
                terms
            }
            MultiPh::Resolvers => self.resolvers()?,
            // nmap refuses an IPv6 target without -6
            MultiPh::IpFamily => match self.ip("ip_family")? {
                IpAddr::V6(_) => vec!["-6".into()],
                IpAddr::V4(_) => Vec::new(),
            },
            MultiPh::UrlPin => self.url_pin()?,
            MultiPh::RootPin => self.root_pin()?,
            MultiPh::RedisRead => {
                let r = self.redis_ref()?;
                let t = r.rtype.as_deref().ok_or_else(|| invalid("redis_read", "the key has no type yet (redis_type adds ?type=)"))?;
                redis_read_argv(t, &r.key).ok_or_else(|| skip(SKIP_REDIS_TYPE_UNSUPPORTED))?
            }
            // only the allowlisted templates of the product the trigger names
            MultiPh::DefaultLogins => {
                let (kind, name) = default_login_product(&self.ctx.trigger.rec.fact).ok_or_else(|| skip(SKIP_NO_DEFAULT_LOGINS))?;
                let d = default_logins_for(kind, &name).ok_or_else(|| skip(SKIP_NO_DEFAULT_LOGINS))?;
                let ids: Vec<&str> = d.templates.iter().map(|t| t.0).filter(|id| bundled_template(id).is_none()).collect();
                let mut v = Vec::new();
                if !ids.is_empty() {
                    v.extend(["-id".to_string(), ids.join(",")]);
                }
                // beskar's own templates go into the lane dir, by path
                for (id, yaml) in d.templates.iter().filter_map(|t| bundled_template(t.0).map(|y| (t.0, y))) {
                    let path = self.ctx.lane_dir.join(format!("{}.yaml", id));
                    v.extend(["-t".to_string(), path_str(&path, "default_logins")?]);
                    self.files.push((path, yaml.to_string()));
                }
                v
            }
            MultiPh::SafeTemplates => {
                let mut v = Vec::new();
                for (out, id, yaml) in SAFE_TEMPLATES {
                    let path = self.ctx.lane_dir.join(format!("{}.yaml", id));
                    v.extend(["-eid".into(), out.to_string(), "-t".into(), path_str(&path, "safe_templates")?]);
                    self.files.push((path, yaml.to_string()));
                }
                v
            }
        })
    }

    /// `{resolvers}`: `["-r", <file>]` listing only the in-scope resolvers the supervisor passed.
    /// Empty: the operator's system resolver (`[]`) only for public names under `target_osint`;
    /// otherwise the instance is skipped `no_inscope_resolver`.
    fn resolvers(&mut self) -> Result<Vec<String>, RenderError> {
        let ips: BTreeSet<String> = self.ctx.resolvers.iter().map(|a| a.to_canonical().to_string()).collect();
        if ips.is_empty() {
            if self.ctx.lane.egress == super::model::Egress::TargetOsint && self.names_are_public() {
                return Ok(Vec::new());
            }
            return Err(skip(SKIP_NO_INSCOPE_RESOLVER));
        }
        let path = self.ctx.lane_dir.join(RESOLVERS_FILE);
        let s = path_str(&path, "resolvers")?;
        self.files.push((path, ips.into_iter().collect::<Vec<_>>().join("\n") + "\n"));
        Ok(vec!["-r".into(), s])
    }

    /// Every name this instance queries is under a public suffix.
    fn names_are_public(&self) -> bool {
        let mut names: Vec<String> = Vec::new();
        if self.batched() && matches!(list_kind(self.ctx.lane), ListKind::Hostname | ListKind::Domain) {
            names.extend(self.ctx.batch_inputs.iter().cloned());
        } else {
            let f = &self.ctx.trigger.rec.fact;
            names.extend(hostname_of(f).into_iter().chain(domain_of(f)));
        }
        !names.is_empty() && names.iter().all(|n| derive::is_public_name(n))
    }
}

/// CPE vendor:product of web applications whose version a `tech` fact can carry (canonical tech
/// name to NVD's `vendor:product`), for the tech-triggered `vulnx` lane. Only products where a
/// version lookup is meaningful and no service CPE already covers (nginx, Apache httpd and Tomcat
/// get theirs from nmap). Static, so vendor and product never come from the target; the version is
/// validated per render ([`tech_version`]).
pub static TECH_CPE: &[(&str, &str, &str)] = &[
    ("joomla", "joomla", "joomla\\!"),
    ("drupal", "drupal", "drupal"),
    ("wordpress", "wordpress", "wordpress"),
    ("typo3", "typo3", "typo3"),
    ("moodle", "moodle", "moodle"),
    ("mediawiki", "mediawiki", "mediawiki"),
    ("phpmyadmin", "phpmyadmin", "phpmyadmin"),
    ("roundcube", "roundcube", "webmail"),
    ("jenkins", "jenkins", "jenkins"),
    ("grafana", "grafana", "grafana"),
    ("gitlab", "gitlab", "gitlab"),
    ("webmin", "webmin", "webmin"),
    ("zabbix", "zabbix", "zabbix"),
];

/// The CPE vendor and product of a canonical tech name ([`TECH_CPE`]).
pub fn tech_cpe(name: &str) -> Option<(&'static str, &'static str)> {
    TECH_CPE.iter().find(|(n, ..)| *n == name).map(|(_, v, p)| (*v, *p))
}

/// A tech version usable in a CPE: a digit first, then `[0-9A-Za-z._-]`, at most 32 chars, at
/// least one digit-dot-digit or a plain number (`3.7.0`, `10`, `6.4.2-beta1`).
pub fn tech_version(v: &str) -> Option<&str> {
    let v = v.trim();
    let ok = !v.is_empty()
        && v.len() <= 32
        && v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !v.contains("..");
    ok.then_some(v)
}

/// `cpe:2.3:a:<vendor>:<product>:<version>:*:*:*:*:*:*:*` for a tech in [`TECH_CPE`] with a
/// usable version.
pub fn tech_cpe23(name: &str, version: &str) -> Option<String> {
    let (vendor, product) = tech_cpe(name)?;
    let v = tech_version(version)?;
    Some(format!("cpe:2.3:a:{}:{}:{}:*:*:*:*:*:*:*", vendor, product, v))
}

/// `{query_terms}`: product + version split into at most 6 `word`-validated tokens; anything
/// that fails (`-oX`, `/tmp`) is dropped, never passed.
pub fn query_terms(product: &str, version: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in format!("{} {}", product, version).split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))) {
        if out.len() == 6 {
            break;
        }
        if let Ok(v) = validate::word(w) {
            if !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::loader::load_str;
    use super::*;
    use crate::fact::model::*;
    use crate::tools::profile;
    use std::collections::{BTreeMap, BTreeSet};

    fn sf(id: i64, fact: Fact) -> StoredFact {
        StoredFact {
            id,
            eng: 1,
            rec: FactRecord { fact, prov: Provenance::default(), confidence: Confidence::Observed, depth: 0, scope: ScopeStatus::InScope },
            scope_reason: String::new(),
            first_seen: 0,
            last_seen: 0,
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn service(addr: &str, port: u16, proto: Proto, canon: &str) -> Fact {
        Fact::Service(Service {
            ip: ip(addr),
            port,
            proto,
            canon: canon.into(),
            name: canon.into(),
            product: String::new(),
            version: String::new(),
            extra: String::new(),
            tunnel: String::new(),
            cpe: BTreeSet::new(),
            scripts: BTreeMap::new(),
            fingerprint: String::new(),
        })
    }

    fn web_root(base: &str, addr: &str, port: u16, hostname: Option<&str>, reach: Reach) -> Fact {
        Fact::WebRoot(WebRoot { base_url: base.into(), ip: ip(addr), port, hostname: hostname.map(str::to_string), status: Some(200), title: None, page: None, redirect_target: None, reach })
    }

    fn one(src: &str) -> Lane {
        load_str(src).unwrap_or_else(|e| panic!("{}", e)).lanes.remove(0)
    }

    struct Fx {
        lane: Lane,
        trigger: StoredFact,
        bound: Vec<StoredFact>,
        profile: ToolProfile,
        proxy: Option<&'static str>,
        root: bool,
        batch: Vec<String>,
        resolvers: Vec<IpAddr>,
        mode: Mode,
    }

    impl Fx {
        fn new(lane: Lane, trigger: Fact, profile: ToolProfile) -> Fx {
            Fx { lane, trigger: sf(1, trigger), bound: Vec::new(), profile, proxy: None, root: false, batch: Vec::new(), resolvers: Vec::new(), mode: Mode::Loud }
        }
        fn run(&self) -> Result<Rendered, RenderError> {
            let ctx = RenderCtx {
                lane: &self.lane,
                mode: self.mode,
                trigger: &self.trigger,
                bound: &self.bound,
                lane_dir: Path::new("/data/loot/7/12"),
                profile: &self.profile,
                proxy: self.proxy,
                effective_root: self.root,
                batch_inputs: &self.batch,
                resolvers: &self.resolvers,
            };
            prepare_with(&ctx, &|n: &str| (n == "vhosts").then(|| PathBuf::from("/wl/vhosts.txt")))
        }
        fn argv(&self) -> Vec<String> {
            self.run().unwrap_or_else(|e| panic!("{}", e)).argv
        }
    }

    fn dir(rel: &str) -> String {
        Path::new("/data/loot/7/12").join(rel).to_str().unwrap().to_string()
    }

    const SMB_LS: &str = r#"
[[lane]]
id = "smb-share-ls"
why = "list a readable share"
when = { fact = "share", attrs = [{ attr = "proto", eq = "smb" }] }
modes = ["loud", "stealth"]
tool = "smbclient"
cmd = ["smbclient", "{share_auth}", "//{host}/{share}", "-c", "recurse ON; ls"]
cmd_stealth = ["smbclient", "{share_auth}", "//{host}/{share}", "-c", "ls"]
parser = "smbclient_ls"
"#;

    fn share(name: &str, via: Option<&str>) -> Fact {
        Fact::Share(Share {
            ip: ip("10.129.100.177"),
            proto: ShareProto::Smb,
            name: name.into(),
            share_type: Some("Disk".into()),
            comment: None,
            access: ShareAccess::Read,
            via: via.map(str::to_string),
            entries_sample: vec![],
            entry_count: None,
        })
    }

    /// The `ldap-users-anon` shape. `{base_dn}` comes from the bound `domain_info`.
    const LDAP_USERS: &str = r#"
[[lane]]
id = "ldap-users-anon"
why = "anonymous LDAP users"
when = { fact = "service", attrs = [{ attr = "canon", eq = "ldap" }] }
requires = [{ fact = "domain_info", attrs = [{ attr = "base_dn", exists = true }], bind = "di" }]
modes = ["loud", "stealth"]
tool = "ldapsearch"
cmd = ["ldapsearch", "-x", "-LLL", "-H", "ldap://{host_url}:{port}", "-b", "{base_dn}", "(|(objectClass=person)(objectClass=posixAccount)(objectClass=user))", "uid", "cn", "mail"]
parser = "ldif_users"
"#;

    fn domain_info(base_dn: Option<&str>) -> Fact {
        Fact::DomainInfo(DomainInfo { dns_name: "forge.lab".into(), netbios: None, sid: None, functional_level: None, forest: None, base_dn: base_dn.map(str::to_string) })
    }

    #[test]
    fn base_dn_renders_as_one_element_from_the_binding() {
        let mut fx = Fx::new(one(LDAP_USERS), service("172.30.77.60", 389, Proto::Tcp, "ldap"), ToolProfile::NONE);
        fx.bound = vec![sf(2, domain_info(Some("dc=forge,dc=lab")))];
        let argv = fx.argv();
        assert_eq!(&argv[..7], ["ldapsearch", "-x", "-LLL", "-H", "ldap://172.30.77.60:389", "-b", "dc=forge,dc=lab"]);
        assert_eq!(argv.len(), 11);
        // AD shape, an escaped comma and a space stay in the one element
        fx.bound = vec![sf(2, domain_info(Some("OU=Domain Users,CN=Doe\\, Jane,DC=ironclad,DC=htb")))];
        assert_eq!(fx.argv()[6], "OU=Domain Users,CN=Doe\\, Jane,DC=ironclad,DC=htb");
        assert_eq!(fx.argv().len(), 11);
        // a domain_info trigger supplies its own base DN
        let lane = one(&LDAP_USERS.replace(r#"when = { fact = "service", attrs = [{ attr = "canon", eq = "ldap" }] }
requires = [{ fact = "domain_info", attrs = [{ attr = "base_dn", exists = true }], bind = "di" }]"#, r#"when = { fact = "domain_info" }
requires = [{ fact = "service", attrs = [{ attr = "canon", eq = "ldap" }], bind = "svc" }]"#));
        let mut fx2 = Fx::new(lane, domain_info(Some("dc=corp,dc=local")), ToolProfile::NONE);
        fx2.bound = vec![sf(2, service("10.0.0.10", 389, Proto::Tcp, "ldap"))];
        assert_eq!(fx2.argv()[6], "dc=corp,dc=local");
    }

    #[test]
    fn adversarial_base_dns_are_invalid_input() {
        let mut fx = Fx::new(one(LDAP_USERS), service("172.30.77.60", 389, Proto::Tcp, "ldap"), ToolProfile::NONE);
        let long = format!("dc={}", "a".repeat(10_000));
        for bad in ["-oX /tmp/x", "-b", "dc=forge\n,dc=lab", "dc=forge,dc=lab\r\nuid: x", "dc=x)(uid=*", "*", "dc=*", "dc=forge;dc=lab", "dc=$(id)", "dc=a\u{1b}]52;c;x\u{7}", "", long.as_str()] {
            fx.bound = vec![sf(2, domain_info(Some(bad)))];
            assert!(matches!(fx.run(), Err(RenderError::InvalidInput { ref placeholder, .. }) if placeholder == "base_dn"), "{:?}: {:?}", bad, fx.run().map(|r| r.argv));
        }
        // no base DN, or no domain_info bound at all
        fx.bound = vec![sf(2, domain_info(None))];
        assert!(matches!(fx.run(), Err(RenderError::InvalidInput { ref placeholder, .. }) if placeholder == "base_dn"));
        fx.bound = Vec::new();
        assert!(matches!(fx.run(), Err(RenderError::InvalidInput { .. })));
    }

    #[test]
    fn per_token_substitution_and_share_auth() {
        let mut fx = Fx::new(one(SMB_LS), share("Public Share", Some("null")), profile::TCP_VIA_GRAFTCP);
        assert_eq!(fx.argv(), vec!["smbclient", "-N", "//10.129.100.177/Public Share", "-c", "recurse ON; ls"]);
        fx.mode = Mode::Stealth;
        fx.trigger = sf(1, share("Public", Some("guest")));
        assert_eq!(fx.argv(), vec!["smbclient", "-U", "guest%", "//10.129.100.177/Public", "-c", "ls"]);
        // adversarial share names fail validation: nothing runs
        for bad in ["-x", "..\\x", "a/b", "x\ny"] {
            fx.trigger = sf(1, share(bad, None));
            assert!(matches!(fx.run(), Err(RenderError::InvalidInput { ref placeholder, .. }) if placeholder == "share"), "{:?}", bad);
        }
    }

    #[test]
    fn host_url_and_snmp_target_bracket_ipv6() {
        let lane = one(
            r#"
[[lane]]
id = "snmp-public"
why = "snmp"
when = { fact = "service", attrs = [{ attr = "canon", eq = "snmp" }] }
modes = ["loud"]
proto = "udp"
tool = "snmpwalk"
cmd = ["snmpwalk", "-v2c", "-c", "public", "{snmp_target}", "1.3.6.1.2.1.1"]
parser = "snmp_walk"
"#,
        );
        let mut fx = Fx::new(lane, service("10.0.0.5", 161, Proto::Udp, "snmp"), profile::SNMP);
        assert_eq!(fx.argv()[4], "udp:10.0.0.5:161");
        fx.trigger = sf(1, service("fe80::1", 1161, Proto::Udp, "snmp"));
        assert_eq!(fx.argv()[4], "udp6:[fe80::1]:1161");
        let lane = one(
            r#"
[[lane]]
id = "net-default-creds"
why = "default creds"
when = { fact = "service", attrs = [{ attr = "canon", in = ["redis", "vnc"] }] }
modes = ["loud"]
tool = "nuclei"
cmd = ["nuclei", "-u", "{host_url}:{port}", "-tags", "default-login", "-j", "-o", "{out}"]
parser = "nuclei_jsonl"
"#,
        );
        let mut fx = Fx::new(lane, service("2001:db8::7", 6379, Proto::Tcp, "redis"), profile::NUCLEI);
        assert_eq!(fx.argv()[2], "[2001:db8::7]:6379");
        assert_eq!(fx.argv()[7], dir("artifact.jsonl"));
        fx.trigger = sf(1, service("10.0.0.9", 6379, Proto::Tcp, "redis"));
        assert_eq!(fx.argv()[2], "10.0.0.9:6379");
    }

    const DNS_RESOLVE: &str = r#"
[[lane]]
id = "dns-resolve"
why = "resolve names"
when = { fact = "hostname" }
modes = ["loud", "stealth"]
evidence = true
class = "osint"
target = "dns"
egress = "target_osint"
batch = { max = 256, window_ms = 1500 }
tool = "dnsx"
cmd = ["dnsx", "-l", "{list}", "-a", "-aaaa", "-resp", "-j", "-o", "{out}", "{resolvers}"]
parser = "dnsx_jsonl"
"#;

    fn hostname(n: &str) -> Fact {
        Fact::Hostname(Hostname { fqdn: n.into(), via: BTreeSet::from([HostnameSource::Redirect]) })
    }

    #[test]
    fn resolvers_come_only_from_the_in_scope_list() {
        let mut fx = Fx::new(one(DNS_RESOLVE), hostname("box.htb"), profile::DNSX);
        // no in-scope resolver and a lab name: skipped, never the system resolver
        assert_eq!(fx.run(), Err(RenderError::Skip(SKIP_NO_INSCOPE_RESOLVER.into())));
        // a public name under target_osint may use the operator's resolver (expansion [])
        fx.trigger = sf(1, hostname("www.example.com"));
        let r = fx.run().unwrap();
        assert!(!r.argv.contains(&"-r".to_string()));
        // in-scope resolvers: a file listing exactly those
        fx.trigger = sf(1, hostname("box.htb"));
        fx.resolvers = vec![ip("10.129.100.177"), ip("::ffff:10.129.100.10"), ip("10.129.100.177")];
        let r = fx.run().unwrap();
        let i = r.argv.iter().position(|a| a == "-r").unwrap();
        assert_eq!(r.argv[i + 1], dir(RESOLVERS_FILE));
        let body = &r.files.iter().find(|(p, _)| p.ends_with(RESOLVERS_FILE)).unwrap().1;
        assert_eq!(body, "10.129.100.10\n10.129.100.177\n");
        // a non-osint lane never falls back to the system resolver
        let mut lane = one(DNS_RESOLVE);
        lane.egress = super::super::model::Egress::None;
        let mut fx2 = Fx::new(lane, hostname("www.example.com"), profile::DNSX);
        assert_eq!(fx2.run(), Err(RenderError::Skip(SKIP_NO_INSCOPE_RESOLVER.into())));
        fx2.resolvers = vec![ip("10.0.0.53")];
        assert!(fx2.run().is_ok());
    }

    #[test]
    fn list_files_are_revalidated_per_line() {
        let mut fx = Fx::new(one(DNS_RESOLVE), hostname("box.htb"), profile::DNSX);
        fx.resolvers = vec![ip("10.129.100.177")];
        fx.batch = vec!["box.htb".into(), "evil.htb\n10.0.0.1 attacker.htb".into(), "www.box.htb".into(), "-oN/tmp/p".into(), "box.htb".into(), "a b.htb".into()];
        let r = fx.run().unwrap();
        let list = &r.files.iter().find(|(p, _)| p.ends_with(LIST_FILE)).unwrap().1;
        assert_eq!(list, "box.htb\nwww.box.htb\n", "one value per line, the newline-bearing one left out");
        let rejected: Vec<usize> = r.rejected.iter().map(|(i, _)| *i).collect();
        assert_eq!(rejected, vec![1, 3, 5]);
        assert!(r.rejected[0].1.contains("newline"));
        // every member rejected: the instance itself is invalid_input
        fx.batch = vec!["x\ny.htb".into()];
        assert!(matches!(fx.run(), Err(RenderError::InvalidInput { .. })));
        // a non-batched lane lists its own trigger
        let mut lane = one(DNS_RESOLVE);
        lane.batch = None;
        let mut fx = Fx::new(lane, hostname("box.htb"), profile::DNSX);
        fx.resolvers = vec![ip("10.129.100.177")];
        let r = fx.run().unwrap();
        assert_eq!(r.files.iter().find(|(p, _)| p.ends_with(LIST_FILE)).unwrap().1, "box.htb\n");
        // assembly helpers
        let lane = one(DNS_RESOLVE);
        assert_eq!(list_value(&lane, &sf(3, hostname("WWW.Box.HTB"))).unwrap(), "www.box.htb");
        assert_eq!(group_key(&lane, &sf(3, hostname("www.box.htb"))), "");
        let a = assemble_list(&lane, &["a.htb".into(), "b.htb\r".into()]);
        assert_eq!((a.lines.len(), a.rejected.len()), (1, 1));
    }

    #[test]
    fn ports_batch_per_host() {
        let lane = one(
            r#"
[[lane]]
id = "svc-version"
why = "versions"
when = { fact = "port" }
modes = ["loud"]
batch = { max = 64, window_ms = 1500, group_by = "host" }
tool = "nmap"
cmd = ["nmap", "-Pn", "-n", "-sV", "{ports}", "-oX", "{out}", "{host}"]
parser = "nmap_xml"
"#,
        );
        let port = Fact::Port(Port { ip: ip("10.0.0.5"), port: 22, proto: Proto::Tcp, state: PortState::Open });
        let mut fx = Fx::new(lane.clone(), port.clone(), profile::NMAP);
        fx.batch = vec!["445".into(), "22".into(), "0".into(), "139".into(), "22".into(), "-1".into()];
        let r = fx.run().unwrap();
        assert_eq!(r.argv, vec!["nmap", "-Pn", "-n", "-sV", "-p", "22,139,445", "-oX", &dir("artifact.xml"), "10.0.0.5"]);
        assert_eq!(r.rejected.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![2, 5]);
        assert_eq!(group_key(&lane, &sf(1, port.clone())), "10.0.0.5");
        assert_eq!(list_value(&lane, &sf(1, port)).unwrap(), "22");
    }

    fn web_lane(src_cmd: &str, extra: &str, attrs: &str) -> Lane {
        one(&format!(
            r#"
[[lane]]
id = "w"
why = "web"
when = {{ fact = "web_root", attrs = [{attrs}] }}
modes = ["loud", "stealth"]
target = "web_root"
tool = "nuclei"
cmd = {src_cmd}
parser = "nuclei_jsonl"
{extra}
"#
        ))
    }

    #[test]
    fn pinned_and_resolution_forms_against_a_pinned_name_root() {
        let root = web_root("https://box.htb:443", "10.129.100.177", 443, Some("box.htb"), Reach::Pinned);
        // pinned: IP URL + Host header + SNI
        let pinned = web_lane(r#"["nuclei", "-u", "{scheme}://{host_url}:{port}", "-H", "Host: {hostname}", "-sni", "{hostname}", "-j"]"#, "", r#"{ attr = "hostname", exists = true }"#);
        let fx = Fx::new(pinned, root.clone(), profile::NUCLEI);
        assert_eq!(fx.argv(), vec!["nuclei", "-u", "https://10.129.100.177:443", "-H", "Host: box.htb", "-sni", "box.htb", "-j"]);
        // resolution form renders the name URL (admission decides whether it may run)
        let resolution = web_lane(r#"["nuclei", "-u", "{base_url}", "-j"]"#, "needs_name_resolution = true", r#"{ attr = "hostname", exists = true }"#);
        let fx = Fx::new(resolution, root.clone(), profile::NUCLEI);
        assert_eq!(fx.argv()[2], "https://box.htb:443");
        // an IP-root lane handed a name root by mistake skips instead of resolving
        let ip_only = web_lane(r#"["nuclei", "-u", "{base_url}", "-j"]"#, "", r#"{ attr = "hostname", absent = true }"#);
        let fx = Fx::new(ip_only.clone(), root, profile::NUCLEI);
        assert_eq!(fx.run(), Err(RenderError::Skip(SKIP_PINNED_UNSUPPORTED.into())));
        let fx = Fx::new(ip_only, web_root("http://10.129.100.177:80", "10.129.100.177", 80, None, Reach::Direct), profile::NUCLEI);
        assert_eq!(fx.argv()[2], "http://10.129.100.177:80");
    }

    #[test]
    fn proxy_styles_and_skips() {
        let lane = web_lane(r#"["nuclei", "-u", "{base_url}", "-j", "{proxy}"]"#, "", r#"{ attr = "hostname", absent = true }"#);
        let root = web_root("http://10.0.0.5:80", "10.0.0.5", 80, None, Reach::Direct);
        let mut fx = Fx::new(lane.clone(), root.clone(), profile::NUCLEI);
        assert_eq!(fx.argv(), vec!["nuclei", "-u", "http://10.0.0.5:80", "-j"]);
        fx.proxy = Some("127.0.0.1:1080");
        assert_eq!(fx.argv(), vec!["nuclei", "-u", "http://10.0.0.5:80", "-j", "-p", "socks5://127.0.0.1:1080"]);
        fx.proxy = Some("socks5://127.0.0.1:1080");
        assert_eq!(fx.argv().last().unwrap(), "socks5://127.0.0.1:1080");
        // a flag-style lane without {proxy} would bypass the proxy: skipped
        let no_el = web_lane(r#"["nuclei", "-u", "{base_url}", "-j"]"#, "", r#"{ attr = "hostname", absent = true }"#);
        let mut fx2 = Fx::new(no_el, root.clone(), profile::NUCLEI);
        fx2.proxy = Some("127.0.0.1:1080");
        assert_eq!(fx2.run(), Err(RenderError::Skip(SKIP_PROXY_UNSUPPORTED.into())));
        // unsupported style (UDP tools) and UDP lanes skip
        let mut fx3 = Fx::new(lane.clone(), root.clone(), profile::SNMP);
        fx3.proxy = Some("127.0.0.1:1080");
        assert_eq!(fx3.run(), Err(RenderError::Skip(SKIP_PROXY_UNSUPPORTED.into())));
        // graftcp tools: no flag, the scheduler prepends the wrapper with --socks5 (#7)
        let mut fx4 = Fx::new(one(SMB_LS), share("Public", None), profile::TCP_VIA_GRAFTCP);
        fx4.proxy = Some("socks5://127.0.0.1:1080");
        assert_eq!(fx4.argv()[0], "smbclient");
        let ctx = RenderCtx {
            lane: &fx4.lane,
            mode: Mode::Loud,
            trigger: &fx4.trigger,
            bound: &[],
            lane_dir: Path::new("/x"),
            profile: &fx4.profile,
            proxy: fx4.proxy,
            effective_root: false,
            batch_inputs: &[],
            resolvers: &[],
        };
        assert_eq!(proxy_wrapper(&ctx).unwrap(), vec!["graftcp", "--select_proxy_mode", "only_socks5", "--socks5", "127.0.0.1:1080"]);
        // lanes without target traffic never consult the proxy style (#7)
        let osint = one(
            r#"
[[lane]]
id = "subdomain-passive"
why = "passive names"
when = { fact = "domain" }
modes = ["loud", "stealth"]
target = "none"
egress = "target_osint"
tool = "subfinder"
cmd = ["subfinder", "-d", "{domain}", "-all", "-oJ", "-o", "{out}"]
parser = "subfinder_jsonl"
"#,
        );
        let mut fx5 = Fx::new(osint, Fact::Domain(Domain { name: "example.com".into(), kind: DomainKind::Public }), profile::SUBFINDER);
        fx5.proxy = Some("127.0.0.1:1080");
        assert_eq!(fx5.argv()[2], "example.com");
        let ctx = RenderCtx { lane: &fx5.lane, mode: Mode::Loud, trigger: &fx5.trigger, bound: &[], lane_dir: Path::new("/x"), profile: &fx5.profile, proxy: fx5.proxy, effective_root: false, batch_inputs: &[], resolvers: &[] };
        assert!(proxy_wrapper(&ctx).unwrap().is_empty());
        // a hostile proxy value is refused
        fx.proxy = Some("-oN /tmp/x");
        assert!(matches!(fx.run(), Err(RenderError::InvalidInput { .. })));
    }

    #[test]
    fn scan_type_follows_the_effective_uid() {
        let lane = one(
            r#"
[[lane]]
id = "tcp-sweep-loud"
why = "sweep"
when = { fact = "host" }
modes = ["loud"]
needs_root = true
tool = "naabu"
cmd = ["naabu", "-host", "{host}", "-p", "-", "{scan_type}", "{rate}", "-j", "-o", "{out}"]
parser = "naabu_jsonl"
"#,
        );
        let mut fx = Fx::new(lane, Fact::Host(Host { ip: ip("10.0.0.5"), provider: None, cdn: false }), profile::NAABU);
        assert_eq!(&fx.argv()[5..9], &["-s", "c", "-rate", "6000"]);
        fx.root = true;
        assert_eq!(&fx.argv()[5..7], &["-s", "s"]);
    }

    #[test]
    fn query_terms_cpe_req_and_wordlists() {
        assert_eq!(query_terms("Apache -oX /tmp", "2.4.49"), vec!["Apache", "tmp", "2.4.49"]);
        assert_eq!(query_terms("OpenSSH", "9.6p1 Ubuntu 3ubuntu13 a b c d"), vec!["OpenSSH", "9.6p1", "Ubuntu", "3ubuntu13", "a", "b"]);
        assert!(query_terms("$(id)", "").iter().all(|t| !t.starts_with('-') && !t.contains('$')));
        assert_eq!(cpe23("cpe:/a:apache:http_server:2.4.49").unwrap(), "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*");
        assert_eq!(cpe23("cpe:/o:linux:linux_kernel").unwrap(), "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*");
        assert_eq!(cpe23("cpe:2.3:a:x:y:1:*:*:*:*:*:*:*").unwrap(), "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*");
        assert!(cpe23("cpe:/z:x").is_none());

        let vulnx = one(
            r#"
[[lane]]
id = "vulnx"
why = "cves"
when = { fact = "service", attrs = [{ attr = "cpe", exists = true }] }
for_each_attr = "cpe"
modes = ["loud", "stealth"]
target = "none"
egress = "vuln_meta"
needs_network = true
tool = "vulnx"
cmd = ["vulnx", "search", "--cpe", "{cpe23}", "--json"]
parser = "vulnx_json"
"#,
        );
        let mut svc = service("10.0.0.5", 80, Proto::Tcp, "http");
        if let Fact::Service(s) = &mut svc {
            s.cpe = BTreeSet::from(["cpe:/a:apache:http_server:2.4.49".to_string(), "cpe:/a:php:php:8.1".to_string()]);
        }
        let fx = Fx::new(vulnx.clone(), svc.clone(), profile::VULNX);
        assert!(matches!(fx.run(), Err(RenderError::InvalidInput { .. })), "un-narrowed for_each instance");
        let narrowed = narrow_for_each(&sf(1, svc.clone()), "cpe", "cpe:/a:php:php:8.1").unwrap();
        let mut fx = Fx::new(vulnx, svc, profile::VULNX);
        fx.trigger = narrowed;
        assert_eq!(fx.argv()[3], "cpe:2.3:a:php:php:8.1:*:*:*:*:*:*:*");

        let fuzz = one(
            r#"
[[lane]]
id = "web-vhost-fuzz"
why = "vhost fuzz"
when = { fact = "web_root", attrs = [{ attr = "hostname", absent = true }] }
requires = [{ fact = "domain", bind = "domain", for_each = true }]
modes = ["loud"]
target = "web_root"
tool = "ffuf"
cmd = ["ffuf", "-u", "{scheme}://{host_url}:{port}/", "-H", "Host: FUZZ.{req.domain.name}", "-w", "{wl:vhosts}", "-ac", "-of", "json", "-o", "{out}"]
parser = "ffuf_vhost_json"
"#,
        );
        let mut fx = Fx::new(fuzz, web_root("http://10.0.0.5:80", "10.0.0.5", 80, None, Reach::Direct), profile::FFUF);
        fx.bound = vec![sf(2, Fact::Domain(Domain { name: "Box.HTB".into(), kind: DomainKind::Internal }))];
        let argv = fx.argv();
        assert_eq!(argv[2], "http://10.0.0.5:80/");
        assert_eq!(argv[4], "Host: FUZZ.box.htb");
        assert_eq!(argv[6], "/wl/vhosts.txt");
        fx.bound = vec![sf(2, Fact::Domain(Domain { name: "box.htb --script=/tmp/x.nse".into(), kind: DomainKind::Internal }))];
        assert!(matches!(fx.run(), Err(RenderError::InvalidInput { ref placeholder, .. }) if placeholder == "req.domain.name"));
        // a missing wordlist skips
        let mut lane = fx.lane.clone();
        lane.cmd[6] = Token::Parts(vec![Part::Ph(Placeholder::Wl("quickhits".into()))]);
        let mut fx2 = Fx::new(lane, web_root("http://10.0.0.5:80", "10.0.0.5", 80, None, Reach::Direct), profile::FFUF);
        fx2.bound = vec![sf(2, Fact::Domain(Domain { name: "box.htb".into(), kind: DomainKind::Internal }))];
        assert_eq!(fx2.run(), Err(RenderError::Skip("no_wordlist:quickhits".into())));
    }

    #[test]
    fn b1_adversarial_values_never_split_or_lead_with_a_dash() {
        let vhost = one(
            r#"
[[lane]]
id = "vhost-probe"
why = "probe a vhost"
when = { fact = "vhost" }
requires = [{ fact = "service", same_identity = true, bind = "svc" }]
modes = ["loud", "stealth"]
target = "web_root"
tool = "httpx"
cmd = ["httpx", "-u", "{scheme}://{host_url}:{port}", "-H", "Host: {hostname}", "-sni", "{hostname}", "-j", "-irh"]
parser = "httpx_jsonl"
"#,
        );
        let svc = sf(9, service("10.0.0.5", 443, Proto::Tcp, "https"));
        let literals = 6;
        for payload in ["box.htb --script=/tmp/x.nse", "-oN/tmp/p", "a,b=c", "$(id)", "a'b\"c", "box.htb", "WWW.Box.Htb."] {
            let mut fx = Fx::new(vhost.clone(), Fact::Vhost(Vhost { ip: ip("10.0.0.5"), port: 443, hostname: payload.into() }), profile::HTTPX);
            fx.bound = vec![svc.clone()];
            match fx.run() {
                Err(RenderError::InvalidInput { placeholder, .. }) => assert_eq!(placeholder, "hostname", "{:?}", payload),
                Ok(r) => {
                    assert_eq!(r.argv.len(), literals + 3, "{:?}", payload);
                    assert_eq!(r.argv[2], "https://10.0.0.5:443");
                    assert!(r.argv[4].starts_with("Host: ") && !r.argv[6].starts_with('-'));
                    assert!(payload.eq_ignore_ascii_case(&r.argv[6]) || payload.trim_end_matches('.').eq_ignore_ascii_case(&r.argv[6]));
                }
                Err(e) => panic!("{:?}: {}", payload, e),
            }
        }
        // product strings reach searchsploit only as validated words
        let ss = one(
            r#"
[[lane]]
id = "searchsploit"
why = "exploits"
when = { fact = "service", attrs = [{ attr = "product", exists = true }] }
key_attrs = ["product", "version"]
modes = ["loud", "stealth"]
target = "none"
tool = "searchsploit"
cmd = ["searchsploit", "-j", "--disable-colour", "{query_terms}"]
parser = "searchsploit_json"
"#,
        );
        let mut s = service("10.0.0.5", 80, Proto::Tcp, "http");
        if let Fact::Service(x) = &mut s {
            x.product = "Apache -oX /tmp".into();
            x.version = "$(id)".into();
        }
        let argv = Fx::new(ss, s, ToolProfile::NONE).argv();
        assert_eq!(&argv[3..], &["Apache", "tmp", "id"]);
    }

    /// The trufflehog shape. A lane_dir batch scans `{loot_dir}` whole (no `{list}`:
    /// trufflehog would read it as regexes); members are still checked against that dir.
    #[test]
    fn loot_dir_and_group_for_loot_lanes() {
        let lane = one(
            r#"
[[lane]]
id = "loot-secrets"
why = "secrets"
when = { fact = "loot" }
batch = { max = 64, group_by = "lane_dir" }
modes = ["loud", "stealth"]
target = "none"
tool = "trufflehog"
cmd = ["trufflehog", "filesystem", "{loot_dir}", "--json", "--no-verification", "--no-update"]
parser = "trufflehog_json"
"#,
        );
        let loot = |p: &str| Fact::Loot(Loot { path: p.into(), kind: LootKind::Text, origin: "smb://10.0.0.5/Public".into(), size: 4 });
        let first = loot("/data/loot/7/31/files/Public/notes.txt");
        let t = sf(1, first.clone());
        let src = "/data/loot/7/31/files".to_string();
        assert_eq!(group_key(&lane, &t), src);
        let mut fx = Fx::new(lane.clone(), first, ToolProfile::NONE);
        assert_eq!(fx.argv(), vec!["trufflehog", "filesystem", src.as_str(), "--json", "--no-verification", "--no-update"]);
        // the members: file names trufflehog's regexes choke on are fine here; another lane's dir,
        // a traversal or a newline are left out (invalid_input), and no list file is written
        fx.batch = vec![
            "/data/loot/7/31/files/Public/notes.txt".into(),
            "/data/loot/7/31/files/Public/a+b (copy) [1].txt".into(),
            "/data/loot/7/32/files/other.txt".into(),
            "/data/loot/7/31/files/../../../etc/shadow".into(),
            "/data/loot/7/31/files/x\ny".into(),
        ];
        let r = fx.run().unwrap();
        assert_eq!(r.argv[2], src);
        assert!(r.files.is_empty(), "no {{list}}: nothing to write");
        assert_eq!(r.rejected.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![2, 3, 4]);
        fx.batch = vec!["/data/loot/7/32/files/other.txt".into()];
        assert!(matches!(fx.run(), Err(RenderError::InvalidInput { ref placeholder, .. }) if placeholder == "loot_dir"));
        let bad = loot("/data/loot/7/31/files/../../../etc/shadow");
        assert!(matches!(Fx::new(lane, bad, ToolProfile::NONE).run(), Err(RenderError::InvalidInput { .. })));
    }

    const NMAP_UDP: &str = r#"
[[lane]]
id = "dns-recursion"
why = "open recursion"
when = { fact = "service", attrs = [{ attr = "canon", eq = "dns" }] }
modes = ["loud", "stealth"]
needs_root = true
proto = "udp"
tool = "nmap"
cmd = ["nmap", "-Pn", "-n", "-sU", "{ip_family}", "-p", "{port}", "--script", "dns-recursion", "-oX", "{out}", "{host}"]
parser = "nmap_xml"
"#;

    /// `-6` for an IPv6 subject only (nmap 7.99 refuses IPv6 targets without it).
    #[test]
    fn ip_family_follows_the_subject() {
        let fx = Fx::new(one(NMAP_UDP), service("172.30.77.10", 53, Proto::Udp, "dns"), profile::NMAP);
        assert_eq!(fx.argv(), vec!["nmap", "-Pn", "-n", "-sU", "-p", "53", "--script", "dns-recursion", "-oX", &dir("artifact.xml"), "172.30.77.10"]);
        let fx = Fx::new(one(NMAP_UDP), service("2001:DB8::53", 53, Proto::Udp, "dns"), profile::NMAP);
        assert_eq!(fx.argv(), vec!["nmap", "-Pn", "-n", "-sU", "-6", "-p", "53", "--script", "dns-recursion", "-oX", &dir("artifact.xml"), "2001:db8::53"]);
        // an IPv4-mapped address is IPv4
        let fx = Fx::new(one(NMAP_UDP), service("::ffff:10.0.0.5", 53, Proto::Udp, "dns"), profile::NMAP);
        assert!(!fx.argv().contains(&"-6".to_string()) && fx.argv().last().unwrap() == "10.0.0.5");
    }

    const VULNX: &str = r#"
[[lane]]
id = "vulnx"
why = "cves"
when = { fact = "service", attrs = [{ attr = "cpe", exists = true }] }
for_each_attr = "cpe"
modes = ["loud", "stealth"]
target = "none"
egress = "vuln_meta"
needs_network = true
tool = "vulnx"
cmd = ["vulnx", "search", "--cpe", "{cpe23}", "--json"]
parser = "vulnx_json"
"#;

    /// Every product's allowlist stays under the per-service cap; ids are plain words.
    #[test]
    fn default_login_table_stays_under_the_cap() {
        let mut seen = BTreeSet::new();
        for d in DEFAULT_LOGINS_WEB.iter().chain(DEFAULT_LOGINS_NET) {
            let n: u32 = d.templates.iter().map(|t| t.1).sum();
            assert!(n > 0 && n <= CRED_CAP, "{:?}: {} attempts", d.names, n);
            for (id, _) in d.templates {
                assert!(!id.is_empty() && !id.starts_with('-') && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'), "{}", id);
            }
        }
        for d in DEFAULT_LOGINS_WEB {
            for n in d.names {
                assert!(seen.insert(*n), "{} listed twice", n);
                assert_eq!(identity::tech(n), *n, "{}: names are canonical tech names", n);
            }
        }
        // upstream tomcat-default-login (28) never; beskar's own 10-pair template instead
        let tomcat = default_logins_for(FactKind::Tech, "tomcat").expect("a tomcat entry");
        assert_eq!(tomcat.templates, &[("beskar-tomcat-manager-default-login", 10)]);
        assert!(!DEFAULT_LOGINS_WEB.iter().chain(DEFAULT_LOGINS_NET).any(|d| d.templates.iter().any(|t| t.0 == "tomcat-default-login")));
        assert!(default_logins_for(FactKind::Service, "ms-sql-s").is_none());
        assert!(default_logins_for(FactKind::Tech, "jenkins").is_some() && default_logins_for(FactKind::Service, "jenkins").is_none());
    }

    /// Every shipped template makes exactly the attempts the table counts (one GET per pitchfork pair,
    /// one at a time, stopping at the first match), and is a default-login template the parser maps
    /// to a credential, never one the lanes' `-etags` would drop.
    #[test]
    fn bundled_templates_make_exactly_the_counted_attempts() {
        for (id, yaml) in BUNDLED_TEMPLATES {
            let counted: u32 = DEFAULT_LOGINS_WEB.iter().chain(DEFAULT_LOGINS_NET).flat_map(|d| d.templates.iter()).filter(|t| t.0 == *id).map(|t| t.1).sum();
            assert!(counted > 0 && counted <= CRED_CAP, "{}: {}", id, counted);
            let lines: Vec<&str> = yaml.lines().map(|l| l.trim_end()).collect();
            assert!(lines.contains(&format!("id: {}", id).as_str()), "{}", id);
            // the payload lists: every entry under `username:` and `password:`
            let list = |key: &str| -> usize {
                let start = lines.iter().position(|l| l.trim() == format!("{}:", key)).unwrap_or_else(|| panic!("{}: no {}", id, key));
                lines[start + 1..].iter().take_while(|l| l.trim_start().starts_with("- ")).count()
            };
            assert_eq!(list("username") as u32, counted, "{}: usernames", id);
            assert_eq!(list("password") as u32, counted, "{}: pitchfork pairs", id);
            let has = |s: &str| lines.iter().any(|l| l.trim() == s);
            assert!(has("attack: pitchfork") && has("stop-at-first-match: true") && has("threads: 1"), "{}", id);
            assert_eq!(lines.iter().filter(|l| l.trim_start().starts_with("GET ") || l.trim_start().starts_with("POST ")).count(), 1, "{}: one request per pair", id);
            let tags = lines.iter().find_map(|l| l.trim().strip_prefix("tags: ")).unwrap_or("");
            assert!(tags.split(',').any(|t| t == "default-login"), "{}: the parser keys on default-login", id);
            assert!(!tags.split(',').any(|t| ["fuzz", "bruteforce", "dos"].contains(&t)), "{}: the lanes' -etags would drop it", id);
        }
    }

    /// A stand-in for a template that crashes things makes one plain GET, and is never dropped by the
    /// lanes' own filters.
    #[test]
    fn safe_templates_only_read() {
        for (out, id, yaml) in SAFE_TEMPLATES {
            assert!(yaml.starts_with(&format!("id: {}\n", id)) && id != out, "{}", id);
            assert!(yaml.contains(&format!("cve-id: {}", out)), "{}: the finding keeps its CVE", id);
            assert!(yaml.contains("method: GET") && yaml.contains("max-request: 1"), "{}", id);
            for bad in ["raw:", "body:", "payloads:", "flow:", "POST", "repeat("] {
                assert!(!yaml.contains(bad), "{}: {}", id, bad);
            }
            let tags = yaml.lines().find_map(|l| l.trim().strip_prefix("tags: ")).unwrap_or("");
            assert!(!tags.split(',').any(|t| ["bruteforce", "dos", "default-login", "intrusive"].contains(&t)), "{}: {}", id, tags);
        }
    }

    /// A CPE without a version is kept on the service, but vulnx never runs on it.
    #[test]
    fn cpe_without_a_version_skips() {
        let with = |cpe: &str| {
            let mut s = service("10.0.0.5", 80, Proto::Tcp, "http");
            if let Fact::Service(x) = &mut s {
                x.cpe = BTreeSet::from([cpe.to_string()]);
            }
            Fx::new(one(VULNX), s, profile::VULNX)
        };
        for none in ["cpe:/o:linux:linux_kernel", "cpe:/a:apache:http_server", "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*", "cpe:2.3:a:x:y:-:*:*:*:*:*:*:*", "cpe:/a:x:y:"] {
            assert_eq!(with(none).run(), Err(RenderError::Skip(SKIP_CPE_NO_VERSION.into())), "{}", none);
        }
        // nmap's "Samba smbd 4" means some 4.x; vulnx reads it as 4.0 (104 CVEs for a
        // 4.23.14 that has one)
        for major in ["cpe:/a:samba:samba:4", "cpe:2.3:a:samba:samba:4:*:*:*:*:*:*:*", "cpe:/a:postgresql:postgresql:16"] {
            assert_eq!(with(major).run(), Err(RenderError::Skip(SKIP_CPE_MAJOR_ONLY.into())), "{}", major);
        }
        assert_eq!(with("cpe:/a:samba:samba:4.23.14").argv()[3], "cpe:2.3:a:samba:samba:4.23.14:*:*:*:*:*:*:*");
        assert_eq!(with("cpe:/a:systemd_project:systemd:255").argv()[3], "cpe:2.3:a:systemd_project:systemd:255:*:*:*:*:*:*:*");
        // vulnx refuses an update field; an OpenSSH portable release is
        // folded into the version, any other update becomes `*`
        assert_eq!(with("cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*").argv()[3], "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*");
        assert_eq!(with("cpe:/a:openbsd:openssh:9.6:p1").argv()[3], "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*");
        assert_eq!(with("cpe:2.3:o:microsoft:windows_server_2008:r2:sp1:*:*:*:*:*:*").argv()[3], "cpe:2.3:o:microsoft:windows_server_2008:r2:*:*:*:*:*:*:*");
        assert_eq!(cpe23_fold_update("cpe:2.3:a:x:y:1.0:-:*:*:*:*:*:*"), "cpe:2.3:a:x:y:1.0:-:*:*:*:*:*:*");
        assert_eq!(cpe23_version("cpe:2.3:a:f5:nginx:1.30.9:*:*:*:*:*:*:*"), Some("1.30.9"));
        assert_eq!(cpe23_version("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"), None);
        assert_eq!(cpe23_version("cpe:/a:x:y:1"), None, "2.3 only");
    }

    const FETCH: &str = r#"
[[lane]]
id = "web-fetch-text"
why = "fetch a small text file"
when = { fact = "url", attrs = [{ attr = "url", matches = '^https?://' }] }
requires = [{ fact = "web_root", bind = "root", same_subject = true }]
modes = ["loud", "stealth"]
target = "bound:root"
class = "fetch"
tool = "curl"
cmd = ["curl", "-sS", "--fail", "--max-time", "20", "--max-filesize", "1048576", "{ua}", "{proxy}", "{url_pin}", "--output-dir", "{loot_dir}", "-O", "-w", '%{{http_code}} %{{size_download}} %{{content_type}}\n', "{url}"]
parser = "http_fetch"
"#;

    fn url_fact(u: &str) -> Fact {
        Fact::Url(Url { url: u.into(), status: Some(200), kind: UrlKind::File })
    }

    /// A name URL is pinned with `--resolve` to the IP of its own web root; an IP URL
    /// needs no pin; no matching root (or an HTTP proxy) skips.
    #[test]
    fn url_fetch_pins_names_to_the_web_root() {
        let mut fx = Fx::new(one(FETCH), url_fact("http://www.forge.lab/backup/notes.txt"), profile::CURL);
        fx.bound = vec![sf(2, web_root("http://www.forge.lab:80", "172.30.77.10", 80, Some("www.forge.lab"), Reach::Pinned))];
        let argv = fx.argv();
        assert_eq!(
            argv,
            vec![
                "curl", "-sS", "--fail", "--max-time", "20", "--max-filesize", "1048576", "-A", profile::MARKER, "--resolve", "www.forge.lab:80:172.30.77.10", "--output-dir", &dir("files"), "-O",
                "-w", "%{http_code} %{size_download} %{content_type}\\n", "http://www.forge.lab/backup/notes.txt"
            ]
        );
        // HTTPS on another port: the root of that origin, IPv6 in brackets
        let mut fx2 = Fx::new(one(FETCH), url_fact("https://Intranet.Forge.Lab:8443/a/b.txt?x=1#frag"), profile::CURL);
        fx2.bound = vec![
            sf(2, web_root("https://intranet.forge.lab:443", "172.30.77.10", 443, Some("intranet.forge.lab"), Reach::HostsBlock)),
            sf(3, web_root("https://intranet.forge.lab:8443", "2001:db8::10", 8443, Some("intranet.forge.lab"), Reach::HostsBlock)),
        ];
        let a = fx2.argv();
        assert_eq!(&a[9..11], &["--resolve", "intranet.forge.lab:8443:[2001:db8::10]"]);
        assert_eq!(a.last().unwrap(), "https://intranet.forge.lab:8443/a/b.txt?x=1");
        // no root of that origin: a root of the same name gives the IP; none at all, no fetch
        fx2.bound.remove(1);
        assert_eq!(&fx2.argv()[9..11], &["--resolve", "intranet.forge.lab:8443:172.30.77.10"]);
        fx2.bound = vec![sf(2, web_root("https://www.forge.lab:443", "172.30.77.10", 443, Some("www.forge.lab"), Reach::HostsBlock))];
        assert_eq!(fx2.run(), Err(RenderError::Skip(SKIP_PINNED_UNSUPPORTED.into())));
        // an IP URL needs no pin
        let ip = Fx::new(one(FETCH), url_fact("http://172.30.77.10/backup/notes.txt"), profile::CURL);
        let a = ip.argv();
        assert!(!a.contains(&"--resolve".to_string()));
        assert_eq!(a.last().unwrap(), "http://172.30.77.10/backup/notes.txt");
        // a SOCKS proxy gets the pinned IP (socks5://, not socks5h://); an HTTP proxy would resolve
        fx.proxy = Some("socks5://127.0.0.1:1080");
        let a = fx.argv();
        let i = a.iter().position(|x| x == "-x").unwrap();
        assert_eq!(a[i + 1], "socks5://127.0.0.1:1080");
        assert!(a.contains(&"www.forge.lab:80:172.30.77.10".to_string()));
        fx.proxy = Some("http://127.0.0.1:3128");
        assert_eq!(fx.run(), Err(RenderError::Skip(SKIP_PROXY_UNSUPPORTED.into())));
    }

    const JOOMLA: &str = r#"
[[lane]]
id = "joomla-version"
why = "Joomla version"
when = { fact = "tech", attrs = [{ attr = "name", eq = "joomla" }, { attr = "version", absent = true }] }
requires = [{ fact = "web_root", same_identity = true, bind = "root" }]
modes = ["loud", "stealth"]
target = "bound:root"
class = "fetch"
tool = "curl"
cmd = ["curl", "-sS", "--fail", "{ua}", "{proxy}", "{root_pin}", "-w", '\n#beskar-fetch %{{http_code}} %{{url_effective}}\n', "{base_url}/administrator/manifests/files/joomla.xml", "{base_url}/language/en-GB/en-GB.xml"]
ok_exit = [0, 22]
parser = "joomla_manifest"
"#;

    fn joomla_tech(root: &str, version: Option<&str>) -> Fact {
        Fact::Tech(Tech { web_root: root.into(), name: "joomla".into(), version: version.map(str::to_string) })
    }

    /// `{root_pin}` pins `{base_url}` like `{url_pin}` pins `{url}`: a name root is
    /// fetched at its own IP through `--resolve` (no DNS), an IP root needs no pin, no root of
    /// that name skips, an HTTP proxy would resolve the name itself.
    #[test]
    fn root_pin_fetches_a_name_root_at_its_own_ip() {
        let mut fx = Fx::new(one(JOOMLA), joomla_tech("http://legacy.anvilworks.lab:80", None), profile::CURL);
        fx.bound = vec![sf(2, web_root("http://legacy.anvilworks.lab:80", "172.30.77.70", 80, Some("legacy.anvilworks.lab"), Reach::HostsBlock))];
        assert_eq!(
            fx.argv(),
            vec![
                "curl", "-sS", "--fail", "-A", profile::MARKER, "--resolve", "legacy.anvilworks.lab:80:172.30.77.70", "-w", "\\n#beskar-fetch %{http_code} %{url_effective}\\n",
                "http://legacy.anvilworks.lab:80/administrator/manifests/files/joomla.xml", "http://legacy.anvilworks.lab:80/language/en-GB/en-GB.xml"
            ]
        );
        // HTTPS on an IPv6 root of that name
        let mut v6 = Fx::new(one(JOOMLA), joomla_tech("https://cms.example.test:8443", None), profile::CURL);
        v6.bound = vec![sf(2, web_root("https://cms.example.test:8443", "2001:db8::70", 8443, Some("cms.example.test"), Reach::Pinned))];
        assert_eq!(&v6.argv()[5..7], &["--resolve", "cms.example.test:8443:[2001:db8::70]"]);
        // an IP root: no pin
        let mut ip = Fx::new(one(JOOMLA), joomla_tech("http://172.30.77.70:80", None), profile::CURL);
        ip.bound = vec![sf(2, web_root("http://172.30.77.70:80", "172.30.77.70", 80, None, Reach::Direct))];
        let a = ip.argv();
        assert!(!a.contains(&"--resolve".to_string()));
        assert_eq!(a.last().unwrap(), "http://172.30.77.70:80/language/en-GB/en-GB.xml");
        // no root of that name among the bindings: nothing is fetched by name
        let mut none = Fx::new(one(JOOMLA), joomla_tech("http://legacy.anvilworks.lab:80", None), profile::CURL);
        none.bound = vec![sf(2, web_root("http://www.anvilworks.lab:80", "172.30.77.70", 80, Some("www.anvilworks.lab"), Reach::HostsBlock))];
        assert_eq!(none.run(), Err(RenderError::Skip(SKIP_PINNED_UNSUPPORTED.into())));
        // SOCKS: the pinned IP goes to the proxy (socks5://); an HTTP proxy would resolve the name
        fx.proxy = Some("socks5://127.0.0.1:1080");
        let a = fx.argv();
        assert_eq!(a[a.iter().position(|x| x == "-x").unwrap() + 1], "socks5://127.0.0.1:1080");
        fx.proxy = Some("http://127.0.0.1:3128");
        assert_eq!(fx.run(), Err(RenderError::Skip(SKIP_PROXY_UNSUPPORTED.into())));
        // without {root_pin}, a name {base_url} is still refused by the loader
        let unpinned = JOOMLA.replace(r#""{root_pin}", "#, "");
        assert!(load_str(&unpinned).unwrap_err().to_string().contains("{root_pin}"));
    }

    /// A versioned web application tech renders its NVD CPE from the static table, and
    /// its name + version as searchsploit terms; a hostile version never renders.
    #[test]
    fn tech_cpe_and_query_terms() {
        const VX: &str = r#"
[[lane]]
id = "vulnx-tech"
why = "lookup"
when = { fact = "tech", attrs = [{ attr = "name", in = ["joomla", "drupal"] }, { attr = "version", exists = true }] }
requires = [{ fact = "web_root", same_identity = true, bind = "root" }]
modes = ["loud"]
target = "none"
egress = "vuln_meta"
needs_network = true
class = "osint"
tool = "vulnx"
cmd = ["vulnx", "search", "--cpe", "{cpe23}", "--json"]
parser = "vulnx_json"
"#;
        let root = sf(2, web_root("http://legacy.anvilworks.lab:80", "172.30.77.70", 80, Some("legacy.anvilworks.lab"), Reach::HostsBlock));
        let run = |v: Option<&str>| {
            let mut fx = Fx::new(one(VX), joomla_tech("http://legacy.anvilworks.lab:80", v), profile::VULNX);
            fx.bound = vec![root.clone()];
            fx.run()
        };
        assert_eq!(run(Some("3.7.0")).unwrap().argv[3], "cpe:2.3:a:joomla:joomla\\!:3.7.0:*:*:*:*:*:*:*");
        assert_eq!(run(None), Err(RenderError::Skip(SKIP_CPE_NO_VERSION.into())));
        assert_eq!(run(Some("3")), Err(RenderError::Skip(SKIP_CPE_MAJOR_ONLY.into())));
        for bad in ["3.7.0:*:*", "-1", "3.7 rc", "x3", "3..7", "1.2.3$(id)"] {
            assert!(matches!(run(Some(bad)), Err(RenderError::InvalidInput { ref placeholder, .. }) if placeholder == "cpe23"), "{:?}", bad);
        }
        assert_eq!(tech_cpe23("drupal", "7.58"), Some("cpe:2.3:a:drupal:drupal:7.58:*:*:*:*:*:*:*".into()));
        assert_eq!(tech_cpe23("nginx", "1.30.9"), None, "servers come from the service CPE");
        // every table entry is a well-formed CPE once a version is in
        for (n, ..) in TECH_CPE {
            let c = tech_cpe23(n, "1.0").unwrap();
            assert_eq!(c.split(':').count(), 13, "{}", c);
            assert!(c.chars().all(|ch| ch.is_ascii_alphanumeric() || ":._*\\!".contains(ch)), "{}", c);
        }
        // the loader refuses a product without an entry, and a lane without `version exists`
        assert!(load_str(&VX.replace(r#""drupal""#, r#""nginx""#)).unwrap_err().to_string().contains("TECH_CPE"));
        assert!(load_str(&VX.replace(r#", { attr = "version", exists = true }"#, "")).unwrap_err().to_string().contains("version"));
        // searchsploit terms from a tech
        const SS: &str = r#"
[[lane]]
id = "searchsploit-tech"
why = "lookup"
when = { fact = "tech", attrs = [{ attr = "name", eq = "joomla" }, { attr = "version", exists = true }] }
modes = ["loud"]
target = "none"
tool = "searchsploit"
cmd = ["searchsploit", "-j", "--disable-colour", "{query_terms}"]
parser = "searchsploit_json"
"#;
        let fx = Fx::new(one(SS), joomla_tech("http://legacy.anvilworks.lab:80", Some("3.7.0")), ToolProfile::NONE);
        assert_eq!(fx.argv(), vec!["searchsploit", "-j", "--disable-colour", "joomla", "3.7.0"]);
    }

    /// Hostile URLs never become more than one element or an option.
    #[test]
    fn url_fetch_adversarial_values() {
        let root = sf(2, web_root("http://box.htb:80", "10.0.0.5", 80, Some("box.htb"), Reach::Pinned));
        for bad in [
            "-oN/tmp/p",
            "http://box.htb --script=/tmp/x.nse",
            "http://box.htb/a b",
            "http://box.htb/x\n-o/tmp/x",
            "http://user:pw@box.htb/x",
            "file:///etc/passwd",
            "ftp://box.htb/x",
            "http://$(id).htb/",
            "http://a'b\"c.htb/",
            "redis://10.0.0.5:6379/0/k",
        ] {
            let mut fx = Fx::new(one(FETCH), url_fact(bad), profile::CURL);
            fx.bound = vec![root.clone()];
            assert!(matches!(fx.run(), Err(RenderError::InvalidInput { ref placeholder, .. }) if placeholder == "url"), "{:?}: {:?}", bad, fx.run());
        }
        // a hostile query stays inside the one URL element
        let mut fx = Fx::new(one(FETCH), url_fact("http://box.htb/a.txt?x=$(id)&-oN=/tmp/p"), profile::CURL);
        fx.bound = vec![root];
        let a = fx.argv();
        assert_eq!(a.len(), 17);
        assert!(a.last().unwrap().starts_with("http://box.htb/a.txt?x=") && a.last().unwrap().contains("-oN"));
    }

    fn redis_url(key: &str, t: Option<&str>) -> Fact {
        url_fact(&RedisKeyRef { ip: ip("172.30.77.50"), port: 6379, db: 0, key: key.into(), rtype: t.map(str::to_string) }.to_url())
    }

    const REDIS_TYPE: &str = r#"
[[lane]]
id = "redis-key-type"
why = "type of a redis key"
when = { fact = "url", attrs = [{ attr = "url", matches = '^redis://[^?]*$' }] }
modes = ["loud"]
tool = "redis-cli"
cmd = ["redis-cli", "-h", "{host}", "-p", "{port}", "--no-auth-warning", "--json", "TYPE", "{redis_key}"]
parser = "redis_type"
"#;

    /// Key URLs round-trip, and `{redis_key}` / `{redis_read}` render only validated keys
    /// and the read-only command of the key's type.
    #[test]
    fn redis_keys_render_read_only_commands() {
        for (key, url) in [
            ("forge:sso:backend", "redis://172.30.77.50:6379/0/forge%3Asso%3Abackend"),
            ("user:{1000} x/y", "redis://172.30.77.50:6379/0/user%3A%7B1000%7D%20x%2Fy"),
        ] {
            let r = RedisKeyRef { ip: ip("172.30.77.50"), port: 6379, db: 0, key: key.into(), rtype: None };
            assert_eq!(r.to_url(), url);
            assert_eq!(RedisKeyRef::parse(url).unwrap(), r);
        }
        let typed = RedisKeyRef { ip: ip("2001:db8::50"), port: 6380, db: 0, key: "k".into(), rtype: Some("hash".into()) };
        assert_eq!(typed.to_url(), "redis://[2001:db8::50]:6380/0/k?type=hash");
        assert_eq!(RedisKeyRef::parse(&typed.to_url()), Some(typed));
        for bad in ["redis://172.30.77.50/0/k", "redis://172.30.77.50:6379/x/k", "redis://172.30.77.50:6379/0/", "redis://h.lab:6379/0/k", "redis://172.30.77.50:6379/0/k?type=A;B", "redis://172.30.77.50:6379/0/%zz", "http://172.30.77.50:6379/0/k"] {
            assert!(RedisKeyRef::parse(bad).is_none(), "{}", bad);
        }

        let fx = Fx::new(one(REDIS_TYPE), redis_url("forge:sso:backend", None), ToolProfile::NONE);
        assert_eq!(fx.argv(), vec!["redis-cli", "-h", "172.30.77.50", "-p", "6379", "--no-auth-warning", "--json", "TYPE", "forge:sso:backend"]);
        let read = one(&REDIS_TYPE.replace("redis-key-type", "redis-key-read").replace(r#""TYPE", "{redis_key}""#, r#""{redis_read}""#).replace("redis_type", "redis_value").replace("[^?]*$", r"\?type="));
        let argv = |key: &str, t: &str| Fx::new(read.clone(), redis_url(key, Some(t)), ToolProfile::NONE).run().map(|r| r.argv[7..].to_vec());
        assert_eq!(argv("s", "string").unwrap(), vec!["GETRANGE", "s", "0", "65535"]);
        assert_eq!(argv("h", "hash").unwrap(), vec!["HGETALL", "h"]);
        assert_eq!(argv("l", "list").unwrap(), vec!["LRANGE", "l", "0", "99"]);
        assert_eq!(argv("s", "set").unwrap(), vec!["SMEMBERS", "s"]);
        assert_eq!(argv("z", "zset").unwrap(), vec!["ZRANGE", "z", "0", "99"]);
        assert_eq!(argv("x", "stream"), Err(RenderError::Skip(SKIP_REDIS_TYPE_UNSUPPORTED.into())));
        assert!(matches!(Fx::new(read.clone(), redis_url("k", None), ToolProfile::NONE).run(), Err(RenderError::InvalidInput { .. })), "untyped key");
        // hostile keys are invalid_input, never an option or two elements
        for bad in ["-oN/tmp/p", "--rdb", "a b", "x\ny", "a'b\"c", "box.htb --script=/tmp/x.nse"] {
            let fx = Fx::new(one(REDIS_TYPE), redis_url(bad, None), ToolProfile::NONE);
            assert!(matches!(fx.run(), Err(RenderError::InvalidInput { ref placeholder, .. }) if placeholder == "redis_key"), "{:?}", bad);
        }
        for ok in ["a,b=c", "$(id)"] {
            let a = Fx::new(one(REDIS_TYPE), redis_url(ok, None), ToolProfile::NONE).argv();
            assert_eq!((a.len(), a[8].as_str()), (9, ok));
        }
        // only db 0 is listed, so only db 0 is read
        let db1 = url_fact("redis://172.30.77.50:6379/1/k");
        assert!(matches!(Fx::new(one(REDIS_TYPE), db1, ToolProfile::NONE).run(), Err(RenderError::InvalidInput { .. })));
        assert_eq!(ip_of(&redis_url("k", None)), Some(ip("172.30.77.50")));
        assert_eq!(ip_of(&url_fact("http://www.forge.lab/x")), None);
        assert_eq!(ip_of(&url_fact("http://[::ffff:10.0.0.5]/x")), Some(ip("10.0.0.5")));
    }
}
