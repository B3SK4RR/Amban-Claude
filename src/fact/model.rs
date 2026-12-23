//! The fact model: identity, subject, attrs round-tripping and canonicalisation (merge rules are in
//! `merge.rs`). The enum is **not** serde-tagged: the `kind` column carries the variant and `attrs` holds
//! only the inner struct.
use super::identity;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::EnumString, strum::IntoStaticStr, strum::EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum FactKind {
    Host,
    Network,
    Port,
    Service,
    Hostname,
    Resolution,
    DnsRecord,
    Nameserver,
    Domain,
    DomainInfo,
    Vhost,
    WebRoot,
    Url,
    Tech,
    Cert,
    Ownership,
    Share,
    Loot,
    User,
    PasswordPolicy,
    Vuln,
    Cred,
    Access,
    AuthSurface,
    Misconfig,
    NtlmInfo,
    Dc,
    ClockSkew,
    GeneratedFile,
    Handoff,
    Unmatched,
}

/// One variant per `FactKind`, in the same order.
#[derive(Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)] // the shape is fixed; variants are stored as JSON, not moved around hot
pub enum Fact {
    Host(Host),
    Network(Network),
    Port(Port),
    Service(Service),
    Hostname(Hostname),
    Resolution(Resolution),
    DnsRecord(DnsRecord),
    Nameserver(Nameserver),
    Domain(Domain),
    DomainInfo(DomainInfo),
    Vhost(Vhost),
    WebRoot(WebRoot),
    Url(Url),
    Tech(Tech),
    Cert(Cert),
    Ownership(Ownership),
    Share(Share),
    Loot(Loot),
    User(User),
    PasswordPolicy(PasswordPolicy),
    Vuln(Vuln),
    Cred(Cred),
    Access(Access),
    AuthSurface(AuthSurface),
    Misconfig(Misconfig),
    NtlmInfo(NtlmInfo),
    Dc(Dc),
    ClockSkew(ClockSkew),
    GeneratedFile(GeneratedFile),
    Handoff(Handoff),
    Unmatched(Unmatched),
}

impl Fact {
    pub fn kind(&self) -> FactKind {
        match self {
            Fact::Host(_) => FactKind::Host,
            Fact::Network(_) => FactKind::Network,
            Fact::Port(_) => FactKind::Port,
            Fact::Service(_) => FactKind::Service,
            Fact::Hostname(_) => FactKind::Hostname,
            Fact::Resolution(_) => FactKind::Resolution,
            Fact::DnsRecord(_) => FactKind::DnsRecord,
            Fact::Nameserver(_) => FactKind::Nameserver,
            Fact::Domain(_) => FactKind::Domain,
            Fact::DomainInfo(_) => FactKind::DomainInfo,
            Fact::Vhost(_) => FactKind::Vhost,
            Fact::WebRoot(_) => FactKind::WebRoot,
            Fact::Url(_) => FactKind::Url,
            Fact::Tech(_) => FactKind::Tech,
            Fact::Cert(_) => FactKind::Cert,
            Fact::Ownership(_) => FactKind::Ownership,
            Fact::Share(_) => FactKind::Share,
            Fact::Loot(_) => FactKind::Loot,
            Fact::User(_) => FactKind::User,
            Fact::PasswordPolicy(_) => FactKind::PasswordPolicy,
            Fact::Vuln(_) => FactKind::Vuln,
            Fact::Cred(_) => FactKind::Cred,
            Fact::Access(_) => FactKind::Access,
            Fact::AuthSurface(_) => FactKind::AuthSurface,
            Fact::Misconfig(_) => FactKind::Misconfig,
            Fact::NtlmInfo(_) => FactKind::NtlmInfo,
            Fact::Dc(_) => FactKind::Dc,
            Fact::ClockSkew(_) => FactKind::ClockSkew,
            Fact::GeneratedFile(_) => FactKind::GeneratedFile,
            Fact::Handoff(_) => FactKind::Handoff,
            Fact::Unmatched(_) => FactKind::Unmatched,
        }
    }

    /// Canonical identity key.
    pub fn identity(&self) -> String {
        identity::of(self)
    }

    /// The entity this fact is about.
    pub fn subject(&self) -> Subject {
        identity::subject(self)
    }

    /// The port this fact is about, if any (the `facts.port` column).
    pub fn port(&self) -> Option<u16> {
        identity::port(self)
    }

    /// The inner struct as JSON, without the variant tag.
    pub fn to_attrs(&self) -> serde_json::Value {
        fn v<T: Serialize>(x: &T) -> serde_json::Value {
            serde_json::to_value(x).unwrap_or(serde_json::Value::Null)
        }
        match self {
            Fact::Host(x) => v(x),
            Fact::Network(x) => v(x),
            Fact::Port(x) => v(x),
            Fact::Service(x) => v(x),
            Fact::Hostname(x) => v(x),
            Fact::Resolution(x) => v(x),
            Fact::DnsRecord(x) => v(x),
            Fact::Nameserver(x) => v(x),
            Fact::Domain(x) => v(x),
            Fact::DomainInfo(x) => v(x),
            Fact::Vhost(x) => v(x),
            Fact::WebRoot(x) => v(x),
            Fact::Url(x) => v(x),
            Fact::Tech(x) => v(x),
            Fact::Cert(x) => v(x),
            Fact::Ownership(x) => v(x),
            Fact::Share(x) => v(x),
            Fact::Loot(x) => v(x),
            Fact::User(x) => v(x),
            Fact::PasswordPolicy(x) => v(x),
            Fact::Vuln(x) => v(x),
            Fact::Cred(x) => v(x),
            Fact::Access(x) => v(x),
            Fact::AuthSurface(x) => v(x),
            Fact::Misconfig(x) => v(x),
            Fact::NtlmInfo(x) => v(x),
            Fact::Dc(x) => v(x),
            Fact::ClockSkew(x) => v(x),
            Fact::GeneratedFile(x) => v(x),
            Fact::Handoff(x) => v(x),
            Fact::Unmatched(x) => v(x),
        }
    }

    /// Rebuild a fact from its `kind` column and `attrs` JSON. Keys starting with `_` (the
    /// per-attribute provenance `_src`, migration metadata) are ignored.
    pub fn from_row(kind: FactKind, attrs: &serde_json::Value) -> Result<Fact, FactError> {
        fn p<T: serde::de::DeserializeOwned>(kind: FactKind, attrs: &serde_json::Value) -> Result<T, FactError> {
            T::deserialize(attrs).map_err(|e| FactError::BadAttrs { kind, reason: e.to_string() })
        }
        Ok(match kind {
            FactKind::Host => Fact::Host(p(kind, attrs)?),
            FactKind::Network => Fact::Network(p(kind, attrs)?),
            FactKind::Port => Fact::Port(p(kind, attrs)?),
            FactKind::Service => Fact::Service(p(kind, attrs)?),
            FactKind::Hostname => Fact::Hostname(p(kind, attrs)?),
            FactKind::Resolution => Fact::Resolution(p(kind, attrs)?),
            FactKind::DnsRecord => Fact::DnsRecord(p(kind, attrs)?),
            FactKind::Nameserver => Fact::Nameserver(p(kind, attrs)?),
            FactKind::Domain => Fact::Domain(p(kind, attrs)?),
            FactKind::DomainInfo => Fact::DomainInfo(p(kind, attrs)?),
            FactKind::Vhost => Fact::Vhost(p(kind, attrs)?),
            FactKind::WebRoot => Fact::WebRoot(p(kind, attrs)?),
            FactKind::Url => Fact::Url(p(kind, attrs)?),
            FactKind::Tech => Fact::Tech(p(kind, attrs)?),
            FactKind::Cert => Fact::Cert(p(kind, attrs)?),
            FactKind::Ownership => Fact::Ownership(p(kind, attrs)?),
            FactKind::Share => Fact::Share(p(kind, attrs)?),
            FactKind::Loot => Fact::Loot(p(kind, attrs)?),
            FactKind::User => Fact::User(p(kind, attrs)?),
            FactKind::PasswordPolicy => Fact::PasswordPolicy(p(kind, attrs)?),
            FactKind::Vuln => Fact::Vuln(p(kind, attrs)?),
            FactKind::Cred => Fact::Cred(p(kind, attrs)?),
            FactKind::Access => Fact::Access(p(kind, attrs)?),
            FactKind::AuthSurface => Fact::AuthSurface(p(kind, attrs)?),
            FactKind::Misconfig => Fact::Misconfig(p(kind, attrs)?),
            FactKind::NtlmInfo => Fact::NtlmInfo(p(kind, attrs)?),
            FactKind::Dc => Fact::Dc(p(kind, attrs)?),
            FactKind::ClockSkew => Fact::ClockSkew(p(kind, attrs)?),
            FactKind::GeneratedFile => Fact::GeneratedFile(p(kind, attrs)?),
            FactKind::Handoff => Fact::Handoff(p(kind, attrs)?),
            FactKind::Unmatched => Fact::Unmatched(p(kind, attrs)?),
        })
    }

    /// Rewrite identity-bearing fields into canonical forms so stored attrs, identity and views agree (IPs
    /// folded, lowercase A-label names, `scheme://host:port` roots, aliased tech names, lowercase hex
    /// fingerprints). Display-only fields keep their case. The store writer calls this before every upsert.
    pub fn canonicalize(&mut self) {
        use identity::{ip, name};
        let opt_name = |o: &mut Option<String>| {
            if let Some(n) = o.as_mut() {
                *n = name(n);
            }
        };
        match self {
            Fact::Host(x) => x.ip = ip(x.ip),
            Fact::Network(x) => x.cidr = x.cidr.trunc(),
            Fact::Port(x) => x.ip = ip(x.ip),
            Fact::Service(x) => {
                x.ip = ip(x.ip);
                x.canon = x.canon.trim().to_lowercase();
            }
            Fact::Hostname(x) => x.fqdn = name(&x.fqdn),
            Fact::Resolution(x) => {
                x.name = name(&x.name);
                x.ip = ip(x.ip);
            }
            Fact::DnsRecord(x) => {
                x.name = name(&x.name);
                x.value = identity::dns_value(x.rtype, &x.value);
            }
            Fact::Nameserver(x) => {
                x.domain = name(&x.domain);
                x.ip = ip(x.ip);
                opt_name(&mut x.host);
            }
            Fact::Domain(x) => x.name = name(&x.name),
            Fact::DomainInfo(x) => {
                x.dns_name = name(&x.dns_name);
                opt_name(&mut x.forest);
            }
            Fact::Vhost(x) => {
                x.ip = ip(x.ip);
                x.hostname = name(&x.hostname);
            }
            Fact::WebRoot(x) => {
                x.base_url = identity::web_root(&x.base_url);
                x.ip = ip(x.ip);
                opt_name(&mut x.hostname);
            }
            Fact::Url(x) => x.url = identity::url(&x.url),
            Fact::Tech(x) => {
                x.web_root = identity::web_root(&x.web_root);
                x.name = identity::tech(&x.name);
            }
            Fact::Cert(x) => {
                x.sha256 = identity::sha256(&x.sha256);
                x.served_by = x.served_by.iter().map(|(a, p)| (ip(*a), *p)).collect();
                if let Some(cn) = x.cn.as_mut() {
                    *cn = cn.trim().trim_end_matches('.').to_lowercase();
                }
                x.sans = x.sans.iter().map(|s| s.trim().trim_end_matches('.').to_lowercase()).filter(|s| !s.is_empty()).collect();
            }
            Fact::Ownership(x) => x.subject = identity::ip_or_name(&x.subject),
            Fact::Share(x) => x.ip = ip(x.ip),
            Fact::Loot(x) => x.path = identity::path(&x.path),
            Fact::User(x) => opt_name(&mut x.domain),
            Fact::PasswordPolicy(x) => x.ip = ip(x.ip),
            Fact::Vuln(x) => {
                x.ip = ip(x.ip);
                if let Some(w) = x.web_root.as_mut() {
                    *w = identity::web_root(w);
                }
            }
            Fact::Cred(x) => x.ip = ip(x.ip),
            Fact::Access(x) => x.ip = ip(x.ip),
            Fact::AuthSurface(x) => x.ip = ip(x.ip),
            Fact::Misconfig(x) => x.ip = ip(x.ip),
            Fact::NtlmInfo(x) => {
                x.ip = ip(x.ip);
                x.dns_domain = name(&x.dns_domain);
                x.dns_computer = name(&x.dns_computer);
            }
            Fact::Dc(x) => {
                x.ip = ip(x.ip);
                x.domain = name(&x.domain);
            }
            Fact::ClockSkew(x) => x.ip = ip(x.ip),
            Fact::GeneratedFile(x) => x.path = identity::path(&x.path),
            Fact::Handoff(x) => x.subject = identity::handoff_subject(&x.subject),
            Fact::Unmatched(x) => {
                x.ip = ip(x.ip);
                x.canon = x.canon.trim().to_lowercase();
            }
        }
    }
}

/// The JSON field names of each kind's inner struct, in declaration order. `Novelty::Changed`
/// reports names from these lists, and the merge walks them.
pub fn fields(kind: FactKind) -> &'static [&'static str] {
    match kind {
        FactKind::Host => &["ip", "provider", "cdn"],
        FactKind::Network => &["cidr", "via"],
        FactKind::Port => &["ip", "port", "proto", "state"],
        FactKind::Service => &["ip", "port", "proto", "canon", "name", "product", "version", "extra", "tunnel", "cpe", "scripts", "fingerprint"],
        FactKind::Hostname => &["fqdn", "via"],
        FactKind::Resolution => &["name", "ip", "via"],
        FactKind::DnsRecord => &["name", "rtype", "value"],
        FactKind::Nameserver => &["domain", "ip", "host"],
        FactKind::Domain => &["name", "kind"],
        FactKind::DomainInfo => &["dns_name", "netbios", "sid", "functional_level", "forest", "base_dn"],
        FactKind::Vhost => &["ip", "port", "hostname"],
        FactKind::WebRoot => &["base_url", "ip", "port", "hostname", "status", "title", "redirect_target", "page", "reach"],
        FactKind::Url => &["url", "status", "kind"],
        FactKind::Tech => &["web_root", "name", "version"],
        FactKind::Cert => &["sha256", "served_by", "cn", "sans", "org", "issuer", "not_after", "self_signed"],
        FactKind::Ownership => &["subject", "source", "org", "asn", "netblock"],
        FactKind::Share => &["ip", "proto", "name", "share_type", "comment", "access", "via", "entries_sample", "entry_count"],
        FactKind::Loot => &["path", "kind", "origin", "size"],
        FactKind::User => &["principal", "domain", "sources", "display_name"],
        FactKind::PasswordPolicy => &["ip", "lockout_threshold", "lockout_window_min", "min_length", "complexity"],
        FactKind::Vuln => &["ip", "port", "web_root", "source", "reference", "title", "cves", "severity", "kev", "poc", "template", "epss"],
        FactKind::Cred => &["ip", "service", "principal", "secret", "kind"],
        FactKind::Access => &["ip", "port", "principal", "level"],
        FactKind::AuthSurface => &["ip", "port", "kind", "detail"],
        FactKind::Misconfig => &["ip", "port", "kind", "detail"],
        FactKind::NtlmInfo => &["ip", "port", "netbios_domain", "dns_domain", "dns_computer", "os_build"],
        FactKind::Dc => &["ip", "domain", "roles", "srv_evidence"],
        FactKind::ClockSkew => &["ip", "skew_secs"],
        FactKind::GeneratedFile => &["kind", "path"],
        FactKind::Handoff => &["subject", "reason", "fact_id"],
        FactKind::Unmatched => &["ip", "port", "proto", "canon"],
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FactError {
    NotImplemented,
    /// `attrs` did not deserialize into the kind's inner struct.
    BadAttrs { kind: FactKind, reason: String },
}

impl fmt::Display for FactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FactError::NotImplemented => f.write_str("not implemented yet"),
            FactError::BadAttrs { kind, reason } => write!(f, "bad attrs for {}: {}", <&'static str>::from(*kind), reason),
        }
    }
}

impl std::error::Error for FactError {}

/// A fact plus everything the store keeps about where it came from.
#[derive(Clone, Debug, PartialEq)]
pub struct FactRecord {
    pub fact: Fact,
    pub prov: Provenance,
    pub confidence: Confidence,
    /// Pivot distance from the seed.
    pub depth: u16,
    /// Set by `scope::classify` at ingest, never by parsers.
    pub scope: ScopeStatus,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Provenance {
    /// "" for the seed / operator / derivation
    pub lane_id: String,
    /// parser id; drives merge precedence
    pub parser: String,
    pub tool: String,
    pub run_id: Option<i64>,
    /// sanitised, ≤ 200 chars
    pub evidence: String,
    pub ts: i64,
}

/// Stored as INTEGER. Only rises on upsert.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Confidence {
    Reported = 0,
    Derived = 1,
    Observed = 2,
}

impl Confidence {
    /// The `facts.confidence` INTEGER value.
    pub fn as_i64(self) -> i64 {
        self as i64
    }

    /// From the `facts.confidence` INTEGER value; out-of-range values clamp.
    pub fn from_i64(v: i64) -> Confidence {
        match v {
            i64::MIN..=0 => Confidence::Reported,
            1 => Confidence::Derived,
            _ => Confidence::Observed,
        }
    }
}

/// Stored as snake_case TEXT in `facts.scope`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::EnumString, strum::IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum ScopeStatus {
    InScope,
    ThirdParty,
    OutOfScope,
    PendingApproval,
}

/// The entity a fact is about. Displays as the `facts.subject` column value: `ip:10.0.0.5`,
/// `name:box.htb`, `domain:box.htb`, `cert:<sha256>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Subject {
    Ip(IpAddr),
    Name(String),
    Domain(String),
    Cert(String),
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Subject::Ip(ip) => write!(f, "ip:{}", ip),
            Subject::Name(n) => write!(f, "name:{}", n),
            Subject::Domain(d) => write!(f, "domain:{}", d),
            Subject::Cert(c) => write!(f, "cert:{}", c),
        }
    }
}

// Shared enums used inside facts. All serialise as snake_case strings, which is what lane `attrs`
// clauses compare against.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, strum::EnumString, strum::IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Open,
    /// nmap's `open|filtered` (typical for UDP)
    OpenFiltered,
    Filtered,
    /// also the migration target of the legacy `gone` state
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostnameSource {
    Operator,
    Ptr,
    CertSan,
    CertCn,
    Redirect,
    Ntlm,
    Ldap,
    Srv,
    Axfr,
    DnsAnswer,
    VhostFuzz,
    Body,
    Js,
    /// crt.sh, subfinder
    Passive,
    Snmp,
    Smb,
    /// the operator's own DNS puts the name on the in-scope address it was seen on
    Confirmed,
}

/// How a name-to-IP binding was learned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolveVia {
    TargetDns,
    SystemDns,
    HostsBlock,
    Operator,
    VhostFuzz,
    /// the name was seen on `ip` itself (Redirect, CertSan, CertCn, Ntlm, Ldap, Body, Js)
    Observed(HostnameSource),
}

/// A/AAAA/CNAME/MX/NS/SRV/TXT/PTR/SOA
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, strum::EnumString, strum::IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum RType {
    A,
    Aaaa,
    Cname,
    Mx,
    Ns,
    Srv,
    Txt,
    Ptr,
    Soa,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainKind {
    Public,
    Internal,
}

/// How lanes may reach a name-based web root. Owned by the scheduler and the hosts actor:
/// `Written`/`Moved` give `HostsBlock`, `AlreadyResolves` gives `Direct`, anything else gives `Pinned`.
/// Parsers leave the default, and a later default never overwrites what the scheduler set (`merge`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    #[default]
    Direct,
    HostsBlock,
    Pinned,
}

/// page|endpoint|js|form|file
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrlKind {
    Page,
    Endpoint,
    Js,
    Form,
    File,
}

/// Rdap|Asn|Whois
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnSource {
    Rdap,
    Asn,
    Whois,
}

/// Smb|Nfs|Rsync|Ftp
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareProto {
    Smb,
    Nfs,
    Rsync,
    Ftp,
}

/// Ordered: Unknown < Listed < Read < ReadWrite. Monotone: only moves up on merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareAccess {
    Unknown,
    Listed,
    Read,
    ReadWrite,
}

/// Drives the loot lanes: `loot-metadata` fires on Document and Image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LootKind {
    Document,
    Image,
    Archive,
    Text,
    Other,
}

/// Ordered, monotone up on merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, strum::EnumString, strum::IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum Severity {
    Unknown,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Password|NtlmHash|Cracked|CommunityString|DefaultLogin|ApiKey|PrivateKey
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredKind {
    Password,
    NtlmHash,
    Cracked,
    CommunityString,
    DefaultLogin,
    ApiKey,
    PrivateKey,
}

/// Why a subject is handed to wbird: a real secret or shell evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffReason {
    Password,
    NtlmHash,
    Cracked,
    DefaultLogin,
    ApiKey,
    PrivateKey,
    ShellEvidence,
}

// Inner structs, one per kind.

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub ip: IpAddr,
    /// "cloudflare", "aws", …
    pub provider: Option<String>,
    pub cdn: bool,
}

/// SNMP iface, LDAP subnet, route
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Network {
    pub cidr: IpNet,
    pub via: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Port {
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
    pub state: PortState,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Service {
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
    /// short name lanes key on: http, https, smb, ldap, dns, ssh, …, "unknown"
    pub canon: String,
    pub name: String,
    pub product: String,
    pub version: String,
    pub extra: String,
    pub tunnel: String,
    /// as emitted (nmap: CPE 2.2 URIs)
    pub cpe: BTreeSet<String>,
    /// NSE id → sanitised output
    pub scripts: BTreeMap<String, String>,
    /// canon|product|version|tunnel (memory-skip key)
    pub fingerprint: String,
}

/// canonical A-label
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Hostname {
    pub fqdn: String,
    pub via: BTreeSet<HostnameSource>,
}

/// name-to-IP binding
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Resolution {
    pub name: String,
    pub ip: IpAddr,
    pub via: ResolveVia,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: RType,
    pub value: String,
}

/// who answers for a zone
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Nameserver {
    pub domain: String,
    pub ip: IpAddr,
    pub host: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Domain {
    pub name: String,
    pub kind: DomainKind,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DomainInfo {
    pub dns_name: String,
    pub netbios: Option<String>,
    pub sid: Option<String>,
    pub functional_level: Option<String>,
    pub forest: Option<String>,
    pub base_dn: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Vhost {
    pub ip: IpAddr,
    pub port: u16,
    pub hostname: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WebRoot {
    pub base_url: String,
    pub ip: IpAddr,
    pub port: u16,
    pub hostname: Option<String>,
    pub status: Option<u16>,
    pub title: Option<String>,
    /// set when the root only redirects
    pub redirect_target: Option<String>,
    /// hash of the page a plain `200` showed: two names with the same one are the same site
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    /// Direct | HostsBlock | Pinned
    pub reach: Reach,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Url {
    pub url: String,
    pub status: Option<u16>,
    pub kind: UrlKind,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Tech {
    pub web_root: String,
    /// canonical alias
    pub name: String,
    pub version: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Cert {
    pub sha256: String,
    /// every sighting, set-union on merge
    pub served_by: BTreeSet<(IpAddr, u16)>,
    pub cn: Option<String>,
    pub sans: BTreeSet<String>,
    pub org: Option<String>,
    pub issuer: Option<String>,
    pub not_after: Option<i64>,
    pub self_signed: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ownership {
    /// ip or domain
    pub subject: String,
    pub source: OwnSource,
    pub org: Option<String>,
    pub asn: Option<u32>,
    pub netblock: Option<IpNet>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Share {
    pub ip: IpAddr,
    pub proto: ShareProto,
    pub name: String,
    pub share_type: Option<String>,
    pub comment: Option<String>,
    pub access: ShareAccess,
    /// "null" | "guest" | "anonymous"
    pub via: Option<String>,
    pub entries_sample: Vec<String>,
    pub entry_count: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Loot {
    /// canonical, inside a lane loot dir
    pub path: String,
    pub kind: LootKind,
    /// share/ftp/git url
    pub origin: String,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct User {
    pub principal: String,
    /// DNS name
    pub domain: Option<String>,
    pub sources: BTreeSet<String>,
    pub display_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PasswordPolicy {
    pub ip: IpAddr,
    pub lockout_threshold: Option<u32>,
    pub lockout_window_min: Option<u32>,
    pub min_length: Option<u32>,
    pub complexity: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Vuln {
    pub ip: IpAddr,
    pub port: Option<u16>,
    pub web_root: Option<String>,
    pub source: String,
    /// edb id, template id, CVE (`reference`, since `ref` is a keyword)
    pub reference: String,
    pub title: String,
    pub cves: BTreeSet<String>,
    pub severity: Severity,
    pub kev: bool,
    pub poc: bool,
    pub template: Option<String>,
    pub epss: Option<f32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Cred {
    pub ip: IpAddr,
    pub service: Option<String>,
    pub principal: String,
    pub secret: String,
    pub kind: CredKind,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Access {
    pub ip: IpAddr,
    pub port: Option<u16>,
    pub principal: String,
    /// anonymous|guest|admin|…
    pub level: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthSurface {
    pub ip: IpAddr,
    pub port: u16,
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Misconfig {
    pub ip: IpAddr,
    pub port: Option<u16>,
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NtlmInfo {
    pub ip: IpAddr,
    pub port: u16,
    pub netbios_domain: String,
    pub dns_domain: String,
    pub dns_computer: String,
    pub os_build: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Dc {
    pub ip: IpAddr,
    pub domain: String,
    pub roles: BTreeSet<String>,
    pub srv_evidence: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClockSkew {
    pub ip: IpAddr,
    pub skew_secs: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GeneratedFile {
    /// krb5_conf | hosts_file
    pub kind: String,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Handoff {
    /// "ip" or "ip:port"
    pub subject: String,
    pub reason: HandoffReason,
    pub fact_id: i64,
}

/// No lane matched this service (LLM fallback, D6)
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Unmatched {
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
    pub canon: String,
}

/// One fact of every kind, in `FactKind` order (test fixtures for the whole `fact` module).
#[cfg(test)]
pub(crate) fn one_of_each() -> Vec<Fact> {
    let ip: IpAddr = "10.129.100.177".parse().unwrap();
    let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
    vec![
        Fact::Host(Host { ip, provider: Some("aws".into()), cdn: false }),
        Fact::Network(Network { cidr: "10.129.0.0/16".parse().unwrap(), via: "snmp".into() }),
        Fact::Port(Port { ip, port: 445, proto: Proto::Tcp, state: PortState::Open }),
        Fact::Service(Service {
            ip,
            port: 445,
            proto: Proto::Tcp,
            canon: "smb".into(),
            name: "microsoft-ds".into(),
            product: "Samba smbd".into(),
            version: "4".into(),
            extra: String::new(),
            tunnel: String::new(),
            cpe: set(&["cpe:/a:samba:samba:4"]),
            scripts: BTreeMap::from([("smb2-time".to_string(), "date: x".to_string())]),
            fingerprint: "smb|samba smbd|4|".into(),
        }),
        Fact::Hostname(Hostname { fqdn: "box.htb".into(), via: BTreeSet::from([HostnameSource::Redirect, HostnameSource::CertSan]) }),
        Fact::Resolution(Resolution { name: "box.htb".into(), ip, via: ResolveVia::Observed(HostnameSource::Redirect) }),
        Fact::DnsRecord(DnsRecord { name: "box.htb".into(), rtype: RType::Ns, value: "ns1.box.htb".into() }),
        Fact::Nameserver(Nameserver { domain: "box.htb".into(), ip, host: Some("ns1.box.htb".into()) }),
        Fact::Domain(Domain { name: "box.htb".into(), kind: DomainKind::Internal }),
        Fact::DomainInfo(DomainInfo {
            dns_name: "ironclad.htb".into(),
            netbios: Some("IRONCLAD".into()),
            sid: Some("S-1-5-21-1".into()),
            functional_level: None,
            forest: Some("ironclad.htb".into()),
            base_dn: Some("DC=ironclad,DC=htb".into()),
        }),
        Fact::Vhost(Vhost { ip, port: 80, hostname: "box.htb".into() }),
        Fact::WebRoot(WebRoot {
            base_url: "http://box.htb:80".into(),
            ip,
            port: 80,
            hostname: Some("box.htb".into()),
            status: Some(200),
            title: Some("box".into()),
            page: Some("e114f0fd183590ca6ee1af1be5ec0b24".into()),
            redirect_target: None,
            reach: Reach::HostsBlock,
        }),
        Fact::Url(Url { url: "http://box.htb:80/login".into(), status: Some(200), kind: UrlKind::Form }),
        Fact::Tech(Tech { web_root: "http://box.htb:80".into(), name: "nginx".into(), version: Some("1.24".into()) }),
        Fact::Cert(Cert {
            sha256: "ab".repeat(32),
            served_by: BTreeSet::from([(ip, 443)]),
            cn: Some("box.htb".into()),
            sans: set(&["box.htb", "www.box.htb"]),
            org: Some("Box Ltd".into()),
            issuer: None,
            not_after: Some(1_900_000_000),
            self_signed: true,
        }),
        Fact::Ownership(Ownership { subject: "box.htb".into(), source: OwnSource::Rdap, org: Some("Acme".into()), asn: Some(64512), netblock: Some("10.129.0.0/16".parse().unwrap()) }),
        Fact::Share(Share {
            ip,
            proto: ShareProto::Smb,
            name: "Public".into(),
            share_type: Some("Disk".into()),
            comment: None,
            access: ShareAccess::Read,
            via: Some("null".into()),
            entries_sample: vec!["notes.txt".into()],
            entry_count: Some(1),
        }),
        Fact::Loot(Loot { path: "/data/loot/7/12/files/notes.txt".into(), kind: LootKind::Text, origin: "smb://10.129.100.177/Public".into(), size: 42 }),
        Fact::User(User { principal: "jsmith".into(), domain: Some("ironclad.htb".into()), sources: set(&["rid_cycling"]), display_name: Some("John Smith".into()) }),
        Fact::PasswordPolicy(PasswordPolicy { ip, lockout_threshold: Some(5), lockout_window_min: Some(30), min_length: Some(7), complexity: Some(true) }),
        Fact::Vuln(Vuln {
            ip,
            port: Some(80),
            web_root: Some("http://box.htb:80".into()),
            source: "vulnx".into(),
            reference: "CVE-2021-41773".into(),
            title: "path traversal".into(),
            cves: set(&["CVE-2021-41773"]),
            severity: Severity::Critical,
            kev: true,
            poc: true,
            template: Some("CVE-2021-41773".into()),
            epss: Some(0.97),
        }),
        Fact::Cred(Cred { ip, service: Some("tomcat".into()), principal: "admin".into(), secret: "admin".into(), kind: CredKind::DefaultLogin }),
        Fact::Access(Access { ip, port: Some(21), principal: "anonymous".into(), level: "anonymous".into() }),
        Fact::AuthSurface(AuthSurface { ip, port: 5985, kind: "winrm".into(), detail: "ntlm".into() }),
        Fact::Misconfig(Misconfig { ip, port: Some(139), kind: "smb_signing_not_required".into(), detail: "signing:False".into() }),
        Fact::NtlmInfo(NtlmInfo { ip, port: 445, netbios_domain: "IRONCLAD".into(), dns_domain: "ironclad.htb".into(), dns_computer: "dc.ironclad.htb".into(), os_build: "".into() }),
        Fact::Dc(Dc { ip, domain: "ironclad.htb".into(), roles: set(&["kdc", "ldap"]), srv_evidence: set(&["_ldap._tcp.dc._msdcs.ironclad.htb"]) }),
        Fact::ClockSkew(ClockSkew { ip, skew_secs: 7 }),
        Fact::GeneratedFile(GeneratedFile { kind: "krb5_conf".into(), path: "/data/loot/7/12/files/krb5.conf".into() }),
        Fact::Handoff(Handoff { subject: "10.129.100.177:8080".into(), reason: HandoffReason::DefaultLogin, fact_id: 9 }),
        Fact::Unmatched(Unmatched { ip, port: 9999, proto: Proto::Tcp, canon: "unknown".into() }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use strum::IntoEnumIterator;

    #[test]
    fn attrs_round_trip_for_every_kind() {
        let facts = one_of_each();
        assert_eq!(facts.iter().map(Fact::kind).collect::<Vec<_>>(), FactKind::iter().collect::<Vec<_>>());
        for f in &facts {
            let attrs = f.to_attrs();
            assert!(attrs.is_object(), "{:?} serialises to an object", f.kind());
            assert_eq!(Fact::from_row(f.kind(), &attrs).as_ref(), Ok(f), "{:?} round-trips", f.kind());
        }
    }

    #[test]
    fn field_lists_match_the_structs() {
        for f in one_of_each() {
            let attrs = f.to_attrs();
            let keys: Vec<&str> = attrs.as_object().unwrap().keys().map(String::as_str).collect();
            let mut want: Vec<&str> = fields(f.kind()).to_vec();
            let mut got = keys.clone();
            want.sort_unstable();
            got.sort_unstable();
            assert_eq!(got, want, "{:?}", f.kind());
        }
    }

    #[test]
    fn from_row_ignores_meta_keys_and_rejects_garbage() {
        let mut attrs = one_of_each()[0].to_attrs();
        attrs["_src"] = serde_json::json!({ "ip": [2, 30] });
        attrs["_legacy"] = serde_json::json!({ "proto": "tcp" });
        assert!(Fact::from_row(FactKind::Host, &attrs).is_ok());
        assert!(matches!(Fact::from_row(FactKind::Host, &serde_json::Value::Null), Err(FactError::BadAttrs { kind: FactKind::Host, .. })));
        assert!(Fact::from_row(FactKind::Port, &serde_json::json!({ "ip": "x" })).is_err());
        // a kind mismatch is an error, not a silently wrong fact
        assert!(Fact::from_row(FactKind::Service, &one_of_each()[0].to_attrs()).is_err());
    }

    #[test]
    fn canonicalize_matches_identity() {
        let mut f = Fact::WebRoot(WebRoot {
            base_url: "HTTP://Box.HTB/".into(),
            ip: "::ffff:10.0.0.5".parse().unwrap(),
            port: 80,
            hostname: Some("Box.HTB.".into()),
            status: None,
            title: Some("Keep Case".into()),
            page: None, redirect_target: None,
            reach: Reach::Direct,
        });
        let before = f.identity();
        f.canonicalize();
        assert_eq!(f.identity(), before);
        let Fact::WebRoot(w) = &f else { unreachable!() };
        assert_eq!(w.base_url, "http://box.htb:80");
        assert_eq!(w.ip.to_string(), "10.0.0.5");
        assert_eq!(w.hostname.as_deref(), Some("box.htb"));
        assert_eq!(w.title.as_deref(), Some("Keep Case"));
        for mut f in one_of_each() {
            let id = f.identity();
            f.canonicalize();
            assert_eq!(f.identity(), id, "{:?}: canonicalising never changes the identity", f.kind());
        }
        assert_eq!(Confidence::from_i64(Confidence::Observed.as_i64()), Confidence::Observed);
        assert_eq!(Confidence::from_i64(-3), Confidence::Reported);
    }
}
