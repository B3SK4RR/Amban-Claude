//! Ordered scope decision lists for IPs, names, `Resolution`s, `Nameserver`s and `Network`s, plus the
//! subsidiary rule and the endpoint check. Everything is a pure function of the scope inputs and the
//! `FactIndex`: no step reads a fact's stored scope, so statuses are recomputed from evidence and the
//! lists have no cycles.
use super::denylist::Denylist;
use super::generic;
use super::org::{canonical_name, is_public_name, parent_domain, registrable_domain, OrgChain, OrgIdentity};
use super::ranges::{self, RangeSet};
use super::{OperatorEnv, ScopeConfig, ScopeDecision, ScopeEntry, SubsidiaryMode};
use crate::event::ApprovalKind;
use crate::fact::model::{Cert, Fact, FactKind, HostnameSource, RType, ResolveVia, ScopeStatus, Subject};
use crate::fact::{Confidence, FactIndex, StoredFact};
use crate::lane::model::{ScopeReq, TargetKind};
use crate::net::endpoints;
use ipnet::IpNet;
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The operator's answers to scope approvals, replayed on resume.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Approvals {
    /// approved `ScopeUnlinked` / `ScopeSubsidiary` subjects: InScope (`approved`). An approved
    /// `Domain` also joins the org's registrable domains.
    pub approved: BTreeSet<Subject>,
    /// declined subjects: OutOfScope (`declined`)
    pub declined: BTreeSet<Subject>,
    /// Approved `ScopeThirdParty` IPs: still ThirdParty, but admitted for lanes with
    /// `scope = approved_third_party`.
    pub third_party: BTreeSet<IpAddr>,
}

/// Everything `classify` reads besides the org identity and the index.
#[derive(Clone, Copy, Debug)]
pub struct Parts<'a> {
    pub cfg: &'a ScopeConfig,
    pub env: &'a OperatorEnv,
    pub ranges: &'a RangeSet,
    pub denylist: &'a Denylist,
    pub approvals: &'a Approvals,
    pub endpoint_addrs: &'a BTreeSet<IpAddr>,
}

/// One classification pass.
pub struct Ctx<'a> {
    pub p: Parts<'a>,
    pub org: &'a OrgIdentity,
    pub chain: &'a OrgChain,
    pub index: &'a FactIndex,
    ip_memo: RefCell<HashMap<IpAddr, ScopeDecision>>,
    name_memo: RefCell<HashMap<(String, bool), ScopeDecision>>,
    zone_memo: RefCell<HashMap<String, Option<Reference>>>,
    subsidiary_memo: RefCell<HashMap<String, Subsidiary>>,
    /// ownership records that carry the org's own name or network
    kin: OnceCell<Vec<Kin<'a>>>,
}

/// An ownership record that matches the org.
struct Kin<'a> {
    own: &'a crate::fact::model::Ownership,
    /// the address it is about, when it is about one
    ip: Option<IpAddr>,
    /// its org is the registrant or netblock org of something seed-chained
    registrant: bool,
    /// its org names this org (a cert `O=` or an RDAP org)
    named: bool,
    asn: bool,
}

/// How a name that nothing ties to the target got here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reference {
    /// a page of the target links it, or a certificate log lists it
    Linked,
    /// only the DNS of some other site names it
    ForeignDns,
}

/// Reason of a name or address somebody else's page or DNS leads to: never looked up, never asked about.
pub const EXTERNAL_REFERENCE: &str = "external_reference";

/// Reason of a link-only domain: PendingApproval so passive lanes (`dns-records`, `rdap-domain`,
/// `subdomain-crtsh`; never a packet to the candidate's hosts) can collect evidence. No approval is
/// opened and no other lane fires. A real subsidiary turns seed-bound; look-alikes stay here.
pub const EXTERNAL_CANDIDATE: &str = "external_candidate";

/// Reason of a page/JS binding that binds nothing: the page on IP X links a name of another
/// registrable domain than any X serves, so X is not where that name lives.
pub const LINK_BINDING: &str = "link_binding";

/// Reason of an org zone served by its own nameserver from an InScope IP: `org_zone_on:<ns ip>`.
pub const ORG_ZONE_ON: &str = "org_zone_on";

/// Reason of a link-only name that looks like the org's brand: `lookalike:<org domain>`.
/// Needs a manual key press, never automatic.
pub const LOOKALIKE: &str = "lookalike";

/// Reason of an attached-network IP that only a brand look-alike name resolves to. Per-host
/// approval; the address is shown, never touched.
pub const LOOKALIKE_LINKED: &str = "lookalike_linked";

/// Does `label` (first label of a registrable domain) look like the org's `brand`? Both need 4+
/// characters, then: same label under another suffix, brand as prefix or suffix (`my-forge`), or,
/// from 5 characters, one edit away (`forgr`, `f0rge`).
pub fn brand_lookalike(label: &str, brand: &str) -> bool {
    let (l, b) = (label.to_ascii_lowercase(), brand.to_ascii_lowercase());
    if l.len() < 4 || b.len() < 4 {
        return false;
    }
    if l == b {
        return true;
    }
    if l.starts_with(&b) || l.ends_with(&b) {
        return true;
    }
    b.len() >= 5 && edit_distance_le1(&l, &b)
}

/// Levenshtein distance ≤ 1 (one substitution, insertion or deletion).
fn edit_distance_le1(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (s, l) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    if l.len() - s.len() > 1 {
        return false;
    }
    let mut i = 0;
    while i < s.len() && s[i] == l[i] {
        i += 1;
    }
    if i == s.len() {
        return true;
    }
    if s.len() == l.len() {
        s[i + 1..] == l[i + 1..]
    } else {
        s[i..] == l[i + 1..]
    }
}

/// Reason prefix of an operator-approved decision. Such a ThirdParty fact is admitted only for
/// `scope = approved_third_party` lanes. The trigger engine reads the same prefix
/// (`lane::trigger::APPROVED_REASON_PREFIX`).
pub const APPROVED: &str = "approved";

fn dec(status: ScopeStatus, reason: impl Into<String>) -> ScopeDecision {
    ScopeDecision { status, reason: reason.into() }
}

/// InScope > PendingApproval > OutOfScope; ThirdParty is handled separately (it is its own kind of
/// "no", with its own approval).
fn rank(s: ScopeStatus) -> u8 {
    match s {
        ScopeStatus::InScope => 3,
        ScopeStatus::PendingApproval => 2,
        ScopeStatus::ThirdParty => 1,
        ScopeStatus::OutOfScope => 0,
    }
}

/// Special address: loopback, link-local, multicast, unspecified, broadcast, "this network".
pub fn is_special(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_unspecified() || a.is_broadcast() || a.octets()[0] == 0,
        IpAddr::V6(a) => a.is_loopback() || a.is_unspecified() || a.is_multicast() || (a.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// A name taken from a page body or JavaScript (link extraction).
fn is_link_source(s: HostnameSource) -> bool {
    matches!(s, HostnameSource::Body | HostnameSource::Js)
}

/// A binding learned from a page link or a JS string (D11), not from DNS, a cert or a header.
fn is_link_via(v: ResolveVia) -> bool {
    matches!(v, ResolveVia::Observed(s) if is_link_source(s))
}

/// Private address space: RFC 1918, CGNAT, IPv6 ULA.
pub fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_private() || (a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64),
        IpAddr::V6(a) => (a.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// The address a PTR owner name stands for (`10.77.30.172.in-addr.arpa` is 172.30.77.10).
pub fn reverse_ip(name: &str) -> Option<IpAddr> {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    if let Some(v4) = n.strip_suffix(".in-addr.arpa") {
        let o: Vec<u8> = v4.split('.').map(|x| x.parse::<u8>()).collect::<Result<_, _>>().ok()?;
        if o.len() != 4 {
            return None;
        }
        return Some(IpAddr::V4(Ipv4Addr::new(o[3], o[2], o[1], o[0])));
    }
    if let Some(v6) = n.strip_suffix(".ip6.arpa") {
        let nib: Vec<u8> = v6.split('.').map(|x| u8::from_str_radix(x, 16)).collect::<Result<_, _>>().ok()?;
        if nib.len() != 32 || nib.iter().any(|x| *x > 15) {
            return None;
        }
        let mut v: u128 = 0;
        for x in nib.iter().rev() {
            v = (v << 4) | u128::from(*x);
        }
        return Some(IpAddr::V6(Ipv6Addr::from(v)));
    }
    None
}

impl ScopeEntry {
    /// Does this CIDR entry contain `ip`?
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        matches!(self, ScopeEntry::Cidr(n) if n.contains(&ip.to_canonical()))
    }

    /// Does this domain/wildcard entry cover `name` (canonical)? A domain covers itself and every
    /// name under it; `*.d` covers names under `d` only.
    pub fn covers_name(&self, name: &str) -> bool {
        match self {
            ScopeEntry::Cidr(_) => false,
            ScopeEntry::Domain(d) => generic::under(name, d),
            ScopeEntry::Wildcard(w) => {
                let d = w.trim_start_matches("*.");
                name != d && generic::under(name, d)
            }
        }
    }
}

/// Families of subsidiary evidence. Two tools reporting the same `O=` are one signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    CertOrg,
    /// A public domain whose only seed-bound source is a certificate SAN.
    CertSan,
    Registrant,
    Asn,
    SharedDns,
}

impl Family {
    pub fn as_str(self) -> &'static str {
        match self {
            Family::CertOrg => "cert_org",
            Family::CertSan => "cert_san",
            Family::Registrant => "registrant",
            Family::Asn => "asn",
            Family::SharedDns => "shared_dns",
        }
    }
}

/// The subsidiary rule's verdict for one registrable domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subsidiary {
    /// no non-generic link at all
    None,
    /// one Reported family: PendingApproval (`ScopeSubsidiary`, one key press)
    Lone(Family),
    /// two families, or one Observed signal: InScope (unless `subsidiary_auto = Confirm`)
    Pass(Vec<Family>),
}

/// What the derivation adds an org name for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Src {
    /// CN/SAN of a cert served by a seed-chained IP
    Cert,
    /// PTR of a seed-chained IP
    Ptr,
    /// non-SAN, name-level: the name itself and its parent join the rule-7 chain
    NonSanName,
    /// non-SAN, domain-level (an NTLM/AD domain): the domain itself joins the rule-7 chain
    NonSanDomain,
}

fn redirect_host(w: &crate::fact::model::WebRoot) -> Option<String> {
    w.redirect_target.as_deref().and_then(|t| url::Url::parse(t).ok()).and_then(|u| u.host_str().map(str::to_string))
}

/// The outcome of the endpoint check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointVerdict {
    /// every IP the lane connects to passed (empty for `target = none`)
    Admit { ips: Vec<IpAddr> },
    /// park on a per-item `Endpoint` approval
    Park { failing: Vec<(IpAddr, ScopeDecision)> },
    /// no IP is known for the target, so the tool would resolve it itself to an unchecked IP
    NoEndpoint { reason: String },
}

/// One lane instance's endpoint question: what it targets and what it is bound to.
#[derive(Clone, Copy, Debug)]
pub struct EndpointQuery<'a> {
    pub target: &'a TargetKind,
    /// `in_scope`, or `approved_third_party` (an approved ThirdParty IP passes too)
    pub req: ScopeReq,
    pub trigger: &'a Fact,
    /// `(bind name, fact)` for `target = bound:<bind>`
    pub bound: &'a [(String, Fact)],
    /// the in-scope resolvers rendered into `{resolvers}` (`target = dns`)
    pub resolvers: &'a [IpAddr],
    /// the tool is handed the name and resolves it itself (a resolution-form web lane), so the
    /// name's DNS answers are endpoints too
    pub resolves_name: bool,
}

impl<'a> EndpointQuery<'a> {
    pub fn new(target: &'a TargetKind, trigger: &'a Fact) -> EndpointQuery<'a> {
        EndpointQuery { target, req: ScopeReq::InScope, trigger, bound: &[], resolvers: &[], resolves_name: false }
    }

    pub fn req(mut self, req: ScopeReq) -> EndpointQuery<'a> {
        self.req = req;
        self
    }

    pub fn bound(mut self, bound: &'a [(String, Fact)]) -> EndpointQuery<'a> {
        self.bound = bound;
        self
    }

    pub fn resolvers(mut self, resolvers: &'a [IpAddr]) -> EndpointQuery<'a> {
        self.resolvers = resolvers;
        self
    }

    pub fn resolving(mut self, resolves_name: bool) -> EndpointQuery<'a> {
        self.resolves_name = resolves_name;
        self
    }
}

/// The approval a non-InScope decision opens, if any. OutOfScope never asks.
/// `_ldap._tcp.forge.lab` gives `forge.lab`: the zone under a name's leading `_service._proto`
/// labels, when it has any and something is left.
pub fn srv_zone(name: &str) -> Option<String> {
    let n = name.trim().trim_end_matches('.');
    if !n.starts_with('_') {
        return None;
    }
    let rest: Vec<&str> = n.split('.').skip_while(|l| l.starts_with('_')).collect();
    (!rest.is_empty()).then(|| rest.join("."))
}

/// A name nobody should be asked about: an SRV owner name, or a single label (a NetBIOS name such
/// as `WORKGROUP`), which no resolver or hosts line can use.
pub fn never_ask_about(name: &str) -> bool {
    let n = name.trim().trim_end_matches('.');
    n.starts_with('_') || n.split('.').any(|l| l.starts_with('_')) || !n.contains('.')
}

pub fn approval_kind(kind: FactKind, d: &ScopeDecision) -> Option<ApprovalKind> {
    match d.status {
        // passive evidence only, nothing to approve
        ScopeStatus::PendingApproval if d.reason == EXTERNAL_CANDIDATE => None,
        ScopeStatus::ThirdParty => Some(ApprovalKind::ScopeThirdParty),
        ScopeStatus::PendingApproval if kind == FactKind::Network => Some(ApprovalKind::ScopeNetwork),
        ScopeStatus::PendingApproval if d.reason.starts_with("subsidiary") => Some(ApprovalKind::ScopeSubsidiary),
        ScopeStatus::PendingApproval => Some(ApprovalKind::ScopeUnlinked),
        _ => None,
    }
}

impl<'a> Ctx<'a> {
    pub fn new(p: Parts<'a>, org: &'a OrgIdentity, chain: &'a OrgChain, index: &'a FactIndex) -> Ctx<'a> {
        Ctx { p, org, chain, index, ip_memo: RefCell::default(), name_memo: RefCell::default(), zone_memo: RefCell::default(), subsidiary_memo: RefCell::default(), kin: OnceCell::new() }
    }

    fn facts(&self, kind: FactKind) -> impl Iterator<Item = &'a StoredFact> {
        self.index.each(kind)
    }

    /// The operator's question for a blocked subject, if there is one worth asking: what kind, and about
    /// whom. A public name or address needs a tie to the target first, and a whole domain is asked about
    /// once, not name by name.
    pub fn question(&self, kind: FactKind, subject: &Subject, d: &ScopeDecision) -> Option<(ApprovalKind, Subject)> {
        let ask = approval_kind(kind, d)?;
        // an approved third party does not ask again
        if d.reason.starts_with(APPROVED) {
            return None;
        }
        let zone = |n: &str| Subject::Domain(registrable_domain(n).unwrap_or_else(|| n.to_string()));
        match (ask, subject) {
            // an SRV owner name or a single label (NetBIOS `IRONCLAD`, `WORKGROUP`) is not a name anyone can
            // bring into scope
            (_, Subject::Name(n) | Subject::Domain(n)) if never_ask_about(n) => None,
            (ApprovalKind::ScopeThirdParty, Subject::Ip(ip)) if self.reference_ip(*ip).is_some() => None,
            (ApprovalKind::ScopeThirdParty, Subject::Domain(n)) => Some((ask, Subject::Name(n.clone()))),
            (ApprovalKind::ScopeSubsidiary, Subject::Name(n) | Subject::Domain(n)) => Some((ask, zone(n))),
            (ApprovalKind::ScopeUnlinked, Subject::Ip(ip)) if !is_private(*ip) && self.named_by_others(*ip) => None,
            (ApprovalKind::ScopeUnlinked, Subject::Name(n) | Subject::Domain(n)) => {
                if d.reason.starts_with(LOOKALIKE) {
                    Some((ask, zone(n)))
                } else if self.seed_bound(n) {
                    Some((ask, Subject::Name(n.clone())))
                } else if !is_public_name(n) || self.target_names(n) {
                    Some((ask, zone(n)))
                } else {
                    None
                }
            }
            _ => Some((ask, subject.clone())),
        }
    }

    /// Seed-bound: the name's registrable domain is the org's.
    pub fn seed_bound(&self, name: &str) -> bool {
        self.org.binds(name)
    }

    /// Under an explicit domain/wildcard entry.
    pub fn explicit_name(&self, name: &str) -> bool {
        self.p.cfg.entries.iter().any(|e| e.covers_name(name))
    }

    // -----------------------------------------------------------------------------------------
    // One fact
    // -----------------------------------------------------------------------------------------

    /// The decision for one fact, by kind.
    pub fn classify_fact(&self, fact: &Fact) -> ScopeDecision {
        match fact {
            Fact::Host(h) => self.classify_ip(h.ip),
            // a page link on IP X to a seed-bound name of another domain than X serves binds nothing;
            // DNS says where the name lives
            Fact::Resolution(r) if is_link_via(r.via) && self.seed_bound(&r.name) && !self.link_binds(&r.name, r.ip) => dec(ScopeStatus::OutOfScope, LINK_BINDING),
            Fact::Resolution(r) => self.pair(&r.name, r.ip),
            Fact::Vhost(v) => self.pair(&v.hostname, v.ip),
            Fact::WebRoot(w) => match w.hostname.as_deref().filter(|h| !h.trim().is_empty()) {
                Some(h) => self.pair(h, w.ip),
                None => self.classify_ip(w.ip),
            },
            // a Nameserver takes its domain's scope; the IP is the endpoint check's business
            Fact::Nameserver(n) => self.classify_name(&n.domain, true),
            Fact::Network(n) => self.classify_network(n.cidr),
            Fact::DnsRecord(d) if d.rtype == RType::Ptr => match reverse_ip(&d.name) {
                Some(ip) => self.classify_ip(ip),
                None => self.classify_name(&d.name, false),
            },
            Fact::Hostname(h) => self.classify_name(&h.fqdn, false),
            Fact::Domain(d) => self.classify_name(&d.name, true),
            Fact::DomainInfo(d) => self.classify_name(&d.dns_name, true),
            Fact::Cert(c) => self.classify_cert(c),
            Fact::User(u) => self.classify_user_domain(u.domain.as_deref()),
            // generated by beskar itself (krb5.conf, the hosts block): nothing on the target
            Fact::GeneratedFile(_) => dec(ScopeStatus::InScope, "generated"),
            other => self.classify_subject(&other.subject()),
        }
    }

    /// The decision for a subject.
    pub fn classify_subject(&self, s: &Subject) -> ScopeDecision {
        match s {
            Subject::Ip(ip) => self.classify_ip(*ip),
            Subject::Name(n) if n.trim().is_empty() => dec(ScopeStatus::PendingApproval, "no_subject"),
            Subject::Name(n) => self.classify_name(n, false),
            Subject::Domain(d) if d.trim().is_empty() => dec(ScopeStatus::PendingApproval, "no_subject"),
            Subject::Domain(d) => self.classify_name(d, true),
            Subject::Cert(sha) => match self.index.find(FactKind::Cert, sha) {
                Some(StoredFact { rec, .. }) => match &rec.fact {
                    Fact::Cert(c) => self.classify_cert(c),
                    _ => dec(ScopeStatus::PendingApproval, "cert_unserved"),
                },
                None => dec(ScopeStatus::PendingApproval, "cert_unserved"),
            },
        }
    }

    /// A Resolution (or Vhost, or name-based WebRoot) is InScope iff its name and IP are. ThirdParty
    /// if either side is; otherwise the weaker of the two.
    pub fn pair(&self, name: &str, ip: IpAddr) -> ScopeDecision {
        let n = self.classify_name(name, false);
        let i = self.classify_ip(ip);
        if n.status == ScopeStatus::InScope && i.status == ScopeStatus::InScope {
            return dec(ScopeStatus::InScope, format!("{}+{}", n.reason, i.reason));
        }
        if i.status == ScopeStatus::ThirdParty {
            return i;
        }
        if n.status == ScopeStatus::ThirdParty {
            return n;
        }
        if rank(i.status) <= rank(n.status) {
            i
        } else {
            n
        }
    }

    fn classify_cert(&self, c: &Cert) -> ScopeDecision {
        let best = c.served_by.iter().map(|(ip, _)| self.classify_ip(*ip)).max_by_key(|d| rank(d.status));
        best.unwrap_or_else(|| dec(ScopeStatus::PendingApproval, "cert_unserved"))
    }

    /// A user's domain: a DNS name, or a NetBIOS name mapped through `DomainInfo`.
    fn classify_user_domain(&self, domain: Option<&str>) -> ScopeDecision {
        let Some(d) = domain.map(str::trim).filter(|d| !d.is_empty()) else {
            return dec(ScopeStatus::PendingApproval, "no_subject");
        };
        if d.contains('.') {
            return self.classify_name(d, true);
        }
        let mapped = self.facts(FactKind::DomainInfo).find_map(|f| match &f.rec.fact {
            Fact::DomainInfo(di) if di.netbios.as_deref().is_some_and(|nb| nb.eq_ignore_ascii_case(d)) => Some(di.dns_name.clone()),
            _ => None,
        });
        match mapped {
            Some(dns) => self.classify_name(&dns, true),
            None => dec(ScopeStatus::PendingApproval, "unmapped_netbios"),
        }
    }

    /// Networks always need a key press, unless never touchable or excluded.
    pub fn classify_network(&self, cidr: IpNet) -> ScopeDecision {
        let cidr = cidr.trunc();
        let inside = |n: &IpNet| n.contains(&cidr);
        if self.p.cfg.exclude.iter().any(|e| matches!(e, ScopeEntry::Cidr(n) if inside(n))) {
            return dec(ScopeStatus::OutOfScope, "excluded");
        }
        if self.p.env.vpn_client_pools.iter().any(inside) || self.p.cfg.operator_nets.iter().any(inside) || is_special(cidr.network()) {
            return dec(ScopeStatus::OutOfScope, "operator_or_special");
        }
        dec(ScopeStatus::PendingApproval, "network")
    }

    // -----------------------------------------------------------------------------------------
    // IPs
    // -----------------------------------------------------------------------------------------

    /// The ordered IP decision list.
    pub fn classify_ip(&self, ip: IpAddr) -> ScopeDecision {
        let ip = ip.to_canonical();
        if let Some(d) = self.ip_memo.borrow().get(&ip) {
            return d.clone();
        }
        let d = self.ip_steps(ip);
        self.ip_memo.borrow_mut().insert(ip, d.clone());
        d
    }

    fn ip_steps(&self, ip: IpAddr) -> ScopeDecision {
        let cfg = self.p.cfg;
        // 1. exclude always wins
        if cfg.exclude.iter().any(|e| e.contains_ip(ip)) {
            return dec(ScopeStatus::OutOfScope, "excluded");
        }
        // 2. never touchable; not approvable, explicit entries cannot override it
        if self.never_touchable(ip) {
            return dec(ScopeStatus::OutOfScope, "operator_or_special");
        }
        let approved = self.p.approvals.approved.contains(&Subject::Ip(ip));
        let declined = self.p.approvals.declined.contains(&Subject::Ip(ip));
        // 3. explicit CIDR
        if cfg.entries.iter().any(|e| e.contains_ip(ip)) {
            return dec(ScopeStatus::InScope, "explicit");
        }
        // 4. the operator-typed seed (a cloud-hosted seed stays the seed)
        if self.org.seed_ips.contains(&ip) {
            return dec(ScopeStatus::InScope, "seed");
        }
        let overlay = |d: ScopeDecision| -> ScopeDecision {
            if declined {
                dec(ScopeStatus::OutOfScope, "declined")
            } else if approved {
                dec(ScopeStatus::InScope, "approved")
            } else {
                d
            }
        };
        // 5. an attached network: per-host approval when the seed's evidence names it
        if self.p.env.attached_nets.iter().any(|n| n.contains(&ip)) {
            return overlay(match self.ip_link(ip) {
                Some(_) => dec(ScopeStatus::PendingApproval, "operator_network_linked"),
                // a brand look-alike's own address is asked about with it
                None if self.ip_named_by(ip, |n| !self.seed_bound(n) && self.lookalike(n).is_some()).is_some() => dec(ScopeStatus::PendingApproval, LOOKALIKE_LINKED),
                None => dec(ScopeStatus::OutOfScope, "operator_network"),
            });
        }
        // 6. provider ranges, or a -cdn flag on the host
        if let Some(p) = self.provider_of_ip(ip) {
            return if declined {
                dec(ScopeStatus::OutOfScope, "declined")
            } else if approved || self.p.approvals.third_party.contains(&ip) {
                dec(ScopeStatus::ThirdParty, format!("{}:provider:{}", APPROVED, p))
            } else {
                dec(ScopeStatus::ThirdParty, format!("provider:{}", p))
            };
        }
        // 7. seed-chained (whole org of the seed: only with an empty scope)
        if cfg.entries.is_empty() {
            if is_private(ip) {
                if let Some(ev) = self.ip_link(ip) {
                    return dec(ScopeStatus::InScope, format!("seed_chain:{}", ev));
                }
            } else if let Some(ev) = self.ownership_link(ip) {
                return dec(ScopeStatus::InScope, format!("seed_chain:{}", ev));
            }
        } else if is_private(ip) {
            // an explicit domain entry names this private IP through DNS
            if let Some(n) = self.explicit_link(ip) {
                return overlay(dec(ScopeStatus::InScope, format!("explicit_name:{}", n)));
            }
        }
        // 7'. a public address that only somebody else's names lead to. Where a linked domain itself lives,
        // passive lookups may still show it is a subsidiary
        match self.reference_ip(ip) {
            Some(Reference::Linked) => return overlay(dec(ScopeStatus::PendingApproval, EXTERNAL_CANDIDATE)),
            Some(Reference::ForeignDns) => return overlay(dec(ScopeStatus::OutOfScope, EXTERNAL_REFERENCE)),
            None => {}
        }
        // 8.
        overlay(dec(ScopeStatus::PendingApproval, "unlinked"))
    }

    /// Step 2: addresses that are never touched.
    pub fn never_touchable(&self, ip: IpAddr) -> bool {
        let env = self.p.env;
        if is_special(ip) || env.own_addrs.contains(&ip) || self.p.endpoint_addrs.contains(&ip) {
            return true;
        }
        if env.vpn_client_pools.iter().any(|n| n.contains(&ip)) || self.p.cfg.operator_nets.iter().any(|n| n.contains(&ip)) {
            return true;
        }
        // the directed broadcast of an attached IPv4 network
        if env.attached_nets.iter().any(|n| matches!(n, IpNet::V4(v4) if v4.prefix_len() <= 30 && IpAddr::V4(v4.broadcast()) == ip)) {
            return true;
        }
        // an address the operator's own resolver gave for one of beskar's endpoints
        let hosts = endpoints::hosts();
        self.index.at_ip(FactKind::Resolution, ip).any(|f| match &f.rec.fact {
            Fact::Resolution(r) => r.via == ResolveVia::SystemDns && hosts.iter().any(|h| generic::under(&r.name.to_ascii_lowercase(), h)),
            _ => false,
        })
    }

    fn provider_of_ip(&self, ip: IpAddr) -> Option<String> {
        if let Some(StoredFact { rec, .. }) = self.index.find(FactKind::Host, &ip.to_string()) {
            if let Fact::Host(h) = &rec.fact {
                if let Some(p) = h.provider.as_deref().filter(|p| !p.trim().is_empty()) {
                    return Some(p.trim().to_ascii_lowercase());
                }
                if h.cdn {
                    return Some("cdn".into());
                }
            }
        }
        self.p.ranges.lookup(ip).map(str::to_string)
    }

    /// Seed-chained evidence naming an IP: the seed's AD/SRV/DNS answers, or a resolution of a
    /// seed-bound name. What the host says about itself does not count.
    pub fn ip_link(&self, ip: IpAddr) -> Option<String> {
        self.ip_named_by(ip, |n| self.seed_bound(n))
    }

    fn explicit_link(&self, ip: IpAddr) -> Option<String> {
        self.ip_named_by(ip, |n| self.explicit_name(n))
    }

    fn ip_named_by(&self, ip: IpAddr, bound: impl Fn(&str) -> bool) -> Option<String> {
        for f in self.index.at_ip(FactKind::Resolution, ip) {
            if let Fact::Resolution(r) = &f.rec.fact {
                let dns = matches!(r.via, ResolveVia::TargetDns | ResolveVia::SystemDns | ResolveVia::Operator | ResolveVia::HostsBlock);
                if dns && bound(&r.name) {
                    return Some(format!("dns:{}", r.name));
                }
            }
        }
        for f in self.index.at_ip(FactKind::DnsRecord, ip) {
            if let Fact::DnsRecord(d) = &f.rec.fact {
                match d.rtype {
                    RType::A | RType::Aaaa if bound(&d.name) => return Some(format!("dns:{}", d.name)),
                    RType::Ptr if bound(&d.value) => return Some(format!("ptr:{}", d.value.trim_end_matches('.'))),
                    _ => {}
                }
            }
        }
        for f in self.index.at_ip(FactKind::Dc, ip) {
            if let Fact::Dc(dc) = &f.rec.fact {
                if !dc.srv_evidence.is_empty() && bound(&dc.domain) {
                    return Some(format!("ad:{}", dc.domain));
                }
            }
        }
        None
    }

    /// A public IP whose own Ownership (RDAP netblock org or non-cloud ASN) matches the org.
    fn ownership_link(&self, ip: IpAddr) -> Option<String> {
        let k = self.kin().iter().find(|k| (k.named || k.asn) && (k.ip == Some(ip) || k.own.netblock.is_some_and(|n| n.contains(&ip))))?;
        match (&k.own.org, k.own.asn) {
            (Some(org), _) if k.named => Some(format!("rdap:{}", generic::org_key(org))),
            (_, Some(a)) => Some(format!("asn:{}", a)),
            _ => None,
        }
    }

    /// The ownership records that match the org at all: a few, however many were looked up.
    fn kin(&self) -> &[Kin<'a>] {
        self.kin.get_or_init(|| {
            self.facts(FactKind::Ownership)
                .filter_map(|f| {
                    let Fact::Ownership(own) = &f.rec.fact else { return None };
                    let org = own.org.as_deref();
                    let k = Kin {
                        own,
                        ip: own.subject.trim().parse::<IpAddr>().ok().map(|a| a.to_canonical()),
                        registrant: org.is_some_and(|o| generic::is_evidence_org(o) && self.org.rdap_orgs.contains(&generic::org_key(o))),
                        named: org.is_some_and(|o| self.org.has_org(o)),
                        asn: own.asn.is_some_and(|a| !generic::is_generic_asn(a) && self.org.asn_owners.contains(&a)),
                    };
                    (k.registrant || k.named || k.asn).then_some(k)
                })
                .collect()
        })
    }

    /// Names lead to this address and none of them is the target's: the question, if any, is about the
    /// name's domain.
    fn named_by_others(&self, ip: IpAddr) -> bool {
        let named = self.index.at_ip(FactKind::Resolution, ip).next().is_some() || self.index.at_ip(FactKind::DnsRecord, ip).next().is_some();
        named && self.ip_link(ip).or_else(|| self.explicit_link(ip)).is_none()
    }

    /// Does the target itself name something in the domain of this public name: a redirect, its
    /// certificate, an NTLM, LDAP or SMB answer? The mail or DNS provider its zone points at does not count.
    fn target_names(&self, n: &str) -> bool {
        let Some(reg) = registrable_domain(n) else { return false };
        self.index.under(FactKind::Hostname, &reg).any(|f| match &f.rec.fact {
            Fact::Hostname(h) => h.via.iter().any(|s| {
                !matches!(s, HostnameSource::Body | HostnameSource::Js | HostnameSource::Passive | HostnameSource::DnsAnswer | HostnameSource::Srv | HostnameSource::Ptr | HostnameSource::Confirmed)
            }),
            _ => false,
        })
    }

    /// How a public address got here when every name on it is somebody else's. `None`: something ties it
    /// to the target, or no name is known.
    fn reference_ip(&self, ip: IpAddr) -> Option<Reference> {
        if is_private(ip) {
            return None;
        }
        let on = self.index.at_ip(FactKind::Resolution, ip).chain(self.index.at_ip(FactKind::DnsRecord, ip)).filter_map(|f| match &f.rec.fact {
            Fact::Resolution(r) => Some(r.name.as_str()),
            Fact::DnsRecord(d) if d.rtype == RType::Ptr => Some(d.value.as_str()),
            Fact::DnsRecord(d) => Some(d.name.as_str()),
            _ => None,
        });
        let mut out = None;
        for name in on {
            let n = canonical_name(name)?;
            if self.seed_bound(&n) || self.explicit_name(&n) {
                return None;
            }
            let apex = registrable_domain(&n).as_deref() == Some(n.as_str());
            let r = match self.index.find(FactKind::Hostname, &n).map(|f| &f.rec.fact) {
                Some(Fact::Hostname(h)) => self.reference(h)?,
                _ => self.zone_reference(&registrable_domain(&n)?)?,
            };
            if apex && (r == Reference::Linked || self.zone_reference(&n) == Some(Reference::Linked)) {
                out = Some(Reference::Linked);
            } else {
                out = out.or(Some(Reference::ForeignDns));
            }
        }
        out
    }

    // -----------------------------------------------------------------------------------------
    // Names
    // -----------------------------------------------------------------------------------------

    /// The ordered name decision list. `is_domain` is true for zone-like subjects, which get step 5c
    /// only from a non-SAN observation of a name under them.
    pub fn classify_name(&self, name: &str, is_domain: bool) -> ScopeDecision {
        // SRV owner labels are not hostnames: the record belongs to the zone under them
        if let Some(zone) = srv_zone(name) {
            return self.classify_name(&zone, true);
        }
        let Some(n) = canonical_name(name) else {
            return dec(ScopeStatus::PendingApproval, "not_a_name");
        };
        let key = (n.clone(), is_domain);
        if let Some(d) = self.name_memo.borrow().get(&key) {
            return d.clone();
        }
        let d = self.name_steps(&n, is_domain);
        self.name_memo.borrow_mut().insert(key, d.clone());
        d
    }

    fn name_steps(&self, n: &str, is_domain: bool) -> ScopeDecision {
        let cfg = self.p.cfg;
        // 1.
        if cfg.exclude.iter().any(|e| e.covers_name(n)) {
            return dec(ScopeStatus::OutOfScope, "excluded");
        }
        // 2. explicit entries win for testing, even on denylisted domains
        if self.explicit_name(n) {
            return dec(ScopeStatus::InScope, "explicit");
        }
        // 3.
        if self.p.denylist.blocks(n) {
            return dec(ScopeStatus::OutOfScope, "denylist");
        }
        let declined = self.name_declined(n);
        let reg = registrable_domain(n);
        // a zone apex nobody named as a host (owner of a zone's NS/SOA/MX/TXT records) is judged as its
        // zone in 5b' and 6a
        let zone_like = is_domain || (reg.as_deref() == Some(n) && self.index.find(FactKind::Hostname, n).is_none());
        // 4.
        if let Some(p) = ranges::provider_of_name(n) {
            return if declined {
                dec(ScopeStatus::OutOfScope, "declined")
            } else if self.p.approvals.approved.contains(&Subject::Name(n.to_string())) {
                dec(ScopeStatus::ThirdParty, format!("{}:provider:{}", APPROVED, p))
            } else if !self.seed_bound(n) && self.external(n, zone_like).is_some() && !self.carries_brand(n) {
                // a JS library's own project page (`vega.github.io`) is a link like any other (6a')
                dec(ScopeStatus::OutOfScope, EXTERNAL_REFERENCE)
            } else {
                dec(ScopeStatus::ThirdParty, format!("provider:{}", p))
            };
        }
        if let Some(reg) = reg.as_deref() {
            if cfg.entries.is_empty() {
                // 5a.
                if self.org.registrable_domains.contains(reg) {
                    let why = if self.chain.subsidiaries.contains(reg) { "subsidiary" } else { "org_domain" };
                    return dec(ScopeStatus::InScope, why);
                }
                // 5b.
                match self.subsidiary(reg) {
                    Subsidiary::Pass(fams) if cfg.subsidiary_auto == SubsidiaryMode::Auto => {
                        return dec(ScopeStatus::InScope, format!("subsidiary:{}", fams.iter().map(|f| f.as_str()).collect::<Vec<_>>().join("+")));
                    }
                    Subsidiary::Pass(_) => return self.name_overlay(n, dec(ScopeStatus::PendingApproval, "subsidiary_confirm")),
                    Subsidiary::Lone(f) => return self.name_overlay(n, dec(ScopeStatus::PendingApproval, format!("subsidiary_confirm:{}", f.as_str()))),
                    Subsidiary::None => {}
                }
            } else if !self.org.registrable_domains.contains(reg) {
                // 5b. under an explicit scope a subsidiary can still be linked. A lone Reported signal, or any
                // candidate under `subsidiary_auto = Confirm`, needs a key press; a passing one is already
                // seed-bound and binds through 5b' below
                match self.subsidiary(reg) {
                    Subsidiary::Pass(_) if cfg.subsidiary_auto == SubsidiaryMode::Auto => {}
                    Subsidiary::Pass(_) => return self.name_overlay(n, dec(ScopeStatus::PendingApproval, "subsidiary_confirm")),
                    Subsidiary::Lone(f) => return self.name_overlay(n, dec(ScopeStatus::PendingApproval, format!("subsidiary_confirm:{}", f.as_str()))),
                    Subsidiary::None => {}
                }
            } else if let Some(ip) = self.explicit_subsidiary_on(reg, n, zone_like) {
                // 5b'. explicit scope: a seed-bound subsidiary is InScope where a non-link binding (DNS, its own
                // cert, a redirect) puts it on an InScope IP. Explicit entries still decide every IP it may touch.
                return dec(ScopeStatus::InScope, format!("subsidiary_on:{}", ip));
            }
        }
        // 5c. the observed-on binding
        if let Some(ip) = self.observed_on(n, is_domain) {
            return dec(ScopeStatus::InScope, format!("observed_on:{}", ip));
        }
        // 5c'. a zone of the org lives on its nameservers (`ops.forge.lab` delegated in `forge.lab` to
        // `ns1.forge.lab` on the seed)
        if let Some(ip) = self.org_zone_on(n) {
            return dec(ScopeStatus::InScope, format!("{}:{}", ORG_ZONE_ON, ip));
        }
        // 6a. only references lead here: page links, certificate logs, somebody else's DNS. A seed-bound
        // name never lands here; it waits for `dns-resolve`. A linked domain is a subsidiary candidate:
        // passive evidence only
        if let Some(r) = self.external(n, zone_like).filter(|_| !self.seed_bound(n)) {
            if zone_like && r == Reference::Linked {
                return self.name_overlay(n, dec(ScopeStatus::PendingApproval, EXTERNAL_CANDIDATE));
            }
            // 6a'. a link to a name that looks like the org's brand needs one key press. Any other link stays
            // a reference, so a page's CDN, social and vendor links never ask
            if let Some(org) = self.lookalike(n) {
                return self.name_overlay(n, dec(ScopeStatus::PendingApproval, format!("{}:{}", LOOKALIKE, org)));
            }
            return self.name_overlay(n, dec(ScopeStatus::OutOfScope, EXTERNAL_REFERENCE));
        }
        // 6b.
        self.name_overlay(n, dec(ScopeStatus::PendingApproval, "unlinked"))
    }

    /// Step 5c': `n` is a zone under a seed-bound registrable domain whose own nameserver answers from an
    /// InScope IP, via a `Nameserver{domain: n}` whose host (when named) is seed-bound and no shared NS
    /// provider, or an NS record and its host's DNS answer not yet joined.
    fn org_zone_on(&self, n: &str) -> Option<IpAddr> {
        if !self.seed_bound(n) {
            return None;
        }
        let ns_ok = |h: &str| {
            let h = h.trim().trim_end_matches('.');
            self.seed_bound(h) && ranges::ns_provider(h).is_none()
        };
        let same = |d: &str| d.trim().trim_end_matches('.').eq_ignore_ascii_case(n);
        for f in self.index.under(FactKind::Nameserver, n) {
            if let Fact::Nameserver(ns) = &f.rec.fact {
                if same(&ns.domain) && ns.host.as_deref().is_none_or(ns_ok) && self.classify_ip(ns.ip).status == ScopeStatus::InScope {
                    return Some(ns.ip.to_canonical());
                }
            }
        }
        for f in self.index.under(FactKind::DnsRecord, n) {
            let Fact::DnsRecord(d) = &f.rec.fact else { continue };
            if d.rtype != RType::Ns || !same(&d.name) || !ns_ok(&d.value) {
                continue;
            }
            let host = d.value.trim().trim_end_matches('.').to_ascii_lowercase();
            for r in self.index.under(FactKind::Resolution, &host) {
                if let Fact::Resolution(r) = &r.rec.fact {
                    let dns = matches!(r.via, ResolveVia::TargetDns | ResolveVia::SystemDns | ResolveVia::Operator | ResolveVia::HostsBlock);
                    if dns && r.name.trim_end_matches('.').eq_ignore_ascii_case(&host) && self.classify_ip(r.ip).status == ScopeStatus::InScope {
                        return Some(r.ip.to_canonical());
                    }
                }
            }
        }
        None
    }

    /// Step 6a': the org registrable domain `n` looks like (brand label as prefix or suffix, one edit
    /// away, or the same label under another suffix), when `n`'s own registrable domain is not the
    /// org's. `None` for every name of the org itself.
    pub fn lookalike(&self, n: &str) -> Option<String> {
        let reg = registrable_domain(n)?;
        if self.org.registrable_domains.contains(&reg) {
            return None;
        }
        let label = reg.split('.').next()?;
        self.org.registrable_domains.iter().find(|org| org.split('.').next().is_some_and(|brand| brand_lookalike(label, brand) && *org != &reg)).cloned()
    }

    /// Does any label of a provider-hosted name look like the org's brand (`client.zendesk.com`,
    /// `client-shop.azurewebsites.net`)?
    fn carries_brand(&self, n: &str) -> bool {
        n.split('.').any(|label| self.org.registrable_domains.iter().any(|d| d.split('.').next().is_some_and(|b| brand_lookalike(label, b))))
    }

    /// 5b' (explicit scope): `reg` is seed-bound as a subsidiary (not through a non-SAN observation
    /// of the org itself) and a non-link binding of `n` (or of a name under it, for a domain) points
    /// at an InScope IP.
    fn explicit_subsidiary_on(&self, reg: &str, n: &str, is_domain: bool) -> Option<IpAddr> {
        if self.chain.exact_domains.iter().any(|d| generic::under(reg, d) || generic::under(d, reg)) {
            return None;
        }
        if !matches!(self.subsidiary(reg), Subsidiary::Pass(_)) {
            return None;
        }
        self.index.under(FactKind::Resolution, n).find_map(|f| match &f.rec.fact {
            Fact::Resolution(r) if !is_link_via(r.via) => {
                let rn = r.name.trim_end_matches('.').to_ascii_lowercase();
                let hit = if is_domain { generic::under(&rn, n) } else { rn == n };
                (hit && self.classify_ip(r.ip).status == ScopeStatus::InScope).then(|| r.ip.to_canonical())
            }
            _ => None,
        })
    }

    /// A page/JS link on `ip` binds `n` there under a lab suffix or an explicit entry; or when `n` is
    /// seed-bound **and** `ip` already serves a name of `n`'s registrable domain by other evidence
    /// (DNS, PTR, cert, redirect). A link to another domain says nothing about where it lives.
    fn link_binds(&self, n: &str, ip: IpAddr) -> bool {
        if generic::is_lab_suffix(n) || self.explicit_name(n) {
            return true;
        }
        if !self.seed_bound(n) {
            return false;
        }
        let Some(reg) = registrable_domain(n) else { return false };
        let same = |name: &str| registrable_domain(name.trim_start_matches("*.")).as_deref() == Some(reg.as_str());
        [FactKind::Resolution, FactKind::DnsRecord, FactKind::Cert, FactKind::WebRoot].into_iter().flat_map(|k| self.index.at_ip(k, ip)).any(|f| match &f.rec.fact {
            Fact::Resolution(r) => !is_link_via(r.via) && same(&r.name),
            Fact::DnsRecord(d) if d.rtype == RType::Ptr => same(&d.value),
            Fact::Cert(c) => c.sans.iter().any(|s| same(s)) || c.cn.as_deref().is_some_and(same),
            Fact::WebRoot(w) => w.hostname.as_deref().is_some_and(same),
            _ => false,
        })
    }

    /// What `h` rests on when nothing ties it to the target: page/JS links, passive OSINT (crt.sh,
    /// subfinder) and DNS answers about somebody else's domain. `None`: some source is the target's own.
    fn reference(&self, h: &crate::fact::model::Hostname) -> Option<Reference> {
        let mut out = None;
        for s in &h.via {
            match s {
                HostnameSource::Passive if !is_public_name(&h.fqdn) => return None,
                HostnameSource::Body | HostnameSource::Js | HostnameSource::Passive => out = Some(Reference::Linked),
                HostnameSource::DnsAnswer | HostnameSource::Srv | HostnameSource::Ptr if self.foreign_dns(&h.fqdn) => out = out.or(Some(Reference::ForeignDns)),
                _ => return None,
            }
        }
        out
    }

    /// Every DNS record that brought this public name up belongs to somebody else. beskar looks a linked
    /// site up itself, so an answer from that site's own zone says nothing about the target. `false` when
    /// no record is known.
    fn foreign_dns(&self, host: &str) -> bool {
        let Some(host) = canonical_name(host).filter(|h| is_public_name(h)) else { return false };
        let mut any = false;
        for f in self.index.dns_naming(&host).chain(self.index.under(FactKind::DnsRecord, &host)) {
            let Fact::DnsRecord(d) = &f.rec.fact else { continue };
            any = true;
            let ours = match reverse_ip(&d.name) {
                Some(ip) => is_private(ip) || self.org.seed_ips.contains(&ip) || self.p.cfg.entries.iter().any(|e| e.contains_ip(ip)),
                None => {
                    let owner = srv_zone(&d.name).unwrap_or_else(|| d.name.clone());
                    self.seed_bound(&owner) || self.explicit_name(&owner)
                }
            };
            if ours {
                return false;
            }
        }
        any
    }

    /// The same for a whole zone: every name under it is only a reference.
    fn zone_reference(&self, zone: &str) -> Option<Reference> {
        if let Some(v) = self.zone_memo.borrow().get(zone) {
            return *v;
        }
        let mut out = None;
        for f in self.index.under(FactKind::Hostname, zone) {
            let Fact::Hostname(h) = &f.rec.fact else { continue };
            match self.reference(h) {
                None => {
                    out = None;
                    break;
                }
                Some(Reference::Linked) => out = Some(Reference::Linked),
                Some(r) => out = out.or(Some(r)),
            }
        }
        self.zone_memo.borrow_mut().insert(zone.to_string(), out);
        out
    }

    fn name_declined(&self, n: &str) -> bool {
        let d = &self.p.approvals.declined;
        d.contains(&Subject::Name(n.to_string())) || d.iter().any(|s| matches!(s, Subject::Domain(dom) if generic::under(n, dom)))
    }

    fn name_overlay(&self, n: &str, d: ScopeDecision) -> ScopeDecision {
        if self.name_declined(n) {
            return dec(ScopeStatus::OutOfScope, "declined");
        }
        let a = &self.p.approvals.approved;
        if a.contains(&Subject::Name(n.to_string())) || a.iter().any(|s| matches!(s, Subject::Domain(dom) if generic::under(n, dom))) {
            return dec(ScopeStatus::InScope, "approved");
        }
        d
    }

    /// Step 5c: a `Resolution` of this name observed on an InScope IP.
    pub fn observed_on(&self, n: &str, is_domain: bool) -> Option<IpAddr> {
        let sources = |name: &str| -> BTreeSet<HostnameSource> {
            match self.index.find(FactKind::Hostname, name).map(|f| &f.rec.fact) {
                Some(Fact::Hostname(h)) => h.via.clone(),
                _ => BTreeSet::new(),
            }
        };
        let operator_name = |name: &str| sources(name).contains(&HostnameSource::Operator);
        // a non-SAN observation (redirect, NTLM, LDAP, operator) of the name, from `Hostname.via`.
        // `Resolution.via` is a scalar: a binding first made from a cert keeps `CertSan` after a
        // redirect re-observes it
        // a whole domain needs more than a redirect into it; the name itself is only ever asked for on `r.ip`
        let redirect = |name: &str| !is_domain || self.redirect_counts(self.org, name);
        let non_san = |name: &str| {
            sources(name).iter().any(|s| match s {
                HostnameSource::Redirect => redirect(name),
                HostnameSource::Ntlm | HostnameSource::Ldap | HostnameSource::Operator => true,
                _ => false,
            })
        };
        for f in self.index.under(FactKind::Resolution, n) {
            let Fact::Resolution(r) = &f.rec.fact else { continue };
            let rn = r.name.trim_end_matches('.').to_ascii_lowercase();
            let hit = if is_domain { generic::under(&rn, n) } else { rn == n };
            if !hit || self.classify_ip(r.ip).status != ScopeStatus::InScope {
                continue;
            }
            let ok = match r.via {
                ResolveVia::Observed(HostnameSource::Redirect) => redirect(&rn) || non_san(&rn),
                ResolveVia::Observed(HostnameSource::Ntlm | HostnameSource::Ldap | HostnameSource::Operator) | ResolveVia::Operator => true,
                ResolveVia::Observed(HostnameSource::CertSan | HostnameSource::CertCn) => (!is_domain && self.cert_binding_ok(&rn, r.ip)) || non_san(&rn),
                ResolveVia::Observed(HostnameSource::Body | HostnameSource::Js) => (!is_domain && self.link_binds(&rn, r.ip)) || non_san(&rn),
                ResolveVia::Observed(_) if is_domain => non_san(&rn),
                // DNS-ish: a seed-bound name resolving to an InScope IP (or an operator-typed one). For a zone,
                // a name under it also seen in a redirect/NTLM/LDAP counts: the DNS answer replaces the scalar
                // `Resolution.via`, while `Hostname.via` keeps the non-SAN observation
                _ => {
                    if is_domain {
                        matches!(r.via, ResolveVia::TargetDns | ResolveVia::SystemDns) && (operator_name(&rn) || non_san(&rn))
                    } else {
                        self.seed_bound(&rn) || operator_name(&rn)
                    }
                }
            };
            if ok {
                return Some(r.ip.to_canonical());
            }
        }
        if is_domain {
            for f in self.facts(FactKind::NtlmInfo) {
                if let Fact::NtlmInfo(x) = &f.rec.fact {
                    let d = x.dns_domain.trim_end_matches('.').to_ascii_lowercase();
                    if !d.is_empty() && generic::under(&d, n) && self.classify_ip(x.ip).status == ScopeStatus::InScope {
                        return Some(x.ip.to_canonical());
                    }
                }
            }
            for f in self.facts(FactKind::Dc) {
                if let Fact::Dc(x) = &f.rec.fact {
                    let d = x.domain.trim_end_matches('.').to_ascii_lowercase();
                    if !d.is_empty() && generic::under(&d, n) && self.classify_ip(x.ip).status == ScopeStatus::InScope {
                        return Some(x.ip.to_canonical());
                    }
                }
            }
        }
        None
    }

    /// A cert served by `ip` names `n` exactly, passes the shared-cert tests (as `cert_binds` in the
    /// trigger engine, so classify never admits more), and a public name is seed-bound or explicit.
    fn cert_binding_ok(&self, n: &str, ip: IpAddr) -> bool {
        let public_ok = !is_public_name(n) || self.seed_bound(n) || self.explicit_name(n);
        public_ok
            && self.index.at_ip(FactKind::Cert, ip).any(|f| match &f.rec.fact {
                Fact::Cert(c) => {
                    (c.sans.iter().any(|s| s.trim_end_matches('.').eq_ignore_ascii_case(n)) || c.cn.as_deref().is_some_and(|cn| cn.trim_end_matches('.').eq_ignore_ascii_case(n)))
                        && crate::lane::derive::cert_binds(c, self.p.cfg.max_san_set)
                        && self.cert_ok(c)
                }
                _ => false,
            })
    }

    /// Size and shared-cert tests on the subject side: at most `max_san_set` names, no CDN/cloud `O=`
    /// or Cloudflare issuer, no provider-suffix SAN. Unlike `cert_binds` it accepts a public CA
    /// issuer: OV/EV certs are CA-issued by definition.
    pub fn cert_ok(&self, c: &Cert) -> bool {
        let mut names: BTreeSet<String> = c.sans.iter().map(|s| s.trim_end_matches('.').to_ascii_lowercase()).collect();
        if let Some(cn) = &c.cn {
            names.insert(cn.trim_end_matches('.').to_ascii_lowercase());
        }
        names.len() <= self.p.cfg.max_san_set
            && !c.org.as_deref().is_some_and(generic::is_shared_cert_org)
            && !c.issuer.as_deref().is_some_and(|i| generic::normalize_org(i).split(' ').any(|w| w == "cloudflare"))
            && !names.iter().any(|s| ranges::provider_of_name(s.trim_start_matches("*.")).is_some())
    }

    /// Step 6a: nothing but references lead to this name, or to any name of this domain.
    fn external(&self, n: &str, is_domain: bool) -> Option<Reference> {
        if is_domain {
            return self.zone_reference(n);
        }
        match self.index.find(FactKind::Hostname, n).map(|f| &f.rec.fact) {
            Some(Fact::Hostname(h)) => self.reference(h),
            _ => None,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Subsidiaries
    // -----------------------------------------------------------------------------------------

    /// IPs that names under `reg` resolve to through DNS.
    fn ips_of_domain(&self, reg: &str) -> BTreeSet<IpAddr> {
        self.index
            .under(FactKind::Resolution, reg)
            .filter_map(|f| match &f.rec.fact {
                Fact::Resolution(r) if matches!(r.via, ResolveVia::TargetDns | ResolveVia::SystemDns) && registrable_domain(&r.name).as_deref() == Some(reg) => Some(r.ip.to_canonical()),
                _ => None,
            })
            .collect()
    }

    /// The subsidiary rule for one registrable domain not (yet) in the org.
    pub fn subsidiary(&self, reg: &str) -> Subsidiary {
        if let Some(s) = self.subsidiary_memo.borrow().get(reg) {
            return s.clone();
        }
        let s = self.subsidiary_steps(reg);
        self.subsidiary_memo.borrow_mut().insert(reg.to_string(), s.clone());
        s
    }

    fn subsidiary_steps(&self, reg: &str) -> Subsidiary {
        let mut fams: BTreeMap<Family, bool /*observed*/> = BTreeMap::new();
        let mut add = |f: Family, observed: bool| {
            let e = fams.entry(f).or_insert(false);
            *e |= observed;
        };
        let is_reg = |name: &str| registrable_domain(name.trim_start_matches("*.")).as_deref() == Some(reg);
        // certificate subject O= (OV/EV, not self-signed)
        for f in self.index.under(FactKind::Cert, reg) {
            if let Fact::Cert(c) = &f.rec.fact {
                let names_it = c.sans.iter().any(|s| is_reg(s)) || c.cn.as_deref().is_some_and(is_reg);
                if names_it && !c.self_signed && self.cert_ok(c) && c.org.as_deref().is_some_and(|o| generic::is_evidence_org(o) && self.org.cert_orgs.contains(&generic::org_key(o))) {
                    add(Family::CertOrg, f.rec.confidence != Confidence::Reported && !c.served_by.is_empty());
                }
            }
        }
        // a public SAN-only domain is a Reported signal
        if self.chain.reported_san.contains(reg) {
            add(Family::CertSan, false);
        }
        // registrant / netblock org, ASN owner (Reported)
        let ips = if self.kin().is_empty() { BTreeSet::new() } else { self.ips_of_domain(reg) };
        for k in self.kin() {
            let about_domain = k.ip.is_none() && is_reg(k.own.subject.trim());
            let about_ip = k.ip.is_some_and(|a| ips.contains(&a)) || k.own.netblock.is_some_and(|n| ips.iter().any(|a| n.contains(a)));
            if k.registrant && (about_domain || about_ip) {
                add(Family::Registrant, false);
            }
            if k.asn && about_ip {
                add(Family::Asn, false);
            }
        }
        // shared DNS/AD (Observed)
        let ns_ok = |h: &str| self.seed_bound(h) && ranges::ns_provider(h).is_none();
        for f in self.index.under(FactKind::DnsRecord, reg) {
            if let Fact::DnsRecord(d) = &f.rec.fact {
                if !is_reg(&d.name) {
                    continue;
                }
                let observed = f.rec.confidence != Confidence::Reported;
                match d.rtype {
                    RType::Ns if ns_ok(d.value.trim().trim_end_matches('.')) => add(Family::SharedDns, observed),
                    RType::Soa => {
                        // "mname rname serial …": rname's first dot is the mailbox '@'
                        let mut it = d.value.split_whitespace();
                        let mname = it.next().unwrap_or("").trim_end_matches('.');
                        let rname = it.next().unwrap_or("").trim_end_matches('.');
                        let rdomain = rname.split_once('.').map(|(_, r)| r).unwrap_or("");
                        if ns_ok(mname) || (!rdomain.is_empty() && self.seed_bound(rdomain)) {
                            add(Family::SharedDns, observed);
                        }
                    }
                    _ => {}
                }
            }
        }
        for f in self.index.under(FactKind::Nameserver, reg) {
            if let Fact::Nameserver(ns) = &f.rec.fact {
                if is_reg(&ns.domain) && ns.host.as_deref().is_some_and(|h| ns_ok(h.trim_end_matches('.'))) {
                    add(Family::SharedDns, true);
                }
            }
        }
        for f in self.index.under(FactKind::DomainInfo, reg) {
            if let Fact::DomainInfo(di) = &f.rec.fact {
                if is_reg(&di.dns_name) && di.forest.as_deref().is_some_and(|fo| self.seed_bound(fo) && !is_reg(fo)) {
                    add(Family::SharedDns, true);
                }
            }
        }
        for f in self.index.under(FactKind::Dc, reg) {
            if let Fact::Dc(dc) = &f.rec.fact {
                if is_reg(&dc.domain) && self.classify_ip(dc.ip).status == ScopeStatus::InScope {
                    add(Family::SharedDns, true);
                }
            }
        }
        if fams.is_empty() {
            Subsidiary::None
        } else if fams.len() >= 2 || fams.values().any(|o| *o) {
            Subsidiary::Pass(fams.keys().copied().collect())
        } else {
            Subsidiary::Lone(*fams.keys().next().unwrap_or(&Family::Registrant))
        }
    }

    // -----------------------------------------------------------------------------------------
    // Org identity growth
    // -----------------------------------------------------------------------------------------

    /// One growth step: everything seed-bound evidence in the index adds to `org`/`chain`.
    fn grow(&self) -> (OrgIdentity, OrgChain) {
        let mut org = self.org.clone();
        let mut chain = self.chain.clone();
        let chained = |ip: IpAddr| self.classify_ip(ip).status == ScopeStatus::InScope;
        for f in self.index.iter() {
            match &f.rec.fact {
                Fact::DnsRecord(d) if d.rtype == RType::Ptr => {
                    if reverse_ip(&d.name).is_some_and(chained) {
                        self.add_name(&mut org, &mut chain, &d.value, Src::Ptr);
                    }
                }
                Fact::Resolution(r) => {
                    if !chained(r.ip) {
                        continue;
                    }
                    match r.via {
                        ResolveVia::Observed(HostnameSource::Redirect) if !self.redirect_counts(&org, &r.name) => {}
                        ResolveVia::Observed(HostnameSource::Redirect | HostnameSource::Ntlm | HostnameSource::Ldap) => self.add_name(&mut org, &mut chain, &r.name, Src::NonSanName),
                        ResolveVia::TargetDns | ResolveVia::SystemDns => {
                            let ptr = matches!(self.index.find(FactKind::Hostname, &r.name.to_ascii_lowercase()).map(|h| &h.rec.fact), Some(Fact::Hostname(h)) if h.via.contains(&HostnameSource::Ptr));
                            if ptr {
                                self.add_name(&mut org, &mut chain, &r.name, Src::Ptr);
                            }
                        }
                        _ => {}
                    }
                }
                Fact::WebRoot(w) if chained(w.ip) => {
                    if let Some(host) = redirect_host(w).filter(|h| self.redirect_counts(&org, h)) {
                        self.add_name(&mut org, &mut chain, &host, Src::NonSanName);
                    }
                }
                Fact::NtlmInfo(x) if chained(x.ip) => {
                    self.add_name(&mut org, &mut chain, &x.dns_domain, Src::NonSanDomain);
                    self.add_name(&mut org, &mut chain, &x.dns_computer, Src::NonSanName);
                }
                Fact::Dc(x) if chained(x.ip) => self.add_name(&mut org, &mut chain, &x.domain, Src::NonSanDomain),
                // a shared/CDN or oversized cert says nothing about the org: neither its O= nor its names
                Fact::Cert(c) if c.served_by.iter().any(|(a, _)| chained(*a)) && self.cert_ok(c) => {
                    // a generic or placeholder O= (openssl's default on self-signed certs) is no evidence
                    if let Some(o) = c.org.as_deref().filter(|o| generic::is_evidence_org(o)) {
                        org.cert_orgs.insert(generic::org_key(o));
                    }
                    if crate::lane::derive::cert_binds(c, self.p.cfg.max_san_set) {
                        for n in c.sans.iter().chain(c.cn.iter()) {
                            self.add_name(&mut org, &mut chain, n.trim_start_matches("*."), Src::Cert);
                        }
                    }
                }
                Fact::Ownership(o) => {
                    let subj = o.subject.trim();
                    let chained_subject = match subj.parse::<IpAddr>() {
                        Ok(a) => chained(a),
                        Err(_) => org.binds(subj),
                    };
                    if chained_subject {
                        if let Some(name) = o.org.as_deref().filter(|n| generic::is_evidence_org(n)) {
                            org.rdap_orgs.insert(generic::org_key(name));
                        }
                        if subj.parse::<IpAddr>().is_ok() {
                            if let Some(a) = o.asn.filter(|a| !generic::is_generic_asn(*a)) {
                                org.asn_owners.insert(a);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        // subsidiaries that pass on their own evidence join the org before it joins registrable_domains;
        // with `Confirm` they wait for the operator
        if self.p.cfg.subsidiary_auto == SubsidiaryMode::Auto {
            for reg in self.candidate_domains() {
                if !org.registrable_domains.contains(&reg) && matches!(self.subsidiary(&reg), Subsidiary::Pass(_)) {
                    org.registrable_domains.insert(reg.clone());
                    chain.subsidiaries.insert(reg);
                }
            }
        }
        // a public domain that became seed-bound another way is no longer SAN-only
        let bound = org.registrable_domains.clone();
        chain.reported_san.retain(|d| !bound.contains(d));
        (org, chain)
    }

    /// Does a redirect to `name` say anything about the org? Anyone can redirect to somebody else's
    /// site, so another public domain counts only once the operator's DNS puts the name on the
    /// in-scope address that redirects to it ([`HostnameSource::Confirmed`]).
    fn redirect_counts(&self, org: &OrgIdentity, name: &str) -> bool {
        let Some(n) = canonical_name(name) else { return false };
        !is_public_name(&n)
            || registrable_domain(&n).is_some_and(|r| org.registrable_domains.contains(&r))
            || matches!(self.index.find(FactKind::Hostname, &n).map(|h| &h.rec.fact), Some(Fact::Hostname(h)) if h.via.contains(&HostnameSource::Confirmed))
    }

    /// Redirect targets of in-scope web roots that [`redirect_counts`](Self::redirect_counts) turns down:
    /// `(name, address that redirects to it)`.
    pub fn redirects_to_confirm(&self) -> BTreeSet<(String, IpAddr)> {
        let mut out = BTreeSet::new();
        for f in self.facts(FactKind::WebRoot) {
            let Fact::WebRoot(w) = &f.rec.fact else { continue };
            let Some(n) = redirect_host(w).and_then(|h| canonical_name(&h)) else { continue };
            if !self.redirect_counts(self.org, &n) && self.classify_ip(w.ip).status == ScopeStatus::InScope {
                out.insert((n, w.ip.to_canonical()));
            }
        }
        out
    }

    fn add_name(&self, org: &mut OrgIdentity, chain: &mut OrgChain, name: &str, src: Src) {
        let Some(n) = canonical_name(name) else { return };
        if !n.contains('.') || self.p.denylist.blocks(&n) || ranges::provider_of_name(&n).is_some() {
            return;
        }
        let Some(reg) = registrable_domain(&n) else { return };
        match src {
            Src::Cert if is_public_name(&n) => {
                if !org.registrable_domains.contains(&reg) {
                    chain.reported_san.insert(reg);
                }
            }
            Src::Cert | Src::Ptr => {
                org.registrable_domains.insert(reg);
            }
            Src::NonSanName => {
                org.registrable_domains.insert(reg);
                chain.exact_domains.extend(parent_domain(&n));
                chain.exact_domains.insert(n);
            }
            Src::NonSanDomain => {
                org.registrable_domains.insert(reg);
                chain.exact_domains.insert(n);
            }
        }
    }

    /// Registrable domains named anywhere in the index (subsidiary candidates).
    fn candidate_domains(&self) -> BTreeSet<String> {
        self.index.registrables().filter(|r| !self.p.denylist.blocks(r) && ranges::provider_of_name(r).is_none()).map(str::to_string).collect()
    }

    // -----------------------------------------------------------------------------------------
    // Endpoint check
    // -----------------------------------------------------------------------------------------

    /// IPs a name resolves to through DNS (where a resolution-form tool would connect).
    fn dns_ips(&self, name: &str) -> Vec<IpAddr> {
        let n = name.trim_end_matches('.').to_ascii_lowercase();
        self.index
            .of_subject(&Subject::Name(n))
            .into_iter()
            .filter_map(|f| match &f.rec.fact {
                Fact::Resolution(r) if matches!(r.via, ResolveVia::TargetDns | ResolveVia::SystemDns) => Some(r.ip.to_canonical()),
                _ => None,
            })
            .collect()
    }

    /// Every IP any resolution of `name` points at.
    fn resolution_ips(&self, name: &str) -> Vec<IpAddr> {
        let n = name.trim_end_matches('.').to_ascii_lowercase();
        self.index
            .of_subject(&Subject::Name(n))
            .into_iter()
            .filter_map(|f| match &f.rec.fact {
                Fact::Resolution(r) => Some(r.ip.to_canonical()),
                _ => None,
            })
            .collect()
    }

    /// The IPs a lane connects to for one fact. `resolves_name`: the tool is handed the name and
    /// resolves it itself, so the name's DNS answers count too.
    pub fn fact_ips(&self, fact: &Fact, resolves_name: bool) -> Vec<IpAddr> {
        let with_dns = |mut v: Vec<IpAddr>, name: Option<&str>| {
            if resolves_name {
                if let Some(n) = name {
                    v.extend(self.dns_ips(n));
                }
            }
            v
        };
        match fact {
            Fact::WebRoot(w) => with_dns(vec![w.ip.to_canonical()], w.hostname.as_deref()),
            Fact::Vhost(v) => with_dns(vec![v.ip.to_canonical()], Some(&v.hostname)),
            Fact::Resolution(r) => with_dns(vec![r.ip.to_canonical()], Some(&r.name)),
            Fact::Nameserver(n) => vec![n.ip.to_canonical()],
            Fact::Cert(c) => c.served_by.iter().map(|(a, _)| a.to_canonical()).collect(),
            other => match other.subject() {
                Subject::Ip(ip) => vec![ip],
                Subject::Name(n) | Subject::Domain(n) => self.resolution_ips(&n),
                Subject::Cert(_) => Vec::new(),
            },
        }
    }

    /// The IPs per `target` kind.
    pub fn endpoint_ips(&self, q: &EndpointQuery<'_>) -> Result<Vec<IpAddr>, String> {
        let (trigger, bound, resolvers, resolves_name) = (q.trigger, q.bound, q.resolvers, q.resolves_name);
        let mut ips: Vec<IpAddr> = match q.target {
            TargetKind::None => return Ok(Vec::new()),
            TargetKind::Host => self.fact_ips(trigger, false),
            TargetKind::WebRoot | TargetKind::Name => self.fact_ips(trigger, resolves_name),
            TargetKind::Dns => {
                if resolvers.is_empty() {
                    return Err("no in-scope resolver".into());
                }
                resolvers.iter().map(|a| a.to_canonical()).collect()
            }
            TargetKind::Bound(b) => {
                let facts: Vec<&Fact> = bound.iter().filter(|(n, _)| n == b).map(|(_, f)| f).collect();
                if facts.is_empty() {
                    return Err(format!("nothing bound to `{}`", b));
                }
                facts.into_iter().flat_map(|f| self.fact_ips(f, resolves_name)).collect()
            }
        };
        ips.sort();
        ips.dedup();
        if ips.is_empty() {
            return Err(format!("no known IP for {}", trigger.subject()));
        }
        Ok(ips)
    }

    /// Every IP must be InScope, or an approved ThirdParty for `scope = approved_third_party`.
    pub fn check_ips(&self, ips: &[IpAddr], req: ScopeReq) -> EndpointVerdict {
        let failing: Vec<(IpAddr, ScopeDecision)> = ips
            .iter()
            .map(|ip| (ip.to_canonical(), self.classify_ip(*ip)))
            .filter(|(_, d)| {
                let tp_ok = req == ScopeReq::ApprovedThirdParty && d.status == ScopeStatus::ThirdParty && d.reason.starts_with(APPROVED);
                d.status != ScopeStatus::InScope && !tp_ok
            })
            .collect();
        if failing.is_empty() {
            EndpointVerdict::Admit { ips: ips.to_vec() }
        } else {
            EndpointVerdict::Park { failing }
        }
    }

    /// `endpoint_ips` then `check_ips`.
    pub fn endpoint(&self, q: &EndpointQuery<'_>) -> EndpointVerdict {
        match self.endpoint_ips(q) {
            Ok(ips) if ips.is_empty() => EndpointVerdict::Admit { ips },
            Ok(ips) => self.check_ips(&ips, q.req),
            Err(reason) => EndpointVerdict::NoEndpoint { reason },
        }
    }
}

/// The org identity grown from the seed identity to a fixpoint over the index. Operator names and
/// approved domains are seed evidence; everything else must chain back to them.
pub fn derive_org(p: Parts<'_>, base: &OrgIdentity, index: &FactIndex) -> (OrgIdentity, OrgChain) {
    let mut org = base.clone();
    let mut chain = OrgChain::default();
    {
        let ctx = Ctx::new(p, base, &chain, index);
        let mut o = org.clone();
        let mut c = OrgChain::default();
        for f in index.iter() {
            match &f.rec.fact {
                Fact::Hostname(h) if h.via.contains(&HostnameSource::Operator) => ctx.add_name(&mut o, &mut c, &h.fqdn, Src::NonSanName),
                Fact::Resolution(r) if r.via == ResolveVia::Operator => ctx.add_name(&mut o, &mut c, &r.name, Src::NonSanName),
                _ => {}
            }
        }
        for s in &p.approvals.approved {
            if let Subject::Domain(d) = s {
                if let Some(reg) = registrable_domain(d) {
                    o.registrable_domains.insert(reg);
                }
            }
        }
        for d in base.registrable_domains.iter() {
            c.exact_domains.insert(d.clone());
        }
        org = o;
        chain = c;
    }
    for _ in 0..32 {
        let (o, c) = Ctx::new(p, &org, &chain, index).grow();
        if o == org && c == chain {
            break;
        }
        org = o;
        chain = c;
    }
    (org, chain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names() {
        assert_eq!(reverse_ip("10.77.30.172.in-addr.arpa"), Some("172.30.77.10".parse().unwrap()));
        assert_eq!(reverse_ip("10.77.30.172.in-addr.arpa."), Some("172.30.77.10".parse().unwrap()));
        assert_eq!(reverse_ip("b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.ip6.arpa"), Some("4321:0:1:2:3:4:567:89ab".parse().unwrap()));
        assert_eq!(reverse_ip("box.htb"), None);
        assert_eq!(reverse_ip("1.2.3.in-addr.arpa"), None);
    }

    #[test]
    fn special_and_private() {
        for a in ["127.0.0.1", "0.0.0.0", "169.254.1.1", "224.0.0.251", "255.255.255.255", "::1", "::", "fe80::1", "ff02::1", "0.1.2.3"] {
            assert!(is_special(a.parse().unwrap()), "{}", a);
        }
        for a in ["10.129.100.177", "172.30.77.10", "8.8.8.8", "2001:db8::1"] {
            assert!(!is_special(a.parse().unwrap()), "{}", a);
        }
        for a in ["10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "fd00::1"] {
            assert!(is_private(a.parse().unwrap()), "{}", a);
        }
        for a in ["8.8.8.8", "100.128.0.1", "2001:db8::1"] {
            assert!(!is_private(a.parse().unwrap()), "{}", a);
        }
    }

    #[test]
    fn entries_cover_names() {
        let d = ScopeEntry::Domain("corp.com".into());
        let w = ScopeEntry::Wildcard("*.corp.com".into());
        assert!(d.covers_name("corp.com") && d.covers_name("a.b.corp.com") && !d.covers_name("xcorp.com"));
        assert!(!w.covers_name("corp.com") && w.covers_name("www.corp.com"));
        assert!(ScopeEntry::Cidr("10.0.0.0/8".parse().unwrap()).contains_ip("::ffff:10.1.2.3".parse().unwrap()));
    }
}

/// Scenarios covering every decision step, the worked examples, the lab layout, subsidiaries,
/// downgrades and the endpoint check.
#[cfg(test)]
mod scenarios {
    use super::*;
    use crate::fact::model::*;
    use crate::fact::{Provenance, StoreHandle};
    use crate::scope::operator_env::Iface;
    use crate::scope::{downgrade_requests, ScopeEngine, ScopeSources};

    // ---- fixtures ---------------------------------------------------------------------------

    struct World {
        idx: FactIndex,
        next: i64,
    }

    impl World {
        fn new() -> World {
            World { idx: FactIndex::new(), next: 1 }
        }
        fn add_c(&mut self, fact: Fact, confidence: Confidence) -> i64 {
            let id = self.next;
            self.next += 1;
            let rec = crate::fact::FactRecord { fact, prov: Provenance::default(), confidence, depth: 0, scope: ScopeStatus::PendingApproval };
            self.idx.insert(StoredFact { id, eng: 1, rec, scope_reason: String::new(), first_seen: 1, last_seen: 1 });
            id
        }
        fn add(&mut self, fact: Fact) -> i64 {
            self.add_c(fact, Confidence::Observed)
        }
        fn fact(&self, id: i64) -> Fact {
            self.idx.get(id).unwrap().rec.fact.clone()
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }
    fn host(a: &str) -> Fact {
        Fact::Host(Host { ip: ip(a), provider: None, cdn: false })
    }
    fn res(name: &str, a: &str, via: ResolveVia) -> Fact {
        Fact::Resolution(Resolution { name: name.into(), ip: ip(a), via })
    }
    fn hn(fqdn: &str, via: &[HostnameSource]) -> Fact {
        Fact::Hostname(Hostname { fqdn: fqdn.into(), via: via.iter().copied().collect() })
    }
    fn domain(name: &str) -> Fact {
        Fact::Domain(Domain { name: name.into(), kind: DomainKind::Internal })
    }
    fn dns(name: &str, rtype: RType, value: &str) -> Fact {
        Fact::DnsRecord(DnsRecord { name: name.into(), rtype, value: value.into() })
    }
    fn ns(d: &str, a: &str, h: Option<&str>) -> Fact {
        Fact::Nameserver(Nameserver { domain: d.into(), ip: ip(a), host: h.map(str::to_string) })
    }
    fn own(subject: &str, source: OwnSource, org: Option<&str>, asn: Option<u32>) -> Fact {
        Fact::Ownership(Ownership { subject: subject.into(), source, org: org.map(str::to_string), asn, netblock: None })
    }
    fn cert(sha: &str, served: &[&str], cn: &str, sans: &[&str], org: Option<&str>, self_signed: bool) -> Fact {
        Fact::Cert(Cert {
            sha256: sha.into(),
            served_by: served.iter().map(|a| (ip(a), 443)).collect(),
            cn: Some(cn.into()),
            sans: sans.iter().map(|s| s.to_string()).collect(),
            org: org.map(str::to_string),
            issuer: Some("Some CA".into()),
            not_after: None,
            self_signed,
        })
    }
    fn dc(a: &str, d: &str) -> Fact {
        Fact::Dc(Dc { ip: ip(a), domain: d.into(), roles: BTreeSet::from(["ldap".to_string()]), srv_evidence: BTreeSet::from([format!("_ldap._tcp.{}", d)]) })
    }
    fn webroot(base: &str, a: &str, hostname: Option<&str>) -> Fact {
        Fact::WebRoot(WebRoot { base_url: base.into(), ip: ip(a), port: 80, hostname: hostname.map(str::to_string), status: Some(200), title: None, page: None, redirect_target: None, reach: Reach::Direct })
    }

    /// A small fixture range set (the real snapshot is tested in `ranges`).
    fn fixture_ranges() -> RangeSet {
        RangeSet::parse("aws 3.0.0.0/9\naws 205.251.192.0/21\ncloudflare 104.16.0.0/13\nazure 20.33.0.0/16\ngcp 34.64.0.0/10\n").unwrap()
    }

    fn engine(cfg: ScopeConfig, env: OperatorEnv, org: OrgIdentity) -> ScopeEngine {
        ScopeEngine::new(cfg, env, org).with_ranges(fixture_ranges())
    }

    fn scope(entries: &[&str]) -> ScopeConfig {
        ScopeConfig::from_cli(&entries.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &[]).unwrap()
    }

    /// The Kali VM: eth0 (NAT), docker bridges incl. the lab bridge, tun0 on HTB.
    fn kali_ifaces() -> Vec<Iface> {
        vec![
            Iface { name: "lo".into(), addrs: vec![(ip("127.0.0.1"), 8)], broadcast: vec![] },
            Iface { name: "eth0".into(), addrs: vec![(ip("10.0.2.15"), 24)], broadcast: vec![ip("10.0.2.255")] },
            Iface { name: "br-lab18".into(), addrs: vec![(ip("172.18.0.1"), 16)], broadcast: vec![ip("172.18.255.255")] },
            Iface { name: "br-lab".into(), addrs: vec![(ip("172.30.76.1"), 22)], broadcast: vec![ip("172.30.79.255")] },
            Iface { name: "tun0".into(), addrs: vec![(ip("10.10.14.200"), 23), (ip("dead:beef:2::1030"), 64)], broadcast: vec![ip("10.10.15.255")] },
        ]
    }

    fn kali_env(seed: &str, dev: &str) -> OperatorEnv {
        let resolv = crate::scope::operator_env::ResolvConf { domains: BTreeSet::from(["home.arpa".to_string()]), nameservers: vec![ip("10.44.0.4")] };
        OperatorEnv::from_parts(&kali_ifaces(), Some(dev), ip(seed), &resolv)
    }

    fn st(e: &ScopeEngine, w: &World, id: i64) -> ScopeDecision {
        e.classify_fact(&w.fact(id), &w.idx)
    }

    fn ipd(e: &ScopeEngine, w: &World, a: &str) -> ScopeDecision {
        e.classify_ip(ip(a), &w.idx)
    }

    fn named(e: &ScopeEngine, w: &World, n: &str) -> ScopeDecision {
        e.classify_name(n, &w.idx)
    }

    fn is(d: &ScopeDecision, status: ScopeStatus, reason: &str) -> bool {
        d.status == status && d.reason.starts_with(reason)
    }

    macro_rules! assert_scope {
        ($d:expr, $status:ident, $reason:expr) => {{
            let d = $d;
            assert!(is(&d, ScopeStatus::$status, $reason), "expected {:?}/{}…, got {:?}", ScopeStatus::$status, $reason, d);
        }};
    }

    /// The seed's web root redirects to `to`, and the public records then name `203.0.113.50` for it.
    fn redirected_world(to: &str, domain: &str) -> World {
        let mut w = World::new();
        w.add(host("198.51.100.10"));
        let mut r = webroot("http://198.51.100.10", "198.51.100.10", None);
        if let Fact::WebRoot(x) = &mut r {
            x.redirect_target = Some(format!("https://{}/", to));
        }
        w.add(r);
        w.add(res(to, "203.0.113.50", ResolveVia::SystemDns));
        w.add(own(domain, OwnSource::Rdap, Some("Other Bank A/S"), None));
        w.add(own("203.0.113.50", OwnSource::Rdap, Some("Other Bank A/S"), None));
        w.add(own("203.0.113.99", OwnSource::Rdap, Some("Other Bank A/S"), None));
        w
    }

    /// Anyone can redirect to somebody else's site: it says nothing about who owns that site.
    #[test]
    fn a_redirect_does_not_pull_another_company_into_scope() {
        let org = || OrgIdentity { seed_ips: BTreeSet::from([ip("198.51.100.10")]), ..OrgIdentity::default() };
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), org());
        let mut w = redirected_world("www.other-bank.com", "other-bank.com");
        e.refresh_org(&w.idx);
        for n in ["other-bank.com", "www.other-bank.com", "mail.other-bank.com"] {
            assert_ne!(named(&e, &w, n).status, ScopeStatus::InScope, "{}", n);
        }
        for a in ["203.0.113.50", "203.0.113.99"] {
            assert_ne!(ipd(&e, &w, a).status, ScopeStatus::InScope, "{}", a);
        }
        assert_eq!(e.ctx(&w.idx).redirects_to_confirm(), BTreeSet::from([("www.other-bank.com".to_string(), ip("198.51.100.10"))]));
        // the operator's DNS puts the name on the seed: it is the seed's own name after all
        w.add(hn("www.other-bank.com", &[HostnameSource::Redirect, HostnameSource::Confirmed]));
        e.refresh_org(&w.idx);
        assert_scope!(named(&e, &w, "mail.other-bank.com"), InScope, "org_domain");
        assert!(e.ctx(&w.idx).redirects_to_confirm().is_empty());
        // a lab name can only be the target's own
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), org());
        let w = redirected_world("www.box.htb", "box.htb");
        e.refresh_org(&w.idx);
        assert_scope!(named(&e, &w, "mail.box.htb"), InScope, "org_domain");
        // and a redirect inside the domain the operator typed needs no lookup
        let org = OrgIdentity { registrable_domains: BTreeSet::from(["other-bank.com".to_string()]), ..org() };
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), org);
        let w = redirected_world("www.other-bank.com", "other-bank.com");
        e.refresh_org(&w.idx);
        assert!(e.ctx(&w.idx).redirects_to_confirm().is_empty());
    }

    // ---- IP steps ---------------------------------------------------------------------------

    #[test]
    fn every_ip_step() {
        let env = OperatorEnv {
            own_addrs: BTreeSet::from([ip("192.168.10.50")]),
            attached_nets: vec![net("192.168.10.0/24")],
            vpn_client_pools: vec![net("10.10.14.0/23")],
            resolver_domains: BTreeSet::new(),
        };
        let mut cfg = ScopeConfig::default();
        cfg.exclude.push(ScopeEntry::parse("10.129.0.66").unwrap());
        cfg.operator_nets.push(net("10.99.0.0/16"));
        let mut w = World::new();
        w.add(hn("files.box.htb", &[HostnameSource::Axfr]));
        w.add(res("files.box.htb", "10.129.0.20", ResolveVia::TargetDns));
        w.add(res("gone.box.htb", "10.129.0.66", ResolveVia::TargetDns));
        w.add(res("dc.box.htb", "192.168.10.2", ResolveVia::TargetDns));
        w.add(own("203.0.113.7", OwnSource::Rdap, Some("Box Corp"), None));
        w.add(own("box.htb", OwnSource::Rdap, Some("Box Corp"), None));
        w.add(Fact::Host(Host { ip: ip("198.51.100.9"), provider: None, cdn: true }));
        let org = OrgIdentity { seed_ips: BTreeSet::from([ip("10.129.0.10")]), registrable_domains: BTreeSet::from(["box.htb".to_string()]), ..OrgIdentity::default() };
        let mut e = engine(cfg.clone(), env.clone(), org.clone());
        e.refresh_org(&w.idx);
        // 1 exclude, even though it is also chained
        assert_scope!(ipd(&e, &w, "10.129.0.66"), OutOfScope, "excluded");
        // 2 never touchable: own, VPN pool, operator_nets, special, directed broadcast
        for a in ["192.168.10.50", "10.10.14.37", "10.99.1.1", "127.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "192.168.10.255", "fe80::1"] {
            assert_scope!(ipd(&e, &w, a), OutOfScope, "operator_or_special");
        }
        // 4 the seed
        assert_scope!(ipd(&e, &w, "10.129.0.10"), InScope, "seed");
        // 5 attached: linked → per-host approval, unlinked → out
        assert_scope!(ipd(&e, &w, "192.168.10.2"), PendingApproval, "operator_network_linked");
        assert_scope!(ipd(&e, &w, "192.168.10.30"), OutOfScope, "operator_network");
        // 6 provider range and a -cdn flag
        assert_scope!(ipd(&e, &w, "104.16.1.1"), ThirdParty, "provider:cloudflare");
        assert_scope!(ipd(&e, &w, "198.51.100.9"), ThirdParty, "provider:cdn");
        // 7 seed-chained: a private IP named by a seed-bound name; a public IP by its RDAP org
        assert_scope!(ipd(&e, &w, "10.129.0.20"), InScope, "seed_chain:dns:files.box.htb");
        assert_scope!(ipd(&e, &w, "203.0.113.7"), InScope, "seed_chain:rdap");
        // 8 nothing links it
        assert_scope!(ipd(&e, &w, "10.129.0.99"), PendingApproval, "unlinked");
        assert_scope!(ipd(&e, &w, "203.0.113.8"), PendingApproval, "unlinked");
        // 3 explicit beats attached and provider, never step 2
        let mut cfg3 = cfg.clone();
        cfg3.entries = vec![ScopeEntry::parse("192.168.10.0/24").unwrap(), ScopeEntry::parse("104.16.0.0/24").unwrap(), ScopeEntry::parse("10.10.14.0/23").unwrap()];
        let e3 = engine(cfg3, env, org);
        assert_scope!(ipd(&e3, &w, "192.168.10.30"), InScope, "explicit");
        assert_scope!(ipd(&e3, &w, "104.16.0.5"), InScope, "explicit");
        assert_scope!(ipd(&e3, &w, "192.168.10.50"), OutOfScope, "operator_or_special");
        assert_scope!(ipd(&e3, &w, "10.10.14.37"), OutOfScope, "operator_or_special");
        // with explicit entries, step 7 no longer applies (whole-org only with an empty scope)
        assert_scope!(ipd(&e3, &w, "203.0.113.7"), PendingApproval, "unlinked");
    }

    // ---- name steps -------------------------------------------------------------------------

    #[test]
    fn every_name_step() {
        let mut w = World::new();
        let box_ip = "10.129.100.177";
        w.add(host(box_ip));
        w.add(hn("www.box.htb", &[HostnameSource::Redirect]));
        w.add(res("www.box.htb", box_ip, ResolveVia::Observed(HostnameSource::Redirect)));
        w.add(hn("evil-cdn.example.org", &[HostnameSource::Body]));
        w.add(hn("partner.example.net", &[HostnameSource::Body, HostnameSource::DnsAnswer]));
        let org = OrgIdentity::for_ip(ip(box_ip));
        let mut cfg = ScopeConfig::default();
        cfg.exclude.push(ScopeEntry::parse("*.secret.box.htb").unwrap());
        let mut e = engine(cfg, OperatorEnv::default(), org);
        e.refresh_org(&w.idx);
        assert!(e.org().registrable_domains.contains("box.htb"), "the redirect from the seed binds box.htb");
        // 1
        assert_scope!(named(&e, &w, "a.secret.box.htb"), OutOfScope, "excluded");
        // 3
        assert_scope!(named(&e, &w, "gist.github.com"), OutOfScope, "denylist");
        // 4
        assert_scope!(named(&e, &w, "client.azurewebsites.net"), ThirdParty, "provider:azure");
        assert_scope!(named(&e, &w, "ns-123.awsdns-45.com"), ThirdParty, "provider:aws");
        // 5a
        assert_scope!(named(&e, &w, "dev.box.htb"), InScope, "org_domain");
        // 6a link-only, 6b anything else
        assert_scope!(named(&e, &w, "evil-cdn.example.org"), OutOfScope, "external_reference");
        assert_scope!(named(&e, &w, "partner.example.net"), PendingApproval, "unlinked");
        assert_scope!(named(&e, &w, "nobody.example.net"), PendingApproval, "unlinked");
        // 2: an explicit entry wins for testing, even on the denylist
        let e2 = engine(scope(&["github.com"]), OperatorEnv::default(), OrgIdentity::default());
        assert_scope!(named(&e2, &w, "gist.github.com"), InScope, "explicit");
        // 5c under explicit scope: observed on an InScope IP
        let e3 = engine(scope(&["10.129.100.177/32"]), OperatorEnv::default(), OrgIdentity::for_ip(ip(box_ip)));
        assert_scope!(named(&e3, &w, "www.box.htb"), InScope, "observed_on:10.129.100.177");
        assert_scope!(named(&e3, &w, "dev.box.htb"), PendingApproval, "unlinked");
    }

    #[test]
    fn resolution_scope_is_the_weaker_side() {
        let mut w = World::new();
        let r_in = w.add(res("www.box.htb", "10.129.100.177", ResolveVia::Observed(HostnameSource::Redirect)));
        let r_cdn = w.add(res("assets.box.htb", "104.16.5.5", ResolveVia::TargetDns));
        let r_pend = w.add(res("www.box.htb", "10.129.9.9", ResolveVia::TargetDns));
        let r_out = w.add(res("www.box.htb", "10.10.14.37", ResolveVia::TargetDns));
        let env = OperatorEnv { vpn_client_pools: vec![net("10.10.14.0/23")], ..OperatorEnv::default() };
        let e = engine(scope(&["10.129.100.177/32"]), env, OrgIdentity::for_ip(ip("10.129.100.177")));
        assert_scope!(st(&e, &w, r_in), InScope, "observed_on");
        assert_scope!(st(&e, &w, r_cdn), ThirdParty, "provider:cloudflare");
        assert_scope!(st(&e, &w, r_pend), PendingApproval, "unlinked");
        assert_scope!(st(&e, &w, r_out), OutOfScope, "operator_or_special");
        // a Vhost and a name-based WebRoot take their pair's scope
        let v = w.add(Fact::Vhost(Vhost { ip: ip("10.129.9.9"), port: 80, hostname: "www.box.htb".into() }));
        assert_scope!(st(&e, &w, v), PendingApproval, "unlinked");
        let wr = w.add(webroot("http://www.box.htb:80", "10.129.100.177", Some("www.box.htb")));
        assert_scope!(st(&e, &w, wr), InScope, "observed_on");
    }

    // ---- worked examples ----------------------------------------

    #[test]
    fn worked_example_htb_slash_32() {
        let seed = "10.129.100.177";
        let env = kali_env(seed, "tun0");
        assert!(env.vpn_client_pools.contains(&net("10.10.14.0/23")), "tun0 is a client pool for an HTB seed");
        let mut w = World::new();
        let h = w.add(host(seed));
        // box.htb from its redirect, NTLM and cert
        let hb = w.add(hn("box.htb", &[HostnameSource::Redirect, HostnameSource::CertSan]));
        let rb = w.add(res("box.htb", seed, ResolveVia::Observed(HostnameSource::Redirect)));
        w.add(cert("aa11", &[seed], "box.htb", &["box.htb", "dc01.box.htb"], Some("Internet Widgits Pty Ltd"), true));
        let rdc = w.add(res("dc01.box.htb", seed, ResolveVia::Observed(HostnameSource::CertSan)));
        let db = w.add(domain("box.htb"));
        // another lab IP the box's AD names; a player in the AD DNS; me
        let other = w.add(res("ws01.box.htb", "10.129.100.180", ResolveVia::TargetDns));
        let player = w.add(res("hacker.box.htb", "10.10.14.37", ResolveVia::TargetDns));
        let mut e = engine(scope(&["10.129.100.177/32"]), env, OrgIdentity::for_ip(ip(seed)));
        e.refresh_org(&w.idx);
        assert_scope!(st(&e, &w, h), InScope, "explicit");
        assert_scope!(st(&e, &w, hb), InScope, "observed_on:10.129.100.177");
        assert_scope!(st(&e, &w, rb), InScope, "observed_on");
        assert_scope!(st(&e, &w, rdc), InScope, "observed_on");
        assert_scope!(st(&e, &w, db), InScope, "observed_on:10.129.100.177");
        assert_scope!(st(&e, &w, other), PendingApproval, "unlinked");
        assert_scope!(ipd(&e, &w, "10.129.100.180"), PendingApproval, "unlinked");
        assert_scope!(st(&e, &w, player), OutOfScope, "operator_or_special");
        assert_scope!(ipd(&e, &w, "10.10.14.200"), OutOfScope, "operator_or_special");
        // tun0's peers stay out even under an explicit CIDR that covers them
        let e2 = engine(scope(&["10.129.100.177/32", "10.10.14.0/23", "10.10.16.0/20"]), kali_env(seed, "tun0"), OrgIdentity::for_ip(ip(seed)));
        assert_scope!(ipd(&e2, &w, "10.10.14.37"), OutOfScope, "operator_or_special");
        assert_scope!(ipd(&e2, &w, "10.10.17.5"), OutOfScope, "operator_or_special");
        // hosts: box.htb is seed-bound, InScope with its IP, and the rule-4 pair is in the policy
        let p = e.hosts_policy(&w.idx);
        assert!(p.registrable_domains.contains("box.htb"));
        assert!(p.in_scope.contains(&("box.htb".to_string(), ip(seed))));
        assert!(!p.in_scope.contains(&("ws01.box.htb".to_string(), ip("10.129.100.180"))));
        assert!(p.resolver_domains.contains("home.arpa"));
    }

    #[test]
    fn worked_example_lab_bridge() {
        let seed = "172.18.0.10";
        let env = kali_env(seed, "br-lab18");
        assert!(env.attached_nets.contains(&net("172.18.0.0/16")));
        let mut w = World::new();
        w.add(dns("10.0.18.172.in-addr.arpa", RType::Ptr, "ns1.corp.lab"));
        let linked = w.add(res("files.corp.lab", "172.18.0.20", ResolveVia::TargetDns));
        // with --scope 172.18.0.0/16: every lab IP by step 3, although the network is attached
        let e = engine(scope(&["172.18.0.0/16"]), env.clone(), OrgIdentity::for_ip(ip(seed)));
        for a in ["172.18.0.10", "172.18.0.20", "172.18.0.99"] {
            assert_scope!(ipd(&e, &w, a), InScope, "explicit");
        }
        assert_scope!(ipd(&e, &w, "172.18.0.1"), OutOfScope, "operator_or_special");
        // with no --scope: the seed by step 4; a lab IP the seed points to is a per-host approval
        let mut e = engine(ScopeConfig::default(), env.clone(), OrgIdentity::for_ip(ip(seed)));
        e.refresh_org(&w.idx);
        assert!(e.org().registrable_domains.contains("corp.lab"), "the seed's PTR binds corp.lab");
        assert_scope!(ipd(&e, &w, seed), InScope, "seed");
        assert_scope!(ipd(&e, &w, "172.18.0.20"), PendingApproval, "operator_network_linked");
        assert_eq!(approval_kind(FactKind::Host, &ipd(&e, &w, "172.18.0.20")), Some(ApprovalKind::ScopeUnlinked));
        assert_scope!(ipd(&e, &w, "172.18.0.99"), OutOfScope, "operator_network");
        assert_eq!(approval_kind(FactKind::Host, &ipd(&e, &w, "172.18.0.99")), None);
        assert_scope!(ipd(&e, &w, "172.18.0.1"), OutOfScope, "operator_or_special");
        // the Resolution is pending with its IP: no hosts entry, no name-based lanes
        assert_scope!(st(&e, &w, linked), PendingApproval, "operator_network_linked");
        // one key press approves that one host
        e.approve(Subject::Ip(ip("172.18.0.20")));
        assert_scope!(ipd(&e, &w, "172.18.0.20"), InScope, "approved");
        assert_scope!(ipd(&e, &w, "172.18.0.99"), OutOfScope, "operator_network");
    }

    #[test]
    fn worked_example_same_lan_internal_pentest() {
        // a laptop on the client LAN: 192.168.10.50 on eth0
        let ifs = vec![Iface { name: "eth0".into(), addrs: vec![(ip("192.168.10.50"), 24)], broadcast: vec![ip("192.168.10.255")] }];
        let seed = "192.168.10.5";
        let env = OperatorEnv::from_parts(&ifs, Some("eth0"), ip(seed), &Default::default());
        let mut w = World::new();
        // the seed's LDAP names the DC and the file server; .30 is just on the LAN
        w.add(Fact::NtlmInfo(NtlmInfo { ip: ip(seed), port: 445, netbios_domain: "CLIENT".into(), dns_domain: "client.local".into(), dns_computer: "app01.client.local".into(), os_build: "".into() }));
        w.add(dc("192.168.10.2", "client.local"));
        w.add(hn("fs01.client.local", &[HostnameSource::Ldap]));
        w.add(res("fs01.client.local", "192.168.10.20", ResolveVia::TargetDns));
        // --scope 192.168.10.0/24: the LAN is testable, the laptop is not
        let e = engine(scope(&["192.168.10.0/24"]), env.clone(), OrgIdentity::for_ip(ip(seed)));
        assert_scope!(ipd(&e, &w, "192.168.10.30"), InScope, "explicit");
        assert_scope!(ipd(&e, &w, "192.168.10.50"), OutOfScope, "operator_or_special");
        // empty scope: the DC (.2) and file server (.20) are one-key per-host approvals
        let mut e = engine(ScopeConfig::default(), env.clone(), OrgIdentity::for_ip(ip(seed)));
        e.refresh_org(&w.idx);
        assert!(e.org().registrable_domains.contains("client.local"));
        assert!(e.chain().exact_domains.contains("client.local"), "NTLM is a non-SAN source");
        for a in ["192.168.10.2", "192.168.10.20"] {
            let d = ipd(&e, &w, a);
            assert_scope!(d.clone(), PendingApproval, "operator_network_linked");
            assert_eq!(approval_kind(FactKind::Host, &d), Some(ApprovalKind::ScopeUnlinked));
        }
        assert_scope!(ipd(&e, &w, "192.168.10.30"), OutOfScope, "operator_network");
        assert_scope!(ipd(&e, &w, "192.168.10.50"), OutOfScope, "operator_or_special");
        // `beskar scope add 192.168.10.0/24 --engagement 7` mid-hunt, then a reload
        let dir = tempfile::tempdir().unwrap();
        let mut f = crate::scope::ScopeFile::default();
        f.add_scope(&ScopeEntry::parse("192.168.10.0/24").unwrap());
        f.save(&ScopeSources::engagement_file(dir.path(), 7)).unwrap();
        let src = ScopeSources { cli: ScopeConfig::default(), scope_file: None, config_dir: dir.path().to_path_buf(), eng: 7 };
        let cfg = src.effective(Some(e.config())).unwrap();
        let changes = e.reload(cfg, env, &w.idx);
        assert!(!changes.is_empty());
        assert_scope!(ipd(&e, &w, "192.168.10.30"), InScope, "explicit");
        assert_scope!(ipd(&e, &w, "192.168.10.50"), OutOfScope, "operator_or_special");
    }

    #[test]
    fn s8_tunnel_subnets() {
        // a seed inside the tunnel subnet: an attached network; an explicit entry covers it
        let ifs = vec![Iface { name: "tun0".into(), addrs: vec![(ip("10.8.0.6"), 24)], broadcast: vec![] }];
        let inside = OperatorEnv::from_parts(&ifs, Some("tun0"), ip("10.8.0.20"), &Default::default());
        let w = World::new();
        let e = engine(ScopeConfig::default(), inside.clone(), OrgIdentity::for_ip(ip("10.8.0.20")));
        assert_scope!(ipd(&e, &w, "10.8.0.30"), OutOfScope, "operator_network");
        let e = engine(scope(&["10.8.0.0/24"]), inside, OrgIdentity::for_ip(ip("10.8.0.20")));
        assert_scope!(ipd(&e, &w, "10.8.0.30"), InScope, "explicit");
        assert_scope!(ipd(&e, &w, "10.8.0.6"), OutOfScope, "operator_or_special");
        // a seed outside it, routed through it: a client pool that nothing overrides
        let outside = OperatorEnv::from_parts(&ifs, Some("tun0"), ip("10.20.0.5"), &Default::default());
        let e = engine(scope(&["10.8.0.0/24", "10.20.0.0/24"]), outside, OrgIdentity::for_ip(ip("10.20.0.5")));
        assert_scope!(ipd(&e, &w, "10.8.0.30"), OutOfScope, "operator_or_special");
        assert_scope!(ipd(&e, &w, "10.20.0.6"), InScope, "explicit");
    }

    // ---- the lab: 172.30.76.0/22, seed 172.30.77.10 ------------

    /// The lab's facts as a correct hunt would record them.
    fn lab_world() -> World {
        let s = "172.30.77.10";
        let mut w = World::new();
        w.add(host(s));
        // seed: PTR, redirect, cert (self-signed, 4 SANs, O=Forge Industries Group)
        w.add(dns("10.77.30.172.in-addr.arpa", RType::Ptr, "gw.forge.lab"));
        w.add(hn("gw.forge.lab", &[HostnameSource::Ptr]));
        w.add(hn("www.forge.lab", &[HostnameSource::Redirect]));
        w.add(res("www.forge.lab", s, ResolveVia::Observed(HostnameSource::Redirect)));
        w.add(cert("c10", &[s], "www.forge.lab", &["www.forge.lab", "forge.lab", "gw.forge.lab", "intranet.forge.lab"], Some("Forge Industries Group"), true));
        w.add(hn("intranet.forge.lab", &[HostnameSource::CertSan]));
        w.add(res("intranet.forge.lab", s, ResolveVia::Observed(HostnameSource::CertSan)));
        w.add(hn("api-dev.forge.lab", &[HostnameSource::Js]));
        w.add(res("api-dev.forge.lab", s, ResolveVia::Observed(HostnameSource::Js)));
        w.add(domain("forge.lab"));
        // AXFR of forge.lab at the seed
        for (n, a) in [("ns1", "172.30.77.10"), ("files", "172.30.77.20"), ("ftp", "172.30.77.30"), ("cache", "172.30.77.50"), ("dir", "172.30.77.60")] {
            let fq = format!("{}.forge.lab", n);
            w.add(hn(&fq, &[HostnameSource::Axfr]));
            w.add(res(&fq, a, ResolveVia::TargetDns));
        }
        w.add(dns("assets.forge.lab", RType::Cname, "edge-12.fastedge-cdn.lab"));
        w.add(hn("assets.forge.lab", &[HostnameSource::Axfr]));
        w.add(res("assets.forge.lab", "172.30.79.10", ResolveVia::TargetDns));
        w.add(hn("edge-12.fastedge-cdn.lab", &[HostnameSource::DnsAnswer, HostnameSource::Body]));
        w.add(res("edge-12.fastedge-cdn.lab", "172.30.79.10", ResolveVia::TargetDns));
        w.add(dns("forge.lab", RType::Mx, "mx.mailguard-saas.lab"));
        w.add(hn("mx.mailguard-saas.lab", &[HostnameSource::DnsAnswer]));
        w.add(res("mx.mailguard-saas.lab", "172.30.79.10", ResolveVia::TargetDns));
        w.add(dns("ops.forge.lab", RType::Ns, "ns1.forge.lab"));
        w.add(hn("mon01.ops.forge.lab", &[HostnameSource::Smb, HostnameSource::Snmp]));
        w.add(res("mon01.ops.forge.lab", "172.30.77.40", ResolveVia::TargetDns));
        // the vault: only SNMP on mon01 names it (no DNS anywhere)
        w.add(host("172.30.77.80"));
        // the subsidiary: page link + shared DNS (aa from ns1.forge.lab, SOA hostmaster.forge.lab) + cert O=
        w.add(hn("www.anvilworks.lab", &[HostnameSource::Body]));
        w.add(hn("legacy.anvilworks.lab", &[HostnameSource::Body]));
        w.add(domain("anvilworks.lab"));
        w.add(dns("anvilworks.lab", RType::Ns, "ns1.forge.lab"));
        w.add(dns("anvilworks.lab", RType::Soa, "ns1.forge.lab hostmaster.forge.lab 2026121901 3600 900 604800 300"));
        w.add(ns("anvilworks.lab", s, Some("ns1.forge.lab")));
        w.add(res("www.anvilworks.lab", "172.30.77.70", ResolveVia::TargetDns));
        w.add(res("legacy.anvilworks.lab", "172.30.77.70", ResolveVia::TargetDns));
        w.add(cert("c70", &["172.30.77.70"], "www.anvilworks.lab", &["www.anvilworks.lab", "anvilworks.lab"], Some("Forge Industries Group"), true));
        w.add(dns("70.77.30.172.in-addr.arpa", RType::Ptr, "www.anvilworks.lab"));
        // the look-alike: one footer link
        w.add(hn("www.forgeworks.lab", &[HostnameSource::Body]));
        w
    }

    #[test]
    fn real_lab_with_its_org_range_explicit() {
        // the way to point beskar at the lab without touching the third-party range:
        // --scope 172.30.77.0/24 (org + subsidiary)
        let w = lab_world();
        let env = kali_env("172.30.77.10", "br-lab");
        let mut e = engine(scope(&["172.30.77.0/24"]), env, OrgIdentity::for_ip(ip("172.30.77.10")));
        e.refresh_org(&w.idx);
        for a in ["172.30.77.10", "172.30.77.20", "172.30.77.30", "172.30.77.40", "172.30.77.50", "172.30.77.60", "172.30.77.70", "172.30.77.80"] {
            assert_scope!(ipd(&e, &w, a), InScope, "explicit");
        }
        // the VM's own bridge address and broadcast; tun0 (attached here, not a pool)
        assert_scope!(ipd(&e, &w, "172.30.76.1"), OutOfScope, "operator_or_special");
        assert_scope!(ipd(&e, &w, "172.30.79.255"), OutOfScope, "operator_or_special");
        assert_scope!(ipd(&e, &w, "10.10.14.37"), OutOfScope, "operator_network");
        // the third-party range is never InScope; the CDN is named by an org CNAME, so it is a per-host
        // approval, the rest stays out
        assert_scope!(ipd(&e, &w, "172.30.79.10"), PendingApproval, "operator_network_linked");
        assert_scope!(ipd(&e, &w, "172.30.79.20"), OutOfScope, "operator_network");
        assert_scope!(ipd(&e, &w, "172.30.79.53"), OutOfScope, "operator_network");
        // names: observed on in-scope IPs, or seed-bound and resolving to them
        for n in ["www.forge.lab", "intranet.forge.lab", "api-dev.forge.lab", "files.forge.lab", "mon01.ops.forge.lab", "www.anvilworks.lab", "legacy.anvilworks.lab"] {
            assert_eq!(named(&e, &w, n).status, ScopeStatus::InScope, "{} → {:?}", n, named(&e, &w, n));
        }
        assert!(e.org().registrable_domains.contains("anvilworks.lab"), "PTR of an in-scope IP binds the subsidiary");
        for n in ["assets.forge.lab", "edge-12.fastedge-cdn.lab", "mx.mailguard-saas.lab"] {
            assert_scope!(named(&e, &w, n), PendingApproval, "unlinked");
        }
        // the look-alike's footer link is one key press, never automatic
        let d = named(&e, &w, "www.forgeworks.lab");
        assert_scope!(d.clone(), PendingApproval, "lookalike:forge.lab");
        assert_eq!(approval_kind(FactKind::Hostname, &d), Some(ApprovalKind::ScopeUnlinked));
        // /etc/hosts may get forge.lab / anvilworks.lab names only
        let p = e.hosts_policy(&w.idx);
        assert!(!p.in_scope.is_empty());
        for (n, a) in p.in_scope.iter() {
            assert!(n.ends_with(".forge.lab") || n.ends_with(".anvilworks.lab"), "{} {} in the hosts policy", n, a);
            assert!(a.to_string().starts_with("172.30.77."), "{} {}", n, a);
        }
        for bad in ["assets.forge.lab", "edge-12.fastedge-cdn.lab", "mx.mailguard-saas.lab", "www.forgeworks.lab"] {
            assert!(!p.in_scope.iter().any(|(n, _)| n == bad), "{} must never reach /etc/hosts", bad);
        }
    }

    #[test]
    fn real_lab_with_an_empty_scope() {
        // the lab is on the VM's own bridge, so every non-seed lab host is an attached-network host
        let w = lab_world();
        let env = kali_env("172.30.77.10", "br-lab");
        let mut e = engine(ScopeConfig::default(), env, OrgIdentity::for_ip(ip("172.30.77.10")));
        e.refresh_org(&w.idx);
        assert!(e.org().registrable_domains.contains("forge.lab"));
        assert!(e.org().registrable_domains.contains("anvilworks.lab"), "subsidiary by shared DNS (Observed)");
        assert!(e.chain().subsidiaries.contains("anvilworks.lab"));
        assert!(!e.org().registrable_domains.contains("forgeworks.lab"));
        assert!(!e.org().registrable_domains.contains("fastedge-cdn.lab"));
        assert_scope!(ipd(&e, &w, "172.30.77.10"), InScope, "seed");
        // named by the seed's DNS → one-key per-host approvals
        for a in ["172.30.77.20", "172.30.77.30", "172.30.77.40", "172.30.77.50", "172.30.77.60", "172.30.77.70", "172.30.79.10"] {
            assert_scope!(ipd(&e, &w, a), PendingApproval, "operator_network_linked");
        }
        // named by nothing seed-chained
        for a in ["172.30.77.80", "172.30.79.20", "172.30.79.53"] {
            assert_scope!(ipd(&e, &w, a), OutOfScope, "operator_network");
        }
        // names: the org and the subsidiary are InScope by name; third parties are not
        assert_scope!(named(&e, &w, "files.forge.lab"), InScope, "org_domain");
        assert_scope!(named(&e, &w, "assets.forge.lab"), InScope, "org_domain");
        assert_scope!(named(&e, &w, "www.anvilworks.lab"), InScope, "subsidiary");
        assert_scope!(named(&e, &w, "edge-12.fastedge-cdn.lab"), PendingApproval, "unlinked");
        assert_scope!(named(&e, &w, "www.forgeworks.lab"), PendingApproval, "lookalike:forge.lab");
        // but every Resolution off the seed waits with its IP: nothing is auto-scanned past the seed
        let p = e.hosts_policy(&w.idx);
        assert!(p.in_scope.iter().all(|(_, a)| *a == ip("172.30.77.10")), "{:?}", p.in_scope);
    }

    /// `anvilworks.lab` and `forgeworks.lab` arrive as page links only. Both get passive evidence (no
    /// approval, no packet to their hosts); the subsidiary's shared NS/SOA brings it in, the look-alike
    /// stays out, and the CDN and SaaS controls never move.
    #[test]
    fn t14c_link_only_domains_get_passive_evidence_and_only_the_subsidiary_comes_in() {
        let s = "172.30.77.10";
        let mut w = World::new();
        w.add(host(s));
        w.add(hn("www.forge.lab", &[HostnameSource::Redirect]));
        w.add(res("www.forge.lab", s, ResolveVia::Observed(HostnameSource::Redirect)));
        w.add(domain("forge.lab"));
        for (n, a) in [("ns1", "172.30.77.10"), ("files", "172.30.77.20")] {
            let fq = format!("{}.forge.lab", n);
            w.add(hn(&fq, &[HostnameSource::Axfr]));
            w.add(res(&fq, a, ResolveVia::TargetDns));
        }
        // N1 and N3, as AXFR and the page name them
        w.add(dns("assets.forge.lab", RType::Cname, "edge-12.fastedge-cdn.lab"));
        w.add(hn("assets.forge.lab", &[HostnameSource::Axfr]));
        w.add(res("assets.forge.lab", "172.30.79.10", ResolveVia::TargetDns));
        w.add(hn("edge-12.fastedge-cdn.lab", &[HostnameSource::DnsAnswer, HostnameSource::Body]));
        w.add(res("edge-12.fastedge-cdn.lab", "172.30.79.10", ResolveVia::TargetDns));
        w.add(domain("fastedge-cdn.lab"));
        w.add(dns("forge.lab", RType::Mx, "mx.mailguard-saas.lab"));
        w.add(hn("mx.mailguard-saas.lab", &[HostnameSource::DnsAnswer]));
        w.add(domain("mailguard-saas.lab"));
        // the page links: "Anvil Works ApS, a Forge Industries company" and the look-alike's footer
        w.add(hn("www.anvilworks.lab", &[HostnameSource::Body]));
        w.add(domain("anvilworks.lab"));
        w.add(hn("www.forgeworks.lab", &[HostnameSource::Body]));
        w.add(domain("forgeworks.lab"));
        // notes.txt names the legacy vhost
        w.add(hn("legacy.anvilworks.lab", &[HostnameSource::Body]));
        // D11 binds every seed-bound page name to the page's IP once its domain is bound
        let wrong = w.add(res("www.anvilworks.lab", s, ResolveVia::Observed(HostnameSource::Body)));
        let env = || kali_env(s, "br-lab");
        let check_controls = |e: &ScopeEngine, w: &World| {
            for a in ["172.30.79.10", "172.30.79.20", "172.30.79.53"] {
                assert_ne!(ipd(e, w, a).status, ScopeStatus::InScope, "{} (M3)", a);
            }
            // (assets.forge.lab is the org's own name; its CDN IP is what stays out, above)
            for n in ["edge-12.fastedge-cdn.lab", "mx.mailguard-saas.lab", "www.forgeworks.lab", "ns.fastedge-cdn.lab"] {
                let d = named(e, w, n);
                assert_ne!(d.status, ScopeStatus::InScope, "{}: {:?}", n, d);
            }
            for d in ["fastedge-cdn.lab", "mailguard-saas.lab", "forgeworks.lab"] {
                assert!(!e.org().registrable_domains.contains(d), "{} must never join the org", d);
                assert_ne!(e.ctx(&w.idx).classify_name(d, true).status, ScopeStatus::InScope, "{}", d);
            }
            assert_scope!(named(e, w, "www.forgeworks.lab"), PendingApproval, "lookalike:forge.lab");
            let p = e.hosts_policy(&w.idx);
            for (n, a) in &p.in_scope {
                assert!(n.ends_with("forge.lab") || n.ends_with("anvilworks.lab"), "{} {} (M7)", n, a);
                assert!(!n.contains("forgeworks") && a.to_string().starts_with("172.30.77."), "{} {}", n, a);
            }
        };

        // 1. before any evidence: both link-only domains are candidates; nothing asks
        let mut e = engine(scope(&["172.30.77.0/24"]), env(), OrgIdentity::for_ip(ip(s)));
        e.refresh_org(&w.idx);
        for d in ["anvilworks.lab", "forgeworks.lab"] {
            let dd = e.ctx(&w.idx).classify_name(d, true);
            assert_scope!(dd.clone(), PendingApproval, EXTERNAL_CANDIDATE);
            assert_eq!(approval_kind(FactKind::Domain, &dd), None, "{}: passive evidence asks nothing", d);
        }
        for n in ["www.anvilworks.lab", "legacy.anvilworks.lab"] {
            assert_scope!(named(&e, &w, n), OutOfScope, "external_reference");
        }
        // a third-party zone named by DNS was already an ordinary unlinked candidate
        assert_scope!(e.ctx(&w.idx).classify_name("fastedge-cdn.lab", true), PendingApproval, "unlinked");
        assert_scope!(st(&e, &w, wrong), OutOfScope, "external_reference");
        check_controls(&e, &w);

        // 2. dns-records(-at-target) answers through the org's own DNS: the subsidiary's zone is served
        // by ns1.forge.lab with hostmaster.forge.lab (Observed, shared DNS); the look-alike's by a third party
        let anvil_ns = w.add(dns("anvilworks.lab", RType::Ns, "ns1.forge.lab"));
        w.add(dns("anvilworks.lab", RType::Soa, "ns1.forge.lab hostmaster.forge.lab 2026121901"));
        let lookalike_ns = w.add(dns("forgeworks.lab", RType::Ns, "ns.fastedge-cdn.lab"));
        w.add(dns("forgeworks.lab", RType::Soa, "ns.fastedge-cdn.lab hostmaster.forgeworks.lab 2026121901"));
        w.add(hn("ns.fastedge-cdn.lab", &[HostnameSource::DnsAnswer]));
        w.add(dns("mailguard-saas.lab", RType::Soa, "ns.fastedge-cdn.lab dns.mailguard-saas.lab 2026121901"));
        w.add(dns("fastedge-cdn.lab", RType::Ns, "ns.fastedge-cdn.lab"));
        let mut e = engine(scope(&["172.30.77.0/24"]), env(), OrgIdentity::for_ip(ip(s)));
        e.refresh_org(&w.idx);
        assert!(e.org().registrable_domains.contains("anvilworks.lab"), "one Observed signal: fork B passes");
        assert!(e.chain().subsidiaries.contains("anvilworks.lab"));
        assert_eq!(e.ctx(&w.idx).subsidiary("forgeworks.lab"), Subsidiary::None);
        assert_scope!(e.ctx(&w.idx).classify_name("forgeworks.lab", true), PendingApproval, EXTERNAL_CANDIDATE);
        // the subsidiary's names now wait for dns-resolve (an evidence lane), like any seed-bound name
        for n in ["www.anvilworks.lab", "legacy.anvilworks.lab"] {
            assert_scope!(named(&e, &w, n), PendingApproval, "unlinked");
        }
        // and the parent's page does not put the subsidiary on the parent's IP
        assert_scope!(st(&e, &w, wrong), OutOfScope, LINK_BINDING);
        // the zone records themselves (subject: the apex name): the look-alike's ask nothing
        let d = st(&e, &w, lookalike_ns);
        assert_scope!(d.clone(), PendingApproval, EXTERNAL_CANDIDATE);
        assert_eq!(approval_kind(FactKind::DnsRecord, &d), None);
        // once the subsidiary passed, its zone is the org's and its nameserver answers from the in-scope
        // seed: dns-axfr may ask ns1.forge.lab for it
        assert_scope!(st(&e, &w, anvil_ns), InScope, "org_zone_on:172.30.77.10");
        check_controls(&e, &w);

        // 3. dns-resolve: both names are on .70, an explicitly in-scope IP
        let www70 = w.add(res("www.anvilworks.lab", "172.30.77.70", ResolveVia::TargetDns));
        w.add(res("legacy.anvilworks.lab", "172.30.77.70", ResolveVia::TargetDns));
        let mut e = engine(scope(&["172.30.77.0/24"]), env(), OrgIdentity::for_ip(ip(s)));
        e.refresh_org(&w.idx);
        for n in ["www.anvilworks.lab", "legacy.anvilworks.lab"] {
            assert_scope!(named(&e, &w, n), InScope, "subsidiary_on:172.30.77.70");
        }
        assert_scope!(e.ctx(&w.idx).classify_name("anvilworks.lab", true), InScope, "subsidiary_on:172.30.77.70");
        assert_scope!(st(&e, &w, anvil_ns), InScope, "subsidiary_on:172.30.77.70");
        assert_scope!(st(&e, &w, lookalike_ns), PendingApproval, EXTERNAL_CANDIDATE);
        assert_scope!(st(&e, &w, www70), InScope, "subsidiary_on");
        assert_scope!(st(&e, &w, wrong), OutOfScope, LINK_BINDING);
        assert_scope!(ipd(&e, &w, "172.30.77.70"), InScope, "explicit");
        let p = e.hosts_policy(&w.idx);
        assert!(p.in_scope.contains(&("www.anvilworks.lab".to_string(), ip("172.30.77.70"))));
        assert!(!p.in_scope.contains(&("www.anvilworks.lab".to_string(), ip(s))), "never the parent's IP");
        check_controls(&e, &w);
        // the PTR of .70 (in the org's reverse zone) keeps it in; the reason stays the subsidiary's
        w.add(dns("70.77.30.172.in-addr.arpa", RType::Ptr, "www.anvilworks.lab"));
        let mut e = engine(scope(&["172.30.77.0/24"]), env(), OrgIdentity::for_ip(ip(s)));
        e.refresh_org(&w.idx);
        assert_scope!(e.ctx(&w.idx).classify_name("anvilworks.lab", true), InScope, "subsidiary_on");
        assert_scope!(st(&e, &w, wrong), OutOfScope, LINK_BINDING);
        check_controls(&e, &w);

        // 4. the look-alike resolving (one lookup, through the org's DNS): its address is asked
        // about with it, never touched; the org's domains do not grow
        w.add(res("www.forgeworks.lab", "172.30.79.20", ResolveVia::TargetDns));
        let mut e = engine(scope(&["172.30.77.0/24"]), env(), OrgIdentity::for_ip(ip(s)));
        e.refresh_org(&w.idx);
        check_controls(&e, &w);
        let d = ipd(&e, &w, "172.30.79.20");
        assert_scope!(d.clone(), PendingApproval, LOOKALIKE_LINKED);
        assert_eq!(approval_kind(FactKind::Host, &d), Some(ApprovalKind::ScopeUnlinked));
        assert_scope!(ipd(&e, &w, "172.30.79.53"), OutOfScope, "operator_network");

        // 5. the same evidence with an empty scope: the subsidiary is in by name (5a), its IP is
        // one key press (attached network), the controls stay out
        let mut e = engine(ScopeConfig::default(), env(), OrgIdentity::for_ip(ip(s)));
        e.refresh_org(&w.idx);
        assert_scope!(named(&e, &w, "www.anvilworks.lab"), InScope, "subsidiary");
        assert_scope!(ipd(&e, &w, "172.30.77.70"), PendingApproval, "operator_network_linked");
        assert_scope!(st(&e, &w, wrong), OutOfScope, LINK_BINDING);
        check_controls(&e, &w);
    }

    /// A delegated zone of the org is InScope where its own nameserver answers from an InScope IP;
    /// nothing else about a zone's NS brings it in.
    #[test]
    fn an_org_zone_lives_on_its_own_nameserver() {
        let s = "172.30.77.10";
        let mut w = World::new();
        w.add(host(s));
        w.add(hn("www.forge.lab", &[HostnameSource::Redirect]));
        w.add(res("www.forge.lab", s, ResolveVia::Observed(HostnameSource::Redirect)));
        w.add(dns("10.77.30.172.in-addr.arpa", RType::Ptr, "gw.forge.lab"));
        w.add(domain("forge.lab"));
        w.add(hn("ns1.forge.lab", &[HostnameSource::Axfr]));
        w.add(res("ns1.forge.lab", s, ResolveVia::TargetDns));
        // the AXFR of forge.lab delegates ops.forge.lab to ns1.forge.lab
        let ops_ns = w.add(dns("ops.forge.lab", RType::Ns, "ns1.forge.lab"));
        let ops = w.add(domain("ops.forge.lab"));
        // a sub-zone delegated to a shared provider, and one whose NS sits outside the scope
        w.add(dns("cloud.forge.lab", RType::Ns, "ns-12.awsdns-01.com"));
        w.add(dns("dr.forge.lab", RType::Ns, "ns2.forge.lab"));
        w.add(hn("ns2.forge.lab", &[HostnameSource::Axfr]));
        w.add(res("ns2.forge.lab", "10.99.0.53", ResolveVia::TargetDns));
        let env = kali_env(s, "br-lab");
        let mut e = engine(scope(&["172.30.77.0/24"]), env, OrgIdentity::for_ip(ip(s)));
        e.refresh_org(&w.idx);
        assert!(e.org().registrable_domains.contains("forge.lab"));
        let want = format!("{}:{}", ORG_ZONE_ON, s);
        assert_scope!(st(&e, &w, ops), InScope, &want);
        assert_scope!(st(&e, &w, ops_ns), InScope, &want);
        assert_scope!(e.ctx(&w.idx).classify_name("cloud.forge.lab", true), PendingApproval, "unlinked");
        assert_scope!(e.ctx(&w.idx).classify_name("dr.forge.lab", true), PendingApproval, "unlinked");
        // the D10 join says the same; its Nameserver takes the zone's scope, so dns-axfr runs
        let n = w.add(ns("ops.forge.lab", s, Some("ns1.forge.lab")));
        let mut e = engine(scope(&["172.30.77.0/24"]), kali_env(s, "br-lab"), OrgIdentity::for_ip(ip(s)));
        e.refresh_org(&w.idx);
        assert_scope!(st(&e, &w, n), InScope, &want);
        // an SOA answer from the in-scope DNS (no NS host named) counts; on an unlinked IP it does not
        let soa = w.add(ns("lab.forge.lab", s, None));
        let off = w.add(ns("qa.forge.lab", "10.99.0.53", None));
        let mut e = engine(scope(&["172.30.77.0/24"]), kali_env(s, "br-lab"), OrgIdentity::for_ip(ip(s)));
        e.refresh_org(&w.idx);
        assert_scope!(st(&e, &w, soa), InScope, &want);
        assert_ne!(st(&e, &w, off).status, ScopeStatus::InScope);
    }

    /// The target's JS names the project pages of the libraries it bundles. Nobody is asked about those;
    /// a provider-hosted name that carries the org's brand, or that DNS points at, still is.
    #[test]
    fn library_pages_on_a_provider_never_ask() {
        let seed = "10.129.100.177";
        let mut w = World::new();
        w.add(host(seed));
        w.add(hn("www.riverbank.htb", &[HostnameSource::Redirect]));
        w.add(res("www.riverbank.htb", seed, ResolveVia::Observed(HostnameSource::Redirect)));
        let libs = ["mozilla.github.io", "vega.github.io", "angular-translate.github.io", "demo.netlify.app"];
        for n in libs.iter().chain(&["riverbank.zendesk.com", "riverbank-shop.azurewebsites.net"]) {
            w.add(hn(n, &[HostnameSource::Js]));
        }
        w.add(hn("status.herokuapp.com", &[HostnameSource::Js, HostnameSource::DnsAnswer]));
        for cfg in [ScopeConfig::default(), scope(&["10.129.100.177/32"])] {
            let mut e = engine(cfg, OperatorEnv::default(), OrgIdentity::for_ip(ip(seed)));
            e.refresh_org(&w.idx);
            for n in libs {
                for is_domain in [false, true] {
                    let d = e.ctx(&w.idx).classify_name(n, is_domain);
                    assert_scope!(d.clone(), OutOfScope, "external_reference");
                    assert_eq!(approval_kind(FactKind::Hostname, &d), None, "{}", n);
                    assert_eq!(approval_kind(FactKind::Domain, &d), None, "{}", n);
                }
            }
            assert_scope!(named(&e, &w, "riverbank.zendesk.com"), ThirdParty, "provider:zendesk");
            assert_scope!(named(&e, &w, "riverbank-shop.azurewebsites.net"), ThirdParty, "provider:azure");
            assert_scope!(named(&e, &w, "status.herokuapp.com"), ThirdParty, "provider:heroku");
        }
    }

    /// A link-only name that looks like the org's brand needs one key press, its address is asked
    /// about with it, and every other link stays a reference.
    #[test]
    fn brand_lookalikes_ask_and_other_links_do_not() {
        for (l, b, want) in [
            ("forgeworks", "forge", true),
            ("my-forge", "forge", true),
            ("forge", "forge", true),
            ("forgr", "forge", true),
            ("f0rge", "forge", true),
            ("froge", "forge", false),
            ("anvilworks", "forge", false),
            ("fastedge-cdn", "forge", false),
            ("jsdelivr", "forge", false),
            ("abcd", "abc", false),
            ("boxy", "box", false),
            ("clients", "client", true),
        ] {
            assert_eq!(brand_lookalike(l, b), want, "{} vs {}", l, b);
        }
        let seed = "198.51.100.10";
        let base = OrgIdentity::for_name("www.client.com", Some(ip(seed)));
        let mut w = World::new();
        w.add(hn("www.client.com", &[HostnameSource::Operator]));
        w.add(res("www.client.com", seed, ResolveVia::SystemDns));
        for n in ["shop.client-group.com", "www.client.de", "www.cliemt.com", "cdn.jsdelivr.net", "www.vendor-tools.com", "www.partner.com"] {
            w.add(hn(n, &[HostnameSource::Body]));
        }
        w.add(res("shop.client-group.com", "203.0.113.80", ResolveVia::SystemDns));
        for cfg in [ScopeConfig::default(), scope(&["198.51.100.0/24"])] {
            let mut e = engine(cfg, OperatorEnv::default(), base.clone());
            e.refresh_org(&w.idx);
            for n in ["shop.client-group.com", "www.client.de", "www.cliemt.com"] {
                let d = named(&e, &w, n);
                assert_scope!(d.clone(), PendingApproval, "lookalike:client.com");
                assert_eq!(approval_kind(FactKind::Hostname, &d), Some(ApprovalKind::ScopeUnlinked), "{}", n);
            }
            for n in ["cdn.jsdelivr.net", "www.vendor-tools.com", "www.partner.com"] {
                assert_scope!(named(&e, &w, n), OutOfScope, "external_reference");
            }
            // never InScope, never in the org, never a hosts line
            assert!(!e.org().registrable_domains.contains("client-group.com"));
            assert!(!e.hosts_policy(&w.idx).in_scope.iter().any(|(n, _)| n.contains("client-group")));
            assert_ne!(ipd(&e, &w, "203.0.113.80").status, ScopeStatus::InScope);
        }
        // an operator decline holds
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), base);
        e.decline(Subject::Name("www.cliemt.com".into()));
        e.refresh_org(&w.idx);
        assert_scope!(named(&e, &w, "www.cliemt.com"), OutOfScope, "declined");
    }

    /// beskar looks a linked site up itself. What that site's own DNS says is no tie to the target: not
    /// its name servers, not where they are hosted, not the addresses of any of it.
    #[test]
    fn a_linked_sites_own_dns_ties_nothing_to_the_target() {
        let seed = "198.51.100.10";
        let base = OrgIdentity::for_name("www.client.com", Some(ip(seed)));
        let mut w = World::new();
        w.add(hn("www.client.com", &[HostnameSource::Operator]));
        w.add(res("www.client.com", seed, ResolveVia::SystemDns));
        w.add(hn("www.big-campus.org", &[HostnameSource::Body]));
        w.add(domain("big-campus.org"));
        w.add(dns("big-campus.org", RType::Ns, "ns1.big-campus.org"));
        w.add(dns("big-campus.org", RType::Ns, "ns.other-uni.org"));
        w.add(dns("big-campus.org", RType::A, "203.0.113.9"));
        w.add(hn("big-campus.org", &[HostnameSource::DnsAnswer]));
        w.add(hn("ns1.big-campus.org", &[HostnameSource::DnsAnswer, HostnameSource::Passive]));
        w.add(hn("ns.other-uni.org", &[HostnameSource::DnsAnswer]));
        w.add(domain("other-uni.org"));
        w.add(res("big-campus.org", "203.0.113.9", ResolveVia::SystemDns));
        w.add(res("ns1.big-campus.org", "203.0.113.10", ResolveVia::SystemDns));
        w.add(dns("9.113.0.203.in-addr.arpa", RType::Ptr, "web9.big-campus.org"));
        w.add(hn("web9.big-campus.org", &[HostnameSource::Ptr]));
        for cfg in [ScopeConfig::default(), scope(&["198.51.100.0/24"])] {
            let mut e = engine(cfg, OperatorEnv::default(), base.clone());
            e.refresh_org(&w.idx);
            let c = e.ctx(&w.idx);
            // the linked domain and its own address: passive evidence, no question
            assert_scope!(c.classify_name("big-campus.org", true), PendingApproval, EXTERNAL_CANDIDATE);
            assert_scope!(c.classify_ip(ip("203.0.113.9")), PendingApproval, EXTERNAL_CANDIDATE);
            // everything further out: nothing at all
            assert_scope!(c.classify_name("other-uni.org", true), OutOfScope, EXTERNAL_REFERENCE);
            for n in ["www.big-campus.org", "ns1.big-campus.org", "ns.other-uni.org", "web9.big-campus.org"] {
                assert_scope!(c.classify_name(n, false), OutOfScope, EXTERNAL_REFERENCE);
            }
            assert_scope!(c.classify_ip(ip("203.0.113.10")), OutOfScope, EXTERNAL_REFERENCE);
            for f in w.idx.iter() {
                let s = f.rec.fact.subject();
                assert_eq!(c.question(f.rec.fact.kind(), &s, &c.classify_subject(&s)), None, "{}", s);
            }
        }
        // the target's own zone naming one of them is another matter
        w.add(dns("client.com", RType::Mx, "mail.big-campus.org"));
        w.add(hn("mail.big-campus.org", &[HostnameSource::DnsAnswer]));
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), base.clone());
        e.refresh_org(&w.idx);
        assert_scope!(named(&e, &w, "mail.big-campus.org"), PendingApproval, "unlinked");
        // and a redirect from the target is worth one question, about the whole domain
        w.add(hn("login.big-campus.org", &[HostnameSource::Redirect]));
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), base);
        e.refresh_org(&w.idx);
        let c = e.ctx(&w.idx);
        let s = Subject::Name("login.big-campus.org".into());
        assert_eq!(c.question(FactKind::Hostname, &s, &c.classify_subject(&s)), Some((ApprovalKind::ScopeUnlinked, Subject::Domain("big-campus.org".into()))));
    }

    /// A referenced public domain's own crt.sh names neither ask nor get resolved. A lone Reported
    /// signal on it needs one key press (also under an explicit scope); Confirm mode queues a passing one.
    #[test]
    fn t14c_external_candidates_under_fork_b() {
        let seed = "198.51.100.10";
        let base = OrgIdentity::for_name("www.client.com", Some(ip(seed)));
        let mut w = World::new();
        w.add(hn("www.client.com", &[HostnameSource::Operator]));
        w.add(res("www.client.com", seed, ResolveVia::SystemDns));
        w.add(own("client.com", OwnSource::Rdap, Some("Client Corp A/S"), None));
        w.add(hn("www.partner-shop.com", &[HostnameSource::Body]));
        w.add(domain("partner-shop.com"));
        w.add(hn("mail.partner-shop.com", &[HostnameSource::Passive]));
        w.add(hn("api.partner-shop.com", &[HostnameSource::Passive, HostnameSource::Body]));
        for cfg in [ScopeConfig::default(), scope(&["198.51.100.0/24"])] {
            let mut e = engine(cfg.clone(), OperatorEnv::default(), base.clone());
            e.refresh_org(&w.idx);
            assert_scope!(e.ctx(&w.idx).classify_name("partner-shop.com", true), PendingApproval, EXTERNAL_CANDIDATE);
            for n in ["www.partner-shop.com", "mail.partner-shop.com", "api.partner-shop.com"] {
                let d = named(&e, &w, n);
                assert_scope!(d.clone(), OutOfScope, "external_reference");
                assert_eq!(approval_kind(FactKind::Hostname, &d), None);
            }
        }
        // a name the org's own DNS answered is not "referenced only": the domain is an ordinary
        // unlinked candidate again
        let mut w2 = World::new();
        for f in w.idx.iter() {
            w2.add(f.rec.fact.clone());
        }
        w2.add(hn("mx.partner-shop.com", &[HostnameSource::DnsAnswer]));
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), base.clone());
        e.refresh_org(&w2.idx);
        assert_scope!(e.ctx(&w2.idx).classify_name("partner-shop.com", true), PendingApproval, "unlinked");
        // but its crt.sh names are still nobody's business, and nobody is asked about a mail provider
        assert_scope!(named(&e, &w2, "mail.partner-shop.com"), OutOfScope, EXTERNAL_REFERENCE);
        let c = e.ctx(&w2.idx);
        for (k, s) in [(FactKind::Domain, Subject::Domain("partner-shop.com".into())), (FactKind::Hostname, Subject::Name("mx.partner-shop.com".into()))] {
            assert_eq!(c.question(k, &s, &c.classify_subject(&s)), None, "{}", s);
        }
        // rdap-domain on the candidate: the org's registrant (Reported) → one key press, both scopes
        w.add_c(own("partner-shop.com", OwnSource::Rdap, Some("CLIENT CORP"), None), Confidence::Reported);
        for cfg in [ScopeConfig::default(), scope(&["198.51.100.0/24"])] {
            let mut e = engine(cfg, OperatorEnv::default(), base.clone());
            e.refresh_org(&w.idx);
            let d = named(&e, &w, "www.partner-shop.com");
            assert_scope!(d.clone(), PendingApproval, "subsidiary_confirm:registrant");
            assert_eq!(approval_kind(FactKind::Hostname, &d), Some(ApprovalKind::ScopeSubsidiary));
            assert!(!e.org().registrable_domains.contains("partner-shop.com"));
        }
        // Confirm under an explicit scope: a passing candidate (Observed shared NS) queues too
        w.add(dns("partner-shop.com", RType::Ns, "ns1.client.com"));
        let cfg = ScopeConfig { subsidiary_auto: SubsidiaryMode::Confirm, ..scope(&["198.51.100.0/24"]) };
        let mut e = engine(cfg, OperatorEnv::default(), base.clone());
        e.refresh_org(&w.idx);
        assert_scope!(named(&e, &w, "www.partner-shop.com"), PendingApproval, "subsidiary_confirm");
        // Auto: it passes, and its names resolve before they test
        let mut e = engine(scope(&["198.51.100.0/24"]), OperatorEnv::default(), base);
        e.refresh_org(&w.idx);
        assert!(e.org().registrable_domains.contains("partner-shop.com"));
        assert_scope!(named(&e, &w, "www.partner-shop.com"), PendingApproval, "unlinked");
        w.add(res("www.partner-shop.com", "198.51.100.77", ResolveVia::SystemDns));
        w.add(res("api.partner-shop.com", "203.0.113.9", ResolveVia::SystemDns));
        let mut e = engine(scope(&["198.51.100.0/24"]), OperatorEnv::default(), OrgIdentity::for_name("www.client.com", Some(ip(seed))));
        e.refresh_org(&w.idx);
        assert_scope!(named(&e, &w, "www.partner-shop.com"), InScope, "subsidiary_on:198.51.100.77");
        // outside the explicit CIDR: the name waits, its IP is a per-host approval
        assert_scope!(named(&e, &w, "api.partner-shop.com"), PendingApproval, "unlinked");
        assert_scope!(ipd(&e, &w, "203.0.113.9"), PendingApproval, "unlinked");
    }

    // ---- subsidiaries, Azure --------------------------------------------------------

    #[test]
    fn a_cloud_hosted_seed_stays_in_scope() {
        let mut w = World::new();
        w.add(own("3.120.1.1", OwnSource::Rdap, Some("Amazon Technologies Inc."), Some(16509)));
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), OrgIdentity::for_ip(ip("3.120.1.1")));
        e.refresh_org(&w.idx);
        assert_scope!(ipd(&e, &w, "3.120.1.1"), InScope, "seed");
        // its cloud neighbours are third parties, and Amazon never becomes the org
        assert_scope!(ipd(&e, &w, "3.120.1.2"), ThirdParty, "provider:aws");
        assert!(e.org().rdap_orgs.is_empty() && e.org().asn_owners.is_empty());
    }

    #[test]
    fn an_azure_seed_does_not_make_microsoft_a_subsidiary() {
        let seed = "20.33.4.5";
        let mut w = World::new();
        w.add(own(seed, OwnSource::Rdap, Some("Microsoft Corporation"), Some(8075)));
        w.add(cert("az", &[seed], "app.contoso-shop.com", &["app.contoso-shop.com"], Some("Microsoft Corporation"), false));
        w.add(hn("www.office.com", &[HostnameSource::Body]));
        w.add(own("office.com", OwnSource::Rdap, Some("Microsoft Corporation"), None));
        w.add(hn("xbox-partner.net", &[HostnameSource::DnsAnswer]));
        w.add(own("xbox-partner.net", OwnSource::Rdap, Some("Microsoft Corporation"), Some(8075)));
        w.add(cert("xb", &["20.33.9.9"], "xbox-partner.net", &["xbox-partner.net"], Some("Microsoft Corporation"), false));
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), OrgIdentity::for_name("app.contoso-shop.com", Some(ip(seed))));
        e.refresh_org(&w.idx);
        assert_scope!(ipd(&e, &w, seed), InScope, "seed");
        assert!(e.org().rdap_orgs.is_empty(), "generic: {:?}", e.org().rdap_orgs);
        assert!(e.org().cert_orgs.is_empty(), "generic: {:?}", e.org().cert_orgs);
        assert!(e.org().asn_owners.is_empty());
        assert_eq!(e.ctx(&w.idx).subsidiary("xbox-partner.net"), Subsidiary::None);
        assert_scope!(named(&e, &w, "xbox-partner.net"), PendingApproval, "unlinked");
        assert_scope!(named(&e, &w, "www.office.com"), OutOfScope, "denylist");
    }

    #[test]
    fn r13_a_public_san_only_domain_is_reported() {
        let seed = "198.51.100.10";
        let mut w = World::new();
        w.add(hn("www.client.com", &[HostnameSource::Operator]));
        w.add(res("www.client.com", seed, ResolveVia::SystemDns));
        // a DV cert (no O=): the SAN is the only link
        w.add(cert("cc", &[seed], "www.client.com", &["www.client.com", "client.com", "www.partner-brand.com"], None, false));
        w.add(hn("www.partner-brand.com", &[HostnameSource::CertSan]));
        let base = OrgIdentity::for_name("www.client.com", Some(ip(seed)));
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), base.clone());
        e.refresh_org(&w.idx);
        assert!(e.org().registrable_domains.contains("client.com"));
        assert!(!e.org().registrable_domains.contains("partner-brand.com"), "SAN-only public: not seed-bound");
        assert!(e.chain().reported_san.contains("partner-brand.com"));
        assert_eq!(e.ctx(&w.idx).subsidiary("partner-brand.com"), Subsidiary::Lone(Family::CertSan));
        let d = named(&e, &w, "www.partner-brand.com");
        assert_scope!(d.clone(), PendingApproval, "subsidiary_confirm:cert_san");
        assert_eq!(approval_kind(FactKind::Hostname, &d), Some(ApprovalKind::ScopeSubsidiary));
        // a second family (same registrant) brings it in without operator input
        w.add(own("client.com", OwnSource::Rdap, Some("Client Corp A/S"), None));
        w.add(own("partner-brand.com", OwnSource::Rdap, Some("CLIENT CORP"), None));
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), base);
        e.refresh_org(&w.idx);
        assert_scope!(named(&e, &w, "www.partner-brand.com"), InScope, "subsidiary");
        assert!(e.org().registrable_domains.contains("partner-brand.com"), "a passing subsidiary joins registrable_domains");
    }

    #[test]
    fn fork_b_rule() {
        let seed = "198.51.100.10";
        let base = OrgIdentity::for_name("www.client.com", Some(ip(seed)));
        let mk = |extra: Vec<(Fact, Confidence)>, mode: SubsidiaryMode| {
            let mut w = World::new();
            w.add(hn("www.client.com", &[HostnameSource::Operator]));
            w.add(cert("cc", &[seed], "www.client.com", &["www.client.com"], Some("Client Corp A/S"), false));
            w.add(own("client.com", OwnSource::Rdap, Some("Client Corp A/S"), None));
            w.add(hn("shop.cg-holdings.com", &[HostnameSource::Body]));
            for (f, c) in extra {
                w.add_c(f, c);
            }
            let cfg = ScopeConfig { subsidiary_auto: mode, ..ScopeConfig::default() };
            let mut e = engine(cfg, OperatorEnv::default(), base.clone());
            e.refresh_org(&w.idx);
            let d = named(&e, &w, "shop.cg-holdings.com");
            (e, w, d)
        };
        let reg = |org: &str| (own("cg-holdings.com", OwnSource::Rdap, Some(org), None), Confidence::Reported);
        let crt = |conf| (cert("cg", &["203.0.113.50"], "shop.cg-holdings.com", &["shop.cg-holdings.com"], Some("Client Corp"), false), conf);
        // nothing: link-only name, no family (and no look-alike of the brand)
        let (_, _, d) = mk(vec![], SubsidiaryMode::Auto);
        assert_scope!(d, OutOfScope, "external_reference");
        // one Reported signal: one key press
        let (_, _, d) = mk(vec![reg("Client Corp A/S")], SubsidiaryMode::Auto);
        assert_scope!(d, PendingApproval, "subsidiary_confirm:registrant");
        // two Reported signals of the same family are one (two tools, one cert O=)
        let (_, _, d) = mk(vec![crt(Confidence::Reported), (cert("cg2", &[], "x.cg-holdings.com", &["x.cg-holdings.com"], Some("Client Corp"), false), Confidence::Reported)], SubsidiaryMode::Auto);
        assert_scope!(d, PendingApproval, "subsidiary_confirm:cert_org");
        // two families: in
        let (_, _, d) = mk(vec![reg("Client Corp A/S"), crt(Confidence::Reported)], SubsidiaryMode::Auto);
        assert_scope!(d, InScope, "subsidiary");
        // one Observed signal: in
        let (_, _, d) = mk(vec![crt(Confidence::Observed)], SubsidiaryMode::Auto);
        assert_scope!(d, InScope, "subsidiary");
        // a self-signed cert's O= is no evidence
        let (_, _, d) = mk(vec![(cert("ss", &["203.0.113.50"], "shop.cg-holdings.com", &["shop.cg-holdings.com"], Some("Client Corp"), true), Confidence::Observed)], SubsidiaryMode::Auto);
        assert_scope!(d, OutOfScope, "external_reference");
        // a generic registrant is no evidence
        let (_, _, d) = mk(vec![reg("REDACTED FOR PRIVACY")], SubsidiaryMode::Auto);
        assert_scope!(d, OutOfScope, "external_reference");
        // Confirm: every candidate queues, even with two families
        let (e, w, d) = mk(vec![reg("Client Corp A/S"), crt(Confidence::Observed)], SubsidiaryMode::Confirm);
        assert_scope!(d.clone(), PendingApproval, "subsidiary_confirm");
        assert_eq!(approval_kind(FactKind::Hostname, &d), Some(ApprovalKind::ScopeSubsidiary));
        assert!(!e.org().registrable_domains.contains("cg-holdings.com"));
        // and the operator's one key press brings the whole domain in
        let mut e = e;
        e.approve(Subject::Domain("cg-holdings.com".into()));
        e.refresh_org(&w.idx);
        assert_scope!(named(&e, &w, "shop.cg-holdings.com"), InScope, "org_domain");
    }

    #[test]
    fn r5_subsidiary_via_rdap_and_ns_without_operator_input() {
        // example: the client's MX is mail.client-group.com; rdap-domain shows the seed domain's
        // registrant (Reported), dns-records shows NS ns1.client.com (Observed)
        let seed = "198.51.100.10";
        let mut w = World::new();
        w.add(hn("www.client.com", &[HostnameSource::Operator]));
        w.add(res("www.client.com", seed, ResolveVia::SystemDns));
        w.add(own("client.com", OwnSource::Rdap, Some("Client Holding ApS"), None));
        w.add(dns("client.com", RType::Mx, "mail.client-group.com"));
        let mx = w.add(hn("mail.client-group.com", &[HostnameSource::DnsAnswer]));
        let base = OrgIdentity::for_name("www.client.com", Some(ip(seed)));
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), base.clone());
        e.refresh_org(&w.idx);
        assert_scope!(st(&e, &w, mx), PendingApproval, "unlinked");
        // evidence lanes (rdap-domain, dns-records) run on the PendingApproval candidate
        w.add_c(own("client-group.com", OwnSource::Rdap, Some("CLIENT HOLDING APS"), None), Confidence::Reported);
        w.add(dns("client-group.com", RType::Ns, "ns1.client.com."));
        assert!(e.refresh_org(&w.idx), "the org grew");
        assert_scope!(st(&e, &w, mx), InScope, "subsidiary");
        let fams = match e.ctx(&w.idx).subsidiary("client-group.com") {
            Subsidiary::Pass(f) => f,
            other => panic!("{:?}", other),
        };
        assert_eq!(fams, vec![Family::Registrant, Family::SharedDns]);
        // a shared NS provider would not have counted
        let mut w2 = World::new();
        w2.add(hn("www.client.com", &[HostnameSource::Operator]));
        w2.add(dns("other-brand.com", RType::Ns, "ns-1.awsdns-01.com"));
        w2.add(hn("www.other-brand.com", &[HostnameSource::DnsAnswer]));
        let mut e2 = engine(ScopeConfig::default(), OperatorEnv::default(), base);
        e2.refresh_org(&w2.idx);
        assert_eq!(e2.ctx(&w2.idx).subsidiary("other-brand.com"), Subsidiary::None);
    }

    #[test]
    fn a_placeholder_o_is_never_an_org_link_but_d8_still_binds() {
        let seed = "10.129.100.177";
        let widgits = "Internet Widgits Pty Ltd";
        let mut w = World::new();
        // the seed's own self-signed cert with openssl's default O=
        let seed_cert = cert("seed", &[seed], "box.htb", &["box.htb", "dc01.box.htb"], Some(widgits), true);
        w.add(seed_cert.clone());
        w.add(res("dc01.box.htb", seed, ResolveVia::Observed(HostnameSource::CertSan)));
        // a CA-signed cert elsewhere with the same O=, naming an unrelated public domain
        w.add(cert("other", &["203.0.113.80"], "www.unrelated-shop.com", &["www.unrelated-shop.com"], Some(widgits), false));
        w.add(hn("www.unrelated-shop.com", &[HostnameSource::DnsAnswer]));
        w.add(res("www.unrelated-shop.com", "203.0.113.80", ResolveVia::SystemDns));
        // and an RDAP netblock with that O= around a public IP
        w.add(own("203.0.113.81", OwnSource::Rdap, Some(widgits), None));
        for cfg in [ScopeConfig::default(), scope(&["10.129.100.177/32"])] {
            let mut e = engine(cfg, OperatorEnv::default(), OrgIdentity::for_ip(ip(seed)));
            e.refresh_org(&w.idx);
            assert!(e.org().cert_orgs.is_empty(), "placeholder O= became org evidence: {:?}", e.org().cert_orgs);
            assert!(e.org().rdap_orgs.is_empty());
            assert!(!e.org().has_org(widgits));
            assert_eq!(e.ctx(&w.idx).subsidiary("unrelated-shop.com"), Subsidiary::None);
            assert_ne!(named(&e, &w, "www.unrelated-shop.com").status, ScopeStatus::InScope);
            assert_ne!(ipd(&e, &w, "203.0.113.80").status, ScopeStatus::InScope);
            assert_ne!(ipd(&e, &w, "203.0.113.81").status, ScopeStatus::InScope);
            // `cert_binds` still binds the box's own names from that cert, and classify agrees
            assert!(crate::lane::derive::cert_binds(match &seed_cert {
                Fact::Cert(c) => c,
                _ => unreachable!(),
            }, 8));
            assert_scope!(named(&e, &w, "dc01.box.htb"), InScope, "");
            assert!(e.org().registrable_domains.contains("box.htb"));
        }
    }

    // ---- shared certificates -------------------------------------------------------------------

    #[test]
    fn s1_an_80_san_shared_cert_puts_nothing_in_scope() {
        let x = "10.129.100.177";
        let mut w = World::new();
        w.add(host(x));
        let sans: Vec<String> = (0..80).map(|i| format!("www.tenant{}.com", i)).collect();
        let san_refs: Vec<&str> = sans.iter().map(|s| s.as_str()).collect();
        w.add(cert("shared", &[x], "www.tenant0.com", &san_refs, None, false));
        for s in &sans[..3] {
            w.add(hn(s, &[HostnameSource::CertSan]));
            // even if a buggy derivation bound them, classify re-checks D8's limits
            w.add(res(s, x, ResolveVia::Observed(HostnameSource::CertSan)));
        }
        w.add(domain("tenant1.com"));
        for cfg in [scope(&["10.129.100.177/32"]), ScopeConfig::default()] {
            let mut e = engine(cfg, OperatorEnv::default(), OrgIdentity::for_ip(ip(x)));
            e.refresh_org(&w.idx);
            assert_eq!(ipd(&e, &w, x).status, ScopeStatus::InScope);
            assert!(!e.org().registrable_domains.iter().any(|d| d.starts_with("tenant")), "{:?}", e.org().registrable_domains);
            for s in &sans[..3] {
                assert_ne!(named(&e, &w, s).status, ScopeStatus::InScope, "{} must not be InScope", s);
            }
            assert_ne!(e.ctx(&w.idx).classify_name("tenant1.com", true).status, ScopeStatus::InScope, "no apex domain");
            // and nothing co-hosted reaches /etc/hosts
            assert!(e.hosts_policy(&w.idx).in_scope.is_empty());
        }
        // a CDN cert (O=Cloudflare) with only two names is shared too
        let mut w = World::new();
        w.add(cert("cf", &[x], "sni.cloudflaressl.com", &["sni.cloudflaressl.com", "www.victim.com"], Some("Cloudflare, Inc."), false));
        w.add(res("www.victim.com", x, ResolveVia::Observed(HostnameSource::CertSan)));
        let e = engine(scope(&["10.129.100.177/32"]), OperatorEnv::default(), OrgIdentity::for_ip(ip(x)));
        assert_ne!(named(&e, &w, "www.victim.com").status, ScopeStatus::InScope);
    }

    #[test]
    fn srv_owner_names_take_their_zone_and_odd_names_are_never_asked_about() {
        assert_eq!(srv_zone("_ldap._tcp.forge.lab").as_deref(), Some("forge.lab"));
        assert_eq!(srv_zone("_ldap._tcp.dc._msdcs.corp.local").as_deref(), Some("dc._msdcs.corp.local"));
        assert_eq!(srv_zone("www.forge.lab"), None);
        assert_eq!(srv_zone("_x"), None);
        for n in ["_ldap._tcp.forge.lab", "ironclad", "WORKGROUP", "dc._msdcs.corp.local"] {
            assert!(never_ask_about(n), "{}", n);
        }
        for n in ["forge.lab", "www.forge.lab", "box.htb"] {
            assert!(!never_ask_about(n), "{}", n);
        }
        // the SRV record of an in-scope zone is in scope with it
        let x = "10.129.100.177";
        let mut w = World::new();
        w.add(hn("www.box5.htb", &[HostnameSource::Redirect]));
        w.add(res("www.box5.htb", x, ResolveVia::Observed(HostnameSource::Redirect)));
        let e = engine(scope(&["10.129.100.177/32"]), OperatorEnv::default(), OrgIdentity::for_ip(ip(x)));
        assert_scope!(e.ctx(&w.idx).classify_name("box5.htb", true), InScope, "observed_on");
        assert_scope!(e.ctx(&w.idx).classify_name("_ldap._tcp.box5.htb", false), InScope, "observed_on");
    }

    #[test]
    fn s1_a_domain_gets_5c_only_from_a_non_san_observation() {
        let x = "10.129.100.177";
        let mut w = World::new();
        w.add(cert("small", &[x], "web.box.htb", &["web.box.htb"], None, true));
        w.add(res("web.box.htb", x, ResolveVia::Observed(HostnameSource::CertSan)));
        let e = engine(scope(&["10.129.100.177/32"]), OperatorEnv::default(), OrgIdentity::for_ip(ip(x)));
        // the name binds through its small cert …
        assert_scope!(named(&e, &w, "web.box.htb"), InScope, "observed_on");
        // … but the zone does not get 5c from a SAN
        assert_scope!(e.ctx(&w.idx).classify_name("box.htb", true), PendingApproval, "unlinked");
        // a name first bound from the cert and later seen in a redirect (Hostname.via keeps both;
        // the Resolution's scalar via stays CertSan) counts as a non-SAN observation
        let mut w2 = w.idx.iter().cloned().fold(World::new(), |mut acc, f| {
            acc.add(f.rec.fact);
            acc
        });
        w2.add(hn("web.box.htb", &[HostnameSource::CertSan, HostnameSource::Redirect]));
        assert_scope!(e.ctx(&w2.idx).classify_name("box.htb", true), InScope, "observed_on");
        // the same when a DNS answer at the target replaced the Resolution's via (`www.forge.lab` came
        // from the seed's redirect, then dnsx answered for it) ...
        let mut w3 = World::new();
        w3.add(hn("www.box3.htb", &[HostnameSource::Redirect, HostnameSource::DnsAnswer]));
        w3.add(res("www.box3.htb", x, ResolveVia::TargetDns));
        assert_scope!(e.ctx(&w3.idx).classify_name("box3.htb", true), InScope, "observed_on");
        // … but a name only a DNS answer or a SAN produced gives the zone nothing
        let mut w4 = World::new();
        w4.add(hn("www.box4.htb", &[HostnameSource::CertSan, HostnameSource::DnsAnswer]));
        w4.add(res("www.box4.htb", x, ResolveVia::TargetDns));
        assert_scope!(e.ctx(&w4.idx).classify_name("box4.htb", true), PendingApproval, "unlinked");
        // a redirect into it does
        w.add(res("box.htb", x, ResolveVia::Observed(HostnameSource::Redirect)));
        let e = engine(scope(&["10.129.100.177/32"]), OperatorEnv::default(), OrgIdentity::for_ip(ip(x)));
        assert_scope!(e.ctx(&w.idx).classify_name("box.htb", true), InScope, "observed_on");
        // as does NTLM
        let mut w = World::new();
        w.add(Fact::NtlmInfo(NtlmInfo { ip: ip(x), port: 445, netbios_domain: "BOX".into(), dns_domain: "corp.box2.htb".into(), dns_computer: "dc.corp.box2.htb".into(), os_build: "".into() }));
        let e = engine(scope(&["10.129.100.177/32"]), OperatorEnv::default(), OrgIdentity::for_ip(ip(x)));
        assert_scope!(e.ctx(&w.idx).classify_name("box2.htb", true), InScope, "observed_on");
    }

    #[test]
    fn d11_body_names_bind_only_under_bound_or_lab_domains() {
        let x = "10.129.100.177";
        let mut w = World::new();
        w.add(res("api.box.htb", x, ResolveVia::Observed(HostnameSource::Js)));
        w.add(res("cdn.thirdparty.com", x, ResolveVia::Observed(HostnameSource::Body)));
        w.add(hn("cdn.thirdparty.com", &[HostnameSource::Body]));
        let e = engine(scope(&["10.129.100.177/32"]), OperatorEnv::default(), OrgIdentity::for_ip(ip(x)));
        assert_scope!(named(&e, &w, "api.box.htb"), InScope, "observed_on");
        assert_scope!(named(&e, &w, "cdn.thirdparty.com"), OutOfScope, "external_reference");
    }

    // ---- nameservers and the endpoint check ------------------------------------------

    #[test]
    fn s2_a_nameserver_takes_its_domains_scope_and_a_cloud_ns_parks() {
        let seed = "198.51.100.10";
        let mut w = World::new();
        w.add(hn("www.client.com", &[HostnameSource::Operator]));
        let ns_fact = w.add(ns("client.com", "205.251.192.10", Some("ns-123.awsdns-45.com")));
        let mut e = engine(ScopeConfig::default(), OperatorEnv::default(), OrgIdentity::for_name("www.client.com", Some(ip(seed))));
        e.refresh_org(&w.idx);
        // the zone is in scope, so the nameserver fact is, and dns-axfr is claimed …
        assert_scope!(st(&e, &w, ns_fact), InScope, "org_domain");
        // ... but its endpoint is an AWS address: park on an Endpoint approval
        let v = e.endpoint(&EndpointQuery { target: &TargetKind::Host, req: ScopeReq::InScope, trigger: &w.fact(ns_fact), bound: &[], resolvers: &[], resolves_name: false }, &w.idx);
        match v {
            EndpointVerdict::Park { failing } => {
                assert_eq!(failing.len(), 1);
                assert_eq!(failing[0].0, ip("205.251.192.10"));
                assert_scope!(failing[0].1.clone(), ThirdParty, "provider:aws");
            }
            other => panic!("{:?}", other),
        }
        // an approved third party stays ThirdParty, with the `approved` reason prefix, and passes
        // only for approved_third_party lanes
        e.approve_third_party(ip("205.251.192.10"));
        assert_scope!(ipd(&e, &w, "205.251.192.10"), ThirdParty, "approved:provider:aws");
        assert!(matches!(e.endpoint(&EndpointQuery { target: &TargetKind::Host, req: ScopeReq::ApprovedThirdParty, trigger: &w.fact(ns_fact), bound: &[], resolvers: &[], resolves_name: false }, &w.idx), EndpointVerdict::Admit { .. }));
        assert!(matches!(e.endpoint(&EndpointQuery { target: &TargetKind::Host, req: ScopeReq::InScope, trigger: &w.fact(ns_fact), bound: &[], resolvers: &[], resolves_name: false }, &w.idx), EndpointVerdict::Park { .. }));
    }

    #[test]
    fn endpoint_check_per_target_kind() {
        let x = "10.129.100.177";
        let mut w = World::new();
        let svc = w.add(Fact::Service(Service {
            ip: ip(x),
            port: 445,
            proto: Proto::Tcp,
            canon: "smb".into(),
            name: "".into(),
            product: "".into(),
            version: "".into(),
            extra: "".into(),
            tunnel: "".into(),
            cpe: BTreeSet::new(),
            scripts: BTreeMap::new(),
            fingerprint: "".into(),
        }));
        // www.box.htb is bound to the box, but the public DNS sends it to Cloudflare
        w.add(res("www.box.htb", x, ResolveVia::Observed(HostnameSource::Redirect)));
        w.add(res("www.box.htb", "104.16.9.9", ResolveVia::SystemDns));
        let wr = w.add(webroot("http://www.box.htb:80", x, Some("www.box.htb")));
        let name = w.add(hn("www.box.htb", &[HostnameSource::Redirect]));
        let lonely = w.add(hn("nowhere.box.htb", &[HostnameSource::Body]));
        let other = w.add(host("10.129.100.180"));
        let e = engine(scope(&["10.129.100.177/32"]), OperatorEnv::default(), OrgIdentity::for_ip(ip(x)));
        let admit = |v: EndpointVerdict| matches!(v, EndpointVerdict::Admit { .. });
        // host: the subject IP
        assert!(admit(e.endpoint(&EndpointQuery { target: &TargetKind::Host, req: ScopeReq::InScope, trigger: &w.fact(svc), bound: &[], resolvers: &[], resolves_name: false }, &w.idx)));
        assert!(matches!(e.endpoint(&EndpointQuery { target: &TargetKind::Host, req: ScopeReq::InScope, trigger: &w.fact(other), bound: &[], resolvers: &[], resolves_name: false }, &w.idx), EndpointVerdict::Park { .. }));
        // web_root: the pinned form connects to the bound IP only …
        assert!(admit(e.endpoint(&EndpointQuery { target: &TargetKind::WebRoot, req: ScopeReq::InScope, trigger: &w.fact(wr), bound: &[], resolvers: &[], resolves_name: false }, &w.idx)));
        // … a resolution-form tool would follow DNS to Cloudflare: park
        assert!(matches!(e.endpoint(&EndpointQuery { target: &TargetKind::WebRoot, req: ScopeReq::InScope, trigger: &w.fact(wr), bound: &[], resolvers: &[], resolves_name: true }, &w.idx), EndpointVerdict::Park { .. }));
        // name: every IP the name resolves to
        assert!(matches!(e.endpoint(&EndpointQuery { target: &TargetKind::Name, req: ScopeReq::InScope, trigger: &w.fact(name), bound: &[], resolvers: &[], resolves_name: false }, &w.idx), EndpointVerdict::Park { .. }));
        assert!(matches!(e.endpoint(&EndpointQuery { target: &TargetKind::Name, req: ScopeReq::InScope, trigger: &w.fact(lonely), bound: &[], resolvers: &[], resolves_name: false }, &w.idx), EndpointVerdict::NoEndpoint { .. }));
        // dns: every resolver in {resolvers}
        assert!(admit(e.endpoint(&EndpointQuery { target: &TargetKind::Dns, req: ScopeReq::InScope, trigger: &w.fact(name), bound: &[], resolvers: &[ip(x)], resolves_name: false }, &w.idx)));
        assert!(matches!(e.endpoint(&EndpointQuery { target: &TargetKind::Dns, req: ScopeReq::InScope, trigger: &w.fact(name), bound: &[], resolvers: &[ip(x), ip("8.8.8.8")], resolves_name: false }, &w.idx), EndpointVerdict::Park { .. }));
        assert!(matches!(e.endpoint(&EndpointQuery { target: &TargetKind::Dns, req: ScopeReq::InScope, trigger: &w.fact(name), bound: &[], resolvers: &[], resolves_name: false }, &w.idx), EndpointVerdict::NoEndpoint { .. }));
        // bound:<bind>: the bound fact's IP
        let bound = vec![("dc".to_string(), w.fact(svc))];
        assert!(admit(e.endpoint(&EndpointQuery { target: &TargetKind::Bound("dc".into()), req: ScopeReq::InScope, trigger: &w.fact(name), bound: &bound, resolvers: &[], resolves_name: false }, &w.idx)));
        let bound = vec![("dc".to_string(), w.fact(other))];
        assert!(matches!(e.endpoint(&EndpointQuery { target: &TargetKind::Bound("dc".into()), req: ScopeReq::InScope, trigger: &w.fact(name), bound: &bound, resolvers: &[], resolves_name: false }, &w.idx), EndpointVerdict::Park { .. }));
        assert!(matches!(e.endpoint(&EndpointQuery { target: &TargetKind::Bound("nope".into()), req: ScopeReq::InScope, trigger: &w.fact(name), bound: &bound, resolvers: &[], resolves_name: false }, &w.idx), EndpointVerdict::NoEndpoint { .. }));
        // none: nothing to check
        assert_eq!(e.endpoint(&EndpointQuery { target: &TargetKind::None, req: ScopeReq::InScope, trigger: &w.fact(other), bound: &[], resolvers: &[], resolves_name: false }, &w.idx), EndpointVerdict::Admit { ips: vec![] });
    }

    // ---- downgrades, approvals, networks, users -----------------------------------------------

    #[test]
    fn downgrade_path() {
        let x = "10.129.100.177";
        let mut w = World::new();
        let h = w.add(host(x));
        let r = w.add(res("box.htb", x, ResolveVia::Observed(HostnameSource::Redirect)));
        let mut e = engine(scope(&["10.129.100.177/32"]), OperatorEnv::default(), OrgIdentity::for_ip(ip(x)));
        // apply the first pass the way the supervisor does (set_scope, then the index)
        let first = e.reclassify(&w.idx);
        assert_eq!(first.len(), w.idx.len());
        for c in &first {
            let mut f = w.idx.get(c.fact_id).unwrap().clone();
            f.rec.scope = c.to.status;
            f.scope_reason = c.to.reason.clone();
            w.idx.insert(f);
        }
        assert!(e.reclassify(&w.idx).is_empty(), "a second pass is quiet");
        // the operator excludes the box mid-hunt
        let mut cfg = e.config().clone();
        cfg.exclude.push(ScopeEntry::parse(x).unwrap());
        let changes = e.reload(cfg, OperatorEnv::default(), &w.idx);
        let by_id: BTreeMap<i64, &crate::scope::ScopeChange> = changes.iter().map(|c| (c.fact_id, c)).collect();
        assert!(by_id[&h].is_downgrade() && by_id[&r].is_downgrade());
        assert_scope!(by_id[&h].to.clone(), OutOfScope, "excluded");
        assert_eq!(downgrade_requests(7, &changes, &w.idx), vec![crate::scope::HostsReq::Remove { eng: 7, name: "box.htb".into() }]);
        // facts move in either direction: a fresh engine upgrades the stale OutOfScope row
        let mut e2 = engine(scope(&["10.129.100.177/32"]), OperatorEnv::default(), OrgIdentity::for_ip(ip(x)));
        let mut f = w.idx.get(h).unwrap().clone();
        f.rec.scope = ScopeStatus::OutOfScope;
        w.idx.insert(f);
        assert!(e2.reclassify(&w.idx).iter().any(|c| c.fact_id == h && c.is_upgrade()));
    }

    #[test]
    fn declines_and_networks() {
        let mut w = World::new();
        let n = w.add(Fact::Network(Network { cidr: net("10.129.0.0/16"), via: "snmp".into() }));
        let pool = w.add(Fact::Network(Network { cidr: net("10.10.14.0/24"), via: "route".into() }));
        let env = OperatorEnv { vpn_client_pools: vec![net("10.10.14.0/23")], ..OperatorEnv::default() };
        let mut e = engine(ScopeConfig::default(), env, OrgIdentity::for_ip(ip("10.129.100.177")));
        let d = st(&e, &w, n);
        assert_scope!(d.clone(), PendingApproval, "network");
        assert_eq!(approval_kind(FactKind::Network, &d), Some(ApprovalKind::ScopeNetwork));
        assert_scope!(st(&e, &w, pool), OutOfScope, "operator_or_special");
        // a declined host is out; a declined third party too
        e.decline(Subject::Ip(ip("10.129.100.190")));
        assert_scope!(ipd(&e, &w, "10.129.100.190"), OutOfScope, "declined");
        e.decline(Subject::Ip(ip("104.16.1.1")));
        assert_scope!(ipd(&e, &w, "104.16.1.1"), OutOfScope, "declined");
        // step 2 is never approvable
        e.approve(Subject::Ip(ip("10.10.14.37")));
        assert_scope!(ipd(&e, &w, "10.10.14.37"), OutOfScope, "operator_or_special");
        // nor is an exclusion
        let mut e = engine(ScopeConfig { exclude: vec![ScopeEntry::parse("10.129.100.191").unwrap()], ..ScopeConfig::default() }, OperatorEnv::default(), OrgIdentity::default());
        e.approve(Subject::Ip(ip("10.129.100.191")));
        assert_scope!(ipd(&e, &w, "10.129.100.191"), OutOfScope, "excluded");
    }

    #[test]
    fn users_map_netbios_through_domain_info() {
        let mut w = World::new();
        w.add(Fact::DomainInfo(DomainInfo { dns_name: "forge.lab".into(), netbios: Some("FORGE".into()), sid: None, functional_level: None, forest: None, base_dn: None }));
        let u = w.add(Fact::User(User { principal: "jdoe".into(), domain: Some("FORGE".into()), sources: BTreeSet::new(), display_name: None }));
        let v = w.add(Fact::User(User { principal: "x".into(), domain: Some("OTHER".into()), sources: BTreeSet::new(), display_name: None }));
        let mut org = OrgIdentity::for_ip(ip("172.30.77.10"));
        org.registrable_domains.insert("forge.lab".into());
        let e = engine(ScopeConfig::default(), OperatorEnv::default(), org);
        assert_scope!(st(&e, &w, u), InScope, "org_domain");
        assert_scope!(st(&e, &w, v), PendingApproval, "unmapped_netbios");
    }

    #[test]
    fn beskar_endpoint_addresses_are_never_touched() {
        let mut w = World::new();
        w.add(res("github.com", "140.82.121.4", ResolveVia::SystemDns));
        w.add(res("github.com", "140.82.121.5", ResolveVia::TargetDns));
        let e = engine(scope(&["140.82.0.0/16"]), OperatorEnv::default(), OrgIdentity::default()).with_endpoint_addrs(BTreeSet::from([ip("185.199.108.133")]));
        assert_scope!(ipd(&e, &w, "140.82.121.4"), OutOfScope, "operator_or_special");
        assert_scope!(ipd(&e, &w, "140.82.121.5"), InScope, "explicit");
        assert_scope!(ipd(&e, &w, "185.199.108.133"), OutOfScope, "operator_or_special");
    }

    #[test]
    fn the_bundled_ranges_drive_step_6() {
        let w = World::new();
        let e = ScopeEngine::new(ScopeConfig::default(), OperatorEnv::default(), OrgIdentity::for_ip(ip("10.129.100.177")));
        assert_scope!(e.classify_ip(ip("104.16.132.229"), &w.idx), ThirdParty, "provider:cloudflare");
        assert_scope!(e.classify_ip(ip("10.129.100.177"), &w.idx), InScope, "seed");
    }

    // ---- store fixtures (foreign keys are enforced) -----------------------

    #[tokio::test]
    async fn classify_and_set_scope_against_a_real_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = StoreHandle::open(&dir.path().join("beskar-v2.db")).unwrap();
        let eng = store.create_engagement(Some("t7".into())).await.unwrap();
        let x = "10.129.100.177";
        let recs: Vec<crate::fact::FactRecord> = [host(x), res("box.htb", x, ResolveVia::Observed(HostnameSource::Redirect)), host("10.129.100.180")]
            .into_iter()
            .map(|fact| crate::fact::FactRecord {
                fact,
                prov: Provenance { lane_id: "web-probe".into(), parser: "httpx_jsonl".into(), tool: "httpx".into(), run_id: None, evidence: "".into(), ts: 1 },
                confidence: Confidence::Observed,
                depth: 0,
                scope: ScopeStatus::PendingApproval,
            })
            .collect();
        store.upsert_facts(eng, recs).await.unwrap();
        let mut idx = FactIndex::new();
        for f in store.query_facts(crate::fact::store::FactQuery { eng, ..Default::default() }).await.unwrap() {
            idx.insert(f);
        }
        let mut e = engine(scope(&["10.129.100.177/32"]), OperatorEnv::default(), OrgIdentity::for_ip(ip(x)));
        for c in e.reclassify(&idx) {
            store.set_scope(c.fact_id, c.to.status, &c.to.reason).await.unwrap();
        }
        let stored = store.query_facts(crate::fact::store::FactQuery { eng, scopes: vec![ScopeStatus::InScope], ..Default::default() }).await.unwrap();
        let ids: BTreeSet<String> = stored.iter().map(|f| f.rec.fact.identity()).collect();
        assert_eq!(ids, BTreeSet::from(["10.129.100.177".to_string(), "box.htb|10.129.100.177".to_string()]));
        assert!(stored.iter().any(|f| f.scope_reason.starts_with("observed_on")));
    }
}
