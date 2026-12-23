//! Derivations D1 to D14: pure rules that emit `Derived` facts at ingest from a new fact and the
//! `FactIndex`. Records carry `Confidence::Derived`, parser `derive:dN` and the placeholder scope
//! `PendingApproval`; `classify()` sets the real one. D8 and D11 bind a name to an IP only within
//! limits: no cert with more than `max_san_set` names or a shared issuer, and public-suffix names only
//! under a seed-bound or explicit registrable domain.
use super::model::{AttrClause, LaneSet};
use super::trigger;
use crate::fact::identity;
use crate::fact::merge::DERIVED_PARSER;
use crate::fact::model::*;
use crate::fact::store::StoredFact;
use crate::fact::validate;
use crate::fact::{FactIndex, FactRecord};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Lab suffixes: names under them bind from page bodies/JS without seed-bound evidence (D11).
pub const LAB_SUFFIXES: &[&str] = &["htb", "thm", "vl", "offsec"];

/// Default of `ScopeConfig::max_san_set`.
pub const DEFAULT_MAX_SAN_SET: usize = 8;

/// Issuer/`O=` markers of shared CDN certificates; `scope::generic` covers CAs, clouds and hosters.
/// Either one means "shared": no SAN binds.
const SHARED_CERT_MARKERS: &[&str] = &["cloudflare", "akamai", "fastly", "incapsula", "imperva", "sucuri", "stackpath", "edgecast", "cloudfront", "azureedge"];

/// Hunt-level inputs a few derivations need. `Default` is what [`derive`] uses.
#[derive(Clone, Copy, Debug)]
pub struct DeriveOpts<'a> {
    /// `ScopeConfig::max_san_set`
    pub max_san_set: usize,
    /// Registrable domains that are seed-bound (`OrgIdentity::registrable_domains`) or explicitly in
    /// scope (domain/wildcard entries). An InScope `Domain` fact counts too.
    pub bound_domains: Option<&'a BTreeSet<String>>,
    /// the lane set, for D6 (`Unmatched`); without it D6 does not run
    pub lanes: Option<&'a LaneSet>,
}

impl Default for DeriveOpts<'_> {
    fn default() -> Self {
        DeriveOpts { max_san_set: DEFAULT_MAX_SAN_SET, bound_domains: None, lanes: None }
    }
}

pub fn derive(fact: &StoredFact, index: &FactIndex) -> Vec<FactRecord> {
    derive_with(fact, index, &DeriveOpts::default())
}

/// [`derive`] with the hunt's options.
pub fn derive_with(fact: &StoredFact, index: &FactIndex, opts: &DeriveOpts<'_>) -> Vec<FactRecord> {
    let mut out = Out { recs: Vec::new() };
    match &fact.rec.fact {
        Fact::Resolution(r) => {
            d1_from_resolution(fact, r, index, &mut out);
            d10_from_resolution(fact, r, index, &mut out);
            d13_from_resolution(fact, r, index, &mut out);
            d14(fact, r.ip, index, &mut out, &format!("{} resolves to", r.name));
        }
        Fact::Service(s) => {
            d1_from_service(fact, s, index, &mut out);
            d5(fact, s.ip, index, &mut out);
            d10_from_dns_service(fact, s, index, &mut out);
            if let Some(lanes) = opts.lanes {
                d6(fact, s, lanes, &mut out);
            }
        }
        Fact::Hostname(h) => {
            d2(fact, &h.fqdn, &mut out);
            d11(fact, h, index, opts, &mut out);
        }
        Fact::NtlmInfo(n) => {
            d3(fact, n, &mut out);
            d5(fact, n.ip, index, &mut out);
            d14(fact, n.ip, index, &mut out, "NTLM info was read on");
        }
        Fact::WebRoot(w) => d4(fact, w, &mut out),
        Fact::Cred(c) => d7_cred(fact, c, &mut out),
        Fact::Access(a) => d7_access(fact, a, &mut out),
        Fact::Cert(c) => d8(fact, c, index, opts, &mut out),
        Fact::DnsRecord(d) => {
            d2_zone(fact, d, &mut out);
            d9(fact, d, index, &mut out);
            d10_from_record(fact, d, index, &mut out);
            d13_from_record(fact, d, index, &mut out);
            if let (RType::A | RType::Aaaa, Ok(a)) = (d.rtype, d.value.trim().parse::<IpAddr>()) {
                d14(fact, a, index, &mut out, &format!("{} {} answer", d.name, <&str>::from(d.rtype)));
            }
        }
        Fact::Dc(d) => {
            d10_from_dc(fact, d, index, &mut out);
            d14(fact, d.ip, index, &mut out, &format!("DC of {}", d.domain));
        }
        Fact::Nameserver(n) => d14(fact, n.ip, index, &mut out, &format!("nameserver for {}", n.domain)),
        Fact::Vhost(v) => d12(fact, v, index, &mut out),
        _ => {}
    }
    // drop what the index already holds unchanged, and never weaken a Resolution's evidence
    let mut kept: Vec<FactRecord> = Vec::new();
    for r in out.recs {
        let keep = match (index.find(r.fact.kind(), &r.fact.identity()), &r.fact) {
            // a fact only an earlier run knew has now been seen again; the store takes it as new
            (Some(e), _) if e.recalled() => true,
            (Some(e), _) if e.rec.fact == r.fact => false,
            (Some(e), Fact::Resolution(new)) => match &e.rec.fact {
                Fact::Resolution(old) => via_rank(new.via) > via_rank(old.via),
                _ => true,
            },
            _ => true,
        };
        if keep && !kept.iter().any(|x| x.fact == r.fact) {
            kept.push(r);
        }
    }
    kept
}

/// How strong a binding's evidence is, so a weaker one never overwrites a stronger one through the
/// scalar merge: page/JS < certificate < everything else.
fn via_rank(v: ResolveVia) -> u8 {
    match v {
        ResolveVia::Observed(HostnameSource::Body | HostnameSource::Js) => 1,
        ResolveVia::Observed(HostnameSource::CertSan | HostnameSource::CertCn) => 2,
        _ => 3,
    }
}

// ---------------------------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------------------------

/// The registrable domain (eTLD+1 by the bundled PSL; for non-public suffixes such as `.htb` the
/// last two labels). `None` for a single label or a bare public suffix.
pub fn registrable(name: &str) -> Option<String> {
    let n = identity::name(name);
    if !n.contains('.') {
        return None;
    }
    psl::domain_str(&n).map(str::to_string)
}

/// Is the name under a known public suffix (ICANN or private section of the PSL)?
pub fn is_public_name(name: &str) -> bool {
    let n = identity::name(name);
    psl::suffix(n.as_bytes()).is_some_and(|s| s.is_known())
}

/// Is the name under a lab suffix (`.htb`, `.thm`, `.vl`, `.offsec`)?
pub fn is_lab_name(name: &str) -> bool {
    let n = identity::name(name);
    n.contains('.') && n.rsplit('.').next().is_some_and(|tld| LAB_SUFFIXES.contains(&tld))
}

/// `Public` for a name under a known public suffix, else `Internal`.
pub fn domain_kind(name: &str) -> DomainKind {
    if is_public_name(name) {
        DomainKind::Public
    } else {
        DomainKind::Internal
    }
}

/// Is `name`'s registrable domain seed-bound or explicitly in scope?
pub fn domain_bound(name: &str, index: &FactIndex, opts: &DeriveOpts<'_>) -> bool {
    let Some(reg) = registrable(name) else { return false };
    if opts.bound_domains.is_some_and(|b| b.contains(&reg)) {
        return true;
    }
    index.find(FactKind::Domain, &reg).is_some_and(|d| d.rec.scope == ScopeStatus::InScope)
}

fn host_ok(name: &str) -> Option<String> {
    validate::hostname(name, false).ok()
}

/// A Host (or a port/service on the IP) is InScope.
fn ip_in_scope(index: &FactIndex, ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if let Some(h) = index.find(FactKind::Host, &ip.to_string()) {
        return h.rec.scope == ScopeStatus::InScope;
    }
    index.of_subject(&Subject::Ip(ip)).iter().any(|f| matches!(f.rec.fact.kind(), FactKind::Port | FactKind::Service) && f.rec.scope == ScopeStatus::InScope)
}

fn is_web(s: &Service) -> bool {
    matches!(s.canon.to_ascii_lowercase().as_str(), "http" | "https")
}

fn is_dns(s: &Service) -> bool {
    s.canon.eq_ignore_ascii_case("dns") || s.canon.eq_ignore_ascii_case("domain")
}

/// In-scope DNS servers exist, so `{resolvers}` pointed at the target's DNS (D9/D10 attribution).
fn target_dns_known(index: &FactIndex) -> bool {
    index.of_kind(FactKind::Service).iter().any(|f| f.rec.scope == ScopeStatus::InScope && matches!(&f.rec.fact, Fact::Service(s) if is_dns(s)))
        || index.of_kind(FactKind::Nameserver).iter().any(|f| f.rec.scope == ScopeStatus::InScope)
}

/// A record's answers came from the target's DNS: `dig @{host}`, or a dnsx run while in-scope
/// resolvers existed (the renderer lists only those).
fn from_target_dns(src: &StoredFact, index: &FactIndex) -> bool {
    src.rec.prov.tool == "dig" || target_dns_known(index)
}

// ---------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------

struct Out {
    recs: Vec<FactRecord>,
}

impl Out {
    /// A derived record from `srcs` (the first is the triggering fact).
    fn push(&mut self, d: &str, srcs: &[&StoredFact], mut fact: Fact, evidence: String) {
        fact.canonicalize();
        let subject = fact.subject();
        let depth = srcs.iter().map(|s| if s.rec.fact.subject() == subject { s.rec.depth } else { s.rec.depth.saturating_add(1) }).min().unwrap_or(0);
        self.recs.push(FactRecord {
            fact,
            prov: Provenance { lane_id: String::new(), parser: format!("{}:{}", DERIVED_PARSER, d), tool: String::new(), run_id: srcs.first().and_then(|s| s.rec.prov.run_id), evidence, ts: 0 },
            confidence: Confidence::Derived,
            depth,
            scope: ScopeStatus::PendingApproval,
        });
    }
}

fn hostname_fact(fqdn: &str, via: HostnameSource) -> Fact {
    Fact::Hostname(Hostname { fqdn: fqdn.to_string(), via: BTreeSet::from([via]) })
}

fn resolution(name: &str, ip: IpAddr, via: ResolveVia) -> Fact {
    Fact::Resolution(Resolution { name: name.to_string(), ip: ip.to_canonical(), via })
}

// ---------------------------------------------------------------------------------------------
// D1 to D13
// ---------------------------------------------------------------------------------------------

/// D1: an InScope `Resolution{name, ip}` plus a web `Service` on that IP gives a `Vhost` per web port.
fn d1_from_resolution(src: &StoredFact, r: &Resolution, index: &FactIndex, out: &mut Out) {
    if src.rec.scope != ScopeStatus::InScope {
        return;
    }
    let Some(name) = host_ok(&r.name) else { return };
    for f in index.of_subject(&Subject::Ip(r.ip.to_canonical())) {
        if let Fact::Service(s) = &f.rec.fact {
            if is_web(s) {
                out.push("d1", &[src, f], Fact::Vhost(Vhost { ip: s.ip, port: s.port, hostname: name.clone() }), format!("{} resolves to {} with a web service on {}", name, s.ip, s.port));
            }
        }
    }
}

/// D1, the other order: a web `Service` × every InScope `Resolution` to its IP.
fn d1_from_service(src: &StoredFact, s: &Service, index: &FactIndex, out: &mut Out) {
    if !is_web(s) {
        return;
    }
    let ip = s.ip.to_canonical();
    for f in index.of_kind(FactKind::Resolution) {
        if let Fact::Resolution(r) = &f.rec.fact {
            if f.rec.scope == ScopeStatus::InScope && r.ip.to_canonical() == ip {
                if let Some(name) = host_ok(&r.name) {
                    out.push("d1", &[f, src], Fact::Vhost(Vhost { ip, port: s.port, hostname: name.clone() }), format!("{} resolves to {} with a web service on {}", name, ip, s.port));
                }
            }
        }
    }
}

/// D2: `Hostname` → `Domain` (registrable, or the last two labels for non-public suffixes).
fn d2(src: &StoredFact, fqdn: &str, out: &mut Out) {
    let Some(name) = host_ok(fqdn) else { return };
    let Some(reg) = registrable(&name) else { return };
    out.push("d2", &[src], Fact::Domain(Domain { kind: domain_kind(&reg), name: reg.clone() }), format!("registrable domain of {}", name));
}

/// D2 for zones: the owner of an NS record is a zone, so it is a `Domain` too (a delegated
/// sub-zone included). SOA owners are left out: a resolver may answer a non-apex name's SOA
/// question with its zone's record.
fn d2_zone(src: &StoredFact, d: &DnsRecord, out: &mut Out) {
    if d.rtype != RType::Ns {
        return;
    }
    let Ok(zone) = validate::domain(&d.name) else { return };
    out.push("d2", &[src], Fact::Domain(Domain { kind: domain_kind(&zone), name: zone.clone() }), format!("{} is a zone (NS {})", zone, d.value.trim()));
}

/// D3: `NtlmInfo` on IP X gives the computer's name, its domain, `DomainInfo` and the observed
/// binding `dns_computer -> X`.
fn d3(src: &StoredFact, n: &NtlmInfo, out: &mut Out) {
    let ev = |what: &str| format!("NTLM info on {}:{}: {}", n.ip, n.port, what);
    if let Ok(computer) = validate::hostname(&n.dns_computer, true) {
        out.push("d3", &[src], hostname_fact(&computer, HostnameSource::Ntlm), ev(&format!("computer {}", computer)));
        if computer.contains('.') {
            out.push("d3", &[src], resolution(&computer, n.ip, ResolveVia::Observed(HostnameSource::Ntlm)), ev(&format!("{} observed on {}", computer, n.ip)));
        }
    }
    if let Ok(dom) = validate::domain(&n.dns_domain) {
        out.push("d3", &[src], Fact::Domain(Domain { kind: domain_kind(&dom), name: dom.clone() }), ev(&format!("domain {}", dom)));
        let netbios = validate::word(n.netbios_domain.trim()).ok();
        out.push("d3", &[src], Fact::DomainInfo(DomainInfo { dns_name: dom.clone(), netbios, sid: None, functional_level: None, forest: None, base_dn: None }), ev(&format!("AD domain {}", dom)));
    }
}

/// D4: a web root that redirects to a new host on IP X gives `Hostname{via: Redirect}` and the
/// observed binding `host -> X`.
fn d4(src: &StoredFact, w: &WebRoot, out: &mut Out) {
    let Some(target) = w.redirect_target.as_deref().filter(|t| !t.trim().is_empty()) else { return };
    let Ok(base) = url::Url::parse(w.base_url.trim()) else { return };
    let Ok(to) = base.join(target.trim()) else { return };
    let Some(url::Host::Domain(host)) = to.host() else { return };
    let Some(name) = host_ok(host) else { return };
    let own = w.hostname.as_deref().map(identity::name);
    if own.as_deref() == Some(name.as_str()) {
        return;
    }
    let ev = format!("{} redirects to {}", w.base_url, to);
    out.push("d4", &[src], hostname_fact(&name, HostnameSource::Redirect), ev.clone());
    out.push("d4", &[src], resolution(&name, w.ip, ResolveVia::Observed(HostnameSource::Redirect)), ev);
}

/// D5: Kerberos (88) plus LDAP (389) or SMB (445) on one IP → `Dc`. The domain comes from the
/// IP's `NtlmInfo` when there is one (so D5 runs again when that arrives).
fn d5(src: &StoredFact, ip: IpAddr, index: &FactIndex, out: &mut Out) {
    let ip = ip.to_canonical();
    let facts = index.of_subject(&Subject::Ip(ip));
    let mut ports: BTreeSet<u16> = facts
        .iter()
        .filter_map(|f| match &f.rec.fact {
            Fact::Service(s) => Some(s.port),
            _ => None,
        })
        .collect();
    if let Fact::Service(s) = &src.rec.fact {
        ports.insert(s.port);
    }
    if !(ports.contains(&88) && (ports.contains(&389) || ports.contains(&445))) {
        return;
    }
    let mut roles = BTreeSet::new();
    for (p, role) in [(88, "kdc"), (389, "ldap"), (636, "ldaps"), (445, "smb"), (3268, "gc"), (3269, "gc")] {
        if ports.contains(&p) {
            roles.insert(role.to_string());
        }
    }
    let ntlm = match &src.rec.fact {
        Fact::NtlmInfo(n) => Some(n.dns_domain.clone()),
        _ => facts.iter().find_map(|f| match &f.rec.fact {
            Fact::NtlmInfo(n) => Some(n.dns_domain.clone()),
            _ => None,
        }),
    };
    let domain = ntlm.and_then(|d| validate::domain(&d).ok()).unwrap_or_default();
    let srcs: Vec<&StoredFact> = std::iter::once(src).chain(facts.iter().copied().filter(|f| f.id != src.id && f.rec.fact.kind() == FactKind::Service)).collect();
    out.push("d5", &srcs, Fact::Dc(Dc { ip, domain, roles, srv_evidence: BTreeSet::new() }), format!("Kerberos and LDAP/SMB on {}", ip));
}

/// A `when` clause that names the service specifically (not a wildcard): canon/name/port.
fn specific(c: &AttrClause) -> bool {
    let not_unknown = |v: &serde_json::Value| v.as_str().is_none_or(|s| !s.eq_ignore_ascii_case("unknown"));
    match c {
        AttrClause::Eq(a, v) => matches!(a.as_str(), "canon" | "name" | "port") && not_unknown(v),
        AttrClause::In(a, vs) => matches!(a.as_str(), "canon" | "name" | "port") && vs.iter().any(not_unknown),
        AttrClause::Matches(a, _) => matches!(a.as_str(), "canon" | "name"),
        AttrClause::PortIn(_) => true,
        AttrClause::Any(cs) => cs.iter().any(specific),
        _ => false,
    }
}

/// D6: a `Service` that no specific lane matched (only wildcards did) becomes `Unmatched` for the
/// LLM fallback.
fn d6(src: &StoredFact, s: &Service, lanes: &LaneSet, out: &mut Out) {
    let matched = lanes.lanes.iter().any(|l| !l.internal && l.when.fact == FactKind::Service && l.when.attrs.iter().any(specific) && trigger::pat_matches(&l.when, &src.rec.fact));
    if !matched {
        out.push("d6", &[src], Fact::Unmatched(Unmatched { ip: s.ip, port: s.port, proto: s.proto, canon: s.canon.clone() }), format!("no lane matched {}/{} {}", s.port, <&str>::from(s.proto), s.canon));
    }
}

/// D7: a real secret becomes a `Handoff`. Community strings and anonymous access are findings
/// amban2 keeps exploiting itself; they never hand off.
fn d7_cred(src: &StoredFact, c: &Cred, out: &mut Out) {
    let reason = match c.kind {
        CredKind::Password => HandoffReason::Password,
        CredKind::NtlmHash => HandoffReason::NtlmHash,
        CredKind::Cracked => HandoffReason::Cracked,
        CredKind::DefaultLogin => HandoffReason::DefaultLogin,
        CredKind::ApiKey => HandoffReason::ApiKey,
        CredKind::PrivateKey => HandoffReason::PrivateKey,
        CredKind::CommunityString => return,
    };
    out.push("d7", &[src], Fact::Handoff(Handoff { subject: c.ip.to_canonical().to_string(), reason, fact_id: src.id }), format!("{:?} for {} on {}", c.kind, c.principal, c.ip));
}

/// D7, shell evidence: an `Access` at level `shell`.
fn d7_access(src: &StoredFact, a: &Access, out: &mut Out) {
    if !a.level.eq_ignore_ascii_case("shell") {
        return;
    }
    let subject = match a.port {
        Some(p) => format!("{}:{}", a.ip.to_canonical(), p),
        None => a.ip.to_canonical().to_string(),
    };
    out.push("d7", &[src], Fact::Handoff(Handoff { subject, reason: HandoffReason::ShellEvidence, fact_id: src.id }), format!("shell access on {}", a.ip));
}

/// Certificate tests: at most `max_san_set` names, no generic/shared issuer or `O=`.
pub fn cert_binds(c: &Cert, max_san_set: usize) -> bool {
    let names = if c.sans.is_empty() { usize::from(c.cn.is_some()) } else { c.sans.len() };
    let shared = |v: &Option<String>| {
        v.as_deref().is_some_and(|s| {
            let l = s.to_ascii_lowercase();
            crate::scope::generic::is_generic_org(s) || SHARED_CERT_MARKERS.iter().any(|m| l.contains(m))
        })
    };
    names <= max_san_set && !shared(&c.issuer) && !shared(&c.org)
}

/// D8: every non-wildcard SAN/CN gives `Hostname{via: CertSan|CertCn}`, plus the observed binding
/// `name -> X` for each InScope X in `served_by`, only when the cert passes [`cert_binds`] and a
/// public-suffix name's registrable domain is already seed-bound or explicit.
fn d8(src: &StoredFact, c: &Cert, index: &FactIndex, opts: &DeriveOpts<'_>, out: &mut Out) {
    let xs: Vec<IpAddr> = c.served_by.iter().map(|(ip, _)| ip.to_canonical()).filter(|ip| ip_in_scope(index, *ip)).collect::<BTreeSet<_>>().into_iter().collect();
    if xs.is_empty() {
        return;
    }
    let binds = cert_binds(c, opts.max_san_set);
    let mut names: Vec<(String, HostnameSource)> = c.sans.iter().map(|s| (s.clone(), HostnameSource::CertSan)).collect();
    if let Some(cn) = &c.cn {
        if !c.sans.contains(cn) {
            names.push((cn.clone(), HostnameSource::CertCn));
        }
    }
    let short: String = c.sha256.chars().take(16).collect();
    let on: String = xs.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",");
    let ev = |what: &str| format!("cert {} on {}: {}", short, on, what);
    for (raw, via) in names {
        let raw = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(base) = raw.strip_prefix("*.") {
            if let Ok(d) = validate::domain(base) {
                if registrable(&d).is_some() {
                    out.push("d8", &[src], Fact::Domain(Domain { kind: domain_kind(&d), name: d.clone() }), ev(&format!("wildcard {}", raw)));
                }
            }
            continue;
        }
        let Some(name) = host_ok(&raw) else { continue };
        out.push("d8", &[src], hostname_fact(&name, via), ev(&name));
        if binds && (!is_public_name(&name) || domain_bound(&name, index, opts)) {
            for x in &xs {
                out.push("d8", &[src], resolution(&name, *x, ResolveVia::Observed(via)), ev(&format!("{} observed on {}", name, x)));
            }
        }
    }
}

/// D9: an A/AAAA `DnsRecord` → `Resolution{via: TargetDns|SystemDns}`.
fn d9(src: &StoredFact, d: &DnsRecord, index: &FactIndex, out: &mut Out) {
    let ip: IpAddr = match (d.rtype, d.value.trim().parse::<IpAddr>()) {
        (RType::A, Ok(ip @ IpAddr::V4(_))) | (RType::Aaaa, Ok(ip @ IpAddr::V6(_))) => ip,
        _ => return,
    };
    let Some(name) = host_ok(&d.name) else { return };
    let via = if from_target_dns(src, index) { ResolveVia::TargetDns } else { ResolveVia::SystemDns };
    out.push("d9", &[src], resolution(&name, ip, via), format!("{} {} {}", name, <&str>::from(d.rtype), ip));
}

/// D10: an NS record for D naming n plus a `Resolution{n -> ip}` gives `Nameserver{D, ip, n}`; an
/// SOA/NS answer for D from the target's DNS gives `Nameserver{D, X}` for each InScope DNS service X.
fn d10_from_record(src: &StoredFact, d: &DnsRecord, index: &FactIndex, out: &mut Out) {
    if !matches!(d.rtype, RType::Ns | RType::Soa) {
        return;
    }
    let Ok(zone) = validate::domain(&d.name) else { return };
    if d.rtype == RType::Ns {
        if let Some(ns) = host_ok(&d.value) {
            for f in index.of_subject(&Subject::Name(ns.clone())) {
                if let Fact::Resolution(r) = &f.rec.fact {
                    out.push("d10", &[src, f], Fact::Nameserver(Nameserver { domain: zone.clone(), ip: r.ip, host: Some(ns.clone()) }), format!("NS {} for {} at {}", ns, zone, r.ip));
                }
            }
        }
    }
    if from_target_dns(src, index) {
        for f in index.of_kind(FactKind::Service) {
            if let Fact::Service(s) = &f.rec.fact {
                if is_dns(s) && f.rec.scope == ScopeStatus::InScope {
                    out.push("d10", &[src, f], Fact::Nameserver(Nameserver { domain: zone.clone(), ip: s.ip, host: None }), format!("{} answered {} for {}", s.ip, <&str>::from(d.rtype), zone));
                }
            }
        }
    }
}

/// D10, the other order: a `Resolution{n → ip}` × NS records naming n.
fn d10_from_resolution(src: &StoredFact, r: &Resolution, index: &FactIndex, out: &mut Out) {
    let n = identity::name(&r.name);
    for f in index.of_kind(FactKind::DnsRecord) {
        if let Fact::DnsRecord(d) = &f.rec.fact {
            if d.rtype == RType::Ns && identity::name(&d.value) == n {
                if let Ok(zone) = validate::domain(&d.name) {
                    out.push("d10", &[f, src], Fact::Nameserver(Nameserver { domain: zone.clone(), ip: r.ip, host: Some(n.clone()) }), format!("NS {} for {} at {}", n, zone, r.ip));
                }
            }
        }
    }
}

/// D10: the DC that reports AD domain D and runs DNS is a nameserver for D.
fn d10_from_dc(src: &StoredFact, d: &Dc, index: &FactIndex, out: &mut Out) {
    let Ok(zone) = validate::domain(&d.domain) else { return };
    for f in index.of_subject(&Subject::Ip(d.ip.to_canonical())) {
        if let Fact::Service(s) = &f.rec.fact {
            if is_dns(s) && f.rec.scope == ScopeStatus::InScope {
                out.push("d10", &[src, f], Fact::Nameserver(Nameserver { domain: zone.clone(), ip: s.ip, host: None }), format!("DC for {} runs DNS on {}", zone, s.ip));
            }
        }
    }
}

/// D10, the other order: an InScope DNS service on a DC.
fn d10_from_dns_service(src: &StoredFact, s: &Service, index: &FactIndex, out: &mut Out) {
    if !is_dns(s) || src.rec.scope != ScopeStatus::InScope {
        return;
    }
    for f in index.of_subject(&Subject::Ip(s.ip.to_canonical())) {
        if let Fact::Dc(d) = &f.rec.fact {
            if let Ok(zone) = validate::domain(&d.domain) {
                out.push("d10", &[src, f], Fact::Nameserver(Nameserver { domain: zone.clone(), ip: s.ip, host: None }), format!("DC for {} runs DNS on {}", zone, s.ip));
            }
        }
    }
}

/// D11: a name extracted from a web root on IP X gives `Resolution{name -> X}` only if it came from
/// a header, its registrable domain is seed-bound or explicit, or it is under a lab suffix. It binds
/// only within the page's own domain: a link to another domain says nothing about where it lives.
fn d11(src: &StoredFact, h: &Hostname, index: &FactIndex, opts: &DeriveOpts<'_>, out: &mut Out) {
    let via = if h.via.contains(&HostnameSource::Redirect) {
        HostnameSource::Redirect
    } else if h.via.contains(&HostnameSource::Body) {
        HostnameSource::Body
    } else if h.via.contains(&HostnameSource::Js) {
        HostnameSource::Js
    } else {
        return;
    };
    let Some(run) = src.rec.prov.run_id else { return };
    let Some(name) = host_ok(&h.fqdn) else { return };
    if via != HostnameSource::Redirect && !is_lab_name(&name) && !domain_bound(&name, index, opts) {
        return;
    }
    let roots: Vec<&StoredFact> = index.of_kind(FactKind::WebRoot).into_iter().filter(|w| w.rec.scope == ScopeStatus::InScope).collect();
    let mut seen: Vec<(IpAddr, &StoredFact)> = Vec::new();
    for w in &roots {
        if let Fact::WebRoot(r) = &w.rec.fact {
            if w.rec.prov.run_id == Some(run) && !seen.iter().any(|(x, _)| *x == r.ip.to_canonical()) {
                seen.push((r.ip.to_canonical(), w));
            }
        }
    }
    for u in index.of_kind(FactKind::Url) {
        let Fact::Url(url) = &u.rec.fact else { continue };
        if u.rec.prov.run_id != Some(run) {
            continue;
        }
        let origin = identity::web_root(&url.url);
        for w in &roots {
            if let Fact::WebRoot(r) = &w.rec.fact {
                if identity::web_root(&r.base_url) == origin && !seen.iter().any(|(x, _)| *x == r.ip.to_canonical()) {
                    seen.push((r.ip.to_canonical(), w));
                }
            }
        }
    }
    let reg = registrable(&name);
    for (x, w) in seen {
        if via != HostnameSource::Redirect {
            let Fact::WebRoot(root) = &w.rec.fact else { continue };
            let own = page_domains(root, index);
            let same = reg.as_ref().is_some_and(|r| own.contains(r));
            if !same && !(own.is_empty() && is_lab_name(&name)) {
                continue;
            }
        }
        out.push("d11", &[src, w], resolution(&name, x, ResolveVia::Observed(via)), format!("{} named by a page served by {}", name, x));
    }
}

/// The registrable domains a page belongs to: its root's name, else (an IP root) every name its
/// IP serves by evidence other than a page link: DNS/header/cert binding, PTR, a certificate it
/// serves, a name root on it.
fn page_domains(root: &WebRoot, index: &FactIndex) -> BTreeSet<String> {
    if let Some(h) = root.hostname.as_deref().filter(|h| !h.trim().is_empty()) {
        return registrable(h).into_iter().collect();
    }
    let ip = root.ip.to_canonical();
    let mut out = BTreeSet::new();
    let mut add = |n: &str| {
        if let Some(r) = registrable(n.trim_start_matches("*.")) {
            out.insert(r);
        }
    };
    for f in index.of_kind(FactKind::WebRoot).into_iter().chain(index.of_kind(FactKind::Vhost)) {
        match &f.rec.fact {
            Fact::WebRoot(w) if w.ip.to_canonical() == ip => {
                if let Some(h) = w.hostname.as_deref() {
                    add(h);
                }
            }
            Fact::Vhost(v) if v.ip.to_canonical() == ip => add(&v.hostname),
            _ => {}
        }
    }
    for f in index.of_kind(FactKind::Resolution) {
        if let Fact::Resolution(r) = &f.rec.fact {
            if r.ip.to_canonical() == ip && !matches!(r.via, ResolveVia::Observed(HostnameSource::Body | HostnameSource::Js)) {
                add(&r.name);
            }
        }
    }
    for f in index.of_kind(FactKind::DnsRecord) {
        if let Fact::DnsRecord(d) = &f.rec.fact {
            if d.rtype == RType::Ptr && ptr_ip(&d.name) == Some(ip) {
                add(&d.value);
            }
        }
    }
    for f in index.of_kind(FactKind::Cert) {
        if let Fact::Cert(c) = &f.rec.fact {
            if c.served_by.iter().any(|(a, _)| a.to_canonical() == ip) {
                c.sans.iter().for_each(|n| add(n));
                if let Some(cn) = &c.cn {
                    add(cn);
                }
            }
        }
    }
    out
}

/// The address a PTR owner name stands for (`10.77.30.172.in-addr.arpa` is 172.30.77.10).
fn ptr_ip(name: &str) -> Option<IpAddr> {
    let n = identity::name(name);
    if let Some(v4) = n.strip_suffix(".in-addr.arpa") {
        let o: Vec<&str> = v4.split('.').collect();
        if o.len() != 4 {
            return None;
        }
        return format!("{}.{}.{}.{}", o[3], o[2], o[1], o[0]).parse().ok();
    }
    let v6 = n.strip_suffix(".ip6.arpa")?;
    let nib: Vec<&str> = v6.split('.').collect();
    if nib.len() != 32 || !nib.iter().all(|x| x.len() == 1) {
        return None;
    }
    let hex: String = nib.iter().rev().copied().collect();
    let groups: Vec<String> = hex.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
    groups.join(":").parse().ok()
}

/// D12: a `Vhost{ip, port, hostname}` whose name has no `Resolution` yet gives the binding
/// `hostname -> ip, via: VhostFuzz`: Host-header fuzzing found the name on that IP. A vhost D1
/// made from a resolution already has one, so it yields nothing.
fn d12(src: &StoredFact, v: &Vhost, index: &FactIndex, out: &mut Out) {
    let Some(name) = host_ok(&v.hostname) else { return };
    let resolved = index.of_subject(&Subject::Name(identity::name(&name))).iter().any(|f| f.rec.fact.kind() == FactKind::Resolution);
    if !resolved {
        out.push("d12", &[src], resolution(&name, v.ip, ResolveVia::VhostFuzz), format!("{} answered as a vhost on {}:{}", name, v.ip, v.port));
    }
}

/// The AD role an SRV owner name advertises, and its domain: `_ldap._tcp.dc._msdcs.D` is ldap,
/// `_kerberos._tcp[.dc._msdcs].D` is kdc, `_gc._tcp.D` is gc. A plain `_ldap._tcp.D` names any
/// LDAP server (the lab's OpenLDAP), not a DC.
fn ad_srv(owner: &str) -> Option<(&'static str, String)> {
    let n = identity::name(owner);
    let (role, rest) = [("_ldap._tcp.dc._msdcs.", "ldap"), ("_kerberos._tcp.dc._msdcs.", "kdc"), ("_kerberos._tcp.", "kdc"), ("_gc._tcp.", "gc")]
        .into_iter()
        .find_map(|(prefix, role)| n.strip_prefix(prefix).map(|d| (role, d)))?;
    validate::domain(rest).ok().map(|d| (role, d))
}

/// The target host of SRV rdata: the last field (`0 100 389 dc01.corp.local.` or just the host).
fn srv_target(value: &str) -> Option<String> {
    value.split_whitespace().last().and_then(host_ok)
}

fn dc_from_srv(ip: IpAddr, domain: &str, role: &str, owner: &str) -> Fact {
    Fact::Dc(Dc { ip: ip.to_canonical(), domain: domain.to_string(), roles: BTreeSet::from([role.to_string()]), srv_evidence: BTreeSet::from([identity::name(owner)]) })
}

/// D13: an AD SRV `DnsRecord` naming target t plus a `Resolution{t -> ip}` gives `Dc{ip, D,
/// roles: {role}, srv_evidence: {owner}}` (D5 and the dnsx parser merge into the same `Dc`).
fn d13_from_record(src: &StoredFact, d: &DnsRecord, index: &FactIndex, out: &mut Out) {
    if d.rtype != RType::Srv {
        return;
    }
    let (Some((role, domain)), Some(target)) = (ad_srv(&d.name), srv_target(&d.value)) else { return };
    for f in index.of_subject(&Subject::Name(target.clone())) {
        if let Fact::Resolution(r) = &f.rec.fact {
            out.push("d13", &[src, f], dc_from_srv(r.ip, &domain, role, &d.name), format!("SRV {} → {} at {}", d.name, target, r.ip));
        }
    }
}

/// D13, the other order: a `Resolution{t → ip}` × AD SRV records naming t.
fn d13_from_resolution(src: &StoredFact, r: &Resolution, index: &FactIndex, out: &mut Out) {
    let n = identity::name(&r.name);
    for f in index.of_kind(FactKind::DnsRecord) {
        if let Fact::DnsRecord(d) = &f.rec.fact {
            if d.rtype == RType::Srv && srv_target(&d.value).as_deref() == Some(n.as_str()) {
                if let Some((role, domain)) = ad_srv(&d.name) {
                    out.push("d13", &[f, src], dc_from_srv(r.ip, &domain, role, &d.name), format!("SRV {} → {} at {}", d.name, n, r.ip));
                }
            }
        }
    }
}

/// D14: an IP another fact names becomes a `Host`, so sweeps and service ID start on it. Scope is
/// decided by `classify()`, so an out-of-scope address is recorded but never scanned. Only an IP with
/// no `Host` yet; unspecified, loopback, multicast and broadcast addresses never become hosts.
fn d14(src: &StoredFact, ip: IpAddr, index: &FactIndex, out: &mut Out, what: &str) {
    let ip = ip.to_canonical();
    let junk = match ip {
        IpAddr::V4(a) => a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast(),
        IpAddr::V6(a) => a.is_unspecified() || a.is_loopback() || a.is_multicast(),
    };
    if junk || index.find(FactKind::Host, &identity::ip_str(ip)).is_some_and(|h| !h.recalled()) {
        return;
    }
    out.push("d14", &[src], Fact::Host(Host { ip, provider: None, cdn: false }), format!("{} {}", what, ip));
}

#[cfg(test)]
mod tests {
    use super::super::loader::load_str;
    use super::super::trigger::{evaluate, EvalCtx};
    use super::*;
    use crate::fact::store::{Novelty, UpsertResult};
    use crate::lane::model::Mode;
    use std::collections::BTreeMap;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const X: &str = "10.129.100.177";

    /// A tiny ingest loop: facts get ids in order, `scope` stands in for `classify()`.
    #[derive(Default)]
    struct World {
        idx: FactIndex,
        next: i64,
    }

    impl World {
        fn add(&mut self, fact: Fact, scope: ScopeStatus) -> StoredFact {
            self.add_run(fact, scope, None)
        }
        fn add_run(&mut self, mut fact: Fact, scope: ScopeStatus, run: Option<i64>) -> StoredFact {
            fact.canonicalize();
            self.next += 1;
            let f = StoredFact {
                id: self.next,
                eng: 1,
                rec: FactRecord { fact, prov: Provenance { run_id: run, ..Default::default() }, confidence: Confidence::Observed, depth: 0, scope },
                scope_reason: String::new(),
                first_seen: 0,
                last_seen: 0,
            };
            self.idx.insert(f.clone());
            f
        }
        /// Store derived records as if ingested, with the given scope.
        fn take(&mut self, recs: &[FactRecord], scope: ScopeStatus) -> Vec<StoredFact> {
            recs.iter().map(|r| self.add(r.fact.clone(), scope)).collect()
        }
    }

    fn service(addr: &str, port: u16, canon: &str) -> Fact {
        Fact::Service(Service {
            ip: ip(addr),
            port,
            proto: Proto::Tcp,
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

    fn host(addr: &str) -> Fact {
        Fact::Host(Host { ip: ip(addr), provider: None, cdn: false })
    }

    fn kinds(recs: &[FactRecord]) -> Vec<FactKind> {
        recs.iter().map(|r| r.fact.kind()).collect()
    }

    fn resolutions(recs: &[FactRecord]) -> Vec<(String, IpAddr, ResolveVia)> {
        recs.iter()
            .filter_map(|r| match &r.fact {
                Fact::Resolution(x) => Some((x.name.clone(), x.ip, x.via)),
                _ => None,
            })
            .collect()
    }

    fn cert(sans: &[&str], cn: Option<&str>, served: &[(&str, u16)], org: Option<&str>, issuer: Option<&str>) -> Fact {
        Fact::Cert(Cert {
            sha256: "ab".repeat(32),
            served_by: served.iter().map(|(a, p)| (ip(a), *p)).collect(),
            cn: cn.map(str::to_string),
            sans: sans.iter().map(|s| s.to_string()).collect(),
            org: org.map(str::to_string),
            issuer: issuer.map(str::to_string),
            not_after: None,
            self_signed: true,
        })
    }

    #[test]
    fn names_registrable_public_and_lab() {
        assert_eq!(registrable("www.box.htb").as_deref(), Some("box.htb"));
        assert_eq!(registrable("a.b.forge.lab").as_deref(), Some("forge.lab"));
        assert_eq!(registrable("shop.example.co.uk").as_deref(), Some("example.co.uk"));
        assert_eq!(registrable("co.uk"), None);
        assert_eq!(registrable("dc01"), None);
        assert!(is_public_name("www.example.com") && !is_public_name("box.htb") && !is_public_name("intranet.corp"));
        assert!(is_lab_name("api.box.htb") && !is_lab_name("htb") && !is_lab_name("api-dev.forge.lab"));
        assert_eq!(domain_kind("example.com"), DomainKind::Public);
        assert_eq!(domain_kind("box.htb"), DomainKind::Internal);
    }

    #[test]
    fn d1_vhost_in_either_order_only_for_in_scope_resolutions() {
        let mut w = World::default();
        w.add(host(X), ScopeStatus::InScope);
        let r = w.add(Fact::Resolution(Resolution { name: "box.htb".into(), ip: ip(X), via: ResolveVia::Observed(HostnameSource::Redirect) }), ScopeStatus::InScope);
        assert!(derive(&r, &w.idx).is_empty(), "no web service yet");
        let s = w.add(service(X, 80, "http"), ScopeStatus::InScope);
        w.add(service(X, 22, "ssh"), ScopeStatus::InScope);
        let out = derive(&s, &w.idx);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].fact, Fact::Vhost(Vhost { ip: ip(X), port: 80, hostname: "box.htb".into() }));
        assert_eq!(out[0].confidence, Confidence::Derived);
        assert_eq!(out[0].prov.parser, "derive:d1");
        w.add(service(X, 443, "https"), ScopeStatus::InScope);
        let out = derive(&r, &w.idx);
        assert_eq!(out.iter().filter(|r| r.fact.kind() == FactKind::Vhost).count(), 2, "one vhost per web port");
        let pending = w.add(Fact::Resolution(Resolution { name: "other.htb".into(), ip: ip(X), via: ResolveVia::TargetDns }), ScopeStatus::PendingApproval);
        assert!(derive(&pending, &w.idx).iter().all(|r| r.fact.kind() != FactKind::Vhost));
        // the vhost already exists unchanged: nothing new
        let again = derive(&s, &w.idx);
        w.take(&again, ScopeStatus::InScope);
        assert!(derive(&s, &w.idx).is_empty());
    }

    #[test]
    fn d2_domain_from_hostname() {
        let mut w = World::default();
        let h = w.add(Fact::Hostname(Hostname { fqdn: "www.box.htb".into(), via: BTreeSet::from([HostnameSource::Redirect]) }), ScopeStatus::InScope);
        let out = derive(&h, &w.idx);
        assert_eq!(out[0].fact, Fact::Domain(Domain { name: "box.htb".into(), kind: DomainKind::Internal }));
        assert_eq!(out[0].depth, 1, "a new subject: depth + 1");
        let h = w.add(Fact::Hostname(Hostname { fqdn: "shop.example.co.uk".into(), via: BTreeSet::new() }), ScopeStatus::InScope);
        assert_eq!(derive(&h, &w.idx)[0].fact, Fact::Domain(Domain { name: "example.co.uk".into(), kind: DomainKind::Public }));
        let h = w.add(Fact::Hostname(Hostname { fqdn: "DC01".into(), via: BTreeSet::from([HostnameSource::Ntlm]) }), ScopeStatus::InScope);
        assert!(derive(&h, &w.idx).is_empty());
    }

    fn ntlm() -> Fact {
        Fact::NtlmInfo(NtlmInfo { ip: ip(X), port: 445, netbios_domain: "IRONCLAD".into(), dns_domain: "ironclad.htb".into(), dns_computer: "DC.ironclad.htb".into(), os_build: String::new() })
    }

    #[test]
    fn d3_ntlm_binds_the_computer_name_to_its_ip_r1() {
        let mut w = World::default();
        w.add(host(X), ScopeStatus::InScope);
        let n = w.add(ntlm(), ScopeStatus::InScope);
        let out = derive(&n, &w.idx);
        assert_eq!(kinds(&out), vec![FactKind::Hostname, FactKind::Resolution, FactKind::Domain, FactKind::DomainInfo]);
        assert_eq!(resolutions(&out), vec![("dc.ironclad.htb".into(), ip(X), ResolveVia::Observed(HostnameSource::Ntlm))]);
        let Fact::DomainInfo(d) = &out[3].fact else { unreachable!() };
        assert_eq!((d.dns_name.as_str(), d.netbios.as_deref()), ("ironclad.htb", Some("IRONCLAD")));
        assert!(out.iter().all(|r| r.depth == 1));
        // a hostile NTLM name is dropped, not bound
        let bad = w.add(Fact::NtlmInfo(NtlmInfo { ip: ip(X), port: 139, netbios_domain: "X".into(), dns_domain: "a b".into(), dns_computer: "x --script=/tmp".into(), os_build: String::new() }), ScopeStatus::InScope);
        assert!(derive(&bad, &w.idx).is_empty());
    }

    fn redirecting(to: &str, hostname: Option<&str>) -> Fact {
        let base = match hostname {
            Some(h) => format!("http://{}:80", h),
            None => format!("http://{}:80", X),
        };
        Fact::WebRoot(WebRoot { base_url: base, ip: ip(X), port: 80, hostname: hostname.map(str::to_string), status: Some(302), title: None, page: None, redirect_target: Some(to.into()), reach: Reach::Direct })
    }

    #[test]
    fn d4_redirect_binds_the_new_host_to_the_ip_r1() {
        let mut w = World::default();
        let root = w.add(redirecting("http://box.htb/", None), ScopeStatus::InScope);
        let out = derive(&root, &w.idx);
        assert_eq!(out[0].fact, Fact::Hostname(Hostname { fqdn: "box.htb".into(), via: BTreeSet::from([HostnameSource::Redirect]) }));
        assert_eq!(resolutions(&out), vec![("box.htb".into(), ip(X), ResolveVia::Observed(HostnameSource::Redirect))]);
        for to in ["/login", "http://10.129.100.177/x", "http://box.htb/", "   "] {
            let same = w.add(redirecting(to, Some("box.htb")), ScopeStatus::InScope);
            assert!(derive(&same, &w.idx).is_empty(), "{:?}: relative, IP or same-host redirects bind nothing", to);
        }
        let www = w.add(redirecting("//www.box.htb/home", Some("box.htb")), ScopeStatus::InScope);
        assert_eq!(resolutions(&derive(&www, &w.idx))[0].0, "www.box.htb");
    }

    #[test]
    fn d5_dc_and_d10_nameserver_on_the_dc() {
        let mut w = World::default();
        w.add(host(X), ScopeStatus::InScope);
        let k = w.add(service(X, 88, "kerberos-sec"), ScopeStatus::InScope);
        assert!(derive(&k, &w.idx).is_empty(), "88 alone is no DC");
        let smb = w.add(service(X, 445, "smb"), ScopeStatus::InScope);
        let out = derive(&smb, &w.idx);
        let Fact::Dc(d) = &out[0].fact else { panic!("{:?}", out) };
        assert_eq!((d.domain.as_str(), d.roles.iter().map(String::as_str).collect::<Vec<_>>()), ("", vec!["kdc", "smb"]));
        w.take(&out, ScopeStatus::InScope);
        // NTLM names the domain: D5 runs again with it
        let n = w.add(ntlm(), ScopeStatus::InScope);
        let dc = derive(&n, &w.idx).into_iter().find(|r| r.fact.kind() == FactKind::Dc).unwrap();
        let Fact::Dc(d) = &dc.fact else { unreachable!() };
        assert_eq!(d.domain, "ironclad.htb");
        let dc = w.take(&[dc], ScopeStatus::InScope).remove(0);
        // D10: the DC reporting AD domain D and running DNS answers for D, in either order
        assert!(derive(&dc, &w.idx).is_empty(), "no DNS service yet");
        let dns = w.add(service(X, 53, "dns"), ScopeStatus::InScope);
        let ns: Vec<Fact> = derive(&dns, &w.idx).into_iter().filter(|r| r.fact.kind() == FactKind::Nameserver).map(|r| r.fact).collect();
        assert_eq!(ns, vec![Fact::Nameserver(Nameserver { domain: "ironclad.htb".into(), ip: ip(X), host: None })]);
        assert_eq!(derive(&dc, &w.idx).len(), 1);
    }

    #[test]
    fn d6_unmatched_only_when_no_specific_lane_matched() {
        let lanes = load_str(
            r#"
[[lane]]
id = "smb-fingerprint"
why = "smb"
when = { fact = "service", attrs = [{ attr = "canon", eq = "smb" }] }
modes = ["loud"]
tool = "netexec"
cmd = ["nxc", "smb", "{host}"]
parser = "netexec_smb"

[[lane]]
id = "banner-grab"
why = "unknown services"
when = { fact = "service", attrs = [{ attr = "canon", eq = "unknown" }] }
modes = ["loud"]
tool = "nmap"
cmd = ["nmap", "--script", "banner", "{host}"]
parser = "nmap_xml"

[[lane]]
id = "searchsploit"
why = "any product"
when = { fact = "service", attrs = [{ attr = "product", exists = true }] }
modes = ["loud"]
target = "none"
tool = "searchsploit"
cmd = ["searchsploit", "-j", "{query_terms}"]
parser = "searchsploit_json"
"#,
        )
        .unwrap();
        let opts = DeriveOpts { lanes: Some(&lanes), ..Default::default() };
        let mut w = World::default();
        let smb = w.add(service(X, 445, "smb"), ScopeStatus::InScope);
        assert!(derive_with(&smb, &w.idx, &opts).iter().all(|r| r.fact.kind() != FactKind::Unmatched));
        for canon in ["unknown", "forge-telemetry"] {
            let odd = w.add(service(X, 41337, canon), ScopeStatus::InScope);
            let u = derive_with(&odd, &w.idx, &opts);
            assert_eq!(u[0].fact, Fact::Unmatched(Unmatched { ip: ip(X), port: 41337, proto: Proto::Tcp, canon: canon.into() }), "{}", canon);
        }
        assert!(derive(&smb, &w.idx).is_empty(), "without a lane set D6 does not run");
    }

    #[test]
    fn d7_handoff_only_for_real_secrets() {
        let mut w = World::default();
        let cred = |kind: CredKind| Fact::Cred(Cred { ip: ip(X), service: Some("smb".into()), principal: "svc_deploy".into(), secret: "x".into(), kind });
        let c = w.add(cred(CredKind::Password), ScopeStatus::InScope);
        let out = derive(&c, &w.idx);
        assert_eq!(out[0].fact, Fact::Handoff(Handoff { subject: X.into(), reason: HandoffReason::Password, fact_id: c.id }));
        assert_eq!(out[0].depth, 0, "same subject");
        let snmp = w.add(cred(CredKind::CommunityString), ScopeStatus::InScope);
        assert!(derive(&snmp, &w.idx).is_empty(), "community strings never hand off");
        let anon = w.add(Fact::Access(Access { ip: ip(X), port: Some(21), principal: "anonymous".into(), level: "anonymous".into() }), ScopeStatus::InScope);
        assert!(derive(&anon, &w.idx).is_empty());
        let shell = w.add(Fact::Access(Access { ip: ip(X), port: Some(8080), principal: "tomcat".into(), level: "shell".into() }), ScopeStatus::InScope);
        assert_eq!(derive(&shell, &w.idx)[0].fact, Fact::Handoff(Handoff { subject: format!("{}:8080", X), reason: HandoffReason::ShellEvidence, fact_id: shell.id }));
    }

    #[test]
    fn d8_small_cert_binds_its_lab_names_and_wildcards_give_only_a_domain() {
        let mut w = World::default();
        w.add(host(X), ScopeStatus::InScope);
        let c = w.add(cert(&["box.htb", "www.box.htb", "*.dev.box.htb"], Some("box.htb"), &[(X, 443)], Some("Box Ltd"), Some("Box Ltd")), ScopeStatus::InScope);
        let out = derive(&c, &w.idx);
        let res = resolutions(&out);
        assert_eq!(res, vec![("box.htb".into(), ip(X), ResolveVia::Observed(HostnameSource::CertSan)), ("www.box.htb".into(), ip(X), ResolveVia::Observed(HostnameSource::CertSan))]);
        assert!(out.iter().any(|r| r.fact == Fact::Domain(Domain { name: "dev.box.htb".into(), kind: DomainKind::Internal })));
        assert!(!out.iter().any(|r| matches!(&r.fact, Fact::Hostname(h) if h.fqdn.contains('*'))));
        // CN-only certificate
        let cn = w.add(cert(&[], Some("intranet.box.htb"), &[(X, 8443)], None, None), ScopeStatus::InScope);
        assert_eq!(resolutions(&derive(&cn, &w.idx))[0].2, ResolveVia::Observed(HostnameSource::CertCn));
        // served only by an IP that is not in scope: nothing at all
        w.add(host("203.0.113.9"), ScopeStatus::PendingApproval);
        let away = w.add(cert(&["x.box.htb"], None, &[("203.0.113.9", 443)], None, None), ScopeStatus::PendingApproval);
        assert!(derive(&away, &w.idx).is_empty());
        // a shared CDN issuer binds nothing
        let cdn = w.add(cert(&["a.box.htb"], None, &[(X, 443)], None, Some("Cloudflare Inc ECC CA-3")), ScopeStatus::InScope);
        let out = derive(&cdn, &w.idx);
        assert!(resolutions(&out).is_empty() && kinds(&out) == vec![FactKind::Hostname]);
    }

    #[test]
    fn d8_public_san_binds_only_under_a_bound_registrable_domain_s1() {
        let mut w = World::default();
        w.add(host(X), ScopeStatus::InScope);
        w.add(Fact::Domain(Domain { name: "acme.com".into(), kind: DomainKind::Public }), ScopeStatus::InScope);
        w.add(Fact::Domain(Domain { name: "other.com".into(), kind: DomainKind::Public }), ScopeStatus::PendingApproval);
        let c = w.add(cert(&["www.acme.com", "shop.other.com", "box.htb"], None, &[(X, 443)], Some("Acme"), Some("Acme CA")), ScopeStatus::InScope);
        let names: Vec<String> = resolutions(&derive(&c, &w.idx)).into_iter().map(|r| r.0).collect();
        assert_eq!(names, vec!["box.htb", "www.acme.com"], "other.com is only pending: its SAN name stays unbound");
        // seed-bound or explicit domains from the scope engine count as well
        let bound = BTreeSet::from(["other.com".to_string()]);
        let opts = DeriveOpts { bound_domains: Some(&bound), ..Default::default() };
        let names: Vec<String> = resolutions(&derive_with(&c, &w.idx, &opts)).into_iter().map(|r| r.0).collect();
        assert_eq!(names, vec!["box.htb", "shop.other.com", "www.acme.com"]);
        // all hostnames are still recorded (Reported candidates for approval)
        assert_eq!(derive(&c, &w.idx).iter().filter(|r| r.fact.kind() == FactKind::Hostname).count(), 3);
    }

    const NAME_LANES: &str = r#"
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

[[lane]]
id = "web-crawl-name"
why = "crawl a name root"
when = { fact = "web_root", attrs = [{ attr = "hostname", exists = true }] }
modes = ["loud"]
target = "web_root"
needs_name_resolution = true
tool = "katana"
cmd = ["katana", "-u", "{base_url}", "-j", "-o", "{out}"]
parser = "katana_jsonl"

[[lane]]
id = "web-default-creds-name"
why = "default logins"
when = { fact = "web_root", attrs = [{ attr = "hostname", exists = true }] }
modes = ["loud"]
target = "web_root"
tool = "nuclei"
cmd = ["nuclei", "-u", "{scheme}://{host_url}:{port}", "-H", "Host: {hostname}", "-sni", "{hostname}", "-tags", "default-login", "-j"]
parser = "nuclei_jsonl"

[[lane]]
id = "web-vhost-fuzz"
why = "fuzz vhosts on the IP root"
when = { fact = "web_root", attrs = [{ attr = "hostname", absent = true }] }
requires = [{ fact = "domain", bind = "domain", for_each = true }]
modes = ["loud"]
target = "web_root"
tool = "ffuf"
cmd = ["ffuf", "-u", "{scheme}://{host_url}:{port}/", "-H", "Host: FUZZ.{req.domain.name}", "-w", "{wl:vhosts}", "-of", "json", "-o", "{out}"]
parser = "ffuf_vhost_json"

[[lane]]
id = "dns-resolve"
why = "resolve candidate names"
when = { fact = "hostname" }
modes = ["loud"]
evidence = true
class = "osint"
target = "dns"
egress = "target_osint"
tool = "dnsx"
cmd = ["dnsx", "-l", "{list}", "-a", "-j", "{resolvers}"]
parser = "dnsx_jsonl"
"#;

    /// An 80-SAN shared certificate on an in-scope IP binds nothing, so no co-hosted name gets
    /// a vhost, crawl, fuzz or default-cred lane.
    #[test]
    fn an_80_san_shared_cert_binds_nothing_and_fires_no_name_lane_s1() {
        let lanes = load_str(NAME_LANES).unwrap();
        let ctx = EvalCtx { eng: 1, mode: Mode::Loud, max_depth: 6 };
        let mut w = World::default();
        let ip_x = "198.51.100.20";
        w.add(host(ip_x), ScopeStatus::InScope);
        let svc = w.add(service(ip_x, 443, "https"), ScopeStatus::InScope);
        let root = w.add(
            Fact::WebRoot(WebRoot { base_url: format!("https://{}:443", ip_x), ip: ip(ip_x), port: 443, hostname: None, status: Some(200), title: None, page: None, redirect_target: None, reach: Reach::Direct }),
            ScopeStatus::InScope,
        );
        let sans: Vec<String> = (0..80).map(|i| format!("site{}.customer{}.com", i, i)).collect();
        let san_refs: Vec<&str> = sans.iter().map(String::as_str).collect();
        let c = w.add(cert(&san_refs, Some("site0.customer0.com"), &[(ip_x, 443)], Some("Shared Hosting LLC"), Some("Shared CA")), ScopeStatus::InScope);
        let Fact::Cert(raw) = &c.rec.fact else { unreachable!() };
        assert!(!cert_binds(raw, DEFAULT_MAX_SAN_SET));
        let out = derive(&c, &w.idx);
        assert_eq!(out.iter().filter(|r| r.fact.kind() == FactKind::Hostname).count(), 80);
        assert!(resolutions(&out).is_empty(), "80 SANs: no observed-on binding");
        // the scope engine leaves co-hosted names unlinked (PendingApproval): there is no binding
        let names = w.take(&out, ScopeStatus::PendingApproval);
        let mut every: Vec<StoredFact> = names.clone();
        for n in &names {
            let d = derive(n, &w.idx);
            assert!(resolutions(&d).is_empty());
            every.extend(w.take(&d, ScopeStatus::PendingApproval));
        }
        // nothing derives a vhost: D1 needs an InScope Resolution
        assert!(derive(&svc, &w.idx).is_empty());
        // no lane fires on a co-hosted name except the evidence resolver
        let cohosted: BTreeSet<i64> = every.iter().map(|f| f.id).collect();
        let mut fired = 0;
        for f in every.iter().chain([&root, &c, &svc]) {
            let up = UpsertResult { fact_id: f.id, novelty: Novelty::New, scope: f.rec.scope, depth: 0 };
            for claim in evaluate(&lanes, &ctx, &up, &w.idx) {
                fired += 1;
                assert_eq!(claim.lane_id, "dns-resolve", "{} fired: {:?}", claim.lane_id, claim);
                assert!(cohosted.contains(&claim.trigger_fact_id));
            }
        }
        assert_eq!(fired, 80, "only dns-resolve, once per co-hosted name");
    }

    #[test]
    fn d9_resolution_from_a_records() {
        let mut w = World::default();
        let a = |name: &str, rtype: RType, v: &str| Fact::DnsRecord(DnsRecord { name: name.into(), rtype, value: v.into() });
        let r = w.add(a("www.example.com", RType::A, "93.184.216.34"), ScopeStatus::InScope);
        assert_eq!(resolutions(&derive(&r, &w.idx)), vec![("www.example.com".into(), ip("93.184.216.34"), ResolveVia::SystemDns)]);
        w.add(service(X, 53, "dns"), ScopeStatus::InScope);
        let r = w.add(a("files.forge.lab", RType::A, "172.30.77.20"), ScopeStatus::InScope);
        assert_eq!(resolutions(&derive(&r, &w.idx))[0].2, ResolveVia::TargetDns);
        let r6 = w.add(a("v6.forge.lab", RType::Aaaa, "2001:db8::20"), ScopeStatus::InScope);
        assert_eq!(resolutions(&derive(&r6, &w.idx))[0].1, ip("2001:db8::20"));
        for (t, v) in [(RType::Aaaa, "172.30.77.20"), (RType::A, "2001:db8::1"), (RType::A, "not-an-ip"), (RType::Cname, "x.forge.lab")] {
            let bad = w.add(a("bad.forge.lab", t, v), ScopeStatus::InScope);
            assert!(resolutions(&derive(&bad, &w.idx)).is_empty(), "{:?} {}", t, v);
        }
    }

    #[test]
    fn d10_nameservers_from_ns_records_and_soa_answers_r10() {
        let mut w = World::default();
        w.add(host("172.30.77.10"), ScopeStatus::InScope);
        let ns = w.add(Fact::DnsRecord(DnsRecord { name: "forge.lab".into(), rtype: RType::Ns, value: "ns1.forge.lab".into() }), ScopeStatus::InScope);
        // the zone itself is a Domain (D2 for zones); no Nameserver while the NS host does not resolve
        let no_dom = |v: Vec<FactRecord>| v.into_iter().map(|r| r.fact).filter(|f| f.kind() != FactKind::Domain).collect::<Vec<_>>();
        assert!(no_dom(derive(&ns, &w.idx)).is_empty(), "the NS host does not resolve yet");
        // the resolution arrives later: D10 from the other side
        let r = w.add(Fact::Resolution(Resolution { name: "ns1.forge.lab".into(), ip: ip("172.30.77.10"), via: ResolveVia::TargetDns }), ScopeStatus::InScope);
        let want = Fact::Nameserver(Nameserver { domain: "forge.lab".into(), ip: ip("172.30.77.10"), host: Some("ns1.forge.lab".into()) });
        assert_eq!(derive(&r, &w.idx).into_iter().map(|r| r.fact).collect::<Vec<_>>(), vec![want.clone()]);
        assert_eq!(no_dom(derive(&ns, &w.idx)), vec![want]);
        // an SOA answer from the target's DNS: that server answers for the zone
        w.add(service("172.30.77.10", 53, "dns"), ScopeStatus::InScope);
        let soa = w.add(Fact::DnsRecord(DnsRecord { name: "ops.forge.lab".into(), rtype: RType::Soa, value: "ns1.forge.lab. hostmaster.forge.lab. 1 2 3 4 5".into() }), ScopeStatus::InScope);
        let out = derive(&soa, &w.idx);
        assert_eq!(out[0].fact, Fact::Nameserver(Nameserver { domain: "ops.forge.lab".into(), ip: ip("172.30.77.10"), host: None }));
        assert_eq!(out[0].depth, 0, "a Nameserver is about its IP: the depth of the DNS service on that IP");
    }

    #[test]
    fn d11_page_names_bind_only_when_seed_bound_lab_or_header_r1_s1() {
        let mut w = World::default();
        let run = Some(41);
        w.add_run(
            Fact::WebRoot(WebRoot { base_url: "http://www.forge.lab:80".into(), ip: ip("172.30.77.10"), port: 80, hostname: Some("www.forge.lab".into()), status: Some(200), title: None, page: None, redirect_target: None, reach: Reach::HostsBlock }),
            ScopeStatus::InScope,
            run,
        );
        let page = |w: &mut World, n: &str, via: HostnameSource, run: Option<i64>| w.add_run(Fact::Hostname(Hostname { fqdn: n.into(), via: BTreeSet::from([via]) }), ScopeStatus::PendingApproval, run);
        // forge.lab is not yet bound: a JS-only name is an external reference
        let api = page(&mut w, "api-dev.forge.lab", HostnameSource::Js, run);
        assert!(resolutions(&derive(&api, &w.idx)).is_empty());
        // once forge.lab is in scope (a non-SAN observation), the same name binds
        w.add(Fact::Domain(Domain { name: "forge.lab".into(), kind: DomainKind::Internal }), ScopeStatus::InScope);
        assert_eq!(resolutions(&derive(&api, &w.idx)), vec![("api-dev.forge.lab".into(), ip("172.30.77.10"), ResolveVia::Observed(HostnameSource::Js))]);
        // a lab-suffix name of another domain is not www.forge.lab's to bind
        let htb = page(&mut w, "dev.box.htb", HostnameSource::Body, run);
        assert!(resolutions(&derive(&htb, &w.idx)).is_empty());
        // a public CDN name from a page never binds
        let cdn = page(&mut w, "cdn.jsdelivr.net", HostnameSource::Body, run);
        assert!(resolutions(&derive(&cdn, &w.idx)).is_empty());
        // a header-sourced name (Content-Location) binds as Redirect
        let hdr = page(&mut w, "portal.partner.example", HostnameSource::Redirect, run);
        assert_eq!(resolutions(&derive(&hdr, &w.idx))[0].2, ResolveVia::Observed(HostnameSource::Redirect));
        // a name from another run (no web root of ours) binds to nothing
        let other = page(&mut w, "x.box.htb", HostnameSource::Js, Some(99));
        assert!(resolutions(&derive(&other, &w.idx)).is_empty());
        // katana: the run's Url facts lead back to the root
        let run2 = Some(42);
        w.add_run(Fact::Url(Url { url: "http://www.forge.lab:80/static/app.js".into(), status: Some(200), kind: UrlKind::Js }), ScopeStatus::InScope, run2);
        let js = page(&mut w, "api.forge.lab", HostnameSource::Js, run2);
        assert_eq!(resolutions(&derive(&js, &w.idx))[0].1, ip("172.30.77.10"));
    }

    /// A page/JS name binds only within the page's own domain; an IP root that serves no name yet
    /// binds only lab-suffix names. An NS record's owner is a zone, a delegated sub-zone included.
    #[test]
    fn ns_owners_are_domains() {
        let mut w = World::default();
        let ns = w.add(Fact::DnsRecord(DnsRecord { name: "ops.forge.lab".into(), rtype: RType::Ns, value: "ns1.forge.lab".into() }), ScopeStatus::InScope);
        let doms: Vec<Fact> = derive(&ns, &w.idx).into_iter().map(|r| r.fact).filter(|f| f.kind() == FactKind::Domain).collect();
        assert_eq!(doms, vec![Fact::Domain(Domain { name: "ops.forge.lab".into(), kind: DomainKind::Internal })]);
        // an SOA owner is not taken for a zone; an A record never is
        for (rtype, value) in [(RType::Soa, "ns1.forge.lab. hostmaster.forge.lab. 1 2 3 4 5"), (RType::A, "172.30.77.40")] {
            let r = w.add(Fact::DnsRecord(DnsRecord { name: "mon01.ops.forge.lab".into(), rtype, value: value.into() }), ScopeStatus::InScope);
            assert!(!derive(&r, &w.idx).iter().any(|x| x.fact == Fact::Domain(Domain { name: "mon01.ops.forge.lab".into(), kind: DomainKind::Internal })));
        }
    }

    #[test]
    fn d11_binds_only_within_the_pages_own_domain() {
        let mut w = World::default();
        let seed = "172.30.77.10";
        w.add(host(seed), ScopeStatus::InScope);
        for d in ["forge.lab", "anvilworks.lab"] {
            w.add(Fact::Domain(Domain { name: d.into(), kind: DomainKind::Internal }), ScopeStatus::InScope);
        }
        let named_root = Some(50);
        w.add_run(
            Fact::WebRoot(WebRoot { base_url: "http://www.forge.lab:80".into(), ip: ip(seed), port: 80, hostname: Some("www.forge.lab".into()), status: Some(200), title: None, page: None, redirect_target: None, reach: Reach::HostsBlock }),
            ScopeStatus::InScope,
            named_root,
        );
        let page = |w: &mut World, n: &str, run: Option<i64>| w.add_run(Fact::Hostname(Hostname { fqdn: n.into(), via: BTreeSet::from([HostnameSource::Body]) }), ScopeStatus::PendingApproval, run);
        // the parent's page links its own name and its subsidiary's: only its own binds
        let own = page(&mut w, "intranet.forge.lab", named_root);
        assert_eq!(resolutions(&derive(&own, &w.idx)), vec![("intranet.forge.lab".into(), ip(seed), ResolveVia::Observed(HostnameSource::Body))]);
        let sub = page(&mut w, "www.anvilworks.lab", named_root);
        assert!(resolutions(&derive(&sub, &w.idx)).is_empty(), "the subsidiary lives where DNS says, not on the parent's IP");
        // an IP root: its own domains come from what the address serves (here: a PTR)
        let ip_root = Some(51);
        let other = "10.129.100.177";
        w.add(host(other), ScopeStatus::InScope);
        w.add_run(
            Fact::WebRoot(WebRoot { base_url: format!("http://{}:80", other), ip: ip(other), port: 80, hostname: None, status: Some(200), title: None, page: None, redirect_target: None, reach: Reach::Direct }),
            ScopeStatus::InScope,
            ip_root,
        );
        // no name served yet: a lab-suffix name binds (the HTB box page naming box.htb), others do not
        let htb = page(&mut w, "box.htb", ip_root);
        assert_eq!(resolutions(&derive(&htb, &w.idx))[0].1, ip(other));
        let org = page(&mut w, "files.forge.lab", ip_root);
        assert!(resolutions(&derive(&org, &w.idx)).is_empty());
        // once the address serves a forge.lab name (its PTR), forge.lab links bind, box.htb no more
        w.add(Fact::DnsRecord(DnsRecord { name: "177.100.129.10.in-addr.arpa".into(), rtype: RType::Ptr, value: "web01.forge.lab".into() }), ScopeStatus::InScope);
        assert_eq!(resolutions(&derive(&org, &w.idx))[0].1, ip(other));
        assert!(resolutions(&derive(&htb, &w.idx)).is_empty());
        // a header still binds whatever the domain (box.htb's redirect)
        let hdr = w.add_run(Fact::Hostname(Hostname { fqdn: "portal.anvilworks.lab".into(), via: BTreeSet::from([HostnameSource::Redirect]) }), ScopeStatus::PendingApproval, named_root);
        assert_eq!(resolutions(&derive(&hdr, &w.idx))[0].2, ResolveVia::Observed(HostnameSource::Redirect));
        assert_eq!(ptr_ip("177.100.129.10.in-addr.arpa"), Some(ip(other)));
        assert_eq!(ptr_ip("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"), Some(ip("2001:db8::1")));
        assert_eq!(ptr_ip("x.in-addr.arpa"), None);
    }

    #[test]
    fn a_weaker_binding_never_overwrites_a_stronger_one() {
        let mut w = World::default();
        w.add(host(X), ScopeStatus::InScope);
        w.add(Fact::Resolution(Resolution { name: "box.htb".into(), ip: ip(X), via: ResolveVia::Observed(HostnameSource::Redirect) }), ScopeStatus::InScope);
        let c = w.add(cert(&["box.htb", "new.box.htb"], None, &[(X, 443)], None, None), ScopeStatus::InScope);
        let names: Vec<String> = resolutions(&derive(&c, &w.idx)).into_iter().map(|r| r.0).collect();
        assert_eq!(names, vec!["new.box.htb"], "box.htb keeps its Redirect evidence");
    }

    /// Walkthrough: IP redirects to www.forge.lab with no DNS, and the SAN names sit on the same small
    /// cert. D4/D8 give observed bindings; once InScope, D1 vhosts follow and the pinned vhost-probe
    /// fires for each name and web port.
    #[test]
    fn redirect_and_san_reach_a_pinned_vhost_probe_without_dns() {
        let lanes = load_str(NAME_LANES).unwrap();
        let ctx = EvalCtx { eng: 1, mode: Mode::Loud, max_depth: 6 };
        let mut w = World::default();
        w.add(host(X), ScopeStatus::InScope);
        w.add(service(X, 80, "http"), ScopeStatus::InScope);
        w.add(service(X, 443, "https"), ScopeStatus::InScope);
        let root = w.add(redirecting("http://www.forge.lab/", None), ScopeStatus::InScope);
        let c = w.add(cert(&["gw.forge.lab", "www.forge.lab", "intranet.forge.lab"], Some("gw.forge.lab"), &[(X, 443)], Some("Forge Industries"), Some("Forge Industries")), ScopeStatus::InScope);
        let mut bound: Vec<StoredFact> = Vec::new();
        for src in [&root, &c] {
            for r in derive(src, &w.idx) {
                let scope = if r.fact.kind() == FactKind::Resolution { ScopeStatus::InScope } else { ScopeStatus::PendingApproval };
                let f = w.add(r.fact.clone(), scope);
                if scope == ScopeStatus::InScope {
                    bound.push(f);
                }
            }
        }
        let names: BTreeSet<String> = bound
            .iter()
            .filter_map(|f| match &f.rec.fact {
                Fact::Resolution(r) => Some(r.name.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(names, BTreeSet::from(["gw.forge.lab".to_string(), "intranet.forge.lab".into(), "www.forge.lab".into()]));
        let mut probed: BTreeSet<(String, u16)> = BTreeSet::new();
        for r in &bound {
            for v in derive(r, &w.idx) {
                let vf = w.add(v.fact.clone(), ScopeStatus::InScope);
                let up = UpsertResult { fact_id: vf.id, novelty: Novelty::New, scope: ScopeStatus::InScope, depth: 1 };
                for claim in evaluate(&lanes, &ctx, &up, &w.idx) {
                    assert_eq!(claim.lane_id, "vhost-probe");
                    let Fact::Vhost(vh) = &w.idx.get(claim.trigger_fact_id).unwrap().rec.fact else { unreachable!() };
                    probed.insert((vh.hostname.clone(), vh.port));
                    assert_eq!(claim.bound_fact_ids.len(), 1, "the vhost's service supplies {{scheme}}");
                }
            }
        }
        assert_eq!(probed.len(), 6, "three names × ports 80 and 443: {:?}", probed);
        assert!(probed.contains(&("www.forge.lab".into(), 80)) && probed.contains(&("intranet.forge.lab".into(), 443)));
    }

    fn dcs(recs: &[FactRecord]) -> Vec<Fact> {
        recs.iter().filter(|r| r.fact.kind() == FactKind::Dc).map(|r| r.fact.clone()).collect()
    }

    /// ffuf's Host-header hit binds the name to the fuzzed IP; then D1 gives the IP's other web ports
    /// the vhost too.
    #[test]
    fn d12_a_fuzzed_vhost_binds_its_name_to_the_ip() {
        let mut w = World::default();
        w.add(host(X), ScopeStatus::InScope);
        w.add(service(X, 80, "http"), ScopeStatus::InScope);
        w.add(service(X, 443, "https"), ScopeStatus::InScope);
        let v = w.add(Fact::Vhost(Vhost { ip: ip(X), port: 80, hostname: "Dev.Box.htb".into() }), ScopeStatus::InScope);
        let out = derive(&v, &w.idx);
        assert_eq!(resolutions(&out), vec![("dev.box.htb".into(), ip(X), ResolveVia::VhostFuzz)]);
        assert_eq!((out.len(), out[0].prov.parser.as_str(), out[0].confidence), (1, "derive:d12", Confidence::Derived));
        assert_eq!(out[0].depth, 0, "a Resolution is about its name, like the vhost");
        let r = w.take(&out, ScopeStatus::InScope).remove(0);
        assert!(derive(&v, &w.idx).is_empty(), "the name resolves now");
        let more: Vec<Fact> = derive(&r, &w.idx).into_iter().map(|r| r.fact).collect();
        assert_eq!(more, vec![Fact::Vhost(Vhost { ip: ip(X), port: 443, hostname: "dev.box.htb".into() })], "D1: only the port that had no vhost");
        // a name that already resolves, even elsewhere, gets no second binding
        w.add(Fact::Resolution(Resolution { name: "www.box.htb".into(), ip: ip("10.129.100.178"), via: ResolveVia::TargetDns }), ScopeStatus::InScope);
        let known = w.add(Fact::Vhost(Vhost { ip: ip(X), port: 80, hostname: "www.box.htb".into() }), ScopeStatus::InScope);
        assert!(resolutions(&derive(&known, &w.idx)).is_empty());
        // a single label or a hostile name binds nothing
        for bad in ["intranet", "x --script=/tmp", "a b.box.htb"] {
            let f = w.add(Fact::Vhost(Vhost { ip: ip(X), port: 80, hostname: bad.into() }), ScopeStatus::InScope);
            assert!(derive(&f, &w.idx).is_empty(), "{:?}", bad);
        }
    }

    /// AD SRV records name the DC once their target resolves, in either order.
    #[test]
    fn d13_dc_from_ad_srv_records() {
        let mut w = World::default();
        let srv = |owner: &str, target: &str| Fact::DnsRecord(DnsRecord { name: owner.into(), rtype: RType::Srv, value: target.into() });
        let dc = |role: &str, owner: &str| {
            Fact::Dc(Dc { ip: ip("10.0.0.10"), domain: "corp.local".into(), roles: BTreeSet::from([role.to_string()]), srv_evidence: BTreeSet::from([owner.to_string()]) })
        };
        let ldap = w.add(srv("_ldap._tcp.dc._msdcs.corp.local", "dc01.corp.local"), ScopeStatus::InScope);
        assert!(dcs(&derive(&ldap, &w.idx)).is_empty(), "the target does not resolve yet");
        let r = w.add(Fact::Resolution(Resolution { name: "dc01.corp.local".into(), ip: ip("10.0.0.10"), via: ResolveVia::TargetDns }), ScopeStatus::InScope);
        assert_eq!(dcs(&derive(&r, &w.idx)), vec![dc("ldap", "_ldap._tcp.dc._msdcs.corp.local")]);
        let out = derive(&ldap, &w.idx);
        assert_eq!(dcs(&out), vec![dc("ldap", "_ldap._tcp.dc._msdcs.corp.local")]);
        let rec = out.iter().find(|r| r.fact.kind() == FactKind::Dc).unwrap();
        assert_eq!((rec.prov.parser.as_str(), rec.depth), ("derive:d13", 1), "a Dc is about the IP: a new subject");
        // Kerberos, as full SRV rdata with a trailing dot and upper case
        let krb = w.add(srv("_kerberos._tcp.corp.local", "0 100 88 DC01.corp.local."), ScopeStatus::InScope);
        assert_eq!(dcs(&derive(&krb, &w.idx)), vec![dc("kdc", "_kerberos._tcp.corp.local")]);
        let gc = w.add(srv("_gc._tcp.corp.local", "dc01.corp.local"), ScopeStatus::InScope);
        assert_eq!(dcs(&derive(&gc, &w.idx)), vec![dc("gc", "_gc._tcp.corp.local")]);
        // the resolution side now finds all three
        assert_eq!(dcs(&derive(&r, &w.idx)).len(), 3);
        // a plain _ldap._tcp is any LDAP server (the lab's OpenLDAP), and other SRV services are no DC
        w.add(Fact::Resolution(Resolution { name: "dir.forge.lab".into(), ip: ip("172.30.77.60"), via: ResolveVia::TargetDns }), ScopeStatus::InScope);
        for (owner, target) in [("_ldap._tcp.forge.lab", "dir.forge.lab"), ("_sip._tcp.corp.local", "dc01.corp.local"), ("_kerberos._tcp.", "dc01.corp.local"), ("_ldap._tcp.dc._msdcs.corp.local", ".")] {
            let f = w.add(srv(owner, target), ScopeStatus::InScope);
            assert!(dcs(&derive(&f, &w.idx)).is_empty(), "{} → {}", owner, target);
        }
        // an A record with the same name is D9's, not D13's
        let a = w.add(Fact::DnsRecord(DnsRecord { name: "dc01.corp.local".into(), rtype: RType::A, value: "10.0.0.10".into() }), ScopeStatus::InScope);
        assert!(dcs(&derive(&a, &w.idx)).is_empty());
    }

    const SWEEP: &str = r#"
[[lane]]
id = "tcp-sweep-loud"
why = "sweep a host"
when = { fact = "host" }
modes = ["loud"]
needs_root = true
tool = "naabu"
cmd = ["naabu", "-host", "{host}", "-p", "-", "-j", "-o", "{out}"]
parser = "naabu_jsonl"
"#;

    fn hosts(recs: &[FactRecord]) -> Vec<(IpAddr, String, u16)> {
        recs.iter()
            .filter_map(|r| match &r.fact {
                Fact::Host(h) => Some((h.ip, r.prov.parser.clone(), r.depth)),
                _ => None,
            })
            .collect()
    }

    /// A resolution to a new in-scope IP yields a `Host`, and the host's lanes fire on it.
    #[test]
    fn d14_a_resolution_to_a_new_ip_becomes_a_host_that_fires_port_lanes() {
        let lanes = load_str(SWEEP).unwrap();
        let ctx = EvalCtx { eng: 1, mode: Mode::Loud, max_depth: 6 };
        let mut w = World::default();
        let mut r = Fact::Resolution(Resolution { name: "legacy.anvilworks.lab".into(), ip: ip("172.30.77.70"), via: ResolveVia::TargetDns });
        r.canonicalize();
        let src = w.add_run(r, ScopeStatus::InScope, Some(9));
        let out = derive(&src, &w.idx);
        assert_eq!(hosts(&out), vec![(ip("172.30.77.70"), "derive:d14".to_string(), 1)], "a new subject: depth + 1");
        let rec = out.iter().find(|r| r.fact.kind() == FactKind::Host).unwrap();
        assert_eq!((rec.prov.run_id, rec.confidence, rec.scope), (Some(9), Confidence::Derived, ScopeStatus::PendingApproval), "the source's run; scope is classify()'s");
        // ingested in scope, it starts the host chain
        let h = w.take(std::slice::from_ref(rec), ScopeStatus::InScope).remove(0);
        let up = UpsertResult { fact_id: h.id, novelty: Novelty::New, scope: ScopeStatus::InScope, depth: 1 };
        let claims = evaluate(&lanes, &ctx, &up, &w.idx);
        assert_eq!(claims.iter().map(|c| c.lane_id.as_str()).collect::<Vec<_>>(), vec!["tcp-sweep-loud"]);
        // once the host exists, nothing more (a stored host keeps its own attributes)
        assert!(hosts(&derive(&src, &w.idx)).is_empty());
    }

    /// An IP outside the scope still becomes a `Host` (recorded), but `classify()` marks it OutOfScope
    /// and no lane fires on it.
    #[test]
    fn d14_an_out_of_scope_ip_is_recorded_never_scanned() {
        use crate::scope::{OperatorEnv, OrgIdentity, ScopeConfig, ScopeEngine, ScopeEntry};
        let lanes = load_str(SWEEP).unwrap();
        let ctx = EvalCtx { eng: 1, mode: Mode::Loud, max_depth: 6 };
        let cfg = ScopeConfig { entries: vec![ScopeEntry::parse("172.30.77.0/24").unwrap()], ..ScopeConfig::default() };
        // the lab on Kali: the scanner sits on the lab bridge 172.30.76.0/22 (an attached network)
        let env = OperatorEnv { attached_nets: vec!["172.30.76.0/22".parse().unwrap()], ..OperatorEnv::default() };
        let engine = ScopeEngine::new(cfg, env, OrgIdentity::for_ip(ip("172.30.77.10")));
        let mut w = World::default();
        // the org DNS's recursion answers a third-party name
        let rec = w.add(Fact::DnsRecord(DnsRecord { name: "edge-12.fastedge-cdn.lab".into(), rtype: RType::A, value: "172.30.79.10".into() }), ScopeStatus::OutOfScope);
        let out = derive(&rec, &w.idx);
        let host = out.iter().find(|r| r.fact.kind() == FactKind::Host).expect("recorded as a host");
        assert_eq!(engine.classify_fact(&host.fact, &w.idx).status, ScopeStatus::OutOfScope);
        let in_scope = Fact::Host(Host { ip: ip("172.30.77.70"), provider: None, cdn: false });
        assert_eq!(engine.classify_fact(&in_scope, &w.idx).status, ScopeStatus::InScope);
        let h = w.take(std::slice::from_ref(host), ScopeStatus::OutOfScope).remove(0);
        let up = UpsertResult { fact_id: h.id, novelty: Novelty::New, scope: ScopeStatus::OutOfScope, depth: 1 };
        assert!(evaluate(&lanes, &ctx, &up, &w.idx).is_empty(), "never scanned");
        // an unlinked address elsewhere waits for an approval: not scanned either
        let far = Fact::Host(Host { ip: ip("192.0.2.80"), provider: None, cdn: false });
        let st = engine.classify_fact(&far, &w.idx).status;
        assert!(matches!(st, ScopeStatus::PendingApproval | ScopeStatus::OutOfScope), "{:?}", st);
        let h = w.add(far, st);
        let up = UpsertResult { fact_id: h.id, novelty: Novelty::New, scope: st, depth: 1 };
        assert!(evaluate(&lanes, &ctx, &up, &w.idx).is_empty());
    }

    /// The other sources, and the addresses that are never hosts.
    #[test]
    fn d14_sources_and_junk() {
        let mut w = World::default();
        let dc = w.add(Fact::Dc(Dc { ip: ip("10.0.0.10"), domain: "corp.local".into(), roles: BTreeSet::new(), srv_evidence: BTreeSet::new() }), ScopeStatus::InScope);
        assert_eq!(hosts(&derive(&dc, &w.idx)).len(), 1);
        let ntlm = w.add(Fact::NtlmInfo(NtlmInfo { ip: ip("10.0.0.11"), port: 445, netbios_domain: String::new(), dns_domain: String::new(), dns_computer: String::new(), os_build: String::new() }), ScopeStatus::InScope);
        assert_eq!(hosts(&derive(&ntlm, &w.idx)).len(), 1);
        let ns = w.add(Fact::Nameserver(Nameserver { domain: "corp.local".into(), ip: ip("10.0.0.53"), host: None }), ScopeStatus::InScope);
        assert_eq!(hosts(&derive(&ns, &w.idx)).len(), 1);
        let aaaa = w.add(Fact::DnsRecord(DnsRecord { name: "v6.corp.local".into(), rtype: RType::Aaaa, value: "2001:db8::7".into() }), ScopeStatus::InScope);
        assert_eq!(hosts(&derive(&aaaa, &w.idx))[0].0, ip("2001:db8::7"));
        // a v4-mapped answer is the IPv4 host; an existing host is left alone
        w.add(host("10.0.0.12"), ScopeStatus::InScope);
        let mapped = w.add(Fact::Resolution(Resolution { name: "a.corp.local".into(), ip: ip("::ffff:10.0.0.12"), via: ResolveVia::TargetDns }), ScopeStatus::InScope);
        assert!(hosts(&derive(&mapped, &w.idx)).is_empty());
        for junk in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "::", "::1", "ff02::1"] {
            let r = w.add(Fact::Resolution(Resolution { name: "sink.corp.local".into(), ip: ip(junk), via: ResolveVia::TargetDns }), ScopeStatus::InScope);
            assert!(hosts(&derive(&r, &w.idx)).is_empty(), "{}", junk);
        }
        // a TXT or CNAME record names no address
        let txt = w.add(Fact::DnsRecord(DnsRecord { name: "corp.local".into(), rtype: RType::Txt, value: "10.0.0.99".into() }), ScopeStatus::InScope);
        assert!(hosts(&derive(&txt, &w.idx)).is_empty());
    }
}
