//! Engagement recall: does this seed belong to an engagement we already have? Pure steps ([`collect`],
//! [`match_seed`], [`choose`]), so every row of the matching rule is a unit test. Only what was in
//! scope counts as an asset: a third party or an out-of-scope fact is not one.
use crate::engagement::display_name;
use crate::fact::model::{Fact, FactKind, ScopeStatus};
use crate::fact::store::{query_facts_on, recalled_from, FactQuery, Result as StoreResult, StoredFact};
use crate::scope::classify::{is_private, is_special};
use crate::scope::org::{canonical_name, is_public_name, is_public_suffix, registrable_domain};
use crate::scope::{generic, ranges, ScopeConfig, ScopeEntry};
use crate::ui;
use ipnet::IpNet;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

// ---------------------------------------------------------------------------------------------
// Assets
// ---------------------------------------------------------------------------------------------

/// Something only one machine or one AD domain shows: what makes a reused address the same target.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Print {
    /// nmap's `ssh-hostkey` line: the MD5 of the public key blob, colon-separated
    SshKey { ip: IpAddr, port: u16, alg: String, md5: String },
    /// SHA-256 of the served leaf certificate
    Cert { ip: IpAddr, port: u16, sha256: String },
    /// the DNS name of the Active Directory domain
    AdDomain { ip: IpAddr, domain: String },
}

/// How an engagement came to hold a range.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RangeBy {
    /// the operator's explicit scope
    Scope,
    /// a network fact that was in scope
    Network,
    /// RDAP: the netblock is registered to the engagement's own organisation
    Netblock,
}

/// What an engagement holds. Serialized into `meta` when it is reopened, so an asset stays known
/// when a later run with a narrower scope no longer has it in scope.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Assets {
    pub ips: BTreeSet<IpAddr>,
    pub ranges: BTreeSet<(IpNet, RangeBy)>,
    pub names: BTreeSet<String>,
    /// registrable domains, AD domains and explicit domain scope
    pub domains: BTreeSet<String>,
    /// those of `domains` that belong to a sister or subsidiary company
    pub sisters: BTreeSet<String>,
    /// org names from certificates and registrations (`generic::org_key`)
    pub orgs: BTreeSet<String>,
    pub prints: BTreeSet<Print>,
    /// addresses the hunt saw behind a CDN or at a provider, beyond the bundled ranges
    pub shared: BTreeMap<IpAddr, String>,
    /// what the operator excluded or declined; never an asset
    pub excluded: Vec<ScopeEntry>,
}

/// One engagement in the matching.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Known {
    pub id: i64,
    pub label: Option<String>,
    pub last_seen: i64,
    pub assets: Assets,
}

impl Known {
    pub fn name(&self) -> String {
        display_name(self.id, self.label.as_deref())
    }
}

/// A range shorter than this is no client's network (`--scope 0.0.0.0/0`).
fn is_a_network(n: &IpNet) -> bool {
    match n {
        IpNet::V4(n) => n.prefix_len() >= 8,
        IpNet::V6(n) => n.prefix_len() >= 20,
    }
}

/// A name that can be an engagement's domain: not a public suffix and not a provider's own domain,
/// which many clients share.
fn own_domain(d: &str) -> Option<String> {
    let d = canonical_name(d.trim_start_matches("*."))?;
    (d.contains('.') && !is_public_suffix(&d) && ranges::provider_of_name(&d).is_none() && !crate::scope::denylist::is_denylisted(&d)).then_some(d)
}

/// An internal domain out of a manual (`corp.local`, `ad.internal`, `contoso.local`) or a bare
/// NetBIOS-style name: unrelated networks use the same one, so it proves nothing about whose it is.
fn template_domain(name: &str) -> bool {
    const TEMPLATES: &[&str] = &["corp", "domain", "ad", "home", "company", "office", "local", "lan", "test", "lab", "internal", "intranet", "contoso", "example", "mydomain", "network", "win", "windows"];
    let n = name.to_ascii_lowercase();
    match registrable_domain(&n) {
        Some(d) => generic::is_reserved_suffix(&d) && d.split('.').next().is_some_and(|l| TEMPLATES.contains(&l)),
        None => true,
    }
}

/// `256 0c:4b:…:df (ECDSA)`: every key of nmap's `ssh-hostkey` text.
pub fn ssh_keys(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let (bits, md5, alg) = (w.next()?, w.next()?, w.next()?);
            let hex = md5.split(':').count() == 16 && md5.split(':').all(|b| b.len() == 2 && b.bytes().all(|c| c.is_ascii_hexdigit()));
            (bits.bytes().all(|b| b.is_ascii_digit()) && hex).then(|| (alg.trim_matches(['(', ')']).to_ascii_uppercase(), md5.to_ascii_lowercase()))
        })
        .collect()
}

/// A certificate that tells machines apart: not a template or appliance default that thousands of
/// machines serve, and not a CDN's.
fn telling_cert(c: &crate::fact::model::Cert) -> bool {
    let names: Vec<String> = c.cn.iter().chain(c.sans.iter()).map(|n| n.trim_start_matches("*.").to_ascii_lowercase()).collect();
    let named = names.iter().any(|n| !n.is_empty() && !matches!(n.as_str(), "localhost" | "localhost.localdomain" | "default"));
    let shared = c.org.as_deref().is_some_and(|o| generic::is_shared_cert_org(o) || generic::is_placeholder_org(o)) || names.iter().any(|n| ranges::provider_of_name(n).is_some());
    named && !shared
}

/// The assets of one engagement: its facts, its authorized targets, its scope snapshot, and what a
/// reopened one held before (`kept`).
pub fn collect(facts: &[StoredFact], targets: &[String], scope: Option<&ScopeConfig>, kept: Option<&Assets>) -> Assets {
    let mut a = kept.cloned().unwrap_or_default();
    let mut blocks: Vec<(IpNet, String)> = Vec::new();
    // orgs a second family confirms: a netblock's own registration says only who owns the block
    let mut proven: BTreeSet<String> = BTreeSet::new();
    let mut out: BTreeSet<String> = BTreeSet::new();
    for f in facts {
        let (_, reason) = recalled_from(&f.scope_reason).unwrap_or((f.rec.scope, &f.scope_reason));
        if f.rec.scope == ScopeStatus::OutOfScope && matches!(reason, "excluded" | "declined") {
            match &f.rec.fact {
                Fact::Host(h) => out.insert(h.ip.to_canonical().to_string()),
                Fact::Hostname(h) => out.insert(h.fqdn.to_ascii_lowercase()),
                Fact::Domain(d) => out.insert(d.name.to_ascii_lowercase()),
                _ => false,
            };
        }
        if !f.in_scope_or_was() {
            continue;
        }
        match &f.rec.fact {
            Fact::Host(h) => {
                a.ips.insert(h.ip.to_canonical());
                if h.cdn || h.provider.is_some() {
                    a.shared.insert(h.ip.to_canonical(), h.provider.clone().unwrap_or_else(|| "a CDN".into()));
                }
            }
            Fact::Hostname(h) => a.names.extend(canonical_name(&h.fqdn)),
            Fact::Resolution(r) => {
                a.names.extend(canonical_name(&r.name));
                a.ips.insert(r.ip.to_canonical());
            }
            Fact::Vhost(v) => a.names.extend(canonical_name(&v.hostname)),
            Fact::Domain(d) => {
                if let Some(n) = own_domain(&d.name) {
                    if reason.starts_with("subsidiary") {
                        a.sisters.insert(n.clone());
                    }
                    a.domains.insert(n);
                }
            }
            Fact::DomainInfo(d) => a.domains.extend(own_domain(&d.dns_name)),
            Fact::NtlmInfo(n) => {
                a.names.extend(canonical_name(&n.dns_computer).filter(|n| n.contains('.')));
                if let Some(d) = own_domain(&n.dns_domain) {
                    if !template_domain(&d) {
                        a.prints.insert(Print::AdDomain { ip: n.ip.to_canonical(), domain: d.clone() });
                    }
                    a.domains.insert(d);
                }
            }
            Fact::Dc(d) => {
                a.ips.insert(d.ip.to_canonical());
                if let Some(n) = own_domain(&d.domain) {
                    if !template_domain(&n) {
                        a.prints.insert(Print::AdDomain { ip: d.ip.to_canonical(), domain: n.clone() });
                    }
                    a.domains.insert(n);
                }
            }
            Fact::Cert(c) => {
                if telling_cert(c) {
                    a.prints.extend(c.served_by.iter().map(|(ip, port)| Print::Cert { ip: ip.to_canonical(), port: *port, sha256: c.sha256.to_ascii_lowercase() }));
                    if let Some(o) = c.org.as_deref().filter(|o| !c.self_signed && generic::is_evidence_org(o)) {
                        proven.insert(generic::org_key(o));
                    }
                }
            }
            Fact::Service(s) => {
                if let Some(t) = s.scripts.get("ssh-hostkey") {
                    a.prints.extend(ssh_keys(t).into_iter().map(|(alg, md5)| Print::SshKey { ip: s.ip.to_canonical(), port: s.port, alg, md5 }));
                }
            }
            Fact::Ownership(o) => {
                let Some(org) = o.org.as_deref().filter(|x| generic::is_evidence_org(x)).map(generic::org_key) else { continue };
                if o.subject.trim().parse::<IpAddr>().is_err() {
                    proven.insert(org.clone());
                }
                if let Some(n) = o.netblock {
                    blocks.push((n.trunc(), org));
                }
            }
            Fact::Network(n) => {
                a.ranges.insert((n.cidr.trunc(), RangeBy::Network));
            }
            _ => {}
        }
    }
    a.orgs.extend(proven);
    for (n, org) in blocks {
        if a.orgs.contains(&org) {
            a.ranges.insert((n, RangeBy::Netblock));
        }
    }
    for t in targets {
        match t.trim().parse::<IpAddr>() {
            Ok(ip) => {
                a.ips.insert(ip.to_canonical());
            }
            Err(_) => a.names.extend(canonical_name(t)),
        }
    }
    if let Some(cfg) = scope {
        for e in &cfg.entries {
            match e {
                ScopeEntry::Cidr(n) if n.prefix_len() == n.max_prefix_len() => {
                    a.ips.insert(n.addr().to_canonical());
                }
                ScopeEntry::Cidr(n) => {
                    a.ranges.insert((n.trunc(), RangeBy::Scope));
                }
                ScopeEntry::Domain(d) | ScopeEntry::Wildcard(d) => match own_domain(d) {
                    Some(d) => {
                        a.domains.insert(d);
                    }
                    None => a.names.extend(canonical_name(d.trim_start_matches("*."))),
                },
            }
        }
        for e in &cfg.exclude {
            if !a.excluded.contains(e) {
                a.excluded.push(e.clone());
            }
        }
    }
    a.ranges.retain(|(n, _)| is_a_network(n));
    let excluded = a.excluded.clone();
    a.ips.retain(|ip| !out.contains(&ip.to_string()) && !excluded.iter().any(|e| e.contains_ip(*ip)));
    a.names.retain(|n| !out.contains(n) && !excluded.iter().any(|e| e.covers_name(n)));
    a.domains.retain(|n| !out.contains(n) && !excluded.iter().any(|e| e.covers_name(n)));
    let domains = a.domains.clone();
    a.sisters.retain(|n| domains.contains(n));
    a
}

// ---------------------------------------------------------------------------------------------
// The match
// ---------------------------------------------------------------------------------------------

/// The seed as the matching sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedKey {
    pub ip: IpAddr,
    /// the hostname the operator typed
    pub name: Option<String>,
}

/// One engagement's answer to "is this yours?", with the reason the operator reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// it joins
    Automatic(String),
    /// the address is known but reused: only a fingerprint (or the operator) can say it is the same
    NeedsFingerprint(String),
    NoMatch(String),
}

impl Verdict {
    pub fn why(&self) -> &str {
        match self {
            Verdict::Automatic(w) | Verdict::NeedsFingerprint(w) | Verdict::NoMatch(w) => w,
        }
    }
}

/// What makes an address one that many targets use.
enum Reused {
    /// RFC1918, CGNAT, ULA, an HTB range
    Private(&'static str),
    Cloud(String),
    /// one address, many clients at the same time
    Cdn(String),
}

const CDNS: &[&str] = &["cloudflare", "cloudfront", "fastly", "akamai", "incapsula", "imperva", "edgecast", "stackpath", "bunny", "sucuri"];

fn reused(ip: IpAddr, a: &Assets) -> Option<Reused> {
    let within = |list: &[&str]| list.iter().filter_map(|n| n.parse::<IpNet>().ok()).any(|n| n.contains(&ip));
    if within(generic::HTB_MACHINE_RANGES) || within(generic::HTB_CLIENT_POOLS) {
        return Some(Reused::Private("an HTB pool address"));
    }
    if is_private(ip) {
        let cgnat = matches!(ip, IpAddr::V4(v) if v.octets()[0] == 100);
        return Some(Reused::Private(if cgnat { "a CGNAT/VPN address" } else { "a private address" }));
    }
    let p = ranges::provider_of(ip).map(str::to_string).or_else(|| a.shared.get(&ip).cloned())?;
    let cdn = p == "a CDN" || CDNS.iter().any(|c| p.to_ascii_lowercase().contains(c));
    Some(if cdn { Reused::Cdn(p) } else { Reused::Cloud(p) })
}

/// The matching rule for one engagement.
pub fn match_seed(seed: &SeedKey, a: &Assets) -> Verdict {
    let ip = seed.ip.to_canonical();
    let name = seed.name.as_deref().and_then(canonical_name);
    if a.excluded.iter().any(|e| e.contains_ip(ip) || name.as_deref().is_some_and(|n| e.covers_name(n))) {
        return Verdict::NoMatch(format!("{} is excluded there", name.as_deref().unwrap_or(&ip.to_string())));
    }
    let ip_why = if a.ips.contains(&ip) {
        Some(format!("{} is one of its hosts", ip))
    } else {
        a.ranges.iter().find(|(n, _)| n.contains(&ip)).map(|(n, by)| {
            let what = match by {
                RangeBy::Scope => "its scope",
                RangeBy::Network => "one of its networks",
                RangeBy::Netblock => "a netblock registered to it",
            };
            format!("{} is in {} ({})", ip, n, what)
        })
    };

    if let Some(n) = &name {
        // the most specific thing it holds about the name
        let held = if a.names.contains(n) {
            Some(format!("{} is one of its hostnames", n))
        } else {
            a.domains.iter().filter(|d| generic::under(n, d) && !is_public_suffix(d) && ranges::provider_of_name(d).is_none()).max_by_key(|d| d.len()).map(|d| {
                let sister = if a.sisters.contains(d) { ", a sister company of its client" } else { "" };
                if n == d {
                    format!("{} is one of its domains{}", n, sister)
                } else {
                    format!("{} is under its domain {}{}", n, d, sister)
                }
            })
        };
        if let Some(why) = held {
            // a public DNS name and an HTB-style box name each exist once
            if is_public_name(n) || generic::is_lab_suffix(n) {
                return Verdict::Automatic(why);
            }
            // `dc01.acme.local` with its recorded address is the fingerprint the rule asks for;
            // alone it is a lead, and `dc01.corp.local` is a lead anywhere
            return match ip_why {
                Some(w) if template_domain(n) => Verdict::NeedsFingerprint(format!("{}, and {}, but many networks use such a name", why, w)),
                Some(w) => Verdict::Automatic(format!("{}, and {}", why, w)),
                None => Verdict::NeedsFingerprint(format!("{}, but it is an internal name and {} is new", why, ip)),
            };
        }
    }

    let Some(why) = ip_why else {
        return Verdict::NoMatch(format!("nothing it holds covers {}", name.as_deref().map(|n| format!("{} or {}", n, ip)).unwrap_or_else(|| ip.to_string())));
    };
    if is_special(ip) {
        return Verdict::NoMatch(format!("{} is this machine or its link", ip));
    }
    // the server is known, the name is not: it may be another client on the same hosting
    let stranger = name.as_deref().filter(|n| is_public_name(n)).map(|n| format!("{}, but {} is not a name it knows", why, n));
    match reused(ip, a) {
        Some(Reused::Private(what)) => Verdict::NeedsFingerprint(format!("{}, but {} is reused by other networks", why, what)),
        Some(Reused::Cdn(p)) => Verdict::NoMatch(format!("{}, but {} serves many clients from it", why, p)),
        Some(Reused::Cloud(p)) => Verdict::NeedsFingerprint(stranger.unwrap_or_else(|| format!("{}, but {} hands its addresses to other customers", why, p))),
        None => stranger.map(Verdict::NeedsFingerprint).unwrap_or(Verdict::Automatic(why)),
    }
}

/// Can a fingerprint settle this verdict? Not when nothing was recorded to compare with, and not
/// for an unknown public name on a known public server: the server is the same either way.
pub fn worth_probing(seed: &SeedKey, v: &Verdict, a: &Assets) -> bool {
    matches!(v, Verdict::NeedsFingerprint(_)) && !a.prints.is_empty() && (seed.name.is_none() || matches!(reused(seed.ip.to_canonical(), a), Some(Reused::Private(_))))
}

// ---------------------------------------------------------------------------------------------
// The proof
// ---------------------------------------------------------------------------------------------

/// What the fingerprint check said about one engagement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proof {
    /// not checked, and why
    Unknown(String),
    Same(String),
    Different(String),
}

/// Compare what the target shows with what the engagement recorded. One equal print is proof; a
/// renewed certificate is no counter-proof, but a different SSH key on the same port is.
pub fn prove(seed: &SeedKey, a: &Assets, seen: &[Print]) -> Proof {
    if seen.is_empty() {
        return Proof::Unknown("the target showed no fingerprint to compare".into());
    }
    let ip = seed.ip.to_canonical();
    for s in seen {
        let hit = a.prints.iter().any(|p| match (p, s) {
            (Print::SshKey { alg, md5, .. }, Print::SshKey { alg: alg2, md5: md52, .. }) => alg == alg2 && md5 == md52,
            (Print::Cert { sha256, .. }, Print::Cert { sha256: s2, .. }) => sha256 == s2,
            (Print::AdDomain { domain, .. }, Print::AdDomain { domain: d2, .. }) => domain == d2,
            _ => false,
        });
        if hit {
            return Proof::Same(match s {
                Print::SshKey { port, alg, .. } => format!("same {} SSH host key on port {}", alg, port),
                Print::Cert { port, .. } => format!("same TLS certificate on port {}", port),
                Print::AdDomain { domain, .. } => format!("same AD domain {}", domain),
            });
        }
    }
    for s in seen {
        if let Print::SshKey { port, alg, .. } = s {
            if a.prints.iter().any(|p| matches!(p, Print::SshKey { ip: i, port: q, alg: g, .. } if *i == ip && q == port && g == alg)) {
                return Proof::Different(format!("another {} SSH host key on port {}", alg, port));
            }
        }
        if let Print::AdDomain { domain, .. } = s {
            if a.prints.iter().any(|p| matches!(p, Print::AdDomain { ip: i, .. } if *i == ip)) {
                return Proof::Different(format!("another AD domain, {}", domain));
            }
        }
    }
    Proof::Unknown("none of its fingerprints is the recorded one".into())
}

// ---------------------------------------------------------------------------------------------
// The choice
// ---------------------------------------------------------------------------------------------

/// One engagement with its verdict and, when it was checked, the proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub id: i64,
    pub name: String,
    pub last_seen: i64,
    pub verdict: Verdict,
    pub proof: Proof,
}

impl Candidate {
    /// Certain: an automatic match, or a reused address whose fingerprint is the recorded one.
    fn sure(&self) -> bool {
        matches!(self.verdict, Verdict::Automatic(_)) || (matches!(self.verdict, Verdict::NeedsFingerprint(_)) && matches!(self.proof, Proof::Same(_)))
    }

    /// The reason with the proof, for the operator.
    pub fn why(&self) -> String {
        match (&self.verdict, &self.proof) {
            (Verdict::NeedsFingerprint(w), Proof::Same(p)) => format!("{}; it is the same machine: {}", w.split(", but ").next().unwrap_or(w), p),
            (Verdict::NeedsFingerprint(w), Proof::Different(p)) => format!("{}; it shows {}", w, p),
            (Verdict::NeedsFingerprint(w), Proof::Unknown(p)) if !p.is_empty() => format!("{}; {}", w, p),
            (v, _) => v.why().to_string(),
        }
    }
}

/// What to do with the seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// a new engagement; `possible` names the ones it may belong to
    New { possible: Vec<Candidate> },
    /// reopen this one; `also` matched too
    Reopen { pick: Candidate, also: Vec<Candidate> },
    /// ask; `default` is what an empty answer means (`None`: a new engagement)
    Ask { options: Vec<Candidate>, default: Option<i64> },
}

/// Pick the engagement: one certain match reopens; several ask, or take the most recent when
/// nobody can answer; a possible match asks, or starts a new engagement that names it.
pub fn choose(mut cands: Vec<Candidate>, interactive: bool) -> Choice {
    cands.retain(|c| !matches!(c.verdict, Verdict::NoMatch(_)));
    cands.sort_by_key(|c| std::cmp::Reverse((c.last_seen, c.id)));
    let (mut sure, maybe): (Vec<Candidate>, Vec<Candidate>) = cands.into_iter().partition(Candidate::sure);
    match (sure.len(), interactive) {
        (0, _) if maybe.is_empty() => Choice::New { possible: Vec::new() },
        (0, true) => Choice::Ask { options: maybe, default: None },
        (0, false) => Choice::New { possible: maybe },
        (n, true) if n > 1 => {
            let default = sure.first().map(|c| c.id);
            Choice::Ask { options: sure, default }
        }
        _ => {
            let pick = sure.remove(0);
            Choice::Reopen { pick, also: sure }
        }
    }
}

/// The answer to [`Choice::Ask`]: an engagement of the list by number (`7`, `#7`), `n`/`new` for a
/// new one, empty for the default; `y` when there is one option.
pub fn answer(text: &str, options: &[Candidate], default: Option<i64>) -> Result<Option<i64>, String> {
    let t = text.trim().trim_start_matches('#').to_ascii_lowercase();
    match t.as_str() {
        "" => Ok(default),
        "n" | "no" | "new" => Ok(None),
        "y" | "yes" if options.len() == 1 => Ok(Some(options[0].id)),
        _ => match t.parse::<i64>().ok().filter(|id| options.iter().any(|c| c.id == *id)) {
            Some(id) => Ok(Some(id)),
            None => Err(format!("`{}` is not one of {}, or `new`", text.trim(), options.iter().map(|c| format!("#{}", c.id)).collect::<Vec<_>>().join(", "))),
        },
    }
}

/// Engagements that look like the same organisation (a shared, non-generic org name from
/// certificates or registrations). Known only after a hunt, so it is a note, never a match.
pub fn same_org<'a>(mine: &Assets, others: &'a [Known]) -> Vec<(&'a Known, String)> {
    others.iter().filter_map(|k| mine.orgs.intersection(&k.assets.orgs).next().map(|o| (k, o.clone()))).collect()
}

// ---------------------------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------------------------

/// The `meta` key of the assets a reopened engagement held before.
pub fn assets_key(eng: i64) -> String {
    format!("recall_assets:{}", eng)
}

/// The `meta` key of a new engagement's "possible match" notes (a JSON list of lines).
pub fn possible_key(eng: i64) -> String {
    format!("recall_possible:{}", eng)
}

const KINDS: &[FactKind] = &[
    FactKind::Host,
    FactKind::Hostname,
    FactKind::Resolution,
    FactKind::Vhost,
    FactKind::Domain,
    FactKind::DomainInfo,
    FactKind::NtlmInfo,
    FactKind::Dc,
    FactKind::Cert,
    FactKind::Service,
    FactKind::Ownership,
    FactKind::Network,
];

pub(crate) fn meta_json<T: serde::de::DeserializeOwned>(c: &Connection, key: &str) -> StoreResult<Option<T>> {
    let raw: Option<String> = c.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0)).optional()?;
    Ok(raw.and_then(|s| serde_json::from_str(&s).ok()))
}

/// The assets of one engagement. `extra` is its scope file (`scope.d/<id>.toml`), which may hold
/// entries added after its last run.
pub fn load_one(c: &Connection, id: i64, extra: Option<&ScopeConfig>) -> StoreResult<Known> {
    let (label, touched): (Option<String>, i64) = c.query_row("SELECT label, last_touched FROM engagements WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let seen: i64 = c.query_row("SELECT COALESCE(MAX(last_seen),0) FROM facts WHERE engagement_id=?1", [id], |r| r.get(0))?;
    let facts = query_facts_on(c, &FactQuery { eng: id, kinds: KINDS.to_vec(), recalled: true, ..FactQuery::default() })?;
    let targets: Vec<String> = {
        let mut st = c.prepare("SELECT host FROM targets WHERE engagement_id=?1 AND authorized_at IS NOT NULL")?;
        let rows = st.query_map([id], |r| r.get(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let snapshot: Option<ScopeConfig> = {
        let raw: Option<String> = c.query_row("SELECT config_json FROM scope_config WHERE engagement_id=?1", [id], |r| r.get(0)).optional()?;
        raw.and_then(|s| serde_json::from_str(&s).ok())
    };
    let scope = match (snapshot, extra) {
        (Some(mut s), Some(e)) => {
            s.absorb(e);
            Some(s)
        }
        (s, e) => s.or_else(|| e.cloned()),
    };
    let kept: Option<Assets> = meta_json(c, &assets_key(id))?;
    Ok(Known { id, label, last_seen: touched.max(seen), assets: collect(&facts, &targets, scope.as_ref(), kept.as_ref()) })
}

/// Every engagement of the store. `scope_file(id)` reads an engagement's scope file.
pub fn load(c: &Connection, scope_file: impl Fn(i64) -> Option<ScopeConfig>) -> StoreResult<Vec<Known>> {
    let ids: Vec<i64> = {
        let mut st = c.prepare("SELECT id FROM engagements ORDER BY id")?;
        let rows = st.query_map([], |r| r.get(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    ids.into_iter().map(|id| load_one(c, id, scope_file(id).as_ref())).collect()
}

/// `3 days ago`, `5 months ago`, with the date.
pub fn ago(ts: i64, now: i64) -> String {
    let days = (now - ts).max(0) / 86_400;
    let rel = match days {
        0 => "today".to_string(),
        1 => "yesterday".to_string(),
        2..=59 => format!("{} days ago", days),
        60..=729 => format!("{} months ago", days / 30),
        _ => format!("{} years ago", days / 365),
    };
    format!("{} ({})", ui::fmt_ts(ts), rel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::tests::fixtures::{rec, service, v2_session};
    use crate::fact::model::{Cert, Dc, Domain, DomainKind, FactRecord, Host, Hostname, HostnameSource, Network, NtlmInfo, OwnSource, Ownership};

    const NOW: i64 = 1_800_000_000;
    const MONTHS: i64 = 8 * 30 * 86_400;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn seed(host: &str) -> SeedKey {
        SeedKey { ip: ip(host), name: None }
    }

    /// A hostname seed and the address it resolved to.
    fn named(name: &str, at: &str) -> SeedKey {
        SeedKey { ip: ip(at), name: Some(name.into()) }
    }

    fn host(i: &str) -> Fact {
        Fact::Host(Host { ip: ip(i), provider: None, cdn: false })
    }

    fn hostname(n: &str) -> Fact {
        Fact::Hostname(Hostname { fqdn: n.into(), via: BTreeSet::from([HostnameSource::Passive]) })
    }

    fn domain(n: &str) -> Fact {
        Fact::Domain(Domain { name: n.into(), kind: DomainKind::Public })
    }

    fn ownership(subject: &str, org: &str, block: Option<&str>) -> Fact {
        Fact::Ownership(Ownership { subject: subject.into(), source: OwnSource::Rdap, org: Some(org.into()), asn: None, netblock: block.map(|b| b.parse().unwrap()) })
    }

    fn cert(cn: &str, sha: &str, at: &str, org: Option<&str>) -> Fact {
        Fact::Cert(Cert {
            sha256: sha.into(),
            cn: Some(cn.into()),
            sans: Default::default(),
            org: org.map(str::to_string),
            issuer: Some("CN=Test CA".into()),
            not_after: None,
            self_signed: false,
            served_by: [(ip(at), 443)].into(),
        })
    }

    fn stored(fact: Fact, scope: ScopeStatus, reason: &str) -> StoredFact {
        let r = FactRecord { scope, ..rec(fact) };
        StoredFact { id: 0, eng: 1, rec: r, scope_reason: reason.into(), first_seen: 0, last_seen: 0 }
    }

    fn assets(facts: Vec<Fact>) -> Assets {
        collect(&facts.into_iter().map(|f| stored(f, ScopeStatus::InScope, "seed")).collect::<Vec<_>>(), &[], None, None)
    }

    #[track_caller]
    fn automatic(s: &SeedKey, a: &Assets, why: &str) {
        let v = match_seed(s, a);
        assert!(matches!(&v, Verdict::Automatic(w) if w.contains(why)), "wanted automatic ({}), got {:?}", why, v);
    }

    #[track_caller]
    fn needs_print(s: &SeedKey, a: &Assets, why: &str) {
        let v = match_seed(s, a);
        assert!(matches!(&v, Verdict::NeedsFingerprint(w) if w.contains(why)), "wanted needs-fingerprint ({}), got {:?}", why, v);
    }

    #[track_caller]
    fn no_match(s: &SeedKey, a: &Assets, why: &str) {
        let v = match_seed(s, a);
        assert!(matches!(&v, Verdict::NoMatch(w) if w.contains(why)), "wanted no match ({}), got {:?}", why, v);
    }

    // --- public: automatic ---

    #[test]
    fn a_known_public_ip_joins_automatically() {
        let a = assets(vec![host("203.0.113.7")]);
        automatic(&seed("203.0.113.7"), &a, "203.0.113.7 is one of its hosts");
        automatic(&seed("::ffff:203.0.113.7"), &a, "one of its hosts");
        no_match(&seed("203.0.113.8"), &a, "nothing it holds covers 203.0.113.8");
    }

    #[test]
    fn an_ip_inside_a_known_range_joins_automatically() {
        let cfg = ScopeConfig::from_cli(&["198.51.100.0/24".to_string()], &[]).unwrap();
        let a = collect(&[], &[], Some(&cfg), None);
        automatic(&seed("198.51.100.200"), &a, "198.51.100.200 is in 198.51.100.0/24 (its scope)");
        let a = assets(vec![Fact::Network(Network { cidr: "203.0.113.0/25".parse().unwrap(), via: "snmp".into() })]);
        automatic(&seed("203.0.113.100"), &a, "one of its networks");
        no_match(&seed("203.0.113.200"), &a, "nothing it holds");
        // `--scope 0.0.0.0/0` is nobody's network
        let cfg = ScopeConfig::from_cli(&["0.0.0.0/0".to_string()], &[]).unwrap();
        no_match(&seed("198.51.100.200"), &collect(&[], &[], Some(&cfg), None), "nothing it holds");
    }

    #[test]
    fn a_netblock_counts_only_when_it_is_registered_to_the_clients_own_organisation() {
        let block = ownership("203.0.113.7", "Acme Holding ApS", Some("203.0.113.0/24"));
        // the netblock's registration alone may be the hosting company's
        no_match(&seed("203.0.113.99"), &assets(vec![host("203.0.113.7"), block.clone()]), "nothing it holds");
        let a = assets(vec![host("203.0.113.7"), block.clone(), ownership("example.com", "Acme Holding ApS", None)]);
        automatic(&seed("203.0.113.99"), &a, "a netblock registered to it");
        let a = assets(vec![host("203.0.113.7"), block, cert("www.example.com", "aa", "203.0.113.7", Some("Acme Holding ApS"))]);
        automatic(&seed("203.0.113.99"), &a, "a netblock registered to it");
    }

    #[test]
    fn hostnames_and_subdomains_join_automatically_whatever_they_resolve_to() {
        let a = assets(vec![host("203.0.113.7"), hostname("www.example.com"), domain("example.com")]);
        automatic(&named("www.example.com", "203.0.113.7"), &a, "www.example.com is one of its hostnames");
        automatic(&named("WWW.Example.com.", "198.51.100.9"), &a, "one of its hostnames");
        automatic(&named("new.example.com", "198.51.100.9"), &a, "new.example.com is under its domain example.com");
        automatic(&named("example.com", "198.51.100.9"), &a, "example.com is one of its domains");
        automatic(&named("shop.example.com", "104.16.1.1"), &a, "under its domain example.com");
        no_match(&named("www.example.net", "198.51.100.9"), &a, "nothing it holds covers www.example.net or 198.51.100.9");
        no_match(&named("notexample.com", "198.51.100.9"), &a, "nothing it holds");
    }

    #[test]
    fn a_sister_company_joins_automatically() {
        let sister = |scope, reason: &str| collect(&[stored(domain("example.com"), ScopeStatus::InScope, "org_domain"), stored(domain("example.org"), scope, reason)], &[], None, None);
        automatic(&named("vpn.example.org", "198.51.100.9"), &sister(ScopeStatus::InScope, "subsidiary:cert_org"), "vpn.example.org is under its domain example.org, a sister company of its client");
        // a candidate nobody confirmed is not its asset
        no_match(&named("vpn.example.org", "198.51.100.9"), &sister(ScopeStatus::PendingApproval, "subsidiary_candidate"), "nothing it holds");
    }

    // --- reused addresses: a fingerprint, or nothing ---

    #[test]
    fn private_cgnat_vpn_and_htb_addresses_never_join_by_address_alone() {
        for (i, what) in [("192.168.1.10", "private"), ("10.8.0.5", "private"), ("172.16.4.4", "private"), ("100.64.7.7", "CGNAT/VPN"), ("10.129.4.4", "HTB pool"), ("10.10.11.5", "HTB pool"), ("fd00::5", "private")] {
            let a = assets(vec![host(i)]);
            needs_print(&seed(i), &a, "is one of its hosts, but");
            needs_print(&seed(i), &a, what);
        }
        // a known private range is no better
        let cfg = ScopeConfig::from_cli(&["192.168.1.0/24".to_string()], &[]).unwrap();
        needs_print(&seed("192.168.1.77"), &collect(&[], &[], Some(&cfg), None), "a private address is reused");
    }

    #[test]
    fn the_seeds_own_hostname_is_a_fingerprint_for_a_private_address() {
        let a = assets(vec![host("10.129.4.4"), hostname("dc01.acme.htb"), domain("acme.htb"), host("192.168.1.10"), hostname("dc01.acme.local"), domain("acme.local"), hostname("dc01.corp.local"), domain("corp.local")]);
        // an HTB box keeps its name and changes its address at every reset
        automatic(&named("dc01.acme.htb", "10.129.99.1"), &a, "one of its hostnames");
        automatic(&named("grafana.acme.htb", "10.129.99.1"), &a, "under its domain acme.htb");
        // an internal name with its recorded address
        automatic(&named("dc01.acme.local", "192.168.1.10"), &a, "dc01.acme.local is one of its hostnames, and 192.168.1.10 is one of its hosts");
        // alone, it may be another client's
        needs_print(&named("dc01.acme.local", "192.168.1.99"), &a, "an internal name and 192.168.1.99 is new");
        needs_print(&named("dc01.corp.local", "192.168.1.10"), &a, "many networks use such a name");
        // another box on the reused address
        needs_print(&named("other.htb", "10.129.4.4"), &a, "an HTB pool address");
    }

    fn ssh(i: &str, md5: &str) -> Print {
        Print::SshKey { ip: ip(i), port: 22, alg: "ED25519".into(), md5: md5.into() }
    }

    #[test]
    fn fingerprints_prove_or_disprove() {
        let s = seed("192.168.1.10");
        let mut a = assets(vec![host("192.168.1.10")]);
        let tls = |sha: &str| Print::Cert { ip: ip("192.168.1.10"), port: 443, sha256: sha.into() };
        let ad = |d: &str| Print::AdDomain { ip: ip("192.168.1.10"), domain: d.into() };
        a.prints = [ssh("192.168.1.10", "aa"), tls("c1"), ad("acme.local")].into();
        assert_eq!(prove(&s, &a, &[ssh("192.168.1.10", "aa")]), Proof::Same("same ED25519 SSH host key on port 22".into()));
        assert_eq!(prove(&s, &a, &[tls("c1")]), Proof::Same("same TLS certificate on port 443".into()));
        assert_eq!(prove(&s, &a, &[ad("acme.local")]), Proof::Same("same AD domain acme.local".into()));
        assert_eq!(prove(&s, &a, &[ssh("192.168.1.10", "bb")]), Proof::Different("another ED25519 SSH host key on port 22".into()));
        assert_eq!(prove(&s, &a, &[ad("other.local")]), Proof::Different("another AD domain, other.local".into()));
        assert!(matches!(prove(&s, &a, &[tls("c2")]), Proof::Unknown(_)), "a renewed certificate says nothing");
        assert!(matches!(prove(&s, &a, &[]), Proof::Unknown(_)));
        // the machine moved to another address (DHCP): its key still is its key
        assert!(matches!(prove(&seed("192.168.1.99"), &a, &[ssh("192.168.1.99", "aa")]), Proof::Same(_)));
        assert!(worth_probing(&s, &match_seed(&s, &a), &a));
        a.prints.clear();
        assert!(!worth_probing(&s, &match_seed(&s, &a), &a), "nothing recorded: no traffic for nothing");
    }

    #[test]
    fn fingerprints_come_from_the_facts_and_defaults_are_none() {
        let mut f = service("192.168.1.10", 22, "ssh", "OpenSSH", "9.6");
        if let Fact::Service(s) = &mut f {
            s.scripts.insert("ssh-hostkey".into(), "\n  256 d8:23:f9:b0:af:19:25:9d:97:d0:30:71:f7:88:9d:25 (ECDSA)\n  256 03:58:99:38:0c:49:34:54:53:81:53:1b:6d:ff:3f:8b (ED25519)\n".into());
        }
        let ntlm = |d: &str| Fact::NtlmInfo(NtlmInfo { ip: ip("192.168.1.10"), port: 445, netbios_domain: "X".into(), dns_domain: d.into(), dns_computer: format!("DC01.{}", d), os_build: String::new() });
        let dc = Fact::Dc(Dc { ip: ip("192.168.1.11"), domain: "acme.local".into(), roles: Default::default(), srv_evidence: Default::default() });
        let a = assets(vec![f, ntlm("corp.local"), dc, cert("localhost", "d0", "192.168.1.10", None), cert("srv.acme.local", "d1", "192.168.1.10", None)]);
        assert_eq!(a.prints.len(), 4, "two SSH keys, one certificate, one AD domain; not `localhost`, not `corp.local`: {:?}", a.prints);
        assert!(a.prints.contains(&Print::Cert { ip: ip("192.168.1.10"), port: 443, sha256: "d1".into() }));
        assert!(a.prints.contains(&Print::AdDomain { ip: ip("192.168.1.11"), domain: "acme.local".into() }));
        assert_eq!(ssh_keys("2048 zz:4b (RSA)\nhello"), vec![]);
    }

    // --- shared infrastructure never joins two clients ---

    #[test]
    fn shared_addresses_provider_domains_and_public_suffixes_join_nobody() {
        // CDN: many clients at the same time
        no_match(&seed("104.16.1.1"), &assets(vec![host("104.16.1.1")]), "serves many clients");
        // cloud: one customer after another, so a fingerprint can still prove it
        needs_print(&seed("52.95.110.1"), &assets(vec![host("52.95.110.1")]), "hands its addresses to other customers");
        // flagged by the hunt, not in the bundled ranges
        let flagged = |cdn, provider: Option<&str>| assets(vec![Fact::Host(Host { ip: ip("203.0.113.7"), provider: provider.map(str::to_string), cdn })]);
        no_match(&seed("203.0.113.7"), &flagged(true, None), "serves many clients");
        needs_print(&seed("203.0.113.7"), &flagged(false, Some("examplehost")), "examplehost hands its addresses");
        // a provider's domain is not the client's; the client's own name under it is
        let a = assets(vec![hostname("acme.azurewebsites.net"), domain("azurewebsites.net"), domain("co.uk"), domain("com")]);
        assert!(a.domains.is_empty(), "{:?}", a.domains);
        automatic(&named("acme.azurewebsites.net", "52.95.110.1"), &a, "one of its hostnames");
        no_match(&named("other.azurewebsites.net", "198.51.100.9"), &a, "nothing it holds");
        no_match(&named("example.co.uk", "198.51.100.9"), &a, "nothing it holds");
        // a public name nobody knows, on a server one client uses: maybe another client's site
        let a = assets(vec![host("203.0.113.7"), hostname("www.example.com")]);
        needs_print(&named("www.example.net", "203.0.113.7"), &a, "www.example.net is not a name it knows");
        let v = match_seed(&named("www.example.net", "203.0.113.7"), &a);
        assert!(!worth_probing(&named("www.example.net", "203.0.113.7"), &v, &a), "the server's fingerprint is the same for both");
    }

    #[test]
    fn third_party_out_of_scope_and_excluded_items_are_no_assets() {
        for (scope, reason) in [(ScopeStatus::ThirdParty, "provider:aws"), (ScopeStatus::OutOfScope, "unlinked"), (ScopeStatus::PendingApproval, "no_link")] {
            let f = [stored(host("203.0.113.7"), scope, reason), stored(hostname("www.example.com"), scope, reason), stored(domain("example.com"), scope, reason)];
            let a = collect(&f, &[], None, None);
            assert_eq!(a, Assets::default(), "{:?}", scope);
        }
        let cfg = ScopeConfig::from_cli(&["203.0.113.0/24".to_string()], &["203.0.113.7".to_string(), "secret.example.com".to_string()]).unwrap();
        let a = collect(&[stored(domain("example.com"), ScopeStatus::InScope, "org_domain")], &["203.0.113.7".to_string()], Some(&cfg), None);
        no_match(&seed("203.0.113.7"), &a, "203.0.113.7 is excluded there");
        no_match(&named("secret.example.com", "203.0.113.9"), &a, "excluded there");
        automatic(&seed("203.0.113.8"), &a, "its scope");
        // declined after an earlier reopening kept it
        let kept = assets(vec![host("203.0.113.7")]);
        assert!(collect(&[stored(host("203.0.113.7"), ScopeStatus::OutOfScope, "declined")], &[], None, Some(&kept)).ips.is_empty());
    }

    // --- the choice ---

    fn cand(id: i64, last_seen: i64, verdict: Verdict, proof: Proof) -> Candidate {
        Candidate { id, name: format!("#{}", id), last_seen, verdict, proof }
    }

    fn auto(id: i64, last_seen: i64) -> Candidate {
        cand(id, last_seen, Verdict::Automatic("it is known".into()), Proof::Unknown(String::new()))
    }

    fn maybe(id: i64, last_seen: i64, proof: Proof) -> Candidate {
        cand(id, last_seen, Verdict::NeedsFingerprint("192.168.1.10 is one of its hosts, but a private address is reused by other networks".into()), proof)
    }

    fn unknown() -> Proof {
        Proof::Unknown("no answer".into())
    }

    #[test]
    fn one_certain_match_reopens_with_and_without_an_operator() {
        for interactive in [true, false] {
            assert_eq!(choose(vec![auto(3, 10)], interactive), Choice::Reopen { pick: auto(3, 10), also: vec![] });
            let proven = maybe(4, 10, Proof::Same("same key".into()));
            // a proven match beats an unproven one, also a newer one
            assert_eq!(choose(vec![maybe(5, 99, unknown()), proven.clone()], interactive), Choice::Reopen { pick: proven, also: vec![] });
            assert_eq!(choose(vec![cand(1, 1, Verdict::NoMatch("x".into()), unknown())], interactive), Choice::New { possible: vec![] });
            assert_eq!(choose(vec![], interactive), Choice::New { possible: vec![] });
        }
    }

    #[test]
    fn several_matches_ask_or_take_the_most_recent() {
        let c = || vec![auto(3, 10), auto(7, 30), auto(5, 20)];
        assert_eq!(choose(c(), true), Choice::Ask { options: vec![auto(7, 30), auto(5, 20), auto(3, 10)], default: Some(7) });
        assert_eq!(choose(c(), false), Choice::Reopen { pick: auto(7, 30), also: vec![auto(5, 20), auto(3, 10)] });
    }

    #[test]
    fn a_possible_match_asks_or_starts_a_new_engagement_that_names_it() {
        let c = || vec![maybe(3, 10, unknown()), maybe(4, 20, Proof::Different("another key".into()))];
        assert_eq!(choose(c(), true), Choice::Ask { options: vec![maybe(4, 20, Proof::Different("another key".into())), maybe(3, 10, unknown())], default: None });
        assert!(matches!(choose(c(), false), Choice::New { possible } if possible.iter().map(|c| c.id).collect::<Vec<_>>() == vec![4, 3]));
        assert!(maybe(4, 20, Proof::Different("another key".into())).why().ends_with("; it shows another key"));
        assert!(maybe(4, 20, Proof::Same("same key".into())).why().contains("192.168.1.10 is one of its hosts; it is the same machine: same key"));
    }

    #[test]
    fn answers() {
        let o = [auto(7, 30), auto(5, 20)];
        assert_eq!(answer("", &o, Some(7)), Ok(Some(7)));
        assert_eq!(answer("", &o, None), Ok(None));
        assert_eq!(answer(" #5 ", &o, None), Ok(Some(5)));
        assert_eq!(answer("New", &o, Some(7)), Ok(None));
        assert_eq!(answer("y", &o[..1], None), Ok(Some(7)));
        assert!(answer("y", &o, None).is_err(), "yes to which one?");
        assert_eq!(answer("9", &o, None), Err("`9` is not one of #7, #5, or `new`".into()));
    }

    // --- from the store ---

    /// Two clients with the same private address, eight months ago: neither joins without a proof,
    /// and the SSH key decides which one it is.
    #[test]
    fn two_clients_on_one_private_address_are_told_apart_by_their_key() {
        let (_d, s) = v2_session();
        let st = s.store().clone();
        let ids = s.block_on(async {
            let mut ids = vec![];
            for (label, key) in [("client-a", "aa"), ("client-b", "bb")] {
                let e = st.create_engagement(Some(label.into())).await.unwrap();
                let mut ssh = service("192.168.1.10", 22, "ssh", "OpenSSH", "9.6");
                if let Fact::Service(x) = &mut ssh {
                    x.scripts.insert("ssh-hostkey".into(), format!("  256 {} (ED25519)", vec![key; 16].join(":")));
                }
                let mut r: Vec<FactRecord> = vec![rec(host("192.168.1.10")), rec(ssh)];
                r.iter_mut().for_each(|r| r.prov.ts = NOW - MONTHS);
                st.upsert_facts(e, r).await.unwrap();
                st.write(move |c| Ok(c.execute("UPDATE engagements SET last_touched=?2 WHERE id=?1", [e, NOW - MONTHS])?)).await.unwrap();
                ids.push(e);
            }
            ids
        });
        let known = s.read(|c| load(c, |_| None)).unwrap();
        assert_eq!(known.iter().map(|k| (k.name(), k.last_seen)).collect::<Vec<_>>(), vec![(format!("#{} client-a", ids[0]), NOW - MONTHS), (format!("#{} client-b", ids[1]), NOW - MONTHS)]);
        let me = seed("192.168.1.10");
        let cands = |seen: &[Print]| -> Vec<Candidate> { known.iter().map(|k| Candidate { id: k.id, name: k.name(), last_seen: k.last_seen, verdict: match_seed(&me, &k.assets), proof: prove(&me, &k.assets, seen) }).collect() };
        assert!(matches!(choose(cands(&[]), false), Choice::New { possible } if possible.len() == 2));
        assert!(matches!(choose(cands(&[]), true), Choice::Ask { options, default: None } if options.len() == 2));
        let b = ssh("192.168.1.10", &vec!["bb"; 16].join(":"));
        assert!(matches!(choose(cands(&[b]), false), Choice::Reopen { pick, also } if pick.id == ids[1] && also.is_empty()));
        // a third client with the same address
        assert!(matches!(choose(cands(&[ssh("192.168.1.10", "cc")]), false), Choice::New { .. }));
    }

    #[test]
    fn months_old_public_data_still_matches_and_the_scope_file_counts() {
        let (_d, s) = v2_session();
        let st = s.store().clone();
        let e = s.block_on(async {
            let e = st.create_engagement(None).await.unwrap();
            let mut r = rec(domain("example.com"));
            r.prov.ts = NOW - 3 * MONTHS;
            st.upsert_facts(e, vec![r]).await.unwrap();
            e
        });
        let file = ScopeConfig::from_cli(&["198.51.100.0/24".to_string()], &[]).unwrap();
        let k = s.read(move |c| load_one(c, e, Some(&file))).unwrap();
        automatic(&named("api.example.com", "192.0.2.5"), &k.assets, "under its domain");
        automatic(&seed("198.51.100.9"), &k.assets, "its scope");
        assert!(ago(NOW - 3 * MONTHS, NOW).contains("24 months ago"), "{}", ago(NOW - 3 * MONTHS, NOW));
        assert!(ago(NOW - 86_400, NOW).contains("yesterday") && ago(NOW, NOW).contains("today"));
    }

    #[test]
    fn the_same_organisation_is_a_note_not_a_match() {
        let k = |id, org: &str| Known { id, assets: assets(vec![ownership("example.com", org, None)]), ..Known::default() };
        let others = [k(1, "Acme Holding ApS"), k(2, "Example Industries")];
        let mine = assets(vec![ownership("example.net", "ACME Holding ApS", None)]);
        assert_eq!(same_org(&mine, &others).iter().map(|(k, _)| k.id).collect::<Vec<_>>(), vec![1]);
    }
}
