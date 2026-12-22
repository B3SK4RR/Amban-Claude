//! OSINT parsers. These read public third-party sources, so every fact is `Reported` and ranks 1.
use super::net_text::kit::{self, Emitter};
use super::{Captured, ParseCtx, Parser};
use crate::fact::model::{Fact, Hostname, HostnameSource, Ownership, OwnSource};
use crate::fact::{validate, Confidence, FactRecord, Subject};
use ipnet::IpNet;
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::IpAddr;

/// At most this many names from one crt.sh answer.
const CRTSH_MAX_NAMES: usize = 5000;

// =============================================================================================
// crtsh_json
// =============================================================================================

/// `crtsh_json`: crt.sh JSON to hostname (Reported).
///
/// Every `common_name` and `name_value` line, `*.` stripped, validated, and only names at or under
/// the queried domain (a multi-SAN certificate's other names are not this domain's).
pub struct CrtshJson;

impl Parser for CrtshJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "crtsh_json");
        let Some(Value::Array(certs)) = kit::json(kit::primary(out)) else { return Vec::new() };
        let domain = match ctx.trigger.rec.fact.subject() {
            Subject::Domain(d) | Subject::Name(d) => Some(d),
            _ => None,
        };
        let mut names: BTreeSet<String> = BTreeSet::new();
        for c in &certs {
            let fields = [c.get("common_name"), c.get("name_value")];
            for v in fields.into_iter().flatten().filter_map(Value::as_str) {
                for raw in v.split('\n') {
                    let n = raw.trim().trim_start_matches("*.");
                    let Ok(h) = validate::hostname(n, false) else { continue };
                    if domain.as_deref().is_some_and(|d| h != d && !h.ends_with(&format!(".{}", d))) {
                        continue;
                    }
                    if names.len() < CRTSH_MAX_NAMES {
                        names.insert(h);
                    }
                }
            }
        }
        for h in names {
            let ev = format!("crt.sh: {} in CT logs", h);
            em.push(Fact::Hostname(Hostname { fqdn: h, via: BTreeSet::from([HostnameSource::Passive]) }), Confidence::Reported, &ev);
        }
        em.finish()
    }
}

// =============================================================================================
// rdap_json
// =============================================================================================

/// `rdap_json`: RDAP JSON to ownership.
///
/// For an IP network: the registrant's name (vCard `fn`/`org`), else the first `description`
/// remark, else the network name; the netblock from `cidr0_cidrs` or a start/end range that is
/// exactly one CIDR. For a domain: the registrant only (a registrar does not own the domain);
/// privacy-redacted registrants are not owners. No owner means no fact.
pub struct RdapJson;

fn vcard_name(entity: &Value) -> Option<String> {
    let props = entity.pointer("/vcardArray/1")?.as_array()?;
    let get = |k: &str| props.iter().find(|p| p.get(0).and_then(Value::as_str) == Some(k)).and_then(|p| p.get(3)).and_then(Value::as_str);
    let v = get("org").or_else(|| get("fn"))?;
    let t = kit::text(v, 200);
    let low = t.to_ascii_lowercase();
    (!t.is_empty() && !low.contains("redacted") && !low.contains("privacy") && !low.contains("not disclosed")).then_some(t)
}

fn has_role(entity: &Value, role: &str) -> bool {
    entity.get("roles").and_then(Value::as_array).is_some_and(|r| r.iter().any(|x| x.as_str() == Some(role)))
}

/// Registrants, searched one level into nested entities too.
fn registrant(doc: &Value) -> Option<String> {
    let top = doc.get("entities").and_then(Value::as_array)?;
    let nested = top.iter().filter_map(|e| e.get("entities").and_then(Value::as_array)).flatten();
    top.iter().chain(nested).filter(|e| has_role(e, "registrant")).find_map(vcard_name)
}

/// A start–end range that is exactly one CIDR.
fn range_cidr(start: IpAddr, end: IpAddr) -> Option<IpNet> {
    let (s, e, bits) = match (start, end) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) as u128, u32::from(b) as u128, 32u8),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128u8),
        _ => return None,
    };
    let span = e.checked_sub(s)?.checked_add(1);
    let size = match span {
        Some(n) if n.is_power_of_two() && s % n == 0 => n,
        None if s == 0 => return IpNet::new(start, 0).ok(),
        _ => return None,
    };
    IpNet::new(start, bits - size.trailing_zeros() as u8).ok()
}

impl Parser for RdapJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "rdap_json");
        let Some(doc) = kit::json(kit::primary(out)) else { return Vec::new() };
        let class = doc.get("objectClassName").and_then(Value::as_str).unwrap_or_default();
        let fact = match class {
            "ip network" => {
                let start = doc.get("startAddress").and_then(Value::as_str).and_then(|s| s.parse::<IpAddr>().ok());
                let end = doc.get("endAddress").and_then(Value::as_str).and_then(|s| s.parse::<IpAddr>().ok());
                let cidr0 = doc.get("cidr0_cidrs").and_then(Value::as_array).and_then(|a| a.first()).and_then(|c| {
                    let pfx = c.get("v4prefix").or_else(|| c.get("v6prefix")).and_then(Value::as_str)?.parse::<IpAddr>().ok()?;
                    IpNet::new(pfx, c.get("length").and_then(Value::as_u64)? as u8).ok()
                });
                let netblock = cidr0.or_else(|| range_cidr(start?, end?)).map(|n| n.trunc());
                let subject = kit::trigger_ip(ctx).or(start).map(|a| a.to_string());
                let remark = doc.get("remarks").and_then(Value::as_array).and_then(|rs| {
                    rs.iter().find(|r| r.get("title").and_then(Value::as_str) == Some("description")).and_then(|r| r.pointer("/description/0")).and_then(Value::as_str).map(|d| kit::text(d, 200))
                });
                let name = doc.get("name").and_then(Value::as_str).map(|n| kit::text(n, 100));
                let org = registrant(&doc).or(remark).or(name).filter(|o| !o.is_empty());
                subject.map(|s| Ownership { subject: s, source: OwnSource::Rdap, org, asn: None, netblock })
            }
            "domain" => {
                let name = doc.get("ldhName").and_then(Value::as_str).and_then(|n| validate::domain(n).ok());
                let subject = match ctx.trigger.rec.fact.subject() {
                    Subject::Domain(d) => Some(d),
                    _ => name,
                };
                match (subject, registrant(&doc)) {
                    (Some(s), Some(org)) => Some(Ownership { subject: s, source: OwnSource::Rdap, org: Some(org), asn: None, netblock: None }),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(o) = fact {
            if o.org.is_some() || o.netblock.is_some() {
                let ev = format!("RDAP {}: {} {}", o.subject, o.org.as_deref().unwrap_or("-"), o.netblock.map(|n| n.to_string()).unwrap_or_default());
                em.push(Fact::Ownership(o), Confidence::Reported, &ev);
            }
        }
        em.finish()
    }
}

// =============================================================================================
// cymru_whois
// =============================================================================================

/// `cymru_whois`: Team Cymru whois text to ownership (asn, org).
///
/// `whois -h whois.cymru.com " -v <ip>"` prints a header and one `AS | IP | BGP Prefix | CC |
/// Registry | Allocated | AS Name` row per origin AS; the first row is used.
pub struct CymruWhois;

impl Parser for CymruWhois {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "cymru_whois");
        for line in kit::lines(kit::primary(out)) {
            let cols: Vec<&str> = line.split('|').map(str::trim).collect();
            if cols.len() < 3 {
                continue;
            }
            let Ok(asn) = cols[0].parse::<u32>() else { continue };
            let Ok(ip) = cols[1].parse::<IpAddr>() else { continue };
            let netblock = cols[2].parse::<IpNet>().ok().map(|n| n.trunc());
            let org = cols.get(6).map(|o| kit::text(o, 200)).filter(|o| !o.is_empty() && o != "NA");
            let subject = kit::trigger_ip(ctx).unwrap_or(ip).to_string();
            em.push(Fact::Ownership(Ownership { subject, source: OwnSource::Asn, org, asn: Some(asn), netblock }), Confidence::Reported, &line);
            break;
        }
        em.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::super::net_text::testkit::*;
    use super::*;
    use crate::fact::model::{Domain, DomainKind, Host};

    fn host(a: &str) -> Fact {
        Fact::Host(Host { ip: ip(a), provider: None, cdn: false })
    }

    fn domain(d: &str) -> Fact {
        Fact::Domain(Domain { name: d.into(), kind: DomainKind::Public })
    }

    #[test]
    fn crtsh_example_com() {
        let l = lane("subdomain-crtsh", "curl", "crtsh_json", vec![]);
        let p = fixture("crtsh_json", "example.com.json");
        let recs = run("crtsh_json", &l, domain("example.com"), &p, Some(p.clone()));
        let names: BTreeSet<&str> = recs.iter().filter_map(|r| if let Fact::Hostname(h) = &r.fact { Some(h.fqdn.as_str()) } else { None }).collect();
        assert!(names.contains("www.example.com") && names.contains("example.com") && names.contains("dev.example.com"), "{:?}", names);
        assert!(!names.iter().any(|n| n.contains('@') || n.contains(' ') || n.starts_with('*')), "{:?}", names);
        assert!(!names.contains("m.testexample.com"), "only names under the queried domain");
        assert!(recs.iter().all(|r| r.confidence == Confidence::Reported && r.prov.parser == "crtsh_json"));
        assert!(run_bytes("crtsh_json", &l, domain("example.com"), b"<html>502 Bad Gateway</html>").is_empty());
        fuzz("crtsh_json", &l, domain("example.com"), &std::fs::read(&p).unwrap()[..4096]);
    }

    #[test]
    fn rdap_ip_and_domain() {
        let l = lane("rdap-ip", "curl", "rdap_json", vec![]);
        let p = fixture("rdap_json", "ip-1.1.1.1.json");
        let recs = run("rdap_json", &l, host("1.1.1.1"), &p, Some(p.clone()));
        let Some(Fact::Ownership(o)) = recs.first().map(|r| &r.fact) else { panic!("{:?}", recs) };
        assert_eq!(o.subject, "1.1.1.1");
        assert_eq!(o.source, OwnSource::Rdap);
        assert_eq!(o.org.as_deref(), Some("APNIC Research and Development"));
        assert_eq!(o.netblock.map(|n| n.to_string()).as_deref(), Some("1.1.1.0/24"));
        assert_eq!(recs[0].confidence, Confidence::Reported);
        // example.com: only a registrar entity, so no owner is claimed
        let d = lane("rdap-domain", "curl", "rdap_json", vec![]);
        let p2 = fixture("rdap_json", "domain-example.com.json");
        assert!(run("rdap_json", &d, domain("example.com"), &p2, Some(p2.clone())).is_empty());
        assert_eq!(range_cidr(ip("10.0.0.0"), ip("10.0.255.255")).map(|n| n.to_string()).as_deref(), Some("10.0.0.0/16"));
        assert_eq!(range_cidr(ip("10.0.0.0"), ip("10.0.2.255")), None);
        fuzz("rdap_json", &l, host("1.1.1.1"), &std::fs::read(&p).unwrap());
    }

    #[test]
    fn cymru_asn() {
        let l = lane("asn-lookup", "whois", "cymru_whois", vec![]);
        let p = fixture("cymru_whois", "1.1.1.1.txt");
        let recs = run("cymru_whois", &l, host("1.1.1.1"), &p, None);
        let Some(Fact::Ownership(o)) = recs.first().map(|r| &r.fact) else { panic!("{:?}", recs) };
        assert_eq!((o.asn, o.source), (Some(13335), OwnSource::Asn));
        assert_eq!(o.org.as_deref(), Some("CLOUDFLARENET - Cloudflare, Inc., US"));
        assert_eq!(o.netblock.map(|n| n.to_string()).as_deref(), Some("1.1.1.0/24"));
        assert!(run_bytes("cymru_whois", &l, host("1.1.1.1"), b"Error: no ASN or IP match on line 1.\n").is_empty());
        fuzz("cymru_whois", &l, host("1.1.1.1"), &std::fs::read(&p).unwrap());
    }
}
