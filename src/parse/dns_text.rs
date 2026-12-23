use super::net_text::kit::{self, Emitter};
use super::net_text::service_refine;
use super::{Captured, ParseCtx, Parser};
use crate::fact::model::{DnsRecord, Fact, Hostname, HostnameSource, Misconfig, Proto, RType};
use crate::fact::{validate, Confidence, FactRecord};
use crate::lane::model::{Mode, Token};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::str::FromStr;

fn rtype(s: &str) -> Option<RType> {
    RType::from_str(&s.to_ascii_lowercase()).ok()
}

/// The lane's literal argv words (`version.bind`, `chaos`, `txt`, …).
fn lane_words<'a>(ctx: &'a ParseCtx) -> Vec<&'a str> {
    let cmd = match ctx.mode {
        Mode::Stealth => ctx.lane.cmd_stealth.as_ref().unwrap_or(&ctx.lane.cmd),
        Mode::Loud => &ctx.lane.cmd,
    };
    cmd.iter().filter_map(|t| if let Token::Lit(w) = t { Some(w.as_str()) } else { None }).collect()
}

/// A TXT value as dig prints it: one or more quoted strings → their concatenation.
fn txt_value(v: &str) -> String {
    let v = v.trim();
    if !v.starts_with('"') {
        return v.to_string();
    }
    let mut out = String::new();
    let mut in_q = false;
    let mut esc = false;
    for c in v.chars() {
        match (in_q, esc, c) {
            (true, false, '\\') => esc = true,
            (true, true, _) => {
                out.push(c);
                esc = false;
            }
            (_, _, '"') => in_q = !in_q,
            (true, false, _) => out.push(c),
            _ => {}
        }
    }
    out
}

// =============================================================================================
// dig_text
// =============================================================================================

/// `dig_text`: dig `+short` to misconfig/version, dns_record.
///
/// The query comes from the lane's argv. A CHAOS `version.bind`/`version.server` answer is a
/// version disclosure (`misconfig(dns_version_disclosure)`) and refines the DNS service when it
/// reads like a version; an IN-class answer becomes `dns_record`s.
pub struct DigText;

impl Parser for DigText {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "dig_text");
        let words = lane_words(ctx);
        let qname = words.iter().find(|w| !w.starts_with(['-', '+', '@']) && w.contains('.') && **w != "dig").copied();
        let qtype = words.iter().filter_map(|w| rtype(w)).next().unwrap_or(RType::A);
        let chaos = words.iter().any(|w| w.eq_ignore_ascii_case("chaos") || w.eq_ignore_ascii_case("ch"));
        let answers: Vec<String> = kit::lines(kit::primary(out)).map(|l| l.trim().to_string()).filter(|l| !l.is_empty() && !l.starts_with(';')).collect();
        if answers.is_empty() {
            return Vec::new();
        }
        let Some(qname) = qname else { return Vec::new() };
        if chaos {
            let (Some(ip), port) = (kit::trigger_ip(ctx), kit::trigger_port(ctx).unwrap_or(53)) else { return Vec::new() };
            let value = kit::text(&txt_value(&answers[0]), 120);
            if value.is_empty() {
                return Vec::new();
            }
            let ev = format!("{} CH TXT: {}", qname, value);
            if matches!(qname.to_ascii_lowercase().as_str(), "version.bind" | "version.server") {
                em.push(Fact::Misconfig(Misconfig { ip, port: Some(port), kind: "dns_version_disclosure".into(), detail: ev.clone() }), Confidence::Observed, &ev);
                if let Some((product, version)) = dns_product(&value) {
                    let proto = match &ctx.trigger.rec.fact {
                        Fact::Service(s) => s.proto,
                        _ => Proto::Udp,
                    };
                    let mut svc = service_refine(ip, port, proto, "dns", &product, &version, "");
                    svc.cpe.extend(dns_cpe(&product, &version));
                    em.push(Fact::Service(svc), Confidence::Observed, &ev);
                }
            }
            return em.finish();
        }
        let Ok(name) = validate::hostname(qname, false) else { return Vec::new() };
        for a in answers {
            let value = if qtype == RType::Txt { kit::text(&txt_value(&a), 1024) } else { kit::text(&a, 512) };
            if value.is_empty() {
                continue;
            }
            em.push(Fact::DnsRecord(DnsRecord { name: name.clone(), rtype: qtype, value }), Confidence::Observed, &a);
        }
        em.finish()
    }
}

/// `9.20.30` → ISC BIND; `dnsmasq-2.90` → dnsmasq; `unbound 1.19.0` → Unbound; `PowerDNS
/// Recursor 5.0` → PowerDNS. Anything else (a custom string) refines nothing.
pub(super) fn dns_product(v: &str) -> Option<(String, String)> {
    let low = v.to_ascii_lowercase();
    let ver = |s: &str| validate::word(s.trim()).ok();
    if v.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        let first = v.split_whitespace().next()?;
        return Some(("ISC BIND".into(), ver(first)?));
    }
    if let Some(rest) = low.strip_prefix("dnsmasq-") {
        return Some(("dnsmasq".into(), ver(rest)?));
    }
    if let Some(rest) = low.strip_prefix("unbound ") {
        return Some(("Unbound".into(), ver(rest)?));
    }
    if low.starts_with("powerdns") {
        return Some(("PowerDNS".into(), v.split_whitespace().last().and_then(ver).unwrap_or_default()));
    }
    None
}

/// The CPE of a [`dns_product`], for the CVE lookup. A distribution's suffix (`9.18.39-0ubuntu0.24.04.2`) is
/// not part of the version. PowerDNS is two products, and the banner doesn't always say which.
pub(super) fn dns_cpe(product: &str, version: &str) -> Option<String> {
    let id = match product {
        "ISC BIND" => "isc:bind",
        "dnsmasq" => "thekelleys:dnsmasq",
        "Unbound" => "nlnetlabs:unbound",
        _ => return None,
    };
    let version = version.split('-').next().filter(|v| !v.is_empty())?;
    validate::cpe(&format!("cpe:2.3:a:{}:{}:*:*:*:*:*:*:*", id, version)).ok()
}

// =============================================================================================
// dig_axfr
// =============================================================================================

/// `dig_axfr`: dig AXFR text to dns_record, hostname (via Axfr).
///
/// A transfer counts only when it carries the zone's SOA and dig did not print `Transfer failed`.
/// Then the open transfer is `misconfig(dns_zone_transfer)` on the nameserver, every record of a
/// known type is a `dns_record`, and the names that A/AAAA/CNAME records own plus the targets of
/// CNAME/NS/MX/SRV/PTR become `hostname`s (via Axfr). Wildcards and invalid names are dropped.
pub struct DigAxfr;

impl Parser for DigAxfr {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "dig_axfr");
        let mut records: Vec<(String, RType, String, String)> = Vec::new();
        let mut failed = false;
        let mut soa = false;
        let mut server: Option<IpAddr> = None;
        for line in kit::lines(kit::primary(out)) {
            let t = line.trim();
            if t.starts_with(';') {
                let low = t.to_ascii_lowercase();
                if low.contains("transfer failed") || low.contains("communications error") || low.contains("connection refused") || low.contains("no servers could be reached") {
                    failed = true;
                }
                if let Some(rest) = t.strip_prefix(";; SERVER: ") {
                    server = rest.split('#').next().and_then(|a| a.trim().parse().ok());
                }
                continue;
            }
            let toks: Vec<&str> = t.split_whitespace().collect();
            if toks.len() < 5 || toks[1].parse::<u32>().is_err() || !matches!(toks[2], "IN" | "in") {
                continue;
            }
            let Some(rt) = rtype(toks[3]) else { continue };
            let Ok(owner) = validate::hostname(toks[0], false) else { continue };
            let data = toks[4..].join(" ");
            let value = if rt == RType::Txt { kit::text(&txt_value(&data), 1024) } else { kit::text(&data, 512) };
            if rt == RType::Soa {
                soa = true;
            }
            records.push((owner, rt, value, line.clone()));
        }
        if failed || !soa {
            return Vec::new();
        }
        let ip = match &ctx.trigger.rec.fact {
            Fact::Nameserver(n) => Some(n.ip),
            _ => kit::trigger_ip(ctx),
        }
        .or(server);
        let zone = match &ctx.trigger.rec.fact {
            Fact::Nameserver(n) => Some(n.domain.clone()),
            Fact::Domain(d) => Some(d.name.clone()),
            _ => None,
        }
        .or_else(|| records.iter().find(|r| r.1 == RType::Soa).map(|r| r.0.clone()))
        .unwrap_or_default();
        if let Some(ip) = ip {
            let detail = format!("AXFR of {} allowed: {} records", zone, records.len());
            em.push(Fact::Misconfig(Misconfig { ip, port: Some(53), kind: "dns_zone_transfer".into(), detail: detail.clone() }), Confidence::Observed, &detail);
        }
        let mut names: BTreeSet<String> = BTreeSet::new();
        for (owner, rt, value, line) in &records {
            em.push(Fact::DnsRecord(DnsRecord { name: owner.clone(), rtype: *rt, value: value.clone() }), Confidence::Observed, line);
            match rt {
                RType::A | RType::Aaaa => {
                    names.insert(owner.clone());
                }
                RType::Cname => {
                    names.insert(owner.clone());
                    names.extend(target(value, 0));
                }
                RType::Ns | RType::Ptr => names.extend(target(value, 0)),
                RType::Mx => names.extend(target(value, 1)),
                RType::Srv => names.extend(target(value, 3)),
                _ => {}
            }
        }
        for n in names {
            // `_ldap._tcp…` owners are service records, not hosts
            if n.split('.').any(|l| l.starts_with('_')) {
                continue;
            }
            em.push(Fact::Hostname(Hostname { fqdn: n.clone(), via: BTreeSet::from([HostnameSource::Axfr]) }), Confidence::Observed, &format!("AXFR {}: {}", zone, n));
        }
        em.finish()
    }
}

/// The name at token `i` of an rdata (`10 mail.forge.lab.` → index 1), if valid and not `.`.
fn target(value: &str, i: usize) -> Option<String> {
    let t = value.split_whitespace().nth(i)?;
    if t == "." {
        return None;
    }
    validate::hostname(t, false).ok()
}

#[cfg(test)]
mod tests {
    use super::super::net_text::testkit::*;
    use super::*;
    use crate::fact::model::{Domain, DomainKind, Nameserver};

    fn ns(domain: &str, addr: &str) -> Fact {
        Fact::Nameserver(Nameserver { domain: domain.into(), ip: ip(addr), host: Some(format!("ns1.{}", domain)) })
    }

    fn axfr_lane() -> crate::lane::model::Lane {
        lane("dns-axfr", "dig", "dig_axfr", lits(&["dig", "axfr", "forge.lab", "+time=5", "+tries=1"]))
    }

    #[test]
    fn axfr_forge_lab_org_hosts() {
        let l = axfr_lane();
        let p = fixture("dig_axfr", "forge.lab-axfr.txt");
        let recs = run("dig_axfr", &l, ns("forge.lab", "172.30.77.10"), &p, None);
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::Misconfig(m) if m.kind == "dns_zone_transfer" && m.ip == ip("172.30.77.10") && m.port == Some(53))));
        let names: BTreeSet<&str> = f.iter().filter_map(|f| if let Fact::Hostname(h) = f { Some(h.fqdn.as_str()) } else { None }).collect();
        for want in ["files.forge.lab", "ftp.forge.lab", "cache.forge.lab", "dir.forge.lab", "ns1.forge.lab", "www.forge.lab"] {
            assert!(names.contains(want), "{} missing from {:?}", want, names);
        }
        assert!(!names.iter().any(|n| n.starts_with('_') || n.starts_with('*')));
        assert!(f.iter().any(|f| matches!(f, Fact::DnsRecord(d) if d.name == "files.forge.lab" && d.rtype == RType::A && d.value == "172.30.77.20")));
        assert!(f.iter().any(|f| matches!(f, Fact::DnsRecord(d) if d.rtype == RType::Srv && d.name.starts_with("_ldap._tcp"))));
        assert!(recs.iter().filter(|r| matches!(r.fact, Fact::Hostname(_))).all(|r| r.fact.subject() != crate::fact::Subject::Ip(ip("172.30.77.10"))));
        assert_clean(&recs);
        fuzz("dig_axfr", &l, ns("forge.lab", "172.30.77.10"), &std::fs::read(&p).unwrap());
    }

    #[test]
    fn axfr_refused_is_negative() {
        let l = lane("dns-axfr", "dig", "dig_axfr", lits(&["dig", "axfr", "ops.forge.lab"]));
        let p = fixture("dig_axfr", "ops.forge.lab-refused.txt");
        assert!(run("dig_axfr", &l, ns("ops.forge.lab", "172.30.77.10"), &p, None).is_empty());
        let hostile = "evil.lab.\t300\tIN\tA\t10.0.0.1\n*.evil.lab.\t300\tIN\tA\t10.0.0.2\n";
        assert!(run_bytes("dig_axfr", &l, ns("evil.lab", "10.0.0.53"), hostile.as_bytes()).is_empty(), "no SOA, no transfer");
        let with_soa = "evil.lab.\t300\tIN\tSOA\tns.evil.lab. h.evil.lab. 1 2 3 4 5\n*.evil.lab.\t300\tIN\tA\t10.0.0.2\nx\x1b]52;c;Zg==\x07.evil.lab.\t300\tIN\tA\t10.0.0.3\nok.evil.lab.\t300\tIN\tCNAME\tcdn.thirdparty.example.\n";
        let recs = run_bytes("dig_axfr", &l, Fact::Domain(Domain { name: "evil.lab".into(), kind: DomainKind::Internal }), with_soa.as_bytes());
        let names: BTreeSet<String> = recs.iter().filter_map(|r| if let Fact::Hostname(h) = &r.fact { Some(h.fqdn.clone()) } else { None }).collect();
        assert_eq!(names, BTreeSet::from(["ok.evil.lab".to_string(), "cdn.thirdparty.example".to_string(), "x.evil.lab".to_string()]));
        assert_clean(&recs);
    }

    #[test]
    fn dig_text_version_bind() {
        let l = lane("dns-service", "dig", "dig_text", lits(&["dig", "version.bind", "chaos", "txt", "+short", "+time=3", "+tries=1"]));
        let p = fixture("dig_text", "seed-version-bind.txt");
        let recs = run("dig_text", &l, service("172.30.77.10", 53, Proto::Udp, "dns"), &p, None);
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::Misconfig(m) if m.kind == "dns_version_disclosure" && m.detail.contains("9.20"))), "{:?}", f);
        assert!(f.iter().any(|f| matches!(f, Fact::Service(s) if s.product == "ISC BIND" && s.version.starts_with("9.20") && s.port == 53)));
        assert!(run_bytes("dig_text", &l, service("172.30.77.10", 53, Proto::Udp, "dns"), b";; communications error to 172.30.77.10#53: timed out\n").is_empty());
        let custom = run_bytes("dig_text", &l, service("172.30.77.10", 53, Proto::Udp, "dns"), b"\"none of your business\"\n");
        assert!(facts(&custom).iter().any(|f| matches!(f, Fact::Misconfig(_))) && !facts(&custom).iter().any(|f| matches!(f, Fact::Service(_))));
        let a = lane("dns-a", "dig", "dig_text", lits(&["dig", "www.forge.lab", "a", "+short"]));
        let recs = run_bytes("dig_text", &a, service("172.30.77.10", 53, Proto::Udp, "dns"), b"172.30.77.10\n");
        assert!(facts(&recs).iter().any(|f| matches!(f, Fact::DnsRecord(d) if d.name == "www.forge.lab" && d.value == "172.30.77.10")));
        fuzz("dig_text", &l, service("172.30.77.10", 53, Proto::Udp, "dns"), &std::fs::read(&p).unwrap());
    }

    #[test]
    fn txt_values() {
        assert_eq!(txt_value("\"9.20.30\""), "9.20.30");
        assert_eq!(txt_value("\"v=spf1 \" \"-all\""), "v=spf1 -all");
        assert_eq!(txt_value("\"a\\\"b\""), "a\"b");
    }
}
