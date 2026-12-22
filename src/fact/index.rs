//! `FactIndex`: the supervisor's in-memory view of the engagement's facts, by kind and by
//! subject, fed from `UpsertResult`s so trigger evaluation never reads the DB on the hot path.
//! Rebuilt with `query_facts` on resume.
//!
//! Lists are kept in fact-id order, so iteration is deterministic and "newest" is the last entry.
//!
//! Scope decisions ask "which facts name something under this domain" and "which facts point at this
//! address" for every name and address there is, so both are maps here: a scan would make each decision
//! cost as much as the whole engagement.
use super::model::{Fact, FactKind, RType, ScopeStatus, Subject};
use super::store::StoredFact;
use crate::scope::org::{canonical_name, registrable_domain};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

#[derive(Debug, Default)]
pub struct FactIndex {
    by_id: BTreeMap<i64, StoredFact>,
    by_kind: HashMap<FactKind, Vec<i64>>,
    by_subject: HashMap<Subject, Vec<i64>>,
    by_identity: HashMap<(FactKind, String), i64>,
    /// per kind: a name and each of its parent domains, to the facts that carry it
    by_zone: HashMap<FactKind, HashMap<String, Vec<i64>>>,
    /// per kind: an address, to the facts that put something on it
    by_addr: HashMap<FactKind, HashMap<IpAddr, Vec<i64>>>,
    /// a host name, to the DNS records whose value names it
    by_dns_value: HashMap<String, Vec<i64>>,
    /// registrable domains named by any fact, with how many facts name them
    registrables: BTreeMap<String, u32>,
}

fn name_key(n: &str) -> String {
    let n = n.trim().trim_start_matches("*.");
    canonical_name(n).unwrap_or_else(|| n.trim_end_matches('.').to_ascii_lowercase())
}

/// The names a scope decision looks a fact up by.
fn zone_names(f: &Fact) -> Vec<&str> {
    match f {
        Fact::Hostname(h) => vec![&h.fqdn],
        Fact::Domain(d) => vec![&d.name],
        Fact::Resolution(r) => vec![&r.name],
        Fact::DnsRecord(d) if d.rtype != RType::Ptr => vec![&d.name],
        Fact::Nameserver(n) => vec![&n.domain],
        Fact::DomainInfo(d) => vec![&d.dns_name],
        Fact::Dc(d) => vec![&d.domain],
        Fact::Ownership(o) if o.subject.trim().parse::<IpAddr>().is_err() => vec![&o.subject],
        Fact::Cert(c) => c.sans.iter().chain(c.cn.iter()).map(String::as_str).collect(),
        _ => Vec::new(),
    }
}

/// The addresses a scope decision looks a fact up by.
fn addrs(f: &Fact) -> Vec<IpAddr> {
    match f {
        Fact::Resolution(r) => vec![r.ip.to_canonical()],
        Fact::DnsRecord(d) => match d.rtype {
            RType::A | RType::Aaaa => d.value.trim().parse::<IpAddr>().map(|a| a.to_canonical()).into_iter().collect(),
            RType::Ptr => crate::scope::classify::reverse_ip(&d.name).into_iter().collect(),
            _ => Vec::new(),
        },
        Fact::Dc(d) => vec![d.ip.to_canonical()],
        Fact::Cert(c) => c.served_by.iter().map(|(a, _)| a.to_canonical()).collect(),
        Fact::WebRoot(w) => vec![w.ip.to_canonical()],
        _ => Vec::new(),
    }
}

/// The host a DNS record's value names: the last word of an MX or SRV value, the first of an SOA.
fn dns_value(f: &Fact) -> Option<String> {
    let Fact::DnsRecord(d) = f else { return None };
    let host = match d.rtype {
        RType::Ns | RType::Cname | RType::Ptr | RType::Mx | RType::Srv => d.value.split_whitespace().last(),
        RType::Soa => d.value.split_whitespace().next(),
        _ => None,
    }?;
    Some(name_key(host))
}

/// The domains a fact makes a subsidiary candidate.
fn candidates(f: &Fact) -> Vec<String> {
    match f {
        Fact::DomainInfo(_) | Fact::Dc(_) => Vec::new(),
        _ => {
            let mut v: Vec<String> = zone_names(f).into_iter().filter_map(|n| registrable_domain(n.trim_start_matches("*."))).collect();
            v.sort_unstable();
            v.dedup();
            v
        }
    }
}

/// `name` and each of its parents.
fn zones(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name).filter(|n| !n.is_empty()), |n| n.split_once('.').map(|(_, rest)| rest).filter(|r| !r.is_empty()))
}

fn add(list: &mut Vec<i64>, id: i64) {
    if let Err(pos) = list.binary_search(&id) {
        list.insert(pos, id);
    }
}

fn drop_id(list: &mut Vec<i64>, id: i64) {
    if let Ok(pos) = list.binary_search(&id) {
        list.remove(pos);
    }
}

impl FactIndex {
    pub fn new() -> FactIndex {
        FactIndex::default()
    }

    /// Insert or replace a fact (by id) and keep both secondary maps in step.
    pub fn insert(&mut self, fact: StoredFact) {
        let id = fact.id;
        let kind = fact.rec.fact.kind();
        let subject = fact.rec.fact.subject();
        let identity = fact.rec.fact.identity();
        if let Some(old) = self.by_id.remove(&id) {
            self.unlink(id, &old);
        }
        add(self.by_kind.entry(kind).or_default(), id);
        add(self.by_subject.entry(subject).or_default(), id);
        self.by_identity.insert((kind, identity), id);
        let f = &fact.rec.fact;
        for n in zone_names(f) {
            let n = name_key(n);
            let m = self.by_zone.entry(kind).or_default();
            for z in zones(&n) {
                match m.get_mut(z) {
                    Some(l) => add(l, id),
                    None => {
                        m.insert(z.to_string(), vec![id]);
                    }
                }
            }
        }
        for a in addrs(f) {
            add(self.by_addr.entry(kind).or_default().entry(a).or_default(), id);
        }
        if let Some(v) = dns_value(f) {
            add(self.by_dns_value.entry(v).or_default(), id);
        }
        for r in candidates(f) {
            *self.registrables.entry(r).or_default() += 1;
        }
        self.by_id.insert(id, fact);
    }

    /// Change only a fact's scope: none of the maps depend on it.
    pub fn set_scope(&mut self, id: i64, scope: ScopeStatus, reason: String) {
        if let Some(f) = self.by_id.get_mut(&id) {
            f.rec.scope = scope;
            f.scope_reason = reason;
        }
    }

    fn unlink(&mut self, id: i64, old: &StoredFact) {
        let kind = old.rec.fact.kind();
        if let Some(l) = self.by_kind.get_mut(&kind) {
            drop_id(l, id);
        }
        let subject = old.rec.fact.subject();
        if let Some(l) = self.by_subject.get_mut(&subject) {
            drop_id(l, id);
            if l.is_empty() {
                self.by_subject.remove(&subject);
            }
        }
        let key = (kind, old.rec.fact.identity());
        if self.by_identity.get(&key) == Some(&id) {
            self.by_identity.remove(&key);
        }
        let f = &old.rec.fact;
        if let Some(m) = self.by_zone.get_mut(&kind) {
            for n in zone_names(f) {
                let n = name_key(n);
                for z in zones(&n) {
                    if let Some(l) = m.get_mut(z) {
                        drop_id(l, id);
                        if l.is_empty() {
                            m.remove(z);
                        }
                    }
                }
            }
        }
        if let Some(m) = self.by_addr.get_mut(&kind) {
            for a in addrs(f) {
                if let Some(l) = m.get_mut(&a) {
                    drop_id(l, id);
                    if l.is_empty() {
                        m.remove(&a);
                    }
                }
            }
        }
        if let Some(v) = dns_value(f) {
            if let Some(l) = self.by_dns_value.get_mut(&v) {
                drop_id(l, id);
                if l.is_empty() {
                    self.by_dns_value.remove(&v);
                }
            }
        }
        for r in candidates(f) {
            if let Some(n) = self.registrables.get_mut(&r) {
                *n -= 1;
                if *n == 0 {
                    self.registrables.remove(&r);
                }
            }
        }
    }

    fn list<'a>(&'a self, ids: Option<&'a Vec<i64>>) -> impl Iterator<Item = &'a StoredFact> + 'a {
        ids.into_iter().flatten().filter_map(|i| self.by_id.get(i))
    }

    /// Facts of one kind, oldest first, without building a list.
    pub fn each(&self, kind: FactKind) -> impl Iterator<Item = &StoredFact> {
        self.list(self.by_kind.get(&kind))
    }

    /// Facts of one kind that name `zone` or something under it (a certificate: any of its names),
    /// oldest first.
    pub fn under(&self, kind: FactKind, zone: &str) -> impl Iterator<Item = &StoredFact> {
        self.list(self.by_zone.get(&kind).and_then(|m| m.get(zone)))
    }

    /// Facts of one kind that put something on `ip` (a certificate: served there), oldest first.
    pub fn at_ip(&self, kind: FactKind, ip: IpAddr) -> impl Iterator<Item = &StoredFact> {
        self.list(self.by_addr.get(&kind).and_then(|m| m.get(&ip.to_canonical())))
    }

    /// DNS records whose value names this host (NS, MX, CNAME, SRV, PTR, SOA), oldest first.
    pub fn dns_naming(&self, host: &str) -> impl Iterator<Item = &StoredFact> {
        self.list(self.by_dns_value.get(host))
    }

    /// Every registrable domain some fact names.
    pub fn registrables(&self) -> impl Iterator<Item = &str> {
        self.registrables.keys().map(String::as_str)
    }

    /// Remove a fact; returns it if it was indexed.
    pub fn remove(&mut self, id: i64) -> Option<StoredFact> {
        let old = self.by_id.remove(&id)?;
        self.unlink(id, &old);
        Some(old)
    }

    pub fn get(&self, id: i64) -> Option<&StoredFact> {
        self.by_id.get(&id)
    }

    /// Facts of one kind, oldest first.
    pub fn of_kind(&self, kind: FactKind) -> Vec<&StoredFact> {
        self.by_kind.get(&kind).map(|ids| ids.iter().filter_map(|i| self.by_id.get(i)).collect()).unwrap_or_default()
    }

    /// Facts about one subject, oldest first.
    pub fn of_subject(&self, subject: &Subject) -> Vec<&StoredFact> {
        self.by_subject.get(subject).map(|ids| ids.iter().filter_map(|i| self.by_id.get(i)).collect()).unwrap_or_default()
    }

    /// The fact with this kind and canonical identity, if indexed.
    pub fn find(&self, kind: FactKind, identity: &str) -> Option<&StoredFact> {
        self.by_identity.get(&(kind, identity.to_string())).and_then(|i| self.by_id.get(i))
    }

    /// Every fact, in id order.
    pub fn iter(&self) -> impl Iterator<Item = &StoredFact> {
        self.by_id.values()
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::super::model::*;
    use super::*;

    fn stored(id: i64, fact: Fact, scope: ScopeStatus) -> StoredFact {
        StoredFact {
            id,
            eng: 1,
            rec: FactRecord { fact, prov: Provenance::default(), confidence: Confidence::Observed, depth: 0, scope },
            scope_reason: String::new(),
            first_seen: 1,
            last_seen: 1,
        }
    }

    #[test]
    fn by_kind_subject_and_identity() {
        let facts = one_of_each();
        let mut idx = FactIndex::new();
        // insert out of order: lists still come back in id order
        for (i, f) in facts.iter().enumerate().rev() {
            idx.insert(stored(i as i64 + 1, f.clone(), ScopeStatus::InScope));
        }
        assert_eq!(idx.len(), facts.len());
        assert!(!idx.is_empty());
        let ip: std::net::IpAddr = "10.129.100.177".parse().unwrap();
        let about_ip: Vec<i64> = idx.of_subject(&Subject::Ip(ip)).iter().map(|s| s.id).collect();
        let mut sorted = about_ip.clone();
        sorted.sort_unstable();
        assert_eq!(about_ip, sorted);
        assert!(about_ip.contains(&1) && about_ip.contains(&4), "host and service are about the IP");
        assert_eq!(idx.of_kind(FactKind::Service).len(), 1);
        assert_eq!(idx.of_kind(FactKind::Service)[0].id, 4);
        assert_eq!(idx.find(FactKind::Port, "10.129.100.177|445|tcp").map(|s| s.id), Some(3));
        // hostname, resolution, dns_record, vhost, web_root (name-based), url, tech
        assert_eq!(idx.of_subject(&Subject::Name("box.htb".into())).len(), 7);
        assert_eq!(idx.iter().map(|s| s.id).collect::<Vec<_>>(), (1..=facts.len() as i64).collect::<Vec<_>>());
    }

    #[test]
    fn lookups_by_domain_address_and_dns_value() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let host = |n: &str| Fact::Hostname(Hostname { fqdn: n.into(), via: Default::default() });
        let res = |n: &str, a: &str| Fact::Resolution(Resolution { name: n.into(), ip: ip(a), via: ResolveVia::SystemDns });
        let rec = |n: &str, t: RType, v: &str| Fact::DnsRecord(DnsRecord { name: n.into(), rtype: t, value: v.into() });
        let mut idx = FactIndex::new();
        let all = [
            host("www.corp.com"),
            host("a.b.corp.com"),
            host("xcorp.com"),
            res("www.corp.com", "192.0.2.7"),
            rec("corp.com", RType::Mx, "10 mx.mailer.net"),
            rec("corp.com", RType::Ns, "ns1.corp.com"),
            rec("7.2.0.192.in-addr.arpa", RType::Ptr, "www.corp.com"),
            rec("www.corp.com", RType::A, "192.0.2.7"),
        ];
        for (i, f) in all.iter().enumerate() {
            idx.insert(stored(i as i64 + 1, f.clone(), ScopeStatus::PendingApproval));
        }
        let ids = |it: Vec<&StoredFact>| it.iter().map(|f| f.id).collect::<Vec<_>>();
        assert_eq!(ids(idx.under(FactKind::Hostname, "corp.com").collect()), [1, 2]);
        assert_eq!(ids(idx.under(FactKind::Hostname, "b.corp.com").collect()), [2]);
        assert_eq!(ids(idx.under(FactKind::DnsRecord, "corp.com").collect()), [5, 6, 8], "a PTR's owner is an address");
        assert_eq!(ids(idx.at_ip(FactKind::Resolution, ip("192.0.2.7")).collect()), [4]);
        assert_eq!(ids(idx.at_ip(FactKind::DnsRecord, ip("192.0.2.7")).collect()), [7, 8]);
        assert_eq!(ids(idx.dns_naming("mx.mailer.net").collect()), [5]);
        assert_eq!(ids(idx.dns_naming("www.corp.com").collect()), [7]);
        assert_eq!(idx.registrables().collect::<Vec<_>>(), ["corp.com", "xcorp.com"]);
        // a scope change touches nothing else
        idx.set_scope(1, ScopeStatus::InScope, "org_domain".into());
        assert_eq!(idx.get(1).map(|f| (f.rec.scope, f.scope_reason.as_str())), Some((ScopeStatus::InScope, "org_domain")));
        for i in 1..=all.len() as i64 {
            idx.remove(i);
        }
        assert!(idx.by_zone.values().all(|m| m.is_empty()) && idx.by_addr.values().all(|m| m.is_empty()));
        assert!(idx.by_dns_value.is_empty() && idx.registrables.is_empty() && idx.is_empty());
    }

    #[test]
    fn replace_keeps_maps_in_step() {
        let mut idx = FactIndex::new();
        let f = one_of_each().remove(0);
        idx.insert(stored(7, f.clone(), ScopeStatus::PendingApproval));
        idx.insert(stored(7, f.clone(), ScopeStatus::InScope));
        assert_eq!(idx.len(), 1);
        assert_eq!(idx.of_kind(FactKind::Host).len(), 1);
        assert_eq!(idx.get(7).unwrap().rec.scope, ScopeStatus::InScope);
        // an id re-used for a different fact (a re-keyed user) moves between lists
        let user = |d: &str| Fact::User(User { principal: "jsmith".into(), domain: Some(d.into()), sources: Default::default(), display_name: None });
        idx.insert(stored(8, user("IRONCLAD"), ScopeStatus::InScope));
        idx.insert(stored(8, user("ironclad.htb"), ScopeStatus::InScope));
        assert!(idx.of_subject(&Subject::Domain("ironclad".into())).is_empty());
        assert_eq!(idx.of_subject(&Subject::Domain("ironclad.htb".into())).len(), 1);
        assert!(idx.find(FactKind::User, "ironclad|jsmith").is_none());
        assert!(idx.find(FactKind::User, "ironclad.htb|jsmith").is_some());
        assert_eq!(idx.remove(8).map(|s| s.id), Some(8));
        assert!(idx.of_kind(FactKind::User).is_empty());
        assert!(idx.remove(8).is_none());
    }
}
