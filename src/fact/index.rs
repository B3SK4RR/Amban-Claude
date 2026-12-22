//! `FactIndex`: the supervisor's in-memory view of the engagement's facts, by kind and by
//! subject, fed from `UpsertResult`s so trigger evaluation never reads the DB on the hot path.
//! Rebuilt with `query_facts` on resume.
//!
//! Lists are kept in fact-id order, so iteration is deterministic and "newest" is the last entry.
use super::model::{FactKind, Subject};
use super::store::StoredFact;
use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct FactIndex {
    by_id: HashMap<i64, StoredFact>,
    by_kind: HashMap<FactKind, Vec<i64>>,
    by_subject: HashMap<Subject, Vec<i64>>,
    by_identity: HashMap<(FactKind, String), i64>,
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
        self.by_id.insert(id, fact);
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
        let mut ids: Vec<&i64> = self.by_id.keys().collect();
        ids.sort_unstable();
        ids.into_iter().filter_map(|i| self.by_id.get(i))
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
