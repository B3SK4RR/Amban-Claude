//! `beskar teach <match> <note>`: operator notes, and how they match subjects. A note is stored under
//! a lowercased match string and belongs to every subject one of whose strings contains it
//! ([`subject_strings`]), so `beskar teach 'openssh 7.2' …` matches an `ssh OpenSSH 7.2p2` service.
use crate::engagement::Session;
use crate::fact::model::{Fact, Subject};
use crate::fact::sanitize;
use crate::fact::store::{FactQuery, Result as StoreResult, StoreHandle};
use crate::ui;
use rusqlite::Connection;

/// One `notes` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub id: i64,
    /// the lowercased match string
    pub key: String,
    pub note: String,
    pub created: i64,
}

/// The stored form of a match string: control characters stripped, trimmed, lowercased.
pub fn normalize_key(key: &str) -> String {
    sanitize::clean(key.as_bytes()).trim().to_lowercase()
}

/// Store a note; returns its id.
pub fn add_note(c: &Connection, key: &str, note: &str, created: i64) -> StoreResult<i64> {
    c.execute("INSERT INTO notes(key,note,created) VALUES(?1,?2,?3)", rusqlite::params![normalize_key(key), note, created])?;
    Ok(c.last_insert_rowid())
}

/// Every note, oldest first.
pub fn all_notes(c: &Connection) -> StoreResult<Vec<Note>> {
    let mut st = c.prepare("SELECT id, COALESCE(key,''), COALESCE(note,''), COALESCE(created,0) FROM notes ORDER BY id")?;
    let rows = st.query_map([], |r| Ok(Note { id: r.get(0)?, key: r.get(1)?, note: r.get(2)?, created: r.get(3)? }))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The strings of one fact that notes are matched against, lowercased: canon, product and
/// version of a service; name and version of a tech; hostnames; domains.
pub fn subject_strings(fact: &Fact) -> Vec<String> {
    let join = |parts: &[&str]| parts.iter().map(|p| p.trim()).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" ").to_lowercase();
    let mut out = match fact {
        Fact::Service(s) => vec![join(&[&s.canon, &s.product, &s.version])],
        Fact::Unmatched(u) => vec![join(&[&u.canon])],
        Fact::Tech(t) => vec![join(&[&t.name, t.version.as_deref().unwrap_or("")])],
        Fact::Hostname(h) => vec![join(&[&h.fqdn])],
        Fact::Vhost(v) => vec![join(&[&v.hostname])],
        Fact::WebRoot(w) => vec![join(&[w.hostname.as_deref().unwrap_or("")])],
        Fact::Resolution(r) => vec![join(&[&r.name])],
        Fact::Nameserver(n) => vec![join(&[&n.domain]), join(&[n.host.as_deref().unwrap_or("")])],
        Fact::Domain(d) => vec![join(&[&d.name])],
        Fact::DomainInfo(d) => vec![join(&[&d.dns_name]), join(&[d.netbios.as_deref().unwrap_or("")])],
        Fact::Dc(d) => vec![join(&[&d.domain])],
        Fact::NtlmInfo(n) => vec![join(&[&n.dns_domain]), join(&[&n.dns_computer]), join(&[&n.netbios_domain])],
        _ => Vec::new(),
    };
    out.retain(|s| !s.is_empty());
    out
}

/// The notes whose match string occurs in one of `strings`, in note order, each once.
pub fn matching(notes: &[Note], strings: &[String]) -> Vec<Note> {
    notes.iter().filter(|n| !n.key.is_empty() && strings.iter().any(|s| s.contains(n.key.as_str()))).cloned().collect()
}

/// The operator notes for one subject of an engagement: matched against the strings of every
/// fact about that subject.
pub async fn notes_for_subject(store: &StoreHandle, eng: i64, subject: Subject) -> StoreResult<Vec<Note>> {
    let facts = store.query_facts(FactQuery { eng, subject: Some(subject), recalled: true, ..FactQuery::default() }).await?;
    let strings: Vec<String> = facts.iter().flat_map(|f| subject_strings(&f.rec.fact)).collect();
    if strings.is_empty() {
        return Ok(Vec::new());
    }
    let notes = store.read(all_notes).await?;
    Ok(matching(&notes, &strings))
}

pub fn run(args: &[String]) -> i32 {
    const USAGE: &str = "usage: beskar teach <match> <note>   e.g. beskar teach 'openssh 7.2' 'user enum, try CVE-2018-15473'";
    if args.len() < 2 {
        ui::fail(USAGE);
        return 2;
    }
    let key = normalize_key(&args[0]);
    let note = sanitize::clean(args[1..].join(" ").as_bytes()).trim().to_string();
    if key.is_empty() || note.is_empty() {
        ui::fail(USAGE);
        return 2;
    }
    let Some(s) = Session::open_or_report() else { return 1 };
    let ts = crate::ui::now();
    match s.write(move |c| add_note(c, &key, &note, ts)) {
        Ok(_) => {
            ui::win("noted. it'll bring this up whenever a subject matches. we got lore now.");
            0
        }
        Err(e) => {
            ui::fail(&e);
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::tests::fixtures::{legacy_store, service, upsert, v2_session, BOX};
    use crate::fact::model::{Domain, DomainKind, DomainInfo, Hostname, Tech, Vhost};
    use std::collections::BTreeSet;

    #[test]
    fn keys_are_stored_lowercased_and_clean() {
        let (_d, s) = v2_session();
        s.write(|c| add_note(c, "  OpenSSH 7.2\x1b[31m ", "user enum, try CVE-2018-15473", 5)).unwrap();
        let notes = s.read(all_notes).unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!((notes[0].key.as_str(), notes[0].note.as_str(), notes[0].created), ("openssh 7.2", "user enum, try CVE-2018-15473", 5));
        assert_eq!(normalize_key("\x07"), "");
    }

    #[test]
    fn strings_per_fact() {
        assert_eq!(subject_strings(&service(BOX, 22, "ssh", "OpenSSH", "7.2p2 Ubuntu")), vec!["ssh openssh 7.2p2 ubuntu"]);
        assert_eq!(subject_strings(&service(BOX, 22, "ssh", "", "")), vec!["ssh"]);
        let tech = Fact::Tech(Tech { web_root: "http://box.htb/".into(), name: "WordPress".into(), version: Some("6.4.2".into()) });
        assert_eq!(subject_strings(&tech), vec!["wordpress 6.4.2"]);
        let di = Fact::DomainInfo(DomainInfo { dns_name: "ironclad.htb".into(), netbios: Some("IRONCLAD".into()), sid: None, functional_level: None, forest: None, base_dn: None });
        assert_eq!(subject_strings(&di), vec!["ironclad.htb", "ironclad"]);
        assert!(subject_strings(&Fact::Host(crate::fact::model::Host { ip: BOX.parse().unwrap(), provider: None, cdn: false })).is_empty());
    }

    /// Notes match per subject: the box's services, a name's hostname/vhost/tech, a domain.
    #[test]
    fn notes_match_each_subject_by_its_own_strings() {
        let (_d, s) = v2_session();
        let st = s.store().clone();
        let eng = s.block_on(st.create_engagement(None)).unwrap();
        upsert(&s, eng, vec![
            service(BOX, 22, "ssh", "OpenSSH", "7.2p2 Ubuntu 4ubuntu2.8"),
            service(BOX, 445, "microsoft-ds", "Samba smbd", "4"),
            Fact::Hostname(Hostname { fqdn: "dev.box.htb".into(), via: BTreeSet::new() }),
            Fact::Vhost(Vhost { ip: BOX.parse().unwrap(), port: 80, hostname: "dev.box.htb".into() }),
            Fact::Tech(Tech { web_root: "http://dev.box.htb/".into(), name: "WordPress".into(), version: None }),
            Fact::Domain(Domain { name: "box.htb".into(), kind: DomainKind::Internal }),
        ]);
        for (k, n) in [("OpenSSH 7.2", "user enum, CVE-2018-15473"), ("samba", "try the null session"), ("wordpress", "wpscan the plugins"), ("box.htb", "add it to hosts"), ("vsftpd 2.3.4", "backdoor")] {
            s.write(move |c| add_note(c, k, n, 1)).unwrap();
        }
        let notes = |subject: Subject| -> Vec<String> { s.block_on(notes_for_subject(&st, eng, subject)).unwrap().into_iter().map(|n| n.note).collect() };
        assert_eq!(notes(Subject::Ip(BOX.parse().unwrap())), vec!["user enum, CVE-2018-15473", "try the null session"]);
        assert_eq!(notes(Subject::Name("dev.box.htb".into())), vec!["wpscan the plugins", "add it to hosts"]);
        assert_eq!(notes(Subject::Domain("box.htb".into())), vec!["add it to hosts"]);
        assert!(notes(Subject::Name("other.htb".into())).is_empty(), "no facts, no notes");
        assert!(notes(Subject::Ip("10.0.0.1".parse().unwrap())).is_empty());
    }

    /// A note taught to the legacy engine is copied into v2 and matches the migrated services.
    #[test]
    fn a_migrated_legacy_note_matches_migrated_services() {
        let (dir, legacy) = legacy_store();
        let s = Session::open_at(&dir.path().join("beskar.db")).unwrap();
        let st = s.store().clone();
        assert_eq!(s.read(all_notes).unwrap().iter().map(|n| (n.key.clone(), n.note.clone())).collect::<Vec<_>>(), vec![("samba".to_string(), "try the null session".to_string())]);
        let got = s.block_on(notes_for_subject(&st, legacy.e1, Subject::Ip(BOX.parse().unwrap()))).unwrap();
        assert_eq!(got.iter().map(|n| n.note.as_str()).collect::<Vec<_>>(), vec!["try the null session"]);
        let rerun = s.block_on(notes_for_subject(&st, legacy.e2, Subject::Ip(BOX.parse().unwrap()))).unwrap();
        assert!(rerun.is_empty(), "the rerun found no samba");
    }
}
