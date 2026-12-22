//! `beskar lessons`, and the lesson rules the scheduler applies. A lesson is counted per
//! `(key, lane)`, key `"{trigger_kind}|{discriminator}"`; a service also counts under its broad key
//! `service|{canon}|`, and the specific key overrides it. With `--lean`, a lane with 3 or more
//! negatives, 0 hits and 0 infos for the trigger's key ends `skipped(lean)` at claim time.
use crate::engagement::Session;
use crate::fact::model::{DomainKind, Fact};
use crate::fact::store::{LessonHit, Result as StoreResult, StoreHandle};
use crate::sched::Classification;
use crate::ui;
use rusqlite::Connection;
use std::collections::HashMap;

/// `--lean` skips a lane after this many negatives with no hit and no info.
pub const LEAN_MIN_NEGATIVES: i64 = 3;

/// The `lane_runs.reason` of a lane run `--lean` skipped (`LaneState::Skipped`).
pub const LEAN_REASON: &str = "lean";

/// One `lessons` row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lesson {
    pub key: String,
    /// `lessons.rule_id`, which holds the lane id
    pub lane_id: String,
    pub runs: i64,
    pub hits: i64,
    pub infos: i64,
    pub negs: i64,
    pub last_hit_target: String,
    pub last_hit_evidence: String,
    pub last_hit_ts: i64,
}

impl Lesson {
    /// A proven dud: ≥ 3 negatives, 0 hits, 0 infos.
    pub fn is_dud(&self) -> bool {
        self.negs >= LEAN_MIN_NEGATIVES && self.hits == 0 && self.infos == 0
    }

    /// Ready-queue weight, highest first: a hit counts 3, an info 1 (the legacy engine's order).
    pub fn score(&self) -> i64 {
        self.hits * 3 + self.infos
    }
}

/// The lesson keys a trigger fact counts under, broadest first (module docs).
pub fn lesson_keys(trigger: &Fact) -> Vec<String> {
    match trigger {
        Fact::Service(s) => {
            let broad = format!("service|{}|", s.canon.to_lowercase());
            let product = s.product.to_lowercase();
            if product.is_empty() {
                vec![broad]
            } else {
                vec![broad.clone(), broad + &product]
            }
        }
        Fact::Tech(t) => vec![format!("tech|{}", t.name.to_lowercase())],
        Fact::Domain(d) => vec![format!(
            "domain|{}",
            match d.kind {
                DomainKind::Public => "public",
                DomainKind::Internal => "internal",
            }
        )],
        other => {
            let kind: &'static str = other.kind().into();
            vec![format!("{}|{}", kind, kind)]
        }
    }
}

/// The most specific key of a trigger: what `--lean` and `beskar lessons` talk about.
pub fn lesson_key(trigger: &Fact) -> String {
    lesson_keys(trigger).pop().unwrap_or_default()
}

/// The `bump_lesson` requests for one classified run of `lane_id` on `trigger`: one per key.
/// Failures, timeouts and transient errors are not lessons, so they yield none.
pub fn lesson_hits(trigger: &Fact, lane_id: &str, class: Classification, target: &str, evidence: &str) -> Vec<LessonHit> {
    if !matches!(class, Classification::Finding | Classification::Info | Classification::Negative) {
        return Vec::new();
    }
    lesson_keys(trigger)
        .into_iter()
        .map(|key| LessonHit { key, lane_id: lane_id.to_string(), class, target: target.to_string(), evidence: evidence.to_string() })
        .collect()
}

/// `--lean` at claim time: skip this lane (`LaneState::Skipped`, reason [`LEAN_REASON`]) when the
/// flag is on and its lesson for the trigger is a proven dud.
pub fn lean_skip(lean: bool, lesson: Option<&Lesson>) -> bool {
    lean && lesson.is_some_and(Lesson::is_dud)
}

const SELECT: &str = "SELECT key, rule_id, COALESCE(runs,0), COALESCE(hits,0), COALESCE(infos,0), COALESCE(negs,0),
                             COALESCE(last_hit_target,''), COALESCE(last_hit_evidence,''), COALESCE(last_hit_ts,0) FROM lessons";

fn lesson_row(r: &rusqlite::Row) -> rusqlite::Result<Lesson> {
    Ok(Lesson {
        key: r.get(0)?,
        lane_id: r.get(1)?,
        runs: r.get(2)?,
        hits: r.get(3)?,
        infos: r.get(4)?,
        negs: r.get(5)?,
        last_hit_target: r.get(6)?,
        last_hit_evidence: r.get(7)?,
        last_hit_ts: r.get(8)?,
    })
}

/// Lessons per lane for `keys`; a later key overrides an earlier one for the same lane.
pub fn lessons_for_keys(c: &Connection, keys: &[String]) -> StoreResult<HashMap<String, Lesson>> {
    let mut out = HashMap::new();
    let mut st = c.prepare(&format!("{} WHERE key=?1", SELECT))?;
    for key in keys {
        for l in st.query_map([key], lesson_row)? {
            let l = l?;
            out.insert(l.lane_id.clone(), l);
        }
    }
    Ok(out)
}

/// Every lane's lesson for `trigger`, keyed by lane id (one read, on the read pool).
pub async fn lessons_for(store: &StoreHandle, trigger: &Fact) -> StoreResult<HashMap<String, Lesson>> {
    let keys = lesson_keys(trigger);
    store.read(move |c| lessons_for_keys(c, &keys)).await
}

/// What `beskar lessons` lists: every specific lesson, most hits first. Broad service keys
/// (`service|smb|`) are left out: they repeat the counts.
pub fn listing(c: &Connection) -> StoreResult<Vec<Lesson>> {
    let mut st = c.prepare(&format!("{} WHERE key NOT LIKE '%|' ORDER BY hits DESC, runs DESC, key, rule_id", SELECT))?;
    let rows = st.query_map([], lesson_row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn run() -> i32 {
    let Some(s) = Session::open_or_report() else { return 1 };
    let read = s.read(|c| Ok((listing(c)?, super::teach::all_notes(c)?)));
    let (lessons, notes) = match read {
        Ok(x) => x,
        Err(e) => {
            ui::fail(&e);
            return 1;
        }
    };
    if lessons.is_empty() {
        ui::meh("the library is empty. it learns as you hunt.");
    }
    for l in &lessons {
        let dud = if l.is_dud() { format!("  {}", ui::orange("dud: --lean skips it")) } else { String::new() };
        println!(
            "  {:<34} {:<20} runs {:>3}  hits {:>3}  intel {:>3}  empty {:>3}  {}{}",
            ui::trunc(&l.key, 34),
            ui::trunc(&l.lane_id, 20),
            l.runs,
            ui::gold(&l.hits.to_string()),
            l.infos,
            l.negs,
            ui::dim(&ui::trunc(&l.last_hit_evidence, 40)),
            dud
        );
    }
    if !notes.is_empty() {
        println!();
        println!("  {}", ui::gold("taught by you"));
        for n in &notes {
            println!("    {:<24} {}", n.key, n.note);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::tests::fixtures::{legacy_store, service, v2_session, BOX};
    use crate::fact::model::{Domain, Hostname, Tech};
    use std::collections::BTreeSet;

    fn lesson(hits: i64, infos: i64, negs: i64) -> Lesson {
        Lesson { runs: hits + infos + negs, hits, infos, negs, ..Lesson::default() }
    }

    #[test]
    fn keys_per_trigger_kind() {
        assert_eq!(lesson_keys(&service(BOX, 445, "microsoft-ds", "Samba smbd", "4")), vec!["service|smb|", "service|smb|samba smbd"]);
        assert_eq!(lesson_keys(&service(BOX, 22, "ssh", "", "")), vec!["service|ssh|"], "no product: the broad key only");
        assert_eq!(lesson_key(&service(BOX, 22, "ssh", "OpenSSH", "9.6p1")), "service|ssh|openssh");
        let tech = Fact::Tech(Tech { web_root: "http://10.129.100.177/".into(), name: "WordPress".into(), version: Some("6.4".into()) });
        assert_eq!(lesson_keys(&tech), vec!["tech|wordpress"]);
        assert_eq!(lesson_keys(&Fact::Domain(Domain { name: "box.htb".into(), kind: DomainKind::Internal })), vec!["domain|internal"]);
        assert_eq!(lesson_keys(&Fact::Domain(Domain { name: "client.com".into(), kind: DomainKind::Public })), vec!["domain|public"]);
        let name = Fact::Hostname(Hostname { fqdn: "box.htb".into(), via: BTreeSet::new() });
        assert_eq!(lesson_keys(&name), vec!["hostname|hostname"]);
    }

    #[test]
    fn lean_skips_only_proven_duds_and_only_with_the_flag() {
        assert!(lesson(0, 0, 3).is_dud());
        assert!(lesson(0, 0, 9).is_dud());
        assert!(!lesson(0, 0, 2).is_dud(), "fewer than 3 negatives");
        assert!(!lesson(1, 0, 5).is_dud(), "a hit");
        assert!(!lesson(0, 1, 5).is_dud(), "an info");
        assert!(lean_skip(true, Some(&lesson(0, 0, 3))));
        assert!(!lean_skip(false, Some(&lesson(0, 0, 3))), "no --lean, no skip");
        assert!(!lean_skip(true, None), "never ran: no lesson, no skip");
        assert_eq!((lesson(2, 1, 0).score(), lesson(0, 4, 0).score()), (7, 4), "proven lanes first");
    }

    #[test]
    fn hits_go_to_every_key_and_failures_are_not_lessons() {
        let smb = service(BOX, 445, "microsoft-ds", "Samba smbd", "4");
        let hits = lesson_hits(&smb, "smb-share-ls", Classification::Negative, BOX, "");
        assert_eq!(hits.iter().map(|h| h.key.as_str()).collect::<Vec<_>>(), vec!["service|smb|", "service|smb|samba smbd"]);
        assert!(hits.iter().all(|h| h.lane_id == "smb-share-ls" && h.class == Classification::Negative));
        for class in [Classification::Failed, Classification::FailedTransient, Classification::Timeout] {
            assert!(lesson_hits(&smb, "smb-share-ls", class, BOX, "").is_empty());
        }
    }

    /// Lessons recorded through the store under the new keys: the specific key wins per lane,
    /// the broad one fills in for a product the lane never ran on, and `--lean` follows them.
    #[test]
    fn recorded_lessons_drive_lean_and_order() {
        let (_d, s) = v2_session();
        let st = s.store().clone();
        let samba = service(BOX, 445, "microsoft-ds", "Samba smbd", "4");
        let windows = service(BOX, 445, "microsoft-ds", "Windows Server 2019 microsoft-ds", "");
        s.block_on(async {
            for _ in 0..3 {
                for h in lesson_hits(&samba, "smb-e4l", Classification::Negative, BOX, "") {
                    st.bump_lesson(h).await.unwrap();
                }
            }
            for h in lesson_hits(&samba, "smb-share-ls", Classification::Finding, BOX, "Public share") {
                st.bump_lesson(h).await.unwrap();
            }
            for h in lesson_hits(&windows, "smb-e4l", Classification::Info, "10.0.0.9", "") {
                st.bump_lesson(h).await.unwrap();
            }
        });
        let on_samba = s.block_on(lessons_for(&st, &samba)).unwrap();
        assert!(lean_skip(true, on_samba.get("smb-e4l")), "3 empty runs on Samba: --lean skips it there");
        assert!(!lean_skip(true, on_samba.get("smb-share-ls")));
        assert_eq!(on_samba["smb-share-ls"].last_hit_evidence, "Public share");
        assert_eq!(on_samba["smb-e4l"].key, "service|smb|samba smbd", "the specific key overrides the broad one");
        let on_windows = s.block_on(lessons_for(&st, &windows)).unwrap();
        assert!(!lean_skip(true, on_windows.get("smb-e4l")), "it found something on Windows");
        assert_eq!(on_windows["smb-share-ls"].key, "service|smb|", "a lane that never ran on this product falls back to the broad key");
        // the listing hides the broad keys and puts hits first
        let list = s.read(listing).unwrap();
        assert!(list.iter().all(|l| !l.key.ends_with('|')));
        assert_eq!(list[0].lane_id, "smb-share-ls");
        assert_eq!(list.len(), 3);
    }

    /// Legacy lessons copied into the store (keys rewritten, rule ids mapped to lanes) count under the
    /// keys the engine computes, so `--lean` keeps what earlier hunts learned.
    #[test]
    fn migrated_legacy_lessons_count_under_the_new_keys() {
        let (dir, _legacy) = legacy_store();
        let s = Session::open_at(&dir.path().join("beskar.db")).unwrap();
        let st = s.store().clone();
        let on_samba = s.block_on(lessons_for(&st, &service(BOX, 445, "microsoft-ds", "Samba smbd", "4"))).unwrap();
        let netexec = &on_samba["smb-fingerprint"];
        assert_eq!((netexec.key.as_str(), netexec.negs, netexec.hits), ("service|smb|samba smbd", 3, 0), "smb-netexec became smb-fingerprint");
        assert!(lean_skip(true, Some(netexec)));
        let on_ssh = s.block_on(lessons_for(&st, &service(BOX, 22, "ssh", "OpenSSH", "9.6p1"))).unwrap();
        assert_eq!(on_ssh["ssh-audit-loud"].hits, 1, "ssh-audit became ssh-audit-loud");
        assert!(!lean_skip(true, on_ssh.get("ssh-audit-loud")));
        let keys: Vec<String> = s.read(listing).unwrap().into_iter().map(|l| l.key).collect();
        assert_eq!(keys, vec!["service|ssh|openssh".to_string(), "service|smb|samba smbd".to_string()]);
    }
}
