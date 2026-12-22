//! `beskar show <target> | --engagement <id|label>`: the Markdown dossier, read from the v2 store's views
//! (the same text the finisher writes to `report.md`).
//!
//! A target picks the newest engagement that has it as a host, a web-root name, a domain or a
//! legacy target row. The old engine's hunts show up too: the store cutover copied them in.
use crate::fact::StoreHandle;
use crate::output::{self, report, HuntStatus};
use crate::ui;

pub fn run(args: &[String]) -> i32 {
    let sel = match parse(args) {
        Ok(s) => s,
        Err(e) => {
            ui::fail(&e);
            eprintln!("  usage: beskar show <target>   |   beskar show --engagement <id|label>");
            return 2;
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            ui::fail(&format!("cannot start the runtime: {}", e));
            return 1;
        }
    };
    rt.block_on(async move {
        let store = match StoreHandle::open(&StoreHandle::default_path()) {
            Ok(s) => s,
            Err(e) => {
                ui::fail(&e.to_string());
                return 1;
            }
        };
        match render(&store, &sel, hosts_file().as_deref()).await {
            Ok(Some(md)) => {
                print!("{}", md);
                0
            }
            Ok(None) => {
                ui::fail(&format!("never hunted {}", sel.describe()));
                1
            }
            Err(e) => {
                ui::fail(&e.to_string());
                1
            }
        }
    })
}

/// What `show` and `export` were asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    Target(String),
    Engagement(String),
    Latest,
}

impl Selector {
    pub fn describe(&self) -> String {
        match self {
            Selector::Target(t) => t.clone(),
            Selector::Engagement(e) => format!("engagement {}", e),
            Selector::Latest => "anything yet".into(),
        }
    }
}

fn parse(args: &[String]) -> Result<Selector, String> {
    let mut sel = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--engagement" | "-e" => sel = Some(Selector::Engagement(it.next().ok_or("--engagement needs an id or a label")?.clone())),
            s if s.starts_with('-') => return Err(format!("unknown flag {}", s)),
            s if sel.is_none() => sel = Some(Selector::Target(s.to_string())),
            s => return Err(format!("one target at a time ({} is extra)", s)),
        }
    }
    sel.ok_or_else(|| "show what?".to_string())
}

#[cfg(unix)]
fn hosts_file() -> Option<std::path::PathBuf> {
    Some("/etc/hosts".into())
}

#[cfg(not(unix))]
fn hosts_file() -> Option<std::path::PathBuf> {
    None
}

/// The engagement a selector names, newest first. `None` when nothing matches.
pub async fn resolve(store: &StoreHandle, sel: &Selector) -> Result<Option<i64>, crate::fact::StoreError> {
    let sel = sel.clone();
    store
        .read(move |c| {
            use rusqlite::OptionalExtension;
            let id: Option<i64> = match &sel {
                Selector::Latest => c.query_row("SELECT id FROM engagements ORDER BY last_touched DESC, id DESC LIMIT 1", [], |r| r.get(0)).optional()?,
                Selector::Engagement(e) => {
                    let by_id = match e.trim().trim_start_matches('#').parse::<i64>() {
                        Ok(n) => c.query_row("SELECT id FROM engagements WHERE id=?1", [n], |r| r.get(0)).optional()?,
                        Err(_) => None,
                    };
                    match by_id {
                        Some(id) => Some(id),
                        None => c.query_row("SELECT MAX(id) FROM engagements WHERE label=?1", [e.trim()], |r| r.get(0))?,
                    }
                }
                Selector::Target(t) => {
                    let t = t.trim().trim_end_matches('.');
                    let key = match t.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
                        Ok(ip) => ip.to_canonical().to_string(),
                        Err(_) => t.to_lowercase(),
                    };
                    c.query_row(
                        "SELECT MAX(e) FROM (
                            SELECT engagement_id AS e FROM v_hosts WHERE host=?1
                            UNION ALL SELECT engagement_id FROM v_web_roots WHERE hostname=?1
                            UNION ALL SELECT engagement_id FROM v_domains WHERE name=?1
                            UNION ALL SELECT engagement_id FROM targets WHERE host=?1)",
                        [key],
                        |r| r.get(0),
                    )?
                }
            };
            Ok(id)
        })
        .await
}

/// The dossier for a selector, with the status read from the store.
pub async fn render(store: &StoreHandle, sel: &Selector, hosts_file: Option<&std::path::Path>) -> Result<Option<String>, crate::fact::StoreError> {
    let Some(eng) = resolve(store, sel).await? else { return Ok(None) };
    let mut data = output::load(store, eng).await?;
    if let Some(p) = hosts_file {
        data.set_hosts_block(p);
    }
    let status = HuntStatus::derive(&data);
    Ok(Some(report::render(&data, status, ui::now())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_target_or_engagement() {
        assert_eq!(parse(&args(&["10.129.100.177"])), Ok(Selector::Target("10.129.100.177".into())));
        assert_eq!(parse(&args(&["--engagement", "forge-lab"])), Ok(Selector::Engagement("forge-lab".into())));
        assert_eq!(parse(&args(&["-e", "7"])), Ok(Selector::Engagement("7".into())));
        assert!(parse(&args(&[])).is_err());
        assert!(parse(&args(&["--engagement"])).is_err());
        assert!(parse(&args(&["a", "b"])).is_err());
        assert!(parse(&args(&["--bogus"])).is_err());
    }

    #[tokio::test]
    async fn resolves_targets_names_ids_and_labels_to_the_newest_engagement() {
        let d = tempfile::tempdir().unwrap();
        let store = StoreHandle::open(&d.path().join("beskar-v2.db")).unwrap();
        let first = crate::output::fixtures::seed_lab(&store).await;
        let second = crate::output::fixtures::seed_lab(&store).await;
        assert!(second > first);
        for t in ["172.30.77.10", "WWW.FORGE.LAB.", "forge.lab"] {
            assert_eq!(resolve(&store, &Selector::Target(t.into())).await.unwrap(), Some(second), "{}", t);
        }
        assert_eq!(resolve(&store, &Selector::Target("10.9.9.9".into())).await.unwrap(), None);
        assert_eq!(resolve(&store, &Selector::Engagement(first.to_string())).await.unwrap(), Some(first));
        assert_eq!(resolve(&store, &Selector::Engagement(format!("#{}", first))).await.unwrap(), Some(first));
        assert_eq!(resolve(&store, &Selector::Engagement("forge-lab".into())).await.unwrap(), Some(second));
        assert_eq!(resolve(&store, &Selector::Engagement("nope".into())).await.unwrap(), None);
        assert_eq!(resolve(&store, &Selector::Latest).await.unwrap(), Some(second));
        let md = render(&store, &Selector::Engagement(first.to_string()), None).await.unwrap().unwrap();
        assert!(md.starts_with(&format!("# amban2 dossier: 172.30.77.10 — engagement #{} \"forge-lab\"", first)));
        assert!(md.contains("**WAITING FOR APPROVAL (3)**"), "show derives the status from the store");
        assert_eq!(render(&store, &Selector::Target("10.9.9.9".into()), None).await.unwrap(), None);
    }
}
