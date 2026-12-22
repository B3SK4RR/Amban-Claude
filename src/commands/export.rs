//! `beskar export --wbird [--engagement <id|label>] [-o wbird.json]`: the versioned wbird bundle.
//! Without `--engagement` it exports the most recently touched engagement;
//! without `-o` it prints the JSON.
use super::show::{resolve, Selector};
use crate::fact::StoreHandle;
use crate::output::{self, wbird, HuntStatus};
use crate::ui;
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: beskar export --wbird [--engagement <id|label>] [-o wbird.json]";

#[derive(Clone, Debug, PartialEq, Eq)]
struct Args {
    sel: Selector,
    out: Option<PathBuf>,
}

pub fn run(args: &[String]) -> i32 {
    let a = match parse(args) {
        Ok(a) => a,
        Err(e) => {
            ui::fail(&e);
            eprintln!("  {}", USAGE);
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
        match export(&store, &a.sel, a.out.as_deref(), ui::now()).await {
            Ok(Some((_, None, json))) => {
                print!("{}", json);
                0
            }
            Ok(Some((eng, Some(path), _))) => {
                ui::win(&format!("engagement #{} → {}", eng, path.display()));
                0
            }
            Ok(None) => {
                ui::fail(&format!("never hunted {}", a.sel.describe()));
                1
            }
            Err(e) => {
                ui::fail(&e);
                1
            }
        }
    })
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut wbird = false;
    let mut sel = Selector::Latest;
    let mut out = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--wbird" => wbird = true,
            "--engagement" | "-e" => sel = Selector::Engagement(it.next().ok_or("--engagement needs an id or a label")?.clone()),
            "-o" | "--output" => out = Some(PathBuf::from(it.next().ok_or("-o needs a file name")?)),
            other => return Err(format!("unknown argument {}", other)),
        }
    }
    if !wbird {
        return Err("export what? only --wbird exists (the report is `beskar show`)".into());
    }
    Ok(Args { sel, out })
}

/// Build the bundle for a selector and write it to `out` (`0600`) or return it. `None` when the
/// selector matches no engagement.
async fn export(store: &StoreHandle, sel: &Selector, out: Option<&Path>, now: i64) -> Result<Option<(i64, Option<PathBuf>, String)>, String> {
    let Some(eng) = resolve(store, sel).await.map_err(|e| e.to_string())? else { return Ok(None) };
    let data = output::load(store, eng).await.map_err(|e| e.to_string())?;
    let json = wbird::to_json(&wbird::bundle(&data, HuntStatus::derive(&data), now));
    match out {
        Some(p) => {
            output::write_private(p, json.as_bytes(), None).map_err(|e| format!("cannot write {}: {}", p.display(), e))?;
            Ok(Some((eng, Some(p.to_path_buf()), json)))
        }
        None => Ok(Some((eng, None, json))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_flags() {
        assert_eq!(parse(&args(&["--wbird"])), Ok(Args { sel: Selector::Latest, out: None }));
        assert_eq!(
            parse(&args(&["--wbird", "--engagement", "7", "-o", "wbird.json"])),
            Ok(Args { sel: Selector::Engagement("7".into()), out: Some(PathBuf::from("wbird.json")) })
        );
        assert!(parse(&args(&[])).is_err(), "--wbird is required");
        assert!(parse(&args(&["--wbird", "-o"])).is_err());
        assert!(parse(&args(&["--wbird", "--md"])).is_err());
    }

    #[tokio::test]
    async fn writes_the_bundle_to_a_file_or_returns_it() {
        let d = tempfile::tempdir().unwrap();
        let store = StoreHandle::open(&d.path().join("beskar-v2.db")).unwrap();
        let eng = crate::output::fixtures::seed_lab(&store).await;
        let path = d.path().join("out.json");
        let (got, written, json) = export(&store, &Selector::Latest, Some(&path), 1_797_712_800).await.unwrap().unwrap();
        assert_eq!((got, written.as_deref()), (eng, Some(path.as_path())));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), json);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["schema"], "beskar.wbird/1");
        assert_eq!(v["engagement"]["status"], "waiting_for_approval");
        let (_, none, again) = export(&store, &Selector::Engagement("forge-lab".into()), None, 1_797_712_800).await.unwrap().unwrap();
        assert_eq!((none, again), (None, json));
        assert_eq!(export(&store, &Selector::Engagement("999".into()), None, 0).await.unwrap(), None);
    }
}
