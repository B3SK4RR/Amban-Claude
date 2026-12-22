//! `beskar hosts [--clean [--engagement <id>|--all]]`: list or remove this engagement's /etc/hosts block.
//! Blocks are keyed by store (a hash of the data dir) and engagement, `# >>> beskar:<store>:<id> >>>`,
//! because data dirs number engagements independently. Only text between beskar's exact markers is ever
//! removed, and old store-less blocks only by `--all`. The file is backed up, locked and replaced atomically.
use crate::scope::hosts::{self as hf, BlockKey, CleanTarget, HostsConfig, RenameFn};
use std::io::{self, Write};

pub fn run(args: &[String]) -> i32 {
    let cfg = HostsConfig::system();
    if args.iter().any(|a| a == "--clean") && !wants_help(args) && !crate::sys::is_root() {
        // the one-time sudo re-exec; a no-op without a TTY (the write then fails and says so)
        super::ensure_root("`beskar hosts --clean`", None);
    }
    let store = hf::store_tag(&crate::store::data_dir());
    run_in_store(args, &cfg, &store, |a, b| std::fs::rename(a, b), &mut io::stdout())
}

const USAGE: &str = "usage: beskar hosts [--engagement <id>]\n       beskar hosts --clean [--engagement <id> | --all]";

/// `-h` / `--help` anywhere prints the usage and touches nothing.
fn wants_help(args: &[String]) -> bool {
    args.iter().any(|a| a == "-h" || a == "--help")
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Opts {
    clean: bool,
    all: bool,
    eng: Option<i64>,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts { clean: false, all: false, eng: None };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--clean" => o.clean = true,
            "--all" => o.all = true,
            "--engagement" | "-e" => {
                let v = it.next().ok_or("--engagement needs an id")?;
                o.eng = Some(v.parse::<i64>().ok().filter(|n| *n > 0).ok_or_else(|| format!("not an engagement id: {:?}", v))?);
            }
            other => return Err(format!("unknown argument {}\n{}", other, USAGE)),
        }
    }
    if o.all && o.eng.is_some() {
        return Err("--all and --engagement are exclusive".into());
    }
    if o.all && !o.clean {
        return Err("--all only goes with --clean".into());
    }
    Ok(o)
}

/// The body for the store at `crate::store::data_dir()`, against an injected hosts config.
pub fn run_with(args: &[String], cfg: &HostsConfig, rename: RenameFn, out: &mut dyn Write) -> i32 {
    let store = hf::store_tag(&crate::store::data_dir());
    run_in_store(args, cfg, &store, rename, out)
}

/// How a block reads in this store's listing.
fn whose(k: &BlockKey, store: &str) -> String {
    match k.store.as_deref() {
        Some(s) if s == store => format!("engagement #{}", k.eng),
        Some(s) => format!("engagement #{} of another data dir (store {}; clean it from there)", k.eng, s),
        None => format!("engagement #{} (old marker without a store: only `--clean --all` removes it)", k.eng),
    }
}

/// The body for one store (`store`: [`hf::store_tag`] of its data dir).
pub fn run_in_store(args: &[String], cfg: &HostsConfig, store: &str, rename: RenameFn, out: &mut dyn Write) -> i32 {
    if wants_help(args) {
        let _ = writeln!(out, "{}", USAGE);
        return 0;
    }
    let o = match parse(args) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(out, "{}", e);
            return 2;
        }
    };
    let file = match hf::read_file(&cfg.hosts_path) {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(out, "cannot read {}: {}", cfg.hosts_path.display(), e);
            return 1;
        }
    };
    let blocks = file.blocks();
    let mine = |k: &BlockKey| k.store.as_deref() == Some(store);
    if !o.clean {
        let shown: Vec<_> = blocks.iter().filter(|(k, _)| o.eng.is_none_or(|x| x == k.eng)).collect();
        if shown.is_empty() {
            let _ = writeln!(out, "no beskar block in {}", cfg.hosts_path.display());
        }
        for (k, entries) in shown {
            let _ = writeln!(out, "{} ({} name{})", whose(k, store), entries.len(), if entries.len() == 1 { "" } else { "s" });
            for (ip, name) in entries {
                let _ = writeln!(out, "  {:<40} {}", ip, name);
            }
        }
        return 0;
    }
    // what a targeted clean leaves alone: other data dirs' blocks of that engagement, and old ones
    let left = |eng: Option<i64>| -> Vec<&BlockKey> { blocks.keys().filter(|k| !mine(k) && eng.is_none_or(|e| e == k.eng)).collect() };
    let note_left = |out: &mut dyn Write, keys: &[&BlockKey]| {
        for k in keys {
            let _ = writeln!(out, "left alone: {}", whose(k, store));
        }
    };
    let target = match (o.all, o.eng) {
        (true, _) => CleanTarget::StoreAndLegacy(store.to_string()),
        (false, Some(e)) => {
            note_left(out, &left(Some(e)));
            CleanTarget::Block(BlockKey::new(Some(store.to_string()), e))
        }
        (false, None) => {
            let own: Vec<&BlockKey> = blocks.keys().filter(|k| mine(k)).collect();
            match own.as_slice() {
                [] => {
                    note_left(out, &left(None));
                    let _ = writeln!(out, "nothing to clean: no block of this data dir in {}", cfg.hosts_path.display());
                    return 0;
                }
                [one] => {
                    note_left(out, &left(None));
                    CleanTarget::Block((*one).clone())
                }
                many => {
                    let ids: Vec<String> = many.iter().map(|k| format!("#{}", k.eng)).collect();
                    let _ = writeln!(out, "{} beskar blocks ({}): pass --engagement <id> or --all", many.len(), ids.join(", "));
                    return 2;
                }
            }
        }
    };
    match hf::clean(cfg, target, rename, 10) {
        Ok(v) if v.is_empty() => {
            let _ = writeln!(out, "nothing to clean");
            0
        }
        Ok(v) => {
            for k in v {
                let _ = writeln!(out, "removed {}'s block from {} (backup in {})", whose(&k, store), cfg.hosts_path.display(), cfg.backup_dir.display());
            }
            0
        }
        Err(e) => {
            let _ = writeln!(out, "cannot clean {}: {} (it needs root)", cfg.hosts_path.display(), e);
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANUAL: &str = "127.0.0.1 localhost\n10.10.10.5 manual.htb\n";
    const MINE: &str = "aaaaaaaaaaaa";
    const OTHER: &str = "bbbbbbbbbbbb";

    fn setup(content: &str) -> (tempfile::TempDir, HostsConfig) {
        let d = tempfile::tempdir().unwrap();
        let cfg = HostsConfig { hosts_path: d.path().join("hosts"), lock_path: d.path().join("hosts.lock"), backup_dir: d.path().join("backups") };
        std::fs::write(&cfg.hosts_path, content).unwrap();
        (d, cfg)
    }

    fn run_as(store: &str, args: &[&str], cfg: &HostsConfig) -> (i32, String) {
        let mut out = Vec::new();
        let code = run_in_store(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>(), cfg, store, |a, b| std::fs::rename(a, b), &mut out);
        (code, String::from_utf8(out).unwrap())
    }

    fn run(args: &[&str], cfg: &HostsConfig) -> (i32, String) {
        run_as(MINE, args, cfg)
    }

    fn block_of(store: Option<&str>, eng: i64, line: &str) -> String {
        format!("{}\n{}\n{}\n", BlockKey::new(store.map(str::to_string), eng).marker(), line, hf::END_MARKER)
    }

    fn block(eng: i64, line: &str) -> String {
        block_of(Some(MINE), eng, line)
    }

    fn read(cfg: &HostsConfig) -> String {
        std::fs::read_to_string(&cfg.hosts_path).unwrap()
    }

    #[test]
    fn list_and_clean_one() {
        let start = format!("{}{}", MANUAL, block(7, "10.129.100.177 box.htb www.box.htb"));
        let (_d, cfg) = setup(&start);
        let (code, out) = run(&[], &cfg);
        assert_eq!(code, 0);
        assert!(out.contains("engagement #7 (2 names)") && out.contains("www.box.htb"), "{}", out);
        let (code, out) = run(&["--clean"], &cfg);
        assert_eq!(code, 0, "{}", out);
        assert_eq!(read(&cfg), MANUAL, "byte-identical to the pre-hunt file");
        let backups: Vec<_> = std::fs::read_dir(&cfg.backup_dir).unwrap().flatten().collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(std::fs::read_to_string(backups[0].path()).unwrap(), start);
        let (code, out) = run(&["--clean"], &cfg);
        assert_eq!(code, 0);
        assert!(out.contains("nothing to clean"), "{}", out);
    }

    #[test]
    fn several_blocks_need_a_choice() {
        let start = format!("{}{}{}", block(3, "10.129.1.1 a.htb"), MANUAL, block(7, "10.129.1.2 b.htb"));
        let (_d, cfg) = setup(&start);
        assert_eq!(run(&["--clean"], &cfg).0, 2);
        assert_eq!(read(&cfg), start, "untouched");
        let (_, out) = run(&["--engagement", "3"], &cfg);
        assert!(out.contains("a.htb") && !out.contains("b.htb"), "{}", out);
        assert_eq!(run(&["--clean", "--engagement", "3"], &cfg).0, 0);
        assert_eq!(read(&cfg), format!("{}{}", MANUAL, block(7, "10.129.1.2 b.htb")), "only #3's text went");
        assert_eq!(run(&["--clean", "--all"], &cfg).0, 0);
        assert_eq!(read(&cfg), MANUAL);
    }

    /// Another data dir's hunt used engagement #1 too; cleaning ours never touches its block, and an old
    /// marker without a store goes only with `--all`.
    #[test]
    fn another_data_dirs_block_with_the_same_id_is_never_cleaned() {
        let theirs = block_of(Some(OTHER), 1, "172.30.77.10 www.forge.lab");
        let old = block_of(None, 1, "10.129.100.177 box.htb");
        let start = format!("{}{}{}{}", MANUAL, theirs, block(1, "172.30.77.70 www.anvilworks.lab"), old);
        let (_d, cfg) = setup(&start);
        let (_, out) = run(&[], &cfg);
        assert!(out.contains("of another data dir (store bbbbbbbbbbbb") && out.contains("old marker"), "{}", out);
        // --engagement 1: ours only
        let (code, out) = run(&["--clean", "--engagement", "1"], &cfg);
        assert_eq!(code, 0, "{}", out);
        assert!(out.contains("left alone") && out.contains("removed engagement #1's block"), "{}", out);
        assert_eq!(read(&cfg), format!("{}{}{}", MANUAL, theirs, old));
        // nothing of ours left: the bare --clean leaves theirs and the old one, and says so
        let (code, out) = run(&["--clean"], &cfg);
        assert_eq!(code, 0);
        assert!(out.contains("nothing to clean") && out.matches("left alone").count() == 2, "{}", out);
        assert_eq!(read(&cfg), format!("{}{}{}", MANUAL, theirs, old));
        // --all: ours (none left) and the unattributed old block; never theirs
        assert_eq!(run(&["--clean", "--all"], &cfg).0, 0);
        assert_eq!(read(&cfg), format!("{}{}", MANUAL, theirs));
        // the other store cleans its own, and the file is the pre-hunt file again
        assert_eq!(run_as(OTHER, &["--clean", "--engagement", "1"], &cfg).0, 0);
        assert_eq!(read(&cfg), MANUAL);
        // every edit was backed up first: the first backup is the starting file
        let mut backups: Vec<_> = std::fs::read_dir(&cfg.backup_dir).unwrap().flatten().map(|e| e.path()).collect();
        backups.sort();
        assert_eq!(backups.len(), 3);
        assert_eq!(std::fs::read_to_string(&backups[0]).unwrap(), start);
    }

    #[test]
    fn the_store_is_a_stable_hash_of_the_data_dir() {
        let d = tempfile::tempdir().unwrap();
        let a = hf::store_tag(d.path());
        assert_eq!(a.len(), 12);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_eq!(a, hf::store_tag(d.path()), "stable");
        assert_eq!(a, hf::store_tag(&d.path().join(".")), "canonical");
        let e = tempfile::tempdir().unwrap();
        assert_ne!(a, hf::store_tag(e.path()));
    }

    #[test]
    fn usage() {
        let (_d, cfg) = setup(MANUAL);
        assert_eq!(run(&["--all"], &cfg).0, 2);
        assert_eq!(run(&["--clean", "--all", "--engagement", "3"], &cfg).0, 2);
        assert_eq!(run(&["--engagement"], &cfg).0, 2);
        assert_eq!(run(&["box.htb"], &cfg).0, 2);
        assert_eq!(read(&cfg), MANUAL);
    }

    #[test]
    fn a_failed_write_reports_and_leaves_the_file() {
        let start = format!("{}{}", MANUAL, block(7, "10.129.100.177 box.htb"));
        let (_d, cfg) = setup(&start);
        let mut out = Vec::new();
        let code = run_in_store(&["--clean".to_string()], &cfg, MINE, |_, _| Err(io::Error::new(io::ErrorKind::PermissionDenied, "read-only")), &mut out);
        assert_eq!(code, 1);
        assert_eq!(read(&cfg), start);
    }
}
