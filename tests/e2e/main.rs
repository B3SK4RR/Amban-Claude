//! End to end through the real `beskar` binary. `cli` (help, usage errors) runs everywhere, the rest on Unix.
//! `smoke`: a whole `--plain` hunt with a fake tool for every catalog binary, against 192.0.2.10 under
//! `--scope 192.0.2.10/32`, so nothing real runs. `tui`: the same hunt in a pty (alt screen, `q`, Ctrl-C
//! twice exits 4, panic cleanup). `recall`: a second hunt reopens the engagement, `--new` does not.
use std::path::Path;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_beskar");

/// `beskar <args>` with its own data dir and no terminal.
fn beskar(home: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env("BESKAR_HOME", home.join("data"))
        .env("HOME", home.join("home"))
        .env("NO_COLOR", "1")
        .env_remove("BESKAR_LLM_URL")
        .stdin(Stdio::null())
        .output()
        .expect("beskar runs")
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

mod cli {
    use super::*;

    /// `beskar lanes | head -1`: the reader leaves first, and that is no crash.
    #[cfg(unix)]
    #[test]
    fn a_reader_that_leaves_early_is_no_crash() {
        let d = tempfile::tempdir().unwrap();
        for cmd in ["--help", "lanes"] {
            let mut c = Command::new(BIN).arg(cmd).env("BESKAR_HOME", d.path().join("data")).env("HOME", d.path()).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
            drop(c.stdout.take());
            let o = c.wait_with_output().unwrap();
            assert!(!text(&o).contains("panicked"), "{}: {}", cmd, text(&o));
        }
    }

    #[test]
    fn help_lists_the_new_hunt_flags_and_the_kept_commands() {
        let d = tempfile::tempdir().unwrap();
        for args in [vec!["--help"], vec!["hunt", "--help"], vec!["10.0.0.5", "--help"]] {
            let o = beskar(d.path(), &args);
            let t = text(&o);
            assert_eq!(o.status.code(), Some(0), "{:?}: {}", args, t);
            for want in [
                "--scope <list>",
                "--exclude <list>",
                "--scope-file",
                "--proxy",
                "--parallel",
                "--no-osint",
                "--offline",
                "--confirm-noisy",
                "--max-time",
                "--max-depth",
                "--ip <addr>",
                "--unattended",
                "--evidence-probes",
                "--plain",
                "--calm",
                "--no-splash",
                "--color <tier>",
                "--ascii",
                "--resume",
                "--engagement <id|label>",
                "--new",
                "--label",
                "--quota-gb",
                "--force",
                "--lean",
                "--yes",
                "--authorized",
                "--nuclei",
                "beskar update",
                "beskar show <target>",
                "beskar export --wbird",
                "3 waiting for you",
            ] {
                assert!(t.contains(want), "{:?}: help lacks {:?}", args, want);
            }
            assert!(!t.contains("--legacy"), "{:?}: the old engine is retired", args);
        }
    }

    #[test]
    fn scope_and_hosts_help_print_their_usage() {
        let d = tempfile::tempdir().unwrap();
        for (args, want) in [(vec!["scope", "--help"], "usage: beskar scope"), (vec!["scope", "-h"], "usage: beskar scope"), (vec!["hosts", "--help"], "usage: beskar hosts"), (vec!["hosts", "--clean", "-h"], "usage: beskar hosts")] {
            let o = beskar(d.path(), &args);
            let t = text(&o);
            assert_eq!(o.status.code(), Some(0), "{:?}: {}", args, t);
            assert!(t.contains(want) && !t.contains("unknown"), "{:?}: {}", args, t);
        }
    }

    #[test]
    fn usage_errors_exit_2_and_touch_nothing() {
        let d = tempfile::tempdir().unwrap();
        for args in [vec![], vec!["10.0.0.0/24"], vec!["10.0.0.5", "--bogus"], vec!["10.0.0.5", "--udp"], vec!["10.0.0.5", "--legacy"], vec!["10.0.0.5", "--loud", "--stealth"], vec!["10.0.0.5", "--proxy", "nope"]] {
            if args.is_empty() {
                // a bare `beskar` prints the help
                let o = beskar(d.path(), &args);
                assert_eq!(o.status.code(), Some(0));
                continue;
            }
            let o = beskar(d.path(), &args);
            assert_eq!(o.status.code(), Some(2), "{:?}: {}", args, text(&o));
        }
        assert!(!d.path().join("data").join("beskar.db").exists(), "a usage error opens no store");
    }

    #[test]
    fn no_authorization_and_no_terminal_is_refused_before_anything_is_written() {
        let d = tempfile::tempdir().unwrap();
        let o = beskar(d.path(), &["192.0.2.10", "--scope", "192.0.2.10/32", "--plain", "--offline"]);
        let t = text(&o);
        assert_eq!(o.status.code(), Some(1), "{}", t);
        assert!(t.contains("--authorized"), "{}", t);
        let db = d.path().join("data").join("beskar.db");
        let n: i64 = rusqlite::Connection::open(&db).unwrap().query_row("SELECT COUNT(*) FROM engagements", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "no engagement without authorization");
    }

    #[test]
    fn an_unresolvable_hostname_without_ip_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let o = beskar(d.path(), &["nothing.invalid", "--authorized", "--plain", "--offline"]);
        let t = text(&o);
        assert_eq!(o.status.code(), Some(1), "{}", t);
        assert!(t.contains("--ip"), "{}", t);
    }
}

mod recall {
    use super::*;

    /// A plain unattended hunt that can start no real tool. An empty PATH is enough on Windows; on
    /// Unix the tool lookup goes on to /usr/local/bin and /opt, so there every binary is a fake.
    fn hunt(d: &Path, target: &str, extra: &[&str]) -> (Option<i32>, String) {
        let (data, bin_dir) = (d.join("data"), d.join("fakebin"));
        for p in [&data, &bin_dir, &d.join("home")] {
            std::fs::create_dir_all(p).unwrap();
        }
        #[cfg(unix)]
        super::smoke::fakes(&bin_dir, &d.join("calls.log"));
        let mut c = Command::new(BIN);
        c.args([target, "--loud", "--plain", "--unattended", "--offline", "--no-osint", "--no-splash"]).args(extra).env_clear();
        if let Ok(root) = std::env::var("SYSTEMROOT") {
            c.env("SYSTEMROOT", root);
        }
        c.env("PATH", &bin_dir).env("HOME", d.join("home")).env("USERPROFILE", d.join("home")).env("BESKAR_HOME", &data).env("NO_COLOR", "1").stdin(Stdio::null());
        let o = c.output().expect("beskar runs");
        (o.status.code(), text(&o))
    }

    fn engagements(d: &Path) -> i64 {
        let db = rusqlite::Connection::open(d.join("data").join("beskar.db")).unwrap();
        db.query_row("SELECT COUNT(*) FROM engagements", [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn a_second_hunt_reopens_the_engagement_and_says_so() {
        #[cfg(unix)]
        if nix::unistd::geteuid().is_root() {
            eprintln!("skipped as root: the test must never reach the real /etc/hosts");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        // 3: something waits for approval
        let ended = |code: Option<i32>| matches!(code, Some(0) | Some(3));
        let (code, t) = hunt(d, "192.0.2.10", &["--authorized", "--label", "client-x"]);
        assert!(ended(code), "{}", t);
        assert!(!t.contains("reopened"), "{}", t);

        let (code, t) = hunt(d, "192.0.2.10", &["--authorized"]);
        assert!(ended(code), "{}", t);
        for want in ["engagement #1 client-x reopened", "192.0.2.10 is one of its hosts", "last seen", "known", "firing"] {
            assert!(t.contains(want), "`{}` is missing:\n{}", want, t);
        }
        assert_eq!(engagements(d), 1);

        // the first hunt's authorization is not this one's
        let (code, t) = hunt(d, "192.0.2.10", &[]);
        assert_eq!(code, Some(1), "{}", t);
        assert!(t.contains("--authorized") && !t.contains("firing"), "{}", t);

        let (code, t) = hunt(d, "192.0.2.10", &["--authorized", "--new"]);
        assert!(ended(code) && engagements(d) == 2, "{}", t);

        let (code, t) = hunt(d, "192.0.2.10", &["--authorized", "--engagement", "client-y"]);
        assert_eq!((code, engagements(d)), (Some(1), 2), "{}", t);
        assert!(t.contains("client-y"), "{}", t);
    }

    #[test]
    fn a_private_address_starts_anew_and_names_the_possible_match() {
        #[cfg(unix)]
        if nix::unistd::geteuid().is_root() {
            eprintln!("skipped as root: the test must never reach the real /etc/hosts");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        hunt(d, "192.168.77.10", &["--authorized"]);
        let (code, t) = hunt(d, "192.168.77.10", &["--authorized"]);
        assert!(matches!(code, Some(0) | Some(3)) && engagements(d) == 2, "{}", t);
        assert!(t.contains("possible match #1") && t.contains("--engagement"), "{}", t);
    }
}

mod cutover {
    use super::*;
    use std::path::PathBuf;

    /// A data dir with the old engine's store in it: one engagement, an authorized target, a
    /// service, a credential and a run, written with the old schema.
    fn old_store(d: &Path) -> PathBuf {
        let data = d.join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(d.join("home")).unwrap();
        let db = data.join("beskar.db");
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute_batch(include_str!("../fixtures/fact/legacy_schema.sql")).unwrap();
        c.execute_batch(
            "INSERT INTO engagements(id,label,created,last_touched) VALUES(1,'old-htb',1700000000,1700000100);
             INSERT INTO targets(id,engagement_id,host,first_seen,last_seen,authorized_at) VALUES(1,1,'10.129.100.177',1700000000,1700000100,1700000000);
             INSERT INTO services(target_id,port,proto,state,name,canon,product,version,extra,tunnel,fingerprint,scripts,last_seen)
                 VALUES(1,445,'tcp','open','microsoft-ds','smb','Samba smbd','4','','','smb|samba smbd|4|','',1700000050);
             INSERT INTO runs(id,target_id,port,proto,rule_id,fingerprint,risk,cmd,why,status,evidence,exit_code,secs,output_path,started)
                 VALUES(1,1,445,'tcp','smb-netexec','fp','safe','nxc smb','w','finding','guest',0,1.0,'',1700000060);
             INSERT INTO credentials(target_id,principal,secret,kind,source_rule,run_id,port,proto,service,evidence,last_seen)
                 VALUES(1,'guest','','password','smb-netexec',1,445,'tcp','smb','guest session',1700000060);",
        )
        .unwrap();
        db
    }

    fn backups(data: &Path) -> usize {
        std::fs::read_dir(data.join("backup")).map(|rd| rd.flatten().filter(|e| e.file_name().to_string_lossy().starts_with("cutover-")).count()).unwrap_or(0)
    }

    #[test]
    fn the_first_command_moves_the_old_store_once() {
        let d = tempfile::tempdir().unwrap();
        old_store(d.path());
        let data = d.path().join("data");
        let o = beskar(d.path(), &["engagements"]);
        let t = text(&o);
        assert_eq!(o.status.code(), Some(0), "{}", t);
        assert!(t.contains("the store moved to") && t.contains("beskar-legacy.db") && t.contains("backup"), "{}", t);
        assert!(t.contains("old-htb"), "the old engagement is listed: {}", t);
        assert!(data.join("beskar-legacy.db").is_file() && !data.join("beskar-v2.db").exists());
        assert_eq!(backups(&data), 1);
        let c = rusqlite::Connection::open(data.join("beskar.db")).unwrap();
        let (cred, view): (i64, i64) = c
            .query_row("SELECT (SELECT COUNT(*) FROM facts WHERE kind='cred'), (SELECT COUNT(*) FROM credentials WHERE principal='guest')", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!((cred, view), (1, 1), "the credential is a fact, and its compat view shows it once");
        drop(c);

        // the next command finds it done: no message, no second backup, same listing
        let o2 = beskar(d.path(), &["engagements"]);
        let t2 = text(&o2);
        assert_eq!(o2.status.code(), Some(0), "{}", t2);
        assert!(!t2.contains("the store moved"), "{}", t2);
        assert!(t2.contains("old-htb") && t2.contains("beskar-legacy.db"), "{}", t2);
        assert_eq!(backups(&data), 1);
        let h = beskar(d.path(), &["history"]);
        assert!(text(&h).contains("10.129.100.177"), "{}", text(&h));
    }

    /// Root's old store (mode 600), opened by a user: the command still works on the v2
    /// file, says why the move waits and how to finish it, and touches nothing.
    #[cfg(unix)]
    #[test]
    fn an_old_store_this_user_cannot_read_defers_the_move() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            eprintln!("skipped as root: root reads every file");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let db = old_store(d.path());
        let data = d.path().join("data");
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o000)).unwrap();
        let o = beskar(d.path(), &["engagements"]);
        let t = text(&o);
        assert_eq!(o.status.code(), Some(0), "{}", t);
        assert!(t.contains("cannot read") && t.contains("sudo beskar"), "{}", t);
        assert!(data.join("beskar-v2.db").is_file() && backups(&data) == 0 && !data.join("beskar-legacy.db").exists());
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        let o = beskar(d.path(), &["engagements"]);
        let t = text(&o);
        assert!(t.contains("the store moved to") && t.contains("old-htb"), "{}", t);
        assert!(!data.join("beskar-v2.db").exists());
    }
}

#[cfg(unix)]
mod smoke {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    pub(super) const SEED: &str = "192.0.2.10";

    /// One shell script answers for every catalog binary. It logs each call, writes its canned
    /// output to stdout and to the `-o`/`-oX` artifact, and exits 0. Shell builtins only (and
    /// `/bin/sleep`): the TUI test's PATH has no `/usr/bin`, so no `sudo` is found.
    fn fake_script(log: &Path) -> String {
        format!(
            r#"#!/bin/sh
me="${{0##*/}}"
echo "$me $*" >> '{log}'
out=""; host=""; ports=""; t=""; prev=""; last=""
for a in "$@"; do
  case "$prev" in
    -o|-oX) out="$a";;
    -host|-a) host="$a";;
    -l) t="$(while read -r l; do echo "$l"; break; done < "$a")";;
    -p) ports="$a";;
    -t) t="$a";;
  esac
  case "$a" in
    -p[0-9]*) ports="${{a#-p}}";;
  esac
  prev="$a"; last="$a"
done
body=""
case "$me" in
  rustscan)
    body="$host -> [22,2222]";;
  naabu)
    body="{{\"ip\":\"$host\",\"port\":22,\"protocol\":\"tcp\"}}";;
  nerva)
    h="${{t%:*}}"; p="${{t##*:}}"
    body="{{\"ip\":\"$h\",\"port\":$p,\"protocol\":\"ssh\",\"transport\":\"tcp\",\"metadata\":{{\"product\":\"OpenSSH\"}}}}";;
  nmap)
    # lanes get a clean environment, so the hang switch is a file next to the log
    if [ -e '{hang}' ]; then
      /bin/sleep 300 &
      echo $! > '{hang}.pid'
      wait
    fi
    ps=""
    oldifs="$IFS"; IFS=','
    for p in $ports; do
      case "$p" in
        *[!0-9]*|"") ;;
        *) ps="$ps<port protocol=\"tcp\" portid=\"$p\"><state state=\"open\"/><service name=\"ssh\" product=\"OpenSSH\" version=\"8.2p1\" method=\"probed\" conf=\"10\"/></port>";;
      esac
    done
    IFS="$oldifs"
    body="<?xml version=\"1.0\"?><nmaprun><host><status state=\"up\"/><address addr=\"$last\" addrtype=\"ipv4\"/><ports>$ps</ports></host></nmaprun>";;
  searchsploit)
    body='{{"SEARCH":"openssh","RESULTS_EXPLOIT":[{{"Title":"OpenSSH 2.3 < 7.7 - Username Enumeration","EDB-ID":"45233","Type":"remote","Platform":"linux","Codes":"CVE-2018-15473","Path":"/usr/share/exploitdb/exploits/linux/remote/45233.py"}}]}}';;
esac
if [ -n "$body" ]; then
  echo "$body"
  if [ -n "$out" ]; then echo "$body" > "$out"; fi
fi
exit 0
"#,
            log = log.display(),
            hang = log.with_file_name("hang").display()
        )
    }

    /// A fake for every catalog binary in `dir`. `httpx` must be a compiled binary (the locator
    /// refuses a script named httpx, Kali's Python client), so it is a copy of `true`.
    pub(super) fn fakes(dir: &Path, log: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        let script = fake_script(log);
        for def in beskar::tools::CATALOG {
            for bin in def.bins {
                let p = dir.join(bin);
                if *bin == "httpx" {
                    let t = ["/usr/bin/true", "/bin/true"].into_iter().find(|p| Path::new(p).exists()).expect("a `true` binary");
                    std::fs::copy(t, &p).unwrap();
                } else {
                    std::fs::write(&p, &script).unwrap();
                }
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
    }

    pub(super) fn run_with_timeout(mut cmd: Command, limit: Duration) -> Output {
        let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let start = Instant::now();
        loop {
            if child.try_wait().unwrap().is_some() {
                return child.wait_with_output().unwrap();
            }
            if start.elapsed() > limit {
                let _ = child.kill();
                let o = child.wait_with_output().unwrap();
                panic!("the hunt did not end within {:?}:\n{}", limit, text(&o));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Processes whose command line mentions `marker` (the temp dir), other than ourselves.
    /// The state letter of a process that still runs 5 s from now; a killed one that nobody reaped (Z) is dead.
    pub(super) fn still_runs(pid: &str) -> Option<char> {
        let t0 = std::time::Instant::now();
        loop {
            let stat = std::fs::read_to_string(std::path::Path::new("/proc").join(pid).join("stat")).ok()?;
            let state = stat.rsplit(')').next()?.trim().chars().next()?;
            if "ZX".contains(state) {
                return None;
            }
            if t0.elapsed() > std::time::Duration::from_secs(5) {
                return Some(state);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    pub(super) fn survivors(marker: &str) -> Vec<String> {
        let me = std::process::id().to_string();
        let mut v = Vec::new();
        for e in std::fs::read_dir("/proc").unwrap().flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.chars().all(|c| c.is_ascii_digit()) || name == me {
                continue;
            }
            if let Ok(cmd) = std::fs::read(e.path().join("cmdline")) {
                let cmd = String::from_utf8_lossy(&cmd).replace('\0', " ");
                if cmd.contains(marker) {
                    v.push(format!("{}: {}", name, cmd));
                }
            }
        }
        v
    }

    #[test]
    fn a_plain_hunt_runs_end_to_end_through_main_with_fake_tools() {
        if nix::unistd::geteuid().is_root() {
            eprintln!("skipped as root: the smoke test must never reach the real /etc/hosts");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let (bin_dir, log, data) = (d.path().join("fakebin"), d.path().join("calls.log"), d.path().join("data"));
        fakes(&bin_dir, &log);
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(d.path().join("home")).unwrap();

        let mut cmd = Command::new(BIN);
        cmd.args([SEED, "--scope", &format!("{}/32", SEED), "--loud", "--plain", "--unattended", "--authorized", "--offline", "--no-osint", "--label", "t14-smoke"])
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", bin_dir.display()))
            .env("HOME", d.path().join("home"))
            .env("BESKAR_HOME", &data)
            .env("NO_COLOR", "1");
        let o = run_with_timeout(cmd, Duration::from_secs(240));
        let t = text(&o);
        let code = o.status.code();
        assert!(matches!(code, Some(0) | Some(3)), "exit {:?}:\n{}", code, t);
        assert!(t.contains("SUMMARY"), "{}", t);

        // the discovery chain ran on the fakes, and nothing else was asked to install or elevate
        let calls = std::fs::read_to_string(&log).unwrap_or_default();
        for tool in ["rustscan ", "nerva ", "nmap ", "searchsploit "] {
            assert!(calls.lines().any(|l| l.starts_with(tool)), "{} never ran:\n{}", tool, calls);
        }
        assert!(!calls.contains("apt-get") && !calls.contains("sudo"), "{}", calls);
        // the daily self-heal is due on a fresh home, and --offline alone must keep it quiet
        assert!(!calls.contains("-update-templates") && !d.path().join("home/.local/share/beskar/heal_state.json").exists(), "{}", calls);

        // the store: the service, the searchsploit lane, the outputs
        let db = rusqlite::Connection::open(data.join("beskar.db")).unwrap();
        let eng: i64 = db.query_row("SELECT id FROM engagements WHERE label='t14-smoke'", [], |r| r.get(0)).unwrap();
        let svc: i64 = db
            .query_row("SELECT COUNT(*) FROM facts WHERE engagement_id=?1 AND kind='service' AND identity LIKE '192.0.2.10|22|%' AND attrs LIKE '%OpenSSH%'", [eng], |r| r.get(0))
            .unwrap();
        assert_eq!(svc, 1, "the ssh service is stored once");
        let seed_scope: String = db.query_row("SELECT scope FROM facts WHERE engagement_id=?1 AND kind='host' AND identity='192.0.2.10'", [eng], |r| r.get(0)).unwrap();
        assert_eq!(seed_scope, "in_scope");
        let ss: i64 = db.query_row("SELECT COUNT(*) FROM lane_runs WHERE engagement_id=?1 AND lane_id='searchsploit' AND state IN ('done','ready_for_wbird')", [eng], |r| r.get(0)).unwrap();
        assert!(ss >= 1, "searchsploit finished");
        let auth: i64 = db.query_row("SELECT COUNT(*) FROM targets WHERE engagement_id=?1 AND host='192.0.2.10' AND authorized_at IS NOT NULL", [eng], |r| r.get(0)).unwrap();
        assert_eq!(auth, 1, "the authorization is recorded");
        let dir: PathBuf = data.join("loot").join(eng.to_string());
        let report = std::fs::read_to_string(dir.join("report.md")).expect("report.md");
        assert!(report.contains("OpenSSH"), "{}", report);
        assert!(dir.join("wbird.json").is_file());

        // no process this hunt created survives it
        let marker = d.path().display().to_string();
        let left = survivors(&marker);
        assert!(left.is_empty(), "left behind: {:?}", left);

        // a resume of the finished engagement runs nothing new and ends the same way
        let mut cmd = Command::new(BIN);
        cmd.args(["--resume", &eng.to_string(), "--loud", "--plain", "--unattended", "--offline", "--no-osint"])
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", bin_dir.display()))
            .env("HOME", d.path().join("home"))
            .env("BESKAR_HOME", &data)
            .env("NO_COLOR", "1");
        let before = std::fs::read_to_string(&log).unwrap_or_default().len();
        let o = run_with_timeout(cmd, Duration::from_secs(120));
        assert!(matches!(o.status.code(), Some(0) | Some(3)), "resume: {}", text(&o));
        let calls = std::fs::read_to_string(&log).unwrap_or_default();
        assert_eq!(&calls[before..], "", "a resumed, finished hunt re-runs no tool. first run:\n{}\nresume:\n{}", t, text(&o));
    }
}

#[cfg(unix)]
mod tui {
    use super::smoke::{fakes, still_runs, survivors, SEED};
    use super::*;
    use std::io::{Read, Write};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const SCRIPT: &str = "/usr/bin/script";
    const ENTER_ALT: &[u8] = b"\x1b[?1049h";
    const LEAVE_ALT: &[u8] = b"\x1b[?1049l";

    /// A TUI hunt in its own pseudo-terminal: `script` gives it a 120×40 terminal, stdin is ours.
    /// Nothing behind `script` emulates a terminal, so the reader answers the cursor-position
    /// queries (`ESC[6n`) that a real terminal (or tmux) answers.
    struct Pty {
        child: std::process::Child,
        stdin: Arc<Mutex<std::process::ChildStdin>>,
        out: Arc<Mutex<Vec<u8>>>,
        reader: Option<std::thread::JoinHandle<()>>,
        /// the temp dir: in beskar's environment (`BESKAR_HOME`) and the fake tools' command lines
        marker: Option<String>,
    }

    impl Pty {
        fn start(d: &Path, extra_env: &[(&str, String)], label: &str) -> Pty {
            let (bin_dir, data) = (d.join("fakebin"), d.join("data"));
            let args = [SEED, "--scope", "192.0.2.10/32", "--loud", "--authorized", "--offline", "--no-osint", "--no-splash", "--label", label];
            let cmd = format!("/bin/stty cols 120 rows 40 2>/dev/null; exec {} {}", BIN, args.join(" "));
            let mut c = Command::new(SCRIPT);
            // no sudo on PATH: `ensure_root` must not re-exec this hunt as root
            c.args(["-q", "-f", "-e", "-c", &cmd, "/dev/null"])
                .env_clear()
                .env("PATH", format!("{}:/usr/sbin:/sbin", bin_dir.display()))
                .env("HOME", d.join("home"))
                .env("BESKAR_HOME", &data)
                .env("SHELL", "/bin/sh")
                .env("TERM", "xterm-256color")
                .env("COLORTERM", "truecolor");
            for (k, v) in extra_env {
                c.env(k, v);
            }
            let mut child = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("script runs");
            let out = Arc::new(Mutex::new(Vec::new()));
            let stdin = Arc::new(Mutex::new(child.stdin.take().unwrap()));
            let mut so = child.stdout.take().unwrap();
            let (o, si) = (out.clone(), stdin.clone());
            let reader = std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let mut scanned = 0usize;
                while let Ok(n) = so.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let mut all = o.lock().unwrap();
                    all.extend_from_slice(&buf[..n]);
                    while let Some(i) = find(&all[scanned..], b"\x1b[6n") {
                        scanned += i + 4;
                        let mut w = si.lock().unwrap();
                        let _ = w.write_all(b"\x1b[1;1R");
                        let _ = w.flush();
                    }
                }
            });
            let mut p = Pty { child, stdin, out, reader: Some(reader), marker: Some(d.display().to_string()) };
            // a loud hunt warns about nuclei and waits for the y/N before it takes the screen
            p.wait_for("the nuclei question", Duration::from_secs(20), |o| find(o, b"nuclei runs intrusive commands").is_some() && find(o, b"continue with nuclei?").is_some());
            assert!(find(&p.output(), ENTER_ALT).is_none(), "asked before the hunt starts");
            p.send(b"n\n");
            p
        }

        fn send(&mut self, bytes: &[u8]) {
            let mut w = self.stdin.lock().unwrap();
            let _ = w.write_all(bytes);
            let _ = w.flush();
        }

        fn output(&self) -> Vec<u8> {
            self.out.lock().unwrap().clone()
        }

        fn wait_for(&self, what: &str, limit: Duration, cond: impl Fn(&[u8]) -> bool) {
            let t0 = Instant::now();
            while !cond(&self.output()) {
                assert!(t0.elapsed() < limit, "timed out waiting for {}:\n{}", what, String::from_utf8_lossy(&self.output()));
                std::thread::sleep(Duration::from_millis(100));
            }
        }

        /// Wait for the exit; `keys` is sent every 2 s until then (a modal may be in the way).
        fn finish(mut self, keys: &[u8], limit: Duration) -> (Option<i32>, Vec<u8>) {
            let t0 = Instant::now();
            let mut last = None::<Instant>;
            loop {
                if let Some(st) = self.child.try_wait().unwrap() {
                    if let Some(r) = self.reader.take() {
                        let _ = r.join();
                    }
                    // the hunt ended by itself: the test's own survivor check judges what is left
                    self.marker = None;
                    return (st.code(), self.output());
                }
                if t0.elapsed() > limit {
                    let _ = self.child.kill();
                    panic!("the TUI hunt did not end within {:?}:\n{}", limit, String::from_utf8_lossy(&self.output()));
                }
                if !keys.is_empty() && last.is_none_or(|t| t.elapsed() > Duration::from_secs(2)) {
                    self.send(keys);
                    last = Some(Instant::now());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    /// A failed assertion must not leave the hunt running behind the test: beskar gets SIGTERM
    /// (it stops its lanes), then whatever still carries the temp dir gets SIGKILL.
    impl Drop for Pty {
        fn drop(&mut self) {
            let Some(dir) = self.marker.clone() else { return };
            let ours = || -> Vec<String> {
                let me = std::process::id().to_string();
                let mut v = Vec::new();
                for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
                    let pid = e.file_name().to_string_lossy().to_string();
                    if pid == me || !pid.chars().all(|c| c.is_ascii_digit()) {
                        continue;
                    }
                    let env = String::from_utf8_lossy(&std::fs::read(e.path().join("environ")).unwrap_or_default()).to_string();
                    let cmd = String::from_utf8_lossy(&std::fs::read(e.path().join("cmdline")).unwrap_or_default()).to_string();
                    if env.contains(&dir) || cmd.contains(&dir) {
                        v.push(pid);
                    }
                }
                v
            };
            for (sig, wait) in [("-TERM", 5), ("-KILL", 1)] {
                let left = ours();
                if left.is_empty() {
                    break;
                }
                for pid in &left {
                    let _ = Command::new("/bin/kill").args([sig, pid]).stderr(Stdio::null()).status();
                }
                std::thread::sleep(Duration::from_secs(wait));
            }
            if let Ok(None) = self.child.try_wait() {
                let _ = self.child.kill();
            }
            let _ = self.child.wait();
        }
    }

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).rposition(|w| w == needle)
    }

    /// The fakes, the data dir, and the daily heal marked as done (a test never installs).
    fn setup() -> Option<tempfile::TempDir> {
        if nix::unistd::geteuid().is_root() {
            eprintln!("skipped as root: the TUI e2e must never reach the real /etc/hosts");
            return None;
        }
        if !Path::new(SCRIPT).exists() {
            eprintln!("skipped: no {} (util-linux) for a pseudo-terminal", SCRIPT);
            return None;
        }
        if ["/usr/sbin/sudo", "/sbin/sudo"].iter().any(|p| Path::new(p).exists()) {
            eprintln!("skipped: sudo is on the test PATH, the hunt would re-exec as root");
            return None;
        }
        let d = tempfile::tempdir().unwrap();
        fakes(&d.path().join("fakebin"), &d.path().join("calls.log"));
        let data = d.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(d.path().join("home")).unwrap();
        Some(d)
    }

    fn engagement(d: &Path, label: &str) -> i64 {
        let db = rusqlite::Connection::open(d.join("data").join("beskar.db")).unwrap();
        db.query_row("SELECT id FROM engagements WHERE label=?1", [label], |r| r.get(0)).unwrap()
    }

    fn alive(pid_file: &Path) -> Option<String> {
        let pid = std::fs::read_to_string(pid_file).ok()?.trim().to_string();
        Path::new("/proc").join(&pid).exists().then_some(pid)
    }

    #[test]
    fn a_tui_hunt_takes_the_screen_finishes_and_q_leaves() {
        let Some(d) = setup() else { return };
        let pty = Pty::start(d.path(), &[], "t14b-tui");
        pty.wait_for("the alternate screen", Duration::from_secs(60), |o| find(o, ENTER_ALT).is_some());
        // the deck is drawn from live events: the panes and the discovery chain's lanes
        pty.wait_for("Layout A with lanes", Duration::from_secs(120), |o| {
            let t = String::from_utf8_lossy(o);
            t.contains("LANES") && t.contains("FINDINGS") && t.contains("APPROVALS")
        });
        let report = |d: &Path| -> Option<PathBuf> {
            let db = rusqlite::Connection::open(d.join("data").join("beskar.db")).ok()?;
            let eng: i64 = db.query_row("SELECT id FROM engagements WHERE label='t14b-tui'", [], |r| r.get(0)).ok()?;
            let p = d.join("data").join("loot").join(eng.to_string()).join("report.md");
            p.is_file().then_some(p)
        };
        let t0 = Instant::now();
        while report(d.path()).is_none() {
            assert!(t0.elapsed() < Duration::from_secs(240), "the hunt never wrote report.md:\n{}", String::from_utf8_lossy(&pty.output()));
            std::thread::sleep(Duration::from_millis(200));
        }
        // done: `q` closes the done dialog (or, if it is not up yet, the quit dialog's `q` finishes)
        let (code, out) = pty.finish(b"q", Duration::from_secs(90));
        let text = String::from_utf8_lossy(&out);
        assert!(matches!(code, Some(0)), "exit {:?}:\n{}", code, text);
        let (enter, leave) = (find(&out, ENTER_ALT).unwrap(), rfind(&out, LEAVE_ALT).expect("the alternate screen is left"));
        assert!(leave > enter);
        // the summary lands in the scrollback, after the TUI
        let summary = find(&out, b"SUMMARY").expect("a summary after the TUI");
        assert!(summary > leave, "{}", text);
        assert!(text.contains("dossier:") && text.contains("report.md"), "{}", text);
        let eng = engagement(d.path(), "t14b-tui");
        // the same discovery chain as the plain smoke test ran behind the TUI
        let db = rusqlite::Connection::open(d.path().join("data").join("beskar.db")).unwrap();
        for (port, by) in [(22, "nerva"), (2222, "nmap")] {
            let q = format!("SELECT COUNT(*) FROM facts WHERE engagement_id=?1 AND kind='service' AND identity LIKE '192.0.2.10|{}|%' AND attrs LIKE '%OpenSSH%'", port);
            let svc: i64 = db.query_row(&q, [eng], |r| r.get(0)).unwrap();
            assert_eq!(svc, 1, "the ssh service {} named on {} is stored once", by, port);
        }
        let ss: i64 = db.query_row("SELECT COUNT(*) FROM lane_runs WHERE engagement_id=?1 AND lane_id='searchsploit' AND state IN ('done','ready_for_wbird')", [eng], |r| r.get(0)).unwrap();
        assert!(ss >= 1, "searchsploit finished");
        drop(db);
        // the graph layout key is the engagement's (saved only after a drag, so maybe absent)
        let db = rusqlite::Connection::open(d.path().join("data").join("beskar.db")).unwrap();
        let other: i64 = db.query_row("SELECT COUNT(*) FROM meta WHERE key LIKE 'graph_layout:%' AND key != ?1", [format!("graph_layout:{}", eng)], |r| r.get(0)).unwrap();
        assert_eq!(other, 0);
        assert!(d.path().join("data").join("logs").join("tui.log").is_file(), "file-only tracing");
        let left = survivors(&d.path().display().to_string());
        assert!(left.is_empty(), "left behind: {:?}", left);
    }

    #[test]
    fn ctrl_c_twice_stops_a_hanging_hunt_and_no_process_survives() {
        let Some(d) = setup() else { return };
        std::fs::write(d.path().join("hang"), "").unwrap();
        let pid_file = d.path().join("hang.pid");
        let mut pty = Pty::start(d.path(), &[], "t14b-stop");
        pty.wait_for("the alternate screen", Duration::from_secs(60), |o| find(o, ENTER_ALT).is_some());
        let t0 = Instant::now();
        while alive(&pid_file).is_none() {
            assert!(t0.elapsed() < Duration::from_secs(120), "nmap never hung; calls:\n{}", std::fs::read_to_string(d.path().join("calls.log")).unwrap_or_default());
            std::thread::sleep(Duration::from_millis(200));
        }
        let hung = alive(&pid_file).unwrap();
        // the first Ctrl-C asks (raw mode: it is a key, not SIGINT); the second stops the hunt
        pty.send(b"\x03");
        std::thread::sleep(Duration::from_millis(500));
        let (code, out) = pty.finish(b"\x03", Duration::from_secs(90));
        let text = String::from_utf8_lossy(&out);
        assert_eq!(code, Some(4), "cancelled:\n{}", text);
        assert!(rfind(&out, LEAVE_ALT).is_some_and(|l| l > find(&out, ENTER_ALT).unwrap()), "the terminal is given back");
        assert!(text.contains("hunt cancelled"), "{}", text);
        assert_eq!(still_runs(&hung), None, "the hanging lane's process {} survived", hung);
        let left = survivors(&d.path().display().to_string());
        assert!(left.is_empty(), "left behind: {:?}", left);
        let eng = engagement(d.path(), "t14b-stop");
        assert!(d.path().join("data").join("loot").join(eng.to_string()).join("report.md").is_file(), "outputs are written on a stop");
    }

    #[test]
    fn a_panic_kills_every_process_group_and_gives_the_terminal_back() {
        let Some(d) = setup() else { return };
        std::fs::write(d.path().join("hang"), "").unwrap();
        let pid_file = d.path().join("hang.pid");
        let env = [("BESKAR_TEST_PANIC_AFTER_MS", "12000".to_string())];
        let pty = Pty::start(d.path(), &env, "t14b-panic");
        pty.wait_for("the alternate screen", Duration::from_secs(60), |o| find(o, ENTER_ALT).is_some());
        let (code, out) = pty.finish(b"", Duration::from_secs(90));
        let text = String::from_utf8_lossy(&out);
        assert_eq!(code, Some(101), "{}", text);
        let enter = find(&out, ENTER_ALT).unwrap();
        assert!(rfind(&out, LEAVE_ALT).is_some_and(|l| l > enter), "the panic hook restored the terminal:\n{}", text);
        assert!(text.contains("injected panic"), "{}", text);
        let pid = std::fs::read_to_string(&pid_file).expect("nmap was hanging when the panic came").trim().to_string();
        assert_eq!(still_runs(&pid), None, "the hanging lane's process {} survived the panic", pid);
        let left = survivors(&d.path().display().to_string());
        assert!(left.is_empty(), "left behind: {:?}", left);
    }
}
