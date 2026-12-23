//! `beskar update [--check] [--rollback]`: fast-forward self-update from the recorded checkout; the
//! work lives in `crate::update`. Run it as your own user: only the final copy into `/usr/local/bin`
//! asks for sudo, and started through sudo, git and cargo drop back to `SUDO_UID`.
use crate::update::{self, Auth, BuildOutput, RemoteKind, Step, UpdateError, UpdateInfo, Updater};
use crate::{sys, ui};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Update,
    Check,
    Rollback,
}

/// `Ok(None)` → print the help.
fn parse(args: &[String]) -> Result<Option<Mode>, String> {
    let mut mode = Mode::Update;
    for a in args {
        let next = match a.as_str() {
            "--check" => Mode::Check,
            "--rollback" => Mode::Rollback,
            "-h" | "--help" | "help" => return Ok(None),
            other => return Err(format!("`beskar update`: unknown argument {other:?}")),
        };
        if mode != Mode::Update && mode != next {
            return Err("`beskar update`: pick one of --check and --rollback".into());
        }
        mode = next;
    }
    Ok(Some(mode))
}

fn help() {
    println!("  {}", ui::gold("beskar update [--check | --rollback]"));
    println!("    (none)       pull, rebuild, install. the old binary stays as {}.prev", update::INSTALL_BIN);
    println!("    --check      anything new? installs nothing");
    println!("    --rollback   put the old binary back. run it again to undo");
    println!();
    println!("  run it as yourself, not root. local commits or a rewritten history stop it before anything changes.");
}

pub fn run(args: &[String]) -> i32 {
    let mode = match parse(args) {
        Ok(Some(m)) => m,
        Ok(None) => {
            help();
            return 0;
        }
        Err(e) => {
            ui::fail(&e);
            help();
            return 2;
        }
    };
    let up = match Updater::from_env() {
        Ok(u) => u.with_build_output(BuildOutput::Inherit),
        Err(e) => return report(&e, None),
    };
    if let Some(user) = up.run_as_user() {
        ui::meh(&format!("running as root: git and the build drop to {user}; only the final install uses root"));
    } else if sys::is_root() && mode != Mode::Rollback {
        ui::warn("running as root without SUDO_UID: git and cargo run as root too. Prefer `beskar update` as your own user.");
    }
    match mode {
        Mode::Check => check(&up),
        Mode::Update => match do_update(&up) {
            0 => update_tools(&up),
            code => code,
        },
        Mode::Rollback => do_rollback(&up),
    }
}

fn announce_remote(up: &Updater) {
    if let Ok(rec) = up.record() {
        if !update::is_official(&rec.remote) {
            ui::warn(&format!("install.toml points at {}, not the official {}", rec.remote, update::official_remote()));
        }
    }
}

fn print_changelog(info: &UpdateInfo) {
    for line in &info.changelog {
        println!("      {}", ui::dim(line));
    }
}

fn commits(n: usize) -> String {
    if n == 1 {
        "1 commit".into()
    } else {
        format!("{n} commits")
    }
}

fn check(up: &Updater) -> i32 {
    announce_remote(up);
    if let Ok(rec) = up.record() {
        ui::info(&format!("checking {} ({}), auth: {}", rec.remote, rec.branch, up.auth().label()));
    }
    match up.check() {
        Ok(None) => {
            let current = up.record().map(|r| update::short(&r.installed_commit).to_string()).unwrap_or_default();
            ui::win(&format!("up to date ({current})"));
            0
        }
        Ok(Some(info)) => {
            ui::win(&format!("update available: {} → {} ({})", update::short(&info.current), update::short(&info.latest), commits(info.changelog.len())));
            print_changelog(&info);
            ui::meh("run `beskar update` to install it");
            0
        }
        Err(e) => report(&e, Some(up)),
    }
}

fn do_update(up: &Updater) -> i32 {
    announce_remote(up);
    let mut on_step = |s: Step| match s {
        Step::Fetch { remote, branch, auth } => ui::info(&format!("fetching {remote} ({branch}), auth: {auth}")),
        Step::UpToDate { .. } => {}
        Step::Verify { commit } => ui::info(&format!("checking the signature on {}", update::short(&commit))),
        Step::FastForward { from, to } => ui::info(&format!("fast-forwarding the checkout {} → {}", update::short(&from), update::short(&to))),
        Step::Build { checkout } => ui::info(&format!("rebuilding in {} (takes a few minutes)", checkout.display())),
        Step::Install { bin, sudo } => ui::info(&format!("installing {}{}", bin.display(), if sudo { " (sudo, for this step only)" } else { "" })),
        Step::Record { path } => ui::meh(&format!("recording the new commit in {}", path.display())),
    };
    match up.update(&mut on_step) {
        Ok(info) if info.changelog.is_empty() && info.current == info.latest => {
            ui::win(&format!("already up to date ({})", update::short(&info.latest)));
            0
        }
        Ok(info) => {
            ui::win(&format!("updated {} → {} ({})", update::short(&info.current), update::short(&info.latest), commits(info.changelog.len())));
            print_changelog(&info);
            ui::meh(&format!("previous binary kept as {}; `beskar update --rollback` puts it back", update::prev_bin(up.bin()).display()));
            0
        }
        Err(e) => report(&e, Some(up)),
    }
}

/// The new build brings its tools along: it may call one the last build didn't.
fn update_tools(up: &Updater) -> i32 {
    match std::process::Command::new(up.bin()).args(["doctor", "--heal"]).status() {
        Ok(s) if s.success() => {}
        Ok(_) => ui::warn("not every tool could be updated; a hunt works around the ones that are missing"),
        Err(e) => ui::warn(&format!("could not start {} to update the tools: {}", up.bin().display(), e)),
    }
    0
}

fn do_rollback(up: &Updater) -> i32 {
    match up.rollback() {
        Ok(Some(commit)) => {
            ui::win(&format!("rolled back: {} is build {} again", up.bin().display(), update::short(&commit)));
            ui::meh("run it again to undo; `beskar update` reinstalls the latest");
            0
        }
        Ok(None) => {
            ui::win(&format!("rolled back {}", up.bin().display()));
            ui::meh("the previous build has no install record; install.toml was left as it was");
            0
        }
        Err(e) => report(&e, Some(up)),
    }
}

fn report(e: &UpdateError, up: Option<&Updater>) -> i32 {
    ui::fail(&e.to_string());
    match e {
        UpdateError::NotInstalled => ui::meh("install from a clone with ./install.sh (see the README); it records where beskar was built from"),
        UpdateError::NotFastForward => {
            ui::meh("nothing was changed. the checkout has commits the remote lacks, or the remote history was rewritten");
            ui::meh("if upstream really was rewritten: re-clone and run ./install.sh");
        }
        UpdateError::Unsigned => ui::meh("nothing was changed. update.require_signed is on in ~/.config/beskar/config.toml"),
        UpdateError::Failed(_) => {
            if let Some(up) = up {
                let github = up.record().is_ok_and(|r| update::classify_remote(&r.remote) == Ok(RemoteKind::GitHub));
                if github && *up.auth() == Auth::Anonymous {
                    ui::meh("no access to the repo? `gh auth login` or export GITHUB_TOKEN, then retry");
                }
            }
        }
        UpdateError::NotImplemented => {}
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn flags_parse() {
        assert_eq!(parse(&args(&[])), Ok(Some(Mode::Update)));
        assert_eq!(parse(&args(&["--check"])), Ok(Some(Mode::Check)));
        assert_eq!(parse(&args(&["--rollback"])), Ok(Some(Mode::Rollback)));
        assert_eq!(parse(&args(&["--check", "--check"])), Ok(Some(Mode::Check)));
        assert_eq!(parse(&args(&["--help"])), Ok(None));
        assert!(parse(&args(&["--check", "--rollback"])).is_err());
        assert!(parse(&args(&["--force"])).is_err());
    }

    #[test]
    fn commit_counts_read_naturally() {
        assert_eq!(commits(1), "1 commit");
        assert_eq!(commits(3), "3 commits");
    }
}
