//! Subcommand bodies. `main.rs` only dispatches here.
pub mod diff;
pub mod doctor;
pub mod engagements;
pub mod export;
pub mod history;
pub mod hosts;
pub mod hunt;
pub mod lanes;
pub mod lessons;
pub mod pane;
pub mod scope;
pub mod show;
pub mod teach;
pub mod update;

use crate::{store, tools};
#[cfg(unix)]
use crate::{bootstrap, sys, ui};

/// Re-exec the whole process under `sudo`, once, before any privileged work. SYN/UDP scans (CAP_NET_RAW)
/// and apt-get installs want root; asking here beats a silent downgrade to connect-scan or a later
/// `sudo -n` failure. No-op if already root, with no terminal to prompt on, or without `sudo`.
#[cfg(not(unix))]
pub fn ensure_root(_reason: &str, _extra_env: Option<(&str, String)>) {
    // sudo re-exec (std::os::unix::process::CommandExt::exec) is Unix-only; nothing to do elsewhere.
    // Dev-build-only fallback; the real target is Linux.
}

#[cfg(unix)]
pub fn ensure_root(reason: &str, extra_env: Option<(&str, String)>) {
    if sys::is_root() || !ui::is_tty() {
        return;
    }
    if bootstrap::which("sudo").is_none() {
        ui::warn(&format!("{} wants root and `sudo` isn't on this box — run beskar as root yourself, or install sudo.", reason));
        return;
    }
    ui::info(&format!("{} wants root (raw-socket scans, apt-get installs) — asking for sudo once, up front:", reason));
    // Pin these before privilege changes: sudo's env_reset resets $HOME to root's home and drops BESKAR_HOME,
    // which would move the fact store and the ~/.cargo/bin lookup away from the real user. `--preserve-env=`
    // needs sudoers policy support, so run `env HOME=... BESKAR_HOME=... <beskar>` as the elevated command.
    let home = std::env::var("HOME").unwrap_or_default();
    let data_dir = store::data_dir();
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            ui::fail(&format!("can't resolve my own executable path to re-exec as root: {}", e));
            return;
        }
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("sudo");
    cmd.arg("--preserve-env=PATH")
        .arg("env")
        .arg(format!("HOME={}", home))
        .arg(format!("BESKAR_HOME={}", data_dir.display()));
    // tmux panes need these after the re-exec too, or a root hunt never opens a pane. The TUI's terminal
    // detection needs the rest: without them a root hunt drops from truecolor to 256, loses SSH detection (the
    // frame-rate start) and ignores the calm triggers. The last three find the terminal's window.
    for key in ["TMUX", "TMUX_PANE", "COLORTERM", "NO_COLOR", "BESKAR_COLOR", "BESKAR_CALM", "SSH_CONNECTION", "SSH_TTY", "TERM_PROGRAM", "DISPLAY", "XAUTHORITY", "WINDOWID"] {
        if let Ok(v) = std::env::var(key) {
            cmd.arg(format!("{}={}", key, v));
        }
    }
    if let Some((k, v)) = extra_env {
        cmd.arg(format!("{}={}", k, v));
    }
    let err = cmd
        .arg(&exe)
        .args(&args)
        .exec(); // replaces this process on success; only returns on failure
    ui::fail(&format!("could not re-exec as root via sudo: {}", err));
    eprintln!("  run it yourself: sudo {} {}", exe.display(), args.join(" "));
    std::process::exit(1);
}

/// Through sudo, `$HOME` is root's, which has neither the user's hunts nor their tools: use theirs, and make
/// beskar's directories in it as theirs. Call it before any thread starts.
pub fn use_the_users_home() {
    let Ok(Some(me)) = tools::install_user() else { return };
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    if me.home.is_dir() && home.is_none_or(|h| h == std::path::Path::new("/root")) {
        std::env::set_var("HOME", &me.home);
    }
    for dir in [store::data_dir(), store::config_dir()] {
        if let Err(e) = tools::create_dirs(&dir, Some(&me)) {
            eprintln!("beskar: can't create {}: {}", dir.display(), e);
        }
    }
}

/// After a run through sudo, hand the fact store (and anything else under BESKAR_HOME) back to the real
/// user, so a later unprivileged `beskar show` or `wbird <db>` can still read and write it.
pub fn restore_ownership_if_elevated() {
    let Ok(Some(me)) = tools::install_user() else { return };
    let dir = store::data_dir();
    if dir.exists() {
        let _ = std::process::Command::new("chown").arg("-R").arg(format!("{}:{}", me.uid, me.gid)).arg(&dir).status();
    }
}

pub(crate) fn fmt_bytes(b: u64) -> String {
    let gib = b as f64 / (1024.0 * 1024.0 * 1024.0);
    if gib >= 1.0 {
        format!("{:.2} GB", gib)
    } else {
        format!("{:.1} MB", b as f64 / (1024.0 * 1024.0))
    }
}
