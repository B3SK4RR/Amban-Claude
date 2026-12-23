//! Getting tools onto the box: [`ensure_tool`] is the engine's path (catalog tools only, through the
//! install coordinator); [`Boot`] is `beskar doctor`'s interactive installer, which asks first and
//! never runs apt beside a hunt's install of the same tool.
use crate::install_coord::{InstallCoord, InstallError, InstallPlan, ToolGuard};
use crate::out::{Ask, AskKind, Kind, Out};
use crate::tools;
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Command;

pub fn which(bin: &str) -> Option<PathBuf> {
    tools::find(bin)
}

pub fn pkg_for(tool: &str) -> &str {
    match tools::def_for(tool) {
        Some(d) if !d.apt.is_empty() => d.apt,
        _ => match tool {
            "seclists" => "seclists",
            other => other,
        },
    }
}

/// A lane's tool, present (installed through the coordinator if missing) and guarded: hold the guard
/// while the lane runs, so heal never upgrades it underneath. Catalog tools only. `Err` ends the
/// lane `tool_unavailable`.
pub async fn ensure_tool(coord: &InstallCoord, tool: &str) -> Result<ToolGuard, InstallError> {
    let Some(d) = tools::def_for(tool) else {
        return Err(InstallError::NoRoute);
    };
    let guard = coord.use_tool(d.name).await;
    if coord.is_present(d.name).await {
        return Ok(guard);
    }
    // the install takes the write guard: never hold our own read guard while asking for it
    drop(guard);
    coord.install(d.name, InstallPlan::Tool).await?;
    let guard = coord.use_tool(d.name).await;
    if coord.is_present(d.name).await {
        Ok(guard)
    } else {
        Err(InstallError::Failed(format!("`{}` installed, but the locator still cannot find it", d.name)))
    }
}

pub struct Boot {
    pub yes: bool,
    declined: HashSet<String>,
    apt_updated: bool,
}

impl Boot {
    pub fn new(yes: bool) -> Boot {
        Boot { yes, declined: HashSet::new(), apt_updated: false }
    }

    /// Found anywhere on the box (PATH or not)? Otherwise offer to fetch it by whatever method works.
    pub fn ensure(&mut self, tool: &str, out: &Out) -> bool {
        if tools::find(tool).is_some() {
            return true;
        }
        if self.declined.contains(tool) || out.cancelled() {
            return false;
        }
        let why = match tools::misfit(tool) {
            Some((path, lacks)) => {
                let why = format!("{} doesn't take {}", path.display(), lacks.join(" "));
                out.log(Kind::Warn, 1, &why);
                why
            }
            None => {
                out.log(Kind::Warn, 1, &format!("`{}` isn't on this box. bro forgot the tool, kinda sus.", tool));
                format!("`{}` missing", tool)
            }
        };
        let methods = tools::methods_for(tool);
        // Ask before taking any lock, so a prompt never holds up another lane's install.
        if !methods.is_empty() && !self.yes {
            let plan = methods.iter().map(|m| m.label.clone()).collect::<Vec<_>>().join("  →  then  ");
            if !out.ask(Ask { kind: AskKind::Install, title: format!("fetch `{}`", tool), why: why.clone(), cmd: plan, risk: "safe".into() }) {
                tools::log_heal_attempt(tool, "-", "-", None, "declined", "");
                self.declined.insert(tool.to_string());
                out.log(Kind::Meh, 1, &format!("skipping `{}` for this run", tool));
                return false;
            }
        }
        let apt_updated = &mut self.apt_updated;
        let ok = InstallCoord::global().install_blocking(
            tool,
            || {
                tools::forget();
                tools::find(tool).is_some()
            },
            || tools::install(tool, &why, true, apt_updated, out),
        );
        if !ok {
            self.declined.insert(tool.to_string());
            out.log(Kind::Meh, 1, &format!("skipping `{}` for this run", tool));
        }
        ok
    }

    /// Plain apt package that isn't a binary (wordlists).
    pub fn install_pkg(&mut self, pkg: &str, reason: &str, out: &Out) -> bool {
        if self.declined.contains(pkg) || out.cancelled() {
            return false;
        }
        out.log(Kind::Warn, 1, reason);
        let go = self.yes
            || out.ask(Ask { kind: AskKind::Install, title: format!("fetch `{}` via apt-get", pkg), why: reason.to_string(), cmd: format!("apt-get install {}", pkg), risk: "safe".into() });
        if !go {
            self.declined.insert(pkg.to_string());
            return false;
        }
        let ok = InstallCoord::global().install_blocking(pkg, || false, || self.apt_install(pkg, out));
        if !ok {
            self.declined.insert(pkg.to_string());
        }
        ok
    }

    fn apt_install(&mut self, pkg: &str, out: &Out) -> bool {
        out.log(Kind::Info, 1, &format!("fetching `{}`...", pkg));
        out.run_start(&format!("apt-get install {}", pkg));
        let root = crate::sys::is_root();
        let mut ok = true;
        if !self.apt_updated {
            ok = self.apt(root, &["update"], out);
            self.apt_updated = true;
        }
        let ok = ok && self.apt(root, &["install", pkg], out);
        out.run_end();
        if ok {
            out.log(Kind::Win, 1, &format!("`{}` acquired. we are so back", pkg));
        } else {
            out.log(Kind::Fail, 1, &format!("apt could not install `{}` (wrong distro, no network, or sudo not cached)", pkg));
        }
        ok
    }

    fn apt(&self, root: bool, args: &[&str], out: &Out) -> bool {
        let mut c = if root {
            Command::new("apt-get")
        } else {
            let mut s = Command::new("sudo");
            s.args(["-n", "apt-get"]);
            s
        };
        c.env("DEBIAN_FRONTEND", "noninteractive").args(["-y", "-qq"]).args(args);
        c.stdin(std::process::Stdio::null());
        match c.output() {
            Ok(o) if o.status.success() => true,
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr);
                for l in err.lines().rev().take(3).collect::<Vec<_>>().into_iter().rev() {
                    out.log(Kind::Meh, 2, l);
                }
                false
            }
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install_coord::{InstallPolicy, Installer, TryUpdate};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    #[derive(Default)]
    struct Fake {
        present: parking_lot::Mutex<HashSet<String>>,
        installs: AtomicUsize,
        broken: bool,
    }

    impl Installer for Fake {
        fn present(&self, tool: &str) -> bool {
            self.present.lock().contains(tool)
        }
        fn install(&self, tool: &str, _how: InstallPlan, _policy: InstallPolicy) -> Result<(), InstallError> {
            self.installs.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(100));
            if !self.broken {
                self.present.lock().insert(tool.to_string());
            }
            Ok(())
        }
        fn update(&self, _tool: &str, _how: InstallPlan, _policy: InstallPolicy) -> Result<(), InstallError> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_lanes_missing_one_tool_install_it_once() {
        let fake = Arc::new(Fake::default());
        let coord = Arc::new(InstallCoord::with_installer(fake.clone()));
        let lanes: Vec<_> = (0..2)
            .map(|_| {
                let coord = coord.clone();
                tokio::spawn(async move { ensure_tool(&coord, "httpx").await.map(|_guard| ()) })
            })
            .collect();
        for l in lanes {
            assert_eq!(l.await.unwrap(), Ok(()));
        }
        assert_eq!(fake.installs.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_present_tool_is_guarded_without_an_install() {
        let fake = Arc::new(Fake::default());
        fake.present.lock().insert("netexec".into());
        let coord = InstallCoord::with_installer(fake.clone());
        let guard = ensure_tool(&coord, "nxc").await.unwrap();
        assert_eq!(coord.try_update("netexec", InstallPlan::Tool), TryUpdate::Busy, "the guard covers heal");
        drop(guard);
        assert_eq!(fake.installs.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn non_catalog_or_unfindable_tools_are_unavailable() {
        let fake = Arc::new(Fake { broken: true, ..Fake::default() });
        let coord = InstallCoord::with_installer(fake.clone());
        assert_eq!(ensure_tool(&coord, "gobuster").await.err(), Some(InstallError::NoRoute));
        assert_eq!(fake.installs.load(Ordering::SeqCst), 0);
        assert!(matches!(ensure_tool(&coord, "ffuf").await.err(), Some(InstallError::Failed(_))));
    }

    #[test]
    fn pkg_for_uses_the_catalog() {
        assert_eq!(pkg_for("dig"), "bind9-dnsutils");
        assert_eq!(pkg_for("seclists"), "seclists");
        assert_eq!(pkg_for("whatweb"), "whatweb");
    }
}
