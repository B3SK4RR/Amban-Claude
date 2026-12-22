//! The engagement step of a hunt: which known engagement the seed belongs to ([`pick`]), and reopening it
//! ([`open_again`]). The rule, the fingerprint check and the transaction live in
//! `engagement::{recall, probe, reopen}`; this is the part that asks and prints.
use super::Seed;
use crate::cli::HuntOpts;
use crate::engagement::recall::{self, ago, answer, choose, match_seed, prove, worth_probing, Candidate, Choice, Known, Print, Proof, SeedKey, Verdict};
use crate::engagement::reopen::{self, limits_of, Overview, Reopen};
use crate::engagement::{self, probe};
use crate::fact::StoreHandle;
use crate::lane::model::Mode;
use crate::sched::control::LockError;
use crate::scope::hosts::{HostsFile, Lookup, OperatorResolver, Owner};
use crate::scope::{self, org, ScopeFile, ScopeSources};
use crate::ui;
use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;

/// The engagement this hunt works in.
#[derive(Clone, Debug, PartialEq)]
pub enum Pick {
    /// `--resume`
    Resume(i64),
    /// `possible`: the engagements it may belong to, named in the notes
    New { possible: Vec<Candidate> },
    Reopen { id: i64, name: String, why: String },
}

impl Pick {
    /// Why the engagement cannot be used right now, in words that say what to do.
    pub fn refused(&self, e: LockError) -> String {
        match (self, &e) {
            (Pick::Reopen { name, why, .. }, LockError::Busy { .. }) => {
                format!("this target belongs to engagement {} ({}), and another hunt is running in it. wait until that one ends, or start a separate engagement with --new", name, why)
            }
            _ => e.to_string(),
        }
    }
}

impl Seed {
    pub(super) fn key(&self) -> SeedKey {
        SeedKey { ip: self.ip, name: self.name.clone() }
    }
}

/// Where the known engagements are: the store, and the scope files next to the config.
pub struct Archive {
    pub store: StoreHandle,
    pub config_dir: PathBuf,
}

/// Every engagement with its assets.
async fn known(a: &Archive) -> Result<Vec<Known>, String> {
    let dir = a.config_dir.clone();
    a.store
        .read(move |c| {
            recall::load(c, |id| {
                // a broken scope file is reported when its engagement is opened, not here
                let f = ScopeFile::load(&ScopeSources::engagement_file(&dir, id)).ok().flatten()?;
                f.to_config().ok()
            })
        })
        .await
        .map_err(|e| e.to_string())
}

/// Find the engagement the seed belongs to. `check` reads the target's fingerprints (called at most
/// once, and only when a reused address has something recorded to compare with); `ask` puts one
/// question to the operator (`None`: nobody answered).
pub async fn pick<F, Fut>(archive: &Archive, o: &HuntOpts, seed: &SeedKey, mode: Mode, interactive: bool, check: F, mut ask: impl FnMut(&str) -> Option<String>) -> Result<Pick, String>
where
    F: FnOnce(Vec<probe::Check>, Vec<Known>) -> Fut,
    Fut: Future<Output = Vec<Print>>,
{
    if o.new {
        return Ok(Pick::New { possible: Vec::new() });
    }
    let known = known(archive).await?;
    let what = seed.name.clone().unwrap_or_else(|| seed.ip.to_string());
    if let Some(sel) = &o.engagement {
        let sel = sel.clone();
        let id = archive.store.read(move |c| Ok(engagement::resolve(c, &sel))).await.map_err(|e| e.to_string())??;
        let k = known.iter().find(|k| k.id == id).ok_or_else(|| format!("no engagement #{}", id))?;
        let why = match match_seed(seed, &k.assets) {
            Verdict::Automatic(w) | Verdict::NeedsFingerprint(w) => format!("chosen with --engagement; {}", w),
            Verdict::NoMatch(w) => {
                ui::warn(&format!("{}: {}. you put it there with --engagement", k.name(), w));
                format!("chosen with --engagement; {}", w)
            }
        };
        return Ok(Pick::Reopen { id, name: k.name(), why });
    }

    let mut cands: Vec<Candidate> = known
        .iter()
        .map(|k| Candidate { id: k.id, name: k.name(), last_seen: k.last_seen, verdict: match_seed(seed, &k.assets), proof: Proof::Unknown(String::new()) })
        .filter(|c| !matches!(c.verdict, Verdict::NoMatch(_)))
        .collect();
    // a fingerprint is needed only when no engagement is certain without one
    let probed: Vec<Known> = known.iter().filter(|k| cands.iter().any(|c| c.id == k.id && worth_probing(seed, &c.verdict, &k.assets))).cloned().collect();
    if !probed.is_empty() && !cands.iter().any(|c| matches!(c.verdict, Verdict::Automatic(_))) {
        let plan = probe::plan(seed.ip, &probed.iter().map(|k| &k.assets).collect::<Vec<_>>(), mode);
        let skipped = match (&o.proxy, plan.is_empty()) {
            _ if off_limits(archive, o, seed, probed[0].id)? => Some("the address is excluded, so nothing connects to it"),
            // the check cannot go through a proxy, and going around it would show the operator's address
            (Some(_), _) => Some("the fingerprint check does not go through --proxy, so it was skipped"),
            (None, true) => Some("nothing recorded there can be checked"),
            (None, false) => None,
        };
        let seen = match skipped {
            Some(_) => Vec::new(),
            None => {
                ui::info(&format!("{} may be a known target: comparing its fingerprint ({})", what, probe::describe(&plan)));
                check(plan, probed.clone()).await
            }
        };
        for c in &mut cands {
            if let Some(k) = probed.iter().find(|k| k.id == c.id) {
                c.proof = match skipped {
                    Some(w) => Proof::Unknown(w.into()),
                    None => prove(seed, &k.assets, &seen),
                };
            }
        }
    }

    match choose(cands, interactive) {
        Choice::New { possible } => Ok(Pick::New { possible }),
        Choice::Reopen { pick, also } => {
            if !also.is_empty() {
                ui::info(&format!("it also matches {}: the most recent one is used (choose with --engagement <id>)", names(&also)));
            }
            Ok(Pick::Reopen { id: pick.id, why: pick.why(), name: pick.name })
        }
        Choice::Ask { options, default } => {
            let sure = default.is_some();
            ui::warn(&format!("{} {} {}:", what, if sure { "belongs to" } else { "may belong to" }, if options.len() == 1 { "a known engagement".to_string() } else { format!("{} known engagements", options.len()) }));
            for c in &options {
                println!("      {}  {}", ui::bold(&c.name), ui::dim(&format!("last seen {}", ago(c.last_seen, ui::now()))));
                println!("        {}", c.why());
            }
            let question = match (options.len(), default) {
                (1, _) => format!("open {} again? [y], or [n]ew engagement (default):", options[0].name),
                (_, Some(d)) => format!("which one? its number (default #{}), or [n]ew:", d),
                (_, None) => "which one? its number, or [n]ew (default):".to_string(),
            };
            for _ in 0..3 {
                let Some(text) = ask(&question) else { break };
                match answer(&text, &options, default) {
                    Ok(Some(id)) => {
                        let c = options.iter().find(|c| c.id == id).ok_or("no such engagement")?;
                        return Ok(Pick::Reopen { id, name: c.name.clone(), why: format!("you chose it; {}", c.why()) });
                    }
                    Ok(None) => return Ok(Pick::New { possible: if sure { Vec::new() } else { options } }),
                    Err(e) => ui::warn(&e),
                }
            }
            Err("no engagement chosen: use --engagement <id> or --new".into())
        }
    }
}

/// Did the operator rule the seed out for this run (`--exclude`, `--scope-file`, `scope.toml`)? An
/// exclusion always wins, also over the fingerprint check: that one connects before the scope
/// engine exists. What an engagement itself excludes is no match already (`match_seed`).
fn off_limits(archive: &Archive, o: &HuntOpts, seed: &SeedKey, eng: i64) -> Result<bool, String> {
    let sources = ScopeSources { cli: scope::ScopeConfig::from_cli(&o.scope, &o.exclude)?, scope_file: o.scope_file.clone(), config_dir: archive.config_dir.clone(), eng };
    let cfg = sources.effective(None)?;
    let ip = seed.ip.to_canonical();
    Ok(cfg.exclude.iter().any(|e| e.contains_ip(ip) || seed.name.as_deref().is_some_and(|n| e.covers_name(n))) || cfg.operator_nets.iter().any(|n| n.contains(&ip)))
}

fn names(c: &[Candidate]) -> String {
    c.iter().map(|c| c.name.clone()).collect::<Vec<_>>().join(", ")
}

/// `possible match #7 acme: <why>`, kept with the new engagement for its report.
pub async fn note_possible(store: &StoreHandle, eng: i64, possible: &[Candidate]) -> Result<Vec<String>, String> {
    let lines: Vec<String> = possible.iter().map(|c| format!("possible match {}: {}", c.name, c.why())).collect();
    if !lines.is_empty() {
        let (key, json) = (recall::possible_key(eng), serde_json::to_string(&lines).map_err(|e| e.to_string())?);
        store
            .write(move |c| Ok(c.execute("INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", rusqlite::params![key, json])?))
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(lines)
}

/// Reopen the engagement of `sources`: its data comes back, its permissions do not. The lock is
/// held. Afterwards the stored scope snapshot holds only the limits of the old scope, and the
/// caller builds this run's scope from it as `--resume` does.
pub async fn open_again(store: &StoreHandle, sources: &ScopeSources, seed: &SeedKey, label: Option<&str>, why: &str) -> Result<Overview, String> {
    let eng = sources.eng;
    let path = ScopeSources::engagement_file(&sources.config_dir, eng);
    let file = ScopeFile::load(&path)?;
    let extra = file.as_ref().map(ScopeFile::to_config).transpose()?;
    // loaded again now that nobody else can change it
    let k = store.read(move |c| recall::load_one(c, eng, extra.as_ref())).await.map_err(|e| e.to_string())?;
    let old = scope::load_snapshot(store, eng).await.map_err(|e| e.to_string())?;
    let limits = limits_of(old.as_ref());

    let now = ui::now();
    let kept = reopen::set_aside_scope_file(&sources.config_dir, eng, now)?;
    let undo = || {
        if let Some(b) = &kept {
            let _ = std::fs::copy(b, &path);
        }
    };
    let cfg = sources.effective(Some(&limits)).inspect_err(|_| undo())?;
    if let Some(e) = cfg.exclude.iter().find(|e| e.contains_ip(seed.ip) || seed.name.as_deref().is_some_and(|n| e.covers_name(n))) {
        undo();
        return Err(format!("{} is excluded in engagement {} ({}), so nothing would run. nothing was changed; --new starts one without that exclusion", seed.name.clone().unwrap_or_else(|| seed.ip.to_string()), k.name(), e));
    }
    let mut old_scope: Vec<String> = Vec::new();
    for e in old.iter().flat_map(|o| &o.entries).chain(file.iter().filter_map(|f| f.to_config().ok()).flat_map(|c| c.entries).collect::<Vec<_>>().iter()) {
        if !cfg.entries.contains(e) && !old_scope.contains(&e.to_string()) {
            old_scope.push(e.to_string());
        }
    }

    let r = Reopen { now, seed: seed.clone(), scope: cfg, assets: k.assets, why: why.to_string() };
    let label = label.map(str::trim).filter(|l| !l.is_empty()).map(str::to_string);
    let (set, snapshot) = (label.clone(), serde_json::to_string(&limits).map_err(|e| e.to_string())?);
    let mut over = store
        .write(move |c| {
            c.execute("UPDATE engagements SET label=?2 WHERE id=?1 AND ?2 IS NOT NULL AND TRIM(COALESCE(label,''))=''", rusqlite::params![eng, set])?;
            c.execute("INSERT INTO scope_config(engagement_id, config_json) VALUES(?1, ?2) ON CONFLICT(engagement_id) DO UPDATE SET config_json=excluded.config_json", rusqlite::params![eng, snapshot])?;
            reopen::reopen(c, eng, &r)
        })
        .await
        .map_err(|e| {
            undo();
            reopen::failed(eng, &e)
        })?;
    over.old_scope = old_scope;
    if let Some(l) = label.filter(|l| over.label.as_deref() != Some(l)) {
        ui::info(&format!("--label {} is not used: {} keeps its name (--new starts one with that label)", l, over.name()));
    }
    if let Some(b) = &kept {
        ui::info(&format!("its old scope file is kept as {}", b.display()));
    }
    Ok(over)
}

/// The reopening in plain output (also above the TUI, which shows it as a toast and in its log).
pub fn print_overview(o: &Overview) {
    ui::win(&format!("engagement {} reopened", ui::bold(&o.name())));
    for (k, v) in o.lines() {
        println!("      {} {}", ui::dim(&format!("{:<10}", k)), v);
    }
}

/// The engagement whose `/etc/hosts` block gave `name` this address, when no line of the operator
/// says the same.
fn from_own_hosts_line(f: &HostsFile, name: &str, ip: IpAddr) -> Option<i64> {
    let owners: Vec<Owner> = f.owners(name).into_iter().filter(|(i, _)| i.to_canonical() == ip.to_canonical()).map(|(_, o)| o).collect();
    if owners.iter().any(|o| matches!(o, Owner::Manual)) {
        return None;
    }
    owners.into_iter().find_map(|o| match o {
        Owner::Block(k) => Some(k.eng),
        _ => None,
    })
}

/// A hostname seed that got its address from a line an earlier hunt wrote: old data, not an answer.
/// Public names are looked up again without the hosts file; otherwise the operator confirms the
/// address, or passes it with `--ip`. Returns the address to use.
pub async fn current_address(hosts: &HostsFile, name: &str, ip: IpAddr, dns: &dyn OperatorResolver, tty: bool, mut ask: impl FnMut(&str) -> Option<String>) -> Result<IpAddr, String> {
    let Some(eng) = from_own_hosts_line(hosts, name, ip) else { return Ok(ip) };
    if org::is_public_name(name) {
        if let Lookup::Addrs(v) = dns.lookup(name).await {
            if let Some(a) = v.iter().find(|a| a.is_ipv4()).or(v.first()) {
                return Ok(a.to_canonical());
            }
        }
    }
    let from = format!("{} is {} only by the /etc/hosts line of engagement #{}", name, ip, eng);
    if tty {
        let a = ask(&format!("{}. still right? [y], or its address now:", from)).unwrap_or_default();
        return match a.to_ascii_lowercase().as_str() {
            "y" | "yes" => Ok(ip),
            other => other.parse::<IpAddr>().map(|a| a.to_canonical()).map_err(|_| format!("{}: run again with --ip <addr>", from)),
        };
    }
    Err(format!("{}, which may be old: pass its address with --ip <addr>", from))
}

/// After a new engagement's hunt: another one with the same organisation, now that its name is
/// known. A note, not a match: before the hunt nobody could know.
pub async fn same_org_note(archive: &Archive, eng: i64) -> Option<String> {
    let mut all = known(archive).await.ok()?;
    let at = all.iter().position(|k| k.id == eng)?;
    let mine = all.remove(at);
    let hits = recall::same_org(&mine.assets, &all);
    let (k, org) = hits.iter().max_by_key(|(k, _)| k.last_seen)?;
    Some(format!("engagement {} is about the same organisation ({}). to keep them together, hunt with --engagement {}", k.name(), org, k.id))
}

#[cfg(test)]
mod tests;
