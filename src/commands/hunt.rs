//! `beskar <target>` / `beskar hunt <target>`: the hunt. Flags, sudo, store open, pre-hunt questions,
//! engagement choice, scope, supervisor, then the TUI (terminals, not `--plain`/`--unattended`) or the
//! plain sink. Exit code: 0 done, 3 approvals pending with nobody to answer, 4 cancelled, 5 budget.
use super::{ensure_root, fmt_bytes, teach};
use crate::cli::{self, ColorChoice, HuntOpts};
use crate::event::plain::PlainSink;
use crate::event::tui::TuiSink;
use crate::event::{DoneInfo, DoneStatus, EngineCmd, EngineEvent, EventSink, OutputRing, RingHub, CMD_CHANNEL, EVENT_CHANNEL};
use crate::exec::procs::ProcRegistry;
use crate::fact::model::{Confidence, Fact, FactRecord, Host, Hostname, HostnameSource, Provenance, Resolution, ResolveVia, ScopeStatus, ShareAccess, Url, UrlKind, WebRoot};
use crate::fact::store::{FactQuery, StoredFact};
use crate::fact::{validate, StoreHandle};
use crate::lane::loader;
use crate::lane::model::Mode;
use crate::output::ReportFinisher;
use crate::panes::{PaneOpts, Panes};
use crate::sched::control::EngagementLock;
use crate::sched::finisher::Finisher;
use crate::sched::profile::Permits;
use crate::sched::{Admission, Budgets, ScopeReload, Supervisor, SupervisorDeps, SupervisorOpts};
use crate::scope::denylist::Denylist;
use crate::scope::hosts::{self as hostsfile, BlockKey, HostsConfig, HostsHandle, HostsOptions};
use crate::scope::{self, OperatorEnv, OrgIdentity, ScopeConfig, ScopeEngine, ScopeSources};
use crate::store;
use crate::tui::app::TuiOpts;
use crate::tui::caps::{CalmFrom, CapsOpts, ColorTier, Detection};
use crate::tui::graph::{chase_model, netmap_hosts, FactRow, LaneRunRow as GraphRunRow, SavedLayout};
use crate::tui::theme::ThemeName;
use crate::tui::{Feed, LayoutLink, TuiIo};
use crate::{engagement, ui};
use recall::Pick;
use std::io::{BufRead, IsTerminal, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

mod recall;

/// Exit codes of the new hunt path (also in `beskar --help`).
pub const EXIT_DONE: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
/// approvals are pending and nobody can answer them (`--unattended`, or no terminal)
pub const EXIT_WAITING: i32 = 3;
pub const EXIT_CANCELLED: i32 = 4;
pub const EXIT_BUDGET: i32 = 5;

/// How long the seed's system lookup and the online probe may take.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

pub fn run(args: &[String]) -> i32 {
    let o = match cli::parse_hunt(args) {
        Ok(o) => o,
        Err(e) => {
            ui::fail(&e);
            eprintln!("  try: beskar --help");
            return EXIT_USAGE;
        }
    };
    if o.help {
        cli::help();
        return EXIT_DONE;
    }
    match hunt(o) {
        Ok(code) => code,
        Err(e) => {
            ui::fail(&e);
            EXIT_ERROR
        }
    }
}

// Seeding

/// What the operator typed, resolved to the seed's IP.
#[derive(Clone, Debug, PartialEq)]
pub struct Seed {
    /// the host part (an IP or a canonical hostname)
    pub host: String,
    pub ip: IpAddr,
    /// `Some` for a hostname seed
    pub name: Option<String>,
    /// how the name got its IP (`SystemDns`, or `Operator` for `--ip` / the pre-hunt question)
    pub via: ResolveVia,
    /// `Some((base_url, path_url))` for a URL seed: the web root, and the URL when it has a path
    pub web: Option<(String, Option<String>)>,
}

/// An IP seeds `Host`; a hostname seeds `Hostname{Operator}`, its `Resolution` and the `Host` (the
/// derivations add the `Domain`); a URL adds its `WebRoot` and, with a path, the `Url`.
pub fn seed_facts(seed: &Seed, now: i64) -> Result<Vec<FactRecord>, String> {
    let rec = |fact: Fact| FactRecord {
        fact,
        prov: Provenance { lane_id: String::new(), parser: "operator".into(), tool: String::new(), run_id: None, evidence: "seed".into(), ts: now },
        confidence: Confidence::Observed,
        depth: 0,
        scope: ScopeStatus::PendingApproval,
    };
    let mut v = vec![rec(Fact::Host(Host { ip: seed.ip, provider: None, cdn: false }))];
    if let Some(name) = &seed.name {
        v.push(rec(Fact::Hostname(Hostname { fqdn: name.clone(), via: [HostnameSource::Operator].into_iter().collect() })));
        v.push(rec(Fact::Resolution(Resolution { name: name.clone(), ip: seed.ip, via: seed.via })));
    }
    if let Some((base, path)) = &seed.web {
        let u = url::Url::parse(base).map_err(|e| format!("seed URL {}: {}", base, e))?;
        let port = u.port_or_known_default().ok_or_else(|| format!("seed URL {} has no port", base))?;
        v.push(rec(Fact::WebRoot(WebRoot {
            base_url: base.clone(),
            ip: seed.ip,
            port,
            hostname: seed.name.clone(),
            status: None,
            title: None,
            page: None, redirect_target: None,
            reach: Default::default(),
        })));
        if let Some(p) = path {
            v.push(rec(Fact::Url(Url { url: p.clone(), status: None, kind: UrlKind::Page })));
        }
    }
    Ok(v)
}

/// The web part of a URL target: the canonical base URL, and the full URL when it has a path.
fn web_of(input: &str, host: &str, port: Option<u16>) -> Result<Option<(String, Option<String>)>, String> {
    let Some((scheme, _)) = input.trim().split_once("://") else { return Ok(None) };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Ok(None);
    }
    let host_url = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(a)) => format!("[{}]", a),
        _ => host.to_string(),
    };
    let port = port.unwrap_or(if scheme == "https" { 443 } else { 80 });
    let base = validate::base_url(&format!("{}://{}:{}", scheme, host_url, port)).map_err(|e| format!("seed URL: {}", e.reason))?;
    let path = match url::Url::parse(input.trim()) {
        Ok(u) if !matches!(u.path(), "" | "/") || u.query().is_some() => Some(validate::url(input.trim()).map_err(|e| format!("seed URL: {}", e.reason))?),
        _ => None,
    };
    Ok(Some((base, path)))
}

/// System resolution of a hostname seed, bounded so a dead resolver can't hold the hunt.
fn system_lookup(name: &str) -> Option<IpAddr> {
    let (tx, rx) = std::sync::mpsc::channel();
    let n = name.to_string();
    std::thread::spawn(move || {
        let r = (n.as_str(), 0u16).to_socket_addrs().ok().and_then(|mut it| {
            let all: Vec<SocketAddr> = it.by_ref().collect();
            all.iter().find(|a| a.is_ipv4()).or(all.first()).map(|a| a.ip())
        });
        let _ = tx.send(r);
    });
    rx.recv_timeout(LOOKUP_TIMEOUT).ok().flatten()
}

/// Online availability: one TCP connect to the `online-probe` endpoint, nothing sent.
fn online_probe() -> bool {
    let Some(ep) = crate::net::endpoints::ENDPOINTS.iter().find(|e| e.id == "online-probe") else { return false };
    let Ok(u) = url::Url::parse(ep.url) else { return false };
    let (Some(host), Some(port)) = (u.host_str().map(str::to_string), u.port_or_known_default()) else { return false };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ok = (host.as_str(), port).to_socket_addrs().ok().and_then(|mut it| it.next()).is_some_and(|a| TcpStream::connect_timeout(&a, PROBE_TIMEOUT).is_ok());
        let _ = tx.send(ok);
    });
    rx.recv_timeout(PROBE_TIMEOUT + LOOKUP_TIMEOUT).unwrap_or(false)
}

/// One line from stdin after a prompt (the pre-hunt questions in plain mode).
fn prompt(question: &str) -> Option<String> {
    print!("  {} {} ", ui::gold("?"), question);
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim().to_string()),
    }
}

/// The nuclei warning and its y/N: no template is left out, so the operator hears what they can do and
/// decides. Loud only; stealth has no nuclei scan.
fn nuclei_confirmed(mode: Mode, flag: bool, interactive: bool, ask: impl FnOnce(&str) -> bool) -> bool {
    if mode != Mode::Loud {
        return false;
    }
    ui::warn("nuclei runs intrusive commands: some templates fuzz, upload files, create users or can crash a service on the target.");
    if flag {
        return true;
    }
    if !interactive {
        ui::info("nobody here to say yes, so the nuclei scan is skipped. pass --nuclei to run it.");
        return false;
    }
    let yes = ask("continue with nuclei? (n hunts without it)");
    if !yes {
        ui::info("hunting without the nuclei scan. --resume asks again.");
    }
    yes
}

/// Resolve the target to a seed: an IP as is; a hostname through the system resolver, then
/// `--ip`, then (on a terminal) one question.
fn resolve_seed(input: &str, ip_flag: Option<IpAddr>, interactive: bool) -> Result<Seed, String> {
    let t = crate::target::parse(input)?;
    let (host, name) = match t.host.parse::<IpAddr>() {
        Ok(ip) => (ip.to_canonical().to_string(), None),
        Err(_) => {
            let n = scope::org::canonical_name(&t.host).ok_or_else(|| format!("`{}` is not a valid hostname", t.host))?;
            (n.clone(), Some(n))
        }
    };
    let (ip, via) = match (&name, ip_flag) {
        (None, _) => (host.parse::<IpAddr>().map_err(|e| e.to_string())?, ResolveVia::Operator),
        (Some(_), Some(ip)) => (ip, ResolveVia::Operator),
        (Some(n), None) => match system_lookup(n) {
            Some(ip) => (ip, ResolveVia::SystemDns),
            None if interactive => {
                let a = prompt(&format!("`{}` does not resolve here. its IP?", n)).unwrap_or_default();
                (a.parse::<IpAddr>().map_err(|_| format!("`{}` is not an IP address; run again with --ip <addr>", a))?, ResolveVia::Operator)
            }
            None => return Err(format!("`{}` does not resolve here: pass its IP with --ip <addr>", n)),
        },
    };
    let ip = ip.to_canonical();
    if let Some(n) = &name {
        // `/etc/hosts` lines are formatted only from validated parts
        validate::hostname(n, true).map_err(|e| format!("`{}`: {}", n, e.reason))?;
    }
    let web = web_of(input, &host, t.hint_port)?;
    Ok(Seed { host, ip, name, via, web })
}

// The engagement

/// The seed `--resume` uses when no target is given: the first authorized target row.
async fn resumed_target(store: &StoreHandle, eng: i64) -> Result<Option<String>, String> {
    store
        .read(move |c| {
            use rusqlite::OptionalExtension;
            Ok(c.query_row("SELECT host FROM targets WHERE engagement_id=?1 AND authorized_at IS NOT NULL ORDER BY id LIMIT 1", [eng], |r| r.get::<_, String>(0)).optional()?)
        })
        .await
        .map_err(|e| e.to_string())
}

/// Was this host authorized in this engagement before (a target row, or an in-scope host fact)?
async fn authorized_before(store: &StoreHandle, eng: i64, hosts: Vec<String>) -> bool {
    store
        .read(move |c| {
            for h in &hosts {
                let n: i64 = c.query_row(
                    "SELECT (SELECT COUNT(*) FROM targets WHERE engagement_id=?1 AND host=?2 AND authorized_at IS NOT NULL) + \
                     (SELECT COUNT(*) FROM facts WHERE engagement_id=?1 AND kind='host' AND identity=?2 AND scope='in_scope')",
                    rusqlite::params![eng, h],
                    |r| r.get(0),
                )?;
                if n > 0 {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await
        .unwrap_or(false)
}

/// Record the operator's authorization for the seed (the typed host first, then its IP), and
/// touch the engagement.
async fn record_target(store: &StoreHandle, eng: i64, hosts: Vec<String>, force: bool) -> Result<(), String> {
    let now = ui::now();
    store
        .write(move |c| {
            for h in &hosts {
                c.execute(
                    "INSERT INTO targets(engagement_id, host, first_seen, last_seen, authorized_at, scope_evidence) VALUES(?1, ?2, ?3, ?3, ?3, 'operator') \
                     ON CONFLICT(engagement_id, host) DO UPDATE SET last_seen=excluded.last_seen, authorized_at=COALESCE(targets.authorized_at, excluded.authorized_at), \
                     scope_evidence=CASE WHEN targets.scope_evidence LIKE 'authorized before,%' THEN excluded.scope_evidence ELSE targets.scope_evidence END",
                    rusqlite::params![eng, h, now],
                )?;
            }
            c.execute("UPDATE engagements SET last_touched=?2 WHERE id=?1", rusqlite::params![eng, now])?;
            if force {
                // --force: everything may run again; the supervisor's memory-skip is off too
                c.execute("UPDATE engagements SET force_gen=force_gen+1 WHERE id=?1", [eng])?;
            }
            Ok(())
        })
        .await
        .map_err(|e| e.to_string())
}

// The hunt

/// Does this hunt get the TUI? Not with `--plain`, not `--unattended` (nobody would answer its
/// approvals), and only with a terminal on stdin and stdout; otherwise it runs plain.
pub fn wants_tui(plain: bool, unattended: bool, terminal: bool) -> bool {
    !plain && !unattended && terminal
}

fn hunt(o: HuntOpts) -> Result<i32, String> {
    ensure_root(&format!("hunting {}", if o.target.is_empty() { "the resumed engagement" } else { &o.target }), None);
    // pre-hunt questions need a terminal on stdin; approvals during the hunt also need `--unattended` off
    let tty = std::io::stdin().is_terminal();
    let tui = wants_tui(o.plain, o.unattended, crate::tui::terminal::available());
    // the TUI has its own boot sequence (`--no-splash` skips that one too)
    if !o.no_splash && !tui {
        ui::banner();
    }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().thread_name("beskar-hunt").build().map_err(|e| format!("cannot start the async runtime: {}", e))?;
    let res = rt.block_on(hunt_async(o, tty, tui));
    // a detached self-heal pass may still be on a blocking thread: the hunt never waits for it
    rt.shutdown_timeout(Duration::from_secs(3));
    res
}

async fn hunt_async(o: HuntOpts, tty: bool, tui: bool) -> Result<i32, String> {
    let interactive = tty && !o.unattended;
    let data_dir = store::data_dir();
    let db = StoreHandle::default_path();
    let store = StoreHandle::open(&db).map_err(|e| format!("cannot open {}: {}", db.display(), e))?;
    // a cutover that could not run (a pre-v2 beskar.db this user cannot read, a hunt of an older beskar still
    // running) does not stop the hunt: it goes on in beskar-v2.db
    if let Ok(Some(e)) = store.read(engagement::legacy_copy_error).await {
        ui::warn(&format!("{}; the hunt goes on in {}", e, store.path().display()));
    }

    // --- the engagement and its seed ---
    let resumed = match &o.resume {
        Some(sel) => {
            let sel = sel.clone();
            Some(store.read(move |c| Ok(engagement::resolve(c, &sel))).await.map_err(|e| e.to_string())??)
        }
        None => None,
    };
    let target = match (o.target.is_empty(), resumed) {
        (false, _) => o.target.clone(),
        (true, Some(eng)) => resumed_target(&store, eng).await?.ok_or_else(|| format!("engagement #{} has no target on record: give the target too", eng))?,
        (true, None) => return Err("no target given".into()),
    };
    if let Some(sel) = o.engagement.clone() {
        // a typo must not cost the operator the questions below
        store.read(move |c| Ok(engagement::resolve(c, &sel))).await.map_err(|e| e.to_string())??;
    }
    let mut seed = tokio::task::block_in_place(|| resolve_seed(&target, o.ip, tty))?;
    if let (Some(name), ResolveVia::SystemDns, None) = (&seed.name, seed.via, resumed) {
        if let Ok(file) = hostsfile::read_file(&HostsConfig::system().hosts_path) {
            let dns = hostsfile::SystemResolver::new(LOOKUP_TIMEOUT);
            seed.ip = recall::current_address(&file, name, seed.ip, &dns, tty, |q| tokio::task::block_in_place(|| prompt(q))).await?;
        }
    }
    let seed = seed;
    let mut hosts_rec = vec![seed.host.clone()];
    if seed.name.is_some() {
        hosts_rec.push(seed.ip.to_string());
    }

    // pre-hunt questions: authorization, profile
    let already = match resumed {
        Some(eng) => authorized_before(&store, eng, hosts_rec.clone()).await,
        None => false,
    };
    if !already && !o.authorized {
        // asked whenever a terminal is there, `--unattended` or not: it is not an approval
        if !tty {
            return Err(format!("{} has no authorization on record: pass --authorized (only hunt what you may test)", seed.host));
        }
        ui::warn(&format!("target {} has no authorization on record.", ui::bold(&seed.host)));
        ui::info("the creed: only hunt what you own or have written permission to test.");
        let ok = tokio::task::block_in_place(|| ui::ask_exact(&format!("type 'yes' if you are authorized to test {}:", seed.host), "yes"));
        if !ok {
            return Err("no authorization, no hunt. (use --authorized in scripts)".into());
        }
    }
    let mode = match o.mode {
        Some(m) => m,
        None if interactive => {
            let a = tokio::task::block_in_place(|| prompt("profile? [L]oud (default) or [s]tealth:")).unwrap_or_default();
            if a.to_ascii_lowercase().starts_with('s') {
                Mode::Stealth
            } else {
                Mode::Loud
            }
        }
        None => Mode::Loud,
    };

    // which engagement: the one the seed belongs to, or a new one
    if let Some(f) = &o.scope_file {
        if !f.is_file() {
            return Err(format!("--scope-file {}: no such file", f.display()));
        }
    }
    let cli_scope = ScopeConfig::from_cli(&o.scope, &o.exclude)?;
    let nuclei = tokio::task::block_in_place(|| nuclei_confirmed(mode, o.nuclei, interactive, ui::ask));
    let archive = recall::Archive { store: store.clone(), config_dir: store::config_dir() };
    let pick = match resumed {
        Some(id) => Pick::Resume(id),
        None => {
            let key = seed.key();
            let check = |plan: Vec<engagement::probe::Check>, known: Vec<engagement::recall::Known>| {
                let key = key.clone();
                async move {
                    let proven = |seen: &[engagement::recall::Print]| known.iter().any(|k| matches!(engagement::recall::prove(&key, &k.assets, seen), engagement::recall::Proof::Same(_)));
                    engagement::probe::run(key.ip, &plan, proven).await.0
                }
            };
            recall::pick(&archive, &o, &key, mode, interactive, check, |q| tokio::task::block_in_place(|| prompt(q))).await?
        }
    };
    let eng = match &pick {
        Pick::Resume(id) | Pick::Reopen { id, .. } => *id,
        Pick::New { .. } => store.create_engagement(o.label.clone()).await.map_err(|e| e.to_string())?,
    };
    // one hunt per engagement; the supervisor keeps this flock for the hunt's lifetime
    let lock = EngagementLock::acquire(&data_dir, eng).map_err(|e| pick.refused(e))?;
    let sources = ScopeSources { cli: cli_scope, scope_file: o.scope_file.clone(), config_dir: store::config_dir(), eng };
    let mut notes = Vec::new();
    let reopened = match &pick {
        Pick::Reopen { why, .. } => {
            let over = recall::open_again(&store, &sources, &seed.key(), o.label.as_deref(), why).await?;
            recall::print_overview(&over);
            Some(over)
        }
        Pick::New { possible } => {
            notes = recall::note_possible(&store, eng, possible).await?;
            for n in &notes {
                ui::warn(n);
            }
            if !notes.is_empty() {
                ui::info(&format!("this hunt is a new engagement, #{}. to hunt in a known one: --engagement <id>", eng));
            }
            None
        }
        Pick::Resume(_) => None,
    };
    // a reopened engagement is at a new `force_gen` already
    record_target(&store, eng, hosts_rec, o.force && reopened.is_none()).await?;

    // scope
    let snapshot = if resumed.is_some() || reopened.is_some() { scope::load_snapshot(&store, eng).await.map_err(|e| e.to_string())? } else { None };
    let cfg = sources.effective(snapshot.as_ref())?;
    scope::save_snapshot(&store, eng, &cfg).await.map_err(|e| e.to_string())?;
    let seed_ip = seed.ip;
    let env = tokio::task::spawn_blocking(move || OperatorEnv::detect(seed_ip)).await.map_err(|e| e.to_string())?;
    let org = match &seed.name {
        Some(n) => OrgIdentity::for_name(n, Some(seed.ip)),
        None => OrgIdentity::for_ip(seed.ip),
    };
    let online = !o.offline && tokio::task::spawn_blocking(online_probe).await.unwrap_or(false);
    let offline = o.offline || !online;
    if !o.offline && !online {
        ui::warn("no internet (the online probe failed): lanes that need the network are skipped; searchsploit still runs");
    }
    let scope_engine = ScopeEngine::new(cfg, env, org).with_denylist(Denylist::system(o.proxy.as_deref(), None)).with_offline(offline);

    // the look: --color/--ascii/--calm and the config keys, through CapsOpts
    let look = LookConfig::load(&user_config_dir());
    for w in &look.warnings {
        ui::warn(w);
    }
    let detection = Detection::detect(&CapsOpts { color: o.color, ascii: o.ascii, calm: o.calm, calm_config: look.calm });

    // --- the sink, the hosts actor, the lanes ---
    let color = match o.color {
        ColorChoice::Auto => ui::color(),
        ColorChoice::Tier(t) => t != ColorTier::NoColor,
    };
    let plain = Arc::new(PlainSink::with_writer(interactive, color, Box::new(std::io::stdout())));
    let hub = Arc::new(RingHub::new());
    let (ev_tx, ev_rx) = mpsc::channel::<EngineEvent>(EVENT_CHANNEL);
    // an engagement that was ever reopened re-asks old approvals; the store knows their dates
    let recalled = store.read(move |c| engagement::reopen::last(c, eng)).await.map_err(|e| e.to_string())?.is_some();
    let mut hunt_sink = HuntSink::new(if tui { SinkMode::Tui } else { SinkMode::Plain }, TuiSink::new(ev_tx, hub.clone()), plain.clone());
    hunt_sink.stored_summaries = recalled.then(|| store.clone());
    let hunt_sink = Arc::new(hunt_sink);
    let sink: Arc<dyn EventSink> = hunt_sink.clone();
    let hosts = HostsHandle::spawn_with(HostsConfig::system(), HostsOptions { sink: Some(sink.clone()), ..HostsOptions::system() });
    if reopened.is_some() {
        // its lines name addresses of an earlier run; the names come back when they are seen again
        if let Err(e) = hosts.request(hostsfile::HostsReq::Clean { eng }).await {
            tracing::warn!(error = %e, "cleaning the hosts block of the reopened engagement");
        }
    }
    let lanes = Arc::new(loader::load(&loader::default_lanes_d()).map_err(|e| e.to_string())?);
    let parallel = if mode == Mode::Loud { o.parallel } else { None };
    let mut budgets = Budgets { max_depth: o.max_depth.unwrap_or(Budgets::default().max_depth), ..Budgets::default() };
    if let Some(t) = o.max_time {
        budgets.max_time = t;
    }
    // the supervisor counts every stored lane run, also those from before the reopening
    let old_runs = store.read(move |c| engagement::reopen::old_lane_runs(c, eng)).await.map_err(|e| e.to_string())?;
    budgets.max_lane_runs = budgets.max_lane_runs.saturating_add(old_runs);
    budgets.started = tokio::time::Instant::now();

    // processes: on a panic, every group this hunt created is killed. In the TUI the terminal's hooks go in
    // first: color-eyre's `install` replaces the panic hook rather than chaining it, so the kill hook goes on
    // top and runs first (kill, then restore the terminal, then the report)
    if tui {
        crate::tui::terminal::install_hooks();
    }
    let procs = Arc::new(ProcRegistry::new());
    let cancel = CancellationToken::new();
    install_panic_hook(procs.clone(), cancel.clone());
    debug_panic_injection(&procs);

    // tmux panes: the pane view gets the hunt's own look flags, since its environment is the tmux server's
    let panes = Panes::new(&data_dir, eng);
    if let Ok(mut po) = PaneOpts::current() {
        po.calm = matches!(detection.calm, Some(CalmFrom::Flag | CalmFrom::BeskarCalm | CalmFrom::Config | CalmFrom::NoColorEnv));
        po.color = match o.color {
            ColorChoice::Tier(t) => Some(t.label().to_string()),
            ColorChoice::Auto => None,
        };
        po.ascii = o.ascii;
        po.theme = (look.theme != ThemeName::default()).then(|| <&'static str>::from(look.theme).to_string());
        if mode == Mode::Loud {
            po.close_after = LOUD_CLOSE_AFTER; // the next tool wants the room
        }
        panes.set_opts(po);
    }

    let (cmd_tx, cmd_rx) = mpsc::channel::<EngineCmd>(CMD_CHANNEL);
    let finisher = Arc::new(ReportFinisher::new(store.clone()));
    let deps = SupervisorDeps {
        eng,
        mode,
        store: store.clone(),
        scope: scope_engine,
        hosts,
        lanes,
        admission: Admission::new(Permits::for_mode(mode, parallel)),
        budgets,
        sink: sink.clone(),
        rings: hub.clone(),
        cmd_rx,
        cancel: cancel.clone(),
        finisher: finisher.clone(),
    };
    let seeds = if resumed.is_some() { Vec::new() } else { seed_facts(&seed, ui::now())? };
    if !offline && crate::heal::is_due(crate::heal::DEFAULT_INTERVAL_SECS) {
        ui::info("first hunt today: updating the tools in the background. --offline turns that off.");
    }
    let opts = SupervisorOpts {
        data_dir: data_dir.clone(),
        target: target.clone(),
        seeds,
        proxy: o.proxy.clone(),
        confirm_noisy: o.confirm_noisy,
        evidence_probes: o.evidence_probes,
        lean: o.lean,
        offline,
        daily_heal: !offline,
        no_osint: o.no_osint,
        // what an earlier run did is no reason to skip a lane in a reopened engagement
        force: o.force || recalled,
        procs: procs.clone(),
        reload: Some(ScopeReload::Sources { sources, seed: Some(seed.ip) }),
        lock: Some(lock),
        llm: crate::llm::configured().is_some() && !o.no_llm,
        nuclei,
        // stealth sends nothing extra, and a proxy is never gone around
        listen: (mode == Mode::Loud && o.proxy.is_none()).then_some(seed.ip),
        pane: Some(panes.pane_fn()),
        ..SupervisorOpts::default()
    };
    let supervisor = Supervisor::new(deps).with_opts(opts);

    let done = if tui {
        let tui_opts = TuiOpts {
            calm: detection.calm.is_some(),
            no_splash: o.no_splash,
            windowed: o.windowed,
            mouse: look.mouse,
            theme: look.theme,
            caps: detection.caps,
            easter_eggs: look.easter_eggs,
            notes: store.read(teach::all_notes).await.unwrap_or_default(),
            keymap: Some(user_config_dir().join("keys.toml")),
        };
        let mut opening: Vec<Feed> = Vec::new();
        if let Some(o) = &reopened {
            let (title, body) = o.toast();
            opening.push(Feed::Log(format!("engagement {} reopened", o.name())));
            opening.extend(o.lines().into_iter().map(|(k, v)| Feed::Log(format!("{}: {}", k, v))));
            opening.push(Feed::Notice { title, body });
        }
        for n in &notes {
            opening.push(Feed::Log(n.clone()));
        }
        if let Some(n) = notes.first() {
            opening.push(Feed::Notice { title: "NEW ENGAGEMENT".into(), body: n.clone() });
        }
        let link = TuiLink { opening, store: store.clone(), eng, hub, sink: hunt_sink.clone(), plain: plain.clone(), panes: panes.clone(), procs: procs.clone(), cancel, log_dir: data_dir.join("logs"), finisher };
        run_with_tui(link, supervisor, tui_opts, ev_rx, cmd_tx).await
    } else {
        drop(ev_rx);
        // the stdin command task (a/d/N/r/f/q) only when someone can answer; without it the hunt
        // ends WaitingForApproval at quiescence (call b)
        let stdin_task = plain.spawn_stdin(cmd_tx.clone());
        drop(cmd_tx);
        let stop = CancellationToken::new();
        let notices = tokio::spawn(print_pane_notices(panes.clone(), stop.clone()));
        let done = supervisor.run().await;
        if let Some(t) = stdin_task {
            t.abort();
        }
        stop.cancel();
        let _ = notices.await;
        HuntEnd { info: done, shown: true }
    };

    // --- after the hunt ---
    if done.info.status == DoneStatus::Cancelled {
        // quit or cancelled: no lane is left for the panes to show (a finished hunt's panes count
        // down and close themselves)
        panes.close_all();
    }
    if !done.shown {
        print_summary(&target, &done.info);
    }
    // only this store's block counts; another data dir may have its own engagement with the same id
    if let Ok(file) = hostsfile::read_file(&HostsConfig::system().hosts_path) {
        let n = file.entries_of(&BlockKey::new(Some(hostsfile::store_tag(&data_dir)), eng)).len();
        if n > 0 {
            ui::info(&format!("/etc/hosts holds {} name(s) for engagement #{}: `beskar hosts --clean --engagement {}` removes them", n, eng, eng));
        }
    }
    if matches!(pick, Pick::New { .. }) {
        if let Some(n) = recall::same_org_note(&archive, eng).await {
            ui::info(&n);
        }
    }
    quota_note(&db, o.quota_gb);
    Ok(exit_code(done.info.status, interactive))
}

/// How the hunt ended, and whether a sink already printed it (the plain sink does; after the TUI
/// closes, `print_summary` does).
struct HuntEnd {
    info: DoneInfo,
    shown: bool,
}

/// 0 done · 3 approvals pending with nobody to answer · 4 cancelled · 5 budget ran out.
pub fn exit_code(status: DoneStatus, interactive: bool) -> i32 {
    match status {
        DoneStatus::Complete => EXIT_DONE,
        DoneStatus::WaitingForApproval { .. } if !interactive => EXIT_WAITING,
        DoneStatus::WaitingForApproval { .. } => EXIT_DONE,
        DoneStatus::Cancelled => EXIT_CANCELLED,
        DoneStatus::BudgetExhausted => EXIT_BUDGET,
    }
}

/// On a panic, kill every process group this hunt created before unwinding. The hunt is cancelled first,
/// so no new lane starts while the hook runs, and the kill is repeated after the previous hook (terminal
/// restore, report) for a lane that was mid-spawn the first time.
fn install_panic_hook(procs: Arc<ProcRegistry>, cancel: CancellationToken) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        cancel.cancel();
        procs.kill_all();
        prev(info);
        procs.kill_all();
    }));
}

/// Debug builds only: `BESKAR_TEST_PANIC_AFTER_MS=<ms>` panics a thread that long after the hunt starts
/// and then exits 101, so the e2e test can check that the panic hook killed every process group and gave
/// the terminal back. Release builds have no such switch.
#[cfg(debug_assertions)]
fn debug_panic_injection(_procs: &Arc<ProcRegistry>) {
    let Some(ms) = std::env::var("BESKAR_TEST_PANIC_AFTER_MS").ok().and_then(|v| v.parse::<u64>().ok()) else { return };
    let _ = std::thread::Builder::new().name("beskar-test-panic".into()).spawn(move || {
        std::thread::sleep(Duration::from_millis(ms));
        let r = std::thread::Builder::new().name("beskar-test-panic-inner".into()).spawn(|| panic!("BESKAR_TEST_PANIC_AFTER_MS: injected panic"));
        if let Ok(h) = r {
            let _ = h.join();
        }
        std::process::exit(101);
    });
}

#[cfg(not(debug_assertions))]
fn debug_panic_injection(_procs: &Arc<ProcRegistry>) {}

// The TUI hunt

/// How long the engine gets to wind down after the TUI closes before it is told to quit, and
/// then before it is cancelled outright.
const ENGINE_GRACE: Duration = Duration::from_secs(8);
const QUIT_GRACE: Duration = Duration::from_secs(2);
/// After the cancel: then the outputs are written from the store without the engine, and beskar ends.
const CANCEL_GRACE: Duration = Duration::from_secs(4);
/// How often the graph and map are rebuilt from the store while facts change.
const GRAPH_EVERY: Duration = Duration::from_millis(1000);
/// How long a finished lane pane stays in loud.
const LOUD_CLOSE_AFTER: Duration = Duration::from_secs(8);

/// Where the hunt's events go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum SinkMode {
    /// the TUI's channel
    Tui = 0,
    /// the plain printer (`--plain`, no terminal, or the TUI could not take it)
    Plain = 1,
    /// nowhere: the TUI has closed; `print_summary` says how the hunt ended
    Muted = 2,
}

/// The hunt's one `EventSink`: the TUI's sink, the plain sink, or nothing, switched at run time (plain
/// before the first event on `TuiExit::NoTty`; muted once the TUI has closed). It also notes when the
/// chase graph needs a rebuild.
struct HuntSink {
    mode: AtomicU8,
    tui: TuiSink,
    plain: Arc<PlainSink>,
    graph_dirty: Arc<AtomicBool>,
    /// set in a reopened engagement: show an approval's stored line, which says when the same thing was
    /// approved before (`store::approved_before_note`)
    stored_summaries: Option<StoreHandle>,
}

impl HuntSink {
    fn new(mode: SinkMode, tui: TuiSink, plain: Arc<PlainSink>) -> HuntSink {
        HuntSink { mode: AtomicU8::new(mode as u8), tui, plain, graph_dirty: Arc::new(AtomicBool::new(true)), stored_summaries: None }
    }

    /// The event with the stored approval line, when there is one.
    async fn with_stored_summary(&self, ev: EngineEvent) -> EngineEvent {
        let (Some(store), EngineEvent::ApprovalNeeded { id, kind, summary, evidence, argv }) = (&self.stored_summaries, &ev) else { return ev };
        let row = *id;
        match store.read(move |c| Ok(c.query_row("SELECT summary FROM approvals WHERE id=?1", [row], |r| r.get::<_, String>(0))?)).await {
            Ok(stored) if stored.starts_with(summary.as_str()) => EngineEvent::ApprovalNeeded { id: *id, kind: *kind, summary: stored, evidence: evidence.clone(), argv: argv.clone() },
            _ => ev,
        }
    }

    fn mode(&self) -> SinkMode {
        match self.mode.load(Ordering::Acquire) {
            0 => SinkMode::Tui,
            1 => SinkMode::Plain,
            _ => SinkMode::Muted,
        }
    }

    fn set(&self, m: SinkMode) {
        self.mode.store(m as u8, Ordering::Release);
    }
}

/// Events after which the store-built graph and map may differ.
fn touches_graph(ev: &EngineEvent) -> bool {
    matches!(
        ev,
        EngineEvent::FactDiscovered { .. } | EngineEvent::ScopeChanged { .. } | EngineEvent::LaneQueued { .. } | EngineEvent::LaneState { .. } | EngineEvent::ReadyForWbird { .. } | EngineEvent::Done(_)
    )
}

#[async_trait::async_trait]
impl EventSink for HuntSink {
    async fn emit(&self, ev: EngineEvent) {
        let ev = self.with_stored_summary(ev).await;
        match self.mode() {
            SinkMode::Tui => {
                if touches_graph(&ev) {
                    self.graph_dirty.store(true, Ordering::Release);
                }
                self.tui.emit(ev).await
            }
            SinkMode::Plain => self.plain.emit(ev).await,
            SinkMode::Muted => {}
        }
    }

    fn emit_lossy(&self, ev: EngineEvent) {
        match self.mode() {
            SinkMode::Tui => self.tui.emit_lossy(ev),
            SinkMode::Plain => self.plain.emit_lossy(ev),
            SinkMode::Muted => {}
        }
    }

    fn register_lane(&self, id: i64, ring: Arc<OutputRing>) {
        // the hub is the one the rings came from; the plain sink keeps none
        self.tui.register_lane(id, ring);
    }

    fn interactive(&self) -> bool {
        match self.mode() {
            SinkMode::Tui => true,
            SinkMode::Plain => self.plain.interactive(),
            // nobody is left to answer: the engine ends instead of waiting at quiescence
            SinkMode::Muted => false,
        }
    }
}

/// What the TUI hunt shares with its helpers.
struct TuiLink {
    /// what the TUI shows first: the reopened engagement
    opening: Vec<Feed>,
    store: StoreHandle,
    eng: i64,
    hub: Arc<RingHub>,
    sink: Arc<HuntSink>,
    plain: Arc<PlainSink>,
    panes: Panes,
    procs: Arc<ProcRegistry>,
    cancel: CancellationToken,
    log_dir: PathBuf,
    finisher: Arc<ReportFinisher>,
}

/// Run the hunt with the TUI: the supervisor starts once the TUI holds the terminal (plain sink on
/// `TuiExit::NoTty`). After the TUI closes the engine gets `ENGINE_GRACE` to finish, then `Quit`, then a
/// cancel, and `CANCEL_GRACE` later beskar leaves without it: whoever wants out gets out.
async fn run_with_tui(link: TuiLink, supervisor: Supervisor, opts: TuiOpts, events: mpsc::Receiver<EngineEvent>, cmd_tx: mpsc::Sender<EngineCmd>) -> HuntEnd {
    let TuiLink { opening, store, eng, hub, sink, plain, panes, procs, cancel, log_dir, finisher } = link;
    let (ready_tx, ready_rx) = oneshot::channel::<()>();
    let (started_tx, started_rx) = oneshot::channel::<bool>();
    let mut sup = {
        let (sink, plain, stdin_tx) = (sink.clone(), plain.clone(), cmd_tx.clone());
        tokio::spawn(async move {
            let started = ready_rx.await.is_ok();
            let _ = started_tx.send(started);
            let mut stdin_task = None;
            if !started {
                // the TUI never took the terminal: the hunt runs plain, exactly as `--plain`
                sink.set(SinkMode::Plain);
                stdin_task = plain.spawn_stdin(stdin_tx);
            } else {
                drop(stdin_tx);
            }
            let done = supervisor.run().await;
            if let Some(t) = stdin_task {
                t.abort();
            }
            done
        })
    };

    // the store side of the graph, the map and the pane notices
    let stop = CancellationToken::new();
    let (feed_tx, feed_rx) = mpsc::channel::<Feed>(8);
    let feeder = {
        let feed = feed_tui(store.clone(), eng, hub.clone(), sink.graph_dirty.clone(), panes.clone(), feed_tx.clone(), stop.clone());
        tokio::spawn(async move {
            for f in opening {
                if feed_tx.send(f).await.is_err() {
                    return;
                }
            }
            drop(feed_tx);
            feed.await
        })
    };
    let saved = load_layout(&store, eng).await;
    let (save_tx, mut save_rx) = mpsc::unbounded_channel::<SavedLayout>();
    let saver = {
        let store = store.clone();
        tokio::spawn(async move {
            while let Some(l) = save_rx.recv().await {
                if let Err(e) = save_layout(&store, eng, &l).await {
                    tracing::warn!("graph layout not saved: {}", e);
                }
            }
        })
    };

    let io = TuiIo { events, cmds: cmd_tx.clone(), hub, feed: Some(feed_rx), layout: Some(LayoutLink { engagement: eng, saved, save: save_tx }), started: Some(ready_tx) };
    let exit = crate::tui::run(io, opts, Some(log_dir)).await;
    let started = started_rx.await.unwrap_or(false);
    stop.cancel();
    let _ = feeder.await;
    let _ = saver.await;

    if !started {
        // TuiExit::NoTty (or the terminal refused raw mode): the plain sink shows the whole hunt
        match exit {
            Ok(_) => {}
            Err(e) => ui::warn(&format!("the TUI could not take the terminal ({}): plain output instead", e)),
        }
        drop(cmd_tx);
        let info = sup.await.unwrap_or_else(|e| cancelled_info(eng, &e.to_string()));
        return HuntEnd { info, shown: true };
    }
    if let Err(e) = &exit {
        ui::warn(&format!("the TUI stopped: {}", e));
    }
    // nothing is shown any more; the summary below says how the hunt ended
    sink.set(SinkMode::Muted);
    let mut cancelled_hard = false;
    let info = match tokio::time::timeout(ENGINE_GRACE, &mut sup).await {
        Ok(r) => r.unwrap_or_else(|e| cancelled_info(eng, &e.to_string())),
        Err(_) => {
            ui::info("the engine is still winding down: stopping it (running lanes are cancelled, outputs are written)");
            let _ = cmd_tx.try_send(EngineCmd::Quit);
            match tokio::time::timeout(QUIT_GRACE, &mut sup).await {
                Ok(r) => r.unwrap_or_else(|e| cancelled_info(eng, &e.to_string())),
                Err(_) => {
                    cancelled_hard = true;
                    cancel.cancel();
                    match tokio::time::timeout(CANCEL_GRACE, &mut sup).await {
                        Ok(r) => r.unwrap_or_else(|e| cancelled_info(eng, &e.to_string())),
                        Err(_) => {
                            sup.abort();
                            let mut info = cancelled_info(eng, "it did not stop in time");
                            if let Ok(Ok(o)) = tokio::time::timeout(CANCEL_GRACE, finisher.finish(eng, &info.status)).await {
                                info.outputs = o.report_md.into_iter().chain(o.wbird_json).collect();
                            }
                            info
                        }
                    }
                }
            }
        }
    };
    if cancelled_hard {
        // belt and braces: whatever group is still registered goes now
        procs.kill_all();
    }
    drop(cmd_tx);
    HuntEnd { info, shown: false }
}

fn cancelled_info(eng: i64, why: &str) -> DoneInfo {
    tracing::error!("the supervisor task ended abnormally: {}", why);
    DoneInfo { engagement: eng, status: DoneStatus::Cancelled, tally: Default::default(), outputs: Vec::new(), secs: 0.0, silent: None }
}

/// The TUI's store feed: every `GRAPH_EVERY`, the chase graph and network map are rebuilt from the fact
/// store when an event said something changed; also the pane opener's notices.
async fn feed_tui(store: StoreHandle, eng: i64, hub: Arc<RingHub>, dirty: Arc<AtomicBool>, panes: Panes, tx: mpsc::Sender<Feed>, stop: CancellationToken) {
    let mut tick = tokio::time::interval(GRAPH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tick.tick() => {}
        }
        for n in panes.take_notices() {
            let _ = tx.try_send(Feed::Notice { title: "TMUX PANES".into(), body: n });
        }
        if !dirty.swap(false, Ordering::AcqRel) {
            continue;
        }
        match graph_rows(&store, eng, &hub).await {
            Ok((facts, runs)) => {
                let feed = Feed::Graph { chase: chase_model(&facts, &runs), hosts: netmap_hosts(&facts) };
                if tx.try_send(feed).is_err() {
                    dirty.store(true, Ordering::Release); // the App is busy: next tick
                }
            }
            Err(e) => tracing::warn!("graph rows: {}", e),
        }
    }
}

/// Plain mode prints the pane opener's notices (no tmux, the cap, no room) as they come.
async fn print_pane_notices(panes: Panes, stop: CancellationToken) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = stop.cancelled() => {}
            _ = tick.tick() => {}
        }
        for n in panes.take_notices() {
            ui::info(&format!("tmux: {}", n));
        }
        if stop.is_cancelled() {
            return;
        }
    }
}

/// The fact and lane-run rows the graph is built from (`graph::chase_model`).
async fn graph_rows(store: &StoreHandle, eng: i64, hub: &RingHub) -> Result<(Vec<FactRow>, Vec<GraphRunRow>), String> {
    let facts = store.query_facts(FactQuery { eng, recalled: true, ..FactQuery::default() }).await.map_err(|e| e.to_string())?;
    let runs = store.lane_runs(eng, &[]).await.map_err(|e| e.to_string())?;
    let lines: std::collections::HashMap<i64, u64> = hub.running_generations().into_iter().collect();
    let facts = facts.iter().map(fact_row).collect();
    let runs = runs
        .into_iter()
        .map(|r| GraphRunRow {
            progress: match lines.get(&r.id) {
                Some(n) if *n > 0 => format!("{} lines", crate::tui::app::short(*n)),
                _ => "running".into(),
            },
            id: r.id,
            lane_id: r.lane_id,
            trigger_fact_id: r.trigger_fact_id,
            run_id: r.run_id,
            state: r.state,
        })
        .collect();
    Ok((facts, runs))
}

/// One stored fact as a graph row: identity, the two display lines (sanitised by the graph), the scope,
/// and whether it is the seed. Pending and out-of-scope facts say so in words.
pub fn fact_row(f: &StoredFact) -> FactRow {
    let fact = &f.rec.fact;
    let seed = fact.kind() == crate::fact::FactKind::Host && f.rec.prov.parser == "operator" && !f.recalled();
    let (label, mut sub) = match fact {
        Fact::Host(h) => (h.ip.to_string(), if seed { "seed".to_string() } else { h.provider.clone().unwrap_or_else(|| "host".into()) }),
        Fact::Port(p) => (format!("{}/{}", p.port, <&'static str>::from(p.proto)), format!("{:?}", p.state).to_lowercase()),
        Fact::Service(s) => {
            let detail = format!("{} {}", s.product, s.version).trim().to_string();
            (format!("{}/{} {}", s.port, <&'static str>::from(s.proto), s.canon), if detail.is_empty() { s.name.clone() } else { detail })
        }
        Fact::Vhost(v) => (format!("vhost {}", v.hostname), format!("on :{}", v.port)),
        Fact::Share(s) => {
            let access = match s.access {
                ShareAccess::ReadWrite => "READ/WRITE",
                ShareAccess::Read => "READ",
                ShareAccess::Listed => "listed",
                ShareAccess::Unknown => "access unknown",
            };
            (format!("share {}", s.name), match &s.via {
                Some(v) => format!("{} · {}", access, v),
                None => access.to_string(),
            })
        }
        Fact::Loot(l) => {
            let name = l.path.rsplit('/').next().unwrap_or(&l.path).to_string();
            (name, format!("loot · {}", fmt_bytes(l.size)))
        }
        // never the secret itself
        Fact::Cred(c) => (c.principal.clone(), format!("{:?}", c.kind).to_lowercase()),
        other => (crate::sched::summary(other), String::new()),
    };
    match f.rec.scope {
        // known, but not seen in this run
        _ if f.recalled() && f.in_scope_or_was() => sub = "from an earlier run".into(),
        ScopeStatus::PendingApproval => sub = "waits for scope".into(),
        ScopeStatus::OutOfScope => sub = "out of scope · denied".into(),
        ScopeStatus::ThirdParty => sub = "third party · denied".into(),
        ScopeStatus::InScope => {}
    }
    FactRow { id: f.id, kind: fact.kind(), identity: fact.identity(), label, sub, scope: f.rec.scope, run_id: f.rec.prov.run_id, seed, denied: false }
}

/// The `meta` key the graph layout of engagement `eng` lives under.
pub fn layout_key(eng: i64) -> String {
    format!("graph_layout:{}", eng)
}

async fn load_layout(store: &StoreHandle, eng: i64) -> Option<SavedLayout> {
    let key = layout_key(eng);
    let raw: Option<String> = store
        .read(move |c| {
            use rusqlite::OptionalExtension;
            Ok(c.query_row("SELECT value FROM meta WHERE key=?1", [&key], |r| r.get::<_, String>(0)).optional()?)
        })
        .await
        .ok()
        .flatten();
    raw.and_then(|s| serde_json::from_str(&s).ok())
}

async fn save_layout(store: &StoreHandle, eng: i64, l: &SavedLayout) -> Result<(), String> {
    let (key, value) = (layout_key(eng), serde_json::to_string(l).map_err(|e| e.to_string())?);
    store
        .write(move |c| {
            c.execute("INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", rusqlite::params![key, value])?;
            Ok(())
        })
        .await
        .map_err(|e| e.to_string())
}

/// The plain lines left in the scrollback once the TUI has closed.
fn print_summary(target: &str, d: &DoneInfo) {
    let t = &d.tally;
    println!();
    println!("  {} {}  {}", ui::gold("◆ BESKAR"), ui::bold(target), ui::dim(&format!("engagement #{}", d.engagement)));
    println!("  {} ran {} · bounties {} · intel {} · empty {} · failed {}", ui::gold("SUMMARY"), t.ran, ui::gold(&t.findings.to_string()), t.infos, t.negatives, t.failed);
    let took = mmss(d.secs);
    let silence = d.silence();
    match d.status {
        DoneStatus::Complete if silence.is_some() => ui::warn(&silence.unwrap_or_default()),
        DoneStatus::Complete => ui::win(&format!("hunt complete in {}.", took)),
        DoneStatus::WaitingForApproval { pending } => ui::warn(&format!("WAITING FOR APPROVAL: {} pending. continue with: beskar --resume {}", pending, d.engagement)),
        DoneStatus::BudgetExhausted => ui::warn(&format!("budget exhausted after {}. continue with: beskar --resume {}", took, d.engagement)),
        DoneStatus::Cancelled => ui::fail(&format!("hunt cancelled after {}. continue with: beskar --resume {}", took, d.engagement)),
    }
    for p in &d.outputs {
        let label = match p.file_name().and_then(|n| n.to_str()) {
            Some("report.md") => "dossier",
            Some("wbird.json") => "wbird",
            _ => "output",
        };
        ui::info(&format!("{}: {}", label, p.display()));
    }
    println!();
}

fn mmss(secs: f64) -> String {
    let s = secs.max(0.0) as u64;
    if s >= 3600 {
        format!("{}h{:02}m", s / 3600, (s % 3600) / 60)
    } else {
        format!("{}m{:02}s", s / 60, s % 60)
    }
}

// The look's config keys

/// `~/.config/beskar` (`$XDG_CONFIG_HOME/beskar`), where `config.toml` and `keys.toml` live. Under the
/// sudo re-exec `HOME` is still the operator's (`ensure_root` pins it).
fn user_config_dir() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty()) {
        return PathBuf::from(x).join("beskar");
    }
    PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| ".".into())).join(".config").join("beskar")
}

/// The TUI keys of `config.toml`: `theme = "deep-space" | "phosphor" | "graphite"`, `calm = true`,
/// `easter_eggs = false`, `mouse = false`. Other keys and tables (`[update]`) belong to other readers and
/// are ignored here.
#[derive(Clone, Debug, PartialEq)]
pub struct LookConfig {
    pub theme: ThemeName,
    pub calm: bool,
    pub easter_eggs: bool,
    pub mouse: bool,
    /// what was wrong with the file (said once, the hunt goes on with the defaults)
    pub warnings: Vec<String>,
}

impl Default for LookConfig {
    fn default() -> LookConfig {
        LookConfig { theme: ThemeName::default(), calm: false, easter_eggs: true, mouse: true, warnings: Vec::new() }
    }
}

impl LookConfig {
    pub fn load(dir: &Path) -> LookConfig {
        let path = dir.join("config.toml");
        match std::fs::read_to_string(&path) {
            Ok(text) => LookConfig::parse(&text, &path.display().to_string()),
            Err(_) => LookConfig::default(),
        }
    }

    /// Pure: `text` is the file, `name` only labels the warnings.
    pub fn parse(text: &str, name: &str) -> LookConfig {
        let mut c = LookConfig::default();
        let table: toml::Table = match text.parse() {
            Ok(t) => t,
            Err(e) => {
                c.warnings.push(format!("{}: {} (the TUI uses its defaults)", name, e.message()));
                return c;
            }
        };
        let mut flag = |key: &str, slot: &mut bool| match table.get(key) {
            Some(toml::Value::Boolean(b)) => *slot = *b,
            Some(_) => c.warnings.push(format!("{}: `{}` takes true or false", name, key)),
            None => {}
        };
        let (mut calm, mut eggs, mut mouse) = (c.calm, c.easter_eggs, c.mouse);
        flag("calm", &mut calm);
        flag("easter_eggs", &mut eggs);
        flag("mouse", &mut mouse);
        (c.calm, c.easter_eggs, c.mouse) = (calm, eggs, mouse);
        match table.get("theme") {
            Some(toml::Value::String(s)) => match ThemeName::parse(s) {
                Some(t) => c.theme = t,
                None => c.warnings.push(format!("{}: theme `{}` is not deep-space, phosphor or graphite", name, s.escape_debug())),
            },
            Some(_) => c.warnings.push(format!("{}: `theme` takes a name", name)),
            None => {}
        }
        c
    }
}

/// The fact store's size against `--quota-gb`. Nothing is deleted.
fn quota_note(db: &Path, quota_gb: f64) {
    let used: u64 = ["", "-wal", "-shm"].iter().map(|s| std::fs::metadata(format!("{}{}", db.display(), s)).map(|m| m.len()).unwrap_or(0)).sum();
    if engagement::over_threshold(used, engagement::quota_bytes(quota_gb)) {
        ui::warn(&format!(
            "{} is {} — past 75% of the {} GB quota. `beskar engagements` lists what's stored; nothing is deleted without you saying so.",
            db.display(),
            fmt_bytes(used),
            quota_gb
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(input: &str, ip: Option<&str>) -> Seed {
        resolve_seed(input, ip.map(|a| a.parse().unwrap()), false).unwrap()
    }

    #[test]
    fn nuclei_needs_a_yes_in_loud_and_is_not_asked_about_in_stealth() {
        let ask = |mode, flag, interactive, answer: Option<bool>| {
            let mut asked = Vec::new();
            let yes = nuclei_confirmed(mode, flag, interactive, |q| {
                asked.push(q.to_string());
                answer.expect("nobody can answer")
            });
            (yes, asked.len())
        };
        assert_eq!(ask(Mode::Loud, false, true, Some(true)), (true, 1));
        assert_eq!(ask(Mode::Loud, false, true, Some(false)), (false, 1));
        assert_eq!(ask(Mode::Loud, true, true, None), (true, 0), "--nuclei is the yes");
        assert_eq!(ask(Mode::Loud, true, false, None), (true, 0));
        assert_eq!(ask(Mode::Loud, false, false, None), (false, 0), "nobody there is not a yes");
        assert_eq!(ask(Mode::Stealth, false, true, None), (false, 0), "no nuclei scan in stealth");
    }

    #[test]
    fn an_ip_seeds_one_host_fact() {
        let s = seed("10.129.100.177", None);
        assert_eq!((s.host.as_str(), s.name.as_deref(), s.web.as_ref()), ("10.129.100.177", None, None));
        let f = seed_facts(&s, 7).unwrap();
        assert_eq!(f.len(), 1);
        assert!(matches!(&f[0].fact, Fact::Host(h) if h.ip.to_string() == "10.129.100.177"));
        assert_eq!((f[0].depth, f[0].confidence, f[0].prov.parser.as_str(), f[0].prov.evidence.as_str()), (0, Confidence::Observed, "operator", "seed"));
    }

    #[test]
    fn a_hostname_with_ip_seeds_the_name_its_resolution_and_the_host() {
        let s = seed("Box.HTB", Some("10.129.100.177"));
        assert_eq!((s.host.as_str(), s.name.as_deref(), s.via), ("box.htb", Some("box.htb"), ResolveVia::Operator));
        let kinds: Vec<_> = seed_facts(&s, 0).unwrap().iter().map(|r| r.fact.kind()).collect();
        use crate::fact::FactKind::*;
        assert_eq!(kinds, vec![Host, Hostname, Resolution]);
    }

    #[test]
    fn a_url_seeds_its_web_root_and_path() {
        let s = seed("https://10.129.100.177:8443/admin/login?x=1", None);
        let (base, path) = s.web.clone().unwrap();
        assert_eq!(base, "https://10.129.100.177:8443");
        assert_eq!(path.as_deref(), Some("https://10.129.100.177:8443/admin/login?x=1"));
        let f = seed_facts(&s, 0).unwrap();
        assert!(f.iter().any(|r| matches!(&r.fact, Fact::WebRoot(w) if w.port == 8443 && w.hostname.is_none())));
        assert!(f.iter().any(|r| matches!(&r.fact, Fact::Url(_))));
        let s = seed("http://10.0.0.5/", None);
        assert_eq!(s.web, Some(("http://10.0.0.5:80".into(), None)));
        let s = seed("http://dev.box.htb", Some("10.129.100.177"));
        let f = seed_facts(&s, 0).unwrap();
        assert!(f.iter().any(|r| matches!(&r.fact, Fact::WebRoot(w) if w.hostname.as_deref() == Some("dev.box.htb") && w.base_url == "http://dev.box.htb:80")));
    }

    #[test]
    fn an_unresolvable_name_without_a_terminal_needs_ip() {
        let e = resolve_seed("nonexistent.invalid", None, false).unwrap_err();
        assert!(e.contains("--ip"), "{}", e);
        assert!(resolve_seed("bad_name!", None, false).is_err());
        assert!(resolve_seed("10.0.0.0/24", None, false).is_err());
    }

    #[test]
    fn exit_codes() {
        assert_eq!(exit_code(DoneStatus::Complete, false), 0);
        assert_eq!(exit_code(DoneStatus::WaitingForApproval { pending: 2 }, false), 3);
        assert_eq!(exit_code(DoneStatus::WaitingForApproval { pending: 2 }, true), 0);
        assert_eq!(exit_code(DoneStatus::Cancelled, false), 4);
        assert_eq!(exit_code(DoneStatus::BudgetExhausted, true), 5);
    }

    #[test]
    fn the_tui_needs_a_terminal_and_someone_to_answer() {
        assert!(wants_tui(false, false, true));
        assert!(!wants_tui(true, false, true), "--plain");
        assert!(!wants_tui(false, true, true), "--unattended runs plain");
        assert!(!wants_tui(false, false, false), "no terminal: TuiExit::NoTty's plain path");
    }

    #[test]
    fn look_config_reads_theme_calm_eggs_and_mouse() {
        let c = LookConfig::parse("theme = \"phosphor\"\ncalm = true\neaster_eggs = false\n[update]\nrequire_signed = false\n", "config.toml");
        assert_eq!((c.theme, c.calm, c.easter_eggs, c.mouse), (ThemeName::Phosphor, true, false, true));
        assert!(c.warnings.is_empty(), "{:?}", c.warnings);
        assert_eq!(LookConfig::parse("", "c"), LookConfig::default());
        let bad = LookConfig::parse("theme = \"mauve\"\ncalm = \"yes\"\n", "c");
        assert_eq!((bad.theme, bad.calm), (ThemeName::DeepSpace, false));
        assert_eq!(bad.warnings.len(), 2, "{:?}", bad.warnings);
        let broken = LookConfig::parse("theme = ", "c");
        assert_eq!(broken.theme, ThemeName::DeepSpace);
        assert_eq!(broken.warnings.len(), 1);
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(LookConfig::load(dir.path()), LookConfig::default(), "no file: the defaults");
        std::fs::write(dir.path().join("config.toml"), "theme = \"graphite\"\n").unwrap();
        assert_eq!(LookConfig::load(dir.path()).theme, ThemeName::Graphite);
    }

    fn stored(id: i64, fact: Fact, scope: ScopeStatus, parser: &str, run_id: Option<i64>) -> StoredFact {
        StoredFact {
            id,
            eng: 1,
            rec: FactRecord { fact, prov: Provenance { lane_id: String::new(), parser: parser.into(), tool: String::new(), run_id, evidence: String::new(), ts: 0 }, confidence: Confidence::Observed, depth: 0, scope },
            scope_reason: String::new(),
            first_seen: 0,
            last_seen: 0,
        }
    }

    #[test]
    fn graph_rows_label_facts_and_never_show_a_secret() {
        use crate::fact::model::{Cred, CredKind, Port, PortState, Proto, Service, Share, ShareProto};
        let ip: IpAddr = "10.129.100.177".parse().unwrap();
        let seed = fact_row(&stored(1, Fact::Host(Host { ip, provider: None, cdn: false }), ScopeStatus::InScope, "operator", None));
        assert_eq!((seed.label.as_str(), seed.sub.as_str(), seed.seed, seed.identity.as_str()), ("10.129.100.177", "seed", true, "10.129.100.177"));
        let other = fact_row(&stored(2, Fact::Host(Host { ip: "10.129.100.180".parse().unwrap(), provider: None, cdn: false }), ScopeStatus::PendingApproval, "smbclient_list", Some(3)));
        assert_eq!((other.sub.as_str(), other.seed, other.run_id), ("waits for scope", false, Some(3)), "a pending fact says so in words");
        let port = fact_row(&stored(3, Fact::Port(Port { ip, port: 445, proto: Proto::Tcp, state: PortState::Open }), ScopeStatus::InScope, "naabu_jsonl", Some(1)));
        assert_eq!((port.label.as_str(), port.sub.as_str()), ("445/tcp", "open"));
        let svc = Service { ip, port: 445, proto: Proto::Tcp, canon: "smb".into(), name: "microsoft-ds".into(), product: "Samba smbd".into(), version: "4".into(), extra: String::new(), tunnel: String::new(), cpe: Default::default(), scripts: Default::default(), fingerprint: Default::default() };
        let svc = fact_row(&stored(4, Fact::Service(svc), ScopeStatus::InScope, "nmap_xml", Some(2)));
        assert_eq!((svc.label.as_str(), svc.sub.as_str()), ("445/tcp smb", "Samba smbd 4"));
        assert_eq!(svc.identity, port.identity, "a port folds into its service by identity");
        let share = Share { ip, proto: ShareProto::Smb, name: "Public".into(), share_type: None, comment: None, access: ShareAccess::Read, via: Some("null".into()), entries_sample: vec![], entry_count: None };
        let share = fact_row(&stored(5, Fact::Share(share), ScopeStatus::InScope, "smbclient_list", Some(4)));
        assert_eq!((share.label.as_str(), share.sub.as_str()), ("share Public", "READ · null"));
        let cred = Cred { ip, service: Some("smb".into()), principal: "svc_backup".into(), secret: "S3cretPass12".into(), kind: CredKind::Password };
        let cred = fact_row(&stored(6, Fact::Cred(cred), ScopeStatus::InScope, "loot_scan", Some(5)));
        assert_eq!(cred.label, "svc_backup");
        assert!(!cred.label.contains("S3cr") && !cred.sub.contains("S3cr"), "{:?}", cred);
        let out = fact_row(&stored(7, Fact::Host(Host { ip: "8.8.8.8".parse().unwrap(), provider: None, cdn: false }), ScopeStatus::ThirdParty, "x", None));
        assert!(out.sub.contains("denied"), "{:?}", out);
        // the rows feed the pure mapping: seed node, port folded into its service
        let model = chase_model(&[seed.clone(), port, svc], &[]);
        assert_eq!(model.nodes.iter().map(|n| n.fact_id).collect::<Vec<_>>(), vec![1, 4]);
        assert_eq!(netmap_hosts(&[seed, other]).len(), 2);
    }

    #[tokio::test]
    async fn the_graph_layout_round_trips_through_meta() {
        let dir = tempfile::tempdir().unwrap();
        let store = StoreHandle::open(&dir.path().join("beskar-v2.db")).unwrap();
        let eng = store.create_engagement(Some("t14b".into())).await.unwrap();
        assert_eq!(load_layout(&store, eng).await, None);
        let mut l = SavedLayout { compact: true, pan: (-4, 9), ..SavedLayout::default() };
        l.pinned.insert(12, (40, 7));
        save_layout(&store, eng, &l).await.unwrap();
        save_layout(&store, eng, &l).await.unwrap(); // an update, not a second row
        assert_eq!(load_layout(&store, eng).await, Some(l));
        assert_eq!(load_layout(&store, eng + 1).await, None, "per engagement");
        assert_eq!(layout_key(7), "graph_layout:7");
    }

    #[tokio::test]
    async fn the_hunt_sink_switches_between_tui_plain_and_muted() {
        use crate::fact::model::Severity;
        let hub = Arc::new(RingHub::new());
        let (tx, mut rx) = mpsc::channel(EVENT_CHANNEL);
        let out = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        struct W(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for W {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let plain = Arc::new(PlainSink::with_writer(false, false, Box::new(W(out.clone()))));
        let sink = HuntSink::new(SinkMode::Tui, TuiSink::new(tx, hub), plain);
        sink.graph_dirty.store(false, Ordering::Release);
        assert!(sink.interactive());
        let finding = |id| EngineEvent::Finding { id, severity: Severity::Medium, lines: vec![format!("finding {}", id)] };
        sink.emit(finding(1)).await;
        assert!(!sink.graph_dirty.load(Ordering::Acquire), "a finding does not change the graph");
        sink.emit(EngineEvent::LaneQueued { id: 1, lane: "smb-share-ls".into(), subject: "ip:10.0.0.5".into() }).await;
        assert!(sink.graph_dirty.load(Ordering::Acquire));
        assert_eq!(rx.recv().await, Some(finding(1)));
        // TuiExit::NoTty: the plain sink prints from here on
        sink.set(SinkMode::Plain);
        assert!(!sink.interactive(), "the plain sink without a terminal");
        sink.emit(finding(2)).await;
        let printed = String::from_utf8(out.lock().unwrap().clone()).unwrap();
        assert!(printed.contains("finding 2"), "{}", printed);
        // the TUI closed: nothing is shown and nobody answers
        sink.set(SinkMode::Muted);
        sink.emit(finding(3)).await;
        assert!(!sink.interactive());
        assert!(!String::from_utf8(out.lock().unwrap().clone()).unwrap().contains("finding 3"));
        let rest: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert_eq!(rest.len(), 1, "only the lane queued before the switch: {:?}", rest);
    }

    #[test]
    fn summary_times() {
        assert_eq!(mmss(233.4), "3m53s");
        assert_eq!(mmss(7322.0), "2h02m");
        assert_eq!(mmss(-1.0), "0m00s");
    }

    #[tokio::test]
    async fn target_rows_record_authorization_and_force() {
        let dir = tempfile::tempdir().unwrap();
        let store = StoreHandle::open(&dir.path().join("beskar-v2.db")).unwrap();
        let eng = store.create_engagement(Some("t14".into())).await.unwrap();
        assert!(!authorized_before(&store, eng, vec!["box.htb".into()]).await);
        assert_eq!(resumed_target(&store, eng).await.unwrap(), None);
        record_target(&store, eng, vec!["box.htb".into(), "10.129.100.177".into()], true).await.unwrap();
        record_target(&store, eng, vec!["box.htb".into()], false).await.unwrap();
        assert!(authorized_before(&store, eng, vec!["10.129.100.177".into()]).await);
        assert_eq!(resumed_target(&store, eng).await.unwrap().as_deref(), Some("box.htb"));
        let gen: i64 = store.read(move |c| Ok(c.query_row("SELECT force_gen FROM engagements WHERE id=?1", [eng], |r| r.get(0))?)).await.unwrap();
        assert_eq!(gen, 1, "--force bumps force_gen once");
    }
}
