//! `beskar doctor` (alias `tools`): the armory, the lane sandbox (bwrap), self-heal state, skipped
//! fixes and terminal capabilities. Offers to fetch what is missing, only with a terminal or `--yes`.
//! `--orphans --kill` signals only processes carrying that engagement's `BESKAR_ENGAGEMENT` marker,
//! and only while its lock is free. Nothing is killed by name or bare pid.
use super::ensure_root;
use crate::tools::{self, LogEntry, ToolDef};
use crate::tui::caps::{CapsOpts, ColorFrom, ColorTier, Detection, GlyphFrom, GlyphTier};
use crate::lane::render::WORDLISTS;
use crate::{bootstrap, heal, out, scope, ui};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: beskar doctor [--yes] [--color auto|truecolor|256|16|none] [--ascii] | --heal [--yes] | --log [file] | --orphans [--engagement <id> [--kill]]";

/// The install-log `outcome` of a fix that unattended heal skipped because it is not in the
/// catalog ("needs approval: ..."). Heal logs it with `tools::log_heal_attempt`, the command in
/// `cmd` and the reason in `stderr_tail`.
pub const SKIPPED_FIX_OUTCOME: &str = "needs_approval";

#[derive(Clone, Debug, PartialEq, Eq)]
enum Cmd {
    Report { yes: bool },
    Heal { yes: bool },
    Log { path: Option<String> },
    Orphans { engagement: Option<i64>, kill: bool },
}

fn parse(args: &[String]) -> Result<Cmd, String> {
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let yes = has("--yes") || has("-y");
    let engagement = match args.iter().position(|a| a == "--engagement") {
        None => None,
        Some(i) => match args.get(i + 1).map(|v| v.parse::<i64>()) {
            Some(Ok(id)) if id > 0 => Some(id),
            _ => return Err("--engagement needs an engagement id (a number from `beskar engagements`)".into()),
        },
    };
    let kill = has("--kill");
    if has("--orphans") {
        if kill && engagement.is_none() {
            return Err("--kill needs --engagement <id>: orphans are killed one engagement at a time".into());
        }
        return Ok(Cmd::Orphans { engagement, kill });
    }
    if kill || engagement.is_some() {
        return Err("--engagement and --kill go with --orphans: beskar doctor --orphans --engagement <id> --kill".into());
    }
    if has("--heal") {
        return Ok(Cmd::Heal { yes });
    }
    if let Some(i) = args.iter().position(|a| a == "--log") {
        return Ok(Cmd::Log { path: args.get(i + 1).filter(|a| !a.starts_with('-')).cloned() });
    }
    Ok(Cmd::Report { yes })
}

pub fn run(args: &[String]) -> i32 {
    let caps_opts = match CapsOpts::from_args(args) {
        Ok(o) => o,
        Err(e) => {
            ui::fail(&e);
            eprintln!("  {}", USAGE);
            return 2;
        }
    };
    match parse(args) {
        Ok(Cmd::Report { yes }) => report(yes, &caps_opts),
        Ok(Cmd::Heal { yes }) => heal_pass(yes),
        Ok(Cmd::Log { path }) => log(path.as_deref()),
        Ok(Cmd::Orphans { engagement, kill }) => orphans(&crate::store::data_dir(), engagement, kill),
        Err(e) => {
            ui::fail(&e);
            eprintln!("  {}", USAGE);
            2
        }
    }
}

// ---------------------------------------------------------------------------------------------
// beskar doctor
// ---------------------------------------------------------------------------------------------

/// The report, section by section, then the offer to fetch what is missing.
fn report(yes: bool, caps_opts: &CapsOpts) -> i32 {
    // Re-exec'd after sudo elevation: ensure_root() replaces this process, so the banner and the
    // full armory scan already ran once in the unprivileged pass. Skip straight to the installs.
    if let Ok(csv) = std::env::var("BESKAR_TOOLS_MISSING") {
        let missing = from_csv(&csv);
        ui::info(&format!("elevated — installing {} tool(s)", missing.len()));
        install_missing(&missing, yes);
        return 0;
    }
    ui::banner();
    let missing = armory();
    println!();
    sandbox_section();
    println!();
    heal_section();
    println!();
    caps_section(caps_opts);
    println!();
    fetch_missing(&missing, yes)
}

/// The catalog tools to fetch: missing ones, except on-demand tools, which a lane installs when it
/// first needs them.
fn to_fetch(catalog: &'static [ToolDef], present: impl Fn(&str) -> bool) -> Vec<&'static ToolDef> {
    catalog.iter().filter(|d| !tools::on_demand(d.name) && !present(d.name)).collect()
}

/// The elevated pass's tool list, as the unprivileged pass handed it over. On-demand and unknown
/// names are dropped.
fn from_csv(csv: &str) -> Vec<&'static ToolDef> {
    csv.split(',').filter(|n| !tools::on_demand(n)).filter_map(|n| tools::CATALOG.iter().find(|d| d.name == n)).collect()
}

/// Print the armory and the wordlists; return the tools to fetch.
fn armory() -> Vec<&'static ToolDef> {
    println!("  {}", ui::gold("ARMORY INVENTORY"));
    println!();
    let mut cat = "";
    let path_dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    for d in tools::CATALOG {
        if d.cat != cat {
            cat = d.cat;
            println!("  {}", ui::steel(&cat.to_uppercase()));
        }
        match tools::find(d.name) {
            Some(p) => {
                let off = p.parent().map(|par| !path_dirs.iter().any(|x| x == par)).unwrap_or(false);
                let note = if off { ui::orange("  (off your PATH, still used)") } else { String::new() };
                println!("    {} {:<14} {}{}", ui::green("✓"), d.name, ui::dim(&p.display().to_string()), note);
            }
            None if tools::on_demand(d.name) => {
                println!("    {} {:<14} {}", ui::steel("◌"), d.name, ui::dim("fetched when a lane first needs it"));
            }
            None => match tools::misfit(d.name) {
                Some((p, lacks)) => println!("    {} {:<14} {}  {}", ui::orange("!"), d.name, ui::dim(&p.display().to_string()), ui::orange(&format!("doesn't take {}, needs replacing", lacks.join(" ")))),
                None => println!("    {} {:<14} {}", ui::red("✗"), d.name, ui::dim(d.desc)),
            },
        }
    }
    println!();
    // the lanes' `{wl:NAME}` lists (`lane::render::WORDLISTS`)
    for (name, cands) in WORDLISTS {
        match cands.iter().find(|p| Path::new(p).exists()) {
            Some(p) => println!("    {} wordlist {:<10} {}", ui::green("✓"), name, ui::dim(p)),
            None => println!("    {} wordlist {:<10} {}", ui::red("✗"), name, ui::dim("(seclists)")),
        }
    }
    to_fetch(tools::CATALOG, |n| tools::find(n).is_some())
}

/// Whether bwrap confines fetch-class lanes here, as `exec::child` decides it for a hunt.
fn sandbox_section() {
    println!("  {}", ui::gold("LANE SANDBOX"));
    match sandbox_available() {
        Some(true) => println!("    {} bwrap works: downloads stay inside their lane dir", ui::green("✓")),
        Some(false) => {
            println!("    {} bubblewrap is missing or blocked here: downloads run unsandboxed, as you", ui::orange("!"));
        }
        None => println!("    {} {}", ui::dim("·"), ui::dim("Linux only")),
    }
}

#[cfg(unix)]
fn sandbox_available() -> Option<bool> {
    let dir = tempfile::tempdir().ok()?;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
    Some(rt.block_on(crate::exec::child::sandbox_available(dir.path())))
}

#[cfg(not(unix))]
fn sandbox_available() -> Option<bool> {
    None
}

/// The self-heal cadence and the fixes it skipped.
fn heal_section() {
    println!("  {}", ui::gold("SELF-HEAL"));
    if heal::is_due(heal::DEFAULT_INTERVAL_SECS) {
        println!("    {} a pass is due: the next hunt runs one in the background, or run `beskar doctor --heal` now", ui::orange("!"));
    } else {
        println!("    {} a pass ran within the last 24 h", ui::green("✓"));
    }
    print_skipped_fixes(&skipped_fixes(&tools::read_log()));
}

/// The fixes heal skipped, newest sighting of each `(tool, command)` only, oldest first.
fn skipped_fixes(log: &[LogEntry]) -> Vec<&LogEntry> {
    let mut out: Vec<&LogEntry> = Vec::new();
    for e in log.iter().filter(|e| e.outcome == SKIPPED_FIX_OUTCOME) {
        out.retain(|o| !(o.tool == e.tool && o.cmd == e.cmd));
        out.push(e);
    }
    out
}

fn print_skipped_fixes(fixes: &[&LogEntry]) {
    if fixes.is_empty() {
        println!("    {} nothing waiting for you", ui::green("✓"));
        return;
    }
    println!("    {} heal skipped these: they are not catalog fixes, so they need you (never run unattended)", ui::orange("!"));
    for e in fixes {
        println!("      {} {}: {}  {}", ui::orange("needs approval:"), e.tool, ui::steel(&ui::trunc(&e.cmd, 100)), ui::dim(&e.ts));
        if let Some(why) = e.stderr_tail.lines().map(str::trim).find(|l| !l.is_empty()) {
            println!("        {}", ui::dim(&ui::trunc(why, 110)));
        }
    }
}

/// How a terminal line reads: fine, worth a look, or plain information.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
    Ok,
    Warn,
    Info,
}

/// The terminal capabilities the TUI detects here. Read-only: it asks the tmux server a few
/// questions and changes nothing.
fn caps_section(opts: &CapsOpts) {
    println!("  {}", ui::gold("TERMINAL"));
    for (mark, label, text) in caps_lines(&Detection::detect(opts)) {
        let m = match mark {
            Mark::Ok => ui::green("✓"),
            Mark::Warn => ui::orange("!"),
            Mark::Info => ui::dim("·"),
        };
        println!("    {} {:<12} {}", m, label, text);
    }
}

fn caps_lines(d: &Detection) -> Vec<(Mark, &'static str, String)> {
    let mut out = Vec::new();
    let tier = d.caps.color.label();
    let detected = d.terminal_tier.label();
    let env = match (&d.term, &d.colorterm) {
        (Some(t), Some(c)) => format!("TERM={} COLORTERM={}", t, c),
        (Some(t), None) => format!("TERM={}", t),
        (None, Some(c)) => format!("TERM unset, COLORTERM={}", c),
        (None, None) => "TERM unset".to_string(),
    };
    let rich = |t: ColorTier| if t >= ColorTier::Ansi256 { Mark::Ok } else if t == ColorTier::Ansi16 { Mark::Info } else { Mark::Warn };
    let colour = match d.color_from {
        ColorFrom::Flag => (Mark::Info, format!("{} (--color; detected: {})", tier, detected)),
        ColorFrom::BeskarColor => (Mark::Info, format!("{} (BESKAR_COLOR; detected: {})", tier, detected)),
        ColorFrom::NoColorEnv => (Mark::Info, format!("none (NO_COLOR is set; this terminal could show {})", detected)),
        ColorFrom::NoTty => (Mark::Info, format!("none here: stdout is not a terminal, so a hunt prints plain text. a terminal with {} gets {}", env, detected)),
        ColorFrom::TermProfile => (rich(d.caps.color), format!("{} ({})", tier, env)),
        ColorFrom::Tmux => (rich(d.caps.color), format!("{} (inside tmux, {})", tier, env)),
        ColorFrom::SupportsColor => (rich(d.caps.color), format!("{} ({}; from supports-color)", tier, env)),
    };
    out.push((colour.0, "colour tier", colour.1));
    if let Some(bad) = &d.bad_beskar_color {
        out.push((Mark::Warn, "BESKAR_COLOR", format!("`{}` is not a tier (auto, truecolor, 256, 16, none): ignored", bad)));
    }
    let glyphs = match (d.caps.glyphs, d.glyphs_from) {
        (GlyphTier::C, _) => (Mark::Info, "C ascii: 7-bit only (--ascii)".to_string()),
        (GlyphTier::B, GlyphFrom::TermLinux) => (Mark::Info, "B box: TERM=linux, the console font has no braille".to_string()),
        (GlyphTier::B, _) => (Mark::Info, "B box: light and double frames, shades".to_string()),
        (GlyphTier::A, _) => (Mark::Ok, "A full: box, block and braille glyphs (the TUI checks braille width when it starts)".to_string()),
    };
    out.push((glyphs.0, "glyph tier", glyphs.1));
    match (&d.tmux, d.caps.tmux) {
        (_, false) => out.push((Mark::Info, "tmux", "not inside tmux".to_string())),
        (None, true) => out.push((Mark::Warn, "tmux", "inside tmux, but the tmux server did not answer".to_string())),
        (Some(t), true) => {
            let v = t.version.as_deref().map(|v| format!("tmux {}", v)).unwrap_or_else(|| "tmux".to_string());
            if t.rgb {
                out.push((Mark::Ok, "tmux", format!("{}: passes RGB colour ({})", v, t.rgb_from)));
            } else {
                out.push((Mark::Warn, "tmux", format!("{}: no RGB ({}), colours stop at 256. ~/.tmux.conf: set -as terminal-features ',*:RGB'", v, t.rgb_from)));
            }
            let pass = match t.passthrough.as_deref() {
                Some(p @ ("on" | "all")) => (Mark::Ok, format!("allow-passthrough {}", p)),
                Some(p) => (Mark::Info, format!("allow-passthrough {}: the look does not need it; only terminal queries from inside tmux do", p)),
                None => (Mark::Info, "tmux did not say (allow-passthrough needs tmux 3.3 or later)".to_string()),
            };
            out.push((pass.0, "passthrough", pass.1));
        }
    }
    let ssh = match d.ssh_var {
        Some(var) => format!("over SSH ({}): the animation clock starts at 20 fps and steps down on a slow link", var),
        None if d.caps.tmux => "local; inside tmux the animation clock starts at 20 fps".to_string(),
        None => "local session: the animation clock starts at 30 fps".to_string(),
    };
    out.push((Mark::Info, "ssh", ssh));
    let calm = match d.calm {
        Some(why) => (Mark::Info, format!("on ({}): no ambient motion, instant transitions, high contrast", why.label())),
        None => (Mark::Ok, "off: rich effects. --calm or BESKAR_CALM=1 turns them off".to_string()),
    };
    out.push((calm.0, "calm", calm.1));
    out.push((Mark::Info, "overrides", "--color auto|truecolor|256|16|none · BESKAR_COLOR · NO_COLOR · --ascii · --calm · BESKAR_CALM".to_string()));
    out
}

/// Offer to fetch the missing tools (and seclists). Nothing is fetched without a terminal to ask
/// on, unless `--yes` says so.
fn fetch_missing(missing: &[&'static ToolDef], yes: bool) -> i32 {
    let wordlist_missing = WORDLISTS.iter().any(|(_, cands)| !cands.iter().any(|p| Path::new(p).exists()));
    if missing.is_empty() && !wordlist_missing {
        ui::win("armory full. nothing to fetch. we are so back.");
        return 0;
    }
    if !yes && !std::io::stdin().is_terminal() {
        ui::info(&format!(
            "{} tool(s){} missing. nothing is fetched without a terminal: run `beskar doctor` in one, or `beskar doctor --yes`.",
            missing.len(),
            if wordlist_missing { " and a wordlist" } else { "" }
        ));
        return 0;
    }
    let csv = missing.iter().map(|d| d.name).collect::<Vec<_>>().join(",");
    ensure_root("fetching missing tools", Some(("BESKAR_TOOLS_MISSING", csv)));
    install_missing(missing, yes);
    0
}

/// Install each missing catalog tool (per-tool spinner comes from tools::install), then seclists if a wordlist is absent.
fn install_missing(missing: &[&ToolDef], yes: bool) {
    let mut boot = bootstrap::Boot::new(yes);
    let out = out::Out::plain();
    ui::info(&format!("{} tool(s) missing. fetching the ones you say yes to.", missing.len()));
    for d in missing {
        if tools::methods_for(d.name).is_empty() {
            println!("    {} {} no install route on this box", ui::dim("·"), d.name);
            tools::log_no_route(d.name);
            continue;
        }
        boot.ensure(d.name, &out);
    }
    for (name, cands) in WORDLISTS {
        if !cands.iter().any(|p| Path::new(p).exists()) {
            boot.install_pkg("seclists", &format!("wordlist `{}` missing", name), &out);
            break;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// beskar doctor --heal / --log
// ---------------------------------------------------------------------------------------------

/// One forced heal pass, then the range refresh, then what is still missing or old. Exit 1 when a tool is missing.
fn heal_pass(yes: bool) -> i32 {
    ensure_root("updating every tool", None);
    ui::banner();
    println!("  {}", ui::gold("SELF-HEAL"));
    println!("  {}", ui::dim("every tool: fetch it, update it, or fix it"));
    println!();
    let out = out::Out::plain();
    let rep = heal::self_heal(&out, yes);
    println!();
    println!("  {}", ui::gold("THIRD-PARTY RANGES"));
    // Called outside any async runtime: `refresh` is blocking and may drive its own.
    match scope::ranges::refresh() {
        Ok(()) => ui::win("CDN, cloud and SaaS ranges are fresh."),
        Err(e) => ui::warn(&format!("range refresh failed ({}); the bundled snapshot stays in use", e)),
    }
    let log = tools::read_log();
    let fixes = skipped_fixes(&log);
    if !fixes.is_empty() {
        println!();
        println!("  {}", ui::gold("SKIPPED FIXES"));
        print_skipped_fixes(&fixes);
    }
    println!();
    println!("  {}", ui::gold("RESULT"));
    tools::forget();
    let (missing, old) = shortfall(&rep, &|name| tools::find(name).is_some());
    for (mark, names) in [(ui::red("missing"), &missing), (ui::orange("not updated"), &old)] {
        for (name, why) in names {
            println!("    {} {}  {}", mark, name, ui::dim(&reason(why)));
        }
    }
    if missing.is_empty() && old.is_empty() {
        println!("    {} every tool is here and up to date", ui::green("✓"));
        return 0;
    }
    println!("    {}", ui::dim("details: beskar doctor --log"));
    i32::from(!missing.is_empty())
}

/// Tool errors say why at the end.
fn reason(e: &str) -> String {
    const MAX: usize = 130;
    match e.chars().count().checked_sub(MAX) {
        Some(cut) if cut > 0 => format!("…{}", e.chars().skip(cut).collect::<String>().trim_start()),
        _ => e.to_string(),
    }
}

type Named = Vec<(&'static str, String)>;

/// What a pass left behind: tools that still aren't here, and tools it couldn't update.
fn shortfall(rep: &heal::HealReport, present: &dyn Fn(&str) -> bool) -> (Named, Named) {
    let why = |name: &str| rep.failed.iter().find(|(n, _)| *n == name).map(|(_, e)| e.clone());
    let wanted = tools::CATALOG.iter().map(|d| d.name).filter(|n| !tools::on_demand(n));
    let (here, gone): (Vec<_>, Vec<_>) = wanted.partition(|n| present(n));
    let missing = gone.into_iter().map(|n| (n, why(n).unwrap_or_else(|| if rep.declined.contains(&n) { "you said no" } else { "not tried" }.into()))).collect();
    (missing, here.into_iter().filter_map(|n| why(n).map(|w| (n, w))).collect())
}

fn log(path: Option<&str>) -> i32 {
    let rendered = tools::render_log();
    match path {
        Some(path) => match std::fs::write(path, &rendered) {
            Ok(()) => ui::win(&format!("install log written to {}", path)),
            Err(e) => {
                ui::fail(&format!("couldn't write {}: {}", path, e));
                return 1;
            }
        },
        None => {
            println!("  {}", ui::gold(&format!("INSTALL LOG — {}", tools::log_path().display())));
            print!("{}", rendered);
        }
    }
    0
}

// ---------------------------------------------------------------------------------------------
// beskar doctor --orphans
// ---------------------------------------------------------------------------------------------

#[cfg(not(unix))]
fn orphans(_data_dir: &Path, _engagement: Option<i64>, _kill: bool) -> i32 {
    ui::fail("process control needs Linux: `beskar doctor --orphans` only runs there");
    1
}

/// List (or, with `kill`, remove) the lane processes a dead hunt of `engagement` left behind.
/// Without an engagement, every engagement whose marker a visible process carries is listed.
#[cfg(unix)]
fn orphans(data_dir: &Path, engagement: Option<i64>, kill: bool) -> i32 {
    use crate::exec::procs::{Orphan, OrphanKillError, ProcRegistry};
    let print = |e: i64, found: &[Orphan]| {
        println!("    {} {} process(es)", ui::orange(&format!("engagement #{}:", e)), found.len());
        for o in found {
            println!("      {:>7}  {}", o.pid, ui::dim(&ui::trunc(&o.cmdline, 110)));
        }
    };
    println!("  {}", ui::gold("ORPHANED LANE PROCESSES"));
    if !crate::sys::is_root() {
        println!("  {}", ui::dim("as a non-root user only your own processes are visible"));
    }
    match (engagement, kill) {
        (Some(e), true) => match ProcRegistry::kill_orphans(data_dir, e) {
            Ok(gone) if gone.is_empty() => {
                ui::meh(&format!("engagement #{}: no leftover processes. nothing signalled.", e));
                0
            }
            Ok(gone) => {
                print(e, &gone);
                ui::win(&format!("engagement #{}: {} leftover process(es) got SIGTERM, then SIGKILL after the grace period", e, gone.len()));
                0
            }
            Err(OrphanKillError::LockHeld) => {
                ui::fail(&format!("engagement #{} is running (its lock is held): those processes belong to its hunt. nothing signalled.", e));
                1
            }
            Err(OrphanKillError::Io(err)) => {
                ui::fail(&format!("cannot take engagement #{}'s lock ({}). nothing signalled.", e, err));
                1
            }
        },
        (Some(e), false) => {
            let found = ProcRegistry::orphans(e);
            if found.is_empty() {
                ui::meh(&format!("engagement #{}: no leftover processes", e));
            } else {
                print(e, &found);
                kill_hint(e);
            }
            0
        }
        (None, _) => {
            let mut any = false;
            for e in marked_engagements() {
                let found = ProcRegistry::orphans(e);
                if !found.is_empty() {
                    any = true;
                    print(e, &found);
                    kill_hint(e);
                }
            }
            if !any {
                ui::meh("no leftover lane processes: nothing visible carries a BESKAR_ENGAGEMENT marker");
            }
            0
        }
    }
}

#[cfg(unix)]
fn kill_hint(e: i64) {
    println!(
        "      {}",
        ui::dim(&format!("if engagement #{}'s hunt is dead: beskar doctor --orphans --engagement {} --kill  (refused while its lock is held)", e, e))
    );
}

/// The engagement ids that visible processes carry in `BESKAR_ENGAGEMENT` (beskar itself aside).
#[cfg(unix)]
fn marked_engagements() -> std::collections::BTreeSet<i64> {
    use crate::exec::child::ENV_ENGAGEMENT;
    use crate::sys;
    let me = sys::my_pid();
    sys::proc_table()
        .into_iter()
        .filter(|p| p.pid > 1 && p.pid != me && p.alive())
        .filter_map(|p| sys::proc_env_var(p.pid, ENV_ENGAGEMENT)?.trim().parse::<i64>().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn flags_parse_and_kill_needs_an_engagement() {
        assert_eq!(parse(&args(&[])), Ok(Cmd::Report { yes: false }));
        assert_eq!(parse(&args(&["-y"])), Ok(Cmd::Report { yes: true }));
        assert_eq!(parse(&args(&["--heal", "--yes"])), Ok(Cmd::Heal { yes: true }));
        assert_eq!(parse(&args(&["--log"])), Ok(Cmd::Log { path: None }));
        assert_eq!(parse(&args(&["--log", "/tmp/x.log"])), Ok(Cmd::Log { path: Some("/tmp/x.log".into()) }));
        assert_eq!(parse(&args(&["--orphans"])), Ok(Cmd::Orphans { engagement: None, kill: false }));
        assert_eq!(parse(&args(&["--orphans", "--engagement", "7"])), Ok(Cmd::Orphans { engagement: Some(7), kill: false }));
        assert_eq!(parse(&args(&["--orphans", "--engagement", "7", "--kill"])), Ok(Cmd::Orphans { engagement: Some(7), kill: true }));
        assert!(parse(&args(&["--orphans", "--kill"])).is_err(), "never a kill across engagements");
        assert!(parse(&args(&["--kill", "--engagement", "7"])).is_err(), "--kill only with --orphans");
        assert!(parse(&args(&["--orphans", "--engagement"])).is_err());
        assert!(parse(&args(&["--orphans", "--engagement", "x"])).is_err());
        assert!(parse(&args(&["--orphans", "--engagement", "0"])).is_err());
        assert!(parse(&args(&["--orphans", "--engagement", "-3", "--kill"])).is_err());
    }

    #[test]
    fn the_result_names_what_is_missing_and_what_is_old() {
        let rep = heal::HealReport { failed: vec![("gowitness", "no route".into()), ("netexec", "not updated".into())], declined: vec!["ffuf"], ..Default::default() };
        let (missing, old) = shortfall(&rep, &|n| !["gowitness", "ffuf", "nmap", "wpscan"].contains(&n));
        assert_eq!(missing, [("nmap", "not tried".to_string()), ("gowitness", "no route".into()), ("ffuf", "you said no".into())], "wpscan comes when a lane needs it");
        assert_eq!(old, [("netexec", "not updated".to_string())]);
        let long = format!("go install {}: connect: connection refused", "x/".repeat(100));
        assert!(reason(&long).starts_with('…') && reason(&long).ends_with("connection refused"));
        assert_eq!(reason("no route"), "no route");
    }

    /// doctor never pre-installs an on-demand tool, not even after the sudo re-exec hands the list
    /// over in `BESKAR_TOOLS_MISSING`.
    #[test]
    fn on_demand_tools_are_never_fetched() {
        let on_demand: Vec<&str> = tools::CATALOG.iter().map(|d| d.name).filter(|n| tools::on_demand(n)).collect();
        assert!(!on_demand.is_empty());
        let all_missing = to_fetch(tools::CATALOG, |_| false);
        assert!(all_missing.iter().all(|d| !tools::on_demand(d.name)));
        assert_eq!(all_missing.len(), tools::CATALOG.len() - on_demand.len(), "every other missing tool is offered");
        assert!(to_fetch(tools::CATALOG, |_| true).is_empty());
        let csv = tools::CATALOG.iter().map(|d| d.name).chain(["not-a-tool"]).collect::<Vec<_>>().join(",");
        let elevated = from_csv(&csv);
        assert_eq!(elevated.len(), all_missing.len());
        assert!(elevated.iter().all(|d| !tools::on_demand(d.name)));
    }

    fn entry(tool: &str, cmd: &str, outcome: &str, ts: &str) -> LogEntry {
        LogEntry { ts: ts.into(), tool: tool.into(), method: "fix".into(), cmd: cmd.into(), exit_code: None, outcome: outcome.into(), stderr_tail: "ModuleNotFoundError: No module named 'impacket'".into() }
    }

    #[test]
    fn skipped_fixes_are_the_needs_approval_entries_latest_first_seen_once() {
        let log = vec![
            entry("netexec", "pip install impacket", SKIPPED_FIX_OUTCOME, "1"),
            entry("nuclei", "go install nuclei", "success", "2"),
            entry("wpscan", "gem install x", SKIPPED_FIX_OUTCOME, "3"),
            entry("netexec", "pip install impacket", SKIPPED_FIX_OUTCOME, "4"),
            entry("netexec", "apt-get install python3-x", "failed", "5"),
        ];
        let got: Vec<(&str, &str)> = skipped_fixes(&log).iter().map(|e| (e.tool.as_str(), e.ts.as_str())).collect();
        assert_eq!(got, vec![("wpscan", "3"), ("netexec", "4")]);
        assert!(skipped_fixes(&[]).is_empty());
    }

    fn lines(pairs: &[(&str, &str)], tty: bool, opts: &CapsOpts) -> Vec<(Mark, &'static str, String)> {
        caps_lines(&Detection::from_probe(&crate::tui::caps::Probe::from_env(pairs, tty), opts))
    }

    fn line<'a>(ls: &'a [(Mark, &'static str, String)], label: &str) -> &'a (Mark, &'static str, String) {
        ls.iter().find(|l| l.1 == label).unwrap_or_else(|| panic!("no `{}` line in {:?}", label, ls))
    }

    /// The TERMINAL section reports the colour tier, the glyph tier, tmux RGB/passthrough, SSH and
    /// calm, with the reason for each.
    #[test]
    fn terminal_section_reports_tier_tmux_and_ssh() {
        let none = CapsOpts::default();
        let ls = lines(&[("TERM", "xterm-256color"), ("SSH_CONNECTION", "10.0.2.2 5000 10.0.2.15 22")], true, &none);
        assert_eq!(line(&ls, "colour tier"), &(Mark::Ok, "colour tier", "256 (TERM=xterm-256color)".to_string()));
        assert_eq!(line(&ls, "glyph tier").0, Mark::Ok);
        assert!(line(&ls, "ssh").2.starts_with("over SSH (SSH_CONNECTION)"));
        assert_eq!(line(&ls, "tmux").2, "not inside tmux");
        assert_eq!(line(&ls, "calm").0, Mark::Ok);

        // no terminal: plain mode, and what a terminal would get
        let ls = lines(&[("TERM", "xterm-256color")], false, &none);
        assert_eq!(line(&ls, "colour tier").2, "none here: stdout is not a terminal, so a hunt prints plain text. a terminal with TERM=xterm-256color gets 256");
        assert!(line(&ls, "calm").2.starts_with("on (no terminal)"));

        // overrides and NO_COLOR
        let flag = CapsOpts { color: crate::tui::caps::ColorChoice::Tier(ColorTier::Ansi16), ascii: true, ..CapsOpts::default() };
        let ls = lines(&[("TERM", "xterm-256color"), ("COLORTERM", "truecolor")], true, &flag);
        assert_eq!(line(&ls, "colour tier").2, "16 (--color; detected: truecolor)");
        assert_eq!(line(&ls, "glyph tier").2, "C ascii: 7-bit only (--ascii)");
        let ls = lines(&[("TERM", "xterm-256color"), ("NO_COLOR", "1"), ("BESKAR_COLOR", "mauve")], true, &none);
        assert_eq!(line(&ls, "colour tier").2, "none (NO_COLOR is set; this terminal could show 256)");
        assert_eq!(line(&ls, "BESKAR_COLOR").0, Mark::Warn);
        assert!(line(&ls, "calm").2.starts_with("on (NO_COLOR)"));
        let ls = lines(&[("TERM", "linux")], true, &none);
        assert_eq!(line(&ls, "glyph tier").2, "B box: TERM=linux, the console font has no braille");

        // tmux with and without RGB
        let env = [("TERM", "tmux-256color"), ("TMUX", "/tmp/tmux-1000/default,1,0")];
        let mut probe = crate::tui::caps::Probe::from_env(&env, true);
        probe.tmux = Some(crate::tui::caps::TmuxInfo { version: Some("3.4".into()), rgb: false, rgb_from: "client features", passthrough: Some("off".into()) });
        let ls = caps_lines(&Detection::from_probe(&probe, &none));
        assert_eq!(line(&ls, "colour tier").2, "256 (inside tmux, TERM=tmux-256color)");
        assert_eq!(line(&ls, "tmux").0, Mark::Warn);
        assert!(line(&ls, "tmux").2.starts_with("tmux 3.4: no RGB (client features), colours stop at 256"));
        assert!(line(&ls, "passthrough").2.starts_with("allow-passthrough off"));
        assert_eq!(line(&ls, "ssh").2, "local; inside tmux the animation clock starts at 20 fps");
        probe.tmux = Some(crate::tui::caps::TmuxInfo { version: Some("3.4".into()), rgb: true, rgb_from: "client features", passthrough: Some("on".into()) });
        let ls = caps_lines(&Detection::from_probe(&probe, &none));
        assert_eq!(line(&ls, "colour tier").2, "truecolor (inside tmux, TERM=tmux-256color)");
        assert_eq!(line(&ls, "tmux"), &(Mark::Ok, "tmux", "tmux 3.4: passes RGB colour (client features)".to_string()));
        assert_eq!(line(&ls, "passthrough"), &(Mark::Ok, "passthrough", "allow-passthrough on".to_string()));
    }

    #[test]
    fn a_bad_color_flag_is_a_usage_error() {
        assert_eq!(run(&args(&["--color", "mauve"])), 2);
    }

    /// `--orphans --kill` acts through `ProcRegistry::kill_orphans`: refused while the engagement's
    /// lock is held, and it never touches another engagement's processes or beskar's own children.
    #[cfg(unix)]
    mod unix {
        use super::super::*;
        use crate::exec::child::{ENV_ENGAGEMENT, ENV_LANE_RUN};
        use crate::sys;
        use std::process::{Child, Command};

        const TEST_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

        /// Engagement ids no real hunt uses, unique per test process and per test.
        fn eng(n: i64) -> i64 {
            8_200_000_000 + i64::from(sys::my_pid()) * 100 + n
        }

        fn marked_child(engagement: i64) -> Child {
            use std::os::unix::process::CommandExt;
            Command::new("sh")
                .args(["-c", "exec sleep 30"])
                .env("PATH", TEST_PATH)
                .env(ENV_ENGAGEMENT, engagement.to_string())
                .env(ENV_LANE_RUN, "1")
                .process_group(0)
                .spawn()
                .expect("spawn sh")
        }

        /// A marked `sleep` that is not our child: `sh` starts it in a new session and exits.
        /// `None` when it re-parented to this process (another test made it a subreaper).
        fn marked_orphan(engagement: i64) -> Option<(i32, u64)> {
            let out = Command::new("sh")
                .args(["-c", "setsid sleep 30 </dev/null >/dev/null 2>&1 & echo $!"])
                .env("PATH", TEST_PATH)
                .env(ENV_ENGAGEMENT, engagement.to_string())
                .env(ENV_LANE_RUN, "1")
                .output()
                .expect("spawn sh");
            let pid: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().expect("pid");
            let p = wait_for(|| sys::proc_info(pid).filter(|p| sys::proc_env_var(pid, ENV_ENGAGEMENT).is_some() && p.alive())).expect("orphan started");
            if p.ppid == sys::my_pid() {
                let _ = sys::signal_pid(pid, p.start, Some(sys::Sig::SIGKILL));
                wait_for(|| sys::reap_pid(pid).then_some(()));
                return None;
            }
            Some((pid, p.start))
        }

        fn wait_for<T>(mut f: impl FnMut() -> Option<T>) -> Option<T> {
            for _ in 0..100 {
                if let Some(v) = f() {
                    return Some(v);
                }
                std::thread::sleep(std::time::Duration::from_millis(30));
            }
            f()
        }

        fn alive(pid: i32, start: u64) -> bool {
            sys::proc_info(pid).is_some_and(|p| p.start == start && p.alive())
        }

        #[test]
        fn kill_is_refused_while_the_lock_is_held_and_spares_beskars_own_children() {
            let e = eng(1);
            let data = tempfile::tempdir().unwrap();
            let mut child = marked_child(e);
            let pid = child.id() as i32;
            assert!(wait_for(|| marked_engagements().contains(&e).then_some(())).is_some(), "the marker is visible");
            assert_eq!(orphans(data.path(), None, false), 0, "listing");
            assert_eq!(orphans(data.path(), Some(e), false), 0, "listing one engagement");

            let held = sys::try_lock_exclusive(&crate::sched::control::lock_path(data.path(), e)).unwrap().unwrap();
            assert_eq!(orphans(data.path(), Some(e), true), 1, "the hunt is alive: refused");
            drop(held);
            assert_eq!(orphans(data.path(), Some(e), true), 0);
            assert!(sys::proc_info(pid).is_some_and(|p| p.alive()), "doctor never signals its own children");
            let _ = child.kill();
            let _ = child.wait();
        }

        #[test]
        fn kill_removes_only_that_engagements_orphans() {
            let (mine, other) = (eng(2), eng(3));
            let data = tempfile::tempdir().unwrap();
            let skipped = || eprintln!("skipped: this test process is a subreaper, so no process can be orphaned away from it");
            let Some((a, a_start)) = marked_orphan(mine) else { return skipped() };
            let Some((b, b_start)) = marked_orphan(other) else {
                assert_eq!(orphans(data.path(), Some(mine), true), 0);
                return skipped();
            };
            // the hunt of `mine` is still alive: nothing is signalled
            let held = sys::try_lock_exclusive(&crate::sched::control::lock_path(data.path(), mine)).unwrap().unwrap();
            assert_eq!(orphans(data.path(), Some(mine), true), 1);
            assert!(alive(a, a_start) && alive(b, b_start));
            drop(held);
            // its hunt is dead: its orphan goes, the other engagement's stays
            assert_eq!(orphans(data.path(), Some(mine), true), 0);
            assert!(wait_for(|| (!alive(a, a_start)).then_some(())).is_some(), "the orphan of #{} is gone", mine);
            assert!(alive(b, b_start), "another engagement's process is never touched");
            // clean up through the same API
            assert_eq!(orphans(data.path(), Some(other), true), 0);
            assert!(wait_for(|| (!alive(b, b_start)).then_some(())).is_some());
        }
    }
}
