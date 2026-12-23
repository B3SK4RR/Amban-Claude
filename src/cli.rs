//! Help text and flag parsing. [`parse_hunt`] parses the hunt (`beskar <target> [flags]`,
//! `beskar hunt <target>`) into [`HuntOpts`].
use crate::lane::model::Mode;
use crate::{engagement, store, target, ui};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

pub fn help() {
    ui::banner();
    for (title, lines) in HELP {
        println!("  {}", ui::gold(title));
        for l in lines.lines() {
            println!("    {}", l);
        }
        println!();
    }
    println!("  {}", ui::dim(&format!("data: {}", store::data_dir().display())));
    println!("  {}", ui::dim(&format!("config: {}", store::config_dir().display())));
    println!();
}

const HELP: [(&str, &str); 6] = [
    (
        "USAGE",
        "\
beskar <target> [flags]     hunt an IP, hostname or URL
beskar show <target>        the report
beskar export --wbird       wbird.json, for the post-foothold side
beskar engagements          every hunt on record
beskar history              every target on record
beskar diff <a> <b>         what changed between two engagements
beskar lanes                what it runs, and when. --check <file> tests your own
beskar teach <match> <note> leave yourself a note for next time
beskar lessons              what it learned so far
beskar scope add|exclude|reload|show   edit scope, also mid-hunt
beskar hosts [--clean]      its /etc/hosts entries
beskar doctor [--yes]       check the tools, fetch what's missing
beskar doctor --heal        update every tool. --log shows what happened
beskar update               newest beskar and its tools. --check looks, --rollback undoes",
    ),
    (
        "HUNT",
        "\
--loud | --stealth          fast and parallel, or slow and one at a time
--scope <list>              CIDRs, IPs, domains, *.domains. empty: the target's whole org
--exclude <list>            never touch these
--scope-file <toml>         both, from a file
--ip <addr>                 for a hostname that doesn't resolve
--proxy <url>               socks5:// or http://. lanes that can't use it are skipped
--nuclei                    yes to the nuclei question (it can write to the target or break it)
--confirm-noisy             ask before every noisy lane
--evidence-probes           don't ask before a certificate check on a new address
--no-osint | --offline      no OSINT lookups, or no traffic at all besides the target
--authorized                you have permission. skips the prompt
--unattended                nobody is watching: questions stay open, exit 3",
    ),
    (
        "ENGAGEMENTS",
        "\
--resume <id|label>         pick up where it stopped, same scope and approvals
--engagement <id|label>     hunt inside this one
--new                       don't reopen a known one
--label <text>              name it",
    ),
    (
        "TUNING",
        "\
--parallel <n>              lanes at once in loud (default: cpus, max 8)
--max-time <dur>            90m, 2h, 3600 (default 12h)
--max-depth <n>             hops from the target before it asks (default 6)
--force                     rerun finished lanes
--lean                      skip lanes that never hit on this product
--no-llm                    no LLM suggestions
--quota-gb <n>              warn when the store passes this (default 10)
--yes                       kept for old scripts",
    ),
    (
        "LOOK",
        "\
--plain                     no TUI
--calm                      no motion
--no-splash                 skip the intro
--windowed                  don't take over the whole screen
--color <tier>              auto, truecolor, 256, 16, none
--ascii                     for sad terminals
keys                        ? in the TUI. remap in keys.toml, theme in config.toml",
    ),
    (
        "SCRIPTS",
        "\
exit codes                  0 done, 1 error, 2 usage, 3 waiting for you, 4 cancelled, 5 out of time
BESKAR_LLM_URL              OpenAI-style endpoint for the odd service no lane knows. loud only, asks first
BESKAR_LLM_MODEL            and its model",
    ),
];

// ---------------------------------------------------------------------------------------------
// The hunt path
// ---------------------------------------------------------------------------------------------

pub use crate::tui::caps::ColorChoice;

/// `--color <v>`: a tier (`auto`, `truecolor`, `256`, `16`, `none`, as `beskar doctor` and
/// `BESKAR_COLOR` take it), or the older `always` (truecolor) / `never` (none).
pub fn parse_color(v: &str) -> Result<ColorChoice, String> {
    if v.trim().eq_ignore_ascii_case("always") {
        return Ok(ColorChoice::Tier(crate::tui::caps::ColorTier::TrueColor));
    }
    ColorChoice::parse(v).ok_or_else(|| format!("--color wants auto, truecolor, 256, 16 or none (or always|never), got `{}`", v))
}

/// Every flag of `beskar <target>`.
#[derive(Clone, Debug, PartialEq)]
pub struct HuntOpts {
    /// what the operator typed (may be empty with `--resume`)
    pub target: String,
    pub mode: Option<Mode>,
    pub scope: Vec<String>,
    pub exclude: Vec<String>,
    pub scope_file: Option<PathBuf>,
    pub proxy: Option<String>,
    pub parallel: Option<usize>,
    pub no_osint: bool,
    pub offline: bool,
    pub confirm_noisy: bool,
    pub max_time: Option<Duration>,
    pub max_depth: Option<u16>,
    pub ip: Option<IpAddr>,
    pub unattended: bool,
    pub evidence_probes: bool,
    pub plain: bool,
    /// `--calm`
    pub calm: bool,
    /// `--no-splash`: no boot sequence
    pub no_splash: bool,
    /// `--windowed`: the terminal window keeps its size
    pub windowed: bool,
    /// `--color <tier>`
    pub color: ColorChoice,
    /// `--ascii`: glyph tier C
    pub ascii: bool,
    pub resume: Option<String>,
    /// `--new`: no engagement recall
    pub new: bool,
    /// `--engagement <id|label>`: the engagement to reopen, chosen by the operator
    pub engagement: Option<String>,
    pub label: Option<String>,
    pub quota_gb: f64,
    pub force: bool,
    pub lean: bool,
    pub yes: bool,
    pub authorized: bool,
    pub no_llm: bool,
    /// `--nuclei`: yes to the question about nuclei's intrusive templates
    pub nuclei: bool,
    /// `-h` / `--help`
    pub help: bool,
}

impl Default for HuntOpts {
    fn default() -> HuntOpts {
        HuntOpts {
            target: String::new(),
            mode: None,
            scope: Vec::new(),
            exclude: Vec::new(),
            scope_file: None,
            proxy: None,
            parallel: None,
            no_osint: false,
            offline: false,
            confirm_noisy: false,
            max_time: None,
            max_depth: None,
            ip: None,
            unattended: false,
            evidence_probes: false,
            plain: false,
            calm: false,
            no_splash: false,
            windowed: false,
            color: ColorChoice::Auto,
            ascii: false,
            resume: None,
            new: false,
            engagement: None,
            label: None,
            quota_gb: engagement::DEFAULT_QUOTA_GB,
            force: false,
            lean: false,
            yes: false,
            authorized: false,
            no_llm: false,
            nuclei: false,
            help: false,
        }
    }
}

/// Flags of the old single-host engine that the hunt has no equivalent for. They get their own
/// message instead of "unknown flag", so an old script says what happened.
const RETIRED: &[&str] = &["--legacy", "--quick", "--udp", "--only-safe", "--tags", "--no-chase"];

/// Parse `beskar <target> [flags]`. `--flag value` and `--flag=value` both work.
pub fn parse_hunt(args: &[String]) -> Result<HuntOpts, String> {
    let mut o = HuntOpts::default();
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        // `--flag=value`
        let (flag, inline) = match raw.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (raw, None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            if let Some(v) = &inline {
                return Ok(v.clone());
            }
            i += 1;
            args.get(i).cloned().ok_or_else(|| format!("{} needs a value", name))
        };
        match flag {
            "-h" | "--help" => o.help = true,
            "--loud" | "--fast" => set_mode(&mut o, Mode::Loud)?,
            "--stealth" | "--quiet" | "--sneaky" => set_mode(&mut o, Mode::Stealth)?,
            "--scope" => o.scope.push(value("--scope")?),
            "--exclude" => o.exclude.push(value("--exclude")?),
            "--scope-file" => o.scope_file = Some(PathBuf::from(value("--scope-file")?)),
            "--proxy" => {
                let v = value("--proxy")?;
                check_proxy(&v)?;
                o.proxy = Some(v);
            }
            "--parallel" => {
                let v = value("--parallel")?;
                o.parallel = Some(v.parse::<usize>().ok().filter(|n| (1..=64).contains(n)).ok_or(format!("--parallel wants 1..64, got `{}`", v))?);
            }
            "--max-time" => o.max_time = Some(parse_duration(&value("--max-time")?)?),
            "--max-depth" => {
                let v = value("--max-depth")?;
                o.max_depth = Some(v.parse::<u16>().ok().filter(|n| (1..=64).contains(n)).ok_or(format!("--max-depth wants 1..64, got `{}`", v))?);
            }
            "--ip" => {
                let v = value("--ip")?;
                o.ip = Some(v.trim().parse::<IpAddr>().map_err(|_| format!("--ip wants an IP address, got `{}`", v))?);
            }
            "--no-osint" => o.no_osint = true,
            "--offline" => o.offline = true,
            "--confirm-noisy" => o.confirm_noisy = true,
            // the new default: noisy lanes run unless --confirm-noisy (kept so old scripts still parse)
            "--noisy" => {}
            "--unattended" => o.unattended = true,
            "--evidence-probes" => o.evidence_probes = true,
            "--plain" => o.plain = true,
            "--calm" => o.calm = true,
            "--no-splash" => o.no_splash = true,
            "--windowed" => o.windowed = true,
            "--color" | "--colour" => o.color = parse_color(&value("--color")?)?,
            "--ascii" => o.ascii = true,
            "--resume" => o.resume = Some(value("--resume")?),
            "--new" => o.new = true,
            "--engagement" => o.engagement = Some(value("--engagement")?),
            "--label" => o.label = Some(value("--label")?),
            "--quota-gb" => {
                let v = value("--quota-gb")?;
                o.quota_gb = v.parse::<f64>().ok().filter(|g| g.is_finite() && *g > 0.0).ok_or(format!("--quota-gb wants a positive number, got `{}`", v))?;
            }
            "--force" => o.force = true,
            "--lean" => o.lean = true,
            "--yes" | "-y" => o.yes = true,
            "--authorized" => o.authorized = true,
            "--no-llm" => o.no_llm = true,
            "--nuclei" => o.nuclei = true,
            f if RETIRED.contains(&f) => return Err(format!("{} belonged to the old engine, which is retired: the hunt has no such flag (see beskar --help)", f)),
            f if f.starts_with('-') => return Err(format!("unknown flag {}", f)),
            t => {
                if !o.target.is_empty() {
                    return Err(format!("one target at a time (got `{}` and `{}`)", o.target, t));
                }
                o.target = t.to_string();
            }
        }
        i += 1;
    }
    if o.help {
        return Ok(o);
    }
    // which engagement: one answer at most
    match (&o.resume, &o.engagement, o.new) {
        (Some(_), Some(_), _) => return Err("--resume continues an engagement with its scope and approvals, --engagement reopens it without them: pick one".into()),
        (Some(_), None, true) => return Err("--new starts a new engagement and --resume continues one: pick one".into()),
        (None, Some(_), true) => return Err("--new starts a new engagement and --engagement reopens one: pick one".into()),
        _ => {}
    }
    if o.target.is_empty() && o.engagement.is_some() {
        return Err("--engagement needs a target to hunt (--resume continues one without)".into());
    }
    if o.target.is_empty() && o.resume.is_none() {
        return Err("no target given".into());
    }
    if !o.target.is_empty() {
        target::parse(&o.target)?;
    }
    if o.resume.is_some() && o.label.is_some() {
        return Err("--label names a brand-new engagement, so it can't go with --resume".into());
    }
    if o.engagement.is_some() && o.label.is_some() {
        return Err("--label names a brand-new engagement, so it can't go with --engagement".into());
    }
    if o.parallel.is_some() && o.mode == Some(Mode::Stealth) {
        return Err("--parallel is for loud hunts; stealth runs one lane at a time".into());
    }
    Ok(o)
}

fn set_mode(o: &mut HuntOpts, m: Mode) -> Result<(), String> {
    match o.mode {
        Some(prev) if prev != m => Err("pick one profile: --loud or --stealth".into()),
        _ => {
            o.mode = Some(m);
            Ok(())
        }
    }
}

/// `90`, `90s`, `30m`, `2h`, `1d` (whole numbers).
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let t = s.trim();
    let bad = || format!("--max-time wants a duration like 90m, 2h or 3600, got `{}`", s);
    let (num, mult) = match t.char_indices().last() {
        Some((i, 's')) => (&t[..i], 1),
        Some((i, 'm')) => (&t[..i], 60),
        Some((i, 'h')) => (&t[..i], 3600),
        Some((i, 'd')) => (&t[..i], 86_400),
        Some(_) => (t, 1),
        None => return Err(bad()),
    };
    let n: u64 = num.parse().map_err(|_| bad())?;
    let secs = n.checked_mul(mult).filter(|s| *s > 0).ok_or_else(bad)?;
    Ok(Duration::from_secs(secs))
}

/// The same shapes the lane renderer accepts (`lane::render`): `http(s)://host:port` or a SOCKS
/// `host:port` (with or without `socks5://`). Checked here so a typo fails before the hunt, not as
/// a skipped lane each.
fn check_proxy(p: &str) -> Result<(), String> {
    let p = p.trim();
    let bad = || format!("--proxy wants socks5://host:port or http(s)://host:port, got `{}`", p);
    if p.is_empty() || p.starts_with('-') || p.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad());
    }
    if p.starts_with("http://") || p.starts_with("https://") {
        let u = url::Url::parse(p).map_err(|_| bad())?;
        return if u.host().is_some() { Ok(()) } else { Err(bad()) };
    }
    let addr = ["socks5h://", "socks5://", "socks://"].iter().find_map(|s| p.strip_prefix(s)).unwrap_or(p);
    let ok = url::Url::parse(&format!("socks5://{}", addr)).ok().is_some_and(|u| u.host().is_some() && u.port().is_some() && u.path().is_empty() && u.username().is_empty());
    if ok {
        Ok(())
    } else {
        Err(bad())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<HuntOpts, String> {
        parse_hunt(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn every_hunt_flag_parses() {
        let o = p(&[
            "10.129.100.177",
            "--scope",
            "10.129.100.177/32",
            "--scope=box.htb",
            "--exclude",
            "10.129.100.1",
            "--scope-file",
            "s.toml",
            "--proxy",
            "socks5://127.0.0.1:9050",
            "--parallel",
            "4",
            "--no-osint",
            "--offline",
            "--confirm-noisy",
            "--max-time",
            "90m",
            "--max-depth=4",
            "--ip",
            "10.129.100.177",
            "--unattended",
            "--evidence-probes",
            "--plain",
            "--calm",
            "--no-splash",
            "--windowed",
            "--color",
            "never",
            "--ascii",
            "--label",
            "htb",
            "--quota-gb",
            "2.5",
            "--force",
            "--lean",
            "--yes",
            "--authorized",
            "--no-llm",
            "--nuclei",
            "--loud",
        ])
        .unwrap();
        assert_eq!(o.target, "10.129.100.177");
        assert_eq!(o.mode, Some(Mode::Loud));
        assert_eq!(o.scope, vec!["10.129.100.177/32".to_string(), "box.htb".into()]);
        assert_eq!(o.exclude, vec!["10.129.100.1".to_string()]);
        assert_eq!(o.scope_file, Some(PathBuf::from("s.toml")));
        assert_eq!(o.proxy.as_deref(), Some("socks5://127.0.0.1:9050"));
        assert_eq!(o.parallel, Some(4));
        assert!(o.no_osint && o.offline && o.confirm_noisy && o.unattended && o.evidence_probes && o.plain);
        assert!(o.calm && o.no_splash && o.windowed && o.force && o.lean && o.yes && o.authorized && o.no_llm && o.nuclei);
        assert_eq!(o.color, ColorChoice::Tier(crate::tui::caps::ColorTier::NoColor));
        assert!(o.ascii);
        assert_eq!(o.max_time, Some(Duration::from_secs(90 * 60)));
        assert_eq!(o.max_depth, Some(4));
        assert_eq!(o.ip, Some("10.129.100.177".parse().unwrap()));
        assert_eq!(o.label.as_deref(), Some("htb"));
        assert_eq!(o.quota_gb, 2.5);
    }

    #[test]
    fn defaults_and_resume_without_target() {
        let o = p(&["box.htb"]).unwrap();
        assert_eq!(o, HuntOpts { target: "box.htb".into(), ..HuntOpts::default() });
        let o = p(&["--resume", "3", "--stealth"]).unwrap();
        assert_eq!((o.target.as_str(), o.resume.as_deref(), o.mode), ("", Some("3"), Some(Mode::Stealth)));
        let o = p(&["203.0.113.7", "--engagement", "acme"]).unwrap();
        assert_eq!((o.engagement.as_deref(), o.new, o.resume), (Some("acme"), false, None));
        assert!(p(&["203.0.113.7", "--new", "--label", "retest"]).unwrap().new);
        assert!(p(&["--help"]).unwrap().help);
        assert!(p(&["-h"]).unwrap().help);
    }

    #[test]
    fn bad_input_is_a_usage_error() {
        for (args, want) in [
            (vec![], "no target"),
            (vec!["a.htb", "b.htb"], "one target at a time"),
            (vec!["10.0.0.0/24"], "no CIDR"),
            (vec!["x", "--bogus"], "unknown flag --bogus"),
            (vec!["x", "--udp"], "old engine, which is retired"),
            (vec!["x", "--tags", "web"], "old engine, which is retired"),
            (vec!["x", "--legacy"], "old engine, which is retired"),
            (vec!["x", "--loud", "--stealth"], "pick one profile"),
            (vec!["x", "--stealth", "--parallel", "3"], "stealth runs one lane"),
            (vec!["x", "--parallel", "0"], "1..64"),
            (vec!["x", "--max-depth", "0"], "1..64"),
            (vec!["x", "--max-time", "soon"], "duration"),
            (vec!["x", "--max-time", "0"], "duration"),
            (vec!["x", "--ip", "box.htb"], "IP address"),
            (vec!["x", "--proxy", "127.0.0.1"], "--proxy wants"),
            (vec!["x", "--proxy", "-oX"], "--proxy wants"),
            (vec!["x", "--color", "pink"], "auto, truecolor, 256, 16 or none"),
            (vec!["x", "--scope"], "needs a value"),
            (vec!["--resume", "1", "--label", "new"], "--label names"),
            (vec!["x", "--quota-gb", "-1"], "positive"),
            (vec!["x", "--engagement"], "needs a value"),
            (vec!["--engagement", "3"], "--engagement needs a target"),
            (vec!["--new"], "no target"),
            (vec!["x", "--new", "--resume", "3"], "--new starts a new engagement and --resume continues one"),
            (vec!["x", "--new", "--engagement", "3"], "--new starts a new engagement and --engagement reopens one"),
            (vec!["x", "--resume", "3", "--engagement", "3"], "pick one"),
            (vec!["x", "--engagement", "3", "--label", "y"], "can't go with --engagement"),
        ] {
            let e = p(&args).unwrap_err();
            assert!(e.contains(want), "{:?}: {:?} does not mention {:?}", args, e, want);
        }
    }

    #[test]
    fn noisy_is_accepted_and_proxies_follow_the_renderer() {
        assert!(p(&["x", "--noisy"]).is_ok());
        for ok in ["socks5://127.0.0.1:1080", "socks5h://proxy.lan:1080", "127.0.0.1:9050", "[::1]:1080", "http://127.0.0.1:8080", "https://proxy.example:3128"] {
            assert!(check_proxy(ok).is_ok(), "{}", ok);
        }
        for bad in ["", "socks5://host", "socks5://u:p@h:1", "a b:1", "http://"] {
            assert!(check_proxy(bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn color_takes_the_tiers_and_the_old_words() {
        use crate::tui::caps::ColorTier::*;
        for (v, want) in [("auto", ColorChoice::Auto), ("truecolor", ColorChoice::Tier(TrueColor)), ("256", ColorChoice::Tier(Ansi256)), ("16", ColorChoice::Tier(Ansi16)), ("none", ColorChoice::Tier(NoColor)), ("always", ColorChoice::Tier(TrueColor)), ("never", ColorChoice::Tier(NoColor))] {
            assert_eq!(p(&["x", "--color", v]).unwrap().color, want, "{}", v);
            assert_eq!(p(&["x", &format!("--color={}", v)]).unwrap().color, want, "{}", v);
        }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("45s").unwrap(), Duration::from_secs(45));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86_400));
        assert!(parse_duration("1.5h").is_err());
        assert!(parse_duration("h").is_err());
    }
}
