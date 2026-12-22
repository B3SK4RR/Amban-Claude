//! Terminal capabilities: the colour tier (termprofile, supports-color as fallback), the glyph tier, tmux
//! RGB/passthrough, SSH and the calm triggers. [`Probe::gather`] reads the environment once and
//! [`Detection::from_probe`] is a pure function of it plus the overrides ([`CapsOpts`]), so tests need no
//! terminal.
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Read};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use termprofile::{DetectorSettings, NoTerminal, TermProfile, TermVars};

/// The colour tier the final palette pass maps to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ColorTier {
    #[default]
    NoColor,
    Ansi16,
    Ansi256,
    TrueColor,
}

impl ColorTier {
    /// Richest first.
    pub const ALL: [ColorTier; 4] = [ColorTier::TrueColor, ColorTier::Ansi256, ColorTier::Ansi16, ColorTier::NoColor];

    /// The name `--color` and `BESKAR_COLOR` use: `truecolor`, `256`, `16`, `none`.
    pub fn label(self) -> &'static str {
        match self {
            ColorTier::TrueColor => "truecolor",
            ColorTier::Ansi256 => "256",
            ColorTier::Ansi16 => "16",
            ColorTier::NoColor => "none",
        }
    }
}

/// A `--color` / `BESKAR_COLOR` value: `auto` detects, anything else forces a tier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ColorChoice {
    #[default]
    Auto,
    Tier(ColorTier),
}

impl ColorChoice {
    /// `auto`, `truecolor`, `256`, `16` or `none`, case-insensitive, plus the usual spellings (`24bit`,
    /// `ansi256`, `ansi16`, `never`, ...).
    pub fn parse(s: &str) -> Option<ColorChoice> {
        let t = match s.trim().to_ascii_lowercase().as_str() {
            "auto" => return Some(ColorChoice::Auto),
            "truecolor" | "true-color" | "24bit" | "rgb" => ColorTier::TrueColor,
            "256" | "ansi256" | "8bit" => ColorTier::Ansi256,
            "16" | "ansi16" | "ansi" | "4bit" => ColorTier::Ansi16,
            "none" | "no" | "off" | "never" | "nocolor" | "no-color" => ColorTier::NoColor,
            _ => return None,
        };
        Some(ColorChoice::Tier(t))
    }
}

/// Glyph tiers: A = full Unicode (blocks, braille, bevel glyphs), B = light and double box drawing with
/// shades, C = ASCII only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GlyphTier {
    A,
    B,
    #[default]
    C,
}

impl GlyphTier {
    pub fn label(self) -> &'static str {
        match self {
            GlyphTier::A => "A full",
            GlyphTier::B => "B box",
            GlyphTier::C => "C ascii",
        }
    }

    /// One glyph mapped down to this tier. Tier A is the identity; tier C always returns ASCII.
    pub fn map_char(self, c: char) -> char {
        match self {
            GlyphTier::A => c,
            GlyphTier::B => to_box(c),
            GlyphTier::C => to_ascii(c),
        }
    }

    /// A string mapped glyph by glyph. Borrowed when nothing changes.
    pub fn map_str(self, s: &str) -> Cow<'_, str> {
        if self == GlyphTier::A || s.is_ascii() || s.chars().all(|c| self.map_char(c) == c) {
            return Cow::Borrowed(s);
        }
        Cow::Owned(s.chars().map(|c| self.map_char(c)).collect())
    }
}

/// Dots set in a braille pattern (U+2800–U+28FF), `None` for anything else.
fn braille_dots(c: char) -> Option<u32> {
    let u = c as u32;
    (0x2800..=0x28FF).contains(&u).then(|| (u - 0x2800).count_ones())
}

/// A to B: heavy and round frames become light, half-lines and dashes `─`/`│`, eighth blocks `▄`/`█`,
/// quadrants a half block or `▒`, braille a shade by dot count, symbols ASCII.
fn to_box(c: char) -> char {
    if c.is_ascii() {
        return c;
    }
    if let Some(n) = braille_dots(c) {
        return match n {
            0 => ' ',
            1..=3 => '·',
            4..=6 => '░',
            _ => '▒',
        };
    }
    match c as u32 {
        // box drawing: heavy, dashed and half lines to light; the double family stays
        0x2501 | 0x2504 | 0x2505 | 0x2508 | 0x2509 | 0x254C | 0x254D => '─',
        0x2503 | 0x2506 | 0x2507 | 0x250A | 0x250B | 0x254E | 0x254F => '│',
        0x2574 | 0x2576 | 0x2578 | 0x257A | 0x257C | 0x257E => '─',
        0x2575 | 0x2577 | 0x2579 | 0x257B | 0x257D | 0x257F => '│',
        0x250D..=0x250F | 0x256D => '┌',
        0x2511..=0x2513 | 0x256E => '┐',
        0x2515..=0x2517 | 0x2570 => '└',
        0x2519..=0x251B | 0x256F => '┘',
        0x251D..=0x2523 => '├',
        0x2525..=0x252B => '┤',
        0x252D..=0x2533 => '┬',
        0x2535..=0x253B => '┴',
        0x253D..=0x254B => '┼',
        _ => match c {
            '╱' => '/',
            '╲' => '\\',
            '╳' => 'x',
            // blocks: eighths, quadrants
            '▁' | '▂' | '▃' | '▖' | '▗' => '▄',
            '▅' | '▆' | '▇' | '▉' | '▙' | '▛' | '▜' | '▟' => '█',
            '▊' | '▋' | '▍' | '▎' => '▌',
            '▏' | '▕' => '│',
            '▔' | '▘' | '▝' => '▀',
            '▚' | '▞' => '▒',
            // symbols
            '✓' | '✔' => '+',
            '✗' | '✘' | '×' => 'x',
            '∅' | '—' | '–' => '-',
            '⊘' => '/',
            '◆' | '•' | '●' => '*',
            '◇' | '○' | '◌' => 'o',
            '◉' => 'O',
            '⇢' | '›' | '▸' | '▹' | '→' | '▶' => '>',
            '‹' | '←' | '⏎' | '◀' => '<',
            '▴' | '↑' | '▲' => '^',
            '▾' | '↓' | '▼' => 'v',
            '∙' => '·',
            '…' => '~',
            '¦' => '|',
            _ => c,
        },
    }
}

/// A to C: corners and junctions `+`, horizontals `-` (`═` is `=`), verticals `|`, blocks `#%:"_|`,
/// braille by dot count, symbols as in tier B; anything else non-ASCII is `?`.
fn to_ascii(c: char) -> char {
    if c.is_ascii() {
        return c;
    }
    if let Some(n) = braille_dots(c) {
        return match n {
            0 => ' ',
            1..=2 => '.',
            3..=5 => ':',
            _ => '#',
        };
    }
    match c {
        '█' | '▓' | '▉' | '▅' | '▆' | '▇' | '▙' | '▛' | '▜' | '▟' | '▪' | '■' => return '#',
        '▒' | '▚' | '▞' => return '%',
        '░' => return ':',
        '▀' | '▔' | '▘' | '▝' => return '"',
        '▄' | '▁' | '▂' | '▃' | '▖' | '▗' => return '_',
        '▌' | '▍' | '▎' | '▏' | '▊' | '▋' | '▐' | '▕' => return '|',
        '·' | '∙' => return '.',
        '═' => return '=',
        '║' => return '|',
        _ => {}
    }
    if (0x2552..=0x256C).contains(&(c as u32)) {
        return '+'; // the rest of the double family: corners and junctions
    }
    match to_box(c) {
        '─' => '-',
        '│' => '|',
        '┌' | '┐' | '└' | '┘' | '├' | '┤' | '┬' | '┴' | '┼' => '+',
        b if b.is_ascii() => b,
        _ => '?',
    }
}

/// What the TUI may use here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    pub color: ColorTier,
    pub glyphs: GlyphTier,
    pub tmux: bool,
    pub tmux_rgb: bool,
    pub tmux_passthrough: bool,
    pub ssh: bool,
}

impl Caps {
    /// Detect from the environment, with `BESKAR_COLOR` and `NO_COLOR` respected and no command-line
    /// overrides. The TUI uses [`Caps::detect_with`] to pass `--color`/`--ascii`.
    pub fn detect() -> Caps {
        Caps::detect_with(&CapsOpts::default())
    }

    pub fn detect_with(opts: &CapsOpts) -> Caps {
        Detection::detect(opts).caps
    }

    /// The animation clock's starting rate: SSH or tmux starts at 20 fps, otherwise 30. The measured
    /// step-down takes it from there.
    pub fn starting_fps(&self) -> u32 {
        if self.ssh || self.tmux {
            20
        } else {
            30
        }
    }

    /// Apply the braille check: tier A falls back to B when braille does not render at one cell. See
    /// [`braille_check`].
    pub fn with_braille(self, renders_single_width: bool) -> Caps {
        let glyphs = if self.glyphs == GlyphTier::A && !renders_single_width { GlyphTier::B } else { self.glyphs };
        Caps { glyphs, ..self }
    }
}

/// The overrides from the command line and the config.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapsOpts {
    /// `--color {auto,truecolor,256,16,none}`; beats `BESKAR_COLOR`, which beats `NO_COLOR`.
    pub color: ColorChoice,
    /// `--ascii`: glyph tier C.
    pub ascii: bool,
    /// `--calm`.
    pub calm: bool,
    /// the config key `calm = true`.
    pub calm_config: bool,
}

impl CapsOpts {
    /// Read `--color <tier>` (or `--color=<tier>`), `--ascii` and `--calm` out of an argument
    /// list. Other arguments are left alone.
    pub fn from_args(args: &[String]) -> Result<CapsOpts, String> {
        let mut opts = CapsOpts::default();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let value = if a == "--color" || a == "--colour" {
                Some(it.next().map(String::as_str).unwrap_or(""))
            } else {
                a.strip_prefix("--color=").or_else(|| a.strip_prefix("--colour="))
            };
            if let Some(v) = value {
                opts.color = ColorChoice::parse(v)
                    .ok_or_else(|| format!("--color takes auto, truecolor, 256, 16 or none (got `{}`)", v))?;
            } else if a == "--ascii" {
                opts.ascii = true;
            } else if a == "--calm" {
                opts.calm = true;
            }
        }
        Ok(opts)
    }
}

/// Where the colour tier came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorFrom {
    /// `--color`
    Flag,
    /// `BESKAR_COLOR`
    BeskarColor,
    /// `NO_COLOR` is set and not empty
    NoColorEnv,
    /// stdout is not a terminal
    NoTty,
    /// termprofile, from TERM/COLORTERM/TERM_PROGRAM and friends
    TermProfile,
    /// termprofile inside tmux: the tmux server's RGB answer decides
    Tmux,
    /// termprofile found no colour support; supports-color did
    SupportsColor,
}

/// Where the glyph tier came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlyphFrom {
    Default,
    /// `--ascii`
    Ascii,
    /// `TERM=linux`: the console font has no braille
    TermLinux,
}

/// Why `--calm` is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalmFrom {
    Flag,
    BeskarCalm,
    Config,
    NoColorEnv,
    /// the no-colour tier forces calm
    ColorNone,
    TermDumb,
    TermLinux,
    NoTty,
}

impl CalmFrom {
    pub fn label(self) -> &'static str {
        match self {
            CalmFrom::Flag => "--calm",
            CalmFrom::BeskarCalm => "BESKAR_CALM",
            CalmFrom::Config => "the config",
            CalmFrom::NoColorEnv => "NO_COLOR",
            CalmFrom::ColorNone => "the no-colour tier",
            CalmFrom::TermDumb => "TERM=dumb",
            CalmFrom::TermLinux => "TERM=linux",
            CalmFrom::NoTty => "no terminal",
        }
    }
}

/// tmux's answers, asked only when `TMUX` is set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TmuxInfo {
    /// `tmux -V` without the `tmux ` prefix
    pub version: Option<String>,
    /// tmux passes RGB colour on to the outer terminal
    pub rgb: bool,
    /// where `rgb` came from: the attached client's features, or (no client) the server options
    pub rgb_from: &'static str,
    /// `allow-passthrough` (tmux ≥ 3.3): `on`, `all` or `off`; `None` when tmux did not answer
    pub passthrough: Option<String>,
}

/// The whole tmux conversation must fit in this, so a hung server cannot stall the TUI's start.
const TMUX_BUDGET: Duration = Duration::from_millis(1500);

impl TmuxInfo {
    pub fn passthrough_on(&self) -> bool {
        matches!(self.passthrough.as_deref(), Some("on") | Some("all"))
    }

    /// Ask the tmux server this process runs under. Read-only queries, all inside one time budget.
    pub fn query() -> TmuxInfo {
        let deadline = Instant::now() + TMUX_BUDGET;
        let tmux = |args: &[&str]| tmux(args, deadline);
        let version = tmux(&["-V"]).map(|v| v.trim_start_matches("tmux").trim().to_string()).filter(|v| !v.is_empty());
        let features = tmux(&["display-message", "-p", "#{client_termfeatures}"]).unwrap_or_default();
        let (rgb, rgb_from) = if !features.is_empty() {
            (features.split(',').any(|f| f.trim() == "RGB"), "client features")
        } else {
            let opts = [tmux(&["show-options", "-s", "terminal-features"]), tmux(&["show-options", "-s", "terminal-overrides"])];
            let text: String = opts.into_iter().flatten().collect::<Vec<_>>().join("\n");
            (server_options_rgb(&text), "server options")
        };
        let passthrough = tmux(&["display-message", "-p", "#{allow-passthrough}"])
            .filter(|v| !v.is_empty())
            .or_else(|| tmux(&["show-options", "-gwv", "allow-passthrough"]))
            .filter(|v| !v.is_empty());
        TmuxInfo { version, rgb, rgb_from, passthrough }
    }
}

/// tmux's `terminal-features` / `terminal-overrides` give RGB to some terminal: `…:RGB` or `…:Tc`.
fn server_options_rgb(text: &str) -> bool {
    text.lines().any(|l| l.split(':').skip(1).any(|f| matches!(f.trim().trim_matches(['"', '\'']), "RGB" | "Tc")))
}

/// Run `tmux <args>` with stdin closed, killed at `deadline`; its trimmed stdout on success.
fn tmux(args: &[&str], deadline: Instant) -> Option<String> {
    if Instant::now() >= deadline {
        return None;
    }
    let mut child = Command::new("tmux").args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                child.stdout.take()?.read_to_string(&mut out).ok()?;
                return status.success().then(|| out.trim().to_string());
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// The environment variables detection reads.
const ENV_KEYS: &[&str] = &[
    "TERM",
    "COLORTERM",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "NO_COLOR",
    "BESKAR_COLOR",
    "BESKAR_CALM",
    "FORCE_COLOR",
    "CLICOLOR",
    "CLICOLOR_FORCE",
    "TTY_FORCE",
    "TMUX",
    "SSH_CONNECTION",
    "SSH_TTY",
    "ANSICON",
    "ANSICON_VER",
    "ConEmuANSI",
    "CI",
    "CI_NAME",
    "GITHUB_ACTIONS",
    "GITEA_ACTIONS",
    "GITLAB_CI",
    "CIRCLECI",
    "CIRRUS_CI",
    "TRAVIS",
    "APPVEYOR",
    "BUILDKITE",
    "DRONE",
    "TEAMCITY_VERSION",
    "TF_BUILD",
    "AGENT_NAME",
    "GOOGLE_CLOUD_SHELL",
];

/// Everything detection reads, gathered once. Tests build one by hand.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Probe {
    pub env: BTreeMap<String, String>,
    /// stdout is a terminal
    pub tty: bool,
    /// supports-color's answer for stdout (the fallback)
    pub supports_color: Option<ColorTier>,
    /// tmux's answers, when `TMUX` is set
    pub tmux: Option<TmuxInfo>,
}

impl Probe {
    pub fn gather() -> Probe {
        let env: BTreeMap<String, String> = ENV_KEYS.iter().filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v))).collect();
        let supports_color = supports_color::on(supports_color::Stream::Stdout).map(|l| {
            if l.has_16m {
                ColorTier::TrueColor
            } else if l.has_256 {
                ColorTier::Ansi256
            } else {
                ColorTier::Ansi16
            }
        });
        let tmux = env.get("TMUX").filter(|v| !v.is_empty()).map(|_| TmuxInfo::query());
        Probe { env, tty: io::stdout().is_terminal(), supports_color, tmux }
    }

    /// A probe from `KEY=value` pairs (tests and doctor's what-if lines).
    pub fn from_env(pairs: &[(&str, &str)], tty: bool) -> Probe {
        Probe { env: pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), tty, ..Probe::default() }
    }

    /// A variable, when it is set and not empty.
    pub fn var(&self, key: &str) -> Option<&str> {
        self.env.get(key).map(String::as_str).filter(|v| !v.is_empty())
    }
}

/// The capabilities plus the reasons behind them, for `beskar doctor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detection {
    pub caps: Caps,
    pub color_from: ColorFrom,
    pub glyphs_from: GlyphFrom,
    /// `Some(why)` when calm is on
    pub calm: Option<CalmFrom>,
    /// stdout is a terminal
    pub tty: bool,
    /// the tier a terminal with this environment gets, overrides and `NO_COLOR` aside (doctor
    /// shows it when stdout is not a terminal or an override is in force)
    pub terminal_tier: ColorTier,
    pub term: Option<String>,
    pub colorterm: Option<String>,
    /// the variable that says SSH: `SSH_CONNECTION` or `SSH_TTY`
    pub ssh_var: Option<&'static str>,
    pub tmux: Option<TmuxInfo>,
    /// a `BESKAR_COLOR` value that is not a tier, ignored
    pub bad_beskar_color: Option<String>,
}

impl Detection {
    /// Gather a probe from this process and detect.
    pub fn detect(opts: &CapsOpts) -> Detection {
        Detection::from_probe(&Probe::gather(), opts)
    }

    /// Pure: the same probe and options always give the same answer.
    pub fn from_probe(probe: &Probe, opts: &CapsOpts) -> Detection {
        let term = probe.var("TERM").map(str::to_string);
        let term_is = |name: &str| term.as_deref().is_some_and(|t| t.trim().eq_ignore_ascii_case(name));
        let (terminal_tier, terminal_from) = terminal_tier(probe);

        let mut bad_beskar_color = None;
        let beskar_color = match probe.var("BESKAR_COLOR").map(|v| (v, ColorChoice::parse(v))) {
            Some((_, Some(ColorChoice::Tier(t)))) => Some(t),
            Some((v, None)) => {
                bad_beskar_color = Some(v.to_string());
                None
            }
            _ => None,
        };
        let (color, color_from) = if let ColorChoice::Tier(t) = opts.color {
            (t, ColorFrom::Flag)
        } else if let Some(t) = beskar_color {
            (t, ColorFrom::BeskarColor)
        } else if probe.var("NO_COLOR").is_some() {
            (ColorTier::NoColor, ColorFrom::NoColorEnv)
        } else if !probe.tty {
            (ColorTier::NoColor, ColorFrom::NoTty)
        } else {
            (terminal_tier, terminal_from)
        };

        let (glyphs, glyphs_from) = if opts.ascii {
            (GlyphTier::C, GlyphFrom::Ascii)
        } else if term_is("linux") {
            (GlyphTier::B, GlyphFrom::TermLinux)
        } else {
            (GlyphTier::A, GlyphFrom::Default)
        };

        let calm = if opts.calm {
            Some(CalmFrom::Flag)
        } else if probe.var("BESKAR_CALM").is_some_and(truthy) {
            Some(CalmFrom::BeskarCalm)
        } else if opts.calm_config {
            Some(CalmFrom::Config)
        } else if probe.var("NO_COLOR").is_some() {
            Some(CalmFrom::NoColorEnv)
        } else if term_is("dumb") {
            Some(CalmFrom::TermDumb)
        } else if term_is("linux") {
            Some(CalmFrom::TermLinux)
        } else if !probe.tty {
            Some(CalmFrom::NoTty)
        } else if color == ColorTier::NoColor {
            Some(CalmFrom::ColorNone)
        } else {
            None
        };

        let ssh_var = ["SSH_CONNECTION", "SSH_TTY"].into_iter().find(|k| probe.var(k).is_some());
        let in_tmux = probe.var("TMUX").is_some();
        let tmux = if in_tmux { probe.tmux.clone() } else { None };
        let caps = Caps {
            color,
            glyphs,
            tmux: in_tmux,
            tmux_rgb: tmux.as_ref().is_some_and(|t| t.rgb),
            tmux_passthrough: tmux.as_ref().is_some_and(TmuxInfo::passthrough_on),
            ssh: ssh_var.is_some(),
        };
        Detection {
            caps,
            color_from,
            glyphs_from,
            calm,
            tty: probe.tty,
            terminal_tier,
            term,
            colorterm: probe.var("COLORTERM").map(str::to_string),
            ssh_var,
            tmux,
            bad_beskar_color,
        }
    }
}

fn truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

/// What a terminal with the probe's environment gets: termprofile (overrides and `NO_COLOR` are handled
/// above), with supports-color as the fallback when termprofile finds no colour on a real terminal. Inside
/// tmux, the server's RGB answer stands in for `tmux info`.
fn terminal_tier(probe: &Probe) -> (ColorTier, ColorFrom) {
    let mut env = probe.env.clone();
    env.remove("NO_COLOR");
    let mut vars = TermVars::from_source(&env, &NoTerminal, DetectorSettings::new().enable_tmux_info(false));
    vars.meta.is_terminal = true;
    if let Some(rgb) = probe.tmux.as_ref().map(|t| t.rgb) {
        vars.tmux.tmux_info = format!("RGB: (flag) {}", rgb);
    }
    let in_tmux = probe.var("TMUX").is_some();
    match TermProfile::detect_with_vars(vars) {
        TermProfile::TrueColor => (ColorTier::TrueColor, if in_tmux { ColorFrom::Tmux } else { ColorFrom::TermProfile }),
        TermProfile::Ansi256 => (ColorTier::Ansi256, if in_tmux { ColorFrom::Tmux } else { ColorFrom::TermProfile }),
        TermProfile::Ansi16 => (ColorTier::Ansi16, ColorFrom::TermProfile),
        TermProfile::NoColor | TermProfile::NoTty => match probe.supports_color {
            Some(t) if probe.tty && !probe.var("TERM").is_some_and(|t| t.eq_ignore_ascii_case("dumb")) => (t, ColorFrom::SupportsColor),
            _ => (ColorTier::NoColor, ColorFrom::TermProfile),
        },
    }
}

/// The braille check: print `⣿`, read the cursor back and erase it; `Ok(true)` when the glyph took one
/// cell. Call once after terminal setup and before the input `EventStream` starts (it reads the reply from
/// stdin), then pass the answer to [`Caps::with_braille`]. Not a terminal: `Ok(true)`.
pub fn braille_check() -> io::Result<bool> {
    use ratatui::crossterm::{cursor, execute, style::Print, terminal};
    let mut out = io::stdout();
    if !out.is_terminal() {
        return Ok(true);
    }
    let (w, _) = terminal::size()?;
    let (mut x0, y0) = cursor::position()?;
    if x0.saturating_add(3) >= w {
        x0 = 0;
        execute!(out, cursor::MoveTo(x0, y0))?;
    }
    execute!(out, Print('\u{28FF}'))?;
    let after = cursor::position()?;
    execute!(out, cursor::MoveTo(x0, y0), Print("  "), cursor::MoveTo(x0, y0))?;
    Ok(braille_single_width((x0, y0), after))
}

/// The cursor moved exactly one cell on the same row.
pub fn braille_single_width(before: (u16, u16), after: (u16, u16)) -> bool {
    after.1 == before.1 && after.0 == before.0 + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> CapsOpts {
        CapsOpts::default()
    }

    fn detect(pairs: &[(&str, &str)], tty: bool) -> Detection {
        Detection::from_probe(&Probe::from_env(pairs, tty), &opts())
    }

    #[test]
    fn term_and_colorterm_pick_the_tier() {
        assert_eq!(detect(&[("TERM", "xterm-256color"), ("COLORTERM", "truecolor")], true).caps.color, ColorTier::TrueColor);
        assert_eq!(detect(&[("TERM", "xterm-256color"), ("COLORTERM", "24bit")], true).caps.color, ColorTier::TrueColor);
        let ssh = detect(&[("TERM", "xterm-256color"), ("SSH_CONNECTION", "10.0.0.2 5000 10.0.0.1 22")], true);
        assert_eq!(ssh.caps.color, ColorTier::Ansi256, "the usual SSH case");
        assert_eq!(ssh.color_from, ColorFrom::TermProfile);
        assert!(ssh.caps.ssh && ssh.ssh_var == Some("SSH_CONNECTION"));
        assert_eq!(ssh.caps.starting_fps(), 20);
        assert_eq!(detect(&[("TERM", "xterm")], true).caps.color, ColorTier::Ansi16);
        assert_eq!(detect(&[("TERM", "linux")], true).caps.color, ColorTier::Ansi16);
        assert_eq!(detect(&[("TERM", "xterm-kitty")], true).caps.color, ColorTier::TrueColor);
        let local = detect(&[("TERM", "xterm-256color"), ("COLORTERM", "truecolor")], true);
        assert!(!local.caps.ssh && !local.caps.tmux && local.calm.is_none());
        assert_eq!(local.caps.starting_fps(), 30);
    }

    #[test]
    fn overrides_flag_then_beskar_color_then_no_color() {
        let env = [("TERM", "xterm-256color"), ("COLORTERM", "truecolor"), ("NO_COLOR", "1"), ("BESKAR_COLOR", "16")];
        let flag = CapsOpts { color: ColorChoice::Tier(ColorTier::Ansi256), ..opts() };
        let d = Detection::from_probe(&Probe::from_env(&env, true), &flag);
        assert_eq!((d.caps.color, d.color_from), (ColorTier::Ansi256, ColorFrom::Flag));
        assert_eq!(d.terminal_tier, ColorTier::TrueColor);
        let d = detect(&env, true);
        assert_eq!((d.caps.color, d.color_from), (ColorTier::Ansi16, ColorFrom::BeskarColor));
        let d = detect(&env[..3], true);
        assert_eq!((d.caps.color, d.color_from), (ColorTier::NoColor, ColorFrom::NoColorEnv));
        assert_eq!(d.calm, Some(CalmFrom::NoColorEnv), "NO_COLOR forces calm");
        // BESKAR_COLOR=auto and an empty NO_COLOR change nothing
        let d = detect(&[("TERM", "xterm-256color"), ("BESKAR_COLOR", "auto"), ("NO_COLOR", "")], true);
        assert_eq!((d.caps.color, d.color_from, d.calm), (ColorTier::Ansi256, ColorFrom::TermProfile, None));
        // a bad BESKAR_COLOR is reported and ignored
        let d = detect(&[("TERM", "xterm-256color"), ("BESKAR_COLOR", "purple")], true);
        assert_eq!(d.caps.color, ColorTier::Ansi256);
        assert_eq!(d.bad_beskar_color.as_deref(), Some("purple"));
        // --color none forces calm
        let none = CapsOpts { color: ColorChoice::Tier(ColorTier::NoColor), ..opts() };
        let d = Detection::from_probe(&Probe::from_env(&[("TERM", "xterm-256color")], true), &none);
        assert_eq!((d.caps.color, d.calm), (ColorTier::NoColor, Some(CalmFrom::ColorNone)));
    }

    #[test]
    fn no_tty_dumb_and_linux() {
        let d = detect(&[("TERM", "xterm-256color")], false);
        assert_eq!((d.caps.color, d.color_from, d.calm), (ColorTier::NoColor, ColorFrom::NoTty, Some(CalmFrom::NoTty)));
        assert_eq!(d.terminal_tier, ColorTier::Ansi256, "what a terminal with this TERM would get");
        let d = detect(&[("TERM", "dumb")], true);
        assert_eq!((d.caps.color, d.calm), (ColorTier::NoColor, Some(CalmFrom::TermDumb)));
        let d = detect(&[("TERM", "linux")], true);
        assert_eq!((d.caps.glyphs, d.glyphs_from), (GlyphTier::B, GlyphFrom::TermLinux));
        assert_eq!(d.calm, Some(CalmFrom::TermLinux));
        let ascii = CapsOpts { ascii: true, calm: true, ..opts() };
        let d = Detection::from_probe(&Probe::from_env(&[("TERM", "linux")], true), &ascii);
        assert_eq!((d.caps.glyphs, d.glyphs_from, d.calm), (GlyphTier::C, GlyphFrom::Ascii, Some(CalmFrom::Flag)));
        let d = detect(&[("TERM", "xterm-256color"), ("BESKAR_CALM", "1")], true);
        assert_eq!(d.calm, Some(CalmFrom::BeskarCalm));
        let cfg = CapsOpts { calm_config: true, ..opts() };
        assert_eq!(Detection::from_probe(&Probe::from_env(&[("TERM", "xterm-256color")], true), &cfg).calm, Some(CalmFrom::Config));
    }

    #[test]
    fn supports_color_is_the_fallback() {
        // Windows Terminal: no TERM, so termprofile finds nothing; supports-color says basic.
        let mut p = Probe::from_env(&[], true);
        p.supports_color = Some(ColorTier::Ansi16);
        let d = Detection::from_probe(&p, &opts());
        assert_eq!((d.caps.color, d.color_from), (ColorTier::Ansi16, ColorFrom::SupportsColor));
        // termprofile's answer wins when it has one
        let mut p = Probe::from_env(&[("TERM", "xterm-256color")], true);
        p.supports_color = Some(ColorTier::TrueColor);
        assert_eq!(Detection::from_probe(&p, &opts()).caps.color, ColorTier::Ansi256);
        // no terminal, no fallback
        let mut p = Probe::from_env(&[], false);
        p.supports_color = Some(ColorTier::Ansi16);
        assert_eq!(Detection::from_probe(&p, &opts()).caps.color, ColorTier::NoColor);
    }

    #[test]
    fn tmux_rgb_decides_inside_tmux() {
        let env = [("TERM", "tmux-256color"), ("COLORTERM", "truecolor"), ("TMUX", "/tmp/tmux-1000/default,123,0")];
        let mut p = Probe::from_env(&env, true);
        p.tmux = Some(TmuxInfo { version: Some("3.4".into()), rgb: true, rgb_from: "client features", passthrough: Some("on".into()) });
        let d = Detection::from_probe(&p, &opts());
        assert_eq!((d.caps.color, d.color_from), (ColorTier::TrueColor, ColorFrom::Tmux));
        assert!(d.caps.tmux && d.caps.tmux_rgb && d.caps.tmux_passthrough);
        assert_eq!(d.caps.starting_fps(), 20);
        p.tmux = Some(TmuxInfo { version: Some("3.4".into()), rgb: false, rgb_from: "client features", passthrough: Some("off".into()) });
        let d = Detection::from_probe(&p, &opts());
        assert_eq!(d.caps.color, ColorTier::Ansi256, "COLORTERM is not trusted through tmux without RGB");
        assert!(d.caps.tmux && !d.caps.tmux_rgb && !d.caps.tmux_passthrough);
        // tmux answers without TMUX set are ignored
        let mut p = Probe::from_env(&[("TERM", "xterm-256color")], true);
        p.tmux = Some(TmuxInfo { rgb: true, ..TmuxInfo::default() });
        let d = Detection::from_probe(&p, &opts());
        assert!(!d.caps.tmux && !d.caps.tmux_rgb && d.tmux.is_none());
    }

    #[test]
    fn tmux_server_options_rgb() {
        assert!(server_options_rgb("terminal-features[0] xterm*:clipboard:ccolour\nterminal-features[1] *:RGB"));
        assert!(server_options_rgb("terminal-overrides[0] \"xterm-256color:Tc\""));
        assert!(!server_options_rgb("terminal-features[0] xterm*:clipboard:ccolour:cstyle:focus:title"));
        assert!(!server_options_rgb(""));
    }

    #[test]
    fn color_choice_parses_look_names() {
        assert_eq!(ColorChoice::parse("auto"), Some(ColorChoice::Auto));
        for t in ColorTier::ALL {
            assert_eq!(ColorChoice::parse(t.label()), Some(ColorChoice::Tier(t)), "{}", t.label());
        }
        assert_eq!(ColorChoice::parse(" TrueColor "), Some(ColorChoice::Tier(ColorTier::TrueColor)));
        assert_eq!(ColorChoice::parse("purple"), None);
        let a = |v: &[&str]| CapsOpts::from_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&["--yes"]), Ok(CapsOpts::default()));
        assert_eq!(a(&["--color", "16", "--ascii"]).map(|o| (o.color, o.ascii)), Ok((ColorChoice::Tier(ColorTier::Ansi16), true)));
        assert_eq!(a(&["--color=none", "--calm"]).map(|o| (o.color, o.calm)), Ok((ColorChoice::Tier(ColorTier::NoColor), true)));
        assert!(a(&["--color", "purple"]).is_err());
        assert!(a(&["--color"]).is_err());
    }

    #[test]
    fn braille_check_and_downgrade() {
        assert!(braille_single_width((4, 2), (5, 2)));
        assert!(!braille_single_width((4, 2), (6, 2)), "two cells wide");
        assert!(!braille_single_width((4, 2), (0, 3)), "wrapped");
        let a = Caps { glyphs: GlyphTier::A, ..Caps::default() };
        assert_eq!(a.with_braille(false).glyphs, GlyphTier::B);
        assert_eq!(a.with_braille(true).glyphs, GlyphTier::A);
        let c = Caps { glyphs: GlyphTier::C, ..Caps::default() };
        assert_eq!(c.with_braille(false).glyphs, GlyphTier::C);
    }

    /// Every glyph mapping in the tier tables.
    #[test]
    fn glyph_tiers_follow_look() {
        let b = |s: &str| GlyphTier::B.map_str(s).into_owned();
        let c = |s: &str| GlyphTier::C.map_str(s).into_owned();
        // B: heavy and round frames become light; dashes and half lines become ─ │
        assert_eq!(b("┏━┓┃┗┛╭╮╰╯┄╸╺┆"), "┌─┐│└┘┌┐└┘───│");
        assert_eq!(b("╔═╗║╚╝┌─┐│"), "╔═╗║╚╝┌─┐│", "light and double stay");
        // eighth blocks and quadrants
        assert_eq!(b("▁▃▅▇█▀▄▌▐░▒▓▖▚▙"), "▄▄███▀▄▌▐░▒▓▄▒█");
        // braille by dot count: 0 space, 1–3 ·, 4–6 ░, 7–8 ▒
        assert_eq!(b("\u{2800}⠁⠃⠇⡇⣇⣧⣷⣿"), " ···░░░▒▒");
        // symbols
        assert_eq!(b("✓✗∅⊘◆⇢▸›→…"), "+x-/*>>>>~");
        assert_eq!(b("·"), "·");
        // C: corners and junctions +, horizontals -, = for double, verticals |
        assert_eq!(c("┌─┐│┏━┓┃╭╮╰╯├┼╋╔═╗║╚╝╠"), "+-+|+-+|++++++++=+|+++");
        // blocks
        assert_eq!(c("█▓▒░▀▄▌▐"), "##%:\"_||");
        // braille: 0 space, 1–2 ., 3–5 :, 6–8 #
        assert_eq!(c("\u{2800}⠁⠃⠇⡇⣇⣧⣷⣿"), " ..:::###");
        assert_eq!(c("✓✗∅⊘◆⇢▸›→…·"), "+x-/*>>>>~.");
        assert_eq!(c("héllo ☃"), "h?llo ?", "anything else non-ASCII is ?");
        assert!(matches!(GlyphTier::A.map_str("┏━┓"), Cow::Borrowed(_)));
        assert!(matches!(GlyphTier::C.map_str("plain"), Cow::Borrowed(_)));
    }

    /// Tier C is 7-bit for every glyph the A set names, and B stays inside its own set.
    #[test]
    fn tier_sets_are_closed() {
        let a_set: Vec<char> = "┌─┐│└┘├┤┬┴┼┏━┓┃┗┛┣┫┳┻╋╭╮╰╯╔═╗║╚╝╠╣╦╩╬┄┅┆┇╌╍╎╏╴╵╶╷╸╹╺╻█▀▄▌▐░▒▓▁▂▃▅▆▇▉▊▋▍▎▏▕▔▖▗▘▝▙▚▛▜▞▟✓✗∅⊘◆◇⇢▸›‹▹▴▾•∙·↓↑←→⏎…×●○◉◌▲▼▶◀"
            .chars()
            .chain((0x2800..=0x28FF).filter_map(char::from_u32))
            .collect();
        let b_set: Vec<char> = "┌─┐│└┘├┤┬┴┼╔═╗║╚╝╠╣╦╩╬░▒▓█▀▄▌▐·".chars().collect();
        for ch in a_set {
            let c = GlyphTier::C.map_char(ch);
            assert!(c.is_ascii(), "{ch} -> {c}");
            let b = GlyphTier::B.map_char(ch);
            assert!(b.is_ascii() || b_set.contains(&b), "{ch} -> {b} is outside tier B");
        }
    }

    #[test]
    fn detect_runs_here_without_a_terminal_answer() {
        // Whatever this machine is, detection must return and never panic.
        let d = Detection::detect(&CapsOpts::default());
        assert_eq!(d.caps.ssh, d.ssh_var.is_some());
        let _ = Caps::detect();
    }
}
