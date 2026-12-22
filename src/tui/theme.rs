//! The theme: palette tokens per theme in RGB with fixed 256 and 16 colour picks, semantic roles on top,
//! ramps as stepped LUTs, and the finaliser that maps a frame to the detected colour and glyph tier.
//! Views paint with roles, never raw colours. [`Theme::finalize`] is the last render step and never swaps
//! calm colours; [`Theme::color`] is the only place that does.
use std::collections::HashMap;
use std::sync::OnceLock;

use colorgrad::{BlendMode, Gradient, GradientBuilder, LinearGradient};
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};

use super::caps::{ColorTier, GlyphTier};

/// An sRGB colour.
pub type Rgb = (u8, u8, u8);

/// Palette tokens (truecolor / 256 / 16 picks per theme live in the theme tables below). Role tokens
/// (`Signal`, `SignalHi`, `Ion`, `Ember`, `Focus`) are aliases of the core four, stored as references so a
/// theme swap moves them together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::EnumIter, strum::IntoStaticStr)]
#[strum(serialize_all = "kebab-case")]
pub enum Token {
    Void,
    VoidRaised,
    VoidHover,
    VoidSelect,
    Beskar1,
    Beskar2,
    Beskar3,
    Beskar4,
    Beskar5,
    Text,
    TextDim,
    Green,
    GreenLight,
    Blue,
    Orange,
    Signal,
    SignalHi,
    Ion,
    Ember,
    Focus,
    SignalDeep,
    IonDeep,
    EmberDeep,
    EmberHot,
    Gold,
    GoldDeep,
    OnAccent,
    Alarm,
    AlarmDeep,
}

impl Token {
    /// All 29 tokens.
    pub const ALL: [Token; 29] = [
        Token::Void,
        Token::VoidRaised,
        Token::VoidHover,
        Token::VoidSelect,
        Token::Beskar1,
        Token::Beskar2,
        Token::Beskar3,
        Token::Beskar4,
        Token::Beskar5,
        Token::Text,
        Token::TextDim,
        Token::Green,
        Token::GreenLight,
        Token::Blue,
        Token::Orange,
        Token::Signal,
        Token::SignalHi,
        Token::Ion,
        Token::Ember,
        Token::Focus,
        Token::SignalDeep,
        Token::IonDeep,
        Token::EmberDeep,
        Token::EmberHot,
        Token::Gold,
        Token::GoldDeep,
        Token::OnAccent,
        Token::Alarm,
        Token::AlarmDeep,
    ];

    /// The token's spelling in docs and config (`void-raised`, `beskar-3`, `signal-hi`).
    pub fn name(self) -> &'static str {
        match self {
            Token::Beskar1 => "beskar-1",
            Token::Beskar2 => "beskar-2",
            Token::Beskar3 => "beskar-3",
            Token::Beskar4 => "beskar-4",
            Token::Beskar5 => "beskar-5",
            t => t.into(),
        }
    }

    /// A role token: an alias of a core colour in every theme.
    pub fn is_alias(self) -> bool {
        matches!(self, Token::Signal | Token::SignalHi | Token::Ion | Token::Ember | Token::Focus)
    }
}

/// The three themes: Deep space is the default; Phosphor and Graphite are selectable
/// (`theme = "phosphor"` / `"graphite"`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, strum::EnumIter, strum::IntoStaticStr)]
#[strum(serialize_all = "kebab-case")]
pub enum ThemeName {
    #[default]
    DeepSpace,
    Phosphor,
    Graphite,
}

impl ThemeName {
    pub const ALL: [ThemeName; 3] = [ThemeName::DeepSpace, ThemeName::Phosphor, ThemeName::Graphite];

    /// A config value: `deep-space` (or `b`), `phosphor` (`a`), `graphite` (`c`).
    pub fn parse(s: &str) -> Option<ThemeName> {
        match s.trim().to_ascii_lowercase().replace(['_', ' '], "-").as_str() {
            "deep-space" | "deepspace" | "b" => Some(ThemeName::DeepSpace),
            "phosphor" | "a" => Some(ThemeName::Phosphor),
            "graphite" | "c" => Some(ThemeName::Graphite),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ThemeName::DeepSpace => "B Deep space",
            ThemeName::Phosphor => "A Phosphor",
            ThemeName::Graphite => "C Graphite",
        }
    }
}

/// Semantic roles. Views paint with roles, never raw colours; `--calm` switches to high contrast.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::EnumIter, strum::IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum Role {
    Background,
    Surface,
    Hover,
    Selected,
    Text,
    Muted,
    Border,
    BorderFocus,
    Focus,
    Title,
    Label,
    Accent,
    Selection,
    /// live data: ports, rates, ring output (signal)
    LiveData,
    /// a finding / bounty (gold)
    Bounty,
    Info,
    Warn,
    Alarm,
    Ok,
    OnAccent,
    SevCrit,
    SevHigh,
    SevMed,
    SevLow,
    SevInfo,
    LanePending,
    LaneRunning,
    LaneDone,
    LaneEmpty,
    LaneFailed,
    LaneWaiting,
    LaneCancelled,
    LaneReadyForWbird,
    Approval,
}

/// A role in tokens.
fn role_def(role: Role) -> (Option<Token>, Option<Token>, Modifier) {
    use Token as T;
    const NONE: Modifier = Modifier::empty();
    const BOLD: Modifier = Modifier::BOLD;
    let fg = |t: Token, m: Modifier| (Some(t), None, m);
    match role {
        Role::Background => (Some(T::Text), Some(T::Void), NONE),
        Role::Surface => (Some(T::Text), Some(T::VoidRaised), NONE),
        Role::Hover => (Some(T::Text), Some(T::VoidHover), NONE),
        Role::Selected => (Some(T::Text), Some(T::VoidSelect), NONE),
        Role::Text => fg(T::Text, NONE),
        Role::Muted => fg(T::TextDim, NONE),
        // frames at rest; the focused pane's frame is heavy (the view picks the glyphs)
        Role::Border => fg(T::Beskar3, NONE),
        Role::BorderFocus => fg(T::Focus, NONE),
        // focus brackets `▕ ▏` and the selection bar `▌`
        Role::Focus => fg(T::Focus, NONE),
        // ` NAME ` on the top border: bold signal-hi
        Role::Title => fg(T::SignalHi, BOLD),
        // labels and column heads
        Role::Label => fg(T::Beskar4, NONE),
        // the operator's hand: links, the primary chip's fill colour
        Role::Accent => fg(T::Ion, NONE),
        // the `▌` gutter of the selected row, on the row's ground
        Role::Selection => (Some(T::Focus), Some(T::VoidSelect), NONE),
        Role::LiveData => fg(T::Signal, NONE),
        Role::Bounty => fg(T::Gold, BOLD),
        Role::Info => fg(T::Ion, NONE),
        Role::Warn => fg(T::Ember, NONE),
        Role::Alarm => fg(T::Alarm, NONE),
        Role::Ok => fg(T::SignalHi, NONE),
        // the primary chip: on-accent ink on ion; other fills: `Theme::chip`
        Role::OnAccent => (Some(T::OnAccent), Some(T::Ion), BOLD),
        // severity tags: always shown, bold
        Role::SevCrit => fg(T::Alarm, BOLD),
        Role::SevHigh => fg(T::Gold, BOLD),
        Role::SevMed => fg(T::Ember, BOLD),
        Role::SevLow => fg(T::Ion, BOLD),
        Role::SevInfo => fg(T::TextDim, BOLD),
        // lane states: the state glyph and the id treatment
        Role::LanePending => fg(T::TextDim, NONE),
        Role::LaneRunning => fg(T::Ember, NONE),
        Role::LaneDone => fg(T::SignalHi, NONE),
        Role::LaneEmpty => fg(T::TextDim, NONE),
        Role::LaneFailed => fg(T::Alarm, BOLD),
        Role::LaneWaiting => (Some(T::OnAccent), Some(T::Ion), BOLD),
        Role::LaneCancelled => fg(T::TextDim, Modifier::CROSSED_OUT),
        Role::LaneReadyForWbird => fg(T::Gold, BOLD),
        Role::Approval => fg(T::Ion, NONE),
    }
}

/// A token's 16-colour pick (ANSI slot).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pick16 {
    /// ANSI slot 0–15
    Slot(u8),
    /// ANSI slot plus `Modifier::BOLD` (gold, alarm)
    Bold(u8),
    /// The selection bar (void-select): bg 6 cyan with fg 0 black bold, for the whole row.
    Bar,
}

impl Pick16 {
    pub fn slot(self) -> u8 {
        match self {
            Pick16::Slot(n) | Pick16::Bold(n) => n,
            Pick16::Bar => 6,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Def {
    /// truecolor `0xRRGGBB`, 256 pick, 16 pick
    Own(u32, u8, Pick16),
    Alias(Token),
}

use Pick16::{Bar, Bold as B, Slot as S};

const fn own(rgb: u32, x256: u8, a16: Pick16) -> Def {
    Def::Own(rgb, x256, a16)
}

/// Deep space, the default.
static DEEP_SPACE: [Def; 29] = [
    own(0x070b12, 232, S(0)),   // void
    own(0x0b111b, 233, S(0)),   // void-raised
    own(0x0f1826, 234, S(0)),   // void-hover
    own(0x13203a, 234, Bar),    // void-select
    own(0x152032, 234, S(0)),   // beskar-1
    own(0x24344a, 236, S(8)),   // beskar-2
    own(0x4a6482, 60, S(8)),    // beskar-3
    own(0x8ba5c6, 110, S(7)),   // beskar-4
    own(0xd6e4f5, 254, S(15)),  // beskar-5
    own(0xe4edf8, 255, S(15)),  // text
    own(0x8fa3bd, 110, S(7)),   // text-dim
    own(0x3ddc84, 42, S(2)),    // green
    own(0xbafbd4, 158, S(10)),  // green-light
    own(0x5cabff, 75, S(12)),   // blue
    own(0xff9442, 208, S(3)),   // orange
    Def::Alias(Token::Green),      // signal
    Def::Alias(Token::GreenLight), // signal-hi
    Def::Alias(Token::Blue),       // ion
    Def::Alias(Token::Orange),     // ember
    Def::Alias(Token::Blue),       // focus
    own(0x0c3a24, 236, S(2)),   // signal-deep
    own(0x0f2a4d, 235, S(4)),   // ion-deep
    own(0x6b2c0c, 88, S(1)),    // ember-deep
    own(0xffd3a1, 223, S(11)),  // ember-hot
    own(0xffc960, 221, B(11)),  // gold
    own(0x59410f, 238, S(3)),   // gold-deep
    own(0x050910, 232, S(0)),   // on-accent
    own(0xe85555, 167, B(9)),   // alarm
    own(0x4b1419, 52, S(1)),    // alarm-deep
];

/// Phosphor: green-led; its steel and text take green 16-colour slots.
static PHOSPHOR: [Def; 29] = [
    own(0x040906, 232, S(0)),   // void
    own(0x08100b, 233, S(0)),   // void-raised
    own(0x0c1810, 233, S(0)),   // void-hover
    own(0x112417, 234, Bar),    // void-select
    own(0x10231a, 234, S(0)),   // beskar-1
    own(0x1c3c2c, 236, S(8)),   // beskar-2
    own(0x36704f, 29, S(2)),    // beskar-3
    own(0x74b592, 108, S(2)),   // beskar-4
    own(0xc8f5da, 194, S(10)),  // beskar-5
    own(0xd4f7e1, 194, S(10)),  // text
    own(0x79b394, 108, S(2)),   // text-dim
    own(0x3ee07a, 77, S(2)),    // green
    own(0xbcffd6, 158, S(10)),  // green-light
    own(0x62a8ff, 75, S(12)),   // blue
    own(0xff9040, 208, S(3)),   // orange
    Def::Alias(Token::Green),      // signal
    Def::Alias(Token::GreenLight), // signal-hi
    Def::Alias(Token::Blue),       // ion
    Def::Alias(Token::Orange),     // ember
    Def::Alias(Token::GreenLight), // focus: light green in Phosphor
    own(0x0a3d20, 236, S(2)),   // signal-deep
    own(0x0e2a4a, 235, S(4)),   // ion-deep
    own(0x5e260b, 52, S(1)),    // ember-deep
    own(0xffd29e, 223, S(11)),  // ember-hot
    own(0xffcb5c, 221, B(11)),  // gold
    own(0x574012, 238, S(3)),   // gold-deep
    own(0x030805, 232, S(0)),   // on-accent
    own(0xe85656, 167, B(9)),   // alarm
    own(0x4a1414, 52, S(1)),    // alarm-deep
];

/// Graphite: neutral steel.
static GRAPHITE: [Def; 29] = [
    own(0x0a0b0d, 232, S(0)),   // void
    own(0x101216, 233, S(0)),   // void-raised
    own(0x15181d, 234, S(0)),   // void-hover
    own(0x191d24, 234, Bar),    // void-select
    own(0x1b1f25, 234, S(0)),   // beskar-1
    own(0x2e343d, 236, S(8)),   // beskar-2
    own(0x5c6573, 241, S(8)),   // beskar-3
    own(0x9ba4b0, 247, S(7)),   // beskar-4
    own(0xe2e6ec, 254, S(15)),  // beskar-5
    own(0xeceff3, 255, S(15)),  // text
    own(0x9fa7b2, 248, S(7)),   // text-dim
    own(0x47d98a, 78, S(2)),    // green
    own(0xbdf9d5, 158, S(10)),  // green-light
    own(0x68acff, 75, S(12)),   // blue
    own(0xff9a48, 208, S(3)),   // orange
    Def::Alias(Token::Green),      // signal
    Def::Alias(Token::GreenLight), // signal-hi
    Def::Alias(Token::Blue),       // ion
    Def::Alias(Token::Orange),     // ember
    Def::Alias(Token::Blue),       // focus
    own(0x103c27, 236, S(2)),   // signal-deep
    own(0x12294a, 235, S(4)),   // ion-deep
    own(0x6a2f10, 88, S(1)),    // ember-deep
    own(0xffd6a6, 223, S(11)),  // ember-hot
    own(0xffcb61, 221, B(11)),  // gold
    own(0x5a4312, 238, S(3)),   // gold-deep
    own(0x08090b, 232, S(0)),   // on-accent
    own(0xe45656, 167, B(9)),   // alarm
    own(0x4b171a, 52, S(1)),    // alarm-deep
];

fn table(name: ThemeName) -> &'static [Def; 29] {
    match name {
        ThemeName::DeepSpace => &DEEP_SPACE,
        ThemeName::Phosphor => &PHOSPHOR,
        ThemeName::Graphite => &GRAPHITE,
    }
}

/// No colour: these as a fill become `REVERSED` (the core aliases, `focus`, `alarm` and `ember-hot` fills
/// too).
const FILL_NONE: [Token; 16] = [
    Token::Gold,
    Token::Ember,
    Token::Orange,
    Token::Ion,
    Token::Blue,
    Token::Signal,
    Token::Green,
    Token::SignalHi,
    Token::GreenLight,
    Token::Beskar4,
    Token::Beskar5,
    Token::Text,
    Token::VoidSelect,
    Token::Focus,
    Token::Alarm,
    Token::EmberHot,
];
/// No colour: these as a foreground become `BOLD`.
const EMPH_NONE: [Token; 6] = [Token::Gold, Token::Alarm, Token::SignalHi, Token::GreenLight, Token::EmberHot, Token::Beskar5];

/// Effect ramps, low to high.
pub const RAMP_STEEL: [Token; 5] = [Token::Beskar1, Token::Beskar2, Token::Beskar3, Token::Beskar4, Token::Beskar5];
pub const RAMP_FIRE: [Token; 4] = [Token::Void, Token::EmberDeep, Token::Ember, Token::EmberHot];
pub const RAMP_FORGE_RAIL: [Token; 3] = [Token::EmberDeep, Token::Ember, Token::EmberHot];
pub const RAMP_PHOSPHOR: [Token; 4] = [Token::Void, Token::SignalDeep, Token::Signal, Token::SignalHi];
pub const RAMP_ION: [Token; 4] = [Token::Void, Token::IonDeep, Token::Ion, Token::Beskar5];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theme {
    name: ThemeName,
    tier: ColorTier,
    calm: bool,
}

impl Theme {
    /// The default theme (Deep space) at a tier. The no-colour tier forces calm.
    pub fn new(tier: ColorTier, calm: bool) -> Theme {
        Theme::with_name(ThemeName::DeepSpace, tier, calm)
    }
    pub fn with_name(name: ThemeName, tier: ColorTier, calm: bool) -> Theme {
        Theme { name, tier, calm: calm || tier == ColorTier::NoColor }
    }
    pub fn name(&self) -> ThemeName {
        self.name
    }
    pub fn tier(&self) -> ColorTier {
        self.tier
    }
    pub fn calm(&self) -> bool {
        self.calm
    }

    /// The core token a role token aliases in this theme (itself for the others).
    pub fn resolve(&self, token: Token) -> Token {
        match table(self.name)[token as usize] {
            Def::Alias(t) => t,
            Def::Own(..) => token,
        }
    }

    fn own(&self, token: Token) -> (u32, u8, Pick16) {
        match table(self.name)[self.resolve(token) as usize] {
            Def::Own(rgb, x, a) => (rgb, x, a),
            Def::Alias(_) => unreachable!("an alias always points at a core colour"),
        }
    }

    /// The truecolor source value of a token in this theme.
    pub fn rgb(&self, token: Token) -> (u8, u8, u8) {
        let (v, _, _) = self.own(token);
        ((v >> 16) as u8, (v >> 8) as u8, v as u8)
    }
    /// The fixed 256 pick.
    pub fn x256(&self, token: Token) -> u8 {
        self.own(token).1
    }
    /// The fixed 16-colour pick.
    pub fn ansi16(&self, token: Token) -> Pick16 {
        self.own(token).2
    }

    /// The token `--calm` paints instead, as a foreground: `text-dim` to `text`, `beskar-3` to `beskar-4`,
    /// `beskar-2` to `beskar-3`.
    pub fn calm_fg(&self, token: Token) -> Token {
        match token {
            Token::TextDim if self.calm => Token::Text,
            Token::Beskar3 if self.calm => Token::Beskar4,
            Token::Beskar2 if self.calm => Token::Beskar3,
            t => t,
        }
    }

    /// A token after the final pass to this theme's tier (fixed 256/16 picks, never a runtime nearest-colour
    /// search), with the calm swap applied. This is the only place the calm swap happens; [`Theme::finalize`]
    /// never swaps. A bare colour carries no modifiers: prefer [`Theme::style`], [`Theme::fg`] or [`Theme::paint`].
    pub fn color(&self, token: Token) -> Color {
        self.tier_color(self.calm_fg(token))
    }

    fn tier_color(&self, token: Token) -> Color {
        match self.tier {
            ColorTier::TrueColor => {
                let (r, g, b) = self.rgb(token);
                Color::Rgb(r, g, b)
            }
            ColorTier::Ansi256 => Color::Indexed(self.x256(token)),
            ColorTier::Ansi16 => ansi(self.ansi16(token).slot()),
            ColorTier::NoColor => Color::Reset,
        }
    }

    /// The style for a role.
    pub fn style(&self, role: Role) -> Style {
        let (fg, bg, mods) = role_def(role);
        self.paint(fg, bg, mods)
    }

    /// A foreground token alone.
    pub fn fg(&self, token: Token) -> Style {
        self.paint(Some(token), None, Modifier::empty())
    }

    /// A chip: `on-accent` ink on a bright fill, bold.
    pub fn chip(&self, fill: Token) -> Style {
        self.paint(Some(Token::OnAccent), Some(fill), Modifier::BOLD)
    }

    /// Tokens to a style at this tier. 16 colours: `+ bold` picks add `BOLD`, a `void-select` ground becomes
    /// the select bar (bg cyan, fg black, bold). None: bright fills become `REVERSED`, emphasis tokens `BOLD`.
    /// Never `DIM` in either.
    pub fn paint(&self, fg: Option<Token>, bg: Option<Token>, mods: Modifier) -> Style {
        match self.tier {
            ColorTier::TrueColor | ColorTier::Ansi256 => {
                let mut s = Style::default().add_modifier(mods);
                if let Some(f) = fg {
                    s = s.fg(self.color(f));
                }
                if let Some(b) = bg {
                    s = s.bg(self.tier_color(b));
                }
                s
            }
            ColorTier::Ansi16 => {
                let mut s = Style::default().remove_modifier(Modifier::DIM).add_modifier(mods);
                if let Some(f) = fg {
                    let pick = self.ansi16(self.calm_fg(f));
                    s = s.fg(ansi(pick.slot()));
                    if matches!(pick, Pick16::Bold(_)) {
                        s = s.add_modifier(Modifier::BOLD);
                    }
                }
                if let Some(b) = bg {
                    s = match self.ansi16(b) {
                        Pick16::Bar => s.bg(Color::Cyan).fg(Color::Black).add_modifier(Modifier::BOLD),
                        pick => s.bg(ansi(pick.slot())),
                    };
                }
                s
            }
            ColorTier::NoColor => {
                let mut s = Style::default().remove_modifier(Modifier::DIM).add_modifier(mods);
                if let Some(f) = fg {
                    s = s.fg(Color::Reset);
                    if EMPH_NONE.contains(&f) {
                        s = s.add_modifier(Modifier::BOLD);
                    }
                }
                if let Some(b) = bg {
                    s = s.bg(Color::Reset);
                    if FILL_NONE.contains(&b) {
                        s = s.add_modifier(Modifier::REVERSED);
                    }
                }
                s
            }
        }
    }

    // --------------------------------------------------------------------------------- effects

    /// The RGB an effect mixes a token from: the truecolor value, or in 256 colours the pick's xterm RGB.
    fn mix_source(&self, token: Token) -> Rgb {
        match self.tier {
            ColorTier::Ansi256 => xterm_rgb(self.x256(token)),
            _ => self.rgb(token),
        }
    }

    /// An effect endpoint: the token after the calm swap, as the RGB it is mixed from.
    fn end(&self, token: Token) -> Rgb {
        self.mix_source(self.calm_fg(token))
    }

    /// A mixed RGB at a rich tier: itself in truecolor, snapped through the LUT in 256.
    fn rich(&self, c: Rgb) -> Color {
        match self.tier {
            ColorTier::Ansi256 => Color::Indexed(snap256(c)),
            _ => Color::Rgb(c.0, c.1, c.2),
        }
    }

    /// `a` mixed toward `b` by `t` (0..=1). Truecolor mixes the RGB values; 256 mixes the picks in RGB and
    /// snaps the result in OKLab; 16 does not mix (`a` up to one half, then `b`); no colour is `Reset`.
    pub fn mix(&self, a: Token, b: Token, t: f32) -> Color {
        match self.tier {
            ColorTier::TrueColor | ColorTier::Ansi256 => self.rich(mix_rgb(self.end(a), self.end(b), t)),
            ColorTier::Ansi16 => self.color(if clamp01(t) > 0.5 { b } else { a }),
            ColorTier::NoColor => Color::Reset,
        }
    }

    /// A point on a ramp of tokens (low to high). 16 colours take the nearest stop; use
    /// [`Theme::ramp_at`] to dither instead.
    pub fn ramp(&self, stops: &[Token], t: f32) -> Color {
        match (self.tier, stops) {
            (_, []) | (ColorTier::NoColor, _) => Color::Reset,
            (ColorTier::Ansi16, _) => self.color(stops[((clamp01(t) * (stops.len() - 1) as f32).round() as usize).min(stops.len() - 1)]),
            _ => {
                let src: Vec<Rgb> = stops.iter().map(|&s| self.end(s)).collect();
                self.rich(ramp_rgb(&src, t))
            }
        }
    }

    /// A ramp point at cell `(x, y)`: as [`Theme::ramp`], except that 16 colours dither between the two
    /// neighbouring stops with the Bayer 4x4 matrix.
    pub fn ramp_at(&self, stops: &[Token], t: f32, x: u16, y: u16) -> Color {
        match (self.tier, stops) {
            (ColorTier::Ansi16, [_, ..]) => self.color(stops[dither_index(t, stops.len(), x, y)]),
            _ => self.ramp(stops, t),
        }
    }

    /// A stepped LUT of a ramp, so neighbouring cells share escape codes. `steps` is 48 normally and 24 after
    /// the step-down. Built with colorgrad in RGB.
    pub fn ramp_lut(&self, stops: &[Token], steps: usize) -> RampLut {
        let steps = steps.max(2);
        let at = |i: usize| i as f32 / (steps - 1) as f32;
        let colors = match (self.tier, stops) {
            (_, []) | (ColorTier::NoColor, _) => vec![Color::Reset; steps],
            (_, [one]) => vec![self.color(*one); steps],
            (ColorTier::Ansi16, _) => (0..steps).map(|i| self.ramp(stops, at(i))).collect(),
            _ => {
                let cols: Vec<colorgrad::Color> = stops
                    .iter()
                    .map(|&s| {
                        let (r, g, b) = self.end(s);
                        colorgrad::Color::from_rgba8(r, g, b, 255)
                    })
                    .collect();
                match GradientBuilder::new().colors(&cols).mode(BlendMode::Rgb).build::<LinearGradient>() {
                    Ok(grad) => (0..steps)
                        .map(|i| {
                            let [r, g, b, _] = grad.at(at(i)).to_rgba8();
                            self.rich((r, g, b))
                        })
                        .collect(),
                    Err(_) => (0..steps).map(|i| self.ramp(stops, at(i))).collect(),
                }
            }
        };
        RampLut { colors }
    }

    /// Mix a colour already in a cell toward a token (sheen, ripple light, fades). `Reset` counts as `void`.
    /// 16 colours switch at one half; no colour leaves the cell alone.
    pub fn mix_color(&self, c: Color, toward: Token, t: f32) -> Color {
        match self.tier {
            ColorTier::TrueColor | ColorTier::Ansi256 => {
                let base = to_rgb(c).unwrap_or_else(|| self.mix_source(Token::Void));
                self.rich(mix_rgb(base, self.end(toward), t))
            }
            ColorTier::Ansi16 => {
                if clamp01(t) > 0.5 {
                    self.color(toward)
                } else {
                    c
                }
            }
            ColorTier::NoColor => c,
        }
    }

    /// Any RGB (an effect's own colour) to this tier: a token's exact RGB to its fixed pick,
    /// anything else snapped (256: the OKLab LUT; 16: the nearest token's slot).
    pub fn quantize(&self, c: Rgb) -> Color {
        match self.tier {
            ColorTier::TrueColor => Color::Rgb(c.0, c.1, c.2),
            ColorTier::Ansi256 => Color::Indexed(self.exact_token(c).map(|t| self.x256(t)).unwrap_or_else(|| snap256(c))),
            ColorTier::Ansi16 => ansi(self.ansi16(self.token16(c)).slot()),
            ColorTier::NoColor => Color::Reset,
        }
    }

    /// The drop shadow over a cell outside a floating rect: fg and bg darkened 62% toward black in truecolor
    /// and 256; bg black with fg bright black in 16; `None` (no shadow) without colour.
    pub fn shadow(&self, fg: Color, bg: Color) -> Option<(Color, Color)> {
        let dark = |c: Color| {
            let base = to_rgb(c).unwrap_or_else(|| self.mix_source(Token::Void));
            self.rich(mix_rgb(base, (0, 0, 0), 0.62))
        };
        match self.tier {
            ColorTier::TrueColor | ColorTier::Ansi256 => Some((dark(fg), dark(bg))),
            ColorTier::Ansi16 => Some((Color::DarkGray, Color::Black)),
            ColorTier::NoColor => None,
        }
    }

    /// The token whose truecolor value is exactly `c` (core tokens; aliases share theirs).
    pub fn exact_token(&self, c: Rgb) -> Option<Token> {
        static MAPS: [OnceLock<HashMap<Rgb, Token>>; 3] = [OnceLock::new(), OnceLock::new(), OnceLock::new()];
        let name = self.name;
        MAPS[name as usize]
            .get_or_init(|| {
                let theme = Theme::with_name(name, ColorTier::TrueColor, false);
                Token::ALL.iter().filter(|t| theme.resolve(**t) == **t).map(|&t| (theme.rgb(t), t)).collect()
            })
            .get(&c)
            .copied()
    }

    /// The token an arbitrary RGB stands for in 16 colours: the exact token, else the nearest one in OKLab
    /// through a per-theme 32x32x32 LUT. The select ground never stands in for a mix.
    fn token16(&self, c: Rgb) -> Token {
        if let Some(t) = self.exact_token(c) {
            return t;
        }
        static LUTS: [OnceLock<Box<[u8]>>; 3] = [OnceLock::new(), OnceLock::new(), OnceLock::new()];
        let name = self.name;
        let lut = LUTS[name as usize].get_or_init(|| {
            let theme = Theme::with_name(name, ColorTier::TrueColor, false);
            let cands: Vec<(u8, [f32; 3])> = Token::ALL
                .iter()
                .filter(|t| theme.resolve(**t) == **t && **t != Token::VoidSelect)
                .map(|&t| (t as u8, oklab(theme.rgb(t))))
                .collect();
            build_lut(&cands)
        });
        Token::ALL[lut[lut_index(c)] as usize]
    }

    // ------------------------------------------------------------------------------- finaliser

    /// The palette finaliser, last render step. Every `Color::Rgb` over `area` goes to the tier (a token's
    /// exact RGB to its fixed pick, other RGB through the LUT); 16 and none apply their bold/reverse rules and
    /// drop `DIM`; glyphs map down to `glyphs`. Never swaps calm: finalizing twice changes nothing.
    pub fn finalize(&self, buf: &mut Buffer, area: Rect, glyphs: GlyphTier) {
        let area = area.intersection(buf.area);
        let colors = self.tier != ColorTier::TrueColor;
        if !colors && glyphs == GlyphTier::A {
            return;
        }
        for y in area.top()..area.bottom() {
            for x in area.left()..area.right() {
                let cell = &mut buf[(x, y)];
                if colors {
                    self.finalize_colors(cell);
                }
                if glyphs != GlyphTier::A {
                    map_cell_glyph(cell, glyphs);
                }
            }
        }
    }

    fn finalize_colors(&self, cell: &mut Cell) {
        let token = |c: Color| match c {
            Color::Rgb(r, g, b) => self.exact_token((r, g, b)),
            _ => None,
        };
        let (fg_tok, bg_tok) = (token(cell.fg), token(cell.bg));
        match self.tier {
            ColorTier::TrueColor => {}
            ColorTier::Ansi256 => {
                if let Color::Rgb(r, g, b) = cell.fg {
                    cell.fg = Color::Indexed(fg_tok.map(|t| self.x256(t)).unwrap_or_else(|| snap256((r, g, b))));
                }
                if let Color::Rgb(r, g, b) = cell.bg {
                    cell.bg = Color::Indexed(bg_tok.map(|t| self.x256(t)).unwrap_or_else(|| snap256((r, g, b))));
                }
            }
            ColorTier::Ansi16 => {
                if let Some(c) = rich_rgb(cell.fg) {
                    let pick = self.ansi16(fg_tok.unwrap_or_else(|| self.token16(c)));
                    cell.fg = ansi(pick.slot());
                    if matches!(pick, Pick16::Bold(_)) {
                        cell.modifier |= Modifier::BOLD;
                    }
                }
                if let Some(c) = rich_rgb(cell.bg) {
                    cell.bg = ansi(self.ansi16(bg_tok.unwrap_or_else(|| self.token16(c))).slot());
                }
                if cell.bg == Color::Cyan {
                    cell.fg = Color::Black;
                    cell.modifier |= Modifier::BOLD;
                }
                cell.modifier.remove(Modifier::DIM);
            }
            ColorTier::NoColor => {
                if fg_tok.is_some_and(|t| EMPH_NONE.contains(&t)) {
                    cell.modifier |= Modifier::BOLD;
                }
                if bg_tok.is_some_and(|t| FILL_NONE.contains(&t)) {
                    cell.modifier |= Modifier::REVERSED;
                }
                cell.fg = Color::Reset;
                cell.bg = Color::Reset;
                cell.modifier.remove(Modifier::DIM);
            }
        }
    }
}

/// A cell's symbol mapped down a glyph tier. Tier C keeps one character per cell.
fn map_cell_glyph(cell: &mut Cell, glyphs: GlyphTier) {
    let mapped = {
        let sym = cell.symbol();
        if sym.is_ascii() {
            None
        } else {
            match glyphs.map_str(sym) {
                std::borrow::Cow::Owned(s) if glyphs == GlyphTier::C => Some(s.chars().next().map(String::from).unwrap_or_default()),
                std::borrow::Cow::Owned(s) => Some(s),
                std::borrow::Cow::Borrowed(_) => None,
            }
        }
    };
    if let Some(s) = mapped {
        cell.set_symbol(&s);
    }
}

/// A stepped colour LUT (see [`Theme::ramp_lut`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RampLut {
    colors: Vec<Color>,
}

impl RampLut {
    /// The step for `t` in 0..=1.
    pub fn at(&self, t: f32) -> Color {
        match self.colors.len() {
            0 => Color::Reset,
            n => self.colors[((clamp01(t) * (n - 1) as f32).round() as usize).min(n - 1)],
        }
    }
    pub fn len(&self) -> usize {
        self.colors.len()
    }
    pub fn is_empty(&self) -> bool {
        self.colors.is_empty()
    }
    pub fn colors(&self) -> &[Color] {
        &self.colors
    }
}

// ------------------------------------------------------------------------------- colour maths

fn clamp01(t: f32) -> f32 {
    if t.is_nan() {
        0.0
    } else {
        t.clamp(0.0, 1.0)
    }
}

/// `a` mixed toward `b` by `t` in sRGB.
pub fn mix_rgb(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let t = clamp01(t);
    let m = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    (m(a.0, b.0), m(a.1, b.1), m(a.2, b.2))
}

/// A point on a piecewise-linear RGB ramp.
pub fn ramp_rgb(stops: &[Rgb], t: f32) -> Rgb {
    match stops {
        [] => (0, 0, 0),
        [one] => *one,
        _ => {
            let f = clamp01(t) * (stops.len() - 1) as f32;
            let i = (f.floor() as usize).min(stops.len() - 2);
            mix_rgb(stops[i], stops[i + 1], f - i as f32)
        }
    }
}

fn srgb_to_linear(v: u8) -> f32 {
    let v = f32::from(v) / 255.0;
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

/// OKLab (L, a, b) of an sRGB colour.
pub fn oklab(c: Rgb) -> [f32; 3] {
    let (r, g, b) = (srgb_to_linear(c.0), srgb_to_linear(c.1), srgb_to_linear(c.2));
    let l = (0.412_221_46 * r + 0.536_332_55 * g + 0.051_445_995 * b).cbrt();
    let m = (0.211_903_5 * r + 0.680_699_5 * g + 0.107_396_96 * b).cbrt();
    let s = (0.088_302_46 * r + 0.281_718_85 * g + 0.629_978_7 * b).cbrt();
    [
        0.210_454_26 * l + 0.793_617_8 * m - 0.004_072_047 * s,
        1.977_998_5 * l - 2.428_592_2 * m + 0.450_593_7 * s,
        0.025_904_037 * l + 0.782_771_77 * m - 0.808_675_77 * s,
    ]
}

fn d2(a: [f32; 3], b: [f32; 3]) -> f32 {
    (a[0] - b[0]).powi(2) + (a[1] - b[1]).powi(2) + (a[2] - b[2]).powi(2)
}

/// WCAG relative luminance.
pub fn luminance(c: Rgb) -> f32 {
    0.2126 * srgb_to_linear(c.0) + 0.7152 * srgb_to_linear(c.1) + 0.0722 * srgb_to_linear(c.2)
}

/// WCAG contrast ratio, 1..=21.
pub fn contrast(a: Rgb, b: Rgb) -> f32 {
    let (x, y) = (luminance(a), luminance(b));
    let (hi, lo) = if x >= y { (x, y) } else { (y, x) };
    (hi + 0.05) / (lo + 0.05)
}

const CUBE: [u8; 6] = [0, 95, 135, 175, 215, 255];
/// xterm's defaults for slots 0–15 (only used to read such a colour back as RGB).
const XTERM16: [Rgb; 16] = [
    (0, 0, 0),
    (205, 0, 0),
    (0, 205, 0),
    (205, 205, 0),
    (0, 0, 238),
    (205, 0, 205),
    (0, 205, 205),
    (229, 229, 229),
    (127, 127, 127),
    (255, 0, 0),
    (0, 255, 0),
    (255, 255, 0),
    (92, 92, 255),
    (255, 0, 255),
    (0, 255, 255),
    (255, 255, 255),
];

/// The RGB of an xterm-256 index: the 6×6×6 cube and the 24 greys exactly, slots 0–15 as xterm
/// draws them by default.
pub fn xterm_rgb(i: u8) -> Rgb {
    match i {
        0..=15 => XTERM16[i as usize],
        16..=231 => {
            let n = i - 16;
            (CUBE[(n / 36) as usize], CUBE[((n / 6) % 6) as usize], CUBE[(n % 6) as usize])
        }
        _ => {
            let g = 8 + 10 * (i - 232);
            (g, g, g)
        }
    }
}

/// The index whose RGB is exactly `c`, if any (cube first, then the grey ramp).
fn xterm_exact(c: Rgb) -> Option<u8> {
    let level = |v: u8| CUBE.iter().position(|&l| l == v).map(|p| p as u8);
    if let (Some(r), Some(g), Some(b)) = (level(c.0), level(c.1), level(c.2)) {
        return Some(16 + 36 * r + 6 * g + b);
    }
    (c.0 == c.1 && c.1 == c.2 && c.0 >= 8 && c.0 <= 238 && (c.0 - 8).is_multiple_of(10)).then(|| 232 + (c.0 - 8) / 10)
}

fn lut_index(c: Rgb) -> usize {
    (usize::from(c.0 >> 3) << 10) | (usize::from(c.1 >> 3) << 5) | usize::from(c.2 >> 3)
}

/// A 32×32×32 LUT: each bucket's centre to the nearest candidate in OKLab.
fn build_lut(cands: &[(u8, [f32; 3])]) -> Box<[u8]> {
    (0..32 * 32 * 32usize)
        .map(|i| {
            let centre = |v: usize| ((v << 3) + 4) as u8;
            let lab = oklab((centre(i >> 10), centre((i >> 5) & 31), centre(i & 31)));
            cands.iter().min_by(|a, b| d2(lab, a.1).total_cmp(&d2(lab, b.1))).map(|c| c.0).unwrap_or(0)
        })
        .collect()
}

/// Snap an RGB to the nearest xterm-256 colour (16-255) in OKLab, through a 32x32x32 LUT built once.
/// Exact xterm colours map to themselves. Only for effect colours: tokens use their fixed picks.
pub fn snap256(c: Rgb) -> u8 {
    if let Some(i) = xterm_exact(c) {
        return i;
    }
    static LUT: OnceLock<Box<[u8]>> = OnceLock::new();
    LUT.get_or_init(|| {
        let cands: Vec<(u8, [f32; 3])> = (16..=255u8).map(|i| (i, oklab(xterm_rgb(i)))).collect();
        build_lut(&cands)
    })[lut_index(c)]
}

/// A colour back to RGB: `Rgb` as is, an index through xterm's table, a named colour as its
/// xterm default. `Reset` has none.
pub fn to_rgb(c: Color) -> Option<Rgb> {
    match c {
        Color::Rgb(r, g, b) => Some((r, g, b)),
        Color::Indexed(i) => Some(xterm_rgb(i)),
        Color::Reset => None,
        named => ansi_slot(named).map(xterm_rgb),
    }
}

/// The RGB of a colour the 16-colour pass has to map: `Rgb`, or an index past the 16 slots.
fn rich_rgb(c: Color) -> Option<Rgb> {
    match c {
        Color::Rgb(r, g, b) => Some((r, g, b)),
        Color::Indexed(i) if i >= 16 => Some(xterm_rgb(i)),
        _ => None,
    }
}

/// The named colour of an ANSI slot (SGR 30–37 / 90–97, which every 16-colour terminal speaks).
pub fn ansi(slot: u8) -> Color {
    match slot {
        0 => Color::Black,
        1 => Color::Red,
        2 => Color::Green,
        3 => Color::Yellow,
        4 => Color::Blue,
        5 => Color::Magenta,
        6 => Color::Cyan,
        7 => Color::Gray,
        8 => Color::DarkGray,
        9 => Color::LightRed,
        10 => Color::LightGreen,
        11 => Color::LightYellow,
        12 => Color::LightBlue,
        13 => Color::LightMagenta,
        14 => Color::LightCyan,
        _ => Color::White,
    }
}

/// The ANSI slot of a named colour (or of an index below 16).
pub fn ansi_slot(c: Color) -> Option<u8> {
    Some(match c {
        Color::Black => 0,
        Color::Red => 1,
        Color::Green => 2,
        Color::Yellow => 3,
        Color::Blue => 4,
        Color::Magenta => 5,
        Color::Cyan => 6,
        Color::Gray => 7,
        Color::DarkGray => 8,
        Color::LightRed => 9,
        Color::LightGreen => 10,
        Color::LightYellow => 11,
        Color::LightBlue => 12,
        Color::LightMagenta => 13,
        Color::LightCyan => 14,
        Color::White => 15,
        Color::Indexed(i) if i < 16 => i,
        _ => return None,
    })
}

// --------------------------------------------------------------------------------- dithering

/// The Bayer 4x4 matrix.
const BAYER4: [[u8; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];

/// The dither threshold at a cell: the Bayer entry divided by 16, in 0..1.
pub fn bayer(x: u16, y: u16) -> f32 {
    f32::from(BAYER4[usize::from(y & 3)][usize::from(x & 3)]) / 16.0
}

/// Which of `steps` evenly spaced steps a level `v` (0..=1) shows at a cell: the lower neighbour, or the
/// next one when the remainder is above the Bayer threshold.
pub fn dither_index(v: f32, steps: usize, x: u16, y: u16) -> usize {
    if steps <= 1 {
        return 0;
    }
    let f = clamp01(v) * (steps - 1) as f32;
    let i = (f.floor() as usize).min(steps - 1);
    if i + 1 < steps && f - i as f32 > bayer(x, y) {
        i + 1
    } else {
        i
    }
}

/// The 16-colour glyph-density steps.
pub const SHADES: [char; 5] = [' ', '░', '▒', '▓', '█'];

/// A level drawn as dithered glyph density in one colour.
pub fn dither_shade(v: f32, x: u16, y: u16) -> char {
    SHADES[dither_index(v, SHADES.len(), x, y)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use strum::IntoEnumIterator;

    const TIERS: [ColorTier; 4] = ColorTier::ALL;

    fn theme(name: ThemeName, tier: ColorTier) -> Theme {
        Theme::with_name(name, tier, false)
    }

    // the tables

    fn hex(s: &str) -> Rgb {
        let h = s.trim().trim_start_matches('`').trim_start_matches('#');
        let v = u32::from_str_radix(&h[..6], 16).expect("hex");
        ((v >> 16) as u8, (v >> 8) as u8, v as u8)
    }

    fn pick16(s: &str) -> Pick16 {
        let s = s.trim();
        if s.starts_with("bg ") {
            return Pick16::Bar;
        }
        let n: u8 = s.split_whitespace().next().unwrap().parse().unwrap();
        if s.contains("bold") {
            Pick16::Bold(n)
        } else {
            Pick16::Slot(n)
        }
    }

    fn token_named(name: &str) -> Token {
        let name = name.trim().trim_matches('`');
        *Token::ALL.iter().find(|t| t.name() == name).unwrap_or_else(|| panic!("no token {}", name))
    }

    fn section<'a>(doc: &'a str, from: &str, to: &str) -> Vec<Vec<&'a str>> {
        let start = doc.find(from).unwrap();
        let end = start + doc[start..].find(to).unwrap();
        doc[start..end].lines().filter(|l| l.starts_with("| `")).map(|l| l.split('|').map(str::trim).collect()).collect()
    }

    /// The tables in this file match the palette spec value for value.
    #[test]
    fn tables_match_the_palette() {
        let look = include_str!("../../tests/fixtures/tui/palette.md");
        let b = theme(ThemeName::DeepSpace, ColorTier::TrueColor);
        let rows = section(look, "### Deep space", "### Phosphor");
        assert_eq!(rows.len(), 29, "one row per token");
        for row in &rows {
            let t = token_named(row[1]);
            assert_eq!(b.rgb(t), hex(row[2]), "{} truecolor", t.name());
            assert_eq!(b.x256(t).to_string(), row[3], "{} 256", t.name());
            assert_eq!(b.ansi16(t), pick16(row[4]), "{} 16", t.name());
            if let Some(alias) = row[2].split("(= ").nth(1) {
                let target = token_named(alias.trim_end_matches(")`").trim_end_matches(')'));
                assert!(t.is_alias());
                assert_eq!(b.resolve(t), target, "{} is an alias of {}", t.name(), target.name());
            } else {
                assert!(!t.is_alias(), "{}", t.name());
            }
        }
        let rows = section(look, "### Phosphor", "### end");
        assert_eq!(rows.len(), 29, "one row per token");
        for row in &rows {
            let t = token_named(row[1]);
            for (col, name) in [(2, ThemeName::Phosphor), (3, ThemeName::Graphite)] {
                let th = theme(name, ColorTier::TrueColor);
                let (rgb, x) = row[col].split_once('/').unwrap();
                assert_eq!(th.rgb(t), hex(rgb), "{:?} {} truecolor", name, t.name());
                assert_eq!(th.x256(t).to_string(), x.trim(), "{:?} {} 256", name, t.name());
            }
        }
        // the 16-colour picks match Deep space, except Phosphor's steel and text take green slots.
        let a = theme(ThemeName::Phosphor, ColorTier::TrueColor);
        let c = theme(ThemeName::Graphite, ColorTier::TrueColor);
        for t in Token::ALL {
            assert_eq!(c.ansi16(t), b.ansi16(t), "Graphite {}", t.name());
            let want = match t {
                Token::Beskar3 | Token::Beskar4 | Token::TextDim => Pick16::Slot(2),
                Token::Beskar5 | Token::Text => Pick16::Slot(10),
                Token::Focus => a.ansi16(Token::GreenLight),
                _ => b.ansi16(t),
            };
            assert_eq!(a.ansi16(t), want, "Phosphor {}", t.name());
        }
        // focus is blue in Deep space and Graphite, light green in Phosphor; the other aliases are the same everywhere.
        assert_eq!((b.resolve(Token::Focus), a.resolve(Token::Focus), c.resolve(Token::Focus)), (Token::Blue, Token::GreenLight, Token::Blue));
        for th in [a, b, c] {
            assert_eq!(th.resolve(Token::Signal), Token::Green);
            assert_eq!(th.resolve(Token::SignalHi), Token::GreenLight);
            assert_eq!(th.resolve(Token::Ion), Token::Blue);
            assert_eq!(th.resolve(Token::Ember), Token::Orange);
        }
        // Token order is the enum order, so `token as usize` indexes the tables.
        assert!(Token::iter().eq(Token::ALL.iter().copied()));
        assert!(ThemeName::iter().eq(ThemeName::ALL.iter().copied()));
    }

    /// The 256 picks were chosen by OKLab distance. An exact search agrees with every one (the runtime never
    /// searches for tokens; this only checks the table).
    #[test]
    fn the_256_picks_are_the_oklab_nearest() {
        let xs: Vec<(u8, [f32; 3])> = (16..=255u8).map(|i| (i, oklab(xterm_rgb(i)))).collect();
        for name in ThemeName::ALL {
            let th = theme(name, ColorTier::TrueColor);
            for t in Token::ALL {
                let lab = oklab(th.rgb(t));
                let nearest = xs.iter().min_by(|a, b| d2(lab, a.1).total_cmp(&d2(lab, b.1))).unwrap().0;
                assert_eq!(th.x256(t), nearest, "{:?} {}", name, t.name());
            }
        }
    }

    // contrast

    const TEXT_TOKENS: [Token; 11] = [
        Token::Text,
        Token::TextDim,
        Token::Beskar4,
        Token::Beskar5,
        Token::Signal,
        Token::SignalHi,
        Token::Ion,
        Token::Ember,
        Token::EmberHot,
        Token::Gold,
        Token::Alarm,
    ];
    const VOIDS: [Token; 4] = [Token::Void, Token::VoidRaised, Token::VoidHover, Token::VoidSelect];
    const CHIP_FILLS: [Token; 6] = [Token::Gold, Token::Ion, Token::Ember, Token::SignalHi, Token::Beskar4, Token::Beskar5];

    /// The colour a token shows at a rich tier, as RGB.
    fn shown(th: &Theme, t: Token) -> Rgb {
        th.mix_source(t)
    }

    /// One row of the contrast table: the minimum of each rule.
    fn contrast_row(th: &Theme) -> [(f32, String); 5] {
        let min = |pairs: Vec<(Token, Token)>| {
            pairs
                .into_iter()
                .map(|(a, b)| (contrast(shown(th, a), shown(th, b)), format!("{} on {}", a.name(), b.name())))
                .min_by(|a, b| a.0.total_cmp(&b.0))
                .unwrap()
        };
        let text = min(TEXT_TOKENS.iter().flat_map(|&t| VOIDS.iter().map(move |&v| (t, v))).collect());
        let frames = min(vec![(Token::Beskar3, Token::Void), (Token::Beskar3, Token::VoidRaised)]);
        let focus = min(VOIDS.iter().map(|&v| (Token::Focus, v)).collect());
        let chips = min(CHIP_FILLS.iter().map(|&f| (Token::OnAccent, f)).collect());
        let apart = min(vec![(Token::SignalHi, Token::Alarm)]);
        [text, frames, focus, chips, apart]
    }

    /// In every theme, in truecolor and in the 256 picks: every text token 4.5:1 on all four voids; frames
    /// 3:1 on void and void-raised; focus 3:1 on every void; on-accent 4.5:1 on every chip fill; signal-hi
    /// and alarm 3:1 apart.
    #[test]
    fn contrast_table_holds_for_every_theme() {
        for name in ThemeName::ALL {
            for tier in [ColorTier::TrueColor, ColorTier::Ansi256] {
                let th = theme(name, tier);
                let [text, frames, focus, chips, apart] = contrast_row(&th);
                let at = format!("{:?} {}", name, tier.label());
                assert!(text.0 >= 4.5, "{at}: text {} {:.2}", text.1, text.0);
                assert!(frames.0 >= 3.0, "{at}: frames {} {:.2}", frames.1, frames.0);
                assert!(focus.0 >= 3.0, "{at}: focus {} {:.2}", focus.1, focus.0);
                assert!(chips.0 >= 4.5, "{at}: chips {} {:.2}", chips.1, chips.0);
                assert!(apart.0 >= 3.0, "{at}: done vs failed {:.2}", apart.0);
            }
        }
    }

    /// Machado et al. 2009, severity 1, in linear RGB.
    fn cvd(c: Rgb, m: [[f32; 3]; 3]) -> Rgb {
        let l = [srgb_to_linear(c.0), srgb_to_linear(c.1), srgb_to_linear(c.2)];
        let to = |v: f32| {
            let v = v.max(0.0);
            let s = if v <= 0.003_130_8 { v * 12.92 } else { 1.055 * v.powf(1.0 / 2.4) - 0.055 };
            (s * 255.0).round().clamp(0.0, 255.0) as u8
        };
        let row = |r: [f32; 3]| to(r[0] * l[0] + r[1] * l[1] + r[2] * l[2]);
        (row(m[0]), row(m[1]), row(m[2]))
    }
    const DEUTAN: [[f32; 3]; 3] = [[0.367_322, 0.860_646, -0.227_968], [0.280_085, 0.672_501, 0.047_413], [-0.011_820, 0.042_940, 0.968_881]];
    const PROTAN: [[f32; 3]; 3] = [[0.152_286, 1.052_583, -0.204_868], [0.114_503, 0.786_281, 0.099_216], [-0.003_882, -0.048_116, 1.051_998]];
    const TRITAN: [[f32; 3]; 3] = [[1.255_528, -0.076_749, -0.178_779], [-0.078_411, 0.930_809, 0.147_602], [0.004_733, 0.691_367, 0.303_900]];

    /// Done (signal-hi) and failed (alarm) must stay apart under each colour-vision deficiency. Measured:
    /// protan >= 4.1:1 and tritan >= 3.0:1 hold the 3:1 line; deutan sits at 2.5-2.7:1. The two states still
    /// differ by glyph and the failed reason, so colour is never the only cue.
    #[test]
    fn done_and_failed_part_under_colour_vision_deficiency() {
        for name in ThemeName::ALL {
            for tier in [ColorTier::TrueColor, ColorTier::Ansi256] {
                let th = theme(name, tier);
                let (ok, fail) = (shown(&th, Token::SignalHi), shown(&th, Token::Alarm));
                let apart = |m| contrast(cvd(ok, m), cvd(fail, m));
                assert!(apart(PROTAN) >= 3.0, "{:?} {} protan {:.2}", name, tier.label(), apart(PROTAN));
                assert!(apart(TRITAN) >= 3.0, "{:?} {} tritan {:.2}", name, tier.label(), apart(TRITAN));
                assert!(apart(DEUTAN) >= 2.5, "{:?} {} deutan {:.2}", name, tier.label(), apart(DEUTAN));
            }
        }
    }

    // ------------------------------------------------------------ per-tier style assertions

    fn desc(s: Style) -> String {
        let col = |c: Option<Color>| match c {
            None => "-".to_string(),
            Some(Color::Rgb(r, g, b)) => format!("#{r:02x}{g:02x}{b:02x}"),
            Some(Color::Indexed(i)) => i.to_string(),
            Some(Color::Reset) => "reset".to_string(),
            Some(c) => format!("a{}", ansi_slot(c).unwrap()),
        };
        let mut out = format!("{} on {}", col(s.fg), col(s.bg));
        for (m, tag) in [(Modifier::BOLD, " +b"), (Modifier::REVERSED, " +r"), (Modifier::CROSSED_OUT, " +x")] {
            if s.add_modifier.contains(m) {
                out.push_str(tag);
            }
        }
        out
    }

    /// Every role in B Deep space, in all four tiers: truecolor | 256 | 16 | none.
    const DEEP_SPACE_ROLES: [(Role, [&str; 4]); 34] = [
        (Role::Background, ["#e4edf8 on #070b12", "255 on 232", "a15 on a0", "reset on reset"]),
        (Role::Surface, ["#e4edf8 on #0b111b", "255 on 233", "a15 on a0", "reset on reset"]),
        (Role::Hover, ["#e4edf8 on #0f1826", "255 on 234", "a15 on a0", "reset on reset"]),
        (Role::Selected, ["#e4edf8 on #13203a", "255 on 234", "a0 on a6 +b", "reset on reset +r"]),
        (Role::Text, ["#e4edf8 on -", "255 on -", "a15 on -", "reset on -"]),
        (Role::Muted, ["#8fa3bd on -", "110 on -", "a7 on -", "reset on -"]),
        (Role::Border, ["#4a6482 on -", "60 on -", "a8 on -", "reset on -"]),
        (Role::BorderFocus, ["#5cabff on -", "75 on -", "a12 on -", "reset on -"]),
        (Role::Focus, ["#5cabff on -", "75 on -", "a12 on -", "reset on -"]),
        (Role::Title, ["#bafbd4 on - +b", "158 on - +b", "a10 on - +b", "reset on - +b"]),
        (Role::Label, ["#8ba5c6 on -", "110 on -", "a7 on -", "reset on -"]),
        (Role::Accent, ["#5cabff on -", "75 on -", "a12 on -", "reset on -"]),
        (Role::Selection, ["#5cabff on #13203a", "75 on 234", "a0 on a6 +b", "reset on reset +r"]),
        (Role::LiveData, ["#3ddc84 on -", "42 on -", "a2 on -", "reset on -"]),
        (Role::Bounty, ["#ffc960 on - +b", "221 on - +b", "a11 on - +b", "reset on - +b"]),
        (Role::Info, ["#5cabff on -", "75 on -", "a12 on -", "reset on -"]),
        (Role::Warn, ["#ff9442 on -", "208 on -", "a3 on -", "reset on -"]),
        (Role::Alarm, ["#e85555 on -", "167 on -", "a9 on - +b", "reset on - +b"]),
        (Role::Ok, ["#bafbd4 on -", "158 on -", "a10 on -", "reset on - +b"]),
        (Role::OnAccent, ["#050910 on #5cabff +b", "232 on 75 +b", "a0 on a12 +b", "reset on reset +b +r"]),
        (Role::SevCrit, ["#e85555 on - +b", "167 on - +b", "a9 on - +b", "reset on - +b"]),
        (Role::SevHigh, ["#ffc960 on - +b", "221 on - +b", "a11 on - +b", "reset on - +b"]),
        (Role::SevMed, ["#ff9442 on - +b", "208 on - +b", "a3 on - +b", "reset on - +b"]),
        (Role::SevLow, ["#5cabff on - +b", "75 on - +b", "a12 on - +b", "reset on - +b"]),
        (Role::SevInfo, ["#8fa3bd on - +b", "110 on - +b", "a7 on - +b", "reset on - +b"]),
        (Role::LanePending, ["#8fa3bd on -", "110 on -", "a7 on -", "reset on -"]),
        (Role::LaneRunning, ["#ff9442 on -", "208 on -", "a3 on -", "reset on -"]),
        (Role::LaneDone, ["#bafbd4 on -", "158 on -", "a10 on -", "reset on - +b"]),
        (Role::LaneEmpty, ["#8fa3bd on -", "110 on -", "a7 on -", "reset on -"]),
        (Role::LaneFailed, ["#e85555 on - +b", "167 on - +b", "a9 on - +b", "reset on - +b"]),
        (Role::LaneWaiting, ["#050910 on #5cabff +b", "232 on 75 +b", "a0 on a12 +b", "reset on reset +b +r"]),
        (Role::LaneCancelled, ["#8fa3bd on - +x", "110 on - +x", "a7 on - +x", "reset on - +x"]),
        (Role::LaneReadyForWbird, ["#ffc960 on - +b", "221 on - +b", "a11 on - +b", "reset on - +b"]),
        (Role::Approval, ["#5cabff on -", "75 on -", "a12 on -", "reset on -"]),
    ];

    #[test]
    fn every_role_in_every_tier_deep_space() {
        assert_eq!(DEEP_SPACE_ROLES.len(), Role::iter().count());
        for role in Role::iter() {
            let (_, want) = DEEP_SPACE_ROLES.iter().find(|(r, _)| *r == role).unwrap_or_else(|| panic!("{:?} has no expectation", role));
            for (tier, want) in TIERS.iter().zip(want) {
                let got = desc(theme(ThemeName::DeepSpace, *tier).style(role));
                assert_eq!(&got, want, "{:?} at {}", role, tier.label());
            }
        }
    }

    /// The other two themes, where they differ from B.
    #[test]
    fn phosphor_and_graphite_roles() {
        let check = |name, role, want: [&str; 4]| {
            for (tier, want) in TIERS.iter().zip(want) {
                assert_eq!(desc(theme(name, *tier).style(role)), want, "{:?} {:?} at {}", name, role, tier.label());
            }
        };
        use ThemeName::{Graphite, Phosphor};
        check(Phosphor, Role::Focus, ["#bcffd6 on -", "158 on -", "a10 on -", "reset on -"]);
        check(Phosphor, Role::BorderFocus, ["#bcffd6 on -", "158 on -", "a10 on -", "reset on -"]);
        check(Phosphor, Role::Border, ["#36704f on -", "29 on -", "a2 on -", "reset on -"]);
        check(Phosphor, Role::Text, ["#d4f7e1 on -", "194 on -", "a10 on -", "reset on -"]);
        check(Phosphor, Role::Muted, ["#79b394 on -", "108 on -", "a2 on -", "reset on -"]);
        check(Phosphor, Role::Label, ["#74b592 on -", "108 on -", "a2 on -", "reset on -"]);
        check(Phosphor, Role::Hover, ["#d4f7e1 on #0c1810", "194 on 233", "a10 on a0", "reset on reset"]);
        check(Phosphor, Role::Selected, ["#d4f7e1 on #112417", "194 on 234", "a0 on a6 +b", "reset on reset +r"]);
        check(Phosphor, Role::LiveData, ["#3ee07a on -", "77 on -", "a2 on -", "reset on -"]);
        check(Graphite, Role::Border, ["#5c6573 on -", "241 on -", "a8 on -", "reset on -"]);
        check(Graphite, Role::Label, ["#9ba4b0 on -", "247 on -", "a7 on -", "reset on -"]);
        check(Graphite, Role::Muted, ["#9fa7b2 on -", "248 on -", "a7 on -", "reset on -"]);
        check(Graphite, Role::LiveData, ["#47d98a on -", "78 on -", "a2 on -", "reset on -"]);
        check(Graphite, Role::Focus, ["#68acff on -", "75 on -", "a12 on -", "reset on -"]);
        check(Graphite, Role::Bounty, ["#ffcb61 on - +b", "221 on - +b", "a11 on - +b", "reset on - +b"]);
    }

    /// `--calm`: text-dim to text, beskar-3 to beskar-4, beskar-2 to beskar-3, on the foreground, in every
    /// tier.
    #[test]
    fn calm_raises_contrast() {
        let calm = |tier| Theme::new(tier, true);
        assert_eq!(desc(calm(ColorTier::TrueColor).style(Role::Muted)), "#e4edf8 on -");
        assert_eq!(desc(calm(ColorTier::TrueColor).style(Role::Border)), "#8ba5c6 on -");
        assert_eq!(desc(calm(ColorTier::TrueColor).style(Role::SevInfo)), "#e4edf8 on - +b");
        assert_eq!(desc(calm(ColorTier::Ansi256).style(Role::Border)), "110 on -");
        assert_eq!(desc(calm(ColorTier::Ansi256).fg(Token::Beskar2)), "60 on -");
        assert_eq!(desc(calm(ColorTier::Ansi16).style(Role::Muted)), "a15 on -");
        assert_eq!(desc(calm(ColorTier::Ansi16).style(Role::Border)), "a7 on -");
        assert_eq!(calm(ColorTier::TrueColor).color(Token::TextDim), calm(ColorTier::TrueColor).color(Token::Text));
        // grounds and everything else stay
        assert_eq!(desc(calm(ColorTier::TrueColor).style(Role::Surface)), "#e4edf8 on #0b111b");
        assert_eq!(desc(calm(ColorTier::TrueColor).style(Role::Title)), "#bafbd4 on - +b");
        assert!(!Theme::new(ColorTier::TrueColor, false).calm());
        assert!(Theme::new(ColorTier::NoColor, false).calm(), "no colour forces calm");
    }

    /// The 16 tier: fixed slots, `+ bold` picks, the select bar, never `DIM`, and text never in blue (4) or
    /// bright black (8).
    #[test]
    fn sixteen_colour_tier() {
        for name in ThemeName::ALL {
            let th = theme(name, ColorTier::Ansi16);
            for t in TEXT_TOKENS {
                let slot = th.ansi16(t).slot();
                assert!(slot != 4 && slot != 8, "{:?} {} as text in slot {}", name, t.name(), slot);
            }
            for role in Role::iter() {
                let s = th.style(role);
                assert!(s.sub_modifier.contains(Modifier::DIM) && !s.add_modifier.contains(Modifier::DIM), "{:?} {:?}", name, role);
                for c in [s.fg, s.bg].into_iter().flatten() {
                    assert!(ansi_slot(c).is_some() && !matches!(c, Color::Indexed(_)), "{:?} {:?}: {:?} is not a named slot", name, role, c);
                }
            }
            assert_eq!(desc(th.paint(Some(Token::Gold), Some(Token::VoidSelect), Modifier::empty())), "a0 on a6 +b", "the bar wins over any text colour");
            assert_eq!(desc(th.chip(Token::Gold)), "a0 on a11 +b");
            assert_eq!(th.color(Token::VoidSelect), Color::Cyan);
        }
    }

    /// The no-colour tier: no colours, bright fills reversed, emphasis bold, never `DIM`, calm forced.
    #[test]
    fn no_colour_tier() {
        for name in ThemeName::ALL {
            let th = theme(name, ColorTier::NoColor);
            assert!(th.calm());
            for t in Token::ALL {
                assert_eq!(th.color(t), Color::Reset);
                let fill = th.paint(None, Some(t), Modifier::empty());
                assert_eq!(fill.add_modifier.contains(Modifier::REVERSED), FILL_NONE.contains(&t), "{} as a fill", t.name());
                let fg = th.fg(t);
                assert_eq!(fg.add_modifier.contains(Modifier::BOLD), EMPH_NONE.contains(&t), "{} as text", t.name());
                assert!(fg.sub_modifier.contains(Modifier::DIM));
            }
            for role in Role::iter() {
                let s = th.style(role);
                assert!(s.fg.is_none_or(|c| c == Color::Reset) && s.bg.is_none_or(|c| c == Color::Reset), "{:?}", role);
                assert!(!s.add_modifier.contains(Modifier::DIM));
            }
            // the no-colour fill list is reversed as a fill
            for t in [Token::Gold, Token::Ember, Token::Ion, Token::Signal, Token::SignalHi, Token::Beskar4, Token::Beskar5, Token::Text, Token::VoidSelect] {
                assert!(FILL_NONE.contains(&t), "{}", t.name());
            }
            assert_eq!(desc(th.chip(Token::Gold)), "reset on reset +b +r", "the READY chip is reverse video");
        }
    }

    #[test]
    fn rich_tiers_use_rgb_and_indexed() {
        for name in ThemeName::ALL {
            for role in Role::iter() {
                let s = theme(name, ColorTier::TrueColor).style(role);
                assert!([s.fg, s.bg].into_iter().flatten().all(|c| matches!(c, Color::Rgb(..))), "{:?} {:?}", name, role);
                let s = theme(name, ColorTier::Ansi256).style(role);
                assert!([s.fg, s.bg].into_iter().flatten().all(|c| matches!(c, Color::Indexed(i) if i >= 16)), "{:?} {:?}", name, role);
            }
        }
    }

    // ------------------------------------------------------------ LUT, mixing, dithering

    #[test]
    fn snap256_lut() {
        for i in 16..=255u8 {
            assert_eq!(snap256(xterm_rgb(i)), i, "xterm {} maps to itself", i);
        }
        assert_eq!(snap256((255, 175, 88)), 215, "between ember 208 and ember-hot 223");
        assert_eq!(snap256((1, 2, 3)), 232, "near black: the darkest grey, nearer in OKLab than cube black");
        assert_eq!(snap256((250, 250, 250)), 231);
        assert_eq!(lut_index((255, 255, 255)), 32 * 32 * 32 - 1);
    }

    #[test]
    fn mixing_per_tier() {
        let t = theme(ThemeName::DeepSpace, ColorTier::TrueColor);
        assert_eq!(t.mix(Token::Ember, Token::EmberHot, 0.0), Color::Rgb(0xff, 0x94, 0x42));
        assert_eq!(t.mix(Token::Ember, Token::EmberHot, 1.0), Color::Rgb(0xff, 0xd3, 0xa1));
        assert_eq!(t.mix(Token::Void, Token::Text, 0.5), Color::Rgb(0x76, 0x7c, 0x85));
        let x = theme(ThemeName::DeepSpace, ColorTier::Ansi256);
        assert_eq!(x.mix(Token::Ember, Token::EmberHot, 0.0), Color::Indexed(208), "endpoints are the fixed picks");
        assert_eq!(x.mix(Token::Ember, Token::EmberHot, 1.0), Color::Indexed(223));
        assert_eq!(x.mix(Token::Ember, Token::EmberHot, 0.5), Color::Indexed(215), "mixed from the picks, snapped");
        let a = theme(ThemeName::DeepSpace, ColorTier::Ansi16);
        assert_eq!(a.mix(Token::Ember, Token::EmberHot, 0.5), Color::Yellow, "no colour mixing in 16");
        assert_eq!(a.mix(Token::Ember, Token::EmberHot, 0.51), Color::LightYellow);
        assert_eq!(theme(ThemeName::DeepSpace, ColorTier::NoColor).mix(Token::Ember, Token::EmberHot, 0.5), Color::Reset);
        // mix_color reads a cell's colour back
        assert_eq!(x.mix_color(Color::Indexed(208), Token::EmberHot, 1.0), Color::Indexed(223));
        assert_eq!(t.mix_color(Color::Reset, Token::Text, 0.0), Color::Rgb(0x07, 0x0b, 0x12), "Reset counts as void");
        assert_eq!(a.mix_color(Color::Yellow, Token::Beskar5, 0.4), Color::Yellow);
        // quantize: token RGB to the fixed pick, anything else snapped
        assert_eq!(x.quantize(t.rgb(Token::VoidSelect)), Color::Indexed(234));
        assert_eq!(a.quantize(t.rgb(Token::Gold)), Color::LightYellow);
        assert_eq!(a.quantize((0xff, 0x96, 0x40)), Color::Yellow, "near ember: ember's slot");
        assert_eq!(a.quantize((0x14, 0x21, 0x3b)), Color::Black, "near void-select: never the bar");
        // shadows
        assert_eq!(a.shadow(Color::White, Color::Blue), Some((Color::DarkGray, Color::Black)));
        assert_eq!(theme(ThemeName::DeepSpace, ColorTier::NoColor).shadow(Color::Reset, Color::Reset), None);
        assert_eq!(t.shadow(Color::Rgb(200, 100, 50), Color::Reset), Some((Color::Rgb(76, 38, 19), Color::Rgb(3, 4, 7))));
    }

    #[test]
    fn ramps_and_luts() {
        let t = theme(ThemeName::DeepSpace, ColorTier::TrueColor);
        assert_eq!(t.ramp(&RAMP_FIRE, 0.0), t.color(Token::Void));
        assert_eq!(t.ramp(&RAMP_FIRE, 1.0), t.color(Token::EmberHot));
        assert_eq!(t.ramp(&RAMP_FIRE, 2.0 / 3.0), t.color(Token::Ember));
        for tier in TIERS {
            let th = theme(ThemeName::DeepSpace, tier);
            for steps in [48, 24] {
                let lut = th.ramp_lut(&RAMP_STEEL, steps);
                assert_eq!(lut.len(), steps);
                assert_eq!(lut.at(0.0), th.color(Token::Beskar1), "{}", tier.label());
                assert_eq!(lut.at(1.0), th.color(Token::Beskar5), "{}", tier.label());
                if tier != ColorTier::NoColor {
                    for i in 0..steps {
                        let u = i as f32 / (steps - 1) as f32;
                        let (want, got) = (to_rgb(th.ramp(&RAMP_STEEL, u)).unwrap(), to_rgb(lut.at(u)).unwrap());
                        let near = |a: u8, b: u8| (i16::from(a) - i16::from(b)).abs() <= 1;
                        let close = near(want.0, got.0) && near(want.1, got.1) && near(want.2, got.2);
                        assert!(close || tier == ColorTier::Ansi256, "{} step {} {:?} vs {:?}", tier.label(), i, want, got);
                    }
                }
            }
        }
        // the 16-colour LUT only holds stop colours
        let a = theme(ThemeName::DeepSpace, ColorTier::Ansi16);
        let stops: Vec<Color> = RAMP_FIRE.iter().map(|&s| a.color(s)).collect();
        assert!(a.ramp_lut(&RAMP_FIRE, 48).colors().iter().all(|c| stops.contains(c)));
        assert!(t.ramp_lut(&[], 8).colors().iter().all(|c| *c == Color::Reset));
        assert_eq!(t.ramp_lut(&[Token::Gold], 4).at(0.5), t.color(Token::Gold));
    }

    /// The Bayer 4x4 matrix, entries over 16; the next step when frac > bayer.
    #[test]
    fn bayer_dithering() {
        assert_eq!(bayer(0, 0), 0.0);
        assert_eq!(bayer(1, 0), 0.5);
        assert_eq!(bayer(3, 3), 5.0 / 16.0);
        assert_eq!(bayer(4, 4), bayer(0, 0), "tiles every 4 cells");
        // over a 4×4 tile, a level shows the upper step in proportion to its remainder
        for k in 0..=16u16 {
            let v = 0.25 + f32::from(k) / 64.0; // between step 1 (░) and step 2 (▒)
            let upper = (0..4u16).flat_map(|y| (0..4u16).map(move |x| (x, y))).filter(|&(x, y)| dither_shade(v, x, y) == '▒').count();
            let frac = (v * 4.0 - 1.0) * 16.0;
            assert!((upper as f32 - frac).abs() <= 1.0, "level {v}: {upper} upper cells, expected about {frac}");
        }
        assert!((0..4).all(|x| dither_shade(0.0, x, 0) == ' ' && dither_shade(1.0, x, 0) == '█'));
        let a = theme(ThemeName::DeepSpace, ColorTier::Ansi16);
        let cells: Vec<Color> = (0..4).map(|x| a.ramp_at(&RAMP_FIRE, 0.5, x, 0)).collect();
        assert!(cells.contains(&Color::Red) && cells.contains(&Color::Yellow), "dithered between ember-deep and ember: {cells:?}");
        let t = theme(ThemeName::DeepSpace, ColorTier::TrueColor);
        assert_eq!(t.ramp_at(&RAMP_FIRE, 0.5, 3, 1), t.ramp(&RAMP_FIRE, 0.5), "rich tiers do not dither");
    }

    // ------------------------------------------------------------ the finaliser

    fn painted(th: &Theme) -> Buffer {
        let mut buf = Buffer::empty(Rect::new(0, 0, 6, 1));
        let rgb = |t: Token| {
            let (r, g, b) = th.rgb(t);
            Color::Rgb(r, g, b)
        };
        buf[(0, 0)].set_symbol("┏").set_fg(rgb(Token::Focus)).set_bg(rgb(Token::Void));
        buf[(1, 0)].set_symbol("⣿").set_fg(rgb(Token::TextDim)).set_bg(rgb(Token::VoidSelect));
        buf[(2, 0)].set_symbol("✓").set_fg(rgb(Token::Gold)).set_bg(rgb(Token::VoidRaised));
        buf[(3, 0)].set_symbol("x").set_fg(Color::Rgb(255, 175, 88)).set_bg(rgb(Token::Gold));
        buf[(4, 0)].set_symbol("▅").set_fg(rgb(Token::Text)).set_style(Style::default().add_modifier(Modifier::DIM));
        buf[(5, 0)].set_symbol("…").set_fg(Color::Indexed(75));
        buf
    }

    fn cells(buf: &Buffer) -> Vec<String> {
        buf.content.iter().map(|c| format!("{} {}", c.symbol(), desc(Style::default().fg(c.fg).bg(c.bg).add_modifier(c.modifier)))).collect()
    }

    #[test]
    fn finaliser_per_tier() {
        let src = theme(ThemeName::DeepSpace, ColorTier::TrueColor);
        let run = |tier, calm, glyphs| {
            let mut buf = painted(&src);
            Theme::new(tier, calm).finalize(&mut buf, Rect::new(0, 0, 6, 1), glyphs);
            cells(&buf)
        };
        assert_eq!(run(ColorTier::TrueColor, false, GlyphTier::A), cells(&painted(&src)), "truecolor, full glyphs: untouched");
        assert_eq!(
            run(ColorTier::TrueColor, true, GlyphTier::A),
            cells(&painted(&src)),
            "calm: finalize never swaps (the swap is `color()`'s)"
        );
        assert_eq!(
            run(ColorTier::Ansi256, false, GlyphTier::A),
            ["┏ 75 on 232", "⣿ 110 on 234", "✓ 221 on 233", "x 215 on 221", "▅ 255 on reset", "… 75 on reset"]
        );
        assert_eq!(
            run(ColorTier::Ansi16, false, GlyphTier::B),
            ["┌ a12 on a0", "▒ a0 on a6 +b", "+ a11 on a0 +b", "x a3 on a11", "█ a15 on reset", "~ a12 on reset"]
        );
        assert_eq!(
            run(ColorTier::NoColor, false, GlyphTier::C),
            ["+ reset on reset", "# reset on reset +r", "+ reset on reset +b", "x reset on reset +r", "# reset on reset", "~ reset on reset"]
        );
        // DIM goes in 16 and none, stays in the rich tiers
        let dim = |tier| {
            let mut buf = painted(&src);
            let area = buf.area;
            Theme::new(tier, false).finalize(&mut buf, area, GlyphTier::A);
            buf[(4, 0)].modifier.contains(Modifier::DIM)
        };
        assert!(dim(ColorTier::TrueColor) && dim(ColorTier::Ansi256));
        assert!(!dim(ColorTier::Ansi16) && !dim(ColorTier::NoColor));
        // a cyan ground (the select bar) painted with `color()` gets its black bold ink
        let mut buf = Buffer::empty(Rect::new(0, 0, 1, 1));
        let a = Theme::new(ColorTier::Ansi16, false);
        buf[(0, 0)].set_fg(a.color(Token::Text)).set_bg(a.color(Token::VoidSelect));
        let area = buf.area;
        a.finalize(&mut buf, area, GlyphTier::A);
        assert_eq!(cells(&buf), ["  a0 on a6 +b"]);
        // only the area is touched, and an area past the buffer is clipped
        let mut buf = painted(&src);
        Theme::new(ColorTier::NoColor, false).finalize(&mut buf, Rect::new(5, 0, 10, 4), GlyphTier::C);
        assert_eq!(cells(&buf)[..5], cells(&painted(&src))[..5]);
        assert_eq!(cells(&buf)[5], "~ reset on reset");
    }

    /// Regression: in calm, `color()` then `finalize()` swapped twice (beskar-2 ended as beskar-4). Every theme
    /// x tier x token through every token path, then `finalize`: the calm swap shows exactly once, and
    /// finalizing twice changes nothing.
    #[test]
    fn calm_swaps_exactly_once_on_every_path() {
        let fin = |th: &Theme, c: Color| {
            let mut buf = Buffer::empty(Rect::new(0, 0, 1, 1));
            buf[(0, 0)].set_fg(c);
            let area = buf.area;
            th.finalize(&mut buf, area, GlyphTier::A);
            let once = buf[(0, 0)].fg;
            th.finalize(&mut buf, area, GlyphTier::A);
            assert_eq!(buf[(0, 0)].fg, once, "{:?} {}: finalize is idempotent", th.name(), th.tier().label());
            once
        };
        let paths = |th: &Theme, t: Token| -> [(&'static str, Color); 9] {
            [
                ("color", th.color(t)),
                ("fg", th.fg(t).fg.unwrap_or(Color::Reset)),
                ("paint", th.paint(Some(t), None, Modifier::empty()).fg.unwrap_or(Color::Reset)),
                ("mix", th.mix(t, t, 0.5)),
                ("ramp", th.ramp(&[t, t], 0.3)),
                ("ramp_at", th.ramp_at(&[t, t], 0.7, 1, 2)),
                ("ramp_lut", th.ramp_lut(&[t, t], 24).at(0.5)),
                ("mix_color", th.mix_color(Color::Reset, t, 1.0)),
                ("ramp of one", th.ramp_lut(&[t], 8).at(0.0)),
            ]
        };
        for name in ThemeName::ALL {
            let source = Theme::with_name(name, ColorTier::TrueColor, true);
            for tier in TIERS {
                let th = Theme::with_name(name, tier, true);
                for t in Token::ALL {
                    let want = th.tier_color(th.calm_fg(t));
                    let at = format!("{:?} {} {}", name, tier.label(), t.name());
                    for (path, c) in paths(&th, t) {
                        assert_eq!(fin(&th, c), want, "{at} via {path}");
                    }
                    for (path, c) in paths(&source, t) {
                        assert_eq!(fin(&th, c), want, "{at} via a truecolor theme's {path}");
                    }
                    let (r, g, b) = th.rgb(t);
                    assert_eq!(fin(&th, Color::Rgb(r, g, b)), th.tier_color(t), "{at}: finalize never swaps a raw RGB");
                }
            }
        }
        // the reported case, spelled out
        let calm = Theme::new(ColorTier::TrueColor, true);
        let rgb = |t: Token| {
            let (r, g, b) = calm.rgb(t);
            Color::Rgb(r, g, b)
        };
        assert_eq!(fin(&calm, calm.color(Token::Beskar2)), rgb(Token::Beskar3), "beskar-2 shows beskar-3, never beskar-4");
        assert_eq!(fin(&calm, calm.color(Token::Beskar3)), rgb(Token::Beskar4));
        assert_eq!(fin(&calm, calm.color(Token::TextDim)), rgb(Token::Text));
    }

    #[test]
    fn names() {
        assert_eq!(Token::Beskar3.name(), "beskar-3");
        assert_eq!(Token::VoidRaised.name(), "void-raised");
        assert_eq!(Token::SignalHi.name(), "signal-hi");
        assert_eq!(ThemeName::parse("Deep space"), Some(ThemeName::DeepSpace));
        assert_eq!(ThemeName::parse("phosphor"), Some(ThemeName::Phosphor));
        assert_eq!(ThemeName::parse("C"), Some(ThemeName::Graphite));
        assert_eq!(ThemeName::parse("mauve"), None);
        assert_eq!(<&str>::from(ThemeName::DeepSpace), "deep-space");
    }
}
