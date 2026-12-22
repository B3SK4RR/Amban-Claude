//! The effect palette: a thin layer over the theme with the step-down's colour steps and the night
//! shift. A token is written as truecolor RGB; `Theme::finalize` runs last and maps it to the tier's
//! pick. The 16 tier never mixes: a ramp picks a token, ordered-dithered with the Bayer matrix.
use crate::tui::caps::{ColorTier, GlyphTier};
use crate::tui::theme::{dither_index, mix_rgb, to_rgb, xterm_rgb, Theme, ThemeName, Token};
use ratatui::style::Color;

pub use crate::tui::theme::Rgb;

/// A colour an effect wants: a token, or a colour the theme already produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ink {
    Tok(Token),
    Color(Color),
}

impl Ink {
    /// An effect's own RGB (the final pass snaps it to the tier).
    pub fn rgb(c: Rgb) -> Ink {
        Ink::Color(Color::Rgb(c.0, c.1, c.2))
    }
}

/// The steel ramp.
pub const STEEL: [Token; 5] = [Token::Beskar1, Token::Beskar2, Token::Beskar3, Token::Beskar4, Token::Beskar5];
/// Sparks and embers by life: hot → deep.
pub const EMBER_LIFE: [Token; 3] = [Token::EmberHot, Token::Ember, Token::EmberDeep];
/// The forge ramp from deep to white-hot.
pub const FORGE: [Token; 3] = [Token::EmberDeep, Token::Ember, Token::EmberHot];

/// LUT steps of an effect colour at full quality (then 48, then 24).
pub const FULL_STEPS: u16 = 96;

/// The theme as effects use it, at one quality step.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FxPalette {
    theme: Theme,
    glyphs: GlyphTier,
    calm: bool,
    steps: u16,
    night: bool,
}

impl Default for FxPalette {
    fn default() -> Self {
        FxPalette::look(ThemeName::DeepSpace, ColorTier::TrueColor, GlyphTier::A, false)
    }
}

impl FxPalette {
    pub fn new(theme: &Theme, glyphs: GlyphTier) -> FxPalette {
        FxPalette { theme: *theme, glyphs, calm: theme.calm() || theme.tier() == ColorTier::NoColor, steps: FULL_STEPS, night: false }
    }

    /// A palette for a theme name at a tier (tests, recordings).
    pub fn look(name: ThemeName, tier: ColorTier, glyphs: GlyphTier, calm: bool) -> FxPalette {
        FxPalette::new(&Theme::with_name(name, tier, calm), glyphs)
    }

    pub fn theme(&self) -> &Theme {
        &self.theme
    }
    pub fn tier(&self) -> ColorTier {
        self.theme.tier()
    }
    pub fn glyphs(&self) -> GlyphTier {
        self.glyphs
    }
    /// Calm by flag, by theme, or forced by no colour.
    pub fn calm(&self) -> bool {
        self.calm
    }
    pub fn night(&self) -> bool {
        self.night
    }
    pub fn steps(&self) -> u16 {
        self.steps
    }
    pub fn set_steps(&mut self, steps: u16) {
        self.steps = steps;
    }
    pub fn set_night(&mut self, on: bool) {
        self.night = on;
    }
    pub fn set_calm(&mut self, on: bool) {
        self.calm = on || self.theme.calm() || self.tier() == ColorTier::NoColor;
    }

    /// Truecolor and 256 mix colours; 16 and none pick tokens.
    pub fn rich(&self) -> bool {
        matches!(self.tier(), ColorTier::TrueColor | ColorTier::Ansi256)
    }

    /// The colour written for an ink (tokens as their truecolor RGB, for the final pass).
    pub fn color(&self, ink: Ink) -> Color {
        match ink {
            Ink::Tok(t) => {
                let (r, g, b) = self.theme.rgb(t);
                Color::Rgb(r, g, b)
            }
            Ink::Color(c) => c,
        }
    }

    /// The RGB the theme mixes a token from: truecolor, or the 256 pick's xterm RGB.
    pub fn src(&self, t: Token) -> Rgb {
        match self.tier() {
            ColorTier::Ansi256 => xterm_rgb(self.theme.x256(t)),
            _ => self.theme.rgb(t),
        }
    }

    /// The RGB an ink stands for (for further mixing).
    pub fn ink_rgb(&self, ink: Ink) -> Rgb {
        match ink {
            Ink::Tok(t) => self.src(t),
            Ink::Color(c) => to_rgb(c).unwrap_or_else(|| self.src(Token::Void)),
        }
    }

    pub fn tok(&self, t: Token) -> Ink {
        Ink::Tok(t)
    }

    /// Quantise an amount to the current LUT steps.
    pub fn q(&self, v: f32) -> f32 {
        let s = self.steps.max(1) as f32;
        (v.clamp(0.0, 1.0) * s).round() / s
    }

    /// A ramp point (the theme's `ramp`), or the nearest stop token in the poor tiers.
    pub fn ramp(&self, stops: &[Token], v: f32) -> Ink {
        if self.rich() {
            Ink::Color(self.theme.ramp(stops, self.q(v)))
        } else {
            let n = stops.len().max(1);
            Ink::Tok(stops[((v.clamp(0.0, 1.0) * (n - 1) as f32).round() as usize).min(n - 1)])
        }
    }

    /// A ramp point at a cell: the 16 tier dithers between neighbouring stops.
    pub fn ramp_at(&self, stops: &[Token], v: f32, x: i32, y: i32) -> Ink {
        if self.tier() == ColorTier::Ansi16 && !stops.is_empty() {
            return Ink::Tok(stops[dither_index(v, stops.len(), cell(x), cell(y))]);
        }
        self.ramp(stops, v)
    }

    /// `a` toward `b` (the theme's `mix`); the poor tiers switch at one half.
    pub fn mix(&self, a: Token, b: Token, v: f32) -> Ink {
        if self.rich() {
            Ink::Color(self.theme.mix(a, b, self.q(v)))
        } else if v < 0.5 {
            Ink::Tok(a)
        } else {
            Ink::Tok(b)
        }
    }

    /// An RGB toward a token's mix source by a quantised amount (multi-step mixes stay in RGB and
    /// are snapped once, by the final pass).
    pub fn toward(&self, base: Rgb, t: Token, v: f32) -> Rgb {
        mix_rgb(base, self.src(t), self.q(v))
    }
}

/// A cell coordinate for the Bayer matrix (only its low two bits matter).
fn cell(v: i32) -> u16 {
    v.rem_euclid(4) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_written_as_their_truecolor_value() {
        for tier in [ColorTier::TrueColor, ColorTier::Ansi256, ColorTier::Ansi16] {
            let p = FxPalette::look(ThemeName::DeepSpace, tier, GlyphTier::A, false);
            assert_eq!(p.color(Ink::Tok(Token::Gold)), Color::Rgb(0xff, 0xc9, 0x60), "{tier:?}: the final pass maps it");
        }
    }

    #[test]
    fn mixes_come_from_the_tier_sources() {
        let p = FxPalette::look(ThemeName::DeepSpace, ColorTier::Ansi256, GlyphTier::A, false);
        assert_eq!(p.src(Token::Beskar3), xterm_rgb(60), "256 mixes the picks");
        assert!(matches!(p.color(p.mix(Token::Ember, Token::EmberHot, 0.5)), Color::Indexed(_)));
        let p = FxPalette::look(ThemeName::DeepSpace, ColorTier::Ansi16, GlyphTier::A, false);
        assert_eq!(p.mix(Token::Ember, Token::EmberHot, 0.4), Ink::Tok(Token::Ember), "16 never mixes");
    }

    #[test]
    fn no_colour_forces_calm() {
        assert!(FxPalette::look(ThemeName::Graphite, ColorTier::NoColor, GlyphTier::A, false).calm());
        assert!(!FxPalette::look(ThemeName::Graphite, ColorTier::TrueColor, GlyphTier::A, false).calm());
    }

    #[test]
    fn ramps_quantise_and_dither() {
        let mut p = FxPalette::default();
        p.set_steps(4);
        assert_eq!(p.ramp(&FORGE, 0.49), p.ramp(&FORGE, 0.5));
        let p16 = FxPalette::look(ThemeName::DeepSpace, ColorTier::Ansi16, GlyphTier::A, false);
        // half-way between two stops: half the Bayer cells pick each
        let hi = (0..4)
            .flat_map(|y| (0..4).map(move |x| (x, y)))
            .filter(|&(x, y)| p16.ramp_at(&[Token::Ember, Token::EmberHot], 0.5, x, y) == Ink::Tok(Token::EmberHot))
            .count();
        assert_eq!(hi, 8);
    }
}
