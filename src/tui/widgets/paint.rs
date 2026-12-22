//! `Paint`: how widgets turn design tokens into cell styles, all through the theme. Never `DIM`: no
//! colour uses reverse video and bold. `Theme::finalize` runs last on every frame (`view::draw`).
use crate::tui::caps::{ColorTier, GlyphTier};
use crate::tui::theme::{Theme, Token};
use ratatui::style::{Color, Modifier, Style};

/// Everything a widget needs to paint one frame: the theme (and through it the colour tier and
/// calm), the glyph tier and the animation clock in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Paint {
    pub theme: Theme,
    pub glyphs: GlyphTier,
    /// wall-clock animation time, ms
    pub t: u64,
}

impl Paint {
    pub fn new(theme: Theme, glyphs: GlyphTier, t: u64) -> Paint {
        Paint { theme, glyphs, t }
    }

    pub fn tier(&self) -> ColorTier {
        self.theme.tier()
    }

    /// `--calm` (also forced with no colour).
    pub fn calm(&self) -> bool {
        self.theme.calm() || self.tier() == ColorTier::NoColor
    }

    /// Truecolor or 256: gradients and mixes are allowed.
    pub fn rich(&self) -> bool {
        matches!(self.tier(), ColorTier::TrueColor | ColorTier::Ansi256)
    }

    pub fn mono(&self) -> bool {
        self.tier() == ColorTier::NoColor
    }

    pub fn ascii(&self) -> bool {
        self.glyphs == GlyphTier::C
    }

    /// A token's colour at this tier (for grounds passed around as colours).
    pub fn c(&self, t: Token) -> Color {
        self.theme.color(t)
    }

    /// Text in a token.
    pub fn fg(&self, t: Token) -> Style {
        self.theme.fg(t)
    }

    /// Text in a token, bold (subjects, titles, key letters, chips).
    pub fn bold(&self, t: Token) -> Style {
        self.theme.paint(Some(t), None, Modifier::BOLD)
    }

    /// A ground only (fills).
    pub fn bg(&self, t: Token) -> Style {
        self.theme.paint(None, Some(t), Modifier::empty())
    }

    /// Text on a ground.
    pub fn on(&self, fg: Token, bg: Token) -> Style {
        self.theme.paint(Some(fg), Some(bg), Modifier::empty())
    }

    /// A chip: `on-accent` text on a bright fill, bold.
    pub fn chip(&self, bg: Token) -> Style {
        self.theme.chip(bg)
    }

    /// Text in a selected row (`void-select`; the select bar in 16 colours), or on its ground.
    pub fn sel(&self, fg: Token, selected: bool, ground: Option<Token>) -> Style {
        match (selected, ground) {
            (true, _) => self.on(fg, Token::VoidSelect),
            (false, Some(g)) => self.on(fg, g),
            (false, None) => self.fg(fg),
        }
    }

    /// An animated colour (from `mix`/`ramp`) as fg.
    pub fn fg_c(&self, c: Color) -> Style {
        if self.mono() {
            Style::new()
        } else {
            Style::new().fg(c)
        }
    }

    /// `a` blended toward `b` by `v` (0..1), at this tier.
    pub fn mix(&self, a: Token, b: Token, v: f32) -> Color {
        self.theme.mix(a, b, v)
    }

    /// A point on a ramp of tokens, at this tier.
    pub fn ramp(&self, toks: &[Token], v: f32) -> Color {
        self.theme.ramp(toks, v)
    }

    /// A ramp point at a cell (16 colours dither).
    pub fn ramp_at(&self, toks: &[Token], v: f32, x: i32, y: i32) -> Color {
        self.theme.ramp_at(toks, v, x.max(0) as u16, y.max(0) as u16)
    }
}

/// Hash for phases and stagger (FNV-1a 32).
pub fn hash(s: &str) -> u32 {
    let mut h: u32 = 2_166_136_261;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16_777_619);
    }
    h
}

/// Deterministic value noise in 0..1, for the forge rail.
pub fn hash2(x: i32, y: i32, s: u32) -> f32 {
    let mut h = (x as u32).wrapping_mul(374_761_393) ^ (y as u32).wrapping_mul(668_265_263) ^ s.wrapping_mul(2_246_822_519);
    h = (h ^ (h >> 13)).wrapping_mul(1_274_126_177);
    h ^= h >> 16;
    (h & 0x00ff_ffff) as f32 / 16_777_215.0
}

pub fn noise2(x: f32, y: f32, s: u32) -> f32 {
    let ix = x.floor();
    let iy = y.floor();
    let (fx, fy) = (x - ix, y - iy);
    let (ix, iy) = (ix as i32, iy as i32);
    let a = hash2(ix, iy, s);
    let b = hash2(ix + 1, iy, s);
    let c = hash2(ix, iy + 1, s);
    let d = hash2(ix + 1, iy + 1, s);
    let fx = fx * fx * (3.0 - 2.0 * fx);
    let fy = fy * fy * (3.0 - 2.0 * fy);
    a + (b - a) * fx + (c - a) * fy + (a - b - c + d) * fx * fy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_noise_are_deterministic() {
        assert_eq!(hash("smb-spider"), hash("smb-spider"));
        assert_ne!(hash("smb-spider"), hash("smb-spidex"));
        for i in 0..50 {
            let v = noise2(i as f32 * 0.37, 1.7, 4);
            assert!((0.0..=1.0).contains(&v));
        }
    }

    #[test]
    fn paint_goes_through_the_theme() {
        let th = Theme::new(ColorTier::NoColor, false);
        let p = Paint::new(th, GlyphTier::A, 0);
        assert!(p.calm(), "no colour forces calm");
        assert_eq!(p.chip(Token::Gold), th.chip(Token::Gold));
        let t = Theme::new(ColorTier::TrueColor, false);
        let p = Paint::new(t, GlyphTier::A, 0);
        assert_eq!(p.on(Token::Text, Token::VoidRaised).bg, Some(t.color(Token::VoidRaised)));
        assert_ne!(p.mix(Token::GoldDeep, Token::Gold, 0.0), p.mix(Token::GoldDeep, Token::Gold, 1.0));
    }
}
