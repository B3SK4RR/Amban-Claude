//! The six easter eggs, all original: forge, bounty and hacker humour, no franchise names, quotes, shapes
//! or script. On by default; calm keeps only their text. Eggs never block input or hide data.
use super::ambient::dot_behind;
use super::canvas::{Canvas, DOUBLE};
use super::logo::draw_header;
use super::noise::{clamp01, hash2};
use super::palette::Ink;
use super::particles::{sparks, steam, Sparks, Steam};
use super::ripple;
use crate::tui::theme::Token;
use ratatui::style::Modifier;

pub const ANVIL_MS: f32 = 1200.0;
pub const WANTED_MS: f32 = 4000.0;
pub const TUMBLEWEED_MS: f32 = 5000.0;
pub const OPEN_LOCK_MS: f32 = 3200.0;
/// Quips rotate this often on the night shift.
pub const QUIP_MS: f32 = 6000.0;

/// Night-shift quips (dry, original).
pub const QUIPS: [&str; 6] = [
    "packets don't sleep",
    "it's always DNS",
    "caffeine: critical",
    "touch grass: deferred",
    "the forge never cools",
    "logs are the night's only witness",
];

/// 00:00–04:00 local time is the night shift.
pub fn is_night(hour: u32) -> bool {
    hour < 4
}

/// The quip on show at `t` ms (calm: the first, no rotation).
pub fn quip(t: f32, calm: bool) -> &'static str {
    if calm {
        QUIPS[0]
    } else {
        QUIPS[((t / QUIP_MS).floor() as usize) % QUIPS.len()]
    }
}

/// Watches typed keys for the anvil: the word `forge`, or `h` five times within 2 s.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AnvilKeys {
    typed: String,
    h_count: u8,
    last_h: f32,
}

impl AnvilKeys {
    /// Feed one typed character at `t` ms; true when the anvil should strike.
    pub fn push(&mut self, ch: char, t: f32) -> bool {
        if ch == 'h' {
            if t - self.last_h > 2000.0 {
                self.h_count = 0;
            }
            self.last_h = t;
            self.h_count += 1;
            if self.h_count >= 5 {
                self.h_count = 0;
                self.typed.clear();
                return true;
            }
        } else {
            self.h_count = 0;
        }
        self.typed.push(ch.to_ascii_lowercase());
        if self.typed.chars().count() > 5 {
            let drop = self.typed.chars().count() - 5;
            self.typed = self.typed.chars().skip(drop).collect();
        }
        if self.typed == "forge" {
            self.typed.clear();
            return true;
        }
        false
    }
}

/// Egg 1, anvil: the hammer strikes the header logo (at the canvas clip's top left): a sheen at the
/// hit, sparks and a ripple. `t` in ms since the strike.
pub fn anvil(c: &mut Canvas, t: f32) {
    if c.pal.calm() || t > ANVIL_MS {
        return;
    }
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    draw_header(c, x0, y0, (t < 300.0).then_some(14.0));
    if t < 220.0 {
        let mut sub = Canvas::new(&mut *c.buf, ratatui::layout::Rect::new(x0 as u16, y0 as u16, 44.min(w) as u16, 3.min(h) as u16), c.pal);
        ripple::apply(&mut sub, 16.0, 1.0, t * 2.0, 900.0);
    }
    let o = Sparks { n: 40, burst: true, point: Some((16.0, 1.2)), spread: 60.0, lift: 26.0, min_lift: 4.0, g: 40.0, life: ANVIL_MS, ..Sparks::default() };
    sparks(c, x0, y0, w, h, t, &o);
}

/// Egg 2, wanted notice: a gold, double-framed notice for 4 s when an engagement passes 100 open ports. It
/// slides down at the start and away at the end; calm shows it still.
pub fn wanted(c: &mut Canvas, target: &str, open_ports: u32, t: f32) {
    if t > WANTED_MS {
        return;
    }
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let line = format!("{open_ports} open ports, all of them suspicious");
    // wide enough for the longest line inside the frame and its padding
    let need = line.chars().count().max(target.chars().count()) as i32 + 6;
    let (nw, nh) = (need.max(38).min(w), 9.min(h));
    let slide = if c.pal.calm() {
        0.0
    } else if t < 300.0 {
        1.0 - t / 300.0
    } else if t > WANTED_MS - 300.0 {
        (t - (WANTED_MS - 300.0)) / 300.0
    } else {
        0.0
    };
    let x = x0 + (w - nw) / 2;
    let y = y0 + (h - nh) / 2 - (slide * (nh + 2) as f32).round() as i32;
    let gold = c.pal.tok(Token::Gold);
    let fill = c.pal.tok(Token::VoidRaised);
    c.frame((x, y, nw, nh), DOUBLE, gold, Some(fill));
    for (i, ch) in ['┌', '┐', '└', '┘'].into_iter().enumerate() {
        c.put(x + 2 + (i as i32 % 2) * (nw - 6), y + 1 + (i as i32 / 2) * (nh - 3), ch, gold);
    }
    let cx = x as f32 + nw as f32 / 2.0;
    let dim = c.pal.tok(Token::TextDim);
    let text = c.pal.tok(Token::Text);
    c.ctext(cx, y + 2, "W A N T E D", Some(gold), Some(fill), Modifier::BOLD);
    c.ctext(cx, y + 4, target, Some(text), Some(fill), Modifier::BOLD);
    c.ctext(cx, y + 5, &line, Some(dim), Some(fill), Modifier::empty());
    c.ctext(cx, y + 7, "REWARD: one (1) shell, pending", Some(gold), Some(fill), Modifier::empty());
}

/// Egg 3, tumbleweed: a hunt that ends with zero findings. A tumbleweed rolls once across the bottom of
/// the (empty) findings pane in 5 s; calm leaves it resting in the middle.
pub fn tumbleweed(c: &mut Canvas, t: f32) {
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let calm = c.pal.calm();
    let dim = c.pal.tok(Token::TextDim);
    c.ctext(x0 as f32 + w as f32 / 2.0, y0 + 1.min(h - 1), "clean hunt: nothing to report", Some(dim), None, Modifier::empty());
    if !calm && t > TUMBLEWEED_MS {
        return;
    }
    let x = if calm { w as f32 / 2.0 } else { -4.0 + (t / TUMBLEWEED_MS) * (w + 8) as f32 };
    let bounce = if calm { 0 } else { ((t / 260.0).sin().abs() * 2.0).round() as i32 };
    let y = y0 + (h - 2 - bounce).max(0);
    let g = if calm { '@' } else { ['@', '%', '@', '&'][((t / 130.0).floor() as usize) % 4] };
    let xi = x0 + x.round() as i32;
    let ember = c.pal.tok(Token::Ember);
    c.set(xi, y, Some(g), Some(ember), None, Some(Modifier::BOLD));
    let trail = c.pal.tok(Token::Beskar3);
    for k in 1..6 {
        c.put(xi - k * 2, y0 + h - 1, '·', trail);
    }
}

/// Egg 4, night shift (00:00–04:00): `night shift · quip` in `ion` on its strip. The cooler
/// palette and the dimmer embers are applied by `Fx` while this runs.
pub fn night_shift(c: &mut Canvas, t: f32) {
    let (x0, y0) = (c.x0(), c.y0());
    let ion = c.pal.tok(Token::Ion);
    let mut x = c.text(x0, y0, "night shift", Some(ion), None, Modifier::BOLD);
    x = c.text(x, y0, " · ", Some(c.pal.tok(Token::TextDim)), None, Modifier::empty());
    c.text(x, y0, quip(t, c.pal.calm()), Some(c.pal.tok(Token::Text)), None, Modifier::BOLD);
}

/// Egg 5, open lock: a padlock opens on an anonymous-access finding: closed while trying (1 s), the
/// shackle lifts in 300 ms, then it rests open. Calm: open, no motion. 10x6 cells.
pub fn open_lock(c: &mut Canvas, t: f32) {
    let (x0, y0) = (c.x0(), c.y0());
    let calm = c.pal.calm();
    let lift = if calm { 1.0 } else { clamp01((t - 1000.0) / 300.0) };
    let shackle = if lift < 0.5 { ["  ╭───╮  ", "  │   │  "] } else { ["  ╭───╮  ", "  │      "] };
    let gold = Some(c.pal.tok(Token::Gold));
    let up = lift.round() as i32;
    let m = Modifier::empty();
    c.text(x0, y0 + 1 - up, shackle[0], gold, None, m);
    c.text(x0, y0 + 2 - up, shackle[1], gold, None, m);
    c.text(x0, y0 + 3, " ┌─┴───┴┐ ", gold, None, m);
    c.text(x0, y0 + 4, " │  ▪▪  │ ", gold, None, m);
    c.text(x0, y0 + 5, " └──────┘ ", gold, None, m);
    if lift >= 1.0 && !calm && t < 1600.0 {
        let o = Sparks { n: 10, burst: true, point: Some((5.0, 1.0)), spread: 24.0, lift: 10.0, min_lift: 4.0, g: 30.0, life: 600.0, palette: Some(&[Token::Gold, Token::EmberHot]), ..Sparks::default() };
        sparks(c, x0, y0, 10, 6, t - 1300.0, &o);
    }
}

/// Egg 6, long haul: after an hour on the hunt, a steaming mug. Four rows or more draw the full
/// mug with steam above it; one row draws `c[_]` with a steam wisp.
pub fn long_haul(c: &mut Canvas, t: f32) {
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let mug = Some(c.pal.tok(Token::Beskar4));
    let m = Modifier::empty();
    let calm = c.pal.calm();
    if h >= 4 {
        let top = y0 + h - 4;
        c.text(x0, top, "┌─────┐", mug, None, m);
        c.text(x0, top + 1, "│ ░░░ ├╮", mug, None, m);
        c.text(x0, top + 2, "│     ││", mug, None, m);
        c.text(x0, top + 3, "└─────┴╯", mug, None, m);
        if !calm && top > y0 {
            let rows = (top - y0).min(3);
            let sources = [(2.5, rows as f32), (4.0, rows as f32)];
            steam(c, x0, top - rows, 7.min(w), rows, t, &Steam { n: 14, life: 1600.0, sources: &sources });
        }
    } else {
        c.text(x0 + 1, y0, "c[_]", mug, None, m);
        if !calm {
            let k = (t / 1600.0).rem_euclid(1.0);
            let ink: Ink = c.pal.ramp(&[Token::Beskar5, Token::Beskar3], k);
            let wisp = (hash2((t / 400.0).floor() as i64, 0, 5) * 2.0) as i32;
            dot_behind(c, (x0 * 2 + wisp) as f32, (y0 * 4) as f32 + 3.0 - k * 3.0, ink);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::anim::palette::FxPalette;
    use crate::tui::caps::{ColorTier, GlyphTier};
    use crate::tui::theme::ThemeName;
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;

    fn text_of(buf: &Buffer) -> String {
        let a = buf.area;
        (0..a.height).map(|y| (0..a.width).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>() + "\n").collect()
    }

    fn draw(w: u16, h: u16, calm: bool, f: impl FnOnce(&mut Canvas)) -> String {
        let pal = FxPalette::look(ThemeName::DeepSpace, ColorTier::TrueColor, GlyphTier::A, calm);
        let area = Rect::new(0, 0, w, h);
        let mut buf = Buffer::empty(area);
        f(&mut Canvas::new(&mut buf, area, &pal));
        text_of(&buf)
    }

    #[test]
    fn anvil_keys() {
        let mut k = AnvilKeys::default();
        assert!(!"forg".chars().any(|c| k.push(c, 0.0)));
        assert!(k.push('e', 0.0));
        let mut k = AnvilKeys::default();
        let hits: Vec<bool> = (0..5).map(|i| k.push('h', i as f32 * 100.0)).collect();
        assert_eq!(hits, [false, false, false, false, true]);
        let mut k = AnvilKeys::default();
        assert!(!(0..5).any(|i| k.push('h', i as f32 * 3000.0)), "too slow");
    }

    #[test]
    fn anvil_strikes_with_sparks_and_ends() {
        let s = draw(60, 8, false, |c| anvil(c, 150.0));
        assert!(s.chars().any(super::super::glyphs::is_braille), "{s}");
        assert!(draw(60, 8, false, |c| anvil(c, 1300.0)).trim().is_empty());
        assert!(draw(60, 8, true, |c| anvil(c, 150.0)).trim().is_empty(), "calm: no animation, no text");
    }

    #[test]
    fn wanted_notice_has_its_words() {
        let s = draw(60, 12, false, |c| wanted(c, "10.129.100.177", 104, 1000.0));
        assert!(s.contains("W A N T E D") && s.contains("104 open ports") && s.contains("REWARD"), "{s}");
        assert!(s.contains('╔'));
        let row = s.lines().find(|l| l.contains("open ports")).unwrap();
        assert_eq!(row.matches('║').count(), 2, "the line fits inside the frame: {row}");
        assert!(draw(60, 12, false, |c| wanted(c, "x", 104, 4100.0)).trim().is_empty());
    }

    #[test]
    fn tumbleweed_rolls_and_calm_keeps_the_text() {
        let a = draw(50, 6, false, |c| tumbleweed(c, 1000.0));
        let b = draw(50, 6, false, |c| tumbleweed(c, 3000.0));
        assert_ne!(a, b);
        let calm = draw(50, 6, true, |c| tumbleweed(c, 1000.0));
        assert!(calm.contains("clean hunt") && calm.contains('@'));
    }

    #[test]
    fn night_shift_quips_rotate() {
        assert!(is_night(2) && !is_night(4) && !is_night(23));
        assert_ne!(quip(0.0, false), quip(QUIP_MS, false));
        let s = draw(60, 1, false, |c| night_shift(c, 0.0));
        assert!(s.starts_with("night shift · packets"), "{s}");
    }

    #[test]
    fn the_lock_opens() {
        let closed = draw(12, 6, false, |c| open_lock(c, 500.0));
        let open = draw(12, 6, false, |c| open_lock(c, 2000.0));
        assert_ne!(closed, open);
        assert!(open.contains("╭───╮"));
    }

    #[test]
    fn long_haul_mug() {
        assert!(draw(12, 7, false, |c| long_haul(c, 900.0)).contains("└─────┴╯"));
        assert!(draw(12, 1, false, |c| long_haul(c, 900.0)).contains("c[_]"));
    }

    #[test]
    fn no_franchise_words_on_screen() {
        let mut all = String::new();
        all += &draw(60, 12, false, |c| wanted(c, "10.129.100.177", 104, 1000.0));
        for q in QUIPS {
            all += q;
        }
        for r in super::super::boot::RARE {
            all += r;
        }
        let lower = all.to_lowercase();
        for banned in ["mandalor", "star wars", "this is the way", "mythosaur", "mudhorn", "jedi", "sith", "grogu", "din djarin"] {
            assert!(!lower.contains(banned), "{banned}");
        }
    }
}
