//! Ambient effects and materials: the forge rail, animated grid, light rays, retro grid, spinning text,
//! warp, beams, circular progress, the progress fill's sheen, the ready beacon, fast gradient text, the
//! sheen pass and the drop shadow. Each is a pure function of (area, t). Background effects only paint
//! blank cells, so they stay behind text.
use super::canvas::{js_round, Canvas};
use super::logo::sheen_i;
use super::noise::{clamp01, hash2, noise2};
use super::palette::{Ink, FORGE};
use crate::tui::caps::ColorTier;
use crate::tui::theme::Token;
use ratatui::style::Modifier;
use std::f32::consts::{PI, TAU};

/// Is a cell free for a background effect (blank or already braille)?
pub fn blank(c: &Canvas, x: i32, y: i32) -> bool {
    let ch = c.ch(x, y);
    ch == ' ' || super::glyphs::is_braille(ch)
}

/// A braille dot only where the cell is free.
pub fn dot_behind(c: &mut Canvas, px: f32, py: f32, ink: Ink) {
    let (cx, cy) = ((px.floor() as i32).div_euclid(2), (py.floor() as i32).div_euclid(4));
    if blank(c, cx, cy) {
        c.dot(px, py, ink);
    }
}

/// Forge rail: one row of ember bed, bottom half `▄` with fg `ember-deep`, `ember`, `ember-hot` at
/// `0.18 + 0.45·n1 + 0.2·n2` and a rare top-half spark. Calm or no colour: a plain `─` in `beskar-2`.
/// `heat` < 1 dims it (night shift).
pub fn forge_rail(c: &mut Canvas, x: i32, y: i32, w: i32, t: f32, heat: f32) {
    if c.pal.calm() || c.pal.tier() == ColorTier::NoColor {
        let ink = c.pal.tok(Token::Beskar2);
        for i in 0..w {
            c.put(x + i, y, '─', ink);
        }
        return;
    }
    for i in 0..w {
        let a = noise2(i as f32 * 0.18, t / 380.0, 3);
        let b = noise2(i as f32 * 0.31 + 9.0, t / 260.0, 4);
        let bot = clamp01(0.18 + a * 0.45 + b * 0.2) * heat;
        let spark = a > 0.82 && b > 0.6 && heat > 0.75;
        let top = spark.then(|| c.pal.ramp(&super::particles::FIRE, 0.55));
        let bottom = c.pal.ramp_at(&FORGE, bot, x + i, y);
        c.cell2(x + i, y, top, Some(bottom));
    }
}

/// The animated grid of the first screen: a dot every 4th column and 2nd row breathing outward,
/// `w = max(0, cos((d - t/120)·0.6))`, `+` when w > 0.85. Calm: static dots.
pub fn grid(c: &mut Canvas, t: f32) {
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let (cx, cy) = (w as f32 / 2.0, h as f32 / 2.0);
    let calm = c.pal.calm();
    for y in (0..h).step_by(2) {
        for x in (0..w).step_by(4) {
            if !blank(c, x0 + x, y0 + y) {
                continue;
            }
            let (dx, dy) = (x as f32 - cx, y as f32 - cy);
            let d = (dx * dx / 4.0 + dy * dy).sqrt();
            let wv = if calm { 0.0 } else { ((d - t / 120.0) * 0.6).cos().max(0.0) };
            let ink = c.pal.ramp_at(&[Token::Beskar2, Token::Beskar3, Token::Ion], wv, x0 + x, y0 + y);
            c.put(x0 + x, y0 + y, if wv > 0.85 { '+' } else { '·' }, ink);
        }
    }
}

/// Light rays from below the logo: `beam = cos(7·angle + t/1600)^6 · (1 − r/34)`, `·` or `░`
/// along `beskar-1 → ion-deep → ion → beskar-5`. Behind everything.
pub fn rays(c: &mut Canvas, t: f32) {
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let (ox, oy) = (w as f32 / 2.0, (h - 1) as f32);
    for y in 0..h {
        for x in 0..w {
            if !blank(c, x0 + x, y0 + y) {
                continue;
            }
            let dx = (x as f32 - ox) / 2.0;
            let dy = oy - y as f32;
            let a = dx.atan2(dy + 0.01);
            let r = (dx * dx + dy * dy).sqrt();
            let beam = (a * 7.0 + t / 1600.0).cos().max(0.0).powi(6) * clamp01(1.0 - r / 34.0);
            if beam < 0.08 {
                continue;
            }
            let ink = c.pal.ramp_at(&[Token::Beskar1, Token::IonDeep, Token::Ion, Token::Beskar5], beam, x0 + x, y0 + y);
            c.put(x0 + x, y0 + y, if beam > 0.6 { '░' } else { '·' }, ink);
        }
    }
}

/// The retro grid of the screensaver: a perspective floor, rows at `z = 1/((y - hz)/h)` scrolling toward
/// the viewer, columns as `╱ ╲` in `ion`, the horizon `─` in `ember`, a few stars above. `hz` is the
/// horizon row relative to the clip.
pub fn retro_grid(c: &mut Canvas, t: f32, hz: i32) {
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let ember = c.pal.tok(Token::Ember);
    for x in 0..w {
        c.put(x0 + x, y0 + hz, '─', ember);
    }
    let off = (t / 900.0).rem_euclid(1.0);
    let ion = c.pal.tok(Token::Ion);
    for y in hz + 1..h {
        let z = 1.0 / ((y - hz) as f32 / (h - hz) as f32);
        let row = (z + off).rem_euclid(1.0) < 0.18 * (1.0 + 1.0 / z);
        for x in 0..w {
            let u = (x as f32 - w as f32 / 2.0) * z / 6.0;
            let fr = u - u.round();
            if row {
                let ink = c.pal.ramp_at(&[Token::IonDeep, Token::Ion], 1.0 - y as f32 / h as f32 * 0.3, x0 + x, y0 + y);
                c.put(x0 + x, y0 + y, '─', ink);
            } else if fr.abs() < 0.06 * z {
                c.put(x0 + x, y0 + y, if fr > 0.0 { '╲' } else { '╱' }, ion);
            }
        }
    }
    let star = c.pal.tok(Token::Beskar4);
    for sy in 0..hz.min(h) {
        for sx in 0..w {
            if hash2(sx as i64, sy as i64, 3) > 0.96 {
                c.put(x0 + sx, y0 + sy, '·', star);
            }
        }
    }
}

/// Spinning text: characters on a tilted ellipse (R ≤ 24, ry = 3.2), depth-sorted,
/// `beskar-2 → beskar-4 → signal-hi` by depth, bold on the near side.
pub fn spinning_text(c: &mut Canvas, text: &str, t: f32) {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return;
    }
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let (cx, cy) = (x0 as f32 + w as f32 / 2.0, y0 as f32 + h as f32 / 2.0);
    let r = 24.0f32.min(w as f32 / 2.0 - 1.0);
    let ry = 3.2f32.min(h as f32 / 2.0 - 0.5);
    let mut items: Vec<(char, f32, f32, f32)> = chars
        .iter()
        .enumerate()
        .map(|(i, ch)| {
            let a = i as f32 / chars.len() as f32 * TAU + t / 1800.0;
            (*ch, cx + a.cos() * r, cy + a.sin() * ry, a.sin())
        })
        .collect();
    items.sort_by(|p, q| p.3.total_cmp(&q.3));
    for (ch, x, y, z) in items {
        let ink = c.pal.ramp(&[Token::Beskar2, Token::Beskar4, Token::SignalHi], (z + 1.0) / 2.0);
        let m = if z > 0.4 { Modifier::BOLD } else { Modifier::empty() };
        c.set(js_round(x), js_round(y), Some(ch), Some(ink), None, Some(m));
    }
}

/// Warp: 120 braille streaks from the centre, `r = z^2.2·90`, 4-dot trails,
/// `beskar-2 → ion → beskar-5`. Behind everything.
pub fn warp(c: &mut Canvas, t: f32) {
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let (cx, cy) = (w as f32, h as f32 * 2.0);
    for i in 0..120i64 {
        let a = hash2(i, 1, 9) * TAU;
        let sp = 0.4 + hash2(i, 2, 9) * 1.4;
        let ph = hash2(i, 3, 9);
        let z = ((t / 1000.0) * sp + ph).rem_euclid(1.0);
        let r = z.powf(2.2) * 90.0;
        for k in 0..4 {
            let rr = r - k as f32 * r * 0.07;
            let px = cx + a.cos() * rr * 2.0;
            let py = cy + a.sin() * rr;
            if px < 0.0 || py < 0.0 || px >= (w * 2) as f32 || py >= (h * 4) as f32 {
                continue;
            }
            let ink = c.pal.ramp(&[Token::Beskar2, Token::Ion, Token::Beskar5], z * (1.0 - k as f32 * 0.25));
            dot_behind(c, (x0 * 2) as f32 + px, (y0 * 4) as f32 + py, ink);
        }
    }
}

/// A braille ring of 96 dots centred on cell (cx, cy), radius `r` cells across (y x 2 aspect); dots up to
/// `p` in `fill`, the rest in `beskar-2`.
pub fn ring(c: &mut Canvas, cx: f32, cy: f32, r: f32, p: f32, fill: Token) {
    let (on, off) = (c.pal.tok(fill), c.pal.tok(Token::Beskar2));
    for i in 0..96 {
        let a = -PI / 2.0 + (i as f32 / 96.0) * TAU;
        let px = cx * 2.0 + a.cos() * r * 2.0;
        let py = cy * 4.0 + a.sin() * r * 2.0;
        c.dot(px, py, if i as f32 / 96.0 <= p { on } else { off });
    }
}

/// Circular progress in a region: the ring, and the percentage centred in bold.
pub fn circular_progress(c: &mut Canvas, p: f32, fill: Token) {
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let r = (w as f32 / 2.0).min(h as f32) - 0.6;
    let (cx, cy) = (x0 as f32 + w as f32 / 2.0, y0 as f32 + h as f32 / 2.0);
    ring(c, cx, cy, r.max(1.0), clamp01(p), fill);
    let label = format!("{}%", (clamp01(p) * 100.0).round() as u32);
    let text = c.pal.tok(Token::Text);
    c.ctext(cx, cy.floor() as i32, &label, Some(text), None, Modifier::BOLD);
}

/// A progress track: `━` fill in `ember` with a `╸` head, `─` rest in `beskar-2`, and a sheen running
/// through the fill every 3 s. Calm: no sheen.
pub fn progress_bar(c: &mut Canvas, x: i32, y: i32, w: i32, p: f32, t: f32) {
    let full = js_round(clamp01(p) * w as f32);
    let calm = c.pal.calm();
    for i in 0..w {
        if i < full {
            let mut ink = c.pal.tok(Token::Ember);
            if !calm && full > 2 {
                let pos = (t.rem_euclid(3000.0) / 3000.0) * (full + 8) as f32 - 4.0;
                let d = i as f32 - pos;
                let v = (-(d * d) / 3.0).exp();
                if v > 0.05 {
                    ink = c.pal.mix(Token::Ember, Token::EmberHot, v);
                }
            }
            c.put(x + i, y, if i == full - 1 && full < w { '╸' } else { '━' }, ink);
        } else {
            c.put(x + i, y, '─', c.pal.tok(Token::Beskar2));
        }
    }
}

/// The ready_for_wbird gutter beacon: `gold-deep` to `gold`, period 2 s, `0.5 + 0.5·cos(2πt/2000)`;
/// calm: steady gold.
pub fn beacon(c: &Canvas, t: f32) -> Ink {
    if c.pal.calm() {
        c.pal.tok(Token::Gold)
    } else {
        c.pal.mix(Token::GoldDeep, Token::Gold, 0.5 + 0.5 * (t / 2000.0 * TAU).cos())
    }
}

/// One sheen pass over the clip at band position `pos`: fg toward `hi` by `0.95·I` with the warm rim
/// toward `ember-hot` x0.25 trailing it; the 16 tier makes it a bold pass.
pub fn sheen_pass(c: &mut Canvas, pos: f32, width: f32, hi: Token, rim: bool) {
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let tier = c.pal.tier();
    for y in 0..h {
        for x in 0..w {
            let i = sheen_i(x as f32, (y * 2) as f32, pos, width);
            if i < 0.03 {
                continue;
            }
            let (ax, ay) = (x0 + x, y0 + y);
            match tier {
                ColorTier::NoColor => {}
                ColorTier::Ansi16 => {
                    if i > 0.6 && c.ch(ax, ay) != ' ' {
                        if let Some(cell) = c.cell_mut(ax, ay) {
                            cell.modifier |= Modifier::BOLD;
                        }
                    }
                }
                _ => {
                    let base = c.fg_rgb(ax, ay);
                    let mut v = c.pal.toward(base, hi, i * 0.95);
                    if rim {
                        let r = sheen_i(x as f32, (y * 2) as f32, pos - 7.0, 3.0);
                        v = c.pal.toward(v, Token::EmberHot, r * 0.25);
                    }
                    c.set(ax, ay, None, Some(Ink::rgb(v)), None, None);
                }
            }
        }
    }
}

/// Fast gradient text: a hue band `signal`, `signal-hi`, `ion`, `ember`, `signal` runs through the
/// letters once in 1200 ms. Only non-blank cells change.
pub fn gradient_text(c: &mut Canvas, t: f32) {
    const STOPS: [Token; 5] = [Token::Signal, Token::SignalHi, Token::Ion, Token::Ember, Token::Signal];
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    for y in 0..h {
        for x in 0..w {
            if c.ch(x0 + x, y0 + y) == ' ' {
                continue;
            }
            let u = (x as f32 / w as f32 - t / 1200.0).rem_euclid(1.0);
            let ink = c.pal.ramp_at(&STOPS, u, x0 + x, y0 + y);
            c.set(x0 + x, y0 + y, None, Some(ink), None, Some(Modifier::BOLD));
        }
    }
}

/// Beams: a 7-cell bright head runs the connector `path` in 1300 ms (`beskar-2 → ion →
/// beskar-5`, heavy glyphs at the head).
pub fn beam(c: &mut Canvas, path: &[(u16, u16)], t: f32) {
    let head = (t / 1300.0) * (path.len() + 6) as f32;
    for (i, &(x, y)) in path.iter().enumerate() {
        let d = head - i as f32;
        let v = if (0.0..7.0).contains(&d) { 1.0 - d / 7.0 } else { 0.0 };
        if v <= 0.0 {
            continue;
        }
        let ink = c.pal.ramp(&[Token::Beskar2, Token::Ion, Token::Beskar5], v);
        let cur = c.ch(x as i32, y as i32);
        let g = if v > 0.8 {
            match cur {
                '─' => '━',
                '│' => '┃',
                o => o,
            }
        } else {
            cur
        };
        c.set(x as i32, y as i32, Some(g), Some(ink), None, None);
    }
}

/// The drop shadow of a floating rect: the L-shaped band at +2,+1 outside it, darkened 62% toward black
/// in truecolor and 256; bg black / fg bright black in 16; none without colour.
pub fn drop_shadow(c: &mut Canvas, x: i32, y: i32, w: i32, h: i32) {
    let tier = c.pal.tier();
    if tier == ColorTier::NoColor {
        return;
    }
    for yy in y + 1..=y + h {
        for xx in x + 2..=x + w + 1 {
            if xx < x + w && yy < y + h {
                continue;
            }
            let theme = *c.pal.theme();
            if let Some(cell) = c.cell_mut(xx, yy) {
                if let Some((fg, bg)) = theme.shadow(cell.fg, cell.bg) {
                    cell.fg = fg;
                    cell.bg = bg;
                }
            }
        }
    }
}

/// A ramp drawn as ordered-dithered shade glyphs ` ░▒▓█` in one colour.
pub fn dither_glyph(v: f32, x: i32, y: i32) -> char {
    crate::tui::theme::dither_shade(v, x.rem_euclid(4) as u16, y.rem_euclid(4) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::anim::palette::FxPalette;
    use crate::tui::caps::GlyphTier;
    use crate::tui::theme::ThemeName;
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;

    fn canvas_test(w: u16, h: u16, f: impl FnOnce(&mut Canvas)) -> Buffer {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, w, h);
        let mut buf = Buffer::empty(area);
        f(&mut Canvas::new(&mut buf, area, &pal));
        buf
    }

    #[test]
    fn rail_is_a_bed_of_half_blocks_and_calm_is_a_rule() {
        let buf = canvas_test(40, 1, |c| forge_rail(c, 0, 0, 40, 1234.0, 1.0));
        assert!(buf.content().iter().all(|c| matches!(c.symbol(), "▄" | "▀" | "█")));
        let pal = FxPalette::look(ThemeName::DeepSpace, ColorTier::TrueColor, GlyphTier::A, true);
        let area = Rect::new(0, 0, 10, 1);
        let mut b = Buffer::empty(area);
        forge_rail(&mut Canvas::new(&mut b, area, &pal), 0, 0, 10, 99.0, 1.0);
        assert!(b.content().iter().all(|c| c.symbol() == "─"));
    }

    #[test]
    fn rail_moves_with_time_only() {
        let a = canvas_test(40, 1, |c| forge_rail(c, 0, 0, 40, 500.0, 1.0));
        let b = canvas_test(40, 1, |c| forge_rail(c, 0, 0, 40, 500.0, 1.0));
        let d = canvas_test(40, 1, |c| forge_rail(c, 0, 0, 40, 900.0, 1.0));
        assert_eq!(a, b);
        assert_ne!(a, d);
    }

    #[test]
    fn grid_breathes_and_stays_behind_text() {
        let buf = canvas_test(40, 10, |c| {
            c.text(10, 4, "acquiring targets", None, None, Modifier::empty());
            grid(c, 600.0);
        });
        assert_eq!(buf[(0, 0)].symbol(), "·");
        assert_eq!(buf[(12, 4)].symbol(), "q", "text wins over the grid");
        assert!(buf.content().iter().any(|c| c.symbol() == "+"));
    }

    #[test]
    fn ring_fills_to_p() {
        let buf = canvas_test(10, 5, |c| circular_progress(c, 0.5, Token::Ember));
        let txt: String = buf.content().iter().map(|c| c.symbol()).collect();
        assert!(txt.contains("50%"), "{txt}");
    }

    #[test]
    fn beacon_period_is_two_seconds() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 1, 1);
        let mut buf = Buffer::empty(area);
        let c = Canvas::new(&mut buf, area, &pal);
        assert_eq!(beacon(&c, 0.0), beacon(&c, 2000.0));
        assert_eq!(pal.color(beacon(&c, 0.0)), pal.color(pal.tok(Token::Gold)), "the peak is gold");
        assert_ne!(beacon(&c, 0.0), beacon(&c, 1000.0));
    }

    #[test]
    fn shadow_darkens_the_l_band() {
        let buf = canvas_test(12, 6, |c| {
            c.fill((0, 0, 12, 6), 'x', Some(Ink::Tok(Token::Text)), Some(Ink::Tok(Token::VoidRaised)));
            drop_shadow(c, 1, 1, 6, 3);
        });
        assert_eq!(buf[(1, 1)].bg, buf[(0, 0)].bg, "inside untouched");
        assert_ne!(buf[(8, 3)].bg, buf[(0, 0)].bg, "right band dark");
        assert_ne!(buf[(4, 4)].bg, buf[(0, 0)].bg, "bottom band dark");
        assert_eq!(buf[(2, 1)].bg, buf[(0, 0)].bg);
    }

    #[test]
    fn dithered_shades_cover_the_ramp() {
        assert_eq!(dither_glyph(0.0, 0, 0), ' ');
        assert_eq!(dither_glyph(1.0, 3, 3), '█');
        let mid: String = (0..4).map(|x| dither_glyph(0.375, x, 0)).collect();
        assert!(mid.contains('░') && mid.contains('▒'), "{mid}");
    }
}
