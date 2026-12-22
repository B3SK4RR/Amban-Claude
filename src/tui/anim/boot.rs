//! The boot forge sequence, 2400 ms, any key skips. Calm: the static logo and boot lines at once,
//! then the panes. The UI underneath is rendered first as always (effects never delay data); the
//! boot covers it until the dock reveals it.
use super::canvas::{js_round, Bx, Canvas};
use super::logo::{draw_header, sheen_i, slab_shade, steel_ink, LIGHT_TOP_LEFT, SLAB};
use super::noise::{clamp01, hash2, noise2};
use super::palette::{Ink, FORGE};
use super::particles::{steam, Steam};
use crate::tui::theme::{mix_rgb, Token};
use ratatui::buffer::Cell;
use ratatui::style::Modifier;

pub const DURATION_MS: f32 = 2400.0;
const TYPE_MS: f32 = 6.0;

/// One boot line: a tag (`[ ok ]`, or the version on the first line) and its text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootLine {
    pub tag: String,
    pub text: String,
}

impl BootLine {
    pub fn new(tag: impl Into<String>, text: impl Into<String>) -> BootLine {
        BootLine { tag: tag.into(), text: text.into() }
    }
}

/// The lines shown when the app gave none.
pub fn default_lines() -> Vec<BootLine> {
    vec![BootLine::new(format!("beskar {}", env!("CARGO_PKG_VERSION")), " forge init")]
}

/// Rare boot lines (dry slang, original): one replaces a line in about 1 of 40 launches.
pub const RARE: [&str; 8] = [
    " anvil: still warm from the last job",
    " coffee: brewed, black, sufficient",
    " luck: not required",
    " ingots polished: all of them",
    " bellows: wheezing, operational",
    " hammer: found under the bench",
    " sparks: within tolerance",
    " quench oil: suspiciously clean",
];

/// Swap one line's text for a rare line when `seed` falls in the 1-in-40 window.
pub fn with_rare(mut lines: Vec<BootLine>, seed: u64) -> Vec<BootLine> {
    if lines.len() > 1 && seed.is_multiple_of(40) {
        let pick = ((seed / 40) as usize) % RARE.len();
        let slot = 1 + ((seed / 7) as usize) % (lines.len() - 1);
        lines[slot] = BootLine::new("[ ok ]", RARE[pick]);
    }
    lines
}

/// The 1-frame quench glitch: `share` of the cells turn to block noise in `alarm`. Also the
/// lane-fail crack.
pub fn glitch(c: &mut Canvas, (x0, y0, w, h): Bx, t: f32, share: f32, seed: i64) {
    const G: [char; 8] = ['▚', '▞', '░', '▒', '▓', '█', '▙', '▟'];
    let slot = (t / 50.0).floor() as i64;
    let alarm = c.pal.tok(Token::Alarm);
    for y in 0..h {
        for x in 0..w {
            if hash2(x as i64, y as i64 + slot * 97, seed) > share {
                continue;
            }
            let g = G[((hash2(x as i64, y as i64, seed + slot) * 8.0).floor() as usize).min(7)];
            c.set(x0 + x, y0 + y, Some(g), Some(alarm), None, None);
        }
    }
}

/// Draw the boot at `t` ms over the canvas clip. `under` is the UI as rendered this frame
/// (row-major over the clip); the dock reveals it. `calm` draws the static frame.
pub fn draw(c: &mut Canvas, t: f32, lines: &[BootLine], under: &[Cell], calm: bool) {
    let (ox, oy, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let void = c.pal.tok(Token::Void);
    c.fill((ox, oy, w, h), ' ', Some(c.pal.tok(Token::Text)), Some(void));
    let dock = clamp01((t - 2100.0) / 300.0);

    // boot lines, typewriter at 6 ms per character (all at once in calm)
    let shown = if calm { i64::MAX } else { (t / TYPE_MS).floor() as i64 };
    let by = oy + (h - 7).max(0);
    let mut used: i64 = 0;
    for (i, l) in lines.iter().enumerate() {
        let tag_n = l.tag.chars().count() as i64;
        let total = tag_n + l.text.chars().count() as i64;
        let n = (shown - used).clamp(0, total);
        used += total + 8;
        if n <= 0 || dock > 0.6 {
            continue;
        }
        let y = by + i as i32;
        let tag_ink = c.pal.tok(if i == 0 { Token::Beskar5 } else { Token::SignalHi });
        let tag: String = l.tag.chars().take(n.min(tag_n) as usize).collect();
        c.text(ox + 3, y, &tag, Some(tag_ink), None, Modifier::BOLD);
        if n > tag_n {
            let body: String = l.text.chars().take((n - tag_n) as usize).collect();
            c.text(ox + 3 + tag_n as i32, y, &body, Some(c.pal.tok(Token::TextDim)), None, Modifier::empty());
        }
        // a blink half-period of 170 ms keeps it under 3 flashes per second
        if n < total && (t / 170.0).floor() as i64 % 2 == 0 {
            c.put(ox + 3 + n as i32, y, '█', c.pal.tok(Token::Beskar4));
        }
    }
    if t < 350.0 && !calm {
        if (t / 170.0).floor() as i64 % 2 == 0 {
            c.put(ox + 2, oy + 1, '█', c.pal.tok(Token::Beskar4));
        }
        return;
    }

    let pour = clamp01((t - 350.0) / 750.0);
    let mut quench = clamp01((t - 1100.0) / 500.0);
    let mut sheen_t = clamp01((t - 1600.0) / 500.0);
    let mut fill = pour * (SLAB.h() + 3) as f32;
    if calm {
        quench = 1.0;
        sheen_t = -1.0;
        fill = 99.0;
    }
    let full = w >= SLAB.w() + 2;
    let lw = if full { SLAB.w() + 1 } else { 42 };
    let lx = ox + (w - lw) / 2;
    let ly0 = oy + ((h - 6) / 2 - 3).max(1);
    let ly = js_round(ly0 as f32 - dock * (ly0 - oy) as f32);
    let pal = c.pal;
    let rich = pal.rich();

    if full {
        let bm = SLAB;
        let drop = if rich { pal.mix(Token::Beskar1, Token::Beskar2, 0.35) } else { Ink::Tok(Token::Beskar2) };
        c.half(lx, ly, bm.w() + 1, bm.h() + 1, |px, py| {
            if bm.at(px, py) {
                let depth = (bm.h() - py) as f32;
                if depth > fill {
                    return None;
                }
                let v = slab_shade(&bm, px, py, LIGHT_TOP_LEFT);
                let steel = steel_ink(pal, v, 0.0, 0.0);
                if quench >= 1.0 {
                    if sheen_t > 0.0 && sheen_t < 1.0 {
                        let i = sheen_i(px as f32, py as f32, sheen_t * 80.0 - 10.0, 5.0);
                        if rich {
                            return Some(Ink::rgb(pal.toward(pal.ink_rgb(steel), Token::Beskar5, i * 0.95)));
                        }
                        if i > 0.6 {
                            return Some(Ink::Tok(Token::Beskar5));
                        }
                    }
                    return Some(steel);
                }
                let front = clamp01(1.0 - (fill - depth) / 4.0);
                let n = noise2(px as f32 * 0.4, py as f32 * 0.6 - t / 90.0, 8);
                let hot = clamp01(0.55 + front * 0.45 + (n - 0.5) * 0.3);
                let fire = pal.ramp_at(&FORGE, hot, px, py);
                if quench <= 0.0 {
                    return Some(fire);
                }
                if rich {
                    Some(Ink::rgb(mix_rgb(pal.ink_rgb(fire), pal.ink_rgb(steel), pal.q(quench))))
                } else {
                    Some(if quench > 0.5 { steel } else { fire })
                }
            } else if bm.at(px - 1, py - 1) && quench > 0.4 {
                Some(drop)
            } else {
                None
            }
        });
        if !calm && t > 1050.0 && t < 2200.0 {
            let sources = [(10.0, 5.0), (22.0, 5.0), (33.0, 5.0), (45.0, 5.0), (55.0, 5.0)];
            steam(c, lx, (ly - 4).max(oy), 60, 5, t - 1050.0, &Steam { n: 60, life: 900.0, sources: &sources });
        }
        if !calm && (1150.0..1185.0).contains(&t) {
            glitch(c, (lx, ly, 60, 6), t, 0.03, 13);
        }
    } else if quench > 0.0 || calm {
        let sheen = (sheen_t > 0.0 && sheen_t < 1.0).then_some(sheen_t * 50.0 - 5.0);
        draw_header(c, lx, ly.min(oy + h - 3), sheen);
    }

    if dock > 0.0 {
        // the panes draw on: the UI underneath sweeps in from the left behind an ember edge
        let p = clamp01((t - 2200.0) / 200.0);
        let pw = js_round((w - 2) as f32 * p) + if p >= 1.0 { 2 } else { 0 };
        for y in 0..h {
            for x in 0..pw.min(w) {
                if let (Some(src), Some(cell)) = (under.get((y * w + x) as usize), c.cell_mut(ox + x, oy + y)) {
                    *cell = src.clone();
                }
            }
            if p < 1.0 && pw < w {
                c.put(ox + pw, oy + y, '▌', c.pal.tok(Token::EmberHot));
            }
        }
    }
    if !calm && t < DURATION_MS && dock < 0.6 {
        c.rtext(ox + w - 2, oy + h - 1, "any key skips", Some(c.pal.tok(Token::TextDim)), None, Modifier::empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::anim::palette::FxPalette;
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;

    fn frame(t: f32, calm: bool) -> Buffer {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 80, 24);
        let mut under = Buffer::empty(area);
        under.set_string(2, 2, "LANES", ratatui::style::Style::default());
        let cells = under.content().to_vec();
        let mut buf = under.clone();
        let lines = vec![BootLine::new("beskar 0.1.0", " forge init"), BootLine::new("[ ok ]", " target: 10.129.100.177")];
        draw(&mut Canvas::new(&mut buf, area, &pal), t, &lines, &cells, calm);
        buf
    }

    fn text(buf: &Buffer) -> String {
        let a = buf.area;
        (0..a.height).map(|y| (0..a.width).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>() + "\n").collect()
    }

    #[test]
    fn cold_forge_types_the_lines() {
        let s = text(&frame(40.0, false));
        assert!(s.contains("beskar"), "{s}");
        assert!(!s.contains("forge init"), "only 6 characters at 40 ms");
        assert!(!s.contains('▀'), "no logo before the pour");
    }

    #[test]
    fn the_pour_fills_from_the_bottom() {
        let early = text(&frame(500.0, false));
        let late = text(&frame(1050.0, false));
        let blocks = |s: &str| s.chars().filter(|c| matches!(c, '█' | '▀' | '▄')).count();
        assert!(blocks(&early) > 0 && blocks(&early) < blocks(&late), "{} {}", blocks(&early), blocks(&late));
    }

    #[test]
    fn the_dock_reveals_the_ui() {
        assert!(!text(&frame(1800.0, false)).contains("LANES"));
        assert!(text(&frame(2400.0, false)).contains("LANES"));
    }

    #[test]
    fn calm_is_static_and_complete() {
        let a = text(&frame(100.0, true));
        assert!(a.contains("target: 10.129.100.177"), "lines at once");
        assert!(a.contains('▀') || a.contains('█'), "logo at once");
        assert_eq!(a, text(&frame(900.0, true)), "no motion");
    }

    #[test]
    fn rare_lines_are_one_in_forty() {
        let lines = vec![BootLine::new("v", ""), BootLine::new("[ ok ]", " x"), BootLine::new("[ ok ]", " y")];
        let rare = (0..4000u64).filter(|s| with_rare(lines.clone(), *s) != lines).count();
        assert_eq!(rare, 100);
    }
}
