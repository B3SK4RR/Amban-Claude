//! The Bevelled slab logotype in three sizes: full (splash, about), header (the layout's header
//! band) and bar (80x24 header, panes, the minimum screen). Two pixels per cell: `▀` with fg = top
//! and bg = bottom.
use super::canvas::Canvas;
use super::paint::Paint;
use crate::tui::theme::Token;
use ratatui::style::Color;

/// Full size: letters 8 px wide, 10 px tall, 2 px gap → 58×10 px, 6 rows with the drop.
const SLAB: [(char, [&str; 10]); 6] = [
    ('B', ["#######.", "########", "##....##", "##....##", "#######.", "#######.", "##....##", "##....##", "########", "#######."]),
    ('E', ["########", "########", "##......", "##......", "######..", "######..", "##......", "##......", "########", "########"]),
    ('S', [".#######", "########", "##......", "##......", "#######.", ".#######", "......##", "......##", "########", "#######."]),
    ('K', ["##....##", "##...##.", "##..##..", "##.##...", "#####...", "#####...", "##.##...", "##..##..", "##...##.", "##....##"]),
    ('A', [".######.", "########", "##....##", "##....##", "##....##", "########", "########", "##....##", "##....##", "##....##"]),
    ('R', ["#######.", "########", "##....##", "##....##", "########", "#######.", "##..##..", "##...##.", "##....##", "##....##"]),
];

/// Header size: letters 6 px wide, 5 px tall, 1 px gap → 41×5 px, plus a one-pixel drop.
const HEAD: [(char, [&str; 5]); 6] = [
    ('B', ["#####.", "##..##", "#####.", "##..##", "#####."]),
    ('E', ["######", "##....", "#####.", "##....", "######"]),
    ('S', [".#####", "##....", ".####.", "....##", "#####."]),
    ('K', ["##..##", "##.##.", "####..", "##.##.", "##..##"]),
    ('A', [".####.", "##..##", "######", "##..##", "##..##"]),
    ('R', ["#####.", "##..##", "#####.", "##.##.", "##..##"]),
];

/// A word's pixel bitmap.
pub struct Bitmap {
    pub w: usize,
    pub h: usize,
    px: Vec<bool>,
}

impl Bitmap {
    pub fn at(&self, x: i32, y: i32) -> bool {
        x >= 0 && y >= 0 && (x as usize) < self.w && (y as usize) < self.h && self.px[y as usize * self.w + x as usize]
    }
}

fn word<const H: usize>(font: &[(char, [&str; H]); 6], gap: usize) -> Bitmap {
    let cw = font[0].1[0].len();
    let w = cw * font.len() + gap * (font.len() - 1);
    let mut px = vec![false; w * H];
    for (i, (_, rows)) in font.iter().enumerate() {
        for (y, row) in rows.iter().enumerate() {
            for (x, c) in row.bytes().enumerate() {
                px[y * w + i * (cw + gap) + x] = c == b'#';
            }
        }
    }
    Bitmap { w, h: H, px }
}

pub fn slab_bitmap() -> Bitmap {
    word(&SLAB, 2)
}

pub fn head_bitmap() -> Bitmap {
    word(&HEAD, 1)
}

/// The header logotype is 42 cells wide and 3 rows tall.
pub const HEADER_W: i32 = 42;
/// The full logotype is 59 cells wide and 6 rows tall.
pub const FULL_W: i32 = 59;
/// The bar logotype is 10 cells wide.
pub const BAR_W: i32 = 10;

/// The idle sheen position at `t` (every 10 s for 900 ms), or `None`.
pub fn sheen_pos(t: u64, calm: bool) -> Option<f32> {
    if calm {
        return None;
    }
    let cyc = t % 10_000;
    (cyc < 900).then(|| cyc as f32 / 900.0 * 52.0 - 6.0)
}

fn sheen_i(px: i32, py: i32, pos: f32, w: f32) -> f32 {
    let d = px as f32 + py as f32 * 0.9 - pos;
    (-(d * d) / (w * w)).exp()
}

/// Header size: face `beskar-5`, drop `beskar-3`; the idle sheen turns face pixels under the band
/// to `text` for 900 ms every 10 s.
pub fn header(cv: &mut Canvas, p: &Paint, x: i32, y: i32) {
    let bm = head_bitmap();
    let sheen = sheen_pos(p.t, p.calm());
    let face = p.c(Token::Beskar5);
    let lit = p.c(Token::Text);
    let drop = p.c(Token::Beskar3);
    let colour = |px: i32, py: i32| -> Px {
        if bm.at(px, py) {
            if let Some(pos) = sheen {
                if sheen_i(px, py, pos, 2.2) > 0.5 {
                    return Some((lit, 2));
                }
            }
            return Some((face, 1));
        }
        bm.at(px - 1, py - 1).then_some((drop, 0))
    };
    halves(cv, p, x, y, bm.w as i32 + 1, bm.h as i32 + 1, colour);
}

/// Full size: per-pixel bevel shading `v = 0.9 - 0.4*(py/9)` with lit edges for a light at `angle`
/// (-135 degrees = top left), along `beskar-1` to `beskar-5`, and a drop shadow at +1,+1.
pub fn full(cv: &mut Canvas, p: &Paint, x: i32, y: i32, angle: f32) {
    let bm = slab_bitmap();
    let (lx, ly) = (angle.cos(), angle.sin());
    let steel = [Token::Beskar1, Token::Beskar2, Token::Beskar3, Token::Beskar4, Token::Beskar5];
    let rich = p.rich();
    let drop = if rich { p.mix(Token::Beskar1, Token::Beskar2, 0.35) } else { p.c(Token::Beskar2) };
    let colour = |px: i32, py: i32| -> Px {
        if bm.at(px, py) {
            let mut v = 0.9 - 0.4 * (py as f32 / (bm.h as f32 - 1.0));
            if !bm.at(px, py - 1) {
                v += 0.2 * (-ly).max(0.0) - 0.12 * ly.max(0.0);
            }
            if !bm.at(px, py + 1) {
                v += 0.2 * ly.max(0.0) - 0.24 * (-ly).max(0.0);
            }
            if !bm.at(px - 1, py) {
                v += 0.16 * (-lx).max(0.0) - 0.12 * lx.max(0.0);
            }
            if !bm.at(px + 1, py) {
                v += 0.16 * lx.max(0.0) - 0.16 * (-lx).max(0.0);
            }
            if !rich {
                let t = if v > 0.82 {
                    Token::Beskar5
                } else if v > 0.5 {
                    Token::Beskar4
                } else {
                    Token::Beskar3
                };
                return Some((p.c(t), t as u32 + 1));
            }
            // shade key: v quantised to the steel ramp's 48 steps
            return Some((p.ramp(&steel, v), 1 + (v.clamp(0.0, 1.0) * 48.0).round() as u32));
        }
        bm.at(px - 1, py - 1).then_some((drop, 0))
    };
    halves(cv, p, x, y, bm.w as i32 + 1, bm.h as i32 + 1, colour);
}

/// Bar size: `▐` + ` BESKAR ` (on-accent on beskar-5, bold) + `▌`, caps in `beskar-4`.
pub fn bar(cv: &mut Canvas, p: &Paint, x: i32, y: i32) -> i32 {
    cv.set(x, y, '▐', p.fg(Token::Beskar4));
    cv.text(x + 1, y, " BESKAR ", p.chip(Token::Beskar5));
    cv.set(x + 9, y, '▌', p.fg(Token::Beskar4));
    x + BAR_W
}

/// A pixel: its colour and a shade key (equal keys share a `█`).
pub type Px = Option<(Color, u32)>;

/// Draw a `w`×`h` pixel image at two pixels per cell.
pub fn halves(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, h: i32, colour: impl Fn(i32, i32) -> Px) {
    let mono = p.mono();
    for cy in 0..(h + 1) / 2 {
        for cx in 0..w {
            let py = cy * 2;
            let top = colour(cx, py);
            let bot = if py + 1 < h { colour(cx, py + 1) } else { None };
            cv.half(x + cx, y + cy, top, bot, mono);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmaps_have_the_look_4_sizes() {
        let s = slab_bitmap();
        assert_eq!((s.w, s.h), (58, 10));
        let h = head_bitmap();
        assert_eq!((h.w, h.h), (41, 5));
        assert_eq!(HEADER_W, h.w as i32 + 1);
        assert_eq!(FULL_W, s.w as i32 + 1);
    }

    #[test]
    fn sheen_runs_900_ms_every_10_s() {
        assert!(sheen_pos(100, false).is_some());
        assert!(sheen_pos(950, false).is_none());
        assert!(sheen_pos(10_100, false).is_some());
        assert!(sheen_pos(100, true).is_none());
    }
}
