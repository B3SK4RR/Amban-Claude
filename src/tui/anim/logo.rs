//! The Bevelled slab logotype, copied from the baseline bitmap assets (`assets/Logotype/*.bitmap.txt`),
//! with its bevel light, sheen and the header's two flat tones. Pure functions of (light angle, sheen
//! position).
use super::canvas::Canvas;
use super::palette::{FxPalette, Ink, STEEL};
use crate::tui::theme::Token;

/// A one-bit image: `#` set.
#[derive(Clone, Copy, Debug)]
pub struct Bitmap {
    pub rows: &'static [&'static str],
}

impl Bitmap {
    pub fn w(&self) -> i32 {
        self.rows[0].len() as i32
    }
    pub fn h(&self) -> i32 {
        self.rows.len() as i32
    }
    pub fn at(&self, x: i32, y: i32) -> bool {
        x >= 0 && y >= 0 && y < self.h() && x < self.w() && self.rows[y as usize].as_bytes()[x as usize] == b'#'
    }
}

/// Full size, 58×10 pixels (6 cell rows with the drop): splash and about.
pub const SLAB: Bitmap = Bitmap {
    rows: &[
        "#######   ########   #######  ##    ##   ######   ####### ",
        "########  ########  ########  ##   ##   ########  ########",
        "##    ##  ##        ##        ##  ##    ##    ##  ##    ##",
        "##    ##  ##        ##        ## ##     ##    ##  ##    ##",
        "#######   ######    #######   #####     ##    ##  ########",
        "#######   ######     #######  #####     ########  ####### ",
        "##    ##  ##              ##  ## ##     ########  ##  ##  ",
        "##    ##  ##              ##  ##  ##    ##    ##  ##   ## ",
        "########  ########  ########  ##   ##   ##    ##  ##    ##",
        "#######   ########  #######   ##    ##  ##    ##  ##    ##",
    ],
};

/// Header size, 41×5 pixels (3 cell rows with the one-pixel drop).
pub const HEADER: Bitmap = Bitmap {
    rows: &[
        "#####  ######  ##### ##  ##  ####  ##### ",
        "##  ## ##     ##     ## ##  ##  ## ##  ##",
        "#####  #####   ####  ####   ###### ##### ",
        "##  ## ##         ## ## ##  ##  ## ## ## ",
        "#####  ###### #####  ##  ## ##  ## ##  ##",
    ],
};

/// The light at -135° (top left), in radians: the fixed angle, also used in calm.
pub const LIGHT_TOP_LEFT: f32 = -2.35;

/// Bevel light for the slab: a top-to-bottom steel gradient plus lit and shadowed edges. `ang` points from
/// the surface toward the light, screen y down.
pub fn slab_shade(bm: &Bitmap, px: i32, py: i32, ang: f32) -> f32 {
    let (lx, ly) = (ang.cos(), ang.sin());
    let mut v = 0.9 - 0.4 * (py as f32 / (bm.h() - 1) as f32);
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
    v
}

/// The sheen band `I = exp(-(x + 0.9·y - pos)²/w²)`.
pub fn sheen_i(px: f32, py: f32, pos: f32, w: f32) -> f32 {
    let d = px + py * 0.9 - pos;
    (-(d * d) / (w * w)).exp()
}

/// The bevel light's angle on its 20 s loop; fixed at -135° in calm.
pub fn bevel_angle(t_ms: f32, calm: bool) -> f32 {
    if calm {
        LIGHT_TOP_LEFT
    } else {
        LIGHT_TOP_LEFT + (t_ms / 20_000.0 * std::f32::consts::TAU).sin() * 1.6
    }
}

/// Steel colour of a slab pixel at shade `v`, with a sheen of intensity `i` and the faint warm
/// rim `rim` trailing it. Poor tiers pick steel tokens by threshold.
pub fn steel_ink(pal: &FxPalette, v: f32, i: f32, rim: f32) -> Ink {
    if !pal.rich() {
        return Ink::Tok(if i > 0.6 || v > 0.82 {
            Token::Beskar5
        } else if v > 0.5 {
            Token::Beskar4
        } else {
            Token::Beskar3
        });
    }
    let base = pal.ink_rgb(pal.ramp(&STEEL, v));
    if i <= 0.0 {
        return Ink::rgb(base);
    }
    let c1 = pal.toward(base, Token::Beskar5, i * 0.95);
    Ink::rgb(pal.toward(c1, Token::EmberHot, rim * 0.25))
}

/// Draw the full Bevelled slab at (x0, y0) with the light at `ang` and an optional sheen band position.
/// Returns the size in cells.
pub fn draw_slab(c: &mut Canvas, x0: i32, y0: i32, ang: f32, sheen: Option<f32>) -> (i32, i32) {
    let bm = SLAB;
    let rich = c.pal.rich();
    let drop = if rich { None } else { Some(Ink::Tok(Token::Beskar2)) };
    let drop_rgb = c.pal.mix(Token::Beskar1, Token::Beskar2, 0.35);
    let mut inks: Vec<Option<Ink>> = Vec::with_capacity(((bm.w() + 1) * (bm.h() + 1)) as usize);
    for py in 0..bm.h() + 1 {
        for px in 0..bm.w() + 1 {
            let ink = if bm.at(px, py) {
                let v = slab_shade(&bm, px, py, ang);
                let (i, rim) = sheen
                    .map(|pos| (sheen_i(px as f32, py as f32, pos, 5.0), sheen_i(px as f32, py as f32, pos - 7.0, 3.0)))
                    .unwrap_or((0.0, 0.0));
                Some(steel_ink(c.pal, v, i, rim))
            } else if bm.at(px - 1, py - 1) {
                Some(drop.unwrap_or(drop_rgb))
            } else {
                None
            };
            inks.push(ink);
        }
    }
    let w = bm.w() + 1;
    c.half(x0, y0, w, bm.h() + 1, |px, py| inks[(py * w + px) as usize]);
    (w, (bm.h() + 2) / 2)
}

/// Draw the header logotype: face `beskar-5`, drop `beskar-3`; a sheen band turns face pixels with
/// `I > 0.5` to `text`. Returns the size in cells.
pub fn draw_header(c: &mut Canvas, x0: i32, y0: i32, sheen: Option<f32>) -> (i32, i32) {
    let bm = HEADER;
    c.half(x0, y0, bm.w() + 1, bm.h() + 1, |px, py| {
        if bm.at(px, py) {
            if let Some(pos) = sheen {
                if sheen_i(px as f32, py as f32, pos, 2.2) > 0.5 {
                    return Some(Ink::Tok(Token::Text));
                }
            }
            return Some(Ink::Tok(Token::Beskar5));
        }
        if bm.at(px - 1, py - 1) {
            return Some(Ink::Tok(Token::Beskar3));
        }
        None
    });
    (bm.w() + 1, 3)
}

/// The header logotype's idle sheen: every 10 s a 900 ms band crosses the face.
pub fn header_idle_sheen(t_ms: f32, calm: bool) -> Option<f32> {
    if calm {
        return None;
    }
    let u = t_ms.rem_euclid(10_000.0);
    (u < 900.0).then(|| u / 900.0 * (HEADER.w() as f32 + 10.0) - 5.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;

    #[test]
    fn bitmaps_have_their_sizes() {
        assert_eq!((SLAB.w(), SLAB.h()), (58, 10));
        assert_eq!((HEADER.w(), HEADER.h()), (41, 5));
        assert!(SLAB.rows.iter().all(|r| r.len() == 58));
        assert!(HEADER.rows.iter().all(|r| r.len() == 41));
    }

    #[test]
    fn top_left_light_brightens_top_edges() {
        // pixel (0,0) of B has open top and left edges: lit by a top-left light
        let lit = slab_shade(&SLAB, 0, 0, LIGHT_TOP_LEFT);
        let dark = slab_shade(&SLAB, 0, 0, LIGHT_TOP_LEFT + std::f32::consts::PI);
        assert!(lit > 0.9 && dark < lit, "{lit} {dark}");
    }

    #[test]
    fn header_draws_three_rows() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 44, 3);
        let mut buf = Buffer::empty(area);
        let mut c = Canvas::new(&mut buf, area, &pal);
        assert_eq!(draw_header(&mut c, 0, 0, None), (42, 3));
        assert_eq!(c.ch(0, 0), '█');
        let got: String = (0..42).map(|x| c.ch(x, 2)).collect();
        assert!(got.contains('▀'), "{got}");
    }

    #[test]
    fn idle_sheen_every_ten_seconds() {
        assert!(header_idle_sheen(100.0, false).is_some());
        assert!(header_idle_sheen(5_000.0, false).is_none());
        assert!(header_idle_sheen(10_100.0, false).is_some());
        assert!(header_idle_sheen(100.0, true).is_none());
    }
}
