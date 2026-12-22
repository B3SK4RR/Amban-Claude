//! A clipped drawing surface over a ratatui `Buffer`: `set`, `text`, `fill`, `dot` (braille), `cell2`/`half`
//! (two pixels per cell) and frames. Colours go through the palette, so every write is already in the
//! terminal's tier.
use super::glyphs::{is_braille, BRAILLE_BIT};
use super::palette::{FxPalette, Ink, Rgb};
use crate::tui::theme::{to_rgb, Token};
use crate::tui::caps::{ColorTier, GlyphTier};
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};

pub struct Canvas<'a> {
    pub buf: &'a mut Buffer,
    pub clip: Rect,
    pub pal: &'a FxPalette,
}

/// Frame glyph sets: corners then horizontal, vertical.
pub const LIGHT: [char; 6] = ['┌', '┐', '└', '┘', '─', '│'];
pub const HEAVY: [char; 6] = ['┏', '┓', '┗', '┛', '━', '┃'];
pub const DOUBLE: [char; 6] = ['╔', '╗', '╚', '╝', '═', '║'];
pub const ROUND: [char; 6] = ['╭', '╮', '╰', '╯', '─', '│'];

/// A box in absolute cells: (x, y, w, h).
pub type Bx = (i32, i32, i32, i32);

impl<'a> Canvas<'a> {
    pub fn new(buf: &'a mut Buffer, clip: Rect, pal: &'a FxPalette) -> Canvas<'a> {
        let clip = clip.intersection(buf.area);
        Canvas { buf, clip, pal }
    }

    pub fn w(&self) -> i32 {
        self.clip.width as i32
    }
    pub fn h(&self) -> i32 {
        self.clip.height as i32
    }
    pub fn x0(&self) -> i32 {
        self.clip.x as i32
    }
    pub fn y0(&self) -> i32 {
        self.clip.y as i32
    }

    fn inside(&self, x: i32, y: i32) -> bool {
        x >= self.clip.x as i32 && y >= self.clip.y as i32 && x < self.clip.right() as i32 && y < self.clip.bottom() as i32
    }

    /// The cell at absolute coordinates, if inside the clip.
    pub fn cell(&self, x: i32, y: i32) -> Option<&Cell> {
        if self.inside(x, y) {
            self.buf.cell((x as u16, y as u16))
        } else {
            None
        }
    }

    pub fn cell_mut(&mut self, x: i32, y: i32) -> Option<&mut Cell> {
        if self.inside(x, y) {
            self.buf.cell_mut((x as u16, y as u16))
        } else {
            None
        }
    }

    /// The first char of a cell (`' '` outside).
    pub fn ch(&self, x: i32, y: i32) -> char {
        self.cell(x, y).and_then(|c| c.symbol().chars().next()).unwrap_or(' ')
    }

    /// Write one cell. `None` leaves that part as it is; `mods` replaces the modifiers.
    pub fn set(&mut self, x: i32, y: i32, ch: Option<char>, fg: Option<Ink>, bg: Option<Ink>, mods: Option<Modifier>) {
        let pal = self.pal;
        if let Some(cell) = self.cell_mut(x, y) {
            if let Some(c) = ch {
                cell.set_char(c);
            }
            if let Some(f) = fg {
                cell.fg = pal.color(f);
            }
            if let Some(b) = bg {
                cell.bg = pal.color(b);
            }
            if let Some(m) = mods {
                cell.modifier = m;
            }
        }
    }

    /// A glyph in a colour, modifiers cleared.
    pub fn put(&mut self, x: i32, y: i32, ch: char, fg: Ink) {
        self.set(x, y, Some(ch), Some(fg), None, Some(Modifier::empty()));
    }

    pub fn text(&mut self, x: i32, y: i32, s: &str, fg: Option<Ink>, bg: Option<Ink>, mods: Modifier) -> i32 {
        let mut cx = x;
        for c in s.chars() {
            self.set(cx, y, Some(c), fg, bg, Some(mods));
            cx += 1;
        }
        cx
    }

    pub fn ctext(&mut self, cx: f32, y: i32, s: &str, fg: Option<Ink>, bg: Option<Ink>, mods: Modifier) -> i32 {
        let n = s.chars().count() as f32;
        self.text(js_round(cx - n / 2.0), y, s, fg, bg, mods)
    }

    pub fn rtext(&mut self, xr: i32, y: i32, s: &str, fg: Option<Ink>, bg: Option<Ink>, mods: Modifier) -> i32 {
        let n = s.chars().count() as i32;
        self.text(xr - n + 1, y, s, fg, bg, mods);
        xr - n + 1
    }

    pub fn fill(&mut self, (x, y, w, h): Bx, ch: char, fg: Option<Ink>, bg: Option<Ink>) {
        for j in 0..h {
            for i in 0..w {
                self.set(x + i, y + j, Some(ch), fg, bg, Some(Modifier::empty()));
            }
        }
    }

    /// Paint only the ground of a region.
    pub fn ground(&mut self, x: i32, y: i32, w: i32, h: i32, bg: Ink) {
        for j in 0..h {
            for i in 0..w {
                self.set(x + i, y + j, None, None, Some(bg), None);
            }
        }
    }

    /// A frame of `kind` glyphs, optionally filled.
    pub fn frame(&mut self, (x, y, w, h): Bx, kind: [char; 6], fg: Ink, fill: Option<Ink>) {
        if w < 2 || h < 2 {
            return;
        }
        if let Some(f) = fill {
            self.fill((x, y, w, h), ' ', None, Some(f));
        }
        let m = Some(Modifier::empty());
        self.set(x, y, Some(kind[0]), Some(fg), fill, m);
        self.set(x + w - 1, y, Some(kind[1]), Some(fg), fill, m);
        self.set(x, y + h - 1, Some(kind[2]), Some(fg), fill, m);
        self.set(x + w - 1, y + h - 1, Some(kind[3]), Some(fg), fill, m);
        for i in 1..w - 1 {
            self.set(x + i, y, Some(kind[4]), Some(fg), fill, m);
            self.set(x + i, y + h - 1, Some(kind[4]), Some(fg), fill, m);
        }
        for j in 1..h - 1 {
            self.set(x, y + j, Some(kind[5]), Some(fg), fill, m);
            self.set(x + w - 1, y + j, Some(kind[5]), Some(fg), fill, m);
        }
    }

    /// One braille dot at sub-cell resolution (2×4 dots per cell), ORed into the cell.
    pub fn dot(&mut self, px: f32, py: f32, fg: Ink) {
        let (px, py) = (px.floor() as i32, py.floor() as i32);
        let (cx, cy) = (px.div_euclid(2), py.div_euclid(4));
        let pal = self.pal;
        if let Some(cell) = self.cell_mut(cx, cy) {
            let cur = cell.symbol().chars().next().unwrap_or(' ');
            let base = if is_braille(cur) { cur as u32 - 0x2800 } else { 0 };
            let bit = BRAILLE_BIT[py.rem_euclid(4) as usize][px.rem_euclid(2) as usize] as u32;
            cell.set_char(char::from_u32(0x2800 + (base | bit)).unwrap_or(' '));
            cell.fg = pal.color(fg);
            cell.modifier = Modifier::empty();
        }
    }

    /// Two stacked half-cells in one cell, honest per tier.
    pub fn cell2(&mut self, x: i32, y: i32, top: Option<Ink>, bot: Option<Ink>) {
        if top.is_none() && bot.is_none() {
            return;
        }
        let none = Some(Modifier::empty());
        if self.pal.glyphs() == GlyphTier::C {
            let ch = match (top, bot) {
                (Some(_), Some(_)) => '#',
                (Some(_), None) => '"',
                _ => '_',
            };
            self.set(x, y, Some(ch), top.or(bot), None, none);
            return;
        }
        if self.pal.tier() == ColorTier::NoColor {
            let ch = match (top, bot) {
                (Some(_), Some(_)) => '█',
                (Some(_), None) => '▀',
                _ => '▄',
            };
            self.set(x, y, Some(ch), None, None, none);
            return;
        }
        match (top, bot) {
            (Some(t), Some(b)) => {
                if same_ink(self.pal, t, b) {
                    self.set(x, y, Some('█'), Some(t), None, none);
                } else {
                    self.set(x, y, Some('▀'), Some(t), Some(b), none);
                }
            }
            (Some(t), None) => self.set(x, y, Some('▀'), Some(t), None, none),
            (None, Some(b)) => self.set(x, y, Some('▄'), Some(b), None, none),
            (None, None) => {}
        }
    }

    /// Draw a `w`×`h` pixel image at two pixels per cell.
    pub fn half(&mut self, x: i32, y: i32, w: i32, h: i32, mut colour: impl FnMut(i32, i32) -> Option<Ink>) {
        for cy in 0..(h + 1) / 2 {
            for cx in 0..w {
                let py = cy * 2;
                let top = colour(cx, py);
                let bot = if py + 1 < h { colour(cx, py + 1) } else { None };
                self.cell2(x + cx, y + cy, top, bot);
            }
        }
    }

    /// The fg of a cell as RGB (the palette's `text` when the cell has none).
    pub fn fg_rgb(&self, x: i32, y: i32) -> Rgb {
        self.cell(x, y).and_then(|c| to_rgb(c.fg)).unwrap_or_else(|| self.pal.src(Token::Text))
    }

    /// The bg of a cell as RGB (the palette's `void` when the cell has none).
    pub fn bg_rgb(&self, x: i32, y: i32) -> Rgb {
        self.cell(x, y).and_then(|c| to_rgb(c.bg)).unwrap_or_else(|| self.pal.src(Token::Void))
    }

    /// Set a cell's fg/bg to raw colours (already in tier).
    pub fn set_colors(&mut self, x: i32, y: i32, fg: Option<Color>, bg: Option<Color>) {
        if let Some(cell) = self.cell_mut(x, y) {
            if let Some(f) = fg {
                cell.fg = f;
            }
            if let Some(b) = bg {
                cell.bg = b;
            }
        }
    }
}

fn same_ink(pal: &FxPalette, a: Ink, b: Ink) -> bool {
    pal.color(a) == pal.color(b)
}

/// JS `Math.round` (halves round up, also for negatives).
pub fn js_round(v: f32) -> i32 {
    (v + 0.5).floor() as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn braille_dots_or_together() {
        let pal = FxPalette::default();
        let mut buf = Buffer::empty(Rect::new(0, 0, 4, 2));
        let mut c = Canvas::new(&mut buf, Rect::new(0, 0, 4, 2), &pal);
        c.dot(0.0, 0.0, Ink::Tok(Token::Ember));
        c.dot(1.0, 3.0, Ink::Tok(Token::Ember));
        assert_eq!(c.ch(0, 0), char::from_u32(0x2800 | 0x01 | 0x80).unwrap());
        c.dot(-1.0, 0.0, Ink::Tok(Token::Ember)); // clipped
        c.dot(8.0, 0.0, Ink::Tok(Token::Ember)); // clipped
        assert_eq!(c.ch(3, 0), ' ');
    }

    #[test]
    fn half_cells_fold_two_pixels() {
        let pal = FxPalette::default();
        let mut buf = Buffer::empty(Rect::new(0, 0, 3, 1));
        let mut c = Canvas::new(&mut buf, Rect::new(0, 0, 3, 1), &pal);
        c.cell2(0, 0, Some(Ink::Tok(Token::Gold)), Some(Ink::Tok(Token::Gold)));
        c.cell2(1, 0, Some(Ink::Tok(Token::Gold)), Some(Ink::Tok(Token::Ion)));
        c.cell2(2, 0, None, Some(Ink::Tok(Token::Ion)));
        assert_eq!([c.ch(0, 0), c.ch(1, 0), c.ch(2, 0)], ['█', '▀', '▄']);
    }

    #[test]
    fn js_round_matches() {
        assert_eq!(js_round(2.5), 3);
        assert_eq!(js_round(-2.5), -2);
        assert_eq!(js_round(-2.6), -3);
    }
}
