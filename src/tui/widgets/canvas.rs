//! `Canvas`: cell-level drawing on a ratatui `Buffer` with a clip rectangle. Coordinates are signed, so a
//! widget can slide partly off its area (carousel, toasts) and is clipped strictly. Every write sets the
//! cell's modifiers exactly (never accumulates), keeps the background when the style has none, and maps
//! every character to one cell: zero-width characters are dropped and wide ones become `?`, so target text
//! can never break the grid.
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use unicode_width::UnicodeWidthChar;

/// A rectangle in signed cell coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Area {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Area {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Area {
        Area { x, y, w, h }
    }
    pub fn right(&self) -> i32 {
        self.x + self.w
    }
    pub fn bottom(&self) -> i32 {
        self.y + self.h
    }
    pub fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.x && y >= self.y && x < self.right() && y < self.bottom()
    }
    pub fn is_empty(&self) -> bool {
        self.w <= 0 || self.h <= 0
    }
    /// The area inside a one-cell frame.
    pub fn inner(&self) -> Area {
        Area::new(self.x + 1, self.y + 1, self.w - 2, self.h - 2)
    }
    pub fn intersect(&self, o: Area) -> Area {
        let x = self.x.max(o.x);
        let y = self.y.max(o.y);
        let r = self.right().min(o.right());
        let b = self.bottom().min(o.bottom());
        Area::new(x, y, (r - x).max(0), (b - y).max(0))
    }
    pub fn rect(&self) -> Rect {
        let x = self.x.clamp(0, u16::MAX as i32);
        let y = self.y.clamp(0, u16::MAX as i32);
        let w = (self.right().clamp(0, u16::MAX as i32) - x).max(0);
        let h = (self.bottom().clamp(0, u16::MAX as i32) - y).max(0);
        Rect::new(x as u16, y as u16, w as u16, h as u16)
    }
}

impl From<Rect> for Area {
    fn from(r: Rect) -> Area {
        Area::new(r.x as i32, r.y as i32, r.width as i32, r.height as i32)
    }
}

/// One character as one cell: controls and zero-width characters vanish, wide ones become `?`.
pub fn cell_char(c: char) -> Option<char> {
    if c.is_control() {
        return None;
    }
    match c.width() {
        Some(1) => Some(c),
        Some(0) | None => None,
        _ => Some('?'),
    }
}

/// The characters of `s` as they occupy cells (one per cell).
pub fn cells(s: &str) -> Vec<char> {
    s.chars().filter_map(cell_char).collect()
}

/// Width of `s` in cells, as `Canvas::text` draws it.
pub fn width(s: &str) -> i32 {
    s.chars().filter_map(cell_char).count() as i32
}

pub struct Canvas<'a> {
    buf: &'a mut Buffer,
    clip: Area,
}

impl<'a> Canvas<'a> {
    pub fn new(buf: &'a mut Buffer) -> Canvas<'a> {
        let clip = Area::from(buf.area);
        Canvas { buf, clip }
    }

    /// The buffer's full area.
    pub fn bounds(&self) -> Area {
        Area::from(self.buf.area)
    }

    pub fn clip(&self) -> Area {
        self.clip
    }

    /// Run `f` with drawing clipped to `area` (intersected with the current clip).
    pub fn clipped<R>(&mut self, area: Area, f: impl FnOnce(&mut Canvas) -> R) -> R {
        let saved = self.clip;
        self.clip = saved.intersect(area);
        let r = f(self);
        self.clip = saved;
        r
    }

    pub fn cell(&self, x: i32, y: i32) -> Option<&Cell> {
        if !self.clip.contains(x, y) {
            return None;
        }
        self.buf.cell((x as u16, y as u16))
    }

    pub fn cell_mut(&mut self, x: i32, y: i32) -> Option<&mut Cell> {
        if !self.clip.contains(x, y) {
            return None;
        }
        self.buf.cell_mut((x as u16, y as u16))
    }

    /// Write one cell: the symbol, fg/bg when the style has them, and exactly its modifiers.
    pub fn set(&mut self, x: i32, y: i32, ch: char, st: Style) {
        if let Some(cell) = self.cell_mut(x, y) {
            cell.set_char(ch);
            apply(cell, st);
        }
    }

    /// Restyle a cell without changing its symbol.
    pub fn style(&mut self, x: i32, y: i32, st: Style) {
        if let Some(cell) = self.cell_mut(x, y) {
            apply(cell, st);
        }
    }

    /// Text from `x`; returns the x after the last cell.
    pub fn text(&mut self, x: i32, y: i32, s: &str, st: Style) -> i32 {
        let mut cx = x;
        for c in s.chars().filter_map(cell_char) {
            self.set(cx, y, c, st);
            cx += 1;
        }
        cx
    }

    /// Text ending at `xr` (inclusive); returns its first x.
    pub fn rtext(&mut self, xr: i32, y: i32, s: &str, st: Style) -> i32 {
        let x = xr - width(s) + 1;
        self.text(x, y, s, st);
        x
    }

    /// Text centred on `cx`.
    pub fn ctext(&mut self, cx: i32, y: i32, s: &str, st: Style) -> i32 {
        let w = width(s);
        let x = cx - w / 2;
        self.text(x, y, s, st)
    }

    /// Text clipped to `w` cells (no ellipsis; see `marquee` for overflow).
    pub fn text_w(&mut self, x: i32, y: i32, w: i32, s: &str, st: Style) -> i32 {
        if w <= 0 {
            return x;
        }
        self.clipped(Area::new(x, y, w, 1), |cv| cv.text(x, y, s, st))
    }

    /// Reset cells to blanks with `st` (modifiers cleared unless `st` has some).
    pub fn fill(&mut self, a: Area, st: Style) {
        for y in a.y..a.bottom() {
            for x in a.x..a.right() {
                if let Some(cell) = self.cell_mut(x, y) {
                    cell.reset();
                    apply(cell, st);
                }
            }
        }
    }

    pub fn hline(&mut self, x: i32, y: i32, w: i32, ch: char, st: Style) {
        for i in 0..w.max(0) {
            self.set(x + i, y, ch, st);
        }
    }

    pub fn vline(&mut self, x: i32, y: i32, h: i32, ch: char, st: Style) {
        for j in 0..h.max(0) {
            self.set(x, y + j, ch, st);
        }
    }

    /// Two stacked half-cell pixels in one cell: `▀` with fg = top and bg = bottom,
    /// `█` when both match, `▄`/`▀` for one. A pixel is its colour plus a shade key; the glyph is
    /// chosen by the keys, so the cell shapes never depend on a theme's colour values. `mono` (no
    /// colour) draws the shapes only.
    pub fn half(&mut self, x: i32, y: i32, top: Option<(Color, u32)>, bot: Option<(Color, u32)>, mono: bool) {
        match (top, bot) {
            (None, None) => {}
            (Some(t), Some(b)) if mono || t.1 == b.1 => self.set(x, y, '█', fg_only(t.0, mono)),
            (Some(t), Some(b)) => self.set(x, y, '▀', Style::new().fg(t.0).bg(b.0)),
            (Some(t), None) => self.set(x, y, '▀', fg_only(t.0, mono)),
            (None, Some(b)) => self.set(x, y, '▄', fg_only(b.0, mono)),
        }
    }

    /// Mutable access to the underlying buffer (post passes: shadow, glyph finaliser).
    pub fn buffer(&mut self) -> &mut Buffer {
        self.buf
    }
}

fn fg_only(c: Color, mono: bool) -> Style {
    if mono {
        Style::new()
    } else {
        Style::new().fg(c)
    }
}

fn apply(cell: &mut Cell, st: Style) {
    if let Some(fg) = st.fg {
        cell.fg = fg;
    }
    if let Some(bg) = st.bg {
        cell.bg = bg;
    }
    cell.modifier = st.add_modifier - st.sub_modifier;
}

/// The modifiers a style sets (helper for tests and finalisers).
pub fn mods(st: Style) -> Modifier {
    st.add_modifier
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_are_clipped_and_wide_chars_take_one_cell() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 8, 2));
        let mut cv = Canvas::new(&mut buf);
        let end = cv.clipped(Area::new(2, 0, 3, 1), |cv| cv.text(1, 0, "ab界cdef", Style::new()));
        assert_eq!(end, 8);
        cv.text(-2, 1, "xyzw", Style::new().add_modifier(Modifier::BOLD));
        let row0: String = (0..8).map(|x| buf[(x, 0)].symbol().to_string()).collect();
        assert_eq!(row0, "  b?c   ");
        assert_eq!(buf[(0, 1)].symbol(), "z");
        assert_eq!(buf[(0, 1)].modifier, Modifier::BOLD);
    }

    #[test]
    fn modifiers_are_replaced_not_accumulated() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 2, 1));
        let mut cv = Canvas::new(&mut buf);
        cv.set(0, 0, 'a', Style::new().add_modifier(Modifier::BOLD | Modifier::REVERSED));
        cv.set(0, 0, 'b', Style::new());
        assert_eq!(buf[(0, 0)].modifier, Modifier::empty());
    }
}
