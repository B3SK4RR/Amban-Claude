//! A cell canvas in token space. The graph draws with palette tokens (or a mix of two), never raw colours;
//! `resolve` paints into a ratatui `Buffer` through `Theme::paint` and `Theme::mix`, so the theme stays the
//! only source of colour. `finish` is the same final pass in token space, which the snapshot tests record:
//! it does not change when the theme tables do.
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};
use unicode_width::UnicodeWidthChar;

use super::super::caps::{ColorTier, GlyphTier};
use super::super::theme::{Theme, Token};

/// A colour in token space: one token, or token `a` mixed toward `b` by `v/255`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ink {
    Tok(Token),
    Mix(Token, Token, u8),
}

impl Ink {
    /// The nearer of the two tokens (the 16 and no-colour tiers never mix colours).
    pub(crate) fn nearer(self) -> Ink {
        match self {
            Ink::Mix(a, b, v) => Ink::Tok(if v < 128 { a } else { b }),
            t => t,
        }
    }
    fn token(self) -> Option<Token> {
        match self {
            Ink::Tok(t) => Some(t),
            Ink::Mix(..) => None,
        }
    }
}

/// `a` mixed toward `b` by `v` (clamped to 0..1); the endpoints collapse to plain tokens.
pub(crate) fn mix(a: Token, b: Token, v: f64) -> Ink {
    let q = (v.clamp(0.0, 1.0) * 255.0).round() as u8;
    match q {
        0 => Ink::Tok(a),
        255 => Ink::Tok(b),
        _ => Ink::Mix(a, b, q),
    }
}

pub(crate) const fn tok(t: Token) -> Option<Ink> {
    Some(Ink::Tok(t))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CCell {
    pub ch: char,
    pub fg: Option<Ink>,
    pub bg: Option<Ink>,
    pub mods: Modifier,
}

impl Default for CCell {
    fn default() -> Self {
        CCell { ch: ' ', fg: None, bg: None, mods: Modifier::empty() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BoxKind {
    Round,
    Heavy,
}

impl BoxKind {
    fn glyphs(self) -> [char; 6] {
        match self {
            BoxKind::Round => ['╭', '╮', '╰', '╯', '─', '│'],
            BoxKind::Heavy => ['┏', '┓', '┗', '┛', '━', '┃'],
        }
    }
}

/// The canvas. Coordinates are `i32`, local to the render area; anything outside the canvas or the
/// clip rectangle is dropped, so callers never need to bounds-check.
#[derive(Clone, Debug, Default)]
pub(crate) struct Canvas {
    pub w: i32,
    pub h: i32,
    cells: Vec<CCell>,
    /// x0, y0, x1, y1 (exclusive)
    clip: Option<(i32, i32, i32, i32)>,
}

impl Canvas {
    /// Resize (reusing the allocation) and paint every cell blank on `bg`.
    pub fn reset(&mut self, w: u16, h: u16, bg: Ink) {
        self.w = i32::from(w);
        self.h = i32::from(h);
        self.clip = None;
        self.cells.clear();
        self.cells.resize(usize::from(w) * usize::from(h), CCell { bg: Some(bg), ..CCell::default() });
    }

    pub fn set_clip(&mut self, clip: Option<(i32, i32, i32, i32)>) {
        self.clip = clip;
    }

    fn index(&self, x: i32, y: i32) -> Option<usize> {
        if x < 0 || y < 0 || x >= self.w || y >= self.h {
            return None;
        }
        if let Some((x0, y0, x1, y1)) = self.clip {
            if x < x0 || y < y0 || x >= x1 || y >= y1 {
                return None;
            }
        }
        Some((y * self.w + x) as usize)
    }

    pub fn get(&self, x: i32, y: i32) -> Option<&CCell> {
        if x < 0 || y < 0 || x >= self.w || y >= self.h {
            return None;
        }
        self.cells.get((y * self.w + x) as usize)
    }

    /// Set a cell; `None` keeps the current value.
    pub fn set(&mut self, x: i32, y: i32, ch: Option<char>, fg: Option<Ink>, bg: Option<Ink>, mods: Option<Modifier>) {
        let Some(i) = self.index(x, y) else { return };
        let c = &mut self.cells[i];
        if let Some(ch) = ch {
            c.ch = ch;
        }
        if fg.is_some() {
            c.fg = fg;
        }
        if bg.is_some() {
            c.bg = bg;
        }
        if let Some(m) = mods {
            c.mods = m;
        }
    }

    /// Set a light line glyph, merged with a line glyph already in the cell, so edges that share
    /// a trunk meet in `├ ┤ ┬ ┴ ┼` instead of overwriting each other's corners. Anything else
    /// (heavy flow segments, arrows, dots, text) is simply replaced.
    pub fn line(&mut self, x: i32, y: i32, ch: char, fg: Ink, mods: Modifier) {
        let Some(i) = self.index(x, y) else { return };
        let merged = match (line_mask(self.cells[i].ch), line_mask(ch)) {
            (Some(old), Some(new)) if old | new != new => mask_glyph(old | new),
            _ => ch,
        };
        self.set(x, y, Some(merged), Some(fg), None, Some(mods));
    }

    /// Draw `s` from `x`, clipped strictly to the canvas and the clip rectangle; returns the x
    /// after the text. Zero-width and control characters are dropped; a wide character takes two
    /// cells (the second blank), or none if both do not fit.
    pub fn text(&mut self, x: i32, y: i32, s: &str, fg: Option<Ink>, bg: Option<Ink>, mods: Modifier) -> i32 {
        let mut cx = x;
        for ch in s.chars() {
            let w = ch.width().unwrap_or(0) as i32;
            if w == 0 {
                continue;
            }
            if w == 1 {
                self.set(cx, y, Some(ch), fg, bg, Some(mods));
            } else if self.index(cx, y).is_some() && self.index(cx + 1, y).is_some() {
                self.set(cx, y, Some(ch), fg, bg, Some(mods));
                self.set(cx + 1, y, Some(' '), fg, bg, Some(mods));
            }
            cx += w;
        }
        cx
    }

    /// Fill a rectangle with blanks on `bg`.
    pub fn fill(&mut self, x: i32, y: i32, w: i32, h: i32, bg: Ink) {
        for yy in y..y + h {
            for xx in x..x + w {
                self.set(xx, yy, Some(' '), None, Some(bg), Some(Modifier::empty()));
            }
        }
    }

    pub fn hline(&mut self, x: i32, y: i32, w: i32, ch: char, fg: Ink) {
        for xx in x..x + w {
            self.set(xx, y, Some(ch), Some(fg), None, Some(Modifier::empty()));
        }
    }

    #[allow(clippy::too_many_arguments)] // mirrors the baseline's `box(x, y, w, h, o)`
    pub fn frame(&mut self, x: i32, y: i32, w: i32, h: i32, kind: BoxKind, fg: Ink, fill: Option<Ink>) {
        if w < 2 || h < 2 {
            return;
        }
        if let Some(f) = fill {
            self.fill(x, y, w, h, f);
        }
        let k = kind.glyphs();
        let e = Some(Modifier::empty());
        self.set(x, y, Some(k[0]), Some(fg), None, e);
        self.set(x + w - 1, y, Some(k[1]), Some(fg), None, e);
        self.set(x, y + h - 1, Some(k[2]), Some(fg), None, e);
        self.set(x + w - 1, y + h - 1, Some(k[3]), Some(fg), None, e);
        for i in 1..w - 1 {
            self.set(x + i, y, Some(k[4]), Some(fg), None, e);
            self.set(x + i, y + h - 1, Some(k[4]), Some(fg), None, e);
        }
        for j in 1..h - 1 {
            self.set(x, y + j, Some(k[5]), Some(fg), None, e);
            self.set(x + w - 1, y + j, Some(k[5]), Some(fg), None, e);
        }
    }

    /// One braille dot at dot resolution (2×4 per cell), merged with the braille already in the cell.
    pub fn dot(&mut self, px: f64, py: f64, fg: Ink) {
        const BIT: [[u32; 2]; 4] = [[0x01, 0x08], [0x02, 0x10], [0x04, 0x20], [0x40, 0x80]];
        let (px, py) = (px.floor() as i64, py.floor() as i64);
        let (cx, cy) = (px.div_euclid(2), py.div_euclid(4));
        if cx > i64::from(i32::MAX) || cy > i64::from(i32::MAX) || cx < 0 || cy < 0 {
            return;
        }
        let Some(i) = self.index(cx as i32, cy as i32) else { return };
        let cur = self.cells[i].ch as u32;
        let base = if (0x2800..=0x28ff).contains(&cur) { cur - 0x2800 } else { 0 };
        let bit = BIT[py.rem_euclid(4) as usize][px.rem_euclid(2) as usize];
        self.cells[i].ch = char::from_u32(0x2800 + (base | bit)).unwrap_or(' ');
        self.cells[i].fg = Some(fg);
        self.cells[i].mods = Modifier::empty();
    }

    /// The final pass of one cell in token space, as `Theme::paint` applies it; snapshots record
    /// its result.
    #[cfg(test)]
    pub fn finish(cell: CCell, tier: ColorTier, calm: bool, glyphs: GlyphTier) -> CCell {
        let mut c = cell;
        if tier < ColorTier::Ansi256 {
            c.fg = c.fg.map(Ink::nearer);
            c.bg = c.bg.map(Ink::nearer);
        }
        if calm {
            if let Some(Ink::Tok(t)) = c.fg {
                c.fg = Some(Ink::Tok(calm_high_contrast(t)));
            }
        }
        let fg = c.fg.and_then(Ink::token);
        let bg = c.bg.and_then(Ink::token);
        match tier {
            ColorTier::NoColor => {
                if bg.is_some_and(fill_reverses) {
                    c.mods |= Modifier::REVERSED;
                }
                if fg.is_some_and(emphasis_bold) {
                    c.mods |= Modifier::BOLD;
                }
                c.mods -= Modifier::DIM;
                c.fg = None;
                c.bg = None;
            }
            ColorTier::Ansi16 => {
                if matches!(fg, Some(Token::Gold | Token::Alarm)) {
                    c.mods |= Modifier::BOLD;
                }
                if bg == Some(Token::VoidSelect) {
                    c.fg = tok(Token::OnAccent);
                    c.mods |= Modifier::BOLD;
                }
                c.mods -= Modifier::DIM;
            }
            ColorTier::Ansi256 | ColorTier::TrueColor => {}
        }
        c.ch = glyphs.map_char(c.ch);
        c
    }

    /// Paint the canvas into `buf` at `area` through the theme: tokens via `Theme::paint` (calm
    /// swaps, 16-colour bold and select bar, no-colour reverse and bold), mixes via `Theme::mix`
    /// (16 and no colour never mix: the nearer token is painted). Cells outside `buf` are skipped.
    pub fn resolve(&self, area: Rect, buf: &mut Buffer, theme: &Theme, glyphs: GlyphTier) {
        let rich = theme.tier() >= ColorTier::Ansi256;
        let mut tmp = [0u8; 4];
        for y in 0..self.h {
            for x in 0..self.w {
                let c = self.cells[(y * self.w + x) as usize];
                let (fg, bg) = if rich { (c.fg, c.bg) } else { (c.fg.map(Ink::nearer), c.bg.map(Ink::nearer)) };
                let style = theme.paint(fg.and_then(Ink::token), bg.and_then(Ink::token), c.mods);
                let paint = |ink: Option<Ink>, painted: Option<Color>| match ink {
                    Some(Ink::Mix(a, b, v)) => theme.mix(a, b, f32::from(v) / 255.0),
                    _ => painted.unwrap_or(Color::Reset),
                };
                let (Ok(bx), Ok(by)) = (u16::try_from(i32::from(area.x) + x), u16::try_from(i32::from(area.y) + y)) else { continue };
                if let Some(cell) = buf.cell_mut((bx, by)) {
                    cell.set_symbol(glyphs.map_char(c.ch).encode_utf8(&mut tmp));
                    cell.fg = paint(fg, style.fg);
                    cell.bg = paint(bg, style.bg);
                    cell.modifier = style.add_modifier;
                }
            }
        }
    }

    /// The canvas after the final pass, as text grids for snapshot tests: the characters, then
    /// foreground, background and modifier codes per cell (legend on top).
    #[cfg(test)]
    pub fn dump(&self, tier: ColorTier, calm: bool, glyphs: GlyphTier) -> String {
        let mut rows = [String::new(), String::new(), String::new(), String::new()];
        for y in 0..self.h {
            for x in 0..self.w {
                let c = Canvas::finish(self.cells[(y * self.w + x) as usize], tier, calm, glyphs);
                rows[0].push(c.ch);
                rows[1].push(ink_code(c.fg));
                rows[2].push(ink_code(c.bg));
                rows[3].push(mods_code(c.mods));
            }
            for r in rows.iter_mut() {
                r.push('\n');
            }
        }
        let legend = "legend: .=void ,=void-raised :=void-hover ;=void-select 1-5=beskar-1..5 T=text t=text-dim \
                      s=signal S=signal-hi i=ion e=ember F=focus q=signal-deep I=ion-deep E=ember-deep h=ember-hot \
                      Y=gold y=gold-deep k=on-accent A=alarm a=alarm-deep ~=mix | mods b=bold r=reversed R=both";
        format!("{legend}\n--- text\n{}--- fg\n{}--- bg\n{}--- mods\n{}", rows[0], rows[1], rows[2], rows[3])
    }
}

const UP: u8 = 1;
const DOWN: u8 = 2;
const LEFT: u8 = 4;
const RIGHT: u8 = 8;

/// The directions a light line glyph connects.
fn line_mask(c: char) -> Option<u8> {
    Some(match c {
        '─' | '╌' => LEFT | RIGHT,
        '│' | '╎' => UP | DOWN,
        '╭' => DOWN | RIGHT,
        '╮' => DOWN | LEFT,
        '╰' => UP | RIGHT,
        '╯' => UP | LEFT,
        '├' => UP | DOWN | RIGHT,
        '┤' => UP | DOWN | LEFT,
        '┬' => DOWN | LEFT | RIGHT,
        '┴' => UP | LEFT | RIGHT,
        '┼' => UP | DOWN | LEFT | RIGHT,
        _ => return None,
    })
}

fn mask_glyph(m: u8) -> char {
    match m {
        x if x == DOWN | RIGHT => '╭',
        x if x == DOWN | LEFT => '╮',
        x if x == UP | RIGHT => '╰',
        x if x == UP | LEFT => '╯',
        x if x == UP | DOWN | RIGHT => '├',
        x if x == UP | DOWN | LEFT => '┤',
        x if x == DOWN | LEFT | RIGHT => '┬',
        x if x == UP | LEFT | RIGHT => '┴',
        x if x == UP | DOWN | LEFT | RIGHT => '┼',
        x if x & (LEFT | RIGHT) != 0 && x & (UP | DOWN) == 0 => '─',
        _ => '│',
    }
}

#[cfg(test)]
/// `--calm` raises contrast.
fn calm_high_contrast(t: Token) -> Token {
    match t {
        Token::TextDim => Token::Text,
        Token::Beskar3 => Token::Beskar4,
        Token::Beskar2 => Token::Beskar3,
        t => t,
    }
}

#[cfg(test)]
/// No colour: these fills become reverse video.
fn fill_reverses(t: Token) -> bool {
    use Token::*;
    matches!(t, Gold | Ember | Orange | Signal | Green | SignalHi | GreenLight | Alarm | Beskar4 | Beskar5 | Text | VoidSelect | EmberHot | Ion | Blue | Focus)
}

#[cfg(test)]
/// No colour: these foregrounds become bold.
fn emphasis_bold(t: Token) -> bool {
    use Token::*;
    matches!(t, Gold | Alarm | SignalHi | GreenLight | EmberHot | Beskar5)
}

#[cfg(test)]
fn ink_code(ink: Option<Ink>) -> char {
    use Token::*;
    match ink {
        None => ' ',
        Some(Ink::Mix(..)) => '~',
        Some(Ink::Tok(t)) => match t {
            Void => '.',
            VoidRaised => ',',
            VoidHover => ':',
            VoidSelect => ';',
            Beskar1 => '1',
            Beskar2 => '2',
            Beskar3 => '3',
            Beskar4 => '4',
            Beskar5 => '5',
            Text => 'T',
            TextDim => 't',
            Green => 'g',
            GreenLight => 'G',
            Blue => 'b',
            Orange => 'o',
            Signal => 's',
            SignalHi => 'S',
            Ion => 'i',
            Ember => 'e',
            Focus => 'F',
            SignalDeep => 'q',
            IonDeep => 'I',
            EmberDeep => 'E',
            EmberHot => 'h',
            Gold => 'Y',
            GoldDeep => 'y',
            OnAccent => 'k',
            Alarm => 'A',
            AlarmDeep => 'a',
        },
    }
}

#[cfg(test)]
fn mods_code(m: Modifier) -> char {
    match (m.contains(Modifier::BOLD), m.contains(Modifier::REVERSED)) {
        (true, true) => 'R',
        (true, false) => 'b',
        (false, true) => 'r',
        (false, false) => ' ',
    }
}

/// Display width of `s` in cells (zero-width and control characters count 0).
pub(crate) fn width(s: &str) -> i32 {
    s.chars().map(|c| c.width().unwrap_or(0) as i32).sum()
}

/// The part of `s` that falls inside cells `off .. off + w` (a wide character straddling either
/// edge is dropped).
pub(crate) fn slice_cells(s: &str, off: i32, w: i32) -> String {
    let mut out = String::new();
    let mut x = 0;
    for ch in s.chars() {
        let cw = ch.width().unwrap_or(0) as i32;
        if cw == 0 {
            continue;
        }
        if x >= off && x + cw <= off + w {
            out.push(ch);
        }
        x += cw;
        if x >= off + w {
            break;
        }
    }
    out
}

/// FNV-1a, for marquee and spinner phases.
pub(crate) fn str_hash(s: &str) -> u32 {
    let mut h: u32 = 2_166_136_261;
    for b in s.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(16_777_619);
    }
    h
}

/// Marquee cell: text wider than `w` glides ping-pong inside its cell; calm shows an
/// ellipsis. Returns the visible text, at most `w` cells wide.
pub(crate) fn marquee(s: &str, w: i32, t_ms: u64, calm: bool, focus: bool, key: &str) -> String {
    if w <= 0 {
        return String::new();
    }
    let over = width(s) - w;
    if over <= 0 {
        return s.to_string();
    }
    if calm {
        return slice_cells(s, 0, w - 1) + "…";
    }
    let (rest, speed) = if focus { (600.0, 16.0) } else { (1500.0, 9.0) };
    let glide = f64::from(over) / speed * 1000.0;
    let period = 2.0 * (rest + glide);
    let ph = f64::from(str_hash(key)) % period.round().max(1.0);
    let u = (t_ms as f64 + ph) % period;
    let off = if u < rest {
        0.0
    } else if u < rest + glide {
        (u - rest) / glide * f64::from(over)
    } else if u < 2.0 * rest + glide {
        f64::from(over)
    } else {
        f64::from(over) * (1.0 - (u - 2.0 * rest - glide) / glide)
    };
    let off = (off.round() as i32).clamp(0, over);
    slice_cells(s, off, w)
}
