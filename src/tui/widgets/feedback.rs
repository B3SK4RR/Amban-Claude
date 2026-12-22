//! Feedback: toasts and their stack, steppers, empty states, big numerals, braille sparklines and
//! the progress track.
use super::canvas::{width, Area, Canvas};
use super::logo::{halves, Px};
use super::marquee;
use super::paint::Paint;
use super::spinner::{self, SpinKind};
use crate::tui::theme::Token;
use ratatui::style::Modifier;

/// Toast kinds: the bar colour and the glyph.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ToastKind {
    Ok,
    Info,
    Warn,
    Error,
    Bounty,
}

impl ToastKind {
    pub fn token(self) -> Token {
        match self {
            ToastKind::Ok => Token::SignalHi,
            ToastKind::Info => Token::Ion,
            ToastKind::Warn => Token::Ember,
            ToastKind::Error => Token::Alarm,
            ToastKind::Bounty => Token::Gold,
        }
    }
    pub fn glyph(self) -> char {
        match self {
            ToastKind::Ok => '✓',
            ToastKind::Info => 'i',
            ToastKind::Warn => '!',
            ToastKind::Error => '✗',
            ToastKind::Bounty => '◆',
        }
    }
}

/// An alert: 2 rows on `void-raised`, a `▌` bar in the kind colour, the glyph, the TITLE bold, the
/// body (marquee) and a key on the right.
#[allow(clippy::too_many_arguments)]
pub fn toast(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, kind: ToastKind, title: &str, body: &str, key: &str) {
    let col = kind.token();
    cv.fill(Area::new(x, y, w, 2), p.bg(Token::VoidRaised));
    let on = |t: Token| p.on(t, Token::VoidRaised);
    cv.vline(x, y, 2, '▌', on(col));
    cv.set(x + 2, y, kind.glyph(), on(col).add_modifier(Modifier::BOLD));
    cv.text_w(x + 4, y, w - 5, title, on(col).add_modifier(Modifier::BOLD));
    let kw = if key.is_empty() { 0 } else { width(key) + 2 };
    marquee::draw(cv, p, x + 4, y + 1, w - 6 - kw, body, on(Token::Text), false);
    if !key.is_empty() {
        cv.rtext(x + w - 2, y + 1, key, on(Token::Beskar4));
    }
}

/// One toast to stack.
#[derive(Clone, Debug, PartialEq)]
pub struct ToastView<'a> {
    pub kind: ToastKind,
    pub title: &'a str,
    pub body: &'a str,
    pub key: &'a str,
    /// ms since it arrived (slides in over 180 ms)
    pub age: u64,
}

/// The toast stack: bottom right of `a`, newest on top, 3 deep (the ones behind show as `▔` edges),
/// `+N more · n opens` when there are more. `toasts` is newest first.
pub fn stack(cv: &mut Canvas, p: &Paint, a: Area, toasts: &[ToastView]) -> Option<Area> {
    let n = toasts.len();
    if n == 0 || a.w < 24 || a.h < 4 {
        return None;
    }
    let w = 52.min(a.w - 4);
    let x = a.right() - w - 2;
    let y = a.bottom() - 3;
    for k in (1..n.min(3)).rev() {
        let k = k as i32;
        cv.fill(Area::new(x + k * 2, y - k, w - k * 4, 1), Default::default());
        cv.hline(x + k * 2, y - k, w - k * 4, '▔', p.fg(Token::Beskar2));
    }
    let top = &toasts[0];
    let slide = if p.calm() { 1.0 } else { (top.age as f32 / 180.0).clamp(0.0, 1.0) };
    let tx = x + ((1.0 - slide) * 20.0).round() as i32;
    cv.clipped(a, |cv| toast(cv, p, tx, y, w, top.kind, top.title, top.body, top.key));
    if n > 3 {
        cv.rtext(a.right() - 3, y + 2, &format!("+{} more · n opens", n - 3), p.fg(Token::TextDim));
    }
    Some(Area::new(x, y - 2, w, 4))
}

/// A stepper: done `✓` in `signal-hi`, the current step's spinner in `ember`, to-do `·`; the
/// connectors are `━` in `signal` once passed. Returns the x after it.
pub fn stepper(cv: &mut Canvas, p: &Paint, x: i32, y: i32, steps: &[&str], current: usize, done_all: bool) -> i32 {
    let mut cx = x;
    for (i, s) in steps.iter().enumerate() {
        let done = done_all || i < current;
        let on = !done_all && i == current;
        let (g, gt) = if done {
            ('✓', Token::SignalHi)
        } else if on {
            (spinner::glyph(SpinKind::Probe, p.glyphs, p.t, 0, p.calm()), Token::Ember)
        } else {
            ('·', Token::Beskar3)
        };
        cv.set(cx, y, g, p.bold(gt));
        let st = if done || on { p.fg(Token::Text) } else { p.fg(Token::TextDim) };
        cx = cv.text(cx + 2, y, s, if on { st.add_modifier(Modifier::BOLD) } else { st }) + 1;
        if i + 1 < steps.len() {
            cv.hline(cx, y, 5, if done { '━' } else { '─' }, p.fg(if done { Token::Signal } else { Token::Beskar2 }));
            cx += 6;
        }
    }
    cx
}

/// An empty state: an optional glyph, one bold line and one dim line, centred in `a`.
pub fn empty_state(cv: &mut Canvas, p: &Paint, a: Area, glyph: Option<(char, Token)>, bold: &str, dim: &str, ground: Token) {
    let cx = a.x + a.w / 2;
    let mut y = a.y + (a.h - if glyph.is_some() { 3 } else { 2 }) / 2;
    if let Some((g, t)) = glyph {
        cv.ctext(cx, y, &g.to_string(), p.on(t, ground).add_modifier(Modifier::BOLD));
        y += 1;
    }
    let pad = width(bold).max(width(dim)) + 2;
    cv.fill(Area::new(cx - pad / 2 - 1, y, pad + 2, 2), p.bg(ground));
    cv.ctext(cx, y, bold, p.on(Token::Text, ground).add_modifier(Modifier::BOLD));
    cv.ctext(cx, y + 1, dim, p.on(Token::TextDim, ground));
}

const DIGITS: [(char, [&str; 5]); 11] = [
    ('0', ["###", "#.#", "#.#", "#.#", "###"]),
    ('1', [".#.", "##.", ".#.", ".#.", "###"]),
    ('2', ["###", "..#", "###", "#..", "###"]),
    ('3', ["###", "..#", ".##", "..#", "###"]),
    ('4', ["#.#", "#.#", "###", "..#", "..#"]),
    ('5', ["###", "#..", "###", "..#", "###"]),
    ('6', ["###", "#..", "###", "#.#", "###"]),
    ('7', ["###", "..#", ".#.", ".#.", ".#."]),
    ('8', ["###", "#.#", "###", "#.#", "###"]),
    ('9', ["###", "#.#", "###", "..#", "###"]),
    (':', ["...", ".#.", "...", ".#.", "..."]),
];

/// Big numerals: 3×5 digits in half-blocks (two pixels per cell); `double` doubles the height
/// (the about-screen clock). Returns the width in cells.
pub fn big_digits(cv: &mut Canvas, p: &Paint, x: i32, y: i32, s: &str, tok: Token, double: bool) -> i32 {
    let glyphs: Vec<&[&str; 5]> = s.chars().map(|c| DIGITS.iter().find(|(d, _)| *d == c).map(|(_, g)| g).unwrap_or(&DIGITS[0].1)).collect();
    let w = glyphs.len() as i32 * 4;
    let h = if double { 10 } else { 5 };
    let colour = p.c(tok);
    let px = |cx: i32, cy: i32| -> Px {
        let row = if double { cy / 2 } else { cy } as usize;
        let gi = (cx / 4) as usize;
        let gx = (cx % 4) as usize;
        let g = glyphs.get(gi)?;
        (gx < 3 && g[row].as_bytes()[gx] == b'#').then_some((colour, 1))
    };
    halves(cv, p, x, y, w, h, px);
    w
}

/// A braille sparkline: two samples per cell, 0..1 each, four dot rows.
#[allow(clippy::too_many_arguments)]
pub fn sparkline(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, series: &[f32], tok: Token, ground: Option<Token>) {
    const LEFT: [u32; 5] = [0, 0x40, 0x44, 0x46, 0x47];
    const RIGHT: [u32; 5] = [0, 0x80, 0xa0, 0xb0, 0xb8];
    let st = match ground {
        Some(g) => p.on(tok, g),
        None => p.fg(tok),
    };
    for i in 0..w.max(0) {
        let a = series.get(i as usize * 2).copied().unwrap_or(0.0);
        let b = series.get(i as usize * 2 + 1).copied().unwrap_or(0.0);
        let la = (a.clamp(0.0, 1.0) * 4.0).round() as usize;
        let lb = (b.clamp(0.0, 1.0) * 4.0).round() as usize;
        let c = char::from_u32(0x2800 + (LEFT[la] | RIGHT[lb])).unwrap_or(' ');
        cv.set(x + i, y, c, st);
    }
}

/// The progress track: `━` fill in `ember` with a `╸` head and `─` rest in `beskar-2`; a sheen
/// runs across the fill every 3 s (none in calm).
pub fn progress(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, frac: f32, ground: Option<ratatui::style::Color>) {
    if w <= 0 {
        return;
    }
    let full = (frac.clamp(0.0, 1.0) * w as f32).round() as i32;
    let with = |st: ratatui::style::Style| match ground {
        Some(g) => st.bg(g),
        None => st,
    };
    for i in 0..w {
        if i < full {
            let mut col = p.c(Token::Ember);
            if !p.calm() && full > 2 {
                let pos = (p.t % 3000) as f32 / 3000.0 * (full + 8) as f32 - 4.0;
                let d = i as f32 - pos;
                let inten = (-(d * d) / 3.0).exp();
                if inten > 0.05 {
                    col = p.mix(Token::Ember, Token::EmberHot, inten);
                }
            }
            cv.set(x + i, y, if i == full - 1 && full < w { '╸' } else { '━' }, with(p.fg_c(col)));
        } else {
            cv.set(x + i, y, '─', with(p.fg(Token::Beskar2)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::caps::{ColorTier, GlyphTier};
    use crate::tui::theme::Theme;
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;

    fn row(buf: &Buffer, y: u16) -> String {
        (0..buf.area.width).map(|x| buf[(x, y)].symbol().to_string()).collect()
    }

    #[test]
    fn progress_track_and_sparkline() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 10, 2));
        let p = Paint::new(Theme::new(ColorTier::TrueColor, true), GlyphTier::A, 0);
        let mut cv = Canvas::new(&mut buf);
        progress(&mut cv, &p, 0, 0, 10, 0.5, None);
        sparkline(&mut cv, &p, 0, 1, 3, &[0.0, 1.0, 0.5, 0.5, 1.0, 0.0], Token::Signal, None);
        assert_eq!(row(&buf, 0), "━━━━╸─────");
        assert_eq!(&row(&buf, 1)[..9], "⢸⣤⡇");
    }

    #[test]
    fn big_digits_are_three_by_five_in_half_blocks() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 8, 3));
        let p = Paint::new(Theme::new(ColorTier::TrueColor, false), GlyphTier::A, 0);
        let mut cv = Canvas::new(&mut buf);
        assert_eq!(big_digits(&mut cv, &p, 0, 0, "11", Token::Text, false), 8);
        assert_eq!(row(&buf, 0), "▄█  ▄█  ");
        assert_eq!(row(&buf, 2), "▀▀▀ ▀▀▀ ");
    }
}
