//! Frames, titles, scrollbars and drop shadows. Pane at rest `╭╮╰╯─│` in `beskar-3`, hovered
//! `beskar-4`; focused `┏┓┗┛━┃` in `focus`; approvals pane `╭╮╰╯` in `ion`; modal `╔╗╚╝═║` in `ion`;
//! popover/menu round in `beskar-4`.
use super::canvas::{width, Area, Canvas};
use super::paint::Paint;
use crate::tui::theme::Token;
use ratatui::style::{Color, Style};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edge {
    Round,
    Heavy,
    Double,
    Light,
}

impl Edge {
    /// corners tl tr bl br, horizontal, vertical
    pub fn glyphs(self) -> [char; 6] {
        match self {
            Edge::Round => ['╭', '╮', '╰', '╯', '─', '│'],
            Edge::Heavy => ['┏', '┓', '┗', '┛', '━', '┃'],
            Edge::Double => ['╔', '╗', '╚', '╝', '═', '║'],
            Edge::Light => ['┌', '┐', '└', '┘', '─', '│'],
        }
    }
}

/// Interaction state of a pane frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaneState {
    Rest,
    Hover,
    Focus,
}

/// A frame to draw.
#[derive(Clone, Debug)]
pub struct Frame<'a> {
    pub edge: Edge,
    pub border: Token,
    pub fill: Option<Token>,
    pub title: &'a str,
    pub title_token: Token,
    pub right: &'a str,
    pub right_token: Token,
    /// (first visible, visible, total)
    pub scroll: Option<(usize, usize, usize)>,
}

impl<'a> Frame<'a> {
    /// A pane in an interaction state: round `beskar-3` at rest, `beskar-4` hovered, heavy `focus`
    /// focused; filled `void-raised`; title bold `signal-hi`.
    pub fn pane(title: &'a str, state: PaneState) -> Frame<'a> {
        let (edge, border) = match state {
            PaneState::Rest => (Edge::Round, Token::Beskar3),
            PaneState::Hover => (Edge::Round, Token::Beskar4),
            PaneState::Focus => (Edge::Heavy, Token::Focus),
        };
        Frame { edge, border, fill: Some(Token::VoidRaised), title, title_token: Token::SignalHi, right: "", right_token: Token::TextDim, scroll: None }
    }

    /// A modal: double `ion`.
    pub fn modal(title: &'a str) -> Frame<'a> {
        Frame { edge: Edge::Double, border: Token::Ion, fill: Some(Token::VoidRaised), title, title_token: Token::Ion, right: "", right_token: Token::TextDim, scroll: None }
    }

    /// A popover or menu: round `beskar-4`.
    pub fn popover(title: &'a str) -> Frame<'a> {
        Frame { edge: Edge::Round, border: Token::Beskar4, fill: Some(Token::VoidRaised), title, title_token: Token::Beskar5, right: "", right_token: Token::TextDim, scroll: None }
    }

    pub fn right(mut self, s: &'a str) -> Frame<'a> {
        self.right = s;
        self
    }

    pub fn scroll(mut self, first: usize, visible: usize, total: usize) -> Frame<'a> {
        self.scroll = Some((first, visible, total));
        self
    }

    pub fn border(mut self, t: Token) -> Frame<'a> {
        self.border = t;
        self
    }

    pub fn edge(mut self, e: Edge) -> Frame<'a> {
        self.edge = e;
        self
    }

    pub fn title_token(mut self, t: Token) -> Frame<'a> {
        self.title_token = t;
        self
    }

    /// Draw it. Title ` NAME ` at x+2 on the top border, bold; right label ending 3 cells before
    /// the corner; scrollbar on the right frame over rows y+1..y+h−2.
    pub fn draw(&self, cv: &mut Canvas, p: &Paint, a: Area) {
        if a.w < 2 || a.h < 2 {
            return;
        }
        let g = self.edge.glyphs();
        if let Some(f) = self.fill {
            cv.fill(a, p.bg(f));
        }
        let ground = self.fill.map(|f| p.c(f));
        let bst = with_ground(p.fg(self.border), ground);
        let (r, b) = (a.right() - 1, a.bottom() - 1);
        cv.set(a.x, a.y, g[0], bst);
        cv.set(r, a.y, g[1], bst);
        cv.set(a.x, b, g[2], bst);
        cv.set(r, b, g[3], bst);
        cv.hline(a.x + 1, a.y, a.w - 2, g[4], bst);
        cv.hline(a.x + 1, b, a.w - 2, g[4], bst);
        cv.vline(a.x, a.y + 1, a.h - 2, g[5], bst);
        cv.vline(r, a.y + 1, a.h - 2, g[5], bst);
        let mut title_end = a.x + 2;
        if !self.title.is_empty() && a.w > 6 {
            let t = format!(" {} ", self.title);
            let room = a.w - 4;
            title_end = cv.clipped(Area::new(a.x + 2, a.y, room, 1), |cv| cv.text(a.x + 2, a.y, &t, with_ground(p.bold(self.title_token), ground)));
        }
        if !self.right.is_empty() {
            let rs = format!(" {} ", self.right);
            let x = a.right() - 3 - width(&rs) + 1;
            if x > title_end {
                cv.rtext(a.right() - 3, a.y, &rs, with_ground(p.fg(self.right_token), ground));
            }
        }
        if let Some((first, visible, total)) = self.scroll {
            let thumb = if self.border == Token::Beskar3 { Token::Beskar4 } else { self.border };
            scrollbar(cv, p, r, a.y + 1, a.h - 2, first, visible, total, thumb);
        }
    }
}

fn with_ground(st: Style, ground: Option<Color>) -> Style {
    match ground {
        Some(g) if st.bg.is_none() => st.bg(g),
        _ => st,
    }
}

/// Thumb length `max(1, round(h·visible/total))`, thumb `┃` in the frame colour, track `│` in
/// `beskar-2`. Nothing when everything fits.
#[allow(clippy::too_many_arguments)]
pub fn scrollbar(cv: &mut Canvas, p: &Paint, x: i32, y: i32, h: i32, first: usize, visible: usize, total: usize, thumb: Token) {
    if total <= visible || h <= 0 {
        return;
    }
    let (th, ty) = thumb_geometry(h, first, visible, total);
    for j in 0..h {
        let on = j >= ty && j < ty + th;
        cv.set(x, y + j, if on { '┃' } else { '│' }, p.fg(if on { thumb } else { Token::Beskar2 }));
    }
}

/// (thumb length, thumb offset) for a track of `h` cells.
pub fn thumb_geometry(h: i32, first: usize, visible: usize, total: usize) -> (i32, i32) {
    let th = ((h as f64 * visible as f64 / total.max(1) as f64).round() as i32).clamp(1, h.max(1));
    let span = total.saturating_sub(visible).max(1);
    let ty = ((h - th) as f64 * first.min(span) as f64 / span as f64).round() as i32;
    (th, ty)
}

/// A separator inside a pane: `┄` in `beskar-2`.
pub fn separator(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32) {
    cv.hline(x, y, w, '┄', p.fg(Token::Beskar2));
}

/// The drop shadow of a floating thing: the L-shaped band at +2,+1 outside the rect, fg and bg
/// darkened by 62% toward black; in 16 colours bg black / fg bright black; none in no colour.
pub fn shadow(cv: &mut Canvas, p: &Paint, a: Area) {
    for yy in a.y + 1..=a.bottom() {
        for xx in a.x + 2..=a.right() + 1 {
            if xx < a.right() && yy < a.bottom() {
                continue;
            }
            if let Some(cell) = cv.cell_mut(xx, yy) {
                if let Some((fg, bg)) = p.theme.shadow(cell.fg, cell.bg) {
                    cell.fg = fg;
                    cell.bg = bg;
                }
            }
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

    fn text(buf: &Buffer, y: u16) -> String {
        (0..buf.area.width).map(|x| buf[(x, y)].symbol().to_string()).collect()
    }

    #[test]
    fn frame_title_right_label_and_scrollbar() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 30, 6));
        let p = Paint::new(Theme::new(ColorTier::TrueColor, false), GlyphTier::A, 0);
        let mut cv = Canvas::new(&mut buf);
        Frame::pane("LANES", PaneState::Focus).right("15 of 21").scroll(0, 4, 21).draw(&mut cv, &p, Area::new(0, 0, 30, 6));
        assert_eq!(text(&buf, 0), "┏━ LANES ━━━━━━━━━ 15 of 21 ━┓");
        assert_eq!(buf[(29, 1)].symbol(), "┃");
        assert_eq!(buf[(29, 2)].symbol(), "│");
        assert_eq!(text(&buf, 5), "┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛");
    }

    #[test]
    fn thumb_follows_the_look_formula() {
        assert_eq!(thumb_geometry(17, 0, 15, 21), (12, 0));
        assert_eq!(thumb_geometry(17, 6, 15, 21), (12, 5));
        assert_eq!(thumb_geometry(10, 0, 1, 1000), (1, 0));
    }
}
