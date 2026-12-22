//! Containers: accordions, tree views, cards, the carousel, popovers and dropdown menus.
use super::canvas::{width, Area, Canvas};
use super::controls::chip;
use super::frame::{shadow, Frame, PaneState};
use super::paint::Paint;
use crate::tui::theme::Token;
use ratatui::style::Modifier;

/// An accordion header: `▾` open / `▸` closed in `beskar-4`, the label bold in its colour and the count.
/// Hover paints `void-hover`, selection `void-select` with the `▌` gutter.
#[allow(clippy::too_many_arguments)]
pub fn accordion_header(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, open: bool, label: &str, label_tok: Token, count: &str, hover: bool, selected: bool) {
    let ground = if selected {
        Some(Token::VoidSelect)
    } else if hover {
        Some(Token::VoidHover)
    } else {
        None
    };
    if let Some(g) = ground {
        cv.fill(Area::new(x, y, w, 1), p.bg(g));
    }
    let on = |t: Token| p.sel(t, selected, ground);
    if selected {
        cv.set(x, y, '▌', on(Token::Focus));
    }
    cv.set(x + 1, y, if open { '▾' } else { '▸' }, on(Token::Beskar4));
    cv.text(x + 3, y, label, on(label_tok).add_modifier(Modifier::BOLD));
    cv.text(x + 9, y, count, on(Token::TextDim));
}

/// One row of a tree view.
#[derive(Clone, Debug, PartialEq)]
pub struct TreeRow {
    pub depth: usize,
    /// `Some(open)` draws `▾`/`▸`
    pub expander: Option<bool>,
    pub label: String,
    pub sub: String,
    pub label_tok: Token,
    pub sub_tok: Token,
}

/// The connector prefix of each row: `├─ `, `└─ ` and `│  ` in `beskar-3`.
pub fn tree_prefixes(rows: &[TreeRow]) -> Vec<String> {
    let mut out = Vec::with_capacity(rows.len());
    for (i, r) in rows.iter().enumerate() {
        let mut s = String::new();
        for k in 0..r.depth {
            // is there a later sibling at depth k+1 before the branch closes?
            let mut more = false;
            for q in &rows[i + 1..] {
                if q.depth <= k {
                    break;
                }
                if q.depth == k + 1 {
                    more = true;
                    break;
                }
            }
            if k + 1 < r.depth {
                s.push_str(if more { "│  " } else { "   " });
            } else {
                s.push_str(if more { "├─ " } else { "└─ " });
            }
        }
        out.push(s);
    }
    out
}

/// A tree view in `a`, scrolled to `first`, with an optional selected and hovered row.
/// Secrets (`gold`) are bold.
pub fn tree(cv: &mut Canvas, p: &Paint, a: Area, rows: &[TreeRow], first: usize, selected: Option<usize>, hover: Option<usize>) {
    let pre = tree_prefixes(rows);
    for (vi, i) in (first..rows.len()).enumerate() {
        let y = a.y + vi as i32;
        if y >= a.bottom() {
            break;
        }
        let r = &rows[i];
        let sel = selected == Some(i);
        let ground = if sel {
            Some(Token::VoidSelect)
        } else if hover == Some(i) {
            Some(Token::VoidHover)
        } else {
            None
        };
        if let Some(g) = ground {
            cv.fill(Area::new(a.x, y, a.w, 1), p.bg(g));
        }
        let on = |t: Token| p.sel(t, sel, ground);
        cv.clipped(Area::new(a.x, y, a.w, 1), |cv| {
            if sel {
                cv.set(a.x, y, '▌', on(Token::Focus));
            }
            let mut cx = cv.text(a.x + 1, y, &pre[i], on(Token::Beskar3));
            if let Some(open) = r.expander {
                cv.set(cx, y, if open { '▾' } else { '▸' }, on(Token::Beskar4));
                cx += 2;
            }
            let mut lst = on(r.label_tok);
            if sel || r.depth == 0 {
                lst = lst.add_modifier(Modifier::BOLD);
            }
            cx = cv.text(cx, y, &r.label, lst) + 2;
            let mut sst = on(r.sub_tok);
            if r.sub_tok == Token::Gold {
                sst = sst.add_modifier(Modifier::BOLD);
            }
            cv.text(cx, y, &r.sub, sst);
        });
    }
}

/// A card: a round frame (gold with a BOUNTY chip for a bounty), the title and a right label.
/// Returns the inner area (one cell of padding).
#[allow(clippy::too_many_arguments)]
pub fn card(cv: &mut Canvas, p: &Paint, a: Area, title: &str, title_tok: Token, right: &str, bounty: bool, state: PaneState) -> Area {
    let mut f = Frame::pane(title, state).right(right).title_token(title_tok);
    if bounty {
        f = f.border(Token::Gold);
    }
    f.draw(cv, p, a);
    if bounty && a.w > width(title) + 16 {
        chip(cv, p, a.x + 2 + width(title) + 3, a.y, "BOUNTY", Token::Gold);
    }
    Area::new(a.x + 2, a.y + 1, a.w - 4, a.h - 2)
}

/// Carousel slide offset in cells: a 300 ms ease between `from` and `to` (instant in calm).
pub fn carousel_shift(from: usize, to: usize, since: u64, t: u64, calm: bool, slide_w: i32) -> i32 {
    if from == to || calm {
        return 0;
    }
    let k = (t.saturating_sub(since) as f32 / 300.0).clamp(0.0, 1.0);
    let e = 1.0 - (1.0 - k).powi(3);
    let dir = if to > from { 1.0 } else { -1.0 };
    (dir * (1.0 - e) * slide_w as f32).round() as i32
}

/// A carousel: one slide per item inside `a`, `‹ ›` on the sides, a position bar `━━ ── ──` on the last
/// row. `shift` is the slide offset from `carousel_shift`; `slide` draws item `i` into the area it is
/// given (clipped).
pub fn carousel(cv: &mut Canvas, p: &Paint, a: Area, index: usize, count: usize, shift: i32, mut slide: impl FnMut(&mut Canvas, Area, usize)) {
    if a.w < 10 || a.h < 4 || count == 0 {
        return;
    }
    let sw = a.w - 8;
    let sh = a.h - 2;
    let clip = Area::new(a.x + 3, a.y, a.w - 6, sh);
    cv.clipped(clip, |cv| {
        slide(cv, Area::new(a.x + 4 + shift, a.y, sw, sh), index);
        if shift != 0 {
            let other = if shift > 0 { index.checked_sub(1) } else { Some(index + 1) };
            if let Some(o) = other.filter(|o| *o < count) {
                let ox = if shift > 0 { a.x + 4 + shift - sw - 4 } else { a.x + 4 + shift + sw + 4 };
                slide(cv, Area::new(ox, a.y, sw, sh), o);
            }
        }
    });
    let my = a.y + sh / 2;
    cv.set(a.x + 1, my, '‹', p.bold(if index > 0 { Token::Beskar5 } else { Token::Beskar3 }));
    cv.set(a.right() - 2, my, '›', p.bold(if index + 1 < count { Token::Beskar5 } else { Token::Beskar3 }));
    let shown = count.min(12) as i32;
    let bx = a.x + a.w / 2 - shown * 3 / 2;
    for i in 0..shown {
        let on = i as usize == index.min(11);
        cv.text(bx + i * 3, a.bottom() - 1, if on { "━━" } else { "──" }, p.fg(if on { Token::Focus } else { Token::Beskar2 }));
    }
}

/// A popover anchored to a row: shadow, a round `beskar-4` frame, `┴` on the top border at `anchor_x` and
/// `▲` above it (or `┬` and `▼` below it when it opens `above` its row). Returns the inner area.
pub fn popover(cv: &mut Canvas, p: &Paint, a: Area, anchor_x: i32, above: bool, title: &str, right: &str) -> Area {
    shadow(cv, p, a);
    Frame::popover(title).right(right).draw(cv, p, a);
    let ax = anchor_x.clamp(a.x + 1, a.right() - 2);
    if above {
        cv.set(ax, a.bottom() - 1, '┬', p.on(Token::Beskar4, Token::VoidRaised));
        cv.set(ax, a.bottom(), '▼', p.fg(Token::Beskar4));
    } else {
        cv.set(ax, a.y, '┴', p.on(Token::Beskar4, Token::VoidRaised));
        cv.set(ax, a.y - 1, '▲', p.fg(Token::Beskar4));
    }
    Area::new(a.x + 2, a.y + 1, a.w - 4, a.h - 2)
}

/// One dropdown menu item.
#[derive(Clone, Debug, PartialEq)]
pub struct MenuItem {
    /// `Some(true)` `[x]`, `Some(false)` `[ ]`, `None` disabled `[-]`
    pub check: Option<bool>,
    pub label: String,
    pub tok: Token,
    pub count: String,
}

/// The dropdown trigger ` State: 3 of 8 ▾ ` with focus brackets.
pub fn dropdown_trigger(cv: &mut Canvas, p: &Paint, x: i32, y: i32, label: &str, focus: bool) -> i32 {
    let x2 = cv.text(x, y, &format!(" {} ▾ ", label), p.on(Token::Text, Token::VoidSelect).add_modifier(Modifier::BOLD));
    if focus {
        cv.set(x - 1, y, '▕', p.fg(Token::Focus));
        cv.set(x2, y, '▏', p.fg(Token::Focus));
    }
    x2
}

/// The menu: shadow, round `beskar-4` frame, `[x]`/`[ ]`/`[-]` checks, the hovered row on `void-hover`, the
/// keyboard row on `void-select`, counts on the right. Returns the frame area.
#[allow(clippy::too_many_arguments)]
pub fn dropdown_menu(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, items: &[MenuItem], cursor: usize, hover: Option<usize>) -> Area {
    let a = Area::new(x, y, w, items.len() as i32 + 2);
    shadow(cv, p, a);
    Frame::popover("").draw(cv, p, a);
    for (i, it) in items.iter().enumerate() {
        let yy = y + 1 + i as i32;
        let dis = it.check.is_none();
        let sel = i == cursor;
        let ground = if sel {
            Token::VoidSelect
        } else if hover == Some(i) {
            Token::VoidHover
        } else {
            Token::VoidRaised
        };
        cv.fill(Area::new(x + 1, yy, w - 2, 1), p.bg(ground));
        let on = |t: Token| p.sel(t, sel, Some(ground));
        if sel {
            cv.set(x + 1, yy, '▌', on(Token::Focus));
        }
        let (mark, mt) = match it.check {
            None => ("[-]", Token::Beskar3),
            Some(true) => ("[x]", Token::Focus),
            Some(false) => ("[ ]", Token::Beskar4),
        };
        cv.text(x + 2, yy, mark, on(mt).add_modifier(Modifier::BOLD));
        let mut lst = on(if dis { Token::Beskar3 } else { it.tok });
        if sel || hover == Some(i) {
            lst = lst.add_modifier(Modifier::BOLD);
        }
        cv.text(x + 6, yy, &it.label, lst);
        cv.rtext(x + w - 3, yy, &it.count, on(Token::TextDim));
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(depth: usize) -> TreeRow {
        TreeRow { depth, expander: None, label: String::new(), sub: String::new(), label_tok: Token::Text, sub_tok: Token::TextDim }
    }

    #[test]
    fn tree_connectors() {
        let rows = vec![row(0), row(1), row(2), row(3), row(3), row(2), row(1)];
        let pre = tree_prefixes(&rows);
        assert_eq!(pre[0], "");
        assert_eq!(pre[1], "├─ ");
        assert_eq!(pre[2], "│  ├─ ");
        assert_eq!(pre[3], "│  │  ├─ ");
        assert_eq!(pre[4], "│  │  └─ ");
        assert_eq!(pre[5], "│  └─ ");
        assert_eq!(pre[6], "└─ ");
    }

    #[test]
    fn carousel_eases_in_300_ms() {
        assert_eq!(carousel_shift(0, 1, 1000, 1000, false, 40), 40);
        assert_eq!(carousel_shift(0, 1, 1000, 1300, false, 40), 0);
        assert_eq!(carousel_shift(1, 0, 1000, 1000, false, 40), -40);
        assert_eq!(carousel_shift(0, 1, 1000, 1000, true, 40), 0);
    }
}
