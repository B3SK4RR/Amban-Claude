//! Controls: chips, buttons, button groups, toggles, tabs, pagination and key hints, each in the six
//! interaction states.
use super::canvas::{width, Area, Canvas};
use super::frame::{Edge, Frame};
use super::paint::Paint;
use crate::tui::theme::Token;
use ratatui::style::{Modifier, Style};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Interaction {
    #[default]
    Rest,
    /// under the mouse
    Hover,
    /// keyboard focus: `▕ ▏` brackets in `focus`
    Focus,
    /// pressed: one frame, or while the mouse button is held
    Active,
    /// the cursor row of a list: `void-select` + `▌` gutter
    Selected,
    /// `beskar-3`, regular weight, the reason shown
    Disabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonKind {
    /// on-accent on `ion` (hover `beskar-5`, active `signal-hi`)
    Primary,
    /// `text` on `beskar-1`
    Secondary,
    /// `alarm` text, filled `alarm` on hover
    Danger,
    /// a link-like button: underlined on hover
    Ghost,
}

/// A chip ` s ` (on-accent on a bright fill, bold). Returns the x after it.
pub fn chip(cv: &mut Canvas, p: &Paint, x: i32, y: i32, s: &str, bg: Token) -> i32 {
    cv.text(x, y, &format!(" {} ", s), p.chip(bg))
}

/// A key chip ` k ` (on-accent on `beskar-4`) and its label in `text`.
pub fn key_chip(cv: &mut Canvas, p: &Paint, x: i32, y: i32, key: &str, label: &str, ground: Token) -> i32 {
    let x = chip(cv, p, x, y, key, Token::Beskar4);
    cv.text(x + 1, y, label, p.on(Token::Text, ground)) + 2
}

/// A one-row button ` Label `. Returns the x after it.
pub fn button(cv: &mut Canvas, p: &Paint, x: i32, y: i32, label: &str, state: Interaction, kind: ButtonKind) -> i32 {
    let s = format!(" {} ", label);
    let st = button_style(p, state, kind);
    let x2 = cv.text(x, y, &s, st);
    if state == Interaction::Focus {
        cv.set(x - 1, y, '▕', p.fg(Token::Focus));
        cv.set(x2, y, '▏', p.fg(Token::Focus));
    }
    x2
}

fn button_style(p: &Paint, state: Interaction, kind: ButtonKind) -> Style {
    use Interaction::*;
    if state == Disabled {
        return p.on(Token::Beskar3, Token::VoidRaised);
    }
    match kind {
        ButtonKind::Primary => p.chip(match state {
            Hover => Token::Beskar5,
            Active => Token::SignalHi,
            _ => Token::Ion,
        }),
        ButtonKind::Danger => match state {
            Hover | Active => p.chip(Token::Alarm),
            _ => p.on(Token::Alarm, Token::VoidRaised).add_modifier(Modifier::BOLD),
        },
        ButtonKind::Ghost => match state {
            Hover => p.on(Token::Text, Token::VoidHover).add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            _ => p.fg(Token::Beskar4),
        },
        ButtonKind::Secondary => p
            .on(
                Token::Text,
                match state {
                    Hover => Token::VoidHover,
                    Active => Token::VoidSelect,
                    _ => Token::Beskar1,
                },
            )
            .add_modifier(Modifier::BOLD),
    }
}

/// The boxed 3-row button for modals and empty states. Returns the x after it.
pub fn boxed_button(cv: &mut Canvas, p: &Paint, x: i32, y: i32, label: &str, state: Interaction) -> i32 {
    use Interaction::*;
    let w = width(label) + 4;
    let border = match state {
        Focus => Token::Focus,
        Disabled => Token::Beskar2,
        Hover => Token::Beskar5,
        _ => Token::Beskar3,
    };
    let fill = match state {
        Active => Token::VoidSelect,
        Hover => Token::VoidHover,
        _ => Token::VoidRaised,
    };
    let mut f = Frame::pane("", super::frame::PaneState::Rest).border(border).edge(if state == Focus { Edge::Heavy } else { Edge::Round });
    f.fill = Some(fill);
    f.draw(cv, p, Area::new(x, y, w, 3));
    let st = if state == Disabled { p.on(Token::Beskar3, fill) } else { p.on(Token::Text, fill).add_modifier(Modifier::BOLD) };
    cv.text(x + 2, y + 1, label, st);
    x + w
}

/// Segments in one frame with `│` dividers; the active segment filled with `accent`.
/// Returns each segment's span (x0, x1) for hit testing.
pub fn button_group(cv: &mut Canvas, p: &Paint, x: i32, y: i32, segs: &[(&str, &str)], active: Option<usize>, accent: Token) -> Vec<(i32, i32)> {
    let mut spans = Vec::new();
    cv.set(x, y, '▐', p.fg(Token::Beskar3));
    let mut cx = x + 1;
    for (i, (key, label)) in segs.iter().enumerate() {
        let on = active == Some(i);
        let bg = if on { accent } else { Token::Beskar1 };
        let x0 = cx;
        cx = cv.text(cx, y, &format!(" {} ", key), if on { p.chip(bg) } else { p.on(Token::Beskar5, bg).add_modifier(Modifier::BOLD) });
        cx = cv.text(cx, y, &format!("{} ", label), if on { p.on(Token::OnAccent, bg) } else { p.on(Token::Text, bg) });
        spans.push((x0, cx));
        if i + 1 < segs.len() {
            cv.set(cx, y, '│', p.on(Token::Beskar3, Token::Beskar1));
            cx += 1;
        }
    }
    cv.set(cx, y, '▌', p.fg(Token::Beskar3));
    spans
}

/// A segmented choice (LOUD / STEALTH): the active item is a chip in its colour.
pub fn segmented(cv: &mut Canvas, p: &Paint, x: i32, y: i32, items: &[(&str, Token)], active: usize) -> i32 {
    let mut cx = x;
    for (i, (label, tok)) in items.iter().enumerate() {
        let s = format!(" {} ", label);
        cx = cv.text(cx, y, &s, if i == active { p.chip(*tok) } else { p.on(Token::Beskar4, Token::Beskar1).add_modifier(Modifier::BOLD) });
    }
    cx
}

/// Knob position 0..1 for a toggle switched at `since` (250 ms slide; instant in calm).
pub fn knob(on: bool, since: Option<u64>, t: u64, calm: bool) -> f32 {
    let target = if on { 1.0 } else { 0.0 };
    match since {
        Some(s) if !calm && t >= s && t - s < 250 => {
            let k = (t - s) as f32 / 250.0;
            if on {
                k
            } else {
                1.0 - k
            }
        }
        _ => target,
    }
}

/// A toggle `▕───█▏ ON  label`: knob `signal-hi` on a `signal` track when on; always the word.
/// `knob` is the knob position 0..1. Returns the x after the label.
pub fn toggle(cv: &mut Canvas, p: &Paint, x: i32, y: i32, knob: f32, label: &str, state: Interaction) -> i32 {
    let dis = state == Interaction::Disabled;
    let on = knob > 0.5;
    let k = (knob * 3.0).round() as i32;
    cv.set(x, y, '▕', p.fg(if dis { Token::Beskar2 } else if state == Interaction::Focus { Token::Focus } else { Token::Beskar3 }));
    for i in 0..4 {
        let tok = if dis {
            Token::Beskar2
        } else if i == k {
            if on {
                Token::SignalHi
            } else {
                Token::Beskar4
            }
        } else if on {
            Token::Signal
        } else {
            Token::Beskar2
        };
        cv.set(x + 1 + i, y, if i == k { '█' } else { '─' }, p.fg(tok));
    }
    cv.set(x + 5, y, '▏', p.fg(if dis { Token::Beskar2 } else if state == Interaction::Focus { Token::Focus } else { Token::Beskar3 }));
    cv.text(x + 7, y, if on { "ON " } else { "OFF" }, p.bold(if dis { Token::Beskar3 } else if on { Token::SignalHi } else { Token::TextDim }));
    let lst = match state {
        Interaction::Disabled => p.fg(Token::Beskar3),
        Interaction::Hover | Interaction::Selected => p.on(Token::Text, Token::VoidHover),
        _ => p.fg(Token::Text),
    };
    cv.text(x + 11, y, label, lst)
}

/// Tab positions (x, width) for labels starting at `x`.
pub fn tab_spans(x: i32, labels: &[String]) -> Vec<(i32, i32)> {
    let mut out = Vec::new();
    let mut cx = x;
    for l in labels {
        let w = width(l) + 2;
        out.push((cx, w));
        cx += w + 2;
    }
    out
}

/// Tabs: the active label in `focus` bold with a `━` underline that eases (cubic out) from the previous
/// tab over 220 ms; numbers 1-4 after each label. Draws on rows y and y+1.
#[allow(clippy::too_many_arguments)]
pub fn tabs(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, labels: &[String], active: usize, prev: usize, since: u64) -> Vec<(i32, i32)> {
    let spans = tab_spans(x, labels);
    cv.hline(x - 2, y + 1, w, '─', p.fg(Token::Beskar2));
    for (i, l) in labels.iter().enumerate() {
        let on = i == active;
        let (tx, tw) = spans[i];
        cv.text(tx, y, &format!(" {} ", l), if on { p.bold(Token::Focus) } else { p.fg(Token::Beskar4) });
        if i < 9 {
            cv.text(tx + tw, y, &(i + 1).to_string(), p.fg(Token::Beskar3));
        }
    }
    if let (Some(a), Some(b)) = (spans.get(prev.min(spans.len().saturating_sub(1))), spans.get(active)) {
        let k = if p.calm() { 1.0 } else { ((p.t.saturating_sub(since)) as f32 / 220.0).clamp(0.0, 1.0) };
        let e = 1.0 - (1.0 - k).powi(3);
        let ux = (a.0 as f32 + (b.0 - a.0) as f32 * e).round() as i32;
        let uw = (a.1 as f32 + (b.1 - a.1) as f32 * e).round() as i32;
        cv.hline(ux, y + 1, uw, '━', p.fg(Token::Focus));
    }
    spans
}

/// The page buttons shown for `pages` pages around `page` (0-based): `None` is a `…`.
pub fn page_items(page: usize, pages: usize) -> Vec<Option<usize>> {
    if pages <= 7 {
        return (0..pages).map(Some).collect();
    }
    let mut v: Vec<Option<usize>> = Vec::new();
    let lo = page.saturating_sub(2).max(1);
    let hi = (page + 2).min(pages - 2);
    v.push(Some(0));
    if lo > 1 {
        v.push(None);
    }
    for i in lo..=hi {
        v.push(Some(i));
    }
    if hi < pages - 2 {
        v.push(None);
    }
    v.push(Some(pages - 1));
    v
}

/// A span of cells (x0, x1).
pub type Span = (i32, i32);

/// Where pagination's parts land: `‹ prev`, each page item (with its page, `None` for `…`) and
/// `next ›`, as (x0, x1) spans.
pub fn pagination_spans(x: i32, page: usize, pages: usize) -> (Span, Vec<(Span, Option<usize>)>, Span) {
    let pages = pages.max(1);
    let prev = (x, x + 6);
    let mut cx = x + 6 + 3;
    let mut items = Vec::new();
    for it in page_items(page, pages) {
        let w = match it {
            Some(i) if i == page => width(&(i + 1).to_string()) + 2,
            Some(i) => width(&(i + 1).to_string()),
            None => 1,
        };
        items.push(((cx, cx + w), it));
        cx += w + if matches!(it, Some(i) if i == page) { 1 } else { 2 };
    }
    let next = (cx + 1, cx + 7);
    (prev, items, next)
}

/// Pagination: `‹ prev`, page numbers with the current one as a `focus` chip, `next ›`, then a
/// summary in `text-dim`. Returns the x after it.
pub fn pagination(cv: &mut Canvas, p: &Paint, x: i32, y: i32, page: usize, pages: usize, summary: &str) -> i32 {
    let pages = pages.max(1);
    let (prev, items, next) = pagination_spans(x, page, pages);
    cv.text(prev.0, y, "‹ prev", p.fg(if page == 0 { Token::Beskar3 } else { Token::Beskar4 }));
    for ((x0, _), it) in items {
        match it {
            Some(i) if i == page => {
                cv.text(x0, y, &format!(" {} ", i + 1), p.chip(Token::Focus));
            }
            Some(i) => {
                cv.text(x0, y, &(i + 1).to_string(), p.fg(Token::Text));
            }
            None => {
                cv.text(x0, y, "…", p.fg(Token::Beskar3));
            }
        }
    }
    let cx = cv.text(next.0, y, "next ›", p.fg(if page + 1 >= pages { Token::Beskar3 } else { Token::Beskar4 })) + 4;
    cv.text(cx, y, summary, p.fg(Token::TextDim))
}

/// Where each key hint lands: (x0, x1) per item that fits in `w` cells from `x`.
pub fn hint_spans(x: i32, w: i32, items: &[(&str, &str)]) -> Vec<(i32, i32)> {
    let mut out = Vec::new();
    let mut cx = x;
    for (k, l) in items {
        if cx + width(k) + width(l) + 2 > x + w {
            break;
        }
        let x0 = cx;
        if !k.is_empty() {
            cx += width(k) + 1;
        }
        cx += width(l);
        out.push((x0, cx));
        cx += 3;
    }
    out
}

/// Key hints: the key in `signal-hi` bold, one space, the label in `text-dim`, three spaces before the
/// next; items that do not fit are dropped. Returns the spans (for clicks).
pub fn key_hints(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, items: &[(&str, &str)], hover: Option<usize>) -> Vec<(i32, i32)> {
    let spans = hint_spans(x, w, items);
    for (i, ((k, l), (x0, _))) in items.iter().zip(spans.iter()).enumerate() {
        let mut cx = *x0;
        let hov = hover == Some(i);
        if !k.is_empty() {
            let mut st = p.bold(Token::SignalHi);
            if hov {
                st = st.add_modifier(Modifier::UNDERLINED);
            }
            cx = cv.text(cx, y, k, st) + 1;
        }
        cv.text(cx, y, l, if hov { p.fg(Token::Text) } else { p.fg(Token::TextDim) });
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints_drop_what_does_not_fit() {
        let items = [("↑↓", "move"), ("tab", "pane"), ("⏎", "open")];
        assert_eq!(hint_spans(2, 100, &items), vec![(2, 9), (12, 20), (23, 29)]);
        assert_eq!(hint_spans(2, 19, &items).len(), 2);
        assert_eq!(hint_spans(2, 18, &items).len(), 1);
    }

    #[test]
    fn pages_window_around_the_current_page() {
        assert_eq!(page_items(2, 12), vec![Some(0), Some(1), Some(2), Some(3), Some(4), None, Some(11)]);
        assert_eq!(page_items(8, 12), vec![Some(0), None, Some(6), Some(7), Some(8), Some(9), Some(10), Some(11)]);
        assert_eq!(page_items(0, 3), vec![Some(0), Some(1), Some(2)]);
    }

    #[test]
    fn knob_slides_in_250_ms_and_is_instant_in_calm() {
        assert_eq!(knob(true, Some(1000), 1000, false), 0.0);
        assert_eq!(knob(true, Some(1000), 1125, false), 0.5);
        assert_eq!(knob(true, Some(1000), 1300, false), 1.0);
        assert_eq!(knob(true, Some(1000), 1000, true), 1.0);
        assert_eq!(knob(false, None, 0, false), 0.0);
    }
}
