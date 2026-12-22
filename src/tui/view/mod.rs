//! Views: pure render functions of `&App`, the Layout A geometry and mouse hit testing, all from the same
//! geometry so a click lands where the cell was drawn. Breakpoints: below 80x24 the minimum screen, 80x24
//! compact, 120x34 Layout A (the deck), 160x46 plus the chase-graph pane.
pub mod deck;
pub mod fixture;
pub mod screens;

#[cfg(test)]
mod tests;

use crate::tui::app::{App, Pane, Screen};
use crate::tui::keymap::Action;
use crate::tui::modal;
use crate::tui::theme::Token;
use crate::tui::widgets::canvas::{Area, Canvas};
use crate::tui::widgets::controls::hint_spans;
use crate::tui::widgets::rows::{approval_chip_spans, approval_keys_short};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use std::time::Duration;

/// Something under the mouse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Hit {
    Pane(Pane),
    LaneRow(i64),
    /// index in newest-first order
    Finding(usize),
    Approval(i64),
    /// (approval id, chip index: approve, decline, evidence)
    ApprovalChip(i64, usize),
    Hint(usize),
    Accordion(usize),
    Tree(usize),
    CarouselPrev,
    CarouselNext,
    Page(usize),
    Tab(usize),
    Toggle(usize),
    Menu(usize),
    Button(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutKind {
    Minimum,
    Compact,
    Deck,
    Wide,
}

pub fn layout_kind(size: (u16, u16)) -> LayoutKind {
    let (w, h) = size;
    if w < 80 || h < 24 {
        LayoutKind::Minimum
    } else if w >= 160 && h >= 46 {
        LayoutKind::Wide
    } else if w >= 120 && h >= 34 {
        LayoutKind::Deck
    } else {
        LayoutKind::Compact
    }
}

pub fn is_minimum(size: (u16, u16)) -> bool {
    layout_kind(size) == LayoutKind::Minimum
}

/// Layout A's regions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeckLayout {
    pub w: i32,
    pub h: i32,
    pub lanes: Area,
    pub detail: Area,
    pub findings: Area,
    pub approvals: Area,
    pub graph: Option<Area>,
    pub status_y: i32,
    pub hints_y: i32,
}

/// 120x40: lanes 1,5,59,19; detail 61,5,58,19; findings 1,25,59,12; approvals 61,25,58,12; status row 38;
/// hints row 39. 160x46: lanes 1,5,59,22; detail 61,5,50,22; findings 1,28,59,15; approvals 61,28,50,15;
/// graph 112,5,47,38; status 44; hints 45.
pub fn deck_layout(w: u16, h: u16) -> DeckLayout {
    let (w, h) = (w as i32, h as i32);
    let wide = layout_kind((w as u16, h as u16)) == LayoutKind::Wide;
    let total = h - 8;
    let top = ((total - 1) as f32 * 0.6).round() as i32;
    let bottom = total - 1 - top;
    let (lw, dw, graph) = if wide {
        // a bigger screen: a third for the lanes until every name fits, the rest for detail and graph
        let extra = w - 160;
        let lw = 59 + (extra / 3).min(61);
        let extra = extra - (lw - 59);
        let gw = 47 + extra - extra / 2;
        let dw = 50 + extra / 2;
        (lw, dw, Some(Area::new(w - 1 - gw, 5, gw, total)))
    } else {
        let lw = (w - 3 + 1) / 2;
        (lw, w - 3 - lw, None)
    };
    let dx = 1 + lw + 1;
    let by = 5 + top + 1;
    DeckLayout {
        w,
        h,
        lanes: Area::new(1, 5, lw, top),
        detail: Area::new(dx, 5, dw, top),
        findings: Area::new(1, by, lw, bottom),
        approvals: Area::new(dx, by, dw, bottom),
        graph,
        status_y: h - 2,
        hints_y: h - 1,
    }
}

/// The 80x24 layout, stretched: extra rows go to the lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactLayout {
    pub w: i32,
    pub h: i32,
    pub lanes: Area,
    pub findings: Area,
    pub bar_y: i32,
    pub hints_y: i32,
}

pub fn compact_layout(w: u16, h: u16) -> CompactLayout {
    let (w, h) = (w as i32, h as i32);
    let lanes_h = h - 12;
    CompactLayout { w, h, lanes: Area::new(0, 2, w, lanes_h), findings: Area::new(0, 2 + lanes_h, w, 6), bar_y: h - 4, hints_y: h - 1 }
}

/// Where a full-screen view's pane goes (below the compact header and the rail).
pub fn screen_area(size: (u16, u16)) -> Area {
    Area::new(0, 2, size.0 as i32, size.1 as i32 - 3)
}

/// Visible lane rows in the lanes pane.
pub fn lane_rows(size: (u16, u16)) -> usize {
    match layout_kind(size) {
        LayoutKind::Minimum => 0,
        LayoutKind::Compact => (compact_layout(size.0, size.1).lanes.h - 2).max(0) as usize,
        _ => (deck_layout(size.0, size.1).lanes.h - 4).max(0) as usize,
    }
}

/// Visible findings in the findings pane.
pub fn finding_rows(size: (u16, u16)) -> usize {
    match layout_kind(size) {
        LayoutKind::Minimum => 0,
        LayoutKind::Compact => 4,
        _ => ((deck_layout(size.0, size.1).findings.h - 2) / 2).max(0) as usize,
    }
}

/// Visible approval items (3 rows plus a blank each).
pub fn approval_rows(size: (u16, u16)) -> usize {
    match layout_kind(size) {
        LayoutKind::Minimum => 0,
        LayoutKind::Compact => 1,
        _ => ((deck_layout(size.0, size.1).approvals.h - 1) / 4).max(1) as usize,
    }
}

/// Rows per page in the lane log.
pub fn log_rows(size: (u16, u16)) -> usize {
    (screen_area(size).h - 5).max(1) as usize
}

/// Visible rows in the facts tree.
pub fn facts_rows(size: (u16, u16)) -> usize {
    (screen_area(size).h - 2).max(1) as usize
}

/// Rows in the facts tree (for scrolling).
pub fn fact_tree_len(app: &App) -> usize {
    screens::fact_tree(app).len()
}

/// The key hints of the deck: (keys, label, action).
pub fn deck_hints(app: &App) -> Vec<(String, &'static str, Action)> {
    let k = |a| app.keymap.key(a);
    vec![
        (format!("{}{}", k(Action::Up), k(Action::Down)), "move", Action::Down),
        (k(Action::NextPane), "pane", Action::NextPane),
        (k(Action::Open), "open", Action::Open),
        (k(Action::Approve), "approve", Action::Approve),
        (k(Action::Decline), "decline", Action::Decline),
        (k(Action::Cancel), "cancel", Action::Cancel),
        (k(Action::Graph), "graph", Action::Graph),
        (k(Action::Filter), "filter", Action::Filter),
        (k(Action::Help), "help", Action::Help),
        (k(Action::Quit), "quit", Action::Quit),
    ]
}

/// The key hints of the compact layout.
pub fn compact_hints(app: &App) -> Vec<(String, &'static str, Action)> {
    let k = |a| app.keymap.key(a);
    vec![
        (format!("{}{}", k(Action::Up), k(Action::Down)), "move", Action::Down),
        (k(Action::Open), "detail", Action::Open),
        (k(Action::NextPane), "pane", Action::NextPane),
        (k(Action::Approve), "ok", Action::Approve),
        (k(Action::Decline), "no", Action::Decline),
        (k(Action::Help), "help", Action::Help),
        (k(Action::Quit), "quit", Action::Quit),
    ]
}

/// The key hints of a full-screen view.
pub fn screen_hints(app: &App) -> Vec<(String, &'static str, Action)> {
    let k = |a| app.keymap.key(a);
    let mut v = vec![(k(Action::Back), "back", Action::Back)];
    match app.ui.screen {
        Screen::Detail => {
            v.push((format!("{}{}", k(Action::Up), k(Action::Down)), "scroll", Action::Up));
            v.push((k(Action::Cancel), "cancel", Action::Cancel));
        }
        Screen::Findings => {
            v.push((format!("{}{}", k(Action::Up), k(Action::Down)), "move", Action::Down));
            v.push((k(Action::Open), "open / close", Action::Open));
            v.push((k(Action::Evidence), "evidence", Action::Evidence));
        }
        Screen::Log => {
            v.push(("[ ]".to_string(), "pages", Action::NextPage));
            v.push(("pgup/pgdn".to_string(), "pages", Action::PageDown));
            v.push((k(Action::Open), "open", Action::Open));
        }
        Screen::Dossier => {
            v.push(("‹ ›".to_string(), "host", Action::Right));
        }
        Screen::Facts => {
            v.push((format!("{}{}", k(Action::Up), k(Action::Down)), "move", Action::Down));
        }
        Screen::Map => {
            v.push((k(Action::Graph), "chase graph", Action::Graph));
        }
        Screen::Graph | Screen::Deck => {}
    }
    v.push((k(Action::Help), "help", Action::Help));
    v.push((k(Action::Quit), "quit", Action::Quit));
    v
}

/// The hints row in use, and where it starts.
fn hints_now(app: &App) -> (Vec<(String, &'static str, Action)>, i32, i32, i32) {
    let (w, h) = (app.ui.size.0 as i32, app.ui.size.1 as i32);
    match (layout_kind(app.ui.size), app.ui.screen) {
        (LayoutKind::Minimum, _) => (Vec::new(), 0, 0, 0),
        (LayoutKind::Deck | LayoutKind::Wide, Screen::Deck) => (deck_hints(app), 2, h - 1, w - 4),
        (_, Screen::Deck) => (compact_hints(app), 1, h - 1, w - 2),
        _ => (screen_hints(app), 2, h - 1, w - 4),
    }
}

/// The action behind the i-th key hint.
pub fn hint_action(app: &App, i: usize) -> Option<Action> {
    hints_now(app).0.get(i).map(|h| h.2)
}

fn hint_hit(app: &App, x: i32, y: i32) -> Option<Hit> {
    let (hints, hx, hy, hw) = hints_now(app);
    if hints.is_empty() || y != hy {
        return None;
    }
    let items: Vec<(&str, &str)> = hints.iter().map(|(k, l, _)| (k.as_str(), *l)).collect();
    hint_spans(hx, hw, &items).iter().position(|(a, b)| x >= *a && x < *b).map(Hit::Hint)
}

/// The pane under a point (deck screen).
pub fn pane_at(app: &App, x: i32, y: i32) -> Option<Pane> {
    let (w, h) = app.ui.size;
    match layout_kind(app.ui.size) {
        LayoutKind::Deck | LayoutKind::Wide => {
            let d = deck_layout(w, h);
            [(d.lanes, Pane::Lanes), (d.detail, Pane::Detail), (d.findings, Pane::Findings), (d.approvals, Pane::Approvals)]
                .into_iter()
                .chain(d.graph.map(|g| (g, Pane::Graph)))
                .find(|(a, _)| a.contains(x, y))
                .map(|(_, p)| p)
        }
        LayoutKind::Compact => {
            let c = compact_layout(w, h);
            if c.lanes.contains(x, y) {
                Some(Pane::Lanes)
            } else if c.findings.contains(x, y) {
                Some(Pane::Findings)
            } else if y == c.bar_y || y == c.bar_y + 1 {
                Some(Pane::Approvals)
            } else {
                None
            }
        }
        LayoutKind::Minimum => None,
    }
}

/// What is under the mouse (no modal open).
pub fn hit(app: &App, x: i32, y: i32) -> Option<Hit> {
    if is_minimum(app.ui.size) {
        return None;
    }
    if let Some(h) = hint_hit(app, x, y) {
        return Some(h);
    }
    match app.ui.screen {
        Screen::Deck => deck_hit(app, x, y),
        _ => screens::hit(app, x, y),
    }
}

fn deck_hit(app: &App, x: i32, y: i32) -> Option<Hit> {
    let (w, h) = app.ui.size;
    let pane = pane_at(app, x, y)?;
    let compact = layout_kind(app.ui.size) == LayoutKind::Compact;
    match pane {
        Pane::Lanes => {
            let a = if compact { compact_layout(w, h).lanes } else { deck_layout(w, h).lanes };
            let first = if compact { a.y + 1 } else { a.y + 3 };
            let rows = lane_rows(app.ui.size) as i32;
            let i = y - first;
            if x > a.x && x < a.right() - 1 && (0..rows).contains(&i) {
                if let Some(l) = app.sorted_lanes().get(app.ui.lanes_off + i as usize) {
                    return Some(Hit::LaneRow(l.id));
                }
            }
            Some(Hit::Pane(Pane::Lanes))
        }
        Pane::Findings => {
            let a = if compact { compact_layout(w, h).findings } else { deck_layout(w, h).findings };
            let i = if compact { y - (a.y + 1) } else { (y - (a.y + 1)).div_euclid(2) };
            let rows = finding_rows(app.ui.size) as i32;
            if x > a.x && x < a.right() - 1 && y > a.y && y < a.bottom() - 1 && (0..rows).contains(&i) {
                let idx = app.ui.findings_off + i as usize;
                if idx < app.findings.len() {
                    return Some(Hit::Finding(idx));
                }
            }
            Some(Hit::Pane(Pane::Findings))
        }
        Pane::Approvals => {
            if compact {
                let c = compact_layout(w, h);
                let ap = app.selected_approval()?;
                if y == c.bar_y + 1 {
                    let ax = c.w - 27;
                    let spans = approval_chip_spans(ax, false);
                    if let Some(k) = spans.iter().take(2).position(|(a, b)| x >= *a && x < *b) {
                        return Some(Hit::ApprovalChip(ap.id, k));
                    }
                }
                return Some(Hit::Approval(ap.id));
            }
            let a = deck_layout(w, h).approvals;
            let i = (y - (a.y + 1)).div_euclid(4);
            let row = (y - (a.y + 1)).rem_euclid(4);
            let rows = approval_rows(app.ui.size) as i32;
            if y > a.y && y < a.bottom() - 1 && (0..rows).contains(&i) && row < 3 {
                if let Some(ap) = app.approvals.get(app.ui.approvals_off + i as usize) {
                    let sel = app.selected_approval().map(|s| s.id) == Some(ap.id);
                    if sel && row == 2 && ap.sent.is_none() {
                        let narrow = a.w < 44;
                        let tx = if narrow { a.x + 6 } else { a.x + 13 };
                        if let Some(k) = approval_chip_spans(tx, approval_keys_short(a.w)).iter().position(|(p, q)| x >= *p && x < *q) {
                            return Some(Hit::ApprovalChip(ap.id, k));
                        }
                    }
                    return Some(Hit::Approval(ap.id));
                }
            }
            Some(Hit::Pane(Pane::Approvals))
        }
        p => Some(Hit::Pane(p)),
    }
}

/// The screen rect of a lane's row, when it is visible (effects are spawned there).
pub fn lane_row_rect(app: &App, id: i64) -> Option<Rect> {
    if app.ui.screen != Screen::Deck {
        return None;
    }
    let (w, h) = app.ui.size;
    let idx = app.sorted_lanes().iter().position(|l| l.id == id)?;
    let rows = lane_rows(app.ui.size);
    if idx < app.ui.lanes_off || idx >= app.ui.lanes_off + rows {
        return None;
    }
    let vi = (idx - app.ui.lanes_off) as i32;
    let a = match layout_kind(app.ui.size) {
        LayoutKind::Minimum => return None,
        LayoutKind::Compact => {
            let l = compact_layout(w, h).lanes;
            Area::new(l.x + 1, l.y + 1 + vi, l.w - 3, 1)
        }
        _ => {
            let l = deck_layout(w, h).lanes;
            Area::new(l.x + 2, l.y + 3 + vi, l.w - 4, 1)
        }
    };
    Some(a.rect())
}

/// A lane's row (from the gutter) and its note cell, for `Fx::lane`.
pub fn lane_row_rects(app: &App, id: i64) -> Option<(Rect, Rect)> {
    let row = lane_row_rect(app, id)?;
    let skip = match layout_kind(app.ui.size) {
        LayoutKind::Compact => 3 + 17 + 19 + 6,
        _ => 3 + 17 + 16 + 6,
    };
    let note = Rect::new(row.x + skip.min(row.width), row.y, row.width.saturating_sub(skip), 1);
    Some((row, note))
}

/// The detail pane's inside (the first screen's animated grid).
pub fn detail_rect(app: &App) -> Option<Rect> {
    let (w, h) = app.ui.size;
    match layout_kind(app.ui.size) {
        LayoutKind::Deck | LayoutKind::Wide if app.ui.screen == Screen::Deck => Some(deck_layout(w, h).detail.inner().rect()),
        _ => None,
    }
}

/// The findings pane's inside (data rain, batched reveals, ripples).
pub fn findings_rect(app: &App) -> Option<Rect> {
    if app.ui.screen != Screen::Deck {
        return None;
    }
    let (w, h) = app.ui.size;
    match layout_kind(app.ui.size) {
        LayoutKind::Minimum => None,
        LayoutKind::Compact => Some(compact_layout(w, h).findings.inner().rect()),
        _ => Some(deck_layout(w, h).findings.inner().rect()),
    }
}

/// The newest finding's text row (decrypt reveal).
pub fn newest_finding_rect(app: &App) -> Option<Rect> {
    if app.ui.findings_off != 0 {
        return None;
    }
    let a = findings_rect(app)?;
    let compact = layout_kind(app.ui.size) == LayoutKind::Compact;
    Some(if compact { Rect::new(a.x + 1 + 23, a.y, a.width.saturating_sub(25), 1) } else { Rect::new(a.x + 1 + 7, a.y + 1, a.width.saturating_sub(10), 1) })
}

/// The header logotype (the anvil egg strikes it).
pub fn logo_rect(app: &App) -> Option<Rect> {
    match layout_kind(app.ui.size) {
        LayoutKind::Deck | LayoutKind::Wide if app.ui.screen == Screen::Deck => Some(Rect::new(2, 0, 42, 3)),
        LayoutKind::Minimum => None,
        _ => Some(Rect::new(1, 0, 10, 1)),
    }
}

/// Where the chase graph draws (the `g` screen, or the wide layout's pane).
pub fn graph_rect(app: &App) -> Option<Rect> {
    let (w, h) = app.ui.size;
    if is_minimum(app.ui.size) {
        return None;
    }
    if app.ui.screen == Screen::Graph {
        return Some(Area::new(0, 2, w as i32, h as i32 - 3).rect());
    }
    deck_layout(w, h).graph.filter(|_| layout_kind(app.ui.size) == LayoutKind::Wide).map(|g| g.inner().rect())
}

/// Where the network map draws (the `M` screen).
pub fn map_rect(app: &App) -> Option<Rect> {
    if is_minimum(app.ui.size) || app.ui.screen != Screen::Map {
        return None;
    }
    Some(screen_area(app.ui.size).rect())
}

/// Draw a whole frame of the App's widgets into `buf` (no effects; see `draw`).
pub fn render(app: &App, area: Rect, buf: &mut Buffer) {
    let p = app.paint();
    let size = (area.width, area.height);
    let mut cv = Canvas::new(buf);
    cv.fill(Area::from(area), p.bg(Token::Void));
    if area.width == 0 || area.height == 0 {
        return;
    }
    match layout_kind(size) {
        LayoutKind::Minimum => deck::minimum(&mut cv, &p, app, size),
        kind => {
            match app.ui.screen {
                Screen::Deck if kind == LayoutKind::Compact => deck::compact(&mut cv, &p, app, size),
                Screen::Deck => deck::deck(&mut cv, &p, app, size),
                _ => screens::render(&mut cv, &p, app, size),
            }
            deck::toasts(&mut cv, &p, app, size);
            modal::render(&mut cv, &p, app, size);
        }
    }
}

/// The whole frame pipeline: widgets, effects (advanced by the wall-clock time since the last frame; the
/// F12 overlay is `Fx`'s), then the palette finaliser (`Theme::finalize`: tier mapping, calm swaps, the
/// select bar, no-colour attributes, glyph tiers) as the last step.
pub fn draw(app: &mut App, buf: &mut Buffer, area: Rect, since_last: Duration) {
    render(app, area, buf);
    app.fx.render(buf, area, since_last);
    app.theme().finalize(buf, area, app.settings.glyphs);
}
