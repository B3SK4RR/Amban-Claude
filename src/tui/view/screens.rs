//! Full-screen views (Enter / `g` / `L` / `o` / `t`; Esc returns): the lane detail, findings by
//! severity (accordions), the chase graph, everything we tried (pagination), host dossiers
//! (carousel of cards with tree views) and the facts tree. Each has the compact header, the forge
//! rail and its own key hints.
use super::deck::{self, header};
use super::{log_rows, screen_area, screen_hints, Hit};
use crate::fact::model::{FactKind, ScopeStatus, Severity};
use crate::tui::app::{App, FactView, Screen};
use crate::tui::theme::Token;
use crate::tui::widgets::canvas::{Area, Canvas};
use crate::tui::widgets::chrome;
use crate::tui::widgets::containers::{self, accordion_header, carousel_shift, TreeRow};
use crate::tui::widgets::controls::{key_hints, pagination, pagination_spans};
use crate::tui::widgets::feedback;
use crate::tui::widgets::frame::{Frame, PaneState};
use crate::tui::widgets::rows::{self, LaneLook};
use crate::tui::widgets::{marquee, Paint};
use ratatui::style::Modifier;

const SEVERITIES: [Severity; 5] = [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info];

pub fn render(cv: &mut Canvas, p: &Paint, app: &App, size: (u16, u16)) {
    let (w, h) = (size.0 as i32, size.1 as i32);
    chrome::header_compact(cv, p, w, &header(app));
    chrome::forge_rail(cv, p, 0, 1, w);
    let a = screen_area(size);
    match app.ui.screen {
        Screen::Detail => deck::detail_pane(cv, p, app, a, PaneState::Focus),
        Screen::Findings => findings(cv, p, app, a),
        Screen::Graph => graph(cv, p, app, a),
        Screen::Map => map(cv, p, app, a),
        Screen::Log => lane_log(cv, p, app, a),
        Screen::Dossier => dossier(cv, p, app, a),
        Screen::Facts => facts(cv, p, app, a),
        Screen::Deck => {}
    }
    let hints = screen_hints(app);
    let v: Vec<(&str, &str)> = hints.iter().map(|(k, l, _)| (k.as_str(), *l)).collect();
    let hover = match app.ui.hover {
        Some(Hit::Hint(i)) => Some(i),
        _ => None,
    };
    key_hints(cv, p, 2, h - 1, w - 4, &v, hover);
}

/// The findings view's rows: per severity a header, then its findings when open.
/// `(Some(group), None)` is a header; `(Some(group), Some(index))` a finding (newest-first index).
fn findings_rows(app: &App) -> Vec<(usize, Option<usize>)> {
    let fs = app.findings_newest();
    let mut out = Vec::new();
    for (g, open) in app.ui.sev_open.iter().enumerate() {
        out.push((g, None));
        if *open {
            for (i, f) in fs.iter().enumerate() {
                if group_of(f.severity) == g {
                    out.push((g, Some(i)));
                }
            }
        }
    }
    out
}

fn group_of(s: Severity) -> usize {
    match s {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        _ => 4,
    }
}

fn findings_offset(app: &App, rows: &[(usize, Option<usize>)], visible: usize) -> usize {
    let cur = rows.iter().position(|(g, i)| *g == app.ui.sev_cursor && i.is_none()).unwrap_or(0);
    cur.saturating_sub(visible.saturating_sub(4))
}

fn findings(cv: &mut Canvas, p: &Paint, app: &App, a: Area) {
    let fs = app.findings_newest();
    let right = format!("{} · by severity", fs.len());
    let rows = findings_rows(app);
    let visible = (a.h - 2).max(0) as usize;
    let off = findings_offset(app, &rows, visible);
    Frame::pane("FINDINGS", PaneState::Focus).right(&right).scroll(off, visible, rows.len()).draw(cv, p, a);
    if fs.is_empty() {
        feedback::empty_state(cv, p, a.inner(), None, "no findings yet", "this fills as lanes finish", Token::VoidRaised);
        return;
    }
    let x = a.x + 1;
    let w = a.w - 3;
    for (vi, (g, item)) in rows.iter().skip(off).take(visible).enumerate() {
        let y = a.y + 1 + vi as i32;
        match item {
            None => {
                let (tag, tok) = rows::severity(SEVERITIES[*g]);
                let n = fs.iter().filter(|f| group_of(f.severity) == *g).count();
                let count = format!("{} finding{}", n, if n == 1 { "" } else { "s" });
                let hover = app.ui.hover == Some(Hit::Accordion(*g));
                accordion_header(cv, p, x, y, w, app.ui.sev_open[*g], tag, tok, &count, hover, app.ui.sev_cursor == *g);
            }
            Some(i) => {
                let f = fs[*i];
                let on = |t: Token| p.on(t, Token::VoidRaised);
                cv.text(x + 3, y, "│", on(Token::Beskar3));
                if f.bounty {
                    cv.set(x + 5, y, '◆', on(Token::Gold).add_modifier(Modifier::BOLD));
                }
                marquee::draw(cv, p, x + 7, y, 16, &f.lane, on(Token::Text), false);
                marquee::draw(cv, p, x + 24, y, 24, &f.location, on(Token::TextDim), false);
                marquee::draw(cv, p, x + 49, y, w - 49 - 6, &f.text, on(if f.bounty { Token::Gold } else { Token::Text }), false);
                cv.rtext(x + w - 1, y, &rows::mmss(app.now.saturating_sub(f.at) / 1000), on(Token::TextDim));
            }
        }
    }
}

fn graph(cv: &mut Canvas, p: &Paint, app: &App, a: Area) {
    if app.facts.is_empty() {
        Frame::pane("CHASE GRAPH", PaneState::Focus).draw(cv, p, a);
        feedback::empty_state(cv, p, a.inner(), None, "no facts yet", "the chase starts at the seed", Token::VoidRaised);
        return;
    }
    let theme = p.theme;
    app.graph.borrow_mut().render(a.rect(), cv.buffer(), &theme, p.t, false);
}

/// The network map: the seed's /24 as dots, hosts lit by scope.
fn map(cv: &mut Canvas, p: &Paint, app: &App, a: Area) {
    if !app.facts.iter().any(|f| f.kind == FactKind::Host) {
        Frame::pane("NETWORK MAP", PaneState::Focus).draw(cv, p, a);
        feedback::empty_state(cv, p, a.inner(), None, "no hosts yet", "the map lights up as hosts are found", Token::VoidRaised);
        return;
    }
    let theme = p.theme;
    app.netmap.borrow_mut().render(a.rect(), cv.buffer(), &theme, p.t);
}

fn lane_log(cv: &mut Canvas, p: &Paint, app: &App, a: Area) {
    let lanes = app.log_lanes();
    let per = log_rows(app.ui.size);
    let pages = lanes.len().div_ceil(per).max(1);
    let page = app.ui.log_page.min(pages - 1);
    let right = format!("{} runs", lanes.len());
    Frame::pane("EVERYTHING WE TRIED", PaneState::Focus).right(&right).draw(cv, p, a);
    let x = a.x + 2;
    let head = p.on(Token::Beskar4, Token::VoidRaised);
    cv.text(x + 2, a.y + 1, "LANE", head);
    cv.text(x + 22, a.y + 1, "STATE", head);
    cv.rtext(x + 37, a.y + 1, "TIME", head);
    cv.text(x + 40, a.y + 1, "SUBJECT", head);
    cv.text(x + 63, a.y + 1, "REASON", head);
    let on = |t: Token| p.on(t, Token::VoidRaised);
    for (i, l) in lanes.iter().skip(page * per).take(per).enumerate() {
        let y = a.y + 3 + i as i32;
        let look = l.look();
        let (g, gt) = look.glyph();
        cv.set(x, y, g, on(gt));
        marquee::draw(cv, p, x + 2, y, 19, &l.lane, on(Token::Text), false);
        let st = match look {
            LaneLook::Done => Token::SignalHi,
            LaneLook::Failed => Token::Alarm,
            LaneLook::Ready => Token::Gold,
            LaneLook::Waiting => Token::Ion,
            LaneLook::Running => Token::Ember,
            _ => Token::TextDim,
        };
        cv.text(x + 22, y, look.word(), on(st));
        let t = l.time_secs(app.now).map(rows::mmss).unwrap_or_default();
        cv.rtext(x + 37, y, &t, on(Token::TextDim));
        marquee::draw(cv, p, x + 40, y, 22, &l.subject, on(Token::TextDim), false);
        marquee::draw(cv, p, x + 63, y, a.w - 63 - 6, &l.note(), on(Token::TextDim), false);
    }
    if lanes.is_empty() {
        feedback::empty_state(cv, p, a.inner(), None, "nothing tried yet", "every lane run lands here, negatives included", Token::VoidRaised);
    }
    let summary = format!("page {} of {} · {} runs", page + 1, pages, lanes.len());
    pagination(cv, p, x, a.bottom() - 2, page, pages, &summary);
}

/// Hosts in the dossier: the facts grouped by the host part of their subject.
fn dossier(cv: &mut Canvas, p: &Paint, app: &App, a: Area) {
    let hosts = app.hosts();
    let n = hosts.len();
    let (cur, prev, since) = app.ui.dossier;
    let cur = cur.min(n.saturating_sub(1));
    let right = if n == 0 { String::new() } else { format!("host {} of {}", cur + 1, n) };
    Frame::pane("DOSSIER", PaneState::Focus).right(&right).draw(cv, p, a);
    if n == 0 {
        feedback::empty_state(cv, p, a.inner(), None, "no hosts yet", "one card per host, as facts arrive", Token::VoidRaised);
        return;
    }
    let inner = Area::new(a.x + 1, a.y + 1, a.w - 2, a.h - 2);
    let shift = carousel_shift(prev.min(n - 1), cur, since, p.t, p.calm(), inner.w - 4);
    containers::carousel(cv, p, inner, cur, n, shift, |cv, area, i| host_card(cv, p, app, area, i, &hosts[i].0, &hosts[i].1, n));
}

#[allow(clippy::too_many_arguments)]
fn host_card(cv: &mut Canvas, p: &Paint, _app: &App, a: Area, i: usize, host: &str, facts: &[&FactView], n: usize) {
    let bounty = facts.iter().any(|f| matches!(f.kind, FactKind::Cred | FactKind::Handoff));
    let scope = facts.iter().find(|f| f.kind == FactKind::Host).map(|f| f.scope).unwrap_or(ScopeStatus::InScope);
    let title = format!("HOST {} OF {}", i + 1, n);
    let scope_word = match scope {
        ScopeStatus::InScope => "in scope",
        ScopeStatus::PendingApproval => "pending scope",
        ScopeStatus::ThirdParty => "third party",
        ScopeStatus::OutOfScope => "out of scope",
    };
    let inner = containers::card(cv, p, a, &title, Token::SignalHi, scope_word, bounty, PaneState::Rest);
    let on = |t: Token| p.on(t, Token::VoidRaised);
    cv.text_w(inner.x, inner.y + 1, inner.w, host, on(Token::Text).add_modifier(Modifier::BOLD));
    let ports: Vec<String> = facts.iter().filter(|f| f.kind == FactKind::Port).filter_map(|f| f.summary.split(':').nth(1).and_then(|s| s.split('/').next()).map(|s| s.to_string())).collect();
    cv.text_w(inner.x, inner.y + 3, inner.w, &if ports.is_empty() { "no open ports yet".to_string() } else { ports.join("  ") }, if ports.is_empty() { on(Token::TextDim) } else { on(Token::Signal).add_modifier(Modifier::BOLD) });
    let svcs: Vec<&str> = facts.iter().filter(|f| f.kind == FactKind::Service).map(|f| f.summary.as_str()).collect();
    marquee::draw(cv, p, inner.x, inner.y + 4, inner.w, &svcs.join(" · "), on(Token::TextDim), false);
    let mut rows = Vec::new();
    let mut kinds: Vec<FactKind> = Vec::new();
    for f in facts {
        if !kinds.contains(&f.kind) {
            kinds.push(f.kind);
        }
    }
    for k in kinds {
        let ks: Vec<&&FactView> = facts.iter().filter(|f| f.kind == k).collect();
        let kname: &'static str = k.into();
        rows.push(TreeRow { depth: 0, expander: Some(true), label: kname.to_string(), sub: format!("{}", ks.len()), label_tok: Token::Text, sub_tok: Token::TextDim });
        for f in ks {
            let secret = matches!(f.kind, FactKind::Cred | FactKind::Handoff);
            rows.push(TreeRow { depth: 1, expander: None, label: f.summary.clone(), sub: String::new(), label_tok: if secret { Token::Gold } else { Token::Text }, sub_tok: Token::TextDim });
        }
    }
    let ty = inner.y + 6;
    containers::tree(cv, p, Area::new(inner.x, ty, inner.w, inner.bottom() - ty), &rows, 0, None, None);
}

/// The facts tree: host → kind → facts.
pub fn fact_tree(app: &App) -> Vec<TreeRow> {
    let mut rows = Vec::new();
    for (host, facts) in app.hosts() {
        let scope = facts.iter().find(|f| f.kind == FactKind::Host).map(|f| f.scope);
        let sub = match scope {
            Some(ScopeStatus::InScope) | None => format!("{} facts", facts.len()),
            Some(ScopeStatus::PendingApproval) => "pending scope".to_string(),
            Some(ScopeStatus::ThirdParty) => "third party".to_string(),
            Some(ScopeStatus::OutOfScope) => "out of scope".to_string(),
        };
        let sub_tok = if scope == Some(ScopeStatus::PendingApproval) { Token::Ion } else { Token::Signal };
        rows.push(TreeRow { depth: 0, expander: Some(true), label: host.clone(), sub, label_tok: Token::Text, sub_tok });
        let mut kinds: Vec<FactKind> = Vec::new();
        for f in &facts {
            if !kinds.contains(&f.kind) {
                kinds.push(f.kind);
            }
        }
        for k in kinds {
            let ks: Vec<&&FactView> = facts.iter().filter(|f| f.kind == k).collect();
            let kname: &'static str = k.into();
            rows.push(TreeRow { depth: 1, expander: Some(true), label: kname.to_string(), sub: ks.len().to_string(), label_tok: Token::Beskar5, sub_tok: Token::TextDim });
            for f in ks {
                let secret = matches!(f.kind, FactKind::Cred | FactKind::Handoff);
                let label = f.summary.strip_prefix(&format!("{} ", kname)).unwrap_or(&f.summary).to_string();
                rows.push(TreeRow {
                    depth: 2,
                    expander: None,
                    label,
                    sub: if secret { "◆ → wbird".to_string() } else { String::new() },
                    label_tok: if secret { Token::Gold } else { Token::Text },
                    sub_tok: Token::Gold,
                });
            }
        }
    }
    rows
}

fn facts(cv: &mut Canvas, p: &Paint, app: &App, a: Area) {
    let rows = fact_tree(app);
    let visible = (a.h - 2).max(0) as usize;
    let off = app.ui.facts_off.min(rows.len().saturating_sub(visible));
    let right = format!("{} facts", app.facts.len());
    Frame::pane("FACTS", PaneState::Focus).right(&right).scroll(off, visible, rows.len()).draw(cv, p, a);
    if rows.is_empty() {
        feedback::empty_state(cv, p, a.inner(), None, "no facts yet", "every fact the hunt learns lands here", Token::VoidRaised);
        return;
    }
    let hover = match app.ui.hover {
        Some(Hit::Tree(i)) => Some(i),
        _ => None,
    };
    containers::tree(cv, p, Area::new(a.x + 1, a.y + 1, a.w - 3, a.h - 2), &rows, off, Some(app.ui.facts_sel.min(rows.len() - 1)), hover);
}

/// Hits on a full-screen view (key hints are tested first by the caller).
pub fn hit(app: &App, x: i32, y: i32) -> Option<Hit> {
    let a = screen_area(app.ui.size);
    if !a.contains(x, y) {
        return None;
    }
    match app.ui.screen {
        Screen::Findings => {
            let rows = findings_rows(app);
            let visible = (a.h - 2).max(0) as usize;
            let off = findings_offset(app, &rows, visible);
            let i = (y - a.y - 1) as usize + off;
            match rows.get(i) {
                Some((g, None)) if y > a.y => Some(Hit::Accordion(*g)),
                Some((_, Some(f))) if y > a.y => Some(Hit::Finding(*f)),
                _ => None,
            }
        }
        Screen::Facts => {
            let n = super::fact_tree_len(app);
            let visible = (a.h - 2).max(0) as usize;
            let off = app.ui.facts_off.min(n.saturating_sub(visible));
            let i = (y - a.y - 1) as usize + off;
            (y > a.y && i < n).then_some(Hit::Tree(i))
        }
        Screen::Dossier => {
            let inner = Area::new(a.x + 1, a.y + 1, a.w - 2, a.h - 2);
            let my = inner.y + (inner.h - 2) / 2;
            if y == my && x == inner.x + 1 {
                Some(Hit::CarouselPrev)
            } else if y == my && x == inner.right() - 2 {
                Some(Hit::CarouselNext)
            } else {
                None
            }
        }
        Screen::Log => {
            let per = log_rows(app.ui.size);
            let pages = app.lanes.len().div_ceil(per).max(1);
            let page = app.ui.log_page.min(pages - 1);
            if y != a.bottom() - 2 {
                return None;
            }
            let (prev, items, next) = pagination_spans(a.x + 2, page, pages);
            if x >= prev.0 && x < prev.1 {
                return Some(Hit::Page(page.saturating_sub(1)));
            }
            if x >= next.0 && x < next.1 {
                return Some(Hit::Page((page + 1).min(pages - 1)));
            }
            items.iter().find(|((a0, a1), it)| x >= *a0 && x < *a1 && it.is_some()).and_then(|(_, it)| it.map(Hit::Page))
        }
        _ => None,
    }
}
