//! Layout A: the command deck at 120x40 and up, the wide form with the chase-graph pane, the 80x24 compact
//! form and the minimum screen, plus the toast stack and the F12 overlay.
use super::{compact_hints, compact_layout, deck_hints, deck_layout, finding_rows, Hit};
use crate::event::ApprovalKind;
use crate::tui::app::{kind_word, App, ApprovalView, FindingView, LaneView, Pane, Screen};
use crate::tui::theme::Token;
use crate::tui::widgets::canvas::{Area, Canvas};
use crate::tui::widgets::chrome::{self, HeaderData, StatusData};
use crate::tui::widgets::controls::{chip, key_hints, Interaction};
use crate::tui::widgets::feedback::{self, ToastView};
use crate::tui::widgets::frame::{Edge, Frame, PaneState};
use crate::tui::widgets::rows::{self, ApprovalData, Cols, FindingData, LaneLook, LaneRowData};
use crate::tui::widgets::{logo, marquee, spinner, Paint};
use ratatui::style::Modifier;

/// The header band's data.
pub fn header<'a>(app: &'a App) -> HeaderData<'a> {
    HeaderData {
        target: if app.hunt.target.is_empty() { "—" } else { &app.hunt.target },
        host: app.hunt.host.as_deref(),
        mode: app.hunt.mode,
        scope: if app.hunt.scope.is_empty() { "—" } else { &app.hunt.scope },
        elapsed: app.elapsed(),
        found: app.findings.len(),
        bounties: app.bounties(),
        counts: app.counts(),
    }
}

/// A pane's frame state: focused (heavy `focus`), hovered (`beskar-4`) or at rest.
pub fn pane_state(app: &App, pane: Pane) -> PaneState {
    if app.ui.screen == Screen::Deck && app.ui.focus == pane {
        return PaneState::Focus;
    }
    let hovered = match app.ui.hover {
        Some(Hit::Pane(p)) => p == pane,
        Some(Hit::LaneRow(_)) => pane == Pane::Lanes,
        Some(Hit::Finding(_)) => pane == Pane::Findings,
        Some(Hit::Approval(_) | Hit::ApprovalChip(..)) => pane == Pane::Approvals,
        _ => false,
    };
    if hovered {
        PaneState::Hover
    } else {
        PaneState::Rest
    }
}

fn pressed(app: &App, h: Hit) -> bool {
    matches!(app.ui.pressed, Some((p, _, _)) if p == h)
}

fn row_state(app: &App, h: Hit, selected: bool) -> Interaction {
    if pressed(app, h) {
        Interaction::Active
    } else if selected {
        Interaction::Selected
    } else if app.ui.hover == Some(h) {
        Interaction::Hover
    } else {
        Interaction::Rest
    }
}

/// Layout A.
pub fn deck(cv: &mut Canvas, p: &Paint, app: &App, size: (u16, u16)) {
    let d = deck_layout(size.0, size.1);
    chrome::header_band(cv, p, d.w, &header(app));
    chrome::forge_rail(cv, p, 0, 3, d.w);
    lanes_pane(cv, p, app, d.lanes, Cols::deck(d.lanes.w), true);
    detail_pane(cv, p, app, d.detail, pane_state(app, Pane::Detail));
    findings_pane(cv, p, app, d.findings);
    approvals_pane(cv, p, app, d.approvals);
    if let Some(g) = d.graph {
        graph_pane(cv, p, app, g);
    }
    status(cv, p, app, d.status_y, d.w);
    hints(cv, p, app, &deck_hints(app), 2, d.hints_y, d.w - 4);
}

/// The 80x24 form.
pub fn compact(cv: &mut Canvas, p: &Paint, app: &App, size: (u16, u16)) {
    let c = compact_layout(size.0, size.1);
    chrome::header_compact(cv, p, c.w, &header(app));
    chrome::forge_rail(cv, p, 0, 1, c.w);
    lanes_pane(cv, p, app, c.lanes, Cols::COMPACT, false);
    // findings: round frame, one line each
    let fs = app.findings_newest();
    let rows = finding_rows(size);
    let off = app.ui.findings_off.min(fs.len().saturating_sub(rows));
    let title = format!("FINDINGS {}", fs.len());
    Frame::pane(&title, super::deck::pane_state(app, Pane::Findings)).right("⏎ all").scroll(off, rows, fs.len()).draw(cv, p, c.findings);
    for (i, f) in fs.iter().skip(off).take(rows).enumerate() {
        let idx = off + i;
        let st = row_state(app, Hit::Finding(idx), app.ui.focus == Pane::Findings && app.ui.sel_finding == idx);
        rows::finding_line(cv, p, 2, c.findings.y + 1 + i as i32, c.w - 4, &finding_data(app, f), st);
    }
    if fs.is_empty() {
        feedback::empty_state(cv, p, c.findings.inner(), None, "no findings yet", &running_line(app), Token::VoidRaised);
    }
    // the first approval as a two-line bar
    let pending = app.approvals.len();
    match app.selected_approval() {
        Some(ap) => {
            let d = approval_data(app, ap);
            rows::approval_bar(cv, p, c.bar_y, c.w, pending, &d);
            if app.ui.focus == Pane::Approvals {
                cv.set(0, c.bar_y, '▌', p.on(Token::Focus, Token::VoidSelect));
                cv.set(0, c.bar_y + 1, '▌', p.on(Token::Focus, Token::VoidSelect));
            }
        }
        None => {
            cv.fill(Area::new(0, c.bar_y, c.w, 2), p.bg(Token::VoidRaised));
            cv.text(2, c.bar_y, "✓", p.on(Token::SignalHi, Token::VoidRaised).add_modifier(Modifier::BOLD));
            cv.text(4, c.bar_y, "nothing needs you", p.on(Token::Text, Token::VoidRaised).add_modifier(Modifier::BOLD));
            cv.text(4, c.bar_y + 1, "new hosts and fixes show up here", p.on(Token::TextDim, Token::VoidRaised));
        }
    }
    hints(cv, p, app, &compact_hints(app), 1, c.hints_y, c.w - 2);
}

/// The minimum screen: the hunt keeps running underneath.
pub fn minimum(cv: &mut Canvas, p: &Paint, app: &App, size: (u16, u16)) {
    let (w, h) = (size.0 as i32, size.1 as i32);
    let mut f = Frame::pane("", PaneState::Rest);
    f.fill = None;
    f.draw(cv, p, Area::new(0, 0, w, h));
    logo::bar(cv, p, (w - logo::BAR_W) / 2, 2);
    let c = app.counts();
    let lines: [(String, Token, bool); 5] = [
        (format!("terminal {}×{}", w, h), Token::Text, true),
        ("beskar needs 80×24".to_string(), Token::TextDim, false),
        (String::new(), Token::Text, false),
        ("the hunt keeps running".to_string(), Token::TextDim, false),
        (format!("{} running · {} ready · {} waiting", c[LaneLook::Running.index()], c[LaneLook::Ready.index()], c[LaneLook::Waiting.index()]), Token::Gold, false),
    ];
    cv.clipped(Area::new(1, 1, w - 2, h - 2), |cv| {
        for (i, (s, t, b)) in lines.iter().enumerate() {
            if !s.is_empty() {
                cv.ctext(w / 2, 4 + i as i32, s, if *b { p.bold(*t) } else { p.fg(*t) });
            }
        }
        key_hints(cv, p, (w - 22) / 2, h - 2, 26, &[("", "resize, or"), ("q", "quit")], None);
    });
}

fn hints(cv: &mut Canvas, p: &Paint, app: &App, items: &[(String, &'static str, crate::tui::keymap::Action)], x: i32, y: i32, w: i32) {
    let v: Vec<(&str, &str)> = items.iter().map(|(k, l, _)| (k.as_str(), *l)).collect();
    let hover = match app.ui.hover {
        Some(Hit::Hint(i)) => Some(i),
        _ => None,
    };
    key_hints(cv, p, x, y, w, &v, hover);
}

/// The status line: the newest event.
pub fn status(cv: &mut Canvas, p: &Paint, app: &App, y: i32, w: i32) {
    let right = format!("mouse {} · {} fps", if app.settings.mouse { "on" } else { "off" }, app.fx.fps());
    let (at, kind, text) = match app.status() {
        Some(e) => (e.at, e.kind, e.text.as_str()),
        None => (0, "ready", "waiting for the engine"),
    };
    chrome::status_line(cv, p, y, w, &StatusData { at, kind, text, right: &right });
}

fn running_line(app: &App) -> String {
    let n = app.counts()[LaneLook::Running.index()];
    format!("{} lane{} running", n, if n == 1 { "" } else { "s" })
}

/// The lanes pane: title, `n of N`, column heads (deck), lane rows, scrollbar.
pub fn lanes_pane(cv: &mut Canvas, p: &Paint, app: &App, a: Area, cols: Cols, heads: bool) {
    let lanes = app.sorted_lanes();
    let rows = (a.h - if heads { 4 } else { 2 }).max(0) as usize;
    let off = app.ui.lanes_off.min(lanes.len().saturating_sub(rows));
    let shown = rows.min(lanes.len() - off);
    let filtered = app.ui.filter.iter().any(|f| !f);
    let right = if filtered { format!("{} of {} · filtered", shown, lanes.len()) } else { format!("{} of {}", shown, app.lanes.len()) };
    Frame::pane("LANES", pane_state(app, Pane::Lanes)).right(&right).scroll(off, rows, lanes.len()).draw(cv, p, a);
    let (gx, w) = if heads { (a.x + 2, a.w - 4) } else { (a.x + 1, a.w - 3) };
    let mut first = a.y + 1;
    if heads {
        let hy = a.y + 1;
        let st = p.on(Token::Beskar4, Token::VoidRaised);
        cv.text(gx + 3, hy, "LANE", st);
        if cols.subject > 0 {
            cv.text(gx + 3 + cols.id + 1, hy, "SUBJECT", st);
        }
        let tx = gx + 3 + cols.id + 1 + if cols.subject > 0 { cols.subject + 1 } else { 0 };
        cv.rtext(tx + cols.time - 1, hy, "TIME", st);
        cv.text(tx + cols.time + 1, hy, "NOTE", st);
        first = a.y + 3;
    }
    for (i, l) in lanes.iter().skip(off).take(shown).enumerate() {
        let st = row_state(app, Hit::LaneRow(l.id), app.ui.sel_lane == Some(l.id));
        lane_row(cv, p, app, l, gx, first + i as i32, w, cols, st);
    }
    if lanes.is_empty() {
        let (b, d) = if app.lanes.is_empty() { ("no lanes yet", "lanes start once the seed is classified") } else { ("no lanes match the filter", "/ changes the filter") };
        feedback::empty_state(cv, p, Area::new(a.x + 1, first, a.w - 2, a.bottom() - 1 - first), None, b, d, Token::VoidRaised);
    }
}

/// One lane row from its view.
#[allow(clippy::too_many_arguments)]
pub fn lane_row(cv: &mut Canvas, p: &Paint, app: &App, l: &LaneView, x: i32, y: i32, w: i32, cols: Cols, st: Interaction) {
    let note = l.note();
    let d = LaneRowData {
        id: &l.lane,
        subject: &l.subject,
        look: l.look(),
        secs: l.time_secs(app.now),
        note: &note,
        progress: l.progress_label(),
        spin: l.spin(),
        phase: l.phase(),
        age_ms: l.age_ms(app.now),
    };
    rows::lane_row(cv, p, x, y, w, &d, cols, st);
}

/// The detail pane: the selected lane's subject, argv, progress, rate and its live ring.
pub fn detail_pane(cv: &mut Canvas, p: &Paint, app: &App, a: Area, state: PaneState) {
    let Some(l) = app.selected_lane() else {
        Frame::pane("DETAIL", state).draw(cv, p, a);
        let step = lifecycle_step(app);
        let inner = a.inner();
        let steps = ["seed", "sweep", "chase", "fixpoint", "report"];
        let sw = 5 * 3 + steps.iter().map(|s| s.len() as i32).sum::<i32>() + 4 * 6;
        feedback::stepper(cv, p, inner.x + ((inner.w - sw) / 2).max(1), inner.y + inner.h / 2 - 2, &steps, step.0, step.1);
        feedback::empty_state(cv, p, Area::new(inner.x, inner.y + inner.h / 2, inner.w, 3), None, "no lane selected", "lanes appear as the hunt finds work", Token::VoidRaised);
        return;
    };
    let look = l.look();
    let ix = a.x + 2;
    let iw = a.w - 5;
    let ring_rows = (a.h - 9).max(0) as usize;
    let total = l.tail.len();
    let off = app.ui.detail_off.min(total.saturating_sub(ring_rows));
    let first = total.saturating_sub(ring_rows + off);
    let mut f = Frame::pane(&l.lane, state);
    f.title_token = Token::SignalHi;
    f.scroll(first, ring_rows, total).draw(cv, p, a);
    // right label: spinner + `running m:ss`, or the state and its time
    let secs = l.time_secs(app.now).unwrap_or(0);
    let right = match look {
        LaneLook::Running => format!(" running {} ", rows::mmss(secs)),
        LaneLook::Waiting | LaneLook::Queued => format!(" {} ", look.word()),
        _ => format!(" {} {} ", look.word(), rows::mmss(secs)),
    };
    let rx = cv.rtext(a.right() - 4, a.y, &right, p.on(Token::Text, Token::VoidRaised));
    if look == LaneLook::Running {
        spinner::draw(cv, p, rx - 1, a.y, l.spin(), l.phase(), l.age_ms(app.now), Some(p.c(Token::VoidRaised)));
    } else {
        let (g, t) = look.glyph();
        cv.set(rx - 1, a.y, g, p.on(t, Token::VoidRaised).add_modifier(Modifier::BOLD));
    }
    let on = |t: Token| p.on(t, Token::VoidRaised);
    cv.text_w(ix, a.y + 1, iw, &l.subject, on(Token::Text).add_modifier(Modifier::BOLD));
    if let Some(argv) = &l.argv {
        marquee::draw(cv, p, ix, a.y + 2, iw, &format!("$ {}", argv), on(Token::Beskar4), state == PaneState::Focus);
    }
    // progress row
    let py = a.y + 4;
    match (look, l.progress_label()) {
        (LaneLook::Running, Some((frac, count))) => {
            let label = match &l.unit {
                Some(u) => format!("{} {}", count, u),
                None => count,
            };
            feedback::progress(cv, p, ix, py, iw - label.chars().count() as i32 - 2, frac, Some(p.c(Token::VoidRaised)));
            cv.rtext(ix + iw - 1, py, &label, on(Token::Text));
        }
        (LaneLook::Running, None) => {
            let label = match l.progress {
                Some((done, None)) => format!("{} done", crate::tui::app::short(done)),
                _ => "no progress reported".to_string(),
            };
            cv.text_w(ix, py, iw, &label, on(Token::TextDim));
        }
        (look, _) => {
            let (g, t) = look.glyph();
            cv.set(ix, py, g, on(t).add_modifier(Modifier::BOLD));
            let tok = match look {
                LaneLook::Failed => Token::Alarm,
                LaneLook::Done => Token::SignalHi,
                LaneLook::Ready => Token::Gold,
                LaneLook::Waiting => Token::Ion,
                _ => Token::TextDim,
            };
            let note = l.note();
            let text = if note.is_empty() { look.word().to_string() } else { format!("{} · {}", look.word(), note) };
            marquee::draw(cv, p, ix + 2, py, iw - 2, &text, on(tok), false);
            if look == LaneLook::Ready {
                let x = rows::ready_chip(cv, p, ix + iw - 15, py);
                cv.text(x, py, " ⇢ wbird", on(Token::Gold).add_modifier(Modifier::BOLD));
            }
        }
    }
    // sparkline, rate, loot, secrets
    let sy = a.y + 5;
    if !l.rate.is_empty() {
        let max = l.rate.iter().cloned().fold(0.0f32, f32::max).max(0.001);
        let series: Vec<f32> = l.rate.iter().rev().take(24).rev().map(|r| 0.15 + 0.85 * r / max).collect();
        let pad = 24usize.saturating_sub(series.len());
        let series: Vec<f32> = std::iter::repeat_n(0.0, pad).chain(series).collect();
        feedback::sparkline(cv, p, ix, sy, 12, &series, Token::Signal, Some(Token::VoidRaised));
        let rate = l.rate.last().copied().unwrap_or(0.0);
        cv.text(ix + 13, sy, &format!("{:.1}/s", rate), on(Token::TextDim));
    }
    if let Some(n) = l.looted {
        cv.text(ix + 21, sy, &format!("↓ {} looted", n), on(Token::Ember));
    }
    if let Some(n) = l.secrets {
        cv.text(ix + 34, sy, &format!("◆ {} secret{}", n, if n == 1 { "" } else { "s" }), on(Token::Gold).add_modifier(Modifier::BOLD));
    }
    // the live ring; the newest line flashes ember-hot and fades to its colour over 300 ms
    let ry = a.y + 7;
    if total == 0 {
        cv.text_w(ix, ry, iw, if look == LaneLook::Running { "waiting for output…" } else { "no output kept for this lane" }, on(Token::TextDim));
    }
    for (i, line) in l.tail.iter().skip(first).take(ring_rows).enumerate() {
        let newest = first + i + 1 == total && off == 0;
        let colour = match l.last_line {
            Some(t) if newest && !p.calm() && app.now.saturating_sub(t) < 300 => p.mix(Token::EmberHot, Token::Signal, app.now.saturating_sub(t) as f32 / 300.0),
            _ => p.c(Token::Signal),
        };
        marquee::draw(cv, p, ix, ry + i as i32, iw, line, p.fg_c(colour).bg(p.c(Token::VoidRaised)), false);
    }
}

/// Where the hunt is in its lifecycle: (current step, all done).
pub fn lifecycle_step(app: &App) -> (usize, bool) {
    if app.hunt.done.is_some() {
        return (4, true);
    }
    if app.hunt.quiescent.is_some() {
        return (3, false);
    }
    if app.lanes.is_empty() {
        return (0, false);
    }
    let sweeping = app.lanes.iter().filter(|l| l.look() == LaneLook::Running).all(|l| l.lane.starts_with("tcp-sweep") || l.lane.starts_with("udp-"));
    (if sweeping { 1 } else { 2 }, false)
}

/// A finding's row data.
pub fn finding_data<'a>(app: &App, f: &'a FindingView) -> FindingData<'a> {
    FindingData { severity: f.severity, bounty: f.bounty, lane: &f.lane, location: &f.location, text: &f.text, age_secs: app.now.saturating_sub(f.at) / 1000 }
}

/// The findings pane: two rows per finding, newest first; an empty state over the data rain.
pub fn findings_pane(cv: &mut Canvas, p: &Paint, app: &App, a: Area) {
    let fs = app.findings_newest();
    let rows = ((a.h - 2) / 2).max(0) as usize;
    let off = app.ui.findings_off.min(fs.len().saturating_sub(rows));
    let right = format!("{} · newest first", fs.len());
    Frame::pane("FINDINGS", pane_state(app, Pane::Findings)).right(&right).scroll(off, rows, fs.len()).draw(cv, p, a);
    let ix = a.x + 2;
    let iw = a.w - 5;
    for (i, f) in fs.iter().skip(off).take(rows).enumerate() {
        let idx = off + i;
        let st = row_state(app, Hit::Finding(idx), app.ui.focus == Pane::Findings && app.ui.sel_finding == idx);
        rows::finding_entry(cv, p, ix, a.y + 1 + i as i32 * 2, iw, &finding_data(app, f), st);
    }
    if fs.is_empty() {
        feedback::empty_state(cv, p, a.inner(), None, "no findings yet", &running_line(app), Token::VoidRaised);
    }
}

/// An approval's item data.
pub fn approval_data<'a>(app: &App, ap: &'a ApprovalView) -> ApprovalData<'a> {
    let kind = kind_word(ap.kind);
    let kind_tok = match ap.kind {
        ApprovalKind::Fix | ApprovalKind::RiskNoisy | ApprovalKind::RiskIntrusive | ApprovalKind::Cap => Token::Ember,
        _ => Token::Ion,
    };
    let disabled = match (ap.sent, app.engine_closed) {
        (Some(true), _) => Some("approve sent · waiting for the engine"),
        (Some(false), _) => Some("decline sent · waiting for the engine"),
        (None, true) => Some("the engine stopped · stays pending for --resume"),
        _ => None,
    };
    ApprovalData { id: ap.id, kind, kind_tok, head: &ap.summary, why: &ap.evidence, cmd: ap.argv.as_deref(), disabled }
}

/// The approvals pane: ion frame, ` ? ` chip and count, 3-row items; one key, one row.
pub fn approvals_pane(cv: &mut Canvas, p: &Paint, app: &App, a: Area) {
    let state = pane_state(app, Pane::Approvals);
    let narrow = a.w < 44;
    let rows = ((a.h - 1) / 4).max(0) as usize;
    let n = app.approvals.len();
    let off = app.ui.approvals_off.min(n.saturating_sub(rows));
    let mut f = Frame::pane("", state).right(if narrow { "" } else { "one key, one row" }).scroll(off, rows, n);
    if state != PaneState::Focus {
        f = f.border(Token::Ion).edge(Edge::Round);
    }
    f.draw(cv, p, a);
    chip(cv, p, a.x + 2, a.y, "?", Token::Ion);
    cv.text(a.x + 5, a.y, &format!(" APPROVALS {} ", n), p.on(Token::Ion, Token::VoidRaised).add_modifier(Modifier::BOLD));
    let sel = app.selected_approval().map(|s| s.id);
    for (k, ap) in app.approvals.iter().skip(off).take(rows).enumerate() {
        let ry = a.y + 1 + k as i32 * 4;
        if ry + 3 > a.bottom() - 1 {
            break;
        }
        let st = row_state(app, Hit::Approval(ap.id), sel == Some(ap.id));
        rows::approval_item(cv, p, a.x, ry, a.w, &approval_data(app, ap), st);
    }
    if n == 0 {
        feedback::empty_state(cv, p, a.inner(), Some(('✓', Token::SignalHi)), "nothing needs you", "new hosts and fixes show up here", Token::VoidRaised);
    }
}

/// The wide layout's chase-graph pane (tree form).
pub fn graph_pane(cv: &mut Canvas, p: &Paint, app: &App, a: Area) {
    Frame::pane("CHASE GRAPH", pane_state(app, Pane::Graph)).right("g to focus").draw(cv, p, a);
    let inner = a.inner();
    if app.facts.is_empty() {
        feedback::empty_state(cv, p, inner, None, "no facts yet", "the chase starts at the seed", Token::VoidRaised);
        return;
    }
    let theme = p.theme;
    app.graph.borrow_mut().render(inner.rect(), cv.buffer(), &theme, p.t, true);
}

/// The toast stack, bottom right above the status line.
pub fn toasts(cv: &mut Canvas, p: &Paint, app: &App, size: (u16, u16)) {
    if app.toasts.is_empty() {
        return;
    }
    let (w, h) = (size.0 as i32, size.1 as i32);
    let bottom = match (super::layout_kind(size), app.ui.screen) {
        (super::LayoutKind::Compact, Screen::Deck) => h - 4,
        _ => h - 2,
    };
    let views: Vec<ToastView> = app
        .toasts
        .iter()
        .rev()
        .map(|t| ToastView { kind: t.kind, title: &t.title, body: &t.body, key: &t.key, age: app.now.saturating_sub(t.at) })
        .collect();
    feedback::stack(cv, p, Area::new(0, 0, w, bottom), &views);
}
