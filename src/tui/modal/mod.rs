//! The modal stack with focus routing: keys go to the top modal first, then the focused pane, then
//! the global keymap. Modals: help (generated from the keymap), settings, the lane filter, evidence
//! (popover), one approval (the boxed view of a row; one key still answers it), quit confirmation
//! and the end-of-hunt summary. Floating things cast a drop shadow.
use crate::event::DoneStatus;
use crate::tui::app::{kind_word, App, Cmd};
use crate::tui::theme::Token;
use crate::tui::view::Hit;
use crate::tui::widgets::canvas::{width, Area, Canvas};
use crate::tui::widgets::containers::{dropdown_menu, dropdown_trigger, popover, MenuItem};
use crate::tui::widgets::controls::{self, button, button_group, chip, knob, tabs, toggle, ButtonKind, Interaction};
use crate::tui::widgets::feedback::{big_digits, stepper};
use crate::tui::widgets::frame::{shadow, Frame};
use crate::tui::widgets::rows::{self, LaneLook};
use crate::tui::widgets::spinner::SpinKind;
use crate::tui::widgets::{logo, spinner, Paint};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::Modifier;
use strum::IntoEnumIterator;

/// What an evidence popover shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceOf {
    Approval(i64),
    /// a finding's `seq`
    Finding(u64),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Modal {
    Help { tab: usize, prev: usize, since: u64, scroll: usize },
    Settings { cursor: usize, toggled: Option<(usize, u64)> },
    Filter { cursor: usize, picks: [bool; 8], hover: Option<usize> },
    Evidence { of: EvidenceOf, scroll: usize },
    Approval { id: i64, focus: usize },
    Quit { focus: usize },
    Done { focus: usize },
}

pub const HELP_TABS: [&str; 4] = ["Keys", "Lanes", "Signals", "About"];
pub const SETTINGS: [&str; 5] = ["calm mode", "mouse", "data rain in empty panels", "easter eggs", "sound"];
pub const QUIT_BUTTONS: [&str; 3] = ["Stay", "Finish & leave", "Stop the hunt"];
pub const DONE_BUTTONS: [&str; 2] = ["Quit", "Stay"];
pub const APPROVAL_SEGS: [(&str, &str); 4] = [("a", "approve"), ("d", "decline"), ("e", "evidence"), ("esc", "later")];

fn centered(size: (u16, u16), w: i32, h: i32) -> Area {
    let (sw, sh) = (size.0 as i32, size.1 as i32);
    let w = w.min(sw - 4).max(10);
    let h = h.min(sh - 3).max(5);
    Area::new((sw - w) / 2, ((sh - h) / 2).max(1), w, h)
}

/// The area a modal occupies (its frame).
pub fn rect(app: &App, m: &Modal) -> Area {
    let size = app.ui.size;
    match m {
        Modal::Help { .. } => centered(size, 90, 30),
        Modal::Settings { .. } => centered(size, 84, 16),
        Modal::Filter { .. } => {
            let (x, y) = filter_anchor(app);
            Area::new(x, y + 1, 30, 10)
        }
        Modal::Evidence { of, .. } => evidence_geom(app, *of).0,
        Modal::Approval { .. } => centered(size, 64, 13),
        Modal::Quit { .. } => centered(size, 76, 9),
        Modal::Done { .. } => centered(size, 78, 15),
    }
}

fn filter_anchor(app: &App) -> (i32, i32) {
    let (w, h) = app.ui.size;
    match crate::tui::view::layout_kind(app.ui.size) {
        crate::tui::view::LayoutKind::Compact => (12, 2),
        _ => {
            let l = crate::tui::view::deck_layout(w, h).lanes;
            (l.x + 12, l.y)
        }
    }
}

fn evidence_anchor(app: &App, of: EvidenceOf) -> (i32, i32) {
    let (w, h) = app.ui.size;
    let compact = crate::tui::view::layout_kind(app.ui.size) == crate::tui::view::LayoutKind::Compact;
    match of {
        EvidenceOf::Approval(id) => {
            if compact {
                return (20, crate::tui::view::compact_layout(w, h).bar_y - 8);
            }
            let a = crate::tui::view::deck_layout(w, h).approvals;
            let k = app.approvals.iter().position(|x| x.id == id).unwrap_or(0).saturating_sub(app.ui.approvals_off) as i32;
            (a.x + 13, (a.y + 1 + k * 4 + 2).min(a.bottom() - 2).min(h as i32 - 8))
        }
        EvidenceOf::Finding(seq) => {
            if compact {
                let f = crate::tui::view::compact_layout(w, h).findings;
                return (12, f.y - 6);
            }
            let a = crate::tui::view::deck_layout(w, h).findings;
            let idx = app.findings_newest().iter().position(|f| f.seq == seq).unwrap_or(0).saturating_sub(app.ui.findings_off) as i32;
            (a.x + 10, (a.y + 1 + idx * 2 + 1).min(h as i32 - 8))
        }
    }
}

/// The evidence popover: its frame, the anchor column, and whether it opens above its row
/// (when there is no room below).
fn evidence_geom(app: &App, of: EvidenceOf) -> (Area, i32, bool) {
    let (sw, sh) = (app.ui.size.0 as i32, app.ui.size.1 as i32);
    let (ax, ay) = evidence_anchor(app, of);
    let w = 64.min(sw - 4);
    let lines = evidence_lines(app, of, w - 4).len() as i32;
    let h = (lines + 4).clamp(5, (sh - 4).max(5));
    let x = (ax - 6).clamp(1, (sw - w - 3).max(1));
    if ay + 2 + h <= sh - 2 {
        (Area::new(x, ay + 2, w, h), ax, false)
    } else {
        let y = (ay - 1 - h).max(1);
        (Area::new(x, y, w, h.min(ay - 1 - y).max(5)), ax, true)
    }
}

/// Word-wrap `s` to `w` cells.
pub fn wrap(s: &str, w: i32) -> Vec<String> {
    let w = w.max(1) as usize;
    let mut out = Vec::new();
    let mut line = String::new();
    for word in s.split(' ') {
        let wl = word.chars().count();
        let ll = line.chars().count();
        if ll > 0 && ll + 1 + wl > w {
            out.push(std::mem::take(&mut line));
        }
        if wl > w {
            let cs: Vec<char> = word.chars().collect();
            for chunk in cs.chunks(w) {
                if !line.is_empty() {
                    out.push(std::mem::take(&mut line));
                }
                line = chunk.iter().collect();
            }
            continue;
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() || out.is_empty() {
        out.push(line);
    }
    out
}

/// The evidence lines (text, token, bold).
fn evidence_lines(app: &App, of: EvidenceOf, w: i32) -> Vec<(String, Token, bool)> {
    let mut out = Vec::new();
    match of {
        EvidenceOf::Approval(id) => {
            if let Some(a) = app.approvals.iter().find(|a| a.id == id) {
                for l in wrap(&a.summary, w) {
                    out.push((l, Token::Text, true));
                }
                for l in wrap(&a.evidence, w) {
                    out.push((l, Token::TextDim, false));
                }
                if let Some(argv) = &a.argv {
                    out.push((String::new(), Token::Text, false));
                    for l in wrap(&format!("$ {}", argv), w) {
                        out.push((l, Token::Beskar4, false));
                    }
                }
            }
        }
        EvidenceOf::Finding(seq) => {
            if let Some(f) = app.findings.iter().find(|f| f.seq == seq) {
                out.push((format!("{} · {}", f.lane, f.location), Token::Beskar4, false));
                for (i, line) in f.lines.iter().enumerate() {
                    for l in wrap(line, w) {
                        out.push((l, if f.bounty && i > 0 { Token::Gold } else { Token::Text }, i == 0));
                    }
                }
            }
        }
    }
    out
}

fn buttons_spans(x: i32, labels: &[&str]) -> Vec<(i32, i32)> {
    let mut cx = x;
    labels
        .iter()
        .map(|l| {
            let x0 = cx;
            cx += width(l) + 2;
            let span = (x0, cx);
            cx += 3;
            span
        })
        .collect()
}

fn group_spans(x: i32, segs: &[(&str, &str)]) -> Vec<(i32, i32)> {
    let mut cx = x + 1;
    let mut out = Vec::new();
    for (i, (k, l)) in segs.iter().enumerate() {
        let x0 = cx;
        cx += width(k) + 2 + width(l) + 1;
        out.push((x0, cx));
        if i + 1 < segs.len() {
            cx += 1;
        }
    }
    out
}

fn buttons_x(a: Area, labels: &[&str]) -> i32 {
    let total: i32 = labels.iter().map(|l| width(l) + 2).sum::<i32>() + 3 * (labels.len() as i32 - 1);
    a.x + (a.w - total) / 2
}

// -------------------------------------------------------------------------------------------
// keys

/// Route a key to the top modal; `true` when it consumed the key. Keys a modal does not use fall
/// through to the global keymap (so `a`/`d` still answer the approval under an evidence popover,
/// and ctrl-c still stops the hunt).
pub fn on_key(app: &mut App, k: KeyEvent, out: &mut Vec<Cmd>) -> bool {
    let Some(top) = app.ui.modals.last().cloned() else { return false };
    let code = k.code;
    let ctrl_c = code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL);
    if code == KeyCode::Esc {
        app.ui.modals.pop();
        return true;
    }
    match top {
        Modal::Help { tab, scroll, .. } => {
            let next = match code {
                KeyCode::Char(c @ '1'..='4') => Some(c as usize - '1' as usize),
                KeyCode::Right | KeyCode::Tab | KeyCode::Char('l') => Some((tab + 1) % HELP_TABS.len()),
                KeyCode::Left | KeyCode::BackTab | KeyCode::Char('h') => Some((tab + HELP_TABS.len() - 1) % HELP_TABS.len()),
                _ => None,
            };
            if let Some(n) = next {
                set_top(app, Modal::Help { tab: n, prev: tab, since: app.now, scroll: 0 });
                return true;
            }
            match code {
                KeyCode::Down | KeyCode::Char('j') => set_top(app, Modal::Help { tab, prev: tab, since: 0, scroll: scroll + 1 }),
                KeyCode::Up | KeyCode::Char('k') => set_top(app, Modal::Help { tab, prev: tab, since: 0, scroll: scroll.saturating_sub(1) }),
                KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter => {
                    app.ui.modals.pop();
                }
                _ => return !ctrl_c,
            }
            true
        }
        Modal::Settings { cursor, toggled } => {
            match code {
                KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => set_top(app, Modal::Settings { cursor: (cursor + 1).min(SETTINGS.len() - 1), toggled }),
                KeyCode::Up | KeyCode::Char('k') | KeyCode::BackTab => set_top(app, Modal::Settings { cursor: cursor.saturating_sub(1), toggled }),
                KeyCode::Char(' ') | KeyCode::Enter => toggle_setting(app, cursor, out),
                KeyCode::Char('s') | KeyCode::Char('q') => {
                    app.ui.modals.pop();
                }
                _ => return !ctrl_c,
            }
            true
        }
        Modal::Filter { cursor, mut picks, hover } => {
            match code {
                KeyCode::Down | KeyCode::Char('j') => set_top(app, Modal::Filter { cursor: (cursor + 1).min(7), picks, hover }),
                KeyCode::Up | KeyCode::Char('k') => set_top(app, Modal::Filter { cursor: cursor.saturating_sub(1), picks, hover }),
                KeyCode::Char(' ') => {
                    picks[cursor] = !picks[cursor];
                    set_top(app, Modal::Filter { cursor, picks, hover });
                }
                KeyCode::Enter => {
                    app.ui.filter = if picks.iter().any(|p| *p) { picks } else { [true; 8] };
                    app.ui.lanes_off = 0;
                    app.ui.modals.pop();
                }
                KeyCode::Char(c) if c.is_ascii_lowercase() && !ctrl_c => {
                    // type to jump: the first state starting with the letter
                    if let Some(i) = LaneLook::iter().position(|l| l.word().starts_with(c)) {
                        set_top(app, Modal::Filter { cursor: i, picks, hover });
                    }
                }
                _ => return !ctrl_c,
            }
            true
        }
        Modal::Evidence { of, scroll } => match code {
            KeyCode::Down | KeyCode::Char('j') => {
                set_top(app, Modal::Evidence { of, scroll: scroll + 1 });
                true
            }
            KeyCode::Up | KeyCode::Char('k') => {
                set_top(app, Modal::Evidence { of, scroll: scroll.saturating_sub(1) });
                true
            }
            KeyCode::Char('e') | KeyCode::Enter | KeyCode::Char('q') => {
                app.ui.modals.pop();
                true
            }
            _ => false,
        },
        Modal::Approval { id, focus } => {
            match code {
                KeyCode::Char('a') => approval_do(app, id, 0, out),
                KeyCode::Char('d') => approval_do(app, id, 1, out),
                KeyCode::Char('e') => approval_do(app, id, 2, out),
                KeyCode::Right | KeyCode::Tab | KeyCode::Char('l') => set_top(app, Modal::Approval { id, focus: (focus + 1) % APPROVAL_SEGS.len() }),
                KeyCode::Left | KeyCode::BackTab | KeyCode::Char('h') => set_top(app, Modal::Approval { id, focus: (focus + APPROVAL_SEGS.len() - 1) % APPROVAL_SEGS.len() }),
                KeyCode::Enter => approval_do(app, id, focus, out),
                _ => return !ctrl_c,
            }
            true
        }
        Modal::Quit { focus } => {
            match code {
                KeyCode::Right | KeyCode::Tab | KeyCode::Char('l') => set_top(app, Modal::Quit { focus: (focus + 1) % QUIT_BUTTONS.len() }),
                KeyCode::Left | KeyCode::BackTab | KeyCode::Char('h') => set_top(app, Modal::Quit { focus: (focus + QUIT_BUTTONS.len() - 1) % QUIT_BUTTONS.len() }),
                KeyCode::Enter => quit_do(app, focus, out),
                KeyCode::Char('q') => quit_do(app, 1, out),
                _ if ctrl_c => quit_do(app, 2, out),
                _ => {}
            }
            true
        }
        Modal::Done { focus } => {
            match code {
                KeyCode::Right | KeyCode::Left | KeyCode::Tab | KeyCode::BackTab => set_top(app, Modal::Done { focus: 1 - focus.min(1) }),
                KeyCode::Enter => done_do(app, focus, out),
                KeyCode::Char('q') => done_do(app, 0, out),
                _ if ctrl_c => done_do(app, 0, out),
                _ => return false,
            }
            true
        }
    }
}

fn set_top(app: &mut App, m: Modal) {
    if let Some(t) = app.ui.modals.last_mut() {
        *t = m;
    }
}

fn toggle_setting(app: &mut App, i: usize, out: &mut Vec<Cmd>) {
    if i >= 4 {
        return; // sound: later
    }
    app.set_setting(i, out);
    let now = app.now;
    if let Some(Modal::Settings { cursor, .. }) = app.ui.modals.last().cloned() {
        set_top(app, Modal::Settings { cursor, toggled: Some((i, now)) });
    }
}

fn approval_do(app: &mut App, id: i64, which: usize, out: &mut Vec<Cmd>) {
    app.ui.sel_approval = Some(id);
    match which {
        0 | 1 => {
            app.answer(which == 0, out);
            app.ui.modals.pop();
        }
        2 => app.ui.modals.push(Modal::Evidence { of: EvidenceOf::Approval(id), scroll: 0 }),
        _ => {
            app.ui.modals.pop();
        }
    }
}

fn quit_do(app: &mut App, which: usize, out: &mut Vec<Cmd>) {
    app.ui.modals.pop();
    match which {
        1 => app.finish_and_leave(out),
        2 => app.stop_hunt(out),
        _ => {}
    }
}

fn done_do(app: &mut App, which: usize, out: &mut Vec<Cmd>) {
    app.ui.modals.pop();
    if which == 0 {
        app.quit_now(out);
    }
}

// -------------------------------------------------------------------------------------------
// mouse

/// Is (x, y) outside the top modal?
pub fn outside(app: &App, x: i32, y: i32) -> bool {
    app.ui.modals.last().map(|m| !rect(app, m).contains(x, y)).unwrap_or(false)
}

/// What is under the mouse in the top modal.
pub fn hit(app: &App, x: i32, y: i32) -> Option<Hit> {
    let m = app.ui.modals.last()?;
    let a = rect(app, m);
    if !a.contains(x, y) {
        return None;
    }
    let pos = |spans: Vec<(i32, i32)>| spans.iter().position(|(p, q)| x >= *p && x < *q);
    match m {
        Modal::Help { .. } => {
            let labels: Vec<String> = HELP_TABS.iter().map(|s| s.to_string()).collect();
            let spans = controls::tab_spans(a.x + 3, &labels);
            if y == a.y + 2 {
                spans.iter().position(|(sx, sw)| x >= *sx && x < sx + sw).map(Hit::Tab)
            } else {
                None
            }
        }
        Modal::Settings { .. } => {
            let i = (y - (a.y + 2)) / 2;
            ((y - (a.y + 2)) % 2 == 0 && y >= a.y + 2 && (0..SETTINGS.len() as i32).contains(&i)).then_some(Hit::Toggle(i as usize))
        }
        Modal::Filter { .. } => {
            let i = y - (a.y + 1);
            (0..8).contains(&i).then_some(Hit::Menu(i as usize))
        }
        Modal::Approval { .. } if y == a.bottom() - 3 => pos(group_spans(a.x + 3, &APPROVAL_SEGS)).map(Hit::Button),
        Modal::Quit { .. } if y == a.bottom() - 3 => pos(buttons_spans(buttons_x(a, &QUIT_BUTTONS), &QUIT_BUTTONS)).map(Hit::Button),
        Modal::Done { .. } if y == a.bottom() - 3 => pos(buttons_spans(buttons_x(a, &DONE_BUTTONS), &DONE_BUTTONS)).map(Hit::Button),
        _ => None,
    }
}

/// A click inside a modal.
pub fn click(app: &mut App, h: Hit, out: &mut Vec<Cmd>) {
    let Some(top) = app.ui.modals.last().cloned() else { return };
    match (top, h) {
        (Modal::Help { tab, .. }, Hit::Tab(i)) => set_top(app, Modal::Help { tab: i, prev: tab, since: app.now, scroll: 0 }),
        (Modal::Settings { toggled, .. }, Hit::Toggle(i)) => {
            set_top(app, Modal::Settings { cursor: i, toggled });
            toggle_setting(app, i, out);
        }
        (Modal::Filter { mut picks, hover, .. }, Hit::Menu(i)) => {
            picks[i] = !picks[i];
            set_top(app, Modal::Filter { cursor: i, picks, hover });
        }
        (Modal::Approval { id, .. }, Hit::Button(i)) => approval_do(app, id, i, out),
        (Modal::Quit { .. }, Hit::Button(i)) => quit_do(app, i, out),
        (Modal::Done { .. }, Hit::Button(i)) => done_do(app, i, out),
        _ => {}
    }
}

/// The wheel over a modal scrolls it.
pub fn scroll(app: &mut App, d: i32) {
    match app.ui.modals.last().cloned() {
        Some(Modal::Help { tab, prev, since, scroll }) => set_top(app, Modal::Help { tab, prev, since, scroll: (scroll as i32 + d).max(0) as usize }),
        Some(Modal::Evidence { of, scroll }) => set_top(app, Modal::Evidence { of, scroll: (scroll as i32 + d).max(0) as usize }),
        _ => {}
    }
}

// -------------------------------------------------------------------------------------------
// render

/// Draw the modal stack, bottom first.
pub fn render(cv: &mut Canvas, p: &Paint, app: &App, _size: (u16, u16)) {
    let n = app.ui.modals.len();
    for (i, m) in app.ui.modals.iter().enumerate() {
        let top = i + 1 == n;
        let a = rect(app, m);
        match m {
            Modal::Help { tab, prev, since, scroll } => help(cv, p, app, a, (*tab, *prev, *since), *scroll),
            Modal::Settings { cursor, toggled } => settings(cv, p, app, a, *cursor, *toggled, top),
            Modal::Filter { cursor, picks, .. } => filter(cv, p, app, a, *cursor, picks),
            Modal::Evidence { of, scroll } => evidence(cv, p, app, a, *of, *scroll),
            Modal::Approval { id, focus } => approval(cv, p, app, a, *id, *focus),
            Modal::Quit { focus } => quit(cv, p, app, a, *focus),
            Modal::Done { focus } => done(cv, p, app, a, *focus),
        }
    }
}

fn modal_frame(cv: &mut Canvas, p: &Paint, a: Area, title: &str, right: &str) {
    shadow(cv, p, a);
    Frame::modal(title).right(right).draw(cv, p, a);
}

fn help(cv: &mut Canvas, p: &Paint, app: &App, a: Area, tab: (usize, usize, u64), scroll: usize) {
    let (tab, prev, since) = tab;
    modal_frame(cv, p, a, "HELP", "esc closes");
    let labels: Vec<String> = HELP_TABS.iter().map(|s| s.to_string()).collect();
    tabs(cv, p, a.x + 3, a.y + 2, a.w - 2, &labels, tab, prev, since);
    let body = Area::new(a.x + 3, a.y + 5, a.w - 6, a.h - 6);
    let on = |t: Token| p.on(t, Token::VoidRaised);
    let head = on(Token::Beskar4).add_modifier(Modifier::BOLD);
    cv.clipped(body, |cv| match tab {
        0 => {
            let rows = app.keymap.help();
            let mut y = body.y - scroll as i32;
            let mut last = "";
            let two = body.w >= 72;
            let colw = if two { body.w / 2 } else { body.w };
            let mut col = 0;
            for (group, keys, label) in rows {
                if group != last {
                    if col != 0 {
                        y += 1;
                        col = 0;
                    }
                    if !last.is_empty() {
                        y += 1;
                    }
                    cv.text(body.x, y, group, head);
                    y += 1;
                    last = group;
                }
                let x = body.x + col * colw;
                cv.text_w(x, y, 12, &keys, on(Token::SignalHi).add_modifier(Modifier::BOLD));
                cv.text_w(x + 13, y, colw - 14, label, on(Token::TextDim));
                col += 1;
                if col == 2 || !two {
                    col = 0;
                    y += 1;
                }
            }
            if col != 0 {
                y += 1;
            }
            cv.text_w(body.x, y + 1, body.w, "keys come from ~/.config/beskar/keys.toml when it exists", on(Token::Beskar4));
        }
        1 => {
            let mut y = body.y - scroll as i32;
            cv.text(body.x, y, "LANE STATES", head);
            y += 1;
            let meaning = [
                "ran; its output is for wbird (a credential or a shell path)",
                "parked on an approval: one key answers it",
                "failed after the one automatic fix; the reason is in the row",
                "working now; the spinner says what kind of work",
                "ran and found something",
                "ran clean: nothing found (recorded on purpose)",
                "claimed, waiting for a slot",
                "cancelled or declined",
            ];
            for (i, look) in LaneLook::iter().enumerate() {
                let (g, t) = look.glyph();
                if look == LaneLook::Waiting {
                    cv.set(body.x, y, '?', p.chip(Token::Ion));
                } else {
                    cv.set(body.x, y, g, on(t).add_modifier(Modifier::BOLD));
                }
                cv.text(body.x + 2, y, &look.word().to_uppercase(), on(t).add_modifier(Modifier::BOLD));
                cv.text_w(body.x + 13, y, body.w - 13, meaning[i], on(Token::TextDim));
                y += 1;
            }
            y += 1;
            cv.text(body.x, y, "SPINNERS", head);
            y += 1;
            let uses = ["port sweeps", "service probes and enumeration", "fetch and loot", "dns", "web", "lookups: searchsploit, vulnx, rdap", "stealth and throttled lanes"];
            for (i, k) in SpinKind::iter().enumerate() {
                spinner::draw(cv, p, body.x, y, k, 0, 0, Some(p.c(Token::VoidRaised)));
                cv.text(body.x + 2, y, k.name(), on(Token::Text));
                cv.text_w(body.x + 13, y, body.w - 13, uses[i], on(Token::TextDim));
                y += 1;
            }
        }
        2 => {
            use crate::fact::model::Severity;
            let mut y = body.y - scroll as i32;
            cv.text(body.x, y, "SEVERITY", head);
            y += 1;
            let sev = [
                (Severity::Critical, "a credential, a shell path, a known-exploitable service"),
                (Severity::High, "access worth a hand-off; a bounty"),
                (Severity::Medium, "loot, readable shares, interesting surface"),
                (Severity::Low, "misconfigurations and users"),
                (Severity::Info, "intel"),
            ];
            for (sv, text) in sev {
                let (tag, t) = rows::severity(sv);
                cv.text(body.x, y, tag, on(t).add_modifier(Modifier::BOLD));
                cv.text_w(body.x + 6, y, body.w - 6, text, on(Token::TextDim));
                y += 1;
            }
            y += 1;
            cv.text(body.x, y, "COLOURS", head);
            y += 1;
            for (t, name, text) in [
                (Token::Signal, "green", "live data: ports, rates, tool output"),
                (Token::SignalHi, "light green", "success: done, + counts, titles"),
                (Token::Ion, "blue", "you: approvals, waiting lanes, links"),
                (Token::Ember, "orange", "heat: running work, progress, LOUD"),
                (Token::Gold, "gold", "bounties only: ready for wbird"),
                (Token::Alarm, "red", "failures and CRIT only"),
            ] {
                cv.text(body.x, y, "███", on(t));
                cv.text(body.x + 4, y, name, on(t).add_modifier(Modifier::BOLD));
                cv.text_w(body.x + 17, y, body.w - 17, text, on(Token::TextDim));
                y += 1;
            }
        }
        _ => {
            let ang = if p.calm() { -2.35 } else { -2.35 + (p.t as f32 / 20_000.0 * std::f32::consts::TAU).sin() * 0.6 };
            if body.w >= logo::FULL_W {
                logo::full(cv, p, body.x + (body.w - logo::FULL_W) / 2, body.y, ang);
            } else {
                logo::bar(cv, p, body.x, body.y);
            }
            let y = body.y + 7;
            cv.ctext(body.x + body.w / 2, y, &format!("beskar {} · the amban2 recon engine", env!("CARGO_PKG_VERSION")), on(Token::Text).add_modifier(Modifier::BOLD));
            cv.ctext(body.x + body.w / 2, y + 1, "pre-auth recon; anything that needs a credential is wbird's", on(Token::TextDim));
            let clock = crate::tui::widgets::chrome::hhmmss(app.elapsed());
            let cw = clock.chars().count() as i32 * 4;
            big_digits(cv, p, body.x + (body.w - cw) / 2, y + 3, &clock, Token::Signal, true);
            let steps = ["seed", "sweep", "chase", "fixpoint", "report"];
            let (cur, all) = crate::tui::view::deck::lifecycle_step(app);
            stepper(cv, p, body.x + (body.w - 62).max(0) / 2, y + 9, &steps, cur, all);
        }
    });
}

fn settings(cv: &mut Canvas, p: &Paint, app: &App, a: Area, cursor: usize, toggled: Option<(usize, u64)>, top: bool) {
    modal_frame(cv, p, a, "SETTINGS", "space toggles · esc");
    let on = |t: Token| p.on(t, Token::VoidRaised);
    let s = app.settings;
    let values = [Some(app.calm()), Some(s.mouse), Some(s.rain), Some(s.eggs), None];
    let hints = ["no ambient motion, high contrast", "click, drag, wheel; m toggles", "r toggles it behind the findings", "off in calm", "later: no audio in v1"];
    for (i, label) in SETTINGS.iter().enumerate() {
        let y = a.y + 2 + i as i32 * 2;
        let disabled = values[i].is_none() || (i == 0 && s.color == crate::tui::caps::ColorTier::NoColor) || (i == 3 && app.calm());
        let since = toggled.filter(|(k, _)| *k == i).map(|(_, t)| t);
        let state = if disabled {
            Interaction::Disabled
        } else if top && i == cursor {
            Interaction::Focus
        } else if app.ui.hover == Some(Hit::Toggle(i)) {
            Interaction::Hover
        } else {
            Interaction::Rest
        };
        let k = knob(values[i].unwrap_or(false), since, app.now, p.calm());
        let end = toggle(cv, p, a.x + 3, y, k, label, state);
        let hx = end.max(a.x + 44) + 1;
        cv.text_w(hx, y, a.right() - 3 - hx, hints[i], on(Token::TextDim));
    }
    let y = a.bottom() - 2;
    let info = format!("theme {} · colour {:?} · glyphs {:?} · link {}", <&'static str>::from(s.theme), s.color, s.glyphs, s.link.word()).to_lowercase();
    cv.text_w(a.x + 3, y, a.w - 6, &info, on(Token::Beskar4));
}

fn filter(cv: &mut Canvas, p: &Paint, app: &App, a: Area, cursor: usize, picks: &[bool; 8]) {
    let (tx, ty) = filter_anchor(app);
    let n = picks.iter().filter(|x| **x).count();
    dropdown_trigger(cv, p, tx, ty, &format!("State: {} of 8", n), true);
    let counts = app.counts();
    let items: Vec<MenuItem> = LaneLook::iter()
        .map(|l| MenuItem { check: Some(picks[l.index()]), label: l.word().to_string(), tok: l.glyph().1, count: if counts[l.index()] == 0 { "none".to_string() } else { counts[l.index()].to_string() } })
        .collect();
    let hover = match app.ui.hover {
        Some(Hit::Menu(i)) => Some(i),
        _ => None,
    };
    let m = dropdown_menu(cv, p, a.x, a.y, a.w, &items, cursor, hover);
    if m.bottom() + 1 < app.ui.size.1 as i32 - 1 {
        let hint = " space toggles · ⏎ applies · esc ";
        cv.text(m.x, m.bottom(), hint, p.on(Token::TextDim, Token::Beskar1));
    }
}

fn evidence(cv: &mut Canvas, p: &Paint, app: &App, a: Area, of: EvidenceOf, scroll: usize) {
    let (_, ax, above) = evidence_geom(app, of);
    let inner = popover(cv, p, a, ax, above, "EVIDENCE", "esc");
    let lines = evidence_lines(app, of, inner.w);
    let on = |t: Token| p.on(t, Token::VoidRaised);
    let visible = (inner.h - 1).max(0) as usize;
    let off = scroll.min(lines.len().saturating_sub(visible));
    for (i, (l, t, b)) in lines.iter().skip(off).take(visible).enumerate() {
        let st = if *b { on(*t).add_modifier(Modifier::BOLD) } else { on(*t) };
        cv.text_w(inner.x, inner.y + i as i32, inner.w, l, st);
    }
    if let EvidenceOf::Approval(_) = of {
        cv.text_w(inner.x, inner.bottom() - 1, inner.w, "a approve · d decline · e closes", on(Token::Beskar4));
    }
}

fn approval(cv: &mut Canvas, p: &Paint, app: &App, a: Area, id: i64, focus: usize) {
    let Some(ap) = app.approvals.iter().find(|x| x.id == id) else { return };
    let pos = app.approvals.iter().position(|x| x.id == id).unwrap_or(0);
    let title = format!("? APPROVAL #{} · {}", id, kind_word(ap.kind));
    let right = format!("{} of {}", pos + 1, app.approvals.len());
    modal_frame(cv, p, a, &title, &right);
    let on = |t: Token| p.on(t, Token::VoidRaised);
    let x = a.x + 3;
    let w = a.w - 6;
    let mut y = a.y + 2;
    for l in wrap(&ap.summary, w).into_iter().take(2) {
        cv.text_w(x, y, w, &l, on(Token::Text).add_modifier(Modifier::BOLD));
        y += 1;
    }
    for l in wrap(&ap.evidence, w).into_iter().take(2) {
        cv.text_w(x, y, w, &l, on(Token::TextDim));
        y += 1;
    }
    if let Some(argv) = &ap.argv {
        cv.text_w(x, y, w, &format!("$ {}", argv), on(Token::Beskar4));
        y += 1;
    }
    let waiting: Vec<&str> = app.lanes.iter().filter(|l| l.approval.as_ref().map(|(i, _)| *i) == Some(id)).map(|l| l.lane.as_str()).collect();
    if !waiting.is_empty() {
        cv.text_w(x, y, w, &format!("waiting on it: {}", waiting.join(", ")), on(Token::TextDim));
    }
    let gy = a.bottom() - 3;
    match ap.sent {
        Some(s) => {
            cv.text_w(x, gy, w, if s { "approve sent · waiting for the engine" } else { "decline sent · waiting for the engine" }, on(Token::Beskar3));
        }
        None => {
            button_group(cv, p, x, gy, &APPROVAL_SEGS, Some(focus), if focus == 1 { Token::Ember } else { Token::Ion });
        }
    }
    if ap.kind.bulk_ok() {
        cv.text_w(x, a.bottom() - 2, w, "N approves every noisy lane at once (the only bulk approval)", on(Token::TextDim));
    }
}

fn button_state(app: &App, i: usize, focus: usize) -> Interaction {
    if matches!(app.ui.pressed, Some((Hit::Button(b), _, true)) if b == i) {
        Interaction::Active
    } else if i == focus {
        Interaction::Focus
    } else if app.ui.hover == Some(Hit::Button(i)) {
        Interaction::Hover
    } else {
        Interaction::Rest
    }
}

fn quit(cv: &mut Canvas, p: &Paint, app: &App, a: Area, focus: usize) {
    modal_frame(cv, p, a, "LEAVE THE HUNT?", "esc stays");
    let on = |t: Token| p.on(t, Token::VoidRaised);
    let running = app.counts()[LaneLook::Running.index()];
    cv.text_w(a.x + 3, a.y + 2, a.w - 6, &format!("{} lanes running · {} approvals pending", running, app.approvals.len()), on(Token::Text).add_modifier(Modifier::BOLD));
    cv.text_w(a.x + 3, a.y + 3, a.w - 6, "finish writes the report now; approvals stay pending for --resume", on(Token::TextDim));
    let by = a.bottom() - 3;
    let spans = buttons_spans(buttons_x(a, &QUIT_BUTTONS), &QUIT_BUTTONS);
    for (i, label) in QUIT_BUTTONS.iter().enumerate() {
        let kind = match i {
            0 => ButtonKind::Secondary,
            1 => ButtonKind::Primary,
            _ => ButtonKind::Danger,
        };
        button(cv, p, spans[i].0, by, label, button_state(app, i, focus), kind);
    }
}

fn done(cv: &mut Canvas, p: &Paint, app: &App, a: Area, focus: usize) {
    let Some(info) = &app.hunt.done else { return };
    let silence = info.silence().filter(|_| info.status == DoneStatus::Complete);
    let (title, tok) = match info.status {
        DoneStatus::Complete if silence.is_some() => ("NO ANSWER".to_string(), Token::Ember),
        DoneStatus::Complete => ("HUNT COMPLETE".to_string(), Token::SignalHi),
        DoneStatus::WaitingForApproval { pending } => (format!("WAITING FOR {} APPROVALS", pending), Token::Ion),
        DoneStatus::BudgetExhausted => ("BUDGET EXHAUSTED".to_string(), Token::Ember),
        DoneStatus::Cancelled => ("HUNT CANCELLED".to_string(), Token::TextDim),
    };
    shadow(cv, p, a);
    let secs = rows::mmss(info.secs.max(0.0) as u64);
    Frame::modal(&title).title_token(tok).right(&secs).draw(cv, p, a);
    let on = |t: Token| p.on(t, Token::VoidRaised);
    let steps = ["seed", "sweep", "chase", "fixpoint", "report"];
    stepper(cv, p, a.x + 3, a.y + 2, &steps, 4, true);
    let t = info.tally;
    let line = format!("ran {} · findings {} · intel {} · empty {} · failed {} · declined {}", t.ran, app.findings.len(), t.infos, t.negatives, t.failed, t.declined.max(app.hunt.declined));
    cv.text_w(a.x + 3, a.y + 4, a.w - 6, &line, on(Token::Text));
    if let Some(s) = &silence {
        cv.text_w(a.x + 3, a.y + 6, a.w - 6, s, on(Token::Ember));
    } else if app.bounties() > 0 {
        chip(cv, p, a.x + 3, a.y + 6, "CONTRACT CLOSED", Token::Gold);
        cv.text_w(a.x + 22, a.y + 6, a.w - 25, &format!("◆ {} ready for wbird", app.bounties()), on(Token::Gold).add_modifier(Modifier::BOLD));
    }
    for (i, o) in info.outputs.iter().take(3).enumerate() {
        cv.text_w(a.x + 3, a.y + 8 + i as i32, a.w - 6, &crate::tui::app::safe(&o.display().to_string()), on(Token::Beskar4));
    }
    let by = a.bottom() - 3;
    let spans = buttons_spans(buttons_x(a, &DONE_BUTTONS), &DONE_BUTTONS);
    for (i, label) in DONE_BUTTONS.iter().enumerate() {
        button(cv, p, spans[i].0, by, label, button_state(app, i, focus), if i == 0 { ButtonKind::Primary } else { ButtonKind::Secondary });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_breaks_on_words_and_splits_long_ones() {
        assert_eq!(wrap("named in Public/IT/hosts.bak no org link", 16), vec!["named in", "Public/IT/hosts.", "bak no org link"]);
        assert_eq!(wrap("", 10), vec![""]);
        assert_eq!(buttons_spans(10, &["Stay", "Quit"]), vec![(10, 16), (19, 25)]);
        assert_eq!(group_spans(3, &[("a", "approve"), ("d", "decline")]), vec![(4, 15), (16, 27)]);
    }
}
