//! insta snapshots of every view at 80×24, 120×40, 160×46 and 40×12 (and the deck at 200×60), each in
//! truecolor, 256, 16, no colour and calm, from the seeded hunt. A snapshot holds the cell grid and a
//! modifier map (B bold, R reversed, r both, X crossed out, U underlined); colours come from
//! `Theme::color`, so unit tests check them against tokens instead. A mode whose render matches truecolor
//! says so instead of repeating the grid.
use super::fixture::{self, NOW};
use crate::event::{DoneInfo, DoneStatus, EngineEvent, Tally};
use crate::tui::app::{App, Screen};
use crate::tui::caps::{Caps, ColorTier, GlyphTier};
use crate::tui::modal::{EvidenceOf, Modal};
use crate::tui::msg::Msg;
use crate::tui::widgets::feedback::ToastKind;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Modifier;

const SIZES: [(u16, u16); 4] = [(80, 24), (120, 40), (160, 46), (40, 12)];

const MODES: [(&str, ColorTier, bool); 5] = [
    ("truecolor", ColorTier::TrueColor, false),
    ("256", ColorTier::Ansi256, false),
    ("16", ColorTier::Ansi16, false),
    ("none", ColorTier::NoColor, false),
    ("calm", ColorTier::TrueColor, true),
];

pub fn caps(color: ColorTier, glyphs: GlyphTier) -> Caps {
    Caps { color, glyphs, ..Caps::default() }
}

/// Render a frame's widgets and run the palette finaliser. Effects are left out: they only
/// decorate; `app_tests` runs the full pipeline.
pub fn frame(app: &mut App) -> Buffer {
    let (w, h) = app.ui.size;
    let area = Rect::new(0, 0, w, h);
    let mut buf = Buffer::empty(area);
    super::render(app, area, &mut buf);
    app.theme().finalize(&mut buf, area, app.settings.glyphs);
    buf
}

/// The cell grid, trailing blanks trimmed.
pub fn grid(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        let line: String = (0..buf.area.width).map(|x| buf[(x, y)].symbol().to_string()).collect();
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// Rows with modifiers: `y: mask` (. none, B bold, R reversed, r both, X crossed, U underline).
pub fn mods(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        let mask: String = (0..buf.area.width)
            .map(|x| {
                let m = buf[(x, y)].modifier;
                if m.contains(Modifier::REVERSED | Modifier::BOLD) {
                    'r'
                } else if m.contains(Modifier::REVERSED) {
                    'R'
                } else if m.contains(Modifier::CROSSED_OUT) {
                    'X'
                } else if m.contains(Modifier::UNDERLINED) {
                    'U'
                } else if m.contains(Modifier::BOLD) {
                    'B'
                } else {
                    '.'
                }
            })
            .collect();
        let mask = mask.trim_end_matches('.');
        if !mask.is_empty() {
            out.push_str(&format!("{:>2}: {}\n", y, mask));
        }
    }
    out
}

fn setup(app: &mut App, view: &str) {
    match view {
        "deck" => {}
        "detail" => app.ui.screen = Screen::Detail,
        "findings" => app.ui.screen = Screen::Findings,
        "graph" => app.ui.screen = Screen::Graph,
        "log" => app.ui.screen = Screen::Log,
        "dossier" => app.ui.screen = Screen::Dossier,
        "facts" => app.ui.screen = Screen::Facts,
        "help" => app.ui.modals.push(Modal::Help { tab: 0, prev: 0, since: 0, scroll: 0 }),
        "about" => app.ui.modals.push(Modal::Help { tab: 3, prev: 3, since: 0, scroll: 0 }),
        "settings" => app.ui.modals.push(Modal::Settings { cursor: 1, toggled: None }),
        "filter" => app.ui.modals.push(Modal::Filter { cursor: 3, picks: [true, true, true, true, false, false, false, false], hover: None }),
        "evidence" => app.ui.modals.push(Modal::Evidence { of: EvidenceOf::Approval(13), scroll: 0 }),
        "approval" => app.ui.modals.push(Modal::Approval { id: 12, focus: 0 }),
        "quit" => app.ui.modals.push(Modal::Quit { focus: 0 }),
        "done" => {
            app.update(Msg::Engine(EngineEvent::Done(DoneInfo {
                engagement: 7,
                status: DoneStatus::WaitingForApproval { pending: 2 },
                tally: Tally { ran: 9, findings: 4, infos: 3, negatives: 2, failed: 1, skipped: 0, declined: 0, running: 0, queued: 0, waiting_approval: 2 },
                outputs: vec!["/home/kali/.local/share/beskar/engagements/7/report.md".into(), "/home/kali/.local/share/beskar/engagements/7/wbird.json".into()],
                secs: 252.0,
                silent: None,
            })));
            app.now = NOW;
        }
        "toasts" => {
            app.toast(ToastKind::Ok, "AUTO-FIX APPLIED", "enum4linux-ng: pipx install from catalog, lane re-queued", "");
            app.toast(ToastKind::Info, "/ETC/HOSTS UPDATED", "+ 10.129.100.177 ironclad.htb in block htb-ironclad", "");
            app.toast(ToastKind::Bounty, "BOUNTY", "loot-secrets: credential svc_backup → hand to wbird", "");
            for t in app.toasts.iter_mut() {
                t.at = NOW - 1_000;
            }
        }
        "states" => {
            // hover on a lane row, the approvals pane focused, a chip pressed
            app.ui.focus = crate::tui::app::Pane::Approvals;
            app.ui.hover = Some(super::Hit::LaneRow(13));
            app.ui.pressed = Some((super::Hit::Approval(13), NOW, true));
        }
        other => panic!("unknown view {}", other),
    }
}

/// The five modes of one view at one size, as one snapshot.
fn matrix(view: &str, size: (u16, u16)) -> String {
    let mut out = String::new();
    let mut first: Option<String> = None;
    for (name, tier, calm) in MODES {
        let mut app = fixture::ironclad(caps(tier, GlyphTier::A), calm, size);
        setup(&mut app, view);
        let buf = frame(&mut app);
        let body = format!("{}\n{}", grid(&buf), mods(&buf));
        out.push_str(&format!("=== {} · {}×{} · t={}ms\n", name, size.0, size.1, NOW));
        match &first {
            Some(f) if *f == body => out.push_str("(same as truecolor)\n"),
            _ => out.push_str(&body),
        }
        if first.is_none() {
            first = Some(body);
        }
    }
    out
}

fn check(view: &str) {
    for size in SIZES {
        insta::assert_snapshot!(format!("{}_{}x{}", view, size.0, size.1), matrix(view, size));
    }
}

#[test]
fn deck() {
    check("deck");
    insta::assert_snapshot!("deck_200x60", matrix("deck", (200, 60)));
}

#[test]
fn deck_glyph_tiers() {
    for (tier, name) in [(GlyphTier::B, "box"), (GlyphTier::C, "ascii")] {
        for size in [(80u16, 24u16), (120, 40)] {
            let mut app = fixture::ironclad(caps(ColorTier::Ansi16, tier), false, size);
            let buf = frame(&mut app);
            insta::assert_snapshot!(format!("deck_{}_{}x{}", name, size.0, size.1), grid(&buf));
        }
    }
}

#[test]
fn detail() {
    check("detail");
}

#[test]
fn findings() {
    check("findings");
}

#[test]
fn graph() {
    check("graph");
}

#[test]
fn lane_log() {
    check("log");
}

#[test]
fn dossier() {
    check("dossier");
}

#[test]
fn facts() {
    check("facts");
}

#[test]
fn help() {
    check("help");
    check("about");
}

#[test]
fn settings() {
    check("settings");
}

#[test]
fn filter() {
    check("filter");
}

#[test]
fn evidence() {
    check("evidence");
}

#[test]
fn approval() {
    check("approval");
}

#[test]
fn quit() {
    check("quit");
}

#[test]
fn done() {
    check("done");
}

#[test]
fn toasts() {
    check("toasts");
}

#[test]
fn interaction_states() {
    check("states");
}
