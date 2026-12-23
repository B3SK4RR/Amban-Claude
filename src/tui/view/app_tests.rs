//! `App::update` tests, without a terminal: sanitising, one-key approvals, the bulk rule, the
//! ready_for_wbird beacon, focus, mouse, scrolling, the quit flow, the minimum screen, the
//! interaction states, and a proptest that random messages and resizes never panic.
use super::*;
use crate::event::{ApprovalKind, DoneInfo, DoneStatus, EngineCmd, EngineEvent, Line, RingHub, Tally};
use crate::tui::caps::{Caps, ColorTier, GlyphTier};
use crate::tui::modal::Modal;
use crate::tui::view::fixture::{self, NOW};
use crate::tui::view::{self, Hit};
use crate::tui::widgets::rows::LaneLook;
use proptest::prelude::*;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;
use ratatui::style::Modifier;
use std::time::Duration;

fn caps(color: ColorTier) -> Caps {
    Caps { color, glyphs: GlyphTier::A, ..Caps::default() }
}

fn seeded(size: (u16, u16)) -> App {
    fixture::ironclad(caps(ColorTier::TrueColor), false, size)
}

fn key(app: &mut App, code: KeyCode) -> Vec<Cmd> {
    app.update(Msg::Key(KeyEvent::new(code, KeyModifiers::NONE)))
}

fn ch(app: &mut App, c: char) -> Vec<Cmd> {
    let m = if c.is_ascii_uppercase() { KeyModifiers::SHIFT } else { KeyModifiers::NONE };
    app.update(Msg::Key(KeyEvent::new(KeyCode::Char(c), m)))
}

fn mouse(app: &mut App, kind: MouseEventKind, x: u16, y: u16) -> Vec<Cmd> {
    app.update(Msg::Mouse(MouseEvent { kind, column: x, row: y, modifiers: KeyModifiers::NONE }))
}

fn render(app: &mut App) -> Buffer {
    let (w, h) = app.ui.size;
    let area = Rect::new(0, 0, w, h);
    let mut buf = Buffer::empty(area);
    view::draw(app, &mut buf, area, Duration::from_millis(33));
    buf
}

fn text(buf: &Buffer) -> String {
    let mut s = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            s.push_str(buf[(x, y)].symbol());
        }
        s.push('\n');
    }
    s
}

fn engine(cmds: &[Cmd]) -> Vec<EngineCmd> {
    cmds.iter().filter_map(|c| if let Cmd::Engine(e) = c { Some(*e) } else { None }).collect()
}

const OSC52: &str = "\x1b]52;c;ZXZpbA==\x07";
const TITLE: &str = "\x1b]0;pwned\x07";
const C1_OSC: &str = "\u{9d}2;spoof\u{9c}";

#[test]
fn osc52_and_title_spoofs_render_inert() {
    let hub = std::sync::Arc::new(RingHub::new());
    let mut app = seeded((120, 40)).with_hub(hub.clone());
    let evil = format!("smb{}-{}x{}y\x1b[2J\x1b[31m\r\u{202e}", OSC52, TITLE, C1_OSC);
    app.update(Msg::Engine(EngineEvent::LaneQueued { id: 99, lane: evil.clone(), subject: evil.clone() }));
    app.update(Msg::Engine(EngineEvent::FactDiscovered { fact_id: 999, kind: crate::fact::model::FactKind::Share, summary: evil.clone(), subject: evil.clone(), scope: crate::fact::model::ScopeStatus::InScope, lane_run: None }));
    app.update(Msg::Engine(EngineEvent::Finding { id: 99, severity: crate::fact::model::Severity::High, lines: vec![evil.clone(), evil.clone()] }));
    app.update(Msg::Engine(EngineEvent::ApprovalNeeded { id: 77, kind: ApprovalKind::ScopeThirdParty, summary: evil.clone(), evidence: evil.clone(), argv: Some(vec![evil.clone()]) }));
    app.update(Msg::Engine(EngineEvent::LaneState { id: 99, state: crate::sched::LaneState::Failed, reason: evil.clone(), secs: 1.0 }));
    app.update(Msg::Engine(EngineEvent::HostsFileChanged { engagement: 7, added: vec![], removed: vec![evil.clone()], conflicts: vec![] }));
    hub.ring(99).push(Line { text: evil.clone(), err: false });
    app.ui.sel_lane = Some(99);
    app.update(Msg::RingsChanged);
    assert_eq!(app.lane(99).unwrap().tail.len(), 1);
    // every stored string is clean
    let all: Vec<&String> = app
        .lanes
        .iter()
        .flat_map(|l| [&l.lane, &l.subject, &l.reason])
        .chain(app.lanes.iter().flat_map(|l| l.tail.iter()))
        .chain(app.findings.iter().flat_map(|f| f.lines.iter()))
        .chain(app.approvals.iter().flat_map(|a| [&a.summary, &a.evidence]))
        .chain(app.facts.iter().map(|f| &f.summary))
        .chain(app.toasts.iter().map(|t| &t.body))
        .collect();
    for s in all {
        assert!(!s.chars().any(|c| c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c)), "{:?}", s);
    }
    // and nothing reaches a cell: every screen, every modal, every size
    let screens = [Screen::Deck, Screen::Detail, Screen::Findings, Screen::Log, Screen::Facts, Screen::Dossier];
    for size in [(120u16, 40u16), (80, 24), (160, 46)] {
        app.update(Msg::Resize(size.0, size.1));
        for s in screens {
            app.ui.screen = s;
            for m in [None, Some(Modal::Evidence { of: crate::tui::modal::EvidenceOf::Approval(77), scroll: 0 }), Some(Modal::Approval { id: 77, focus: 0 })] {
                app.ui.modals.clear();
                app.ui.modals.extend(m);
                let buf = render(&mut app);
                for c in buf.content() {
                    assert!(!c.symbol().chars().any(|ch| ch.is_control()), "control char in a cell: {:?}", c.symbol());
                }
            }
        }
    }
}

#[test]
fn one_key_answers_one_row() {
    let mut app = seeded((120, 40));
    assert_eq!(app.selected_approval().unwrap().id, 12);
    let out = ch(&mut app, 'a');
    assert_eq!(engine(&out), vec![EngineCmd::Approve(12)]);
    assert_eq!(app.approvals.iter().find(|a| a.id == 12).unwrap().sent, Some(true));
    assert_eq!(app.selected_approval().unwrap().id, 13, "the next unanswered row is selected");
    let out = ch(&mut app, 'd');
    assert_eq!(engine(&out), vec![EngineCmd::Decline(13)]);
    // answered rows are disabled until the engine resolves them; another key sends nothing
    app.ui.sel_approval = Some(12);
    assert!(engine(&ch(&mut app, 'a')).is_empty());
    app.update(Msg::Engine(EngineEvent::ApprovalResolved { id: 12, approved: true }));
    app.update(Msg::Engine(EngineEvent::ApprovalResolved { id: 13, approved: false }));
    assert!(app.approvals.is_empty());
    assert_eq!(app.hunt.declined, 1, "the end screen counts the no");
    assert!(engine(&ch(&mut app, 'a')).is_empty(), "nothing needs you");
}

#[test]
fn bulk_approval_touches_noisy_rows_only() {
    let mut app = seeded((120, 40));
    app.update(Msg::Engine(EngineEvent::ApprovalNeeded { id: 20, kind: ApprovalKind::RiskNoisy, summary: "nuclei on ironclad.htb:8080".into(), evidence: "noisy".into(), argv: None }));
    app.update(Msg::Engine(EngineEvent::ApprovalNeeded { id: 21, kind: ApprovalKind::RiskNoisy, summary: "web-content-loud".into(), evidence: "noisy".into(), argv: None }));
    let out = ch(&mut app, 'N');
    assert_eq!(engine(&out), vec![EngineCmd::ApproveAllNoisy]);
    for a in &app.approvals {
        assert_eq!(a.sent.is_some(), a.kind.bulk_ok(), "#{} {:?}", a.id, a.kind);
    }
    assert_eq!(app.approvals.iter().filter(|a| a.sent.is_some()).count(), 2);
}

#[test]
fn ready_for_wbird_sorts_first_with_the_beacon_and_the_word_ready() {
    let mut app = seeded((120, 40));
    let first = app.sorted_lanes()[0];
    assert_eq!(first.lane, "loot-secrets");
    assert_eq!(first.look(), LaneLook::Ready);
    assert_eq!(app.bounties(), 1);
    let buf = render(&mut app);
    let row: String = (0..120).map(|x| buf[(x, 8)].symbol().to_string()).collect();
    assert!(row.contains("◆ loot-secrets") && row.contains("READY") && row.contains("⇢ wbird"), "{}", row);
    assert_eq!(buf[(3, 8)].symbol(), "▌", "the beacon in the gutter");
    // the beacon pulses at 0.5 Hz: gold-deep at t ≡ 1 s, gold at t ≡ 0 (mod 2 s)
    app.now = 1_000;
    let dim = render(&mut app)[(3, 8)].fg;
    app.now = 2_000;
    let lit = render(&mut app)[(3, 8)].fg;
    assert_ne!(dim, lit);
    // calm: a steady gold
    let mut calm = fixture::ironclad(caps(ColorTier::TrueColor), true, (120, 40));
    calm.now = 1_000;
    let a = render(&mut calm)[(3, 8)].fg;
    calm.now = 2_000;
    assert_eq!(a, render(&mut calm)[(3, 8)].fg);
}

#[test]
fn lanes_sort_in_look_order_newest_first() {
    let app = seeded((120, 40));
    let looks: Vec<LaneLook> = app.sorted_lanes().iter().map(|l| l.look()).collect();
    let mut sorted = looks.clone();
    sorted.sort();
    assert_eq!(looks, sorted);
    let running: Vec<&str> = app.sorted_lanes().iter().filter(|l| l.look() == LaneLook::Running).map(|l| l.lane.as_str()).collect();
    assert_eq!(running.first(), Some(&"dns-records"), "the newest running lane first");
}

#[test]
fn tab_cycles_panes_enter_opens_esc_returns() {
    let mut app = seeded((120, 40));
    assert_eq!(app.ui.focus, Pane::Lanes);
    for want in [Pane::Detail, Pane::Findings, Pane::Approvals, Pane::Lanes] {
        key(&mut app, KeyCode::Tab);
        assert_eq!(app.ui.focus, want);
    }
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.ui.screen, Screen::Detail);
    key(&mut app, KeyCode::Esc);
    assert_eq!(app.ui.screen, Screen::Deck);
    // the wide layout adds the graph pane; the compact one has three panes
    app.update(Msg::Resize(160, 46));
    assert!(app.panes().contains(&Pane::Graph));
    app.update(Msg::Resize(80, 24));
    assert_eq!(app.panes(), vec![Pane::Lanes, Pane::Findings, Pane::Approvals]);
    // approvals: Enter opens the approval modal, `a` in it answers the row
    app.ui.focus = Pane::Approvals;
    key(&mut app, KeyCode::Enter);
    assert!(matches!(app.ui.modals.last(), Some(Modal::Approval { id: 12, .. })));
    let out = ch(&mut app, 'a');
    assert_eq!(engine(&out), vec![EngineCmd::Approve(12)]);
    assert!(app.ui.modals.is_empty());
}

#[test]
fn keys_move_the_cursor_and_panes_scroll_independently() {
    let mut app = seeded((120, 40));
    let ids: Vec<i64> = app.sorted_lanes().iter().map(|l| l.id).collect();
    app.ui.sel_lane = Some(ids[0]);
    for _ in 0..17 {
        key(&mut app, KeyCode::Down);
    }
    assert_eq!(app.ui.sel_lane, Some(ids[17]));
    assert_eq!(app.ui.lanes_off, 3, "the cursor stays visible (15 rows)");
    // the wheel scrolls the findings pane under the pointer without touching the lanes
    let off = app.ui.lanes_off;
    mouse(&mut app, MouseEventKind::ScrollDown, 10, 30);
    assert_eq!(app.ui.findings_off, 3);
    assert_eq!(app.ui.lanes_off, off);
    mouse(&mut app, MouseEventKind::ScrollUp, 10, 30);
    assert_eq!(app.ui.findings_off, 0);
    // the detail ring scrolls on its own
    app.ui.sel_lane = Some(4);
    mouse(&mut app, MouseEventKind::ScrollUp, 80, 15);
    assert_eq!(app.ui.detail_off, 3);
    assert_eq!(app.ui.findings_off, 0);
}

#[test]
fn mouse_clicks_hover_and_the_toggle() {
    let mut app = seeded((120, 40));
    let ids: Vec<i64> = app.sorted_lanes().iter().map(|l| l.id).collect();
    // lane rows start at y = 8
    mouse(&mut app, MouseEventKind::Moved, 10, 10);
    assert_eq!(app.ui.hover, Some(Hit::LaneRow(ids[2])));
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), 10, 10);
    assert_eq!(app.ui.sel_lane, Some(ids[2]));
    assert!(matches!(app.ui.pressed, Some((Hit::LaneRow(_), _, true))), "active while held");
    mouse(&mut app, MouseEventKind::Up(MouseButton::Left), 10, 10);
    assert!(matches!(app.ui.pressed, Some((_, _, false))));
    // a click on the selected row opens it
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), 10, 10);
    assert_eq!(app.ui.screen, Screen::Detail);
    key(&mut app, KeyCode::Esc);
    // approval chips: the selected item's action row is y = 28, chips from x = 74
    let out = mouse(&mut app, MouseEventKind::Down(MouseButton::Left), 75, 28);
    assert_eq!(engine(&out), vec![EngineCmd::Approve(12)]);
    // key hints run their key: `q quit` opens the quit modal
    let hints = view::deck_hints(&app);
    let items: Vec<(&str, &str)> = hints.iter().map(|(k, l, _)| (k.as_str(), *l)).collect();
    let spans = crate::tui::widgets::controls::hint_spans(2, 116, &items);
    let (qx, _) = spans[spans.len() - 1];
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), qx as u16, 39);
    assert!(matches!(app.ui.modals.last(), Some(Modal::Quit { .. })));
    key(&mut app, KeyCode::Esc);
    // `m` turns the mouse off (the terminal selects text) and events are ignored
    let out = ch(&mut app, 'm');
    assert_eq!(out, vec![Cmd::Mouse(false)]);
    let before = app.ui.sel_lane;
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), 10, 12);
    assert_eq!(app.ui.sel_lane, before);
    assert_eq!(ch(&mut app, 'm'), vec![Cmd::Mouse(true)]);
}

#[test]
fn quit_finishes_and_leaves_when_the_engine_is_done() {
    let mut app = seeded((120, 40));
    ch(&mut app, 'q');
    assert!(matches!(app.ui.modals.last(), Some(Modal::Quit { focus: 0 })));
    key(&mut app, KeyCode::Enter); // Stay
    assert!(app.ui.modals.is_empty() && !app.exit);
    ch(&mut app, 'q');
    let out = ch(&mut app, 'q'); // q again: finish & leave
    assert_eq!(engine(&out), vec![EngineCmd::Finish]);
    assert!(app.leaving && !app.exit);
    let done = DoneInfo { engagement: 7, status: DoneStatus::Complete, tally: Tally::default(), outputs: vec![], secs: 260.0, silent: None };
    let out = app.update(Msg::Engine(EngineEvent::Done(done.clone())));
    assert!(out.contains(&Cmd::Quit) && app.exit);
    // ctrl-c twice stops the hunt
    let mut app = seeded((120, 40));
    app.update(Msg::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)));
    assert!(matches!(app.ui.modals.last(), Some(Modal::Quit { focus: 2 })));
    let out = app.update(Msg::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)));
    assert_eq!(engine(&out), vec![EngineCmd::Quit]);
    // after the hunt, q leaves at once
    let mut app = seeded((120, 40));
    app.update(Msg::Engine(EngineEvent::Done(done)));
    assert!(matches!(app.ui.modals.last(), Some(Modal::Done { .. })));
    assert_eq!(ch(&mut app, 'q'), vec![Cmd::Quit]);
    // a signal leaves too, and stops a running hunt first
    let mut app = seeded((120, 40));
    let out = app.update(Msg::Quit);
    assert_eq!(out, vec![Cmd::Engine(EngineCmd::Quit), Cmd::Quit]);
}

#[test]
fn the_minimum_screen_keeps_the_hunt_running() {
    let mut app = seeded((40, 12));
    let t = text(&render(&mut app));
    assert!(t.contains("terminal 40×12") && t.contains("beskar needs 80×24") && t.contains("6 running · 1 ready · 2 waiting"), "{}", t);
    assert!(ch(&mut app, 'a').is_empty(), "no approvals from the minimum screen");
    app.update(Msg::Engine(EngineEvent::LaneQueued { id: 50, lane: "web-crawl".into(), subject: "x".into() }));
    assert!(app.lane(50).is_some(), "events still land");
    assert_eq!(ch(&mut app, 'q'), vec![Cmd::Quit]);
    // tiny and zero sizes draw without panicking
    for (w, h) in [(0u16, 0u16), (1, 1), (5, 3), (12, 5), (79, 23)] {
        app.update(Msg::Resize(w, h));
        render(&mut app);
    }
}

#[test]
fn calm_marquee_shows_an_ellipsis_and_nothing_moves() {
    let mut app = fixture::ironclad(caps(ColorTier::TrueColor), true, (120, 40));
    let t = text(&render(&mut app));
    assert!(t.contains("smb-list-fallba…"), "{}", t);
    assert!(t.contains("▸ dns-records"), "calm spinners are ▸");
    assert!(!t.contains('▄') || t.lines().nth(3).is_some_and(|l| !l.contains('▄')), "the rail is a plain rule");
    let a = text(&render(&mut app));
    app.now += 400;
    assert_eq!(a, text(&render(&mut app)), "nothing moves in calm");
}

#[test]
fn spinners_are_phase_shifted_per_lane() {
    let app = seeded((120, 40));
    let phases: std::collections::HashSet<u64> = app.lanes.iter().filter(|l| l.look() == LaneLook::Running).map(|l| l.phase()).collect();
    assert!(phases.len() > 1, "lanes never tick in step");
}

#[test]
fn interaction_states_differ() {
    use crate::tui::widgets::canvas::Canvas;
    use crate::tui::widgets::controls::Interaction;
    use crate::tui::widgets::rows::{self, Cols, LaneRowData};
    use crate::tui::widgets::spinner::SpinKind;
    let theme = crate::tui::theme::Theme::new(ColorTier::TrueColor, false);
    let p = crate::tui::widgets::Paint::new(theme, GlyphTier::A, NOW);
    let d = LaneRowData { id: "smb-fingerprint", subject: "10.129.100.177:139", look: LaneLook::Done, secs: Some(4), note: "+2 findings", progress: None, spin: SpinKind::Probe, phase: 0, age_ms: 0 };
    let draw = |st: Interaction| {
        let mut buf = Buffer::empty(Rect::new(0, 0, 60, 1));
        let mut cv = Canvas::new(&mut buf);
        rows::lane_row(&mut cv, &p, 0, 0, 55, &d, Cols::DECK, st);
        buf
    };
    let rest = draw(Interaction::Rest);
    let hover = draw(Interaction::Hover);
    let sel = draw(Interaction::Selected);
    let act = draw(Interaction::Active);
    let foc = draw(Interaction::Focus);
    let dis = draw(Interaction::Disabled);
    assert_ne!(rest[(10, 0)].bg, hover[(10, 0)].bg, "hover: void-hover ground");
    assert_ne!(hover[(10, 0)].bg, sel[(10, 0)].bg, "selected: void-select ground");
    assert_eq!(sel[(0, 0)].symbol(), "▌", "selected: the focus gutter");
    assert!(sel[(3, 0)].modifier.contains(Modifier::BOLD), "selected: id bold");
    assert_ne!(act[(10, 0)].bg, sel[(10, 0)].bg, "active: ion fill");
    assert_eq!((foc[(0, 0)].symbol(), foc[(54, 0)].symbol()), ("▕", "▏"), "focus: brackets");
    assert_ne!(dis[(3, 0)].fg, rest[(3, 0)].fg, "disabled: beskar-3 text");
    assert!(!dis[(3, 0)].modifier.contains(Modifier::BOLD));
}

#[test]
fn progress_builds_a_rate_and_the_ring_follows_the_selection() {
    let hub = std::sync::Arc::new(RingHub::new());
    let mut app = App::new(TuiOpts::new(caps(ColorTier::TrueColor))).with_hub(hub.clone());
    app.update(Msg::Engine(EngineEvent::LaneQueued { id: 1, lane: "smb-spider".into(), subject: "//h/Public".into() }));
    app.update(Msg::Engine(EngineEvent::LaneState { id: 1, state: crate::sched::LaneState::Running, reason: String::new(), secs: 0.0 }));
    for (t, d) in [(0u64, 0u64), (1000, 2), (2000, 6)] {
        app.now = t;
        app.update(Msg::Engine(EngineEvent::Progress { id: 1, done: d, total: Some(23), unit: crate::event::ProgressUnit::Files }));
    }
    let l = app.lane(1).unwrap();
    assert_eq!(l.rate, vec![2.0, 4.0]);
    assert_eq!(l.progress_label().unwrap().1, "6/23");
    let ring = hub.ring(1);
    for i in 0..3 {
        ring.push(Line { text: format!("line {}", i), err: false });
    }
    app.update(Msg::RingsChanged);
    assert_eq!(app.lane(1).unwrap().tail.len(), 3);
    ring.push(Line { text: "line 3".into(), err: false });
    app.update(Msg::RingsChanged);
    assert_eq!(app.lane(1).unwrap().tail.back().map(|s| s.as_str()), Some("line 3"));
}

#[test]
fn argv_unit_and_loot_counts_come_from_the_events() {
    use crate::event::ProgressUnit;
    use crate::fact::model::{FactKind, ScopeStatus};
    use crate::sched::LaneState;
    let mut app = App::new(TuiOpts::new(caps(ColorTier::TrueColor)));
    app.update(Msg::Engine(EngineEvent::LaneQueued { id: 4, lane: "smb-spider".into(), subject: "//h/Public".into() }));
    app.update(Msg::Engine(EngineEvent::LaneState { id: 4, state: LaneState::Running, reason: String::new(), secs: 0.0 }));
    app.update(Msg::Engine(EngineEvent::LaneArgv { id: 4, argv: vec!["nxc".into(), "smb".into(), "10.0.0.5\x1b]0;x\x07".into()] }));
    assert_eq!(app.lane(4).unwrap().argv.as_deref(), Some("nxc smb 10.0.0.5"), "display-safe");
    app.update(Msg::Engine(EngineEvent::Progress { id: 4, done: 1_200, total: None, unit: ProgressUnit::Lines }));
    assert_eq!(app.lane(4).unwrap().note(), "1.2k lines");
    app.update(Msg::Engine(EngineEvent::Progress { id: 4, done: 14, total: Some(23), unit: ProgressUnit::Files }));
    assert_eq!(app.lane(4).unwrap().unit.as_deref(), Some("files"));
    let fact = |id, kind, lane_run| EngineEvent::FactDiscovered { fact_id: id, kind, summary: format!("f{}", id), subject: "ip:10.0.0.5".into(), scope: ScopeStatus::InScope, lane_run };
    for (id, kind) in [(1, FactKind::Loot), (2, FactKind::Loot), (3, FactKind::Cred), (4, FactKind::Share)] {
        app.update(Msg::Engine(fact(id, kind, Some(4))));
    }
    app.update(Msg::Engine(fact(5, FactKind::Loot, None)));
    let l = app.lane(4).unwrap();
    assert_eq!((l.looted, l.secrets), (Some(2), Some(1)), "only facts this lane run produced count");
}

#[test]
fn shift_m_opens_the_network_map_and_a_click_opens_the_host() {
    use crate::tui::graph::NodeState;
    let mut app = seeded((120, 40));
    ch(&mut app, 'M');
    assert_eq!(app.ui.screen, Screen::Map);
    let t = text(&render(&mut app));
    assert!(t.contains("NETWORK MAP") && t.contains("10.129.100.0/24"), "{}", t);
    // the store feed replaces the event-built hosts
    let ip: std::net::IpAddr = "10.129.100.177".parse().unwrap();
    app.set_netmap(&[(ip, NodeState::Seed, 4)]);
    let buf = render(&mut app);
    let area = view::map_rect(&app).unwrap();
    // the lit seed host on the grid (the leftmost `◆`; the legend's is to its right), clicked
    let mut at: Option<(u16, u16)> = None;
    for y in area.y..area.bottom() {
        for x in area.x..area.right() {
            if buf[(x, y)].symbol() == "◆" && at.is_none_or(|(ax, _)| x < ax) {
                at = Some((x, y));
            }
        }
    }
    let (x, y) = at.expect("the seed is lit on the map");
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
    assert_eq!(app.ui.screen, Screen::Dossier, "a click on a known host opens its dossier");
    ch(&mut app, 'M');
    assert_eq!(app.ui.screen, Screen::Map);
    key(&mut app, KeyCode::Esc);
    assert_eq!(app.ui.screen, Screen::Deck);
}

#[test]
fn a_restored_graph_layout_survives_hunt_started() {
    use crate::tui::graph::SavedLayout;
    let mut app = App::new(TuiOpts::new(caps(ColorTier::TrueColor)));
    let mut saved = SavedLayout { compact: true, pan: (3, 5), ..SavedLayout::default() };
    saved.pinned.insert(1, (30, 6));
    app.restore_graph_layout(7, saved.clone());
    app.update(Msg::Engine(EngineEvent::HuntStarted { target: "10.0.0.5".into(), engagement: 7, profile: crate::lane::model::Mode::Loud, scope: Default::default() }));
    assert_eq!(app.graph_layout(), saved);
}

// ---------------------------------------------------------------------------------- proptest

#[derive(Clone, Debug)]
enum Op {
    Key(u8, bool),
    Mouse(u8, u16, u16),
    Resize(u16, u16),
    Engine(u8, i64, String),
    Clock(u32),
    Rings,
    Draw,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (any::<u8>(), any::<bool>()).prop_map(|(k, c)| Op::Key(k, c)),
        2 => (0u8..8, 0u16..220, 0u16..70).prop_map(|(k, x, y)| Op::Mouse(k, x, y)),
        1 => (0u16..260, 0u16..90).prop_map(|(w, h)| Op::Resize(w, h)),
        3 => (0u8..13, -3i64..40, "[ -~\\x1b\\u{9d}\\u{202e}ü界]{0,40}").prop_map(|(k, id, s)| Op::Engine(k, id, s)),
        1 => (0u32..5_000).prop_map(Op::Clock),
        1 => Just(Op::Rings),
        2 => Just(Op::Draw),
    ]
}

const KEYS: [KeyCode; 22] = [
    KeyCode::Up,
    KeyCode::Down,
    KeyCode::Left,
    KeyCode::Right,
    KeyCode::PageUp,
    KeyCode::PageDown,
    KeyCode::Home,
    KeyCode::End,
    KeyCode::Tab,
    KeyCode::BackTab,
    KeyCode::Enter,
    KeyCode::Esc,
    KeyCode::F(12),
    KeyCode::Char(' '),
    KeyCode::Char('['),
    KeyCode::Char(']'),
    KeyCode::Char('/'),
    KeyCode::Char('?'),
    KeyCode::Char('1'),
    KeyCode::Char('4'),
    KeyCode::Backspace,
    KeyCode::Char('h'),
];

fn apply(app: &mut App, op: Op) {
    match op {
        Op::Key(k, ctrl) => {
            let code = if (k as usize) < KEYS.len() * 4 { KEYS[k as usize % KEYS.len()] } else { KeyCode::Char((b'a' + k % 26) as char) };
            let m = if ctrl && k % 7 == 0 {
                KeyModifiers::CONTROL
            } else if k % 5 == 0 {
                KeyModifiers::SHIFT
            } else {
                KeyModifiers::NONE
            };
            let code = match (code, m) {
                (KeyCode::Char(c), KeyModifiers::SHIFT) => KeyCode::Char(c.to_ascii_uppercase()),
                (c, _) => c,
            };
            app.update(Msg::Key(KeyEvent::new(code, m)));
        }
        Op::Mouse(k, x, y) => {
            let kind = match k {
                0 => MouseEventKind::Moved,
                1 => MouseEventKind::Down(MouseButton::Left),
                2 => MouseEventKind::Up(MouseButton::Left),
                3 => MouseEventKind::Drag(MouseButton::Left),
                4 => MouseEventKind::ScrollUp,
                5 => MouseEventKind::ScrollDown,
                6 => MouseEventKind::Down(MouseButton::Right),
                _ => MouseEventKind::ScrollLeft,
            };
            mouse(app, kind, x, y);
        }
        Op::Resize(w, h) => {
            app.update(Msg::Resize(w, h));
        }
        Op::Engine(k, id, s) => {
            use crate::fact::model::{FactKind, ScopeStatus, Severity};
            use crate::sched::LaneState;
            let states = [LaneState::Pending, LaneState::Running, LaneState::Done, LaneState::Failed, LaneState::ReadyForWbird, LaneState::Cancelled, LaneState::WaitingApproval, LaneState::Skipped];
            let ev = match k {
                0 => EngineEvent::LaneQueued { id, lane: s.clone(), subject: s },
                1 => EngineEvent::LaneState { id, state: states[(id.unsigned_abs() % 8) as usize], reason: s, secs: id as f64 },
                2 => EngineEvent::Finding { id, severity: Severity::High, lines: vec![s.clone(), s] },
                3 => EngineEvent::ApprovalNeeded { id, kind: ApprovalKind::RiskNoisy, summary: s.clone(), evidence: s, argv: None },
                4 => EngineEvent::ApprovalResolved { id, approved: id % 2 == 0 },
                5 => EngineEvent::FactDiscovered { fact_id: id, kind: FactKind::Port, summary: s.clone(), subject: s, scope: ScopeStatus::InScope, lane_run: Some(id) },
                6 => EngineEvent::Progress { id, done: id.unsigned_abs(), total: Some(id.unsigned_abs() % 5), unit: crate::event::ProgressUnit::Lines },
                7 => EngineEvent::ScopeChanged { fact_id: id, from: ScopeStatus::InScope, to: ScopeStatus::PendingApproval, reason: s },
                8 => EngineEvent::CapReached { kind: s, held: 3 },
                9 if id % 2 == 0 => EngineEvent::Target { ip: std::net::IpAddr::from([10, 129, 100, 177]), answers: id % 4 == 0, hint: s },
                9 => EngineEvent::Quiescent { pending: 1 },
                10 => EngineEvent::ReadyForWbird { subject: s.clone(), reason: s },
                11 => EngineEvent::LaneArgv { id, argv: vec![s.clone(), s] },
                _ => EngineEvent::Done(DoneInfo { engagement: 7, status: DoneStatus::Cancelled, tally: Tally::default(), outputs: vec![s.into()], secs: 1.0, silent: None }),
            };
            app.update(Msg::Engine(ev));
        }
        Op::Clock(ms) => {
            app.now += ms as u64;
            app.update(Msg::Tick);
        }
        Op::Rings => {
            app.update(Msg::RingsChanged);
        }
        Op::Draw => {
            render(app);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// Random messages and resizes never panic, and every state renders.
    #[test]
    fn random_messages_never_panic(seed in any::<bool>(), calm in any::<bool>(), tier in 0u8..4, ops in proptest::collection::vec(op(), 1..60)) {
        let color = [ColorTier::TrueColor, ColorTier::Ansi256, ColorTier::Ansi16, ColorTier::NoColor][tier as usize];
        let mut app = if seed {
            fixture::ironclad(caps(color), calm, (120, 40))
        } else {
            let mut o = TuiOpts::new(caps(color));
            o.calm = calm;
            App::new(o)
        };
        for o in ops {
            apply(&mut app, o);
        }
        render(&mut app);
    }
}
