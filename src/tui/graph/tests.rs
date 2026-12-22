//! Tests for the chase graph and the network map: layout determinism, drag/pan/zoom maths, hit-testing,
//! the minimap viewport, the fact to graph mapping, snapshots in every colour tier and calm, and a
//! proptest that no input sequence panics.
use std::net::IpAddr;

use proptest::prelude::*;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;

use super::canvas::{self, Canvas};
use super::*;
use crate::fact::{FactKind, ScopeStatus};
use crate::sched::LaneState;
use crate::tui::caps::{ColorTier, GlyphTier};
use crate::tui::theme::{Theme, Token};

fn node(id: i64, kind: &str, label: &str, sub: &str, state: NodeState) -> GraphNode {
    GraphNode { fact_id: id, kind: kind.into(), label: label.into(), sub: sub.into(), state }
}

fn edge(from: i64, to: i64, run: i64, state: EdgeState) -> GraphEdge {
    GraphEdge { from, to, lane_run: Some(run), lane: None, state }
}

/// A demo hunt.
fn demo() -> (Vec<GraphNode>, Vec<GraphEdge>, Vec<(i64, String)>) {
    use NodeState::*;
    let nodes = vec![
        node(1, "host", "10.129.100.177", "seed · IRONCLAD", Seed),
        node(2, "service", "22/tcp ssh", "OpenSSH 9.6p1", Normal),
        node(3, "service", "445/tcp smb", "Samba smbd 4", Normal),
        node(4, "service", "8080/tcp http", "Tomcat 9.0.65", Normal),
        node(5, "share", "share Public", "READ · null", Normal),
        node(6, "share", "share Development", "denied", Denied),
        node(7, "vhost", "vhost ironclad.htb", "/etc/hosts added", Normal),
        node(8, "loot", "IT/deploy.ps1", "loot · 3.4K", Normal),
        node(9, "loot", "IT/hosts.bak", "loot · 0.3K", Normal),
        node(10, "cred", "svc_backup", "", Bounty),
        node(11, "host", "10.129.100.180", "scope #12 waits", Pending),
        node(-21, "lane", "web-content", "1.2k / 30k", Normal),
    ];
    let edges = vec![
        edge(1, 2, 1, EdgeState::Done),
        edge(1, 3, 1, EdgeState::Done),
        edge(1, 4, 1, EdgeState::Done),
        edge(3, 5, 2, EdgeState::Done),
        edge(3, 6, 2, EdgeState::Done),
        edge(4, 7, 3, EdgeState::Done),
        edge(5, 8, 4, EdgeState::Running),
        edge(5, 9, 4, EdgeState::Running),
        edge(7, -21, 21, EdgeState::Running),
        edge(8, 10, 5, EdgeState::Bounty),
        edge(9, 11, 6, EdgeState::PendingScope),
    ];
    let names = vec![(1, "svc-version".into()), (2, "smb-anon-null".into()), (3, "web-probe".into()), (4, "smb-spider".into()), (5, "loot-secrets".into()), (21, "web-content-loud".into())];
    (nodes, edges, names)
}

fn demo_graph() -> ChaseGraph {
    let (n, e, names) = demo();
    let mut g = ChaseGraph::new();
    g.set_engagement(7, "#7 htb-ironclad");
    g.sync(&n, &e);
    g.set_lane_names(names);
    g
}

fn area(w: u16, h: u16) -> Rect {
    Rect::new(0, 0, w, h)
}

fn draw(g: &mut ChaseGraph, a: Rect, theme: &Theme, t: u64, compact: bool) -> Buffer {
    let mut buf = Buffer::empty(a);
    g.render(a, &mut buf, theme, t, compact);
    buf
}

fn text_of(buf: &Buffer) -> String {
    let a = buf.area;
    let mut out = String::new();
    for y in a.y..a.y + a.height {
        let mut line = String::new();
        for x in a.x..a.x + a.width {
            line.push_str(buf[(x, y)].symbol());
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

fn mouse(kind: MouseEventKind, x: u16, y: u16) -> MouseEvent {
    MouseEvent { kind, column: x, row: y, modifiers: KeyModifiers::NONE }
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn true_theme() -> Theme {
    Theme::new(ColorTier::TrueColor, false)
}

/// Screen cell (area-local) of a node's top-left corner at the current zoom and pan.
fn screen_of(g: &ChaseGraph, a: Rect, id: i64) -> (i32, i32) {
    let i = g.index[&id];
    g.spos(&Geom::of(a), i)
}

// ---------------------------------------------------------------------------------------------
// layout

#[test]
fn layout_is_layered_left_to_right_and_matches_the_baseline_shape() {
    let g = demo_graph();
    let at = |id: i64| g.pos[g.index[&id]];
    // layers: seed | services | shares, vhost | loot, lane | cred, pending host
    assert_eq!(at(1).0, 2);
    assert!([2, 3, 4].iter().all(|&i| at(i).0 == 26));
    assert!([5, 6, 7].iter().all(|&i| at(i).0 == 48));
    assert!([8, 9, -21].iter().all(|&i| at(i).0 == 75));
    assert!([10, 11].iter().all(|&i| at(i).0 == 97));
    // tidy: leaves in consecutive slots, parents centred on their children
    assert_eq!((at(2).1, at(10).1, at(11).1, at(6).1, at(-21).1), (1, 8, 15, 22, 29));
    assert_eq!(at(5).1, (8 + 15) / 2);
    assert_eq!(at(1).1, (1 + 29) / 2);
    for e in &g.edges {
        assert!(g.pos[e.to].0 > g.pos[e.from].0, "edges run left to right");
    }
    // nodes of one layer never overlap
    for a in 0..g.nodes.len() {
        for b in a + 1..g.nodes.len() {
            if g.pos[a].0 == g.pos[b].0 {
                assert!((g.pos[a].1 - g.pos[b].1).abs() >= 4, "{a} and {b} overlap");
            }
        }
    }
}

#[test]
fn layout_is_deterministic_under_input_order() {
    let (mut n, mut e, names) = demo();
    let g1 = demo_graph();
    n.reverse();
    e.reverse();
    let mut g2 = ChaseGraph::new();
    g2.sync(&n, &e);
    g2.set_lane_names(names);
    for node in &g1.nodes {
        let id = node.fact_id;
        assert_eq!(g1.pos[g1.index[&id]], g2.pos[g2.index[&id]], "fact {id}");
    }
    let o1: Vec<i64> = g1.lay.order.iter().map(|&i| g1.nodes[i].fact_id).collect();
    let o2: Vec<i64> = g2.lay.order.iter().map(|&i| g2.nodes[i].fact_id).collect();
    assert_eq!(o1, o2);
    assert_eq!(o1, vec![1, 2, 3, 5, 8, 10, 9, 11, 6, 4, 7, -21]);
}

#[test]
fn new_facts_are_laid_out_and_dragged_nodes_stay() {
    let (mut n, mut e, _) = demo();
    let mut g = demo_graph();
    let a = area(120, 40);
    draw(&mut g, a, &true_theme(), 0, false);
    let (x, y) = screen_of(&g, a, 8);
    g.on_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), (x + 2) as u16, (y + 1) as u16), a, 0);
    g.on_mouse_at(mouse(MouseEventKind::Drag(MouseButton::Left), (x + 5) as u16, (y + 4) as u16), a, 10);
    g.on_mouse_at(mouse(MouseEventKind::Up(MouseButton::Left), (x + 5) as u16, (y + 4) as u16), a, 20);
    let dragged = g.pos[g.index[&8]];
    n.push(node(12, "loot", "IT/backup.zip", "loot · 1.1M", NodeState::Normal));
    e.push(edge(5, 12, 4, EdgeState::Running));
    g.sync(&n, &e);
    assert_eq!(g.pos[g.index[&8]], dragged, "a dragged node keeps its place");
    assert_eq!(g.pos[g.index[&12]].0, 75, "the new loot lands in the loot layer");
    assert_eq!(g.selected(), Some(8), "selection survives a sync");
}

// ---------------------------------------------------------------------------------------------
// drag, pan, zoom

#[test]
fn drag_moves_a_node_by_the_mouse_delta_at_both_zooms() {
    let a = area(120, 40);
    let mut g = demo_graph();
    draw(&mut g, a, &true_theme(), 0, false);
    let before = g.pos[g.index[&5]];
    let (x, y) = screen_of(&g, a, 5);
    g.on_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), (x + 1) as u16, (y + 1) as u16), a, 0);
    g.on_mouse_at(mouse(MouseEventKind::Drag(MouseButton::Left), (x + 6) as u16, (y + 4) as u16), a, 5);
    assert_eq!(g.pos[g.index[&5]], (before.0 + 5, before.1 + 3));
    assert_eq!(g.saved_layout().pinned.get(&5), Some(&(before.0 + 5, before.1 + 3)));
    g.on_mouse_at(mouse(MouseEventKind::Up(MouseButton::Left), 0, 0), a, 6);

    g.on_key(key(KeyCode::Char('-')));
    draw(&mut g, a, &true_theme(), 0, false);
    let before = g.pos[g.index[&9]];
    let (x, y) = screen_of(&g, a, 9);
    g.on_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), (x + 1) as u16, y as u16), a, 1000);
    g.on_mouse_at(mouse(MouseEventKind::Drag(MouseButton::Left), (x + 7) as u16, (y + 2) as u16), a, 1005);
    // screen deltas scale back by 1/0.62 and 1/0.45
    assert_eq!(g.pos[g.index[&9]], (before.0 + 10, before.1 + 4));
}

#[test]
fn drag_clamps_at_the_world_origin() {
    let a = area(120, 40);
    let mut g = demo_graph();
    draw(&mut g, a, &true_theme(), 0, false);
    let (x, y) = screen_of(&g, a, 1);
    g.on_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), (x + 1) as u16, (y + 1) as u16), a, 0);
    g.on_mouse_at(mouse(MouseEventKind::Drag(MouseButton::Left), 0, 0), a, 5);
    let p = g.pos[g.index[&1]];
    assert!(p.0 >= 0 && p.1 >= 0);
}

#[test]
fn canvas_drag_and_arrows_pan() {
    let a = area(120, 40);
    let mut g = demo_graph();
    draw(&mut g, a, &true_theme(), 0, false);
    // an empty spot of the canvas (left of the services, above the seed)
    g.on_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), 10, 4), a, 0);
    g.on_mouse_at(mouse(MouseEventKind::Drag(MouseButton::Left), 4, 2), a, 5);
    assert_eq!((g.ox, g.oy), (6, 2));
    g.on_mouse_at(mouse(MouseEventKind::Up(MouseButton::Left), 4, 2), a, 6);
    g.on_key(key(KeyCode::Right));
    g.on_key(key(KeyCode::Down));
    assert_eq!((g.ox, g.oy), (10, 4));
    g.on_key(key(KeyCode::Left));
    g.on_key(key(KeyCode::Up));
    assert_eq!((g.ox, g.oy), (6, 2));
    assert!(g.saved_layout().pinned.is_empty(), "panning pins nothing");
}

#[test]
fn wheel_zoom_keeps_the_point_under_the_cursor() {
    let a = area(120, 40);
    let mut g = demo_graph();
    draw(&mut g, a, &true_theme(), 0, false);
    g.pan_by(12, 6);
    let (cx, cy) = (70, 20);
    let world = |g: &ChaseGraph| {
        let (fx, fy) = g.zoom.scale();
        (f64::from(cx + g.ox) / fx, f64::from(cy - 2 + g.oy) / fy)
    };
    let w0 = world(&g);
    g.on_mouse_at(mouse(MouseEventKind::ScrollDown, cx as u16, cy as u16), a, 0);
    assert_eq!(g.zoom, Zoom::Compact);
    let w1 = world(&g);
    assert!((w0.0 - w1.0).abs() <= 1.0 / 0.62 && (w0.1 - w1.1).abs() <= 1.0 / 0.45, "{w0:?} vs {w1:?}");
    g.on_mouse_at(mouse(MouseEventKind::ScrollUp, cx as u16, cy as u16), a, 0);
    assert_eq!(g.zoom, Zoom::Full);
    let w2 = world(&g);
    assert!((w0.0 - w2.0).abs() <= 2.0 && (w0.1 - w2.1).abs() <= 3.0, "{w0:?} vs {w2:?}");
}

#[test]
fn fit_picks_the_zoom_that_shows_everything() {
    let a = area(120, 40);
    let mut g = demo_graph();
    draw(&mut g, a, &true_theme(), 0, false);
    g.pan_by(400, 300);
    g.on_key(key(KeyCode::Char('f')));
    assert_eq!(g.zoom, Zoom::Full, "the demo fits 120×40 at full zoom");
    let geom = Geom::of(a);
    for i in 0..g.nodes.len() {
        let (x, y) = g.spos(&geom, i);
        assert!(geom.in_view(x, y) && geom.in_view(x + g.node_w(i) - 1, y + 3), "node {i} visible after fit");
    }
    let small = area(80, 24);
    draw(&mut g, small, &true_theme(), 0, false);
    g.on_key(key(KeyCode::Char('f')));
    assert_eq!(g.zoom, Zoom::Compact, "80×24 needs the chips");
}

/// One host with `n` ports, some of them leading to a share.
fn big_graph(n: i64) -> ChaseGraph {
    let (dn, _, _) = demo();
    let node = |id: i64, state: NodeState, kind: &str, label: String| {
        let mut x = dn[0].clone();
        (x.fact_id, x.state, x.kind, x.label) = (id, state, kind.into(), label);
        x
    };
    let mut nodes = vec![node(1, NodeState::Seed, "host", "10.0.0.5".into())];
    let mut edges = Vec::new();
    let (_, de, _) = demo();
    let mut link = |a: i64, b: i64| {
        let mut e = de[0].clone();
        (e.from, e.to, e.lane_run) = (a, b, None);
        edges.push(e);
    };
    for i in 0..n {
        nodes.push(node(100 + i, NodeState::Normal, "port", format!("{}/tcp", 1000 + i)));
        link(1, 100 + i);
    }
    let mut g = ChaseGraph::new();
    g.set_engagement(9, "#9 big");
    g.sync(&nodes, &edges);
    g
}

#[test]
fn zooming_out_ends_with_the_whole_graph_in_view() {
    for (n, a) in [(60, area(120, 40)), (400, area(120, 40)), (1000, area(120, 40)), (1000, area(274, 118))] {
        let mut g = big_graph(n);
        draw(&mut g, a, &true_theme(), 0, false);
        let geom = Geom::of(a);
        let all = |g: &ChaseGraph| (0..g.nodes.len()).all(|i| { let (x, y) = g.spos(&geom, i); geom.in_view(x, y) });
        for _ in 0..12 {
            g.on_key(key(KeyCode::Char('-')));
        }
        assert!(all(&g), "{n} ports on {a:?}: {:?}", g.zoom);
        let out = g.zoom;
        g.on_key(key(KeyCode::Char('-')));
        assert_eq!(g.zoom, out, "nothing left to zoom out to");
        // f lands on the same level, and + walks all the way back in
        g.on_key(key(KeyCode::Char('f')));
        assert_eq!(g.zoom, out);
        let saved = g.saved_layout();
        let mut h = big_graph(n);
        h.restore_layout(saved.clone());
        assert_eq!(h.saved_layout(), saved);
        for _ in 0..12 {
            g.on_key(key(KeyCode::Char('+')));
        }
        assert_eq!(g.zoom, Zoom::Full);
    }
}

/// Every node in view, clear of the minimap, and none on top of another. Returns the part of the view's width
/// and height the graph takes.
fn all_apart(g: &ChaseGraph, a: Rect) -> (f64, f64) {
    let geom = Geom::of(a);
    let mut boxes: Vec<(i32, i32, i32)> = (0..g.nodes.len()).map(|i| { let (x, y) = g.spos(&geom, i); (y, x, x + g.node_w(i)) }).collect();
    for &(y, x0, x1) in &boxes {
        assert!(geom.in_view(x0, y) && geom.in_view(x1 - 1, y) && !geom.in_map(x0, y) && !geom.in_map(x1 - 1, y), "{x0}..{x1} on row {y} of {a:?} at {:?}", g.zoom);
    }
    boxes.sort();
    if !g.zoom.dots() {
        assert!(boxes.windows(2).all(|w| w[0].0 != w[1].0 || w[0].2 < w[1].1), "chips overlap on {a:?} at {:?}", g.zoom);
    }
    let (x0, y0, x1, y1) = g.bbox().unwrap();
    (f64::from(x1 - x0) / f64::from(geom.vw), f64::from(y1 - y0) / f64::from(geom.vh))
}

#[test]
fn zoomed_out_ports_fill_the_screen_in_columns() {
    for (n, a, zoom) in [(260, area(274, 114), Zoom::Compact), (260, area(238, 57), Zoom::Far(1)), (100, area(120, 36), Zoom::Far(2)), (3000, area(274, 114), Zoom::Far(3))] {
        let mut g = big_graph(n);
        draw(&mut g, a, &true_theme(), 0, false);
        assert_eq!(g.zoom, Zoom::Full);
        assert_eq!(g.pos[1].0, g.pos[n as usize].0, "one column at 100%");
        g.on_key(key(KeyCode::Char('f')));
        assert_eq!(g.zoom, zoom, "{n} ports on {a:?}");
        let (w, h) = all_apart(&g, a);
        assert!(w > 0.5 && h > 0.5, "{n} ports take {w:.2} x {h:.2} of {a:?}");
        if !zoom.dots() {
            let text = text_of(&draw(&mut g, a, &true_theme(), 0, false));
            assert!((0..n).all(|i| text.contains(&format!("{}/tcp", 1000 + i))), "every port shows its name");
        }
    }
}

/// Hosts under a host: a long chain is wide already, so nothing folds and the names stay whole.
#[test]
fn a_deep_graph_keeps_one_column_and_whole_names() {
    let mut g = big_graph(12);
    let mut nodes = g.nodes.clone();
    let mut edges: Vec<GraphEdge> = (0..12).map(|i| edge(1, 100 + i, 1, EdgeState::Done)).collect();
    for hop in 0..6 {
        let host = if hop == 0 { 103 } else { 200 + hop * 100 };
        for i in 0..8 {
            nodes.push(node(300 + hop * 100 + i, "vhost", &format!("vhost {hop}-{i}.forge.lab"), "", NodeState::Normal));
            edges.push(edge(host, 300 + hop * 100 + i, 1, EdgeState::Done));
        }
    }
    g.sync(&nodes, &edges);
    let a = area(274, 114);
    draw(&mut g, a, &true_theme(), 0, false);
    g.on_key(key(KeyCode::Char('f')));
    all_apart(&g, a);
    assert!(g.folded.as_ref().is_some_and(|f| f.bus.iter().all(Option::is_none)));
    let text = text_of(&draw(&mut g, a, &true_theme(), 0, false));
    assert!((0..6).all(|hop| (0..8).all(|i| text.contains(&format!("vhost {hop}-{i}.forge.lab")))), "{text}");
}

#[test]
fn the_whole_graph_stays_in_view_when_the_window_or_the_hunt_grows() {
    let mut g = big_graph(260);
    draw(&mut g, area(120, 36), &true_theme(), 0, false);
    g.on_key(key(KeyCode::Char('f')));
    for a in [area(274, 114), area(133, 107), area(80, 24), area(238, 57)] {
        draw(&mut g, a, &true_theme(), 0, false);
        all_apart(&g, a);
    }
    let more = big_graph(900);
    let edges: Vec<GraphEdge> = (0..900).map(|i| edge(1, 100 + i, 1, EdgeState::Done)).collect();
    g.sync(&more.nodes, &edges);
    all_apart(&g, area(238, 57));
    // the operator's own view is left alone
    g.on_key(key(KeyCode::Left));
    let at = (g.zoom, g.ox, g.oy);
    draw(&mut g, area(274, 114), &true_theme(), 0, false);
    assert_eq!((g.zoom, g.ox, g.oy), at);
}

#[test]
fn zooming_between_columns_and_full_keeps_the_port_under_the_cursor() {
    let a = area(274, 114);
    let mut g = big_graph(260);
    draw(&mut g, a, &true_theme(), 0, false);
    g.on_key(key(KeyCode::Char('f')));
    let (x, y) = screen_of(&g, a, 280);
    g.on_mouse_at(mouse(MouseEventKind::ScrollUp, x as u16 + 1, y as u16), a, 0);
    assert_eq!((g.zoom, screen_of(&g, a, 280)), (Zoom::Full, (x, y)));
    g.on_mouse_at(mouse(MouseEventKind::ScrollDown, x as u16 + 1, y as u16), a, 0);
    assert_eq!(g.zoom, Zoom::Compact);
    all_apart(&g, a);
}

#[test]
fn a_port_dragged_in_the_columns_keeps_its_place_there_only() {
    let a = area(274, 114);
    let mut g = big_graph(260);
    draw(&mut g, a, &true_theme(), 0, false);
    let full = g.pos.clone();
    g.on_key(key(KeyCode::Char('f')));
    let (x, y) = screen_of(&g, a, 280);
    g.on_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), x as u16 + 1, y as u16), a, 0);
    g.on_mouse_at(mouse(MouseEventKind::Drag(MouseButton::Left), x as u16 + 9, y as u16 + 2), a, 5);
    g.on_mouse_at(mouse(MouseEventKind::Up(MouseButton::Left), 0, 0), a, 6);
    let there = g.pos[g.index[&280]];
    let (nx, ny) = screen_of(&g, a, 280);
    assert!((nx - x - 8).abs() <= 1 && (ny - y - 2).abs() <= 1);
    let json = serde_json::to_string(&g.saved_layout()).unwrap();
    let mut h = big_graph(260);
    h.restore_layout(serde_json::from_str(&json).unwrap());
    draw(&mut h, a, &true_theme(), 0, false);
    assert_eq!(h.pos[h.index[&280]], there);
    h.zoom_to(Zoom::Full, None);
    assert_eq!(h.pos, full);
}

/// 0.1.1 saved the pan of the one tall column: in the columns it can point at nothing.
#[test]
fn a_saved_view_of_nothing_opens_on_the_whole_graph() {
    let a = area(274, 114);
    let mut g = big_graph(260);
    g.restore_layout(serde_json::from_str(r#"{"pinned":{},"compact":true,"pan":[-120,900],"far":3}"#).unwrap());
    draw(&mut g, a, &true_theme(), 0, false);
    all_apart(&g, a);
}

#[test]
fn a_layout_saved_before_the_far_zooms_still_loads() {
    let old: SavedLayout = serde_json::from_str(r#"{"pinned":{},"compact":true,"pan":[1,2]}"#).unwrap();
    let mut g = demo_graph();
    g.restore_layout(old);
    assert_eq!(g.zoom, Zoom::Compact);
}

#[test]
fn snapshot_graph_far_zoom_120x40() {
    let mut g = big_graph(300);
    let a = area(120, 40);
    draw(&mut g, a, &true_theme(), 0, false);
    g.on_key(key(KeyCode::Char('f')));
    g.sel = Some(150);
    draw(&mut g, a, &true_theme(), 1234, false);
    insta::assert_snapshot!("graph_120x40_far_zoom", g.canvas.dump(ColorTier::TrueColor, false, GlyphTier::A));
}

// ---------------------------------------------------------------------------------------------
// hit-testing, selection, keys

#[test]
fn edge_lane_ids_label_edges_without_a_name_table() {
    let (n, mut e, _) = demo();
    for edge in e.iter_mut() {
        edge.lane = Some(match edge.lane_run {
            Some(4) => "smb-spider".to_string(),
            Some(21) => "web-content-loud".to_string(),
            _ => "svc-version".to_string(),
        });
    }
    let mut g = ChaseGraph::new();
    g.sync(&n, &e);
    let a = area(120, 40);
    let text = text_of(&draw(&mut g, a, &true_theme(), 0, false));
    assert!(text.contains("smb-spider"), "the edge's own lane id labels it: {text}");
    assert_eq!(g.lane_name(g.index[&-21]), Some("web-content-loud"), "the lane node's spinner kind comes from its edge");
    // the edge's own id wins over the name table; the table still fills edges without one
    g.set_lane_names(vec![(4, "other".to_string()), (21, "other".to_string())]);
    assert_eq!(g.lane_name(g.index[&8]), Some("smb-spider"));
    e[6].lane = None;
    g.sync(&n, &e);
    assert_eq!(g.lane_name(g.index[&8]), Some("other"));
}

#[test]
fn hit_testing_matches_the_drawn_boxes() {
    let a = area(120, 40);
    let mut g = demo_graph();
    let buf = draw(&mut g, a, &true_theme(), 0, false);
    let geom = Geom::of(a);
    for i in 0..g.nodes.len() {
        let (x, y) = g.spos(&geom, i);
        let w = g.node_w(i);
        if x + w > 94 && y + 4 > 29 {
            continue; // under the minimap
        }
        assert_eq!(g.node_at(&geom, x, y), Some(i), "top-left of {i}");
        assert_eq!(g.node_at(&geom, x + w - 1, y + 3), Some(i), "bottom-right of {i}");
        assert_ne!(g.node_at(&geom, x + w, y + 1), Some(i), "right of {i}");
        let corner = buf[(x as u16, y as u16)].symbol().to_string();
        assert!(["╭", "┏"].contains(&corner.as_str()), "frame corner of {i}: {corner}");
        let right = buf[((x + w - 1) as u16, (y + 1) as u16)].symbol().to_string();
        assert!(["│", "┃"].contains(&right.as_str()), "right border of {i}: {right}");
    }
    assert_eq!(g.node_at(&geom, 1, 3), None);
}

#[test]
fn the_selected_node_wins_where_nodes_overlap() {
    let a = area(120, 40);
    let mut g = demo_graph();
    draw(&mut g, a, &true_theme(), 0, false);
    // drop share Public onto share Development
    let target = g.pos[g.index[&6]];
    g.pinned.insert(5, target);
    g.relayout();
    let geom = Geom::of(a);
    let (x, y) = g.spos(&geom, g.index[&6]);
    g.sel = Some(6);
    assert_eq!(g.node_at(&geom, x + 1, y + 1), Some(g.index[&6]));
    g.sel = Some(5);
    assert_eq!(g.node_at(&geom, x + 1, y + 1), Some(g.index[&5]));
}

#[test]
fn click_selects_and_enter_opens_the_lane() {
    let a = area(120, 40);
    let mut g = demo_graph();
    draw(&mut g, a, &true_theme(), 0, false);
    assert_eq!(g.selected(), Some(10), "the bounty is selected first");
    let (x, y) = screen_of(&g, a, 8);
    g.on_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), (x + 3) as u16, (y + 2) as u16), a, 0);
    g.on_mouse_at(mouse(MouseEventKind::Up(MouseButton::Left), (x + 3) as u16, (y + 2) as u16), a, 50);
    assert_eq!(g.selected(), Some(8));
    assert_eq!(g.on_key(key(KeyCode::Enter)), GraphAction::OpenLane(4), "smb-spider produced deploy.ps1");
    g.sel = Some(-21);
    assert_eq!(g.on_key(key(KeyCode::Enter)), GraphAction::OpenLane(21), "a lane node opens its own run");
    g.sel = Some(1);
    assert_eq!(g.on_key(key(KeyCode::Enter)), GraphAction::None, "the seed has no lane");
    assert_eq!(g.on_key(key(KeyCode::Esc)), GraphAction::Back);
    let release = KeyEvent { kind: KeyEventKind::Release, ..key(KeyCode::Esc) };
    assert_eq!(g.on_key(release), GraphAction::None, "key releases are ignored");
}

#[test]
fn tab_walks_the_tree_order_and_reveals_the_node() {
    let a = area(60, 20);
    let mut g = demo_graph();
    draw(&mut g, a, &true_theme(), 0, false);
    g.sel = None;
    let mut seen = Vec::new();
    for _ in 0..12 {
        g.on_key(key(KeyCode::Tab));
        seen.push(g.selected().unwrap());
        let geom = Geom::of(a);
        let (x, y) = g.spos(&geom, g.index[&g.selected().unwrap()]);
        assert!(geom.in_view(x, y), "Tab brings {:?} into view", g.selected());
    }
    assert_eq!(seen, vec![1, 2, 3, 5, 8, 10, 9, 11, 6, 4, 7, -21]);
    g.on_key(key(KeyCode::BackTab));
    assert_eq!(g.selected(), Some(7));
}

#[test]
fn notes_are_edited_inline_and_kept_in_memory() {
    let a = area(120, 40);
    let mut g = demo_graph();
    draw(&mut g, a, &true_theme(), 0, false);
    g.sel = Some(8);
    g.on_key(key(KeyCode::Char('n')));
    assert!(g.is_editing());
    for c in "check q".chars() {
        assert_eq!(g.on_key(key(KeyCode::Char(c))), GraphAction::None, "q is text while editing");
    }
    g.on_key(key(KeyCode::Backspace));
    let text = text_of(&draw(&mut g, a, &true_theme(), 0, false));
    assert!(text.contains("editing · ⏎ save · esc"), "{text}");
    g.on_key(key(KeyCode::Enter));
    assert!(!g.is_editing());
    assert_eq!(g.note(8), Some("check "));
    let text = text_of(&draw(&mut g, a, &true_theme(), 0, false));
    assert!(text.contains("note check"), "the bottom bar shows the note");
    // Esc cancels; a double-click edits
    g.on_key(key(KeyCode::Char('n')));
    g.on_key(key(KeyCode::Char('x')));
    g.on_key(key(KeyCode::Esc));
    assert_eq!(g.note(8), Some("check "));
    let (x, y) = screen_of(&g, a, 9);
    let down = mouse(MouseEventKind::Down(MouseButton::Left), (x + 1) as u16, (y + 1) as u16);
    g.on_mouse_at(down, a, 1000);
    g.on_mouse_at(mouse(MouseEventKind::Up(MouseButton::Left), 0, 0), a, 1050);
    g.on_mouse_at(down, a, 1200);
    assert!(g.is_editing());
    g.on_key(key(KeyCode::Esc));
    g.on_mouse_at(down, a, 5000);
    assert!(!g.is_editing(), "two slow clicks are not a double-click");
    // notes are capped
    g.on_key(key(KeyCode::Char('n')));
    for _ in 0..40 {
        g.on_key(key(KeyCode::Char('z')));
    }
    g.on_key(key(KeyCode::Enter));
    assert_eq!(g.note(9).map(|n| n.chars().count()), Some(NOTE_MAX));
}

#[test]
fn key_hints_are_clickable() {
    let a = area(120, 40);
    let mut g = demo_graph();
    draw(&mut g, a, &true_theme(), 0, false);
    let fit = g.hints.iter().find(|h| h.key == KeyCode::Char('f')).copied().expect("an f hint");
    g.pan_by(300, 300);
    g.on_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), fit.x0 as u16, fit.y as u16), a, 0);
    assert!(g.ox < 300, "clicking `f fit` fits");
    let back = g.hints.iter().find(|h| h.key == KeyCode::Esc).copied().unwrap();
    assert_eq!(g.on_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), back.x0 as u16, back.y as u16), a, 0), GraphAction::Back);
}

#[test]
fn engagements_keep_their_own_positions() {
    let (n, e, _) = demo();
    let mut g = demo_graph();
    g.pinned.insert(8, (40, 40));
    g.relayout();
    g.set_engagement(8, "#8 lab");
    assert!(g.saved_layout().pinned.is_empty());
    g.sync(&n[..3], &e[..2]);
    g.set_engagement(7, "#7 htb-ironclad");
    g.sync(&n, &e);
    assert_eq!(g.pos[g.index[&8]], (40, 40));
    let json = serde_json::to_string(&g.saved_layout()).unwrap();
    let back: SavedLayout = serde_json::from_str(&json).unwrap();
    assert_eq!(back, g.saved_layout());
}

// ---------------------------------------------------------------------------------------------
// labels, minimap, tree

#[test]
fn labels_never_overflow_the_node_box() {
    let long = "x".repeat(200);
    let wide = "共有フォルダ・バックアップ・サーバー・管理者用・秘密";
    let nodes = vec![
        node(1, "host", "10.0.0.1", "seed", NodeState::Seed),
        node(2, "share", &long, &long, NodeState::Normal),
        node(3, "share", wide, "\u{1b}[31mred\u{7}", NodeState::Normal),
        node(4, "cred", "a", "", NodeState::Bounty),
    ];
    let edges = vec![edge(1, 2, 1, EdgeState::Done), edge(1, 3, 1, EdgeState::Done), edge(1, 4, 2, EdgeState::Bounty)];
    let mut g = ChaseGraph::new();
    g.sync(&nodes, &edges);
    let a = area(160, 46);
    for calm in [false, true] {
        let buf = draw(&mut g, a, &Theme::new(ColorTier::TrueColor, calm), 777, false);
        let geom = Geom::of(a);
        for i in 0..g.nodes.len() {
            let (x, y) = g.spos(&geom, i);
            let w = g.node_w(i);
            assert!(w <= MAX_CONTENT + 6, "node {i} is capped");
            for row in 1..3 {
                let s = buf[((x + w - 1) as u16, (y + row) as u16)].symbol().to_string();
                assert!(["│", "┃"].contains(&s.as_str()), "node {i} row {row} right border intact: {s:?}");
            }
        }
        let text = text_of(&buf);
        assert!(!text.contains('\u{1b}') && !text.contains('\u{7}'), "control characters never reach the buffer");
    }
    // the READY row fits even for a one-letter credential
    let i = g.index[&4];
    assert!(g.full_w(i) >= 15 + 4);
}

#[test]
fn the_minimap_frames_the_viewport() {
    let a = area(120, 40);
    let mut g = demo_graph();
    let geom = Geom::of(a);
    let (mx, my, mw, mh) = geom.map.unwrap();
    let corner = |buf: &Buffer| {
        let mut at = None;
        for y in my + 1..my + mh - 1 {
            for x in mx + 1..mx + mw - 1 {
                if buf[(x as u16, y as u16)].symbol() == "┌" {
                    at = Some((x, y));
                }
            }
        }
        at
    };
    let buf = draw(&mut g, a, &true_theme(), 0, false);
    let c0 = corner(&buf).expect("viewport corner");
    assert_eq!(c0, (mx + 1, my + 1), "unpanned: the frame starts at the top-left");
    let m = g.minimap_frame(&geom).unwrap();
    let rw = 2.max(jround(f64::from(geom.vw) * m.kx / 2.0));
    assert!(rw <= mw - 2, "the viewport frame fits the minimap");
    g.pan_by(60, 0);
    let buf = draw(&mut g, a, &true_theme(), 0, false);
    let c1 = corner(&buf).expect("viewport corner after pan");
    assert!(c1.0 > c0.0 && c1.1 == c0.1, "panning right moves the frame right: {c0:?} → {c1:?}");
    // clicking the minimap centres the viewport there
    g.on_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), (mx + 2) as u16, (my + 2) as u16), a, 0);
    assert!(g.ox < 60);
}

#[test]
fn the_tree_form_lists_every_fact_with_connectors() {
    let a = area(45, 36);
    let mut g = demo_graph();
    let text = text_of(&draw(&mut g, a, &Theme::new(ColorTier::TrueColor, true), 0, true));
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[1].contains("◆ 10.129.100.177") && lines[1].contains("seed · IRONCLAD"), "{text}");
    assert!(lines[3].contains("├─ ✓ 22/tcp ssh"), "{text}");
    assert!(text.contains("╰─ ◆ svc_backup  READY"), "{text}");
    assert!(text.contains("╰╌ ? 10.129.100.180"), "{text}");
    assert!(text.contains("╰╌ ∅ share Development"), "{text}");
    assert!(text.contains("╰─ ▸ web-content"), "calm spinner: {text}");
    // keys move the selection; a click selects; Enter opens
    g.on_key(key(KeyCode::Down));
    assert_eq!(g.selected(), Some(9));
    g.on_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), 10, 3), a, 0);
    assert_eq!(g.selected(), Some(2));
    assert_eq!(g.on_key(key(KeyCode::Enter)), GraphAction::OpenLane(1));
}

#[test]
fn the_tree_scrolls_to_the_selection() {
    let a = area(45, 9);
    let mut g = demo_graph();
    draw(&mut g, a, &true_theme(), 0, true);
    g.sel = Some(1);
    for _ in 0..11 {
        g.on_key(key(KeyCode::Down));
    }
    assert_eq!(g.selected(), Some(-21));
    let text = text_of(&draw(&mut g, a, &true_theme(), 0, true));
    assert!(text.contains("web-content"), "{text}");
    assert!(!text.contains("10.129.100.177"), "{text}");
}

#[test]
fn edge_states_draw_their_glyphs_and_colours() {
    let a = area(120, 40);
    let mut g = demo_graph();
    draw(&mut g, a, &Theme::new(ColorTier::TrueColor, true), 0, false);
    let cv = &g.canvas;
    let count = |pred: &dyn Fn(&canvas::CCell) -> bool| (0..cv.h).flat_map(|y| (0..cv.w).map(move |x| (x, y))).filter(|&(x, y)| cv.get(x, y).is_some_and(pred)).count();
    use canvas::Ink::Tok;
    assert!(count(&|c| c.ch == '╌' && c.fg == Some(Tok(Token::Ion))) > 0, "waiting edges are dashed ion");
    assert!(count(&|c| c.ch == '╌' && c.fg == Some(Tok(Token::Beskar2))) > 0, "empty edges are dashed beskar-2");
    assert!(count(&|c| c.ch == '─' && c.fg == Some(Tok(Token::Signal))) > 0, "done edges are signal");
    assert!(count(&|c| c.ch == '─' && c.fg == Some(Tok(Token::Ember))) > 0, "running edges are ember");
    assert!(count(&|c| c.ch == '─' && c.fg == Some(Tok(Token::Gold))) > 0, "calm ready edge is steady gold");
    assert!(count(&|c| c.ch == '━' && c.fg == Some(Tok(Token::EmberHot))) > 0, "calm: running edges keep a static pattern");
    let still = g.canvas.dump(ColorTier::TrueColor, true, GlyphTier::A);
    draw(&mut g, a, &Theme::new(ColorTier::TrueColor, true), 98_765, false);
    assert_eq!(g.canvas.dump(ColorTier::TrueColor, true, GlyphTier::A), still, "calm: nothing moves");
    draw(&mut g, a, &true_theme(), 1234, false);
    let cv = &g.canvas;
    let count = |pred: &dyn Fn(&canvas::CCell) -> bool| (0..cv.h).flat_map(|y| (0..cv.w).map(move |x| (x, y))).filter(|&(x, y)| cv.get(x, y).is_some_and(pred)).count();
    assert!(count(&|c| c.ch == '━' && c.fg == Some(Tok(Token::EmberHot))) > 0, "running edges flow in ember-hot");
    assert!(count(&|c| matches!(c.fg, Some(canvas::Ink::Mix(Token::GoldDeep, Token::Gold, _)))) > 0, "the bounty edge beacons");
}

#[test]
fn render_paints_through_the_theme() {
    let a = area(120, 40);
    let mut g = demo_graph();
    for tier in [ColorTier::TrueColor, ColorTier::Ansi256, ColorTier::Ansi16, ColorTier::NoColor] {
        let theme = Theme::new(tier, false);
        let buf = draw(&mut g, a, &theme, 0, false);
        let title = &buf[(1u16, 0u16)];
        assert_eq!(title.symbol(), "C");
        if tier == ColorTier::NoColor {
            assert!(title.modifier.contains(ratatui::style::Modifier::BOLD));
        } else {
            assert_eq!(title.fg, theme.color(Token::Beskar5));
            assert_eq!(buf[(5u16, 1u16)].bg, theme.color(Token::Void), "void is painted everywhere");
        }
    }
}

#[test]
fn cells_follow_the_theme_tier_rules() {
    use ratatui::style::{Color, Modifier};
    let a = area(120, 40);
    let geom = Geom::of(a);
    let mut g = demo_graph();
    // 16 colours: the selected node's ground is the select bar (bg cyan, fg black, bold)
    let buf = draw(&mut g, a, &Theme::new(ColorTier::Ansi16, false), 0, false);
    let (x, y) = g.spos(&geom, g.index[&10]);
    let c = &buf[((x + 1) as u16, (y + 1) as u16)];
    assert_eq!((c.bg, c.fg), (Color::Cyan, Color::Black));
    assert!(c.modifier.contains(Modifier::BOLD));
    // no colour: the READY chip is reverse video, nothing is coloured
    let buf = draw(&mut g, a, &Theme::new(ColorTier::NoColor, false), 0, false);
    let c = &buf[((x + 3) as u16, (y + 2) as u16)];
    assert!(c.modifier.contains(Modifier::REVERSED), "{c:?}");
    assert_eq!((c.fg, c.bg), (Color::Reset, Color::Reset));
    // calm: the canvas dots go one step up the steel, once
    let calm = Theme::new(ColorTier::TrueColor, true);
    let buf = draw(&mut g, a, &calm, 0, false);
    let dot = &buf[(0u16, 2u16)];
    assert_eq!(dot.symbol(), "·");
    let (r, gg, b) = calm.rgb(Token::Beskar3);
    assert_eq!(dot.fg, Color::Rgb(r, gg, b));
    // 256: the beacon mixes and snaps to an xterm index
    let t256 = Theme::new(ColorTier::Ansi256, false);
    let buf = draw(&mut g, a, &t256, 1234, false);
    let cv = &g.canvas;
    let mixed = (0..cv.h).flat_map(|y| (0..cv.w).map(move |x| (x, y))).find(|&(x, y)| matches!(cv.get(x, y).and_then(|c| c.fg), Some(canvas::Ink::Mix(..))));
    let (mx, my) = mixed.expect("a mixed cell");
    assert!(matches!(buf[(mx as u16, my as u16)].fg, Color::Indexed(_)));
}

#[test]
fn tiny_and_offset_areas_render_without_panicking() {
    let mut g = demo_graph();
    let theme = true_theme();
    for (w, h) in [(1, 1), (2, 3), (10, 5), (30, 7), (40, 8), (59, 17), (200, 60)] {
        let mut buf = Buffer::empty(Rect::new(3, 2, w, h));
        g.render(Rect::new(3, 2, w, h), &mut buf, &theme, 99, false);
        g.render(Rect::new(3, 2, w, h), &mut buf, &theme, 99, true);
        // an area larger than the buffer is clipped to it
        g.render(Rect::new(0, 0, w + 50, h + 50), &mut buf, &theme, 99, false);
    }
    let mut empty = ChaseGraph::new();
    let mut buf = Buffer::empty(area(80, 24));
    empty.render(area(80, 24), &mut buf, &theme, 0, false);
    empty.render(area(80, 24), &mut buf, &theme, 0, true);
    assert_eq!(empty.on_key(key(KeyCode::Tab)), GraphAction::None);
    assert_eq!(empty.on_key(key(KeyCode::Char('f'))), GraphAction::None);
}

// ---------------------------------------------------------------------------------------------
// canvas pieces

#[test]
fn marquee_stays_inside_its_cell() {
    let s = "//IRONCLAD/Public/IT/deploy-everything.ps1";
    for t in (0..20_000).step_by(137) {
        let m = canvas::marquee(s, 12, t, false, t % 2 == 0, "k");
        assert!(canvas::width(&m) <= 12, "{m}");
    }
    assert_eq!(canvas::marquee(s, 12, 0, true, false, "k"), "//IRONCLAD/…");
    assert_eq!(canvas::marquee("short", 12, 5000, false, false, "k"), "short");
}

#[test]
fn canvas_text_clips_to_the_canvas() {
    let mut cv = Canvas::default();
    cv.reset(5, 2, canvas::Ink::Tok(Token::Void));
    let end = cv.text(3, 0, "abcdef", None, None, ratatui::style::Modifier::empty());
    assert_eq!(end, 9);
    assert_eq!(cv.get(4, 0).unwrap().ch, 'b');
    cv.text(-2, 1, "共有", None, None, ratatui::style::Modifier::empty());
    assert_eq!(cv.get(0, 1).unwrap().ch, '有');
    cv.text(4, 1, "共", None, None, ratatui::style::Modifier::empty());
    assert_eq!(cv.get(4, 1).unwrap().ch, ' ', "a wide glyph that does not fit is not drawn");
}

// ---------------------------------------------------------------------------------------------
// the fact → graph mapping, the flowchart

fn fact(id: i64, kind: FactKind, identity: &str, label: &str, run: Option<i64>) -> FactRow {
    FactRow { id, kind, identity: identity.into(), label: label.into(), sub: String::new(), scope: ScopeStatus::InScope, run_id: run, seed: false, denied: false }
}

fn run(id: i64, lane: &str, trigger: i64, run_id: Option<i64>, state: LaneState) -> LaneRunRow {
    LaneRunRow { id, lane_id: lane.into(), trigger_fact_id: trigger, run_id, state, progress: String::new() }
}

#[test]
fn facts_and_lane_runs_map_to_the_chase_graph() {
    let ip = "10.129.100.177";
    let mut facts = vec![
        FactRow { seed: true, ..fact(1, FactKind::Host, ip, ip, None) },
        fact(2, FactKind::Port, &format!("{ip}|445|tcp"), "445/tcp", Some(100)),
        fact(3, FactKind::Service, &format!("{ip}|445|tcp"), "445/tcp smb", Some(101)),
        fact(4, FactKind::Port, &format!("{ip}|8080|tcp"), "8080/tcp", Some(100)),
        fact(5, FactKind::WebRoot, "http://10.129.100.177:8080/", "web root", Some(102)),
        fact(6, FactKind::Vhost, &format!("{ip}|8080|ironclad.htb"), "vhost ironclad.htb", Some(103)),
        fact(7, FactKind::Share, &format!("{ip}|smb|Public"), "share Public", Some(104)),
        FactRow { denied: true, ..fact(8, FactKind::Share, &format!("{ip}|smb|Development"), "share Development", Some(104)) },
        fact(9, FactKind::Loot, "/loot/IT/deploy.ps1", "IT/deploy.ps1", Some(105)),
        fact(10, FactKind::Cred, &format!("{ip}|svc_backup|x"), "svc_backup", Some(106)),
        FactRow { scope: ScopeStatus::PendingApproval, ..fact(11, FactKind::Host, "10.129.100.180", "10.129.100.180", Some(107)) },
        fact(12, FactKind::Url, "http://10.129.100.177:8080/x", "url", Some(103)),
    ];
    facts[1].sub = "open".into();
    let runs = vec![
        run(1, "tcp-sweep-loud", 1, Some(100), LaneState::Done),
        run(2, "svc-version", 2, Some(101), LaneState::Done),
        run(3, "web-probe", 4, Some(102), LaneState::Done),
        run(4, "web-vhosts", 5, Some(103), LaneState::Done),
        run(5, "smb-anon-null", 3, Some(104), LaneState::Done),
        run(6, "smb-spider", 7, Some(105), LaneState::Running),
        run(7, "loot-secrets", 9, Some(106), LaneState::ReadyForWbird),
        run(8, "loot-hosts", 9, Some(107), LaneState::Done),
        LaneRunRow { progress: "1.2k / 30k".into(), ..run(9, "web-content-loud", 6, Some(108), LaneState::Running) },
        run(10, "ssh-audit", 1, None, LaneState::Pending),
    ];
    let m = chase_model(&facts, &runs);
    let ids: Vec<i64> = m.nodes.iter().map(|n| n.fact_id).collect();
    assert_eq!(ids, vec![1, 3, 4, 6, 7, 8, 9, 10, 11, -9], "port 445 folds into its service; urls and web roots are not nodes");
    let st = |id: i64| m.nodes.iter().find(|n| n.fact_id == id).unwrap().state;
    assert_eq!((st(1), st(8), st(10), st(11)), (NodeState::Seed, NodeState::Denied, NodeState::Bounty, NodeState::Pending));
    let e = |a: i64, b: i64| m.edges.iter().find(|e| e.from == a && e.to == b).map(|e| (e.lane_run, e.state));
    assert_eq!(e(1, 3), Some((Some(2), EdgeState::Done)), "the service hangs off the seed through its port");
    assert_eq!(e(4, 6), Some((Some(4), EdgeState::Done)), "the vhost passes through the web root to the port");
    assert_eq!(e(7, 9), Some((Some(6), EdgeState::Running)));
    assert_eq!(e(9, 10), Some((Some(7), EdgeState::Bounty)));
    assert_eq!(e(9, 11), Some((Some(8), EdgeState::PendingScope)));
    assert_eq!(e(6, -9), Some((Some(9), EdgeState::Running)), "a running lane without products is a lane node");
    assert_eq!(m.nodes.last().unwrap().sub, "1.2k / 30k");
    assert!(m.lane_names.contains(&(6, "smb-spider".to_string())));
    assert!(m.edges.iter().all(|e| e.lane.is_some()), "every mapped edge carries its lane id");
    assert_eq!(m.edges.iter().find(|e| e.to == 10).and_then(|e| e.lane.as_deref()), Some("loot-secrets"));
    let hosts = netmap_hosts(&facts);
    assert_eq!(hosts, vec![(ip.parse::<IpAddr>().unwrap(), NodeState::Seed, 2), ("10.129.100.180".parse().unwrap(), NodeState::Pending, 0)]);

    let mut g = ChaseGraph::new();
    g.sync(&m.nodes, &m.edges);
    g.set_lane_names(m.lane_names.clone());
    let text = text_of(&draw(&mut g, area(160, 46), &true_theme(), 0, false));
    assert!(text.contains("svc_backup") && text.contains("READY"), "{text}");
}

#[test]
fn the_trigger_catalogue_draws_read_only() {
    let lanes = crate::lane::loader::load_str(crate::lane::loader::BUILTIN).expect("the built-in catalogue loads");
    let (nodes, edges) = trigger_flowchart(&lanes);
    let lane_nodes: Vec<&GraphNode> = nodes.iter().filter(|n| n.kind == "lane").collect();
    assert_eq!(lane_nodes.len(), lanes.len());
    for l in &lane_nodes {
        assert_eq!(edges.iter().filter(|e| e.to == l.fact_id).count(), 1, "{} has one rule", l.label);
    }
    let mut g = ChaseGraph::flowchart(&lanes);
    let a = area(120, 40);
    let text = text_of(&draw(&mut g, a, &true_theme(), 0, false));
    assert!(text.contains("LANE TRIGGERS"), "{text}");
    g.on_key(key(KeyCode::Tab));
    assert_eq!(g.on_key(key(KeyCode::Enter)), GraphAction::None, "read-only: nothing to open");
    g.on_key(key(KeyCode::Char('n')));
    assert!(!g.is_editing(), "read-only: no notes");
    g.on_key(key(KeyCode::Char('f')));
    draw(&mut g, a, &true_theme(), 0, false);
}

// ---------------------------------------------------------------------------------------------
// network map

fn demo_hosts() -> Vec<(IpAddr, NodeState, u16)> {
    vec![
        ("10.129.100.177".parse().unwrap(), NodeState::Seed, 4),
        ("10.129.100.180".parse().unwrap(), NodeState::Pending, 0),
        ("10.129.100.1".parse().unwrap(), NodeState::Denied, 0),
        ("10.10.14.200".parse().unwrap(), NodeState::Denied, 0),
        ("::1".parse().unwrap(), NodeState::Normal, 0),
    ]
}

#[test]
fn the_map_shows_the_seed_subnet_and_opens_hosts() {
    let a = area(110, 12);
    let mut m = NetMap::new();
    m.sync(&demo_hosts());
    let mut buf = Buffer::empty(a);
    m.render(a, &mut buf, &Theme::new(ColorTier::TrueColor, true), 0);
    let text = text_of(&buf);
    assert!(text.contains("10.129.100.0/24 · each dot is one address · 2 more outside it"), "{text}");
    // .177 is column 17 of row 5; .180 column 20 of row 5
    assert_eq!(buf[((2 + 17 * 2) as u16, 7u16)].symbol(), "◆");
    assert_eq!(buf[((2 + 20 * 2) as u16, 7u16)].symbol(), "?");
    assert_eq!(buf[(4u16, 2u16)].symbol(), "○");
    assert!(text.contains(".177 in scope · 4 ports"), "{text}");
    m.on_mouse(mouse(MouseEventKind::Moved, (2 + 20 * 2) as u16, 7), a);
    assert_eq!(m.hovered(), Some("10.129.100.180".parse().unwrap()));
    m.render(a, &mut buf, &Theme::new(ColorTier::TrueColor, true), 0);
    assert!(text_of(&buf).contains("▸ 10.129.100.180 · waits for scope approval"));
    let gw: IpAddr = "10.129.100.1".parse().unwrap();
    assert_eq!(m.on_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 5, 2), a), GraphAction::OpenHost(gw), "the gap right of a dot counts");
    assert_eq!(m.take_opened(), Some(gw));
    assert_eq!(m.take_opened(), None);
    let seed: IpAddr = "10.129.100.177".parse().unwrap();
    assert_eq!(m.on_mouse(mouse(MouseEventKind::Down(MouseButton::Left), (2 + 17 * 2) as u16, 7), a), GraphAction::OpenHost(seed));
    m.take_opened();
    assert_eq!(m.on_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 2 + 5 * 2, 3), a), GraphAction::None, "undiscovered addresses do not open");
    assert_eq!(m.take_opened(), None);
    assert_eq!(m.on_mouse(mouse(MouseEventKind::Moved, (2 + 17 * 2) as u16, 7), a), GraphAction::None, "hover alone opens nothing");
    m.on_mouse(mouse(MouseEventKind::Moved, 100, 11), a);
    assert_eq!(m.hovered(), None);
    // narrow: the legend moves under the grid
    let small = area(70, 20);
    let mut buf = Buffer::empty(small);
    m.render(small, &mut buf, &true_theme(), 533);
    assert!(text_of(&buf).contains(".180 waits for scope"));
    // no IPv4 host: a note, no grid
    let mut empty = NetMap::new();
    empty.sync(&[("::1".parse().unwrap(), NodeState::Normal, 1)]);
    empty.render(a, &mut buf, &true_theme(), 0);
    assert_eq!(empty.on_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 4, 2), a), GraphAction::None);
    assert_eq!(empty.take_opened(), None);
}

// ---------------------------------------------------------------------------------------------
// snapshots

const TIERS: [(&str, ColorTier, bool); 5] = [
    ("truecolor", ColorTier::TrueColor, false),
    ("256", ColorTier::Ansi256, false),
    ("16", ColorTier::Ansi16, false),
    ("none", ColorTier::NoColor, false),
    ("calm", ColorTier::TrueColor, true),
];

fn snap_graph(w: u16, h: u16, compact: bool) {
    for (name, tier, calm) in TIERS {
        let mut g = demo_graph();
        let a = area(w, h);
        let theme = Theme::new(tier, calm);
        draw(&mut g, a, &theme, 1234, compact);
        let calm = calm || tier == ColorTier::NoColor;
        let form = if compact { "tree" } else { "graph" };
        insta::assert_snapshot!(format!("{form}_{w}x{h}_{name}"), g.canvas.dump(tier, calm, GlyphTier::A));
    }
}

#[test]
fn snapshot_graph_120x40() {
    snap_graph(120, 40, false);
}

#[test]
fn snapshot_graph_160x46() {
    snap_graph(160, 46, false);
}

#[test]
fn snapshot_tree_45x36() {
    snap_graph(45, 36, true);
}

#[test]
fn snapshot_graph_compact_zoom_and_selection_120x40() {
    let mut g = demo_graph();
    let a = area(120, 40);
    g.on_key(key(KeyCode::Char('f')));
    g.on_key(key(KeyCode::Char('-')));
    g.sel = Some(5);
    g.hover = Some(7);
    draw(&mut g, a, &true_theme(), 1234, false);
    insta::assert_snapshot!("graph_120x40_compact_zoom", g.canvas.dump(ColorTier::TrueColor, false, GlyphTier::A));
}

#[test]
fn snapshot_netmap_110x12() {
    for (name, tier, calm) in TIERS {
        let mut m = NetMap::new();
        m.sync(&demo_hosts());
        let a = area(110, 12);
        let mut buf = Buffer::empty(a);
        m.render(a, &mut buf, &Theme::new(tier, calm), 533);
        let calm = calm || tier == ColorTier::NoColor;
        insta::assert_snapshot!(format!("netmap_110x12_{name}"), m.canvas.dump(tier, calm, GlyphTier::A));
    }
}

#[test]
fn snapshot_glyph_tiers_120x40() {
    for (name, tier) in [("box", GlyphTier::B), ("ascii", GlyphTier::C)] {
        let mut g = demo_graph();
        g.set_glyph_tier(tier);
        let a = area(120, 40);
        draw(&mut g, a, &true_theme(), 1234, false);
        insta::assert_snapshot!(format!("graph_120x40_glyphs_{name}"), g.canvas.dump(ColorTier::TrueColor, false, tier));
    }
}

// ---------------------------------------------------------------------------------------------
// proptest: no input sequence panics

#[derive(Clone, Debug)]
enum Input {
    Mouse(u8, u16, u16),
    Key(u8),
    Render(u64, bool),
    Sync(u8),
}

fn input() -> impl Strategy<Value = Input> {
    prop_oneof![
        (0u8..12, 0u16..260, 0u16..90).prop_map(|(k, x, y)| Input::Mouse(k, x, y)),
        (0u8..24).prop_map(Input::Key),
        (0u64..100_000, any::<bool>()).prop_map(|(t, c)| Input::Render(t, c)),
        (0u8..8).prop_map(Input::Sync),
    ]
}

fn random_graph(seed: u8) -> (Vec<GraphNode>, Vec<GraphEdge>) {
    let n = i64::from(seed % 7) * 5;
    let labels = ["", "x", "共有フォルダ", "a\u{301}b", "very-long-label-that-glides-inside-its-node-box-forever"];
    let states = [NodeState::Seed, NodeState::Normal, NodeState::Pending, NodeState::Denied, NodeState::Bounty];
    let kinds = ["host", "service", "share", "loot", "cred", "lane", "vhost", "other"];
    let nodes: Vec<GraphNode> = (0..n)
        .map(|i| {
            let id = if i % 9 == 8 { -i } else { i };
            node(id, kinds[(i as usize + seed as usize) % kinds.len()], labels[i as usize % labels.len()], labels[(i as usize + 2) % labels.len()], states[(i as usize * 3 + seed as usize) % states.len()])
        })
        .collect();
    let es = [EdgeState::Running, EdgeState::Done, EdgeState::PendingScope, EdgeState::Bounty];
    let mut edges = Vec::new();
    for i in 0..n {
        for j in [i * 2 + 1, i + 3, (i * 7 + i64::from(seed)) % n.max(1), i] {
            let to = if j % 9 == 8 { -j } else { j };
            let lane = (j % 4 == 1).then(|| labels[j as usize % labels.len()].to_string());
            edges.push(GraphEdge { from: nodes[i as usize].fact_id, to, lane_run: (j % 3 != 0).then_some(j), lane, state: es[(i + j) as usize % 4] });
        }
    }
    (nodes, edges)
}

fn mouse_kind(k: u8) -> MouseEventKind {
    match k {
        0 | 1 => MouseEventKind::Down(MouseButton::Left),
        2..=4 => MouseEventKind::Drag(MouseButton::Left),
        5 => MouseEventKind::Up(MouseButton::Left),
        6 | 7 => MouseEventKind::Moved,
        8 => MouseEventKind::ScrollUp,
        9 => MouseEventKind::ScrollDown,
        10 => MouseEventKind::Down(MouseButton::Right),
        _ => MouseEventKind::ScrollLeft,
    }
}

fn key_code(k: u8) -> KeyCode {
    [
        KeyCode::Tab,
        KeyCode::BackTab,
        KeyCode::Enter,
        KeyCode::Esc,
        KeyCode::Left,
        KeyCode::Right,
        KeyCode::Up,
        KeyCode::Down,
        KeyCode::Char('+'),
        KeyCode::Char('-'),
        KeyCode::Char('f'),
        KeyCode::Char('n'),
        KeyCode::Char('q'),
        KeyCode::Char('共'),
        KeyCode::Backspace,
        KeyCode::Char('\u{1b}'),
        KeyCode::Home,
        KeyCode::F(5),
        KeyCode::Char(' '),
        KeyCode::Char('='),
        KeyCode::Delete,
        KeyCode::PageDown,
        KeyCode::Char('g'),
        KeyCode::Null,
    ][usize::from(k) % 24]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    #[test]
    fn random_inputs_never_panic(seed in 0u8..255, w in 1u16..200, h in 1u16..70, ox in 0u16..20, oy in 0u16..20, inputs in proptest::collection::vec(input(), 1..60)) {
        let (nodes, edges) = random_graph(seed);
        let mut g = if seed % 5 == 0 { demo_graph() } else { let mut g = ChaseGraph::new(); g.sync(&nodes, &edges); g };
        let mut map = NetMap::new();
        map.sync(&demo_hosts());
        let a = Rect::new(ox, oy, w, h);
        let mut buf = Buffer::empty(Rect::new(0, 0, w + ox, h + oy));
        let tiers = [ColorTier::TrueColor, ColorTier::Ansi256, ColorTier::Ansi16, ColorTier::NoColor];
        let theme = Theme::new(tiers[usize::from(seed) % 4], seed % 3 == 0);
        let mut now = 0u64;
        for inp in inputs {
            now += 37;
            match inp {
                Input::Mouse(k, x, y) => {
                    let ev = mouse(mouse_kind(k), x, y);
                    let _ = g.on_mouse_at(ev, a, now);
                    let _ = map.on_mouse(ev, a);
                }
                Input::Key(k) => { let _ = g.on_key(key(key_code(k))); }
                Input::Render(t, compact) => {
                    g.render(a, &mut buf, &theme, t, compact);
                    map.render(a, &mut buf, &theme, t);
                }
                Input::Sync(s) => {
                    let (n2, e2) = random_graph(seed.wrapping_add(s));
                    g.sync(&n2, &e2);
                }
            }
        }
        g.render(a, &mut buf, &theme, now, false);
        g.render(a, &mut buf, &theme, now, true);
        prop_assert!(g.ox.abs() <= 2 * WORLD_MAX && g.oy.abs() <= 2 * WORLD_MAX);
        prop_assert!(g.pos.iter().all(|&(x, y)| (0..=WORLD_MAX).contains(&x) && (0..=WORLD_MAX + 7 * 200).contains(&y)));
    }
}

// display lines

/// A Redis key's loot file reads as the key; an escape that would decode to a control, a bidi override or
/// broken UTF-8 stays as written, so nothing sanitising removed comes back.
#[test]
fn node_lines_decode_percent_escapes_after_sanitising() {
    use super::model::display_line;
    assert_eq!(display_line("forge%3Asso%3Abackend"), "forge:sso:backend");
    assert_eq!(display_line("session%3A7f3a9c"), "session:7f3a9c");
    assert_eq!(display_line("caf%C3%A9 %E2%9C%93"), "café ✓");
    // not escapes: kept
    assert_eq!(display_line("100% done %zz %4"), "100% done %zz %4");
    // escapes of controls, ESC, C1, DEL, bidi and invalid UTF-8 are never decoded
    for raw in ["k%1B%5D52%3Bc%3Bx%07", "a%0Ab", "a%0D%0Ab", "x%7F", "x%C2%9D2;t", "x%E2%80%AEtxt", "x%E2%81%A6", "x%FF%FE", "x%C3", "x%E2%9C"] {
        let got = display_line(raw);
        assert!(!got.chars().any(|c| c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c) || ('\u{2066}'..='\u{2069}').contains(&c)), "{:?} → {:?}", raw, got);
        assert!(got.contains('%'), "{:?} → {:?}: the unsafe escape stays visible", raw, got);
    }
    assert_eq!(display_line("k%1Bx%3Ay"), "k%1Bx:y");
    // a real control in the input is gone before decoding, and a decoded '%' never chains
    assert_eq!(display_line("a\u{1b}]0;t\u{7}b%253A"), "ab%3A");
    assert_eq!(display_line("tab\there\nline"), "tab here line");
    // the chase model shows nodes through it
    let rows = vec![
        FactRow { seed: true, ..fact(1, FactKind::Host, "172.30.77.50", "172.30.77.50", None) },
        FactRow { sub: "loot \u{1b}[31m· 64B".into(), ..fact(2, FactKind::Loot, "/l/files/forge%3Adeploy%3Alast_target", "forge%3Adeploy%3Alast_target", Some(9)) },
    ];
    let runs = vec![LaneRunRow { id: 5, lane_id: "redis-key-read".into(), trigger_fact_id: 1, run_id: Some(9), state: LaneState::Done, progress: String::new() }];
    let m = chase_model(&rows, &runs);
    let n = m.nodes.iter().find(|n| n.fact_id == 2).unwrap();
    assert_eq!((n.label.as_str(), n.sub.as_str()), ("forge:deploy:last_target", "loot · 64B"));
}
