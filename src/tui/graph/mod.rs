//! The chase graph and the network map: a node canvas in terminal cells. Facts are nodes, lanes are
//! edges. The running-edge flash is 2.8 Hz, under the 3-per-second limit. While
//! [`ChaseGraph::is_editing`] is true, forward every key (the note editor takes `q`, `g` as text).
//! `on_key` / `on_mouse` take the same `area` as `render`.
mod canvas;
mod draw;
mod flow;
mod layout;
mod model;
mod netmap;
#[cfg(test)]
mod tests;
mod tree;

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::time::Instant;

use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;

use super::caps::GlyphTier;
use super::theme::Theme;

pub use flow::trigger_flowchart;
pub use model::{chase_model, netmap_hosts, ChaseModel, FactRow, LaneRunRow};

/// One fact as a node.
#[derive(Clone, Debug, PartialEq)]
pub struct GraphNode {
    pub fact_id: i64,
    /// the fact kind, e.g. "host", "service", "share", "loot", "cred"
    pub kind: String,
    /// first line (sanitised by the caller)
    pub label: String,
    /// second line (sanitised by the caller)
    pub sub: String,
    pub state: NodeState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeState {
    Seed,
    Normal,
    Pending,
    Denied,
    Bounty,
}

/// One lane run linking two facts.
#[derive(Clone, Debug, PartialEq)]
pub struct GraphEdge {
    pub from: i64,
    pub to: i64,
    pub lane_run: Option<i64>,
    /// the lane id (`smb-spider`): the edge label at full zoom, the spinner kind and the tree tag.
    /// `None` falls back to [`ChaseGraph::set_lane_names`] by `lane_run`.
    pub lane: Option<String>,
    pub state: EdgeState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeState {
    Running,
    Done,
    PendingScope,
    Bounty,
}

/// What the graph wants the app to do after an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphAction {
    None,
    /// open the lane run behind the selected node/edge
    OpenLane(i64),
    /// open a host (a click on a known address of the network map)
    OpenHost(std::net::IpAddr),
    /// leave the graph view
    Back,
}

/// The operator's node positions for one engagement. Only dragged nodes are stored: the
/// auto-layout is deterministic. Persisted in `meta` under `graph_layout:<engagement_id>` and
/// handed back through [`ChaseGraph::restore_layout`].
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SavedLayout {
    /// fact id → world position (full-zoom cells) of every node the operator dragged
    pub pinned: BTreeMap<i64, (i32, i32)>,
    /// the compact zoom level (chips) was on
    pub compact: bool,
    /// pan offset in cells, at that zoom
    pub pan: (i32, i32),
    /// steps zoomed out beyond the chips
    #[serde(default)]
    pub far: u8,
    /// like `pinned`, for the nodes dragged in the zoomed-out columns
    #[serde(default)]
    pub pinned_out: BTreeMap<i64, (i32, i32)>,
    /// the whole graph was in view
    #[serde(default)]
    pub whole: bool,
}

/// World coordinates and pan are clamped to this range, so no drag or key sequence can push the
/// path maths toward overflow or make edge paths absurdly long.
const WORLD_MAX: i32 = 40_000;
/// The longest label text a node shows before it glides (cells).
const MAX_CONTENT: i32 = 32;
/// A note is at most this many characters.
const NOTE_MAX: usize = 22;
/// Two clicks on the same node within this many ms make a double-click.
const DOUBLE_CLICK_MS: u64 = 400;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Zoom {
    #[default]
    Full,
    Compact,
    /// `1..=FAR.len()` steps out from the chips
    Far(u8),
}

/// The steps beyond the chips: x scale, y scale, the percentage shown. A leaf slot is 7 rows, so the first
/// two keep one chip per row (2 rows a leaf, then 1); from the third on nodes are dots, 2 leaves a row and
/// twice as many with every step.
const FAR: [(f64, f64, &str); 7] = [
    (0.5, 2.0 / 7.0, "30%"),
    (0.5, 1.0 / 7.0, "15%"),
    (0.36, 1.0 / 14.0, "7%"),
    (0.32, 1.0 / 28.0, "4%"),
    (0.28, 1.0 / 56.0, "2%"),
    (0.2, 1.0 / 112.0, "1%"),
    (0.13, 1.0 / 224.0, "0.5%"),
];

impl Zoom {
    fn far(self) -> Option<(f64, f64, &'static str)> {
        match self {
            Zoom::Far(n) => Some(FAR[usize::from(n).clamp(1, FAR.len()) - 1]),
            _ => None,
        }
    }
    fn scale(self) -> (f64, f64) {
        match self {
            Zoom::Full => (1.0, 1.0),
            Zoom::Compact => (0.62, 0.45),
            Zoom::Far(_) => self.far().map(|(x, y, _)| (x, y)).unwrap_or((0.62, 0.45)),
        }
    }
    fn percent(self) -> &'static str {
        match self {
            Zoom::Full => "100%",
            Zoom::Compact => "50%",
            Zoom::Far(_) => self.far().map(|(_, _, p)| p).unwrap_or("50%"),
        }
    }
    /// Nodes are dots, too small for a name.
    fn dots(self) -> bool {
        matches!(self, Zoom::Far(n) if n > 2)
    }
    fn closer(self) -> Zoom {
        match self {
            Zoom::Full | Zoom::Compact => Zoom::Full,
            Zoom::Far(0 | 1) => Zoom::Compact,
            Zoom::Far(n) => Zoom::Far(n - 1),
        }
    }
    fn farther(self) -> Zoom {
        match self {
            Zoom::Full => Zoom::Compact,
            Zoom::Compact => Zoom::Far(1),
            Zoom::Far(n) => Zoom::Far((n + 1).min(FAR.len() as u8)),
        }
    }
}

/// How an edge looks: the four edge states plus `Empty`, a done edge into a denied fact (drawn
/// dashed).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Look {
    Empty,
    Waiting,
    Done,
    Running,
    Ready,
}

#[derive(Clone, Debug, PartialEq)]
struct Edge {
    from: usize,
    to: usize,
    lane_run: Option<i64>,
    lane: Option<String>,
    look: Look,
}

/// How a node looks, from its kind and state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Vis {
    Host,
    Port,
    Share,
    Vhost,
    Lane,
    Ready,
    Pending,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Drag {
    Node { fact_id: i64, sx: i32, sy: i32, x0: i32, y0: i32 },
    Pan { sx: i32, sy: i32, ox0: i32, oy0: i32 },
    Map,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NoteEdit {
    fact_id: i64,
    text: String,
}

/// A clickable key hint in the bottom bar: x0..x1 on row y (area-local).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HintBox {
    x0: i32,
    x1: i32,
    y: i32,
    key: KeyCode,
}

/// Where things are inside the render area (area-local cells).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Geom {
    w: i32,
    h: i32,
    /// the canvas viewport
    vx: i32,
    vy: i32,
    vw: i32,
    vh: i32,
    /// header and bottom bar are drawn
    chrome: bool,
    /// the minimap: x, y, w, h
    map: Option<(i32, i32, i32, i32)>,
}

impl Geom {
    fn of(area: Rect) -> Geom {
        let (w, h) = (i32::from(area.width), i32::from(area.height));
        let chrome = h >= 8;
        let (vy, vh) = if chrome { (2, h - 5) } else { (0, h) };
        let map = (w >= 60 && h >= 18).then_some((w - 26, h - 11, 25, 8));
        Geom { w, h, vx: 0, vy, vw: w, vh, chrome, map }
    }
    fn in_view(&self, x: i32, y: i32) -> bool {
        x >= self.vx && x < self.vx + self.vw && y >= self.vy && y < self.vy + self.vh
    }
    /// The width left of the minimap.
    fn free_w(&self) -> i32 {
        self.map.map_or(self.vw, |(mx, ..)| mx - 1 - self.vx)
    }
    fn in_map(&self, x: i32, y: i32) -> bool {
        self.map.is_some_and(|(mx, my, mw, mh)| x >= mx && x < mx + mw && y >= my && y < my + mh)
    }
}

/// The chase graph: layout, viewport (pan, zoom), selection and per-engagement node positions.
#[derive(Debug, Default)]
pub struct ChaseGraph {
    nodes: Vec<GraphNode>,
    index: HashMap<i64, usize>,
    edges: Vec<Edge>,
    /// lane-run id → lane id, for edge labels, spinner kinds and the tree's tags
    lane_names: HashMap<i64, String>,
    lay: layout::Layout,
    lay_sig: u64,
    /// the zoomed-out layout: long lists folded into columns. `None` while one column each will do
    folded: Option<layout::Layout>,
    /// what `folded` was made for: `lay_sig` and the view
    folded_for: (u64, (u16, u16)),
    /// per node: the edge from its spanning-tree parent (else any incoming edge)
    in_edges: Vec<Option<usize>>,
    /// effective world positions: the auto-layout, overridden by pinned (dragged) nodes
    pos: Vec<(i32, i32)>,
    pinned: BTreeMap<i64, (i32, i32)>,
    pinned_out: BTreeMap<i64, (i32, i32)>,
    /// the area of the last frame of the canvas view
    view: (u16, u16),
    zoom: Zoom,
    /// zoomed out to the whole graph: it stays in view when the graph grows or the window changes
    whole: bool,
    /// a restored pan may point at nothing in this window: look at the next frame
    restored: bool,
    ox: i32,
    oy: i32,
    sel: Option<i64>,
    hover: Option<i64>,
    picked: bool,
    drag: Option<Drag>,
    edit: Option<NoteEdit>,
    /// in-memory notes (not persisted)
    notes: BTreeMap<i64, String>,
    last_click: Option<(i64, u64)>,
    engagement: Option<i64>,
    eng_label: String,
    stash: HashMap<i64, (SavedLayout, BTreeMap<i64, String>)>,
    read_only: bool,
    title: String,
    /// `None` = full glyphs (tier A)
    glyphs: Option<GlyphTier>,
    canvas: canvas::Canvas,
    hints: Vec<HintBox>,
    tree_scroll: usize,
    last_compact: bool,
    clock: Option<Instant>,
}

impl ChaseGraph {
    pub fn new() -> ChaseGraph {
        ChaseGraph::default()
    }

    /// The lane-trigger catalogue (fact, rule, lane) as a read-only graph drawn with the same
    /// renderer: pan, zoom, select and fit work; notes and opening lanes do not.
    pub fn flowchart(lanes: &crate::lane::model::LaneSet) -> ChaseGraph {
        let mut g = ChaseGraph { read_only: true, title: "LANE TRIGGERS".into(), ..ChaseGraph::default() };
        let (nodes, edges) = trigger_flowchart(lanes);
        g.eng_label = format!("catalogue · {} lanes · read-only", lanes.len());
        g.sync(&nodes, &edges);
        g
    }

    /// Replace the model; keeps positions and selection of nodes that still exist.
    pub fn sync(&mut self, nodes: &[GraphNode], edges: &[GraphEdge]) {
        let mut index = HashMap::with_capacity(nodes.len());
        let mut ns = Vec::with_capacity(nodes.len());
        for n in nodes {
            if let std::collections::hash_map::Entry::Vacant(v) = index.entry(n.fact_id) {
                v.insert(ns.len());
                ns.push(n.clone());
            }
        }
        let mut seen = HashSet::new();
        let mut es = Vec::with_capacity(edges.len());
        for e in edges {
            let (Some(&a), Some(&b)) = (index.get(&e.from), index.get(&e.to)) else { continue };
            if a == b || !seen.insert((a, b)) {
                continue;
            }
            let look = match e.state {
                EdgeState::Running => Look::Running,
                EdgeState::Done if ns[b].state == NodeState::Denied => Look::Empty,
                EdgeState::Done => Look::Done,
                EdgeState::PendingScope => Look::Waiting,
                EdgeState::Bounty => Look::Ready,
            };
            es.push(Edge { from: a, to: b, lane_run: e.lane_run, lane: e.lane.clone(), look });
        }
        self.nodes = ns;
        self.index = index;
        self.edges = es;
        self.relayout();

        let alive = |id: Option<i64>, idx: &HashMap<i64, usize>| id.filter(|i| idx.contains_key(i));
        self.sel = alive(self.sel, &self.index);
        self.hover = alive(self.hover, &self.index);
        if self.edit.as_ref().is_some_and(|e| !self.index.contains_key(&e.fact_id)) {
            self.edit = None;
        }
        if matches!(self.drag, Some(Drag::Node { fact_id, .. }) if !self.index.contains_key(&fact_id)) {
            self.drag = None;
        }
        if self.sel.is_none() && !self.picked && !self.nodes.is_empty() {
            // first look: the bounty if there is one, else the first node in tree order
            let bounty = self.nodes.iter().find(|n| n.state == NodeState::Bounty).map(|n| n.fact_id);
            self.sel = bounty.or_else(|| self.lay.order.first().map(|&i| self.nodes[i].fact_id));
            self.picked = true;
        }
    }

    /// Lane ids for lane runs (edge labels at full zoom, spinner kinds, the tree's tags), for
    /// edges whose `GraphEdge::lane` is `None`.
    pub fn set_lane_names<I: IntoIterator<Item = (i64, String)>>(&mut self, names: I) {
        self.lane_names = names.into_iter().collect();
    }

    /// The glyph tier from `caps.rs` (spinner frames per tier, and the B/C glyph mapping).
    pub fn set_glyph_tier(&mut self, tier: GlyphTier) {
        self.glyphs = Some(tier);
    }

    /// Switch engagement: the current engagement's dragged positions, zoom, pan and notes are
    /// kept in memory and the target engagement's come back. `label` shows in the header
    /// (`engagement #7 htb-ironclad`).
    pub fn set_engagement(&mut self, id: i64, label: &str) {
        self.eng_label = format!("engagement {label}");
        if self.engagement == Some(id) {
            return;
        }
        if let Some(cur) = self.engagement {
            let saved = self.saved_layout();
            self.stash.insert(cur, (saved, std::mem::take(&mut self.notes)));
        }
        let (saved, notes) = self.stash.remove(&id).unwrap_or_default();
        self.engagement = Some(id);
        self.notes = notes;
        self.sel = None;
        self.hover = None;
        self.picked = false;
        self.edit = None;
        self.drag = None;
        self.restore_layout(saved);
    }

    /// The dragged positions, zoom and pan of the current engagement (for persisting).
    pub fn saved_layout(&self) -> SavedLayout {
        let far = if let Zoom::Far(n) = self.zoom { n } else { 0 };
        SavedLayout { pinned: self.pinned.clone(), compact: self.zoom != Zoom::Full, pan: (self.ox, self.oy), far, pinned_out: self.pinned_out.clone(), whole: self.whole }
    }

    /// Put back a [`SavedLayout`] (from the store, or the in-memory stash).
    pub fn restore_layout(&mut self, saved: SavedLayout) {
        let inside = |pins: BTreeMap<i64, (i32, i32)>| pins.into_iter().map(|(k, (x, y))| (k, (x.clamp(0, WORLD_MAX), y.clamp(0, WORLD_MAX)))).collect();
        self.pinned = inside(saved.pinned);
        self.pinned_out = inside(saved.pinned_out);
        self.zoom = match (saved.compact, saved.far) {
            (false, _) => Zoom::Full,
            (true, 0) => Zoom::Compact,
            (true, n) => Zoom::Far(n.min(FAR.len() as u8)),
        };
        self.ox = saved.pan.0.clamp(-WORLD_MAX, 2 * WORLD_MAX);
        self.oy = saved.pan.1.clamp(-WORLD_MAX, 2 * WORLD_MAX);
        self.whole = saved.whole && self.zoom != Zoom::Full;
        self.restored = true;
        self.lay_sig = 0;
        self.relayout();
    }

    /// The selected fact, if any.
    pub fn selected(&self) -> Option<i64> {
        self.sel
    }

    /// True while a note is being typed: the app must forward every key to the graph.
    pub fn is_editing(&self) -> bool {
        self.edit.is_some()
    }

    /// The in-memory note on a fact (v1: not persisted).
    pub fn note(&self, fact_id: i64) -> Option<&str> {
        self.notes.get(&fact_id).map(String::as_str)
    }

    /// Render into `area`; `t_ms` is the wall-clock animation time, `compact` the tree form for
    /// narrow panes.
    pub fn render(&mut self, area: Rect, buf: &mut Buffer, theme: &Theme, t_ms: u64, compact: bool) {
        let area = area.intersection(buf.area);
        self.last_compact = compact;
        if !compact {
            self.set_view(area);
        }
        let mut cv = std::mem::take(&mut self.canvas);
        if compact {
            self.draw_tree(&mut cv, area, theme, t_ms);
        } else {
            self.draw_view(&mut cv, area, theme, t_ms);
        }
        cv.resolve(area, buf, theme, self.glyph_tier());
        self.canvas = cv;
    }

    pub fn on_key(&mut self, key: KeyEvent) -> GraphAction {
        if key.kind == KeyEventKind::Release {
            return GraphAction::None;
        }
        if let Some(edit) = self.edit.as_mut() {
            match key.code {
                KeyCode::Esc => self.edit = None,
                KeyCode::Enter => self.commit_note(),
                KeyCode::Backspace => {
                    edit.text.pop();
                }
                KeyCode::Char(c) if !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) && !c.is_control() && edit.text.chars().count() < NOTE_MAX => {
                    edit.text.push(c);
                }
                _ => {}
            }
            return GraphAction::None;
        }
        if self.last_compact {
            return self.tree_key(key);
        }
        match key.code {
            KeyCode::Char('+') | KeyCode::Char('=') => self.zoom_to(self.zoom.closer(), None),
            KeyCode::Char('-') => self.zoom_out(None),
            KeyCode::Left => self.pan_by(-4, 0),
            KeyCode::Right => self.pan_by(4, 0),
            KeyCode::Up => self.pan_by(0, -2),
            KeyCode::Down => self.pan_by(0, 2),
            KeyCode::Char('f') => self.fit(),
            KeyCode::Tab => self.step_selection(1),
            KeyCode::BackTab => self.step_selection(-1),
            KeyCode::Enter => return self.open_selected(),
            KeyCode::Char('n') => self.start_note(),
            KeyCode::Esc => return GraphAction::Back,
            _ => {}
        }
        GraphAction::None
    }

    pub fn on_mouse(&mut self, ev: MouseEvent, area: Rect) -> GraphAction {
        let now = self.clock.get_or_insert_with(Instant::now).elapsed().as_millis() as u64;
        self.on_mouse_at(ev, area, now)
    }

    /// [`ChaseGraph::on_mouse`] with an explicit clock (ms), for double-click timing in tests.
    pub fn on_mouse_at(&mut self, ev: MouseEvent, area: Rect, now_ms: u64) -> GraphAction {
        let (cx, cy) = (i32::from(ev.column) - i32::from(area.x), i32::from(ev.row) - i32::from(area.y));
        if self.last_compact {
            return self.tree_mouse(ev.kind, cx, cy, area);
        }
        let g = Geom::of(area);
        match ev.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                if self.edit.is_some() {
                    self.commit_note();
                }
                if g.in_map(cx, cy) {
                    self.drag = Some(Drag::Map);
                    self.minimap_jump(&g, cx, cy);
                    return GraphAction::None;
                }
                if let Some(h) = self.hints.iter().find(|h| h.y == cy && cx >= h.x0 && cx < h.x1).copied() {
                    return self.on_key(KeyEvent::new(h.key, KeyModifiers::NONE));
                }
                if !g.in_view(cx, cy) {
                    return GraphAction::None;
                }
                if let Some(i) = self.node_at(&g, cx, cy) {
                    let id = self.nodes[i].fact_id;
                    self.sel = Some(id);
                    self.picked = true;
                    let (x0, y0) = self.pos[i];
                    self.drag = Some(Drag::Node { fact_id: id, sx: cx, sy: cy, x0, y0 });
                    let double = self.last_click.is_some_and(|(n, t)| n == id && now_ms.saturating_sub(t) <= DOUBLE_CLICK_MS);
                    if double {
                        self.last_click = None;
                        self.start_note();
                    } else {
                        self.last_click = Some((id, now_ms));
                    }
                } else {
                    self.last_click = None;
                    self.drag = Some(Drag::Pan { sx: cx, sy: cy, ox0: self.ox, oy0: self.oy });
                }
            }
            MouseEventKind::Drag(MouseButton::Left) => match self.drag {
                Some(Drag::Node { fact_id, sx, sy, x0, y0 }) => {
                    let (fx, fy) = self.zoom.scale();
                    let nx = (x0 + jround(f64::from(cx - sx) / fx)).clamp(0, WORLD_MAX);
                    let ny = (y0 + jround(f64::from(cy - sy) / fy)).clamp(0, WORLD_MAX);
                    if (nx, ny) != (x0, y0) || self.pins().contains_key(&fact_id) {
                        if self.active().1 {
                            self.pinned_out.insert(fact_id, (nx, ny));
                        } else {
                            self.pinned.insert(fact_id, (nx, ny));
                        }
                        self.whole = false;
                        if let Some(&i) = self.index.get(&fact_id) {
                            self.pos[i] = (nx, ny);
                        }
                        self.last_click = None;
                    }
                }
                Some(Drag::Pan { sx, sy, ox0, oy0 }) => {
                    self.ox = (ox0 - (cx - sx)).clamp(-WORLD_MAX, 2 * WORLD_MAX);
                    self.oy = (oy0 - (cy - sy)).clamp(-WORLD_MAX, 2 * WORLD_MAX);
                    self.whole = false;
                }
                Some(Drag::Map) => self.minimap_jump(&g, cx, cy),
                None => {}
            },
            MouseEventKind::Up(_) => self.drag = None,
            MouseEventKind::Moved => {
                self.hover = if g.in_view(cx, cy) && !g.in_map(cx, cy) { self.node_at(&g, cx, cy).map(|i| self.nodes[i].fact_id) } else { None };
            }
            MouseEventKind::ScrollUp if g.in_view(cx, cy) => self.zoom_to(self.zoom.closer(), Some((cx, cy))),
            MouseEventKind::ScrollDown if g.in_view(cx, cy) => self.zoom_out(Some((cx, cy))),
            _ => {}
        }
        GraphAction::None
    }

    // ------------------------------------------------------------------------------------------
    // model helpers

    fn glyph_tier(&self) -> GlyphTier {
        self.glyphs.unwrap_or(GlyphTier::A)
    }

    fn vis(&self, i: usize) -> Vis {
        let n = &self.nodes[i];
        if n.state == NodeState::Bounty || n.kind == "cred" {
            return Vis::Ready;
        }
        if n.state == NodeState::Pending {
            return Vis::Pending;
        }
        match n.kind.as_str() {
            "lane" => Vis::Lane,
            "host" | "fact" => Vis::Host,
            _ if n.state == NodeState::Seed => Vis::Host,
            "port" | "service" => Vis::Port,
            "vhost" | "hostname" | "rule" => Vis::Vhost,
            _ => Vis::Share,
        }
    }

    /// The edge from the node's spanning-tree parent (or any incoming edge).
    fn in_edge(&self, i: usize) -> Option<&Edge> {
        self.in_edges.get(i).copied().flatten().and_then(|k| self.edges.get(k))
    }

    fn lane_name(&self, i: usize) -> Option<&str> {
        self.in_edge(i).and_then(|e| self.edge_lane(e))
    }

    /// An edge's lane id: its own, else the one set by lane run.
    fn edge_lane<'a>(&'a self, e: &'a Edge) -> Option<&'a str> {
        e.lane.as_deref().or_else(|| e.lane_run.and_then(|r| self.lane_names.get(&r)).map(String::as_str))
    }

    /// Label content width of a full-zoom node (without the frame and padding).
    fn content_w(&self, i: usize) -> i32 {
        let n = &self.nodes[i];
        let mut w = canvas::width(&n.label).max(canvas::width(&n.sub)).max(1);
        if self.vis(i) == Vis::Ready {
            w = w.max(15); // ` READY ` + ` ⇢ wbird`
        }
        w.min(MAX_CONTENT)
    }

    fn full_w(&self, i: usize) -> i32 {
        self.content_w(i) + if self.vis(i) == Vis::Lane { 6 } else { 4 }
    }

    fn chip_w(&self, i: usize) -> i32 {
        // the layer's pitch at this zoom, less a 3-cell gutter for the edge (`─╮▸`)
        let cap = (f64::from(self.active().0.pitch.get(i).copied().unwrap_or(24)) * self.zoom.scale().0).floor() as i32 - 3;
        (canvas::width(&self.nodes[i].label).max(1) + 4).min(cap.max(6))
    }

    fn node_w(&self, i: usize) -> i32 {
        match self.zoom {
            Zoom::Full => self.full_w(i),
            z if z.dots() => 2,
            _ => self.chip_w(i),
        }
    }

    fn node_h(&self) -> i32 {
        match self.zoom {
            Zoom::Full => 4,
            _ => 1,
        }
    }

    /// Screen position (area-local) of node `i`.
    fn spos(&self, g: &Geom, i: usize) -> (i32, i32) {
        self.on_screen(g, self.pos[i])
    }

    fn on_screen(&self, g: &Geom, (x, y): (i32, i32)) -> (i32, i32) {
        let (fx, fy) = self.zoom.scale();
        (g.vx + jround(f64::from(x) * fx) - self.ox, g.vy + jround(f64::from(y) * fy) - self.oy)
    }

    /// The topmost node under an area-local cell: the selected node is drawn last, then the rest
    /// in reverse order.
    fn node_at(&self, g: &Geom, cx: i32, cy: i32) -> Option<usize> {
        let hit = |i: usize| {
            let (x, y) = self.spos(g, i);
            cx >= x && cx < x + self.node_w(i) && cy >= y && cy < y + self.node_h()
        };
        if let Some(&s) = self.sel.and_then(|s| self.index.get(&s)) {
            if hit(s) {
                return Some(s);
            }
        }
        (0..self.nodes.len()).rev().find(|&i| hit(i))
    }

    fn relayout(&mut self) {
        let n = self.nodes.len();
        let widths: Vec<i32> = (0..n).map(|i| self.full_w(i)).collect();
        let mut h = DefaultHasher::new();
        for (i, node) in self.nodes.iter().enumerate() {
            (node.fact_id, widths[i], node.state == NodeState::Seed).hash(&mut h);
        }
        for e in &self.edges {
            (self.nodes[e.from].fact_id, self.nodes[e.to].fact_id).hash(&mut h);
        }
        let sig = h.finish() | 1;
        if sig != self.lay_sig || self.pos.len() != n {
            let keys: Vec<(u8, i64)> = self
                .nodes
                .iter()
                .map(|nd| {
                    let rank = if nd.state == NodeState::Seed {
                        0
                    } else if nd.fact_id < 0 {
                        2
                    } else {
                        1
                    };
                    (rank, nd.fact_id.unsigned_abs().min(i64::MAX as u64) as i64)
                })
                .collect();
            let pairs: Vec<(usize, usize)> = self.edges.iter().map(|e| (e.from, e.to)).collect();
            self.lay = layout::layout(&keys, &widths, &pairs);
            self.lay_sig = sig;
        }
        // per node: the edge from its tree parent, else the first edge into it
        let mut in_edges: Vec<Option<(usize, bool)>> = vec![None; n];
        for (k, e) in self.edges.iter().enumerate() {
            let from_parent = self.lay.parent.get(e.to).copied().flatten() == Some(e.from);
            match in_edges[e.to] {
                None => in_edges[e.to] = Some((k, from_parent)),
                Some((_, false)) if from_parent => in_edges[e.to] = Some((k, true)),
                _ => {}
            }
        }
        self.in_edges = in_edges.into_iter().map(|s| s.map(|(k, _)| k)).collect();
        self.refold();
        self.place();
        if self.whole && self.view != (0, 0) {
            self.show_all(Zoom::Compact);
        }
    }

    /// The layout on screen, and whether it is the folded one: 100% never is, every step out is once a list
    /// is too long for one column.
    fn active(&self) -> (&layout::Layout, bool) {
        match &self.folded {
            Some(f) if self.zoom != Zoom::Full => (f, true),
            _ => (&self.lay, false),
        }
    }

    /// The dragged nodes of the layout on screen.
    fn pins(&self) -> &BTreeMap<i64, (i32, i32)> {
        if self.active().1 {
            &self.pinned_out
        } else {
            &self.pinned
        }
    }

    fn place(&mut self) {
        let (lay, pins) = (self.active().0, self.pins());
        let at = |(i, n): (usize, &GraphNode)| {
            let (x, y) = lay.pos[i];
            pins.get(&n.fact_id).copied().unwrap_or((x.min(WORLD_MAX), y.min(WORLD_MAX)))
        };
        self.pos = self.nodes.iter().enumerate().map(at).collect();
    }

    fn refold(&mut self) {
        if self.folded_for != (self.lay_sig, self.view) {
            self.folded = self.fold();
            self.folded_for = (self.lay_sig, self.view);
        }
    }

    /// Lay the graph out for this view: the closest zoom at which everything fits, with whole names if they
    /// fit too. A graph that would be a thin column there is folded to fill the width as much as the height.
    /// `None` when the plain layout is closer, or takes less than half the height at 50%, or when a node has
    /// several parents: only a tree folds.
    fn fold(&self) -> Option<layout::Layout> {
        let g = self.last_geom();
        let (vw, vh) = (f64::from(g.free_w()), f64::from(g.vh));
        let slots = self.lay.size.1;
        let tree = self.lay.parent.iter().flatten().count() == self.edges.len();
        if !tree || f64::from(slots * layout::PITCH) * Zoom::Compact.scale().1 <= vh / 2.0 {
            return None;
        }
        // twice the chip, for the names to fit at 50, 30 and 15%
        let widths = |most: i32| -> Vec<i32> { (0..self.nodes.len()).map(|i| 2 * (canvas::width(&self.nodes[i].label).clamp(1, most) + 7) - layout::GAP).collect() };
        let names = [MAX_CONTENT, MAX_CONTENT / 2].map(widths);
        let mut zoom = Zoom::Compact;
        loop {
            let (fx, fy) = zoom.scale();
            let used = |l: &layout::Layout| ((f64::from(l.size.0) * fx + 1.0) / vw, (f64::from((l.size.1 - 1) * layout::PITCH) * fy + 2.0) / vh);
            let tightest = |l: &layout::Layout| used(l).0.max(used(l).1);
            let most = ((vh - 2.0) / (f64::from(layout::PITCH) * fy)) as i32 + 1;
            for widths in &names {
                let fold = |rows: i32| layout::fold(&self.lay, widths, rows);
                let tall = fold(most.max(2));
                if tightest(&tall) > 1.0 {
                    continue;
                }
                if most >= slots && used(&tall).0 * 2.0 >= used(&tall).1 {
                    return Some(tall);
                }
                let (mut lo, mut hi) = (2, most.min(slots).max(2));
                while lo < hi {
                    let mid = (lo + hi) / 2;
                    let (w, h) = used(&fold(mid));
                    if w <= h {
                        hi = mid;
                    } else {
                        lo = mid + 1;
                    }
                }
                let (a, b) = (fold(lo), fold((lo - 1).max(2)));
                return [a, b, tall].into_iter().min_by(|a, b| tightest(a).total_cmp(&tightest(b)));
            }
            if tightest(&self.lay) <= 1.0 || zoom.farther() == zoom {
                return None;
            }
            zoom = zoom.farther();
        }
    }

    /// Before a frame: a changed window gets its own columns, and the whole graph stays in view if it was.
    fn set_view(&mut self, area: Rect) {
        if self.view != (area.width, area.height) {
            self.view = (area.width, area.height);
            self.refold();
            self.place();
            if self.whole {
                self.show_all(Zoom::Compact);
            }
        }
        if std::mem::take(&mut self.restored) && self.zoom != Zoom::Full {
            let g = self.last_geom();
            if !(0..self.nodes.len()).any(|i| { let (x, y) = self.spos(&g, i); g.in_view(x, y) }) {
                self.show_all(Zoom::Compact);
            }
        }
    }

    // ------------------------------------------------------------------------------------------
    // viewport

    fn pan_by(&mut self, dx: i32, dy: i32) {
        self.whole &= (dx, dy) == (0, 0);
        self.ox = (self.ox + dx).clamp(-WORLD_MAX, 2 * WORLD_MAX);
        self.oy = (self.oy + dy).clamp(-WORLD_MAX, 2 * WORLD_MAX);
    }

    /// Switch zoom level, keeping the world point under `anchor` (area-local; default the
    /// viewport centre) where it is. Between the folded and the plain layout it is the nearest node that stays.
    fn zoom_to(&mut self, z: Zoom, anchor: Option<(i32, i32)>) {
        if z == self.zoom {
            return;
        }
        let g = self.last_geom();
        self.whole = false;
        let (ax, ay) = anchor.unwrap_or((g.vx + g.vw / 2, g.vy + g.vh / 2));
        if self.folded.is_some() && (z == Zoom::Full) != (self.zoom == Zoom::Full) {
            let far = |&i: &usize| { let (x, y) = self.spos(&g, i); let x = ax.clamp(x, x + self.node_w(i) - 1); (i64::from(ax - x).pow(2) + 4 * i64::from(ay - y).pow(2), i) };
            let near = (0..self.nodes.len()).min_by_key(far).map(|i| (i, self.spos(&g, i)));
            self.zoom = z;
            self.place();
            if let Some((i, (x0, y0))) = near {
                let (x, y) = self.spos(&g, i);
                self.pan_by(x - x0, y - y0);
            }
            return;
        }
        let (fx0, fy0) = self.zoom.scale();
        let (fx1, fy1) = z.scale();
        let wx = f64::from(ax - g.vx + self.ox) / fx0;
        let wy = f64::from(ay - g.vy + self.oy) / fy0;
        self.zoom = z;
        self.ox = (jround(wx * fx1) - (ax - g.vx)).clamp(-WORLD_MAX, 2 * WORLD_MAX);
        self.oy = (jround(wy * fy1) - (ay - g.vy)).clamp(-WORLD_MAX, 2 * WORLD_MAX);
    }

    /// One step out, until the whole graph is in view; there it is centred.
    fn zoom_out(&mut self, anchor: Option<(i32, i32)>) {
        if self.zoom == Zoom::Full || !self.fits() {
            self.zoom_to(self.zoom.farther(), anchor);
        }
        if self.zoom != Zoom::Full && (self.zoom != Zoom::Compact || self.folded.is_some()) && self.fits() {
            self.centre();
            self.whole = true;
        }
    }

    /// Is there room for the whole graph at this zoom?
    fn fits(&self) -> bool {
        let g = self.last_geom();
        let vw = if self.active().1 { g.free_w() } else { g.vw };
        self.bbox().is_none_or(|(x0, y0, x1, y1)| x1 - x0 <= vw && y1 - y0 <= g.vh)
    }

    fn last_geom(&self) -> Geom {
        // 120x40 until the first frame
        let side = |n: u16, d: u16| if n > 0 { n } else { d };
        Geom::of(Rect::new(0, 0, side(self.view.0, 120), side(self.view.1, 40)))
    }

    /// Bounding box of all nodes at the current zoom, in pan-free screen cells.
    fn bbox(&self) -> Option<(i32, i32, i32, i32)> {
        let g = Geom { vx: 0, vy: 0, ..self.last_geom() };
        let (ox, oy) = (self.ox, self.oy);
        let mut b: Option<(i32, i32, i32, i32)> = None;
        for i in 0..self.nodes.len() {
            let (x, y) = self.spos(&g, i);
            let (x, y) = (x + ox, y + oy);
            let (x1, y1) = (x + self.node_w(i), y + self.node_h());
            b = Some(match b {
                None => (x, y, x1, y1),
                Some((a, c, d, e)) => (a.min(x), c.min(y), d.max(x1), e.max(y1)),
            });
        }
        b
    }

    /// `f`: the closest zoom that shows the whole graph, centred.
    fn fit(&mut self) {
        self.show_all(Zoom::Full);
    }

    /// The closest zoom from `from` on out that shows the whole graph, centred.
    fn show_all(&mut self, from: Zoom) {
        self.zoom = from;
        self.place();
        while !self.fits() && self.zoom.farther() != self.zoom {
            self.zoom = self.zoom.farther();
            self.place();
        }
        self.centre();
        self.whole = self.zoom != Zoom::Full;
    }

    /// Centre the graph (or show its top-left corner when it is larger than the viewport).
    fn centre(&mut self) {
        let g = self.last_geom();
        if let Some((x0, y0, x1, y1)) = self.bbox() {
            let (bw, bh) = (x1 - x0, y1 - y0);
            // columns stay clear of the minimap
            let free = if self.active().1 { g.free_w() } else { g.vw };
            self.ox = if bw <= free { x0 - ((g.vw - bw) / 2).min(free - bw) } else { x0 - 1 };
            self.oy = if bh <= g.vh { y0 - (g.vh - bh) / 2 } else { y0 - 1 };
        } else {
            self.ox = 0;
            self.oy = 0;
        }
    }

    /// Pan just enough to bring the selected node into view (after Tab).
    fn reveal_selected(&mut self) {
        let Some(&i) = self.sel.and_then(|s| self.index.get(&s)) else { return };
        let g = self.last_geom();
        let (x, y) = self.spos(&g, i);
        let (w, h) = (self.node_w(i), self.node_h());
        if x < g.vx {
            self.ox -= g.vx - x + 2;
        } else if x + w > g.vx + g.vw {
            self.ox += (x + w - (g.vx + g.vw) + 2).min(x - g.vx);
        }
        if y < g.vy {
            self.oy -= g.vy - y + 1;
        } else if y + h > g.vy + g.vh {
            self.oy += (y + h - (g.vy + g.vh) + 1).min(y - g.vy);
        }
        self.pan_by(0, 0);
    }

    fn step_selection(&mut self, dir: i32) {
        let order = &self.lay.order;
        if order.is_empty() {
            return;
        }
        let cur = self.sel.and_then(|s| self.index.get(&s)).and_then(|&i| order.iter().position(|&o| o == i));
        let n = order.len() as i32;
        let next = match cur {
            None if dir > 0 => 0,
            None => n - 1,
            Some(p) => (p as i32 + dir).rem_euclid(n),
        };
        self.sel = Some(self.nodes[order[next as usize]].fact_id);
        self.picked = true;
        if self.last_compact {
            self.reveal_tree_row();
        } else {
            self.reveal_selected();
        }
    }

    fn open_selected(&self) -> GraphAction {
        if self.read_only {
            return GraphAction::None;
        }
        let Some(&i) = self.sel.and_then(|s| self.index.get(&s)) else { return GraphAction::None };
        let run = self.in_edge(i).and_then(|e| e.lane_run).or_else(|| self.edges.iter().filter(|e| e.to == i).find_map(|e| e.lane_run));
        run.map_or(GraphAction::None, GraphAction::OpenLane)
    }

    fn start_note(&mut self) {
        if self.read_only {
            return;
        }
        if let Some(id) = self.sel.filter(|s| self.index.contains_key(s)) {
            let text = self.notes.get(&id).cloned().unwrap_or_default();
            self.edit = Some(NoteEdit { fact_id: id, text });
        }
    }

    fn commit_note(&mut self) {
        if let Some(e) = self.edit.take() {
            if e.text.trim().is_empty() {
                self.notes.remove(&e.fact_id);
            } else {
                self.notes.insert(e.fact_id, e.text);
            }
        }
    }

    /// Centre the viewport on the world point under a minimap cell.
    fn minimap_jump(&mut self, g: &Geom, cx: i32, cy: i32) {
        let Some((mx, my, mw, mh)) = g.map else { return };
        let Some(m) = self.minimap_frame(g) else { return };
        self.whole = false;
        let px = f64::from((cx - (mx + 1)).clamp(0, mw - 3) * 2 + 1);
        let py = f64::from((cy - (my + 1)).clamp(0, mh - 3) * 4 + 2);
        let wx = m.minx + px / m.kx;
        let wy = m.miny + py / m.ky;
        self.ox = (jround(wx) - g.vw / 2).clamp(-WORLD_MAX, 2 * WORLD_MAX);
        self.oy = (jround(wy) - g.vh / 2).clamp(-WORLD_MAX, 2 * WORLD_MAX);
    }
}

/// The minimap's mapping from screen-world cells (current zoom, no pan) to braille dots.
#[derive(Clone, Copy, Debug, PartialEq)]
struct MiniFrame {
    minx: f64,
    miny: f64,
    kx: f64,
    ky: f64,
}

/// JavaScript's `Math.round` (half rounds up), so ported positions match the original exactly.
fn jround(v: f64) -> i32 {
    let r = (v + 0.5).floor();
    if r.is_nan() {
        0
    } else {
        r.clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32
    }
}

/// The dotted subnet map.
#[derive(Debug, Default)]
pub struct NetMap {
    hosts: Vec<(std::net::IpAddr, NodeState, u16)>,
    /// the /24 on the grid (first three octets)
    net: Option<[u8; 3]>,
    /// last octet under the mouse
    hover: Option<u8>,
    /// the host the operator clicked, until the app takes it
    opened: Option<std::net::IpAddr>,
    glyphs: Option<GlyphTier>,
    canvas: canvas::Canvas,
}

impl NetMap {
    pub fn new() -> NetMap {
        NetMap::default()
    }
    /// One entry per known address: (ip, in-scope/pending/out, open-port count).
    pub fn sync(&mut self, hosts: &[(std::net::IpAddr, NodeState, u16)]) {
        self.sync_hosts(hosts);
    }
    pub fn render(&mut self, area: Rect, buf: &mut Buffer, theme: &Theme, t_ms: u64) {
        self.draw(area, buf, theme, t_ms);
    }
    /// Hover shows the address; a click on a known host returns [`GraphAction::OpenHost`] (and
    /// also keeps it for [`NetMap::take_opened`]).
    pub fn on_mouse(&mut self, ev: MouseEvent, area: Rect) -> GraphAction {
        self.mouse(ev, area)
    }
}
