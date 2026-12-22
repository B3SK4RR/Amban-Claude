//! The `g` view: header, dotted canvas, edges, nodes, minimap and bottom bar.
use ratatui::crossterm::event::KeyCode;
use ratatui::layout::Rect;
use ratatui::style::Modifier;

use super::canvas::{marquee, mix, tok, width, BoxKind, Canvas, Ink};
use super::{ChaseGraph, Geom, HintBox, Look, MiniFrame, Vis, Zoom};
use crate::tui::caps::{ColorTier, GlyphTier};
use crate::tui::theme::{Theme, Token};

const B: Modifier = Modifier::BOLD;
const N: Modifier = Modifier::empty();

/// Per-frame drawing context.
pub(super) struct Ctx {
    pub t: u64,
    pub calm: bool,
    /// truecolor or 256: fills may mix colours
    pub rich: bool,
    pub glyphs: GlyphTier,
}

impl Ctx {
    pub fn new(theme: &Theme, t: u64, glyphs: GlyphTier) -> Ctx {
        Ctx { t, calm: theme.calm() || theme.tier() == ColorTier::NoColor, rich: theme.tier() >= ColorTier::Ansi256, glyphs }
    }
    /// The ready_for_wbird beacon: `gold-deep` to `gold` at 0.5 Hz; calm: steady gold.
    pub fn beacon(&self) -> Ink {
        if self.calm {
            return Ink::Tok(Token::Gold);
        }
        let v = 0.5 + 0.5 * (self.t as f64 / 2000.0 * std::f64::consts::TAU).cos();
        mix(Token::GoldDeep, Token::Gold, v)
    }
}

/// Frame colour, label colour and compact glyph per node look.
pub(super) fn kind_style(v: Vis) -> (Token, Token, char) {
    match v {
        Vis::Host => (Token::Beskar5, Token::Text, '◆'),
        Vis::Port => (Token::Beskar3, Token::Signal, '·'),
        Vis::Share => (Token::Beskar3, Token::Text, '▪'),
        Vis::Vhost => (Token::Beskar3, Token::Text, '·'),
        Vis::Lane => (Token::Ember, Token::Text, '▸'),
        Vis::Ready => (Token::Gold, Token::Gold, '◆'),
        Vis::Pending => (Token::Ion, Token::Ion, '?'),
    }
}

pub(super) fn edge_color(l: Look) -> Token {
    match l {
        Look::Done => Token::Signal,
        Look::Empty => Token::Beskar2,
        Look::Running => Token::Ember,
        Look::Ready => Token::Gold,
        Look::Waiting => Token::Ion,
    }
}

/// Spinner kinds, by lane id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Spin {
    Scan,
    Probe,
    Loot,
    Dns,
    Web,
    Osint,
}

pub(super) fn spin_kind(lane: &str) -> Spin {
    let p = |s: &str| lane.starts_with(s);
    if lane == "smb-spider" || lane == "ftp-loot" || lane == "git-dumper" || p("loot-") {
        Spin::Loot
    } else if p("tcp-sweep") || p("udp-") {
        Spin::Scan
    } else if p("dns-") || p("subdomain-") {
        Spin::Dns
    } else if p("web-") || lane == "nuclei" {
        Spin::Web
    } else if lane == "searchsploit" || lane == "vulnx" || p("rdap-") || lane == "crtsh" {
        Spin::Osint
    } else {
        Spin::Probe
    }
}

/// The spinner glyph and colour at `t` (frame `floor((t + phase)/ms) mod n`, per glyph tier; calm: a
/// static `▸`).
pub(super) fn spinner(kind: Spin, t: u64, phase: u64, ctx: &Ctx) -> (char, Token) {
    let col = if kind == Spin::Osint { Token::Ion } else { Token::Ember };
    if ctx.calm {
        return (if ctx.glyphs == GlyphTier::C { '>' } else { '▸' }, col);
    }
    let (ms, full, boxed, ascii): (u64, &str, &str, &str) = match kind {
        Spin::Scan => (80, "⠁⠈⠐⠠⢀⡀⠄⠂", ".oOo", ".oOo"),
        Spin::Probe => (90, "⣾⣽⣻⢿⡿⣟⣯⣷", "|/-\\", "|/-\\"),
        Spin::Loot => (110, "⡀⣀⣄⣤⣦⣶⣷⣿", "░▒▓█▓▒", ".:+#+:"),
        Spin::Dns => (100, "⠉⠒⠤⣀⠤⠒", "▀─▄─", "'-.-"),
        Spin::Web => (70, "▁▃▅▇█▇▅▃", "▄▄██▀▀██", "_=#="),
        Spin::Osint => (80, "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏", "-|/", "-|/"),
    };
    let frames: Vec<char> = match ctx.glyphs {
        GlyphTier::A => full,
        GlyphTier::B => boxed,
        GlyphTier::C => ascii,
    }
    .chars()
    .collect();
    let i = ((t + phase) / ms) as usize % frames.len();
    (frames[i], col)
}

impl ChaseGraph {
    pub(super) fn draw_view(&mut self, cv: &mut Canvas, area: Rect, theme: &Theme, t: u64) {
        let ctx = Ctx::new(theme, t, self.glyph_tier());
        let g = Geom::of(area);
        cv.reset(area.width, area.height, Ink::Tok(Token::Void));
        if g.chrome {
            self.draw_header(cv, &g);
        }
        cv.set_clip(Some((g.vx, g.vy, g.vx + g.vw, g.vy + g.vh)));
        self.draw_dots(cv, &g);
        self.draw_edges(cv, &g, &ctx);
        self.draw_nodes(cv, &g, &ctx);
        cv.set_clip(None);
        if g.map.is_some() {
            self.draw_minimap(cv, &g);
        }
        self.hints.clear();
        if g.chrome {
            self.draw_bottom(cv, &g);
        }
    }

    fn draw_header(&self, cv: &mut Canvas, g: &Geom) {
        let title = if self.title.is_empty() { "CHASE GRAPH" } else { self.title.as_str() };
        let end = cv.text(1, 0, title, tok(Token::Beskar5), None, B);
        let facts = self.nodes.iter().filter(|n| n.kind != "lane").count();
        let eng = if self.eng_label.is_empty() { String::new() } else { format!("{} · ", self.eng_label) };
        let sub = if self.read_only {
            format!("{eng}{} nodes · {} edges", self.nodes.len(), self.edges.len())
        } else {
            format!("{eng}{facts} facts · {} edges", self.edges.len())
        };
        let sub_end = cv.text(end + 2, 0, &sub, tok(Token::TextDim), None, N);
        let zoom = format!("zoom {}", self.zoom.percent());
        let long = format!("{zoom} · drag nodes, drag canvas to pan, wheel zooms");
        for s in [long.as_str(), zoom.as_str()] {
            let x = g.w - 1 - width(s);
            if x >= sub_end + 2 {
                cv.text(x, 0, s, tok(Token::TextDim), None, N);
                break;
            }
        }
    }

    /// The dotted canvas: `·` in `beskar-2` every 4th column and 2nd row, offset by the pan.
    fn draw_dots(&self, cv: &mut Canvas, g: &Geom) {
        for y in g.vy..g.vy + g.vh {
            for x in g.vx..g.vx + g.vw {
                if (x + self.ox).rem_euclid(4) == 0 && (y + self.oy).rem_euclid(2) == 0 {
                    cv.set(x, y, Some('·'), tok(Token::Beskar2), None, Some(N));
                }
            }
        }
    }

    /// The turning points of an edge out of the parent's right side (row y+1) into the child's left side, and
    /// its length in cells: horizontal to the midpoint, vertical, horizontal. The way to a later column of a
    /// folded list crosses over in the free row above the list and comes down left of the column.
    fn route(&self, g: &Geom, e: &super::Edge) -> (Vec<(i32, i32)>, i32) {
        let row = i32::from(self.zoom == Zoom::Full);
        let (pa, pb) = (self.spos(g, e.from), self.spos(g, e.to));
        let (x1, y1) = (pa.0 + self.node_w(e.from), pa.1 + row);
        let (x2, y2) = (pb.0 - 1, pb.1 + row);
        let turn = |x2: i32| (x1 + 1).max(super::jround(f64::from(x1 + x2) / 2.0));
        let moved = |i: usize| self.pins().contains_key(&self.nodes[i].fact_id);
        let bus = self.active().0.bus[e.to].filter(|_| !moved(e.from) && !moved(e.to));
        let pts = if let Some((bx, by)) = bus {
            let mx = turn(self.on_screen(g, (bx, by)).0 - 1);
            let over = self.on_screen(g, (bx, by)).1.min(self.on_screen(g, (bx, by + super::layout::PITCH)).1 - 1);
            vec![(x1, y1), (mx, y1), (mx, over), (x2 - 1, over), (x2 - 1, y2), (x2, y2)]
        } else {
            let mx = turn(x2);
            vec![(x1, y1), (mx, y1), (mx, y2), (x2.max(mx), y2)]
        };
        let total = 1 + pts.windows(2).map(|w| (w[1].0 - w[0].0).abs() + (w[1].1 - w[0].1).abs()).sum::<i32>();
        // straight on where nothing turns
        let mut out: Vec<(i32, i32)> = Vec::with_capacity(pts.len());
        for p in pts {
            if out.last() == Some(&p) {
                continue;
            }
            if let [.., a, b] = out[..] {
                if (a.0 == b.0 && b.0 == p.0) || (a.1 == b.1 && b.1 == p.1) {
                    out.pop();
                }
            }
            out.push(p);
        }
        (out, total)
    }

    /// Quiet edges go under loud ones, and edges touching the selection go on top; `▸` at the child.
    fn draw_edges(&self, cv: &mut Canvas, g: &Geom, ctx: &Ctx) {
        let sel = self.sel.and_then(|s| self.index.get(&s)).copied();
        let mut order: Vec<usize> = (0..self.edges.len()).collect();
        order.sort_by_key(|&k| {
            let e = &self.edges[k];
            (Some(e.from) == sel || Some(e.to) == sel, e.look, k)
        });
        let full = self.zoom == Zoom::Full;
        let row = i32::from(full);
        for k in order {
            let e = &self.edges[k];
            let (pts, total) = self.route(g, e);
            let (x2, y2) = (self.spos(g, e.to).0 - 1, self.spos(g, e.to).1 + row);
            let col = edge_color(e.look);
            let dashed = matches!(e.look, Look::Waiting | Look::Empty);
            let touch = Some(e.from) == sel || Some(e.to) == sel;
            let (hz, vt) = if dashed { ('╌', '╎') } else { ('─', '│') };
            let put = |cv: &mut Canvas, idx: i32, x: i32, y: i32, ch: char| {
                if !g.in_view(x, y) {
                    return;
                }
                let (mut fc, mut m, mut c) = (Ink::Tok(col), N, ch);
                if e.look == Look::Running {
                    // 11 cells/s; calm freezes the pattern, so a running edge still reads apart from a done one without
                    // colour
                    let t = if ctx.calm { 0.0 } else { ctx.t as f64 };
                    let phase = (f64::from(idx) - t / 90.0).rem_euclid(6.0);
                    if phase < 1.5 {
                        fc = Ink::Tok(Token::EmberHot);
                        m = B;
                        c = match c {
                            '─' => '━',
                            '│' => '┃',
                            o => o,
                        };
                    }
                }
                if e.look == Look::Ready && !ctx.calm {
                    fc = ctx.beacon();
                }
                if touch && e.look != Look::Running {
                    m = B;
                }
                cv.line(x, y, c, fc, m);
            };
            let mut idx = 0;
            put(cv, 0, pts[0].0, pts[0].1, hz);
            for (k, w) in pts.windows(2).enumerate() {
                let ((ax, ay), (bx, by)) = (w[0], w[1]);
                let (dx, dy) = ((bx - ax).signum(), (by - ay).signum());
                let len = (bx - ax).abs() + (by - ay).abs();
                // only the part in view
                let (from, to) = match (dx, dy) {
                    (0, 1) => (g.vy - ay, g.vy + g.vh - ay),
                    (0, _) => (ay - g.vy - g.vh, ay - g.vy),
                    _ => (g.vx - ax, g.vx + g.vw - ax),
                };
                for s in from.max(1)..=to.min(len - 1) {
                    put(cv, idx + s, ax + dx * s, ay + dy * s, if dy == 0 { hz } else { vt });
                }
                // the last cell is a corner when the edge turns
                let ch = match (dy, pts.get(k + 2).map(|n| (n.1 - by).signum())) {
                    (0, Some(1)) => '╮',
                    (0, Some(-1)) => '╯',
                    (1, Some(0)) => '╰',
                    (-1, Some(0)) => '╭',
                    (0, _) => hz,
                    _ => vt,
                };
                put(cv, idx + len, bx, by, ch);
                idx += len;
            }
            if g.in_view(x2, y2) && !self.zoom.dots() {
                cv.set(x2, y2, Some('▸'), tok(col), None, Some(N));
            }
            // the lane label at 62 % of the path, on the last horizontal run, full zoom only
            if full && total > 10 {
                let mut li = ((f64::from(total) * 0.62).floor() as i32).min(total - 1);
                let (mut lx, mut ly) = pts[0];
                for w in pts.windows(2) {
                    let step = li.min((w[1].0 - w[0].0).abs() + (w[1].1 - w[0].1).abs());
                    (lx, ly) = (w[0].0 + (w[1].0 - w[0].0).signum() * step, w[0].1 + (w[1].1 - w[0].1).signum() * step);
                    li -= step;
                    if li == 0 {
                        break;
                    }
                }
                if let (true, Some(name)) = (ly == y2, self.edge_lane(e)) {
                    cv.text(lx - width(name) / 2, ly - 1, name, tok(Token::TextDim), None, N);
                }
            }
        }
    }

    /// The far zooms: hosts, bounties and pending hosts keep their glyph, everything else is a dash a quarter
    /// row high. Names go on last, the important ones first, and only where the row is still free.
    fn draw_dots_nodes(&self, cv: &mut Canvas, g: &Geom, ctx: &Ctx) {
        let sel = self.sel.and_then(|s| self.index.get(&s)).copied();
        let hov = self.hover.and_then(|s| self.index.get(&s)).copied();
        let rank = |i: usize| match self.vis(i) {
            _ if Some(i) == sel => 5,
            _ if Some(i) == hov => 4,
            Vis::Ready => 3,
            Vis::Host => 2,
            Vis::Pending => 1,
            _ => 0,
        };
        let fy = self.zoom.scale().1;
        let mut order: Vec<usize> = (0..self.nodes.len()).filter(|&i| { let (x, y) = self.spos(g, i); g.in_view(x, y) }).collect();
        order.sort_by_key(|&i| (rank(i), i));
        for &i in &order {
            let (x, y) = self.spos(g, i);
            let (_, label_tok, glyph) = kind_style(self.vis(i));
            let col = if Some(i) == sel { Token::Focus } else { label_tok };
            if rank(i) > 0 {
                let ch = if matches!(self.vis(i), Vis::Ready | Vis::Host | Vis::Pending) { glyph } else { '●' };
                cv.set(x, y, Some(ch), tok(col), None, Some(B));
            } else {
                let py = (f64::from(self.pos[i].1) * fy + 0.5 + f64::from(g.vy - self.oy)) * 4.0;
                for a in 0..4 {
                    cv.dot(f64::from(x * 2 + a), py, Ink::Tok(col));
                }
            }
        }
        let mut taken: Vec<(i32, i32, i32)> = Vec::new();
        for &i in order.iter().rev().take_while(|&&i| rank(i) > 0) {
            let (x, y) = self.spos(g, i);
            let n = &self.nodes[i];
            let label = marquee(&n.label, width(&n.label).min(super::MAX_CONTENT), ctx.t, ctx.calm, rank(i) >= 4, &format!("{}:far", n.fact_id));
            let (x0, x1) = (x + 3, x + 3 + width(&label));
            if taken.iter().any(|&(ty, a, b)| ty == y && x0 <= b && x1 >= a) {
                continue;
            }
            taken.push((y, x0, x1));
            let (_, label_tok, _) = kind_style(self.vis(i));
            let bg = if Some(i) == sel { tok(Token::VoidSelect) } else { None };
            cv.text(x0, y, &label, tok(if Some(i) == sel { Token::Focus } else { label_tok }), bg, B);
        }
    }

    fn draw_nodes(&self, cv: &mut Canvas, g: &Geom, ctx: &Ctx) {
        if self.zoom.dots() {
            return self.draw_dots_nodes(cv, g, ctx);
        }
        let sel = self.sel.and_then(|s| self.index.get(&s)).copied();
        let mut order: Vec<usize> = (0..self.nodes.len()).filter(|&i| Some(i) != sel).collect();
        order.extend(sel);
        for i in order {
            let (x, y) = self.spos(g, i);
            let w = self.node_w(i);
            let h = self.node_h();
            if x + w < g.vx || x > g.vx + g.vw || y + h + 1 < g.vy || y > g.vy + g.vh {
                continue;
            }
            match self.zoom {
                Zoom::Full => self.draw_full_node(cv, i, x, y, w, ctx),
                _ => self.draw_chip(cv, i, x, y, w, ctx),
            }
        }
    }

    fn node_fill(&self, i: usize, ctx: &Ctx) -> Ink {
        let id = self.nodes[i].fact_id;
        let base = if self.sel == Some(id) {
            Token::VoidSelect
        } else if self.hover == Some(id) {
            Token::VoidHover
        } else {
            Token::VoidRaised
        };
        if self.vis(i) == Vis::Ready && ctx.rich {
            mix(Token::VoidRaised, Token::GoldDeep, 0.55)
        } else {
            Ink::Tok(base)
        }
    }

    fn draw_full_node(&self, cv: &mut Canvas, i: usize, x: i32, y: i32, w: i32, ctx: &Ctx) {
        let n = &self.nodes[i];
        let v = self.vis(i);
        let (frame, label_tok, _) = kind_style(v);
        let (sel, hov) = (self.sel == Some(n.fact_id), self.hover == Some(n.fact_id));
        let fill = self.node_fill(i, ctx);
        let (kind, fg) = if sel {
            (BoxKind::Heavy, Token::Focus)
        } else if hov {
            (BoxKind::Round, Token::Beskar4)
        } else {
            (BoxKind::Round, frame)
        };
        cv.frame(x, y, w, 4, kind, Ink::Tok(fg), Some(fill));
        let lane_extra = if v == Vis::Lane { 2 } else { 0 };
        let inner = w - 4 - lane_extra;
        let label_fg = if n.state == super::NodeState::Denied { Token::TextDim } else { label_tok };
        let key = format!("{}:label", n.fact_id);
        let label = marquee(&n.label, inner, ctx.t, ctx.calm, sel || hov, &key);
        cv.text(x + 2, y + 1, &label, tok(label_fg), Some(fill), B);
        let editing = self.edit.as_ref().filter(|e| e.fact_id == n.fact_id);
        if let Some(e) = editing {
            // the note being typed, tail first so the caret stays visible
            let caret = if ctx.calm || (ctx.t / 500).is_multiple_of(2) { '█' } else { ' ' };
            let shown = tail_cells(&e.text, inner - 1);
            let end = cv.text(x + 2, y + 2, &shown, tok(Token::Ion), Some(fill), N);
            cv.set(end, y + 2, Some(caret), tok(Token::Focus), Some(fill), Some(N));
            cv.text(x, y + 4, " editing · ⏎ save · esc ", tok(Token::OnAccent), tok(Token::Focus), B);
        } else if v == Vis::Ready {
            cv.text(x + 2, y + 2, " READY ", tok(Token::OnAccent), tok(Token::Gold), B);
            cv.text(x + 9, y + 2, " ⇢ wbird", tok(Token::Gold), Some(fill), B);
        } else {
            let sub_fg = if v == Vis::Pending { Token::Ion } else { Token::TextDim };
            let sub = marquee(&n.sub, inner, ctx.t, ctx.calm, sel || hov, &format!("{}:sub", n.fact_id));
            cv.text(x + 2, y + 2, &sub, tok(sub_fg), Some(fill), N);
        }
        if v == Vis::Lane && self.in_edge(i).is_some_and(|e| e.look == Look::Running) {
            let lane = self.lane_name(i).unwrap_or(n.label.as_str());
            let phase = u64::from(super::canvas::str_hash(&format!("{lane}{}", n.label)) % 997);
            let (ch, col) = spinner(spin_kind(lane), ctx.t, phase, ctx);
            cv.set(x + w - 3, y + 1, Some(ch), tok(col), None, Some(N));
        }
    }

    fn draw_chip(&self, cv: &mut Canvas, i: usize, x: i32, y: i32, w: i32, ctx: &Ctx) {
        let n = &self.nodes[i];
        let (_, label_tok, glyph) = kind_style(self.vis(i));
        let sel = self.sel == Some(n.fact_id);
        let hov = self.hover == Some(n.fact_id);
        let label = marquee(&n.label, w - 4, ctx.t, ctx.calm, sel || hov, &format!("{}:chip", n.fact_id));
        let fill = self.node_fill(i, ctx);
        let (fg, bg) = if sel { (Token::OnAccent, Ink::Tok(Token::Focus)) } else { (label_tok, fill) };
        let s = format!(" {glyph} {label}");
        let end = cv.text(x, y, &s, tok(fg), Some(bg), B);
        for xx in end..x + w {
            cv.set(xx, y, Some(' '), None, Some(bg), Some(N));
        }
    }

    /// World extent (current zoom, no pan) united with the viewport, mapped onto the minimap's
    /// braille dots.
    pub(super) fn minimap_frame(&self, g: &Geom) -> Option<MiniFrame> {
        let (_, _, mw, mh) = g.map?;
        let (fx, fy) = self.zoom.scale();
        let (mut minx, mut miny) = (f64::from(self.ox), f64::from(self.oy));
        let (mut maxx, mut maxy) = (f64::from(self.ox + g.vw), f64::from(self.oy + g.vh));
        for (i, &(x, y)) in self.pos.iter().enumerate() {
            let (nx, ny) = (f64::from(x) * fx, f64::from(y) * fy);
            minx = minx.min(nx);
            miny = miny.min(ny);
            maxx = maxx.max(nx + f64::from(self.node_w(i)));
            maxy = maxy.max(ny + f64::from(self.node_h()));
        }
        let kx = f64::from((mw - 2) * 2) / (maxx - minx).max(1.0);
        let ky = f64::from((mh - 2) * 4) / (maxy - miny).max(1.0);
        Some(MiniFrame { minx, miny, kx, ky })
    }

    fn draw_minimap(&self, cv: &mut Canvas, g: &Geom) {
        let Some((mx, my, mw, mh)) = g.map else { return };
        let Some(m) = self.minimap_frame(g) else { return };
        cv.frame(mx, my, mw, mh, BoxKind::Round, Ink::Tok(Token::Beskar3), tok(Token::VoidRaised));
        cv.text(mx + 2, my, " MAP ", tok(Token::Beskar4), tok(Token::VoidRaised), B);
        cv.set_clip(Some((mx + 1, my + 1, mx + mw - 1, my + mh - 1)));
        let (fx, fy) = self.zoom.scale();
        let (ox, oy) = (f64::from((mx + 1) * 2), f64::from((my + 1) * 4));
        for (i, &(x, y)) in self.pos.iter().enumerate() {
            let v = self.vis(i);
            let col = match v {
                Vis::Ready => Token::Gold,
                Vis::Pending => Token::Ion,
                _ if self.sel == Some(self.nodes[i].fact_id) => Token::Focus,
                _ => Token::Beskar4,
            };
            let (nx, ny) = (f64::from(x) * fx - m.minx, f64::from(y) * fy - m.miny);
            let mut a = 0;
            while a < self.node_w(i) {
                for b in 0..self.node_h() {
                    cv.dot(ox + (nx + f64::from(a)) * m.kx, oy + (ny + f64::from(b)) * m.ky, Ink::Tok(col));
                }
                a += 2;
            }
        }
        let rx = mx + 1 + super::jround((f64::from(self.ox) - m.minx) * m.kx / 2.0);
        let ry = my + 1 + super::jround((f64::from(self.oy) - m.miny) * m.ky / 4.0);
        let rw = 2.max(super::jround(f64::from(g.vw) * m.kx / 2.0));
        let rh = 1.max(super::jround(f64::from(g.vh) * m.ky / 4.0));
        let f = tok(Token::Focus);
        for i in 0..rw {
            cv.set(rx + i, ry, None, f, None, None);
            cv.set(rx + i, ry + rh - 1, None, f, None, None);
        }
        cv.set(rx, ry, Some('┌'), f, None, Some(N));
        cv.set(rx + rw - 1, ry, Some('┐'), f, None, Some(N));
        cv.set(rx, ry + rh - 1, Some('└'), f, None, Some(N));
        cv.set(rx + rw - 1, ry + rh - 1, Some('┘'), f, None, Some(N));
        cv.set_clip(None);
    }

    fn draw_bottom(&mut self, cv: &mut Canvas, g: &Geom) {
        let (w, h) = (g.w, g.h);
        cv.hline(0, h - 3, w, '─', Ink::Tok(Token::Beskar2));
        if let Some(&i) = self.sel.and_then(|s| self.index.get(&s)) {
            let n = &self.nodes[i];
            let (_, label_tok, _) = kind_style(self.vis(i));
            cv.text(1, h - 2, "SELECTED", tok(Token::Beskar4), None, B);
            let end = cv.text(11, h - 2, &n.label, tok(label_tok), None, B);
            let mut end = cv.text(end + 2, h - 2, &n.sub, tok(Token::TextDim), None, N);
            if let Some(note) = self.notes.get(&n.fact_id) {
                end = cv.text(end, h - 2, " · note ", tok(Token::TextDim), None, N);
                cv.text(end, h - 2, note, tok(Token::Ion), None, N);
            }
        }
        let hints: &[(&str, &str, KeyCode)] = if self.edit.is_some() {
            &[("⏎", "save note", KeyCode::Enter), ("esc", "cancel", KeyCode::Esc), ("⌫", "delete", KeyCode::Backspace)]
        } else if self.read_only {
            &[("drag", "move", KeyCode::Null), ("+ -", "zoom", KeyCode::Char('+')), ("←↑↓→", "pan", KeyCode::Null), ("f", "fit", KeyCode::Char('f')), ("tab", "next node", KeyCode::Tab), ("esc", "back", KeyCode::Esc)]
        } else {
            &[
                ("drag", "move", KeyCode::Null),
                ("⏎", "open lane", KeyCode::Enter),
                ("n", "note", KeyCode::Char('n')),
                ("+ -", "zoom", KeyCode::Char('+')),
                ("←↑↓→", "pan", KeyCode::Null),
                ("f", "fit", KeyCode::Char('f')),
                ("tab", "next node", KeyCode::Tab),
                ("esc", "back", KeyCode::Esc),
            ]
        };
        let (x0, limit) = (1, w - 1);
        let mut cx = x0;
        for &(k, l, code) in hints {
            if cx + width(k) + width(l) + 1 > limit {
                break;
            }
            let start = cx;
            cx = cv.text(cx, h - 1, k, tok(Token::SignalHi), None, B) + 1;
            cx = cv.text(cx, h - 1, l, tok(Token::TextDim), None, N);
            if code == KeyCode::Char('+') {
                // `+ -`: the plus zooms in, the rest zooms out
                self.hints.push(HintBox { x0: start, x1: start + 2, y: h - 1, key: code });
                self.hints.push(HintBox { x0: start + 2, x1: cx, y: h - 1, key: KeyCode::Char('-') });
            } else if code != KeyCode::Null {
                self.hints.push(HintBox { x0: start, x1: cx, y: h - 1, key: code });
            }
            cx += 3;
        }
    }
}

/// The last `w` cells of `s`.
fn tail_cells(s: &str, w: i32) -> String {
    if w <= 0 {
        return String::new();
    }
    let total = width(s);
    super::canvas::slice_cells(s, (total - w).max(0), w)
}
