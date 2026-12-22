//! The tree form for narrow panes: the same facts as a tree, rows 2 apart, `├─`/`╰─` connectors in the
//! edge colour (`━` flashing on running edges), a state glyph or spinner, the label and a sub-tag (the
//! READY chip for credentials).
use ratatui::crossterm::event::{KeyCode, KeyEvent, MouseButton, MouseEventKind};
use ratatui::layout::Rect;
use ratatui::style::Modifier;

use super::canvas::{marquee, tok, width, Canvas, Ink};
use super::draw::{edge_color, spin_kind, spinner, Ctx};
use super::{ChaseGraph, GraphAction, Look, NodeState, Vis};
use crate::tui::theme::{Theme, Token};

const B: Modifier = Modifier::BOLD;
const N: Modifier = Modifier::empty();

impl ChaseGraph {
    /// Rows the tree can show in a pane `h` cells tall (each row takes two lines).
    fn tree_rows_visible(h: i32) -> usize {
        usize::try_from(((h - 1) / 2).max(1)).unwrap_or(1)
    }

    fn tree_clamp_scroll(&mut self, h: i32) {
        let vis = Self::tree_rows_visible(h);
        let max = self.lay.order.len().saturating_sub(vis);
        self.tree_scroll = self.tree_scroll.min(max);
    }

    /// Scroll so the selected row is visible.
    pub(super) fn reveal_tree_row(&mut self) {
        let Some(&i) = self.sel.and_then(|s| self.index.get(&s)) else { return };
        let Some(row) = self.lay.order.iter().position(|&o| o == i) else { return };
        let vis = Self::tree_rows_visible(self.canvas.h);
        if row < self.tree_scroll {
            self.tree_scroll = row;
        } else if row >= self.tree_scroll + vis {
            self.tree_scroll = row + 1 - vis;
        }
    }

    pub(super) fn draw_tree(&mut self, cv: &mut Canvas, area: Rect, theme: &Theme, t: u64) {
        let ctx = Ctx::new(theme, t, self.glyph_tier());
        cv.reset(area.width, area.height, Ink::Tok(Token::VoidRaised));
        let (w, h) = (i32::from(area.width), i32::from(area.height));
        self.tree_clamp_scroll(h);
        let order = &self.lay.order;
        let depth = &self.lay.tree_depth;
        let first = self.tree_scroll;
        for (r, &v) in order.iter().enumerate().skip(first) {
            let yy = 1 + 2 * (r - first) as i32;
            if yy >= h {
                break;
            }
            let n = &self.nodes[v];
            let d = depth[v] as i32;
            let sel = self.sel == Some(n.fact_id);
            let hov = self.hover == Some(n.fact_id);
            if sel || hov {
                cv.fill(0, yy, w, 1, Ink::Tok(if sel { Token::VoidSelect } else { Token::VoidHover }));
            }
            let look = self.in_edge(v).map(|e| e.look);
            for k in 0..d {
                let kx = 1 + k * 3;
                let mut last = true;
                for &o in &order[r + 1..] {
                    let dj = depth[o] as i32;
                    if dj <= k {
                        break;
                    }
                    if dj == k + 1 {
                        last = false;
                        break;
                    }
                }
                if k < d - 1 {
                    let ch = if last { ' ' } else { '│' };
                    cv.set(kx, yy, Some(ch), tok(Token::Beskar2), None, Some(N));
                    cv.set(kx, yy + 1, Some(ch), tok(Token::Beskar2), None, Some(N));
                } else {
                    let l = look.unwrap_or(Look::Done);
                    let ec = if l == Look::Ready { ctx.beacon() } else { Ink::Tok(edge_color(l)) };
                    let dashed = matches!(l, Look::Waiting | Look::Empty);
                    // at most 3 flashes per second: 180 ms on, 180 ms off
                    let flow = l == Look::Running && !ctx.calm && (t / 180).is_multiple_of(2);
                    let run = if dashed {
                        '╌'
                    } else if flow {
                        '━'
                    } else {
                        '─'
                    };
                    cv.set(kx, yy, Some(if last { '╰' } else { '├' }), Some(ec), None, Some(N));
                    cv.set(kx + 1, yy, Some(run), Some(if flow { Ink::Tok(Token::EmberHot) } else { ec }), None, Some(N));
                    let up = cv.get(kx, yy - 1).map(|c| c.ch);
                    let ch = if up == Some(' ') { '│' } else { up.unwrap_or('│') };
                    cv.set(kx, yy - 1, Some(ch), Some(ec), None, None);
                    if !last {
                        cv.set(kx, yy + 1, Some('│'), tok(Token::Beskar2), None, Some(N));
                    }
                }
            }
            let gx = 1 + d * 3;
            let vis = self.vis(v);
            let (glyph, gcol) = match (d, look) {
                (0, _) => ('◆', Token::SignalHi),
                (_, Some(Look::Running)) => {
                    let lane = self.lane_name(v).unwrap_or(n.label.as_str());
                    let phase = u64::from(super::canvas::str_hash(&format!("{lane}{}", n.label)) % 997);
                    spinner(spin_kind(lane), t, phase, &ctx)
                }
                (_, Some(Look::Ready)) => ('◆', Token::Gold),
                (_, Some(Look::Waiting)) => ('?', Token::Ion),
                (_, Some(Look::Empty)) => ('∅', Token::TextDim),
                (_, Some(Look::Done)) => ('✓', Token::SignalHi),
                (_, None) => ('·', Token::TextDim),
            };
            let gm = if look == Some(Look::Running) && d > 0 { N } else { B };
            cv.set(gx, yy, Some(glyph), tok(gcol), None, Some(gm));
            let lx = gx + 2;
            let avail = w - lx - 1;
            let ready = vis == Vis::Ready;
            let lcol = if ready {
                Token::Gold
            } else if vis == Vis::Pending {
                Token::Ion
            } else if n.state == NodeState::Denied {
                Token::TextDim
            } else {
                Token::Text
            };
            let lm = if ready || d == 0 || sel { B } else { N };
            let label = marquee(&n.label, avail, t, ctx.calm, sel || hov, &format!("{}:tree", n.fact_id));
            let end = cv.text(lx, yy, &label, tok(lcol), None, lm);
            let room = w - 1 - (end + 1);
            if width(&n.label) <= avail && room >= 4 {
                if ready {
                    if room >= 7 {
                        cv.text(end + 1, yy, " READY ", tok(Token::OnAccent), tok(Token::Gold), B);
                    }
                } else if !n.sub.is_empty() {
                    let scol = if vis == Vis::Pending { Token::Ion } else { Token::TextDim };
                    let sub = marquee(&n.sub, room, t, ctx.calm, sel || hov, &format!("{}:tsub", n.fact_id));
                    cv.text(end + 1, yy, &sub, tok(scol), None, N);
                }
            }
            if sel {
                cv.set(0, yy, Some('▌'), tok(Token::Focus), None, Some(N));
            }
        }
    }

    pub(super) fn tree_key(&mut self, key: KeyEvent) -> GraphAction {
        match key.code {
            KeyCode::Down | KeyCode::Tab => self.step_selection(1),
            KeyCode::Up | KeyCode::BackTab => self.step_selection(-1),
            KeyCode::Enter => return self.open_selected(),
            KeyCode::Esc => return GraphAction::Back,
            _ => {}
        }
        GraphAction::None
    }

    pub(super) fn tree_mouse(&mut self, kind: MouseEventKind, cx: i32, cy: i32, area: Rect) -> GraphAction {
        let h = i32::from(area.height);
        let inside = cx >= 0 && cy >= 0 && cx < i32::from(area.width) && cy < h;
        let row_at = |s: &Self| -> Option<usize> {
            if !inside || cy < 1 {
                return None;
            }
            let r = s.tree_scroll + usize::try_from((cy - 1) / 2).ok()?;
            s.lay.order.get(r).copied()
        };
        match kind {
            MouseEventKind::Down(MouseButton::Left) => {
                if let Some(v) = row_at(self) {
                    self.sel = Some(self.nodes[v].fact_id);
                    self.picked = true;
                }
            }
            MouseEventKind::Moved => self.hover = row_at(self).map(|v| self.nodes[v].fact_id),
            MouseEventKind::ScrollDown if inside => {
                self.tree_scroll += 1;
                self.tree_clamp_scroll(h);
            }
            MouseEventKind::ScrollUp if inside => self.tree_scroll = self.tree_scroll.saturating_sub(1),
            _ => {}
        }
        GraphAction::None
    }
}
