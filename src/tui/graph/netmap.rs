//! The dotted network map: the seed's /24 as a 32×8 grid of dots two columns apart, known hosts lit,
//! a pending host pulsing, a scan ring passing from the active host every 1.6 s. Hover shows the
//! address; a click opens the host.
use std::net::{IpAddr, Ipv4Addr};

use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;
use ratatui::style::Modifier;

use super::canvas::{mix, tok, Ink};
use super::draw::Ctx;
use super::{GraphAction, NetMap, NodeState};
use crate::tui::caps::GlyphTier;
use crate::tui::theme::{Theme, Token};

const B: Modifier = Modifier::BOLD;
const N: Modifier = Modifier::empty();
/// Grid origin inside the area.
const GX: i32 = 2;
const GY: i32 = 2;

/// How a known address shows on the map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mark {
    InScope,
    Pending,
    Seen,
}

fn mark(s: NodeState) -> Mark {
    match s {
        NodeState::Pending => Mark::Pending,
        NodeState::Denied => Mark::Seen,
        NodeState::Seed | NodeState::Normal | NodeState::Bounty => Mark::InScope,
    }
}

impl NetMap {
    pub(super) fn sync_hosts(&mut self, hosts: &[(IpAddr, NodeState, u16)]) {
        self.hosts = hosts.to_vec();
        let v4 = |ip: &IpAddr| match ip {
            IpAddr::V4(a) => Some(a.octets()),
            IpAddr::V6(_) => None,
        };
        let seed = hosts.iter().find(|h| h.1 == NodeState::Seed).and_then(|h| v4(&h.0));
        let any = hosts.iter().find_map(|h| v4(&h.0));
        self.net = seed.or(any).map(|o| [o[0], o[1], o[2]]);
        if self.net.is_none() {
            self.hover = None;
        }
    }

    /// Known hosts on the grid: last octet, mark, open ports (strongest mark wins per address).
    fn on_grid(&self) -> Vec<(u8, Mark, u16)> {
        let Some(net) = self.net else { return Vec::new() };
        let mut out: Vec<(u8, Mark, u16)> = Vec::new();
        for (ip, st, ports) in &self.hosts {
            let IpAddr::V4(a) = ip else { continue };
            let o = a.octets();
            if o[..3] != net {
                continue;
            }
            let m = mark(*st);
            match out.iter_mut().find(|e| e.0 == o[3]) {
                Some(e) => {
                    if (m as u8) < (e.1 as u8) {
                        e.1 = m;
                    }
                    e.2 = e.2.max(*ports);
                }
                None => out.push((o[3], m, *ports)),
            }
        }
        out.sort_by_key(|e| (e.1 as u8, e.0));
        out
    }

    /// The address the last click opened, once (the same host [`GraphAction::OpenHost`] carried).
    pub fn take_opened(&mut self) -> Option<IpAddr> {
        self.opened.take()
    }

    /// The address under the mouse, if any.
    pub fn hovered(&self) -> Option<IpAddr> {
        let net = self.net?;
        self.hover.map(|o| IpAddr::V4(Ipv4Addr::new(net[0], net[1], net[2], o)))
    }

    /// The last octet under an area-local cell (a dot or the gap right of it).
    fn octet_at(cx: i32, cy: i32) -> Option<u8> {
        let (c, r) = ((cx - GX).div_euclid(2), cy - GY);
        if cx < GX || !(0..32).contains(&c) || !(0..8).contains(&r) {
            return None;
        }
        u8::try_from(r * 32 + c).ok()
    }

    pub(super) fn mouse(&mut self, ev: MouseEvent, area: Rect) -> GraphAction {
        let (cx, cy) = (i32::from(ev.column) - i32::from(area.x), i32::from(ev.row) - i32::from(area.y));
        let inside = cx >= 0 && cy >= 0 && cx < i32::from(area.width) && cy < i32::from(area.height);
        let at = if inside && self.net.is_some() { Self::octet_at(cx, cy) } else { None };
        match ev.kind {
            MouseEventKind::Moved | MouseEventKind::Drag(_) => self.hover = at,
            MouseEventKind::Down(MouseButton::Left) => {
                self.hover = at;
                if let (Some(o), Some(net)) = (at, self.net) {
                    if self.on_grid().iter().any(|e| e.0 == o) {
                        let ip = IpAddr::V4(Ipv4Addr::new(net[0], net[1], net[2], o));
                        self.opened = Some(ip);
                        return GraphAction::OpenHost(ip);
                    }
                }
            }
            _ => {}
        }
        GraphAction::None
    }

    pub(super) fn draw(&mut self, area: Rect, buf: &mut Buffer, theme: &Theme, t: u64) {
        let area = area.intersection(buf.area);
        let glyphs = self.glyphs.unwrap_or(GlyphTier::A);
        let ctx = Ctx::new(theme, t, glyphs);
        let mut cv = std::mem::take(&mut self.canvas);
        cv.reset(area.width, area.height, Ink::Tok(Token::Void));
        let w = i32::from(area.width);
        let grid = self.on_grid();
        let end = cv.text(1, 0, "NETWORK MAP", tok(Token::Beskar5), None, B);
        let outside = self.hosts.len().saturating_sub(self.hosts.iter().filter(|h| matches!(h.0, IpAddr::V4(a) if Some([a.octets()[0], a.octets()[1], a.octets()[2]]) == self.net)).count());
        let sub = match self.net {
            Some(n) => {
                let more = if outside > 0 { format!(" · {outside} more outside it") } else { String::new() };
                format!("{}.{}.{}.0/24 · each dot is one address{more}", n[0], n[1], n[2])
            }
            None => "no IPv4 host yet".to_string(),
        };
        cv.text(end + 2, 0, &sub, tok(Token::TextDim), None, N);
        if self.net.is_none() {
            cv.resolve(area, buf, theme, glyphs);
            self.canvas = cv;
            return;
        }
        let active = grid.iter().find(|e| e.1 == Mark::InScope).map(|e| e.0);
        for i in 0..=255u8 {
            let (c, r) = (i32::from(i % 32), i32::from(i / 32));
            let (x, y) = (GX + c * 2, GY + r);
            let (g, col, m) = match grid.iter().find(|e| e.0 == i).map(|e| e.1) {
                Some(Mark::InScope) => ('◆', Ink::Tok(Token::SignalHi), B),
                Some(Mark::Pending) => {
                    let col = if ctx.calm { Ink::Tok(Token::Ion) } else { mix(Token::IonDeep, Token::Ion, 0.5 + 0.5 * (t as f64 / 400.0).sin()) };
                    ('?', col, B)
                }
                Some(Mark::Seen) => ('○', Ink::Tok(Token::Beskar4), N),
                None => ('·', Ink::Tok(Token::Beskar2), N),
            };
            let bg = (self.hover == Some(i)).then_some(Ink::Tok(Token::VoidHover));
            cv.set(x, y, Some(g), Some(col), bg, Some(m));
        }
        // the scan ring from the active host, every 1.6 s
        if let (false, Some(a)) = (ctx.calm, active) {
            let p = (t % 1600) as f64 / 1600.0;
            let rr = (p * 6.0 + 0.5).floor() as i32;
            let (ax, ay) = (GX + i32::from(a % 32) * 2, GY + i32::from(a / 32));
            if rr > 0 {
                for k in 0..24 {
                    let ang = f64::from(k) / 24.0 * std::f64::consts::TAU;
                    let xx = ax + (ang.cos() * f64::from(rr) * 2.0 + 0.5).floor() as i32;
                    let yy = ay + (ang.sin() * f64::from(rr) + 0.5).floor() as i32;
                    let in_grid = xx > GX && xx < GX + 64 && (GY..GY + 8).contains(&yy);
                    if in_grid && cv.get(xx, yy).is_some_and(|c| c.ch == '·') {
                        cv.set(xx, yy, Some('·'), Some(mix(Token::Signal, Token::Beskar2, p)), None, None);
                    }
                }
            }
        }
        // legend: right of the grid when there is room, else under it
        let (lx, ly0) = if w >= 100 { (70, GY) } else { (GX, GY + 10) };
        let net = self.net.unwrap_or_default();
        let mut lines: Vec<(char, Ink, String)> = grid
            .iter()
            .map(|&(o, m, ports)| match m {
                Mark::InScope => ('◆', Ink::Tok(Token::SignalHi), format!(".{o} in scope · {ports} ports")),
                Mark::Pending => ('?', Ink::Tok(Token::Ion), format!(".{o} waits for scope")),
                Mark::Seen => ('○', Ink::Tok(Token::Beskar4), format!(".{o} seen, not tested")),
            })
            .collect();
        lines.push(('·', Ink::Tok(Token::Beskar2), "not discovered".to_string()));
        let room = if w >= 100 { 8 } else { (i32::from(area.height) - ly0 - 1).max(0) };
        let step = if (lines.len() as i32) * 2 - 1 <= room { 2 } else { 1 };
        let fits = usize::try_from(if step == 2 { (room + 1) / 2 } else { room }).unwrap_or(0);
        if lines.len() > fits && fits > 0 {
            let hidden = lines.len() - (fits - 1);
            lines.truncate(fits - 1);
            lines.push(('+', Ink::Tok(Token::TextDim), format!("{hidden} more")));
        }
        for (k, (g, col, s)) in lines.iter().enumerate().take(fits) {
            let y = ly0 + k as i32 * step;
            cv.set(lx, y, Some(*g), Some(*col), None, Some(B));
            cv.set_clip(Some((lx + 2, 0, w - 1, i32::from(area.height))));
            cv.text(lx + 2, y, s, tok(Token::Text), None, N);
            cv.set_clip(None);
        }
        // hover line under the grid
        let hy = GY + 9;
        let hover_line = match self.hover {
            Some(o) => {
                let what = match grid.iter().find(|e| e.0 == o) {
                    Some((_, Mark::InScope, p)) => format!("in scope · {p} open ports · click opens the host"),
                    Some((_, Mark::Pending, _)) => "waits for scope approval · click opens the host".to_string(),
                    Some((_, Mark::Seen, _)) => "seen, not tested · click opens the host".to_string(),
                    None => "not discovered".to_string(),
                };
                Some(format!("▸ {}.{}.{}.{o} · {what}", net[0], net[1], net[2]))
            }
            None => None,
        };
        let hint_y = if w >= 100 { hy } else { GY + 8 };
        let line = hover_line.unwrap_or_else(|| "hover a dot for its address · click a lit host to open it".to_string());
        cv.text(1, hint_y, &line, tok(if self.hover.is_some() { Token::Text } else { Token::TextDim }), None, N);
        cv.resolve(area, buf, theme, glyphs);
        self.canvas = cv;
    }

    /// The glyph tier from `caps.rs`.
    pub fn set_glyph_tier(&mut self, tier: GlyphTier) {
        self.glyphs = Some(tier);
    }
}
