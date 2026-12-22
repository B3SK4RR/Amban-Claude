//! Layout A's rows: the lane row, the finding entry and the approval item, in every interaction state.
use super::canvas::{width, Area, Canvas};
use super::controls::{chip, key_chip, Interaction};
use super::marquee;
use super::paint::Paint;
use super::spinner::{self, SpinKind};
use crate::fact::model::Severity;
use crate::tui::caps::ColorTier;
use crate::tui::theme::Token;
use ratatui::style::{Color, Modifier, Style};

/// How a lane looks, in sort order: ready, waiting, failed, running, done, empty,
/// queued, cancelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, strum::EnumIter)]
pub enum LaneLook {
    Ready,
    Waiting,
    Failed,
    Running,
    Done,
    Empty,
    Queued,
    Cancelled,
}

impl LaneLook {
    pub fn word(self) -> &'static str {
        match self {
            LaneLook::Ready => "ready",
            LaneLook::Waiting => "waiting",
            LaneLook::Failed => "failed",
            LaneLook::Running => "running",
            LaneLook::Done => "done",
            LaneLook::Empty => "empty",
            LaneLook::Queued => "queued",
            LaneLook::Cancelled => "cancelled",
        }
    }

    /// The state glyph (tier A; the finaliser maps B and C) and its colour.
    pub fn glyph(self) -> (char, Token) {
        match self {
            LaneLook::Ready => ('◆', Token::Gold),
            LaneLook::Waiting => ('?', Token::Ion),
            LaneLook::Failed => ('✗', Token::Alarm),
            LaneLook::Running => ('▸', Token::Ember),
            LaneLook::Done => ('✓', Token::SignalHi),
            LaneLook::Empty => ('∅', Token::TextDim),
            LaneLook::Queued => ('·', Token::TextDim),
            LaneLook::Cancelled => ('⊘', Token::TextDim),
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
}

/// Everything one lane row shows.
#[derive(Clone, Debug, PartialEq)]
pub struct LaneRowData<'a> {
    pub id: &'a str,
    pub subject: &'a str,
    pub look: LaneLook,
    /// seconds shown in the time column (ticking for a running lane)
    pub secs: Option<u64>,
    pub note: &'a str,
    /// (fraction, count label) for a running lane with known progress
    pub progress: Option<(f32, String)>,
    pub spin: SpinKind,
    pub phase: u64,
    /// how long it has been running (spinner heat)
    pub age_ms: u64,
}

/// Column widths of a lane row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cols {
    pub id: i32,
    pub subject: i32,
    pub time: i32,
    /// draw progress tracks in the note column
    pub bars: bool,
}

impl Cols {
    /// Layout A: id 16, subject 15, time 5, note the rest.
    pub const DECK: Cols = Cols { id: 16, subject: 15, time: 5, bars: true };
    /// Layout A in a pane `w` wide: past 59 columns the id, the subject and the note grow together.
    pub fn deck(w: i32) -> Cols {
        let extra = (w - 59).max(0);
        Cols { id: 16 + (extra / 4).min(8), subject: 15 + (extra * 2 / 5).min(30), ..Cols::DECK }
    }
    /// 80×24: id 16, subject 18, time 5.
    pub const COMPACT: Cols = Cols { id: 16, subject: 18, time: 5, bars: true };
}

/// `m:ss` (and `h:mm:ss` past an hour).
pub fn mmss(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs / 60) % 60, secs % 60);
    if h > 0 {
        format!("{}:{:02}:{:02}", h, m, s)
    } else {
        format!("{}:{:02}", m, s)
    }
}

/// The ready_for_wbird beacon: `gold-deep ↔ gold` at 0.5 Hz, `0.5 + 0.5·cos(2πt/2000)`; steady
/// gold in calm.
pub fn beacon(p: &Paint) -> Color {
    if p.calm() {
        return p.c(Token::Gold);
    }
    let v = 0.5 + 0.5 * (p.t as f32 / 2000.0 * std::f32::consts::TAU).cos();
    p.mix(Token::GoldDeep, Token::Gold, v)
}

/// The READY chip: on-accent on gold; reverse video in 16 colours and none.
pub fn ready_chip(cv: &mut Canvas, p: &Paint, x: i32, y: i32) -> i32 {
    let st = if p.tier() == ColorTier::Ansi16 { p.fg(Token::Gold).add_modifier(Modifier::REVERSED | Modifier::BOLD) } else { p.chip(Token::Gold) };
    cv.text(x, y, " READY ", st)
}

/// The ground under a row in a state.
fn ground(p: &Paint, state: Interaction, look: LaneLook) -> Option<Color> {
    match state {
        Interaction::Selected => Some(p.c(Token::VoidSelect)),
        Interaction::Hover => Some(p.c(Token::VoidHover)),
        Interaction::Active => Some(p.c(Token::Ion)),
        _ if look == LaneLook::Ready && p.rich() => Some(p.mix(Token::VoidRaised, Token::GoldDeep, 0.5)),
        _ => None,
    }
}

/// A row painter: colours per state (selected rows in 16 colours are black bold on the cyan bar,
/// pressed rows are on-accent on ion, disabled rows are beskar-3).
pub struct RowInk<'p> {
    pub p: &'p Paint,
    pub state: Interaction,
    pub bg: Option<Color>,
}

impl RowInk<'_> {
    pub fn st(&self, t: Token) -> Style {
        let p = self.p;
        let base = match self.state {
            Interaction::Active => p.fg(Token::OnAccent),
            Interaction::Disabled => p.fg(Token::Beskar3),
            _ => p.fg(t),
        };
        let mut st = match self.bg {
            Some(c) => base.bg(c),
            None => base,
        };
        if p.mono() && matches!(self.state, Interaction::Selected | Interaction::Active) {
            st = st.add_modifier(Modifier::REVERSED);
        }
        st
    }
    pub fn bold(&self, t: Token) -> Style {
        let st = self.st(t);
        if self.state == Interaction::Disabled {
            st
        } else {
            st.add_modifier(Modifier::BOLD)
        }
    }
    pub fn focus(&self) -> bool {
        matches!(self.state, Interaction::Selected | Interaction::Hover | Interaction::Focus | Interaction::Active)
    }
}

/// One lane row from `x` (the gutter column), `w` cells wide: gutter, glyph or
/// spinner, id, subject, time, note.
#[allow(clippy::too_many_arguments)]
pub fn lane_row(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, d: &LaneRowData, cols: Cols, state: Interaction) {
    let bg = ground(p, state, d.look);
    if let Some(c) = bg {
        let mut st = Style::new().bg(c);
        if p.mono() && matches!(state, Interaction::Selected | Interaction::Active) {
            st = st.add_modifier(Modifier::REVERSED);
        }
        cv.fill(Area::new(x, y, w, 1), st);
    }
    let ink = RowInk { p, state, bg };
    cv.clipped(Area::new(x, y, w, 1), |cv| {
        // gutter
        if state == Interaction::Selected {
            cv.set(x, y, '▌', ink.st(Token::Focus));
        } else if state == Interaction::Focus {
            cv.set(x, y, '▕', ink.st(Token::Focus));
        } else if d.look == LaneLook::Ready {
            let mut st = p.fg_c(beacon(p));
            if let Some(c) = bg {
                st = st.bg(c);
            }
            cv.set(x, y, '▌', st);
        }
        // glyph or spinner
        match d.look {
            LaneLook::Running if state != Interaction::Disabled && state != Interaction::Active => spinner::draw(cv, p, x + 1, y, d.spin, d.phase, d.age_ms, bg),
            LaneLook::Waiting => {
                cv.set(x + 1, y, '?', p.chip(Token::Ion));
            }
            look => {
                let (g, t) = look.glyph();
                let st = if look == LaneLook::Ready { ink.bold(t) } else { ink.st(t) };
                cv.set(x + 1, y, g, st);
            }
        }
        let foc = ink.focus();
        let (id_tok, id_bold, id_mods) = match d.look {
            LaneLook::Ready => (Token::Gold, true, Modifier::empty()),
            LaneLook::Failed => (Token::Alarm, true, Modifier::empty()),
            LaneLook::Empty | LaneLook::Queued => (Token::TextDim, false, Modifier::empty()),
            LaneLook::Cancelled => (Token::TextDim, false, Modifier::CROSSED_OUT),
            _ => (Token::Text, false, Modifier::empty()),
        };
        let mut id_st = if id_bold || state == Interaction::Selected { ink.bold(id_tok) } else { ink.st(id_tok) };
        id_st = id_st.add_modifier(id_mods);
        let mut cx = x + 3;
        marquee::draw(cv, p, cx, y, cols.id, d.id, id_st, foc);
        cx += cols.id + 1;
        if cols.subject > 0 {
            marquee::draw(cv, p, cx, y, cols.subject, d.subject, ink.st(Token::TextDim), foc);
            cx += cols.subject + 1;
        }
        if cols.time > 0 && d.look != LaneLook::Ready {
            let tm = match d.secs {
                Some(s) => mmss(s),
                None if d.look == LaneLook::Waiting => "—".to_string(),
                None => String::new(),
            };
            cv.rtext(cx + cols.time - 1, y, &tm, ink.st(if d.look == LaneLook::Running { Token::Text } else { Token::TextDim }));
            cx += cols.time + 1;
        }
        let nw = x + w - cx;
        if nw <= 0 {
            return;
        }
        if d.look == LaneLook::Ready {
            if nw >= 15 {
                ready_chip(cv, p, x + w - 15, y);
                cv.text(x + w - 8, y, " ⇢ wbird", ink.bold(Token::Gold));
            } else if nw >= 7 {
                ready_chip(cv, p, x + w - 7, y);
            }
        } else if let (LaneLook::Running, Some((frac, count)), true, true) = (d.look, &d.progress, cols.bars, nw > 10) {
            let bw = (nw - width(count) - 1).max(4);
            super::feedback::progress(cv, p, cx, y, bw, *frac, bg);
            cv.rtext(x + w - 1, y, count, ink.st(Token::TextDim));
        } else {
            let tok = match d.look {
                LaneLook::Failed => Token::Alarm,
                LaneLook::Done => Token::SignalHi,
                LaneLook::Waiting => Token::Ion,
                _ => Token::TextDim,
            };
            marquee::draw(cv, p, cx, y, nw - if state == Interaction::Focus { 1 } else { 0 }, d.note, ink.st(tok), foc);
        }
        if state == Interaction::Focus {
            cv.set(x + w - 1, y, '▏', ink.st(Token::Focus));
        }
    });
}

/// Severity tag and colour: CRIT `alarm`, HIGH `gold`, MED `ember`, LOW `ion`,
/// INFO `text-dim`.
pub fn severity(s: Severity) -> (&'static str, Token) {
    match s {
        Severity::Critical => ("CRIT", Token::Alarm),
        Severity::High => ("HIGH", Token::Gold),
        Severity::Medium => ("MED", Token::Ember),
        Severity::Low => ("LOW", Token::Ion),
        Severity::Info | Severity::Unknown => ("INFO", Token::TextDim),
    }
}

/// Everything one finding entry shows.
#[derive(Clone, Debug, PartialEq)]
pub struct FindingData<'a> {
    pub severity: Severity,
    pub bounty: bool,
    pub lane: &'a str,
    pub location: &'a str,
    pub text: &'a str,
    pub age_secs: u64,
}

/// A finding in two rows: tag, `◆`, lane (16, marquee), location (marquee) and
/// age; then the text (gold for a bounty). `x` is the first column inside the padding.
pub fn finding_entry(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, d: &FindingData, state: Interaction) {
    let bg = match state {
        Interaction::Selected => Some(p.c(Token::VoidSelect)),
        Interaction::Hover => Some(p.c(Token::VoidHover)),
        Interaction::Active => Some(p.c(Token::Ion)),
        _ => None,
    };
    if let Some(c) = bg {
        let mut st = Style::new().bg(c);
        if p.mono() && matches!(state, Interaction::Selected | Interaction::Active) {
            st = st.add_modifier(Modifier::REVERSED);
        }
        cv.fill(Area::new(x - 1, y, w + 1, 2), st);
    }
    let ink = RowInk { p, state, bg };
    if state == Interaction::Selected {
        cv.vline(x - 1, y, 2, '▌', ink.st(Token::Focus));
    }
    let foc = ink.focus();
    let (tag, tt) = severity(d.severity);
    cv.text(x, y, tag, ink.bold(tt));
    if d.bounty {
        cv.set(x + 5, y, '◆', ink.bold(Token::Gold));
    }
    marquee::draw(cv, p, x + 7, y, 16, d.lane, if d.bounty { ink.bold(Token::Text) } else { ink.st(Token::Text) }, foc);
    let age = mmss(d.age_secs);
    marquee::draw(cv, p, x + 24, y, w - 24 - 7, d.location, ink.st(Token::TextDim), foc);
    cv.rtext(x + w - 1, y, &age, ink.st(Token::TextDim));
    marquee::draw(cv, p, x + 7, y + 1, w - 7, d.text, ink.st(if d.bounty { Token::Gold } else { Token::Text }), foc);
}

/// A finding in one row (80×24): tag, `◆`, lane (15), text.
pub fn finding_line(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, d: &FindingData, state: Interaction) {
    let bg = match state {
        Interaction::Selected => Some(p.c(Token::VoidSelect)),
        Interaction::Hover => Some(p.c(Token::VoidHover)),
        _ => None,
    };
    if let Some(c) = bg {
        cv.fill(Area::new(x - 1, y, w + 1, 1), Style::new().bg(c));
    }
    let ink = RowInk { p, state, bg };
    if state == Interaction::Selected {
        cv.set(x - 1, y, '▌', ink.st(Token::Focus));
    }
    let (tag, tt) = severity(d.severity);
    cv.text(x, y, tag, ink.bold(tt));
    if d.bounty {
        cv.set(x + 5, y, '◆', ink.bold(Token::Gold));
    }
    marquee::draw(cv, p, x + 7, y, 15, d.lane, if d.bounty { ink.bold(Token::Text) } else { ink.st(Token::Text) }, ink.focus());
    marquee::draw(cv, p, x + 23, y, w - 23, d.text, ink.st(if d.bounty { Token::Gold } else { Token::Text }), ink.focus());
}

/// Everything one approval item shows.
#[derive(Clone, Debug, PartialEq)]
pub struct ApprovalData<'a> {
    pub id: i64,
    /// SCOPE, FIX, RISK, …
    pub kind: &'a str,
    pub kind_tok: Token,
    pub head: &'a str,
    pub why: &'a str,
    pub cmd: Option<&'a str>,
    /// why the item is disabled (sent, engine gone)
    pub disabled: Option<&'a str>,
}

/// The chips of a selected approval: (key, label) and where they land.
pub const APPROVAL_KEYS: [(&str, &str); 3] = [("a", "approve"), ("d", "decline"), ("e", "evidence")];
pub const APPROVAL_KEYS_NARROW: [(&str, &str); 3] = [("a", "ok"), ("d", "no"), ("e", "why")];

/// The short chip labels (`ok`, `no`, `why`) when the full ones do not fit the frame.
pub fn approval_keys_short(frame_w: i32) -> bool {
    frame_w < 52
}

/// Chip spans of the selected item's action row starting at `x`.
pub fn approval_chip_spans(x: i32, narrow: bool) -> Vec<(i32, i32)> {
    let keys = if narrow { APPROVAL_KEYS_NARROW } else { APPROVAL_KEYS };
    let mut cx = x;
    keys.iter()
        .map(|(k, l)| {
            let x0 = cx;
            cx += width(k) + 2 + 1 + width(l) + 2;
            (x0, cx - 2)
        })
        .collect()
}

/// An approval item in 3 rows: `#id`, the kind and the head; why; then for the
/// selected item the key chips, for the others `$ cmd`. `a` is the pane's frame area row band:
/// x = the frame's left edge, w = the frame's width.
pub fn approval_item(cv: &mut Canvas, p: &Paint, frame_x: i32, y: i32, frame_w: i32, d: &ApprovalData, state: Interaction) {
    let narrow = frame_w < 44;
    let sel = state == Interaction::Selected;
    let st = if d.disabled.is_some() { Interaction::Disabled } else { state };
    let bg = match st {
        Interaction::Selected => Some(p.c(Token::VoidSelect)),
        Interaction::Hover => Some(p.c(Token::VoidHover)),
        Interaction::Active => Some(p.c(Token::Ion)),
        Interaction::Disabled if sel => Some(p.c(Token::VoidSelect)),
        _ => None,
    };
    let rows = 3;
    if let Some(c) = bg {
        let mut fst = Style::new().bg(c);
        if p.mono() && matches!(st, Interaction::Selected | Interaction::Active) {
            fst = fst.add_modifier(Modifier::REVERSED);
        }
        cv.fill(Area::new(frame_x + 1, y, frame_w - 2, rows), fst);
    }
    let ink = RowInk { p, state: st, bg };
    if sel {
        cv.vline(frame_x + 1, y, rows, '▌', ink.st(Token::Ion));
    }
    let ix = frame_x + 2;
    let iw = frame_w - 4;
    cv.text(ix, y, &format!("#{}", d.id), ink.st(Token::TextDim));
    let tx = if narrow { ix + 4 } else { ix + 11 };
    let mut ry = y;
    cv.text(ix + 4, ry, d.kind, ink.bold(d.kind_tok));
    if narrow {
        ry += 1;
    }
    let foc = sel || state == Interaction::Hover;
    let hst = if sel { ink.bold(Token::Text) } else { ink.st(Token::Text) };
    marquee::draw(cv, p, tx, ry, iw - (tx - ix), d.head, hst, foc);
    if !narrow {
        marquee::draw(cv, p, tx, ry + 1, iw - (tx - ix), d.why, ink.st(Token::TextDim), foc);
    }
    let ay = y + 2;
    if let Some(reason) = d.disabled {
        marquee::draw(cv, p, tx, ay, iw - (tx - ix), reason, ink.st(Token::Beskar3), foc);
    } else if sel {
        let ground = Token::VoidSelect;
        let keys = if approval_keys_short(frame_w) { APPROVAL_KEYS_NARROW } else { APPROVAL_KEYS };
        let mut cx = tx;
        for (k, l) in keys {
            cx = key_chip(cv, p, cx, ay, k, l, ground);
        }
    } else if let Some(cmd) = d.cmd {
        marquee::draw(cv, p, tx, ay, iw - (tx - ix), &format!("$ {}", cmd), ink.st(Token::Beskar4), foc);
    } else if narrow {
        marquee::draw(cv, p, tx, ay, iw - (tx - ix), d.why, ink.st(Token::TextDim), foc);
    }
}

/// The 80×24 approval bar: two rows on `void-select` with a ` ? n ` chip, `#id KIND`, the head
/// (bold, marquee), why, and the `a approve` / `d decline` chips.
pub fn approval_bar(cv: &mut Canvas, p: &Paint, y: i32, w: i32, pending: usize, d: &ApprovalData) {
    cv.fill(Area::new(0, y, w, 2), p.bg(Token::VoidSelect));
    let ink = RowInk { p, state: Interaction::Selected, bg: Some(p.c(Token::VoidSelect)) };
    chip(cv, p, 1, y, &format!("? {}", pending), Token::Ion);
    cv.text(7, y, &format!("#{} {}", d.id, d.kind), ink.bold(Token::Ion));
    marquee::draw(cv, p, 17, y, w - 20, d.head, ink.bold(Token::Text), true);
    let ax = w - 27;
    marquee::draw(cv, p, 17, y + 1, (ax - 17 - 2).max(0), d.why, ink.st(Token::TextDim), true);
    match d.disabled {
        Some(reason) => {
            cv.text_w(ax, y + 1, w - ax - 1, reason, ink.st(Token::Beskar3));
        }
        None => {
            let mut cx = ax;
            for (k, l) in [("a", "approve"), ("d", "decline")] {
                cx = key_chip(cv, p, cx, y + 1, k, l, Token::VoidSelect);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_sort_in_look_order_and_time_formats() {
        let mut v = vec![LaneLook::Cancelled, LaneLook::Running, LaneLook::Ready, LaneLook::Empty, LaneLook::Waiting];
        v.sort();
        assert_eq!(v, vec![LaneLook::Ready, LaneLook::Waiting, LaneLook::Running, LaneLook::Empty, LaneLook::Cancelled]);
        assert_eq!(mmss(107), "1:47");
        assert_eq!(mmss(3852), "1:04:12");
        assert_eq!(approval_chip_spans(10, false), vec![(10, 21), (23, 34), (36, 48)]);
    }
}
