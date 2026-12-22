//! Layout A's chrome: the header band, the compact header, lane counts, the forge rail and the
//! status line.
use super::canvas::{width, Area, Canvas};
use super::controls::chip;
use super::logo;
use super::paint::{noise2, Paint};
use super::rows::{mmss, LaneLook};
use super::spinner::{self, SpinKind};
use crate::lane::model::Mode;
use crate::tui::theme::Token;
use ratatui::style::Modifier;
use strum::IntoEnumIterator;

/// What the header shows.
#[derive(Clone, Debug, PartialEq)]
pub struct HeaderData<'a> {
    pub target: &'a str,
    /// e.g. the NetBIOS name, `· IRONCLAD`
    pub host: Option<&'a str>,
    pub mode: Option<Mode>,
    pub scope: &'a str,
    pub elapsed: u64,
    pub found: usize,
    pub bounties: usize,
    /// lanes per `LaneLook`
    pub counts: [usize; 8],
}

/// The mode chip: ` LOUD ` on `ember`, ` STEALTH ` on `ion`.
pub fn mode_chip(cv: &mut Canvas, p: &Paint, x: i32, y: i32, mode: Option<Mode>) -> i32 {
    match mode {
        Some(Mode::Loud) => chip(cv, p, x, y, "LOUD", Token::Ember),
        Some(Mode::Stealth) => chip(cv, p, x, y, "STEALTH", Token::Ion),
        None => cv.text(x, y, " — ", p.fg(Token::TextDim)),
    }
}

/// `mm:ss` with hours when needed (header elapsed).
pub fn hhmmss(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs / 60) % 60, secs % 60);
    if h > 0 {
        format!("{}:{:02}:{:02}", h, m, s)
    } else {
        format!("{:02}:{:02}", m, s)
    }
}

/// The header band, rows 0–2: the header logotype at 2,0 and the info block from x = 48.
pub fn header_band(cv: &mut Canvas, p: &Paint, w: i32, d: &HeaderData) {
    logo::header(cv, p, 2, 0);
    let x = 48;
    let mx = 92;
    cv.text(x, 0, "TARGET", p.fg(Token::Beskar4));
    let after = cv.text_w(x + 8, 0, mx - x - 9, d.target, p.bold(Token::SignalHi));
    if let Some(h) = d.host {
        cv.text_w(after + 1, 0, mx - after - 2, &format!("· {}", h), p.fg(Token::TextDim));
    }
    cv.text(mx, 0, "MODE", p.fg(Token::Beskar4));
    mode_chip(cv, p, mx + 6, 0, d.mode);
    cv.rtext(w - 3, 0, &hhmmss(d.elapsed), p.bold(Token::Text));
    cv.text(x, 1, "SCOPE", p.fg(Token::Beskar4));
    cv.text_w(x + 8, 1, mx - x - 9, d.scope, p.fg(Token::TextDim));
    cv.text(mx, 1, "FOUND", p.fg(Token::Beskar4));
    let n = d.found.to_string();
    let end = cv.text(mx + 6, 1, &n, p.bold(Token::SignalHi));
    if d.bounties > 0 {
        let s = format!("◆ {} bount{}", d.bounties, if d.bounties == 1 { "y" } else { "ies" });
        cv.text_w((mx + 10).max(end + 1), 1, w - 2 - (mx + 10).max(end + 1), &s, p.bold(Token::Gold));
    }
    counts(cv, p, x, 2, w - x - 2, &d.counts);
}

/// One count item: glyph (the running one is a live drill spinner), count bold, word.
fn count_glyph(p: &Paint, look: LaneLook) -> (char, Token) {
    match look {
        LaneLook::Running => (spinner::glyph(SpinKind::Probe, p.glyphs, p.t, 0, p.calm()), Token::Ember),
        LaneLook::Waiting => ('?', Token::Ion),
        l => l.glyph(),
    }
}

/// Lane counts: glyph, count (bold) and word for each state, three cells apart; items that do not
/// fit are dropped from the right.
pub fn counts(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, counts: &[usize; 8]) {
    let order = [LaneLook::Running, LaneLook::Ready, LaneLook::Waiting, LaneLook::Failed, LaneLook::Done, LaneLook::Empty, LaneLook::Queued, LaneLook::Cancelled];
    let mut cx = x;
    for look in order {
        let n = counts[look.index()];
        let word = look.word();
        let s = format!("{} {}", n, word);
        if cx + width(&s) + 3 > x + w {
            break;
        }
        let (g, t) = count_glyph(p, look);
        cv.set(cx, y, g, if look == LaneLook::Ready { p.bold(t) } else { p.fg(t) });
        let c = cv.text(cx + 2, y, &n.to_string(), p.bold(if look == LaneLook::Ready { Token::Gold } else { Token::Text }));
        cx = cv.text(c + 1, y, word, p.fg(Token::TextDim)) + 3;
    }
}

/// The 80×24 header row: bar logotype at 1, target at 12, mode chip at 28, counts from 36
/// (glyph + number), elapsed right.
pub fn header_compact(cv: &mut Canvas, p: &Paint, w: i32, d: &HeaderData) {
    logo::bar(cv, p, 1, 0);
    cv.text_w(12, 0, 15, d.target, p.bold(Token::Text));
    mode_chip(cv, p, 28, 0, d.mode);
    let el = hhmmss(d.elapsed);
    let limit = w - 2 - width(&el) - 1;
    let mut cx = 36;
    for look in [LaneLook::Running, LaneLook::Ready, LaneLook::Waiting, LaneLook::Failed, LaneLook::Done] {
        let n = d.counts[look.index()].to_string();
        if cx + 1 + width(&n) > limit {
            break;
        }
        let (g, t) = count_glyph(p, look);
        cv.set(cx, 0, g, p.fg(t));
        cx = cv.text(cx + 1, 0, &n, p.bold(if look == LaneLook::Ready { Token::Gold } else { Token::Text })) + 2;
    }
    cv.rtext(w - 2, 0, &el, p.bold(Token::Text));
}

/// The forge rail: one row of ember bed, bottom half `▄` along `ember-deep`, `ember`, `ember-hot`
/// from two noise octaves, with a rare top-half spark; a plain `─` in `beskar-2` in calm and with
/// no colour.
pub fn forge_rail(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32) {
    if p.calm() {
        cv.hline(x, y, w, '─', p.fg(Token::Beskar2));
        return;
    }
    let t = p.t as f32;
    let fire = [Token::EmberDeep, Token::Ember, Token::EmberHot];
    for i in 0..w.max(0) {
        let fi = i as f32;
        let a = noise2(fi * 0.18, t / 380.0, 3);
        let b = noise2(fi * 0.31 + 9.0, t / 260.0, 4);
        let bot = (0.18 + a * 0.45 + b * 0.2).clamp(0.0, 1.0);
        let spark = a > 0.82 && b > 0.6;
        let bc = p.ramp_at(&fire, bot, x + i, y);
        let top = spark.then(|| (p.ramp(&fire, 0.55), 1));
        cv.half(x + i, y, top, Some((bc, 2)), false);
    }
}

/// What the status line shows.
#[derive(Clone, Debug, PartialEq)]
pub struct StatusData<'a> {
    pub at: u64,
    pub kind: &'a str,
    pub text: &'a str,
    pub right: &'a str,
}

/// The status line: ground `beskar-1`; time (`beskar-4`) at 2, the event kind at 8 (`handoff`
/// gold bold, others `text-dim`), the text in `signal` at 16, the right label in `text-dim`.
pub fn status_line(cv: &mut Canvas, p: &Paint, y: i32, w: i32, d: &StatusData) {
    let g = Token::Beskar1;
    cv.fill(Area::new(0, y, w, 1), p.bg(g));
    let rx = w - 3 - width(d.right) + 1;
    cv.text(2, y, &mmss(d.at), p.on(Token::Beskar4, g));
    let kst = if d.kind == "handoff" { p.on(Token::Gold, g).add_modifier(Modifier::BOLD) } else { p.on(Token::TextDim, g) };
    cv.text_w(8, y, 7, d.kind, kst);
    cv.text_w(16, y, rx - 16 - 2, d.text, p.on(Token::Signal, g));
    if rx > 20 {
        cv.rtext(w - 3, y, d.right, p.on(Token::TextDim, g));
    }
}

/// Lane counts by look, in `LaneLook` order.
pub fn count_looks<'a>(looks: impl Iterator<Item = &'a LaneLook>) -> [usize; 8] {
    let mut c = [0usize; 8];
    for l in looks {
        c[l.index()] += 1;
    }
    c
}

/// All looks, in sort order.
pub fn all_looks() -> Vec<LaneLook> {
    LaneLook::iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hhmmss_formats() {
        assert_eq!(hhmmss(252), "04:12");
        assert_eq!(hhmmss(3852), "1:04:12");
        assert_eq!(count_looks([LaneLook::Ready, LaneLook::Ready, LaneLook::Queued].iter())[0], 2);
    }
}
