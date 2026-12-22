//! The marquee cell: text wider than its cell glides inside it, ping-pong, clipped strictly to the
//! cell. Calm and reduced motion show `cell_width - 1` characters and `...`. Values that change
//! (times, counters, progress) are never passed here.
use super::canvas::{cells, Canvas};
use super::paint::{hash, Paint};
use ratatui::style::Style;

pub const REST_MS: f64 = 1500.0;
pub const REST_FOCUS_MS: f64 = 600.0;
pub const SPEED: f64 = 9.0;
pub const SPEED_FOCUS: f64 = 16.0;

/// The glide offset, in cells, at time `t` for a text `over` cells wider than its cell.
pub fn offset(over: usize, t: u64, phase: u32, focus: bool) -> usize {
    if over == 0 {
        return 0;
    }
    let over_f = over as f64;
    let rest = if focus { REST_FOCUS_MS } else { REST_MS };
    let glide = over_f / if focus { SPEED_FOCUS } else { SPEED } * 1000.0;
    let period = 2.0 * (rest + glide);
    let ph = (phase as f64) % period.round().max(1.0);
    let u = (t as f64 + ph) % period;
    let off = if u < rest {
        0.0
    } else if u < rest + glide {
        over_f * (u - rest) / glide
    } else if u < 2.0 * rest + glide {
        over_f
    } else {
        over_f * (1.0 - (u - 2.0 * rest - glide) / glide)
    };
    (off.round().clamp(0.0, over_f)) as usize
}

/// What a marquee cell shows at `t` (pure; padded to `w`).
pub fn visible(text: &str, w: usize, t: u64, calm: bool, key: &str, focus: bool) -> String {
    let cs = cells(text);
    if w == 0 {
        return String::new();
    }
    if cs.len() <= w {
        let mut s: String = cs.iter().collect();
        s.extend(std::iter::repeat_n(' ', w - cs.len()));
        return s;
    }
    if calm {
        let mut s: String = cs[..w - 1].iter().collect();
        s.push('…');
        return s;
    }
    let off = offset(cs.len() - w, t, hash(key), focus);
    cs[off..off + w].iter().collect()
}

/// Draw a marquee cell at `x,y`, `w` cells wide. `focus`: a focused or hovered row glides faster.
/// The key is the cell's content plus its row and column, so a screen never moves in step.
#[allow(clippy::too_many_arguments)]
pub fn draw(cv: &mut Canvas, p: &Paint, x: i32, y: i32, w: i32, text: &str, st: Style, focus: bool) {
    if w <= 0 {
        return;
    }
    let key = format!("{}|{}|{}", text, y, x);
    let s = visible(text, w as usize, p.t, p.calm(), &key, focus);
    cv.text_w(x, y, w, &s, st);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fits_means_no_motion() {
        assert_eq!(visible("abc", 5, 123_456, false, "k", false), "abc  ");
    }

    #[test]
    fn ping_pong_rests_at_both_ends() {
        // over = 9 cells at 9 cells/s: glide 1000 ms, rest 1500 ms, period 5000 ms
        let p = 5000 - (hash("k") as u64 % 5000);
        let at = |t: u64| offset(9, t + p, hash("k"), false);
        assert_eq!(at(0), 0);
        assert_eq!(at(1400), 0);
        assert_eq!(at(2000), 5); // halfway out
        assert_eq!(at(2600), 9); // resting on the end
        assert_eq!(at(3900), 9);
        assert_eq!(at(4500), 5); // halfway back (4.5 rounds up)
        assert_eq!(at(5000), 0);
    }

    #[test]
    fn calm_shows_an_ellipsis_and_never_moves() {
        let a = visible("//IRONCLAD/Public/IT/deploy.ps1", 10, 0, true, "k", false);
        let b = visible("//IRONCLAD/Public/IT/deploy.ps1", 10, 99_999, true, "k", false);
        assert_eq!(a, "//IRONCLA…");
        assert_eq!(a, b);
    }

    #[test]
    fn the_window_is_always_exactly_the_cell() {
        for t in (0..20_000).step_by(37) {
            let s = visible("credential svc_backup : S3cr… (12) → hand to wbird", 17, t, false, "x", t % 2 == 0);
            assert_eq!(s.chars().count(), 17);
        }
    }
}
