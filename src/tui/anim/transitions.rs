//! Transitions: the lane lifecycle, the decrypt reveal, the "+N findings" banner, the animated list
//! and the bento entrance. Widgets draw the final row first; these only post-process it. Effects
//! run through tachyonfx, built afresh each frame from the effect's whole age, so a transition is a
//! pure function of (row, t) and `Fx` stays `Send`.
use super::ambient::sheen_pass;
use super::boot::glitch;
use super::canvas::{js_round, Canvas};
use super::noise::{clamp01, hash2};
use super::palette::{FxPalette, Ink};
use super::particles::{sparks, Sparks};
use crate::tui::theme::{mix_rgb, to_rgb, Token};
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};
use tachyonfx::{fx as tfx, ColorSpace, Effect, Interpolation, Motion, SimpleRng};

pub const START_MS: f32 = 300.0;
pub const FINISH_MS: f32 = 500.0;
pub const FINISH_FLOAT_MS: f32 = 450.0;
pub const FAIL_MS: f32 = 600.0;
pub const FAIL_GLITCH_MS: f32 = 250.0;
pub const FAIL_TYPE_MS: f32 = 22.0;
pub const READY_MS: f32 = 300.0;
pub const CANCEL_MS: f32 = 400.0;
pub const DECRYPT_STEP_MS: f32 = 12.0;
pub const BATCH_SWEEP_MS: f32 = 300.0;
pub const BATCH_HOLD_MS: f32 = 3000.0;
pub const LIST_ROW_MS: f32 = 280.0;
pub const LIST_STAGGER_MS: f32 = 120.0;

/// Run a tachyonfx effect `age` ms into its life over `area`. tachyonfx mixes in RGB; the
/// theme's final pass maps those colours to the tier.
pub fn run_tachyon(effect: Effect, age: f32, buf: &mut Buffer, area: Rect, seed: u32) {
    let area = area.intersection(buf.area);
    if area.is_empty() {
        return;
    }
    let mut e = effect.with_area(area).with_color_space(ColorSpace::Rgb).with_rng(SimpleRng::new(seed));
    e.process(tachyonfx::Duration::from_millis(age.max(0.0) as u32), buf, area);
}

/// The ground of a row: the bg of its last cell (the pane fill), or `void-raised`.
fn row_ground(buf: &Buffer, row: Rect, pal: &FxPalette) -> Color {
    buf.cell((row.right().saturating_sub(1), row.y))
        .map(|c| c.bg)
        .filter(|c| *c != Color::Reset)
        .unwrap_or_else(|| pal.color(Ink::Tok(Token::VoidRaised)))
}

/// Lane start (300 ms): `sweep_in` from the left with an `ember-hot` `▌` edge; the spinner
/// (the cell after the gutter) is born through ` ░▒▓█`, 60 ms each.
pub fn lane_start(buf: &mut Buffer, row: Rect, t: f32, pal: &FxPalette, seed: u32) {
    if t >= START_MS || row.is_empty() {
        return;
    }
    let ground = row_ground(buf, row, pal);
    let grad = 2u16;
    run_tachyon(tfx::sweep_in(Motion::LeftToRight, grad, 0, ground, (START_MS as u32, Interpolation::Linear)), t, buf, row, seed);
    let mut c = Canvas::new(buf, row, pal);
    let alpha = t / START_MS;
    let edge = row.x as i32 - grad as i32 + js_round((row.width + grad) as f32 * alpha);
    for y in row.top()..row.bottom() {
        c.put(edge.max(row.x as i32), y as i32, '▌', pal.tok(Token::EmberHot));
        const BORN: [char; 5] = [' ', '░', '▒', '▓', '█'];
        let g = BORN[((t / 60.0).floor() as usize).min(4)];
        c.put(row.x as i32 + 1, y as i32, g, pal.tok(Token::Ember));
    }
}

/// The `+N` at the start of a note cell, if any.
pub fn plus_n(buf: &Buffer, note: Rect) -> Option<String> {
    let s: String = (note.left()..note.right()).filter_map(|x| buf.cell((x, note.y))).map(|c| c.symbol().to_string()).collect();
    let tok = s.split_whitespace().find(|w| w.starts_with('+'))?;
    Some(tok.to_string())
}

/// Lane finish with findings (500 ms): one `ember-hot` frame fading back (`fade_from_fg`), one
/// sheen pass across the row, `+N` floating one row up for 450 ms, and a small spark burst.
pub fn lane_finish(buf: &mut Buffer, row: Rect, note: Rect, t: f32, pal: &FxPalette, seed: u32, clip: Rect) {
    if t >= FINISH_MS.max(FINISH_FLOAT_MS) + 300.0 || row.is_empty() {
        return;
    }
    let float = plus_n(buf, note);
    if t < FINISH_MS {
        let hot = pal.color(pal.tok(Token::EmberHot));
        run_tachyon(tfx::fade_from_fg(hot, (FINISH_MS as u32, Interpolation::QuadOut)), t, buf, row, seed);
        let mut c = Canvas::new(buf, row, pal);
        sheen_pass(&mut c, (t / FINISH_MS) * (row.width as f32 + 10.0) - 5.0, 3.0, Token::Beskar5, true);
    }
    let mut c = Canvas::new(buf, clip, pal);
    if let Some(n) = float {
        if t < FINISH_FLOAT_MS && row.y > clip.y {
            let ink = pal.tok(if t < 300.0 { Token::SignalHi } else { Token::SignalDeep });
            c.text(note.x as i32, row.y as i32 - 1, &n, Some(ink), None, Modifier::BOLD);
        }
    }
    let o = Sparks { n: 16, burst: true, point: Some((1.5, 2.5)), spread: 30.0, lift: 18.0, min_lift: 6.0, g: 40.0, life: 700.0, ..Sparks::default() };
    sparks(&mut c, row.x as i32, row.y as i32 - 2, row.width.min(14) as i32, 3, t, &o);
}

/// Lane fail (600 ms): 0–250 ms a glitch on 28% of the row's cells (`▚▞░▒▓█▙▟` in `alarm`,
/// re-rolled every 50 ms); 250–600 ms the reason in `note` types in at 22 ms per character.
pub fn lane_fail(buf: &mut Buffer, row: Rect, note: Rect, t: f32, pal: &FxPalette) {
    if t >= FAIL_MS || row.is_empty() {
        return;
    }
    if t < FAIL_GLITCH_MS {
        let mut c = Canvas::new(buf, row, pal);
        glitch(&mut c, (row.x as i32, row.y as i32, row.width as i32, row.height as i32), t, 0.28, 7);
        return;
    }
    let n = ((t - FAIL_GLITCH_MS) / FAIL_TYPE_MS).floor() as i32;
    let mut c = Canvas::new(buf, note, pal);
    for x in note.x as i32 + n..note.right() as i32 {
        c.set(x, note.y as i32, Some(' '), None, None, Some(Modifier::empty()));
    }
}

/// Lane ready (300 ms): the READY chip in `note` slides in from the right (`slide_in`). The
/// beacon that follows is a material (`ambient::beacon`), drawn by the row itself.
pub fn lane_ready(buf: &mut Buffer, row: Rect, note: Rect, t: f32, pal: &FxPalette, seed: u32) {
    if t >= READY_MS || note.is_empty() {
        return;
    }
    let ground = row_ground(buf, row, pal);
    run_tachyon(tfx::slide_in(Motion::RightToLeft, 3, 0, ground, (READY_MS as u32, Interpolation::QuadOut)), t, buf, note, seed);
}

/// Lane cancel (400 ms): `explode` with low force, kept inside the row; the label fades to
/// `beskar-2`. The struck-through dim label that follows is the row's own.
pub fn lane_cancel(buf: &mut Buffer, row: Rect, t: f32, pal: &FxPalette, seed: u32) {
    let row = row.intersection(buf.area);
    if t >= CANCEL_MS || row.is_empty() {
        return;
    }
    let ground = row_ground(buf, row, pal);
    // explode throws glyphs a little outside its area: keep the neighbours as they were
    let band = Rect::new(buf.area.x, row.y.saturating_sub(4), buf.area.width, row.height + 8).intersection(buf.area);
    let saved: Vec<Cell> = (band.top()..band.bottom()).flat_map(|y| (band.left()..band.right()).map(move |x| (x, y))).map(|p| buf[p].clone()).collect();
    run_tachyon(tfx::explode(3.0, 1.5, (CANCEL_MS as u32, Interpolation::QuadOut)), t, buf, row, seed);
    for (i, (x, y)) in (band.top()..band.bottom()).flat_map(|y| (band.left()..band.right()).map(move |x| (x, y))).enumerate() {
        let inside = row.contains(ratatui::layout::Position::new(x, y));
        let cell = buf.cell_mut((x, y)).expect("inside the band");
        if !inside {
            *cell = saved[i].clone();
            continue;
        }
        // explode leaves black cells behind: give them their ground back so fades have an endpoint
        if cell.bg == Color::Black && saved[i].bg != Color::Black {
            cell.bg = if saved[i].bg == Color::Reset { ground } else { saved[i].bg };
        }
        if cell.fg == Color::Black && cell.symbol() == " " {
            cell.fg = cell.bg;
        }
    }
    let mut c = Canvas::new(buf, row, pal);
    let ink = pal.mix(Token::Text, Token::Beskar2, clamp01(t / CANCEL_MS));
    for y in row.top()..row.bottom() {
        for x in row.left()..row.right() {
            if c.ch(x as i32, y as i32) != ' ' {
                c.set(x as i32, y as i32, None, Some(ink), None, None);
            }
        }
    }
}

/// Lock time of character `i` in a decrypt reveal: 12 ms per character plus jitter ≤ 40 ms.
pub fn decrypt_lock(i: usize, seed: i64) -> f32 {
    i as f32 * DECRYPT_STEP_MS + (hash2(i as i64, 3, seed) * 40.0).floor()
}

/// How long a decrypt over `w` cells runs.
pub fn decrypt_ms(w: u16) -> f32 {
    w as f32 * DECRYPT_STEP_MS + 40.0 + 60.0
}

/// Decrypt reveal: before its lock time a character shows a random hex glyph (re-rolled every
/// 40 ms) in `beskar-3`; at lock, one 60 ms `ember-hot` bold frame; then its own style.
pub fn decrypt(buf: &mut Buffer, area: Rect, t: f32, pal: &FxPalette, seed: i64) {
    const SCRAMBLE: [char; 23] = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f', '#', '%', '&', '*', '+', '=', '?'];
    let mut c = Canvas::new(buf, area, pal);
    for y in area.top()..area.bottom() {
        let row_seed = seed + (y - area.y) as i64 * 17;
        for x in area.left()..area.right() {
            let (xi, yi) = (x as i32, y as i32);
            if c.ch(xi, yi) == ' ' {
                continue;
            }
            let i = (x - area.x) as usize;
            let lock = decrypt_lock(i, row_seed);
            if t >= lock + 60.0 {
                continue;
            }
            if t >= lock {
                c.set(xi, yi, None, Some(pal.tok(Token::EmberHot)), None, Some(Modifier::BOLD));
            } else if t >= 0.0 {
                let g = SCRAMBLE[((hash2(i as i64, (t / 40.0).floor() as i64, 9) * 23.0).floor() as usize).min(22)];
                c.set(xi, yi, Some(g), Some(pal.tok(Token::Beskar3)), None, Some(Modifier::empty()));
            } else {
                c.set(xi, yi, Some(' '), None, None, Some(Modifier::empty()));
            }
        }
    }
}

/// The batched reveal banner: a row sweeping in from the left in 300 ms on `ember-deep`-tinted
/// ground with `+N findings` (`ember-hot`, bold); the row's own text (the lane names, drawn by
/// the view from column 14) shows once the sweep passes. Held for 3 s. Calm: at once.
pub fn batch_banner(buf: &mut Buffer, row: Rect, count: u32, t: f32, pal: &FxPalette) {
    let mut c = Canvas::new(buf, row, pal);
    let (x0, y, w) = (row.x as i32, row.y as i32, row.width as i32);
    let sw = if pal.calm() { 1.0 } else { clamp01(t / BATCH_SWEEP_MS) };
    let bw = js_round(w as f32 * sw);
    let ground = if pal.rich() { pal.mix(Token::VoidRaised, Token::EmberDeep, 0.6) } else { Ink::Tok(Token::VoidSelect) };
    for x in 0..w {
        if x < bw {
            c.set(x0 + x, y, None, None, Some(ground), None);
        } else {
            c.set(x0 + x, y, Some(' '), None, None, Some(Modifier::empty()));
        }
    }
    if sw >= 1.0 {
        let label = format!("+{count} findings");
        c.fill((x0 + 1, y, label.chars().count() as i32 + 1, 1), ' ', None, Some(ground));
        c.text(x0 + 1, y, &label, Some(pal.tok(Token::EmberHot)), Some(ground), Modifier::BOLD);
    } else {
        c.put(x0 + bw, y, '▌', pal.tok(Token::EmberHot));
    }
}

/// Copy a row of cells.
fn grab(buf: &Buffer, x: u16, y: u16, w: u16) -> Vec<Cell> {
    (x..x + w).map(|xx| buf.cell((xx, y)).cloned().unwrap_or_default()).collect()
}

fn ease_out_cubic(p: f32) -> f32 {
    1.0 - (1.0 - clamp01(p)).powi(3)
}

/// Animated list, first fill: rows slide in from the right with a cubic ease-out, 280 ms per
/// row, 120 ms stagger.
pub fn list_entrance(buf: &mut Buffer, area: Rect, t: f32) {
    let area = area.intersection(buf.area);
    for (i, y) in (area.top()..area.bottom()).enumerate() {
        let start = i as f32 * LIST_STAGGER_MS;
        let p = clamp01((t - start) / LIST_ROW_MS);
        if p >= 1.0 {
            continue;
        }
        let row = grab(buf, area.x, y, area.width);
        let ground = row.last().map(|c| c.bg).unwrap_or(Color::Reset);
        let shift = js_round((1.0 - ease_out_cubic(p)) * (area.width as f32 - 1.0)).max(0) as u16;
        for x in 0..area.width {
            let dst = buf.cell_mut((area.x + x, y)).expect("inside");
            if p <= 0.0 || x < shift {
                dst.set_char(' ');
                dst.bg = ground;
                dst.modifier = Modifier::empty();
            } else {
                *dst = row[(x - shift) as usize].clone();
            }
        }
    }
}

/// How long a list entrance over `rows` rows runs.
pub fn list_ms(rows: u16) -> f32 {
    rows.saturating_sub(1) as f32 * LIST_STAGGER_MS + LIST_ROW_MS
}

/// Animated list, re-sort: each moved row glides from its old row to its new one in 280 ms.
/// `moves` are (from, to) row offsets inside `area`.
pub fn list_reorder(buf: &mut Buffer, area: Rect, moves: &[(u16, u16)], t: f32) {
    let area = area.intersection(buf.area);
    let p = ease_out_cubic(t / LIST_ROW_MS);
    if p >= 1.0 {
        return;
    }
    let rows: Vec<Vec<Cell>> = (area.top()..area.bottom()).map(|y| grab(buf, area.x, y, area.width)).collect();
    for &(from, to) in moves {
        if to as usize >= rows.len() || from >= area.height {
            continue;
        }
        let at = js_round(from as f32 + (to as f32 - from as f32) * p).clamp(0, area.height as i32 - 1) as u16;
        for (x, cell) in rows[to as usize].iter().enumerate() {
            if let Some(dst) = buf.cell_mut((area.x + x as u16, area.y + at)) {
                *dst = cell.clone();
            }
        }
    }
}

/// Bento entrance: each card reveals top to bottom out of the ground in 280 ms, 120 ms apart.
pub fn bento_entrance(buf: &mut Buffer, cards: &[Rect], t: f32, pal: &FxPalette) {
    for (k, card) in cards.iter().enumerate() {
        let card = card.intersection(buf.area);
        let p = ease_out_cubic((t - k as f32 * LIST_STAGGER_MS) / LIST_ROW_MS);
        if p >= 1.0 || card.is_empty() {
            continue;
        }
        let shown = (p * card.height as f32).ceil() as u16;
        let ground = pal.color(pal.tok(Token::Void));
        for y in card.top()..card.bottom() {
            for x in card.left()..card.right() {
                let cell = buf.cell_mut((x, y)).expect("inside");
                if y - card.y >= shown {
                    cell.set_char(' ');
                    cell.bg = ground;
                    cell.modifier = Modifier::empty();
                } else if pal.rich() {
                    if let Some(fg) = to_rgb(cell.fg) {
                        cell.fg = pal.color(Ink::rgb(mix_rgb(fg, pal.src(Token::Void), pal.q(1.0 - p))));
                    }
                }
            }
        }
    }
}

/// How long a bento entrance of `n` cards runs.
pub fn bento_ms(n: usize) -> f32 {
    n.saturating_sub(1) as f32 * LIST_STAGGER_MS + LIST_ROW_MS
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::style::Style;

    fn row_buf() -> (Buffer, Rect, Rect) {
        let area = Rect::new(0, 0, 60, 3);
        let mut buf = Buffer::empty(area);
        let pal = FxPalette::default();
        let ground = pal.color(Ink::Tok(Token::VoidRaised));
        for x in 0..60 {
            for y in 0..3 {
                buf[(x, y)].bg = ground;
            }
        }
        buf.set_string(0, 1, " ✓ smb-list-fallback  IRONCLAD     0:02 +4 shares", Style::default().fg(pal.color(Ink::Tok(Token::Text))));
        (buf, Rect::new(0, 1, 60, 1), Rect::new(40, 1, 20, 1))
    }

    fn line(buf: &Buffer, y: u16) -> String {
        (0..buf.area.width).map(|x| buf[(x, y)].symbol().to_string()).collect()
    }

    #[test]
    fn start_sweeps_in_from_the_left() {
        let pal = FxPalette::default();
        let (mut buf, row, _) = row_buf();
        let orig = line(&buf, 1);
        lane_start(&mut buf, row, 150.0, &pal, 1);
        let l = line(&buf, 1);
        assert!(l.contains('▌'), "{l}");
        let edge = l.chars().position(|c| c == '▌').unwrap();
        assert!((25..=35).contains(&edge), "the edge is half way at 150 ms: {edge}");
        let (mut done, row, _) = row_buf();
        lane_start(&mut done, row, 300.0, &pal, 1);
        assert_eq!(line(&done, 1), orig, "nothing left after 300 ms");
    }

    #[test]
    fn finish_floats_plus_n_and_flashes() {
        let pal = FxPalette::default();
        let (mut buf, row, note) = row_buf();
        let fg0 = buf[(5, 1)].fg;
        let all = buf.area;
        lane_finish(&mut buf, row, note, 10.0, &pal, 1, all);
        assert_ne!(buf[(5, 1)].fg, fg0, "the hot frame");
        assert!(line(&buf, 0).contains("+4"), "{}", line(&buf, 0));
        let (mut late, row, note) = row_buf();
        let all = late.area;
        lane_finish(&mut late, row, note, 460.0, &pal, 1, all);
        assert!(!line(&late, 0).contains("+4"));
    }

    #[test]
    fn fail_glitches_then_types_the_reason() {
        let pal = FxPalette::default();
        let (mut buf, row, note) = row_buf();
        lane_fail(&mut buf, row, note, 100.0, &pal);
        assert!(line(&buf, 1).chars().any(|c| "▚▞░▒▓█▙▟".contains(c)));
        let (mut buf, row, note) = row_buf();
        lane_fail(&mut buf, row, note, 250.0 + 22.0 * 3.0, &pal);
        let l = line(&buf, 1);
        assert!(l.contains("+4 ") && !l.contains("shares"), "three characters typed: {l}");
    }

    #[test]
    fn ready_slides_the_chip_in() {
        let pal = FxPalette::default();
        let (mut buf, row, note) = row_buf();
        let orig = line(&buf, 1);
        lane_ready(&mut buf, row, note, 100.0, &pal, 1);
        assert_ne!(line(&buf, 1), orig);
        let (mut buf, row, note) = row_buf();
        lane_ready(&mut buf, row, note, 300.0, &pal, 1);
        assert_eq!(line(&buf, 1), orig);
    }

    #[test]
    fn cancel_scatters_and_leaves_no_black_holes() {
        let pal = FxPalette::default();
        let (mut buf, row, _) = row_buf();
        lane_cancel(&mut buf, row, 200.0, &pal, 1);
        let ground = pal.color(Ink::Tok(Token::VoidRaised));
        assert!((0..60).all(|x| buf[(x, 1)].bg != Color::Black), "grounds restored");
        assert!((0..60).any(|x| buf[(x, 1)].bg == ground));
    }

    #[test]
    fn decrypt_locks_left_to_right() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 20, 1);
        let text = "credential svc_back";
        let fresh = || {
            let mut b = Buffer::empty(area);
            b.set_string(0, 0, text, Style::default());
            b
        };
        let mut b = fresh();
        decrypt(&mut b, area, 0.0, &pal, 3);
        assert_ne!(line(&b, 0).trim_end(), text, "scrambled at 0 ms");
        let mut b = fresh();
        decrypt(&mut b, area, 100.0, &pal, 3);
        assert!(line(&b, 0).starts_with("cred"), "first characters locked: {}", line(&b, 0));
        let mut b = fresh();
        decrypt(&mut b, area, decrypt_ms(20), &pal, 3);
        assert_eq!(line(&b, 0).trim_end(), text);
        assert!(decrypt_lock(5, 1) >= 60.0 && decrypt_lock(5, 1) < 100.0);
    }

    #[test]
    fn batch_banner_sweeps_then_holds() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 50, 1);
        let mut b = Buffer::empty(area);
        b.set_string(15, 0, "smb-spider · loot-metadata", Style::default());
        batch_banner(&mut b, area, 7, 150.0, &pal);
        assert!(line(&b, 0).contains('▌'));
        assert!(!line(&b, 0).contains("loot-metadata"));
        let mut b = Buffer::empty(area);
        b.set_string(15, 0, "smb-spider · loot-metadata", Style::default());
        batch_banner(&mut b, area, 7, 400.0, &pal);
        let l = line(&b, 0);
        assert!(l.contains("+7 findings") && l.contains("loot-metadata"), "{l}");
    }

    #[test]
    fn list_rows_slide_in_staggered() {
        let area = Rect::new(0, 0, 20, 3);
        let mut b = Buffer::empty(area);
        for y in 0..3 {
            b.set_string(0, y, "row-row-row", Style::default());
        }
        list_entrance(&mut b, area, 200.0);
        assert!(line(&b, 0).starts_with("row-row-row"), "row 0 nearly in");
        assert!(line(&b, 2).trim().is_empty(), "row 2 not started");
        assert_eq!(list_ms(3), 520.0);
    }

    #[test]
    fn reorder_glides_rows() {
        let area = Rect::new(0, 0, 10, 4);
        let mut b = Buffer::empty(area);
        b.set_string(0, 3, "moved", Style::default());
        list_reorder(&mut b, area, &[(0, 3)], 20.0);
        assert!(line(&b, 0).starts_with("moved") || line(&b, 1).starts_with("moved"));
    }
}
