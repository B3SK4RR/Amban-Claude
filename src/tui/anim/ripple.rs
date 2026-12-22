//! Ripple: a two-buffer height field at 2× vertical resolution, `B2 = (B1[x±1] + B1[y±1])/2 − B2`,
//! damping 0.955, one step every 16 ms, a splash of radius 2 at −5. Text is displaced by at most one
//! cell and lit by the slope. The field is recomputed from t = 0 every frame, so the effect is a pure
//! function of (area, centre, t).
use super::canvas::Canvas;
use super::noise::clamp01;
use crate::tui::caps::ColorTier;
use super::palette::Ink;
use crate::tui::theme::{to_rgb, Token};
use ratatui::buffer::Cell;

pub const STEP_MS: f32 = 16.0;
pub const DAMPING: f32 = 0.955;

/// The height field after `steps` steps, `w`×`2h` values, splash at cell (cx, cy).
pub fn field(w: usize, h: usize, cx: f32, cy: f32, steps: usize) -> Vec<f32> {
    let h2 = h * 2;
    let mut a = vec![0.0f32; w * h2];
    let mut b = vec![0.0f32; w * h2];
    for y in 0..h2 {
        for x in 0..w {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy * 2.0;
            if dx * dx + dy * dy <= 4.0 {
                a[y * w + x] = -5.0;
            }
        }
    }
    if w < 3 || h2 < 3 {
        return a;
    }
    for _ in 0..steps {
        for yy in 1..h2 - 1 {
            for xx in 1..w - 1 {
                let k = yy * w + xx;
                b[k] = ((a[k - 1] + a[k + 1] + a[k - w] + a[k + w]) / 2.0 - b[k]) * DAMPING;
            }
        }
        std::mem::swap(&mut a, &mut b);
    }
    a
}

/// Apply a ripple `t` ms old (of `dur`) over the canvas clip, splashed at (cx, cy) relative
/// to the clip.
pub fn apply(c: &mut Canvas, cx: f32, cy: f32, t: f32, dur: f32) {
    if !(0.0..=dur).contains(&t) {
        return;
    }
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    if w <= 0 || h <= 0 {
        return;
    }
    let (wu, hu) = (w as usize, h as usize);
    let f = field(wu, hu, cx, cy, (t / STEP_MS).floor() as usize);
    let h2 = h * 2;
    let fade = 1.0 - t / dur;
    let at = |x: i32, y: i32| if x < 0 || y < 0 || x >= w || y >= h2 { 0.0 } else { f[(y * w + x) as usize] };
    let snapshot: Vec<Cell> = (0..h).flat_map(|y| (0..w).map(move |x| (x, y))).map(|(x, y)| c.cell(x0 + x, y0 + y).cloned().unwrap_or_default()).collect();
    let tier = c.pal.tier();
    for y in 0..h {
        for x in 0..w {
            let hy = y * 2 + 1;
            let gx = at(x - 1, hy) - at(x + 1, hy);
            let gy = at(x, hy - 1) - at(x, hy + 1);
            let ox = if gx.abs() > 0.9 { gx.signum() as i32 } else { 0 };
            let oy = if gy.abs() > 1.6 { gy.signum() as i32 } else { 0 };
            let src = &snapshot[((y + oy).clamp(0, h - 1) * w + (x + ox).clamp(0, w - 1)) as usize];
            let shade = clamp01((gx - gy) * 0.18 * fade);
            let lit = shade > 0.02 && c.pal.rich();
            let (fg, bg) = if lit {
                let pal = c.pal;
                let fg = to_rgb(src.fg).unwrap_or_else(|| pal.src(Token::Text));
                let bg = to_rgb(src.bg).unwrap_or_else(|| pal.src(Token::Void));
                (pal.color(Ink::rgb(pal.toward(fg, Token::Beskar5, shade))), pal.color(Ink::rgb(pal.toward(bg, Token::IonDeep, shade * 0.9))))
            } else {
                (src.fg, src.bg)
            };
            let sym = src.symbol().to_string();
            let modifier = src.modifier;
            if let Some(cell) = c.cell_mut(x0 + x, y0 + y) {
                cell.set_symbol(&sym);
                if tier != ColorTier::NoColor {
                    cell.fg = fg;
                    cell.bg = bg;
                }
                cell.modifier = modifier;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::anim::palette::FxPalette;
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;

    #[test]
    fn the_splash_spreads_and_damps() {
        let f0 = field(30, 6, 14.0, 1.0, 0);
        assert_eq!(f0[2 * 30 + 14], -5.0, "splash at radius 2");
        let f10 = field(30, 6, 14.0, 1.0, 10);
        let energy = |f: &[f32]| f.iter().map(|v| v * v).sum::<f32>();
        let ring = f10.iter().filter(|v| v.abs() > 0.05).count();
        assert!(ring > f0.iter().filter(|v| v.abs() > 0.05).count(), "the wave front grew");
        assert!(energy(&field(30, 6, 14.0, 1.0, 50)) < energy(&f10), "damped");
    }

    #[test]
    fn ripple_moves_text_by_at_most_one_cell_and_leaves_it_after() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 30, 6);
        let base = {
            let mut b = Buffer::empty(area);
            for y in 0..6 {
                b.set_string(0, y, "the quick brown fox jumps over", ratatui::style::Style::default());
            }
            b
        };
        let mut during = base.clone();
        apply(&mut Canvas::new(&mut during, area, &pal), 14.0, 1.0, 200.0, 900.0);
        assert_ne!(during, base, "the ripple shows at 200 ms");
        let mut after = base.clone();
        apply(&mut Canvas::new(&mut after, area, &pal), 14.0, 1.0, 950.0, 900.0);
        assert_eq!(after, base, "no trace after its duration");
    }
}
