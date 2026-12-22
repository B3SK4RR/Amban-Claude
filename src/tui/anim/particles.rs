//! Particles at braille resolution (2×4 dots per cell): the fire bed, ballistic sparks and embers,
//! quench steam and confetti. Every particle is a pure function of (index, t): position
//! `p = p0 + v·s + ½·g·s²`, colour by life. No state, no frame counter.
use super::canvas::Canvas;
use super::noise::{clamp01, hash2, noise2};
use super::palette::{Ink, EMBER_LIFE};
use crate::tui::theme::Token;
use fastnoise_lite::{FastNoiseLite, NoiseType};

/// At most this many particles per emitter.
pub const MAX_PARTICLES: usize = 256;

/// The fire ramp, from the ground up to white-hot.
pub const FIRE: [Token; 4] = [Token::Void, Token::EmberDeep, Token::Ember, Token::EmberHot];

/// A fire bed `rows` high, two half-rows per cell. `heat` scales it (night shift draws at half
/// heat).
pub fn fire(c: &mut Canvas, x0: i32, y0: i32, w: i32, rows: i32, t: f32, heat: f32) {
    for cy in 0..rows {
        for x in 0..w {
            let mut v = [0.0f32; 2];
            for (h2, slot) in v.iter_mut().enumerate() {
                let py = (cy * 2 + h2 as i32) as f32;
                let depth = (py + 1.0) / (rows * 2) as f32;
                let n = noise2(x as f32 * 0.22, py * 0.5 - t / 140.0, 21) * 0.65 + noise2(x as f32 * 0.5, py * 0.9 - t / 90.0, 22) * 0.35;
                *slot = clamp01((depth * 1.25 - 0.15 + (n - 0.5) * 0.9) * heat);
            }
            let ink = |c: &Canvas, v: f32, py: i32| (v > 0.08).then(|| c.pal.ramp_at(&FIRE, v, x0 + x, py));
            let top = ink(c, v[0], (y0 + cy) * 2);
            let bot = ink(c, v[1], (y0 + cy) * 2 + 1);
            c.cell2(x0 + x, y0 + cy, top, bot);
        }
    }
}

/// How a spark emitter behaves.
#[derive(Clone, Copy, Debug)]
pub struct Sparks {
    pub n: usize,
    pub life: f32,
    pub gap: f32,
    /// all particles start at t = 0 (an event) instead of a steady stream
    pub burst: bool,
    /// emit from one point (cells) instead of along the bottom edge
    pub point: Option<(f32, f32)>,
    /// emission height in dots for a stream (default: the bottom edge)
    pub oy: Option<f32>,
    pub spread: f32,
    pub lift: f32,
    pub min_lift: f32,
    /// gravity in dots/s² (26)
    pub g: f32,
    /// per-particle colour: `None` uses the ember ramp by life
    pub palette: Option<&'static [Token]>,
}

impl Default for Sparks {
    fn default() -> Self {
        Sparks {
            n: 40,
            life: 1400.0,
            gap: 400.0,
            burst: false,
            point: None,
            oy: None,
            spread: 18.0,
            lift: 22.0,
            min_lift: 14.0,
            g: 26.0,
            palette: None,
        }
    }
}

/// Ballistic sparks over a `w`×`h` cell region at (x0, y0).
pub fn sparks(c: &mut Canvas, x0: i32, y0: i32, w: i32, h: i32, t: f32, o: &Sparks) {
    let n = o.n.min(MAX_PARTICLES);
    for i in 0..n {
        let ii = i as i64;
        let period = o.life + o.gap;
        let phase = if o.burst { 0.0 } else { hash2(ii, 1, 5) * period };
        let age = if o.burst { t } else { (t + phase).rem_euclid(period) };
        if age < 0.0 || age > o.life {
            continue;
        }
        let cycle = if o.burst { 0 } else { ((t + phase) / period).floor() as i64 };
        let (sx, sy) = match o.point {
            Some((px, py)) => (px * 2.0, py * 4.0),
            None => (hash2(ii, cycle, 6) * w as f32 * 2.0, o.oy.unwrap_or(h as f32 * 4.0)),
        };
        let vx = (hash2(ii, cycle, 7) - 0.5) * o.spread;
        let vy = -(o.min_lift + hash2(ii, cycle, 8) * o.lift);
        let s = age / 1000.0;
        let px = sx + vx * s;
        let py = sy + vy * s + 0.5 * o.g * s * s;
        if px < 0.0 || py < 0.0 || px >= (w * 2) as f32 || py >= (h * 4) as f32 {
            continue;
        }
        let ink = match o.palette {
            Some(p) => c.pal.tok(p[i % p.len()]),
            None => c.pal.ramp(&EMBER_LIFE, age / o.life),
        };
        c.dot((x0 * 2) as f32 + px, (y0 * 4) as f32 + py, ink);
    }
}

/// How a steam emitter behaves.
#[derive(Clone, Debug)]
pub struct Steam<'s> {
    pub n: usize,
    pub life: f32,
    /// emission points in cells (relative to the region); default: random along the bottom
    pub sources: &'s [(f32, f32)],
}

impl Default for Steam<'_> {
    fn default() -> Self {
        Steam { n: 46, life: 1800.0, sources: &[] }
    }
}

/// Steam rising 10–18 dots/s with an x drift from 1D noise, `beskar-5 → beskar-2` by life.
pub fn steam(c: &mut Canvas, x0: i32, y0: i32, w: i32, h: i32, t: f32, o: &Steam) {
    let mut drift = FastNoiseLite::with_seed(12);
    drift.set_noise_type(Some(NoiseType::OpenSimplex2));
    drift.set_frequency(Some(1.0));
    for i in 0..o.n.min(MAX_PARTICLES) {
        let ii = i as i64;
        let period = o.life + 300.0;
        let phase = hash2(ii, 2, 5) * period;
        let age = (t + phase).rem_euclid(period);
        if age > o.life {
            continue;
        }
        let cycle = ((t + phase) / period).floor() as i64;
        let src = if o.sources.is_empty() { (hash2(ii, cycle, 3) * w as f32, h as f32) } else { o.sources[i % o.sources.len()] };
        let s = age / 1000.0;
        let wobble = drift.get_noise_2d(i as f32 * 3.1 + s * 1.6, 0.5) * 0.5;
        let px = src.0 * 2.0 + wobble * 20.0 * s;
        let py = src.1 * 4.0 - (10.0 + hash2(ii, cycle, 4) * 8.0) * s * 1.6;
        if px < 0.0 || py < 0.0 || px >= (w * 2) as f32 || py >= (h * 4) as f32 {
            continue;
        }
        let ink = c.pal.ramp(&[Token::Beskar5, Token::Beskar4, Token::Beskar3, Token::Beskar2], age / o.life);
        c.dot((x0 * 2) as f32 + px, (y0 * 4) as f32 + py, ink);
    }
}

/// Confetti: 120 braille particles burst from the centre in `signal, signal-hi, ion, ember,
/// gold`. `t` in ms since the burst; 2400 ms life.
pub fn confetti(c: &mut Canvas, x0: i32, y0: i32, w: i32, h: i32, t: f32) {
    const COLS: [Token; 5] = [Token::Signal, Token::SignalHi, Token::Ion, Token::Ember, Token::Gold];
    let o = Sparks {
        n: 120,
        burst: true,
        point: Some((w as f32 / 2.0, h as f32 / 2.0)),
        spread: 120.0,
        lift: 40.0,
        min_lift: 6.0,
        g: 30.0,
        life: 2400.0,
        palette: Some(&COLS),
        ..Sparks::default()
    };
    sparks(c, x0, y0, w, h, t, &o);
}

/// One ember (a rising spark of the screensaver and rail), coloured by life.
pub fn ember_ink(c: &Canvas, k: f32) -> Ink {
    c.pal.ramp(&EMBER_LIFE, k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::anim::palette::FxPalette;
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;

    fn dots(buf: &Buffer) -> usize {
        buf.content().iter().map(|c| super::super::glyphs::braille_dots(c.symbol().chars().next().unwrap_or(' ')) as usize).sum()
    }

    #[test]
    fn a_burst_starts_at_its_point_and_ends() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 40, 10);
        let o = Sparks { n: 30, burst: true, point: Some((20.0, 5.0)), ..Sparks::default() };
        let mut buf = Buffer::empty(area);
        sparks(&mut Canvas::new(&mut buf, area, &pal), 0, 0, 40, 10, 0.0, &o);
        assert_eq!(buf.content().iter().filter(|c| c.symbol() != " ").count(), 1, "all at the point at t=0");
        let mut buf = Buffer::empty(area);
        sparks(&mut Canvas::new(&mut buf, area, &pal), 0, 0, 40, 10, 300.0, &o);
        assert!(dots(&buf) > 10, "spread out by 300 ms");
        let mut buf = Buffer::empty(area);
        sparks(&mut Canvas::new(&mut buf, area, &pal), 0, 0, 40, 10, 1500.0, &o);
        assert_eq!(dots(&buf), 0, "gone after the life");
    }

    #[test]
    fn sparks_are_pure_functions_of_t() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 30, 8);
        let render = |t: f32| {
            let mut buf = Buffer::empty(area);
            sparks(&mut Canvas::new(&mut buf, area, &pal), 0, 0, 30, 8, t, &Sparks::default());
            buf
        };
        assert_eq!(render(777.0), render(777.0));
        assert_ne!(render(777.0), render(810.0));
    }

    #[test]
    fn steam_rises() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 20, 6);
        let mut buf = Buffer::empty(area);
        steam(&mut Canvas::new(&mut buf, area, &pal), 0, 0, 20, 6, 900.0, &Steam::default());
        assert!(dots(&buf) > 5);
    }

    #[test]
    fn fire_is_hotter_at_the_bottom() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 30, 3);
        let mut buf = Buffer::empty(area);
        fire(&mut Canvas::new(&mut buf, area, &pal), 0, 0, 30, 3, 500.0, 1.0);
        let filled = |y: u16| (0..30).filter(|&x| buf[(x, y)].symbol() != " ").count();
        assert!(filled(2) >= filled(0), "{} {}", filled(2), filled(0));
        assert_eq!(filled(2), 30, "the bed's bottom row is all fire");
    }
}
