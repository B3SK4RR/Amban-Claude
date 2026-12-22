//! Real-time 3D in cells: the raymarched ingot and the extruded, spinning logotype. Both are pure
//! functions of (camera, t), so they snapshot and test like every other effect. About screen and
//! screensaver only, never in the hunt panes.
use super::canvas::{js_round, Canvas};
use super::glyphs::SHADE;
use super::logo::HEADER;
use super::noise::{clamp01, hash2};
use super::palette::{Ink, STEEL};
use crate::tui::theme::{mix_rgb, Token};
use ratatui::style::Modifier;

type V3 = [f32; 3];

fn add(a: V3, b: V3) -> V3 {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}
fn sub(a: V3, b: V3) -> V3 {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}
fn mul(a: V3, s: f32) -> V3 {
    [a[0] * s, a[1] * s, a[2] * s]
}
fn dot(a: V3, b: V3) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}
fn norm(a: V3) -> V3 {
    let l = dot(a, a).sqrt();
    if l == 0.0 {
        a
    } else {
        mul(a, 1.0 / l)
    }
}
fn cross(a: V3, b: V3) -> V3 {
    [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]
}

/// Largest region the ingot draws into.
pub const MAX_W: u16 = 72;
pub const MAX_H: u16 = 26;
/// Ray march limits.
pub const MAX_STEPS: usize = 72;
pub const STEP_FACTOR: f32 = 0.75;
pub const HIT: f32 = 0.002;
pub const FAR: f32 = 8.0;
pub const FLOOR_Y: f32 = -0.345;
/// The cell aspect: a cell is 1:2.05.
pub const ASPECT: f32 = 2.05;

/// The orbit camera: drag sets yaw and pitch and stops the spin; the wheel sets the distance;
/// Space toggles the spin.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Camera {
    pub yaw: f32,
    pub pitch: f32,
    pub dist: f32,
    pub spin: bool,
}

impl Default for Camera {
    fn default() -> Self {
        Camera { yaw: 0.6, pitch: 0.38, dist: 3.3, spin: true }
    }
}

impl Camera {
    /// Yaw at `t` ms: auto-spinning at `t/2600` rad while spinning and not calm.
    pub fn yaw_at(&self, t: f32, calm: bool) -> f32 {
        if self.spin && !calm {
            self.yaw + t / 2600.0
        } else {
            self.yaw
        }
    }
    /// A drag of (dx, dy) cells: stops the spin, turns yaw, tilts pitch (clamped −0.1…1.3).
    pub fn drag(&mut self, dx: f32, dy: f32) {
        self.spin = false;
        self.yaw += dx * 0.05;
        self.pitch = (self.pitch + dy * 0.05).clamp(-0.1, 1.3);
    }
    /// The wheel: distance clamped 2.4…6.
    pub fn zoom(&mut self, steps: f32) {
        self.dist = (self.dist + steps * 0.3).clamp(2.4, 6.0);
    }
    pub fn toggle_spin(&mut self) {
        self.spin = !self.spin;
    }
}

/// The ingot SDF: a tapered rounded box (`h = 0.34`, `hx = 1.32 − 0.3u`, `hz = 0.6 − 0.16u`,
/// rounding 0.05) with an iq hexagon stamp (R = 0.2) sunk 0.035 into the top face.
pub fn sd_ingot(p: V3) -> f32 {
    let h = 0.34;
    let u = clamp01((p[1] + h) / (2.0 * h));
    let hx = 1.32 - 0.3 * u;
    let hz = 0.6 - 0.16 * u;
    let r = 0.05;
    let qx = p[0].abs() - hx + r;
    let qy = p[1].abs() - h + r;
    let qz = p[2].abs() - hz + r;
    let (ox, oy, oz) = (qx.max(0.0), qy.max(0.0), qz.max(0.0));
    let d = (ox * ox + oy * oy + oz * oz).sqrt() + qx.max(qy.max(qz)).min(0.0) - r;
    // hex stamp: a shallow hexagonal pocket in the top face
    let (mut sx, mut sz) = (p[0].abs(), p[2].abs());
    let (k0, k1, k2, rr) = (-0.866_025_4f32, 0.5f32, 0.577_35f32, 0.2f32);
    let dd = 2.0 * (k0 * sx + k1 * sz).min(0.0);
    sx -= dd * k0;
    sz -= dd * k1;
    let cx = sx.clamp(-k2 * rr, k2 * rr);
    let hd = ((sx - cx) * (sx - cx) + (sz - rr) * (sz - rr)).sqrt() * (sz - rr).signum();
    let depth = (p[1] - h) + 0.035;
    let hexd = hd.max(-depth);
    d.max(-(hexd.max(p[1] - h - 0.2)))
}

fn normal(p: V3) -> V3 {
    let e = HIT;
    norm([
        sd_ingot([p[0] + e, p[1], p[2]]) - sd_ingot([p[0] - e, p[1], p[2]]),
        sd_ingot([p[0], p[1] + e, p[2]]) - sd_ingot([p[0], p[1] - e, p[2]]),
        sd_ingot([p[0], p[1], p[2] + e]) - sd_ingot([p[0], p[1], p[2] - e]),
    ])
}

/// Counters for the cost benchmark.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MarchStats {
    pub rays: u32,
    pub evals: u32,
}

/// Draw the ingot into the canvas clip (at most 72×26) with the camera at `yaw`. `t` drives the
/// rising embers; calm hides them.
pub fn ingot(c: &mut Canvas, cam: &Camera, yaw: f32, t: f32) -> MarchStats {
    let (x0, y0) = (c.x0(), c.y0());
    let w = c.w().min(MAX_W as i32);
    let h = c.h().min(MAX_H as i32);
    let mut stats = MarchStats::default();
    if w <= 0 || h <= 0 {
        return stats;
    }
    let (pitch, dist) = (cam.pitch, cam.dist);
    let eye = [pitch.cos() * yaw.sin() * dist, pitch.sin() * dist, pitch.cos() * yaw.cos() * dist];
    let fwd = norm(mul(eye, -1.0));
    let right = norm(cross(fwd, [0.0, 1.0, 0.0]));
    let up = cross(right, fwd);
    let key = norm(add(add(mul(right, -0.55), mul(up, 0.75)), mul(fwd, -0.45)));
    let rim = norm(add(fwd, mul(up, 0.35)));
    let fill: V3 = [0.0, -1.0, 0.0];
    let fov = 1.0f32;
    let sx0 = fov * (w as f32 / (h as f32 * ASPECT));
    let pal = c.pal;
    let rich = pal.rich();
    let steel = &STEEL[1..];
    for cy in 0..h {
        for cx in 0..w {
            let u = ((cx as f32 + 0.5) / w as f32 * 2.0 - 1.0) * sx0;
            let v = -((cy as f32 + 0.5) / h as f32 * 2.0 - 1.0) * fov;
            let dir = norm(add(add(fwd, mul(right, u * 0.5)), mul(up, v * 0.5)));
            stats.rays += 1;
            let mut tt = 0.0f32;
            let mut hit = false;
            let mut p = eye;
            for _ in 0..MAX_STEPS {
                p = add(eye, mul(dir, tt));
                let d = sd_ingot(p);
                stats.evals += 1;
                if d < HIT {
                    hit = true;
                    break;
                }
                tt += d * STEP_FACTOR;
                if tt > FAR {
                    break;
                }
            }
            let (ax, ay) = (x0 + cx, y0 + cy);
            if hit {
                let n = normal(p);
                stats.evals += 6;
                let vdir = mul(dir, -1.0);
                let diff = dot(n, key).max(0.0);
                let hv = norm(add(key, vdir));
                let spec = dot(n, hv).max(0.0).powi(42);
                let rim_i = (1.0 - dot(n, vdir).max(0.0)).powf(2.5) * clamp01(dot(n, rim) + 0.6);
                let glow = dot(n, fill).max(0.0) + 0.5 * clamp01((0.05 - p[1]) / 0.4) * (1.0 - n[1].abs());
                let lum = clamp01(0.22 + 0.62 * diff + 0.5 * spec);
                let gi = (3 + js_round(lum * (SHADE.len() - 4) as f32) as usize).min(SHADE.len() - 1);
                let ink = if rich {
                    let mut col = pal.ink_rgb(pal.ramp(steel, lum));
                    col = pal.toward(col, Token::Ion, clamp01(rim_i * 0.85));
                    col = pal.toward(col, Token::Ember, clamp01(glow * 0.75));
                    col = pal.toward(col, Token::Beskar5, clamp01(spec * 1.3));
                    Ink::rgb(col)
                } else {
                    Ink::Tok(if spec > 0.45 {
                        Token::Beskar5
                    } else if glow > 0.5 {
                        Token::Ember
                    } else if rim_i > 0.45 {
                        Token::Ion
                    } else if lum > 0.6 {
                        Token::Beskar4
                    } else {
                        Token::Beskar3
                    })
                };
                let m = if spec > 0.5 { Modifier::BOLD } else { Modifier::empty() };
                c.set(ax, ay, Some(SHADE[gi]), Some(ink), None, Some(m));
            } else if dir[1] < -0.02 {
                let tf = (FLOOR_Y - eye[1]) / dir[1];
                if tf > 0.0 && tf < 12.0 {
                    let fp = add(eye, mul(dir, tf));
                    let fade = clamp01(1.0 - tf / 8.0);
                    let sh = (-((fp[0] * fp[0]) / 2.6 + (fp[2] * fp[2]) / 0.55)).exp();
                    let gx = (fp[0] * 2.0 - (fp[0] * 2.0).round()).abs();
                    let gz = (fp[2] * 2.0 - (fp[2] * 2.0).round()).abs();
                    if sh > 0.35 {
                        let ink = if rich {
                            Ink::rgb(mix_rgb(pal.src(Token::EmberDeep), (0, 0, 0), pal.q(0.55 + 0.3 * sh)))
                        } else {
                            Ink::Tok(Token::Beskar1)
                        };
                        c.put(ax, ay, '░', ink);
                    } else if (gx < 0.07 || gz < 0.1) && fade > 0.05 {
                        let ink = pal.ramp_at(&[Token::Beskar1, Token::Beskar2, Token::IonDeep], fade, ax, ay);
                        c.put(ax, ay, if gx < 0.07 && gz < 0.1 { '+' } else { '·' }, ink);
                    }
                }
            }
        }
    }
    if pal.calm() {
        return stats;
    }
    // embers rising around the bar, projected with the same camera; hidden behind the bar
    for i in 0..28i64 {
        let life = 2600.0;
        let age = (t + hash2(i, 1, 4) * life).rem_euclid(life);
        let k = age / life;
        let wp = [(hash2(i, 2, 4) - 0.5) * 3.4 + (k * 6.0 + i as f32).sin() * 0.08, -0.3 + k * 1.8, (hash2(i, 3, 4) - 0.5) * 2.0];
        let rel = sub(wp, eye);
        let zc = dot(rel, fwd);
        if zc < 0.5 {
            continue;
        }
        let su = dot(rel, right) / zc / 0.5;
        let svv = dot(rel, up) / zc / 0.5;
        let px = js_round(((su / sx0) + 1.0) / 2.0 * w as f32 - 0.5);
        let py = js_round(((-svv / fov) + 1.0) / 2.0 * h as f32 - 0.5);
        if px < 0 || py < 0 || px >= w || py >= h {
            continue;
        }
        let cur = c.ch(x0 + px, y0 + py);
        if SHADE.iter().position(|s| *s == cur).is_some_and(|i| i > 2) && zc > dist {
            continue;
        }
        let ink = pal.ramp(&super::palette::EMBER_LIFE, k);
        c.put(x0 + px, y0 + py, if k < 0.3 { '*' } else { '·' }, ink);
    }
    stats
}

#[derive(Clone, Copy, PartialEq)]
enum Face {
    Front,
    Back,
    Left,
    Right,
    Top,
    Bottom,
}

/// The header logotype extruded 2.4 px and spun about Y by `ang` with a 0.18 rad tilt:
/// forward splatting (3×3 per pixel front and back, 13 depth samples per side) into a z-buffer
/// at half-block resolution. Returns the size drawn in cells.
pub fn text3d(c: &mut Canvas, ang: f32) -> (i32, i32) {
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let pw = w.max(0) as usize;
    let ph = (h.max(0) * 2) as usize;
    if pw == 0 || ph == 0 {
        return (0, 0);
    }
    let mut zb = vec![f32::MAX; pw * ph];
    let mut cb: Vec<Option<Face>> = vec![None; pw * ph];
    let bm = HEADER;
    let (depth, dd, f) = (2.4f32, 70.0f32, 70.0f32);
    let (cxp, cyp) = (pw as f32 / 2.0, ph as f32 / 2.0);
    let (ca, sa) = (ang.cos(), ang.sin());
    let tilt = 0.18f32;
    let (ct, st) = (tilt.cos(), tilt.sin());
    let mut splat = |x: f32, y: f32, z: f32, face: Face| {
        let xr = x * ca + z * sa;
        let zr = -x * sa + z * ca;
        let yr = y * ct - zr * st;
        let zr2 = y * st + zr * ct;
        let zz = zr2 + dd;
        let sx = js_round(cxp + f * xr / zz);
        let sy = js_round(cyp + f * yr / zz);
        if sx < 0 || sy < 0 || sx >= pw as i32 || sy >= ph as i32 {
            return;
        }
        let k = sy as usize * pw + sx as usize;
        if zz < zb[k] {
            zb[k] = zz;
            cb[k] = Some(face);
        }
    };
    let (bw, bh) = (bm.w() as f32, bm.h() as f32);
    for py in 0..bm.h() {
        for px in 0..bm.w() {
            if !bm.at(px, py) {
                continue;
            }
            let (fx, fy) = (px as f32 - bw / 2.0, py as f32 - bh / 2.0);
            for sy in 0..3 {
                for sx in 0..3 {
                    let (xx, yy) = (fx + sx as f32 / 3.0, fy + sy as f32 / 3.0);
                    splat(xx, yy, -depth / 2.0, Face::Front);
                    splat(xx, yy, depth / 2.0, Face::Back);
                }
            }
            for (open, e, face) in [(!bm.at(px - 1, py), -0.02f32, Face::Left), (!bm.at(px + 1, py), 1.02, Face::Right)] {
                if open {
                    for dz in 0..=12 {
                        for s2 in 0..3 {
                            splat(fx + e, fy + s2 as f32 / 3.0, -depth / 2.0 + dz as f32 * depth / 12.0, face);
                        }
                    }
                }
            }
            for (open, e, face) in [(!bm.at(px, py - 1), -0.02f32, Face::Top), (!bm.at(px, py + 1), 1.02, Face::Bottom)] {
                if open {
                    for dz in 0..=12 {
                        for s2 in 0..3 {
                            splat(fx + s2 as f32 / 3.0, fy + e, -depth / 2.0 + dz as f32 * depth / 12.0, face);
                        }
                    }
                }
            }
        }
    }
    let pal = c.pal;
    let (light_l, light_r) = (ang.sin().max(0.0), (-ang.sin()).max(0.0));
    let col = |face: Face| -> Ink {
        let v = match face {
            Face::Front => 0.55 + 0.45 * ang.cos().abs(),
            Face::Back => 0.5,
            Face::Left => 0.25 + 0.5 * light_l,
            Face::Right => 0.25 + 0.5 * light_r,
            Face::Top => 0.85,
            Face::Bottom => 0.2,
        };
        if !pal.rich() {
            return Ink::Tok(if v > 0.8 {
                Token::Beskar5
            } else if v > 0.5 {
                Token::Beskar4
            } else if matches!(face, Face::Top | Face::Bottom) {
                Token::Beskar3
            } else {
                Token::Beskar2
            });
        }
        let base = pal.ink_rgb(pal.ramp(&STEEL, v));
        Ink::rgb(match face {
            Face::Left | Face::Right => pal.toward(base, Token::Ion, 0.25),
            Face::Bottom => pal.toward(base, Token::Ember, 0.35),
            _ => base,
        })
    };
    c.half(x0, y0, pw as i32, ph as i32, |x, y| cb[y as usize * pw + x as usize].map(col));
    (pw as i32, ph as i32 / 2)
}

/// The 3D text's angle at `t` ms (`t/1400`); calm shows one static frame at 0.35 rad.
pub fn text3d_angle(t: f32, calm: bool) -> f32 {
    if calm {
        0.35
    } else {
        t / 1400.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::anim::palette::FxPalette;
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;

    #[test]
    fn sdf_is_negative_inside_and_positive_outside() {
        assert!(sd_ingot([0.0, 0.0, 0.0]) < 0.0);
        assert!(sd_ingot([0.0, 2.0, 0.0]) > 0.0);
        assert!(sd_ingot([3.0, 0.0, 0.0]) > 0.0);
        // the hex stamp: the top face centre is pocketed, a point beside the stamp is not
        let top_centre = sd_ingot([0.0, 0.33, 0.0]);
        let top_side = sd_ingot([0.6, 0.33, 0.0]);
        assert!(top_centre > top_side, "{top_centre} {top_side}");
    }

    #[test]
    fn ingot_draws_a_lit_bar_with_ramp_glyphs() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 72, 26);
        let mut buf = Buffer::empty(area);
        let stats = ingot(&mut Canvas::new(&mut buf, area, &pal), &Camera::default(), 0.6, 0.0);
        let hits = buf.content().iter().filter(|c| "-=+*#%@".contains(c.symbol())).count();
        assert!(hits > 200, "{hits} hit cells");
        assert_eq!(stats.rays, 72 * 26);
        assert!(stats.evals <= 72 * 26 * (MAX_STEPS as u32 + 6));
    }

    #[test]
    fn ingot_is_a_pure_function_of_camera_and_t() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 40, 14);
        let draw = |yaw: f32, t: f32| {
            let mut buf = Buffer::empty(area);
            ingot(&mut Canvas::new(&mut buf, area, &pal), &Camera::default(), yaw, t);
            buf
        };
        assert_eq!(draw(0.6, 100.0), draw(0.6, 100.0));
        assert_ne!(draw(0.6, 100.0), draw(1.2, 100.0));
    }

    #[test]
    fn camera_limits() {
        let mut cam = Camera::default();
        cam.drag(0.0, 100.0);
        assert_eq!(cam.pitch, 1.3);
        assert!(!cam.spin);
        cam.zoom(-100.0);
        assert_eq!(cam.dist, 2.4);
        assert_eq!(cam.yaw_at(2600.0, false), cam.yaw);
        cam.toggle_spin();
        assert!((cam.yaw_at(2600.0, false) - cam.yaw - 1.0).abs() < 1e-5);
    }

    #[test]
    fn text3d_draws_the_header_letters() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 60, 8);
        let mut buf = Buffer::empty(area);
        text3d(&mut Canvas::new(&mut buf, area, &pal), 0.0);
        let blocks = buf.content().iter().filter(|c| matches!(c.symbol(), "█" | "▀" | "▄")).count();
        assert!(blocks > 40, "{blocks}");
        let mut side = Buffer::empty(area);
        text3d(&mut Canvas::new(&mut side, area, &pal), 1.2);
        assert_ne!(buf, side, "it turns");
    }
}
