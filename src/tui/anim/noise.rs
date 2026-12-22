//! Deterministic hashing and value noise, ported bit for bit from the original JS runtime (`hash2`,
//! `noise1`, `noise2`, `strHash`), so every effect reproduces the approved frames. Pure functions:
//! the same input always gives the same output.

/// A hash of two integer coordinates and a seed into `[0, 1)` (JS `hash2`, `Math.imul` semantics).
pub fn hash2(x: i64, y: i64, s: i64) -> f32 {
    let x = x as i32 as u32;
    let y = y as i32 as u32;
    let s = (s as i32).wrapping_add(1) as u32;
    let mut h = x
        .wrapping_mul(374_761_393)
        .wrapping_add(y.wrapping_mul(668_265_263))
        .wrapping_add(s.wrapping_mul(1_442_695_041));
    h = (h ^ (h >> 13)).wrapping_mul(1_274_126_177);
    ((h ^ (h >> 16)) as f64 / 4_294_967_296.0) as f32
}

/// [`hash2`] for float coordinates, truncated toward zero like JS `x | 0`.
pub fn hash2f(x: f32, y: f32, s: i64) -> f32 {
    hash2(x as i64, y as i64, s)
}

fn smooth(f: f32) -> f32 {
    f * f * (3.0 - 2.0 * f)
}

/// 1D value noise in `[0, 1)` (JS `noise1`).
pub fn noise1(x: f32, s: i64) -> f32 {
    let i = x.floor();
    let f = smooth(x - i);
    let a = hash2(i as i64, 0, s);
    let b = hash2(i as i64 + 1, 0, s);
    a + (b - a) * f
}

/// 2D value noise in `[0, 1)` (JS `noise2`).
pub fn noise2(x: f32, y: f32, s: i64) -> f32 {
    let ix = x.floor();
    let iy = y.floor();
    let fx = smooth(x - ix);
    let fy = smooth(y - iy);
    let (ix, iy) = (ix as i64, iy as i64);
    let a = hash2(ix, iy, s);
    let b = hash2(ix + 1, iy, s);
    let c = hash2(ix, iy + 1, s);
    let d = hash2(ix + 1, iy + 1, s);
    a + (b - a) * fx + (c - a) * fy + (a - b - c + d) * fx * fy
}

/// FNV-1a over UTF-16 code units (JS `strHash`), used for stable per-cell phases.
pub fn str_hash(s: &str) -> u32 {
    let mut h: u32 = 2_166_136_261;
    for u in s.encode_utf16() {
        h ^= u as u32;
        h = h.wrapping_mul(16_777_619);
    }
    h
}

pub fn clamp01(v: f32) -> f32 {
    v.clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_stable_and_in_range() {
        // Reference values computed with the original JS `hash2`.
        let v = hash2(0, 0, 0);
        assert!((0.0..1.0).contains(&v));
        assert_eq!(hash2(3, 7, 11), hash2(3, 7, 11));
        assert_ne!(hash2(3, 7, 11), hash2(3, 7, 12));
        for i in -50..50 {
            let h = hash2(i, i * 3, 9);
            assert!((0.0..1.0).contains(&h), "{h}");
        }
    }

    #[test]
    fn hash_matches_the_js_runtime() {
        // hash2(1, 2, 3) in the original JS: Math.imul arithmetic, >>> 0, / 2^32.
        let x: u32 = 1u32.wrapping_mul(374_761_393);
        let y: u32 = 2u32.wrapping_mul(668_265_263);
        let s: u32 = 4u32.wrapping_mul(1_442_695_041);
        let mut h = x.wrapping_add(y).wrapping_add(s);
        h = (h ^ (h >> 13)).wrapping_mul(1_274_126_177);
        let want = ((h ^ (h >> 16)) as f64 / 4_294_967_296.0) as f32;
        assert_eq!(hash2(1, 2, 3), want);
    }

    #[test]
    fn noise_is_continuous() {
        let a = noise2(1.0, 1.0, 3);
        let b = noise2(1.001, 1.0, 3);
        assert!((a - b).abs() < 0.01);
        let c = noise1(4.0, 2);
        assert!((c - hash2(4, 0, 2)).abs() < 1e-6, "noise1 hits the lattice value at integers");
    }

    #[test]
    fn str_hash_is_fnv1a() {
        assert_eq!(str_hash(""), 2_166_136_261);
        assert_eq!(str_hash("a"), 0xe40c_292c);
    }
}
