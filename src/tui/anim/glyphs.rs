//! Glyph helpers for effects: braille dot bits, the 3D shade ramp, and the tier map. Effects write tier-A
//! glyphs; the theme's final pass maps them to tier B or C.
use crate::tui::caps::GlyphTier;

/// Braille dot bits by (row 0–3, column 0–1).
pub const BRAILLE_BIT: [[u8; 2]; 4] = [[0x01, 0x08], [0x02, 0x10], [0x04, 0x20], [0x40, 0x80]];

/// The ten-step ASCII shade ramp of the 3D effects.
pub const SHADE: [char; 10] = [' ', '.', ':', '-', '=', '+', '*', '#', '%', '@'];

/// Dots set in a braille cell.
pub fn braille_dots(ch: char) -> u32 {
    let c = ch as u32;
    if (0x2800..=0x28ff).contains(&c) {
        (c - 0x2800).count_ones()
    } else {
        0
    }
}

pub fn is_braille(ch: char) -> bool {
    (0x2800..=0x28ff).contains(&(ch as u32))
}

/// Map a tier-A glyph to `tier` (the theme's `GlyphTier::map_char`). The final pass maps every cell
/// anyway; effects call this where a glyph choice depends on the tier.
pub fn map(ch: char, tier: GlyphTier) -> char {
    tier.map_char(ch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_effect_glyph_reaches_ascii_and_box() {
        for c in "▀▄█▌▐░▒▓▚▞▙▟⠁⠂⣿━┃╸╱╲─│·∙*@%&+▪…◆⇢✓✗∅⊘╭╮╰╯┌┐└┘║═╔╗╚╝▁▂▃▅▇".chars() {
            assert!(map(c, GlyphTier::C).is_ascii(), "{c}");
            let b = map(c, GlyphTier::B);
            assert_eq!(map(b, GlyphTier::B), b, "idempotent: {c}");
        }
        assert_eq!(braille_dots('⣿'), 8);
        assert!(is_braille('⠁') && !is_braille('█'));
    }
}
