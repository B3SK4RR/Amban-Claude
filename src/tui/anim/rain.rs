//! Data rain: columns of the hunt's own ports, services and hostnames falling behind an empty findings pane.
//! Density 0.35-0.6, speed 5-14 rows/s, trails of 5-14; the head is `signal-hi` bold (15% `ember-hot`), the
//! trail `signal`, `signal-deep`, `beskar-2`. It only paints blank cells, so it stays behind whatever the
//! pane drew. Pure function of t.
use super::canvas::Canvas;
use super::noise::hash2;
use super::palette::Ink;
use crate::tui::theme::Token;
use ratatui::style::Modifier;

pub const DENSITY: f32 = 0.55;

/// The glyph pool: the words joined by spaces, as characters.
pub fn pool(ports: &[u16], words: &[String]) -> Vec<char> {
    let mut parts: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
    parts.extend(words.iter().filter(|w| !w.is_empty()).cloned());
    if parts.is_empty() {
        parts.push("0123456789abcdef".into());
    }
    parts.join(" ").chars().filter(|c| !c.is_control()).collect()
}

/// Draw the rain over the canvas clip. `fade` in 0–1 thins the columns out (1 = full).
pub fn draw(c: &mut Canvas, glyphs: &[char], t: f32, density: f32, fade: f32) {
    if glyphs.is_empty() {
        return;
    }
    let (x0, y0, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let dens = density * fade.clamp(0.0, 1.0);
    for col in 0..w {
        let ci = col as i64;
        if hash2(ci, 0, 31) > dens {
            continue;
        }
        let speed = 5.0 + hash2(ci, 1, 31) * 9.0;
        let trail = 5 + (hash2(ci, 2, 31) * 9.0).floor() as i32;
        let span = (h + trail) as f32;
        let off = hash2(ci, 3, 31) * span;
        let travel = (t / 1000.0) * speed + off;
        let head = travel.rem_euclid(span);
        for k in 0..trail {
            let y = head.floor() as i32 - k;
            if y < 0 || y >= h {
                continue;
            }
            if c.ch(x0 + col, y0 + y) != ' ' {
                continue;
            }
            let seed_y = y as i64 + if k == 0 { (t / 160.0).floor() as i64 } else { 0 };
            let gi = (hash2(ci, seed_y, 33) * glyphs.len() as f32).floor() as usize;
            let mut g = glyphs[gi.min(glyphs.len() - 1)];
            if g == ' ' {
                g = '·';
            }
            let (ink, mods): (Ink, Modifier) = if k == 0 {
                let hot = hash2(ci, (travel / span).floor() as i64, 35) > 0.85;
                (c.pal.tok(if hot { Token::EmberHot } else { Token::SignalHi }), Modifier::BOLD)
            } else {
                (c.pal.ramp_at(&[Token::Signal, Token::SignalDeep, Token::Beskar2], k as f32 / trail as f32, x0 + col, y0 + y), Modifier::empty())
            };
            c.set(x0 + col, y0 + y, Some(g), Some(ink), None, Some(mods));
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
    fn rain_uses_only_hunt_glyphs_and_keeps_text() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 40, 12);
        let mut buf = Buffer::empty(area);
        buf.set_string(10, 6, "no findings yet", ratatui::style::Style::default());
        let glyphs = pool(&[22, 139, 445], &["smb".into()]);
        draw(&mut Canvas::new(&mut buf, area, &pal), &glyphs, 2200.0, DENSITY, 1.0);
        let allowed: String = "22 139 445 smb·".into();
        let mut painted = 0;
        for cell in buf.content() {
            let ch = cell.symbol().chars().next().unwrap();
            if ch != ' ' {
                painted += 1;
                assert!(allowed.contains(ch) || "no findings yet".contains(ch), "{ch}");
            }
        }
        assert!(painted > 30);
        let row: String = (10..25).map(|x| buf[(x, 6)].symbol().to_string()).collect();
        assert_eq!(row, "no findings yet");
    }

    #[test]
    fn rain_fades_out() {
        let pal = FxPalette::default();
        let area = Rect::new(0, 0, 40, 12);
        let glyphs = pool(&[22], &[]);
        let count = |fade: f32| {
            let mut buf = Buffer::empty(area);
            draw(&mut Canvas::new(&mut buf, area, &pal), &glyphs, 1000.0, DENSITY, fade);
            buf.content().iter().filter(|c| c.symbol() != " ").count()
        };
        assert!(count(0.3) < count(1.0));
        assert_eq!(count(0.0), 0);
    }
}
