//! Lane spinners: one frame set per kind of work, in three glyph tiers. The frame is
//! `floor((elapsed_ms + phase) / ms) mod n` with `phase = hash(lane_id + subject) mod 997`, so lanes
//! never tick in step. In calm every spinner is a static `▸` (`>` in ASCII).
use super::canvas::Canvas;
use super::paint::{hash, Paint};
use crate::tui::caps::GlyphTier;
use crate::tui::theme::Token;
use ratatui::style::{Color, Style};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::EnumIter)]
pub enum SpinKind {
    /// radar: tcp-sweep-*, udp-*
    Scan,
    /// drill: svc-*, smb-*, ldap-*, ssh-*
    Probe,
    /// haul: smb-spider, ftp-loot, git-dumper, loot-*
    Loot,
    /// echo: dns-*, subdomain-*
    Dns,
    /// hammer: web-*, nuclei
    Web,
    /// uplink: searchsploit, vulnx, rdap-*, crtsh
    Osint,
    /// breath: stealth-profile and throttled lanes
    Idle,
}

const SCAN: [&[char]; 3] = [&['⠁', '⠈', '⠐', '⠠', '⢀', '⡀', '⠄', '⠂'], &['.', 'o', 'O', 'o'], &['.', 'o', 'O', 'o']];
const PROBE: [&[char]; 3] = [&['⣾', '⣽', '⣻', '⢿', '⡿', '⣟', '⣯', '⣷'], &['|', '/', '-', '\\'], &['|', '/', '-', '\\']];
const LOOT: [&[char]; 3] = [&['⡀', '⣀', '⣄', '⣤', '⣦', '⣶', '⣷', '⣿'], &['░', '▒', '▓', '█', '▓', '▒'], &['.', ':', '+', '#', '+', ':']];
const DNS: [&[char]; 3] = [&['⠉', '⠒', '⠤', '⣀', '⠤', '⠒'], &['▀', '─', '▄', '─'], &['\'', '-', '.', '-']];
const WEB: [&[char]; 3] = [&['▁', '▃', '▅', '▇', '█', '▇', '▅', '▃'], &['▄', '▄', '█', '█', '▀', '▀', '█', '█'], &['_', '=', '#', '=']];
const OSINT: [&[char]; 3] = [&['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'], &['-', '\\', '|', '/'], &['-', '\\', '|', '/']];
const IDLE: [&[char]; 3] = [&['∙'], &['·'], &['.']];

impl SpinKind {
    /// The kind of work a lane does, from its id.
    pub fn for_lane(lane: &str) -> SpinKind {
        let l = lane;
        if l == "smb-spider" || l == "ftp-loot" || l == "git-dumper" || l.starts_with("loot-") || l.contains("-loot") {
            SpinKind::Loot
        } else if l.starts_with("tcp-sweep") || l.starts_with("udp-") || l.starts_with("tcp-") {
            SpinKind::Scan
        } else if l.starts_with("dns-") || l.starts_with("subdomain-") {
            SpinKind::Dns
        } else if l.starts_with("web-") || l.starts_with("nuclei") || l.starts_with("vhost-") {
            SpinKind::Web
        } else if l.starts_with("searchsploit") || l.starts_with("vulnx") || l.starts_with("rdap-") || l.starts_with("crtsh") {
            SpinKind::Osint
        } else {
            SpinKind::Probe
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            SpinKind::Scan => "radar",
            SpinKind::Probe => "drill",
            SpinKind::Loot => "haul",
            SpinKind::Dns => "echo",
            SpinKind::Web => "hammer",
            SpinKind::Osint => "uplink",
            SpinKind::Idle => "breath",
        }
    }

    /// Milliseconds per frame (0: static).
    pub fn ms(self) -> u64 {
        match self {
            SpinKind::Scan => 80,
            SpinKind::Probe => 90,
            SpinKind::Loot => 110,
            SpinKind::Dns => 100,
            SpinKind::Web => 70,
            SpinKind::Osint => 80,
            SpinKind::Idle => 0,
        }
    }

    pub fn frames(self, tier: GlyphTier) -> &'static [char] {
        let set = match self {
            SpinKind::Scan => SCAN,
            SpinKind::Probe => PROBE,
            SpinKind::Loot => LOOT,
            SpinKind::Dns => DNS,
            SpinKind::Web => WEB,
            SpinKind::Osint => OSINT,
            SpinKind::Idle => IDLE,
        };
        set[match tier {
            GlyphTier::A => 0,
            GlyphTier::B => 1,
            GlyphTier::C => 2,
        }]
    }

    /// The spinner's colour token (lookups are blue; everything else is heat).
    pub fn token(self) -> Token {
        match self {
            SpinKind::Osint => Token::Ion,
            SpinKind::Idle => Token::Beskar4,
            _ => Token::Ember,
        }
    }
}

/// A lane's phase, so lanes never tick in step.
pub fn phase(lane: &str, subject: &str) -> u64 {
    hash(&format!("{}{}", lane, subject)) as u64 % 997
}

/// The frame at `t` (pure).
pub fn glyph(kind: SpinKind, tier: GlyphTier, t: u64, phase: u64, calm: bool) -> char {
    if calm {
        return if tier == GlyphTier::C { '>' } else { '▸' };
    }
    let f = kind.frames(tier);
    if kind.ms() == 0 {
        return f[0];
    }
    f[(((t + phase) / kind.ms()) % f.len() as u64) as usize]
}

/// The spinner colour at `t`: a running lane heats from `ember` toward `ember-hot` as it ages past
/// 90 s (`clamp((age - 90 s)/300 s)`); lookups stay `ion`; idle breathes `beskar-3` to `beskar-5`
/// at 0.5 Hz.
pub fn colour(p: &Paint, kind: SpinKind, age_ms: u64) -> Color {
    match kind {
        SpinKind::Osint => p.c(Token::Ion),
        SpinKind::Idle if !p.calm() => {
            let v = 0.5 + 0.5 * (p.t as f32 / 1000.0 * std::f32::consts::PI).sin();
            p.mix(Token::Beskar3, Token::Beskar5, v)
        }
        SpinKind::Idle => p.c(Token::Beskar4),
        _ => {
            let heat = ((age_ms as f32 / 1000.0 - 90.0) / 300.0).clamp(0.0, 1.0);
            if heat <= 0.0 {
                p.c(Token::Ember)
            } else {
                p.mix(Token::Ember, Token::EmberHot, heat)
            }
        }
    }
}

/// Draw a spinner cell.
#[allow(clippy::too_many_arguments)]
pub fn draw(cv: &mut Canvas, p: &Paint, x: i32, y: i32, kind: SpinKind, phase: u64, age_ms: u64, ground: Option<Color>) {
    let g = glyph(kind, p.glyphs, p.t, phase, p.calm());
    let mut st = p.fg_c(colour(p, kind, age_ms));
    if let Some(bg) = ground {
        st = st.bg(bg);
    }
    cv.set(x, y, g, st);
}

/// A spinner glyph styled for a label (header counts, steppers).
pub fn styled(p: &Paint, kind: SpinKind, phase: u64) -> (char, Style) {
    (glyph(kind, p.glyphs, p.t, phase, p.calm()), p.fg(kind.token()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use strum::IntoEnumIterator;

    #[test]
    fn kinds_follow_the_lane_ids() {
        assert_eq!(SpinKind::for_lane("tcp-sweep-loud"), SpinKind::Scan);
        assert_eq!(SpinKind::for_lane("udp-top"), SpinKind::Scan);
        assert_eq!(SpinKind::for_lane("smb-spider"), SpinKind::Loot);
        assert_eq!(SpinKind::for_lane("smb-anon-null"), SpinKind::Probe);
        assert_eq!(SpinKind::for_lane("loot-secrets"), SpinKind::Loot);
        assert_eq!(SpinKind::for_lane("dns-axfr"), SpinKind::Dns);
        assert_eq!(SpinKind::for_lane("web-content-loud"), SpinKind::Web);
        assert_eq!(SpinKind::for_lane("searchsploit"), SpinKind::Osint);
        assert_eq!(SpinKind::for_lane("svc-version"), SpinKind::Probe);
    }

    #[test]
    fn frames_follow_the_wall_clock_and_the_phase() {
        let f = |t| glyph(SpinKind::Probe, GlyphTier::A, t, 0, false);
        assert_eq!(f(0), '⣾');
        assert_eq!(f(89), '⣾');
        assert_eq!(f(90), '⣽');
        assert_eq!(f(90 * 8), '⣾');
        assert_eq!(glyph(SpinKind::Probe, GlyphTier::A, 0, 90, false), '⣽');
        assert_ne!(phase("smb-spider", "//IRONCLAD/Public"), phase("smb-spider", "//IRONCLAD/IPC$"));
        assert!(phase("a", "b") < 997);
    }

    #[test]
    fn calm_is_static_and_every_tier_has_frames() {
        for k in SpinKind::iter() {
            for tier in [GlyphTier::A, GlyphTier::B, GlyphTier::C] {
                assert!(!k.frames(tier).is_empty());
                assert_eq!(glyph(k, tier, 12_345, 7, true), if tier == GlyphTier::C { '>' } else { '▸' });
                if tier == GlyphTier::C {
                    assert!(k.frames(tier).iter().all(|c| c.is_ascii()));
                }
            }
        }
    }
}
