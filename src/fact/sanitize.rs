//! Sanitising every target-controlled byte string before it becomes a fact or reaches a terminal. [`clean`]
//! decodes lossily, removes every escape sequence (an unterminated string sequence swallows the rest:
//! fail closed, so OSC 52 clipboard writes and title spoofs never leak), every C0/C1 control except `\n`
//! and `\t`, and bidi controls (Trojan Source). Capped at [`MAX_CHARS`] ([`clean_max`] takes another cap).

/// Default cap for [`clean`] and [`clean_keep_sgr`], in characters.
pub const MAX_CHARS: usize = 8192;

/// Cap for `Provenance.evidence` (sanitised, at most 200 chars).
pub const EVIDENCE_CHARS: usize = 200;

const ESC: char = '\u{1b}';
const BEL: char = '\u{07}';
const C1_ST: char = '\u{9c}';

/// Lossy decode; strip C0/C1 controls and every escape sequence (CSI, OSC, DCS, APC); cap the length.
pub fn clean(bytes: &[u8]) -> String {
    scrub(bytes, MAX_CHARS, false)
}

/// [`clean`] with an explicit cap in characters.
pub fn clean_max(bytes: &[u8], max_chars: usize) -> String {
    scrub(bytes, max_chars, false)
}

/// [`clean`] capped for `Provenance.evidence`.
pub fn evidence(text: &str) -> String {
    scrub(text.as_bytes(), EVIDENCE_CHARS, false)
}

/// Like `clean`, but keeps `ESC[...m` (SGR) sequences, for displaying **trusted** tool output. Only the
/// 7-bit form with numeric parameters is kept.
pub fn clean_keep_sgr(bytes: &[u8]) -> String {
    scrub(bytes, MAX_CHARS, true)
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn scrub(bytes: &[u8], max_chars: usize, keep_sgr: bool) -> String {
    let text = String::from_utf8_lossy(bytes);
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(bytes.len().min(max_chars.saturating_mul(4)));
    let mut emitted = 0usize;
    let mut i = 0usize;
    while i < chars.len() && emitted < max_chars {
        let c = chars[i];
        match c {
            ESC => {
                let (next, keep) = escape(&chars, i, keep_sgr);
                if let Some((from, to)) = keep {
                    let seq_len = to - from;
                    if emitted + seq_len > max_chars {
                        break;
                    }
                    out.extend(&chars[from..to]);
                    emitted += seq_len;
                }
                i = next;
            }
            // 8-bit CSI: never kept, even in keep_sgr mode
            '\u{9b}' => i = csi_end(&chars, i + 1).0,
            // 8-bit OSC, DCS, SOS, PM, APC: string sequences
            '\u{9d}' | '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}' => i = string_end(&chars, i + 1),
            '\n' | '\t' => {
                out.push(c);
                emitted += 1;
                i += 1;
            }
            c if c.is_control() || is_bidi_control(c) => i += 1,
            c => {
                out.push(c);
                emitted += 1;
                i += 1;
            }
        }
    }
    out
}

/// Handle an `ESC` at `i`. Returns the index to continue at and, for a kept SGR, its char range.
fn escape(chars: &[char], i: usize, keep_sgr: bool) -> (usize, Option<(usize, usize)>) {
    let Some(&next) = chars.get(i + 1) else { return (i + 1, None) };
    match next {
        '[' => {
            let (end, final_byte) = csi_end(chars, i + 2);
            let params_ok = chars[i + 2..end.saturating_sub(1).max(i + 2)].iter().all(|c| c.is_ascii_digit() || *c == ';' || *c == ':');
            if keep_sgr && final_byte == Some('m') && params_ok {
                (end, Some((i, end)))
            } else {
                (end, None)
            }
        }
        ']' | 'P' | 'X' | '^' | '_' => (string_end(chars, i + 2), None),
        // nF: intermediates 0x20–0x2F, then one final 0x30–0x7E
        '\u{20}'..='\u{2f}' => {
            let mut j = i + 1;
            while j < chars.len() && ('\u{20}'..='\u{2f}').contains(&chars[j]) {
                j += 1;
            }
            if j < chars.len() && ('\u{30}'..='\u{7e}').contains(&chars[j]) {
                j += 1;
            }
            (j, None)
        }
        // Fp / Fe / Fs: a single final byte (ESC c, ESC 7, ESC =, …)
        '\u{30}'..='\u{7e}' => (i + 2, None),
        // ESC followed by something that cannot continue a sequence: drop the ESC alone
        _ => (i + 1, None),
    }
}

/// End of a CSI whose parameters start at `start`: parameter bytes 0x30-0x3F, intermediates 0x20-0x2F, one
/// final 0x40-0x7E. A malformed sequence ends at the first byte that cannot belong to it, which is then
/// processed normally (a control there is still dropped).
fn csi_end(chars: &[char], start: usize) -> (usize, Option<char>) {
    let mut j = start;
    while j < chars.len() && ('\u{20}'..='\u{3f}').contains(&chars[j]) {
        j += 1;
    }
    match chars.get(j) {
        Some(&c) if ('\u{40}'..='\u{7e}').contains(&c) => (j + 1, Some(c)),
        _ => (j, None),
    }
}

/// End of a string sequence (OSC/DCS/SOS/PM/APC) whose body starts at `start`: after BEL, `ESC \`
/// or the C1 ST. Unterminated → the end of the input.
fn string_end(chars: &[char], start: usize) -> usize {
    let mut j = start;
    while j < chars.len() {
        match chars[j] {
            BEL | C1_ST => return j + 1,
            ESC if chars.get(j + 1) == Some(&'\\') => return j + 2,
            _ => j += 1,
        }
    }
    chars.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_passes_through() {
        assert_eq!(clean(b"OpenSSH 9.6p1 Ubuntu-3ubuntu13"), "OpenSSH 9.6p1 Ubuntu-3ubuntu13");
        assert_eq!(clean("Grüße – 日本".as_bytes()), "Grüße – 日本");
    }

    #[test]
    fn osc_52_clipboard_and_title_spoof_are_removed() {
        assert_eq!(clean(b"\x1b]52;c;x\x07"), "");
        assert_eq!(clean(b"before\x1b]52;c;Y3VybCBldmlsLnNofHNo\x07after"), "beforeafter");
        // window title, terminated by ST instead of BEL
        assert_eq!(clean(b"x\x1b]0;root@prod: ~\x1b\\y"), "xy");
        assert_eq!(clean(b"x\x1b]2;fake title\x07y"), "xy");
        // 8-bit C1 OSC (U+009D) terminated by C1 ST (U+009C)
        assert_eq!(clean("a\u{9d}0;spoof\u{9c}b".as_bytes()), "ab");
        // unterminated OSC swallows the rest: nothing after it can be trusted
        assert_eq!(clean(b"ok\x1b]52;c;aGVsbG8="), "ok");
        // hyperlink OSC 8 with a hostile URL
        assert_eq!(clean(b"\x1b]8;;http://evil/\x1b\\click\x1b]8;;\x1b\\"), "click");
    }

    #[test]
    fn csi_dcs_apc_and_short_escapes_are_removed() {
        assert_eq!(clean(b"\x1b[31mred\x1b[0m"), "red");
        assert_eq!(clean(b"\x1b[2J\x1b[Hcleared"), "cleared");
        assert_eq!(clean(b"\x1b[?1049h\x1b[?25lhidden"), "hidden");
        assert_eq!(clean(b"a\x1bP+q544e\x1b\\b"), "ab");
        assert_eq!(clean(b"a\x1b_apc payload\x1b\\b"), "ab");
        assert_eq!(clean(b"a\x1b^pm\x07b"), "ab");
        assert_eq!(clean(b"a\x1bXsos\x1b\\b"), "ab");
        assert_eq!(clean(b"a\x1bcb"), "ab", "RIS reset");
        assert_eq!(clean(b"a\x1b7b\x1b8c"), "abc");
        assert_eq!(clean(b"a\x1b(Bb"), "ab", "nF charset designation");
        assert_eq!(clean("a\u{9b}31mb".as_bytes()), "ab", "8-bit CSI");
        assert_eq!(clean("a\u{90}dcs\u{9c}b".as_bytes()), "ab", "8-bit DCS");
        assert_eq!(clean(b"trailing esc\x1b"), "trailing esc");
    }

    #[test]
    fn controls_are_stripped_but_newlines_and_tabs_kept() {
        assert_eq!(clean(b"a\x00b\x07c\x08d\x7fe"), "abcde");
        assert_eq!(clean(b"line1\r\nline2\n\tindented"), "line1\nline2\n\tindented");
        // carriage-return overdraw: the hidden text is kept, the CR is not
        assert_eq!(clean(b"safe\rEVIL"), "safeEVIL");
        assert_eq!(clean("x\u{85}y\u{9c}z".as_bytes()), "xyz", "C1 NEL and stray ST");
    }

    #[test]
    fn bidi_controls_are_stripped() {
        assert_eq!(clean("admin\u{202e}txt.exe".as_bytes()), "admintxt.exe");
        assert_eq!(clean("a\u{2066}b\u{2069}c\u{200f}d".as_bytes()), "abcd");
    }

    #[test]
    fn invalid_utf8_is_decoded_lossily() {
        assert_eq!(clean(b"ok\xff\xfeok"), "ok\u{fffd}\u{fffd}ok");
        // a raw 8-bit CSI byte is not valid UTF-8, so it becomes U+FFFD and is inert
        assert_eq!(clean(b"a\x9b31mb"), "a\u{fffd}31mb");
    }

    #[test]
    fn length_is_capped() {
        let long = "x".repeat(MAX_CHARS * 2);
        assert_eq!(clean(long.as_bytes()).chars().count(), MAX_CHARS);
        assert_eq!(clean_max("ééééé".as_bytes(), 3), "ééé");
        assert_eq!(evidence(&"e".repeat(500)).chars().count(), EVIDENCE_CHARS);
    }

    #[test]
    fn keep_sgr_keeps_only_plain_sgr() {
        assert_eq!(clean_keep_sgr(b"\x1b[1;31mred\x1b[0m"), "\x1b[1;31mred\x1b[0m");
        assert_eq!(clean_keep_sgr(b"\x1b[38:2:255:0:0mrgb\x1b[m"), "\x1b[38:2:255:0:0mrgb\x1b[m");
        // non-SGR CSI, OSC and private-mode sequences still go
        assert_eq!(clean_keep_sgr(b"\x1b[2J\x1b]52;c;x\x07\x1b[?25l\x1b[32mok"), "\x1b[32mok");
        // an SGR with a private marker is not plain SGR
        assert_eq!(clean_keep_sgr(b"\x1b[>4;2mx"), "x");
        // the 8-bit CSI form is never kept
        assert_eq!(clean_keep_sgr("\u{9b}31mx".as_bytes()), "x");
    }
}
