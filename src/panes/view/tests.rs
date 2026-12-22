//! `beskar pane` tests: lane-dir checks (adversarial), tailing a growing `live`, `state.json`
//! transitions, keys, colours per tier, effects, and insta snapshots at 64x24 and 40x12 in
//! truecolor, 256, 16, no colour and calm.
use super::*;
use crate::exec::child::{LaneDir, LaneDirState};
use crate::tui::caps::ColorTier;
use ratatui::style::Color;

const NOW_UNIX: i64 = 1_766_250_000;
/// The pane has been open a minute (under `START_TIMEOUT`).
const NOW_MS: u64 = 60_000;

fn abs_root() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

// --- the lane dir (adversarial) ------------------------------------------------------------

#[test]
fn only_a_lane_dir_shape_is_accepted() {
    let t = abs_root();
    let good = t.path().join("loot").join("7").join("42");
    assert_eq!(check_dir(&good, 42), Ok(()));
    std::fs::create_dir_all(&good).unwrap();
    assert_eq!(check_dir(&good, 42), Ok(()));
    let loot = t.path().join("loot");
    for (dir, id) in [
        (PathBuf::from("loot/7/42"), 42),
        (loot.join("7").join("..").join("7").join("42"), 42),
        (loot.join("7").join(".").join("42"), 42),
        (loot.join("7").join("42").join(".."), 42),
        (loot.join("7").join("43"), 42),
        (loot.join("x7").join("42"), 42),
        (loot.join("").join("42"), 42),
        (t.path().join("lot").join("7").join("42"), 42),
        (t.path().join("7").join("42"), 42),
        (loot.join("7").join("42").join("files"), 42),
        (loot.join("7").join("42\u{1b}]0;pwned\u{7}"), 42),
        (loot.join("7").join("0"), 0),
        (loot.join("7").join("-3"), -3),
    ] {
        assert!(check_dir(&dir, id).is_err(), "{:?}", dir);
    }
    // a file where the lane dir should be
    std::fs::write(loot.join("7").join("44"), b"x").unwrap();
    assert!(check_dir(&loot.join("7").join("44"), 44).unwrap_err().contains("not a directory"));
}

#[cfg(unix)]
#[test]
fn symlinked_lane_dirs_and_files_are_refused() {
    use std::os::unix::fs::symlink;
    let t = abs_root();
    let real = t.path().join("real");
    std::fs::create_dir_all(real.join("42")).unwrap();
    std::fs::write(real.join("secret"), b"root:x:0:0\n").unwrap();
    let eng = t.path().join("loot").join("7");
    std::fs::create_dir_all(&eng).unwrap();
    symlink(real.join("42"), eng.join("42")).unwrap();
    assert!(check_dir(&eng.join("42"), 42).unwrap_err().contains("symlink"));
    // engagement dir and loot dir
    let b = t.path().join("b").join("loot");
    std::fs::create_dir_all(&b).unwrap();
    symlink(&real, b.join("7")).unwrap();
    assert!(check_dir(&b.join("7").join("42"), 42).unwrap_err().contains("symlink"));
    let c = t.path().join("c");
    std::fs::create_dir_all(&c).unwrap();
    std::fs::create_dir_all(real.join("7").join("42")).unwrap();
    symlink(&real, c.join("loot")).unwrap();
    assert!(check_dir(&c.join("loot").join("7").join("42"), 42).unwrap_err().contains("symlink"));
    // inside a good lane dir, `live` and `state.json` as symlinks are not followed
    let lane = t.path().join("d").join("loot").join("7").join("42");
    std::fs::create_dir_all(&lane).unwrap();
    symlink(real.join("secret"), lane.join("live")).unwrap();
    symlink(real.join("secret"), lane.join("state.json")).unwrap();
    let mut src = Source::new(&lane, 42);
    let r = src.read();
    assert!(r.lines.is_empty() && r.info.is_none());
    assert!(r.problem.is_some(), "{:?}", r);
    // a source whose lane dir turns into a symlink stops reading
    let lane2 = t.path().join("e").join("loot").join("7").join("42");
    std::fs::create_dir_all(lane2.parent().unwrap()).unwrap();
    symlink(real.join("42"), &lane2).unwrap();
    let r = Source::new(&lane2, 42).read();
    assert!(r.problem.unwrap().contains("symlink"));
}

#[cfg(unix)]
#[test]
fn a_fifo_for_live_does_not_block_the_pane() {
    let t = abs_root();
    let lane = t.path().join("loot").join("7").join("42");
    std::fs::create_dir_all(&lane).unwrap();
    nix::unistd::mkfifo(&lane.join("live"), nix::sys::stat::Mode::from_bits_truncate(0o644)).unwrap();
    let t0 = Instant::now();
    let r = Source::new(&lane, 42).read();
    assert!(t0.elapsed() < Duration::from_secs(2));
    assert!(r.problem.unwrap().contains("not a regular file"));
}

// --- sanitising and tailing ----------------------------------------------------------------

#[test]
fn target_bytes_are_cleaned_before_they_are_drawn() {
    // OSC 52 clipboard write, a title spoof, colours, a bidi override, CR overdraw, a tab
    let raw = b"\x1b]52;c;cm0gLXJmIH4=\x07ok\x1b]0;pwned\x07 \x1b[31mred\x1b[0m \xe2\x80\xaeevil\r\tx";
    let l = clean_line(raw);
    assert_eq!(l, "ok red evil     x");
    assert!(!l.chars().any(|c| c.is_control()));
    let long = vec![b'a'; 9000];
    assert_eq!(clean_line(&long).chars().count(), LINE_CHARS);
    // an unterminated OSC swallows the rest (fail closed)
    assert_eq!(clean_line(b"keep\x1b]52;c;never-ends"), "keep");
}

#[test]
fn tail_splits_lines_across_reads() {
    let mut t = Tail::default();
    assert_eq!(t.feed(b"one\ntw"), vec!["one"]);
    assert_eq!(t.feed(b"o\nthree"), vec!["two"]);
    assert_eq!(t.feed(b""), Vec::<String>::new());
    assert_eq!(t.feed(b"\n\n"), vec!["three", ""]);
    // a line that never ends is shown once it passes the cap
    let big = vec![b'x'; PENDING_CAP + 1];
    assert_eq!(t.feed(&big).len(), 1);
}

#[test]
fn tail_follows_a_growing_live_file() {
    use std::io::Write;
    let t = abs_root();
    let live = t.path().join("live");
    let mut tail = Tail::default();
    assert!(tail.poll(&live).unwrap().is_empty(), "no file yet");
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&live).unwrap();
    write!(f, "a\nb").unwrap();
    assert_eq!(tail.poll(&live).unwrap(), vec!["a"]);
    assert!(tail.poll(&live).unwrap().is_empty());
    write!(f, "c\nd\n").unwrap();
    assert_eq!(tail.poll(&live).unwrap(), vec!["bc", "d"]);
    drop(f);
    // truncated (a fresh attempt): start over
    std::fs::write(&live, "x\n").unwrap();
    assert_eq!(tail.poll(&live).unwrap(), vec!["x"]);
}

#[test]
fn a_long_live_file_is_read_from_its_tail() {
    let t = abs_root();
    let live = t.path().join("live");
    let mut body = String::new();
    let mut i = 0;
    while body.len() < (INITIAL_TAIL as usize) * 2 {
        body.push_str(&format!("line {:06}\n", i));
        i += 1;
    }
    std::fs::write(&live, &body).unwrap();
    let mut tail = Tail::default();
    let mut lines = Vec::new();
    loop {
        let got = tail.poll(&live).unwrap();
        if got.is_empty() {
            break;
        }
        lines.extend(got);
    }
    assert_eq!(lines.last().unwrap(), &format!("line {:06}", i - 1));
    assert!(lines.len() < i / 2 + 2, "only the tail: {} of {}", lines.len(), i);
    assert!(lines[0].starts_with("line ") && lines[0].len() == 11, "no partial first line: {:?}", lines[0]);
}

// --- state.json ----------------------------------------------------------------------------

fn state(id: i64, st: LaneState) -> LaneDirState {
    LaneDirState { lane_run_id: id, lane: "smb-spider".into(), subject: "10.129.100.177:445 · backups".into(), state: st, reason: String::new(), started: NOW_UNIX - 134, finished: None, lines: 0, facts: 0 }
}

#[test]
fn state_json_written_by_the_lane_task_parses() {
    let t = abs_root();
    let d = LaneDir::new(t.path(), 7, 42);
    d.prepare().unwrap();
    let st = LaneDirState { reason: "finding".into(), finished: Some(NOW_UNIX), lines: 23, facts: 3, ..state(42, LaneState::Done) };
    d.write_state(&st).unwrap();
    let i = read_state(&d.state_json(), 42).unwrap().unwrap();
    assert_eq!(
        (i.lane.as_str(), i.subject.as_str(), i.state, i.reason.as_str(), i.started, i.finished, i.lines, i.facts),
        ("smb-spider", "10.129.100.177:445 · backups", Some(LaneState::Done), "finding", st.started, Some(NOW_UNIX), 23, 3)
    );
    assert!(i.ended());
    assert_eq!(i.look(), Some(LaneLook::Done));
    assert_eq!(read_state(&d.state_json(), 43).unwrap_err(), "state.json belongs to lane run 42, not 43");
    assert_eq!(read_state(&t.path().join("none.json"), 42), Ok(None));
}

#[test]
fn state_json_is_read_leniently_and_cleaned() {
    let body = br#"{"lane_run_id":5,"lane":"web\u001b]0;x\u0007-probe","subject":"\u001b]52;c;ZXZpbA==\u0007host\u202e.htb","state":"teleporting","reason":"line1\nline2","started":1,"extra":{"a":1},"argv":["nuclei","-u","http://x\u001b[2J"],"progress":[3,9],"unit":"hosts"}"#;
    let i = LaneInfo::parse(body, 5).unwrap();
    assert_eq!(i.lane, "web-probe");
    assert_eq!(i.subject, "host.htb");
    assert_eq!(i.reason, "line1 line2");
    assert_eq!(i.state, None);
    assert_eq!(i.state_word, "teleporting");
    assert!(!i.ended(), "an unknown state has not ended");
    assert_eq!(i.argv.as_deref(), Some("nuclei -u http://x"));
    assert_eq!((i.progress, i.unit.as_deref()), (Some((3, Some(9))), Some("hosts")));
    assert!(LaneInfo::parse(b"{\"lane\":\"x\"}", 5).is_err(), "lane_run_id is required");
    assert!(LaneInfo::parse(b"not json", 5).is_err());
}

#[test]
fn an_oversized_state_json_is_refused() {
    let t = abs_root();
    let p = t.path().join("state.json");
    let pad = "x".repeat(STATE_MAX as usize);
    std::fs::write(&p, format!("{{\"lane_run_id\":1,\"lane\":\"{}\"}}", pad)).unwrap();
    assert!(read_state(&p, 1).unwrap_err().contains("more than"));
}

#[test]
fn a_fake_lane_dir_from_start_to_close() {
    use std::io::Write;
    let t = abs_root();
    let d = LaneDir::new(t.path(), 7, 42);
    let mut src = Source::new(&d.root, 42);
    let mut m = Model::new(&d.root, 42, CLOSE_AFTER);
    // nothing there yet
    assert_eq!(src.read(), Reading::default());
    // the lane starts
    d.prepare().unwrap();
    d.write_state(&state(42, LaneState::Running)).unwrap();
    std::fs::write(d.live(), "SMB 10.129.100.177 445 IRONCLAD [*] Started spidering\n").unwrap();
    let r = src.read();
    assert_eq!(r.lines.len(), 1);
    assert_eq!(m.set_info(r.info.unwrap()), Some(LaneLook::Running));
    m.push_lines(r.lines);
    // nothing changed: no new info, no lines
    assert_eq!(src.read(), Reading::default());
    // output grows
    let mut f = std::fs::OpenOptions::new().append(true).open(d.live()).unwrap();
    writeln!(f, "[+] backups/notes.txt").unwrap();
    write!(f, "[+] backups/creds").unwrap();
    let r = src.read();
    assert_eq!(r.lines, vec!["[+] backups/notes.txt"]);
    assert!(r.info.is_none());
    m.push_lines(r.lines);
    writeln!(f, ".kdbx").unwrap();
    m.push_lines(src.read().lines);
    assert_eq!(m.lines.iter().cloned().collect::<Vec<_>>(), vec!["SMB 10.129.100.177 445 IRONCLAD [*] Started spidering", "[+] backups/notes.txt", "[+] backups/creds.kdbx"]);
    // the lane ends: the countdown starts at the moment the pane sees it
    m.tick(10_000, NOW_UNIX);
    d.write_state(&LaneDirState { state: LaneState::Done, reason: "finding".into(), finished: Some(NOW_UNIX), lines: 3, facts: 2, ..state(42, LaneState::Done) }).unwrap();
    let r = src.read();
    assert_eq!(m.set_info(r.info.unwrap()), Some(LaneLook::Done));
    assert_eq!(m.close_in(), Some(CLOSE_AFTER));
    m.tick(39_999, NOW_UNIX + 29);
    assert!(!m.should_close());
    assert_eq!(m.close_in(), Some(Duration::from_millis(1)));
    m.tick(40_000, NOW_UNIX + 30);
    assert!(m.should_close());
}

#[test]
fn a_retry_after_an_automatic_fix_stops_the_countdown() {
    let mut m = Model::new(Path::new("/d/loot/7/42"), 42, CLOSE_AFTER);
    let info = |st| LaneInfo::parse(serde_json::to_string(&state(42, st)).unwrap().as_bytes(), 42).unwrap();
    m.set_info(info(LaneState::Running));
    m.set_info(info(LaneState::Failed));
    assert!(m.ended_at.is_some());
    m.set_info(info(LaneState::Running));
    assert_eq!(m.ended_at, None);
    // waiting for an approval has not ended either
    m.set_info(info(LaneState::WaitingApproval));
    assert_eq!(m.close_in(), None);
}

#[test]
fn a_lane_that_never_starts_times_out() {
    let mut m = Model::new(Path::new("/d/loot/7/42"), 42, CLOSE_AFTER);
    m.tick(START_TIMEOUT.as_millis() as u64 - 1, NOW_UNIX);
    assert_eq!(m.close_in(), None);
    m.tick(START_TIMEOUT.as_millis() as u64, NOW_UNIX);
    assert!(m.problem.is_some());
    assert_eq!(m.close_in(), Some(CLOSE_AFTER));
}

#[test]
fn the_rate_is_sampled_each_second() {
    let mut m = Model::new(Path::new("/d/loot/7/42"), 42, CLOSE_AFTER);
    m.set_info(LaneInfo::parse(serde_json::to_string(&state(42, LaneState::Running)).unwrap().as_bytes(), 42).unwrap());
    m.tick(0, NOW_UNIX);
    m.push_lines((0..5).map(|i| i.to_string()).collect());
    m.tick(1000, NOW_UNIX + 1);
    m.push_lines((0..3).map(|i| i.to_string()).collect());
    m.tick(1500, NOW_UNIX + 1);
    m.tick(2000, NOW_UNIX + 2);
    assert_eq!(m.rate.iter().copied().collect::<Vec<_>>(), vec![5.0, 3.0]);
    for s in 3..40 {
        m.tick(s * 1000, NOW_UNIX + s as i64);
    }
    assert_eq!(m.rate.len(), RATE_SAMPLES);
}

// --- keys ----------------------------------------------------------------------------------

fn key(c: KeyCode) -> KeyEvent {
    KeyEvent::new(c, KeyModifiers::NONE)
}

#[test]
fn keys_close_pause_and_scroll() {
    let mut m = Model::new(Path::new("/d/loot/7/42"), 42, CLOSE_AFTER);
    m.push_lines((0..30).map(|i| format!("l{}", i)).collect());
    assert_eq!(m.key(key(KeyCode::Char('q')), 10), KeyOutcome::Close);
    assert_eq!(m.key(key(KeyCode::Esc), 10), KeyOutcome::Close);
    assert_eq!(m.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL), 10), KeyOutcome::Close);
    assert_eq!(visible(&m, 10), (20, 30));
    assert_eq!(m.key(key(KeyCode::Char('p')), 10), KeyOutcome::Redraw);
    // paused: new lines do not move the view, and are counted
    m.push_lines(vec!["l30".into(), "l31".into()]);
    assert_eq!(visible(&m, 10), (20, 30));
    assert_eq!(m.unread, 2);
    m.key(key(KeyCode::PageUp), 10);
    assert_eq!(visible(&m, 10), (10, 20));
    m.key(key(KeyCode::Home), 10);
    assert_eq!(visible(&m, 10), (0, 10));
    m.key(key(KeyCode::Down), 10);
    assert_eq!(visible(&m, 10), (1, 11));
    m.key(key(KeyCode::End), 10);
    assert_eq!((visible(&m, 10), m.unread, m.scroll), ((22, 32), 0, None));
    m.key(key(KeyCode::Up), 10);
    assert_eq!(visible(&m, 10), (21, 31));
    m.key(key(KeyCode::Char('p')), 10);
    assert_eq!(m.scroll, None);
    assert_eq!(m.key(key(KeyCode::Char('z')), 10), KeyOutcome::Ignored);
}

#[test]
fn the_ring_keeps_its_cap() {
    let mut m = Model::new(Path::new("/d/loot/7/42"), 42, CLOSE_AFTER);
    m.push_lines((0..RING_CAP + 50).map(|i| i.to_string()).collect());
    assert_eq!(m.lines.len(), RING_CAP);
    assert_eq!(m.lines.front().unwrap(), "50");
    assert_eq!(m.seen, (RING_CAP + 50) as u64);
}

// --- the view ------------------------------------------------------------------------------

const RING: &[&str] = &[
    "SMB         10.129.100.177  445    IRONCLAD  [*] Windows 6.1 Build 0 x32 (name:IRONCLAD) (domain:ironclad.htb) (signing:False) (SMBv1:False)",
    "SMB         10.129.100.177  445    IRONCLAD  [+] ironclad.htb\\: (Guest)",
    "SPIDER_PLUS 10.129.100.177  445    IRONCLAD  [*] Started module spidering_plus with the following options:",
    "SPIDER_PLUS 10.129.100.177  445    IRONCLAD  [*]  DOWNLOAD_FLAG: False",
    "SPIDER_PLUS 10.129.100.177  445    IRONCLAD  [*]     STATS_FLAG: True",
    "beskar: nxc was missing; installed with pipx and retried once",
    "SPIDER_PLUS 10.129.100.177  445    IRONCLAD  [*] SMB Shares:           4 (backups, IPC$, print$, public)",
    "SPIDER_PLUS 10.129.100.177  445    IRONCLAD  [*] SMB Readable Shares:  2 (backups, public)",
    "SPIDER_PLUS 10.129.100.177  445    IRONCLAD  [+] backups/notes.txt [1.2 KB]",
    "SPIDER_PLUS 10.129.100.177  445    IRONCLAD  [+] backups/svc_backup.kdbx [4.0 KB]",
    "SPIDER_PLUS 10.129.100.177  445    IRONCLAD  [+] public/welcome.pdf [88 KB]",
    "SPIDER_PLUS 10.129.100.177  445    IRONCLAD  [*] Total folders found:  6",
    "SPIDER_PLUS 10.129.100.177  445    IRONCLAD  [*] Total files found:    23",
    "SPIDER_PLUS 10.129.100.177  445    IRONCLAD  [*] File size average:    14.2 KB",
];

fn caps(color: ColorTier, glyphs: GlyphTier) -> Caps {
    Caps { color, glyphs, tmux: true, ..Caps::default() }
}

/// A pane in a given scene, at `NOW_MS` / `NOW_UNIX`.
fn scene(name: &str, color: ColorTier, calm: bool, size: (u16, u16)) -> Pane {
    let dir = PathBuf::from("/home/kali/.local/share/beskar/loot/7/4123");
    let theme = Theme::new(color, calm);
    let mut p = Pane::new(&dir, 4123, theme, caps(color, GlyphTier::A), calm, CLOSE_AFTER);
    p.resize(size.0, size.1);
    let mut st = LaneDirState { lane_run_id: 4123, ..state(4123, LaneState::Running) };
    let mut lines: Vec<String> = RING.iter().map(|s| s.to_string()).collect();
    let mut ended_ago = None;
    match name {
        "running" => st.lines = 14,
        "finished" => {
            st = LaneDirState { state: LaneState::Done, reason: "finding".into(), finished: Some(st.started + 214), lines: 23, facts: 3, ..st };
            ended_ago = Some(6_000);
        }
        "failed" => {
            st = LaneDirState { state: LaneState::Failed, reason: "nxc: STATUS_ACCESS_DENIED on every share".into(), finished: Some(st.started + 41), lines: 6, ..st };
            lines.truncate(6);
            ended_ago = Some(1_000);
        }
        "ready" => {
            st = LaneDirState { lane: "loot-secrets".into(), state: LaneState::ReadyForWbird, reason: "handoff".into(), finished: Some(st.started + 77), lines: 14, facts: 1, ..st };
            ended_ago = Some(12_500);
        }
        "cancelled" => {
            st = LaneDirState { state: LaneState::Cancelled, reason: "timeout".into(), finished: Some(st.started + 600), lines: 14, ..st };
            ended_ago = Some(29_200);
        }
        "starting" => lines.clear(),
        "waiting-output" => lines.clear(),
        "paused" => {}
        other => panic!("unknown scene {}", other),
    }
    p.m.tick(NOW_MS - 1000, NOW_UNIX - 1);
    if name != "starting" {
        let info = LaneInfo::parse(serde_json::to_string(&st).unwrap().as_bytes(), 4123).unwrap();
        p.m.set_info(info);
    }
    p.m.push_lines(lines);
    if name == "paused" {
        p.m.key(key(KeyCode::Char('p')), ring_rows(size.1));
        p.m.key(key(KeyCode::Up), ring_rows(size.1));
        p.m.push_lines(vec!["SPIDER_PLUS 10.129.100.177  445    IRONCLAD  [*] Done".into()]);
    }
    p.m.tick(NOW_MS, NOW_UNIX);
    p.m.rate = [0.5f32, 1.0, 2.0, 3.5, 2.5, 1.0, 0.0, 0.5, 4.0, 5.0, 3.0, 2.0, 1.5, 2.4].iter().copied().collect();
    if let Some(ago) = ended_ago {
        p.m.ended_at = Some(NOW_MS - ago);
    }
    p
}

/// Widgets and the palette finaliser, no effects (they only decorate; checked separately).
fn frame(p: &Pane) -> Buffer {
    let area = Rect::new(0, 0, p.size.0, p.size.1);
    let mut buf = Buffer::empty(area);
    render(&p.m, &p.paint(), &mut buf, area);
    p.theme.finalize(&mut buf, area, p.glyphs);
    buf
}

fn grid(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        let line: String = (0..buf.area.width).map(|x| buf[(x, y)].symbol().to_string()).collect();
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

fn mods(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        let mask: String = (0..buf.area.width)
            .map(|x| {
                let m = buf[(x, y)].modifier;
                if m.contains(Modifier::REVERSED | Modifier::BOLD) {
                    'r'
                } else if m.contains(Modifier::REVERSED) {
                    'R'
                } else if m.contains(Modifier::CROSSED_OUT) {
                    'X'
                } else if m.contains(Modifier::UNDERLINED) {
                    'U'
                } else if m.contains(Modifier::BOLD) {
                    'B'
                } else {
                    '.'
                }
            })
            .collect();
        let mask = mask.trim_end_matches('.');
        if !mask.is_empty() {
            out.push_str(&format!("{:>2}: {}\n", y, mask));
        }
    }
    out
}

const MODES: [(&str, ColorTier, bool); 5] = [("truecolor", ColorTier::TrueColor, false), ("256", ColorTier::Ansi256, false), ("16", ColorTier::Ansi16, false), ("none", ColorTier::NoColor, false), ("calm", ColorTier::TrueColor, true)];

fn matrix(name: &str, size: (u16, u16)) -> String {
    let mut out = String::new();
    let mut first: Option<String> = None;
    for (mode, tier, calm) in MODES {
        let p = scene(name, tier, calm, size);
        let buf = frame(&p);
        let body = format!("{}\n{}", grid(&buf), mods(&buf));
        out.push_str(&format!("=== {} · {}×{} · t={}ms\n", mode, size.0, size.1, NOW_MS));
        match &first {
            Some(f) if *f == body => out.push_str("(same as truecolor)\n"),
            _ => out.push_str(&body),
        }
        if first.is_none() {
            first = Some(body);
        }
    }
    out
}

#[test]
fn snapshots_running_and_finished_in_every_tier() {
    for name in ["running", "finished"] {
        for size in [(64u16, 24u16), (40, 12)] {
            insta::assert_snapshot!(format!("pane_{}_{}x{}", name, size.0, size.1), matrix(name, size));
        }
    }
}

#[test]
fn snapshots_of_the_other_states() {
    for name in ["failed", "ready", "cancelled", "starting", "waiting-output", "paused"] {
        let p = scene(name, ColorTier::TrueColor, false, (64, 24));
        let buf = frame(&p);
        insta::assert_snapshot!(format!("pane_{}_64x24", name), format!("{}\n{}", grid(&buf), mods(&buf)));
    }
}

#[test]
fn snapshot_with_argv_and_progress_when_state_json_has_them() {
    let mut p = scene("running", ColorTier::TrueColor, false, (64, 24));
    let mut info = p.m.info.clone().unwrap();
    info.argv = Some("nxc smb 10.129.100.177 -u '' -p '' -M spider_plus".into());
    info.progress = Some((14, Some(23)));
    info.unit = Some("files".into());
    p.m.info = Some(info);
    let buf = frame(&p);
    insta::assert_snapshot!("pane_argv_progress_64x24", grid(&buf));
}

#[test]
fn snapshots_in_box_and_ascii_glyphs_and_below_the_minimum() {
    for (tier, name) in [(GlyphTier::B, "box"), (GlyphTier::C, "ascii")] {
        let mut p = scene("running", ColorTier::Ansi16, false, (64, 24));
        p.glyphs = tier;
        insta::assert_snapshot!(format!("pane_running_{}_64x24", name), grid(&frame(&p)));
    }
    let p = scene("running", ColorTier::TrueColor, false, (30, 8));
    insta::assert_snapshot!("pane_minimum_30x8", grid(&frame(&p)));
}

#[test]
fn every_size_renders_without_panicking() {
    for name in ["running", "finished", "starting", "failed", "ready", "paused"] {
        for w in [0u16, 1, 2, 10, 39, 40, 41, 64, 80, 200] {
            for h in [0u16, 1, 2, 5, 11, 12, 13, 24, 60] {
                let mut p = scene(name, ColorTier::Ansi256, false, (w, h));
                let area = Rect::new(0, 0, w, h);
                let mut buf = Buffer::empty(area);
                p.draw(&mut buf, area, Duration::from_millis(16));
            }
        }
    }
}

#[test]
fn colours_follow_the_tier() {
    // a ring line in `signal`, the header on `beskar-1`, the finished label in `signal-hi`
    for (tier, calm) in [(ColorTier::TrueColor, false), (ColorTier::Ansi256, false), (ColorTier::Ansi16, false), (ColorTier::TrueColor, true)] {
        let p = scene("finished", tier, calm, (64, 24));
        let buf = frame(&p);
        let theme = Theme::new(tier, calm);
        let ring_y = ROW_RING as u16;
        assert_eq!(buf[(2, ring_y)].fg, theme.color(Token::Signal), "{:?}", tier);
        assert_eq!(buf[(20, 0)].bg, theme.color(Token::Beskar1), "{:?}", tier);
        assert_eq!(buf[(5, 5)].bg, theme.color(Token::Void), "{:?}", tier);
        let x = (0..64u16).find(|&x| buf[(x, 0)].symbol() == "✓").unwrap();
        assert_eq!(buf[(x, 0)].fg, theme.color(Token::SignalHi));
        assert!(buf[(x, 0)].modifier.contains(Modifier::BOLD));
    }
    if let Color::Rgb(..) = Theme::new(ColorTier::TrueColor, false).color(Token::Signal) {
    } else {
        panic!("truecolor paints RGB");
    }
    assert!(matches!(Theme::new(ColorTier::Ansi256, false).color(Token::Signal), Color::Indexed(_)));
    // no colour: nothing but attributes
    let buf = frame(&scene("finished", ColorTier::NoColor, false, (64, 24)));
    assert!(buf.content.iter().all(|c| matches!(c.fg, Color::Reset) && matches!(c.bg, Color::Reset)), "no colour paints none");
}

#[test]
fn the_newest_line_flashes_ember_hot_except_in_calm() {
    let mut p = scene("running", ColorTier::TrueColor, false, (64, 24));
    p.m.push_lines(vec!["fresh".into()]);
    let y = ROW_RING as u16 + ring_rows(24) as u16 - 1;
    let theme = Theme::new(ColorTier::TrueColor, false);
    assert_eq!(frame(&p)[(2, y)].fg, theme.color(Token::EmberHot));
    p.m.tick(NOW_MS + FLASH_MS, NOW_UNIX);
    assert_eq!(frame(&p)[(2, y)].fg, theme.color(Token::Signal));
    let mut c = scene("running", ColorTier::TrueColor, true, (64, 24));
    c.m.push_lines(vec!["fresh".into()]);
    assert_eq!(frame(&c)[(2, y)].fg, Theme::new(ColorTier::TrueColor, true).color(Token::Signal));
}

#[test]
fn the_rail_burns_while_running_and_is_a_rule_once_finished() {
    let run = frame(&scene("running", ColorTier::TrueColor, false, (64, 24)));
    assert!((0..64u16).any(|x| run[(x, ROW_RAIL as u16)].symbol() == "▄"));
    let done = frame(&scene("finished", ColorTier::TrueColor, false, (64, 24)));
    assert!((0..64u16).all(|x| done[(x, ROW_RAIL as u16)].symbol() == "─"));
    let calm = frame(&scene("running", ColorTier::TrueColor, true, (64, 24)));
    assert!((0..64u16).all(|x| calm[(x, ROW_RAIL as u16)].symbol() == "─"));
}

#[test]
fn the_footer_counts_down() {
    let p = scene("finished", ColorTier::TrueColor, false, (64, 24));
    assert!(grid(&frame(&p)).lines().last().unwrap().contains("closes in 0:24"));
    let mut p = p;
    p.m.tick(NOW_MS + 23_500, NOW_UNIX + 24);
    assert!(grid(&frame(&p)).lines().last().unwrap().contains("closes in 0:01"));
}

// --- effects -------------------------------------------------------------------------------

fn running_json(st: LaneState, facts: u32) -> Reading {
    let s = LaneDirState { reason: if st == LaneState::Failed { "boom".into() } else { "finding".into() }, facts, finished: (st != LaneState::Running).then_some(NOW_UNIX), ..state(4123, st) };
    Reading { info: Some(LaneInfo::parse(serde_json::to_string(&s).unwrap().as_bytes(), 4123).unwrap()), ..Reading::default() }
}

#[test]
fn lane_transitions_play_their_effects_and_calm_skips_them() {
    for (st, look) in [(LaneState::Done, LaneLook::Done), (LaneState::Failed, LaneLook::Failed), (LaneState::ReadyForWbird, LaneLook::Ready), (LaneState::Cancelled, LaneLook::Cancelled)] {
        for calm in [false, true] {
            let mut p = scene("starting", ColorTier::TrueColor, calm, (64, 24));
            let area = Rect::new(0, 0, 64, 24);
            let mut buf = Buffer::empty(area);
            assert!(p.apply(running_json(LaneState::Running, 0)));
            p.draw(&mut buf, area, Duration::from_millis(16));
            assert!(p.apply(running_json(st, 2)));
            assert_eq!(p.m.look(), Some(look));
            assert_eq!(p.fx.is_animating(), !calm, "{:?} calm={}", look, calm);
            // every frame of the transition draws a whole pane
            for _ in 0..50 {
                p.draw(&mut buf, area, Duration::from_millis(20));
                assert!(grid(&buf).contains("BESKAR"));
            }
            // and it settles to the plain view
            assert_eq!(grid(&buf), grid(&frame(&p)), "{:?} calm={}", look, calm);
        }
    }
}

#[test]
fn the_grid_breathes_while_the_pane_waits() {
    let mut p = scene("starting", ColorTier::TrueColor, false, (64, 24));
    let area = Rect::new(0, 0, 64, 24);
    let mut buf = Buffer::empty(area);
    p.draw(&mut buf, area, Duration::from_millis(16));
    assert!(p.fx.is_animating());
    assert!(grid(&buf).contains('·'));
    p.apply(running_json(LaneState::Running, 0));
    p.apply(Reading { lines: vec!["first".into()], ..Reading::default() });
    for _ in 0..30 {
        p.draw(&mut buf, area, Duration::from_millis(20));
    }
    assert!(!grid(&buf).lines().skip(ROW_RING as usize + 1).take(10).any(|l| l.contains('·')));
}

#[test]
fn the_step_down_reaches_the_pane() {
    let mut p = scene("running", ColorTier::TrueColor, false, (64, 24));
    assert_eq!(p.fx.fps(), 20, "inside tmux the pane starts at 20 fps");
    let area = Rect::new(0, 0, 64, 24);
    let mut buf = Buffer::empty(area);
    for _ in 0..120 {
        p.draw(&mut buf, area, Duration::from_millis(50));
        p.fx.record_frame(crate::tui::anim::fx::FrameStats { frame_time: Duration::from_millis(45), bytes: 40_000 });
    }
    assert!(p.fx.fps() < 20, "a slow link steps the pane down: {} fps", p.fx.fps());
}

// --- argv, progress and the heartbeat --------------------------------------------

/// The hunt writes `argv.json` and `heartbeat` when the process starts and `progress.json` when a
/// lane counts; `state.json` carries them too once it is rewritten. The pane reads both.
#[test]
fn side_files_give_the_argv_progress_and_heartbeat() {
    let t = abs_root();
    let d = LaneDir::new(t.path(), 7, 42);
    d.prepare().unwrap();
    // the state is written before the spawn: no argv, no heartbeat yet
    d.write_state(&state(42, LaneState::Running)).unwrap();
    let mut src = Source::new(&d.root, 42);
    let mut m = Model::new(&d.root, 42, CLOSE_AFTER);
    let r = src.read();
    assert_eq!(r.side, Side::default());
    let info = r.info.unwrap();
    assert_eq!((info.argv.as_deref(), info.heartbeat), (None, None));
    m.set_info(info);
    // the process starts: argv.json and the heartbeat appear, then progress
    d.write_argv(&["nxc".into(), "smb".into(), "10.129.100.177".into(), "--shares\u{1b}]0;x\u{7}".into()]).unwrap();
    d.beat_at(NOW_UNIX - 1).unwrap();
    d.set_progress(14, Some(23), Some("files")).unwrap();
    let r = src.read();
    assert_eq!(r.side.argv.as_deref(), Some("nxc smb 10.129.100.177 --shares"));
    assert_eq!((r.side.progress, r.side.unit.as_deref(), r.side.heartbeat), (Some((14, Some(23))), Some("files"), Some(NOW_UNIX - 1)));
    m.side = r.side;
    m.tick(NOW_MS, NOW_UNIX);
    assert_eq!(m.argv(), Some("nxc smb 10.129.100.177 --shares"));
    assert_eq!(m.progress(), (Some((14, Some(23))), Some("files")));
    assert!(!m.stalled());
    // the next state.json carries all of it
    d.write_state(&LaneDirState { lines: 5, ..state(42, LaneState::Running) }).unwrap();
    let raw: crate::exec::child::LaneStateFile = serde_json::from_slice(&std::fs::read(d.state_json()).unwrap()).unwrap();
    assert_eq!(raw.argv.len(), 4);
    assert_eq!((raw.progress, raw.unit.as_deref(), raw.heartbeat), (Some((14, Some(23))), Some("files"), Some(NOW_UNIX - 1)));
    assert_eq!(raw.state.lines, 5);
    let info = src.read().info.unwrap();
    assert_eq!(info.heartbeat, Some(NOW_UNIX - 1));
    // links and oversized side files are not read
    #[cfg(unix)]
    {
        std::fs::remove_file(d.argv_json()).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", d.argv_json()).unwrap();
        assert_eq!(src.read().side.argv, None);
    }
    std::fs::write(d.heartbeat(), "9".repeat(STATE_MAX as usize + 1)).unwrap();
    assert_eq!(src.read().side.heartbeat, None);
}

/// A SIGKILLed hunt leaves `running` in `state.json`: once the heartbeat is older than
/// `HEARTBEAT_STALE_SECS` the pane says the hunt is not responding (header, rail, progress row),
/// stops its clock, and recovers when the heartbeat comes back. No heartbeat at all is never judged.
#[test]
fn a_stale_heartbeat_shows_the_hunt_not_responding() {
    let mut p = scene("running", ColorTier::TrueColor, false, (64, 24));
    assert!(!p.m.stalled(), "no heartbeat: nothing to judge");
    p.m.side.heartbeat = Some(NOW_UNIX - 3);
    assert!(!p.m.stalled());
    let live = grid(&frame(&p));
    assert!(live.contains("running") && !live.contains("not responding"));
    // twenty-one seconds without a beat
    p.m.side.heartbeat = Some(NOW_UNIX - crate::exec::child::HEARTBEAT_STALE_SECS - 1);
    assert!(p.m.stalled());
    let g = grid(&frame(&p));
    assert!(g.lines().next().unwrap().contains("hunt not responding"), "{}", g);
    assert!(g.contains("no heartbeat for 0:21"), "{}", g);
    assert_eq!(p.m.elapsed(), (134 - crate::exec::child::HEARTBEAT_STALE_SECS - 1) as u64, "the clock stops at the last beat");
    insta::assert_snapshot!("pane_hunt_not_responding_64x24", g);
    // the rail is a plain rule, not the burning one
    assert_eq!(g.lines().nth(ROW_RAIL as usize).unwrap().trim_matches('─'), "");
    // an ended lane is never stale; a heartbeat that comes back clears it
    p.m.side.heartbeat = Some(NOW_UNIX);
    assert!(!p.m.stalled());
    let mut done = scene("finished", ColorTier::TrueColor, false, (64, 24));
    done.m.side.heartbeat = Some(NOW_UNIX - 3600);
    assert!(!done.m.stalled());
    // the state's own heartbeat counts too (the newest of the two)
    let mut q = scene("running", ColorTier::TrueColor, false, (64, 24));
    let mut info = q.m.info.clone().unwrap();
    info.heartbeat = Some(NOW_UNIX - 60);
    q.m.info = Some(info);
    assert!(q.m.stalled());
    q.m.side.heartbeat = Some(NOW_UNIX - 1);
    assert!(!q.m.stalled());
}
