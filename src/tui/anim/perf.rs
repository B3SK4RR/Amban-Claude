//! Performance: measure frame time and bytes per frame, step down when the moving average passes 60% of
//! the frame budget (or about 150 KB/s over SSH), step back up after 5 s with room to spare. The ladder,
//! in order: fps 30, 20, 12; colour LUT 48 to 24 steps; ambient density halved; optional effects (warp,
//! rays, grid) skipped. Plus the counting writer the render loop wraps stdout in, and the F12 overlay.
use super::canvas::{Canvas, ROUND};
use crate::tui::theme::Token;
use ratatui::style::Modifier;
use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// One rung of the step-down ladder.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rung {
    pub fps: u32,
    /// colour LUT steps
    pub steps: u16,
    /// ambient density factor
    pub density: f32,
    /// optional effects (warp, rays, grid) still run
    pub optional: bool,
    pub label: &'static str,
}

pub const LADDER: [Rung; 7] = [
    Rung { fps: 30, steps: 96, density: 1.0, optional: true, label: "full" },
    Rung { fps: 20, steps: 96, density: 1.0, optional: true, label: "20 fps" },
    Rung { fps: 12, steps: 96, density: 1.0, optional: true, label: "12 fps" },
    Rung { fps: 12, steps: 48, density: 1.0, optional: true, label: "colour 48 steps" },
    Rung { fps: 12, steps: 24, density: 1.0, optional: true, label: "colour 24 steps" },
    Rung { fps: 12, steps: 24, density: 0.5, optional: true, label: "ambient 50%" },
    Rung { fps: 12, steps: 24, density: 0.5, optional: false, label: "optional fx off" },
];

/// Over SSH, keep the stream under about 150 KB/s.
pub const SSH_BYTES_PER_SEC: f32 = 150_000.0;
/// Step down above this share of the frame budget.
pub const OVER: f32 = 0.6;
/// Room to spare: under this share (and half the byte budget).
pub const ROOM: f32 = 0.3;
pub const STEP_UP_AFTER: Duration = Duration::from_secs(5);
/// No two step-downs closer than this, so one slow frame cannot fall through the ladder.
pub const SETTLE: Duration = Duration::from_millis(1000);

/// Where the frames go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Link {
    #[default]
    Local,
    Ssh,
    Tmux,
}

impl Link {
    pub fn from_env() -> Link {
        let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
        if set("SSH_CONNECTION") || set("SSH_TTY") {
            Link::Ssh
        } else if set("TMUX") {
            Link::Tmux
        } else {
            Link::Local
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Link::Local => "local",
            Link::Ssh => "ssh",
            Link::Tmux => "tmux",
        }
    }
}

/// The step-down governor. Time is the effect clock, so tests drive it directly.
#[derive(Clone, Debug, PartialEq)]
pub struct Governor {
    step: usize,
    link: Link,
    avg_ms: f32,
    avg_bytes: f32,
    samples: u32,
    last_change: Duration,
    room_since: Option<Duration>,
}

impl Governor {
    /// SSH and tmux start at 20 fps.
    pub fn new(link: Link) -> Governor {
        Governor { step: usize::from(link != Link::Local), link, avg_ms: 0.0, avg_bytes: 0.0, samples: 0, last_change: Duration::ZERO, room_since: None }
    }

    pub fn rung(&self) -> Rung {
        LADDER[self.step]
    }
    pub fn step(&self) -> usize {
        self.step
    }
    pub fn link(&self) -> Link {
        self.link
    }
    pub fn avg_ms(&self) -> f32 {
        self.avg_ms
    }
    pub fn avg_bytes(&self) -> f32 {
        self.avg_bytes
    }
    pub fn budget_ms(&self) -> f32 {
        1000.0 / self.rung().fps as f32
    }

    /// Feed one frame's measurement at effect-clock time `now`.
    pub fn record(&mut self, frame_time: Duration, bytes: usize, now: Duration) {
        let ms = frame_time.as_secs_f32() * 1000.0;
        let k = if self.samples < 8 { 1.0 / (self.samples + 1) as f32 } else { 0.15 };
        self.avg_ms += (ms - self.avg_ms) * k;
        self.avg_bytes += (bytes as f32 - self.avg_bytes) * k;
        self.samples = self.samples.saturating_add(1);
        let budget = self.budget_ms();
        let rate = self.avg_bytes * self.rung().fps as f32;
        let ssh = self.link == Link::Ssh;
        let over = self.avg_ms > OVER * budget || (ssh && rate > SSH_BYTES_PER_SEC);
        let room = self.avg_ms < ROOM * budget && (!ssh || rate < SSH_BYTES_PER_SEC / 2.0);
        if over {
            self.room_since = None;
            if self.step + 1 < LADDER.len() && now.saturating_sub(self.last_change) >= SETTLE {
                self.step += 1;
                self.last_change = now;
            }
        } else if room {
            let since = *self.room_since.get_or_insert(now);
            if self.step > 0 && now.saturating_sub(since) >= STEP_UP_AFTER {
                self.step -= 1;
                self.last_change = now;
                self.room_since = Some(now);
            }
        } else {
            self.room_since = None;
        }
    }
}

/// A shared byte counter for the counting writer.
#[derive(Clone, Debug, Default)]
pub struct ByteCounter(Arc<AtomicUsize>);

impl ByteCounter {
    /// Bytes written since the last take.
    pub fn take(&self) -> usize {
        self.0.swap(0, Ordering::Relaxed)
    }
}

/// Wraps the terminal's writer and counts every byte.
#[derive(Debug)]
pub struct CountingWriter<W> {
    inner: W,
    count: ByteCounter,
}

impl<W: Write> CountingWriter<W> {
    pub fn new(inner: W) -> Self {
        CountingWriter { inner, count: ByteCounter::default() }
    }
    pub fn counter(&self) -> ByteCounter {
        self.count.clone()
    }
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.count.0.fetch_add(n, Ordering::Relaxed);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The F12 overlay: fps, frame ms, KB per frame, the link and the current step, top right.
pub fn overlay(c: &mut Canvas, g: &Governor) {
    let (w, h) = (34, 8);
    if c.w() < w || c.h() < h {
        return;
    }
    let x = c.x0() + c.w() - w - 1;
    let y = c.y0() + 1;
    let stepping = g.step() > usize::from(g.link() != Link::Local);
    let pal = c.pal;
    c.frame((x, y, w, h), ROUND, pal.tok(Token::Beskar3), Some(pal.tok(Token::VoidRaised)));
    let fill = Some(pal.tok(Token::VoidRaised));
    c.text(x + 2, y, " F12 · RENDER ", Some(pal.tok(Token::SignalHi)), fill, Modifier::BOLD);
    let (rl, rc) = if stepping { ("stepping down", Token::Ember) } else { ("ok", Token::SignalHi) };
    c.rtext(x + w - 3, y, &format!(" {rl} "), Some(pal.tok(rc)), fill, Modifier::empty());
    let rows: [(&str, String, Token); 5] = [
        ("fps", g.rung().fps.to_string(), Token::Text),
        ("frame", format!("{:.1} ms", g.avg_ms()), if g.avg_ms() > OVER * g.budget_ms() { Token::Ember } else { Token::Text }),
        ("bytes", format!("{:.1} KB/frame", g.avg_bytes() / 1024.0), Token::Text),
        ("link", g.link().label().to_string(), Token::Text),
        ("step", format!("{}/{} {}", g.step(), LADDER.len() - 1, g.rung().label), Token::Text),
    ];
    for (i, (k, v, tok)) in rows.iter().enumerate() {
        let yy = y + 1 + i as i32;
        c.text(x + 2, yy, k, Some(pal.tok(Token::Beskar4)), fill, Modifier::empty());
        c.text(x + 10, yy, v, Some(pal.tok(*tok)), fill, Modifier::BOLD);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }

    #[test]
    fn starts_at_twenty_over_ssh_and_tmux() {
        assert_eq!(Governor::new(Link::Local).rung().fps, 30);
        assert_eq!(Governor::new(Link::Ssh).rung().fps, 20);
        assert_eq!(Governor::new(Link::Tmux).rung().fps, 20);
    }

    #[test]
    fn steps_down_in_order_then_back_up() {
        let mut g = Governor::new(Link::Local);
        let mut now = 0;
        // 25 ms frames: over 60% of 33 ms, of 50 ms, and still over at 12 fps? 25 < 0.6·83
        for _ in 0..200 {
            now += 40;
            g.record(ms(25), 4000, ms(now));
        }
        assert_eq!(g.rung().fps, 20, "one rung: 25 ms is under 60% of the 20 fps budget");
        for _ in 0..200 {
            now += 40;
            g.record(ms(60), 4000, ms(now));
        }
        assert!(g.step() >= 3, "fps first, then colour steps: {}", g.step());
        let order: Vec<u32> = LADDER.iter().map(|r| r.fps).collect();
        assert_eq!(order, [30, 20, 12, 12, 12, 12, 12]);
        let deep = g.step();
        for _ in 0..400 {
            now += 40;
            g.record(ms(2), 2000, ms(now));
        }
        assert!(g.step() < deep, "steps back up with room");
    }

    #[test]
    fn waits_five_seconds_before_stepping_up() {
        let mut g = Governor::new(Link::Ssh);
        g.record(ms(1), 100, ms(0));
        g.record(ms(1), 100, ms(4900));
        assert_eq!(g.step(), 1);
        g.record(ms(1), 100, ms(5100));
        assert_eq!(g.step(), 0);
    }

    #[test]
    fn ssh_bytes_step_down() {
        let mut g = Governor::new(Link::Ssh);
        for i in 0..50 {
            g.record(ms(2), 20_000, ms(1000 + i * 1100));
        }
        assert!(g.step() > 1, "20 KB × 20 fps = 400 KB/s is over SSH's budget");
    }

    #[test]
    fn counting_writer_counts() {
        let mut w = CountingWriter::new(Vec::new());
        let c = w.counter();
        w.write_all(b"hello").unwrap();
        assert_eq!(c.take(), 5);
        assert_eq!(c.take(), 0);
    }
}
