//! Terminal setup and teardown: raw mode and the alternate screen, bracketed paste and (by default) mouse
//! capture, a panic hook that restores the terminal before the report prints (color-eyre), file-only tracing
//! (never stdout in the alt screen), and every draw wrapped in synchronized output and measured (frame time
//! and bytes written) for the step-down. `try_init` is the plain fallback's switch: with no TTY it fails and
//! the hunt runs with the plain sink.
use crate::tui::anim::fx::FrameStats;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::event::{DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture};
use ratatui::crossterm::terminal::{self, BeginSynchronizedUpdate, EndSynchronizedUpdate, EnterAlternateScreen, LeaveAlternateScreen};
use ratatui::crossterm::{cursor, execute};
use ratatui::{Frame, Terminal};
use std::io::{self, IsTerminal, Stdout, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Once};
use std::time::Instant;

/// A writer that counts the bytes going through it (bytes per frame).
pub struct CountingWriter<W> {
    inner: W,
    count: Arc<AtomicUsize>,
}

impl<W> CountingWriter<W> {
    pub fn new(inner: W) -> CountingWriter<W> {
        CountingWriter { inner, count: Arc::new(AtomicUsize::new(0)) }
    }
    pub fn counter(&self) -> Arc<AtomicUsize> {
        self.count.clone()
    }
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.count.fetch_add(n, Ordering::Relaxed);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub type Backend = CrosstermBackend<CountingWriter<Stdout>>;

/// The terminal while the TUI owns it; dropping it restores the terminal.
pub struct TermGuard {
    pub term: Terminal<Backend>,
    bytes: Arc<AtomicUsize>,
    mouse: bool,
}

/// Is there a terminal to draw on (stdin and stdout are TTYs)?
pub fn available() -> bool {
    io::stdout().is_terminal() && io::stdin().is_terminal()
}

/// Take the terminal: raw mode, alternate screen, bracketed paste, mouse capture when `mouse`.
/// Fails without a TTY (the caller falls back to plain mode).
pub fn try_init(mouse: bool) -> io::Result<TermGuard> {
    if !available() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "not a terminal"));
    }
    install_hooks();
    terminal::enable_raw_mode()?;
    let mut out = io::stdout();
    let setup = execute!(out, EnterAlternateScreen, EnableBracketedPaste, cursor::Hide).and_then(|_| if mouse { execute!(out, EnableMouseCapture) } else { Ok(()) });
    if let Err(e) = setup {
        let _ = restore();
        return Err(e);
    }
    let writer = CountingWriter::new(io::stdout());
    let bytes = writer.counter();
    let mut term = match Terminal::new(CrosstermBackend::new(writer)) {
        Ok(t) => t,
        Err(e) => {
            let _ = restore();
            return Err(e);
        }
    };
    // `clear` asks the terminal where the cursor is; a terminal that never answers must not be
    // left in raw mode on the alternate screen
    if let Err(e) = term.clear() {
        let _ = restore();
        return Err(e);
    }
    Ok(TermGuard { term, bytes, mouse })
}

/// Give the terminal back (also from the panic hook). Safe to call more than once.
pub fn restore() -> io::Result<()> {
    let mut out = io::stdout();
    let _ = execute!(out, DisableMouseCapture, DisableBracketedPaste, EndSynchronizedUpdate);
    let r = terminal::disable_raw_mode();
    let _ = execute!(out, LeaveAlternateScreen, cursor::Show);
    r
}

impl TermGuard {
    /// Turn mouse capture on or off (`m`; off lets the terminal select text).
    pub fn set_mouse(&mut self, on: bool) -> io::Result<()> {
        if on == self.mouse {
            return Ok(());
        }
        self.mouse = on;
        let w = self.term.backend_mut();
        if on {
            execute!(w, EnableMouseCapture)
        } else {
            execute!(w, DisableMouseCapture)
        }
    }

    /// One frame inside synchronized output, measured.
    pub fn draw(&mut self, f: impl FnOnce(&mut Frame)) -> io::Result<FrameStats> {
        let before = self.bytes.load(Ordering::Relaxed);
        let t0 = Instant::now();
        execute!(self.term.backend_mut(), BeginSynchronizedUpdate)?;
        let r = self.term.draw(f).map(|_| ());
        let end = execute!(self.term.backend_mut(), EndSynchronizedUpdate);
        r?;
        end?;
        Ok(FrameStats { frame_time: t0.elapsed(), bytes: self.bytes.load(Ordering::Relaxed).saturating_sub(before) })
    }
}

impl Drop for TermGuard {
    fn drop(&mut self) {
        let _ = restore();
    }
}

/// color-eyre's report hooks, then a panic hook that restores the terminal first, so the report
/// lands on a normal screen. Installed once per process.
pub fn install_hooks() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = color_eyre::config::HookBuilder::default().display_env_section(false).install();
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = restore();
            prev(info);
        }));
    });
}

/// File-only tracing for the TUI's lifetime (`<dir>/tui.log`); nothing goes to stdout while the
/// alternate screen is up. `None` when a subscriber is already set or the file cannot open.
pub fn init_logging(dir: &Path) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    std::fs::create_dir_all(dir).ok()?;
    let appender = tracing_appender::rolling::never(dir, "tui.log");
    let (writer, guard) = tracing_appender::non_blocking(appender);
    tracing_subscriber::fmt().with_writer(writer).with_ansi(false).with_target(false).try_init().ok()?;
    Some(guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counting_writer_counts() {
        let mut w = CountingWriter::new(Vec::new());
        let c = w.counter();
        w.write_all(b"\x1b[?2026h hello").unwrap();
        assert_eq!(c.load(Ordering::Relaxed), 14);
    }

    #[test]
    fn without_a_tty_init_fails_and_the_caller_falls_back() {
        // the test harness has no TTY on stdin (cargo test pipes it)
        if !available() {
            assert!(try_init(true).is_err());
        }
    }
}
