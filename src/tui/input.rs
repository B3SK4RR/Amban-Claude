//! The one input reader: crossterm's `EventStream` is polled only by the run loop, never mixed with
//! `poll`/`read`. This module turns its events into `Msg`s (key presses and repeats only, mouse,
//! paste) and coalesces resizes: a drag-resize sends dozens, and the UI lays out once, after the
//! size has been still for `RESIZE_QUIET`.
use crate::tui::msg::Msg;
use futures::StreamExt;
use ratatui::crossterm::event::{Event, EventStream, KeyEventKind};
use std::time::{Duration, Instant};

/// How long the size must stay still before the UI lays out again.
pub const RESIZE_QUIET: Duration = Duration::from_millis(40);

/// A terminal event as a message. Resizes come back as `Msg::Resize` for the coalescer; focus
/// events and key releases are dropped.
pub fn to_msg(ev: Event) -> Option<Msg> {
    match ev {
        Event::Key(k) if matches!(k.kind, KeyEventKind::Press | KeyEventKind::Repeat) => Some(Msg::Key(k)),
        Event::Key(_) => None,
        Event::Mouse(m) => Some(Msg::Mouse(m)),
        Event::Paste(s) => Some(Msg::Paste(s)),
        Event::Resize(w, h) => Some(Msg::Resize(w, h)),
        Event::FocusGained | Event::FocusLost => None,
    }
}

/// Keeps the newest size until it has been still for `RESIZE_QUIET`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResizeCoalescer {
    pending: Option<(u16, u16, Instant)>,
}

impl ResizeCoalescer {
    pub fn push(&mut self, w: u16, h: u16, now: Instant) {
        self.pending = Some((w, h, now));
    }

    /// The settled size, once it has been still long enough.
    pub fn take(&mut self, now: Instant) -> Option<(u16, u16)> {
        match self.pending {
            Some((w, h, at)) if now.duration_since(at) >= RESIZE_QUIET => {
                self.pending = None;
                Some((w, h))
            }
            _ => None,
        }
    }

    /// When to look again.
    pub fn deadline(&self) -> Option<Instant> {
        self.pending.map(|(_, _, at)| at + RESIZE_QUIET)
    }
}

/// The input stream (crossterm's `EventStream`).
pub struct Input {
    stream: EventStream,
}

impl Default for Input {
    fn default() -> Input {
        Input::new()
    }
}

impl Input {
    pub fn new() -> Input {
        Input { stream: EventStream::new() }
    }

    /// The next terminal event; `None` when the terminal is gone.
    pub async fn next(&mut self) -> Option<Event> {
        match self.stream.next().await {
            Some(Ok(ev)) => Some(ev),
            Some(Err(e)) => {
                tracing::warn!("terminal input: {}", e);
                None
            }
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventState, KeyModifiers};

    #[test]
    fn only_presses_and_repeats_become_keys() {
        let press = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE);
        assert!(matches!(to_msg(Event::Key(press)), Some(Msg::Key(_))));
        let release = KeyEvent { kind: KeyEventKind::Release, state: KeyEventState::NONE, ..press };
        assert_eq!(to_msg(Event::Key(release)), None);
        assert_eq!(to_msg(Event::FocusLost), None);
        assert_eq!(to_msg(Event::Paste("x".into())), Some(Msg::Paste("x".into())));
    }

    #[test]
    fn resizes_coalesce_until_the_size_is_still() {
        let t0 = Instant::now();
        let mut c = ResizeCoalescer::default();
        assert_eq!(c.take(t0), None);
        c.push(100, 30, t0);
        c.push(110, 31, t0 + Duration::from_millis(10));
        c.push(120, 40, t0 + Duration::from_millis(20));
        assert_eq!(c.take(t0 + Duration::from_millis(30)), None, "still moving");
        assert_eq!(c.deadline(), Some(t0 + Duration::from_millis(60)));
        assert_eq!(c.take(t0 + Duration::from_millis(60)), Some((120, 40)), "only the last size");
        assert_eq!(c.take(t0 + Duration::from_millis(200)), None);
    }
}
