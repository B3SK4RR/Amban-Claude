//! Messages into the single-owner `App`. The input reader turns terminal events into
//! `Key`/`Mouse`/`Paste`/`Resize` (key presses only, resizes coalesced); the loop adds engine
//! events, ring wake-ups and clock ticks.
use crate::event::EngineEvent;
use ratatui::crossterm::event::{KeyEvent, MouseEvent};

#[derive(Clone, Debug, PartialEq)]
pub enum Msg {
    Key(KeyEvent),
    Mouse(MouseEvent),
    Paste(String),
    Resize(u16, u16),
    /// a must-not-lose engine event, or a coalesced lossy one
    Engine(EngineEvent),
    /// lane rings changed (the hub's shared Notify fired)
    RingsChanged,
    /// animation / idle clock
    Tick,
    Quit,
}
