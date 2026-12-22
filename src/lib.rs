//! beskar: the amban2 recon engine.
//!
//! The binary (`src/main.rs`) only dispatches. Every module lives in this library so the integration
//! tests under `tests/` can reach the shared types.

pub mod bootstrap;
pub mod diagnose;
pub mod engagement;
pub mod heal;
pub mod llm;
pub mod target;
pub mod ui;

// --- the data/config paths, and the plain console of the installer, self-heal and doctor ---
pub mod out;
pub mod store;

pub mod cli;
pub mod commands;
pub mod event;
pub mod exec;
pub mod fact;
pub mod install_coord;
pub mod lane;
pub mod net;
pub mod output;
pub mod panes;
pub mod parse;
pub mod sched;
pub mod scope;
pub mod sys;
pub mod tools;
pub mod tui;
pub mod update;

