//! The `Finisher` trait: writes `report.md` and `wbird.json` at the end of a hunt (and on
//! `Finish`/`Quit`/shutdown) before `Done` is emitted.
use crate::event::DoneStatus;
use std::fmt;
use std::path::PathBuf;

#[async_trait::async_trait]
pub trait Finisher: Send + Sync {
    async fn finish(&self, eng: i64, status: &DoneStatus) -> Result<FinishedOutputs, FinishError>;
}

/// Where the outputs were written.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FinishedOutputs {
    pub report_md: Option<PathBuf>,
    pub wbird_json: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FinishError {
    NotImplemented,
    Store(String),
    Io(String),
}

impl fmt::Display for FinishError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FinishError::NotImplemented => f.write_str("not implemented yet"),
            FinishError::Store(e) => write!(f, "store: {}", e),
            FinishError::Io(e) => write!(f, "io: {}", e),
        }
    }
}

impl std::error::Error for FinishError {}
