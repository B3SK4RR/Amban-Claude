//! Process execution. `blocking` runs installs, self-heal and doctor (not lanes); `child` is the
//! async spawn/stream/cancel API; `procs` is `ProcRegistry`, which kills only what this hunt created.
pub mod blocking;
pub mod child;
pub mod procs;

pub use blocking::{run, shell_split, ExecRes, ExecStatus};
