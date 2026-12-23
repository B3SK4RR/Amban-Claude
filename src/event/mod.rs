//! Engine and UI: the `EventSink` trait and `EngineEvent` (control plane, must-not-lose except the
//! lossy kinds), `EngineCmd` (UI to supervisor) and the output rings (data plane). `Tally`/`Progress`
//! use `emit_lossy`; passing a must-not-lose event there panics in `TestSink`. The UI never awaits
//! the command channel: `CmdOutbox` `try_send`s and keeps a local FIFO when full.
pub mod plain;
pub mod ring;
pub mod test;
pub mod tui;

pub use ring::{Line, OutputRing, RingHub};

use crate::fact::model::{FactKind, ScopeStatus, Severity};
use crate::lane::model::Mode;
use crate::sched::LaneState;
use crate::scope::ScopeSummary;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Capacity of the bounded must-not-lose event channel.
pub const EVENT_CHANNEL: usize = 1024;
/// Capacity of the bounded command channel.
pub const CMD_CHANNEL: usize = 64;

#[async_trait::async_trait]
pub trait EventSink: Send + Sync {
    /// Must-not-lose events: awaits channel capacity (bounded, 1024). Never called from a blocking context.
    async fn emit(&self, ev: EngineEvent);
    /// Coalescable events only (Tally, Progress): try_send, dropped when full.
    fn emit_lossy(&self, ev: EngineEvent);
    fn register_lane(&self, id: i64, ring: Arc<OutputRing>);
    /// Can someone answer approvals right now? (TUI: yes; plain: stdin is a TTY and not --unattended)
    fn interactive(&self) -> bool;
}

#[derive(Clone, Debug, PartialEq)]
pub enum EngineEvent {
    HuntStarted { target: String, engagement: i64, profile: Mode, scope: ScopeSummary },
    /// `lane_run`: the lane run whose output produced the fact (or a derivation from it); `None` for
    /// the seed, operator input and re-classifications
    FactDiscovered { fact_id: i64, kind: FactKind, summary: String, subject: String, scope: ScopeStatus, lane_run: Option<i64> },
    ScopeChanged { fact_id: i64, from: ScopeStatus, to: ScopeStatus, reason: String },
    LaneQueued { id: i64, lane: String, subject: String },
    LaneState { id: i64, state: LaneState, reason: String, secs: f64 },
    /// the argv a lane run's process was started with (after the proxy wrapper and any approved fix),
    /// sent right after its `LaneState{Running}`; sinks show it display-safe
    LaneArgv { id: i64, argv: Vec<String> },
    Finding { id: i64, severity: Severity, lines: Vec<String> },
    ReadyForWbird { subject: String, reason: String },
    ApprovalNeeded { id: i64, kind: ApprovalKind, summary: String, evidence: String, argv: Option<Vec<String>> },
    ApprovalResolved { id: i64, approved: bool },
    /// nobody needs to answer it any more
    ApprovalWithdrawn { id: i64 },
    HostsFileChanged { engagement: i64, added: Vec<(IpAddr, String)>, removed: Vec<String>, conflicts: Vec<(String, String)> },
    CapReached { kind: String, held: u32 },
    Quiescent { pending: u32 },
    /// the target says nothing at all (`hint`: what to look at), or it answers after all
    Target { ip: IpAddr, answers: bool, hint: String },
    /// lossy
    Tally(Tally),
    /// lossy; `done` and `total` count `unit`s
    Progress { id: i64, done: u64, total: Option<u64>, unit: ProgressUnit },
    UpdateAvailable { current: String, latest: String },
    Done(DoneInfo),
}

impl EngineEvent {
    /// Tally and Progress may be dropped under back-pressure; everything else must arrive.
    pub fn is_lossy(&self) -> bool {
        matches!(self, EngineEvent::Tally(_) | EngineEvent::Progress { .. })
    }
}

/// What a `Progress` count counts (the lane detail's `14/23 files`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, strum::IntoStaticStr, strum::EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum ProgressUnit {
    /// output lines the tool printed so far (what the supervisor can always count)
    #[default]
    Lines,
    Files,
    Requests,
    Hosts,
}

impl ProgressUnit {
    /// The word after the count: `lines`, `files`, …
    pub fn word(self) -> &'static str {
        self.into()
    }
}

/// UI to supervisor, on a bounded mpsc (64). The UI only `try_send`s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EngineCmd {
    Approve(i64),
    Decline(i64),
    /// the only bulk approval; covers pending RiskNoisy approvals only
    ApproveAllNoisy,
    CancelLane(i64),
    CancelAll,
    /// re-read scope config, re-classify, cancel newly excluded work
    ReloadScope,
    /// write outputs now; pending approvals stay pending
    Finish,
    /// cancel everything, write outputs, exit
    Quit,
}

/// Every question the engine asks is an approval row of one of these kinds. Stored as snake_case
/// TEXT in `approvals.kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::EnumString, strum::IntoStaticStr, strum::EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum ApprovalKind {
    /// a ThirdParty fact (CDN, cloud, SaaS, external NS)
    ScopeThirdParty,
    /// a PendingApproval fact with no org link
    ScopeUnlinked,
    /// a subsidiary candidate with a lone Reported signal, or subsidiary_auto = Confirm
    ScopeSubsidiary,
    /// a subnet sweep
    ScopeNetwork,
    /// a noisy lane under --confirm-noisy
    RiskNoisy,
    /// an intrusive lane (none in v1)
    RiskIntrusive,
    /// a lane whose endpoint failed the check, incl. tls-evidence
    Endpoint,
    /// a non-catalog auto-fix
    Fix,
    /// one LLM suggestion
    Llm,
    /// a budget
    Cap,
    /// write a name that the hosts rules held back
    HostsException,
}

impl ApprovalKind {
    /// The single place that decides what a bulk approval may touch.
    pub fn bulk_ok(self) -> bool {
        matches!(self, ApprovalKind::RiskNoisy)
    }
}

/// Running counters for the header and the summary (lossy, coalescable).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub ran: u32,
    pub findings: u32,
    pub infos: u32,
    pub negatives: u32,
    pub failed: u32,
    pub skipped: u32,
    pub declined: u32,
    pub running: u32,
    pub queued: u32,
    pub waiting_approval: u32,
}

/// How the hunt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DoneStatus {
    /// the true fixpoint: nothing ready, running, batched or timed, and no pending approvals
    Complete,
    /// quiescent with approvals pending; exit code 3 when unattended
    WaitingForApproval { pending: u32 },
    BudgetExhausted,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DoneInfo {
    pub engagement: i64,
    pub status: DoneStatus,
    pub tally: Tally,
    /// report.md, wbird.json (from the `Finisher`)
    pub outputs: Vec<PathBuf>,
    pub secs: f64,
    /// the target never answered: its address
    pub silent: Option<IpAddr>,
}

impl DoneInfo {
    /// What a hunt of a box that never answered says in place of "hunt complete".
    pub fn silence(&self) -> Option<String> {
        self.silent.map(|ip| format!("{} never answered. Box off, new IP or VPN down?", ip))
    }
}

/// The supervisor has dropped its command receiver: nothing will ever take a command again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CmdClosed;

/// The UI side of the command channel. A UI that awaited it could deadlock with the supervisor's
/// `emit`, so `send` queues and `try_send`s in order; on `Full` the rest waits for the next `flush`
/// (call it every tick).
pub struct CmdOutbox {
    tx: mpsc::Sender<EngineCmd>,
    queue: VecDeque<EngineCmd>,
}

impl CmdOutbox {
    pub fn new(tx: mpsc::Sender<EngineCmd>) -> CmdOutbox {
        CmdOutbox { tx, queue: VecDeque::new() }
    }

    /// Queue `cmd` behind any waiting commands and send what the channel takes now.
    pub fn send(&mut self, cmd: EngineCmd) -> Result<(), CmdClosed> {
        self.queue.push_back(cmd);
        self.flush()
    }

    /// Retry the waiting commands in order; stops at the first `Full`.
    pub fn flush(&mut self) -> Result<(), CmdClosed> {
        while let Some(&cmd) = self.queue.front() {
            match self.tx.try_send(cmd) {
                Ok(()) => {
                    self.queue.pop_front();
                }
                Err(mpsc::error::TrySendError::Full(_)) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => return Err(CmdClosed),
            }
        }
        Ok(())
    }

    /// Commands still waiting for room in the channel.
    pub fn pending(&self) -> usize {
        self.queue.len()
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// Resolves when the supervisor drops its receiver.
    pub async fn closed(&self) {
        self.tx.closed().await
    }
}

/// `true` while a lane task may still write to the lane's ring. In every other state no task is
/// producing output, so the ring can move to the finished LRU.
pub(crate) fn lane_state_is_live(state: LaneState) -> bool {
    matches!(state, LaneState::Running)
}

/// Strip what must never reach a terminal from an event string: C0/C1 controls (ESC, BEL, CR, ...)
/// are dropped, tabs and newlines become spaces. Target text is cleaned at the engine boundary
/// already; this is the sinks' second line of defence.
pub(crate) fn display_safe(s: &str) -> String {
    s.chars()
        .filter_map(|c| match c {
            '\t' | '\n' => Some(' '),
            c if c.is_control() => None,
            // bidi overrides can reorder what the operator reads (Trojan Source)
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => None,
            c => Some(c),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbox_never_blocks_and_keeps_order_when_full() {
        let (tx, mut rx) = mpsc::channel(2);
        let mut out = CmdOutbox::new(tx);
        for id in 1..=5 {
            out.send(EngineCmd::Approve(id)).unwrap();
        }
        assert_eq!(out.pending(), 3, "two fit, three wait locally");
        assert_eq!(rx.try_recv().unwrap(), EngineCmd::Approve(1));
        out.send(EngineCmd::Quit).unwrap();
        assert_eq!(out.pending(), 3, "a new command queues behind the waiting ones, never ahead");
        let mut got = Vec::new();
        while out.pending() > 0 {
            while let Ok(c) = rx.try_recv() {
                got.push(c);
            }
            out.flush().unwrap();
        }
        while let Ok(c) = rx.try_recv() {
            got.push(c);
        }
        assert_eq!(got, vec![EngineCmd::Approve(2), EngineCmd::Approve(3), EngineCmd::Approve(4), EngineCmd::Approve(5), EngineCmd::Quit]);

        drop(rx);
        assert!(out.is_closed());
        assert_eq!(out.send(EngineCmd::Finish), Err(CmdClosed));
    }

    #[test]
    fn display_safe_strips_controls_and_bidi() {
        assert_eq!(display_safe("a\x1b]52;c;ZXZpbA==\x07b"), "a]52;c;ZXZpbA==b");
        assert_eq!(display_safe("x\r\ny\tz\u{9b}31m"), "x y z31m");
        assert_eq!(display_safe("admin\u{202E}txt.exe"), "admintxt.exe");
        assert_eq!(display_safe("Sharename  Type ✓ ünï"), "Sharename  Type ✓ ünï");
    }
}
