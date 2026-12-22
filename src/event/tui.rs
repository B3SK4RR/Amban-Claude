//! `TuiSink`: a bounded mpsc (1024) to the App task, plus lane rings registered in the hub. `emit`
//! awaits capacity, so a slow App slows the engine instead of losing a finding or approval.
//! `emit_lossy` drops `Tally`/`Progress` when full; the next one supersedes them. When the App is
//! gone, events are discarded.
use super::{lane_state_is_live, EngineEvent, EventSink, OutputRing, RingHub};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

pub struct TuiSink {
    tx: mpsc::Sender<EngineEvent>,
    hub: Arc<RingHub>,
}

impl TuiSink {
    pub fn new(tx: mpsc::Sender<EngineEvent>, hub: Arc<RingHub>) -> TuiSink {
        TuiSink { tx, hub }
    }

    /// The hub this sink registers lane rings in (the App reads them from it).
    pub fn hub(&self) -> &Arc<RingHub> {
        &self.hub
    }

    fn track_lane(&self, ev: &EngineEvent) {
        if let EngineEvent::LaneState { id, state, .. } = ev {
            if !lane_state_is_live(*state) {
                self.hub.finish(*id);
            }
        }
    }
}

/// Deliver a must-not-lose event that arrived through `emit_lossy` on a full channel.
fn deliver_later(tx: mpsc::Sender<EngineEvent>, ev: EngineEvent) {
    match tokio::runtime::Handle::try_current() {
        Ok(rt) => {
            rt.spawn(async move {
                let _ = tx.send(ev).await;
            });
        }
        Err(_) => {
            let spawned = std::thread::Builder::new().name("beskar-event-late".into()).spawn(move || {
                let _ = tx.blocking_send(ev);
            });
            if let Err(e) = spawned {
                tracing::error!("could not deliver a must-not-lose event: {}", e);
            }
        }
    }
}

#[async_trait::async_trait]
impl EventSink for TuiSink {
    async fn emit(&self, ev: EngineEvent) {
        self.track_lane(&ev);
        if self.tx.send(ev).await.is_err() {
            tracing::debug!("TUI event receiver is gone; event discarded");
        }
    }

    fn emit_lossy(&self, ev: EngineEvent) {
        if ev.is_lossy() {
            let _ = self.tx.try_send(ev);
            return;
        }
        tracing::warn!("must-not-lose event passed to emit_lossy: {:?}", ev);
        self.track_lane(&ev);
        match self.tx.try_send(ev) {
            Ok(()) | Err(TrySendError::Closed(_)) => {}
            Err(TrySendError::Full(ev)) => deliver_later(self.tx.clone(), ev),
        }
    }

    fn register_lane(&self, id: i64, ring: Arc<OutputRing>) {
        self.hub.adopt(id, ring);
    }

    fn interactive(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Tally, EVENT_CHANNEL};
    use crate::sched::LaneState;
    use std::time::Duration;

    fn must(i: i64) -> EngineEvent {
        EngineEvent::Finding { id: i, severity: crate::fact::model::Severity::Low, lines: vec![format!("finding {}", i)] }
    }

    fn tally(n: u32) -> EngineEvent {
        EngineEvent::Tally(Tally { ran: n, ..Tally::default() })
    }

    /// 5000 must-not-lose events (plus lossy chatter) through a 1024 channel into a consumer that
    /// sleeps: every must-not-lose event arrives, in order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_consumer_never_loses_must_not_lose() {
        let (tx, mut rx) = mpsc::channel(EVENT_CHANNEL);
        let sink = Arc::new(TuiSink::new(tx, Arc::new(RingHub::new())));
        const N: i64 = 5000;
        let producer = tokio::spawn({
            let sink = sink.clone();
            async move {
                for i in 0..N {
                    sink.emit(must(i)).await;
                    sink.emit_lossy(tally(i as u32));
                    sink.emit_lossy(EngineEvent::Progress { id: i, done: 1, total: None, unit: crate::event::ProgressUnit::Lines });
                }
            }
        });
        drop(sink);
        let mut seen = Vec::new();
        let mut lossy = 0usize;
        let mut n = 0u64;
        while let Some(ev) = rx.recv().await {
            n += 1;
            if n.is_multiple_of(512) {
                tokio::time::sleep(Duration::from_millis(5)).await; // a slow App
            }
            match ev {
                EngineEvent::Finding { id, .. } => seen.push(id),
                e if e.is_lossy() => lossy += 1,
                other => panic!("unexpected {:?}", other),
            }
        }
        producer.await.unwrap();
        assert_eq!(seen, (0..N).collect::<Vec<_>>());
        assert!(lossy <= 2 * N as usize);
    }

    #[tokio::test]
    async fn lossy_is_dropped_when_full_and_emit_waits() {
        let (tx, mut rx) = mpsc::channel(4);
        let sink = Arc::new(TuiSink::new(tx, Arc::new(RingHub::new())));
        for i in 0..10 {
            sink.emit_lossy(tally(i)); // never blocks
        }
        assert_eq!(rx.len(), 4, "lossy events past capacity were dropped");

        // a must-not-lose emit waits for room instead of dropping
        let pending = tokio::spawn({
            let sink = sink.clone();
            async move { sink.emit(EngineEvent::Quiescent { pending: 1 }).await }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!pending.is_finished(), "emit must wait while the channel is full");
        // lossy traffic does not overtake the waiting emit
        rx.recv().await.unwrap();
        sink.emit_lossy(tally(99));
        tokio::time::timeout(Duration::from_secs(1), pending).await.unwrap().unwrap();
        let rest: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert_eq!(rest.len(), 4);
        assert_eq!(rest.last(), Some(&EngineEvent::Quiescent { pending: 1 }));
    }

    #[tokio::test]
    async fn must_not_lose_through_emit_lossy_is_still_delivered() {
        let (tx, mut rx) = mpsc::channel(1);
        let sink = TuiSink::new(tx, Arc::new(RingHub::new()));
        sink.emit_lossy(tally(1)); // fills the channel
        sink.emit_lossy(EngineEvent::ApprovalResolved { id: 7, approved: true }); // misuse, channel full
        assert_eq!(rx.recv().await.unwrap(), tally(1));
        let late = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().unwrap();
        assert_eq!(late, EngineEvent::ApprovalResolved { id: 7, approved: true });
    }

    #[test]
    fn misuse_outside_a_runtime_is_still_delivered() {
        let (tx, mut rx) = mpsc::channel(1);
        let sink = TuiSink::new(tx, Arc::new(RingHub::new()));
        sink.emit_lossy(tally(1));
        sink.emit_lossy(EngineEvent::Quiescent { pending: 3 });
        assert_eq!(rx.blocking_recv().unwrap(), tally(1));
        assert_eq!(rx.blocking_recv().unwrap(), EngineEvent::Quiescent { pending: 3 });
    }

    #[tokio::test]
    async fn closed_receiver_does_not_hang() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let sink = TuiSink::new(tx, Arc::new(RingHub::new()));
        tokio::time::timeout(Duration::from_secs(1), sink.emit(EngineEvent::Quiescent { pending: 0 })).await.unwrap();
        sink.emit_lossy(tally(1));
        sink.emit_lossy(EngineEvent::Quiescent { pending: 0 });
        assert!(sink.interactive());
    }

    #[tokio::test]
    async fn rings_follow_the_lane_lifecycle() {
        let (tx, mut rx) = mpsc::channel(EVENT_CHANNEL);
        let hub = Arc::new(RingHub::new());
        let sink = TuiSink::new(tx, hub.clone());
        let ring = hub.ring(12);
        sink.register_lane(12, ring.clone());
        assert_eq!(hub.counts(), (1, 0));
        sink.emit(EngineEvent::LaneState { id: 12, state: LaneState::Running, reason: String::new(), secs: 0.0 }).await;
        assert_eq!(hub.counts(), (1, 0));
        sink.emit(EngineEvent::LaneState { id: 12, state: LaneState::Done, reason: "info".into(), secs: 3.0 }).await;
        assert_eq!(hub.counts(), (0, 1), "a lane that left Running moves to the finished LRU");
        assert!(Arc::ptr_eq(&hub.get(12).unwrap(), &ring), "and stays readable");
        assert!(Arc::ptr_eq(sink.hub(), &hub));
        assert_eq!(rx.recv().await.unwrap(), EngineEvent::LaneState { id: 12, state: LaneState::Running, reason: String::new(), secs: 0.0 });
    }
}
