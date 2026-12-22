//! `TestSink`: records every event into a `Vec` for assertions.
//!
//! It is strict where the real sinks are forgiving: a must-not-lose event handed to `emit_lossy` panics,
//! so an engine test catches the misuse instead of a hunt silently losing the event.
use super::{EngineEvent, EventSink, OutputRing};
use parking_lot::Mutex;
use std::sync::Arc;
use tokio::sync::Notify;

#[derive(Default)]
pub struct TestSink {
    events: Mutex<Vec<EngineEvent>>,
    interactive: bool,
    lanes: Mutex<Vec<(i64, Arc<OutputRing>)>>,
    recorded: Notify,
}

impl TestSink {
    pub fn new(interactive: bool) -> TestSink {
        TestSink { interactive, ..TestSink::default() }
    }

    /// Everything emitted so far, in order (lossy events included).
    pub fn events(&self) -> Vec<EngineEvent> {
        self.events.lock().clone()
    }

    /// Everything emitted so far, leaving the record empty.
    pub fn take(&self) -> Vec<EngineEvent> {
        std::mem::take(&mut *self.events.lock())
    }

    /// How many recorded events match `pred`.
    pub fn count(&self, pred: impl Fn(&EngineEvent) -> bool) -> usize {
        self.events.lock().iter().filter(|e| pred(e)).count()
    }

    /// Wait until an event matching `pred` has been recorded and return the first match. Wrap it
    /// in `tokio::time::timeout` in tests.
    pub async fn wait_for(&self, pred: impl Fn(&EngineEvent) -> bool) -> EngineEvent {
        loop {
            let notified = self.recorded.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let found = self.events.lock().iter().find(|e| pred(e)).cloned();
            if let Some(ev) = found {
                return ev;
            }
            notified.await;
        }
    }

    /// Lane run ids passed to `register_lane`, in order.
    pub fn lanes(&self) -> Vec<i64> {
        self.lanes.lock().iter().map(|(id, _)| *id).collect()
    }

    /// The ring registered for a lane, to read its output.
    pub fn ring(&self, id: i64) -> Option<Arc<OutputRing>> {
        self.lanes.lock().iter().rev().find(|(lid, _)| *lid == id).map(|(_, ring)| ring.clone())
    }

    fn record(&self, ev: EngineEvent) {
        self.events.lock().push(ev);
        self.recorded.notify_waiters();
    }
}

#[async_trait::async_trait]
impl EventSink for TestSink {
    async fn emit(&self, ev: EngineEvent) {
        self.record(ev);
    }

    fn emit_lossy(&self, ev: EngineEvent) {
        assert!(ev.is_lossy(), "emit_lossy is for Tally/Progress only; this must-not-lose event needs `emit`: {:?}", ev);
        self.record(ev);
    }

    fn register_lane(&self, id: i64, ring: Arc<OutputRing>) {
        self.lanes.lock().push((id, ring));
    }

    fn interactive(&self) -> bool {
        self.interactive
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Line, RingHub, Tally};
    use std::time::Duration;

    #[tokio::test]
    async fn records_in_order_and_waits() {
        let sink = Arc::new(TestSink::new(true));
        assert!(sink.interactive());
        assert!(!TestSink::new(false).interactive());

        let waiter = tokio::spawn({
            let sink = sink.clone();
            async move { sink.wait_for(|e| matches!(e, EngineEvent::Quiescent { .. })).await }
        });
        sink.emit(EngineEvent::CapReached { kind: "hostname".into(), held: 3 }).await;
        sink.emit_lossy(EngineEvent::Tally(Tally::default()));
        sink.emit_lossy(EngineEvent::Progress { id: 1, done: 2, total: None, unit: crate::event::ProgressUnit::Lines });
        sink.emit(EngineEvent::Quiescent { pending: 2 }).await;
        let got = tokio::time::timeout(Duration::from_secs(1), waiter).await.unwrap().unwrap();
        assert_eq!(got, EngineEvent::Quiescent { pending: 2 });

        assert_eq!(sink.events().len(), 4);
        assert_eq!(sink.count(|e| e.is_lossy()), 2);
        assert!(matches!(sink.events()[0], EngineEvent::CapReached { .. }));
        assert_eq!(sink.take().len(), 4);
        assert!(sink.events().is_empty());

        // an event recorded before the wait started is found at once
        sink.emit(EngineEvent::ApprovalResolved { id: 9, approved: true }).await;
        let got = tokio::time::timeout(Duration::from_secs(1), sink.wait_for(|e| matches!(e, EngineEvent::ApprovalResolved { .. }))).await.unwrap();
        assert_eq!(got, EngineEvent::ApprovalResolved { id: 9, approved: true });
    }

    #[test]
    #[should_panic(expected = "emit_lossy is for Tally/Progress only")]
    fn must_not_lose_through_emit_lossy_panics() {
        TestSink::new(false).emit_lossy(EngineEvent::ApprovalResolved { id: 1, approved: false });
    }

    #[test]
    fn keeps_registered_rings() {
        let sink = TestSink::new(false);
        let hub = RingHub::new();
        let ring = hub.ring(12);
        sink.register_lane(12, ring.clone());
        ring.push(Line { text: "Disk|Public|".into(), err: false });
        assert_eq!(sink.lanes(), vec![12]);
        assert_eq!(sink.ring(12).unwrap().snapshot(0).1.len(), 1);
        assert!(sink.ring(13).is_none());
    }
}
