//! Data plane: one bounded ring per lane, all sharing one wake-up. The App task waits on the hub's
//! single `Notify`, then reads only the visible rings, at most 30 fps. `push` calls `notify_one`,
//! which stores at most one permit, so a 5k lines/s burst wakes the App once per read. `snapshot(since)`
//! tells a reader how many lines it missed: `gen - since > lines.len()`.
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;

/// Lines kept per ring.
pub const RING_CAP: usize = 2000;
/// Finished rings kept before LRU eviction.
pub const KEEP_FINISHED: usize = 64;

/// One display line: already split on `\r`, capped and cleaned (`clean_keep_sgr`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub text: String,
    /// came from stderr
    pub err: bool,
}

/// one Notify for all rings
pub struct RingHub {
    wake: Arc<Notify>,
    rings: Mutex<LruRings>,
}

/// Running lanes' rings plus the most recently finished ones, oldest evicted first. "Recent"
/// means finished or looked up through `RingHub::get`, so a lane the operator is looking at is
/// never evicted.
#[derive(Default)]
pub struct LruRings {
    running: HashMap<i64, Arc<OutputRing>>,
    /// front = least recently finished or read, back = most recent
    finished: VecDeque<(i64, Arc<OutputRing>)>,
}

impl LruRings {
    fn take_finished(&mut self, id: i64) -> Option<Arc<OutputRing>> {
        let pos = self.finished.iter().position(|(fid, _)| *fid == id)?;
        self.finished.remove(pos).map(|(_, ring)| ring)
    }
}

pub struct OutputRing {
    buf: Mutex<VecDeque<Line>>,
    gen: AtomicU64,
    /// 2000
    cap: usize,
    hub_wake: Arc<Notify>,
}

impl OutputRing {
    /// A ring holding at most `cap` lines (at least 1), waking `hub_wake` on every push.
    pub fn new(cap: usize, hub_wake: Arc<Notify>) -> OutputRing {
        let cap = cap.max(1);
        OutputRing { buf: Mutex::new(VecDeque::with_capacity(cap.min(256))), gen: AtomicU64::new(0), cap, hub_wake }
    }

    /// already split on \r, capped, cleaned
    ///
    /// Never blocks on the reader: the oldest line is dropped once the ring holds `cap` lines.
    pub fn push(&self, line: Line) {
        {
            let mut buf = self.buf.lock();
            if buf.len() == self.cap {
                buf.pop_front();
            }
            buf.push_back(line);
            self.gen.fetch_add(1, Ordering::Release);
        }
        self.hub_wake.notify_one();
    }

    /// Lines pushed after `since_gen`, and the current generation.
    pub fn snapshot(&self, since_gen: u64) -> (u64, Vec<Line>) {
        let buf = self.buf.lock();
        let gen = self.gen.load(Ordering::Acquire);
        let held = buf.len() as u64;
        let first = gen - held; // generation just before the oldest line still held
        if since_gen >= gen {
            return (gen, Vec::new());
        }
        let skip = since_gen.saturating_sub(first) as usize;
        (gen, buf.iter().skip(skip).cloned().collect())
    }

    /// The current generation, without taking the lock: a cheap "did anything change?" check.
    pub fn generation(&self) -> u64 {
        self.gen.load(Ordering::Acquire)
    }

    /// The most lines this ring keeps.
    pub fn capacity(&self) -> usize {
        self.cap
    }

    fn wakes(&self, wake: &Arc<Notify>) -> bool {
        Arc::ptr_eq(&self.hub_wake, wake)
    }
}

impl Default for RingHub {
    fn default() -> RingHub {
        RingHub::new()
    }
}

impl RingHub {
    pub fn new() -> RingHub {
        RingHub { wake: Arc::new(Notify::new()), rings: Mutex::new(LruRings::default()) }
    }

    /// The shared wake-up the App task waits on.
    pub fn wake(&self) -> Arc<Notify> {
        self.wake.clone()
    }

    /// Create and register the ring for a starting lane. Idempotent per id: a lane that runs again
    /// (an approved fix, a resume) gets its old ring back as running, so its generation keeps counting
    /// and no reader's `since_gen` is invalidated.
    pub fn ring(&self, lane_run_id: i64) -> Arc<OutputRing> {
        let mut rings = self.rings.lock();
        if let Some(ring) = rings.running.get(&lane_run_id) {
            return ring.clone();
        }
        let ring = rings.take_finished(lane_run_id).unwrap_or_else(|| Arc::new(OutputRing::new(RING_CAP, self.wake.clone())));
        rings.running.insert(lane_run_id, ring.clone());
        ring
    }

    /// Register a ring created elsewhere as the running ring of `lane_run_id` (`TuiSink::register_lane`).
    /// Only a ring built with this hub's `wake()` wakes the App task on push; any other is readable,
    /// but seen only on the App's next frame.
    pub fn adopt(&self, lane_run_id: i64, ring: Arc<OutputRing>) {
        if !ring.wakes(&self.wake) {
            tracing::warn!(lane_run_id, "lane ring was not created with this hub's wake-up; its pushes will not wake the UI");
        }
        let mut rings = self.rings.lock();
        rings.take_finished(lane_run_id);
        rings.running.insert(lane_run_id, ring);
    }

    /// Move a lane's ring to the finished LRU. Unknown or already finished ids are a no-op.
    pub fn finish(&self, lane_run_id: i64) {
        let mut rings = self.rings.lock();
        if let Some(ring) = rings.running.remove(&lane_run_id) {
            rings.finished.push_back((lane_run_id, ring));
            while rings.finished.len() > KEEP_FINISHED {
                rings.finished.pop_front();
            }
        }
    }

    /// A running ring, or a finished one that has not been evicted yet. Reading a finished ring
    /// makes it the most recent one, so the ring on screen stays.
    pub fn get(&self, lane_run_id: i64) -> Option<Arc<OutputRing>> {
        let mut rings = self.rings.lock();
        if let Some(ring) = rings.running.get(&lane_run_id) {
            return Some(ring.clone());
        }
        let ring = rings.take_finished(lane_run_id)?;
        rings.finished.push_back((lane_run_id, ring.clone()));
        Some(ring)
    }

    /// Every running ring's id and generation (lines pushed so far), by id. The supervisor turns
    /// these into `Progress` events.
    pub fn running_generations(&self) -> Vec<(i64, u64)> {
        let rings = self.rings.lock();
        let mut v: Vec<(i64, u64)> = rings.running.iter().map(|(id, r)| (*id, r.generation())).collect();
        v.sort_unstable();
        v
    }

    /// (running, finished) ring counts.
    pub fn counts(&self) -> (usize, usize) {
        let rings = self.rings.lock();
        (rings.running.len(), rings.finished.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn line(i: usize) -> Line {
        Line { text: format!("line {}", i), err: i % 2 == 1 }
    }

    #[test]
    fn push_and_snapshot_by_generation() {
        let hub = RingHub::new();
        let ring = hub.ring(1);
        assert_eq!(ring.snapshot(0), (0, vec![]));
        for i in 0..5 {
            ring.push(line(i));
        }
        assert_eq!(ring.generation(), 5);
        assert_eq!(ring.snapshot(0), (5, (0..5).map(line).collect::<Vec<_>>()));
        assert_eq!(ring.snapshot(3), (5, vec![line(3), line(4)]));
        assert_eq!(ring.snapshot(5), (5, vec![]));
        assert_eq!(ring.snapshot(99), (5, vec![]), "a reader ahead of the ring sees nothing, never a panic");
    }

    #[test]
    fn ring_is_bounded_and_drops_oldest() {
        let ring = OutputRing::new(RING_CAP, Arc::new(Notify::new()));
        for i in 0..2500 {
            ring.push(line(i));
        }
        let (gen, lines) = ring.snapshot(0);
        assert_eq!(gen, 2500);
        assert_eq!(lines.len(), RING_CAP);
        assert_eq!(lines.first(), Some(&line(500)));
        assert_eq!(lines.last(), Some(&line(2499)));
        // a reader 2100 behind missed 100 lines and can tell: gen - since > len
        let (gen, lines) = ring.snapshot(400);
        assert_eq!((gen - 400) as usize - lines.len(), 100);
        // a reader inside the window gets exactly the new lines
        assert_eq!(ring.snapshot(2497).1, vec![line(2497), line(2498), line(2499)]);
        assert_eq!(OutputRing::new(0, Arc::new(Notify::new())).capacity(), 1);
    }

    #[tokio::test]
    async fn all_rings_share_one_coalescing_wake() {
        let hub = RingHub::new();
        let (a, b) = (hub.ring(1), hub.ring(2));
        let wake = hub.wake();
        assert!(Arc::ptr_eq(&wake, &hub.wake()));

        for i in 0..1000 {
            a.push(line(i));
        }
        tokio::time::timeout(Duration::from_secs(1), wake.notified()).await.expect("a push on ring 1 wakes the hub");
        // 1000 pushes stored one permit, not 1000
        assert!(tokio::time::timeout(Duration::from_millis(50), wake.notified()).await.is_err());

        b.push(line(0));
        tokio::time::timeout(Duration::from_secs(1), wake.notified()).await.expect("a push on ring 2 wakes the same hub");

        // a waiter parked before the push is woken too
        let waiter = tokio::spawn({
            let wake = wake.clone();
            async move { wake.notified().await }
        });
        tokio::task::yield_now().await;
        a.push(line(1));
        tokio::time::timeout(Duration::from_secs(1), waiter).await.expect("parked waiter woken").unwrap();
    }

    #[test]
    fn finished_rings_are_lru_evicted_running_never() {
        let hub = RingHub::new();
        let running = hub.ring(-1);
        let total = KEEP_FINISHED as i64 + 6;
        for id in 0..total {
            hub.ring(id).push(line(id as usize));
            hub.finish(id);
        }
        assert_eq!(hub.counts(), (1, KEEP_FINISHED));
        for id in 0..6 {
            assert!(hub.get(id).is_none(), "ring {} should have been evicted", id);
        }
        for id in 6..total {
            assert_eq!(hub.get(id).unwrap().snapshot(0).1, vec![line(id as usize)]);
        }
        assert!(Arc::ptr_eq(&hub.get(-1).unwrap(), &running), "running rings are never evicted");

        // reading ring 6 makes it the most recent; the next finish evicts 7 instead
        assert!(hub.get(6).is_some());
        hub.ring(1000);
        hub.finish(1000);
        assert!(hub.get(6).is_some());
        assert!(hub.get(7).is_none());
        assert_eq!(hub.counts(), (1, KEEP_FINISHED));
    }

    #[test]
    fn finish_is_idempotent_and_rerun_keeps_the_ring() {
        let hub = RingHub::new();
        hub.finish(42); // unknown: no-op
        let ring = hub.ring(42);
        assert!(Arc::ptr_eq(&ring, &hub.ring(42)), "same id while running → same ring");
        ring.push(line(0));
        hub.finish(42);
        hub.finish(42);
        assert_eq!(hub.counts(), (0, 1));

        // runs again (approved fix, resume): the old ring comes back, generation keeps counting
        let again = hub.ring(42);
        assert!(Arc::ptr_eq(&ring, &again));
        assert_eq!(hub.counts(), (1, 0));
        again.push(line(1));
        assert_eq!(again.snapshot(1), (2, vec![line(1)]));
    }

    #[test]
    fn running_generations_list_only_running_rings() {
        let hub = RingHub::new();
        let (a, b) = (hub.ring(9), hub.ring(3));
        a.push(line(0));
        a.push(line(1));
        b.push(line(0));
        assert_eq!(hub.running_generations(), vec![(3, 1), (9, 2)]);
        hub.finish(9);
        assert_eq!(hub.running_generations(), vec![(3, 1)]);
    }

    #[test]
    fn adopt_registers_an_outside_ring() {
        let hub = RingHub::new();
        let own = Arc::new(OutputRing::new(RING_CAP, hub.wake()));
        hub.adopt(5, own.clone());
        assert!(Arc::ptr_eq(&hub.get(5).unwrap(), &own));
        assert!(Arc::ptr_eq(&hub.ring(5), &own), "ring() after adopt returns the adopted ring");
        hub.adopt(5, own.clone());
        assert_eq!(hub.counts(), (1, 0));

        // a finished id adopted again leaves the finished list
        hub.finish(5);
        hub.adopt(5, own.clone());
        assert_eq!(hub.counts(), (1, 0));

        // a foreign-wake ring is still kept and readable
        let foreign = Arc::new(OutputRing::new(10, Arc::new(Notify::new())));
        foreign.push(line(3));
        hub.adopt(6, foreign);
        assert_eq!(hub.get(6).unwrap().snapshot(0).1, vec![line(3)]);
    }

    #[test]
    fn concurrent_pushers_lose_nothing_below_cap() {
        let hub = Arc::new(RingHub::new());
        let ring = hub.ring(1);
        std::thread::scope(|s| {
            for t in 0..4 {
                let ring = ring.clone();
                s.spawn(move || {
                    for i in 0..400 {
                        ring.push(Line { text: format!("{}:{}", t, i), err: false });
                    }
                });
            }
        });
        let (gen, lines) = ring.snapshot(0);
        assert_eq!((gen, lines.len()), (1600, 1600));
    }
}
