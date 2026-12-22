//! Open batches: ready instances of a `batch` lane collect for `window_ms` (or until `max`), grouped by
//! `group_by`; each open batch has a flush deadline the supervisor sleeps on, and every batch is flushed
//! before any fixpoint. A flushed batch is represented in the ready queue by its leader (its first member);
//! the members stay here until the supervisor takes them with [`BatchCollector::take_members`].
use super::ReadyInstance;
use crate::lane::model::Batch;
use std::collections::HashMap;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Debug, Default)]
pub struct BatchCollector {
    open: Vec<OpenBatch>,
    /// leader lane run id → the flushed batch's members, leader first
    flushed: HashMap<i64, Vec<ReadyInstance>>,
}

#[derive(Debug)]
struct OpenBatch {
    lane_id: String,
    group: String,
    deadline: Instant,
    members: Vec<ReadyInstance>,
    max: usize,
}

impl BatchCollector {
    pub fn new() -> BatchCollector {
        BatchCollector::default()
    }

    /// Put one instance of a batch lane into its open batch (one per lane and group), opening it
    /// with a `window_ms` deadline. When the batch reaches `max` it is flushed at once and its
    /// leader is returned.
    pub fn add(&mut self, inst: ReadyInstance, group: String, batch: &Batch, now: Instant) -> Option<ReadyInstance> {
        let max = (batch.max as usize).max(1);
        let pos = match self.open.iter().position(|b| b.lane_id == inst.lane_id && b.group == group) {
            Some(p) => p,
            None => {
                self.open.push(OpenBatch { lane_id: inst.lane_id.clone(), group, deadline: now + Duration::from_millis(batch.window_ms), members: Vec::new(), max });
                self.open.len() - 1
            }
        };
        if self.open[pos].members.iter().any(|m| m.lane_run_id == inst.lane_run_id) {
            return None;
        }
        self.open[pos].members.push(inst);
        if self.open[pos].members.len() >= self.open[pos].max {
            let b = self.open.remove(pos);
            return self.seal(b);
        }
        None
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.open.iter().map(|b| b.deadline).min()
    }

    /// Leaders of every batch whose window has closed.
    pub fn flush_due(&mut self, now: Instant) -> Vec<ReadyInstance> {
        let (due, keep): (Vec<OpenBatch>, Vec<OpenBatch>) = std::mem::take(&mut self.open).into_iter().partition(|b| b.deadline <= now);
        self.open = keep;
        due.into_iter().filter_map(|b| self.seal(b)).collect()
    }

    /// Leaders of every open batch, whatever its deadline (the fixpoint check).
    pub fn flush_all(&mut self) -> Vec<ReadyInstance> {
        let all = std::mem::take(&mut self.open);
        all.into_iter().filter_map(|b| self.seal(b)).collect()
    }

    /// No open batch (flushed batches wait in the ready queue as their leaders).
    pub fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    /// The members of a flushed batch, leader first; `[leader]` for an instance that is not a
    /// batch leader.
    pub fn take_members(&mut self, leader: &ReadyInstance) -> Vec<ReadyInstance> {
        self.flushed.remove(&leader.lane_run_id).unwrap_or_else(|| vec![leader.clone()])
    }

    /// Every instance still waiting here: in open batches and in flushed ones.
    pub fn instances(&self) -> impl Iterator<Item = &ReadyInstance> {
        self.open.iter().flat_map(|b| b.members.iter()).chain(self.flushed.values().flatten())
    }

    /// Take one instance out (cancel, scope downgrade). For a flushed batch's leader, the next
    /// member becomes the leader: it is returned as `new_leader`, and the caller swaps it into the
    /// ready queue in place of the removed one.
    pub fn remove(&mut self, lane_run_id: i64) -> Removed {
        for i in 0..self.open.len() {
            if let Some(p) = self.open[i].members.iter().position(|m| m.lane_run_id == lane_run_id) {
                let inst = self.open[i].members.remove(p);
                if self.open[i].members.is_empty() {
                    self.open.remove(i);
                }
                return Removed { inst: Some(inst), new_leader: None };
            }
        }
        let leader = self.flushed.iter().find(|(_, ms)| ms.iter().any(|m| m.lane_run_id == lane_run_id)).map(|(l, _)| *l);
        let Some(leader) = leader else { return Removed::default() };
        let mut members = self.flushed.remove(&leader).unwrap_or_default();
        let p = members.iter().position(|m| m.lane_run_id == lane_run_id).expect("member present");
        let inst = members.remove(p);
        if members.is_empty() {
            return Removed { inst: Some(inst), new_leader: None };
        }
        let head = members[0].clone();
        let new_leader = (leader == lane_run_id).then(|| head.clone());
        self.flushed.insert(head.lane_run_id, members);
        Removed { inst: Some(inst), new_leader }
    }

    fn seal(&mut self, b: OpenBatch) -> Option<ReadyInstance> {
        let leader = b.members.first()?.clone();
        self.flushed.insert(leader.lane_run_id, b.members);
        Some(leader)
    }
}

/// What [`BatchCollector::remove`] took out.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Removed {
    pub inst: Option<ReadyInstance>,
    /// the flushed batch's new leader, when the removed instance led it
    pub new_leader: Option<ReadyInstance>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lane::model::{BatchGroup, Mode};

    fn inst(id: i64, lane: &str) -> ReadyInstance {
        ReadyInstance { lane_run_id: id, lane_id: lane.into(), trigger_fact_id: id * 10, bound_fact_ids: vec![], mode: Mode::Loud, attempts: 0 }
    }

    const B: Batch = Batch { max: 3, window_ms: 100, group_by: BatchGroup::Host };

    #[tokio::test]
    async fn window_max_and_groups() {
        let mut c = BatchCollector::new();
        let t0 = Instant::now();
        assert!(c.add(inst(1, "a"), "h1".into(), &B, t0).is_none());
        assert!(c.add(inst(2, "a"), "h2".into(), &B, t0).is_none(), "another group, another batch");
        assert!(c.add(inst(3, "a"), "h1".into(), &B, t0).is_none());
        assert_eq!(c.next_deadline(), Some(t0 + Duration::from_millis(100)));
        let full = c.add(inst(4, "a"), "h1".into(), &B, t0).expect("max reached");
        assert_eq!(full.lane_run_id, 1);
        assert_eq!(c.take_members(&full).iter().map(|m| m.lane_run_id).collect::<Vec<_>>(), vec![1, 3, 4]);
        assert!(c.flush_due(t0 + Duration::from_millis(99)).is_empty());
        let due = c.flush_due(t0 + Duration::from_millis(100));
        assert_eq!(due.iter().map(|m| m.lane_run_id).collect::<Vec<_>>(), vec![2]);
        assert!(c.is_empty() && c.next_deadline().is_none());
        assert_eq!(c.take_members(&inst(9, "x")), vec![inst(9, "x")], "a lone instance is its own batch");
    }

    #[tokio::test]
    async fn flush_all_and_remove_a_leader() {
        let mut c = BatchCollector::new();
        let t0 = Instant::now();
        c.add(inst(1, "a"), String::new(), &B, t0);
        c.add(inst(2, "a"), String::new(), &B, t0);
        c.add(inst(5, "b"), String::new(), &B, t0);
        let mut leaders: Vec<i64> = c.flush_all().iter().map(|l| l.lane_run_id).collect();
        leaders.sort();
        assert_eq!(leaders, vec![1, 5]);
        assert!(c.is_empty());
        let r = c.remove(1);
        assert_eq!(r.inst.map(|i| i.lane_run_id), Some(1));
        assert_eq!(r.new_leader.as_ref().map(|i| i.lane_run_id), Some(2));
        assert_eq!(c.take_members(&inst(2, "a")).len(), 1);
        let r = c.remove(5);
        assert_eq!((r.inst.map(|i| i.lane_run_id), r.new_leader), (Some(5), None));
        assert_eq!(c.remove(42), Removed::default());
        // open batches: removing the last member closes the batch
        c.add(inst(7, "a"), String::new(), &B, t0);
        assert!(!c.is_empty());
        c.remove(7);
        assert!(c.is_empty());
    }
}
