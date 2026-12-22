//! Budgets that make termination designed rather than asserted. [`Budgets`] holds the limits; [`BudgetUse`]
//! is the supervisor's running count against them, plus what approved `cap` approvals added. Past a limit,
//! claims are **held** behind one `cap` approval per [`CapKind`] (its `batch_key`); approving it raises
//! the limit and releases them.
use crate::fact::model::{FactKind, Subject};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Budgets {
    /// pivot distance from the seed; deeper facts are stored but fire nothing
    pub max_depth: u16,
    /// hostnames per engagement before a batched `cap` approval
    pub max_hostnames: u32,
    /// auto-tested hosts per engagement
    pub max_hosts: u32,
    /// urls per engagement that fire lanes
    pub max_urls: u32,
    /// urls stored at most, then dropped with a counter
    pub max_urls_stored: u32,
    /// lane runs per engagement before claims become one `cap` approval
    pub max_lane_runs: u32,
    /// refires per (lane, primary)
    pub max_refires: u8,
    /// wall clock (`--max-time`)
    pub max_time: Duration,
    pub started: Instant,
}

impl Default for Budgets {
    fn default() -> Budgets {
        Budgets {
            max_depth: 6,
            max_hostnames: 512,
            max_hosts: 64,
            max_urls: 20_000,
            max_urls_stored: 50_000,
            max_lane_runs: 20_000,
            max_refires: 3,
            max_time: Duration::from_secs(12 * 60 * 60),
            started: Instant::now(),
        }
    }
}

impl Budgets {
    /// When the wall-clock budget runs out.
    pub fn deadline_at(&self) -> Instant {
        self.started.checked_add(self.max_time).unwrap_or_else(|| self.started + Duration::from_secs(100 * 365 * 24 * 3600))
    }

    /// Completes when the wall-clock budget runs out: stop admitting, let running lanes finish,
    /// `Done{BudgetExhausted}`.
    pub async fn deadline(&self) {
        tokio::time::sleep_until(self.deadline_at()).await
    }
}

/// A budget past its limit: one `cap` approval each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CapKind {
    /// facts of this kind deeper than `max_depth` (+2 per approval)
    Depth(FactKind),
    Hostnames,
    Hosts,
    LaneRuns,
}

impl CapKind {
    /// The approval's `batch_key`: `depth:<kind>`, `hostname-cap`, `host-cap`, `lane-run-cap`.
    pub fn batch_key(&self) -> String {
        match self {
            CapKind::Depth(k) => format!("depth:{}", <&'static str>::from(*k)),
            CapKind::Hostnames => "hostname-cap".into(),
            CapKind::Hosts => "host-cap".into(),
            CapKind::LaneRuns => "lane-run-cap".into(),
        }
    }

    pub fn from_batch_key(key: &str) -> Option<CapKind> {
        match key {
            "hostname-cap" => Some(CapKind::Hostnames),
            "host-cap" => Some(CapKind::Hosts),
            "lane-run-cap" => Some(CapKind::LaneRuns),
            k => k.strip_prefix("depth:").and_then(|x| x.parse::<FactKind>().ok()).map(CapKind::Depth),
        }
    }

    /// `EngineEvent::CapReached.kind`
    pub fn label(&self) -> String {
        match self {
            CapKind::Depth(k) => format!("depth ({})", <&'static str>::from(*k)),
            CapKind::Hostnames => "hostnames".into(),
            CapKind::Hosts => "hosts".into(),
            CapKind::LaneRuns => "lane runs".into(),
        }
    }
}

/// Depth added per approved depth cap.
pub const DEPTH_STEP: u16 = 2;

/// The supervisor's running count against [`Budgets`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BudgetUse {
    /// names that have fired lanes
    pub hostnames: BTreeSet<String>,
    /// IPs that have fired lanes
    pub hosts: BTreeSet<IpAddr>,
    pub urls_fired: u32,
    /// url facts dropped past `max_urls_stored`
    pub urls_dropped: u64,
    pub lane_runs: u32,
    /// raised by approved caps
    pub extra_depth: HashMap<FactKind, u16>,
    pub extra_hostnames: u32,
    pub extra_hosts: u32,
    pub extra_lane_runs: u32,
}

impl BudgetUse {
    pub fn max_depth(&self, b: &Budgets, kind: FactKind) -> u16 {
        b.max_depth.saturating_add(self.extra_depth.get(&kind).copied().unwrap_or(0))
    }

    /// An approved cap raises its limit: depth by [`DEPTH_STEP`], the others by what it held.
    pub fn raise(&mut self, cap: CapKind, held: u32) {
        match cap {
            CapKind::Depth(k) => *self.extra_depth.entry(k).or_insert(0) += DEPTH_STEP,
            CapKind::Hostnames => self.extra_hostnames += held.max(1),
            CapKind::Hosts => self.extra_hosts += held.max(1),
            CapKind::LaneRuns => self.extra_lane_runs += held.max(1),
        }
    }

    /// May a claim on this subject run? A new name or IP is counted when it fits; `Some(cap)`
    /// when it does not (the claim is held).
    pub fn admit_subject(&mut self, b: &Budgets, subject: &Subject, ip: Option<IpAddr>) -> Option<CapKind> {
        if let Subject::Name(n) = subject {
            if !n.is_empty() && !self.hostnames.contains(n) && self.hostnames.len() as u64 >= u64::from(b.max_hostnames) + u64::from(self.extra_hostnames) {
                return Some(CapKind::Hostnames);
            }
        }
        if let Some(ip) = ip {
            if !self.hosts.contains(&ip) && self.hosts.len() as u64 >= u64::from(b.max_hosts) + u64::from(self.extra_hosts) {
                return Some(CapKind::Hosts);
            }
        }
        if let Subject::Name(n) = subject {
            if !n.is_empty() {
                self.hostnames.insert(n.clone());
            }
        }
        if let Some(ip) = ip {
            self.hosts.insert(ip);
        }
        None
    }

    /// Room for one more lane run?
    pub fn lane_run_room(&self, b: &Budgets) -> bool {
        u64::from(self.lane_runs) < u64::from(b.max_lane_runs) + u64::from(self.extra_lane_runs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_hold_and_raise() {
        let b = Budgets { max_hostnames: 2, max_hosts: 1, max_lane_runs: 1, ..Budgets::default() };
        let mut u = BudgetUse::default();
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "10.0.0.2".parse().unwrap();
        assert_eq!(u.admit_subject(&b, &Subject::Ip(ip1), Some(ip1)), None);
        assert_eq!(u.admit_subject(&b, &Subject::Ip(ip1), Some(ip1)), None, "a known host is free");
        assert_eq!(u.admit_subject(&b, &Subject::Ip(ip2), Some(ip2)), Some(CapKind::Hosts));
        assert_eq!(u.admit_subject(&b, &Subject::Name("a.box.htb".into()), None), None);
        assert_eq!(u.admit_subject(&b, &Subject::Name("b.box.htb".into()), None), None);
        assert_eq!(u.admit_subject(&b, &Subject::Name("c.box.htb".into()), None), Some(CapKind::Hostnames));
        u.raise(CapKind::Hostnames, 5);
        assert_eq!(u.admit_subject(&b, &Subject::Name("c.box.htb".into()), None), None);
        assert!(u.lane_run_room(&b));
        u.lane_runs = 1;
        assert!(!u.lane_run_room(&b));
        u.raise(CapKind::LaneRuns, 1);
        assert!(u.lane_run_room(&b));
        assert_eq!(u.max_depth(&b, FactKind::Hostname), 6);
        u.raise(CapKind::Depth(FactKind::Hostname), 0);
        assert_eq!((u.max_depth(&b, FactKind::Hostname), u.max_depth(&b, FactKind::Host)), (8, 6));
    }

    #[test]
    fn batch_keys_round_trip() {
        for c in [CapKind::Depth(FactKind::Hostname), CapKind::Hostnames, CapKind::Hosts, CapKind::LaneRuns] {
            assert_eq!(CapKind::from_batch_key(&c.batch_key()), Some(c));
        }
        assert_eq!(CapKind::Depth(FactKind::DnsRecord).batch_key(), "depth:dns_record");
        assert_eq!(CapKind::from_batch_key("nope"), None);
    }

    #[tokio::test]
    async fn the_deadline_fires() {
        let b = Budgets { max_time: Duration::from_millis(20), ..Budgets::default() };
        tokio::time::timeout(Duration::from_secs(2), b.deadline()).await.expect("deadline");
        let never = Budgets { max_time: Duration::MAX, ..Budgets::default() };
        assert!(tokio::time::timeout(Duration::from_millis(10), never.deadline()).await.is_err());
    }
}
