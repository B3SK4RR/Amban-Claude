//! Admission: an instance is spawned only when all its permits are free (`try_acquire_owned`); a
//! blocked instance stays in `ready` and the scan moves on (bounded at [`SCAN_WINDOW`]). Nothing waits on a
//! semaphore, so there is no head-of-line blocking or deadlock. Stealth pacing timers are exposed
//! through `next_wake`.
use super::profile::Permits;
use crate::lane::model::ConcurrencyClass;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// How far down the ready queue one admission pass looks.
pub const SCAN_WINDOW: usize = 256;

/// Stealth pacing. Both ranges are random waits, drawn afresh each time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pacing {
    /// the quiet time on one host after a lane against it starts, and again after it ends
    pub host: (Duration, Duration),
    /// the gap between two spawns of lanes that send target traffic, whatever their hosts
    pub gap: (Duration, Duration),
}

#[derive(Debug)]
pub struct Admission {
    permits: Permits,
    /// stealth pacing; `None` in loud
    pacing: Option<Pacing>,
    /// no target-traffic lane spawns before this (the global gap)
    gap_until: Option<Instant>,
    /// no lane against this host spawns before this (its quiet time)
    host_until: HashMap<String, Instant>,
    global: Arc<Semaphore>,
    classes: HashMap<ConcurrencyClass, Arc<Semaphore>>,
    hosts: HashMap<String, Arc<Semaphore>>,
    /// the per-host limits of `nmap` and `flood`
    class_hosts: HashMap<(ConcurrencyClass, String), Arc<Semaphore>>,
}

/// The permits one lane task holds while it runs; dropping it frees them.
#[derive(Debug, Default)]
pub struct PermitSet {
    _held: Vec<OwnedSemaphorePermit>,
}

/// The answer for one ready instance.
#[derive(Debug)]
pub enum Admit {
    /// every permit was free: they move into the task
    Go(PermitSet),
    /// a permit is taken, or the host is in its stealth quiet time: try the next instance
    Busy,
    /// the stealth gap: no target-traffic lane may spawn before `next_wake`
    Wait,
}

fn draw((min, max): (Duration, Duration)) -> Duration {
    let (a, b) = (min.min(max).as_millis() as u64, min.max(max).as_millis() as u64);
    Duration::from_millis(rand::random_range(a..=b))
}

impl Admission {
    pub fn new(permits: Permits) -> Admission {
        let classes = [ConcurrencyClass::Scanner, ConcurrencyClass::Probe, ConcurrencyClass::Fetch, ConcurrencyClass::Osint, ConcurrencyClass::Sweep]
            .into_iter()
            .filter_map(|c| permits.class_limit(c).map(|n| (c, Arc::new(Semaphore::new(n.max(1))))))
            .collect();
        Admission {
            permits,
            pacing: None,
            gap_until: None,
            host_until: HashMap::new(),
            global: Arc::new(Semaphore::new(permits.global.max(1))),
            classes,
            hosts: HashMap::new(),
            class_hosts: HashMap::new(),
        }
    }

    /// The stealth pacing. `None` turns it off (loud).
    pub fn set_pacing(&mut self, pacing: Option<Pacing>) {
        self.pacing = pacing;
    }

    pub fn pacing(&self) -> Option<Pacing> {
        self.pacing
    }

    pub fn permits(&self) -> Permits {
        self.permits
    }

    /// The earliest stealth timer still ahead (the gap or a host's quiet time), so a loop that sleeps
    /// until it never spins on a past deadline. A timer of a host with nothing ready only costs one
    /// wake-up; it is gone once it has passed.
    pub fn next_wake(&self) -> Option<Instant> {
        let now = Instant::now();
        self.gap_until.into_iter().chain(self.host_until.values().copied()).filter(|t| *t > now).min()
    }

    /// Lane tasks holding the global permit right now.
    pub fn running(&self) -> usize {
        self.permits.global.max(1) - self.global.available_permits()
    }

    /// Global permits still free.
    pub fn free(&self) -> usize {
        self.global.available_permits()
    }

    /// Whether `host` is in its stealth quiet time at `now`.
    pub fn host_quiet(&self, host: &str, now: Instant) -> bool {
        self.host_until.get(host).is_some_and(|t| *t > now)
    }

    /// A lane against `host` ended: the host gets a fresh quiet time before the next one (stealth).
    pub fn cool(&mut self, host: &str, now: Instant) {
        if let Some(p) = self.pacing {
            self.quiet(host, now + draw(p.host));
        }
    }

    fn quiet(&mut self, host: &str, until: Instant) {
        let now = Instant::now();
        self.host_until.retain(|_, t| *t > now);
        let e = self.host_until.entry(host.to_string()).or_insert(until);
        if *e < until {
            *e = until;
        }
    }

    /// Take every permit an instance needs, or none: global, per host, its class. `host` is the endpoint
    /// the lane connects to, `None` if it sends no target traffic. In stealth only `traffic` lanes wait
    /// on the gap and the host's quiet time.
    pub fn try_admit(&mut self, host: Option<&str>, class: ConcurrencyClass, traffic: bool, now: Instant) -> Admit {
        let paced = traffic && self.pacing.is_some();
        if paced {
            if self.gap_until.is_some_and(|t| t > now) {
                return Admit::Wait;
            }
            if host.is_some_and(|h| self.host_quiet(h, now)) {
                return Admit::Busy;
            }
        }
        let mut sems: Vec<Arc<Semaphore>> = vec![self.global.clone()];
        if let Some(h) = host {
            let per_host = self.permits.per_host.max(1);
            let sem = self.hosts.entry(h.to_string()).or_insert_with(|| Arc::new(Semaphore::new(per_host))).clone();
            // the long scanners leave a quarter of a host to the short lanes, or a port found late waits for them
            if matches!(class, ConcurrencyClass::Scanner | ConcurrencyClass::Flood) && sem.available_permits() <= per_host / 4 {
                return Admit::Busy;
            }
            sems.push(sem);
        }
        match class {
            ConcurrencyClass::Nmap | ConcurrencyClass::Flood => {
                let n = if class == ConcurrencyClass::Nmap { self.permits.nmap_per_host } else { self.permits.flood_per_host }.max(1);
                let key = (class, host.unwrap_or("").to_string());
                sems.push(self.class_hosts.entry(key).or_insert_with(|| Arc::new(Semaphore::new(n))).clone());
            }
            c => {
                if let Some(s) = self.classes.get(&c) {
                    sems.push(s.clone());
                }
            }
        }
        let mut held = Vec::with_capacity(sems.len());
        for s in sems {
            match s.try_acquire_owned() {
                Ok(p) => held.push(p),
                // all or nothing: what was taken is dropped here
                Err(_) => return Admit::Busy,
            }
        }
        if let (true, Some(p)) = (paced, self.pacing) {
            self.gap_until = Some(now + draw(p.gap));
            if let Some(h) = host {
                self.quiet(h, now + draw(p.host));
            }
        }
        Admit::Go(PermitSet { _held: held })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lane::model::Mode;

    #[tokio::test]
    async fn all_or_nothing_and_no_head_of_line_blocking() {
        let mut a = Admission::new(Permits { nmap_per_host: 1, ..Permits::for_mode(Mode::Loud, Some(4)) });
        let now = Instant::now();
        // two nmap lanes on one host: the second is busy, but an nmap lane on another host is not
        let first = match a.try_admit(Some("10.0.0.1"), ConcurrencyClass::Nmap, true, now) {
            Admit::Go(p) => p,
            other => panic!("{:?}", other),
        };
        assert!(matches!(a.try_admit(Some("10.0.0.1"), ConcurrencyClass::Nmap, true, now), Admit::Busy));
        let other = a.try_admit(Some("10.0.0.2"), ConcurrencyClass::Nmap, true, now);
        assert!(matches!(other, Admit::Go(_)));
        // a failed attempt holds nothing: the global count is the two running lanes
        assert_eq!(a.running(), 2);
        drop(first);
        drop(other);
        assert_eq!(a.running(), 0);
        assert!(matches!(a.try_admit(Some("10.0.0.1"), ConcurrencyClass::Nmap, true, now), Admit::Go(_)));
        assert_eq!(a.running(), 0, "the permit set was dropped at once");
    }

    #[tokio::test]
    async fn per_host_and_class_limits() {
        let mut a = Admission::new(Permits { global: 10, per_host: 2, nmap_per_host: 1, scanner: 1, probe: 8, fetch: 1, osint: 1, sweep: 1, flood_per_host: 1 });
        let now = Instant::now();
        let p1 = a.try_admit(Some("h"), ConcurrencyClass::Probe, true, now);
        let p2 = a.try_admit(Some("h"), ConcurrencyClass::Probe, true, now);
        assert!(matches!((&p1, &p2), (Admit::Go(_), Admit::Go(_))));
        assert!(matches!(a.try_admit(Some("h"), ConcurrencyClass::Probe, true, now), Admit::Busy), "per host 2");
        let s1 = a.try_admit(Some("g"), ConcurrencyClass::Scanner, true, now);
        assert!(matches!(s1, Admit::Go(_)));
        assert!(matches!(a.try_admit(Some("k"), ConcurrencyClass::Scanner, true, now), Admit::Busy), "one scanner globally");
        // lanes without target traffic take no host permit
        assert!(matches!(a.try_admit(None, ConcurrencyClass::Osint, false, now), Admit::Go(_)));
    }

    #[tokio::test]
    async fn one_wordlist_at_a_time_per_host() {
        let mut a = Admission::new(Permits::for_mode(Mode::Loud, None));
        let now = Instant::now();
        let held = a.try_admit(Some("web"), ConcurrencyClass::Flood, true, now);
        assert!(matches!(held, Admit::Go(_)));
        assert!(matches!(a.try_admit(Some("web"), ConcurrencyClass::Flood, true, now), Admit::Busy));
        assert!(matches!(a.try_admit(Some("web"), ConcurrencyClass::Nmap, true, now), Admit::Go(_)), "nmap has its own limit");
        assert!(matches!(a.try_admit(Some("other"), ConcurrencyClass::Flood, true, now), Admit::Go(_)));
    }

    #[tokio::test]
    async fn long_scanners_leave_room_on_a_host() {
        let mut a = Admission::new(Permits { scanner: 12, per_host: 12, ..Permits::for_mode(Mode::Loud, None) });
        let now = Instant::now();
        let mut held: Vec<Admit> = (0..12).map(|_| a.try_admit(Some("web"), ConcurrencyClass::Scanner, true, now)).collect();
        assert_eq!(held.iter().filter(|p| matches!(p, Admit::Go(_))).count(), 9);
        held.extend((0..3).map(|_| a.try_admit(Some("web"), ConcurrencyClass::Probe, true, now)));
        assert!(held[12..].iter().all(|p| matches!(p, Admit::Go(_))), "service detection still gets in");
        // stealth has one place per host, and a scanner may take it
        let mut s = Admission::new(Permits::for_mode(Mode::Stealth, None));
        assert!(matches!(s.try_admit(Some("web"), ConcurrencyClass::Scanner, true, now), Admit::Go(_)));
    }

    fn ms(a: u64, b: u64) -> (Duration, Duration) {
        (Duration::from_millis(a), Duration::from_millis(b))
    }

    #[tokio::test]
    async fn stealth_gap_is_a_timer_that_never_spins() {
        let mut a = Admission::new(Permits::for_mode(Mode::Stealth, None));
        assert_eq!(a.next_wake(), None, "no timer before the first spawn");
        a.set_pacing(Some(Pacing { host: ms(1, 1), gap: ms(40, 60) }));
        let now = Instant::now();
        let p = a.try_admit(Some("10.0.0.1"), ConcurrencyClass::Probe, true, now);
        assert!(matches!(p, Admit::Go(_)));
        drop(p);
        let wake = a.next_wake().expect("gap armed");
        assert!(wake >= now + Duration::from_millis(1) && wake <= now + Duration::from_millis(60));
        // another host waits for the gap; a lane that sends no target traffic does not
        assert!(matches!(a.try_admit(Some("10.0.0.2"), ConcurrencyClass::Probe, true, Instant::now()), Admit::Wait));
        assert!(matches!(a.try_admit(None, ConcurrencyClass::Osint, false, Instant::now()), Admit::Go(_)));
        while let Some(w) = a.next_wake() {
            tokio::time::sleep_until(w).await;
        }
        assert_eq!(a.next_wake(), None, "an elapsed timer is no longer a timer");
        assert!(matches!(a.try_admit(Some("10.0.0.2"), ConcurrencyClass::Probe, true, Instant::now()), Admit::Go(_)));
    }

    #[tokio::test]
    async fn stealth_quiet_time_is_per_host_after_start_and_after_end() {
        let mut a = Admission::new(Permits::for_mode(Mode::Stealth, None));
        a.set_pacing(Some(Pacing { host: ms(2000, 3000), gap: ms(0, 0) }));
        let now = Instant::now();
        let p = a.try_admit(Some("10.0.0.1"), ConcurrencyClass::Probe, true, now);
        assert!(matches!(p, Admit::Go(_)));
        assert!(a.host_quiet("10.0.0.1", now) && !a.host_quiet("10.0.0.2", now));
        // one in flight per host, and a quiet host is busy even once its permit is free
        assert!(matches!(a.try_admit(Some("10.0.0.1"), ConcurrencyClass::Probe, true, now), Admit::Busy));
        drop(p);
        assert!(matches!(a.try_admit(Some("10.0.0.1"), ConcurrencyClass::Probe, true, Instant::now()), Admit::Busy), "quiet time after the start");
        // another host is free at once (the gap here is zero)
        let q = a.try_admit(Some("10.0.0.2"), ConcurrencyClass::Probe, true, Instant::now());
        assert!(matches!(q, Admit::Go(_)));
        drop(q);
        // the lane on .2 ended: .2 gets a fresh quiet time
        let end = Instant::now() + Duration::from_millis(200);
        a.cool("10.0.0.2", end);
        assert!(a.host_quiet("10.0.0.2", end + Duration::from_millis(1900)));
        assert!(!a.host_quiet("10.0.0.2", end + Duration::from_millis(3500)));
        assert!(a.next_wake().is_some());
        // loud has no pacing: cool is a no-op and nothing waits
        let mut l = Admission::new(Permits::for_mode(Mode::Loud, Some(4)));
        l.cool("10.0.0.1", Instant::now() + Duration::from_secs(60));
        assert_eq!(l.next_wake(), None);
        assert!(matches!(l.try_admit(Some("10.0.0.1"), ConcurrencyClass::Probe, true, Instant::now()), Admit::Go(_)));
    }
}
