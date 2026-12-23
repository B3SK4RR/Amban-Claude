//! Permit tables per profile.
use crate::lane::model::{ConcurrencyClass, Mode};
use std::time::Duration;

/// Concurrency limits; an instance runs only when every permit it needs is free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permits {
    pub global: usize,
    pub per_host: usize,
    /// class `nmap`, per host
    pub nmap_per_host: usize,
    /// class `scanner` (nuclei, katana, ffuf, spider), global
    pub scanner: usize,
    /// class `probe` (httpx, tlsx, dnsx, nxc, smbclient, …), global
    pub probe: usize,
    /// class `fetch` (wget, rsync, git-dumper), global
    pub fetch: usize,
    /// class `osint` (subfinder, crt.sh, RDAP, whois), global
    pub osint: usize,
    /// class `sweep` (rustscan, naabu), global
    pub sweep: usize,
    /// class `flood` (feroxbuster, ffuf), per host
    pub flood_per_host: usize,
}

impl Permits {
    /// The defaults; `parallel` is `--parallel` (loud only).
    pub fn for_mode(mode: Mode, parallel: Option<usize>) -> Permits {
        match mode {
            Mode::Loud => {
                let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
                // most lanes wait on the network, so far more of them than cores; the scanners do use the CPU
                Permits { global: parallel.unwrap_or(LOUD_GLOBAL).max(1), per_host: 12, nmap_per_host: 4, scanner: cpus.clamp(4, 12), probe: 16, fetch: 8, osint: 8, sweep: 4, flood_per_host: 1 }
            }
            // a few lanes at once, spread over different hosts and never more than one in flight per host
            // (`per_host` 1, keyed on the endpoint, `stealth::host_key`), with the per-host jitter and the
            // global gap below; one scanner (content discovery) at a time
            Mode::Stealth => Permits { global: STEALTH_GLOBAL, per_host: 1, nmap_per_host: 1, scanner: 1, probe: 2, fetch: 1, osint: 2, sweep: 1, flood_per_host: 1 },
        }
    }

    /// The global limit of a concurrency class. `nmap` and `flood` have none: they are limited per host
    /// and by the global permit.
    pub fn class_limit(&self, class: ConcurrencyClass) -> Option<usize> {
        match class {
            ConcurrencyClass::Nmap | ConcurrencyClass::Flood => None,
            ConcurrencyClass::Scanner => Some(self.scanner),
            ConcurrencyClass::Probe => Some(self.probe),
            ConcurrencyClass::Fetch => Some(self.fetch),
            ConcurrencyClass::Osint => Some(self.osint),
            ConcurrencyClass::Sweep => Some(self.sweep),
        }
    }
}

/// Loud's global lane limit (`--parallel`).
pub const LOUD_GLOBAL: usize = 32;

/// Stealth's global lane limit. One lane at a time reached 14 of 84 lab facts in 25 minutes; three,
/// one per host, keep every host's view of the hunt the same.
pub const STEALTH_GLOBAL: usize = 3;

/// Stealth's random quiet time on one host: 2-15 s after a lane against it starts and again after
/// it ends, before the next lane may touch it.
pub const STEALTH_JITTER: (Duration, Duration) = (Duration::from_secs(2), Duration::from_secs(15));

/// Stealth's random gap between two spawns of lanes that send target traffic, whatever the host:
/// no burst of new connections across the range.
pub const STEALTH_GAP: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(5));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stealth_is_one_per_host_and_loud_follows_the_table() {
        let s = Permits::for_mode(Mode::Stealth, Some(16));
        assert_eq!((s.global, s.per_host, s.nmap_per_host, s.scanner, s.probe, s.fetch, s.osint), (3, 1, 1, 1, 2, 1, 2));
        let l = Permits::for_mode(Mode::Loud, Some(5));
        assert_eq!((l.global, l.per_host, l.nmap_per_host, l.probe, l.fetch, l.osint), (5, 12, 4, 16, 8, 8));
        assert!((4..=12).contains(&l.scanner));
        assert_eq!(l.class_limit(ConcurrencyClass::Nmap), None);
        assert_eq!(l.class_limit(ConcurrencyClass::Probe), Some(16));
        assert!(Permits::for_mode(Mode::Loud, Some(0)).global >= 1);
    }
}
