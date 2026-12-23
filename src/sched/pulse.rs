//! Does the target say anything at all? A box that is off, still starting or behind a dead VPN is silent, and
//! a port scan of it ends without an error and without a port. beskar listens from the first second, tells the
//! operator, and scans again once the box answers. Loud only, only the seed, never past a proxy.
use crate::event::{EngineEvent, EventSink};
use crate::scope::generic::HTB_MACHINE_RANGES;
use crate::scope::operator_env;
use std::net::IpAddr;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// How long the sweeps wait for a silent box. A box takes a minute or two to start.
const PATIENCE: Duration = Duration::from_secs(150);
/// A box that answers but has no port open may still be starting its services.
const SETTLE: Duration = Duration::from_secs(60);
/// Between two sweeps of such a box.
const PAUSE: Duration = Duration::from_secs(8);
/// One round of asking: a lost packet is sent again after a second.
const ROUND: Duration = Duration::from_millis(2500);
/// "Closed" is an answer too, so these need not be open. A firewall that drops the rest lets these through.
const PORTS: &[u16] = &[21, 22, 25, 53, 80, 88, 111, 135, 139, 389, 443, 445, 1433, 3000, 3306, 3389, 5000, 5985, 8000, 8080, 8443];

pub struct Pulse {
    pub ip: IpAddr,
    began: Instant,
    /// the first round of asking brought nothing, and the operator was told
    silent: AtomicBool,
    /// since when it answers
    since: watch::Sender<Option<Instant>>,
}

impl Pulse {
    pub fn new(ip: IpAddr) -> Pulse {
        Pulse { ip: ip.to_canonical(), began: Instant::now(), silent: AtomicBool::new(false), since: watch::Sender::new(None) }
    }

    /// It answered. A box that was never silent has been there since the hunt began.
    pub fn heard(&self) {
        let at = if self.silent.load(Ordering::Acquire) { Instant::now() } else { self.began };
        self.since.send_if_modified(|s| s.is_none().then(|| *s = Some(at)).is_some());
    }

    /// Asked, and it has not answered since the hunt began.
    pub fn never_answered(&self) -> bool {
        self.silent.load(Ordering::Acquire) && self.since.borrow().is_none()
    }

    /// How long the box has been there for the tools, when that is known.
    pub fn up_for(&self) -> Option<Duration> {
        self.since.borrow().map(|s| s.elapsed())
    }

    /// Ask until it answers. Runs beside the sweeps, so a box that is up costs no time.
    pub async fn listen(self: Arc<Self>, sink: Arc<dyn EventSink>, stop: CancellationToken) {
        loop {
            let up = tokio::select! {
                _ = stop.cancelled() => return,
                up = answers(self.ip) => up,
            };
            if up {
                self.heard();
            }
            let told = self.silent.load(Ordering::Acquire);
            if self.since.borrow().is_some() {
                if told {
                    sink.emit(EngineEvent::Target { ip: self.ip, answers: true, hint: String::new() }).await;
                }
                return;
            }
            if !told {
                self.silent.store(true, Ordering::Release);
                sink.emit(EngineEvent::Target { ip: self.ip, answers: false, hint: why(self.ip).await }).await;
            }
            if self.began.elapsed() > PATIENCE {
                return;
            }
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    }

    /// A sweep that started at `began` found no port. Waits for the moment another one is worth it, and says
    /// whether there is one. `last_look`: the sweep after which nothing else looks for ports.
    pub async fn again(&self, began: Instant, last_look: bool, cancel: &CancellationToken) -> bool {
        let mut rx = self.since.subscribe();
        let known = *rx.borrow_and_update();
        let since = match known {
            Some(s) => s,
            None => tokio::select! {
                _ = cancel.cancelled() => return false,
                _ = tokio::time::sleep_until(self.began + PATIENCE) => return false,
                s = rx.wait_for(|s| s.is_some()) => match s.ok().and_then(|s| *s) {
                    Some(s) => s,
                    None => return false,
                },
            },
        };
        if began < since {
            return true;
        }
        if !last_look || since.elapsed() > SETTLE {
            return false;
        }
        tokio::select! {
            _ = cancel.cancelled() => false,
            _ = tokio::time::sleep(PAUSE) => true,
        }
    }
}

/// One round: every port and a ping at once. The first answer ends it.
async fn answers(ip: IpAddr) -> bool {
    let mut asked = tokio::task::JoinSet::new();
    for port in PORTS {
        asked.spawn(knock(ip, *port));
    }
    asked.spawn(ping(ip));
    while let Some(r) = asked.join_next().await {
        if matches!(r, Ok(true)) {
            return true;
        }
    }
    false
}

async fn knock(ip: IpAddr, port: u16) -> bool {
    match tokio::time::timeout(ROUND, TcpStream::connect((ip, port))).await {
        Ok(Ok(_)) => true,
        Ok(Err(e)) => matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset),
        Err(_) => false,
    }
}

async fn ping(ip: IpAddr) -> bool {
    let mut c = tokio::process::Command::new("ping");
    c.args(["-n", "-c", "1", "-W", "2"]).arg(ip.to_string()).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
    matches!(tokio::time::timeout(ROUND, c.status()).await, Ok(Ok(s)) if s.success())
}

/// What the operator should look at.
async fn why(ip: IpAddr) -> String {
    let dev = tokio::task::spawn_blocking(move || operator_env::route_dev(ip)).await.ok().flatten();
    hint(ip, dev.as_deref())
}

fn hint(ip: IpAddr, dev: Option<&str>) -> String {
    let htb = HTB_MACHINE_RANGES.iter().filter_map(|r| r.parse::<ipnet::IpNet>().ok()).any(|r| r.contains(&ip));
    let tunnel = |d: &str| ["tun", "tap", "wg", "ppp"].iter().any(|t| d.starts_with(t));
    match dev {
        Some(d) if htb && !tunnel(d) => format!("Your VPN looks down: the traffic goes out on {}.", d),
        _ => "Is the box running, and is this still its IP?".to_string(),
    }
}
