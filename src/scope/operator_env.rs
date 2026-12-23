//! The operator's own environment, read once at hunt start and on every `ReloadScope`; not part of
//! the config file. Detection is read-only (`ip -j addr show`, `ip -j route get <seed>`,
//! `/proc/net/route`, `/etc/resolv.conf`); the parsers are pure functions tested from fixtures.
use super::generic::{HTB_CLIENT_POOLS, HTB_MACHINE_RANGES};
use crate::fact::validate;
use ipnet::IpNet;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

/// Marks this machine's own addresses in [`OperatorEnv::describe`].
pub const OWN_ADDRESS: &str = " (own address)";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OperatorEnv {
    /// every address on every local interface
    pub own_addrs: BTreeSet<IpAddr>,
    /// every network those interfaces sit on (eth0, docker0, br-*, tun0, …)
    pub attached_nets: Vec<IpNet>,
    /// tun*/wg* networks the seed lies outside of, plus HTB's player pools
    pub vpn_client_pools: Vec<IpNet>,
    /// `search`/`domain` lines of /etc/resolv.conf
    pub resolver_domains: BTreeSet<String>,
}

/// One local interface: its name, its addresses with prefix lengths and its broadcast addresses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    pub addrs: Vec<(IpAddr, u8)>,
    pub broadcast: Vec<IpAddr>,
}

impl Iface {
    /// The networks this interface sits on (host bits cleared).
    pub fn nets(&self) -> Vec<IpNet> {
        self.addrs.iter().filter_map(|(a, p)| IpNet::new(*a, *p).ok().map(|n| n.trunc())).collect()
    }

    /// A tunnel interface (tun*/wg*): VPN client pools come only from these.
    pub fn is_tunnel(&self) -> bool {
        self.name.starts_with("tun") || self.name.starts_with("wg")
    }
}

/// What `/etc/resolv.conf` says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvConf {
    pub domains: BTreeSet<String>,
    pub nameservers: Vec<IpAddr>,
}

impl OperatorEnv {
    /// Detect the environment relative to the seed (the route to the seed decides which tunnel networks
    /// are client pools). Never fails: whatever cannot be read is left empty.
    pub fn detect(seed: IpAddr) -> OperatorEnv {
        let ifaces = run_ip(&["-j", "addr", "show"]).and_then(|j| parse_ip_addr_json(&j).ok()).unwrap_or_default();
        let route_dev = route_dev(seed);
        let resolv = std::fs::read_to_string("/etc/resolv.conf").map(|t| parse_resolv_conf(&t)).unwrap_or_default();
        OperatorEnv::from_parts(&ifaces, route_dev.as_deref(), seed, &resolv)
    }

    /// Every interface address is an own address, every interface network is attached. If the route to
    /// the seed goes through a tun*/wg* interface and the seed is outside its networks, those are VPN
    /// client pools (other operators), not attached. A seed in HTB's machine ranges adds HTB's pools.
    pub fn from_parts(ifaces: &[Iface], route_dev: Option<&str>, seed: IpAddr, resolv: &ResolvConf) -> OperatorEnv {
        let seed = seed.to_canonical();
        let mut env = OperatorEnv::default();
        for i in ifaces {
            for (a, _) in &i.addrs {
                env.own_addrs.insert(a.to_canonical());
            }
            for b in &i.broadcast {
                env.own_addrs.insert(b.to_canonical());
            }
        }
        for i in ifaces {
            let nets: Vec<IpNet> = i.nets().into_iter().filter(|n| !is_host_local(n)).collect();
            let pool = i.is_tunnel() && route_dev == Some(i.name.as_str()) && !nets.iter().any(|n| n.contains(&seed));
            for n in nets {
                let list = if pool { &mut env.vpn_client_pools } else { &mut env.attached_nets };
                if !list.contains(&n) {
                    list.push(n);
                }
            }
        }
        if HTB_MACHINE_RANGES.iter().filter_map(|r| r.parse::<IpNet>().ok()).any(|r| r.contains(&seed)) {
            for p in HTB_CLIENT_POOLS.iter().filter_map(|r| r.parse::<IpNet>().ok()) {
                if !env.vpn_client_pools.iter().any(|q| q.contains(&p)) {
                    env.vpn_client_pools.push(p);
                }
            }
        }
        env.resolver_domains = resolv.domains.clone();
        env
    }

    /// Never-touched networks, for the scope summary: own addresses, VPN client pools, attached
    /// networks (the last are out only until an explicit entry covers them).
    pub fn describe(&self) -> Vec<String> {
        let mut v: Vec<String> = self.own_addrs.iter().filter(|a| !a.is_loopback()).map(|a| format!("{}{}", a, OWN_ADDRESS)).collect();
        v.extend(self.vpn_client_pools.iter().map(|n| format!("{} (VPN client pool)", n)));
        v.extend(self.attached_nets.iter().map(|n| format!("{} (attached network, unless --scope covers it)", n)));
        v
    }
}

/// The interface traffic to `ip` leaves through.
pub fn route_dev(ip: IpAddr) -> Option<String> {
    let ip = ip.to_canonical();
    run_ip(&["-j", "route", "get", &ip.to_string()]).and_then(|j| parse_route_dev(&j)).or_else(|| match ip {
        IpAddr::V4(v4) => std::fs::read_to_string("/proc/net/route").ok().and_then(|t| parse_proc_net_route(&t, v4)),
        IpAddr::V6(_) => None,
    })
}

/// Loopback and link-local networks are special addresses anyway.
fn is_host_local(n: &IpNet) -> bool {
    let a = n.network();
    a.is_loopback()
        || match a {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
        }
}

/// Run `ip <args>` read-only; `None` when it is missing or fails.
fn run_ip(args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("ip").args(args).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `ip -j addr show`.
pub fn parse_ip_addr_json(json: &str) -> Result<Vec<Iface>, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("ip -j addr: {}", e))?;
    let arr = v.as_array().ok_or("ip -j addr: not an array")?;
    let mut out = Vec::new();
    for i in arr {
        let name = i.get("ifname").and_then(|n| n.as_str()).unwrap_or("").to_string();
        let mut iface = Iface { name, ..Iface::default() };
        for a in i.get("addr_info").and_then(|a| a.as_array()).into_iter().flatten() {
            let local = a.get("local").and_then(|l| l.as_str()).and_then(|l| l.parse::<IpAddr>().ok());
            let plen = a.get("prefixlen").and_then(|p| p.as_u64()).and_then(|p| u8::try_from(p).ok());
            if let (Some(l), Some(p)) = (local, plen) {
                iface.addrs.push((l.to_canonical(), p));
            }
            if let Some(b) = a.get("broadcast").and_then(|b| b.as_str()).and_then(|b| b.parse::<IpAddr>().ok()) {
                iface.broadcast.push(b);
            }
        }
        out.push(iface);
    }
    Ok(out)
}

/// `ip -j route get <seed>`: the outgoing device.
pub fn parse_route_dev(json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    v.as_array()?.iter().find_map(|r| r.get("dev").and_then(|d| d.as_str()).map(str::to_string))
}

/// `/proc/net/route` longest-prefix match for an IPv4 seed (fallback when `ip` is missing).
pub fn parse_proc_net_route(text: &str, seed: Ipv4Addr) -> Option<String> {
    let s = u32::from(seed);
    let mut best: Option<(u32, String)> = None;
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        // the kernel prints the network-order address as a host-order (little-endian) integer
        let (Ok(dest), Ok(mask)) = (u32::from_str_radix(f[1], 16), u32::from_str_radix(f[7], 16)) else { continue };
        let dest = u32::from_be_bytes(dest.to_le_bytes());
        let mask = u32::from_be_bytes(mask.to_le_bytes());
        if s & mask == dest & mask && best.as_ref().is_none_or(|(m, _)| mask.count_ones() > m.count_ones()) {
            best = Some((mask, f[0].to_string()));
        }
    }
    best.map(|(_, d)| d)
}

/// `/etc/resolv.conf`: `search`/`domain` lines and `nameserver` addresses.
pub fn parse_resolv_conf(text: &str) -> ResolvConf {
    let mut r = ResolvConf::default();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut it = line.split_whitespace();
        match it.next() {
            Some("search") | Some("domain") => {
                for d in it {
                    if let Ok(d) = validate::hostname(d, true) {
                        r.domains.insert(d);
                    }
                }
            }
            Some("nameserver") => {
                if let Some(a) = it.next().and_then(|a| a.split('%').next()).and_then(|a| a.parse::<IpAddr>().ok()) {
                    r.nameservers.push(a);
                }
            }
            _ => {}
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scope/env").join(name);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e))
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn kali() -> Vec<Iface> {
        parse_ip_addr_json(&fixture("kali-ip-addr.json")).unwrap()
    }

    #[test]
    fn parses_the_kali_interfaces() {
        let ifs = kali();
        let names: Vec<&str> = ifs.iter().map(|i| i.name.as_str()).collect();
        assert!(names.contains(&"tun0") && names.contains(&"eth0") && names.contains(&"br-lab"), "{:?}", names);
        let tun = ifs.iter().find(|i| i.name == "tun0").unwrap();
        assert!(tun.is_tunnel());
        assert!(tun.nets().contains(&net("10.10.14.0/23")));
    }

    #[test]
    fn htb_seed_through_tun0_makes_a_client_pool() {
        let route = parse_route_dev(&fixture("kali-route-get-htb.json"));
        assert_eq!(route.as_deref(), Some("tun0"));
        let env = OperatorEnv::from_parts(&kali(), route.as_deref(), ip("10.129.100.177"), &ResolvConf::default());
        assert!(env.vpn_client_pools.contains(&net("10.10.14.0/23")), "{:?}", env.vpn_client_pools);
        assert!(!env.attached_nets.contains(&net("10.10.14.0/23")), "a client pool is not an attached network");
        for p in HTB_CLIENT_POOLS {
            assert!(env.vpn_client_pools.iter().any(|q| q.contains(&net(p))), "HTB pool {} missing", p);
        }
        assert!(env.own_addrs.contains(&ip("10.10.14.200")));
        assert!(env.attached_nets.contains(&net("172.30.76.0/22")), "the lab bridge stays attached");
    }

    #[test]
    fn lab_seed_through_the_bridge_leaves_tun0_attached() {
        let route = parse_route_dev(&fixture("kali-route-get-lab.json"));
        assert_eq!(route.as_deref(), Some("br-lab"));
        let env = OperatorEnv::from_parts(&kali(), route.as_deref(), ip("172.30.77.10"), &ResolvConf::default());
        assert!(env.vpn_client_pools.is_empty(), "not an HTB seed and not routed via a tunnel: {:?}", env.vpn_client_pools);
        assert!(env.attached_nets.contains(&net("10.10.14.0/23")));
        assert!(env.attached_nets.contains(&net("172.30.76.0/22")));
        assert!(env.own_addrs.contains(&ip("172.30.76.1")), "the VM's own bridge address");
        assert!(env.own_addrs.contains(&ip("172.30.79.255")), "a broadcast address is never touched");
    }

    #[test]
    fn a_seed_inside_the_tunnel_subnet_keeps_it_attached() {
        // a client VPN whose tunnel subnet holds the targets (e.g. a lab VPN)
        let ifs = vec![Iface { name: "tun0".into(), addrs: vec![(ip("10.8.0.6"), 24)], broadcast: vec![] }];
        let env = OperatorEnv::from_parts(&ifs, Some("tun0"), ip("10.8.0.20"), &ResolvConf::default());
        assert!(env.vpn_client_pools.is_empty());
        assert_eq!(env.attached_nets, vec![net("10.8.0.0/24")]);
        // a seed outside it, routed through it, makes it a pool
        let env = OperatorEnv::from_parts(&ifs, Some("tun0"), ip("10.9.5.5"), &ResolvConf::default());
        assert_eq!(env.vpn_client_pools, vec![net("10.8.0.0/24")]);
        assert!(env.attached_nets.is_empty());
        // wg* counts as a tunnel too; eth* never does
        let ifs = vec![Iface { name: "eth0".into(), addrs: vec![(ip("192.168.10.50"), 24)], broadcast: vec![] }];
        let env = OperatorEnv::from_parts(&ifs, Some("eth0"), ip("10.9.5.5"), &ResolvConf::default());
        assert!(env.vpn_client_pools.is_empty());
        assert_eq!(env.attached_nets, vec![net("192.168.10.0/24")]);
    }

    #[test]
    fn resolv_conf() {
        let r = parse_resolv_conf("# generated\nnameserver 10.0.2.3\nnameserver fe80::1%eth0\nsearch corp.acme.com lan\ndomain Acme.Internal ; old\noptions edns0\n");
        assert_eq!(r.nameservers, vec![ip("10.0.2.3"), ip("fe80::1")]);
        assert_eq!(r.domains, BTreeSet::from(["corp.acme.com".to_string(), "lan".to_string(), "acme.internal".to_string()]));
    }

    #[test]
    fn proc_net_route_fallback() {
        let text = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t0202000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
tun0\t000A0A0A\t010E0A0A\t0003\t0\t0\t0\t00FEFFFF\t0\t0\t0\n\
tun0\t0000810A\t010E0A0A\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
br-lab\t004C1EAC\t00000000\t0001\t0\t0\t0\t00FCFFFF\t0\t0\t0\n";
        assert_eq!(parse_proc_net_route(text, "10.129.100.177".parse().unwrap()).as_deref(), Some("tun0"));
        assert_eq!(parse_proc_net_route(text, "172.30.77.10".parse().unwrap()).as_deref(), Some("br-lab"));
        assert_eq!(parse_proc_net_route(text, "8.8.8.8".parse().unwrap()).as_deref(), Some("eth0"));
    }

    #[test]
    fn detect_never_panics_here() {
        // On the Windows dev box there is no `ip`; on Linux this reads the real (read-only) state.
        let env = OperatorEnv::detect(ip("10.129.100.177"));
        assert!(env.vpn_client_pools.iter().any(|p| p.contains(&ip("10.10.14.1"))), "HTB pools are added from the table even without a route");
    }
}
