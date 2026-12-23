//! Per-tool profile fragments for `{rate}`, `{timing}`, `{jitter}`, `{ua}` and `{proxy}`, one profile per
//! catalog entry. Every field is a whole-element expansion, never re-split. Loud carries the `B3SK4R`
//! marker in the User-Agent; stealth uses the tool's random agent or a browser agent, at most 10-25 pps
//! for sweeps and 1 req/s for web.
use crate::lane::model::Mode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolProfile {
    pub loud: Fragments,
    pub stealth: Fragments,
    pub proxy: ProxyStyle,
}

/// Each field is a whole-element expansion: zero or more argv elements, never re-split.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fragments {
    pub rate: &'static [&'static str],
    pub timing: &'static [&'static str],
    pub jitter: &'static [&'static str],
    pub ua: &'static [&'static str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyStyle {
    /// naabu: ("-proxy",""), httpx: ("-proxy","socks5://"), ffuf: ("-x","socks5://"),
    /// ferox: ("-p","socks5h://"), nuclei: ("-p","socks5://"), ssh-audit: ("--socks5","")
    Flag { flag: &'static str, scheme: &'static str },
    /// subfinder: refuses a SOCKS-only proxy
    HttpOnly { flag: &'static str },
    /// static binaries without a flag: prepend ["graftcp","--select_proxy_mode","only_socks5", …]
    Graftcp,
    /// UDP, raw scans: the lane skips with reason proxy_unsupported. Also for tools that never send target
    /// traffic (searchsploit, trufflehog `--no-verification`, exiftool, whois, seclists, pdtm, graftcp): their
    /// lanes have `target = none`, so no proxy style is consulted.
    Unsupported,
}

impl Fragments {
    /// No expansion for any placeholder.
    pub const EMPTY: Fragments = Fragments { rate: &[], timing: &[], jitter: &[], ua: &[] };
}

impl ToolProfile {
    /// No fragments and no proxy support: tools that never touch the target.
    pub const NONE: ToolProfile = ToolProfile { loud: Fragments::EMPTY, stealth: Fragments::EMPTY, proxy: ProxyStyle::Unsupported };

    pub fn fragments(&self, mode: Mode) -> &Fragments {
        match mode {
            Mode::Loud => &self.loud,
            Mode::Stealth => &self.stealth,
        }
    }
}

/// The attribution marker loud HTTP traffic carries (the `User-Agent` of every loud web request).
pub const MARKER: &str = "B3SK4R";

/// A current desktop Chrome agent for stealth. Refresh it now and then: a stale browser version is
/// itself a fingerprint.
macro_rules! browser_ua {
    () => {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
    };
}
pub const BROWSER_UA: &str = browser_ua!();
const UA_MARKER_HEADER: &str = "User-Agent: B3SK4R";
const UA_BROWSER_HEADER: &str = concat!("User-Agent: ", browser_ua!());

const fn loud_stealth(loud: Fragments, stealth: Fragments, proxy: ProxyStyle) -> ToolProfile {
    ToolProfile { loud, stealth, proxy }
}

const E: Fragments = Fragments::EMPTY;

// --- port scan ------------------------------------------------------------------------------

/// rustscan: 4500 connections at a time, 1.5 s for each. A lost SYN is sent again after a second, so that wait
/// is what finds every port on a slow line. No proxy option: naabu takes over then.
pub const RUSTSCAN: ToolProfile = loud_stealth(Fragments { rate: &["-b", "4500", "-t", "1500", "--ulimit", "10000"], ..E }, E, ProxyStyle::Unsupported);

/// naabu: `-rate` packets/s. SOCKS5 proxy as `ip:port` without a scheme (CONNECT scans only). Loud sends
/// every port twice: all 65535 in 29 s instead of 73, with the same ports found.
pub const NAABU: ToolProfile = loud_stealth(
    Fragments { rate: &["-rate", "6000", "-retries", "2", "-warm-up-time", "1"], ..E },
    Fragments { rate: &["-rate", "10"], ..E },
    ProxyStyle::Flag { flag: "-proxy", scheme: "" },
);

/// nmap: timing templates plus explicit rate caps; NSE's agent via `http.useragent`. No proxy flag covers
/// port scans, so `-sT`/`-sV` go through graftcp; raw and UDP lanes mark themselves proxy-unsupported.
pub const NMAP: ToolProfile = loud_stealth(
    Fragments { timing: &["-T4", "--min-rate", "3000"], ua: &["--script-args", "http.useragent=B3SK4R"], ..E },
    Fragments {
        timing: &["-T2", "--max-rate", "25", "--max-retries", "1"],
        jitter: &["--scan-delay", "200ms"],
        ua: &["--script-args", concat!("http.useragent=", browser_ua!())],
        ..E
    },
    ProxyStyle::Graftcp,
);

// --- service id / vuln mapping --------------------------------------------------------------

/// nerva: `--rate-limit` scans/s; `socks5h://` resolves through the proxy.
pub const NERVA: ToolProfile = loud_stealth(E, Fragments { rate: &["--rate-limit", "1"], ..E }, ProxyStyle::Flag { flag: "--proxy", scheme: "socks5h://" });

/// vulnx talks only to the ProjectDiscovery API (`vuln_meta`); its `--proxy` is HTTP only.
pub const VULNX: ToolProfile = loud_stealth(E, E, ProxyStyle::HttpOnly { flag: "--proxy" });

// --- web ------------------------------------------------------------------------------------

/// httpx: `-rl` req/s and `-delay`; `-random-agent` is on by default, so stealth adds no agent.
pub const HTTPX: ToolProfile = loud_stealth(
    Fragments { ua: &["-H", UA_MARKER_HEADER], ..E },
    Fragments { rate: &["-rl", "1"], jitter: &["-delay", "1s"], ..E },
    ProxyStyle::Flag { flag: "-proxy", scheme: "socks5://" },
);

/// tlsx: one connection at a time with a delay in stealth; `-proxy` takes a socks5 URL.
pub const TLSX: ToolProfile = loud_stealth(
    E,
    Fragments { rate: &["-c", "1"], jitter: &["-delay", "1s"], ..E },
    ProxyStyle::Flag { flag: "-proxy", scheme: "socks5://" },
);

/// testssl.sh: `--sneaky` changes agent and referer. Its `--proxy` is an experimental HTTP
/// CONNECT proxy, so a SOCKS proxy goes through graftcp.
pub const TESTSSL: ToolProfile = loud_stealth(
    Fragments { ua: &["--user-agent", MARKER], ..E },
    Fragments { ua: &["--sneaky"], ..E },
    ProxyStyle::Graftcp,
);

/// gowitness v3: its default agent is already a Chrome agent. The lanes pick its `gorod` driver: with the
/// default one a page's screenshot hangs now and then, takes a minute to give up, and is lost.
pub const GOWITNESS: ToolProfile = loud_stealth(
    Fragments { rate: &["--threads", "16"], ua: &["--chrome-user-agent", MARKER], ..E },
    Fragments { rate: &["--threads", "1"], ..E },
    ProxyStyle::Flag { flag: "--chrome-proxy", scheme: "socks5://" },
);

/// katana: `-rl` req/s and `-rd` seconds between requests.
pub const KATANA: ToolProfile = loud_stealth(
    Fragments { ua: &["-H", UA_MARKER_HEADER], ..E },
    Fragments { rate: &["-rl", "1"], jitter: &["-rd", "1"], ua: &["-H", UA_BROWSER_HEADER], ..E },
    ProxyStyle::Flag { flag: "-proxy", scheme: "socks5://" },
);

/// feroxbuster: `--rate-limit` per directory, `-A` random agent; `socks5h://` keeps DNS on the
/// proxy.
pub const FEROXBUSTER: ToolProfile = loud_stealth(
    Fragments { ua: &["-a", MARKER], ..E },
    Fragments { rate: &["--rate-limit", "1"], ua: &["--random-agent"], ..E },
    ProxyStyle::Flag { flag: "-p", scheme: "socks5h://" },
);

/// ffuf: `-rate` req/s and `-p` random delay range.
pub const FFUF: ToolProfile = loud_stealth(
    Fragments { ua: &["-H", UA_MARKER_HEADER], ..E },
    Fragments { rate: &["-rate", "1"], jitter: &["-p", "0.5-2.0"], ua: &["-H", UA_BROWSER_HEADER], ..E },
    ProxyStyle::Flag { flag: "-x", scheme: "socks5://" },
);

/// nuclei: `-rl` req/s, `-c` templates at once.
pub const NUCLEI: ToolProfile = loud_stealth(
    Fragments { rate: &["-rl", "500", "-c", "50"], ua: &["-H", UA_MARKER_HEADER], ..E },
    Fragments { rate: &["-rl", "1"], ua: &["-H", UA_BROWSER_HEADER], ..E },
    ProxyStyle::Flag { flag: "-p", scheme: "socks5://" },
);

/// wpscan: `--throttle` ms between requests (forces one thread).
pub const WPSCAN: ToolProfile = loud_stealth(
    Fragments { ua: &["--user-agent", MARKER], ..E },
    Fragments { rate: &["--throttle", "1000"], ua: &["--random-user-agent"], ..E },
    ProxyStyle::Flag { flag: "--proxy", scheme: "socks5://" },
);

/// shortscan: `-c` concurrency; no proxy flag (static Go binary).
pub const SHORTSCAN: ToolProfile = loud_stealth(
    Fragments { ua: &["-H", UA_MARKER_HEADER], ..E },
    Fragments { rate: &["-c", "1"], ua: &["-H", UA_BROWSER_HEADER], ..E },
    ProxyStyle::Graftcp,
);

/// git-dumper: `-j` jobs; its `--proxy` parses `socks5:host:port` (no `//`).
pub const GIT_DUMPER: ToolProfile = loud_stealth(
    Fragments { ua: &["-u", MARKER], ..E },
    Fragments { rate: &["-j", "1"], ua: &["-u", BROWSER_UA], ..E },
    ProxyStyle::Flag { flag: "--proxy", scheme: "socks5:" },
);

// --- DNS and OSINT --------------------------------------------------------------------------

/// dnsx: `-rl` queries/s; with `-proxy` every query goes over the SOCKS5 proxy (TCP).
pub const DNSX: ToolProfile = loud_stealth(Fragments { rate: &["-rl", "1500"], ..E }, Fragments { rate: &["-rl", "5"], ..E }, ProxyStyle::Flag { flag: "-proxy", scheme: "socks5://" });

/// subfinder: OSINT sources only; refuses a SOCKS-only proxy.
pub const SUBFINDER: ToolProfile = loud_stealth(E, E, ProxyStyle::HttpOnly { flag: "-proxy" });

/// curl: `socks5h://` resolves through the proxy.
pub const CURL: ToolProfile = loud_stealth(
    Fragments { ua: &["-A", MARKER], ..E },
    Fragments { ua: &["-A", BROWSER_UA], ..E },
    ProxyStyle::Flag { flag: "-x", scheme: "socks5h://" },
);

/// dig: UDP by default.
pub const DIG: ToolProfile = ToolProfile::NONE;

/// whois: OSINT only (Team Cymru).
pub const WHOIS: ToolProfile = ToolProfile::NONE;

// --- SMB / RPC / AD -------------------------------------------------------------------------

/// netexec: `-t` threads and `--jitter` (random delay between authentications, `lo-hi` seconds).
/// Python, no proxy flag: graftcp.
pub const NETEXEC: ToolProfile = loud_stealth(E, Fragments { rate: &["-t", "1"], jitter: &["--jitter", "1-3"], ..E }, ProxyStyle::Graftcp);

/// smbclient, enum4linux-ng, ldapsearch, rsync, redis-cli: TCP clients without a proxy flag.
pub const TCP_VIA_GRAFTCP: ToolProfile = loud_stealth(E, E, ProxyStyle::Graftcp);

// --- other services -------------------------------------------------------------------------

/// ssh-audit (upstream >= 3.x via pipx; Kali's lags and lacks `--socks5`).
pub const SSH_AUDIT: ToolProfile = loud_stealth(E, E, ProxyStyle::Flag { flag: "--socks5", scheme: "" });

/// snmpwalk / snmpbulkwalk: UDP.
pub const SNMP: ToolProfile = ToolProfile::NONE;

/// wget: FTP/HTTP fetcher (loot); graftcp for SOCKS.
pub const WGET: ToolProfile = loud_stealth(
    Fragments { ua: &["-U", MARKER], ..E },
    Fragments { jitter: &["--wait=1", "--random-wait"], ua: &["-U", BROWSER_UA], ..E },
    ProxyStyle::Graftcp,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn design_example_rows_hold() {
        // example rows
        assert_eq!(NAABU.loud.rate, &["-rate", "6000", "-retries", "2", "-warm-up-time", "1"]);
        assert_eq!(NAABU.stealth.rate, &["-rate", "10"]);
        assert_eq!(NMAP.loud.timing, &["-T4", "--min-rate", "3000"]);
        assert_eq!(NMAP.stealth.timing, &["-T2", "--max-rate", "25", "--max-retries", "1"]);
        assert_eq!(NMAP.stealth.jitter, &["--scan-delay", "200ms"]);
        assert_eq!(FFUF.stealth.rate, &["-rate", "1"]);
        assert_eq!(FFUF.stealth.jitter, &["-p", "0.5-2.0"]);
        assert_eq!(FFUF.loud.ua, &["-H", "User-Agent: B3SK4R"]);
        assert_eq!(FFUF.fragments(Mode::Stealth).rate, &["-rate", "1"]);
    }

    #[test]
    fn design_proxy_styles_hold() {
        // `ProxyStyle` values
        assert_eq!(NAABU.proxy, ProxyStyle::Flag { flag: "-proxy", scheme: "" });
        assert_eq!(HTTPX.proxy, ProxyStyle::Flag { flag: "-proxy", scheme: "socks5://" });
        assert_eq!(FFUF.proxy, ProxyStyle::Flag { flag: "-x", scheme: "socks5://" });
        assert_eq!(FEROXBUSTER.proxy, ProxyStyle::Flag { flag: "-p", scheme: "socks5h://" });
        assert_eq!(NUCLEI.proxy, ProxyStyle::Flag { flag: "-p", scheme: "socks5://" });
        assert_eq!(SSH_AUDIT.proxy, ProxyStyle::Flag { flag: "--socks5", scheme: "" });
        assert_eq!(SUBFINDER.proxy, ProxyStyle::HttpOnly { flag: "-proxy" });
        assert_eq!(SNMP.proxy, ProxyStyle::Unsupported);
    }

    #[test]
    fn the_browser_agent_is_one_element_and_names_no_tool() {
        assert!(UA_BROWSER_HEADER.starts_with("User-Agent: Mozilla/5.0 "));
        assert_eq!(UA_BROWSER_HEADER.trim_start_matches("User-Agent: "), BROWSER_UA);
        for word in ["ffuf", "nuclei", "katana", "curl", "wget", "nmap", "B3SK4R", "Fuzz Faster"] {
            assert!(!BROWSER_UA.contains(word), "{word}");
        }
    }
}
