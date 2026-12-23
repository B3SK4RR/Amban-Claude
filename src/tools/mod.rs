//! Tool catalog, locator (finds tools even when they are not on PATH) and multi-route installer.
//! Lanes and automatic fixes may only name catalog tools. Every install route is an argv or in-process
//! Rust; there is no `sh -c` route.
pub mod fit;
pub mod profile;

use crate::exec;
use crate::net::endpoints;
use crate::out::{Ask, AskKind, Kind, Out};
use std::collections::HashMap;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

pub struct ToolDef {
    pub name: &'static str,
    pub bins: &'static [&'static str],
    pub cat: &'static str,
    pub desc: &'static str,
    pub apt: &'static str,
    pub cargo: &'static str,
    pub go: &'static str,
    pub pipx: &'static str,
    /// Legacy git-clone+build route, run through `sh -c`. Empty for every entry; the only source build
    /// left (graftcp) is the argv-only [`Route::Source`].
    pub git: &'static str,
    /// See `git`. Always empty.
    pub git_build: &'static str,
    /// See `git`. Always empty.
    pub git_bin: &'static str,
    /// Doctor-only free-text note shown alongside the install route (or instead of one).
    pub note: &'static str,
    /// `{rate}`/`{timing}`/`{jitter}`/`{ua}`/`{proxy}` fragments per mode.
    pub profile: profile::ToolProfile,
    /// True only for nmap and naabu. Only lanes whose tool has it may set `needs_root`.
    pub raw_socket: bool,
    /// The tool's own exact "needs root" messages; the only stderr that may yield `Fix::Elevate`.
    /// Matched case-sensitively as a substring of one stderr line ([`ToolDef::needs_elevation`]).
    pub elevate_on: &'static [&'static str],
    /// Missing module to package allowlist. A parsed name is installed only through this table.
    pub dep_fixes: &'static [(&'static str, &'static str, PkgManager)],
    /// The only environment edits an automatic fix may make for this tool.
    pub set_env: &'static [(&'static str, &'static str)],
    /// Flags an LLM suggestion may use with this tool; empty means the tool is not allowed.
    pub llm_flags: &'static [&'static str],
}

/// Package managers an `InstallDep` fix or a `dep_fixes` row may name. `Apt` installs the Debian package;
/// `Pipx` injects into the tool's own pipx venv. `Pip` and `Gem` are unused (PEP 668 blocks system pip on
/// Kali, which ships the gems as `ruby-*` debs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PkgManager {
    Apt,
    Pipx,
    Pip,
    Gem,
}

impl ToolDef {
    /// True only for a raw-socket tool when one stderr line contains one of its own exact "needs root"
    /// messages. Generic text ("Operation not permitted", "Permission denied") never matches, because
    /// fetchers echo target-supplied text to stderr.
    pub fn needs_elevation(&self, stderr_tail: &str) -> bool {
        self.raw_socket && stderr_tail.lines().any(|l| self.elevate_on.iter().any(|m| l.contains(m)))
    }
}

/// An install route. [`routes`] gives each tool's routes in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Route {
    /// `apt-get install -y -qq <ToolDef.apt>`
    Apt,
    /// `pdtm -install <name>`: ProjectDiscovery release binaries into `~/.pdtm/go/bin`, no root.
    Pdtm,
    /// `go install <ToolDef.go>`
    Go,
    /// `pipx install <ToolDef.pipx>`
    Pipx,
    /// `cargo install <ToolDef.cargo>`
    Cargo,
    /// GitHub release asset, sha256-checked against the release's checksum file ([`Release`]).
    Release,
    /// `git clone` + `make`, argv only ([`SourceBuild`]).
    Source,
}

/// A prebuilt GitHub release binary (nerva, graftcp).
pub struct Release {
    /// `net::endpoints` id; its URL is `https://github.com/<owner>/<repo>/releases`.
    pub endpoint: &'static str,
    /// Asset name. `{tag}` is the release tag as-is, `{ver}` the tag without a leading `v`,
    /// `{arch}` the asset's name for this machine from `arches`.
    pub asset: &'static str,
    /// (`std::env::consts::ARCH`, the asset's arch word)
    pub arches: &'static [(&'static str, &'static str)],
    /// The release's sha256 checksum file (`<hex>  <asset>` lines).
    pub sums: &'static str,
    /// File name of the binary inside the archive; installed as `~/.local/bin/<bin>`.
    pub bin: &'static str,
}

/// A source build from the tool's GitHub repo, argv only (graftcp).
pub struct SourceBuild {
    /// `net::endpoints` id of the repo itself; that URL is the clone URL.
    pub endpoint: &'static str,
    /// Programs the build needs on this box.
    pub needs: &'static [&'static str],
    /// The built binary, relative to the clone dir; installed as `~/.local/bin/<bin>`.
    pub built: &'static str,
    pub bin: &'static str,
}

const BASE: ToolDef = ToolDef {
    name: "",
    bins: &[],
    cat: "",
    desc: "",
    apt: "",
    cargo: "",
    go: "",
    pipx: "",
    git: "",
    git_build: "",
    git_bin: "",
    note: "",
    profile: profile::ToolProfile::NONE,
    raw_socket: false,
    elevate_on: &[],
    dep_fixes: &[],
    set_env: &[],
    llm_flags: &[],
};

/// Python's stdio encoding is ASCII when stdout is a pipe on some locales; non-ASCII share and file
/// names then crash the tool with `UnicodeEncodeError`.
const PY_ENV: &[(&str, &str)] = &[("PYTHONIOENCODING", "utf-8"), ("PYTHONUTF8", "1")];

/// The tool catalog. snmpwalk and snmpbulkwalk get one entry each, so every lane names exactly one entry.
pub const CATALOG: &[ToolDef] = &[
    // --- ports and services ---
    ToolDef {
        name: "rustscan",
        bins: &["rustscan"],
        cat: "port scan",
        desc: "every TCP port of a host in seconds",
        apt: "rustscan",
        cargo: "rustscan",
        profile: profile::RUSTSCAN,
        ..BASE
    },
    ToolDef {
        name: "naabu",
        bins: &["naabu"],
        cat: "port scan",
        desc: "SYN/CONNECT port sweeper with JSONL output and SOCKS5",
        apt: "naabu",
        note: "SYN needs root; without it naabu runs a CONNECT scan",
        profile: profile::NAABU,
        raw_socket: true,
        elevate_on: &[
            // pkg/scan/scan_raw.go and scan_common.go: the raw-socket setup failing although
            // naabu believed it had CAP_NET_RAW
            "could not setup ip4:tcp",
            "could not setup ip4:udp",
            "could not initialize raw scan infrastructure",
            // pkg/runner/validate.go, host discovery without privileges
            "sudo access required to perform host discovery",
        ],
        ..BASE
    },
    ToolDef {
        name: "nmap",
        bins: &["nmap"],
        cat: "port scan",
        desc: "the standard: sweeps, fingerprints, NSE scripts",
        apt: "nmap",
        profile: profile::NMAP,
        raw_socket: true,
        elevate_on: &[
            // nmap 7.99 without raw-socket rights
            "You requested a scan type which requires root privileges.",
            "TCP/IP fingerprinting (for OS scan) requires root privileges.",
            "Couldn't open a raw socket or eth handle.",
            "Couldn't obtain raw socket or eth handle",
            "dnet: failed to open device",
            "You have specified some options that require raw socket access.",
        ],
        llm_flags: &[
            "-Pn", "-n", "-sT", "-sV", "-p", "--open", "--reason", "--version-light", "--version-all", "-T2", "-T3", "-T4", "-v",
        ],
        ..BASE
    },
    ToolDef {
        name: "nerva",
        bins: &["nerva"],
        cat: "service id",
        desc: "fast service fingerprinting (170+ protocols) with misconfig checks",
        go: "github.com/praetorian-inc/nerva/cmd/nerva@latest",
        note: "not in Kali: release binary first, then go install",
        profile: profile::NERVA,
        ..BASE
    },
    // --- vulnerability mapping (no target traffic) ---
    ToolDef {
        name: "searchsploit",
        bins: &["searchsploit"],
        cat: "vuln mapping",
        desc: "offline exploit-db search",
        apt: "exploitdb",
        ..BASE
    },
    ToolDef {
        name: "vulnx",
        bins: &["vulnx"],
        cat: "vuln mapping",
        desc: "CVE lookup by CPE / product+version (ProjectDiscovery API)",
        go: "github.com/projectdiscovery/vulnx/v2/cmd/vulnx@latest",
        profile: profile::VULNX,
        ..BASE
    },
    // --- web ---
    ToolDef {
        name: "httpx",
        bins: &["httpx", "httpx-toolkit"],
        cat: "web",
        desc: "ProjectDiscovery web probe: status, title, tech, TLS, headers",
        go: "github.com/projectdiscovery/httpx/cmd/httpx@latest",
        note: "binary name httpx; Kali's /usr/bin/httpx is the unrelated Python client and is skipped, its httpx-toolkit is the fallback",
        profile: profile::HTTPX,
        llm_flags: &["-u", "-p", "-sc", "-status-code", "-title", "-td", "-tech-detect", "-server", "-web-server", "-cl", "-ct", "-tls-grab", "-favicon", "-irh", "-j", "-json", "-silent", "-nc"],
        ..BASE
    },
    ToolDef {
        name: "tlsx",
        bins: &["tlsx"],
        cat: "web",
        desc: "TLS handshake grabber: SANs, CN, org, self-signed/expired/mismatched",
        go: "github.com/projectdiscovery/tlsx/cmd/tlsx@latest",
        profile: profile::TLSX,
        llm_flags: &["-u", "-p", "-san", "-cn", "-so", "-tv", "-cipher", "-ex", "-ss", "-mm", "-j", "-silent", "-nc"],
        ..BASE
    },
    ToolDef {
        name: "testssl.sh",
        bins: &["testssl.sh", "testssl"],
        cat: "web",
        desc: "deep TLS/cipher/vuln audit (heartbleed, POODLE, ...)",
        apt: "testssl.sh",
        note: "on demand; Kali installs it as `testssl`",
        profile: profile::TESTSSL,
        ..BASE
    },
    ToolDef {
        name: "gowitness",
        bins: &["gowitness"],
        cat: "web",
        desc: "screenshots every live web root (v3, JSONL)",
        apt: "gowitness",
        go: "github.com/sensepost/gowitness@latest",
        profile: profile::GOWITNESS,
        ..BASE
    },
    ToolDef {
        name: "katana",
        bins: &["katana"],
        cat: "web",
        desc: "crawler with JS parsing and known-file discovery",
        apt: "katana",
        go: "github.com/projectdiscovery/katana/cmd/katana@latest",
        profile: profile::KATANA,
        ..BASE
    },
    ToolDef {
        name: "feroxbuster",
        bins: &["feroxbuster"],
        cat: "web",
        desc: "fast recursive content discovery (loud)",
        apt: "feroxbuster",
        profile: profile::FEROXBUSTER,
        ..BASE
    },
    ToolDef {
        name: "ffuf",
        bins: &["ffuf"],
        cat: "web",
        desc: "fuzzer for paths and vhosts, with rate and random delay (stealth content)",
        apt: "ffuf",
        go: "github.com/ffuf/ffuf/v2@latest",
        profile: profile::FFUF,
        ..BASE
    },
    ToolDef {
        name: "nuclei",
        bins: &["nuclei"],
        cat: "web",
        desc: "template-driven vulnerability scanner",
        apt: "nuclei",
        note: "templates: `nuclei -ut` after install (heal refreshes them)",
        profile: profile::NUCLEI,
        ..BASE
    },
    ToolDef {
        name: "wpscan",
        bins: &["wpscan"],
        cat: "web",
        desc: "WordPress-specific vuln + enum scanner",
        apt: "wpscan",
        note: "on demand",
        profile: profile::WPSCAN,
        dep_fixes: &[
            // `cannot load such file -- <name>` maps to Kali's ruby-* package
            ("cms_scanner", "ruby-cms-scanner", PkgManager::Apt),
            ("typhoeus", "ruby-typhoeus", PkgManager::Apt),
            ("ethon", "ruby-ethon", PkgManager::Apt),
            ("nokogiri", "ruby-nokogiri", PkgManager::Apt),
            ("yajl", "ruby-yajl", PkgManager::Apt),
            ("addressable", "ruby-addressable", PkgManager::Apt),
            ("public_suffix", "ruby-public-suffix", PkgManager::Apt),
            ("active_support", "ruby-activesupport", PkgManager::Apt),
            ("ruby-progressbar", "ruby-progressbar", PkgManager::Apt),
            ("get_process_mem", "ruby-get-process-mem", PkgManager::Apt),
            ("xmlrpc", "ruby-xmlrpc", PkgManager::Apt),
            ("ferrum", "ruby-ferrum", PkgManager::Apt),
        ],
        ..BASE
    },
    ToolDef {
        name: "shortscan",
        bins: &["shortscan"],
        cat: "web",
        desc: "IIS short-filename (8.3) enumeration",
        go: "github.com/bitquark/shortscan/cmd/shortscan@latest",
        note: "on demand",
        profile: profile::SHORTSCAN,
        ..BASE
    },
    ToolDef {
        name: "git-dumper",
        bins: &["git-dumper"],
        cat: "web",
        desc: "dumps an exposed .git directory",
        pipx: "git-dumper",
        note: "on demand",
        profile: profile::GIT_DUMPER,
        dep_fixes: &[
            // git_dumper.py imports
            ("bs4", "beautifulsoup4", PkgManager::Pipx),
            ("dulwich", "dulwich", PkgManager::Pipx),
            ("requests", "requests", PkgManager::Pipx),
            ("socks", "PySocks", PkgManager::Pipx),
            ("requests_pkcs12", "requests-pkcs12", PkgManager::Pipx),
            ("urllib3", "urllib3", PkgManager::Pipx),
        ],
        set_env: PY_ENV,
        ..BASE
    },
    // --- DNS and OSINT ---
    ToolDef {
        name: "dnsx",
        bins: &["dnsx"],
        cat: "dns & osint",
        desc: "DNS toolkit: resolution, records, SRV, brute force",
        apt: "dnsx",
        profile: profile::DNSX,
        ..BASE
    },
    ToolDef {
        name: "subfinder",
        bins: &["subfinder"],
        cat: "dns & osint",
        desc: "passive subdomain enumeration",
        apt: "subfinder",
        profile: profile::SUBFINDER,
        ..BASE
    },
    ToolDef {
        name: "curl",
        bins: &["curl"],
        cat: "dns & osint",
        desc: "HTTP client (crt.sh, RDAP)",
        apt: "curl",
        profile: profile::CURL,
        ..BASE
    },
    ToolDef {
        name: "dig",
        bins: &["dig"],
        cat: "dns & osint",
        desc: "DNS queries: version.bind, AXFR",
        apt: "bind9-dnsutils",
        profile: profile::DIG,
        ..BASE
    },
    ToolDef {
        name: "whois",
        bins: &["whois"],
        cat: "dns & osint",
        desc: "IP → ASN via Team Cymru",
        apt: "whois",
        profile: profile::WHOIS,
        ..BASE
    },
    // --- SMB / RPC / AD ---
    ToolDef {
        name: "netexec",
        bins: &["nxc", "netexec"],
        cat: "smb & ad",
        desc: "SMB/LDAP/NFS swiss army knife (successor to crackmapexec)",
        apt: "netexec",
        pipx: "git+https://github.com/Pennyw0rth/NetExec",
        profile: profile::NETEXEC,
        dep_fixes: &[
            // module to Debian package, from `apt-cache depends netexec` on Kali
            ("impacket", "python3-impacket", PkgManager::Apt),
            ("aardwolf", "python3-aardwolf", PkgManager::Apt),
            ("asyauth", "python3-asyauth", PkgManager::Apt),
            ("bs4", "python3-bs4", PkgManager::Apt),
            ("dateutil", "python3-dateutil", PkgManager::Apt),
            ("dsinternals", "python3-dsinternals", PkgManager::Apt),
            ("jwt", "python3-jwt", PkgManager::Apt),
            ("libnmap", "python3-libnmap", PkgManager::Apt),
            ("minikerberos", "python3-minikerberos", PkgManager::Apt),
            ("msldap", "python3-msldap", PkgManager::Apt),
            ("neo4j", "python3-neo4j", PkgManager::Apt),
            ("oscrypto", "python3-oscrypto", PkgManager::Apt),
            ("paramiko", "python3-paramiko", PkgManager::Apt),
            ("pefile", "python3-pefile", PkgManager::Apt),
            ("pyasn1_modules", "python3-pyasn1-modules", PkgManager::Apt),
            ("pyNfsClient", "python3-pynfsclient", PkgManager::Apt),
            ("pypsrp", "python3-pypsrp", PkgManager::Apt),
            ("requests", "python3-requests", PkgManager::Apt),
            ("rich", "python3-rich", PkgManager::Apt),
            ("sqlalchemy", "python3-sqlalchemy", PkgManager::Apt),
            ("aiosqlite", "python3-aiosqlite", PkgManager::Apt),
            ("termcolor", "python3-termcolor", PkgManager::Apt),
            ("terminaltables3", "python3-terminaltables3", PkgManager::Apt),
            ("xmltodict", "python3-xmltodict", PkgManager::Apt),
            ("argcomplete", "python3-argcomplete", PkgManager::Apt),
            ("aioconsole", "python3-aioconsole", PkgManager::Apt),
            ("msgpack", "python3-msgpack", PkgManager::Apt),
        ],
        set_env: PY_ENV,
        ..BASE
    },
    ToolDef {
        name: "smbclient",
        bins: &["smbclient"],
        cat: "smb & ad",
        desc: "SMB share listing and browsing",
        apt: "smbclient",
        profile: profile::TCP_VIA_GRAFTCP,
        ..BASE
    },
    ToolDef {
        name: "enum4linux-ng",
        bins: &["enum4linux-ng"],
        cat: "smb & ad",
        desc: "SMB/RPC enumeration with JSON output",
        apt: "enum4linux-ng",
        profile: profile::TCP_VIA_GRAFTCP,
        dep_fixes: &[
            // enum4linux-ng's imports (Kali 1.3.10)
            ("impacket", "python3-impacket", PkgManager::Apt),
            ("ldap3", "python3-ldap3", PkgManager::Apt),
            ("yaml", "python3-yaml", PkgManager::Apt),
        ],
        set_env: PY_ENV,
        ..BASE
    },
    ToolDef {
        name: "ldapsearch",
        bins: &["ldapsearch"],
        cat: "smb & ad",
        desc: "raw LDAP queries (rootDSE)",
        apt: "ldap-utils",
        profile: profile::TCP_VIA_GRAFTCP,
        ..BASE
    },
    // --- other services ---
    ToolDef {
        name: "ssh-audit",
        bins: &["ssh-audit"],
        cat: "services",
        desc: "SSH crypto and version audit",
        pipx: "ssh-audit",
        // ssh-audit has no proxy flag (Kali's 3.3.0 `-h` lists no --socks5), so a proxied hunt wraps it in
        // graftcp like the other flagless TCP tools
        note: "no proxy flag: proxied through graftcp",
        profile: profile::TCP_VIA_GRAFTCP,
        set_env: PY_ENV,
        llm_flags: &["-p", "-j", "-n", "--no-colors", "--skip-rate-test", "-4", "-6"],
        ..BASE
    },
    ToolDef {
        name: "snmpwalk",
        bins: &["snmpwalk"],
        cat: "services",
        desc: "SNMP walk (public/private community checks)",
        apt: "snmp",
        profile: profile::SNMP,
        ..BASE
    },
    ToolDef {
        name: "snmpbulkwalk",
        bins: &["snmpbulkwalk"],
        cat: "services",
        desc: "SNMP bulk walk with a known community",
        apt: "snmp",
        profile: profile::SNMP,
        ..BASE
    },
    ToolDef {
        name: "rsync",
        bins: &["rsync"],
        cat: "services",
        desc: "rsync module listing and loot",
        apt: "rsync",
        profile: profile::TCP_VIA_GRAFTCP,
        ..BASE
    },
    ToolDef {
        name: "wget",
        bins: &["wget"],
        cat: "services",
        desc: "anonymous FTP loot download",
        apt: "wget",
        profile: profile::WGET,
        ..BASE
    },
    ToolDef {
        name: "redis-cli",
        bins: &["redis-cli"],
        cat: "services",
        desc: "unauthenticated Redis INFO",
        apt: "redis-tools",
        profile: profile::TCP_VIA_GRAFTCP,
        ..BASE
    },
    // --- loot ---
    ToolDef {
        name: "trufflehog",
        bins: &["trufflehog"],
        cat: "loot",
        desc: "secret scanner for downloaded loot (never verifies)",
        apt: "trufflehog",
        ..BASE
    },
    ToolDef {
        name: "exiftool",
        bins: &["exiftool"],
        cat: "loot",
        desc: "document/image metadata (authors → users)",
        apt: "libimage-exiftool-perl",
        note: "on demand",
        set_env: &[("LC_ALL", "C.UTF-8")],
        ..BASE
    },
    // --- support ---
    ToolDef {
        name: "graftcp",
        bins: &["graftcp"],
        cat: "support",
        desc: "proxies any program (static binaries too) through SOCKS5 for stealth",
        note: "not in Kali: release binary first, then a source build (git, make, gcc, go)",
        ..BASE
    },
    ToolDef {
        name: "seclists",
        bins: &[],
        cat: "support",
        desc: "wordlists (quickhits, vhosts, subdomains)",
        apt: "seclists",
        ..BASE
    },
    ToolDef {
        name: "pdtm",
        bins: &["pdtm"],
        cat: "support",
        desc: "installs/updates ProjectDiscovery tools into ~/.pdtm/go/bin, no root",
        go: "github.com/projectdiscovery/pdtm/cmd/pdtm@latest",
        ..BASE
    },
];

/// Each tool's install routes, in order.
const ROUTES: &[(&str, &[Route])] = &[
    ("rustscan", &[Route::Apt, Route::Cargo]),
    ("naabu", &[Route::Apt, Route::Pdtm]),
    ("nmap", &[Route::Apt]),
    ("nerva", &[Route::Release, Route::Go]),
    ("searchsploit", &[Route::Apt]),
    ("vulnx", &[Route::Go, Route::Pdtm]),
    ("httpx", &[Route::Pdtm, Route::Go]),
    ("tlsx", &[Route::Pdtm, Route::Go]),
    ("testssl.sh", &[Route::Apt]),
    ("gowitness", &[Route::Apt, Route::Go]),
    ("katana", &[Route::Pdtm, Route::Go, Route::Apt]),
    ("feroxbuster", &[Route::Apt]),
    ("ffuf", &[Route::Apt, Route::Go]),
    ("nuclei", &[Route::Apt, Route::Pdtm]),
    ("wpscan", &[Route::Apt]),
    ("shortscan", &[Route::Go]),
    ("git-dumper", &[Route::Pipx]),
    ("dnsx", &[Route::Apt, Route::Pdtm]),
    ("subfinder", &[Route::Apt, Route::Pdtm]),
    ("curl", &[Route::Apt]),
    ("dig", &[Route::Apt]),
    ("whois", &[Route::Apt]),
    ("netexec", &[Route::Apt, Route::Pipx]),
    ("smbclient", &[Route::Apt]),
    ("enum4linux-ng", &[Route::Apt]),
    ("ldapsearch", &[Route::Apt]),
    ("ssh-audit", &[Route::Pipx]),
    ("snmpwalk", &[Route::Apt]),
    ("snmpbulkwalk", &[Route::Apt]),
    ("rsync", &[Route::Apt]),
    ("wget", &[Route::Apt]),
    ("redis-cli", &[Route::Apt]),
    ("trufflehog", &[Route::Apt]),
    ("exiftool", &[Route::Apt]),
    ("graftcp", &[Route::Release, Route::Source]),
    ("seclists", &[Route::Apt]),
    ("pdtm", &[Route::Go]),
];

const RELEASES: &[(&str, Release)] = &[
    (
        "nerva",
        Release {
            endpoint: "nerva-releases",
            asset: "nerva_{ver}_linux_{arch}.tar.gz",
            arches: &[("x86_64", "amd64"), ("aarch64", "arm64")],
            sums: "checksums.txt",
            bin: "nerva",
        },
    ),
    (
        "graftcp",
        Release {
            endpoint: "graftcp-releases",
            asset: "graftcp_{tag}_linux-{arch}.tar.gz",
            arches: &[("x86_64", "amd64"), ("aarch64", "arm64"), ("x86", "386"), ("arm", "armv7")],
            sums: "SHA256SUMS",
            bin: "graftcp",
        },
    ),
];

const SOURCES: &[(&str, SourceBuild)] = &[(
    "graftcp",
    SourceBuild { endpoint: "graftcp-src", needs: &["git", "make", "gcc", "go"], built: "local/graftcp", bin: "graftcp" },
)];

/// Fetched the first time a lane needs them, not by `install.sh`/`doctor` up front.
const ON_DEMAND: &[&str] = &["testssl.sh", "wpscan", "shortscan", "git-dumper", "exiftool"];

/// Non-binary catalog entries (`bins` empty) and the directories that mean "installed".
const DATA_DIRS: &[(&str, &[&str])] = &[("seclists", &["/usr/share/seclists", "/usr/share/wordlists/seclists", "/opt/SecLists", "/opt/seclists"])];

/// Binary names that collide with an unrelated script on common distros. Kali's `python3-httpx` ships
/// `/usr/bin/httpx`, the encode/httpx Python CLI, which takes none of our flags; ProjectDiscovery's httpx
/// is a compiled Go binary. A candidate with these names that starts with `#!` is skipped.
const COMPILED_ONLY: &[&str] = &["httpx"];

/// The catalog entry for a tool name or one of its binaries.
pub fn def_for(name: &str) -> Option<&'static ToolDef> {
    CATALOG.iter().find(|d| d.name == name || d.bins.contains(&name))
}

/// The tool's install routes in order: the explicit list when it has one, else the entry's fields in the
/// order apt, cargo, go, pipx.
pub fn routes(d: &ToolDef) -> Vec<Route> {
    if let Some((_, r)) = ROUTES.iter().find(|(n, _)| *n == d.name) {
        return r.to_vec();
    }
    let mut v = vec![];
    for (set, r) in [(d.apt, Route::Apt), (d.cargo, Route::Cargo), (d.go, Route::Go), (d.pipx, Route::Pipx)] {
        if !set.is_empty() {
            v.push(r);
        }
    }
    v
}

pub fn release_for(name: &str) -> Option<&'static Release> {
    RELEASES.iter().find(|(n, _)| *n == name).map(|(_, r)| r)
}

pub fn source_for(name: &str) -> Option<&'static SourceBuild> {
    SOURCES.iter().find(|(n, _)| *n == name).map(|(_, s)| s)
}

/// Installed when a lane first needs the tool, not up front.
pub fn on_demand(name: &str) -> bool {
    ON_DEMAND.contains(&name)
}

fn cache() -> &'static Mutex<HashMap<String, Option<PathBuf>>> {
    static C: OnceLock<Mutex<HashMap<String, Option<PathBuf>>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn forget() {
    cache().lock().unwrap().clear();
}

// amban2 targets Linux; this is the one spot that needs a non-unix fallback so the crate still
// type-checks on a non-Linux dev machine.
#[cfg(unix)]
fn is_exec(p: &Path) -> bool {
    p.metadata().map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}
#[cfg(not(unix))]
fn is_exec(p: &Path) -> bool {
    p.metadata().map(|m| m.is_file()).unwrap_or(false)
}

fn is_script(p: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 2];
    let Ok(mut f) = std::fs::File::open(p) else { return false };
    f.read_exact(&mut head).is_ok() && &head == b"#!"
}

/// Serialises the tests that reset the process-wide lookup cache (`forget()`).
#[cfg(test)]
static ENV_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
thread_local! {
    /// Test-only, per-thread stand-ins for HOME/PATH/SUDO_UID. Tests never touch the real process
    /// environment: other tests' subprocesses (git in `update`, sh in `exec`) inherit it and break when
    /// PATH points at a fake dir.
    static TEST_ENV: std::cell::RefCell<Vec<(&'static str, Option<std::ffi::OsString>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The environment as this module sees it: the real one, or a test's per-thread override.
fn env_os(key: &'static str) -> Option<std::ffi::OsString> {
    #[cfg(test)]
    {
        let overridden = TEST_ENV.with(|e| e.borrow().iter().rev().find(|(k, _)| *k == key).map(|(_, v)| v.clone()));
        if let Some(v) = overridden {
            return v;
        }
    }
    std::env::var_os(key)
}

/// Run `f` with HOME/PATH/SUDO_UID overridden for this thread only (`None` = unset).
#[cfg(test)]
fn with_test_env<T>(vars: &[(&'static str, Option<&std::ffi::OsStr>)], f: impl FnOnce() -> T) -> T {
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_ENV.with(|e| e.borrow_mut().truncate(self.0));
        }
    }
    let before = TEST_ENV.with(|e| {
        let mut e = e.borrow_mut();
        let before = e.len();
        e.extend(vars.iter().map(|(k, v)| (*k, v.map(|v| v.to_os_string()))));
        before
    });
    let _restore = Restore(before);
    f()
}

/// An executable named `bin` at `p` that is really the tool (see [`COMPILED_ONLY`]).
fn is_tool(bin: &str, p: &Path) -> bool {
    is_exec(p) && !(COMPILED_ONLY.contains(&bin) && is_script(p))
}

/// [`is_tool`], and it takes our options.
fn accepts(bin: &str, p: &Path) -> bool {
    is_tool(bin, p) && fit::fits(bin, p)
}

/// Where the install routes put things and [`find`] looks: the home of the user behind sudo, or `$HOME`. The
/// sudo variables only count as root: `sudo -u kali beskar` still has root's in its environment.
pub fn home() -> PathBuf {
    let behind_sudo = env_os("SUDO_UID").and_then(|_| install_user().ok().flatten()).map(|u| u.home);
    behind_sudo.filter(|h| h.is_dir()).unwrap_or_else(|| PathBuf::from(env_os("HOME").unwrap_or_default()))
}

fn extra_dirs() -> Vec<PathBuf> {
    let h = home();
    let mut v: Vec<PathBuf> = vec![];
    if let Ok(x) = std::env::var("BESKAR_EXTRA_PATH") {
        v.extend(x.split(':').filter(|s| !s.is_empty()).map(PathBuf::from));
    }
    for d in [".cargo/bin", "go/bin", ".local/bin", ".local/share/pipx/bin", "bin", ".pdtm/go/bin"] {
        v.push(h.join(d));
    }
    for d in ["/usr/local/go/bin", "/usr/local/bin", "/usr/local/sbin", "/usr/sbin", "/sbin", "/snap/bin", "/usr/games", "/opt/bin", "/usr/share/exploitdb"] {
        v.push(PathBuf::from(d));
    }
    v
}

type Accepts = fn(&str, &Path) -> bool;

fn shallow_find(base: &Path, bin: &str, depth: u8, budget: &mut u32, accepts: Accepts) -> Option<PathBuf> {
    if depth == 0 || *budget == 0 {
        return None;
    }
    let rd = std::fs::read_dir(base).ok()?;
    let mut dirs = vec![];
    for e in rd.flatten() {
        if *budget == 0 {
            return None;
        }
        *budget -= 1;
        let p = e.path();
        if p.file_name().map(|n| n == bin).unwrap_or(false) && accepts(bin, &p) {
            return Some(p);
        }
        if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            dirs.push(p);
        }
    }
    dirs.into_iter().find_map(|d| shallow_find(&d, bin, depth - 1, budget, accepts))
}

fn locate_bin(bin: &str) -> Option<PathBuf> {
    locate(bin, accepts)
}

fn locate(bin: &str, accepts: Accepts) -> Option<PathBuf> {
    // A rustup toolchain wins for these three, even if a stale distro package is earlier on PATH. Otherwise
    // `cargo install rusthound` failed: time-macros needs rustc 1.88+, apt's was 1.85.1.
    if matches!(bin, "cargo" | "rustc" | "rustup") {
        let managed = home().join(".cargo/bin").join(bin);
        if is_exec(&managed) {
            return Some(managed);
        }
    }
    if let Some(path) = env_os("PATH") {
        if let Some(p) = std::env::split_paths(&path).map(|d| d.join(bin)).find(|p| accepts(bin, p)) {
            return Some(p);
        }
    }
    for d in extra_dirs() {
        let p = d.join(bin);
        if accepts(bin, &p) {
            return Some(p);
        }
    }
    // last resort: shallow walk of the usual "I cloned it somewhere" spots
    let h = home();
    let bases = [PathBuf::from("/opt"), h.join("tools"), h.join("Tools"), h.join("git"), h.join("src"), h.join("Downloads"), PathBuf::from("/usr/share")];
    let mut budget = 40_000u32;
    for b in bases {
        if let Some(p) = shallow_find(&b, bin, 3, &mut budget, accepts) {
            return Some(p);
        }
    }
    None
}

fn first_dir(cands: &[&str]) -> Option<PathBuf> {
    cands.iter().map(PathBuf::from).find(|p| p.is_dir())
}

/// Resolve a tool name (catalog name or binary) to an executable path, PATH or not. For a data
/// entry (`seclists`) it is the data directory.
pub fn find(name: &str) -> Option<PathBuf> {
    if let Some(hit) = cache().lock().unwrap().get(name) {
        return hit.clone();
    }
    let found = match def_for(name) {
        Some(d) if d.bins.is_empty() => DATA_DIRS.iter().find(|(n, _)| *n == d.name).and_then(|(_, c)| first_dir(c)),
        Some(d) => d.bins.iter().find_map(|b| locate_bin(b)),
        None => locate_bin(name),
    };
    cache().lock().unwrap().insert(name.to_string(), found.clone());
    found
}

/// The tool is here, but only in a build that lacks options we pass: its path and those options.
pub fn misfit(name: &str) -> Option<(PathBuf, Vec<String>)> {
    let d = def_for(name)?;
    if find(d.name).is_some() {
        return None;
    }
    let path = d.bins.iter().find_map(|b| locate(b, is_tool))?;
    let lacks = fit::unknown(d, &path);
    Some((path, lacks))
}

/// Nothing better can be had: settle for the misfit. False when there isn't one.
pub fn make_do(name: &str) -> bool {
    let (Some(d), Some((path, lacks))) = (def_for(name), misfit(name)) else { return false };
    tracing::warn!(tool = d.name, path = %path.display(), "no build that takes {}, using this one", lacks.join(" "));
    fit::keep(d);
    forget();
    true
}

/// A pdtm route that can't run yet: pdtm isn't here.
pub fn lacks_pdtm(d: &ToolDef) -> bool {
    d.name != "pdtm" && routes(d).contains(&Route::Pdtm) && find("pdtm").is_none()
}

pub struct Method {
    pub label: String,
    /// The command for argv routes. **Empty** for the in-process routes (`Release`, `Source`):
    /// run every method through [`run_method`], never `argv` directly.
    pub argv: Vec<String>,
    pub route: Route,
    /// Runs as the invoking user in a root hunt ([`route_as_user`]): every route but apt.
    pub as_user: bool,
}

// who an install runs as

/// In a root hunt only apt runs as root. Every other route runs as the invoking user (`SUDO_UID`/`SUDO_GID`,
/// supplementary groups dropped, the user's HOME): third-party build code never runs as root, and binaries
/// land where [`find`] looks, owned by the user.
pub fn route_as_user(r: Route) -> bool {
    r != Route::Apt
}

/// Same rule for one allowlisted dependency: apt as root, pipx/pip/gem as the user.
pub fn manager_as_user(m: PkgManager) -> bool {
    m != PkgManager::Apt
}

/// The invoking user a root beskar drops to for an install route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsUser {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub home: PathBuf,
}

/// `Ok(Some)` when beskar is root under sudo (`SUDO_UID` names a non-root user). `Ok(None)` when it is
/// not root, or root without `SUDO_UID` (a real root login). `Err` for a malformed `SUDO_UID`/`SUDO_GID`
/// or a user without a home directory: fail closed, the route does not run.
pub fn install_user() -> Result<Option<AsUser>, String> {
    as_user_from(crate::sys::is_root(), crate::sys::invoking_user())
}

fn as_user_from(root: bool, invoker: Result<Option<crate::sys::Invoker>, String>) -> Result<Option<AsUser>, String> {
    if !root {
        return Ok(None);
    }
    let Some(i) = invoker? else { return Ok(None) };
    let home = i.home.ok_or_else(|| format!("SUDO_UID={} has no home directory; the route is not run as root instead", i.uid))?;
    Ok(Some(AsUser { uid: i.uid, gid: i.gid, name: i.name.unwrap_or_else(|| i.uid.to_string()), home }))
}

/// Root's tool homes and per-user dirs: never handed to a user-run install.
#[cfg(unix)]
const ROOT_ONLY_ENV: &[&str] = &[
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "GOPATH",
    "GOBIN",
    "GOCACHE",
    "GOMODCACHE",
    "GOENV",
    "PIPX_HOME",
    "PIPX_BIN_DIR",
    "CARGO_HOME",
    "CARGO_TARGET_DIR",
    "RUSTUP_HOME",
    "PYTHONUSERBASE",
    "GEM_HOME",
    "GEM_PATH",
    "MAIL",
];

/// The user's tool dirs first (where the routes install), then beskar's own PATH.
#[cfg(unix)]
fn user_path(home: &Path) -> std::ffi::OsString {
    let mut dirs: Vec<PathBuf> = [".local/bin", "go/bin", ".pdtm/go/bin", ".cargo/bin"].iter().map(|d| home.join(d)).collect();
    dirs.extend(std::env::split_paths(&env_os("PATH").unwrap_or_default()));
    std::env::join_paths(dirs).unwrap_or_default()
}

/// Runs `argv` as `u`: real uid/gid drop (std calls `setgroups(0)` before `setuid` as root),
/// HOME/USER/LOGNAME and PATH set to the user's, root's tool homes removed, cwd the user's home.
/// No shell, no `sudo -u`.
#[cfg(unix)]
fn user_command(argv: &[String], u: &AsUser) -> std::process::Command {
    use std::os::unix::process::CommandExt;
    let mut c = std::process::Command::new(&argv[0]);
    c.args(&argv[1..]).uid(u.uid).gid(u.gid);
    for k in ROOT_ONLY_ENV {
        c.env_remove(k);
    }
    c.env("HOME", &u.home).env("USER", &u.name).env("LOGNAME", &u.name).env("PATH", user_path(&u.home));
    c.current_dir(if u.home.is_dir() { u.home.as_path() } else { Path::new("/") });
    c
}

/// A command that was not run, with the reason as its stderr.
fn not_run(why: String) -> exec::ExecRes {
    exec::ExecRes { status: exec::ExecStatus::Done, code: Some(1), out: String::new(), err: format!("not run: {}", why), secs: 0.0 }
}

/// Run `argv` as `who`, or exactly as `exec::run` does when `who` is `None`.
fn run_as(argv: &[String], timeout_s: u64, label: &str, out: &Out, who: Option<&AsUser>) -> exec::ExecRes {
    if argv.is_empty() {
        return not_run("empty command".into());
    }
    match who {
        None => exec::run(argv, timeout_s, label, out),
        #[cfg(unix)]
        Some(u) => exec::blocking::run_command(user_command(argv, u), timeout_s, label, out),
        // install_user() is never Some off Unix
        #[cfg(not(unix))]
        Some(_) => not_run("dropping to SUDO_UID needs Unix".into()),
    }
}

/// Run one install command. With `as_user` ([`route_as_user`], [`manager_as_user`]) a root beskar
/// drops to the invoking user; otherwise this is exactly `exec::run`. A malformed `SUDO_UID` fails
/// closed: the command does not run.
pub fn run_install_cmd(argv: &[String], timeout_s: u64, label: &str, out: &Out, as_user: bool) -> exec::ExecRes {
    if !as_user {
        return run_as(argv, timeout_s, label, out, None);
    }
    match install_user() {
        Ok(who) => run_as(argv, timeout_s, label, out, who.as_ref()),
        Err(e) => not_run(e),
    }
}

/// Hands a path beskar (root) created to the user it installs for. Does not follow symlinks.
#[cfg(unix)]
fn give_to(p: &Path, who: Option<&AsUser>) -> std::io::Result<()> {
    match who {
        Some(u) => std::os::unix::fs::lchown(p, Some(u.uid), Some(u.gid)),
        None => Ok(()),
    }
}

#[cfg(not(unix))]
fn give_to(_p: &Path, _who: Option<&AsUser>) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn owned_by(p: &Path, who: Option<&AsUser>) -> bool {
    use std::os::unix::fs::MetadataExt;
    match who {
        Some(u) => std::fs::symlink_metadata(p).map(|m| m.uid() == u.uid).unwrap_or(false),
        None => true,
    }
}

#[cfg(not(unix))]
fn owned_by(_p: &Path, _who: Option<&AsUser>) -> bool {
    true
}

/// `mkdir -p` where every directory beskar creates belongs to `who`, so nothing root-owned is left
/// in the user's home.
pub(crate) fn create_dirs(dir: &Path, who: Option<&AsUser>) -> std::io::Result<()> {
    let mut missing = vec![];
    let mut at = Some(dir);
    while let Some(d) = at {
        if d.as_os_str().is_empty() || d.exists() {
            break;
        }
        missing.push(d.to_path_buf());
        at = d.parent();
    }
    for d in missing.iter().rev() {
        match std::fs::create_dir(d) {
            Ok(()) => give_to(d, who)?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// One line of the install/event log: every install attempt appends one JSON object to `install.log`
/// under beskar's data dir, so a failed run can be replayed step by step.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct LogEntry {
    pub ts: String,
    pub tool: String,
    pub method: String,
    pub cmd: String,
    pub exit_code: Option<i32>,
    pub outcome: String, // "success" | "failed" | "no_route" | "declined" | "cancelled" | "spawn_error" | "timeout"
    pub stderr_tail: String,
}

pub fn data_dir() -> PathBuf {
    home().join(".local/share/beskar")
}

pub fn log_path() -> PathBuf {
    data_dir().join("install.log")
}

fn append_log(entry: &LogEntry) {
    let path = log_path();
    if let Some(parent) = path.parent() {
        let _ = create_dirs(parent, install_user().ok().flatten().as_ref());
    }
    let Ok(line) = serde_json::to_string(entry) else { return };
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = writeln!(f, "{}", line);
    }
}

fn log_attempt(tool: &str, method: &str, cmd: &str, exit_code: Option<i32>, outcome: &str, stderr_tail: &str) {
    append_log(&LogEntry {
        ts: crate::ui::fmt_ts(crate::ui::now()),
        tool: tool.to_string(),
        method: method.to_string(),
        cmd: cmd.to_string(),
        exit_code,
        outcome: outcome.to_string(),
        stderr_tail: stderr_tail.to_string(),
    });
}

/// For callers that skip `install()` (the armory scan skips a tool with no install route). Still logs
/// one line so the event log stays complete.
pub fn log_no_route(tool: &str) {
    log_attempt(tool, "-", "-", None, "no_route", "");
}

/// Same install log, same line shape, for `heal::self_heal`'s own attempts, kept as one shared
/// log so `beskar doctor --log` shows the complete picture.
pub fn log_heal_attempt(tool: &str, method: &str, cmd: &str, exit_code: Option<i32>, outcome: &str, stderr_tail: &str) {
    log_attempt(tool, method, cmd, exit_code, outcome, stderr_tail);
}

/// Reads every recorded attempt, oldest first, for `beskar doctor --log`. Lines that don't parse
/// (hand-edited, cut off by a crash) are skipped.
pub fn read_log() -> Vec<LogEntry> {
    let Ok(text) = std::fs::read_to_string(log_path()) else { return vec![] };
    text.lines().filter_map(|l| serde_json::from_str::<LogEntry>(l).ok()).collect()
}

/// Render the log for a human: one line per attempt plus its stderr tail indented underneath.
pub fn render_log() -> String {
    let entries = read_log();
    if entries.is_empty() {
        return "(install.log is empty - nothing's been attempted yet)".to_string();
    }
    let mut s = String::new();
    for e in entries {
        let code = e.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "-".into());
        s.push_str(&format!("[{}] {:<10} {:<28} exit={:<4} {}\n", e.ts, e.tool, e.method, code, e.outcome));
        s.push_str(&format!("          $ {}\n", e.cmd));
        for l in e.stderr_tail.lines() {
            s.push_str(&format!("          | {}\n", l));
        }
    }
    s
}

/// Where source builds are cloned (graftcp's [`Route::Source`]); heal reads it too.
pub fn git_src_dir(tool: &str) -> PathBuf {
    home().join(".local/share/beskar/src").join(tool)
}

fn local_bin_dir() -> PathBuf {
    home().join(".local/bin")
}

/// The install methods for `name` on this box, in route order. Unknown names get one apt attempt
/// under their own name.
pub fn methods_for(name: &str) -> Vec<Method> {
    let root = crate::sys::is_root();
    match def_for(name) {
        Some(d) => plan(d, &locate_bin, root),
        None => apt_method(crate::bootstrap::pkg_for(name), &locate_bin, root).into_iter().collect(),
    }
}

/// `apt-get install` (through `sudo -n` when not root), if apt and the rights for it exist.
fn apt_method(pkg: &str, which: &dyn Fn(&str) -> Option<PathBuf>, root: bool) -> Option<Method> {
    if pkg.is_empty() || which("apt-get").is_none() || !(root || which("sudo").is_some()) {
        return None;
    }
    let mut argv: Vec<String> = if root { vec![] } else { vec!["sudo".into(), "-n".into()] };
    argv.extend(["apt-get", "install", "-y", "-qq", pkg].iter().map(|s| s.to_string()));
    Some(Method { label: format!("apt-get install {}", pkg), argv, route: Route::Apt, as_user: false })
}

/// Builds the methods for `d`. `which` resolves helper programs (apt-get, go, pipx, ...). Except for
/// apt (`apt-get` / `sudo -n apt-get`), every argv starts with the resolved path, not the bare name,
/// so a stale binary earlier on the child's PATH cannot win.
fn plan(d: &ToolDef, which: &dyn Fn(&str) -> Option<PathBuf>, root: bool) -> Vec<Method> {
    let path = |bin: &str| which(bin).map(|p| p.display().to_string());
    let mut v = vec![];
    for r in routes(d) {
        match r {
            Route::Apt => v.extend(apt_method(d.apt, which, root)),
            Route::Pdtm => {
                if let Some(bin) = path("pdtm") {
                    let argv = vec![bin, "-install".into(), d.name.into(), "-disable-update-check".into(), "-no-color".into()];
                    v.push(Method { label: format!("pdtm -install {}", d.name), argv, route: r, as_user: route_as_user(r) });
                }
            }
            Route::Go if !d.go.is_empty() => {
                if let Some(bin) = path("go") {
                    v.push(Method { label: format!("go install {}", d.go), argv: vec![bin, "install".into(), d.go.into()], route: r, as_user: route_as_user(r) });
                }
            }
            Route::Pipx if !d.pipx.is_empty() => {
                if let Some(bin) = path("pipx") {
                    v.push(Method { label: format!("pipx install {}", d.pipx), argv: vec![bin, "install".into(), d.pipx.into()], route: r, as_user: route_as_user(r) });
                }
            }
            Route::Cargo if !d.cargo.is_empty() => {
                if let Some(bin) = path("cargo") {
                    v.push(Method { label: format!("cargo install {}", d.cargo), argv: vec![bin, "install".into(), d.cargo.into()], route: r, as_user: route_as_user(r) });
                }
            }
            Route::Release => {
                if let Some(rel) = release_for(d.name) {
                    if which("curl").is_some() && which("tar").is_some() && arch_for(rel, std::env::consts::ARCH).is_some() {
                        let repo = repo_path(rel.endpoint).unwrap_or("?");
                        v.push(Method { label: format!("release binary {} (sha256-checked)", repo), argv: vec![], route: r, as_user: route_as_user(r) });
                    }
                }
            }
            Route::Source => {
                if let Some(src) = source_for(d.name) {
                    if src.needs.iter().all(|b| which(b).is_some()) {
                        let repo = repo_path(src.endpoint).unwrap_or("?");
                        v.push(Method { label: format!("source build {} (git clone + make)", repo), argv: vec![], route: r, as_user: route_as_user(r) });
                    }
                }
            }
            _ => {}
        }
    }
    v
}

/// Runs one install method: argv routes as a command, `Release`/`Source` in process. A method with
/// `as_user` runs as the invoking user in a root hunt ([`route_as_user`]).
pub fn run_method(name: &str, m: &Method, out: &Out) -> exec::ExecRes {
    let who = if m.as_user {
        match install_user() {
            Ok(w) => w,
            Err(e) => return not_run(e),
        }
    } else {
        None
    };
    let who = who.as_ref();
    let in_process = |r: Result<PathBuf, String>, secs: f64| match r {
        Ok(p) => exec::ExecRes { status: exec::ExecStatus::Done, code: Some(0), out: format!("installed {}", p.display()), err: String::new(), secs },
        Err(e) => exec::ExecRes { status: exec::ExecStatus::Done, code: Some(1), out: String::new(), err: e, secs },
    };
    let start = Instant::now();
    match m.route {
        Route::Release => {
            let r = release_for(def_for(name).map(|d| d.name).unwrap_or(name)).ok_or_else(|| format!("no release route for {}", name)).and_then(|rel| install_release(rel, out, who));
            in_process(r, start.elapsed().as_secs_f64())
        }
        Route::Source => {
            let canon = def_for(name).map(|d| d.name).unwrap_or(name);
            let r = source_for(canon).ok_or_else(|| format!("no source route for {}", name)).and_then(|src| install_source(canon, src, out, who));
            in_process(r, start.elapsed().as_secs_f64())
        }
        _ => run_as(&m.argv, 1800, &m.label, out, who),
    }
}

/// Try each install method in order until the tool can be found. Asks first unless `yes`.
pub fn install(name: &str, why: &str, yes: bool, apt_updated: &mut bool, out: &Out) -> bool {
    let ms = methods_for(name);
    if ms.is_empty() {
        out.log(Kind::Fail, 1, &format!("no way to install `{}` here (no install route available on this box)", name));
        log_attempt(name, "-", "-", None, "no_route", "");
        return false;
    }
    let plan = ms.iter().map(|m| m.label.clone()).collect::<Vec<_>>().join("  →  then  ");
    let go = yes
        || out.ask(Ask { kind: AskKind::Install, title: format!("fetch `{}`", name), why: why.to_string(), cmd: plan, risk: "safe".into() });
    if !go {
        log_attempt(name, "-", "-", None, "declined", "");
        return false;
    }
    let root = crate::sys::is_root();
    let mut failed = vec![];
    for m in ms {
        let cmd = if m.argv.is_empty() { m.label.clone() } else { m.argv.join(" ") };
        if out.cancelled() {
            log_attempt(name, &m.label, &cmd, None, "cancelled", "");
            return false;
        }
        if m.route == Route::Apt && !*apt_updated {
            let mut up: Vec<String> = if root { vec![] } else { vec!["sudo".into(), "-n".into()] };
            up.extend(["apt-get", "update", "-qq"].iter().map(|s| s.to_string()));
            let _ = exec::run(&up, 300, "apt-get update", out);
            *apt_updated = true;
        }
        out.log(Kind::Info, 1, &format!("trying: {}", m.label));
        let res = run_method(name, &m, out);
        forget();
        let stderr_tail = res.err.lines().rev().filter(|l| !l.trim().is_empty()).take(6).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
        if find(name).is_some() {
            out.log(Kind::Win, 1, &format!("`{}` acquired via {}. we are so back", name, m.label.split_whitespace().next().unwrap_or("")));
            log_attempt(name, &m.label, &cmd, res.code, "success", &stderr_tail);
            return true;
        }
        let outcome = match res.status {
            exec::ExecStatus::Timeout => "timeout",
            exec::ExecStatus::Cancelled => "cancelled",
            exec::ExecStatus::SpawnFail(_) => "spawn_error",
            exec::ExecStatus::Done => "failed",
        };
        log_attempt(name, &m.label, &cmd, res.code, outcome, &stderr_tail);
        let msg = format!("{}{}", res.out, res.err);
        failed.push((m.label.clone(), msg.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("no output").to_string()));
    }
    if make_do(name) {
        out.log(Kind::Meh, 1, &format!("no better `{}` to get, using the one that's here", name));
        return true;
    }
    out.log(Kind::Warn, 1, &format!("couldn't get `{}`", name));
    for (label, why) in failed {
        out.log(Kind::Meh, 2, &crate::ui::trunc(&format!("{}: {}", label, why), 160));
    }
    false
}

/// Best-effort, silent refresh of an installed tool through its first non-apt route (pdtm, go, pipx,
/// cargo). A failed refresh keeps the existing binary. apt tools, release binaries and source builds
/// are left alone: a full `apt-get update` per lookup is too slow and too privileged to run silently.
pub fn ensure_latest(name: &str, out: &Out) {
    let Some(d) = def_for(name) else { return };
    let candidate = routes(d).into_iter().find_map(|r| match r {
        Route::Pdtm => locate_bin("pdtm").map(|p| (vec![p.display().to_string(), "-update".into(), d.name.into(), "-disable-update-check".into(), "-no-color".into()], "pdtm")),
        Route::Go if !d.go.is_empty() => locate_bin("go").map(|p| (vec![p.display().to_string(), "install".into(), d.go.to_string()], "go")),
        Route::Pipx if !d.pipx.is_empty() => locate_bin("pipx").map(|p| (vec![p.display().to_string(), "upgrade".into(), d.pipx.to_string()], "pipx")),
        Route::Cargo if !d.cargo.is_empty() => locate_bin("cargo").map(|p| (vec![p.display().to_string(), "install".into(), d.cargo.to_string()], "cargo")),
        _ => None,
    });
    let Some((argv, via)) = candidate else { return };
    let label = format!("{} (latest-check via {})", name, via);
    // pdtm, go, pipx, cargo: never apt, so always the invoking user's in a root hunt
    let _ = run_install_cmd(&argv, 120, &label, out, true);
    forget();
}

// release binaries and source builds (argv only, no shell)

/// `owner/repo` from a `https://github.com/<owner>/<repo>` or `.../<repo>/releases` endpoint.
fn repo_path(endpoint_id: &str) -> Option<&'static str> {
    let rest = endpoints::get(endpoint_id)?.url.strip_prefix("https://github.com/")?;
    Some(rest.strip_suffix("/releases").unwrap_or(rest))
}

fn arch_for(rel: &Release, rust_arch: &str) -> Option<&'static str> {
    rel.arches.iter().find(|(a, _)| *a == rust_arch).map(|(_, x)| *x)
}

fn asset_name(rel: &Release, tag: &str, arch: &str) -> String {
    rel.asset.replace("{tag}", tag).replace("{ver}", tag.trim_start_matches('v')).replace("{arch}", arch)
}

/// What `install_release` takes from the GitHub API's latest-release answer.
#[derive(Debug, PartialEq, Eq)]
struct ReleasePick {
    tag: String,
    asset: String,
    asset_url: String,
    sums_url: String,
}

/// Picks this machine's asset and the checksum file from a `releases/latest` answer. Both URLs must be
/// downloads of the catalog's own repo (`<endpoint>/download/...`), whatever the JSON says.
fn pick_release(rel: &Release, api_json: &str, rust_arch: &str) -> Result<ReleasePick, String> {
    let v: serde_json::Value = serde_json::from_str(api_json).map_err(|e| format!("bad release JSON: {}", e))?;
    let tag = v["tag_name"].as_str().ok_or("release JSON has no tag_name")?;
    if tag.is_empty() || tag.len() > 64 || !tag.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
        return Err(format!("unexpected release tag {:?}", tag));
    }
    let arch = arch_for(rel, rust_arch).ok_or_else(|| format!("no release asset for arch {}", rust_arch))?;
    let want = asset_name(rel, tag, arch);
    let prefix = format!("{}/download/", endpoints::get(rel.endpoint).ok_or("unknown endpoint")?.url);
    let url_of = |name: &str| -> Result<String, String> {
        let assets = v["assets"].as_array().ok_or("release JSON has no assets")?;
        let a = assets.iter().find(|a| a["name"].as_str() == Some(name)).ok_or_else(|| format!("release {} has no asset {}", tag, name))?;
        let url = a["browser_download_url"].as_str().ok_or("asset has no download URL")?;
        if !url.starts_with(&prefix) || url.contains("..") {
            return Err(format!("refusing asset URL outside {}: {}", prefix, url));
        }
        Ok(url.to_string())
    };
    Ok(ReleasePick { tag: tag.to_string(), asset_url: url_of(&want)?, sums_url: url_of(rel.sums)?, asset: want })
}

/// The sha256 a checksum file lists for `asset` (`<hex>  <name>` or `<hex> *<name>`).
fn expected_sum(sums: &str, asset: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        let (hex, name) = (it.next()?, it.next()?);
        (name.trim_start_matches('*') == asset && hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())).then(|| hex.to_ascii_lowercase())
    })
}

fn sha256_file(p: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(p)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

/// `curl` argv for one HTTPS GET; redirects stay on HTTPS. `dest = None` writes to stdout.
fn curl_argv(curl: &str, url: &str, dest: Option<&Path>) -> Vec<String> {
    let mut v: Vec<String> = [curl, "-sSfL", "--proto", "=https", "--proto-redir", "=https", "--max-time", "300"].iter().map(|s| s.to_string()).collect();
    if let Some(d) = dest {
        v.push("-o".into());
        v.push(d.display().to_string());
    }
    v.push(url.to_string());
    v
}

fn run_ok(argv: &[String], timeout: u64, label: &str, out: &Out, who: Option<&AsUser>) -> Result<String, String> {
    let r = run_as(argv, timeout, label, out, who);
    match r.status {
        exec::ExecStatus::Done if r.code == Some(0) => Ok(r.out),
        exec::ExecStatus::Done => Err(format!("{} exited {:?}: {}", label, r.code, r.err.trim())),
        exec::ExecStatus::Timeout => Err(format!("{} timed out", label)),
        exec::ExecStatus::Cancelled => Err(format!("{} cancelled", label)),
        exec::ExecStatus::SpawnFail(e) => Err(format!("{} could not start: {}", label, e)),
    }
}

/// A regular file (not a symlink) named `name` under `dir`, at most `depth` levels down.
fn find_regular_file(dir: &Path, name: &str, depth: u8) -> Option<PathBuf> {
    let rd = std::fs::read_dir(dir).ok()?;
    let mut sub = vec![];
    for e in rd.flatten() {
        let p = e.path();
        let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
        if md.is_file() && p.file_name().map(|n| n == name).unwrap_or(false) {
            return Some(p);
        }
        if md.is_dir() {
            sub.push(p);
        }
    }
    if depth == 0 {
        return None;
    }
    sub.into_iter().find_map(|d| find_regular_file(&d, name, depth - 1))
}

/// Copies `src` to `~/.local/bin/<bin>` (temp name, then rename) and marks it 0755. With `who`, that is
/// the user's `~/.local/bin`, and the binary and every directory created on the way belong to the user.
fn place_binary(src: &Path, bin: &str, who: Option<&AsUser>) -> Result<PathBuf, String> {
    let dir = who.map(|u| u.home.join(".local/bin")).unwrap_or_else(local_bin_dir);
    create_dirs(&dir, who).map_err(|e| format!("mkdir {}: {}", dir.display(), e))?;
    let dest = dir.join(bin);
    let tmp = dir.join(format!(".{}.beskar-new", bin));
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(src, &tmp).map_err(|e| format!("copy to {}: {}", tmp.display(), e))?;
    #[cfg(unix)]
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).map_err(|e| format!("chmod {}: {}", tmp.display(), e))?;
    give_to(&tmp, who).map_err(|e| format!("chown {}: {}", tmp.display(), e))?;
    std::fs::rename(&tmp, &dest).map_err(|e| format!("rename to {}: {}", dest.display(), e))?;
    Ok(dest)
}

/// Release-binary route: latest release from the GitHub API, this machine's asset and checksum file from
/// the catalog's own repo only, sha256 checked, unpacked with `tar` (GNU tar refuses `..` members); only
/// the named regular file is installed.
fn install_release(rel: &Release, out: &Out, who: Option<&AsUser>) -> Result<PathBuf, String> {
    let curl = locate_bin("curl").ok_or("curl is missing")?.display().to_string();
    let tar = locate_bin("tar").ok_or("tar is missing")?.display().to_string();
    install_release_with(rel, out, who, &curl, &tar, std::env::consts::ARCH, false)
}

/// The newest release of a tool installed from one, when it isn't the one that's here.
pub fn update_release(d: &ToolDef, out: &Out) -> Result<(), String> {
    let rel = release_for(d.name).ok_or("no release route")?;
    let who = install_user()?;
    let curl = locate_bin("curl").ok_or("curl is missing")?.display().to_string();
    let tar = locate_bin("tar").ok_or("tar is missing")?.display().to_string();
    let r = install_release_with(rel, out, who.as_ref(), &curl, &tar, std::env::consts::ARCH, true);
    forget();
    r.map(|_| ())
}

/// Where the installed release's tag is kept.
fn release_note(bin: &str, who: Option<&AsUser>) -> PathBuf {
    who.map(|u| u.home.join(".local/share/beskar")).unwrap_or_else(data_dir).join("releases").join(bin)
}

/// [`install_release`] with the programs given. With `who`, curl and tar run as the user in a temp dir
/// the user owns (removed afterwards); only the checksum is computed by beskar itself. With `if_newer`
/// it stops at the lookup when that release is already here.
fn install_release_with(rel: &Release, out: &Out, who: Option<&AsUser>, curl: &str, tar: &str, rust_arch: &str, if_newer: bool) -> Result<PathBuf, String> {
    let repo = repo_path(rel.endpoint).ok_or("release endpoint is not a GitHub releases URL")?;
    let api = format!("{}/repos/{}/releases/latest", endpoints::get("github-api").ok_or("no github-api endpoint")?.url, repo);
    let mut argv = curl_argv(curl, &api, None);
    argv.insert(1, "Accept: application/vnd.github+json".into());
    argv.insert(1, "-H".into());
    let json = run_ok(&argv, 90, "release lookup", out, who)?;
    let pick = pick_release(rel, &json, rust_arch)?;
    let note = release_note(rel.bin, who);
    let here = who.map(|u| u.home.join(".local/bin")).unwrap_or_else(local_bin_dir).join(rel.bin);
    if if_newer && here.is_file() && std::fs::read_to_string(&note).is_ok_and(|t| t == pick.tag) {
        return Ok(here);
    }
    let tmp = tempfile::Builder::new().prefix("beskar-release-").tempdir().map_err(|e| format!("temp dir: {}", e))?;
    give_to(tmp.path(), who).map_err(|e| format!("chown {}: {}", tmp.path().display(), e))?;
    let asset = tmp.path().join(&pick.asset);
    let sums = tmp.path().join("sums");
    run_ok(&curl_argv(curl, &pick.asset_url, Some(&asset)), 600, "release download", out, who)?;
    run_ok(&curl_argv(curl, &pick.sums_url, Some(&sums)), 120, "checksum download", out, who)?;
    let want = expected_sum(&std::fs::read_to_string(&sums).map_err(|e| e.to_string())?, &pick.asset).ok_or_else(|| format!("{} lists no sha256 for {}", rel.sums, pick.asset))?;
    let got = sha256_file(&asset).map_err(|e| e.to_string())?;
    if got != want {
        return Err(format!("sha256 mismatch for {}: expected {}, got {}", pick.asset, want, got));
    }
    let x = tmp.path().join("x");
    create_dirs(&x, who).map_err(|e| e.to_string())?;
    let untar: Vec<String> = [tar, "-xzf", &asset.display().to_string(), "-C", &x.display().to_string(), "--no-same-owner", "--no-same-permissions"].iter().map(|s| s.to_string()).collect();
    run_ok(&untar, 120, "unpack release", out, who)?;
    let built = find_regular_file(&x, rel.bin, 3).ok_or_else(|| format!("{} has no regular file named {}", pick.asset, rel.bin))?;
    let placed = place_binary(&built, rel.bin, who)?;
    if let Some(dir) = note.parent() {
        // without the note the next update only downloads it again
        let _ = create_dirs(dir, who).and_then(|()| std::fs::write(&note, &pick.tag)).and_then(|()| give_to(&note, who));
    }
    Ok(placed)
}

/// The argv steps of a source build: clone (or fast-forward an existing clone), then `make`.
fn source_steps(git: &str, make: &str, repo_url: &str, dir: &Path, cloned: bool) -> Vec<Vec<String>> {
    let d = dir.display().to_string();
    let fetch: Vec<&str> = if cloned { vec![git, "-C", &d, "pull", "--ff-only"] } else { vec![git, "clone", "--depth", "1", repo_url, &d] };
    vec![fetch.into_iter().map(String::from).collect(), vec![make.to_string(), "-C".into(), d.clone()]]
}

/// Source-build route (graftcp): argv-only clone + make, then the built binary is installed. With `who`,
/// git and make run as the user in `~/.local/share/beskar/src/<tool>`.
fn install_source(tool: &str, src: &SourceBuild, out: &Out, who: Option<&AsUser>) -> Result<PathBuf, String> {
    let git = locate_bin("git").ok_or("git is missing")?.display().to_string();
    let make = locate_bin("make").ok_or("make is missing")?.display().to_string();
    let repo_url = endpoints::get(src.endpoint).map(|e| e.url).ok_or("no source endpoint for this tool")?;
    let dir = who.map(|u| u.home.join(".local/share/beskar/src").join(tool)).unwrap_or_else(|| git_src_dir(tool));
    install_source_with(src, out, who, &git, &make, repo_url, &dir)
}

fn install_source_with(src: &SourceBuild, out: &Out, who: Option<&AsUser>, git: &str, make: &str, repo_url: &str, dir: &Path) -> Result<PathBuf, String> {
    let mut cloned = dir.join(".git").is_dir();
    // A clone left by an earlier root run is not the user's: their git refuses it (safe.directory) and
    // cannot write it. Start over.
    if cloned && !owned_by(dir, who) {
        cloned = false;
    }
    if !cloned && dir.exists() {
        std::fs::remove_dir_all(dir).map_err(|e| format!("clean {}: {}", dir.display(), e))?;
    }
    if let Some(parent) = dir.parent() {
        create_dirs(parent, who).map_err(|e| e.to_string())?;
        if !owned_by(parent, who) {
            // the clone goes here, written by the user: hand over this one directory
            give_to(parent, who).map_err(|e| format!("chown {}: {}", parent.display(), e))?;
        }
    }
    for (i, step) in source_steps(git, make, repo_url, dir, cloned).iter().enumerate() {
        run_ok(step, 1800, if i == 0 { "source fetch" } else { "source build" }, out, who)?;
    }
    let built = dir.join(src.built);
    match std::fs::symlink_metadata(&built) {
        Ok(md) if md.is_file() => place_binary(&built, src.bin, who),
        _ => Err(format!("build produced no regular file at {}", built.display())),
    }
}

#[cfg(test)]
mod catalog_tests {
    use super::*;
    use std::collections::HashSet;

    /// The catalog rows, one per tool (snmpwalk / snmpbulkwalk are one row, two entries).
    const SECTION_3_8: &[&str] = &[
        "rustscan", "naabu", "nmap", "nerva", "searchsploit", "vulnx", "httpx", "tlsx", "testssl.sh", "gowitness", "katana", "feroxbuster", "ffuf", "nuclei", "wpscan", "shortscan", "git-dumper", "dnsx", "subfinder", "curl", "dig", "whois", "netexec",
        "smbclient", "enum4linux-ng", "ldapsearch", "ssh-audit", "snmpwalk", "snmpbulkwalk", "rsync", "wget", "redis-cli", "trufflehog", "exiftool", "graftcp", "seclists", "pdtm",
    ];

    /// Tools removed from the catalog, plus every wbird backend binary.
    const REMOVED: &[&str] = &[
        "gobuster", "hydra", "assetfinder", "whatweb", "nikto", "sslscan", "bloodhound-python", "bloodhound.py", "rusthound", "rusthound-ce", "onesixtyone", "hashcat", "impacket", "secretsdump.py", "ligolo-ng-agent", "ligolo-ng-proxy", "agent", "proxy", "evilginx2", "evilginx",
        "scarecrow", "ScareCrow", "phishery", "setoolkit", "set", "metasploit", "msfconsole", "metasploit-framework", "evilclippy", "EvilClippy.exe", "shellforge",
    ];

    fn all_names() -> impl Iterator<Item = &'static str> {
        CATALOG.iter().map(|d| d.name)
    }

    #[test]
    fn catalog_is_exactly_the_list() {
        let got: Vec<&str> = CATALOG.iter().map(|d| d.name).collect();
        assert_eq!(got, SECTION_3_8);
        assert!(def_for("onesixtyone").is_none(), "onesixtyone is not in the catalog");
    }

    #[test]
    fn removed_tools_are_gone_from_the_v1_catalog() {
        for r in REMOVED {
            assert!(def_for(r).is_none(), "`{r}` must not resolve in the v1 catalog");
            for d in CATALOG {
                assert_ne!(d.apt, *r, "{} installs removed package {r}", d.name);
                assert!(!d.bins.contains(r), "{} exposes removed binary {r}", d.name);
            }
        }
        for d in CATALOG {
            assert!(d.git.is_empty() && d.git_build.is_empty() && d.git_bin.is_empty(), "{}: the sh -c git route is gone", d.name);
        }
    }

    #[test]
    fn names_and_bins_are_unique_and_resolve_to_their_own_entry() {
        let mut seen = HashSet::new();
        for d in CATALOG {
            assert!(seen.insert(d.name), "duplicate name {}", d.name);
            for b in d.bins {
                assert!(*b == d.name || seen.insert(b), "binary {b} claimed twice");
                assert_eq!(def_for(b).map(|x| x.name), Some(d.name));
            }
        }
    }

    #[test]
    fn the_retired_engines_tools_are_gone() {
        for t in ["showmount", "assetfinder", "bloodhound-python", "rusthound"] {
            assert!(def_for(t).is_none(), "{} only served the retired engine", t);
        }
    }

    #[test]
    fn raw_socket_is_only_nmap_and_naabu_with_their_own_messages() {
        let raw: Vec<&str> = CATALOG.iter().filter(|d| d.raw_socket).map(|d| d.name).collect();
        assert_eq!(raw, ["naabu", "nmap"]);
        for d in CATALOG {
            assert_eq!(d.raw_socket, !d.elevate_on.is_empty(), "{}: elevate_on exactly for raw-socket tools", d.name);
            for m in d.elevate_on {
                let low = m.to_ascii_lowercase();
                assert!(m.len() >= 20, "{}: {m:?} is too generic", d.name);
                for generic in ["operation not permitted", "permission denied", "requires root", "not permitted", "access denied"] {
                    assert_ne!(low.trim_end_matches('.'), generic, "{}: {m:?} is generic", d.name);
                }
            }
        }
    }

    #[test]
    fn needs_elevation_fires_only_on_a_raw_tools_exact_message() {
        let nmap = def_for("nmap").unwrap();
        let naabu = def_for("naabu").unwrap();
        let wget = def_for("wget").unwrap();
        assert!(nmap.needs_elevation("Starting Nmap\nYou requested a scan type which requires root privileges.\nQUITTING!\n"));
        assert!(nmap.needs_elevation("Couldn't open a raw socket. Error: (1) Operation not permitted\nCouldn't open a raw socket or eth handle.\nQUITTING!"));
        assert!(nmap.needs_elevation("dnet: failed to open device eth0"));
        assert!(naabu.needs_elevation("[FTL] Could not run enumeration: could not setup ip4:tcp: listen ip4:tcp 0.0.0.0: socket: operation not permitted"));
        // An FTP reply on wget's stderr never elevates, nor do generic messages
        for stderr in ["550 Operation not permitted", "Permission denied", "operation not permitted", "this requires root privileges"] {
            assert!(!wget.needs_elevation(stderr), "{stderr}");
            assert!(!nmap.needs_elevation(stderr), "{stderr}");
            assert!(!naabu.needs_elevation(stderr), "{stderr}");
        }
        // a non-raw tool never elevates, even on a raw tool's exact text
        assert!(!wget.needs_elevation("You requested a scan type which requires root privileges."));
    }

    #[test]
    fn dep_fixes_are_valid_allowlist_rows() {
        let name_ok = |s: &str| !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
        for d in CATALOG {
            let mut modules = HashSet::new();
            for (module, package, pm) in d.dep_fixes {
                assert!(name_ok(module), "{}: module {module:?} would fail the validator", d.name);
                assert!(name_ok(package), "{}: package {package:?}", d.name);
                assert!(modules.insert((*module, *pm)), "{}: {module} listed twice", d.name);
                match pm {
                    PkgManager::Apt => assert!(package.starts_with("python3-") || package.starts_with("ruby-"), "{}: {package} is not a module package", d.name),
                    PkgManager::Pipx => assert!(!d.pipx.is_empty(), "{}: a pipx dep fix needs a pipx-installed tool", d.name),
                    PkgManager::Pip | PkgManager::Gem => panic!("{}: v1 uses apt/pipx dep fixes only", d.name),
                }
            }
        }
        assert!(def_for("enum4linux-ng").unwrap().dep_fixes.contains(&("ldap3", "python3-ldap3", PkgManager::Apt)));
    }

    #[test]
    fn set_env_never_touches_loading_paths_proxies_or_home() {
        const SAFE: &[&str] = &["PYTHONIOENCODING", "PYTHONUTF8", "LC_ALL", "LANG", "TERM", "NO_COLOR"];
        for d in CATALOG {
            for (k, v) in d.set_env {
                assert!(SAFE.contains(k), "{}: env {k} is not on the safe list", d.name);
                assert!(!v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')), "{}: {k}={v:?}", d.name);
            }
        }
    }

    /// Kali's ssh-audit (3.3.0) has no `--socks5`; a proxied hunt wraps it in graftcp.
    #[test]
    fn ssh_audit_is_proxied_through_graftcp() {
        assert_eq!(def_for("ssh-audit").unwrap().profile.proxy, profile::ProxyStyle::Graftcp);
    }

    #[test]
    fn llm_flags_carry_no_output_script_config_proxy_or_file_flags() {
        let allowed_tools: Vec<&str> = CATALOG.iter().filter(|d| !d.llm_flags.is_empty()).map(|d| d.name).collect();
        assert_eq!(allowed_tools, ["nmap", "httpx", "tlsx", "ssh-audit"], "only tools that take host and port as separate tokens");
        for d in CATALOG {
            for f in d.llm_flags {
                let low = f.to_ascii_lowercase();
                assert!(f.starts_with('-') && !f.contains(['=', ' ']), "{}: {f:?}", d.name);
                for bad in ["script", "proxy", "socks", "config", "output", "file", "list", "resolv", "header", "datadir", "follow", "path", "template"] {
                    assert!(!low.contains(bad), "{}: {f} is a {bad} flag", d.name);
                }
                assert!(!(low.starts_with("-o") || low.starts_with("--o")) || low == "--open", "{}: {f} is an output flag", d.name);
                // input lists, proxies, headers
                assert!(!["-il", "-l", "-x", "-h"].contains(&low.as_str()), "{}: {f}", d.name);
            }
        }
        // nmap: no raw (root) scans and no scripts for LLM suggestions; they run as SUDO_UID
        let nmap = def_for("nmap").unwrap();
        for f in ["-sS", "-sU", "-O", "-A", "-sC", "--script", "-oN", "-iL"] {
            assert!(!nmap.llm_flags.contains(&f), "{f}");
        }
    }

    #[test]
    fn every_network_tool_has_a_profile_and_every_fragment_is_well_formed() {
        use profile::ProxyStyle;
        const NO_TARGET_TRAFFIC: &[&str] = &["searchsploit", "trufflehog", "exiftool", "graftcp", "seclists", "pdtm", "whois"];
        const UDP: &[&str] = &["dig", "snmpwalk", "snmpbulkwalk"];
        for d in CATALOG {
            let p = d.profile;
            // rustscan can't use one, and naabu's sweep takes over (`tcp-sweep-fallback`)
            if NO_TARGET_TRAFFIC.contains(&d.name) || UDP.contains(&d.name) || d.name == "rustscan" {
                assert_eq!(p.proxy, ProxyStyle::Unsupported, "{}", d.name);
            } else {
                assert_ne!(p.proxy, ProxyStyle::Unsupported, "{}: a TCP tool needs a proxy style", d.name);
            }
            match p.proxy {
                ProxyStyle::Flag { flag, scheme } => {
                    assert!(flag.starts_with('-'), "{}", d.name);
                    assert!(scheme.is_empty() || scheme.ends_with("://") || scheme == "socks5:", "{}: scheme {scheme:?}", d.name);
                }
                ProxyStyle::HttpOnly { flag } => assert!(flag.starts_with('-'), "{}", d.name),
                ProxyStyle::Graftcp | ProxyStyle::Unsupported => {}
            }
            for f in [p.loud, p.stealth] {
                for frag in [f.rate, f.timing, f.jitter, f.ua] {
                    if let Some(first) = frag.first() {
                        assert!(first.starts_with('-'), "{}: a fragment starts with a flag: {frag:?}", d.name);
                    }
                    for el in frag {
                        assert!(!el.is_empty() && el.trim() == *el, "{}: element {el:?}", d.name);
                    }
                }
            }
            // loud HTTP traffic carries the attribution marker; stealth never does
            if !p.loud.ua.is_empty() {
                assert!(p.loud.ua.iter().any(|e| e.contains(profile::MARKER)), "{}", d.name);
            }
            assert!(!p.stealth.ua.iter().any(|e| e.contains(profile::MARKER)), "{}: stealth must not carry the marker", d.name);
        }
    }

    /// `sudo ./install.sh` once ran beskar as the user with root's SUDO_* still set: it looked in /root and
    /// wrote there.
    #[test]
    fn without_root_the_sudo_variables_mean_nothing() {
        if crate::sys::is_root() {
            return;
        }
        let h = std::ffi::OsStr::new("/home/k");
        for uid in ["0", "1000"] {
            assert_eq!(with_test_env(&[("HOME", Some(h)), ("SUDO_UID", Some(uid.as_ref()))], home), Path::new("/home/k"));
        }
    }

    #[test]
    fn routes_match_the_fields() {
        let order = |n: &str| routes(def_for(n).unwrap());
        assert_eq!(order("naabu"), [Route::Apt, Route::Pdtm]);
        assert_eq!(order("nerva"), [Route::Release, Route::Go]);
        assert_eq!(order("vulnx"), [Route::Go, Route::Pdtm]);
        assert_eq!(order("httpx"), [Route::Pdtm, Route::Go]);
        assert_eq!(order("katana"), [Route::Pdtm, Route::Go, Route::Apt]);
        assert_eq!(order("gowitness"), [Route::Apt, Route::Go]);
        assert_eq!(order("dnsx"), [Route::Apt, Route::Pdtm]);
        assert_eq!(order("netexec"), [Route::Apt, Route::Pipx]);
        assert_eq!(order("ssh-audit"), [Route::Pipx]);
        assert_eq!(order("graftcp"), [Route::Release, Route::Source]);
        assert_eq!(order("searchsploit"), [Route::Apt]);
        assert_eq!(def_for("searchsploit").unwrap().apt, "exploitdb");
        assert_eq!(def_for("dig").unwrap().apt, "bind9-dnsutils");
        assert_eq!(def_for("ldapsearch").unwrap().apt, "ldap-utils");
        assert_eq!(def_for("exiftool").unwrap().apt, "libimage-exiftool-perl");
        assert_eq!(def_for("vulnx").unwrap().go, "github.com/projectdiscovery/vulnx/v2/cmd/vulnx@latest");
        for d in CATALOG {
            let r = ROUTES.iter().find(|(n, _)| *n == d.name).unwrap_or_else(|| panic!("{} has no ROUTES row", d.name)).1;
            assert!(!r.is_empty(), "{}", d.name);
            // every route has its data, and no field is set without a route that uses it
            assert_eq!(r.contains(&Route::Apt), !d.apt.is_empty(), "{}: apt", d.name);
            assert_eq!(r.contains(&Route::Go), !d.go.is_empty(), "{}: go", d.name);
            assert_eq!(r.contains(&Route::Pipx), !d.pipx.is_empty(), "{}: pipx", d.name);
            assert_eq!(r.contains(&Route::Cargo), !d.cargo.is_empty(), "{}: cargo", d.name);
            assert_eq!(r.contains(&Route::Release), release_for(d.name).is_some(), "{}: release", d.name);
            assert_eq!(r.contains(&Route::Source), source_for(d.name).is_some(), "{}: source", d.name);
        }
        assert_eq!(ROUTES.len(), CATALOG.len());
    }

    /// Every helper program present: the full plan for each tool.
    fn full_plan(name: &str) -> Vec<Method> {
        let d = def_for(name).unwrap();
        plan(d, &|b: &str| Some(PathBuf::from(format!("/fake/bin/{b}"))), true)
    }

    #[test]
    fn no_install_method_uses_a_shell() {
        for n in all_names() {
            let d = def_for(n).unwrap();
            let ms = full_plan(n);
            assert_eq!(ms.iter().map(|m| m.route).collect::<Vec<_>>(), routes(d), "{n}: one method per route, in order");
            for m in ms {
                if let Some(first) = m.argv.first() {
                    let prog = first.rsplit('/').next().unwrap();
                    assert!(!["sh", "bash", "dash", "zsh"].contains(&prog), "{n}: {} runs a shell", m.label);
                    assert!(first.starts_with("/fake/bin/") || first == "sudo" || first.ends_with("apt-get") || prog == "apt-get", "{n}: argv[0] must be a resolved path: {first}");
                }
                assert!(!m.argv.iter().any(|a| a == "-c"), "{n}: {}", m.label);
                assert_eq!(m.argv.is_empty(), matches!(m.route, Route::Release | Route::Source), "{n}: {}", m.label);
            }
        }
    }

    /// Parrot's naabu 2.7.0: the newest one, without `-duc`.
    #[cfg(unix)]
    #[test]
    fn a_build_that_lacks_our_options_counts_as_missing() {
        let _g = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let naabu = def_for("naabu").unwrap();
        let help = |leave_out: &str| {
            let lanes = crate::lane::loader::load_str(crate::lane::loader::BUILTIN).unwrap();
            let mut o: Vec<String> = lanes.lanes.iter().filter(|l| l.tool == "naabu").flat_map(|l| l.cmd.iter().cloned()).filter_map(|t| if let crate::lane::model::Token::Lit(s) = t { Some(s) } else { None }).collect();
            let p = profile::NAABU;
            o.extend([p.loud.rate, p.stealth.rate, &["-proxy", "-top-ports"]].concat().iter().filter(|x| x.starts_with('-')).map(|x| x.to_string()));
            o.retain(|x| x != leave_out);
            format!("#!/bin/sh\n/bin/cat <<'E'\n{}\nE\n", o.iter().map(|x| format!("   {x}, -x  what it does")).collect::<Vec<_>>().join("\n"))
        };
        let home = tempfile::tempdir().unwrap();
        let (distro, own) = (home.path().join("usr"), home.path().join(".pdtm/go/bin"));
        let put = |dir: &Path, text: &str| {
            std::fs::create_dir_all(dir).unwrap();
            let p = dir.join("naabu");
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let old = put(&distro, &help("-duc"));
        with_test_env(&[("HOME", Some(home.path().as_os_str())), ("PATH", Some(distro.as_os_str())), ("SUDO_UID", None)], || {
            forget();
            assert_ne!(find("naabu"), Some(old.clone()));
            assert_eq!(fit::unknown(naabu, &old), ["-duc"]);
            let new = put(&own, &help(""));
            forget();
            assert_eq!(find("naabu"), Some(new), "our own build wins over the distro's, wherever PATH looks first");
            assert_eq!(misfit("naabu"), None);
        });
        forget();
    }

    #[test]
    fn plan_respects_what_is_on_the_box() {
        let none = |_: &str| -> Option<PathBuf> { None };
        assert!(plan(def_for("httpx").unwrap(), &none, false).is_empty());
        let only_go = |b: &str| (b == "go").then(|| PathBuf::from("/usr/local/go/bin/go"));
        let ms = plan(def_for("httpx").unwrap(), &only_go, false);
        assert_eq!(ms.len(), 1);
        assert_eq!(ms[0].argv, ["/usr/local/go/bin/go", "install", "github.com/projectdiscovery/httpx/cmd/httpx@latest"]);
        let pdtm = full_plan("httpx").remove(0);
        assert_eq!(pdtm.argv, ["/fake/bin/pdtm", "-install", "httpx", "-disable-update-check", "-no-color"]);
        // apt as non-root goes through sudo -n
        let apt_user = |b: &str| matches!(b, "apt-get" | "sudo").then(|| PathBuf::from(format!("/usr/bin/{b}")));
        let ms = plan(def_for("nmap").unwrap(), &apt_user, false);
        assert_eq!(ms[0].argv, ["sudo", "-n", "apt-get", "install", "-y", "-qq", "nmap"]);
        // a source build needs every build tool
        let no_gcc = |b: &str| (b != "gcc").then(|| PathBuf::from(format!("/usr/bin/{b}")));
        assert_eq!(plan(def_for("graftcp").unwrap(), &no_gcc, true).iter().map(|m| m.route).collect::<Vec<_>>(), [Route::Release]);
    }

    #[test]
    fn on_demand_matches_the_notes() {
        for n in ON_DEMAND {
            assert!(def_for(n).is_some(), "{n}");
        }
        assert!(on_demand("wpscan") && !on_demand("nmap"));
    }

    const NERVA_JSON: &str = r#"{"tag_name":"v1.94.2","assets":[
        {"name":"checksums.txt","browser_download_url":"https://github.com/praetorian-inc/nerva/releases/download/v1.94.2/checksums.txt"},
        {"name":"nerva_1.94.2_linux_amd64.tar.gz","browser_download_url":"https://github.com/praetorian-inc/nerva/releases/download/v1.94.2/nerva_1.94.2_linux_amd64.tar.gz"},
        {"name":"nerva_1.94.2_linux_arm64.tar.gz","browser_download_url":"https://github.com/praetorian-inc/nerva/releases/download/v1.94.2/nerva_1.94.2_linux_arm64.tar.gz"}]}"#;

    #[test]
    fn release_pick_selects_this_arch_from_the_catalogs_own_repo() {
        let nerva = release_for("nerva").unwrap();
        let p = pick_release(nerva, NERVA_JSON, "x86_64").unwrap();
        assert_eq!(p.asset, "nerva_1.94.2_linux_amd64.tar.gz");
        assert!(p.asset_url.ends_with("/v1.94.2/nerva_1.94.2_linux_amd64.tar.gz"));
        assert!(p.sums_url.ends_with("/checksums.txt"));
        assert_eq!(pick_release(nerva, NERVA_JSON, "aarch64").unwrap().asset, "nerva_1.94.2_linux_arm64.tar.gz");
        assert!(pick_release(nerva, NERVA_JSON, "riscv64").is_err());

        let graftcp = release_for("graftcp").unwrap();
        assert_eq!(asset_name(graftcp, "v0.12.0", "amd64"), "graftcp_v0.12.0_linux-amd64.tar.gz");
        assert_eq!(repo_path(graftcp.endpoint), Some("hmgle/graftcp"));
        assert_eq!(repo_path(nerva.endpoint), Some("praetorian-inc/nerva"));
        for (_, r) in RELEASES {
            assert!(r.asset.ends_with(".tar.gz"), "install_release unpacks .tar.gz only");
        }
    }

    #[test]
    fn release_pick_refuses_foreign_urls_and_odd_tags() {
        let nerva = release_for("nerva").unwrap();
        let evil = NERVA_JSON.replace("https://github.com/praetorian-inc/nerva/releases/download/v1.94.2/nerva_1.94.2_linux_amd64", "https://evil.example/nerva_1.94.2_linux_amd64");
        assert!(pick_release(nerva, &evil, "x86_64").unwrap_err().contains("refusing"));
        let sibling = NERVA_JSON.replace("praetorian-inc/nerva/releases/download/v1.94.2/checksums", "praetorian-inc/other/releases/download/v1/checksums");
        assert!(pick_release(nerva, &sibling, "x86_64").is_err());
        let traversal = NERVA_JSON.replace("download/v1.94.2/checksums.txt", "download/../../x/checksums.txt");
        assert!(pick_release(nerva, &traversal, "x86_64").is_err());
        let tag = NERVA_JSON.replace("\"v1.94.2\"", "\"v1;rm -rf\"");
        assert!(pick_release(nerva, &tag, "x86_64").is_err());
        assert!(pick_release(nerva, "not json", "x86_64").is_err());
    }

    #[test]
    fn checksums_are_parsed_and_verified() {
        let sums = "0000000000000000000000000000000000000000000000000000000000000000  other.tar.gz\n\
                    E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855 *nerva_1.94.2_linux_amd64.tar.gz\n";
        assert_eq!(expected_sum(sums, "nerva_1.94.2_linux_amd64.tar.gz").as_deref(), Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        assert_eq!(expected_sum(sums, "missing.tar.gz"), None);
        assert_eq!(expected_sum("abc  nerva.tar.gz", "nerva.tar.gz"), None, "not a sha256");
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("empty");
        std::fs::write(&f, b"").unwrap();
        assert_eq!(sha256_file(&f).unwrap(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn download_and_build_steps_are_plain_argv() {
        let a = curl_argv("/usr/bin/curl", "https://example.invalid/x", Some(Path::new("/tmp/x")));
        assert_eq!(a, ["/usr/bin/curl", "-sSfL", "--proto", "=https", "--proto-redir", "=https", "--max-time", "300", "-o", "/tmp/x", "https://example.invalid/x"]);
        let dir = Path::new("/home/u/.local/share/beskar/src/graftcp");
        let fresh = source_steps("/usr/bin/git", "/usr/bin/make", "https://github.com/hmgle/graftcp", dir, false);
        assert_eq!(fresh[0], ["/usr/bin/git", "clone", "--depth", "1", "https://github.com/hmgle/graftcp", &dir.display().to_string()]);
        assert_eq!(fresh[1], ["/usr/bin/make", "-C", &dir.display().to_string()]);
        let again = source_steps("/usr/bin/git", "/usr/bin/make", "https://github.com/hmgle/graftcp", dir, true);
        assert_eq!(again[0], ["/usr/bin/git", "-C", &dir.display().to_string(), "pull", "--ff-only"]);
        assert_eq!(source_for("graftcp").unwrap().built, "local/graftcp");
    }

    #[test]
    fn only_a_regular_file_is_taken_from_an_unpacked_release() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("pkg/bin")).unwrap();
        std::fs::write(dir.path().join("pkg/bin/nerva"), b"\x7fELF").unwrap();
        assert_eq!(find_regular_file(dir.path(), "nerva", 3), Some(dir.path().join("pkg/bin/nerva")));
        assert_eq!(find_regular_file(dir.path(), "nerva", 0), None, "depth-limited");
        assert_eq!(find_regular_file(dir.path(), "graftcp", 3), None);
        #[cfg(unix)]
        {
            let d2 = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink("/etc/passwd", d2.path().join("graftcp")).unwrap();
            assert_eq!(find_regular_file(d2.path(), "graftcp", 3), None, "a symlink is never installed");
        }
    }

    #[test]
    fn data_entries_resolve_to_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().display().to_string();
        assert_eq!(first_dir(&["/nonexistent/seclists", &p]), Some(dir.path().to_path_buf()));
        assert!(DATA_DIRS.iter().any(|(n, _)| *n == "seclists"));
        for d in CATALOG.iter().filter(|d| d.bins.is_empty()) {
            assert!(DATA_DIRS.iter().any(|(n, _)| *n == d.name), "{} has no bins and no data dirs", d.name);
        }
    }
}

// Unix-only: it chmods a fake binary executable to test PATH precedence, which needs Unix permission
// bits.
#[cfg(all(test, unix))]
mod rustup_precedence_tests {
    // These tests override HOME/PATH for their own thread only (`with_test_env`). They still take
    // ENV_TEST_LOCK because they reset the process-wide lookup cache.
    use super::{locate_bin, plan, ToolDef, BASE, ENV_TEST_LOCK};
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    fn make_fake_exe(path: &std::path::Path, body: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut f = fs::File::create(path).unwrap();
        f.write_all(body).unwrap();
        let mut perm = f.metadata().unwrap().permissions();
        perm.set_mode(0o755);
        fs::set_permissions(path, perm).unwrap();
    }

    fn with_env<T>(home: &std::path::Path, path: &std::path::Path, f: impl FnOnce() -> T) -> T {
        super::forget(); // don't let a cached lookup from another test leak in
        let r = super::with_test_env(
            &[("HOME", Some(home.as_os_str())), ("PATH", Some(path.as_os_str())), ("SUDO_UID", None)],
            f,
        );
        super::forget();
        r
    }

    /// A stale distro `cargo` earlier on PATH must NOT shadow a rustup-managed one in ~/.cargo/bin, even
    /// though plain PATH order would find the stale one first.
    #[test]
    fn rustup_managed_cargo_beats_a_stale_one_earlier_on_path() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("beskar-test-{}", std::process::id()));
        let fake_home = tmp.join("home");
        let fake_path_dir = tmp.join("usr_bin");
        make_fake_exe(&fake_path_dir.join("cargo"), b"#!/bin/sh\necho fake\n");
        make_fake_exe(&fake_home.join(".cargo/bin").join("cargo"), b"#!/bin/sh\necho fake\n");

        // stale cargo is the ONLY thing on PATH
        let found = with_env(&fake_home, &fake_path_dir, || locate_bin("cargo"));
        let _ = fs::remove_dir_all(&tmp);

        assert_eq!(found, Some(fake_home.join(".cargo/bin/cargo")), "must prefer the rustup-managed cargo over a stale one found via PATH");
    }

    /// The install argv must spawn the resolved real path for cargo, not the bare "cargo" string. Otherwise
    /// a stale distro cargo earlier on the child's PATH wins even though `locate_bin()` prefers the rustup
    /// one. A cargo-only entry carries it, since no catalog tool installs through cargo.
    #[test]
    fn methods_for_cargo_uses_the_resolved_real_path_not_the_bare_name() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("beskar-test-methodsfor-{}", std::process::id()));
        let fake_home = tmp.join("home");
        let fake_path_dir = tmp.join("usr_bin");
        make_fake_exe(&fake_path_dir.join("cargo"), b"#!/bin/sh\necho fake\n");
        make_fake_exe(&fake_home.join(".cargo/bin").join("cargo"), b"#!/bin/sh\necho fake\n");

        let cargo_only = ToolDef { name: "cargo-only", bins: &["cargo-only"], cargo: "cargo-only", ..BASE };
        let methods = with_env(&fake_home, &fake_path_dir, || plan(&cargo_only, &locate_bin, false));
        let _ = fs::remove_dir_all(&tmp);

        let cargo_method = methods.iter().find(|m| m.label.starts_with("cargo install")).expect("a cargo-only tool has a cargo install method");
        assert_eq!(
            cargo_method.argv[0],
            fake_home.join(".cargo/bin/cargo").display().to_string(),
            "the install argv must use the resolved rustup-managed cargo path, not the bare \"cargo\" string"
        );
    }

    /// Kali's python3-httpx puts the encode/httpx Python CLI at /usr/bin/httpx. The locator must skip it
    /// and take ProjectDiscovery's binary (here: Kali's httpx-toolkit name).
    #[test]
    fn the_python_httpx_script_is_never_taken_for_projectdiscovery_httpx() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("beskar-test-httpx-{}", std::process::id()));
        let fake_home = tmp.join("home");
        let bin = tmp.join("usr_bin");
        make_fake_exe(&bin.join("httpx"), b"#! /usr/bin/python3\nimport httpx\n");
        make_fake_exe(&bin.join("httpx-toolkit"), b"\x7fELF\x02\x01\x01");

        let found = with_env(&fake_home, &bin, || super::find("httpx"));
        let pd_in_home = with_env(&fake_home, &bin, || {
            make_fake_exe(&fake_home.join(".pdtm/go/bin/httpx"), b"\x7fELF\x02\x01\x01");
            super::find("httpx")
        });
        let _ = fs::remove_dir_all(&tmp);

        assert_eq!(found, Some(bin.join("httpx-toolkit")));
        assert_eq!(pd_in_home, Some(fake_home.join(".pdtm/go/bin/httpx")), "a real httpx in the pdtm dir wins over httpx-toolkit");
    }
}

/// End-to-end check of the release route into a temporary HOME's `~/.local/bin`. Needs network, curl and
/// tar, so it is `#[ignore]`d; run with
/// `cargo test -- --ignored release_route_installs_nerva_into_a_temp_home`.
#[cfg(all(test, unix))]
mod release_e2e_tests {
    use super::*;

    #[test]
    #[ignore]
    fn release_route_installs_nerva_into_a_temp_home() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let out = Out::plain();
        let r = with_test_env(&[("HOME", Some(tmp.path().as_os_str())), ("SUDO_UID", None)], || {
            install_release(release_for("nerva").unwrap(), &out, None)
        });
        let placed = r.expect("the release route should install nerva");
        assert_eq!(placed, tmp.path().join(".local/bin/nerva"));
        assert!(is_exec(&placed) && !is_script(&placed));
    }
}

#[cfg(test)]
mod install_log_tests {
    use super::*;

    /// The install log: an attempt gets appended as one parseable JSON line, and render_log()
    /// produces human-readable output containing the command and outcome.
    #[test]
    fn install_log_round_trips_through_append_and_render() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("beskar-test-log-{}", std::process::id()));
        let (entries, rendered) = with_test_env(&[("HOME", Some(tmp.as_os_str())), ("SUDO_UID", None)], || {
            log_attempt("testtool", "apt-get install testtool", "apt-get install -y testtool", Some(1), "failed", "E: unable to locate package");
            (read_log(), render_log())
        });
        let _ = std::fs::remove_dir_all(&tmp);

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].tool, "testtool");
        assert_eq!(entries[0].outcome, "failed");
        assert_eq!(entries[0].exit_code, Some(1));
        assert!(rendered.contains("testtool"));
        assert!(rendered.contains("apt-get install -y testtool"));
        assert!(rendered.contains("unable to locate package"));
    }
}

/// In a root hunt only apt runs as root.
#[cfg(test)]
mod install_as_user_tests {
    use super::*;

    #[test]
    fn every_non_apt_route_runs_as_the_user_and_apt_stays_root() {
        let all = |b: &str| Some(PathBuf::from(format!("/fake/bin/{b}")));
        let mut routes = std::collections::HashSet::new();
        // no catalog tool installs through cargo; the route itself is still planned
        let cargo_only = ToolDef { name: "cargo-only", bins: &["cargo-only"], cargo: "cargo-only", ..BASE };
        for d in CATALOG.iter().chain([&cargo_only]) {
            for root in [true, false] {
                for m in plan(d, &all, root) {
                    assert_eq!(m.as_user, m.route != Route::Apt, "{} via {} (root={})", d.name, m.label, root);
                    routes.insert(m.route);
                }
            }
        }
        // every route kind was planned at least once
        for r in [Route::Apt, Route::Pdtm, Route::Go, Route::Pipx, Route::Cargo, Route::Release, Route::Source] {
            assert!(routes.contains(&r), "{:?} never planned", r);
        }
        assert!(!apt_method("nmap", &all, true).unwrap().as_user);
        assert!(!route_as_user(Route::Apt) && route_as_user(Route::Release) && route_as_user(Route::Source));
        assert!(!manager_as_user(PkgManager::Apt) && manager_as_user(PkgManager::Pipx) && manager_as_user(PkgManager::Pip) && manager_as_user(PkgManager::Gem));
    }

    fn inv(home: Option<&str>) -> crate::sys::Invoker {
        crate::sys::Invoker { uid: 1000, gid: 1001, name: Some("kali".into()), home: home.map(PathBuf::from) }
    }

    #[test]
    fn the_install_user_is_the_sudo_invoker_only_when_root() {
        // not root, or root without SUDO_UID: unchanged behaviour
        assert_eq!(as_user_from(false, Ok(Some(inv(Some("/home/kali"))))), Ok(None));
        assert_eq!(as_user_from(true, Ok(None)), Ok(None));
        assert_eq!(as_user_from(true, Ok(Some(inv(Some("/home/kali"))))), Ok(Some(AsUser { uid: 1000, gid: 1001, name: "kali".into(), home: "/home/kali".into() })));
        // a broken environment fails closed instead of running the route as root
        assert!(as_user_from(true, Err("SUDO_UID is not a uid".into())).is_err());
        assert!(as_user_from(true, Ok(Some(inv(None)))).is_err());
        let nameless = crate::sys::Invoker { name: None, ..inv(Some("/home/x")) };
        assert_eq!(as_user_from(true, Ok(Some(nameless))).unwrap().unwrap().name, "1000");
    }

    #[test]
    fn an_empty_command_never_runs() {
        let r = run_as(&[], 5, "x", &Out::quiet(), None);
        assert_eq!(r.code, Some(1));
    }

    #[cfg(unix)]
    #[test]
    fn user_commands_carry_the_users_environment() {
        let u = AsUser { uid: 1000, gid: 1000, name: "kali".into(), home: "/".into() };
        let c = user_command(&["go".into(), "install".into(), "x@latest".into()], &u);
        let envs: HashMap<String, Option<String>> = c.get_envs().map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|v| v.to_string_lossy().into_owned()))).collect();
        assert_eq!(envs["HOME"].as_deref(), Some("/"));
        assert_eq!(envs["USER"].as_deref(), Some("kali"));
        assert_eq!(envs["LOGNAME"].as_deref(), Some("kali"));
        assert!(envs["PATH"].as_deref().unwrap().starts_with("/.local/bin:/go/bin:/.pdtm/go/bin:/.cargo/bin"));
        for k in ["GOPATH", "GOCACHE", "PIPX_HOME", "CARGO_HOME", "RUSTUP_HOME", "XDG_CACHE_HOME"] {
            assert_eq!(envs.get(k), Some(&None), "{} is removed", k);
        }
        assert_eq!(c.get_program(), "go");
        assert_eq!(c.get_current_dir(), Some(Path::new("/")));
    }

    /// Root only: `sudo -n <test binary> tools::install_as_user_tests --nocapture`. Without root (or
    /// without SUDO_UID) each test only reports that it was skipped.
    #[cfg(unix)]
    mod as_root {
        use super::super::*;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        fn invoker() -> Option<AsUser> {
            if !crate::sys::is_root() {
                eprintln!("skipped: needs root (run the test binary with sudo -n)");
                return None;
            }
            match install_user() {
                Ok(Some(u)) => Some(u),
                _ => {
                    eprintln!("skipped: no SUDO_UID");
                    None
                }
            }
        }

        fn quiet() -> Out {
            Out::quiet()
        }

        /// A temp dir standing in for the user's home, owned by the user like a real one.
        fn fake_home(u: &AsUser) -> (tempfile::TempDir, AsUser) {
            let d = tempfile::tempdir().unwrap();
            std::os::unix::fs::lchown(d.path(), Some(u.uid), Some(u.gid)).unwrap();
            let home = d.path().to_path_buf();
            (d, AsUser { home, ..u.clone() })
        }

        /// World-readable dir for shims the user must be able to run.
        fn shim_dir() -> tempfile::TempDir {
            let d = tempfile::tempdir().unwrap();
            std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
            d
        }

        fn shim(dir: &Path, name: &str, body: &str) -> String {
            let p = dir.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{}\n", body)).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p.display().to_string()
        }

        fn owner(p: &Path) -> (u32, u32) {
            let m = std::fs::symlink_metadata(p).unwrap();
            (m.uid(), m.gid())
        }

        /// Every path under `dir` (and `dir` itself) belongs to `u`.
        fn all_owned(dir: &Path, u: &AsUser) {
            assert_eq!(owner(dir), (u.uid, u.gid), "{}", dir.display());
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                if std::fs::symlink_metadata(&p).unwrap().is_dir() {
                    all_owned(&p, u);
                } else {
                    assert_eq!(owner(&p), (u.uid, u.gid), "{} is root-owned", p.display());
                }
            }
        }

        #[test]
        fn install_commands_drop_to_the_invoking_user() {
            let Some(u) = invoker() else { return };
            let (_h, u) = fake_home(&u);
            let bin = shim_dir();
            let probe = shim(bin.path(), "who", r#"echo "$(id -u) $(id -g) [$(id -G)] $HOME $USER $LOGNAME $(pwd -P)""#);
            let r = run_as(std::slice::from_ref(&probe), 30, "who", &quiet(), Some(&u));
            assert_eq!(r.code, Some(0), "{}", r.err);
            let home = u.home.display().to_string();
            assert_eq!(r.out, format!("{} {} [{}] {} {} {} {}\n", u.uid, u.gid, u.gid, home, u.name, u.name, home), "uid/gid dropped, no supplementary groups, the user's HOME");
            // apt (no `who`) stays root
            let r = run_as(&[probe], 30, "who", &quiet(), None);
            assert!(r.out.starts_with("0 0 "), "{}", r.out);
        }

        #[test]
        fn place_binary_output_belongs_to_the_user() {
            let Some(u) = invoker() else { return };
            let (h, u) = fake_home(&u);
            let src = tempfile::tempdir().unwrap();
            let built = src.path().join("tool");
            std::fs::write(&built, b"\x7fELF").unwrap();
            let dest = place_binary(&built, "beskar-t8b-test", Some(&u)).unwrap();
            assert_eq!(dest, h.path().join(".local/bin/beskar-t8b-test"));
            for p in [h.path().join(".local"), h.path().join(".local/bin"), dest.clone()] {
                assert_eq!(owner(&p), (u.uid, u.gid), "{} belongs to the user", p.display());
            }
            assert_eq!(std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777, 0o755);
            all_owned(&h.path().join(".local"), &u);
        }

        #[test]
        fn the_source_route_builds_as_the_user_and_leaves_nothing_root_owned() {
            let Some(u) = invoker() else { return };
            let (h, u) = fake_home(&u);
            // an earlier root run left a root-owned data dir and clone behind
            let data = h.path().join(".local/share/beskar");
            let dir = data.join("src/graftcp");
            std::fs::create_dir_all(dir.join(".git")).unwrap();
            let bin = shim_dir();
            let git = shim(bin.path(), "git", r#"if [ "$1" = clone ]; then mkdir -p "$5/.git" "$5/local" && id -u > "$5/cloned-by"; else id -u > "$2/pulled-by"; fi"#);
            let make = shim(bin.path(), "make", r#"printf '#!/bin/sh\necho built-by-%s\n' "$(id -u)" > "$2/local/graftcp" && chmod 755 "$2/local/graftcp""#);
            let src = source_for("graftcp").unwrap();
            let placed = install_source_with(src, &quiet(), Some(&u), &git, &make, "https://github.com/hmgle/graftcp", &dir).unwrap();
            assert_eq!(placed, h.path().join(".local/bin/graftcp"));
            assert_eq!(std::fs::read_to_string(&placed).unwrap(), format!("#!/bin/sh\necho built-by-{}\n", u.uid), "make ran as the user");
            assert_eq!(std::fs::read_to_string(dir.join("cloned-by")).unwrap().trim(), u.uid.to_string(), "the root-owned clone was replaced by the user's");
            all_owned(&data.join("src"), &u);
            all_owned(&h.path().join(".local/bin"), &u);
            // the next build updates the user's clone, still as the user
            install_source_with(src, &quiet(), Some(&u), &git, &make, "https://github.com/hmgle/graftcp", &dir).unwrap();
            assert_eq!(std::fs::read_to_string(dir.join("pulled-by")).unwrap().trim(), u.uid.to_string());
            all_owned(&data.join("src"), &u);
        }

        #[test]
        fn the_release_route_downloads_and_unpacks_as_the_user() {
            use sha2::{Digest, Sha256};
            let Some(u) = invoker() else { return };
            let (h, u) = fake_home(&u);
            let rel = release_for("nerva").unwrap();
            let asset = "nerva_9.9.9_linux_amd64.tar.gz";
            let prefix = format!("{}/download/v9.9.9/", endpoints::get(rel.endpoint).unwrap().url);
            let json = format!(r#"{{"tag_name":"v9.9.9","assets":[{{"name":"{a}","browser_download_url":"{p}{a}"}},{{"name":"checksums.txt","browser_download_url":"{p}checksums.txt"}}]}}"#, a = asset, p = prefix);
            let bin = shim_dir();
            std::fs::write(bin.path().join("release.json"), json).unwrap();
            let sum = hex::encode(Sha256::digest(b"ASSET\n"));
            let curl = shim(
                bin.path(),
                "curl",
                &format!(
                    r#"out=""; prev=""; for a in "$@"; do [ "$prev" = "-o" ] && out="$a"; prev="$a"; url="$a"; done
case "$url" in
  *.tar.gz) printf 'ASSET\n' > "$out" ;;
  *checksums.txt) printf '%s  %s\n' {sum} {asset} > "$out" ;;
  *) cat {json} ;;
esac"#,
                    sum = sum,
                    asset = asset,
                    json = bin.path().join("release.json").display()
                ),
            );
            let tar = shim(bin.path(), "tar", r#"prev=""; for a in "$@"; do [ "$prev" = "-C" ] && dir="$a"; prev="$a"; done; printf 'unpacked-by-%s\n' "$(id -u)" > "$dir/nerva""#);
            let placed = install_release_with(rel, &quiet(), Some(&u), &curl, &tar, "x86_64", false).unwrap();
            assert_eq!(placed, h.path().join(".local/bin/nerva"));
            assert_eq!(std::fs::read_to_string(&placed).unwrap().trim(), format!("unpacked-by-{}", u.uid), "tar ran as the user");
            all_owned(&h.path().join(".local"), &u);
            // the same release again: nothing to do; a newer one replaces it
            std::fs::write(&placed, "still here").unwrap();
            install_release_with(rel, &quiet(), Some(&u), &curl, &tar, "x86_64", true).unwrap();
            assert_eq!(std::fs::read_to_string(&placed).unwrap(), "still here");
            std::fs::write(h.path().join(".local/share/beskar/releases/nerva"), "v9.9.8").unwrap();
            install_release_with(rel, &quiet(), Some(&u), &curl, &tar, "x86_64", true).unwrap();
            assert!(std::fs::read_to_string(&placed).unwrap().starts_with("unpacked-by-"));
        }
    }
}
