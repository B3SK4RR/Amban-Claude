//! Every outbound URL beskar itself (or a tool it launches) contacts, apart from the target. The egress
//! report, online probe and `/etc/hosts` denylist read this table and must cover every host here. Not
//! listed: runtime-configured hosts (`BESKAR_LLM_URL`, `--proxy`, interactsh), which the denylist adds when
//! set, and subfinder's own sources.
use std::collections::BTreeSet;

/// Why beskar talks to an endpoint; maps onto the egress classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Purpose {
    /// One TCP connect at hunt start, no data sent.
    OnlineProbe,
    /// `beskar update` and the legacy wbird fetch.
    SelfUpdate,
    /// install.sh, heal, auto-fix and `beskar doctor` package routes.
    Install,
    /// `vuln_meta`: product, version or CPE strings (vulnx).
    VulnMeta,
    /// `target_osint`: target domains or public IPs (crt.sh, RDAP, Team Cymru).
    TargetOsint,
    /// Third-party range feeds, refreshed from `beskar doctor --heal` only.
    Ranges,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub id: &'static str,
    pub url: &'static str,
    pub purpose: Purpose,
    pub why: &'static str,
}

const fn ep(id: &'static str, url: &'static str, purpose: Purpose, why: &'static str) -> Endpoint {
    Endpoint { id, url, purpose, why }
}

use Purpose::*;

pub static ENDPOINTS: &[Endpoint] = &[
    // online probe
    ep("online-probe", "https://github.com:443", OnlineProbe, "TCP 443 reachability check at hunt start; nothing is sent"),
    // self-update
    ep("self-update", "https://github.com/B3SK4RR/amban2.git", SelfUpdate, "beskar update: fast-forward fetch of the recorded remote"),
    // install routes
    ep("rustup", "https://sh.rustup.rs", Install, "install.sh bootstraps Rust when cargo is missing"),
    ep("rust-dist", "https://static.rust-lang.org", Install, "rustup toolchain downloads"),
    ep("crates-index", "https://index.crates.io", Install, "cargo registry index (install.sh / beskar update rebuild)"),
    ep("crates-dl", "https://static.crates.io", Install, "cargo crate downloads"),
    ep("go-proxy", "https://proxy.golang.org", Install, "go install routes (nerva, vulnx, shortscan, pdtm, PD tools)"),
    ep("go-sumdb", "https://sum.golang.org", Install, "go module checksum database"),
    ep("pypi", "https://pypi.org/simple/", Install, "pipx routes (ssh-audit, git-dumper, NetExec deps)"),
    ep("pypi-files", "https://files.pythonhosted.org", Install, "pipx package downloads"),
    ep("kali-apt", "http://http.kali.org/kali", Install, "default Kali mirror; the live apt hosts are read from /etc/apt/sources.list*"),
    ep("github-api", "https://api.github.com", Install, "latest-release lookups (pdtm, release-binary routes)"),
    ep("pd-releases", "https://github.com/projectdiscovery", Install, "pdtm release binaries: naabu, httpx, tlsx, katana, dnsx, subfinder, nuclei, vulnx"),
    ep("nerva-releases", "https://github.com/praetorian-inc/nerva/releases", Install, "nerva release binary"),
    ep("graftcp-releases", "https://github.com/hmgle/graftcp/releases", Install, "graftcp release binary (stealth proxy wrapper)"),
    ep("graftcp-src", "https://github.com/hmgle/graftcp", Install, "graftcp source build (git clone + make) when no release fits"),
    ep("netexec-git", "https://github.com/Pennyw0rth/NetExec", Install, "pipx git route for nxc when apt lags"),
    ep("github-objects", "https://objects.githubusercontent.com", Install, "GitHub release-asset downloads (redirect target)"),
    ep("github-release-assets", "https://release-assets.githubusercontent.com", Install, "GitHub release-asset downloads (redirect target)"),
    ep("nuclei-templates", "https://github.com/projectdiscovery/nuclei-templates", Install, "nuclei -ut template updates"),
    // vuln_meta
    ep("vulnx-api", "https://api.securitycontext.com", VulnMeta, "vulnx CVE lookups by CPE / product+version"),
    // target_osint
    ep("crtsh", "https://crt.sh/", TargetOsint, "subdomain-crtsh: certificate transparency search"),
    ep("rdap-domain", "https://rdap.org/domain/", TargetOsint, "rdap-domain: registrant evidence"),
    ep("rdap-ip", "https://rdap.org/ip/", TargetOsint, "rdap-ip: netblock owner evidence"),
    ep("cymru-whois", "whois://whois.cymru.com:43", TargetOsint, "asn-lookup: Team Cymru IP→ASN whois"),
    // third-party range feeds
    ep("ranges-cloudflare-v4", "https://www.cloudflare.com/ips-v4", Ranges, "Cloudflare IPv4 ranges"),
    ep("ranges-cloudflare-v6", "https://www.cloudflare.com/ips-v6", Ranges, "Cloudflare IPv6 ranges"),
    ep("ranges-aws", "https://ip-ranges.amazonaws.com/ip-ranges.json", Ranges, "AWS ranges incl. CloudFront"),
    ep("ranges-gcp", "https://www.gstatic.com/ipranges/cloud.json", Ranges, "Google Cloud ranges"),
    ep("ranges-oracle", "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json", Ranges, "Oracle Cloud ranges"),
    ep("ranges-digitalocean", "https://digitalocean.com/geo/google.csv", Ranges, "DigitalOcean ranges"),
    ep("ranges-linode", "https://geoip.linode.com/", Ranges, "Linode/Akamai Cloud ranges"),
    ep("ranges-fastly", "https://api.fastly.com/public-ip-list", Ranges, "Fastly ranges"),
    ep("ranges-ripestat", "https://stat.ripe.net/data/announced-prefixes/data.json", Ranges, "announced prefixes by ASN (Akamai, OVH, Hetzner)"),
];

/// The online probe target: host and port.
pub const ONLINE_PROBE: (&str, u16) = ("github.com", 443);

pub fn get(id: &str) -> Option<&'static Endpoint> {
    ENDPOINTS.iter().find(|e| e.id == id)
}

/// The host part of an endpoint URL (no scheme, port, path or query).
pub fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let end = rest.find(['/', ':', '?']).unwrap_or(rest.len());
    &rest[..end]
}

/// Every host beskar contacts. The `/etc/hosts` denylist must cover each of these.
pub fn hosts() -> BTreeSet<&'static str> {
    ENDPOINTS.iter().map(|e| host_of(e.url)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_every_url_has_a_host() {
        let ids: BTreeSet<&str> = ENDPOINTS.iter().map(|e| e.id).collect();
        assert_eq!(ids.len(), ENDPOINTS.len(), "duplicate endpoint id");
        for e in ENDPOINTS {
            let h = host_of(e.url);
            assert!(h.contains('.') && !h.is_empty(), "{} has no host: {}", e.id, e.url);
        }
        assert_eq!(host_of("whois://whois.cymru.com:43"), "whois.cymru.com");
        assert_eq!(host_of("https://github.com:443"), "github.com");
        assert!(hosts().contains(ONLINE_PROBE.0));
    }
}
