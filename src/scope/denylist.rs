//! The beskar denylist: every host beskar or its installers contact (all of `net::endpoints`), the hosts in
//! `/etc/apt/sources.list*`, the configured LLM, proxy and interactsh hosts, and major platform domains.
//! Names under these are never written to `/etc/hosts`, and are OutOfScope unless explicitly entered.
use super::org::registrable_domain;
use crate::net::endpoints;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::OnceLock;

/// Major platform registrable domains (google.com, microsoft.com, amazonaws.com, ...), plus the
/// registrable domains of beskar's own endpoints. `net::endpoints` is added on top at runtime, so a
/// new endpoint is covered without editing this list.
pub static PLATFORM_DOMAINS: &[&str] = &[
    // beskar's own endpoints and installers
    "github.com",
    "githubusercontent.com",
    "golang.org",
    "go.dev",
    "crates.io",
    "rust-lang.org",
    "rustup.rs",
    "pypi.org",
    "pythonhosted.org",
    "kali.org",
    "debian.org",
    "ubuntu.com",
    "gitlab.com",
    "exploit-db.com",
    "crt.sh",
    "rdap.org",
    "cymru.com",
    "nist.gov",
    "first.org",
    "cisa.gov",
    "projectdiscovery.io",
    "vulners.com",
    "ripe.net",
    "arin.net",
    "apnic.net",
    "lacnic.net",
    "afrinic.net",
    // platforms
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "googlevideo.com",
    "youtube.com",
    "gmail.com",
    "microsoft.com",
    "microsoftonline.com",
    "windows.net",
    "windows.com",
    "windowsupdate.com",
    "azure.com",
    "azure.net",
    "live.com",
    "office.com",
    "office.net",
    "office365.com",
    "bing.com",
    "msftncsi.com",
    "msedge.net",
    "amazonaws.com",
    "amazon.com",
    "awsstatic.com",
    "cloudflare.com",
    "cloudflare.net",
    "cloudflare-dns.com",
    "akamai.net",
    "fastly.com",
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "facebook.com",
    "fbcdn.net",
    "mozilla.org",
    "mozilla.net",
    "firefox.com",
    "digicert.com",
    "letsencrypt.org",
    "lencr.org",
    "sectigo.com",
    "globalsign.com",
    "digitalocean.com",
    "linode.com",
    "oracle.com",
    "docker.com",
    "docker.io",
    "npmjs.org",
    "npmjs.com",
    "openai.com",
    "anthropic.com",
    // what pages and scripts name without having anything to do with it: XML namespaces, library sites
    "w3.org",
    "schema.org",
    "json-schema.org",
    "xmlsoap.org",
    "openxmlformats.org",
    "purl.org",
    "ogp.me",
    "whatwg.org",
    "ietf.org",
    "iana.org",
    "opensource.org",
    "creativecommons.org",
    "jquery.com",
    "jqueryui.com",
    "getbootstrap.com",
    "fontawesome.com",
    "htmx.org",
    "reactjs.org",
    "react.dev",
    "vuejs.org",
    "angularjs.org",
    "angular.io",
    "tailwindcss.com",
    "stackoverflow.com",
];

/// Every `net::endpoints` host and its registrable domain, plus `PLATFORM_DOMAINS`, computed once.
fn static_domains() -> &'static BTreeSet<String> {
    static CELL: OnceLock<BTreeSet<String>> = OnceLock::new();
    CELL.get_or_init(|| {
        let mut s: BTreeSet<String> = PLATFORM_DOMAINS.iter().map(|d| d.to_string()).collect();
        for h in endpoints::hosts() {
            s.insert(h.to_ascii_lowercase());
            s.extend(registrable_domain(h));
        }
        s
    })
}

/// `name` itself and every ancestor with at least two labels (`a.b.c.com` → `a.b.c.com`,
/// `b.c.com`, `c.com`). The PSL's private section makes `x.githubusercontent.com` its own
/// registrable domain, so the denylist is matched on ancestors, not on the registrable domain alone.
fn ancestors(name: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(name);
    std::iter::from_fn(move || {
        let cur = rest?;
        rest = cur.split_once('.').map(|(_, r)| r).filter(|r| r.contains('.'));
        Some(cur)
    })
}

/// Is this domain (or any of its ancestors) on the static denylist (platforms + `net::endpoints`)?
pub fn is_denylisted(registrable_domain: &str) -> bool {
    let d = registrable_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let hit = ancestors(&d).any(|a| static_domains().contains(a));
    hit
}

/// The denylist with the runtime additions: `/etc/apt/sources.list*` hosts and the configured LLM,
/// proxy and interactsh hosts. Stored as registrable domains.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Denylist {
    pub extra: BTreeSet<String>,
}

impl Denylist {
    /// The static list plus whatever this box is configured with: apt sources, `BESKAR_LLM_URL`,
    /// and the `--proxy` / interactsh hosts the caller passes.
    pub fn system(proxy: Option<&str>, interactsh: Option<&str>) -> Denylist {
        let mut d = Denylist::default();
        for host in apt_hosts_in(Path::new("/etc/apt")) {
            d.add_host(&host);
        }
        if let Ok(llm) = std::env::var("BESKAR_LLM_URL") {
            d.add_host(&llm);
        }
        for h in [proxy, interactsh].into_iter().flatten() {
            d.add_host(h);
        }
        d
    }

    /// Add a host or URL (`socks5://10.0.0.1:1080`, `https://llm.example.com/v1`): its registrable
    /// domain joins the list. IP literals are ignored (they are never names).
    pub fn add_host(&mut self, host_or_url: &str) {
        let s = host_or_url.trim();
        let rest = s.split_once("://").map(|(_, r)| r).unwrap_or(s);
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let hostport = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
        if hostport.starts_with('[') {
            return; // an IPv6 literal
        }
        let h = hostport.split(':').next().unwrap_or("");
        if h.parse::<std::net::IpAddr>().is_ok() {
            return;
        }
        if let Some(reg) = registrable_domain(h) {
            self.extra.insert(reg);
        }
    }

    /// Is `name` (any name, not only a registrable domain) denylisted?
    pub fn blocks(&self, name: &str) -> bool {
        let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let hit = is_denylisted(&n) || ancestors(&n).any(|a| self.extra.contains(a));
        hit
    }
}

/// Hosts named by the apt sources under `apt_dir` (`sources.list`, `sources.list.d/*.list` one-line
/// form and `*.sources` deb822 `URIs:` fields).
pub fn apt_hosts_in(apt_dir: &Path) -> Vec<String> {
    let mut texts = Vec::new();
    if let Ok(t) = std::fs::read_to_string(apt_dir.join("sources.list")) {
        texts.push(t);
    }
    if let Ok(rd) = std::fs::read_dir(apt_dir.join("sources.list.d")) {
        let mut paths: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if matches!(p.extension().and_then(|e| e.to_str()), Some("list" | "sources")) {
                if let Ok(t) = std::fs::read_to_string(&p) {
                    texts.push(t);
                }
            }
        }
    }
    let mut hosts = BTreeSet::new();
    for t in texts {
        hosts.extend(apt_hosts(&t));
    }
    hosts.into_iter().collect()
}

/// Hosts in one apt sources text (either format).
pub fn apt_hosts(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let uris: Vec<&str> = if let Some(rest) = line.strip_prefix("URIs:") {
            rest.split_whitespace().collect()
        } else if line.starts_with("deb ") || line.starts_with("deb-src ") {
            line.split_whitespace().filter(|w| w.contains("://")).collect()
        } else {
            Vec::new()
        };
        for u in uris {
            let h = endpoints::host_of(u);
            if !h.is_empty() {
                out.push(h.to_ascii_lowercase());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_endpoint_is_covered() {
        for e in endpoints::ENDPOINTS {
            let host = endpoints::host_of(e.url);
            let reg = registrable_domain(host).unwrap_or_else(|| panic!("{} has no registrable domain", host));
            assert!(is_denylisted(&reg), "endpoint {} ({}) is not on the denylist", e.id, host);
        }
    }

    #[test]
    fn the_rule_3_list_is_covered() {
        for d in [
            "github.com",
            "githubusercontent.com",
            "golang.org",
            "go.dev",
            "crates.io",
            "rust-lang.org",
            "rustup.rs",
            "pypi.org",
            "pythonhosted.org",
            "kali.org",
            "debian.org",
            "ubuntu.com",
            "gitlab.com",
            "exploit-db.com",
            "crt.sh",
            "rdap.org",
            "cymru.com",
            "nist.gov",
            "first.org",
            "cisa.gov",
            "projectdiscovery.io",
            "vulners.com",
            "google.com",
            "googleapis.com",
            "gstatic.com",
            "microsoft.com",
            "windows.net",
            "azure.com",
            "amazonaws.com",
            "cloudflare.com",
            "akamai.net",
            "apple.com",
        ] {
            assert!(is_denylisted(d), "{}", d);
        }
        assert!(!is_denylisted("forge.lab"));
        assert!(!is_denylisted("box.htb"));
        // PSL private suffixes: matched on ancestors, not on the registrable domain alone
        assert!(is_denylisted("objects.githubusercontent.com"));
        assert!(is_denylisted("x.blob.core.windows.net"));
        // provider suffixes are third parties, not beskar's own infrastructure
        assert!(!is_denylisted("d111abcdef8.cloudfront.net"));
        assert!(!is_denylisted("client.github.io"));
    }

    #[test]
    fn apt_sources_both_formats() {
        let one_line = "deb http://http.kali.org/kali kali-rolling main contrib non-free\n# deb http://old.example.org/x y\ndeb [arch=amd64 signed-by=/x.gpg] https://download.docker.com/linux/debian bookworm stable\n";
        assert_eq!(apt_hosts(one_line), vec!["http.kali.org".to_string(), "download.docker.com".to_string()]);
        let deb822 = "Types: deb\nURIs: https://mirror.corp-apt.example/debian http://deb.debian.org/debian\nSuites: bookworm\n";
        assert_eq!(apt_hosts(deb822), vec!["mirror.corp-apt.example".to_string(), "deb.debian.org".to_string()]);
    }

    #[test]
    fn apt_dir_is_read_from_an_injected_path() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("sources.list"), "deb http://mirror.acme-apt.net/kali kali-rolling main\n").unwrap();
        std::fs::create_dir(dir.path().join("sources.list.d")).unwrap();
        std::fs::write(dir.path().join("sources.list.d/x.sources"), "URIs: https://pkgs.vendor-repo.io/apt\n").unwrap();
        std::fs::write(dir.path().join("sources.list.d/ignored.txt"), "deb http://nope.invalid/ x y\n").unwrap();
        assert_eq!(apt_hosts_in(dir.path()), vec!["mirror.acme-apt.net".to_string(), "pkgs.vendor-repo.io".to_string()]);
    }

    #[test]
    fn runtime_hosts_join_by_registrable_domain() {
        let mut d = Denylist::default();
        d.add_host("https://llm.acme-ai.com/v1/chat");
        d.add_host("socks5://user:pa:ss@proxy.my-vps.net:1080");
        d.add_host("http://10.0.0.5:8080");
        assert!(d.blocks("llm.acme-ai.com") && d.blocks("api.acme-ai.com"));
        assert!(d.blocks("proxy.my-vps.net"));
        assert!(d.blocks("gist.github.com"), "the static list is always included");
        assert!(!d.blocks("box.htb"));
        assert_eq!(d.extra.len(), 2, "IP literals are never names");
    }
}
