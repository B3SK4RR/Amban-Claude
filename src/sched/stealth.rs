//! Stealth pacing: lane tiers (map, read, info, content; content goes last), long lanes never take the
//! last free global slot ([`is_long`]), no logons ([`super::logon`]), one content pass per name, and
//! `{wl:quickhits}` becomes the small [`QUICK_LIST`] with at most [`CONTENT_MAX`] per lane. The full list
//! once held the only slot on a name root for up to 55 minutes while `dns-axfr` waited.
use crate::fact::model::WebRoot;
use crate::lane::model::{ConcurrencyClass, Lane, Once, TargetKind};
use std::time::Duration;

/// The order stealth admits lanes in (lower first).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// DNS, port sweeps, service ID, and lookups that send nothing to a target (vulnx,
    /// searchsploit, loot analysis)
    Map = 0,
    /// web probes and fetches, TLS/certs, anonymous reads (SMB, LDAP, rsync, redis, SNMP, NFS, FTP)
    Read = 1,
    /// the other nmap NSE info scripts (RDP/WinRM NTLM, SSH, mail, databases, …)
    Info = 2,
    /// content discovery, screenshots, CMS scans: the slow, request-heavy lanes
    Content = 3,
}

/// Tags that mark an anonymous read or a web/TLS probe (tier `Read`) even on an nmap lane.
const READ_TAGS: &[&str] = &["web", "tls", "smb", "share", "ldap", "rsync", "redis", "snmp", "nfs", "ftp", "loot"];

/// The stealth tier of a lane, from its class, target and tags (the catalogue has no priority
/// field; these are the catalogue's own words).
pub fn tier(lane: &Lane) -> Tier {
    let tag = |t: &str| lane.tags.iter().any(|x| x == t);
    if lane.class == ConcurrencyClass::Scanner || tag("content") {
        return Tier::Content;
    }
    if lane.target == TargetKind::None || tag("dns") || tag("discovery") {
        return Tier::Map;
    }
    if READ_TAGS.iter().any(|t| tag(t)) {
        return Tier::Read;
    }
    if lane.class == ConcurrencyClass::Nmap {
        return Tier::Info;
    }
    Tier::Read
}

/// A content-discovery lane (the time box and the quick list apply to these).
pub fn is_content(lane: &Lane) -> bool {
    lane.tags.iter().any(|t| t == "content")
}

/// A long lane: a port sweep (minutes per host at the stealth rate) or a content-tier lane. In stealth a
/// long lane never takes the last free global slot, so DNS, service ID and the anonymous reads keep
/// moving while the sweeps of newly found hosts run (three 6-minute sweeps once held all three slots).
pub fn is_long(lane: &Lane) -> bool {
    tier(lane) == Tier::Content || lane.tags.iter().any(|t| t == "ports")
}

/// The longest a stealth content-discovery lane may run, whatever its own `timeout`. The quick list takes
/// about two minutes at the stealth rate; this only bounds a slow or tarpitting server.
pub const CONTENT_MAX: Duration = Duration::from_secs(600);

/// `{wl:NAME}` that stealth replaces with [`QUICK_LIST`].
pub const QUICK_WORDLIST: &str = "quickhits";

/// The file the quick list is written to, inside the lane dir.
pub const QUICK_FILE: &str = "stealth-quick.txt";

/// Stealth's content list: well-known exposures (VCS and env files, backups, admin and login pages, debug
/// pages, API descriptions, config files, robots/sitemap). About 120 requests, two minutes at 1 req/s;
/// the full quickhits list (2,571 words) took 43-55 minutes. Plain GET paths only.
pub const QUICK_LIST: &[&str] = &[
    // discovery files
    "robots.txt",
    "sitemap.xml",
    "sitemap_index.xml",
    "crossdomain.xml",
    "clientaccesspolicy.xml",
    "humans.txt",
    "security.txt",
    ".well-known/security.txt",
    ".well-known/openid-configuration",
    // version control and editor leftovers
    ".git/HEAD",
    ".git/config",
    ".gitignore",
    ".svn/entries",
    ".svn/wc.db",
    ".hg/hgrc",
    ".bzr/README",
    ".DS_Store",
    ".vscode/settings.json",
    ".idea/workspace.xml",
    // environment, secrets, shell leftovers
    ".env",
    ".env.local",
    ".env.production",
    ".env.bak",
    ".htaccess",
    ".htpasswd",
    ".npmrc",
    ".dockerenv",
    ".bash_history",
    ".ssh/id_rsa",
    ".ssh/authorized_keys",
    "id_rsa",
    // backups and dumps
    "backup",
    "backup/",
    "backups/",
    "backup.zip",
    "backup.tar.gz",
    "backup.sql",
    "db.sql",
    "dump.sql",
    "database.sql",
    "site.zip",
    "www.zip",
    "old/",
    "bak/",
    "archive/",
    // admin and login surfaces
    "admin/",
    "administrator/",
    "admin.php",
    "login",
    "login.php",
    "signin",
    "user/login",
    "manager/html",
    "phpmyadmin/",
    "pma/",
    "adminer.php",
    "wp-login.php",
    "wp-admin/",
    "xmlrpc.php",
    "console",
    "jmx-console/",
    "web-console/",
    "jenkins/",
    "solr/",
    "dashboard/",
    "portal/",
    // server and app status
    "server-status",
    "server-info",
    "phpinfo.php",
    "info.php",
    "test.php",
    "status",
    "health",
    "healthz",
    "metrics",
    "version",
    "debug/",
    "trace.axd",
    "elmah.axd",
    // API descriptions
    "api/",
    "api/v1/",
    "api/v2/",
    "swagger.json",
    "swagger/",
    "swagger-ui.html",
    "openapi.json",
    "api-docs",
    "v2/api-docs",
    "v3/api-docs",
    "graphql",
    "actuator",
    "actuator/health",
    "actuator/env",
    "actuator/mappings",
    // config and dependency files
    "config.php",
    "config.php.bak",
    "config.json",
    "config.yml",
    "config.yaml",
    "configuration.php",
    "settings.py",
    "web.config",
    "appsettings.json",
    "wp-config.php.bak",
    "wp-config.php~",
    "composer.json",
    "composer.lock",
    "package.json",
    "Dockerfile",
    "docker-compose.yml",
    // readmes and changelogs (CMS versions)
    "README.md",
    "readme.html",
    "CHANGELOG.txt",
    "CHANGELOG.md",
    // common directories
    "uploads/",
    "files/",
    "docs/",
    "private/",
    "internal/",
    "dev/",
    "test/",
    "tmp/",
    "temp/",
    "logs/",
    "log/",
    "cgi-bin/",
    "includes/",
    "data/",
    "export/",
    // logs
    "error.log",
    "access.log",
    "debug.log",
];

/// The quick list as the file ffuf reads.
pub fn quick_list_body() -> String {
    let mut s = QUICK_LIST.join("\n");
    s.push('\n');
    s
}

/// One stealth content pass per tool and site: the root's name (or IP), and its port, with the
/// standard web ports 80 and 443 counted as one site.
pub fn content_key(tool: &str, root: &WebRoot) -> String {
    let who = match &root.hostname {
        Some(h) => crate::fact::identity::name(h),
        None => root.ip.to_canonical().to_string(),
    };
    let port = if matches!(root.port, 80 | 443) { "web".to_string() } else { root.port.to_string() };
    format!("{}|{}|{}", tool, who, port)
}

/// Loud's key of a `once` lane: the lane (its IP and name forms count as one), the port, and for
/// [`Once::Page`] the page. [`Once::HostPage`] keeps the bare IP apart from the names. [`Once::Site`] is the page too, with 80 and 443 counted as one port. `None` when
/// the page isn't known: then the lane just runs.
pub fn once_key(lane: &Lane, root: &WebRoot) -> Option<String> {
    let id = lane.id.strip_suffix("-name").unwrap_or(&lane.id);
    let once = lane.once?;
    let page = match once {
        Once::Port => "",
        Once::Page | Once::HostPage | Once::Site => root.page.as_deref()?,
    };
    let port = if once == Once::Site && root.port == 443 { 80 } else { root.port };
    let bare = if once == Once::HostPage && root.hostname.is_none() { "|ip" } else { "" };
    Some(format!("{}|{}|{}|{}{}", id, root.ip.to_canonical(), port, page, bare))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fact::model::Reach;
    use crate::lane::loader::load_str;
    use std::collections::HashSet;

    /// Loud scans a page once, whatever the name; another page, port or lane is its own pass, and a page
    /// nobody has seen is always scanned.
    #[test]
    fn one_loud_pass_per_page_and_one_tls_audit_per_port() {
        let set = load_str(crate::lane::loader::BUILTIN).expect("the default catalogue loads");
        let lane = |id: &str| set.lanes.iter().find(|l| l.id == id).unwrap_or_else(|| panic!("{} is not in the catalogue", id));
        let root = |host: Option<&str>, port: u16, page: Option<&str>| WebRoot {
            base_url: format!("https://{}:{}", host.unwrap_or("10.0.0.5"), port),
            ip: "10.0.0.5".parse().unwrap(),
            port,
            hostname: host.map(Into::into),
            status: Some(200),
            title: None,
            redirect_target: None,
            page: page.map(Into::into),
            reach: Reach::Direct,
        };
        let key = |id: &str, r: &WebRoot| once_key(lane(id), r);
        let (ip, www, shop) = (root(None, 443, Some("aa")), root(Some("www.box.htb"), 443, Some("aa")), root(Some("shop.box.htb"), 443, Some("bb")));
        assert!(key("web-nuclei", &ip).is_some());
        assert_eq!(key("web-nuclei", &ip), key("web-nuclei-name", &www), "the same page under a name is the same site");
        assert_ne!(key("web-nuclei-name", &www), key("web-nuclei-name", &shop), "another page is another site");
        assert_ne!(key("web-nuclei-name", &www), key("web-content-loud-name", &www));
        assert_ne!(key("web-nuclei", &ip), key("web-nuclei", &root(None, 8443, Some("aa"))));
        assert_eq!(key("web-nuclei-name", &root(Some("new.box.htb"), 443, None)), None);
        assert_eq!(key("web-tls-deep-name", &shop), key("web-tls-deep", &ip), "TLS settings belong to the port");
        assert_eq!(key("web-probe", &ip), None);
        assert_ne!(key("web-crawl", &ip), key("web-crawl-name", &www), "a crawl of the IP doesn't follow links to the name");
        assert_eq!(key("web-crawl-name", &www), key("web-crawl-name", &root(Some("box.htb"), 443, Some("aa"))));
        // 90,000 requests are not repeated because the same page is on http too
        let plain = root(Some("www.box.htb"), 80, Some("aa"));
        assert_eq!(key("web-content-loud-name", &plain), key("web-content-loud", &ip));
        assert_ne!(key("web-content-loud-name", &plain), key("web-content-loud-name", &root(Some("www.box.htb"), 8080, Some("aa"))));
        assert_ne!(key("web-nuclei-name", &plain), key("web-nuclei", &ip), "nuclei checks http and https apart");
    }

    #[test]
    fn the_catalogue_sorts_into_the_four_tiers() {
        let set = load_str(crate::lane::loader::BUILTIN).expect("the default catalogue loads");
        let of = |id: &str| tier(set.lanes.iter().find(|l| l.id == id).unwrap_or_else(|| panic!("{} is not in the catalogue", id)));
        for id in ["tcp-sweep-stealth", "udp-probe", "svc-id", "svc-version", "dns-axfr", "dns-ptr", "dns-resolve", "dns-recursion", "vulnx", "searchsploit", "loot-secrets"] {
            assert_eq!(of(id), Tier::Map, "{}", id);
        }
        for id in ["web-probe", "vhost-probe", "web-tls", "web-fetch-text", "smb-anon-null", "smb-share-ls", "ldap-rootdse", "ldap-users-anon", "rsync-list", "redis-info", "snmp-public", "ftp-anon", "nfs-exports", "git-dumper"] {
            assert_eq!(of(id), Tier::Read, "{}", id);
        }
        for id in ["rdp-ntlm", "ssh-nse", "smtp-caps", "mysql-info"] {
            assert_eq!(of(id), Tier::Info, "{}", id);
        }
        for id in ["web-content-stealth", "web-content-stealth-name", "web-screenshot", "wpscan"] {
            assert_eq!(of(id), Tier::Content, "{}", id);
        }
        assert!(Tier::Map < Tier::Read && Tier::Read < Tier::Info && Tier::Info < Tier::Content);
        let content: Vec<&str> = set.lanes.iter().filter(|l| is_content(l)).map(|l| l.id.as_str()).collect();
        assert!(content.contains(&"web-content-stealth-name") && !content.contains(&"web-screenshot"), "{:?}", content);
        let long: Vec<&str> = set.lanes.iter().filter(|l| l.modes.stealth && is_long(l)).map(|l| l.id.as_str()).collect();
        for id in ["tcp-sweep-stealth", "tcp-sweep-fallback-stealth", "udp-probe", "web-content-stealth", "web-screenshot"] {
            assert!(long.contains(&id), "{} {:?}", id, long);
        }
        for id in ["svc-version", "dns-axfr", "smb-anon-null", "vulnx"] {
            assert!(!long.contains(&id), "{} {:?}", id, long);
        }
    }

    #[test]
    fn an_untagged_lane_is_a_read_or_an_nmap_info() {
        let set = load_str(crate::lane::loader::BUILTIN).expect("the default catalogue loads");
        let mut l = set.lanes.iter().find(|l| l.id == "ldap-rootdse").expect("ldap-rootdse").clone();
        l.tags.clear();
        assert_eq!(tier(&l), Tier::Read);
        l.class = ConcurrencyClass::Nmap;
        assert_eq!(tier(&l), Tier::Info);
        l.target = TargetKind::None;
        assert_eq!(tier(&l), Tier::Map, "a lane that sends nothing to a target is never held back");
    }

    #[test]
    fn the_quick_list_is_small_plain_and_free_of_lab_answers() {
        assert!((80..=200).contains(&QUICK_LIST.len()), "{}", QUICK_LIST.len());
        let uniq: HashSet<&&str> = QUICK_LIST.iter().collect();
        assert_eq!(uniq.len(), QUICK_LIST.len(), "no duplicates");
        for w in QUICK_LIST {
            assert!(!w.is_empty() && !w.starts_with('/') && !w.contains(char::is_whitespace) && !w.contains('?'), "{:?}", w);
            assert!(!w.to_lowercase().contains("install") && !w.to_lowercase().contains("logout") && !w.to_lowercase().contains("delete"), "{:?}", w);
            // the lab's planted answers that need a chain (robots → old-portal, autoindex → notes)
            assert!(!w.contains("old-portal") && !w.contains("notes") && !w.contains("anvil") && !w.contains("forge"), "{:?}", w);
        }
        assert!(quick_list_body().ends_with('\n') && quick_list_body().lines().count() == QUICK_LIST.len());
    }

    #[test]
    fn one_content_pass_per_tool_and_site() {
        let root = |host: Option<&str>, port: u16| WebRoot {
            base_url: format!("http://{}:{}", host.unwrap_or("10.0.0.5"), port),
            ip: "10.0.0.5".parse().unwrap(),
            port,
            hostname: host.map(str::to_string),
            status: Some(200),
            title: None,
            page: None, redirect_target: None,
            reach: Reach::Direct,
        };
        assert_eq!(content_key("ffuf", &root(Some("www.x.lab"), 80)), content_key("ffuf", &root(Some("WWW.X.LAB."), 443)));
        assert_ne!(content_key("ffuf", &root(Some("www.x.lab"), 80)), content_key("ffuf", &root(Some("www.x.lab"), 8080)));
        assert_ne!(content_key("ffuf", &root(Some("www.x.lab"), 80)), content_key("ffuf", &root(None, 80)));
        assert_ne!(content_key("ffuf", &root(Some("www.x.lab"), 80)), content_key("wpscan", &root(Some("www.x.lab"), 80)));
    }
}
