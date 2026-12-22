//! Vulnerability mapping parsers (no target traffic). Their facts are `Derived` (a mapping, not an
//! observation) and sit on the service's IP and port. The tech twins (`searchsploit-tech`,
//! `vulnx-tech`) put the vuln on the bound web root (IP and port, `web_root` set).
use super::pd::{cves_in, get_bool, get_f64, get_str, has_controls, known, line, opt_line, read_doc, salvage_array, severity, severity_of_cvss, trigger_ip, Emit};
use super::{Captured, ParseCtx, Parser};
use crate::fact::model::{Severity, Vuln};
use crate::fact::{Confidence, Fact, FactRecord};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::OnceLock;

/// What a vuln-mapping lane was fired on.
struct VulnSubject {
    ip: IpAddr,
    port: Option<u16>,
    /// a tech's web root; `None` for a service
    web_root: Option<String>,
    version: String,
}

/// The service (or the tech and its bound web root) a vuln-mapping lane was fired on.
fn subject_of(ctx: &ParseCtx) -> Option<VulnSubject> {
    if let Fact::Tech(t) = &ctx.trigger.rec.fact {
        let root = known(ctx).find_map(|f| match f {
            Fact::WebRoot(w) if crate::fact::identity::web_root(&w.base_url) == crate::fact::identity::web_root(&t.web_root) => Some(w),
            _ => None,
        })?;
        return Some(VulnSubject { ip: root.ip.to_canonical(), port: Some(root.port), web_root: Some(t.web_root.clone()), version: t.version.clone().unwrap_or_default() });
    }
    known(ctx)
        .find_map(|f| match f {
            Fact::Service(s) => Some(VulnSubject { ip: s.ip, port: Some(s.port), web_root: None, version: s.version.clone() }),
            _ => None,
        })
        .or_else(|| trigger_ip(ctx).map(|a| VulnSubject { ip: a, port: None, web_root: None, version: String::new() }))
}

/// The array under `key` of a JSON document (a truncated document keeps its complete elements).
fn doc_array(out: &Captured, key: &str) -> Vec<Value> {
    let bytes = read_doc(out);
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(m)) => match m.get(key) {
            Some(Value::Array(a)) => a.clone(),
            _ => Vec::new(),
        },
        Ok(Value::Array(a)) => a,
        Ok(_) => Vec::new(),
        Err(_) => {
            let got = salvage_array(&bytes, Some(key));
            if got.is_empty() {
                salvage_array(&bytes, None)
            } else {
                got
            }
        }
    }
}

/// `searchsploit_json`: searchsploit `-j` output as vuln facts, one `Vuln{source: searchsploit,
/// reference: EDB-<id>, poc: true}` per entry. A title with a version range the service's version
/// falls outside of is dropped: the keyword search matches words, not versions.
pub struct SearchsploitJson;

impl Parser for SearchsploitJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "searchsploit_json");
        let Some(VulnSubject { ip: addr, port, web_root, version }) = subject_of(ctx) else { return e.finish() };
        for r in doc_array(out, "RESULTS_EXPLOIT") {
            let Some(edb) = get_str(&r, "EDB-ID").map(str::trim).filter(|id| !id.is_empty() && id.len() <= 10 && id.bytes().all(|b| b.is_ascii_digit())) else { continue };
            let Some(title) = opt_line(get_str(&r, "Title"), 200) else { continue };
            if !version_in_range(&title, &version) {
                continue;
            }
            let cves = cves_in(get_str(&r, "Codes").unwrap_or(""));
            let ev = format!("searchsploit EDB-{}: {}", edb, title);
            e.push(
                Fact::Vuln(Vuln {
                    ip: addr,
                    port,
                    web_root: web_root.clone(),
                    source: "searchsploit".into(),
                    reference: format!("EDB-{}", edb),
                    title,
                    cves,
                    severity: Severity::Unknown,
                    kev: false,
                    poc: true,
                    template: None,
                    epss: None,
                }),
                Confidence::Derived,
                &ev,
            );
        }
        e.finish()
    }
}

/// Numeric components of a version (`9.6p1` → `[9, 6, 1]`).
fn version_key(v: &str) -> Vec<u64> {
    v.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).take(6).collect()
}

/// `false` when `title` states a range (`A < B`, `< B`) that `version` is outside of.
fn version_in_range(title: &str, version: &str) -> bool {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"(?:(\d+(?:\.\d+)+[a-z0-9]*)\s*)?<\s*(\d+(?:\.\d+)+[a-z0-9]*)").expect("static regex"));
    let v = version_key(version);
    if v.is_empty() {
        return true;
    }
    let Some(c) = re.captures(title) else { return true };
    let hi = version_key(&c[2]);
    if !hi.is_empty() && v >= hi {
        return false;
    }
    if let Some(lo) = c.get(1).map(|m| version_key(m.as_str())) {
        if !lo.is_empty() && v < lo {
            return false;
        }
    }
    true
}

/// `vulnx_json`: vulnx JSON as vuln facts (cves, kev, poc, template, epss). Each result with a valid
/// `cve_id` becomes `Vuln{source: vulnx, reference: CVE}`; the nuclei template is `uri`, else
/// `filename`, when `is_template`.
pub struct VulnxJson;

impl Parser for VulnxJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut e = Emit::new(ctx, "vulnx_json");
        let Some(VulnSubject { ip: addr, port, web_root, .. }) = subject_of(ctx) else { return e.finish() };
        for r in doc_array(out, "results") {
            let Some(cve) = get_str(&r, "cve_id").and_then(|c| cves_in(c).into_iter().next()) else { continue };
            let title = opt_line(get_str(&r, "name"), 200).or_else(|| opt_line(get_str(&r, "description"), 200)).unwrap_or_else(|| cve.clone());
            let sev = match severity(get_str(&r, "severity").unwrap_or("")) {
                Severity::Unknown => get_f64(&r, "cvss_score").map(severity_of_cvss).unwrap_or(Severity::Unknown),
                s => s,
            };
            let template = get_bool(&r, "is_template").then(|| {
                [get_str(&r, "uri"), get_str(&r, "filename")]
                    .into_iter()
                    .flatten()
                    .find(|s| !s.trim().is_empty() && !has_controls(s))
                    .map(|s| line(s, 200))
                    .unwrap_or_else(|| cve.clone())
            });
            let epss = get_f64(&r, "epss_score").map(|x| x as f32).filter(|x| (0.0..=1.0).contains(x));
            let kev = get_bool(&r, "is_kev");
            let poc = get_bool(&r, "is_poc");
            let ev = format!("vulnx {} [{}]{}{}", cve, <&str>::from(sev), if kev { " KEV" } else { "" }, if poc { " PoC" } else { "" });
            e.push(
                Fact::Vuln(Vuln {
                    ip: addr,
                    port,
                    web_root: web_root.clone(),
                    source: "vulnx".into(),
                    reference: cve.clone(),
                    title,
                    cves: BTreeSet::from([cve]),
                    severity: sev,
                    kev,
                    poc,
                    template,
                    epss,
                }),
                Confidence::Derived,
                &ev,
            );
        }
        e.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::super::pd::testkit::*;
    use super::*;
    use crate::fact::model::*;
    use crate::fact::FactKind;

    fn vulns(recs: &[FactRecord]) -> Vec<&Vuln> {
        recs.iter()
            .filter_map(|r| match &r.fact {
                Fact::Vuln(v) => Some(v),
                _ => None,
            })
            .collect()
    }

    fn vsftpd() -> Fact {
        service("172.30.77.30", 21, "ftp", "vsftpd", "2.3.4")
    }

    #[test]
    fn searchsploit_vsftpd_backdoor() {
        let recs = check(&Job::new("searchsploit_json", vsftpd()), "vsftpd-2.3.4.json");
        let v = vulns(&recs);
        assert_eq!(v.iter().map(|v| v.reference.as_str()).collect::<Vec<_>>(), vec!["EDB-17491", "EDB-49757"]);
        assert!(v.iter().all(|v| v.cves == BTreeSet::from(["CVE-2011-2523".to_string()]) && v.poc && v.port == Some(21) && v.source == "searchsploit"));
        assert!(recs.iter().all(|r| r.confidence == Confidence::Derived && r.depth == 1), "a mapping, on the service's own IP");
        store_roundtrip(&recs);
        assert!(check(&Job::new("searchsploit_json", service("172.30.77.10", 80, "http", "nginx", "1.30.9")), "nginx-1.30.9.json").is_empty());
    }

    #[test]
    fn searchsploit_drops_titles_whose_range_excludes_the_version() {
        let recs = check(&Job::new("searchsploit_json", service("10.0.0.5", 22, "ssh", "OpenSSH", "7.2p2")), "openssh-7.2p2.json");
        assert_eq!(vulns(&recs).len(), 8, "7.2p2 is inside every range");
        let newer = Job::new("searchsploit_json", service("10.0.0.5", 22, "ssh", "OpenSSH", "9.6p1 Ubuntu 3ubuntu13")).on(&fixture("searchsploit_json", "openssh-7.2p2.json"));
        let refs: Vec<&str> = vulns(&newer).iter().map(|v| v.reference.as_str()).collect();
        assert_eq!(refs, vec!["EDB-40888", "EDB-40136", "EDB-40113"], "`2.3 < 7.7` and `< 7.4` do not cover 9.6p1; titles without a range stay");
        assert!(version_in_range("OpenSSH 2.3 < 7.7 - Username Enumeration", "7.2p2"));
        assert!(!version_in_range("OpenSSH 2.3 < 7.7 - Username Enumeration", "1.9"));
        assert!(version_in_range("anything", ""));
    }

    #[test]
    fn searchsploit_fuzz_and_hostile() {
        let job = Job::new("searchsploit_json", vsftpd());
        let fx = fixture("searchsploit_json", "vsftpd-2.3.4.json");
        fuzz(&job, &fx);
        assert_clean("searchsploit_json", &job.on(&hostile_json(&fx)));
        let recs = job.on(&hostile_keys(&fx, &["Title", "Codes"]));
        assert_clean("searchsploit_json", &recs);
        assert_eq!(vulns(&recs)[0].title, "vsftpd 2.3.4 - Backdoor Command Execution (Metasploit)");
    }

    #[test]
    fn vulnx_vsftpd_cves_with_kev_poc_template_epss() {
        let job = Job::new("vulnx_json", vsftpd());
        let recs = check(&job, "vsftpd-2.3.4.json");
        let v = vulns(&recs);
        assert_eq!(v.len(), 5);
        let backdoor = v.iter().find(|v| v.reference == "CVE-2011-2523").expect("the backdoor CVE");
        assert_eq!((backdoor.severity, backdoor.kev, backdoor.poc), (Severity::Critical, false, true));
        assert!(backdoor.template.as_deref().is_some_and(|t| t.ends_with("CVE-2011-2523.yaml")));
        assert_eq!(backdoor.epss, Some(0.97675));
        assert_eq!(backdoor.cves, BTreeSet::from(["CVE-2011-2523".to_string()]));
        assert!(v.iter().filter(|v| v.reference != "CVE-2011-2523" && v.reference != "CVE-2015-1419").all(|v| v.template.is_none()));
        store_roundtrip(&recs);
    }

    /// The tech twins put the vuln on the tech's web root: the bound root's IP and port, `web_root`
    /// set. Real captures (Kali): `searchsploit joomla 3.7.0` and vulnx on
    /// `cpe:2.3:a:joomla:joomla\!:3.7.0`.
    #[test]
    fn tech_lookups_land_on_the_web_root() {
        let root = "http://legacy.anvilworks.lab:80";
        let tech = Fact::Tech(Tech { web_root: root.into(), name: "joomla".into(), version: Some("3.7.0".into()) });
        let bound = web_root(root, "172.30.77.70", 80, Some("legacy.anvilworks.lab"), Reach::HostsBlock);
        let recs = check(&Job::new("searchsploit_json", tech.clone()).bound(bound.clone()), "joomla-3.7.0.json");
        let v = vulns(&recs);
        let sqli = v.iter().find(|v| v.reference == "EDB-42033").expect("Joomla 3.7.0 com_fields SQLi");
        assert_eq!(sqli.cves, BTreeSet::from(["CVE-2017-8917".to_string()]));
        assert!(v.iter().all(|v| v.ip.to_string() == "172.30.77.70" && v.port == Some(80) && v.web_root.as_deref() == Some(root)));
        store_roundtrip(&recs);
        let recs = check(&Job::new("vulnx_json", tech.clone()).bound(bound), "joomla-3.7.0.json");
        let v = vulns(&recs);
        assert!(v.len() >= 50, "{}", v.len());
        assert!(v.iter().any(|v| v.reference == "CVE-2017-8917"));
        assert!(v.iter().all(|v| v.web_root.as_deref() == Some(root) && v.port == Some(80)));
        // without its web root bound there is no IP to put the vuln on
        assert!(Job::new("vulnx_json", tech).on(&fixture("vulnx_json", "joomla-3.7.0.json")).is_empty());
    }

    #[test]
    fn vulnx_fuzz_and_hostile() {
        let job = Job::new("vulnx_json", vsftpd());
        let fx = fixture("vulnx_json", "vsftpd-2.3.4.json");
        fuzz(&job, &fx);
        assert_clean("vulnx_json", &job.on(&hostile_json(&fx)));
        let recs = job.on(&hostile_keys(&fx, &["name", "uri"]));
        assert_clean("vulnx_json", &recs);
        let backdoor = vulns(&recs).into_iter().find(|v| v.reference == "CVE-2011-2523").expect("survives");
        assert_eq!(backdoor.title, "VSFTPD - Command Injection");
        assert!(backdoor.template.is_some(), "a template URI carrying escapes is not kept, but the template flag is");
        assert_eq!(of_kind(&recs, FactKind::Vuln).len(), 5);
    }
}
