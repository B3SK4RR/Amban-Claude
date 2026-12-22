use super::net_text::kit::{self, Emitter};
use super::net_text::service_refine;
use super::smb::{char_at, col, domain_info, principal, smb_names, split_nxc, user, PolicyAcc};
use super::{Captured, ParseCtx, Parser};
use crate::fact::model::{Access, Dc, DomainInfo, Fact, Hostname, HostnameSource, Proto, Resolution, ResolveVia};
use crate::fact::{validate, Confidence, FactRecord};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

// =============================================================================================
// netexec_ldap
// =============================================================================================

/// `netexec_ldap`: nxc ldap text to user, password_policy, domain_info.
///
/// Also `access(anonymous)` when the anonymous bind succeeds (`[+] corp.local\:`); the lane must
/// list `access` in `emits`.
pub struct NetexecLdap;

impl Parser for NetexecLdap {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "netexec_ldap");
        let fallback = kit::trigger_ip(ctx);
        let mut policy: BTreeMap<IpAddr, PolicyAcc> = BTreeMap::new();
        let mut domains: BTreeMap<IpAddr, String> = BTreeMap::new();
        let mut user_col: Option<usize> = None;
        for line in kit::lines(kit::primary(out)) {
            let Some(l) = split_nxc(&line) else { continue };
            if !l.proto.starts_with("LDAP") {
                continue;
            }
            let Some(ip) = l.ip.or(fallback) else { continue };
            let c = l.content.as_str();
            let ct = c.trim();
            if ct.starts_with('[') {
                user_col = None;
            }
            if ct.contains("(name:") {
                let name = super::net_text::paren_value(ct, "name").unwrap_or_default();
                let domain = super::net_text::paren_value(ct, "domain").unwrap_or_default();
                if !domain.is_empty() {
                    domains.insert(ip, kit::text(domain, 253));
                }
                if let Some(d) = domain_info(&smb_names(name, domain)) {
                    em.push(Fact::DomainInfo(d), Confidence::Observed, &line);
                }
                continue;
            }
            if let Some(rest) = ct.strip_prefix("[+] ") {
                // `[+] corp.local\:` is an anonymous bind; `[+] corp.local\user:` a named one
                if let Some((_, after)) = rest.split_once('\\') {
                    let (u, _) = after.split_once(':').unwrap_or((after, ""));
                    if u.trim().is_empty() {
                        em.push(Fact::Access(Access { ip, port: Some(l.port), principal: String::new(), level: "anonymous".into() }), Confidence::Observed, &line);
                    }
                }
                continue;
            }
            if c.contains("-Username-") {
                user_col = char_at(c, "-Last PW Set-").or(char_at(c, "-BadPW-"));
                continue;
            }
            if ct.starts_with("---") || ct.is_empty() {
                continue;
            }
            if let Some(uc) = user_col {
                let chars: Vec<char> = c.chars().collect();
                if let Some(p) = principal(&col(&chars, 0, uc)) {
                    let dom = domains.get(&ip).cloned().unwrap_or_default();
                    em.push(Fact::User(user(p, &dom, "ldap", None)), Confidence::Observed, &line);
                }
                continue;
            }
            policy.entry(ip).or_default().feed(ct);
        }
        for (ip, acc) in policy {
            if let Some((p, ev)) = acc.fact(ip) {
                em.push(Fact::PasswordPolicy(p), Confidence::Observed, &ev);
            }
        }
        em.finish()
    }
}

// =============================================================================================
// ldif_rootdse
// =============================================================================================

/// `ldif_rootdse`: ldapsearch LDIF to domain_info, hostname, dc, resolution (`Observed(Ldap)`, queried IP).
///
/// AD answers `defaultNamingContext`, `dnsHostName`, `domainFunctionality` and
/// `rootDomainNamingContext`; OpenLDAP answers only `namingContexts` (when asked). Either gives the
/// base DN and the DNS domain; the AD attributes also make the host a `dc`. Folded lines and
/// base64 (`attr:: …`) values are decoded.
pub struct LdifRootdse;

/// `domainFunctionality` → Windows Server level.
fn functional_level(v: &str) -> Option<String> {
    let s = match v.trim() {
        "0" => "2000",
        "1" => "2003 interim",
        "2" => "2003",
        "3" => "2008",
        "4" => "2008 R2",
        "5" => "2012",
        "6" => "2012 R2",
        "7" => "2016",
        "10" => "2025",
        _ => return None,
    };
    Some(s.to_string())
}

/// `DC=corp,DC=local` → `corp.local`; `None` unless every component is a `DC=`.
fn dn_to_domain(dn: &str) -> Option<String> {
    let labels: Vec<&str> = dn.split(',').map(str::trim).map(|c| c.split_once('=').filter(|(k, _)| k.eq_ignore_ascii_case("dc")).map(|(_, v)| v.trim())).collect::<Option<Vec<_>>>()?;
    validate::domain(&labels.join(".")).ok()
}

/// Minimal standard base64 (RFC 4648) for LDIF `attr:: value`.
fn b64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// The logical lines of an LDIF document: sanitised, with folded lines (a line starting
/// with one space continues the previous one) joined.
fn ldif_lines(out: &Captured) -> Vec<String> {
    let mut logical: Vec<String> = Vec::new();
    for line in kit::lines(kit::primary(out)) {
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(last) = logical.last_mut() {
                last.push_str(cont);
            }
        } else {
            logical.push(line);
        }
    }
    logical
}

/// One `attr: value` line → `(lowercase attr, sanitised value)`. `attr:: …` is base64; a URL
/// value (`attr:< …`) is never fetched and comes back empty.
fn ldif_pair(l: &str) -> Option<(String, String)> {
    let (k, v) = l.split_once(':')?;
    let key = k.trim().to_ascii_lowercase();
    let val = if let Some(b) = v.strip_prefix(':') {
        b64(b.trim()).map(|bytes| kit::text(&String::from_utf8_lossy(&bytes), 512)).unwrap_or_default()
    } else if v.starts_with('<') {
        String::new()
    } else {
        kit::text(v, 512)
    };
    Some((key, val))
}

/// Unfold an LDIF document into `(lowercase attr, value)` pairs.
fn ldif_attrs(out: &Captured) -> Vec<(String, String)> {
    ldif_lines(out).iter().filter(|l| !l.starts_with('#') && !l.is_empty()).filter_map(|l| ldif_pair(l)).collect()
}

/// One LDIF entry: its DN and its `(lowercase attr, value)` pairs.
struct LdifEntry {
    dn: String,
    attrs: Vec<(String, String)>,
}

impl LdifEntry {
    fn get(&self, attr: &str) -> Option<&str> {
        self.attrs.iter().find(|(a, v)| a == attr && !v.is_empty()).map(|(_, v)| v.as_str())
    }

    fn all<'a>(&'a self, attr: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.attrs.iter().filter(move |(a, _)| a == attr).map(|(_, v)| v.as_str())
    }
}

/// The entries of an LDIF document (`ldapsearch` with or without `-LLL`). An entry starts at its
/// `dn:` line and ends at a blank line; comments and the `search:`/`result:` trailer, which sit
/// outside any entry, are skipped.
fn ldif_entries(out: &Captured) -> Vec<LdifEntry> {
    let mut entries = Vec::new();
    let mut cur: Option<LdifEntry> = None;
    for l in ldif_lines(out) {
        if l.trim().is_empty() {
            entries.extend(cur.take());
            continue;
        }
        if l.starts_with('#') {
            continue;
        }
        let Some((k, v)) = ldif_pair(&l) else { continue };
        if k == "dn" {
            entries.extend(cur.take());
            cur = Some(LdifEntry { dn: v, attrs: Vec::new() });
        } else if let Some(e) = cur.as_mut() {
            e.attrs.push((k, v));
        }
    }
    entries.extend(cur);
    entries
}

/// The RDNs of a DN, split on unescaped commas (`cn=Doe\, Jane,ou=People` has two).
fn dn_rdns(dn: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut escaped) = (0, false);
    for (i, c) in dn.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            ',' => {
                out.push(dn[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(dn[start..].trim());
    out
}

/// The trailing `dc=` components of an entry's DN: `uid=jdoe,ou=People,dc=forge,dc=lab` gives
/// (`dc=forge,dc=lab`, `forge.lab`). `None` unless they form a valid domain.
fn dc_suffix(dn: &str) -> Option<(String, String)> {
    let rdns = dn_rdns(dn);
    let is_dc = |r: &str| r.split_once('=').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("dc"));
    let start = rdns.iter().rposition(|r| !is_dc(r)).map_or(0, |i| i + 1);
    let base = rdns.get(start..).filter(|t| !t.is_empty())?.join(",");
    let domain = dn_to_domain(&base)?;
    Some((base, domain))
}

impl Parser for LdifRootdse {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "ldif_rootdse");
        let Some(ip) = kit::trigger_ip(ctx) else { return Vec::new() };
        let attrs = ldif_attrs(out);
        let get = |k: &str| attrs.iter().find(|(a, v)| a == k && !v.is_empty()).map(|(_, v)| v.clone());
        // slapd's rootDSE has its own object class, so the server names its product itself (nmap's
        // probe does not always recognise it)
        if attrs.iter().any(|(a, v)| a == "objectclass" && v.eq_ignore_ascii_case("OpenLDAProotDSE")) {
            let port = kit::trigger_port(ctx).unwrap_or(389);
            em.push(Fact::Service(service_refine(ip, port, Proto::Tcp, "ldap", "OpenLDAP", "", "")), Confidence::Observed, "rootDSE objectClass: OpenLDAProotDSE");
        }
        let default_nc = get("defaultnamingcontext");
        let naming = attrs.iter().filter(|(a, _)| a == "namingcontexts").map(|(_, v)| v.clone()).find(|v| dn_to_domain(v).is_some());
        let Some(base_dn) = default_nc.clone().or(naming) else {
            // no naming context at all: an LDAP that answered nothing useful
            return em.finish();
        };
        let Some(dns_name) = dn_to_domain(&base_dn) else { return em.finish() };
        let forest = get("rootdomainnamingcontext").and_then(|r| dn_to_domain(&r));
        let level = get("domainfunctionality").and_then(|v| functional_level(&v));
        let host = get("dnshostname").and_then(|h| validate::hostname(&h, false).ok());
        let ev = format!("rootDSE {}{}", base_dn, host.as_deref().map(|h| format!(" dnsHostName {}", h)).unwrap_or_default());
        em.push(
            Fact::DomainInfo(DomainInfo { dns_name: dns_name.clone(), netbios: None, sid: None, functional_level: level.clone(), forest: forest.clone(), base_dn: Some(base_dn.clone()) }),
            Confidence::Observed,
            &ev,
        );
        if let Some(h) = &host {
            em.push(Fact::Hostname(Hostname { fqdn: h.clone(), via: BTreeSet::from([HostnameSource::Ldap]) }), Confidence::Observed, &ev);
            // the name was seen on this IP itself
            em.push(Fact::Resolution(Resolution { name: h.clone(), ip, via: ResolveVia::Observed(HostnameSource::Ldap) }), Confidence::Observed, &ev);
        }
        // AD-only attributes make it a domain controller
        let is_ad = level.is_some() || get("dsservicename").is_some() || (default_nc.is_some() && host.is_some());
        if is_ad {
            em.push(Fact::Dc(Dc { ip, domain: dns_name, roles: BTreeSet::from(["ldap".to_string()]), srv_evidence: BTreeSet::new() }), Confidence::Observed, &ev);
        }
        em.finish()
    }
}

// =============================================================================================
// ldif_users
// =============================================================================================

/// `ldif_users`: `ldapsearch -x -LLL` LDIF of user entries to user, domain_info, access.
///
/// The `ldap-users-anon` lane searches under the base DN that `ldif_rootdse` found, with an
/// anonymous simple bind (`-x`, never `-D`/`-w`). This parser exists because nxc 1.5.1's ldap
/// protocol crashes on OpenLDAP. It emits:
/// - one `User` per user entry: principal from `sAMAccountName`, else `uid`, else the local part
///   of `userPrincipalName`/`mail`; display name from `displayName`, else `cn`; domain from the
///   entry DN's trailing `dc=` components; `mail` and `cn` go into the evidence;
/// - `DomainInfo{dns_name, base_dn}` for each `dc=` suffix the entries sit under;
/// - `Access{ip, port, "", anonymous}` on the queried IP once any entry came back: the bind was
///   anonymous, so the directory is readable without credentials.
///
/// An entry whose `objectClass` is listed counts only if it is a person/account class and not a
/// computer; without `objectClass` (the lane asks for named attributes only) the lane's filter
/// already chose users. A rootDSE (`dn:` empty) is no entry: every server answers it anonymously.
pub struct LdifUsers;

/// `objectClass` values of a user entry (OpenLDAP and AD).
const USER_CLASSES: &[&str] = &["person", "organizationalperson", "inetorgperson", "user", "posixaccount", "account", "shadowaccount"];

/// The user principal of an entry, sanitised and never a machine account.
fn ldif_principal(e: &LdifEntry) -> Option<String> {
    e.get("samaccountname").and_then(principal).or_else(|| e.get("uid").and_then(principal)).or_else(|| {
        [e.get("userprincipalname"), e.get("mail")].into_iter().flatten().find_map(|m| m.split_once('@').and_then(|(local, _)| principal(local)))
    })
}

fn is_user_entry(e: &LdifEntry) -> bool {
    let classes: Vec<String> = e.all("objectclass").map(|c| c.trim().to_ascii_lowercase()).collect();
    classes.is_empty() || (classes.iter().any(|c| USER_CLASSES.contains(&c.as_str())) && !classes.iter().any(|c| c == "computer"))
}

impl Parser for LdifUsers {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "ldif_users");
        let Some(ip) = kit::trigger_ip(ctx) else { return Vec::new() };
        let entries: Vec<LdifEntry> = ldif_entries(out).into_iter().filter(|e| !e.dn.trim().is_empty()).collect();
        let Some(first) = entries.first() else { return Vec::new() };
        let port = kit::trigger_port(ctx);
        let on = match port {
            Some(p) => format!("{}:{}", ip, p),
            None => ip.to_string(),
        };
        em.push(
            Fact::Access(Access { ip, port, principal: String::new(), level: "anonymous".into() }),
            Confidence::Observed,
            &format!("anonymous LDAP search on {} returned {} entries, e.g. {}", on, entries.len(), first.dn),
        );
        let mut bases: BTreeMap<String, String> = BTreeMap::new();
        for e in &entries {
            let suffix = dc_suffix(&e.dn);
            if let Some((base, domain)) = &suffix {
                bases.entry(domain.clone()).or_insert_with(|| base.clone());
            }
            if !is_user_entry(e) {
                continue;
            }
            let Some(p) = ldif_principal(e) else { continue };
            let display = e.get("displayname").or(e.get("cn")).and_then(|d| kit::opt_text(d, 128)).filter(|d| *d != p);
            let mut ev = format!("{} on {}", e.dn, on);
            for (k, label) in [("cn", "cn"), ("mail", "mail")] {
                if let Some(v) = e.get(k) {
                    ev.push_str(&format!(" {}={}", label, v));
                }
            }
            let domain = suffix.map(|(_, d)| d).unwrap_or_default();
            em.push(Fact::User(user(p, &domain, "ldap", display)), Confidence::Observed, &ev);
        }
        for (domain, base) in bases {
            let ev = format!("entries under {} on {}", base, on);
            em.push(
                Fact::DomainInfo(DomainInfo { dns_name: domain, netbios: None, sid: None, functional_level: None, forest: None, base_dn: Some(base) }),
                Confidence::Observed,
                &ev,
            );
        }
        em.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::super::net_text::testkit::*;
    use super::*;

    fn ldap_svc(addr: &str) -> Fact {
        service(addr, 389, Proto::Tcp, "ldap")
    }

    #[test]
    fn rootdse_ad_synthetic() {
        let l = lane("ldap-rootdse", "ldapsearch", "ldif_rootdse", vec![]);
        let ldif = "# extended LDIF\n#\n# LDAPv3\n\n#\ndn:\ndefaultNamingContext: DC=ironclad,DC=htb\ndnsHostName: DC01.ironclad.htb\ndomainFunctionality: 7\nrootDomainNamingContext: DC=iro\n nclad,DC=htb\n\n# search result\nsearch: 2\nresult: 0 Success\n";
        let recs = run_bytes("ldif_rootdse", &l, ldap_svc("10.0.0.10"), ldif.as_bytes());
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::DomainInfo(d) if d.dns_name == "ironclad.htb" && d.base_dn.as_deref() == Some("DC=ironclad,DC=htb") && d.functional_level.as_deref() == Some("2016") && d.forest.as_deref() == Some("ironclad.htb"))), "{:?}", f);
        assert!(f.iter().any(|f| matches!(f, Fact::Hostname(h) if h.fqdn == "dc01.ironclad.htb" && h.via.contains(&HostnameSource::Ldap))));
        assert!(f.iter().any(|f| matches!(f, Fact::Resolution(r) if r.name == "dc01.ironclad.htb" && r.ip == ip("10.0.0.10") && r.via == ResolveVia::Observed(HostnameSource::Ldap))));
        assert!(f.iter().any(|f| matches!(f, Fact::Dc(d) if d.domain == "ironclad.htb")));
        // base64 values and hostile names
        let b = "dn:\ndefaultNamingContext:: REM9Y29ycCxEQz1sb2NhbA==\ndnsHostName: evil.htb\\n10.0.0.1 x\n";
        let recs = run_bytes("ldif_rootdse", &l, ldap_svc("10.0.0.10"), b.as_bytes());
        assert!(facts(&recs).iter().any(|f| matches!(f, Fact::DomainInfo(d) if d.dns_name == "corp.local")));
        assert!(!facts(&recs).iter().any(|f| matches!(f, Fact::Hostname(_))));
        assert!(run_bytes("ldif_rootdse", &l, ldap_svc("10.0.0.10"), b"dn:\n\n# search result\nresult: 0 Success\n").is_empty());
    }

    #[test]
    fn rootdse_openldap_lab() {
        let l = lane("ldap-rootdse", "ldapsearch", "ldif_rootdse", vec![]);
        let p = fixture("ldif_rootdse", "dir-rootdse.ldif");
        let recs = run("ldif_rootdse", &l, ldap_svc("172.30.77.60"), &p, None);
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::DomainInfo(d) if d.dns_name == "forge.lab" && d.base_dn.as_deref() == Some("dc=forge,dc=lab"))), "{:?}", f);
        assert!(!f.iter().any(|f| matches!(f, Fact::Dc(_))), "OpenLDAP is not a DC");
        fuzz("ldif_rootdse", &l, ldap_svc("172.30.77.60"), &std::fs::read(&p).unwrap());
        // the lane's exact attribute list: OpenLDAP has none of them, so nothing is claimed
        assert!(run("ldif_rootdse", &l, ldap_svc("172.30.77.60"), &fixture("ldif_rootdse", "dir-rootdse-lane-attrs.ldif"), None).is_empty());
        // asked for its object class, slapd names itself: the product without a version
        let recs = run("ldif_rootdse", &l, ldap_svc("172.30.77.60"), &fixture("ldif_rootdse", "dir-rootdse-objectclass.ldif"), None);
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::Service(s) if s.port == 389 && s.canon == "ldap" && s.product == "OpenLDAP" && s.version.is_empty())), "{:?}", f);
        assert!(f.iter().any(|f| matches!(f, Fact::DomainInfo(d) if d.dns_name == "forge.lab")));
        let ad = b"dn:\nobjectClass: top\ndefaultNamingContext: DC=corp,DC=local\n";
        assert!(!facts(&run_bytes("ldif_rootdse", &l, ldap_svc("10.0.0.10"), ad)).iter().any(|f| matches!(f, Fact::Service(_))));
    }

    #[test]
    fn netexec_ldap_openldap_failure_is_empty() {
        // real nxc 1.5.1 against the lab's OpenLDAP: an error line and a Python traceback
        let l = lane("ldap-anon", "nxc", "netexec_ldap", vec![]);
        let p = fixture("netexec_ldap", "lab-dir-openldap.txt");
        assert!(run("netexec_ldap", &l, ldap_svc("172.30.77.60"), &p, None).is_empty());
        fuzz("netexec_ldap", &l, ldap_svc("172.30.77.60"), &std::fs::read(&p).unwrap());
    }

    #[test]
    fn netexec_ldap_synthetic() {
        let l = lane("ldap-anon", "nxc", "netexec_ldap", vec![]);
        let txt = "LDAP        10.0.0.10       389    DC01             [*] Windows Server 2022 Build 20348 (name:DC01) (domain:ironclad.htb)\n\
LDAP        10.0.0.10       389    DC01             [+] ironclad.htb\\: \n\
LDAP        10.0.0.10       389    DC01             [*] Enumerated 2 domain users: ironclad.htb\n\
LDAP        10.0.0.10       389    DC01             -Username-                    -Last PW Set-       -BadPW-  -Description-\n\
LDAP        10.0.0.10       389    DC01             Administrator                 2026-01-01 10:00:00 0        Built-in account\n\
LDAP        10.0.0.10       389    DC01             j.smith                       2026-02-01 10:00:00 0        \n\
LDAP        10.0.0.10       389    DC01             [+] Dumping password info for domain: IRONCLAD\n\
LDAP        10.0.0.10       389    DC01             Minimum password length: 7\n\
LDAP        10.0.0.10       389    DC01             Account Lockout Threshold: 5\n\
LDAP        10.0.0.10       389    DC01             Locked Account Duration: 10 minutes\n\
LDAP        10.0.0.10       389    DC01             Reset Account Lockout Counter: 10 minutes\n";
        let recs = run_bytes("netexec_ldap", &l, ldap_svc("10.0.0.10"), txt.as_bytes());
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::DomainInfo(d) if d.dns_name == "ironclad.htb")));
        assert!(f.iter().any(|f| matches!(f, Fact::Access(a) if a.level == "anonymous" && a.port == Some(389))));
        let users: BTreeSet<&str> = f.iter().filter_map(|f| if let Fact::User(u) = f { Some(u.principal.as_str()) } else { None }).collect();
        assert_eq!(users, BTreeSet::from(["Administrator", "j.smith"]));
        assert!(f.iter().any(|f| matches!(f, Fact::PasswordPolicy(p) if p.min_length == Some(7) && p.lockout_threshold == Some(5) && p.lockout_window_min == Some(10))));
        fuzz("netexec_ldap", &l, ldap_svc("10.0.0.10"), txt.as_bytes());
    }

    fn users_of(recs: &[FactRecord]) -> Vec<(String, Option<String>, Option<String>)> {
        recs.iter()
            .filter_map(|r| match &r.fact {
                Fact::User(u) => Some((u.principal.clone(), u.domain.clone(), u.display_name.clone())),
                _ => None,
            })
            .collect()
    }

    /// The anonymous subtree search of 172.30.77.60 gives its three users.
    #[test]
    fn ldif_users_lab_dir() {
        let l = lane("ldap-users-anon", "ldapsearch", "ldif_users", vec![]);
        let want = vec![
            ("jdoe".to_string(), Some("forge.lab".to_string()), Some("Jane Doe".to_string())),
            ("asmith".into(), Some("forge.lab".into()), Some("Alan Smith".into())),
            ("svc_deploy".into(), Some("forge.lab".into()), Some("Deploy Service".into())),
        ];
        for file in ["dir-users.ldif", "dir-subtree-all.ldif"] {
            let p = fixture("ldif_users", file);
            let recs = run("ldif_users", &l, ldap_svc("172.30.77.60"), &p, None);
            assert_eq!(users_of(&recs), want, "{}: users only, never the dcObject, OUs or the posixGroup", file);
            let f = facts(&recs);
            assert!(f.iter().any(|f| matches!(f, Fact::DomainInfo(d) if d.dns_name == "forge.lab" && d.base_dn.as_deref() == Some("dc=forge,dc=lab") && d.netbios.is_none())), "{}: {:?}", file, f);
            assert_eq!(f.iter().filter(|f| matches!(f, Fact::DomainInfo(_))).count(), 1);
            let access: Vec<&Access> = f.iter().filter_map(|f| if let Fact::Access(a) = f { Some(a) } else { None }).collect();
            assert_eq!(access, vec![&Access { ip: ip("172.30.77.60"), port: Some(389), principal: String::new(), level: "anonymous".into() }]);
            assert!(recs.iter().all(|r| r.prov.parser == "ldif_users" && r.prov.lane_id == "ldap-users-anon" && r.confidence == Confidence::Observed));
            let jdoe = recs.iter().find(|r| matches!(&r.fact, Fact::User(u) if u.principal == "jdoe")).unwrap();
            assert!(jdoe.prov.evidence.contains("172.30.77.60:389") && jdoe.prov.evidence.contains("mail=jdoe@forge.lab"), "{}", jdoe.prov.evidence);
            let Fact::User(u) = &jdoe.fact else { unreachable!() };
            assert_eq!(u.sources, BTreeSet::from(["ldap".to_string()]));
            assert_eq!(jdoe.fact.identity(), "forge.lab|jdoe");
            assert_clean(&recs);
            fuzz("ldif_users", &l, ldap_svc("172.30.77.60"), &std::fs::read(&p).unwrap());
        }
        // step 1 of the chain, the rootDSE: no entry, so no user and no access claim
        assert!(run("ldif_users", &l, ldap_svc("172.30.77.60"), &fixture("ldif_users", "dir-rootdse-namingcontexts.ldif"), None).is_empty());
        // an empty answer (OpenLDAP's `No such object` for an empty base goes to stderr)
        assert!(run_bytes("ldif_users", &l, ldap_svc("172.30.77.60"), b"").is_empty());
    }

    #[test]
    fn ldif_users_ad_shapes_and_hostile_values() {
        let l = lane("ldap-users-anon", "ldapsearch", "ldif_users", vec![]);
        // AD without -LLL: comments, a folded DN, base64 values, a computer, a group, the trailer
        let ldif = "# extended LDIF\n#\n# LDAPv3\n# base <DC=ironclad,DC=htb> with scope subtree\n#\n\n\
# j.smith, Users, ironclad.htb\n\
dn: CN=John Smith,CN=Users,DC=ironclad,DC=h\n tb\n\
objectClass: top\nobjectClass: person\nobjectClass: organizationalPerson\nobjectClass: user\n\
cn: John Smith\nsAMAccountName: j.smith\nuserPrincipalName: j.smith@ironclad.htb\n\n\
dn: CN=Doe\\, Jane,CN=Users,DC=ironclad,DC=htb\nobjectClass: user\ndisplayName:: SmFuZSBEb2U=\nsAMAccountName:: amFuZS5kb2U=\n\n\
dn: CN=WS01,CN=Computers,DC=ironclad,DC=htb\nobjectClass: top\nobjectClass: person\nobjectClass: user\nobjectClass: computer\nsAMAccountName: WS01$\n\n\
dn: CN=Domain Admins,CN=Users,DC=ironclad,DC=htb\nobjectClass: group\nsAMAccountName: Domain Admins\n\n\
dn: CN=mail only,OU=Ext,DC=ironclad,DC=htb\nobjectClass: inetOrgPerson\nmail: m.only@ironclad.htb\n\n\
dn: CN=evil,DC=ironclad,DC=htb\nobjectClass: person\nuid: \u{1b}]52;c;ZXZpbA==\u{7}x\\y\n\n\
dn: uid=\u{1b}[31mred,DC=ironclad,DC=htb\nobjectClass: person\nuid: r\u{1b}[31med\ncn: \u{1b}]0;title\u{7}Red\n\n\
# search result\nsearch: 2\nresult: 0 Success\n\n# numResponses: 8\n# numEntries: 7\n";
        let recs = run_bytes("ldif_users", &l, ldap_svc("10.129.100.177"), ldif.as_bytes());
        let users = users_of(&recs);
        let names: Vec<&str> = users.iter().map(|u| u.0.as_str()).collect();
        assert_eq!(names, vec!["j.smith", "jane.doe", "m.only", "red"], "{:?}", users);
        assert!(users.iter().all(|u| u.1.as_deref() == Some("ironclad.htb")));
        assert_eq!(users[0].2.as_deref(), Some("John Smith"));
        assert_eq!(users[1].2.as_deref(), Some("Jane Doe"), "base64 displayName");
        assert_eq!(users[3].2.as_deref(), Some("Red"), "escapes stripped from the display name");
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::DomainInfo(d) if d.dns_name == "ironclad.htb" && d.base_dn.as_deref() == Some("DC=ironclad,DC=htb"))));
        assert_clean(&recs);
        // a DN outside any domain still gives its users, without a domain
        let recs = run_bytes("ldif_users", &l, ldap_svc("10.0.0.10"), b"dn: uid=root,ou=x,o=corp\nuid: root\n");
        assert_eq!(users_of(&recs), vec![("root".to_string(), None, None)]);
        assert!(!facts(&recs).iter().any(|f| matches!(f, Fact::DomainInfo(_))));
        fuzz("ldif_users", &l, ldap_svc("10.0.0.10"), ldif.as_bytes());
    }

    #[test]
    fn dn_suffix_and_rdns() {
        assert_eq!(dn_rdns(r"cn=Doe\, Jane,ou=People,dc=forge,dc=lab"), vec![r"cn=Doe\, Jane", "ou=People", "dc=forge", "dc=lab"]);
        assert_eq!(dc_suffix("uid=jdoe,ou=People,dc=forge,dc=lab"), Some(("dc=forge,dc=lab".to_string(), "forge.lab".to_string())));
        assert_eq!(dc_suffix("DC=corp, DC=local"), Some(("DC=corp,DC=local".to_string(), "corp.local".to_string())));
        assert_eq!(dc_suffix("uid=x,dc=lab"), None, "a single label is no domain");
        assert_eq!(dc_suffix("uid=x,o=corp"), None);
        assert_eq!(dc_suffix("uid=x,dc=a b,dc=lab"), None);
        assert_eq!(dc_suffix(""), None);
    }

    #[test]
    fn b64_decodes() {
        assert_eq!(b64("REM9Y29ycCxEQz1sb2NhbA==").unwrap(), b"DC=corp,DC=local");
        assert_eq!(b64("YQ").unwrap(), b"a");
        assert!(b64("not*base64").is_none());
        assert_eq!(dn_to_domain("CN=Configuration,DC=corp,DC=local"), None);
        assert_eq!(dn_to_domain("dc=forge, dc=lab").as_deref(), Some("forge.lab"));
    }
}
