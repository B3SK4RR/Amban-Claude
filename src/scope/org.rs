//! Org identity built from seed-chained evidence only. The seed part (operator-typed IPs and names) is
//! fixed at hunt start; everything else is re-derived from the `FactIndex` by `classify::derive_org`
//! whenever facts arrive, so an exclusion added on reload also shrinks it.
use super::generic;
use crate::fact::validate;
use std::collections::BTreeSet;
use std::net::IpAddr;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrgIdentity {
    pub seed_ips: BTreeSet<IpAddr>,
    /// eTLD+1 via a bundled PSL; for non-public suffixes (.htb, .local, .lan, .internal, .corp, …)
    /// the last two labels
    pub registrable_domains: BTreeSet<String>,
    /// non-generic O= only
    pub cert_orgs: BTreeSet<String>,
    /// non-cloud/hosting ASNs only
    pub asn_owners: BTreeSet<u32>,
    /// non-generic registrant/netblock orgs only
    pub rdap_orgs: BTreeSet<String>,
}

impl OrgIdentity {
    /// The seed identity for an IP seed: just the IP.
    pub fn for_ip(ip: IpAddr) -> OrgIdentity {
        OrgIdentity { seed_ips: BTreeSet::from([ip.to_canonical()]), ..OrgIdentity::default() }
    }

    /// The seed identity for an operator-typed hostname or URL host: its registrable domain, plus the
    /// IP when one was given with `--ip` or resolved.
    pub fn for_name(name: &str, ip: Option<IpAddr>) -> OrgIdentity {
        let mut org = OrgIdentity::default();
        if let Some(d) = registrable_domain(name) {
            org.registrable_domains.insert(d);
        }
        if let Some(ip) = ip {
            org.seed_ips.insert(ip.to_canonical());
        }
        org
    }

    /// Is `name`'s registrable domain one of the org's (seed-bound)?
    pub fn binds(&self, name: &str) -> bool {
        registrable_domain(name).is_some_and(|d| self.registrable_domains.contains(&d))
    }

    /// Does `org` (a cert `O=` or an RDAP org) name this org? Generic values never do.
    pub fn has_org(&self, org: &str) -> bool {
        let key = generic::org_key(org);
        !key.is_empty() && generic::is_evidence_org(org) && (self.cert_orgs.contains(&key) || self.rdap_orgs.contains(&key))
    }
}

/// What the derivation learned besides `OrgIdentity` itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrgChain {
    /// Domains in the org evidence chain from a **non-SAN** source (operator, NTLM/AD/LDAP of a
    /// seed-chained host, a redirect from a seed-chained web root). A name under a reserved or
    /// operator-resolver suffix is written to hosts only when it is at or under one of these.
    pub exact_domains: BTreeSet<String>,
    /// Public registrable domains whose only seed-bound source is a certificate SAN/CN: a Reported
    /// subsidiary signal, not seed-bound.
    pub reported_san: BTreeSet<String>,
    /// Registrable domains that joined `registrable_domains` through the subsidiary rule; kept so
    /// `classify` can name the reason.
    pub subsidiaries: BTreeSet<String>,
}

/// Canonical form of a name (lowercase A-label, no trailing dot), or `None` if it is not a
/// hostname (single labels allowed: NetBIOS names).
pub fn canonical_name(name: &str) -> Option<String> {
    validate::hostname(name, true).ok()
}

/// The registrable domain: eTLD+1 through the bundled PSL for public suffixes, the last two labels
/// for everything else (`.htb`, `.local`, `.lab`, ...). `None` for single labels, IPs, public
/// suffixes themselves and invalid names. The PSL logic is `lane::derive::registrable`.
pub fn registrable_domain(name: &str) -> Option<String> {
    let n = canonical_name(name)?;
    crate::lane::derive::registrable(&n)
}

/// Does `name` end in a suffix the Public Suffix List knows (a real, public DNS name)?
pub fn is_public_name(name: &str) -> bool {
    crate::lane::derive::is_public_name(name)
}

/// Is `name` itself a public suffix (`com`, `co.uk`, `github.io`)? Such a name is no org's.
pub fn is_public_suffix(name: &str) -> bool {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    psl::suffix(n.as_bytes()).is_some_and(|s| s.is_known() && s.as_bytes() == n.as_bytes())
}

/// The parent domain of a name, when it still has at least two labels (`dc01.corp.local` →
/// `corp.local`; `box.htb` → `None`).
pub fn parent_domain(name: &str) -> Option<String> {
    let (_, rest) = name.split_once('.')?;
    rest.contains('.').then(|| rest.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domains_public_and_internal() {
        assert_eq!(registrable_domain("www.example.co.uk").as_deref(), Some("example.co.uk"));
        assert_eq!(registrable_domain("WWW.Example.COM.").as_deref(), Some("example.com"));
        assert_eq!(registrable_domain("box.htb").as_deref(), Some("box.htb"));
        assert_eq!(registrable_domain("dev.box.htb").as_deref(), Some("box.htb"));
        assert_eq!(registrable_domain("dc01.corp.local").as_deref(), Some("corp.local"));
        assert_eq!(registrable_domain("mon01.ops.forge.lab").as_deref(), Some("forge.lab"));
        assert_eq!(registrable_domain("ns-123.awsdns-45.com").as_deref(), Some("awsdns-45.com"));
        assert_eq!(registrable_domain("DC01"), None);
        assert_eq!(registrable_domain("10.0.0.1"), None);
        assert_eq!(registrable_domain("co.uk"), None);
        assert_eq!(registrable_domain("bad name.com"), None);
    }

    #[test]
    fn public_names_and_suffixes() {
        assert!(is_public_name("www.client.com"));
        assert!(is_public_name("a.b.github.io"));
        assert!(!is_public_name("box.htb"));
        assert!(!is_public_name("forge.lab"));
        assert!(!is_public_name("intranet.corp"));
        assert!(!is_public_name("dc01.corp.local"));
        assert!(is_public_suffix("com") && is_public_suffix("co.uk") && is_public_suffix("github.io"));
        assert!(!is_public_suffix("example.com"));
    }

    #[test]
    fn parents() {
        assert_eq!(parent_domain("dc01.corp.local").as_deref(), Some("corp.local"));
        assert_eq!(parent_domain("box.htb"), None);
        assert_eq!(parent_domain("box"), None);
    }

    #[test]
    fn seeds_and_binding() {
        let org = OrgIdentity::for_name("www.box.htb", Some("10.129.100.177".parse().unwrap()));
        assert!(org.binds("dev.box.htb") && !org.binds("box2.htb"));
        assert!(org.seed_ips.contains(&"10.129.100.177".parse::<IpAddr>().unwrap()));
        let mut org = OrgIdentity::for_ip("::ffff:10.0.0.1".parse().unwrap());
        assert!(org.seed_ips.contains(&"10.0.0.1".parse::<IpAddr>().unwrap()), "IPv4-mapped folded");
        org.cert_orgs.insert(generic::org_key("Forge Industries Group"));
        assert!(org.has_org("FORGE Industries Group A/S"));
        assert!(!org.has_org("Microsoft Corporation"));
        // a placeholder that slipped into the set still never matches
        org.cert_orgs.insert(generic::org_key("Internet Widgits Pty Ltd"));
        assert!(!org.has_org("Internet Widgits Pty Ltd"));
    }
}
