//! Generic ownership values that never count as evidence: privacy registrants, CA/cloud/CDN/hosting/
//! SaaS org names and their ASNs, shared NS providers; plus HTB's player VPN pools and the
//! name-suffix tables the hosts actor uses.

/// HTB player pools added to `OperatorEnv.vpn_client_pools` when the seed is in HTB's machine
/// ranges. The other players live here, so nothing in these is ever touched. `10.10.14.0/23` was
/// confirmed on the Kali VM; `10.10.16.0/20` comes from HTB's public VPN documentation.
pub static HTB_CLIENT_POOLS: &[&str] = &["10.10.14.0/23", "10.10.16.0/20"];

/// HTB machine ranges that trigger `HTB_CLIENT_POOLS`. The Pro Lab, Fortress and Endgame ranges
/// are routes HTB pushes over tun0 (seen on the VM: 10.10.110.0/24, 10.13.37.0/24, 10.13.38.0/24
/// via 10.10.14.1).
pub static HTB_MACHINE_RANGES: &[&str] = &["10.129.0.0/16", "10.10.10.0/23", "10.10.11.0/24", "10.10.110.0/24", "10.13.37.0/24", "10.13.38.0/24"];

/// Lab suffixes: written to `/etc/hosts` with no reserved-suffix restriction, and still written
/// when the operator's resolver can't be reached.
pub static LAB_SUFFIXES: &[&str] = crate::lane::derive::LAB_SUFFIXES;

/// Reserved internal suffixes: a name under one is written only when that exact domain is in the
/// seed's org evidence chain from a non-SAN source.
pub static RESERVED_SUFFIXES: &[&str] = &["corp", "internal", "local", "lan", "home.arpa"];

/// Generic org phrases, matched on whole words of the normalised value. Privacy registrants,
/// CAs, cloud, CDN, hosting and SaaS operators: none of these ever links two domains to one org.
static GENERIC_ORG_PHRASES: &[&str] = &[
    // privacy / redaction
    "redacted for privacy",
    "redacted",
    "domains by proxy",
    "privacy service",
    "privacy protect",
    "privacyprotect",
    "privacy guardian",
    "withheld for privacy",
    "whoisguard",
    "whois privacy",
    "contact privacy",
    "perfect privacy",
    "domain privacy",
    "data protected",
    "not disclosed",
    "statutory masking",
    "identity protection",
    "registration private",
    "gdpr masked",
    "on behalf of",
    "proxy protection",
    "super privacy",
    "private registration",
    // cloud / CDN / hosting
    "amazon",
    "aws",
    "microsoft",
    "azure",
    "google",
    "cloudflare",
    "akamai",
    "fastly",
    "digitalocean",
    "digital ocean",
    "ovh",
    "hetzner",
    "linode",
    "oracle",
    "github",
    "vercel",
    "netlify",
    "heroku",
    "shopify",
    "zendesk",
    "atlassian",
    "hubspot",
    "salesforce",
    "godaddy",
    "go daddy",
    "namecheap",
    "squarespace",
    "wix com",
    "automattic",
    "wp engine",
    "wpengine",
    "rackspace",
    "vultr",
    "choopa",
    "ionos",
    "1 1 internet",
    "alibaba",
    "tencent",
    "leaseweb",
    "contabo",
    "scaleway",
    "online sas",
    "edgecast",
    "limelight",
    "stackpath",
    "imperva",
    "incapsula",
    "sucuri",
    "bunny",
    "cdn77",
    "hostinger",
    "bluehost",
    "hostgator",
    "unified layer",
    "dreamhost",
    "a2 hosting",
    "inmotion",
    "liquid web",
    "facebook",
    "meta platforms",
    "apple",
    "yahoo",
    "markmonitor",
    "csc corporate domains",
    "network solutions",
    "tucows",
    "gandi",
    "dynadot",
    "porkbun",
    "enom",
    "public interest registry",
    // certificate authorities
    "let s encrypt",
    "lets encrypt",
    "internet security research group",
    "isrg",
    "digicert",
    "sectigo",
    "comodo",
    "globalsign",
    "entrust",
    "geotrust",
    "thawte",
    "rapidssl",
    "symantec",
    "verisign",
    "zerossl",
    "buypass",
    "certum",
    "identrust",
    "trustwave",
    "starfield",
    "quovadis",
    "swisssign",
    "actalis",
    "harica",
    "ssl com",
    "google trust services",
    // registries and reserved space (RDAP of a private or reserved address)
    "internet assigned numbers authority",
    "iana",
    "private use",
    "special use",
    "reserved",
    "ripe ncc",
    "arin",
    "apnic",
    "lacnic",
    "afrinic",
    // generic placeholders (not openssl's `Internet Widgits Pty Ltd` default: a generic O= counts as
    // a shared cert, and HTB boxes' own self-signed certs carry that default; it is never ownership
    // evidence anyway, because the cert-O= family ignores self-signed certs)
    "localhost",
    "none",
    "n a",
    "unknown",
    "example",
];

/// Cloud, CDN and hosting ASNs: never an org link.
static GENERIC_ASNS: &[u32] = &[
    16509, 14618, 7224, 8987, 10124, // Amazon / AWS
    8075, 8068, 8069, 12076, 3598, // Microsoft / Azure
    15169, 396982, 19527, 36040, 36384, 43515, 139070, 139190, // Google
    13335, 209242, // Cloudflare
    20940, 16625, 16702, 21342, 32787, 35994, 63949, 34164, // Akamai / Linode
    54113, // Fastly
    14061, // DigitalOcean
    16276, 35540, // OVH
    24940, 213230, 212317, // Hetzner
    31898, 792, 7160, // Oracle
    36459, // GitHub
    396507, // Vercel
    20473, // Vultr / Choopa
    8560, // IONOS
    26496, 398101, // GoDaddy
    46606, // Unified Layer
    32934, // Facebook
    714, 6185, // Apple
    45102, 37963, // Alibaba
    132203, 45090, // Tencent
    60781, 28753, 16265, // Leaseweb
    51167, // Contabo
    12876, // Scaleway
    15133, // Edgecast
    22822, // Limelight
    12989, 33438, // StackPath
    19551, // Incapsula
    30148, // Sucuri
    60068, // CDN77
    47583, // Hostinger
    19871, // Network Solutions
    29169, // Gandi
];

/// Lowercase, `&`/punctuation → spaces, whitespace collapsed; legal-form suffixes kept (they are
/// matched as words). `"Let's Encrypt, Inc."` → `"let s encrypt inc"`.
pub fn normalize_org(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut space = true;
    for c in value.chars().flat_map(|c| c.to_lowercase()) {
        if c.is_alphanumeric() {
            out.push(c);
            space = false;
        } else if !space {
            out.push(' ');
            space = true;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Legal-form words dropped before two org values are compared (`Forge Industries Group A/S` ==
/// `Forge Industries Group`).
static LEGAL_FORMS: &[&str] = &[
    "inc", "incorporated", "llc", "ltd", "limited", "plc", "corp", "corporation", "co", "company", "gmbh", "ag", "a", "s", "as", "aps", "ab", "oy", "bv", "b",
    "v", "nv", "sa", "sas", "sarl", "srl", "spa", "pty", "kg", "kk", "lp", "llp", "the",
];

/// The comparable form of an org value: normalised, legal forms dropped. Empty when nothing is
/// left.
pub fn org_key(value: &str) -> String {
    normalize_org(value).split(' ').filter(|w| !w.is_empty() && !LEGAL_FORMS.contains(w)).collect::<Vec<_>>().join(" ")
}

/// Does `phrase` (already normalised, words separated by one space) occur in `norm` on word
/// boundaries?
fn has_phrase(norm: &str, phrase: &str) -> bool {
    let padded = format!(" {} ", norm);
    padded.contains(&format!(" {} ", phrase))
}

/// Is this org / registrant / issuer value generic (never evidence)? Empty values are generic.
pub fn is_generic_org(value: &str) -> bool {
    let norm = normalize_org(value);
    if org_key(value).is_empty() {
        return true;
    }
    GENERIC_ORG_PHRASES.iter().any(|p| has_phrase(&norm, p))
}

/// CDN/cloud/hosting operators whose certificates are shared between customers (a "known
/// shared/CDN cert"). Matched on the subject `O=` and the issuer.
static SHARED_CERT_PHRASES: &[&str] = &[
    "cloudflare", "akamai", "fastly", "amazon", "google", "microsoft", "incapsula", "imperva", "sucuri", "stackpath", "edgecast", "limelight", "cdn77", "bunny",
    "automattic", "github", "shopify", "squarespace", "wix com", "wp engine", "wpengine", "heroku", "netlify", "vercel", "zendesk", "hubspot",
];

/// Is a certificate with this subject `O=` or issuer a shared/CDN certificate? Placeholder
/// orgs (`Internet Widgits Pty Ltd`, the openssl default many HTB boxes use) are not: they are
/// generic as evidence, but the certificate is still the box's own.
pub fn is_shared_cert_org(value: &str) -> bool {
    let norm = normalize_org(value);
    SHARED_CERT_PHRASES.iter().any(|p| has_phrase(&norm, p))
}

/// Template and placeholder `O=` values (openssl's defaults, "Acme Co", "Test", …), compared on the
/// whole normalised value or its `org_key`, so a real "Acme Steel Works" is not one.
static PLACEHOLDER_ORGS: &[&str] = &[
    "internet widgits pty ltd",
    "internet widgits",
    "default company ltd",
    "default company",
    "some organization",
    "some organisation",
    "some company",
    "acme co",
    "acme",
    "acme inc",
    "acme corp",
    "my company",
    "my company name",
    "my organization",
    "my organisation",
    "your company",
    "yourcompany",
    "company name",
    "company",
    "organization",
    "organisation",
    "org",
    "unspecified",
    "test",
    "testing",
    "test org",
    "test company",
    "example",
    "example inc",
    "example com",
    "demo",
    "dummy",
    "sample",
    "self signed",
    "default",
    "localhost",
    "none",
    "n a",
    "na",
    "unknown",
];

/// Is this a placeholder org value (openssl's `Internet Widgits Pty Ltd`, `Acme Co`, `Test`, ...)?
/// Such an `O=` is never org evidence on either side, but it does not make a certificate shared,
/// so HTB boxes' self-signed certs still bind.
pub fn is_placeholder_org(value: &str) -> bool {
    let norm = normalize_org(value);
    let key = org_key(value);
    key.is_empty() || PLACEHOLDER_ORGS.contains(&norm.as_str()) || PLACEHOLDER_ORGS.contains(&key.as_str()) || has_phrase(&norm, "internet widgits")
}

/// An org value that may count as ownership evidence: neither generic nor a placeholder.
pub fn is_evidence_org(value: &str) -> bool {
    !is_generic_org(value) && !is_placeholder_org(value)
}

/// Is this ASN a cloud, CDN or hosting network (never evidence)? 0 and the private ranges are too.
pub fn is_generic_asn(asn: u32) -> bool {
    asn == 0 || (64512..=65534).contains(&asn) || (4_200_000_000..=4_294_967_294).contains(&asn) || GENERIC_ASNS.contains(&asn)
}

/// Two org values name the same org (both non-generic, equal after `org_key`).
pub fn same_org(a: &str, b: &str) -> bool {
    let (ka, kb) = (org_key(a), org_key(b));
    !ka.is_empty() && ka == kb && is_evidence_org(a) && is_evidence_org(b)
}

/// Is `name` at or under `suffix` (both lowercase A-labels)?
pub fn under(name: &str, suffix: &str) -> bool {
    !suffix.is_empty() && (name == suffix || name.strip_suffix(suffix).is_some_and(|p| p.ends_with('.')))
}

/// Is `name` under a lab suffix?
pub fn is_lab_suffix(name: &str) -> bool {
    crate::lane::derive::is_lab_name(name)
}

/// Is `name` under a reserved internal suffix?
pub fn is_reserved_suffix(name: &str) -> bool {
    RESERVED_SUFFIXES.iter().any(|s| name != *s && under(name, s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_cloud_and_ca_values_are_generic() {
        for v in [
            "REDACTED FOR PRIVACY",
            "Domains By Proxy, LLC",
            "Privacy service provided by Withheld for Privacy ehf",
            "Amazon.com, Inc.",
            "Amazon Technologies Inc.",
            "Microsoft Corporation",
            "Google LLC",
            "Cloudflare, Inc.",
            "Akamai Technologies, Inc.",
            "Let's Encrypt",
            "DigiCert Inc",
            "Sectigo Limited",
            "OVH SAS",
            "Hetzner Online GmbH",
            "Google Trust Services LLC",
            "Internet Assigned Numbers Authority",
            "",
            "Inc.",
        ] {
            assert!(is_generic_org(v), "{:?} must be generic", v);
        }
        // the openssl default on HTB boxes' self-signed certs must not block the binding
        assert!(!is_generic_org("Internet Widgits Pty Ltd"));
        assert!(!is_shared_cert_org("Internet Widgits Pty Ltd"));
        assert!(is_shared_cert_org("Cloudflare, Inc."));
        for v in ["Forge Industries Group", "Anvil Works ApS", "Client Corp A/S", "Novhaus Trading"] {
            assert!(!is_generic_org(v), "{:?} is a real org", v);
        }
    }

    #[test]
    fn words_not_substrings() {
        // "ovh" inside "Novhaus" is not OVH; "aws" inside "Lawson" is not AWS
        assert!(!is_generic_org("Novhaus ApS"));
        assert!(!is_generic_org("Lawson Steel"));
        assert!(is_generic_org("OVH Hosting"));
    }

    #[test]
    fn org_keys_ignore_legal_forms_and_punctuation() {
        assert_eq!(org_key("Forge Industries Group A/S"), "forge industries group");
        assert_eq!(org_key("FORGE  Industries Group, Inc."), "forge industries group");
        assert!(same_org("Client Corp A/S", "client corp"));
        assert!(!same_org("Microsoft Corporation", "Microsoft Corp"), "generic values never match");
        assert!(!same_org("Forge Industries", "Forgeworks Trading Ltd"));
        assert!(!same_org("Internet Widgits Pty Ltd", "Internet Widgits Pty Ltd"), "placeholders never match");
    }

    #[test]
    fn placeholders_are_never_evidence_but_do_not_make_a_cert_shared() {
        for v in ["Internet Widgits Pty Ltd", "Default Company Ltd", "Some-Organization", "Acme Co", "ACME", "My Company", "Company Name", "Unspecified", "Organization", "Org", "Test", "N/A", ""] {
            assert!(is_placeholder_org(v), "{:?} is a placeholder", v);
            assert!(!is_evidence_org(v), "{:?}", v);
        }
        for v in ["Acme Steel Works", "Forge Industries Group", "Testa Logistics ApS", "Organic Foods Ltd"] {
            assert!(!is_placeholder_org(v), "{:?} is a real org", v);
        }
        // D8 still binds HTB boxes' default self-signed certs
        assert!(!is_generic_org("Internet Widgits Pty Ltd") && !is_shared_cert_org("Internet Widgits Pty Ltd"));
    }

    #[test]
    fn cloud_asns_are_generic() {
        for a in [16509, 8075, 15169, 13335, 20940, 54113, 14061, 16276, 24940, 31898, 0, 64512] {
            assert!(is_generic_asn(a), "{}", a);
        }
        assert!(!is_generic_asn(3292));
    }

    #[test]
    fn suffix_tables() {
        assert!(is_lab_suffix("box.htb"));
        assert!(is_lab_suffix("dc01.corp.htb"));
        assert!(!is_lab_suffix("htb"));
        assert!(!is_lab_suffix("forge.lab"));
        assert!(is_reserved_suffix("intranet.corp"));
        assert!(is_reserved_suffix("dc01.corp.local"));
        assert!(is_reserved_suffix("printer.home.arpa"));
        assert!(!is_reserved_suffix("box.htb"));
        assert!(!is_reserved_suffix("corpx.com"));
        assert!(under("a.b.c", "b.c") && under("b.c", "b.c") && !under("ab.c", "b.c"));
    }

    #[test]
    fn htb_tables_parse_and_do_not_overlap() {
        let pools: Vec<ipnet::IpNet> = HTB_CLIENT_POOLS.iter().map(|s| s.parse().unwrap()).collect();
        let machines: Vec<ipnet::IpNet> = HTB_MACHINE_RANGES.iter().map(|s| s.parse().unwrap()).collect();
        for p in &pools {
            for m in &machines {
                assert!(!p.contains(m) && !m.contains(p), "{} overlaps {}", p, m);
            }
        }
        let box_ip: std::net::IpAddr = "10.129.100.177".parse().unwrap();
        assert!(machines.iter().any(|m| m.contains(&box_ip)));
        let me: std::net::IpAddr = "10.10.14.200".parse().unwrap();
        assert!(pools.iter().any(|p| p.contains(&me)));
    }
}
