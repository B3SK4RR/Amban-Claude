//! Merge of a refined fact into the stored one: never overwrite with empty, set-union collections
//! (sorted, capped at 256), scalars by confidence then parser rank, monotone fields one way only.
//! `WebRoot.reach` belongs to the scheduler: only its writes ([`SCHED_PARSER`]) change a non-default.
//! Per-attribute provenance lives in `attrs._src`; other `_` keys are metadata, ignored by identity.
use super::model::{fields, Confidence, Fact, FactKind, Reach};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Parser ranks, higher wins on equal confidence. Parsers not listed rank [`DEFAULT_RANK`]
/// ("everything else that touches the target"); see [`rank`] for the prefixes.
pub static RANK: &[(&str, u8)] = &[
    ("nmap_xml", 30),
    ("tlsx_jsonl", 25),
    ("netexec_smb", 25),
    ("netexec_ldap", 25),
    ("netexec_nfs", 25),
    ("ldif_rootdse", 25),
    ("enum4linux_json", 25),
    ("nerva_json", 20),
    ("httpx_jsonl", 20),
    ("smbclient_list", 20),
    ("smbclient_ls", 20),
    ("ssh_audit_json", 20),
    (SCHED_PARSER, SCHED_RANK),
    ("generic_banner", 10),
    (DERIVED_PARSER, 10),
    (LEGACY_PARSER, 10),
    ("naabu_jsonl", 5),
    ("subfinder_jsonl", 1),
    ("crtsh_json", 1),
    ("rdap_json", 1),
    ("cymru_whois", 1),
];

/// Rank of a parser the table does not name.
pub const DEFAULT_RANK: u8 = 20;

/// Parser id for derivation facts; ids starting with it (`derive:d3`) rank the same.
pub const DERIVED_PARSER: &str = "derive";

/// Parser id stamped on facts copied from the legacy store. It ranks like a derivation, so any
/// live observation refines a migrated value.
pub const LEGACY_PARSER: &str = "legacy_store";

/// Parser id of the scheduler's own writes (`sched:...` ids rank the same): today only
/// `WebRoot.reach` from the hosts actor's outcome. The scheduler upserts the root with its identity
/// fields, the new `reach` and every other attribute empty, so nothing else changes.
pub const SCHED_PARSER: &str = "sched";

/// [`SCHED_PARSER`]'s rank: above every parser. For `reach` it decides regardless of confidence.
pub const SCHED_RANK: u8 = 40;

/// Collections are capped at this many entries.
pub const SET_CAP: usize = 256;

/// The per-attribute provenance key inside `attrs`.
pub const SRC_KEY: &str = "_src";

/// Rank of a parser id; unknown parsers rank like "everything else that touches the target".
pub fn rank(parser: &str) -> u8 {
    if let Some((_, r)) = RANK.iter().find(|(p, _)| *p == parser) {
        return *r;
    }
    if parser.starts_with("netexec_") {
        25
    } else if parser.strip_prefix(SCHED_PARSER).is_some_and(|rest| rest.starts_with(':')) {
        SCHED_RANK
    } else if parser.starts_with(DERIVED_PARSER) {
        10
    } else {
        DEFAULT_RANK
    }
}

/// `None`, `""` and empty collections never replace a value.
pub fn is_empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// Metadata keys (`_src`, `_legacy`, …): not attributes.
pub fn is_meta(key: &str) -> bool {
    key.starts_with('_')
}

/// Compact JSON with object keys sorted at every level, independent of serde_json's map feature.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                write_canonical(&m[k.as_str()], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// `attrs_hash`: SHA-256 (lowercase hex) of the canonical JSON with every metadata key removed.
pub fn attrs_hash(attrs: &Value) -> String {
    let visible = match attrs {
        Value::Object(m) => Value::Object(m.iter().filter(|(k, _)| !is_meta(k)).map(|(k, v)| (k.clone(), v.clone())).collect()),
        other => other.clone(),
    };
    hex::encode(Sha256::digest(canonical_json(&visible).as_bytes()))
}

/// Stamp `_src` on a fresh fact: every non-empty attribute gets `[confidence, rank]`.
pub fn stamp(attrs: &mut Value, conf: Confidence, rank: u8) {
    let Some(m) = attrs.as_object_mut() else { return };
    let src: Map<String, Value> = m.iter().filter(|(k, v)| !is_meta(k) && !is_empty(v)).map(|(k, _)| (k.clone(), Value::from(vec![conf as u8, rank]))).collect();
    m.insert(SRC_KEY.into(), Value::Object(src));
}

fn src_of(src: &Map<String, Value>, field: &str) -> (u8, u8) {
    match src.get(field).and_then(Value::as_array).map(|a| a.as_slice()) {
        Some([c, r]) => (c.as_u64().unwrap_or(0).min(255) as u8, r.as_u64().unwrap_or(0).min(255) as u8),
        _ => (0, 0),
    }
}

/// Merge `new` (a fresh fact's attrs) into `old`. A scalar wins if its confidence is higher, or equal
/// with an equal or higher rank; collections union; empty never overwrites. `WebRoot.reach` is the
/// scheduler's: its value (rank [`SCHED_RANK`]) always wins, and nothing else changes a non-default one.
pub fn merge(kind: FactKind, old: &Value, new: &Value, conf: Confidence, rank: u8) -> Value {
    let empty = Map::new();
    let o = old.as_object().unwrap_or(&empty);
    let n = new.as_object().unwrap_or(&empty);
    let mut src = o.get(SRC_KEY).and_then(Value::as_object).cloned().unwrap_or_default();
    let mut out = Map::new();
    let c = conf as u8;
    for &f in fields(kind) {
        let ov = o.get(f).unwrap_or(&Value::Null);
        let nv = n.get(f).unwrap_or(&Value::Null);
        let (oc, or) = src_of(&src, f);
        let wins = c > oc || (c == oc && rank >= or);
        let wins = if is_reach(kind, f) { reach_wins(ov, or, rank, wins) } else { wins };
        let mv = merge_field(kind, f, ov, nv, wins);
        if mv != *ov {
            let pair = if wins || is_empty(ov) { [c, rank] } else { [oc, or] };
            src.insert(f.into(), Value::from(pair.to_vec()));
        }
        out.insert(f.into(), mv);
    }
    for (k, v) in o.iter().chain(n.iter()).filter(|(k, _)| is_meta(k) && k.as_str() != SRC_KEY) {
        out.insert(k.clone(), v.clone());
    }
    out.insert(SRC_KEY.into(), Value::Object(src));
    Value::Object(out)
}

/// The attributes of a fact seen before its engagement was reopened, under `attrs._prev`:
/// `{ "last_seen": ..., "attrs": { ... } }`.
pub const PREV_KEY: &str = "_prev";

/// A fact from before its engagement was reopened, seen again: the new attributes as they are,
/// nothing merged from `old`, so an old value is never taken for a current one. What `old` said stays
/// readable under [`PREV_KEY`].
pub fn seen_again(kind: FactKind, old: &Value, new: &Value, last_seen: i64) -> Value {
    let empty = Map::new();
    let o = old.as_object().unwrap_or(&empty);
    let mut out = new.as_object().cloned().unwrap_or_default();
    for (k, v) in o.iter().filter(|(k, _)| is_meta(k) && k.as_str() != SRC_KEY && k.as_str() != PREV_KEY) {
        out.entry(k.clone()).or_insert_with(|| v.clone());
    }
    let prev: Map<String, Value> = fields(kind).iter().filter_map(|f| o.get(*f).filter(|v| !is_empty(v) && out.get(*f) != Some(*v)).map(|v| (f.to_string(), v.clone()))).collect();
    if !prev.is_empty() {
        out.insert(PREV_KEY.into(), serde_json::json!({ "last_seen": last_seen, "attrs": prev }));
    }
    Value::Object(out)
}

fn is_reach(kind: FactKind, f: &str) -> bool {
    kind == FactKind::WebRoot && f == "reach"
}

/// The scheduler's `reach` always wins. Anyone else may only replace the default, and only while
/// the scheduler has not set it (its `_src` rank is below [`SCHED_RANK`]).
fn reach_wins(stored: &Value, stored_rank: u8, rank: u8, wins: bool) -> bool {
    if rank >= SCHED_RANK {
        return true;
    }
    let default = serde_json::to_value(Reach::default()).unwrap_or(Value::Null);
    wins && stored_rank < SCHED_RANK && (is_empty(stored) || *stored == default)
}

const SHARE_ACCESS: &[&str] = &["unknown", "listed", "read", "read_write"];
const SEVERITY: &[&str] = &["unknown", "info", "low", "medium", "high", "critical"];

fn merge_field(kind: FactKind, f: &str, o: &Value, n: &Value, wins: bool) -> Value {
    if is_empty(n) {
        return o.clone();
    }
    if is_empty(o) {
        return n.clone();
    }
    match (kind, f) {
        (FactKind::Share, "access") => max_by_order(o, n, SHARE_ACCESS),
        (FactKind::Vuln, "severity") => max_by_order(o, n, SEVERITY),
        (FactKind::Vuln, "kev" | "poc") => Value::Bool(o.as_bool().unwrap_or(false) || n.as_bool().unwrap_or(false)),
        (FactKind::Service | FactKind::Unmatched, "canon") if n == "unknown" => o.clone(),
        (FactKind::Service | FactKind::Unmatched, "canon") if o == "unknown" => n.clone(),
        _ => match (o, n) {
            (Value::Array(a), Value::Array(b)) => union(a, b),
            (Value::Object(a), Value::Object(b)) if (kind, f) == (FactKind::Service, "scripts") => {
                let mut m = a.clone();
                for (k, v) in b {
                    if wins || !m.contains_key(k) {
                        m.insert(k.clone(), v.clone());
                    }
                }
                Value::Object(m)
            }
            _ if wins => n.clone(),
            _ => o.clone(),
        },
    }
}

fn max_by_order(o: &Value, n: &Value, order: &[&str]) -> Value {
    let pos = |v: &Value| v.as_str().and_then(|s| order.iter().position(|x| *x == s));
    match (pos(o), pos(n)) {
        (Some(a), Some(b)) if b > a => n.clone(),
        (None, Some(_)) => n.clone(),
        _ => o.clone(),
    }
}

/// Set union: deduplicated, sorted by canonical JSON, capped at [`SET_CAP`].
fn union(a: &[Value], b: &[Value]) -> Value {
    let mut all: Vec<(String, Value)> = a.iter().chain(b.iter()).map(|v| (canonical_json(v), v.clone())).collect();
    all.sort_by(|x, y| x.0.cmp(&y.0));
    all.dedup_by(|x, y| x.0 == y.0);
    all.truncate(SET_CAP);
    Value::Array(all.into_iter().map(|(_, v)| v).collect())
}

/// Re-read merged attrs through the typed struct, so sets come out sorted and deduplicated the way
/// serde writes them; metadata keys are carried over. `None` if the attrs no longer fit the kind.
pub fn normalize(kind: FactKind, attrs: &Value) -> Option<Value> {
    let fact = Fact::from_row(kind, attrs).ok()?;
    let mut out = fact.to_attrs();
    if let (Some(dst), Some(src)) = (out.as_object_mut(), attrs.as_object()) {
        for (k, v) in src.iter().filter(|(k, _)| is_meta(k)) {
            dst.insert(k.clone(), v.clone());
        }
    }
    Some(out)
}

/// The fields whose values differ between two attrs objects (missing = null).
pub fn changed_fields(kind: FactKind, old: &Value, new: &Value) -> Vec<&'static str> {
    fields(kind)
        .iter()
        .copied()
        .filter(|f| {
            let a = old.get(*f).unwrap_or(&Value::Null);
            let b = new.get(*f).unwrap_or(&Value::Null);
            canonical_json(a) != canonical_json(b)
        })
        .collect()
}

/// The metadata keys of `attrs` other than `_src`, for detecting metadata-only changes.
pub fn meta_of(attrs: &Value) -> Map<String, Value> {
    attrs.as_object().map(|m| m.iter().filter(|(k, _)| is_meta(k) && k.as_str() != SRC_KEY).map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::super::model::*;
    use super::*;
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::IpAddr;

    fn ip() -> IpAddr {
        "10.129.100.177".parse().unwrap()
    }

    fn service(product: &str, version: &str, canon: &str, cpe: &[&str]) -> Value {
        Fact::Service(Service {
            ip: ip(),
            port: 22,
            proto: Proto::Tcp,
            canon: canon.into(),
            name: "ssh".into(),
            product: product.into(),
            version: version.into(),
            extra: String::new(),
            tunnel: String::new(),
            cpe: cpe.iter().map(|s| s.to_string()).collect(),
            scripts: BTreeMap::new(),
            fingerprint: String::new(),
        })
        .to_attrs()
    }

    fn stored(attrs: Value, conf: Confidence, parser: &str) -> Value {
        let mut a = attrs;
        stamp(&mut a, conf, rank(parser));
        a
    }

    fn run(kind: FactKind, old: &Value, new: Value, conf: Confidence, parser: &str) -> Value {
        normalize(kind, &merge(kind, old, &new, conf, rank(parser))).unwrap()
    }

    #[test]
    fn ranks() {
        assert_eq!(rank("nmap_xml"), 30);
        assert_eq!(rank("netexec_smb"), 25);
        assert_eq!(rank("netexec_future"), 25);
        assert_eq!(rank("nerva_json"), 20);
        assert_eq!(rank("katana_jsonl"), DEFAULT_RANK);
        assert_eq!(rank("derive:d3"), 10);
        assert_eq!(rank(LEGACY_PARSER), 10);
        assert_eq!(rank("naabu_jsonl"), 5);
        assert_eq!(rank("crtsh_json"), 1);
    }

    #[test]
    fn never_overwrite_with_empty() {
        let old = stored(service("OpenSSH", "9.6p1", "ssh", &["cpe:/a:openbsd:openssh:9.6p1"]), Confidence::Observed, "nmap_xml");
        // a later, even better source with empty product/version/cpe changes nothing
        let m = run(FactKind::Service, &old, service("", "", "ssh", &[]), Confidence::Observed, "nmap_xml");
        assert_eq!(m["product"], "OpenSSH");
        assert_eq!(m["version"], "9.6p1");
        assert_eq!(m["cpe"], json!(["cpe:/a:openbsd:openssh:9.6p1"]));
        assert!(changed_fields(FactKind::Service, &old, &m).is_empty());
    }

    #[test]
    fn refinement_by_rank_and_confidence() {
        // nerva first, nmap -sV refines it
        let old = stored(service("OpenSSH", "", "ssh", &[]), Confidence::Observed, "nerva_json");
        let m = run(FactKind::Service, &old, service("OpenSSH", "9.6p1 Ubuntu", "ssh", &["cpe:/a:openbsd:openssh:9.6p1"]), Confidence::Observed, "nmap_xml");
        assert_eq!(m["version"], "9.6p1 Ubuntu");
        assert_eq!(changed_fields(FactKind::Service, &old, &m), vec!["version", "cpe"]);
        assert_eq!(m["_src"]["version"], json!([2, 30]));
        // a lower-rank guess no longer overwrites the nmap value
        let m2 = run(FactKind::Service, &m, service("Dropbear", "2022", "ssh", &[]), Confidence::Observed, "naabu_jsonl");
        assert_eq!(m2["product"], "OpenSSH");
        assert_eq!(m2["version"], "9.6p1 Ubuntu");
        // equal rank: the newer value wins
        let m3 = run(FactKind::Service, &m, service("OpenSSH", "9.7", "ssh", &[]), Confidence::Observed, "nmap_xml");
        assert_eq!(m3["version"], "9.7");
        // higher confidence beats a higher rank: an Observed low-rank value replaces a Reported one
        let rep = stored(service("Apache", "2.2", "http", &[]), Confidence::Reported, "nmap_xml");
        let m4 = run(FactKind::Service, &rep, service("nginx", "1.24", "http", &[]), Confidence::Observed, "naabu_jsonl");
        assert_eq!(m4["product"], "nginx");
        // and a Reported source never replaces an Observed one, whatever its rank
        let m5 = run(FactKind::Service, &m4, service("IIS", "10", "http", &[]), Confidence::Reported, "nmap_xml");
        assert_eq!(m5["product"], "nginx");
    }

    #[test]
    fn collections_are_unions_sorted_and_capped() {
        let cert = |sans: &[&str], by: &[(&str, u16)]| {
            Fact::Cert(Cert {
                sha256: "ab".into(),
                served_by: by.iter().map(|(i, p)| (i.parse().unwrap(), *p)).collect(),
                cn: None,
                sans: sans.iter().map(|s| s.to_string()).collect(),
                org: None,
                issuer: None,
                not_after: None,
                self_signed: false,
            })
            .to_attrs()
        };
        let old = stored(cert(&["www.box.htb"], &[("10.0.0.5", 443)]), Confidence::Observed, "tlsx_jsonl");
        // lower rank and lower confidence still only add to a set
        let m = run(FactKind::Cert, &old, cert(&["box.htb", "www.box.htb"], &[("10.0.0.6", 8443)]), Confidence::Reported, "crtsh_json");
        assert_eq!(m["sans"], json!(["box.htb", "www.box.htb"]));
        assert_eq!(m["served_by"], json!([["10.0.0.5", 443], ["10.0.0.6", 8443]]), "every sighting kept");
        // Hostname.via and Share.entries_sample (a Vec) too
        let host = |via: &[HostnameSource]| Fact::Hostname(Hostname { fqdn: "box.htb".into(), via: via.iter().copied().collect() }).to_attrs();
        let m = run(FactKind::Hostname, &stored(host(&[HostnameSource::Redirect]), Confidence::Observed, "httpx_jsonl"), host(&[HostnameSource::CertSan]), Confidence::Observed, "tlsx_jsonl");
        assert_eq!(m["via"], json!(["cert_san", "redirect"]));
        // cap
        let many: Vec<String> = (0..300).map(|i| format!("n{:03}.box.htb", i)).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let m = run(FactKind::Cert, &old, cert(&refs, &[]), Confidence::Observed, "tlsx_jsonl");
        assert_eq!(m["sans"].as_array().unwrap().len(), SET_CAP);
    }

    #[test]
    fn monotone_fields() {
        let share = |access: ShareAccess| {
            Fact::Share(Share { ip: ip(), proto: ShareProto::Smb, name: "Public".into(), share_type: None, comment: None, access, via: None, entries_sample: vec![], entry_count: None })
                .to_attrs()
        };
        let old = stored(share(ShareAccess::Read), Confidence::Observed, "smbclient_ls");
        // a better source saying "listed" cannot lower Read
        let m = run(FactKind::Share, &old, share(ShareAccess::Listed), Confidence::Observed, "netexec_smb");
        assert_eq!(m["access"], "read");
        // a worse source saying read_write raises it
        let m = run(FactKind::Share, &m, share(ShareAccess::ReadWrite), Confidence::Reported, "crtsh_json");
        assert_eq!(m["access"], "read_write");

        let vuln = |sev: Severity, kev: bool| {
            Fact::Vuln(Vuln {
                ip: ip(),
                port: Some(80),
                web_root: None,
                source: "vulnx".into(),
                reference: "CVE-1".into(),
                title: "t".into(),
                cves: BTreeSet::new(),
                severity: sev,
                kev,
                poc: false,
                template: None,
                epss: None,
            })
            .to_attrs()
        };
        let old = stored(vuln(Severity::High, true), Confidence::Observed, "vulnx_json");
        let m = run(FactKind::Vuln, &old, vuln(Severity::Low, false), Confidence::Observed, "nmap_xml");
        assert_eq!(m["severity"], "high");
        assert_eq!(m["kev"], true, "kev is an OR");
        let m = run(FactKind::Vuln, &m, vuln(Severity::Critical, false), Confidence::Reported, "rdap_json");
        assert_eq!(m["severity"], "critical");

        // canon never goes back to "unknown", even from nmap
        let old = stored(service("", "", "http", &[]), Confidence::Observed, "nerva_json");
        let m = run(FactKind::Service, &old, service("", "", "unknown", &[]), Confidence::Observed, "nmap_xml");
        assert_eq!(m["canon"], "http");
        let old = stored(service("", "", "unknown", &[]), Confidence::Observed, "nmap_xml");
        let m = run(FactKind::Service, &old, service("", "", "ssh", &[]), Confidence::Reported, "naabu_jsonl");
        assert_eq!(m["canon"], "ssh");
    }

    #[test]
    fn scripts_map_union_and_metadata_carry_over() {
        let with = |k: &str, v: &str| {
            let mut a = service("OpenSSH", "9", "ssh", &[]);
            a["scripts"] = json!({ k: v });
            a
        };
        let mut old = stored(with("ssh-hostkey", "rsa"), Confidence::Observed, "nmap_xml");
        old["_legacy"] = json!({ "proto": "tcp" });
        let m = run(FactKind::Service, &old, with("ssh2-enum-algos", "kex"), Confidence::Observed, "nerva_json");
        assert_eq!(m["scripts"], json!({ "ssh-hostkey": "rsa", "ssh2-enum-algos": "kex" }));
        assert_eq!(m["_legacy"], json!({ "proto": "tcp" }));
        assert_eq!(attrs_hash(&m), attrs_hash(&normalize(FactKind::Service, &m).unwrap()));
        let mut no_meta = m.clone();
        no_meta.as_object_mut().unwrap().retain(|k, _| !is_meta(k));
        assert_eq!(attrs_hash(&m), attrs_hash(&no_meta), "metadata never changes the hash");
    }

    /// `reach` is the scheduler's. A parser's default (or any parser value) never overwrites what the
    /// hosts actor's outcome set; the scheduler may change it either way.
    #[test]
    fn web_root_reach_belongs_to_the_scheduler() {
        let root = |reach: Reach, title: Option<&str>| {
            Fact::WebRoot(WebRoot { base_url: "http://box.htb:80".into(), ip: ip(), port: 80, hostname: Some("box.htb".into()), status: Some(200), title: title.map(Into::into), page: None, redirect_target: None, reach })
                .to_attrs()
        };
        assert_eq!(Reach::default(), Reach::Direct);
        assert_eq!(rank(SCHED_PARSER), SCHED_RANK);
        assert_eq!(rank("sched:hosts"), SCHED_RANK);
        assert_eq!(rank("schedule_json"), DEFAULT_RANK, "only `sched` and `sched:…`");
        // vhost-probe's httpx creates the name root with the default
        let parsed = stored(root(Reach::Direct, Some("Box")), Confidence::Observed, "httpx_jsonl");
        // the hosts actor wrote the block: the scheduler sets HostsBlock, the rest untouched
        let mut only_reach = root(Reach::HostsBlock, None);
        only_reach["status"] = Value::Null;
        let m = run(FactKind::WebRoot, &parsed, only_reach.clone(), Confidence::Observed, SCHED_PARSER);
        assert_eq!((m["reach"].as_str(), m["title"].as_str(), m["status"].as_u64()), (Some("hosts_block"), Some("Box"), Some(200)));
        assert_eq!(changed_fields(FactKind::WebRoot, &parsed, &m), vec!["reach"]);
        // the page's hash outlives a tool that doesn't report one: names that share it are scanned once
        let mut hashed = root(Reach::Direct, Some("Box"));
        hashed["page"] = json!("e114f0fd183590ca6ee1af1be5ec0b24");
        let hashed = stored(hashed, Confidence::Observed, "httpx_jsonl");
        assert_eq!(run(FactKind::WebRoot, &hashed, root(Reach::Direct, Some("Box")), Confidence::Observed, "gowitness_jsonl")["page"], "e114f0fd183590ca6ee1af1be5ec0b24");
        // a later probe (same or higher rank, higher confidence even) brings the default back: ignored
        for (conf, parser) in [(Confidence::Observed, "httpx_jsonl"), (Confidence::Observed, "nmap_xml"), (Confidence::Observed, DERIVED_PARSER)] {
            let again = run(FactKind::WebRoot, &m, root(Reach::Direct, Some("Box v2")), conf, parser);
            assert_eq!(again["reach"], "hosts_block", "{}", parser);
            if parser == "httpx_jsonl" {
                assert_eq!(again["title"], "Box v2", "other fields still refine");
            }
        }
        // nor may a parser move it to another non-default value
        let pinned_by_parser = run(FactKind::WebRoot, &m, root(Reach::Pinned, None), Confidence::Observed, "nmap_xml");
        assert_eq!(pinned_by_parser["reach"], "hosts_block");
        // the scheduler can (hosts entry gone → Pinned; the name resolves by itself → Direct),
        // even at a lower confidence than the stored value
        let pinned = run(FactKind::WebRoot, &m, root(Reach::Pinned, None), Confidence::Derived, SCHED_PARSER);
        assert_eq!(pinned["reach"], "pinned");
        let direct = run(FactKind::WebRoot, &pinned, root(Reach::Direct, None), Confidence::Derived, SCHED_PARSER);
        assert_eq!(direct["reach"], "direct");
        assert_eq!(direct["_src"]["reach"], json!([1, SCHED_RANK]), "the scheduler's stamp stays on the field");
        // a Direct the scheduler chose is its decision too: a parser cannot pin it
        let kept = run(FactKind::WebRoot, &direct, root(Reach::Pinned, None), Confidence::Observed, "httpx_jsonl");
        assert_eq!(kept["reach"], "direct");
        // while it is the default, a parser's value still applies the ordinary way
        let first = stored(root(Reach::Direct, None), Confidence::Observed, "httpx_jsonl");
        assert_eq!(run(FactKind::WebRoot, &first, root(Reach::Pinned, None), Confidence::Observed, "httpx_jsonl")["reach"], "pinned");
    }

    #[test]
    fn canonical_json_sorts_keys() {
        assert_eq!(canonical_json(&json!({ "b": 1, "a": { "d": [1, { "z": 0, "y": "x" }], "c": null } })), r#"{"a":{"c":null,"d":[1,{"y":"x","z":0}]},"b":1}"#);
    }
}
