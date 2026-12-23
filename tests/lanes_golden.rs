//! Golden argv for every lane in `lanes/default.toml`, plus adversarial-value, pin-or-skip, SNMP and
//! DNS-resolver tests. Fixtures go through the real trigger code first, so one that would not fire
//! its lane fails the test. Regenerate the golden file: `BLESS_LANES=1 cargo test --test lanes_golden
//! golden_argv`.
use beskar::fact::model::*;
use beskar::fact::store::{Novelty, StoredFact, UpsertResult};
use beskar::fact::FactIndex;
use beskar::lane::loader;
use beskar::lane::model::*;
use beskar::lane::render::{self, RenderCtx, RenderError, Rendered};
use beskar::lane::trigger::{self, EvalCtx};
use beskar::tools;
use beskar::tools::profile::{ProxyStyle, ToolProfile};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

const V4: &str = "10.129.100.177";
const V4_PUBLIC: &str = "203.0.113.7";
const V6: &str = "2001:db8::77";
const PROXY: &str = "socks5://127.0.0.1:1080";
const LANE_DIR: &str = "/data/loot/7/12";
const NAME: &str = "dev.box.htb";
const DOMAIN_INTERNAL: &str = "box.htb";
const DOMAIN_PUBLIC: &str = "acme.com";
const GOLDEN: &str = "tests/fixtures/lanes/argv.golden";
/// A lab-shaped Redis key (`forge:sso:backend`), percent-encoded as key urls carry it.
const REDIS_KEY: &str = "forge%3Asso%3Abackend";

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

fn lanes() -> LaneSet {
    loader::load_str(loader::BUILTIN).unwrap_or_else(|e| panic!("lanes/default.toml: {}", e))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fam {
    V4,
    V6,
}

impl Fam {
    fn ip(self) -> &'static str {
        match self {
            Fam::V4 => V4,
            Fam::V6 => V6,
        }
    }
    fn tag(self) -> &'static str {
        match self {
            Fam::V4 => "v4",
            Fam::V6 => "v6",
        }
    }
}

fn url_host(ip: &str) -> String {
    if ip.contains(':') {
        format!("[{}]", ip)
    } else {
        ip.to_string()
    }
}

fn mode_name(m: Mode) -> &'static str {
    m.into()
}

/// A realistic port for a service canon (the fixtures read better than port 8443 everywhere).
fn port_for(canon: &str) -> u16 {
    match canon {
        "ftp" => 21,
        "ssh" => 22,
        "telnet" => 23,
        "smtp" => 25,
        "dns" => 53,
        "http" => 80,
        "pop3" => 110,
        "rpc" => 111,
        "ntp" => 123,
        "imap" => 143,
        "snmp" => 161,
        "ldap" => 389,
        "https" => 443,
        "smb" => 445,
        "submission" => 587,
        "rsync" => 873,
        "imaps" => 993,
        "pop3s" => 995,
        "rmiregistry" | "java-rmi" => 1099,
        "ms-sql-s" => 1433,
        "oracle-tns" => 1521,
        "nfs" => 2049,
        "docker" => 2375,
        "http-proxy" | "squid-http" | "squid" => 3128,
        "mysql" => 3306,
        "rdp" => 3389,
        "postgresql" => 5432,
        "amqp" => 5672,
        "vnc" => 5900,
        "couchdb" => 5984,
        "x11" => 6000,
        "redis" => 6379,
        "ajp13" => 8009,
        "cassandra" => 9042,
        "memcached" | "memcache" => 11211,
        "mongodb" => 27017,
        "unknown" => 31337,
        _ => 8443,
    }
}

/// Default attrs of a fact of `kind` about `ip`, before the lane's clauses are applied.
fn base_attrs(kind: FactKind, ip: &str) -> Value {
    let root = format!("https://{}:443", url_host(ip));
    match kind {
        FactKind::Host => json!({"ip": ip, "provider": null, "cdn": false}),
        FactKind::Port => json!({"ip": ip, "port": 8443, "proto": "tcp", "state": "open"}),
        FactKind::Service => json!({
            "ip": ip, "port": 0, "proto": "tcp", "canon": "http", "name": "http", "product": "Apache httpd",
            "version": "2.4.49", "extra": "", "tunnel": "", "cpe": ["cpe:/a:apache:http_server:2.4.49"],
            "scripts": {}, "fingerprint": ""
        }),
        FactKind::Hostname => json!({"fqdn": NAME, "via": ["redirect"]}),
        FactKind::Resolution => json!({"name": NAME, "ip": ip, "via": "target_dns"}),
        FactKind::Nameserver => json!({"domain": DOMAIN_INTERNAL, "ip": ip, "host": "ns1.box.htb"}),
        FactKind::Domain => json!({"name": DOMAIN_INTERNAL, "kind": "internal"}),
        FactKind::DomainInfo => json!({
            "dns_name": DOMAIN_INTERNAL, "netbios": "BOX", "sid": null, "functional_level": null, "forest": null,
            "base_dn": "dc=box,dc=htb"
        }),
        FactKind::Vhost => json!({"ip": ip, "port": 80, "hostname": NAME}),
        FactKind::WebRoot => json!({
            "base_url": root, "ip": ip, "port": 443, "hostname": null, "status": 200, "title": null,
            "redirect_target": null, "reach": "direct"
        }),
        FactKind::Tech => json!({"web_root": root, "name": "wordpress", "version": null}),
        FactKind::Share => json!({
            "ip": ip, "proto": "smb", "name": "Public", "share_type": "Disk", "comment": null, "access": "read",
            "via": "null", "entries_sample": [], "entry_count": null
        }),
        FactKind::Loot => json!({
            "path": "/data/loot/7/31/files/Public/notes.docx", "kind": "document",
            "origin": format!("smb://{}/Public/notes.docx", url_host(ip)), "size": 4
        }),
        FactKind::Cred => json!({"ip": ip, "service": "snmp", "principal": "", "secret": "public", "kind": "community_string"}),
        FactKind::Access => json!({"ip": ip, "port": 21, "principal": "anonymous", "level": "anonymous"}),
        FactKind::Misconfig => json!({"ip": ip, "port": 443, "kind": "git_exposed", "detail": ""}),
        FactKind::Unmatched => json!({"ip": ip, "port": 31337, "proto": "tcp", "canon": "unknown"}),
        FactKind::Url => json!({"url": format!("https://{}:443/backup/notes.txt", url_host(ip)), "status": 200, "kind": "file"}),
        other => panic!("no fixture for a {:?} fact", other),
    }
}

fn set_attr(attrs: &mut Value, a: &str, v: Value) {
    if attrs[a].is_array() && !v.is_array() {
        attrs[a] = json!([v]);
    } else {
        attrs[a] = v;
    }
}

/// Make `attrs` satisfy `clauses` (the result is checked with `trigger::pat_matches`).
fn apply(attrs: &mut Value, kind: FactKind, clauses: &[AttrClause]) {
    for c in clauses {
        apply_one(attrs, kind, c);
    }
    if kind == FactKind::Domain && attrs["kind"] == "public" {
        attrs["name"] = json!(DOMAIN_PUBLIC);
    }
    if kind == FactKind::Service && attrs["port"] == 0 {
        let canon = attrs["canon"].as_str().unwrap_or_default().to_string();
        attrs["port"] = json!(port_for(&canon));
        attrs["name"] = json!(canon);
    }
}

fn apply_one(attrs: &mut Value, kind: FactKind, c: &AttrClause) {
    match c {
        AttrClause::Eq(a, v) => set_attr(attrs, a, v.clone()),
        AttrClause::In(a, vs) => set_attr(attrs, a, vs[0].clone()),
        AttrClause::PortIn(ps) => attrs["port"] = json!(ps[0]),
        AttrClause::Any(cs) => apply_one(attrs, kind, &cs[0]),
        AttrClause::Absent(a) => attrs[a.as_str()] = if attrs[a.as_str()].is_array() { json!([]) } else { Value::Null },
        AttrClause::Exists(a) => match (kind, a.as_str()) {
            (FactKind::WebRoot, "hostname") => {
                attrs["hostname"] = json!(NAME);
                attrs["base_url"] = json!(format!("https://{}:443", NAME));
                attrs["reach"] = json!("hosts_block");
            }
            (FactKind::DomainInfo, "base_dn") => attrs["base_dn"] = json!("dc=box,dc=htb"),
            // a versioned web application (the tech vuln lookups)
            (FactKind::Tech, "version") => attrs["version"] = json!("3.7.0"),
            (_, a) => assert!(!attrs[a].is_null() && attrs[a] != "" && attrs[a] != json!([]), "fixture for {:?} needs a non-empty `{}`", kind, a),
        },
        AttrClause::Matches(a, re) => {
            let ok = |v: &Value| match v {
                Value::Array(xs) => xs.iter().any(|x| x.as_str().is_some_and(|s| re.is_match(s))),
                Value::String(s) => re.is_match(s),
                _ => false,
            };
            // the OSINT lanes only take public IPs: swap the private fixture IP for a public one
            if !ok(&attrs[a.as_str()]) && a == "ip" {
                attrs["ip"] = json!(V4_PUBLIC);
            }
            // the redis lanes take key urls: same host as the fixture's web url
            if !ok(&attrs[a.as_str()]) && a == "url" {
                let u = attrs["url"].as_str().unwrap_or_default().to_string();
                let h = u.split("://").nth(1).and_then(|r| r.rsplit_once(":443")).map(|x| x.0.to_string()).unwrap_or_default();
                // an API status endpoint a script names (web-fetch-endpoint)
                for cand in [format!("redis://{}:6379/0/{}", h, REDIS_KEY), format!("redis://{}:6379/0/{}?type=string", h, REDIS_KEY), format!("https://{}:443/v2/health", h)] {
                    if !ok(&attrs["url"]) {
                        attrs["url"] = json!(cand);
                    }
                }
            }
            assert!(ok(&attrs[a.as_str()]), "no fixture value of `{}` on a {:?} matches {}", a, kind, re);
        }
        AttrClause::Ne(..) | AttrClause::NotIn(..) => {}
    }
}

fn stored(id: i64, kind: FactKind, attrs: &Value) -> StoredFact {
    let fact = Fact::from_row(kind, attrs).unwrap_or_else(|e| panic!("fixture {:?} {}: {}", kind, attrs, e));
    StoredFact {
        id,
        eng: 7,
        rec: FactRecord { fact, prov: Provenance::default(), confidence: Confidence::Observed, depth: 0, scope: ScopeStatus::InScope },
        scope_reason: "explicit".into(),
        first_seen: 1,
        last_seen: 1,
    }
}

/// A claimed instance: the lane, its trigger and its bound facts in `requires` order.
#[derive(Clone)]
struct Inst {
    trigger: StoredFact,
    bound: Vec<StoredFact>,
}

/// Build the trigger (and bindings) for `lane`, run the real trigger evaluation on them and return
/// the first claim's facts. `tweak` edits the trigger's attrs after the lane's clauses were applied.
fn instance_with(lane: &Lane, mode: Mode, fam: Fam, tweak: &dyn Fn(&mut Value)) -> Inst {
    let kind = lane.when.fact;
    let mut t = base_attrs(kind, fam.ip());
    apply(&mut t, kind, &lane.when.attrs);
    // a tech seen on a name root (default-cred twins): the tech's origin is that root's
    let name_root = lane.requires.iter().any(|b| b.pat.fact == FactKind::WebRoot && b.pat.same_identity && b.pat.attrs.iter().any(|c| matches!(c, AttrClause::Exists(a) if a == "hostname")));
    if kind == FactKind::Tech && name_root {
        t["web_root"] = json!(format!("https://{}:443", NAME));
    }
    tweak(&mut t);
    let trigger = stored(1, kind, &t);
    assert!(trigger::pat_matches(&lane.when, &trigger.rec.fact), "{}: fixture does not match `when`: {}", lane.id, t);
    let trig_ip = t["ip"].as_str().unwrap_or(fam.ip()).to_string();
    let mut idx = FactIndex::new();
    idx.insert(trigger.clone());
    for (i, b) in lane.requires.iter().enumerate() {
        let mut a = base_attrs(b.pat.fact, &trig_ip);
        if b.pat.same_identity {
            for f in ["ip", "port"] {
                if !t[f].is_null() && a.get(f).is_some() {
                    a[f] = t[f].clone();
                }
            }
        }
        if b.pat.same_subject && b.pat.fact == FactKind::Tech {
            a["web_root"] = t["base_url"].clone();
        }
        // a url's web root: the same origin, by name when the url names a host
        if (b.pat.same_subject || b.pat.same_identity) && b.pat.fact == FactKind::WebRoot {
            if let Some(u) = t["url"].as_str() {
                let (scheme, rest) = u.split_once("://").unwrap();
                let authority = rest.split('/').next().unwrap();
                let host = authority.rsplit_once(':').map(|x| x.0).unwrap_or(authority);
                if host.parse::<IpAddr>().is_err() && !host.starts_with('[') {
                    a["hostname"] = json!(host);
                    a["base_url"] = json!(format!("{}://{}", scheme, authority));
                    a["reach"] = json!("hosts_block");
                }
            }
        }
        apply(&mut a, b.pat.fact, &b.pat.attrs);
        let f = stored(2 + i as i64, b.pat.fact, &a);
        assert!(trigger::pat_matches(&b.pat, &f.rec.fact), "{}: binding `{}` fixture does not match", lane.id, b.bind);
        idx.insert(f);
    }
    let ctx = EvalCtx { eng: 7, mode, max_depth: 6 };
    let one = LaneSet { lanes: vec![lane.clone()] };
    let claims = match &lane.fallback_for {
        Some(fb) => trigger::fallbacks(&one, &ctx, &fb.lane, fb.on[0], 1, &idx),
        None => trigger::evaluate(&one, &ctx, &UpsertResult { fact_id: 1, novelty: Novelty::New, scope: ScopeStatus::InScope, depth: 0 }, &idx),
    };
    let claim = claims.into_iter().next().unwrap_or_else(|| panic!("{} ({}, {}) does not fire on its fixture {}", lane.id, mode_name(mode), fam.tag(), t));
    let bound: Vec<StoredFact> = claim.bound_fact_ids.iter().map(|id| idx.get(*id).expect("bound fact").clone()).collect();
    let mut trigger = trigger;
    if let Some(attr) = &lane.for_each_attr {
        let el = trigger::for_each_element(&claim.instance_key).expect("for_each element in the key");
        trigger = render::narrow_for_each(&trigger, attr, &el).expect("narrowed trigger");
    }
    Inst { trigger, bound }
}

fn instance(lane: &Lane, mode: Mode, fam: Fam) -> Inst {
    instance_with(lane, mode, fam, &|_| {})
}

fn profile(lane: &Lane) -> ToolProfile {
    tools::def_for(&lane.tool).map(|d| d.profile).unwrap_or(ToolProfile::NONE)
}

/// The default resolvers for a fixture: one in-scope DNS server on the subject's family.
fn default_resolvers(lane: &Lane, fam: Fam) -> Vec<IpAddr> {
    if lane.target == TargetKind::Dns {
        vec![fam.ip().parse().unwrap()]
    } else {
        Vec::new()
    }
}

/// Render `inst` like the supervisor does: `render::prepare` plus the graftcp prefix.
fn render_inst(lane: &Lane, inst: &Inst, mode: Mode, proxy: Option<&str>, resolvers: &[IpAddr], lane_dir: &Path, root: bool) -> Result<(Vec<String>, Rendered), RenderError> {
    let prof = profile(lane);
    let ctx = RenderCtx {
        lane,
        mode,
        trigger: &inst.trigger,
        bound: &inst.bound,
        lane_dir,
        profile: &prof,
        proxy,
        effective_root: root,
        batch_inputs: &[],
        resolvers,
    };
    let r = render::prepare_with(&ctx, &|n: &str| Some(PathBuf::from(format!("/usr/share/wl/{}.txt", n))))?;
    let mut argv = render::proxy_wrapper(&ctx)?;
    argv.extend(r.argv.iter().cloned());
    Ok((argv, r))
}

fn render_default(lane: &Lane, inst: &Inst, mode: Mode, fam: Fam, proxy: Option<&str>) -> Result<(Vec<String>, Rendered), RenderError> {
    render_inst(lane, inst, mode, proxy, &default_resolvers(lane, fam), Path::new(LANE_DIR), lane.needs_root)
}

/// Windows joins lane-dir paths with `\`; the golden file is platform-neutral.
fn norm(s: &str) -> String {
    if s.contains(LANE_DIR) {
        s.replace('\\', "/")
    } else {
        s.to_string()
    }
}

fn outcome(r: &Result<(Vec<String>, Rendered), RenderError>) -> String {
    match r {
        Ok((argv, rendered)) => {
            let argv: Vec<String> = argv.iter().map(|a| norm(a)).collect();
            let mut s = serde_json::to_string(&argv).unwrap();
            for (p, body) in &rendered.files {
                let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                s.push_str(&format!(" + {}={:?}", name, body));
            }
            s
        }
        Err(RenderError::Skip(reason)) => format!("SKIP {}", reason),
        Err(RenderError::InvalidInput { placeholder, reason }) => format!("INVALID {{{}}}: {}", placeholder, reason),
        Err(e) => format!("ERROR {}", e),
    }
}

fn modes_of(lane: &Lane) -> Vec<Mode> {
    [Mode::Loud, Mode::Stealth].into_iter().filter(|m| lane.modes.has(*m)).collect()
}

fn toks(lane: &Lane) -> Vec<&Vec<Token>> {
    std::iter::once(&lane.cmd).chain(lane.cmd_stealth.as_ref()).collect()
}

fn lit_in(t: &[Token], s: &str) -> bool {
    t.iter().any(|x| matches!(x, Token::Lit(l) if l == s))
}

// ---------------------------------------------------------------------------------------------
// The catalogue loads and names real tools and parsers
// ---------------------------------------------------------------------------------------------

/// Every lane id in the catalogue, with the `-name` twins and ldap-users-anon.
const EXPECTED_IDS: &[&str] = &[
    "tcp-sweep-loud", "tcp-sweep-quick", "tcp-sweep-stealth", "tcp-sweep-fallback", "tcp-sweep-last-resort", "udp-top", "udp-probe", "svc-id", "svc-version", "svc-id-loud", "svc-id-deep", "svc-version-loud", "svc-version-dns", "banner-grab",
    "searchsploit", "vulnx", "web-probe", "vhost-probe", "subdomain-web-probe", "web-tls", "web-tls-deep", "web-screenshot",
    "web-crawl", "web-content-loud", "web-content-stealth", "web-vhost-fuzz", "web-nuclei", "web-default-creds",
    "net-default-creds", "wpscan", "shortscan", "git-dumper", "webdav-scan", "web-nuclei-name", "web-default-creds-name",
    "web-content-loud-name", "web-content-stealth-name", "web-crawl-name", "web-screenshot-name", "web-tls-deep-name",
    "wpscan-name", "shortscan-name", "git-dumper-name", "webdav-scan-name", "dns-resolve", "dns-service", "dns-records",
    "dns-axfr", "dns-srv-ad", "dns-brute", "subdomain-passive", "subdomain-crtsh", "rdap-domain", "rdap-ip", "asn-lookup",
    "tls-evidence", "smb-fingerprint", "smb-anon-null", "smb-anon-guest", "smb-list-fallback", "smb-share-ls", "smb-spider",
    "smb-nse", "smb-enum-loud", "smb-e4l", "smb-vuln", "ldap-rootdse", "ldap-anon", "ldap-users-anon", "ssh-audit-loud",
    "ssh-audit-stealth", "ssh-nse", "ftp-anon", "ftp-loot", "nfs-exports", "nfs-enum", "rsync-list", "rsync-loot",
    "snmp-public", "snmp-private", "snmp-walk", "rdp-ntlm", "winrm-ntlm", "vnc-info", "vnc-bypass", "x11-check", "telnet-info",
    "smtp-caps", "smtp-relay", "mail-caps", "mssql-info", "mysql-info", "db-empty-pass", "redis-info", "mongodb-info",
    "db-misc-info", "rmi-dump", "ajp-methods", "docker-api", "ipmi-version", "ntp-info", "http-proxy", "loot-secrets",
    "loot-metadata", "llm-suggest",
    // read-only Redis loot and the pinned text fetch
    "redis-keys", "redis-key-type", "redis-key-read", "web-fetch-text",
    // 53/tcp fingerprint without nerva's AXFR-sending misconfig probes
    "svc-id-dns",
    // the read-only API status endpoint a script names
    "web-fetch-endpoint",
];

#[test]
fn every_lane_loads_and_names_a_catalog_tool_and_a_registered_parser() {
    let set = lanes();
    let mut ids = BTreeSet::new();
    for l in &set.lanes {
        assert!(ids.insert(l.id.as_str()), "duplicate lane id {}", l.id);
        assert!(!l.why.trim().is_empty(), "{}: why", l.id);
        if l.internal {
            assert_eq!(l.id, "llm-suggest", "the only internal lane in v1");
            continue;
        }
        let def = tools::def_for(&l.tool).unwrap_or_else(|| panic!("{}: tool `{}` is not in the catalog", l.id, l.tool));
        assert!(!["gobuster", "hydra", "onesixtyone", "nikto", "whatweb", "sslscan"].contains(&def.name), "{}: removed tool", l.id);
        assert!(beskar::parse::registry().contains_key(l.parser.as_str()), "{}: parser `{}`", l.id, l.parser);
        assert!(!l.emits.is_empty(), "{}: emits", l.id);
    }
    for id in EXPECTED_IDS {
        assert!(set.get(id).is_some(), "lane `{}` is missing", id);
    }
    // `beskar lanes --check lanes/default.toml`
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("lanes/default.toml");
    assert_eq!(beskar::commands::lanes::check_file(&file), 0);
    // the loader's merge sees exactly the built-ins when there is no lanes.d
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(loader::load(&dir.path().join("none")).unwrap().len(), set.len());
}

// ---------------------------------------------------------------------------------------------
// Golden argv: every lane x its modes x IPv4/IPv6 x proxy/no proxy
// ---------------------------------------------------------------------------------------------

fn golden_text() -> String {
    let set = lanes();
    let mut out = String::from(
        "# Golden argv for every lane in lanes/default.toml (tests/lanes_golden.rs).\n\
         # <lane> <mode> <v4|v6> <direct|proxy> => argv (incl. the graftcp prefix) + list files, or SKIP/INVALID.\n\
         # Regenerate: BLESS_LANES=1 cargo test --test lanes_golden golden_argv\n",
    );
    for lane in &set.lanes {
        if lane.internal {
            out.push_str(&format!("{} => internal lane, no process\n", lane.id));
            continue;
        }
        for mode in modes_of(lane) {
            for fam in [Fam::V4, Fam::V6] {
                let inst = instance(lane, mode, fam);
                for proxy in [None, Some(PROXY)] {
                    let r = render_default(lane, &inst, mode, fam, proxy);
                    out.push_str(&format!("{} {} {} {} => {}\n", lane.id, mode_name(mode), fam.tag(), if proxy.is_some() { "proxy" } else { "direct" }, outcome(&r)));
                }
            }
        }
    }
    out
}

#[test]
fn golden_argv_every_lane_both_modes_proxy_and_ipv6() {
    let got = golden_text();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(GOLDEN);
    if std::env::var_os("BLESS_LANES").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {} (run with BLESS_LANES=1 once)", GOLDEN, e)).replace("\r\n", "\n");
    if got != want {
        let (g, w): (Vec<&str>, Vec<&str>) = (got.lines().collect(), want.lines().collect());
        let i = g.iter().zip(&w).position(|(a, b)| a != b).unwrap_or(g.len().min(w.len()));
        panic!("golden argv differ at line {}:\n  got:  {}\n  want: {}\n(BLESS_LANES=1 regenerates after a deliberate change)", i + 1, g.get(i).unwrap_or(&"<end>"), w.get(i).unwrap_or(&"<end>"));
    }
    // every nmap render carries -6 for an IPv6 subject and never for IPv4
    for line in got.lines().filter(|l| l.contains("\"nmap\"")) {
        assert_eq!(line.contains(" v6 "), line.contains("\"-6\""), "{{ip_family}}: {}", line);
    }
    // every target-traffic lane renders for IPv6 without an invalid input, and brackets it in URLs
    for line in got.lines().filter(|l| l.contains(" v6 ")) {
        assert!(!line.contains("INVALID"), "IPv6 render failed: {}", line);
        assert!(!line.contains("://2001:db8::77") && !line.contains("2001:db8::77:"), "unbracketed IPv6 in a URL or host:port: {}", line);
    }
}

// ---------------------------------------------------------------------------------------------
// Adversarial values never split an element or lead with a dash
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Field {
    Name,
    Share,
    Product,
    BaseDn,
    Community,
    LootPath,
    Url,
}

const NAMES: &[&str] = &["box.htb --script=/tmp/x.nse", "-oN/tmp/p", "a,b=c", "$(id)", "a'b\"c"];
const SHARES: &[&str] = &["Public Share", "-x", "..\\x"];
const PRODUCTS: &[&str] = &["Apache -oX /tmp"];
const BASE_DNS: &[&str] = &["-oX /tmp/x", "dc=x)(uid=*", "dc=box,dc=htb\n-oN /tmp/p"];
const COMMUNITIES: &[&str] = &["public -v1", "-c"];
const LOOT_PATHS: &[&str] = &["/data/loot/7/31/files/../../../etc/shadow", "-r"];
const URLS: &[&str] = &[
    "https://10.129.100.177:443/x.txt --output /etc/passwd",
    "https://user:pw@10.129.100.177:443/x.txt",
    "-https://10.129.100.177:443/x.txt",
    "https://10.129.100.177:443/$(id).txt",
    "file:///etc/passwd",
    "redis://10.129.100.177:6379/0/-oN%20x",
    "redis://10.129.100.177:6379/0/a%0aFLUSHALL",
    "redis://10.129.100.177:6379/0/a%20b?type=string",
];

/// Put `payload` into every field of `group` the fact has. Returns whether anything changed.
fn inject(f: &mut StoredFact, group: Field, payload: &str) -> bool {
    let kind = f.rec.fact.kind();
    let mut a = f.rec.fact.to_attrs();
    let mut hit = false;
    let mut put = |a: &mut Value, k: &str, v: String| {
        a[k] = json!(v);
        hit = true;
    };
    match (group, kind) {
        (Field::Name, FactKind::Hostname) => put(&mut a, "fqdn", payload.into()),
        (Field::Name, FactKind::Resolution) => put(&mut a, "name", payload.into()),
        (Field::Name, FactKind::Vhost) => put(&mut a, "hostname", payload.into()),
        (Field::Name, FactKind::Domain) => put(&mut a, "name", payload.into()),
        (Field::Name, FactKind::DomainInfo) => put(&mut a, "dns_name", payload.into()),
        (Field::Name, FactKind::Nameserver) => {
            put(&mut a, "domain", payload.into());
            put(&mut a, "host", payload.into());
        }
        (Field::Name, FactKind::WebRoot) if !a["hostname"].is_null() => {
            put(&mut a, "hostname", payload.into());
            put(&mut a, "base_url", format!("https://{}:443", payload));
        }
        (Field::Share, FactKind::Share) => put(&mut a, "name", payload.into()),
        (Field::Product, FactKind::Service) => {
            put(&mut a, "product", payload.into());
            put(&mut a, "version", "$(id)".into());
        }
        (Field::BaseDn, FactKind::DomainInfo) => put(&mut a, "base_dn", payload.into()),
        (Field::Community, FactKind::Cred) => put(&mut a, "secret", payload.into()),
        (Field::LootPath, FactKind::Loot) => put(&mut a, "path", payload.into()),
        (Field::Url, FactKind::Url) => put(&mut a, "url", payload.into()),
        _ => {}
    }
    if hit {
        f.rec.fact = Fact::from_row(kind, &a).expect("injected fixture");
    }
    hit
}

#[test]
fn b1_adversarial_values_in_every_value_bearing_field() {
    let set = lanes();
    let groups: &[(Field, &[&str])] =
        &[(Field::Name, NAMES), (Field::Share, SHARES), (Field::Product, PRODUCTS), (Field::BaseDn, BASE_DNS), (Field::Community, COMMUNITIES), (Field::LootPath, LOOT_PATHS), (Field::Url, URLS)];
    let mut exercised = 0;
    for lane in set.lanes.iter().filter(|l| !l.internal) {
        let terms = lane.multis().any(|m| m == MultiPh::QueryTerms);
        for mode in modes_of(lane) {
            let benign = instance(lane, mode, Fam::V4);
            for proxy in [None, Some(PROXY)] {
                let base = render_default(lane, &benign, mode, Fam::V4, proxy);
                for (group, payloads) in groups {
                    for payload in *payloads {
                        let mut inst = benign.clone();
                        let mut hit = inject(&mut inst.trigger, *group, payload);
                        for b in &mut inst.bound {
                            hit |= inject(b, *group, payload);
                        }
                        if !hit {
                            continue;
                        }
                        exercised += 1;
                        let what = format!("{} {} {:?} {:?} {:?}", lane.id, mode_name(mode), proxy, group, payload);
                        let adv = render_default(lane, &inst, mode, Fam::V4, proxy);
                        let (Ok((a, ar)), Ok((b, _))) = (&adv, &base) else {
                            // invalid_input or a skip: nothing runs
                            assert!(adv.is_err() || base.is_err(), "{}", what);
                            continue;
                        };
                        if !terms {
                            assert_eq!(a.len(), b.len(), "{}: the payload changed the argv length: {:?}", what, a);
                        }
                        for (i, el) in a.iter().enumerate() {
                            if b.get(i) != Some(el) {
                                assert!(!el.starts_with('-'), "{}: value-derived element {:?} starts with '-'", what, el);
                            }
                            assert!(!el.contains('\n') && !el.contains('\r'), "{}: control character in {:?}", what, el);
                        }
                        if terms {
                            for el in a.iter().filter(|e| !b.contains(e)) {
                                assert!(!el.contains(char::is_whitespace) && !el.contains('$'), "{}: query term {:?}", what, el);
                            }
                        }
                        let hits = a.iter().filter(|e| e.contains(*payload)).count();
                        assert!(hits <= 1, "{}: payload in {} elements", what, hits);
                        for (_, body) in &ar.files {
                            assert!(body.lines().all(|l| !l.starts_with('-')), "{}: list line starts with '-': {:?}", what, body);
                        }
                    }
                }
            }
        }
    }
    assert!(exercised > 500, "B1 exercised only {} renders", exercised);
    // the accepted adversarial share name stays one element
    let ls = set.get("smb-share-ls").unwrap();
    let mut inst = instance(ls, Mode::Loud, Fam::V4);
    inject(&mut inst.trigger, Field::Share, "Public Share");
    let (argv, _) = render_default(ls, &inst, Mode::Loud, Fam::V4, None).unwrap();
    assert_eq!(argv, vec!["smbclient", "-N", "//10.129.100.177/Public Share", "-c", "recurse ON; ls"]);
}

// ---------------------------------------------------------------------------------------------
// DNS: AXFR on the domain (never the IP), in-scope resolvers only
// ---------------------------------------------------------------------------------------------

#[test]
fn dns_axfr_is_nameserver_triggered_and_renders_the_domain_never_the_ip() {
    let set = lanes();
    let axfr = set.get("dns-axfr").unwrap();
    assert_eq!(axfr.when.fact, FactKind::Nameserver);
    for fam in [Fam::V4, Fam::V6] {
        let inst = instance(axfr, Mode::Loud, fam);
        let (argv, _) = render_default(axfr, &inst, Mode::Loud, fam, None).unwrap();
        assert_eq!(argv, vec!["dig".to_string(), "axfr".into(), "box.htb".into(), format!("@{}", fam.ip()), "+time=5".into(), "+tries=1".into()]);
        assert!(argv.iter().filter(|a| a.contains(fam.ip())).all(|a| *a == format!("@{}", fam.ip())), "the nameserver IP only follows @");
    }
    // no lane anywhere passes a zone transfer with the IP as the zone (the old dns-axfr bug)
    for l in &set.lanes {
        for t in toks(l) {
            assert!(!t.iter().any(|x| matches!(x, Token::Lit(s) if s.contains("dns-zone-transfer"))), "{}", l.id);
        }
    }
    // a hostile zone never runs
    let mut inst = instance(axfr, Mode::Loud, Fam::V4);
    inject(&mut inst.trigger, Field::Name, "-oN/tmp/p");
    assert!(matches!(render_default(axfr, &inst, Mode::Loud, Fam::V4, None), Err(RenderError::InvalidInput { .. })));
}

#[test]
fn dns_lanes_ask_only_in_scope_resolvers() {
    let set = lanes();
    let dns: Vec<&Lane> = set.lanes.iter().filter(|l| l.target == TargetKind::Dns).collect();
    assert_eq!(dns.len(), 7, "DNS lanes");
    for lane in dns {
        for t in toks(lane) {
            assert!(t.contains(&Token::Multi(MultiPh::Resolvers)), "{}: no {{resolvers}}", lane.id);
        }
        for mode in modes_of(lane) {
            let inst = instance(lane, mode, Fam::V4);
            // internal names and IPs with no in-scope resolver: skipped, never the system resolver
            let r = render_inst(lane, &inst, mode, None, &[], Path::new(LANE_DIR), false);
            assert_eq!(r.err(), Some(RenderError::Skip(render::SKIP_NO_INSCOPE_RESOLVER.into())), "{}", lane.id);
            // with in-scope resolvers: a file listing exactly those
            let res: Vec<IpAddr> = vec!["10.129.100.53".parse().unwrap(), V4.parse().unwrap()];
            let (argv, r) = render_inst(lane, &inst, mode, None, &res, Path::new(LANE_DIR), false).unwrap();
            let i = argv.iter().position(|a| a == "-r").unwrap_or_else(|| panic!("{}: no -r", lane.id));
            assert!(norm(&argv[i + 1]).ends_with("/resolvers.txt"));
            let body = &r.files.iter().find(|(p, _)| p.ends_with(render::RESOLVERS_FILE)).unwrap().1;
            assert_eq!(body, "10.129.100.177\n10.129.100.53\n", "{}", lane.id);
        }
    }
    // public names may use the operator's resolver only in target_osint lanes
    for id in ["dns-resolve", "dns-records"] {
        let lane = set.get(id).unwrap();
        let inst = instance_with(lane, Mode::Loud, Fam::V4, &|a| {
            if a.get("fqdn").is_some() {
                a["fqdn"] = json!("www.acme.com");
            } else {
                a["name"] = json!(DOMAIN_PUBLIC);
                a["kind"] = json!("public");
            }
        });
        let (argv, _) = render_inst(lane, &inst, Mode::Loud, None, &[], Path::new(LANE_DIR), false).unwrap();
        assert!(!argv.contains(&"-r".to_string()), "{}", id);
    }
    for id in ["dns-resolve-at-target", "dns-records-at-target", "dns-ptr", "dns-srv-ad", "dns-brute"] {
        assert_eq!(set.get(id).unwrap().egress, Egress::None, "{} never uses the operator's resolver", id);
    }
}

// ---------------------------------------------------------------------------------------------
// SNMP communities are literal defaults, never a wordlist
// ---------------------------------------------------------------------------------------------

#[test]
fn snmp_lanes_try_only_public_and_private_and_no_wordlist() {
    let set = lanes();
    let mut literals = BTreeSet::new();
    let mut snmp = 0;
    for lane in &set.lanes {
        let wl: Vec<String> = lane
            .placeholders()
            .filter_map(|p| match p {
                Placeholder::Wl(n) => Some(n.clone()),
                _ => None,
            })
            .collect();
        for n in &wl {
            assert!(["quickhits", "web_dirs", "vhosts", "subdomains"].contains(&n.as_str()), "{}: wordlist {}", lane.id, n);
            assert!(!lane.tags.iter().any(|t| ["snmp", "default-creds", "smb", "ldap", "ftp", "ssh"].contains(&t.as_str())), "{}: a wordlist in a login-capable lane", lane.id);
        }
        if !lane.tool.starts_with("snmp") {
            assert!(!lane.placeholders().any(|p| *p == Placeholder::Community), "{}: {{community}} outside SNMP", lane.id);
            continue;
        }
        snmp += 1;
        assert!(wl.is_empty(), "{}: SNMP lane with a wordlist", lane.id);
        for t in toks(lane) {
            let i = t.iter().position(|x| *x == Token::Lit("-c".into())).unwrap_or_else(|| panic!("{}: no -c", lane.id));
            match &t[i + 1] {
                Token::Lit(c) => {
                    literals.insert(c.clone());
                    if c == "private" {
                        assert!(!lane.modes.stealth, "{}: private is loud only", lane.id);
                    }
                }
                Token::Parts(p) if p == &vec![Part::Ph(Placeholder::Community)] => {
                    assert_eq!(lane.when.fact, FactKind::Cred, "{}: {{community}} only from a cred that worked", lane.id);
                }
                other => panic!("{}: -c {:?}", lane.id, other),
            }
        }
    }
    assert_eq!(snmp, 3);
    assert_eq!(literals, BTreeSet::from(["public".to_string(), "private".to_string()]));
}

// ---------------------------------------------------------------------------------------------
// Default creds, no writes
// ---------------------------------------------------------------------------------------------

#[test]
fn net_default_creds_targets_host_port() {
    let set = lanes();
    let lane = set.get("net-default-creds").unwrap();
    assert_eq!(lane.target, TargetKind::Host);
    for fam in [Fam::V4, Fam::V6] {
        let inst = instance(lane, Mode::Loud, fam);
        let (argv, _) = render_default(lane, &inst, Mode::Loud, fam, None).unwrap();
        let target = format!("{}:5432", url_host(fam.ip()));
        assert!(argv.windows(2).any(|w| w == ["-u", target.as_str()]), "host:port, IPv6 bracketed: {:?}", argv);
        assert!(argv.windows(2).any(|w| w == ["-id", "postgres-default-logins"]), "the allowlisted JS template only: {:?}", argv);
    }
}

#[test]
fn default_creds_are_loud_only_and_skip_domain_hosts() {
    let set = lanes();
    let dc = set.lanes.iter().filter(|l| l.tags.iter().any(|t| t == "default-creds"));
    for lane in dc {
        if lane.id == "snmp-public" {
            continue; // `public` is the one default tried in stealth
        }
        assert!(lane.modes.loud && !lane.modes.stealth, "{}: default creds run in loud only", lane.id);
    }
    for id in ["web-default-creds", "web-default-creds-name", "net-default-creds", "db-empty-pass"] {
        let l = set.get(id).unwrap();
        assert!(l.absent.iter().any(|a| a.fact == FactKind::Dc && a.same_subject), "{}: skip DCs (m16)", id);
    }
    // a DC on the subject suppresses the lane
    let lane = set.get("net-default-creds").unwrap();
    let mut idx = FactIndex::new();
    let mut a = base_attrs(FactKind::Service, V4);
    apply(&mut a, FactKind::Service, &lane.when.attrs);
    idx.insert(stored(1, FactKind::Service, &a));
    idx.insert(stored(2, FactKind::Dc, &json!({"ip": V4, "domain": "box.htb", "roles": ["ldap"], "srv_evidence": []})));
    let one = LaneSet { lanes: vec![lane.clone()] };
    let ctx = EvalCtx { eng: 7, mode: Mode::Loud, max_depth: 6 };
    assert!(trigger::evaluate(&one, &ctx, &UpsertResult { fact_id: 1, novelty: Novelty::New, scope: ScopeStatus::InScope, depth: 0 }, &idx).is_empty());
    // ms-sql-s is out of net-default-creds (12 pairs > 10); db-empty-pass covers sa
    let mut mssql = base_attrs(FactKind::Service, V4);
    apply(&mut mssql, FactKind::Service, &[AttrClause::Eq("canon".into(), json!("ms-sql-s"))]);
    let mssql = stored(1, FactKind::Service, &mssql).rec.fact;
    assert!(!trigger::pat_matches(&lane.when, &mssql));
    assert!(trigger::pat_matches(&set.get("db-empty-pass").unwrap().when, &mssql));
}

/// Default-cred checks yes, brute force no. No default-cred lane can render without a template
/// list matched to an identified product; every list stays under the per-service cap; every other
/// nuclei lane excludes `default-login`.
#[test]
fn default_creds_run_only_allowlisted_templates_of_an_identified_product() {
    let set = lanes();
    let lits = |t: &[Token]| t.iter().filter_map(|x| if let Token::Lit(s) = x { Some(s.clone()) } else { None }).collect::<Vec<String>>();
    // 1. a nuclei lane picks templates through {default_logins}, or excludes default-login
    for lane in set.lanes.iter().filter(|l| l.tool == "nuclei") {
        for t in toks(lane) {
            let l = lits(t);
            if t.contains(&Token::Multi(MultiPh::DefaultLogins)) {
                for picker in ["-t", "-tags", "-tl", "-w", "-id", "-pt", "-as", "-automatic-scan"] {
                    assert!(!l.iter().any(|x| x == picker), "{}: picks templates with {} besides {{default_logins}}", lane.id, picker);
                }
                let after = |f: &str| l.iter().position(|x| x == f).and_then(|i| l.get(i + 1)).cloned();
                assert_eq!(after("-c").as_deref(), Some("1"), "{}", lane.id);
                assert!(after("-rl").and_then(|v| v.parse::<u32>().ok()).is_some_and(|r| r <= 5), "{}: -rl", lane.id);
                assert!(l.iter().any(|x| x == "-ni"), "{}: -ni", lane.id);
            } else {
                let etags = l.iter().position(|x| x == "-etags").and_then(|i| l.get(i + 1)).cloned().unwrap_or_default();
                assert!(etags.split(',').any(|x| x == "default-login"), "{}: a nuclei lane without {{default_logins}} must exclude default-login", lane.id);
                assert!(!l.windows(2).any(|w| w[0] == "-tags" && w[1].contains("default-login")), "{}", lane.id);
            }
        }
    }
    // 2. the {default_logins} lanes
    let dl: Vec<&Lane> = set.lanes.iter().filter(|l| l.multis().any(|m| m == MultiPh::DefaultLogins)).collect();
    assert_eq!(dl.iter().map(|l| l.id.as_str()).collect::<Vec<_>>(), ["web-default-creds", "web-default-creds-name", "net-default-creds"]);
    for lane in dl {
        assert!(lane.modes.loud && !lane.modes.stealth, "{}: loud only, none in stealth", lane.id);
        let (kind, attr) = match lane.when.fact {
            FactKind::Tech => (FactKind::Tech, "name"),
            FactKind::Service => (FactKind::Service, "canon"),
            other => panic!("{}: triggers on {:?}", lane.id, other),
        };
        let names: Vec<String> = lane
            .when
            .attrs
            .iter()
            .find_map(|c| match c {
                AttrClause::In(a, vs) if a == attr => Some(vs.iter().map(|v| v.as_str().unwrap().to_string()).collect()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{}: the trigger names its products", lane.id));
        for name in &names {
            let n = name.clone();
            let inst = instance_with(lane, Mode::Loud, Fam::V4, &move |t| t[attr] = json!(n));
            let (argv, rendered) = render_default(lane, &inst, Mode::Loud, Fam::V4, None).unwrap_or_else(|e| panic!("{} on {}: {}", lane.id, name, e));
            let entry = render::default_logins_for(kind, name).unwrap_or_else(|| panic!("{}: `{}` has no allowlist entry", lane.id, name));
            // upstream ids through -id; beskar's own templates by path, written into the lane dir
            let want: Vec<&str> = entry.templates.iter().map(|t| t.0).filter(|id| render::bundled_template(id).is_none()).collect();
            let shipped: Vec<&str> = entry.templates.iter().map(|t| t.0).filter(|id| render::bundled_template(id).is_some()).collect();
            match argv.iter().position(|a| a == "-id") {
                Some(i) => assert_eq!(argv[i + 1], want.join(","), "{} on {}", lane.id, name),
                None => assert!(want.is_empty(), "{}: no -id in {:?}", lane.id, argv),
            }
            let paths: Vec<String> = argv.windows(2).filter(|w| w[0] == "-t").map(|w| norm(&w[1])).collect();
            assert_eq!(paths, shipped.iter().map(|id| format!("{}/{}.yaml", LANE_DIR, id)).collect::<Vec<_>>(), "{} on {}", lane.id, name);
            for id in &shipped {
                let body = rendered.files.iter().find(|(p, _)| norm(&p.to_string_lossy()).ends_with(&format!("/{}.yaml", id))).map(|(_, b)| b.as_str());
                assert_eq!(body, render::bundled_template(id), "{}: the shipped template is written as is", id);
            }
            let pairs: u32 = entry.templates.iter().map(|t| t.1).sum();
            assert!(pairs <= render::CRED_CAP, "{}: {} attempts > {}", name, pairs, render::CRED_CAP);
            assert_eq!(render::cred_pairs(lane, &inst.trigger.rec.fact), Some(pairs), "{} on {}", lane.id, name);
            if lane.id == "web-default-creds-name" {
                // pinned: the IP URL plus Host/SNI, the name nowhere else
                assert!(argv.contains(&format!("Host: {}", NAME)) && argv.iter().any(|a| a == &format!("https://{}:443", V4)), "{:?}", argv);
            }
        }
        // a product outside the allowlist (a generic or unknown login form, the lab's
        // nginx/ForgeTelemetry/Joomla, CouchDB at 16 pairs) fires nothing, and forcing it renders
        // nothing (Tomcat is in, with beskar's own 10-pair template)
        let valid = instance(lane, Mode::Loud, Fam::V4);
        for other in ["nginx", "couchdb", "joomla", "forgetelemetry", "ssh", "ms-sql-s", "mysql", "ftp", "login-form"] {
            let mut a = base_attrs(kind, V4);
            apply(&mut a, kind, &lane.when.attrs);
            a[attr] = json!(other);
            let f = stored(1, kind, &a);
            assert!(!trigger::pat_matches(&lane.when, &f.rec.fact), "{} fires on {}", lane.id, other);
            let forced = Inst { trigger: f, bound: valid.bound.clone() };
            assert_eq!(render_default(lane, &forced, Mode::Loud, Fam::V4, None).err(), Some(RenderError::Skip(render::SKIP_NO_DEFAULT_LOGINS.into())), "{} on {}", lane.id, other);
        }
    }
    // 3. the other default-cred lanes are counted too, and loud only
    for (id, pairs) in render::CRED_LANES {
        let l = set.get(id).unwrap_or_else(|| panic!("{}", id));
        assert!(l.modes.loud && !l.modes.stealth && *pairs <= render::CRED_CAP, "{}", id);
    }
}

/// A Tomcat `tech` fact fires the default-cred lanes with beskar's own 10-pair template (never
/// upstream's 28), counted at 10 against the per-service cap, loud only; and the loader refuses
/// every way a lane could try the Tomcat pairs outside the cap rules.
#[test]
fn t14c_tomcat_default_creds_use_the_shipped_ten_pair_template_under_the_cap() {
    let set = lanes();
    for id in ["web-default-creds", "web-default-creds-name"] {
        let lane = set.get(id).unwrap();
        assert!(lane.why.contains("Tomcat") && lane.why.contains("10 pairs"), "{}: the why records the pair count", id);
        assert!(!lane.modes.stealth, "{}", id);
        let inst = instance_with(lane, Mode::Loud, Fam::V4, &|t| t["name"] = json!("tomcat"));
        assert!(trigger::pat_matches(&lane.when, &inst.trigger.rec.fact), "{} fires on tomcat", id);
        let (argv, rendered) = render_default(lane, &inst, Mode::Loud, Fam::V4, None).unwrap();
        assert!(!argv.iter().any(|a| a == "-id" || a.contains("tomcat-default-login") && !a.contains("beskar-")), "{}: never upstream's template: {:?}", id, argv);
        assert!(argv.windows(2).any(|w| w == ["-c", "1"]) && argv.windows(2).any(|w| w == ["-rl", "2"]) && argv.contains(&"-ni".to_string()), "{:?}", argv);
        assert_eq!(rendered.files.len(), 1);
        assert_eq!(render::cred_pairs(lane, &inst.trigger.rec.fact), Some(10), "{}", id);
        // the cap holds with nothing to spare: no second default-cred lane may add to one Tomcat
        assert_eq!(render::CRED_CAP, 10);
    }
    // the loader: a {default_logins} lane on tomcat in stealth, at -c 2, at a high rate, with
    // interactsh, picking templates itself, or naming a product without an entry, never loads
    let ok = r#"
[[lane]]
id = "x-tomcat-creds"
why = "test"
tags = ["web", "default-creds"]
when = { fact = "tech", attrs = [{ attr = "name", in = ["tomcat"] }] }
requires = [{ fact = "web_root", same_identity = true, bind = "root" }]
modes = MODES
target = "bound:root"
tool = "nuclei"
cmd = ["nuclei", "-u", "{scheme}://{host_url}:{port}", "{default_logins}", EXTRA "-j", "-o", "{out}"]
artifact = "file:{out}"
parser = "nuclei_jsonl"
emits = ["cred", "access", "vuln"]
"#;
    let mk = |modes: &str, extra: &str, product: &str| ok.replace("MODES", modes).replace("EXTRA", extra).replace("\"tomcat\"] }", &format!("\"{}\"] }}", product));
    let good = r#""-c", "1", "-rl", "2", "-ni","#;
    assert!(loader::load_str(&mk(r#"["loud"]"#, good, "tomcat")).is_ok(), "{:?}", loader::load_str(&mk(r#"["loud"]"#, good, "tomcat")).err());
    for (modes, extra, product, why) in [
        (r#"["loud", "stealth"]"#, good, "tomcat", "stealth tries none"),
        (r#"["loud"]"#, r#""-c", "2", "-rl", "2", "-ni","#, "tomcat", "-c 1"),
        (r#"["loud"]"#, r#""-c", "1", "-rl", "50", "-ni","#, "tomcat", "low rate"),
        (r#"["loud"]"#, r#""-c", "1", "-rl", "2","#, "tomcat", "-ni"),
        (r#"["loud"]"#, r#""-c", "1", "-rl", "2", "-ni", "-tags", "default-login","#, "tomcat", "picks templates"),
        (r#"["loud"]"#, r#""-c", "1", "-rl", "2", "-ni", "-t", "/tmp/tomcat-default-login.yaml","#, "tomcat", "picks templates"),
        (r#"["loud"]"#, good, "couchdb", "no allowlist entry"),
    ] {
        let r = loader::load_str(&mk(modes, extra, product));
        assert!(r.is_err(), "{} {} {}: must not load ({})", modes, extra, product, why);
    }
}

#[test]
fn no_lane_writes_to_a_target_or_brute_forces() {
    let set = lanes();
    for lane in set.lanes.iter().filter(|l| !l.internal) {
        for t in toks(lane) {
            let lits: Vec<&str> = t
                .iter()
                .filter_map(|x| match x {
                    Token::Lit(s) => Some(s.as_str()),
                    _ => None,
                })
                .collect();
            if lane.tool == "netexec" {
                if lits.contains(&"--shares") && lits.contains(&"smb") {
                    assert!(lits.contains(&"--no-write-check"), "{}: nxc's share write check creates a directory (M5)", lane.id);
                }
                for bad in ["-x", "-X", "--put-file", "--exec-method", "--sam", "--lsa", "--ntds", "--dpapi", "--kerberoasting", "--asreproast", "--bloodhound"] {
                    assert!(!lits.contains(&bad), "{}: {}", lane.id, bad);
                }
                // nxc logins are only null ("") or guest
                for w in t.windows(2) {
                    if let [Token::Lit(f), Token::Lit(v)] = w {
                        if f == "-u" {
                            assert!(v.is_empty() || v == "guest", "{}: -u {}", lane.id, v);
                        }
                        if f == "-p" {
                            assert!(v.is_empty(), "{}: a password", lane.id);
                        }
                    }
                }
            }
            if lane.tool == "smbclient" {
                if let Some(i) = lits.iter().position(|s| *s == "-c") {
                    assert!(["ls", "recurse ON; ls"].contains(&lits[i + 1]), "{}: smbclient -c {}", lane.id, lits[i + 1]);
                }
            }
            if lane.tool == "redis-cli" {
                // read-only by construction: INFO, one SCAN, TYPE, or the type's read ({redis_read})
                let i = t.iter().position(|x| *x == Token::Lit("--no-auth-warning".into())).unwrap();
                let rest: Vec<&Token> = t[i + 1..].iter().filter(|x| **x != Token::Lit("--json".into())).collect();
                let ok = match rest.first() {
                    Some(Token::Lit(c)) => ["INFO", "SCAN", "TYPE"].contains(&c.as_str()),
                    Some(Token::Multi(MultiPh::RedisRead)) => true,
                    _ => false,
                };
                assert!(ok, "{}: redis-cli command {:?}", lane.id, rest);
                for bad in ["KEYS", "EVAL", "CONFIG", "MONITOR", "SYNC", "--rdb", "--scan", "-a", "--user", "-x", "FLUSHALL", "SET"] {
                    assert!(!lits.contains(&bad), "{}: {}", lane.id, bad);
                }
            }
            if lane.tool == "curl" && lane.sends_target_traffic() {
                // target fetches: pinned, http(s) only, size-capped, plain GETs that follow
                // no redirect (a redirect would leave the pin)
                for f in ["--proto", "=http,https", "--max-filesize"] {
                    assert!(lits.contains(&f), "{}: {}", lane.id, f);
                }
                for bad in ["-d", "--data", "--data-binary", "--data-raw", "-X", "--request", "-T", "--upload-file", "-F", "--form", "-u", "--user", "-L", "--location", "-I", "--head"] {
                    assert!(!lits.contains(&bad), "{}: {}", lane.id, bad);
                }
                let (url_pin, root_pin) = (t.contains(&Token::Multi(MultiPh::UrlPin)), t.contains(&Token::Multi(MultiPh::RootPin)));
                assert!(url_pin || root_pin, "{}: {{url_pin}} or {{root_pin}}", lane.id);
                // a found URL lands in loot; a fixed-path probe reads stdout only
                if url_pin {
                    for f in ["--output-dir", "-O"] {
                        assert!(lits.contains(&f), "{}: {}", lane.id, f);
                    }
                }
            }
            if lane.tool == "ldapsearch" {
                for bad in ["-D", "-w", "-W", "-y"] {
                    assert!(!lits.contains(&bad), "{}: ldapsearch binds anonymously only", lane.id);
                }
                assert!(lits.contains(&"-x"));
            }
            if lane.tool == "nuclei" {
                assert!(lits.contains(&"-ni"), "{}: no interactsh/OAST", lane.id);
                let i = lits.iter().position(|s| *s == "-etags").unwrap_or_else(|| panic!("{}: -etags", lane.id));
                for tag in ["bruteforce", "dos"] {
                    assert!(lits[i + 1].split(',').any(|x| x == tag), "{}: -etags lacks {}", lane.id, tag);
                }
                if lane.nuclei_scan() {
                    // no DoS, fuzz allowed: nuclei's own ignore list drops fuzz unless it is included by name;
                    // the same flag must never bring back the rest
                    let after = |f: &str| lits.iter().position(|s| *s == f).and_then(|i| lits.get(i + 1)).copied().unwrap_or("");
                    assert!(!lits[i + 1].split(',').any(|x| x == "fuzz"), "{}: fuzz is allowed", lane.id);
                    assert_eq!(after("-itags"), "fuzz", "{}", lane.id);
                    // no password guessing: these two are tagged fuzz, not bruteforce
                    assert_eq!(after("-eid"), "wordpress-xmlrpc-brute-force,CVE-2012-2122", "{}", lane.id);
                    assert!(lane.multis().any(|m| m == MultiPh::SafeTemplates), "{}: a template that crashes PHP", lane.id);
                }
            }
            if lane.tool == "nmap" {
                if let Some(i) = lits.iter().position(|s| *s == "--script") {
                    let expr = lits[i + 1];
                    if expr.contains(" and not ") {
                        for cat in ["brute", "dos", "exploit", "intrusive", "external", "broadcast"] {
                            assert!(expr.contains(cat), "{}: the category expression must exclude {}", lane.id, cat);
                        }
                    } else {
                        for s in expr.split(',') {
                            assert!(!s.ends_with("-brute") && s != "ftp-vsftpd-backdoor" && !s.contains("exploit"), "{}: script {}", lane.id, s);
                        }
                    }
                }
            }
        }
        if lane.tool == "rsync" {
            let last = lane.cmd.last().unwrap();
            let pull = matches!(last, Token::Parts(p) if p.first() == Some(&Part::Ph(Placeholder::LootDir)));
            let list = lit_in(&lane.cmd, "--list-only");
            assert!(pull || list, "{}: rsync only lists or pulls into loot", lane.id);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Every web lane has its IP-root form and its -name twin; name roots are pinned or skipped
// ---------------------------------------------------------------------------------------------

#[test]
fn every_web_lane_has_an_ip_root_form_and_a_name_twin() {
    let set = lanes();
    let mut pairs = 0;
    for lane in set.lanes.iter().filter(|l| l.target == TargetKind::WebRoot && l.when.fact == FactKind::WebRoot) {
        if lane.ip_roots_only() {
            if lane.id == "web-vhost-fuzz" {
                continue; // IP roots only, by its trigger
            }
            let twin = set.get(&format!("{}-name", lane.id)).unwrap_or_else(|| panic!("{}: no -name twin", lane.id));
            assert_eq!((twin.tool.as_str(), twin.modes, twin.parser.as_str()), (lane.tool.as_str(), lane.modes, lane.parser.as_str()), "{}", twin.id);
            assert!(twin.when.attrs.iter().any(|c| matches!(c, AttrClause::Exists(a) if a == "hostname")), "{}: twin must take name roots", twin.id);
            pairs += 1;
        } else {
            let ip = lane.id.strip_suffix("-name").unwrap_or_else(|| panic!("{}: a name-root lane must be a -name twin", lane.id));
            assert!(set.get(ip).is_some_and(|l| l.ip_roots_only()), "{}: no IP-root form", lane.id);
        }
    }
    // web-default-creds(-name) trigger on an identified `tech` (tested in
    // default_creds_run_only_allowlisted_templates_of_an_identified_product)
    assert_eq!(pairs, 11, "IP-root / -name pairs");
}

/// The scheduler's admission rule, mirrored here: a resolution-form lane never runs on a
/// `Pinned` root.
fn admit(lane: &Lane, inst: &Inst) -> Result<(), RenderError> {
    if let Fact::WebRoot(w) = &inst.trigger.rec.fact {
        if lane.needs_name_resolution && w.reach == Reach::Pinned {
            return Err(RenderError::Skip(render::SKIP_PINNED_UNSUPPORTED.into()));
        }
    }
    Ok(())
}

#[test]
fn pinned_name_roots_get_an_ip_url_and_a_host_header_or_are_skipped() {
    let set = lanes();
    let pinned_root = |a: &mut Value| {
        if a.get("reach").is_some() {
            a["reach"] = json!("pinned");
        }
    };
    let mut pinned_runs = 0;
    for lane in set.lanes.iter().filter(|l| l.target == TargetKind::WebRoot) {
        for mode in modes_of(lane) {
            for fam in [Fam::V4, Fam::V6] {
                if lane.ip_roots_only() {
                    // an IP-root lane never even sees a name root
                    let mut a = base_attrs(FactKind::WebRoot, fam.ip());
                    apply(&mut a, FactKind::WebRoot, &[AttrClause::Exists("hostname".into())]);
                    pinned_root(&mut a);
                    assert!(!trigger::pat_matches(&lane.when, &stored(1, FactKind::WebRoot, &a).rec.fact), "{}", lane.id);
                    continue;
                }
                let inst = instance_with(lane, mode, fam, &pinned_root);
                let r = admit(lane, &inst).and_then(|_| render_default(lane, &inst, mode, fam, None));
                let host = url_host(fam.ip());
                match r {
                    Err(RenderError::Skip(s)) => {
                        assert_eq!(s, render::SKIP_PINNED_UNSUPPORTED, "{}", lane.id);
                        assert!(lane.needs_name_resolution, "{}", lane.id);
                    }
                    Ok((argv, _)) => {
                        pinned_runs += 1;
                        if lane.tool == "nmap" {
                            // its own form: the address is the target, the name one header
                            assert_eq!(argv.last(), Some(&fam.ip().to_string()), "{}", lane.id);
                            assert_eq!(argv.iter().filter(|a| a.contains(NAME)).collect::<Vec<_>>(), [&format!("http.host={}", NAME)], "{}", lane.id);
                            continue;
                        }
                        assert!(argv.iter().any(|a| a.starts_with(&format!("https://{}:443", host)) || a.starts_with(&format!("http://{}:80", host))), "{}: no IP-form URL in {:?}", lane.id, argv);
                        assert!(argv.contains(&format!("Host: {}", NAME)), "{}: no Host header in {:?}", lane.id, argv);
                        for (i, a) in argv.iter().enumerate() {
                            if a.contains(NAME) {
                                assert!(*a == format!("Host: {}", NAME) || (i > 0 && argv[i - 1] == "-sni"), "{}: the name {:?} reaches the tool outside Host/SNI", lane.id, a);
                            }
                        }
                    }
                    Err(e) => panic!("{}: {}", lane.id, e),
                }
            }
        }
    }
    // the pinned forms: vhost-probe, web-nuclei-name and web-git-ntlm-name (both families/modes);
    // web-default-creds-name is tech-triggered and checked in its own test
    assert_eq!(pinned_runs, 2 * 2 + 2 + 2);
}

// ---------------------------------------------------------------------------------------------
// Lane shape checks
// ---------------------------------------------------------------------------------------------

/// The fact kinds each parser can emit (from its code), which a lane's `emits` must cover.
fn parser_kinds(parser: &str) -> &'static [&'static str] {
    match parser {
        "rustscan_grep" => &["port"],
        "naabu_jsonl" => &["port", "host", "hostname"],
        "nmap_xml" => &["port", "service", "hostname", "misconfig", "auth_surface", "ntlm_info", "clock_skew", "access", "cred", "vuln", "domain_info"],
        "nerva_json" => &["service", "access", "misconfig"],
        "httpx_jsonl" => &["web_root", "tech", "hostname", "cert"],
        "tlsx_jsonl" => &["cert", "hostname", "misconfig"],
        "testssl_json" => &["vuln", "misconfig"],
        "gowitness_jsonl" => &["web_root"],
        "katana_jsonl" => &["url", "hostname", "misconfig", "auth_surface"],
        "ferox_json" | "ffuf_json" | "shortscan_json" => &["url"],
        "ffuf_vhost_json" => &["vhost", "hostname"],
        "nuclei_jsonl" => &["cred", "access", "vuln"],
        "wpscan_json" => &["tech", "vuln", "user"],
        "searchsploit_json" | "vulnx_json" => &["vuln"],
        "dnsx_jsonl" => &["dns_record", "resolution", "hostname", "dc"],
        "subfinder_jsonl" | "crtsh_json" => &["hostname"],
        "rdap_json" | "cymru_whois" => &["ownership"],
        "dig_text" => &["misconfig", "service", "dns_record"],
        "dig_axfr" => &["misconfig", "dns_record", "hostname"],
        "netexec_smb" => &["ntlm_info", "domain_info", "misconfig", "access", "cred", "share", "user", "password_policy", "generated_file", "vuln"],
        "netexec_ldap" => &["domain_info", "access", "user", "password_policy"],
        "netexec_nfs" => &["share", "misconfig"],
        "spider_plus_json" => &["share", "loot", "cred", "user", "hostname", "host"],
        "smbclient_list" | "smbclient_ls" | "rsync_list" => &["share"],
        "enum4linux_json" => &["domain_info", "misconfig", "user", "share", "password_policy"],
        "ldif_rootdse" => &["domain_info", "hostname", "resolution", "dc"],
        "ldif_users" => &["user", "domain_info", "access"],
        "ssh_audit_json" => &["service", "misconfig"],
        "snmp_walk" => &["cred", "misconfig", "hostname", "service", "network", "host", "user"],
        "redis_info" => &["access", "service"],
        "trufflehog_json" => &["cred"],
        "exiftool_json" => &["user"],
        "loot_scan" | "redis_value" => &["loot", "cred", "user", "hostname", "host"],
        // the fetched URL's status, robots.txt entries, a script's API joins
        "http_fetch" => &["loot", "cred", "user", "hostname", "host", "url"],
        "redis_scan" => &["access", "url"],
        "redis_type" => &["url"],
        // the version refinement of the trigger's tech
        "joomla_manifest" => &["tech"],
        other => panic!("unknown parser {}", other),
    }
}

#[test]
fn shape_requests_8_27_29_30_31_37() {
    let set = lanes();
    for lane in set.lanes.iter().filter(|l| !l.internal) {
        // #29: emits cover everything the parser can emit
        let emits: BTreeSet<&str> = lane.emits.iter().map(|k| <&str>::from(*k)).collect();
        for k in parser_kinds(&lane.parser) {
            assert!(emits.contains(k), "{}: emits lacks `{}` ({} can emit it)", lane.id, k, lane.parser);
        }
        // #27: a flag-proxy tool carries {proxy} in every mode when it sends target traffic
        let prof = profile(lane);
        if lane.sends_target_traffic() && matches!(prof.proxy, ProxyStyle::Flag { .. } | ProxyStyle::HttpOnly { .. }) {
            for t in toks(lane) {
                assert!(t.contains(&Token::Multi(MultiPh::Proxy)), "{}: flag-proxy tool without {{proxy}}", lane.id);
            }
        }
        // #27: evidence lanes are osint
        if lane.evidence {
            assert_eq!(lane.class, ConcurrencyClass::Osint, "{}", lane.id);
        }
        // a lane whose tool reads the proxy through graftcp never names a proxy flag itself
        if prof.proxy == ProxyStyle::Graftcp {
            assert!(!lane.multis().any(|m| m == MultiPh::Proxy), "{}: graftcp tools get the wrapper, not {{proxy}}", lane.id);
        }
    }
    // #8: the stealth ffuf lanes send the profile's agent; stealth nerva is --fast (default ports)
    for lane in set.lanes.iter().filter(|l| l.tool == "ffuf" && l.modes.stealth) {
        assert!(lane.cmd_for(Mode::Stealth).contains(&Token::Multi(MultiPh::Ua)), "{}: {{ua}}", lane.id);
    }
    let svc = set.get("svc-id").unwrap();
    assert!(lit_in(svc.cmd_for(Mode::Stealth), "--fast") && !svc.modes.loud);
    // loud: rustscan finds the ports, nerva names them, and nmap gets only what nerva could not name
    let loud = |id: &str| set.get(id).unwrap();
    assert_eq!((loud("tcp-sweep-loud").tool.as_str(), loud("tcp-sweep-quick").tool.as_str()), ("rustscan", "rustscan"));
    for id in ["svc-version-loud", "svc-version-dns", "svc-id-deep"] {
        assert!(loud(id).fallback_for.as_ref().unwrap().on.contains(&beskar::sched::LaneState::Done) && !loud(id).absent.is_empty(), "{}", id);
    }
    assert!(set.lanes.iter().filter(|l| l.tool == "nmap" && l.modes.loud && [FactKind::Host, FactKind::Port].contains(&l.when.fact)).all(|l| l.fallback_for.is_some() || l.id == "udp-top"), "no nmap before the faster tools had their turn");
    // #30: rootDSE asks for namingContexts
    assert!(lit_in(&set.get("ldap-rootdse").unwrap().cmd, "namingContexts"));
    // #31: ldap-users-anon
    let users = set.get("ldap-users-anon").unwrap();
    assert_eq!(users.parser, "ldif_users");
    assert!(users.requires.iter().any(|b| b.pat.fact == FactKind::DomainInfo && b.pat.attrs.iter().any(|c| matches!(c, AttrClause::Exists(a) if a == "base_dn"))));
    for mode in [Mode::Loud, Mode::Stealth] {
        let inst = instance(users, mode, Fam::V6);
        let (argv, _) = render_default(users, &inst, mode, Fam::V6, None).unwrap();
        let i = argv.iter().position(|a| a == "-b").unwrap();
        assert_eq!(argv[i + 1], "dc=box,dc=htb");
        assert!(argv.contains(&"ldap://[2001:db8::77]:389".to_string()));
    }
    // #37: tlsx never combines -san/-cn with other probes; web-tls uses the agreed flags
    for lane in set.lanes.iter().filter(|l| l.tool == "tlsx") {
        for t in toks(lane) {
            assert!(!lit_in(t, "-san") && !lit_in(t, "-cn"), "{}: tlsx 1.5 refuses -san/-cn with other probes", lane.id);
        }
    }
    for f in ["-j", "-so", "-ss", "-ex", "-mm"] {
        assert!(lit_in(&set.get("web-tls").unwrap().cmd, f), "web-tls {}", f);
    }
    // #37: vulnx fires only when a CPE carries a version
    let vulnx = set.get("vulnx").unwrap();
    let svc_with = |cpe: &[&str]| {
        let mut a = base_attrs(FactKind::Service, V4);
        a["port"] = json!(22);
        a["cpe"] = json!(cpe);
        stored(1, FactKind::Service, &a).rec.fact
    };
    assert!(trigger::pat_matches(&vulnx.when, &svc_with(&["cpe:/a:apache:http_server:2.4.49"])));
    assert!(trigger::pat_matches(&vulnx.when, &svc_with(&["cpe:2.3:a:f5:nginx:1.30.9:*:*:*:*:*:*:*"])));
    assert!(!trigger::pat_matches(&vulnx.when, &svc_with(&["cpe:/o:linux:linux_kernel"])));
    assert!(!trigger::pat_matches(&vulnx.when, &svc_with(&["cpe:2.3:o:zyxel:zld_firmware:*:*:*:*:*:*:*:*"])));
    assert!(!trigger::pat_matches(&vulnx.when, &svc_with(&["cpe:/a:samba:samba:-"])));
}

#[test]
fn scan_type_and_public_ip_gates() {
    let set = lanes();
    let sweep = set.get("tcp-sweep-fallback").unwrap();
    let inst = instance(sweep, Mode::Loud, Fam::V4);
    let st = |root: bool, proxy: Option<&str>| {
        let (argv, _) = render_inst(sweep, &inst, Mode::Loud, proxy, &[], Path::new(LANE_DIR), root).unwrap();
        let i = argv.iter().position(|a| a == "-s").unwrap();
        argv[i + 1].clone()
    };
    assert_eq!(st(true, None), "s", "SYN with root");
    assert_eq!(st(false, None), "c", "CONNECT without root");
    assert_eq!(st(true, Some(PROXY)), "c", "no SYN through a proxy");
    // OSINT about an IP only leaves the box for public addresses
    for id in ["rdap-ip", "asn-lookup", "tls-evidence"] {
        let l = set.get(id).unwrap();
        for (ip, public) in [
            ("10.129.100.177", false),
            ("172.30.77.10", false),
            ("172.16.0.1", false),
            ("192.168.1.1", false),
            ("127.0.0.1", false),
            ("169.254.1.1", false),
            ("100.64.0.1", false),
            ("fe80::1", false),
            ("fd00::1", false),
            ("203.0.113.7", true),
            ("8.8.8.8", true),
            ("172.32.0.1", true),
            ("100.128.0.1", true),
            ("192.169.0.1", true),
            ("2a00:1450::1", true),
        ] {
            let f = stored(1, FactKind::Host, &json!({"ip": ip, "provider": null, "cdn": false})).rec.fact;
            assert_eq!(trigger::pat_matches(&l.when, &f), public, "{} on {}", id, ip);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// {ip_family}, cpe_no_version, {loot_dir} loot batches, Redis loot, {url} pin
// ---------------------------------------------------------------------------------------------

#[test]
fn every_nmap_lane_carries_ip_family_after_its_scan_type() {
    let set = lanes();
    let mut n = 0;
    for lane in set.lanes.iter().filter(|l| l.tool == "nmap") {
        for t in toks(lane) {
            let i = t.iter().position(|x| *x == Token::Multi(MultiPh::IpFamily)).unwrap_or_else(|| panic!("{}: no {{ip_family}}", lane.id));
            assert!(matches!(&t[i - 1], Token::Lit(f) if ["-sT", "-sU", "-sV"].contains(&f.as_str())), "{}: {{ip_family}} goes right after the scan type", lane.id);
            n += 1;
        }
        let inst = instance(lane, modes_of(lane)[0], Fam::V6);
        let (argv, _) = render_default(lane, &inst, modes_of(lane)[0], Fam::V6, None).unwrap();
        assert!(argv.contains(&"-6".to_string()), "{}: {:?}", lane.id, argv);
    }
    assert_eq!(n, 36, "one form each");
}

#[test]
fn vulnx_skips_a_cpe_without_a_version() {
    let set = lanes();
    let vulnx = set.get("vulnx").unwrap();
    let mut a = base_attrs(FactKind::Service, V4);
    a["port"] = json!(80);
    a["cpe"] = json!(["cpe:/a:apache:http_server:2.4.49", "cpe:/o:linux:linux_kernel"]);
    let svc = stored(1, FactKind::Service, &a);
    for (el, want) in [("cpe:/o:linux:linux_kernel", None), ("cpe:/a:apache:http_server:2.4.49", Some("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"))] {
        let inst = Inst { trigger: render::narrow_for_each(&svc, "cpe", el).unwrap(), bound: vec![] };
        let r = render_default(vulnx, &inst, Mode::Loud, Fam::V4, None);
        match want {
            None => assert_eq!(r.err(), Some(RenderError::Skip(render::SKIP_CPE_NO_VERSION.into()))),
            Some(c) => assert_eq!(r.unwrap().0[3], c),
        }
    }
}

#[test]
fn loot_secrets_scans_the_source_lane_dir_whole() {
    let set = lanes();
    let lane = set.get("loot-secrets").unwrap();
    assert!(!lane.placeholders().any(|p| *p == Placeholder::List), "no --include-paths list");
    let inst = instance(lane, Mode::Loud, Fam::V4);
    let (argv, r) = render_default(lane, &inst, Mode::Loud, Fam::V4, None).unwrap();
    assert_eq!(argv, vec!["trufflehog", "filesystem", "/data/loot/7/31/files", "--json", "--no-verification", "--no-update"]);
    assert!(r.files.is_empty());
}

#[test]
fn redis_loot_runs_scan_then_type_then_a_typed_read() {
    let set = lanes();
    let key_url = |ip: &str, q: &str| format!("redis://{}:6379/0/{}{}", url_host(ip), REDIS_KEY, q);
    for fam in [Fam::V4, Fam::V6] {
        let ip = fam.ip();
        // SCAN: only after INFO answered without AUTH (access anonymous on the same ip:port)
        let keys = set.get("redis-keys").unwrap();
        let inst = instance(keys, Mode::Loud, fam);
        let (argv, _) = render_default(keys, &inst, Mode::Loud, fam, None).unwrap();
        assert_eq!(argv, vec!["redis-cli", "-h", ip, "-p", "6379", "--no-auth-warning", "--json", "SCAN", "0", "COUNT", "200"]);
        // TYPE of one key: the key is one element, decoded
        let ty = set.get("redis-key-type").unwrap();
        let inst = instance_with(ty, Mode::Loud, fam, &|a| a["url"] = json!(key_url(ip, "")));
        let (argv, _) = render_default(ty, &inst, Mode::Loud, fam, None).unwrap();
        assert_eq!(argv[7..], ["TYPE".to_string(), "forge:sso:backend".to_string()]);
        // the read follows the type; an unsupported type never fires (and would skip)
        let read = set.get("redis-key-read").unwrap();
        for (t, cmd) in [("string", vec!["GETRANGE", "forge:sso:backend", "0", "65535"]), ("hash", vec!["HGETALL", "forge:sso:backend"]), ("list", vec!["LRANGE", "forge:sso:backend", "0", "99"])] {
            let inst = instance_with(read, Mode::Loud, fam, &|a| a["url"] = json!(key_url(ip, &format!("?type={}", t))));
            let (argv, _) = render_default(read, &inst, Mode::Loud, fam, None).unwrap();
            assert_eq!(argv[7..].to_vec(), cmd.iter().map(|s| s.to_string()).collect::<Vec<_>>(), "{}", t);
        }
        let stream = stored(1, FactKind::Url, &json!({"url": key_url(ip, "?type=stream"), "status": null, "kind": "file"}));
        assert!(!trigger::pat_matches(&read.when, &stream.rec.fact));
        let r = render_default(read, &Inst { trigger: stream, bound: vec![] }, Mode::Loud, fam, None);
        assert_eq!(r.err(), Some(RenderError::Skip(render::SKIP_REDIS_TYPE_UNSUPPORTED.into())));
    }
    // loud only, and never on a host whose INFO needed AUTH (no access(anonymous) binding)
    for id in ["redis-keys", "redis-key-type", "redis-key-read"] {
        assert!(!set.get(id).unwrap().modes.stealth, "{}", id);
    }
}

/// What the two pinned fetches fire on. `web-fetch-text` takes scripts and a robots.txt the
/// crawler read without a status; `web-fetch-endpoint` takes only a read-only API status endpoint
/// nothing requested yet: never a form, a query string, another path or a URL with a status.
#[test]
fn t14c_fetch_lanes_fire_on_scripts_robots_and_status_endpoints_only() {
    let set = lanes();
    let url = |u: &str, status: Value, kind: &str| stored(1, FactKind::Url, &json!({"url": u, "status": status, "kind": kind})).rec.fact;
    let text = &set.get("web-fetch-text").unwrap().when;
    for (u, s, k, want) in [
        ("http://www.forge.lab/robots.txt", Value::Null, "file", true),
        ("http://www.forge.lab/robots.txt", json!(200), "file", true),
        ("http://www.forge.lab/static/js/app.js", json!(200), "js", true),
        ("http://www.forge.lab/static/js/app.mjs", json!(200), "js", true),
        ("http://www.forge.lab/backup/notes.txt", json!(200), "file", true),
        // unknown status: only robots.txt at a site root
        ("http://www.forge.lab/backup/notes.txt", Value::Null, "file", false),
        ("http://www.forge.lab/x/robots.txt", Value::Null, "file", false),
        ("http://www.forge.lab/static/js/app.js", Value::Null, "js", false),
        ("http://www.forge.lab/static/js/app.js", json!(404), "js", false),
    ] {
        assert_eq!(trigger::pat_matches(text, &url(u, s.clone(), k)), want, "web-fetch-text on {} {:?} {}", u, s, k);
    }
    let lane = set.get("web-fetch-endpoint").unwrap();
    assert!(lane.modes.loud && lane.target == TargetKind::Bound("root".into()) && lane.class == ConcurrencyClass::Fetch);
    for (u, s, k, want) in [
        ("http://api-dev.forge.lab/v2/health", Value::Null, "endpoint", true),
        ("https://api.client.com/status", Value::Null, "endpoint", true),
        ("https://api.client.com/v1/openapi.json", Value::Null, "endpoint", true),
        ("https://api.client.com/Version", Value::Null, "endpoint", true),
        // requested already, a write, a query, another path, katana's bare base
        ("http://api-dev.forge.lab/v2/health", json!(200), "endpoint", false),
        ("http://api-dev.forge.lab/v2/health", Value::Null, "form", false),
        ("http://api-dev.forge.lab/v2/health?x=1", Value::Null, "endpoint", false),
        ("http://api-dev.forge.lab/v2/users/delete", Value::Null, "endpoint", false),
        ("http://api-dev.forge.lab/v2/healthy", Value::Null, "endpoint", false),
        ("http://api-dev.forge.lab/v2/", Value::Null, "endpoint", false),
        ("http://api-dev.forge.lab/v2/health/", Value::Null, "endpoint", false),
    ] {
        assert_eq!(trigger::pat_matches(&lane.when, &url(u, s.clone(), k)), want, "web-fetch-endpoint on {} {:?} {}", u, s, k);
    }
    // pinned like web-fetch-text: the name URL goes to its root's IP only
    for fam in [Fam::V4, Fam::V6] {
        let (argv, _) = render_default(lane, &instance(lane, Mode::Loud, fam), Mode::Loud, fam, None).unwrap();
        assert_eq!(argv.last().unwrap(), &format!("https://{}/v2/health", url_host(fam.ip())));
        assert!(argv.windows(2).any(|w| w == ["--max-filesize", "1048576"]) && argv.contains(&"--fail".to_string()));
    }
}

#[test]
fn web_fetch_text_pins_the_url_to_its_web_root() {
    let set = lanes();
    let lane = set.get("web-fetch-text").unwrap();
    assert_eq!(lane.target, TargetKind::Bound("root".into()));
    for fam in [Fam::V4, Fam::V6] {
        let host = url_host(fam.ip());
        // an IP URL needs no pin; the URL is one element after every option
        let inst = instance(lane, Mode::Loud, fam);
        let (argv, _) = render_default(lane, &inst, Mode::Loud, fam, None).unwrap();
        assert_eq!(argv.last().unwrap(), &format!("https://{}/backup/notes.txt", host), "the url validator drops the default port");
        assert!(!argv.contains(&"--resolve".to_string()));
        // a name URL is pinned to the IP of its root (www.forge.lab /backup/notes.txt)
        let name_url = |a: &mut Value| a["url"] = json!("https://dev.box.htb:443/backup/notes.txt");
        let mut inst = instance_with(lane, Mode::Stealth, fam, &name_url);
        let mut root = inst.bound[0].rec.fact.to_attrs();
        root["reach"] = json!("pinned");
        inst.bound = vec![stored(2, FactKind::WebRoot, &root)];
        for proxy in [None, Some(PROXY)] {
            let (argv, _) = render_default(lane, &inst, Mode::Stealth, fam, proxy).unwrap();
            let i = argv.iter().position(|a| a == "--resolve").expect("pinned");
            assert_eq!(argv[i + 1], format!("dev.box.htb:443:{}", host));
            if proxy.is_some() {
                assert!(argv.contains(&"socks5://127.0.0.1:1080".to_string()) && !argv.iter().any(|a| a.starts_with("socks5h://")), "the pinned IP goes to the proxy, not the name: {:?}", argv);
            }
        }
        // no root for the name: skipped, never resolved by curl
        inst.bound.clear();
        assert_eq!(render_default(lane, &inst, Mode::Stealth, fam, None).err(), Some(RenderError::Skip(render::SKIP_PINNED_UNSUPPORTED.into())));
    }
    // only small text files with a 200 fire it
    for (u, status, fires) in [
        ("http://10.129.100.177:80/backup/notes.txt", 200, true),
        ("http://10.129.100.177:80/.env", 200, false),
        ("http://10.129.100.177:80/app/config.yml", 200, true),
        ("http://10.129.100.177:80/backup/notes.txt", 404, false),
        ("http://10.129.100.177:80/download.zip", 200, false),
        ("http://10.129.100.177:80/backup/", 200, false),
    ] {
        let f = stored(1, FactKind::Url, &json!({"url": u, "status": status, "kind": "file"})).rec.fact;
        assert_eq!(trigger::pat_matches(&lane.when, &f), fires, "{} {}", u, status);
    }
}
