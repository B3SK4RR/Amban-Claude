//! Text parsers for other network services, plus [`kit`], the helpers they share: reading captured
//! output as a regular file (never through a symlink) with a size cap, streaming sanitised lines, and
//! stamping provenance and depth on each fact.
use super::{Captured, ParseCtx, Parser};
use crate::fact::model::{
    Access, Cred, CredKind, Fact, Host, Hostname, HostnameSource, Misconfig, Network, Proto, Service, Share, ShareAccess, ShareProto, Url, UrlKind, User,
};
use crate::fact::{validate, Confidence, FactRecord};
use kit::Emitter;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::LazyLock;

/// Helpers shared by the text parsers (`smb`, `ldap`, `dns_text`, `net_text`, `osint`, `loot`).
pub(crate) mod kit {
    use super::super::{Captured, ParseCtx};
    use crate::fact::model::{Confidence, Fact, FactRecord, Provenance, ScopeStatus, Subject};
    use crate::fact::sanitize;
    use std::collections::HashSet;
    use std::fs::File;
    use std::io::{BufRead, BufReader, Read};
    use std::net::IpAddr;
    use std::path::{Path, PathBuf};

    /// A parser reads at most this much of one file (raw output is capped at 256 MiB).
    pub const READ_CAP: u64 = 64 * 1024 * 1024;
    /// One text line is cut at this many bytes before it is sanitised.
    pub const LINE_CAP: usize = 8 * 1024;

    /// Collects a parser's facts with provenance: lane, parser, tool, run id, sanitised evidence
    /// (200 chars max) and depth. Scope stays `PendingApproval`; `scope::classify` sets it at ingest.
    /// Exact duplicates are dropped.
    pub struct Emitter<'a> {
        ctx: &'a ParseCtx<'a>,
        parser: &'static str,
        seen: HashSet<String>,
        out: Vec<FactRecord>,
    }

    impl<'a> Emitter<'a> {
        pub fn new(ctx: &'a ParseCtx<'a>, parser: &'static str) -> Emitter<'a> {
            Emitter { ctx, parser, seen: HashSet::new(), out: Vec::new() }
        }

        pub fn push(&mut self, fact: Fact, confidence: Confidence, evidence: &str) {
            let key = format!("{}|{}|{}", <&str>::from(fact.kind()), fact.identity(), fact.to_attrs());
            if !self.seen.insert(key) {
                return;
            }
            let trig = &self.ctx.trigger.rec;
            // same subject as the trigger keeps its depth; a new subject is one pivot further
            let depth = if fact.subject() == trig.fact.subject() { trig.depth } else { trig.depth.saturating_add(1) };
            self.out.push(FactRecord {
                fact,
                prov: Provenance {
                    lane_id: self.ctx.lane.id.clone(),
                    parser: self.parser.to_string(),
                    tool: self.ctx.lane.tool.clone(),
                    run_id: (self.ctx.run_id > 0).then_some(self.ctx.run_id),
                    evidence: sanitize::evidence(evidence),
                    ts: crate::fact::store::now(),
                },
                confidence,
                depth,
                scope: ScopeStatus::PendingApproval,
            });
        }

        pub fn finish(self) -> Vec<FactRecord> {
            self.out
        }
    }

    /// The IP the trigger fact is about, when its subject is an IP.
    pub fn trigger_ip(ctx: &ParseCtx) -> Option<IpAddr> {
        match ctx.trigger.rec.fact.subject() {
            Subject::Ip(a) => Some(a),
            _ => None,
        }
    }

    /// The port the trigger fact is about, if any.
    pub fn trigger_port(ctx: &ParseCtx) -> Option<u16> {
        ctx.trigger.rec.fact.port()
    }

    /// Open `path` only if it is a regular file. A symlink, directory, FIFO or device is refused, so a
    /// tool's output never makes a parser read through a link.
    pub fn open_regular(path: &Path) -> Option<File> {
        let md = std::fs::symlink_metadata(path).ok()?;
        if !md.file_type().is_file() {
            return None;
        }
        File::open(path).ok()
    }

    /// Read at most `cap` bytes of a regular file.
    pub fn read_capped(path: &Path, cap: u64) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        open_regular(path)?.take(cap).read_to_end(&mut buf).ok()?;
        Some(buf)
    }

    /// The machine-readable artifact when the tool wrote one, else raw stdout.
    pub fn primary(out: &Captured) -> &Path {
        match &out.artifact_path {
            Some(a) if open_regular(a).is_some() => a,
            _ => &out.stdout_path,
        }
    }

    /// Sanitised lines of a file, streamed (never the 1 MiB `stdout_head`). Each line is cut at
    /// [`LINE_CAP`] bytes and passed through `sanitize::clean`; tabs and leading spaces are kept for
    /// column parsing.
    pub fn lines(path: &Path) -> impl Iterator<Item = String> {
        open_regular(path)
            .map(|f| BufReader::new(f.take(READ_CAP)))
            .into_iter()
            .flat_map(|r| r.split(b'\n').map_while(Result::ok).map(|l| clean_line(&l)))
    }

    /// One raw line → sanitised text.
    pub fn clean_line(raw: &[u8]) -> String {
        sanitize::clean_max(&raw[..raw.len().min(LINE_CAP)], LINE_CAP)
    }

    /// A target-controlled value → sanitised, trimmed, at most `max` chars.
    pub fn text(s: &str, max: usize) -> String {
        sanitize::clean_max(s.as_bytes(), max).trim().to_string()
    }

    /// `Some(text)` unless it is empty after sanitising.
    pub fn opt_text(s: &str, max: usize) -> Option<String> {
        Some(text(s, max)).filter(|t| !t.is_empty())
    }

    /// Parse a JSON document from a regular file (streamed through a capped reader).
    pub fn json(path: &Path) -> Option<serde_json::Value> {
        let f = open_regular(path)?;
        serde_json::from_reader(BufReader::new(f.take(READ_CAP))).ok()
    }

    /// The lane directory (`<data>/loot/<eng>/<run>/`) this capture belongs to: the parent of `out`.
    /// `None` when the capture has no real lane dir.
    pub fn lane_dir(out: &Captured) -> Option<PathBuf> {
        out.stdout_path.parent().filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf)
    }

    /// The lane's `files/` directory (`{loot_dir}`).
    pub fn lane_files(out: &Captured) -> Option<PathBuf> {
        lane_dir(out).map(|d| d.join("files"))
    }

    /// Display form of a secret: its first 4 characters (fewer for a short secret, so at most half
    /// shows) and its length. The secret itself never reaches evidence.
    pub fn redact(secret: &str) -> String {
        let n = secret.chars().count();
        let shown: String = secret.chars().take(4.min(n / 2)).collect();
        format!("{}…({} chars)", sanitize::clean(shown.as_bytes()), n)
    }

    /// Lowercase snake_case of the product for `Service.fingerprint` (`canon|product|version|tunnel`).
    pub fn fingerprint(canon: &str, product: &str, version: &str, tunnel: &str) -> String {
        format!("{}|{}|{}|{}", canon, product.to_lowercase(), version, tunnel)
    }

}

/// Characters a share/export name may never carry into a fact (controls are already gone).
fn nfs_export_ok(s: &str) -> bool {
    s.starts_with('/') && s.len() <= 255 && !s.split('/').any(|c| c == "..") && !s.chars().any(|c| c.is_control() || matches!(c, '"' | '\'' | '`' | '\\' | ';' | '|' | '$'))
}

/// A minimal `Service` used to refine one: merge never overwrites with empty.
pub(crate) fn service_refine(ip: IpAddr, port: u16, proto: Proto, canon: &str, product: &str, version: &str, extra: &str) -> Service {
    Service {
        ip,
        port,
        proto,
        canon: canon.to_string(),
        name: canon.to_string(),
        product: product.to_string(),
        version: version.to_string(),
        extra: extra.to_string(),
        tunnel: String::new(),
        cpe: BTreeSet::new(),
        scripts: BTreeMap::new(),
        fingerprint: kit::fingerprint(canon, product, version, ""),
    }
}

fn trigger_proto(ctx: &ParseCtx, default: Proto) -> Proto {
    match &ctx.trigger.rec.fact {
        Fact::Service(s) => s.proto,
        Fact::Port(p) => p.proto,
        Fact::Unmatched(u) => u.proto,
        _ => default,
    }
}

// =============================================================================================
// netexec_nfs
// =============================================================================================

/// `netexec_nfs`: nxc nfs text → share(nfs), misconfig(root_escape).
pub struct NetexecNfs;

impl Parser for NetexecNfs {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "netexec_nfs");
        let fallback_ip = kit::trigger_ip(ctx);
        // column offsets of the `--shares` table, from its header
        let mut table: Option<(usize, usize, usize, usize)> = None;
        for line in kit::lines(kit::primary(out)) {
            let Some(l) = super::smb::split_nxc(&line) else { continue };
            if l.proto != "NFS" {
                continue;
            }
            let Some(ip) = l.ip.or(fallback_ip) else { continue };
            let c = l.content.as_str();
            let ct = c.trim();
            if let Some(v) = paren_value(ct, "root escape") {
                if v.eq_ignore_ascii_case("true") {
                    em.push(
                        Fact::Misconfig(Misconfig { ip, port: Some(l.port), kind: "nfs_root_escape".into(), detail: kit::text(ct, 200) }),
                        Confidence::Observed,
                        &line,
                    );
                }
                continue;
            }
            if ct.starts_with('[') {
                table = None;
                // `--enum-shares`: `[+] /srv/nfs/share` names an export it could mount
                if let Some(path) = ct.strip_prefix("[+] ").map(str::trim).filter(|p| nfs_export_ok(p)) {
                    em.push(Fact::Share(nfs_share(ip, path, ShareAccess::Read, None)), Confidence::Observed, &line);
                }
                continue;
            }
            let chars: Vec<char> = c.chars().collect();
            let s: String = chars.iter().collect();
            if s.contains("Perms") && s.contains("Share") && s.contains("UID") {
                let at = |w: &str| s.find(w).map(|b| s[..b].chars().count());
                table = match (at("Perms"), at("Storage Usage"), at("Share"), at("Access List")) {
                    (Some(p), Some(u), Some(sh), al) => Some((p, u, sh, al.unwrap_or(usize::MAX))),
                    _ => None,
                };
                continue;
            }
            if ct.starts_with("---") {
                continue;
            }
            let Some((pc, _uc, sc, ac)) = table else { continue };
            let col = |a: usize, b: usize| -> String { chars.iter().skip(a).take(b.saturating_sub(a)).collect::<String>().trim().to_string() };
            let perms = col(pc, pc + 8);
            let share = col(sc, ac);
            let access_list = if ac == usize::MAX { String::new() } else { col(ac, usize::MAX) };
            if !nfs_export_ok(&share) {
                continue;
            }
            let access = if perms.contains('w') {
                ShareAccess::ReadWrite
            } else if perms.contains('r') {
                ShareAccess::Read
            } else {
                ShareAccess::Listed
            };
            em.push(Fact::Share(nfs_share(ip, &share, access, kit::opt_text(&access_list, 200))), Confidence::Observed, &line);
        }
        em.finish()
    }
}

fn nfs_share(ip: IpAddr, path: &str, access: ShareAccess, comment: Option<String>) -> Share {
    Share {
        ip,
        proto: ShareProto::Nfs,
        name: kit::text(path, 255),
        share_type: Some("nfs".into()),
        comment,
        access,
        via: Some("anonymous".into()),
        entries_sample: Vec::new(),
        entry_count: None,
    }
}

/// `(key:value)` inside a netexec banner, e.g. `(signing:True)`.
pub(crate) fn paren_value<'s>(s: &'s str, key: &str) -> Option<&'s str> {
    let start = s.find(&format!("({}:", key))? + key.len() + 2;
    let end = s[start..].find(')')? + start;
    Some(s[start..end].trim())
}

// =============================================================================================
// rsync_list
// =============================================================================================

/// `rsync_list`: rsync list text to share(rsync). The daemon prints its MOTD first, then one line
/// per module as `printf("%-15s\t%s\n", name, comment)`. Only that exact shape is a module, so MOTD
/// text never becomes a share.
pub struct RsyncList;

impl Parser for RsyncList {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "rsync_list");
        let Some(ip) = kit::trigger_ip(ctx) else { return Vec::new() };
        for line in kit::lines(kit::primary(out)) {
            let Some((head, comment)) = line.split_once('\t') else { continue };
            let name = head.trim_end_matches(' ');
            let n = name.chars().count();
            // `%-15s`: the name padded with spaces to at least 15 columns, nothing else
            if n == 0 || head.chars().count() != n.max(15) || name.contains(char::is_whitespace) || name.starts_with('@') {
                continue;
            }
            let Ok(name) = validate::share(name) else { continue };
            em.push(
                Fact::Share(Share {
                    ip,
                    proto: ShareProto::Rsync,
                    name,
                    share_type: Some("rsync".into()),
                    comment: kit::opt_text(comment, 200),
                    access: ShareAccess::Listed,
                    via: Some("anonymous".into()),
                    entries_sample: Vec::new(),
                    entry_count: None,
                }),
                Confidence::Observed,
                &line,
            );
        }
        em.finish()
    }
}

// =============================================================================================
// snmp_walk
// =============================================================================================

/// `snmp_walk`: snmpwalk text to hostname, network, host, user, cred, service hints. Reads numeric
/// and symbolic output. Any answered varbind proves the community works, giving
/// `cred(community_string)` (and `misconfig(snmp_default_community)` for `public`/`private`).
pub struct SnmpWalk;

/// A varbind: numeric OID (dotted, no leading dot) and its value text.
struct Varbind {
    oid: String,
    value: String,
    raw: String,
}

const OID_SYS_OBJECT_ID: &str = "1.3.6.1.2.1.1.2.0";
const OID_SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";
/// UCD-SNMP-MIB versionTag: the agent's own version. Only net-snmp serves this subtree, and only the
/// full walk reaches it.
const OID_UCD_VERSION_TAG: &str = "1.3.6.1.4.1.2021.100.2.0";
const OID_IP_AD_ENT_ADDR: &str = "1.3.6.1.2.1.4.20.1.1.";
const OID_IP_AD_ENT_MASK: &str = "1.3.6.1.2.1.4.20.1.3.";
/// IP-MIB ipAddressPrefix (`…4.34.1.5.1.4.a.b.c.d = OID: …4.32.1.5.<if>.1.4.n.n.n.n.<len>`)
const OID_IP_ADDRESS_PREFIX_V4: &str = "1.3.6.1.2.1.4.34.1.5.1.4.";
/// IP-MIB ipAddressType (`1` unicast, `2` anycast, `3` broadcast)
const OID_IP_ADDRESS_TYPE_V4: &str = "1.3.6.1.2.1.4.34.1.4.1.4.";
const OID_HR_SW_RUN_NAME: &str = "1.3.6.1.2.1.25.4.2.1.2.";
const OID_HR_SW_RUN_PATH: &str = "1.3.6.1.2.1.25.4.2.1.4.";
const OID_HR_SW_RUN_PARAMS: &str = "1.3.6.1.2.1.25.4.2.1.5.";
/// NET-SNMP-EXTEND-MIB: nsExtendCommand, nsExtendArgs, nsExtendOutput1Line, nsExtendOutputFull, nsExtendOutLine
const OID_NS_EXTEND: &[&str] = &["1.3.6.1.4.1.8072.1.3.2.2.1.2.", "1.3.6.1.4.1.8072.1.3.2.2.1.3.", "1.3.6.1.4.1.8072.1.3.2.3.1.1.", "1.3.6.1.4.1.8072.1.3.2.3.1.2.", "1.3.6.1.4.1.8072.1.3.2.4.1.2."];
/// LanMgr-Mib-II svUserName (Windows SNMP agents)
const OID_LANMGR_USER: &str = "1.3.6.1.4.1.77.1.2.25.1.1.";

/// Symbolic names printed when MIBs are loaded, mapped to numeric prefixes.
const SYMBOLIC: &[(&str, &str)] = &[
    ("SNMPv2-MIB::sysDescr", "1.3.6.1.2.1.1.1"),
    ("SNMPv2-MIB::sysObjectID", "1.3.6.1.2.1.1.2"),
    ("DISMAN-EVENT-MIB::sysUpTimeInstance", "1.3.6.1.2.1.1.3.0"),
    ("SNMPv2-MIB::sysContact", "1.3.6.1.2.1.1.4"),
    ("SNMPv2-MIB::sysName", "1.3.6.1.2.1.1.5"),
    ("SNMPv2-MIB::sysLocation", "1.3.6.1.2.1.1.6"),
    ("IP-MIB::ipAdEntAddr", "1.3.6.1.2.1.4.20.1.1"),
    ("IP-MIB::ipAdEntNetMask", "1.3.6.1.2.1.4.20.1.3"),
    ("HOST-RESOURCES-MIB::hrSWRunName", "1.3.6.1.2.1.25.4.2.1.2"),
    ("HOST-RESOURCES-MIB::hrSWRunPath", "1.3.6.1.2.1.25.4.2.1.4"),
    ("HOST-RESOURCES-MIB::hrSWRunParameters", "1.3.6.1.2.1.25.4.2.1.5"),
    ("NET-SNMP-EXTEND-MIB::nsExtendCommand", "1.3.6.1.4.1.8072.1.3.2.2.1.2"),
    ("NET-SNMP-EXTEND-MIB::nsExtendArgs", "1.3.6.1.4.1.8072.1.3.2.2.1.3"),
    ("NET-SNMP-EXTEND-MIB::nsExtendOutput1Line", "1.3.6.1.4.1.8072.1.3.2.3.1.1"),
    ("NET-SNMP-EXTEND-MIB::nsExtendOutputFull", "1.3.6.1.4.1.8072.1.3.2.3.1.2"),
    ("NET-SNMP-EXTEND-MIB::nsExtendOutLine", "1.3.6.1.4.1.8072.1.3.2.4.1.2"),
];

static VARBIND: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?P<oid>(?:iso|\.?1|[A-Za-z][A-Za-z0-9-]*::[A-Za-z][A-Za-z0-9]*)[^ =]*) = (?P<val>.*)$").unwrap());
static URL_HOST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?P<scheme>rsync|smb|ftp|sftp|ssh|https?|ldaps?|redis|mysql|postgres(?:ql)?|mongodb|nfs)://(?:(?P<user>[^:@/\s]+)(?::(?P<pass>[^@/\s]+))?@)?(?P<host>\[[0-9a-f:]+\]|[A-Za-z0-9.-]+)(?::(?P<port>\d{1,5}))?").unwrap());
static IPV4: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|[^0-9.])((?:\d{1,3}\.){3}\d{1,3})(?:$|[^0-9.])").unwrap());
static CMDLINE_SECRET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(?:^|\s)--?(?P<key>password|passwd|pass|pwd|secret|token|api-?key|auth)(?:=|\s+)(?P<val>"[^"]+"|'[^']+'|\S+)"#).unwrap());
static CMDLINE_USER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)(?:^|\s)--?(?:user|username|login)(?:=|\s+)(?P<val>"[^"]+"|'[^']+'|\S+)"#).unwrap());

/// Normalise the OID part of a varbind line to dotted numeric form.
fn numeric_oid(oid: &str) -> String {
    for (sym, num) in SYMBOLIC {
        if let Some(rest) = oid.strip_prefix(sym) {
            return format!("{}{}", num, rest);
        }
    }
    let o = oid.trim_start_matches('.');
    match o.strip_prefix("iso") {
        Some(rest) => format!("1{}", rest),
        None => o.to_string(),
    }
}

/// `STRING: "x"` → `x`; `IpAddress: a.b.c.d` → `a.b.c.d`; `OID: iso.3…` → `1.3…`; `""` → ``.
fn varbind_value(v: &str) -> String {
    let v = v.trim();
    let body = match v.split_once(": ") {
        Some((ty, rest)) if !ty.contains(' ') && !ty.starts_with('"') => rest,
        _ => v,
    };
    let body = body.trim();
    let unq = body.strip_prefix('"').map(|b| b.strip_suffix('"').unwrap_or(b)).unwrap_or(body);
    if v.starts_with("OID:") {
        return numeric_oid(unq);
    }
    unq.to_string()
}

fn parse_varbinds(out: &Captured) -> Vec<Varbind> {
    let mut vbs: Vec<Varbind> = Vec::new();
    for line in kit::lines(kit::primary(out)) {
        if let Some(c) = VARBIND.captures(&line) {
            let val = &c["val"];
            if val.starts_with("No more variables") || val.starts_with("No Such Object") || val.starts_with("No Such Instance") {
                continue;
            }
            vbs.push(Varbind { oid: numeric_oid(&c["oid"]), value: varbind_value(val), raw: line.clone() });
        } else if let Some(last) = vbs.last_mut() {
            // a STRING with embedded newlines continues on the following lines
            if last.raw.matches('"').count() % 2 == 1 && last.value.len() < 16 * 1024 {
                let cont = line.strip_suffix('"').unwrap_or(&line);
                last.value.push('\n');
                last.value.push_str(cont);
                last.raw.push('\n');
                last.raw.push_str(&line);
            }
        }
    }
    vbs
}

/// The community this lane used: the literal after `-c` in the lane's argv, or the secret of the
/// triggering `cred(community_string)` when the lane renders `{community}`.
fn lane_community(ctx: &ParseCtx) -> Option<String> {
    use crate::lane::model::Token;
    let cmd = match ctx.mode {
        crate::lane::model::Mode::Stealth => ctx.lane.cmd_stealth.as_ref().unwrap_or(&ctx.lane.cmd),
        crate::lane::model::Mode::Loud => &ctx.lane.cmd,
    };
    let mut it = cmd.iter();
    while let Some(t) = it.next() {
        if *t == Token::Lit("-c".into()) {
            if let Some(Token::Lit(c)) = it.next() {
                return validate::community(c).ok();
            }
            break;
        }
    }
    let creds = std::iter::once(&ctx.trigger.rec.fact).chain(ctx.bound.iter().map(|b| &b.rec.fact));
    for f in creds {
        if let Fact::Cred(c) = f {
            if c.kind == CredKind::CommunityString {
                return validate::community(&c.secret).ok();
            }
        }
    }
    None
}

fn strip_quotes(s: &str) -> &str {
    s.trim_matches(|c| c == '"' || c == '\'')
}

/// `5.9.5.2`, `5.10.pre1`: a version from the agent, not free text.
fn dotted_version(v: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9]{1,4}(\.[0-9A-Za-z-]{1,8}){1,5}$").unwrap());
    RE.is_match(v)
}

fn public_unicast_v4(a: &std::net::Ipv4Addr) -> bool {
    !(a.is_loopback() || a.is_unspecified() || a.is_broadcast() || a.is_multicast() || a.is_link_local() || a.octets()[0] == 0)
}

impl Parser for SnmpWalk {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "snmp_walk");
        let Some(ip) = kit::trigger_ip(ctx) else { return Vec::new() };
        let port = kit::trigger_port(ctx).unwrap_or(161);
        let vbs = parse_varbinds(out);
        if vbs.is_empty() {
            return Vec::new();
        }
        // the agent answered: the community works
        if let Some(community) = lane_community(ctx) {
            let ev = format!("snmp v2c community {} answered {} varbinds", kit::redact(&community), vbs.len());
            em.push(
                Fact::Cred(Cred { ip, service: Some("snmp".into()), principal: String::new(), secret: community.clone(), kind: CredKind::CommunityString }),
                Confidence::Observed,
                &ev,
            );
            if matches!(community.as_str(), "public" | "private") {
                em.push(
                    Fact::Misconfig(Misconfig { ip, port: Some(port), kind: "snmp_default_community".into(), detail: format!("community '{}' answers (v2c)", community) }),
                    Confidence::Observed,
                    &ev,
                );
            }
        }
        let mut addrs: BTreeMap<String, (Option<IpAddr>, Option<IpAddr>)> = BTreeMap::new();
        let mut proc_names: BTreeMap<String, String> = BTreeMap::new();
        let mut texts: Vec<(&Varbind, &'static str)> = Vec::new();
        // ipAddressTable lists broadcast addresses too: only unicast ones are interfaces
        let addr_type: BTreeMap<&str, &str> = vbs.iter().filter_map(|vb| vb.oid.strip_prefix(OID_IP_ADDRESS_TYPE_V4).map(|a| (a, vb.value.as_str()))).collect();
        for vb in &vbs {
            let o = vb.oid.as_str();
            if o == OID_SYS_NAME {
                if let Ok(h) = validate::hostname(&vb.value, false) {
                    em.push(Fact::Hostname(Hostname { fqdn: h, via: BTreeSet::from([HostnameSource::Snmp]) }), Confidence::Observed, &vb.raw);
                }
            } else if o == OID_SYS_OBJECT_ID && vb.value.starts_with("1.3.6.1.4.1.8072.") {
                // NET-SNMP-MIB::netSnmpAgentOIDs: the agent is net-snmp
                em.push(Fact::Service(service_refine(ip, port, Proto::Udp, "snmp", "net-snmp", "", "")), Confidence::Observed, &vb.raw);
            } else if o == OID_UCD_VERSION_TAG && dotted_version(&vb.value) {
                em.push(Fact::Service(service_refine(ip, port, Proto::Udp, "snmp", "net-snmp", &vb.value, "")), Confidence::Observed, &vb.raw);
            } else if let Some(a) = o.strip_prefix(OID_IP_AD_ENT_ADDR) {
                addrs.entry(a.to_string()).or_default().0 = vb.value.parse().ok();
            } else if let Some(a) = o.strip_prefix(OID_IP_AD_ENT_MASK) {
                addrs.entry(a.to_string()).or_default().1 = vb.value.parse().ok();
            } else if let Some(rest) = o.strip_prefix(OID_IP_ADDRESS_PREFIX_V4) {
                // the prefix OID ends in `.<len>`; the instance is the address
                let unicast = addr_type.get(rest).is_none_or(|t| *t == "1");
                if let (true, Ok(addr), Some(len)) = (unicast, rest.parse::<IpAddr>(), vb.value.rsplit('.').next().and_then(|l| l.parse::<u8>().ok())) {
                    if let Ok(net) = ipnet::IpNet::new(addr, len) {
                        push_iface(&mut em, ip, addr, Some(net), &vb.raw);
                    }
                }
            } else if let Some(pid) = o.strip_prefix(OID_HR_SW_RUN_NAME) {
                proc_names.insert(pid.to_string(), vb.value.clone());
            } else if o.starts_with(OID_HR_SW_RUN_PARAMS) || o.starts_with(OID_HR_SW_RUN_PATH) {
                texts.push((vb, "process command line"));
            } else if OID_NS_EXTEND.iter().any(|p| o.starts_with(p)) {
                texts.push((vb, "nsExtend"));
            } else if o.starts_with(OID_LANMGR_USER) {
                if let Some(p) = kit::opt_text(&vb.value, 128).filter(|p| !p.contains(char::is_whitespace)) {
                    em.push(Fact::User(User { principal: p, domain: None, sources: BTreeSet::from(["snmp".to_string()]), display_name: None }), Confidence::Observed, &vb.raw);
                }
            }
        }
        for (iface, mask) in addrs.values() {
            let Some(addr) = *iface else { continue };
            let net = match (addr, mask) {
                (IpAddr::V4(a), Some(IpAddr::V4(m))) => ipnet::Ipv4Net::with_netmask(a, *m).ok().map(ipnet::IpNet::V4),
                _ => None,
            };
            let shown = mask.map(|m| m.to_string()).unwrap_or_else(|| "?".into());
            push_iface(&mut em, ip, addr, net, &format!("ipAdEntAddr {} mask {}", addr, shown));
        }
        for (vb, what) in texts {
            let pid = vb.oid.rsplit('.').next().unwrap_or_default();
            let ev_head = match proc_names.get(pid) {
                Some(n) => format!("{} of {} (pid {})", what, n, pid),
                None => what.to_string(),
            };
            scan_text_hints(&mut em, ip, &vb.value, &ev_head);
        }
        em.finish()
    }
}

/// An interface address of the walked agent: `host` (not the agent's own, not loopback) and its
/// `network`.
fn push_iface(em: &mut Emitter, agent: IpAddr, addr: IpAddr, net: Option<ipnet::IpNet>, evidence: &str) {
    if let IpAddr::V4(v4) = addr {
        if !public_unicast_v4(&v4) {
            return;
        }
    }
    if addr.is_loopback() || addr.is_unspecified() || net.is_some_and(|n| n.prefix_len() + 1 < n.max_prefix_len() && (addr == n.broadcast() || addr == n.network())) {
        return;
    }
    if let Some(n) = net.map(|n| n.trunc()) {
        if n.prefix_len() > 0 && n.prefix_len() < n.max_prefix_len() {
            em.push(Fact::Network(Network { cidr: n, via: "snmp".into() }), Confidence::Observed, evidence);
        }
    }
    if addr != agent {
        em.push(Fact::Host(Host { ip: addr, provider: None, cdn: false }), Confidence::Observed, evidence);
    }
}

/// Process command lines and extend output: hosts and service hints from URLs and IPv4 addresses,
/// and secrets passed on the command line (`--password x`, `user:pass@host`).
fn scan_text_hints(em: &mut Emitter, agent: IpAddr, text: &str, ev_head: &str) {
    let flat: String = text.chars().map(|c| if c == '\n' { ' ' } else { c }).collect();
    let ev = |extra: &str| format!("{}: {}", ev_head, extra);
    for c in URL_HOST.captures_iter(&flat) {
        let scheme = c["scheme"].to_ascii_lowercase();
        let host = c["host"].trim_matches(|ch| ch == '[' || ch == ']');
        let port = c.name("port").and_then(|p| p.as_str().parse::<u16>().ok()).filter(|p| *p > 0).or_else(|| default_port(&scheme));
        let shown = format!("{}://{}{}", scheme, kit::text(&c["host"], 100), c.name("port").map(|p| format!(":{}", p.as_str())).unwrap_or_default());
        match host.parse::<IpAddr>() {
            Ok(a) if !a.is_loopback() && !a.is_unspecified() => {
                if a != agent {
                    em.push(Fact::Host(Host { ip: a, provider: None, cdn: false }), Confidence::Derived, &ev(&shown));
                }
                if let (Some(p), Some(canon)) = (port, canon_of(&scheme)) {
                    em.push(Fact::Service(service_refine(a, p, Proto::Tcp, canon, "", "", "")), Confidence::Reported, &ev(&shown));
                }
            }
            Ok(_) => {}
            Err(_) => {
                if let Ok(h) = validate::hostname(host, false) {
                    em.push(Fact::Hostname(Hostname { fqdn: h, via: BTreeSet::from([HostnameSource::Snmp]) }), Confidence::Derived, &ev(&shown));
                }
            }
        }
        if let (Some(u), Some(p)) = (c.name("user"), c.name("pass")) {
            if let Ok(a) = host.parse::<IpAddr>() {
                let secret = kit::text(p.as_str(), 512);
                let ev_s = ev(&format!("{}://{}:{}@{}", scheme, kit::text(u.as_str(), 64), kit::redact(&secret), host));
                em.push(Fact::Cred(Cred { ip: a, service: canon_of(&scheme).map(str::to_string), principal: kit::text(u.as_str(), 128), secret, kind: CredKind::Password }), Confidence::Observed, &ev_s);
            }
        }
    }
    for c in IPV4.captures_iter(&flat) {
        if let Ok(IpAddr::V4(v4)) = c[1].parse::<IpAddr>() {
            if public_unicast_v4(&v4) && IpAddr::V4(v4) != agent {
                em.push(Fact::Host(Host { ip: IpAddr::V4(v4), provider: None, cdn: false }), Confidence::Derived, &ev(&v4.to_string()));
            }
        }
    }
    if let Some(c) = CMDLINE_SECRET.captures(&flat) {
        let secret = kit::text(strip_quotes(&c["val"]), 512);
        if !secret.is_empty() {
            let principal = CMDLINE_USER.captures(&flat).map(|u| kit::text(strip_quotes(&u["val"]), 128)).unwrap_or_default();
            let kind = if c["key"].to_ascii_lowercase().contains("pass") || c["key"].eq_ignore_ascii_case("pwd") { CredKind::Password } else { CredKind::ApiKey };
            let ev_s = ev(&format!("--{} {}", c["key"].to_ascii_lowercase(), kit::redact(&secret)));
            em.push(Fact::Cred(Cred { ip: agent, service: None, principal, secret, kind }), Confidence::Observed, &ev_s);
        }
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    Some(match scheme {
        "rsync" => 873,
        "smb" => 445,
        "ftp" => 21,
        "sftp" | "ssh" => 22,
        "http" => 80,
        "https" => 443,
        "ldap" => 389,
        "ldaps" => 636,
        "redis" => 6379,
        "mysql" => 3306,
        "postgres" | "postgresql" => 5432,
        "mongodb" => 27017,
        "nfs" => 2049,
        _ => return None,
    })
}

fn canon_of(scheme: &str) -> Option<&'static str> {
    Some(match scheme {
        "rsync" => "rsync",
        "smb" => "smb",
        "ftp" => "ftp",
        "sftp" | "ssh" => "ssh",
        "http" => "http",
        "https" => "https",
        "ldap" => "ldap",
        "ldaps" => "ldaps",
        "redis" => "redis",
        "mysql" => "mysql",
        "postgres" | "postgresql" => "postgresql",
        "mongodb" => "mongodb",
        "nfs" => "nfs",
        _ => return None,
    })
}

// =============================================================================================
// redis_info
// =============================================================================================

/// `redis_info`: redis-cli INFO → access(anonymous), service refine.
pub struct RedisInfo;

impl Parser for RedisInfo {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "redis_info");
        let Some(ip) = kit::trigger_ip(ctx) else { return Vec::new() };
        let port = kit::trigger_port(ctx).unwrap_or(6379);
        let mut info: BTreeMap<String, String> = BTreeMap::new();
        let mut first = String::new();
        for line in kit::lines(kit::primary(out)) {
            if line.contains("NOAUTH") || line.contains("WRONGPASS") || line.contains("-DENIED") {
                // a password is required: nothing anonymous here
                return Vec::new();
            }
            if let Some((k, v)) = line.split_once(':') {
                if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    if first.is_empty() {
                        first = line.clone();
                    }
                    info.insert(k.to_string(), kit::text(v, 200));
                }
            }
        }
        let Some(version) = info.get("redis_version").cloned() else { return Vec::new() };
        let ev = format!("INFO server without AUTH: redis_version:{} redis_mode:{}", version, info.get("redis_mode").map(String::as_str).unwrap_or(""));
        em.push(Fact::Access(Access { ip, port: Some(port), principal: "anonymous".into(), level: "anonymous".into() }), Confidence::Observed, &ev);
        let mut extra = Vec::new();
        for k in ["redis_mode", "os"] {
            if let Some(v) = info.get(k).filter(|v| !v.is_empty()) {
                extra.push(format!("{}:{}", k, v));
            }
        }
        let version = validate::word(&version).unwrap_or_default();
        em.push(Fact::Service(service_refine(ip, port, Proto::Tcp, "redis", "Redis key-value store", &version, &extra.join(" "))), Confidence::Observed, &ev);
        em.finish()
    }
}

// =============================================================================================
// redis_scan / redis_type / redis_value: read-only key/value loot
// =============================================================================================

/// The most keys `redis_scan` hands on (the values read per instance): the first ones `SCAN`
/// returned that pass the `redis_key` validator.
pub const REDIS_KEYS_EMITTED: usize = 50;

/// The JSON value of a `redis-cli --json` reply: the last line that parses. Text before it
/// (`HELLO 3 failed: NOAUTH`) and error replies are not JSON. Binary bytes decode lossily (a key
/// with them fails the validator; a value keeps its text).
fn redis_json(out: &Captured, cap: u64) -> Option<serde_json::Value> {
    let raw = kit::read_capped(kit::primary(out), cap)?;
    let text = String::from_utf8_lossy(&raw);
    text.lines().rev().map(str::trim).filter(|l| l.starts_with(['[', '{', '"'])).find_map(|l| serde_json::from_str(l).ok())
}

fn redis_ref(ctx: &ParseCtx) -> Option<crate::lane::render::RedisKeyRef> {
    match &ctx.trigger.rec.fact {
        Fact::Url(u) => crate::lane::render::RedisKeyRef::parse(&u.url),
        _ => None,
    }
}

/// `redis_scan`: `redis-cli --json SCAN 0 COUNT <n>` gives `access(anonymous)` (keyspace answered
/// without AUTH) and one untyped key url `redis://<ip>:<port>/0/<key>` (kind `file`) for each of the
/// first [`REDIS_KEYS_EMITTED`] keys that pass the `redis_key` validator. Never `KEYS *`; only db 0.
pub struct RedisScan;

impl Parser for RedisScan {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "redis_scan");
        let Some(ip) = kit::trigger_ip(ctx) else { return Vec::new() };
        let port = kit::trigger_port(ctx).unwrap_or(6379);
        let Some(serde_json::Value::Array(reply)) = redis_json(out, 4 * 1024 * 1024) else { return Vec::new() };
        let (Some(cursor), Some(serde_json::Value::Array(keys))) = (reply.first().and_then(|c| c.as_str()), reply.get(1)) else { return Vec::new() };
        let cursor = kit::text(cursor, 20);
        em.push(
            Fact::Access(Access { ip, port: Some(port), principal: "anonymous".into(), level: "anonymous".into() }),
            Confidence::Observed,
            &format!("redis SCAN without AUTH: {} keys in the first batch (next cursor {})", keys.len(), cursor),
        );
        let good: Vec<String> = keys.iter().filter_map(|k| k.as_str()).filter_map(|k| validate::redis_key(k).ok()).take(REDIS_KEYS_EMITTED).collect();
        for key in good {
            let url = crate::lane::render::RedisKeyRef { ip, port, db: 0, key: key.clone(), rtype: None }.to_url();
            let ev = format!("redis SCAN {}:{} db 0: key {} ({} listed)", ip, port, kit::text(&key, 80), keys.len());
            em.push(Fact::Url(Url { url, status: None, kind: UrlKind::File }), Confidence::Observed, &ev);
        }
        em.finish()
    }
}

/// `redis_type`: `redis-cli --json TYPE <key>` on an untyped key url gives the typed key url
/// (`?type=<t>`) the read lane fires on. `none` (expired) and errors yield nothing.
pub struct RedisType;

impl Parser for RedisType {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "redis_type");
        let Some(mut r) = redis_ref(ctx).filter(|r| r.rtype.is_none()) else { return Vec::new() };
        let Some(serde_json::Value::String(t)) = redis_json(out, 4096) else { return Vec::new() };
        let t = t.trim().to_ascii_lowercase();
        if t == "none" || t.is_empty() || t.len() > 16 || !t.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
            return Vec::new();
        }
        r.rtype = Some(t.clone());
        let ev = format!("redis TYPE {} → {}", kit::text(&r.key, 80), t);
        em.push(Fact::Url(Url { url: r.to_url(), status: None, kind: UrlKind::File }), Confidence::Observed, &ev);
        em.finish()
    }
}

/// `redis_value`: the value of one typed key (`{redis_read}`, `--json`) is written, capped at
/// [`crate::lane::render::REDIS_VALUE_CAP`] bytes, into the lane's `files/` and read like loot
/// (`loot_scan`). JSON string values also yield `key: value` lines. The loot's origin is the key URL.
pub struct RedisValue;

impl Parser for RedisValue {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        use crate::lane::render::{RedisKeyRef, REDIS_VALUE_CAP};
        let mut em = Emitter::new(ctx, "redis_value");
        let Some(r) = redis_ref(ctx).filter(|r| r.rtype.is_some()) else { return Vec::new() };
        let Some(files) = kit::lane_files(out) else { return Vec::new() };
        let Some(v) = redis_json(out, 16 * 1024 * 1024) else { return Vec::new() };
        let mut body = redis_text(&v);
        if body.trim().is_empty() {
            return Vec::new();
        }
        if body.len() > REDIS_VALUE_CAP {
            let mut cut = REDIS_VALUE_CAP;
            while !body.is_char_boundary(cut) {
                cut -= 1;
            }
            body.truncate(cut);
        }
        let untyped = RedisKeyRef { rtype: None, ..r.clone() }.to_url();
        let (base, name) = untyped.rsplit_once('/').unwrap_or((untyped.as_str(), ""));
        let Some(name) = loot_file_name(name, &r.key) else { return Vec::new() };
        if !write_new(&files, &name, body.as_bytes()) {
            return Vec::new();
        }
        super::loot::scan_into(&mut em, ctx, &files, &super::loot::Origin::Base(base.to_string()), r.ip);
        em.finish()
    }
}

/// A `--json` reply as loot text.
fn redis_text(v: &serde_json::Value) -> String {
    use serde_json::Value;
    let scalar = |x: &Value| match x {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    let mut s = String::new();
    match v {
        Value::String(x) => {
            s.push_str(x);
            if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(x.trim()) {
                s.push('\n');
                flatten_json(&mut s, "", &Value::Object(m), 0);
            }
        }
        // RESP3 map (HGETALL)
        Value::Object(m) => {
            for (k, x) in m {
                s.push_str(&format!("{}: {}\n", k, scalar(x)));
            }
        }
        // list, set, sorted set; a RESP2 HGETALL is a flat field/value array, which reads the same
        Value::Array(a) => {
            for x in a {
                s.push_str(&scalar(x));
                s.push('\n');
            }
        }
        _ => {}
    }
    s
}

/// `key: value` lines for a JSON object's scalar members, nested keys dotted (depth ≤ 3).
fn flatten_json(out: &mut String, prefix: &str, v: &serde_json::Value, depth: usize) {
    use serde_json::Value;
    match v {
        Value::Object(m) if depth < 3 => {
            for (k, x) in m {
                let key = if prefix.is_empty() { k.clone() } else { format!("{}.{}", prefix, k) };
                flatten_json(out, &key, x, depth + 1);
            }
        }
        Value::String(x) if !prefix.is_empty() => out.push_str(&format!("{}: {}\n", prefix, x)),
        Value::Number(_) | Value::Bool(_) if !prefix.is_empty() => out.push_str(&format!("{}: {}\n", prefix, v)),
        _ => {}
    }
}

/// The loot file name for a key: its percent-encoded form (one path component, no `/`), cut with
/// a hash suffix past 200 bytes; never `.` or `..`.
fn loot_file_name(encoded: &str, key: &str) -> Option<String> {
    use sha2::Digest;
    if encoded.is_empty() || encoded == "." || encoded == ".." || encoded.contains('/') {
        return None;
    }
    if encoded.len() <= 200 {
        return Some(encoded.to_string());
    }
    let digest = sha2::Sha256::digest(key.as_bytes());
    let mut cut = 180;
    while !encoded.is_char_boundary(cut) {
        cut -= 1;
    }
    Some(format!("{}~{}", &encoded[..cut], hex::encode(&digest[..8])))
}

/// Create `files/<name>` (and `files/` itself if missing), never through a link and never over an
/// existing file.
fn write_new(files: &std::path::Path, name: &str, body: &[u8]) -> bool {
    use std::io::Write;
    match std::fs::symlink_metadata(files) {
        Ok(md) if md.file_type().is_dir() => {}
        Ok(_) => return false,
        Err(_) => {
            if std::fs::create_dir(files).is_err() {
                return false;
            }
        }
    }
    let Ok(mut f) = std::fs::OpenOptions::new().write(true).create_new(true).open(files.join(name)) else { return false };
    f.write_all(body).is_ok()
}

// =============================================================================================
// ssh_audit_json
// =============================================================================================

/// `ssh_audit_json`: ssh-audit JSON to misconfig, service refine. Algorithms marked `fail` become one
/// `misconfig` per category (`ssh_weak_kex`, `ssh_weak_hostkey`, `ssh_weak_cipher`, `ssh_weak_mac`).
pub struct SshAuditJson;

impl Parser for SshAuditJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "ssh_audit_json");
        let Some(doc) = kit::json(kit::primary(out)) else { return Vec::new() };
        let target = doc.get("target").and_then(|t| t.as_str()).unwrap_or_default();
        let (t_ip, t_port) = split_target(target);
        let Some(ip) = t_ip.or_else(|| kit::trigger_ip(ctx)) else { return Vec::new() };
        let port = t_port.or_else(|| kit::trigger_port(ctx)).unwrap_or(22);
        if let Some(b) = doc.get("banner") {
            let software = b.get("software").and_then(|s| s.as_str()).unwrap_or_default();
            let comments = b.get("comments").and_then(|s| s.as_str()).unwrap_or_default();
            let raw = b.get("raw").and_then(|s| s.as_str()).unwrap_or(software);
            if let Some((product, version)) = ssh_software(software) {
                em.push(Fact::Service(service_refine(ip, port, Proto::Tcp, "ssh", &product, &version, &kit::text(comments, 100))), Confidence::Observed, raw);
            }
        }
        for (key, kind) in [("kex", "ssh_weak_kex"), ("key", "ssh_weak_hostkey"), ("enc", "ssh_weak_cipher"), ("mac", "ssh_weak_mac")] {
            let Some(list) = doc.get(key).and_then(|v| v.as_array()) else { continue };
            let failed: Vec<String> = list.iter().filter(|a| has_fail(a)).filter_map(|a| a.get("algorithm").and_then(|n| n.as_str())).map(|n| kit::text(n, 80)).collect();
            if failed.is_empty() {
                continue;
            }
            let detail = kit::text(&failed.join(", "), 400);
            em.push(Fact::Misconfig(Misconfig { ip, port: Some(port), kind: kind.into(), detail: detail.clone() }), Confidence::Observed, &format!("ssh-audit fail: {}", detail));
        }
        em.finish()
    }
}

/// ssh-audit ≥ 3 nests notes under `notes: {fail: […]}`; 2.x puts `fail` on the algorithm.
fn has_fail(a: &serde_json::Value) -> bool {
    let nonempty = |v: Option<&serde_json::Value>| v.and_then(|f| f.as_array()).is_some_and(|f| !f.is_empty());
    nonempty(a.get("notes").and_then(|n| n.get("fail"))) || nonempty(a.get("fail"))
}

fn split_target(t: &str) -> (Option<IpAddr>, Option<u16>) {
    if let Ok(a) = t.parse::<IpAddr>() {
        return (Some(a), None);
    }
    let (h, p) = match t.strip_prefix('[') {
        Some(rest) => rest.split_once("]:").unwrap_or((rest.trim_end_matches(']'), "")),
        None => t.rsplit_once(':').unwrap_or((t, "")),
    };
    (h.parse().ok(), p.parse().ok().filter(|p: &u16| *p > 0))
}

/// `OpenSSH_9.6p1` → (`OpenSSH`, `9.6p1`); `dropbear_2020.81` → (`Dropbear sshd`, `2020.81`).
fn ssh_software(s: &str) -> Option<(String, String)> {
    let s = kit::text(s, 100);
    if s.is_empty() {
        return None;
    }
    let (p, v) = s.split_once(['_', '-']).unwrap_or((s.as_str(), ""));
    let product = match p.to_ascii_lowercase().as_str() {
        "openssh" => "OpenSSH".to_string(),
        "dropbear" => "Dropbear sshd".to_string(),
        _ => p.to_string(),
    };
    Some((product, validate::word(v).unwrap_or_default()))
}

// =============================================================================================
// generic_banner
// =============================================================================================

/// `generic_banner`: raw banner on stdout to service refine (folded into nmap_xml's `banner`
/// handler; id kept for the registry). The first non-empty line is matched against well-known
/// greetings (SSH, FTP, SMTP, POP3, IMAP, HTTP, VNC, rsync, Redis).
pub struct GenericBanner;

static BANNERS: LazyLock<Vec<(Regex, &'static str, &'static str)>> = LazyLock::new(|| {
    let r = |s: &str| Regex::new(s).unwrap();
    vec![
        (r(r"^SSH-[\d.]+-(?P<sw>OpenSSH)_(?P<ver>\S+)(?:\s+(?P<extra>.*))?$"), "ssh", "OpenSSH"),
        (r(r"^SSH-[\d.]+-(?P<sw>dropbear)_(?P<ver>\S+)(?:\s+(?P<extra>.*))?$"), "ssh", "Dropbear sshd"),
        (r(r"^SSH-[\d.]+-(?P<sw>\S+?)(?:[_-](?P<ver>[\d][\w.]*))?(?:\s+(?P<extra>.*))?$"), "ssh", ""),
        (r(r"(?i)^220[ -].*\b(?P<sw>vsFTPd) (?P<ver>[\d.]+)"), "ftp", "vsftpd"),
        (r(r"(?i)^220[ -].*\b(?P<sw>ProFTPD) (?P<ver>[\d.]+\w*)"), "ftp", "ProFTPD"),
        (r(r"(?i)^220[ -].*\b(?P<sw>Pure-FTPd)"), "ftp", "Pure-FTPd"),
        (r(r"(?i)^220[ -].*\bE?SMTP\b(?:\s+(?P<sw>Postfix|Exim|Sendmail))?(?:\s+(?P<ver>[\d.]+))?"), "smtp", ""),
        (r(r"(?i)^220[ -].*\bFTP\b"), "ftp", ""),
        (r(r"^\+OK\b"), "pop3", ""),
        (r(r"^\* OK\b"), "imap", ""),
        (r(r"^HTTP/\d(?:\.\d)? \d{3}"), "http", ""),
        (r(r"^RFB (?P<ver>\d{3}\.\d{3})"), "vnc", ""),
        (r(r"^@RSYNCD: (?P<ver>[\d.]+)"), "rsync", "rsync"),
        (r(r"^-(?:NOAUTH|ERR|DENIED)\b.*"), "redis", ""),
    ]
});

impl Parser for GenericBanner {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "generic_banner");
        let (Some(ip), Some(port)) = (kit::trigger_ip(ctx), kit::trigger_port(ctx)) else { return Vec::new() };
        let proto = trigger_proto(ctx, Proto::Tcp);
        let Some(line) = kit::lines(kit::primary(out)).map(|l| l.trim().to_string()).find(|l| !l.is_empty()) else { return Vec::new() };
        for (re, canon, product) in BANNERS.iter() {
            let Some(c) = re.captures(&line) else { continue };
            let product = if product.is_empty() { c.name("sw").map(|m| kit::text(m.as_str(), 60)).unwrap_or_default() } else { product.to_string() };
            let version = c.name("ver").and_then(|m| validate::word(m.as_str()).ok()).unwrap_or_default();
            let extra = c.name("extra").map(|m| kit::text(m.as_str(), 100)).unwrap_or_default();
            em.push(Fact::Service(service_refine(ip, port, proto, canon, &product, &version, &extra)), Confidence::Observed, &line);
            break;
        }
        em.finish()
    }
}

#[cfg(test)]
pub(crate) mod testkit {
    //! Test-only builders for `ParseCtx` and `Captured`.
    use super::super::{Captured, ExitStatusKind, ParseCtx};
    use crate::fact::model::*;
    use crate::fact::store::StoredFact;
    use crate::lane::model::*;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    pub fn lane(id: &str, tool: &str, parser: &str, cmd: Vec<Token>) -> Lane {
        Lane {
            id: id.into(),
            why: String::new(),
            tags: vec![],
            when: FactPat { fact: FactKind::Service, attrs: vec![], same_subject: false, same_identity: false },
            requires: vec![],
            absent: vec![],
            fallback_for: None,
            for_each_attr: None,
            dedup_on: DedupOn::Trigger,
            key_attrs: vec![],
            max_refires: 3,
            batch: None,
            modes: Modes { loud: true, stealth: true },
            risk: Risk::Safe,
            scope: ScopeReq::InScope,
            evidence: false,
            target: TargetKind::Host,
            egress: Egress::None,
            needs_network: false,
            needs_root: false,
            needs_name_resolution: false,
            post_access: false,
            internal: false,
            class: ConcurrencyClass::Probe,
            proto: Proto::Tcp,
            pane: false,
            once: None,
            tool: tool.into(),
            cmd,
            cmd_stealth: None,
            ok_exit: vec![0],
            timeout: Duration::from_secs(60),
            artifact: Artifact::Stdout,
            parser: parser.into(),
            emits: vec![],
            success_when: None,
        }
    }

    pub fn lits(words: &[&str]) -> Vec<Token> {
        words.iter().map(|w| Token::Lit(w.to_string())).collect()
    }

    pub fn stored(fact: Fact) -> StoredFact {
        StoredFact {
            id: 1,
            eng: 1,
            rec: FactRecord {
                fact,
                prov: Provenance::default(),
                confidence: Confidence::Observed,
                depth: 1,
                scope: ScopeStatus::InScope,
            },
            scope_reason: String::new(),
            first_seen: 0,
            last_seen: 0,
        }
    }

    pub fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    pub fn service(addr: &str, port: u16, proto: Proto, canon: &str) -> Fact {
        Fact::Service(super::service_refine(ip(addr), port, proto, canon, "", "", ""))
    }

    pub fn captured(stdout: &Path, artifact: Option<PathBuf>) -> Captured {
        Captured {
            exit: Some(0),
            status: ExitStatusKind::Exited,
            stdout_path: stdout.to_path_buf(),
            stderr_path: stdout.with_extension("err-none"),
            stdout_head: Vec::new(),
            stderr_tail: Vec::new(),
            artifact_path: artifact,
        }
    }

    /// `tests/fixtures/parse/<parser>/<file>`
    pub fn fixture(parser: &str, file: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/parse").join(parser).join(file)
    }

    /// Run `parser` on `stdout` with `trigger`.
    pub fn run(parser: &str, lane: &Lane, trigger: Fact, stdout: &Path, artifact: Option<PathBuf>) -> Vec<FactRecord> {
        run_as(parser, lane, trigger, stdout, artifact, 7)
    }

    /// [`run`] with a given `ParseCtx.run_id` (a real `runs` row for store tests).
    pub fn run_as(parser: &str, lane: &Lane, trigger: Fact, stdout: &Path, artifact: Option<PathBuf>, run_id: i64) -> Vec<FactRecord> {
        let trig = stored(trigger);
        let ctx = ParseCtx { lane, trigger: &trig, bound: &[], mode: Mode::Loud, run_id, batch_inputs: &[] };
        super::super::registry()[parser].parse(&ctx, &captured(stdout, artifact))
    }

    /// Run `parser` on raw bytes written to a temp file.
    pub fn run_bytes(parser: &str, lane: &Lane, trigger: Fact, bytes: &[u8]) -> Vec<FactRecord> {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("out");
        std::fs::write(&p, bytes).unwrap();
        run(parser, lane, trigger, &p, None)
    }

    pub fn facts(recs: &[FactRecord]) -> Vec<&Fact> {
        recs.iter().map(|r| &r.fact).collect()
    }

    /// Every evidence string and every string attribute is free of escapes and controls.
    pub fn assert_clean(recs: &[FactRecord]) {
        for r in recs {
            assert!(r.prov.evidence.chars().count() <= crate::fact::sanitize::EVIDENCE_CHARS);
            let all = format!("{}{}", r.prov.evidence, r.fact.to_attrs());
            assert!(!all.contains('\u{1b}') && !all.contains('\u{7}') && !all.contains('\u{9d}'), "unsanitised value in {:?}", r.fact);
        }
    }

    /// Garbage and truncation must never panic: every prefix of the fixture and random bytes.
    pub fn fuzz(parser: &str, lane: &Lane, trigger: Fact, sample: &[u8]) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("out");
        let step = (sample.len() / 40).max(1);
        let mut cut = 0;
        while cut <= sample.len() {
            std::fs::write(&p, &sample[..cut]).unwrap();
            let _ = run(parser, lane, trigger.clone(), &p, None);
            cut += step;
        }
        let mut junk: Vec<u8> = sample.iter().rev().copied().collect();
        junk.extend_from_slice(b"\x1b]52;c;ZXZpbA==\x07\x00\xff\xfe\r\n|||:::\"\"\n");
        std::fs::write(&p, &junk).unwrap();
        assert_clean(&run(parser, lane, trigger, &p, None));
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;
    use crate::lane::model::{Part, Placeholder, Token};

    fn snmp_lane(community: &str) -> crate::lane::model::Lane {
        lane("snmp-public", "snmpwalk", "snmp_walk", lits(&["snmpwalk", "-v2c", "-c", community, "-t", "3", "-r", "1"]))
    }

    #[test]
    fn rsync_modules_not_motd() {
        let l = lane("rsync-list", "rsync", "rsync_list", vec![]);
        let recs = run("rsync_list", &l, service("172.30.77.80", 873, Proto::Tcp, "rsync"), &fixture("rsync_list", "vault-list.txt"), None);
        let shares: Vec<&Share> = recs.iter().filter_map(|r| if let Fact::Share(s) = &r.fact { Some(s) } else { None }).collect();
        assert_eq!(shares.len(), 1, "{:?}", shares);
        assert_eq!(shares[0].name, "backups");
        assert_eq!(shares[0].proto, ShareProto::Rsync);
        assert_eq!(shares[0].access, ShareAccess::Listed);
        assert_eq!(shares[0].comment.as_deref(), Some("Nightly backups (pushed by mon01)"));
        // the MOTD and errors are never modules, and hostile names are rejected
        let hostile = b"Forge vault - backup target.\twith a tab\n@ERROR: access denied\n-rf            \tflag\nok             \tfine\nx;id           \tinj\n";
        let recs = run_bytes("rsync_list", &l, service("172.30.77.80", 873, Proto::Tcp, "rsync"), hostile);
        let names: Vec<String> = recs.iter().filter_map(|r| if let Fact::Share(s) = &r.fact { Some(s.name.clone()) } else { None }).collect();
        assert_eq!(names, vec!["ok".to_string()]);
        fuzz("rsync_list", &l, service("172.30.77.80", 873, Proto::Tcp, "rsync"), &std::fs::read(fixture("rsync_list", "vault-list.txt")).unwrap());
    }

    #[test]
    fn snmp_walk_public_finds_vault_and_community() {
        let l = snmp_lane("public");
        let recs = run("snmp_walk", &l, service("172.30.77.40", 161, Proto::Udp, "snmp"), &fixture("snmp_walk", "mon01-walk.txt"), None);
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::Cred(c) if c.secret == "public" && c.kind == CredKind::CommunityString && c.ip == ip("172.30.77.40"))));
        assert!(f.iter().any(|f| matches!(f, Fact::Misconfig(m) if m.kind == "snmp_default_community" && m.port == Some(161))));
        assert!(f.iter().any(|f| matches!(f, Fact::Hostname(h) if h.fqdn == "mon01.ops.forge.lab")), "sysName");
        // the vault: only an rsync URL in a process command line / extend output points at it
        assert!(f.iter().any(|f| matches!(f, Fact::Host(h) if h.ip == ip("172.30.77.80"))), "vault host from hrSWRunParameters");
        assert!(f.iter().any(|f| matches!(f, Fact::Service(s) if s.ip == ip("172.30.77.80") && s.port == 873 && s.canon == "rsync")), "rsync service hint");
        assert!(!f.iter().any(|f| matches!(f, Fact::Host(h) if h.ip.is_loopback())));
        assert!(!f.iter().any(|f| matches!(f, Fact::Host(h) if h.ip == ip("172.30.79.255"))), "ipAddressTable broadcast entries are not hosts");
        assert!(f.iter().any(|f| matches!(f, Fact::Network(n) if n.cidr.to_string() == "172.30.76.0/22")));
        assert!(f.iter().any(|f| matches!(f, Fact::Service(s) if s.ip == ip("172.30.77.40") && s.port == 161 && s.product == "net-snmp")));
        assert!(!f.iter().any(|f| matches!(f, Fact::Cred(c) if c.kind == CredKind::Password)), "no secret on mon01's command lines");
        assert_clean(&recs);
        // snmp-public walks only the system subtree: name and community, no hosts
        let sys = run("snmp_walk", &l, service("172.30.77.40", 161, Proto::Udp, "snmp"), &fixture("snmp_walk", "mon01-system.txt"), None);
        let f = facts(&sys);
        assert!(f.iter().any(|f| matches!(f, Fact::Hostname(h) if h.fqdn == "mon01.ops.forge.lab")));
        assert!(f.iter().any(|f| matches!(f, Fact::Cred(c) if c.secret == "public")));
        assert!(!f.iter().any(|f| matches!(f, Fact::Host(_))));
        // nsExtendOutputFull (enterprises subtree) names the vault too
        let ext = b"iso.3.6.1.4.1.8072.1.3.2.3.1.2.11.98.97.99.107.117.112.45.115.121.110.99 = STRING: \"2026-12-18 02:00:04 rsync push to vault (172.30.77.80::backups) OK, 41 files, 3.2 MB\"\n";
        let recs = run_bytes("snmp_walk", &l, service("172.30.77.40", 161, Proto::Udp, "snmp"), ext);
        assert!(facts(&recs).iter().any(|f| matches!(f, Fact::Host(h) if h.ip == ip("172.30.77.80"))));
        fuzz("snmp_walk", &l, service("172.30.77.40", 161, Proto::Udp, "snmp"), &std::fs::read(fixture("snmp_walk", "mon01-walk.txt")).unwrap());
    }

    /// The full walk answered the agent's version, and it stayed in the raw output.
    #[test]
    fn snmp_walk_reads_the_agents_own_version() {
        let l = snmp_lane("public");
        let version = |out: &[u8]| -> Vec<String> {
            let recs = run_bytes("snmp_walk", &l, service("172.30.77.40", 161, Proto::Udp, "snmp"), out);
            assert_clean(&recs);
            facts(&recs).iter().filter_map(|f| if let Fact::Service(s) = f { Some(format!("{} {}", s.product, s.version)) } else { None }).collect()
        };
        assert_eq!(version(b".1.3.6.1.4.1.2021.100.2.0 = STRING: \"5.9.5.2\"\n"), ["net-snmp 5.9.5.2"]);
        assert_eq!(version(b".1.3.6.1.4.1.2021.100.2.0 = STRING: \"5.10.pre1\"\n"), ["net-snmp 5.10.pre1"]);
        // free text, an option look-alike, and the neighbouring build date are no version
        for other in [&b".1.3.6.1.4.1.2021.100.2.0 = STRING: \"latest; rm -rf /\"\n"[..], b".1.3.6.1.4.1.2021.100.2.0 = STRING: \"-9.1\"\n", b".1.3.6.1.4.1.2021.100.3.0 = STRING: \"5.9.5.2\"\n"] {
            assert!(version(other).is_empty(), "{}", String::from_utf8_lossy(other));
        }
    }

    #[test]
    fn snmp_walk_timeout_and_symbolic_forms() {
        let l = snmp_lane("private");
        assert!(run_bytes("snmp_walk", &l, service("10.0.0.5", 161, Proto::Udp, "snmp"), b"Timeout: No Response from udp:10.0.0.5:161\n").is_empty());
        let sym = b"SNMPv2-MIB::sysName.0 = STRING: core-sw1.corp.example\n\
IP-MIB::ipAdEntAddr.10.0.0.5 = IpAddress: 10.0.0.5\n\
IP-MIB::ipAdEntAddr.192.168.50.1 = IpAddress: 192.168.50.1\n\
IP-MIB::ipAdEntAddr.127.0.0.1 = IpAddress: 127.0.0.1\n\
IP-MIB::ipAdEntNetMask.10.0.0.5 = IpAddress: 255.255.255.0\n\
IP-MIB::ipAdEntNetMask.192.168.50.1 = IpAddress: 255.255.254.0\n\
HOST-RESOURCES-MIB::hrSWRunName.812 = STRING: \"backupd\"\n\
HOST-RESOURCES-MIB::hrSWRunParameters.812 = STRING: \"--user svc_bk --password 'S3cr3t!pw' --to ftp://10.0.9.9/drop\"\n";
        let recs = run_bytes("snmp_walk", &l, service("10.0.0.5", 161, Proto::Udp, "snmp"), sym);
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::Hostname(h) if h.fqdn == "core-sw1.corp.example")));
        assert!(f.iter().any(|f| matches!(f, Fact::Network(n) if n.cidr.to_string() == "192.168.50.0/23")));
        assert!(f.iter().any(|f| matches!(f, Fact::Network(n) if n.cidr.to_string() == "10.0.0.0/24")));
        assert!(f.iter().any(|f| matches!(f, Fact::Host(h) if h.ip == ip("192.168.50.1"))));
        assert!(!f.iter().any(|f| matches!(f, Fact::Host(h) if h.ip == ip("10.0.0.5") || h.ip == ip("127.0.0.1"))), "agent itself and loopback are not new hosts");
        let cred = recs.iter().find(|r| matches!(&r.fact, Fact::Cred(c) if c.kind == CredKind::Password)).expect("cmdline secret");
        let Fact::Cred(c) = &cred.fact else { unreachable!() };
        assert_eq!((c.principal.as_str(), c.secret.as_str()), ("svc_bk", "S3cr3t!pw"));
        assert!(!cred.prov.evidence.contains("S3cr3t!pw") && cred.prov.evidence.contains("S3cr…(9 chars)"), "{}", cred.prov.evidence);
        assert!(f.iter().any(|f| matches!(f, Fact::Cred(c) if c.kind == CredKind::CommunityString && c.secret == "private")));
        // `{community}` rendered from the triggering cred
        let walk = lane("snmp-walk", "snmpbulkwalk", "snmp_walk", vec![Token::Lit("-c".into()), Token::Parts(vec![Part::Ph(Placeholder::Community)])]);
        let trig = Fact::Cred(Cred { ip: ip("10.0.0.5"), service: Some("snmp".into()), principal: String::new(), secret: "public".into(), kind: CredKind::CommunityString });
        let recs = run_bytes("snmp_walk", &walk, trig, b"iso.3.6.1.2.1.1.5.0 = STRING: \"x.example\"\n");
        assert!(facts(&recs).iter().any(|f| matches!(f, Fact::Cred(c) if c.secret == "public")));
    }

    #[test]
    fn redis_info_anonymous() {
        let l = lane("redis-info", "redis-cli", "redis_info", vec![]);
        let recs = run("redis_info", &l, service("172.30.77.50", 6379, Proto::Tcp, "redis"), &fixture("redis_info", "cache-info-server.txt"), None);
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::Access(a) if a.level == "anonymous" && a.port == Some(6379))));
        assert!(f.iter().any(|f| matches!(f, Fact::Service(s) if s.canon == "redis" && s.version == "8.8.1")));
        let noauth = run_bytes("redis_info", &l, service("172.30.77.50", 6379, Proto::Tcp, "redis"), b"NOAUTH Authentication required.\n");
        assert!(noauth.is_empty());
        fuzz("redis_info", &l, service("172.30.77.50", 6379, Proto::Tcp, "redis"), &std::fs::read(fixture("redis_info", "cache-info-server.txt")).unwrap());
    }

    fn redis_key_url(key: &str, t: Option<&str>) -> Fact {
        let url = crate::lane::render::RedisKeyRef { ip: ip("172.30.77.50"), port: 6379, db: 0, key: key.into(), rtype: t.map(str::to_string) }.to_url();
        Fact::Url(Url { url, status: None, kind: UrlKind::File })
    }

    fn url_set(recs: &[FactRecord]) -> BTreeSet<String> {
        recs.iter().filter_map(|r| if let Fact::Url(u) = &r.fact { Some(u.url.clone()) } else { None }).collect()
    }

    /// SCAN on the lab cache and a throwaway redis: validated keys only, at most 50.
    #[test]
    fn redis_scan_lists_validated_keys() {
        let l = lane("redis-keys", "redis-cli", "redis_scan", vec![]);
        let cache = || service("172.30.77.50", 6379, Proto::Tcp, "redis");
        let recs = run("redis_scan", &l, cache(), &fixture("redis_scan", "lab-scan.json"), None);
        assert_clean(&recs);
        let k = |key: &str| format!("redis://172.30.77.50:6379/0/{}", key.replace(':', "%3A"));
        assert_eq!(url_set(&recs), BTreeSet::from([k("forge:deploy:last_target"), k("forge:sso:backend"), k("session:7f3a9c")]));
        assert!(facts(&recs).iter().any(|f| matches!(f, Fact::Access(a) if a.level == "anonymous" && a.port == Some(6379))));
        // the binary, newline, leading-dash and space keys are listed but never handed on
        let recs = run("redis_scan", &l, cache(), &fixture("redis_scan", "throwaway-scan.json"), None);
        assert_eq!(
            url_set(&recs),
            ["svc:ldap", "queue:jobs", "leaderboard", "stream:x", "admins", "bin:key", "config:json"].iter().map(|x| k(x)).collect::<BTreeSet<_>>()
        );
        assert!(run("redis_scan", &l, cache(), &fixture("redis_scan", "throwaway-noauth.txt"), None).is_empty(), "NOAUTH: nothing");
        let many = format!("[\"17\",[{}]]\n", (0..120).map(|i| format!("\"k{}\"", i)).collect::<Vec<_>>().join(","));
        assert_eq!(url_set(&run_bytes("redis_scan", &l, cache(), many.as_bytes())).len(), REDIS_KEYS_EMITTED);
        fuzz("redis_scan", &l, cache(), &std::fs::read(fixture("redis_scan", "throwaway-scan.json")).unwrap());
    }

    /// TYPE turns an untyped key url into the typed one the read lane fires on.
    #[test]
    fn redis_type_types_the_key() {
        let l = lane("redis-key-type", "redis-cli", "redis_type", vec![]);
        let recs = run("redis_type", &l, redis_key_url("forge:sso:backend", None), &fixture("redis_type", "lab-string.json"), None);
        assert_eq!(url_set(&recs), BTreeSet::from(["redis://172.30.77.50:6379/0/forge%3Asso%3Abackend?type=string".to_string()]));
        for t in ["hash", "list", "set", "zset", "stream"] {
            let recs = run("redis_type", &l, redis_key_url("k", None), &fixture("redis_type", &format!("throwaway-{}.json", t)), None);
            assert_eq!(url_set(&recs), BTreeSet::from([format!("redis://172.30.77.50:6379/0/k?type={}", t)]));
        }
        for f in ["throwaway-none.json", "throwaway-error.txt"] {
            assert!(run("redis_type", &l, redis_key_url("k", None), &fixture("redis_type", f), None).is_empty(), "{}", f);
        }
        assert!(run("redis_type", &l, redis_key_url("k", Some("hash")), &fixture("redis_type", "lab-string.json"), None).is_empty(), "already typed");
        assert!(run_bytes("redis_type", &l, redis_key_url("k", None), b"\"str;ing\"\n").is_empty());
        fuzz("redis_type", &l, redis_key_url("k", None), &std::fs::read(fixture("redis_type", "throwaway-hash.json")).unwrap());
    }

    /// `<tmp>/loot/1/<run>/` with `files/` and the capture as `out`.
    fn redis_lane_dir(tmp: &std::path::Path, run: i64, capture: &[u8]) -> std::path::PathBuf {
        let d = tmp.join("loot").join("1").join(run.to_string());
        std::fs::create_dir_all(d.join("files")).unwrap();
        std::fs::write(d.join("out"), capture).unwrap();
        d
    }

    /// A value is written into `files/` and read like loot: names, secrets.
    #[test]
    fn redis_value_becomes_loot() {
        let l = lane("redis-key-read", "redis-cli", "redis_value", vec![]);
        let tmp = tempfile::tempdir().unwrap();
        let read = |run_id: i64, key: &str, t: &str, capture: Vec<u8>| {
            let d = redis_lane_dir(tmp.path(), run_id, &capture);
            let recs = run("redis_value", &l, redis_key_url(key, Some(t)), &d.join("out"), None);
            assert_clean(&recs);
            (recs, d)
        };
        let names = |recs: &[FactRecord]| recs.iter().filter_map(|r| if let Fact::Hostname(h) = &r.fact { Some(h.fqdn.clone()) } else { None }).collect::<BTreeSet<_>>();
        // the lab cache: dir.forge.lab and legacy.anvilworks.lab
        let (recs, d) = read(10, "forge:sso:backend", "string", std::fs::read(fixture("redis_value", "lab-sso-backend.json")).unwrap());
        let loot: Vec<&crate::fact::model::Loot> = recs.iter().filter_map(|r| if let Fact::Loot(x) = &r.fact { Some(x) } else { None }).collect();
        assert_eq!(loot.len(), 1);
        assert_eq!(loot[0].origin, "redis://172.30.77.50:6379/0/forge%3Asso%3Abackend");
        assert_eq!(std::fs::read_to_string(d.join("files").join("forge%3Asso%3Abackend")).unwrap(), "ldap://dir.forge.lab:389/dc=forge,dc=lab");
        assert!(names(&recs).contains("dir.forge.lab"));
        let (recs, _) = read(11, "forge:deploy:last_target", "string", std::fs::read(fixture("redis_value", "lab-deploy-last-target.json")).unwrap());
        assert!(names(&recs).contains("legacy.anvilworks.lab"), "C10 → C05");
        let (recs, d) = read(12, "session:7f3a9c", "string", std::fs::read(fixture("redis_value", "lab-session.json")).unwrap());
        assert_eq!(recs.iter().filter(|r| r.fact.kind() == crate::fact::FactKind::Loot).count(), 1);
        assert!(std::fs::read_to_string(d.join("files").join("session%3A7f3a9c")).unwrap().contains("user: jdoe"), "JSON members flattened");
        // a hash: field: value lines, so the password is an assignment (redacted in evidence)
        let (recs, d) = read(13, "svc:ldap", "hash", std::fs::read(fixture("redis_value", "throwaway-hgetall.json")).unwrap());
        let body = std::fs::read_to_string(d.join("files").join("svc%3Aldap")).unwrap();
        assert!(body.contains("password: Hunt3r!2026\n") && body.contains("host: db01.forge.lab\n"), "{}", body);
        let cred = recs.iter().find(|r| matches!(&r.fact, Fact::Cred(c) if c.secret == "Hunt3r!2026")).expect("hash password");
        assert!(!cred.prov.evidence.contains("Hunt3r!2026"));
        assert!(names(&recs).contains("db01.forge.lab"));
        // a JSON string with a secret member
        let (recs, _) = read(14, "config:json", "string", std::fs::read(fixture("redis_value", "throwaway-getrange-json.json")).unwrap());
        assert!(recs.iter().any(|r| matches!(&r.fact, Fact::Cred(c) if c.secret == "S3cr3t")));
        // list / set / sorted set: one element per line
        let (recs, _) = read(15, "queue:jobs", "list", std::fs::read(fixture("redis_value", "throwaway-lrange.json")).unwrap());
        assert!(names(&recs).contains("legacy.anvilworks.lab") && names(&recs).contains("files.forge.lab"));
        for (run_id, key, t, f) in [(16, "admins", "set", "throwaway-smembers.json"), (17, "leaderboard", "zset", "throwaway-zrange.json"), (18, "bin:key", "string", "throwaway-getrange-binary.json")] {
            let (recs, _) = read(run_id, key, t, std::fs::read(fixture("redis_value", f)).unwrap());
            assert_eq!(recs.iter().filter(|r| r.fact.kind() == crate::fact::FactKind::Loot).count(), 1, "{}", f);
        }
        // errors and missing keys write nothing
        for (run_id, f) in [(20, "throwaway-wrongtype.txt"), (21, "throwaway-missing.json"), (22, "throwaway-hgetall-missing.json")] {
            let (recs, d) = read(run_id, "k", "hash", std::fs::read(fixture("redis_value", f)).unwrap());
            assert!(recs.is_empty(), "{}", f);
            assert_eq!(std::fs::read_dir(d.join("files")).unwrap().count(), 0, "{}", f);
        }
        // an untyped key is not read; a value is capped at 64 KiB; an existing file is never overwritten
        assert!(read(23, "k", "string", b"\"x\"\n".to_vec()).0.len() == 1);
        let d = redis_lane_dir(tmp.path(), 24, b"\"x\"\n");
        assert!(run("redis_value", &l, redis_key_url("k", None), &d.join("out"), None).is_empty());
        let big = format!("\"{}\"\n", "a".repeat(100_000));
        let (_, d) = read(25, "big", "string", big.into_bytes());
        assert_eq!(std::fs::metadata(d.join("files").join("big")).unwrap().len(), crate::lane::render::REDIS_VALUE_CAP as u64);
        let d = redis_lane_dir(tmp.path(), 26, b"\"new\"\n");
        std::fs::write(d.join("files").join("k"), b"old").unwrap();
        assert!(run("redis_value", &l, redis_key_url("k", Some("string")), &d.join("out"), None).is_empty());
        assert_eq!(std::fs::read(d.join("files").join("k")).unwrap(), b"old");
        assert_eq!(loot_file_name(&"%41".repeat(100), "A".repeat(100).as_str()).unwrap().len(), 180 + 1 + 16);
        assert!(loot_file_name("..", "..").is_none() && loot_file_name("a/b", "a/b").is_none());
        fuzz("redis_value", &l, redis_key_url("k", Some("hash")), &std::fs::read(fixture("redis_value", "throwaway-hgetall.json")).unwrap());
    }

    #[test]
    fn ssh_audit_refines_and_flags() {
        let l = lane("ssh-audit-loud", "ssh-audit", "ssh_audit_json", vec![]);
        let recs = run("ssh_audit_json", &l, service("10.129.100.177", 22, Proto::Tcp, "ssh"), &fixture("ssh_audit_json", "box-22.json"), None);
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::Service(s) if s.product == "OpenSSH" && s.version == "9.6p1" && s.port == 22)), "{:?}", f);
        assert_clean(&recs);
        fuzz("ssh_audit_json", &l, service("10.129.100.177", 22, Proto::Tcp, "ssh"), &std::fs::read(fixture("ssh_audit_json", "box-22.json")).unwrap());
        let weak = br#"{"target":"10.0.0.9:2222","banner":{"software":"dropbear_2019.78","comments":null,"raw":"SSH-2.0-dropbear_2019.78"},
            "kex":[{"algorithm":"diffie-hellman-group1-sha1","notes":{"fail":["using small 1024-bit modulus"]}},{"algorithm":"curve25519-sha256"}],
            "mac":[{"algorithm":"hmac-md5","fail":["using broken MD5 hash algorithm"]}]}"#;
        let recs = run_bytes("ssh_audit_json", &l, service("10.0.0.9", 2222, Proto::Tcp, "ssh"), weak);
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::Misconfig(m) if m.kind == "ssh_weak_kex" && m.detail == "diffie-hellman-group1-sha1" && m.port == Some(2222))));
        assert!(f.iter().any(|f| matches!(f, Fact::Misconfig(m) if m.kind == "ssh_weak_mac" && m.detail == "hmac-md5")));
        assert!(f.iter().any(|f| matches!(f, Fact::Service(s) if s.product == "Dropbear sshd" && s.version == "2019.78")));
    }

    #[test]
    fn generic_banner_greetings() {
        let l = lane("banner", "nc", "generic_banner", vec![]);
        let recs = run("generic_banner", &l, service("10.129.100.177", 22, Proto::Tcp, "unknown"), &fixture("generic_banner", "box-22.txt"), None);
        assert!(facts(&recs).iter().any(|f| matches!(f, Fact::Service(s) if s.canon == "ssh" && s.product == "OpenSSH" && s.version == "9.6p1")));
        for (banner, canon, product, version) in [
            ("220 (vsFTPd 2.3.4)\r\n", "ftp", "vsftpd", "2.3.4"),
            ("220 mail.example ESMTP Postfix\r\n", "smtp", "Postfix", ""),
            ("+OK Dovecot ready.\r\n", "pop3", "", ""),
            ("@RSYNCD: 31.0\n", "rsync", "rsync", "31.0"),
            ("\n\nRFB 003.008\n", "vnc", "", "003.008"),
        ] {
            let recs = run_bytes("generic_banner", &l, service("10.0.0.2", 1000, Proto::Tcp, "unknown"), banner.as_bytes());
            let Some(Fact::Service(s)) = recs.first().map(|r| &r.fact) else { panic!("{:?}", banner) };
            assert_eq!((s.canon.as_str(), s.product.as_str(), s.version.as_str()), (canon, product, version), "{:?}", banner);
        }
        assert!(run_bytes("generic_banner", &l, service("10.0.0.2", 1000, Proto::Tcp, "unknown"), b"\x1b]0;evil\x07garbage\n").is_empty());
        fuzz("generic_banner", &l, service("10.0.0.2", 1000, Proto::Tcp, "unknown"), b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n");
    }

    #[test]
    fn netexec_nfs_exports() {
        let l = lane("nfs-exports", "nxc", "netexec_nfs", vec![]);
        let recs = run("netexec_nfs", &l, service("10.0.0.7", 2049, Proto::Tcp, "nfs"), &fixture("netexec_nfs", "shares.txt"), None);
        let f = facts(&recs);
        assert!(f.iter().any(|f| matches!(f, Fact::Misconfig(m) if m.kind == "nfs_root_escape" && m.port == Some(2049))));
        let shares: Vec<&Share> = recs.iter().filter_map(|r| if let Fact::Share(s) = &r.fact { Some(s) } else { None }).collect();
        assert!(shares.iter().any(|s| s.name == "/srv/nfs/public" && s.access == ShareAccess::Read && s.proto == ShareProto::Nfs));
        assert!(shares.iter().any(|s| s.name == "/srv/nfs/home" && s.access == ShareAccess::ReadWrite));
        assert!(!shares.iter().any(|s| s.name.contains("..")));
        fuzz("netexec_nfs", &l, service("10.0.0.7", 2049, Proto::Tcp, "nfs"), &std::fs::read(fixture("netexec_nfs", "shares.txt")).unwrap());
    }

    #[test]
    fn kit_basics() {
        assert_eq!(kit::redact("Anvil#Deploy2026"), "Anvi…(16 chars)");
        assert_eq!(kit::redact("abc"), "a…(3 chars)");
        assert_eq!(kit::redact(""), "…(0 chars)");
        assert_eq!(paren_value("x (signing:False) (SMBv1:True)", "signing"), Some("False"));
        assert_eq!(numeric_oid("iso.3.6.1.2.1.1.5.0"), "1.3.6.1.2.1.1.5.0");
        assert_eq!(numeric_oid(".1.3.6.1.2.1.1.5.0"), "1.3.6.1.2.1.1.5.0");
        assert_eq!(numeric_oid("SNMPv2-MIB::sysName.0"), "1.3.6.1.2.1.1.5.0");
        assert_eq!(varbind_value("OID: iso.3.6.1.4.1.8072.3.2.10"), "1.3.6.1.4.1.8072.3.2.10");
        assert_eq!(varbind_value("STRING: \"a: b\""), "a: b");
        assert_eq!(varbind_value("\"\""), "");
    }
}
