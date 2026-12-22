//! SMB parsers. Share names are target-controlled: every one passes `validate::share` or is dropped,
//! and every comment, OS string and user name is sanitised. Header lines are never facts.
use super::loot::{self, Origin};
use super::net_text::{kit, paren_value};
use super::{Captured, ParseCtx, Parser};
use crate::fact::model::{
    Access, Cred, CredKind, DomainInfo, Fact, GeneratedFile, Misconfig, NtlmInfo, PasswordPolicy, Severity, Share, ShareAccess, ShareProto, User, Vuln,
};
use crate::fact::{validate, Confidence, FactRecord};
use kit::Emitter;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::LazyLock;

/// How many entries of a listing go into `Share.entries_sample`.
const SAMPLE: usize = 25;

// =============================================================================================
// netexec line splitting (shared with netexec_ldap / netexec_nfs)
// =============================================================================================

/// One netexec output line: `<PROTO> <host> <port> <name> <content>`.
#[derive(Debug)]
pub(crate) struct NxcLine {
    pub proto: String,
    pub ip: Option<IpAddr>,
    pub port: u16,
    /// The message, with its own column layout intact (share and user tables are fixed-width).
    pub content: String,
}

/// Split a netexec line. nxc's logger prints `{proto:<24} {host:<15} {port:<6} {name:<16} {msg}`,
/// so the message starts after the name padded to 16 columns plus one space. The proto/host/port/
/// name quadruple is searched token by token, so a `--log` file's timestamp prefix is skipped.
pub(crate) fn split_nxc(line: &str) -> Option<NxcLine> {
    let mut toks: Vec<(usize, usize)> = Vec::new();
    let mut start: Option<usize> = None;
    for (i, c) in line.char_indices() {
        if c == ' ' || c == '\t' {
            if let Some(s) = start.take() {
                toks.push((s, i));
            }
        } else if start.is_none() {
            start = Some(i);
        }
        if toks.len() >= 12 {
            break;
        }
    }
    if let Some(s) = start {
        toks.push((s, line.len()));
    }
    let tok = |i: usize| toks.get(i).map(|(a, b)| &line[*a..*b]);
    for i in 0..toks.len().saturating_sub(3) {
        let proto = tok(i)?;
        if proto.len() < 2 || proto.len() > 24 || !proto.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' || c == '-') {
            continue;
        }
        let host = tok(i + 1)?;
        let ip = host.parse::<IpAddr>().ok();
        if ip.is_none() && validate::hostname(host, true).is_err() {
            continue;
        }
        let Some(port) = tok(i + 2)?.parse::<u16>().ok().filter(|p| *p > 0) else { continue };
        let (ns, ne) = toks[i + 3];
        let name = &line[ns..ne];
        let n = name.chars().count();
        let rest = &line[ne..];
        let spaces = rest.len() - rest.trim_start_matches(' ').len();
        let needed = 16usize.saturating_sub(n) + 1;
        let content = if spaces >= needed { &rest[needed..] } else { &rest[spaces..] };
        return Some(NxcLine { proto: proto.to_string(), ip, port, content: content.to_string() });
    }
    None
}

/// Char-indexed column slice `[a, b)` of `s`, trimmed.
pub(crate) fn col(chars: &[char], a: usize, b: usize) -> String {
    chars.iter().skip(a).take(b.saturating_sub(a)).collect::<String>().trim().to_string()
}

/// Char offset of `word` in `s`.
pub(crate) fn char_at(s: &str, word: &str) -> Option<usize> {
    s.find(word).map(|b| s[..b].chars().count())
}

fn smb_share(ip: IpAddr, name: String, share_type: Option<String>, comment: Option<String>, access: ShareAccess, via: Option<&str>) -> Share {
    let share_type = share_type.or_else(|| name.eq_ignore_ascii_case("IPC$").then(|| "IPC".to_string()));
    Share { ip, proto: ShareProto::Smb, name, share_type, comment, access, via: via.map(str::to_string), entries_sample: Vec::new(), entry_count: None }
}

/// A NetBIOS / DNS domain name from SMB → `DomainInfo` and the `NtlmInfo` name fields.
pub(crate) struct SmbNames {
    netbios_domain: String,
    dns_domain: String,
    computer: String,
}

pub(crate) fn smb_names(name: &str, domain: &str) -> SmbNames {
    let dotted = domain.contains('.');
    let dns_domain = if dotted { validate::domain(domain).unwrap_or_default() } else { String::new() };
    let netbios_domain = if dotted { String::new() } else { validate::word(domain).unwrap_or_default().to_uppercase() };
    let computer = if dns_domain.is_empty() { validate::hostname(name, true).unwrap_or_default() } else { validate::hostname(&format!("{}.{}", name, dns_domain), false).unwrap_or_default() };
    SmbNames { netbios_domain, dns_domain, computer }
}

pub(crate) fn domain_info(names: &SmbNames) -> Option<DomainInfo> {
    let dns_name = if !names.dns_domain.is_empty() { names.dns_domain.clone() } else { validate::hostname(&names.netbios_domain, true).ok()? };
    Some(DomainInfo {
        dns_name,
        netbios: Some(names.netbios_domain.clone()).filter(|n| !n.is_empty()),
        sid: None,
        functional_level: None,
        forest: None,
        base_dn: None,
    })
}

/// A user principal from SMB/RPC: sanitised, no whitespace-only, never a machine account.
pub(crate) fn principal(s: &str) -> Option<String> {
    let p = kit::text(s, 128);
    (!p.is_empty() && !p.ends_with('$') && !p.contains(['\\', '/', ':', '"'])).then_some(p)
}

pub(crate) fn user(principal: String, domain: &str, source: &str, display: Option<String>) -> User {
    User {
        principal,
        domain: Some(kit::text(domain, 253)).filter(|d| !d.is_empty()),
        sources: BTreeSet::from([source.to_string()]),
        display_name: display,
    }
}

// =============================================================================================
// netexec_smb
// =============================================================================================

/// `netexec_smb`: nxc text + `--log` → ntlm_info, domain_info, misconfig (signing per port, smbv1), share, access, user, password_policy, generated_file, vuln, cred.
pub struct NetexecSmb;

static NXC_LOGIN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\[\+\] (?P<dom>[^\\\s]*)\\(?P<user>[^:\s]*):(?P<secret>\S*)(?P<rest>.*)$").unwrap());
static NXC_RID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?P<rid>\d+): (?P<dom>[^\\]+)\\(?P<user>.+?) \(SidType(?P<ty>\w+)\)$").unwrap());
static NXC_OLD_USER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?P<dom>[^\\\s]+)\\(?P<user>\S+)\s+badpwdcount:").unwrap());
static NXC_ENUM_USERS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\[\*\] Enumerated \d+ (?:local |domain )?users?: (?P<dom>\S+)").unwrap());

/// nxc vulnerability modules → (CVE ids, title, severity).
const VULN_MODULES: &[(&str, &[&str], &str, Severity)] = &[
    ("MS17-010", &["CVE-2017-0143", "CVE-2017-0144", "CVE-2017-0145", "CVE-2017-0146", "CVE-2017-0147", "CVE-2017-0148"], "MS17-010 (EternalBlue)", Severity::Critical),
    ("SMBGHOST", &["CVE-2020-0796"], "SMBGhost", Severity::Critical),
    ("ZEROLOGON", &["CVE-2020-1472"], "Zerologon", Severity::Critical),
    ("PRINTNIGHTMARE", &["CVE-2021-34527", "CVE-2021-1675"], "PrintNightmare", Severity::Critical),
];

#[derive(Default)]
pub(crate) struct PolicyAcc {
    min_length: Option<u32>,
    lockout_threshold: Option<u32>,
    lockout_window_min: Option<u32>,
    complexity: Option<bool>,
    evidence: String,
}

impl PolicyAcc {
    /// One `Key: value` line of `--pass-pol`. Returns whether it was a policy line.
    pub(crate) fn feed(&mut self, ct: &str) -> bool {
        let Some((k, v)) = ct.split_once(':') else { return false };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        let num = || v.split_whitespace().next().and_then(|n| n.parse::<u32>().ok());
        match k.as_str() {
            "minimum password length" => self.min_length = num(),
            "account lockout threshold" | "lockout threshold" => self.lockout_threshold = if v.eq_ignore_ascii_case("none") { Some(0) } else { num() },
            "reset account lockout counter" | "lockout observation window" => self.lockout_window_min = minutes(v),
            "domain password complex" => self.complexity = num().map(|n| n == 1),
            "password complexity flags" => self.complexity = v.chars().last().and_then(|c| c.to_digit(10)).map(|d| d & 1 == 1),
            _ => return false,
        }
        if self.evidence.len() < 160 {
            self.evidence.push_str(ct.trim());
            self.evidence.push_str("; ");
        }
        true
    }

    pub(crate) fn fact(self, ip: IpAddr) -> Option<(PasswordPolicy, String)> {
        let any = self.min_length.is_some() || self.lockout_threshold.is_some() || self.lockout_window_min.is_some() || self.complexity.is_some();
        any.then_some((
            PasswordPolicy { ip, lockout_threshold: self.lockout_threshold, lockout_window_min: self.lockout_window_min, min_length: self.min_length, complexity: self.complexity },
            self.evidence,
        ))
    }
}

/// `30 minutes`, `1 hour 30 minutes`, `1 day 4 minutes`, `Not Set` → minutes.
fn minutes(v: &str) -> Option<u32> {
    let words: Vec<&str> = v.split_whitespace().collect();
    let mut total: u64 = 0;
    let mut any = false;
    for w in words.windows(2) {
        let Ok(n) = w[0].parse::<u64>() else { continue };
        let unit = w[1].to_ascii_lowercase();
        let mul = if unit.starts_with("min") {
            1
        } else if unit.starts_with("hour") {
            60
        } else if unit.starts_with("day") {
            1440
        } else if unit.starts_with("sec") {
            0
        } else {
            continue;
        };
        total += n * mul;
        any = true;
    }
    any.then(|| total.min(u32::MAX as u64) as u32)
}

impl Parser for NetexecSmb {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "netexec_smb");
        let fallback = kit::trigger_ip(ctx);
        let mut sources: Vec<&Path> = vec![&out.stdout_path];
        if let Some(a) = out.artifact_path.as_deref().filter(|a| *a != out.stdout_path) {
            sources.push(a);
        }
        // (ip, folded name) → best share seen (null and guest passes merge: highest access wins)
        let mut shares: BTreeMap<(IpAddr, String), (Share, String)> = BTreeMap::new();
        let mut policy: BTreeMap<IpAddr, PolicyAcc> = BTreeMap::new();
        let mut domains: BTreeMap<IpAddr, String> = BTreeMap::new();
        for path in sources {
            // per (ip, port): the session the share table belongs to
            let mut via: BTreeMap<(IpAddr, u16), &'static str> = BTreeMap::new();
            let mut share_cols: Option<(usize, usize)> = None;
            let mut user_cols: Option<usize> = None;
            let mut users_dom = String::new();
            for line in kit::lines(path) {
                let Some(l) = split_nxc(&line) else { continue };
                let Some(ip) = l.ip.or(fallback) else { continue };
                let c = l.content.as_str();
                let ct = c.trim();
                if let Some((_, cves, title, sev)) = VULN_MODULES.iter().find(|(m, ..)| l.proto.starts_with(m)) {
                    let low = ct.to_ascii_lowercase();
                    if low.contains("vulnerable") && !low.contains("not vulnerable") && !low.contains("not be vulnerable") {
                        em.push(
                            Fact::Vuln(Vuln {
                                ip,
                                port: Some(l.port),
                                web_root: None,
                                source: "netexec".into(),
                                reference: cves[0].to_string(),
                                title: title.to_string(),
                                cves: cves.iter().map(|s| s.to_string()).collect(),
                                severity: *sev,
                                kev: false,
                                poc: false,
                                template: Some(l.proto.to_ascii_lowercase()),
                                epss: None,
                            }),
                            Confidence::Observed,
                            &line,
                        );
                    }
                    continue;
                }
                if l.proto != "SMB" {
                    continue;
                }
                if ct.starts_with('[') {
                    share_cols = None;
                    user_cols = None;
                }
                if ct.contains("(name:") {
                    banner(&mut em, ip, l.port, ct, &line, &mut domains);
                    continue;
                }
                if let Some(m) = NXC_LOGIN.captures(ct) {
                    let u = kit::text(&m["user"], 128);
                    let rest = &m["rest"];
                    let (level, v) = if u.is_empty() {
                        ("anonymous", Some("null"))
                    } else if rest.contains("(Guest)") || u.eq_ignore_ascii_case("guest") {
                        ("guest", Some("guest"))
                    } else if rest.contains("Pwn3d") {
                        ("admin", None)
                    } else {
                        ("user", None)
                    };
                    if let Some(v) = v {
                        via.insert((ip, l.port), v);
                    }
                    let secret = kit::text(&m["secret"], 512);
                    // the login line carries the password: evidence shows it redacted
                    let shown = if secret.is_empty() { String::new() } else { kit::redact(&secret) };
                    let ev = format!("[+] {}\\{}:{} {}", kit::text(&m["dom"], 64), u, shown, kit::text(rest, 40));
                    em.push(Fact::Access(Access { ip, port: Some(l.port), principal: u.clone(), level: level.into() }), Confidence::Observed, &ev);
                    if !u.is_empty() && !secret.is_empty() {
                        em.push(Fact::Cred(Cred { ip, service: Some("smb".into()), principal: u, secret, kind: CredKind::Password }), Confidence::Observed, &ev);
                    }
                    continue;
                }
                if let Some(m) = NXC_ENUM_USERS.captures(ct) {
                    users_dom = m["dom"].to_string();
                    continue;
                }
                if c.contains("Share") && c.contains("Permissions") {
                    share_cols = char_at(c, "Permissions").zip(char_at(c, "Remark").or(Some(usize::MAX)));
                    continue;
                }
                if c.contains("-Username-") {
                    user_cols = char_at(c, "-Last PW Set-").or(char_at(c, "-BadPW-"));
                    continue;
                }
                if ct.starts_with("---") || ct.is_empty() {
                    continue;
                }
                if let Some((pc, rc)) = share_cols {
                    let chars: Vec<char> = c.chars().collect();
                    let (name, perms, remark) = share_row(&chars, pc, rc);
                    let Ok(name) = validate::share(&name) else { continue };
                    let access = if perms.contains("WRITE") {
                        ShareAccess::ReadWrite
                    } else if perms.contains("READ") {
                        ShareAccess::Read
                    } else {
                        ShareAccess::Listed
                    };
                    let share = smb_share(ip, name, None, kit::opt_text(&remark, 200), access, via.get(&(ip, l.port)).copied());
                    let key = (ip, share.name.to_lowercase());
                    match shares.get(&key) {
                        Some((old, _)) if old.access >= share.access => {}
                        _ => {
                            shares.insert(key, (share, line.clone()));
                        }
                    }
                    continue;
                }
                if let Some(m) = NXC_RID.captures(ct) {
                    if &m["ty"] == "User" {
                        if let Some(p) = principal(&m["user"]) {
                            em.push(Fact::User(user(p, &m["dom"], "rid_cycling", None)), Confidence::Observed, &line);
                        }
                    }
                    continue;
                }
                if let Some(m) = NXC_OLD_USER.captures(ct) {
                    if let Some(p) = principal(&m["user"]) {
                        em.push(Fact::User(user(p, &m["dom"], "samr", None)), Confidence::Observed, &line);
                    }
                    continue;
                }
                if let Some(uc) = user_cols {
                    let chars: Vec<char> = c.chars().collect();
                    if let Some(p) = principal(&col(&chars, 0, uc)) {
                        let dom = if users_dom.is_empty() { domains.get(&ip).cloned().unwrap_or_default() } else { users_dom.clone() };
                        em.push(Fact::User(user(p, &dom, "samr", None)), Confidence::Observed, &line);
                    }
                    continue;
                }
                policy.entry(ip).or_default().feed(ct);
            }
        }
        for ((_, _), (share, line)) in shares {
            em.push(Fact::Share(share), Confidence::Observed, &line);
        }
        for (ip, acc) in policy {
            if let Some((p, ev)) = acc.fact(ip) {
                em.push(Fact::PasswordPolicy(p), Confidence::Observed, &ev);
            }
        }
        generated_files(&mut em, out);
        em.finish()
    }
}

/// The `[*] <os> (name:X) (domain:Y) (signing:B) (SMBv1:B) (Null Auth:B)` banner.
fn banner(em: &mut Emitter, ip: IpAddr, port: u16, ct: &str, line: &str, domains: &mut BTreeMap<IpAddr, String>) {
    let name = paren_value(ct, "name").unwrap_or_default();
    let domain = paren_value(ct, "domain").unwrap_or_default();
    let os = ct.trim_start_matches("[*]").split(" (name:").next().unwrap_or_default();
    let names = smb_names(name, domain);
    if !domain.is_empty() {
        domains.insert(ip, kit::text(domain, 253));
    }
    em.push(
        Fact::NtlmInfo(NtlmInfo {
            ip,
            port,
            netbios_domain: names.netbios_domain.clone(),
            dns_domain: names.dns_domain.clone(),
            dns_computer: names.computer.clone(),
            os_build: kit::text(os, 120),
        }),
        Confidence::Observed,
        line,
    );
    if let Some(d) = domain_info(&names) {
        em.push(Fact::DomainInfo(d), Confidence::Observed, line);
    }
    if paren_value(ct, "signing").is_some_and(|v| v.eq_ignore_ascii_case("false")) {
        em.push(Fact::Misconfig(Misconfig { ip, port: Some(port), kind: "smb_signing_not_required".into(), detail: "signing:False".into() }), Confidence::Observed, line);
    }
    if paren_value(ct, "SMBv1").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        em.push(Fact::Misconfig(Misconfig { ip, port: Some(port), kind: "smbv1_enabled".into(), detail: "SMBv1:True".into() }), Confidence::Observed, line);
    }
    if paren_value(ct, "Null Auth").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        em.push(Fact::Access(Access { ip, port: Some(port), principal: String::new(), level: "anonymous".into() }), Confidence::Observed, line);
    }
}

/// A row of nxc's `{name:<15} {perms:<15} {remark}` share table. A name longer than its column
/// pushes the rest right; then the permissions are the first READ/WRITE token after it.
fn share_row(chars: &[char], pc: usize, rc: usize) -> (String, String, String) {
    let fits = chars.len() <= pc || chars.get(pc.saturating_sub(1)) == Some(&' ');
    if fits {
        let name = col(chars, 0, pc);
        let perms = col(chars, pc, rc);
        if perms.is_empty() || perms.split(',').all(|p| matches!(p, "READ" | "WRITE")) {
            return (name, perms, if rc == usize::MAX { String::new() } else { col(chars, rc, usize::MAX) });
        }
    }
    let s: String = chars.iter().collect();
    for (i, _) in s.match_indices(' ') {
        let rest = s[i..].trim_start();
        let tok = rest.split(' ').next().unwrap_or_default();
        if i >= pc.saturating_sub(1) && !tok.is_empty() && tok.split(',').all(|p| matches!(p, "READ" | "WRITE")) {
            return (s[..i].trim().to_string(), tok.to_string(), rest[tok.len()..].trim().to_string());
        }
    }
    (s.trim().to_string(), String::new(), String::new())
}

/// `--generate-hosts-file {loot_dir}/hosts` and `--generate-krb5-file {loot_dir}/krb5.conf`.
fn generated_files(em: &mut Emitter, out: &Captured) {
    let Some(files) = kit::lane_files(out) else { return };
    for (name, kind) in [("hosts", "hosts_file"), ("krb5.conf", "krb5_conf")] {
        let p = files.join(name);
        if kit::open_regular(&p).is_none() {
            continue;
        }
        let path = std::fs::canonicalize(&p).unwrap_or(p);
        let shown = path.to_string_lossy().to_string();
        em.push(Fact::GeneratedFile(GeneratedFile { kind: kind.into(), path: shown.clone() }), Confidence::Observed, &format!("nxc generated {}", shown));
    }
}

// =============================================================================================
// spider_plus_json
// =============================================================================================

/// `spider_plus_json`: spider_plus metadata JSON + downloaded tree to share entries, loot (via loot_scan).
///
/// nxc's spider_plus writes `{OUTPUT_FOLDER}/<host>.json` (`{share: {path: {size, …}}}`) and
/// downloads into `{OUTPUT_FOLDER}/<host>/<share>/<path>`; `OUTPUT_FOLDER` is the lane's `files/`.
/// The tree goes through the same containment as `loot_scan`, and a metadata path with a
/// `..` component or a share name that fails `validate::share` is dropped.
pub struct SpiderPlusJson;

impl Parser for SpiderPlusJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "spider_plus_json");
        let Some(files) = kit::lane_files(out) else { return Vec::new() };
        let Some(ip) = kit::trigger_ip(ctx) else { return Vec::new() };
        let host = ip.to_string();
        let trig_share = match &ctx.trigger.rec.fact {
            Fact::Share(s) => Some(s.clone()),
            _ => None,
        };
        let via = trig_share.as_ref().and_then(|s| s.via.clone());
        if let Some(serde_json::Value::Object(meta)) = kit::json(&files.join(format!("{}.json", host))) {
            for (share, entries) in &meta {
                let Ok(name) = validate::share(&kit::text(share, 80)) else { continue };
                let Some(entries) = entries.as_object() else { continue };
                let mut paths: Vec<String> = entries.keys().filter_map(|p| loot::safe_rel(p)).collect();
                paths.sort();
                let count = paths.len() as u32;
                let base = trig_share.as_ref().filter(|s| s.name.eq_ignore_ascii_case(&name));
                let mut s = smb_share(ip, name, base.and_then(|b| b.share_type.clone()), base.and_then(|b| b.comment.clone()), ShareAccess::Read, via.as_deref());
                s.entries_sample = paths.into_iter().take(SAMPLE).collect();
                s.entry_count = Some(count);
                let ev = format!("spider_plus: {} files in {}", count, s.name);
                em.push(Fact::Share(s), Confidence::Observed, &ev);
            }
        }
        // the downloaded tree: files/<host>/<share>/<path> → smb://<host>/<share>/<path>
        let origin = Origin::SpiderPlus { host: host.clone() };
        loot::scan_into(&mut em, ctx, &files, &origin, ip);
        em.finish()
    }
}

// =============================================================================================
// smbclient_list
// =============================================================================================

/// `smbclient_list`: `smbclient -g -L` (and the non-grepable table) gives share(listed).
pub struct SmbclientList;

const SMB_TYPES: &[&str] = &["Disk", "IPC", "Printer", "Device"];

impl Parser for SmbclientList {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "smbclient_list");
        let Some(ip) = kit::trigger_ip(ctx) else { return Vec::new() };
        // table form: column offsets from `Sharename  Type  Comment`, until the blank line
        let mut table: Option<(usize, usize)> = None;
        for line in kit::lines(kit::primary(out)) {
            let body = line.trim_start_matches('\t');
            if body.trim().is_empty() {
                table = None;
                continue;
            }
            let row = if let Some((ty, rest)) = body.split_once('|') {
                // grepable: `Disk|name|comment`
                let (name, comment) = rest.split_once('|').unwrap_or((rest, ""));
                SMB_TYPES.iter().find(|t| t.eq_ignore_ascii_case(ty)).map(|t| (name.to_string(), t.to_string(), comment.to_string()))
            } else if body.starts_with("Sharename") && body.contains("Type") {
                table = char_at(body, "Type").zip(char_at(body, "Comment").or(Some(usize::MAX)));
                None
            } else if body.trim_start().starts_with("---") {
                None
            } else if let Some((tc, cc)) = table {
                table_row(body, tc, cc)
            } else {
                None
            };
            let Some((name, ty, comment)) = row else { continue };
            let Ok(name) = validate::share(&name) else { continue };
            em.push(Fact::Share(smb_share(ip, name, Some(ty), kit::opt_text(&comment, 200), ShareAccess::Listed, Some("null"))), Confidence::Observed, &line);
        }
        em.finish()
    }
}

/// A row of smbclient's `%-15s %-10s%s` share table; a long name pushes the type right.
fn table_row(body: &str, tc: usize, cc: usize) -> Option<(String, String, String)> {
    let chars: Vec<char> = body.chars().collect();
    let ty = col(&chars, tc, cc);
    if chars.get(tc.saturating_sub(1)) == Some(&' ') {
        if let Some(t) = SMB_TYPES.iter().find(|t| **t == ty) {
            let comment = if cc == usize::MAX { String::new() } else { col(&chars, cc, usize::MAX) };
            return Some((col(&chars, 0, tc), t.to_string(), comment));
        }
    }
    // overflow: the name is at least 15 columns, then one space and the type
    let s: String = chars.iter().collect();
    for (i, _) in s.match_indices(' ').filter(|(i, _)| *i >= 15) {
        let rest = &s[i + 1..];
        if let Some(t) = SMB_TYPES.iter().find(|t| rest.starts_with(**t) && rest[t.len()..].chars().next().is_none_or(|c| c == ' ')) {
            return Some((s[..i].trim_end().to_string(), t.to_string(), rest[t.len()..].trim().to_string()));
        }
    }
    None
}

// =============================================================================================
// smbclient_ls
// =============================================================================================

/// `smbclient_ls`: `smbclient … -c ls` gives share(access = read, entries_sample, entry_count).
///
/// The share comes from the trigger (`smb-share-ls` fires on a `Share`). A listing that worked
/// (at least the `.` entry or the `blocks available` footer, and no `NT_STATUS_` error) upgrades
/// the share to `read`; a refused tree connect yields nothing.
pub struct SmbclientLs;

static LS_ENTRY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^  (?P<name>.*?)\s+(?P<attr>[ADHNRSVL]*)\s+(?P<size>\d+)\s+(?P<date>[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \d{4})$").unwrap());

impl Parser for SmbclientLs {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        let mut em = Emitter::new(ctx, "smbclient_ls");
        let Fact::Share(trig) = &ctx.trigger.rec.fact else { return Vec::new() };
        if trig.proto != ShareProto::Smb {
            return Vec::new();
        }
        let mut dir = String::new();
        let mut entries: Vec<String> = Vec::new();
        let mut count: u32 = 0;
        let mut listed = false;
        let mut error: Option<String> = None;
        for line in kit::lines(kit::primary(out)) {
            if let Some(d) = line.strip_prefix('\\') {
                dir = d.replace('\\', "/").trim_matches('/').to_string();
                continue;
            }
            if line.contains("blocks of size") && line.contains("blocks available") {
                listed = true;
                continue;
            }
            if line.contains("NT_STATUS_") && error.is_none() {
                error = Some(line.clone());
                continue;
            }
            let Some(m) = LS_ENTRY.captures(&line) else { continue };
            let name = m["name"].trim_end();
            if name == "." || name == ".." {
                listed = true;
                continue;
            }
            let Some(name) = loot::safe_component(name) else { continue };
            count = count.saturating_add(1);
            if entries.len() < SAMPLE {
                let is_dir = m["attr"].contains('D');
                let p = if dir.is_empty() { name } else { format!("{}/{}", dir, name) };
                entries.push(if is_dir { format!("{}/", p) } else { p });
            }
        }
        if !listed || (error.is_some() && count == 0) {
            return Vec::new();
        }
        let mut s = trig.clone();
        s.access = s.access.max(ShareAccess::Read);
        s.entries_sample = entries;
        s.entry_count = Some(count);
        let ev = format!("smbclient ls //{}/{}: {} entries", s.ip, s.name, count);
        em.push(Fact::Share(s), Confidence::Observed, &ev);
        em.finish()
    }
}

// =============================================================================================
// enum4linux_json
// =============================================================================================

/// `enum4linux_json`: enum4linux-ng JSON → user, share, domain_info, password_policy, misconfig.
pub struct Enum4linuxJson;

impl Parser for Enum4linuxJson {
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord> {
        use serde_json::Value;
        let mut em = Emitter::new(ctx, "enum4linux_json");
        let Some(doc) = kit::json(kit::primary(out)) else { return Vec::new() };
        let target_ip = doc.get("target").and_then(|t| t.get("host")).and_then(Value::as_str).and_then(|h| h.parse::<IpAddr>().ok());
        let Some(ip) = target_ip.or_else(|| kit::trigger_ip(ctx)) else { return Vec::new() };
        let s = |v: Option<&Value>| v.and_then(Value::as_str).map(|x| kit::text(x, 200)).filter(|x| !x.is_empty() && x != "NULL SID" && !x.eq_ignore_ascii_case("unknown"));
        let accessible = |svc: &str| [format!("/listeners/{}/accessible", svc), format!("/services/{}/accessible", svc)].iter().any(|p| doc.pointer(p).and_then(Value::as_bool) == Some(true));
        let smb_port = if accessible("SMB") || !accessible("SMB over NetBIOS") { 445 } else { 139 };

        // domain
        let nb_dom = s(doc.pointer("/smb_domain_info/NetBIOS domain name")).or_else(|| s(doc.pointer("/rpc_domain_info/Domain")));
        let dns_dom = s(doc.pointer("/smb_domain_info/DNS domain"));
        let sid = s(doc.pointer("/rpc_domain_info/Domain SID")).filter(|x| x.starts_with("S-1-"));
        let dom_name = dns_dom.clone().or_else(|| nb_dom.clone()).unwrap_or_default();
        if !dom_name.is_empty() {
            let mut names = smb_names(&s(doc.pointer("/smb_domain_info/NetBIOS computer name")).unwrap_or_default(), &dom_name);
            if let Some(nb) = nb_dom.as_deref().and_then(|n| validate::word(n).ok()) {
                names.netbios_domain = nb.to_uppercase();
            }
            if let Some(mut d) = domain_info(&names) {
                d.sid = sid;
                em.push(Fact::DomainInfo(d), Confidence::Observed, &format!("enum4linux-ng domain {}", dom_name));
            }
        }
        let user_dom = nb_dom.clone().or(dns_dom).unwrap_or_default();

        // misconfig: SMB signing, SMBv1, null session
        if doc.pointer("/smb_dialects/SMB signing required").and_then(Value::as_bool) == Some(false) {
            em.push(Fact::Misconfig(Misconfig { ip, port: Some(smb_port), kind: "smb_signing_not_required".into(), detail: "SMB signing required: false".into() }), Confidence::Observed, "enum4linux-ng smb_dialects");
        }
        if doc.pointer("/smb_dialects/Supported dialects/SMB 1.0").and_then(Value::as_bool) == Some(true) || doc.pointer("/smb_dialects/SMB1 only").and_then(Value::as_bool) == Some(true) {
            em.push(Fact::Misconfig(Misconfig { ip, port: Some(smb_port), kind: "smbv1_enabled".into(), detail: "SMB 1.0 supported".into() }), Confidence::Observed, "enum4linux-ng smb_dialects");
        }
        if doc.pointer("/sessions/null").and_then(Value::as_bool) == Some(true) {
            em.push(Fact::Misconfig(Misconfig { ip, port: Some(smb_port), kind: "smb_null_session".into(), detail: "null session allowed".into() }), Confidence::Observed, "enum4linux-ng sessions.null");
        }

        // users: {"<rid>": {"username", "name", "description"}}
        if let Some(Value::Object(users)) = doc.get("users") {
            for (rid, u) in users {
                let Some(p) = u.get("username").and_then(Value::as_str).and_then(principal) else { continue };
                let display = s(u.get("name")).filter(|n| !n.eq_ignore_ascii_case("(null)"));
                em.push(Fact::User(user(p, &user_dom, "samr", display)), Confidence::Observed, &format!("enum4linux-ng user rid {}", kit::text(rid, 12)));
            }
        }

        // shares: {"<name>": {"type", "comment", "access": {"mapping", "listing"}}}
        if let Some(Value::Object(shares)) = doc.get("shares") {
            for (name, sh) in shares {
                let Ok(name) = validate::share(&kit::text(name, 80)) else { continue };
                let mapping = sh.pointer("/access/mapping").and_then(Value::as_str).unwrap_or_default();
                let listing = sh.pointer("/access/listing").and_then(Value::as_str).unwrap_or_default();
                let access = if mapping.eq_ignore_ascii_case("ok") && listing.eq_ignore_ascii_case("ok") { ShareAccess::Read } else { ShareAccess::Listed };
                let ty = s(sh.get("type")).and_then(|t| SMB_TYPES.iter().find(|x| t.starts_with(**x)).map(|x| x.to_string()));
                let ev = format!("enum4linux-ng share {} mapping={} listing={}", name, kit::text(mapping, 20), kit::text(listing, 20));
                em.push(Fact::Share(smb_share(ip, name, ty, s(sh.get("comment")), access, Some("null"))), Confidence::Observed, &ev);
            }
        }

        // password policy
        let mut acc = PolicyAcc::default();
        for section in ["/policy/Domain password information", "/policy/Domain lockout information"] {
            if let Some(Value::Object(m)) = doc.pointer(section) {
                for (k, v) in m {
                    let v = match v {
                        Value::String(x) => x.clone(),
                        Value::Number(n) => n.to_string(),
                        _ => continue,
                    };
                    acc.feed(&format!("{}: {}", k, v));
                }
            }
        }
        if let Some(Value::Object(props)) = doc.pointer("/policy/Domain password information/Password properties") {
            if let Some(c) = props.get("DOMAIN_PASSWORD_COMPLEX").and_then(Value::as_bool) {
                acc.complexity = Some(c);
            }
        } else if let Some(Value::Array(props)) = doc.pointer("/policy/Domain password information/Password properties") {
            for p in props {
                if let Some(c) = p.get("DOMAIN_PASSWORD_COMPLEX").and_then(Value::as_bool) {
                    acc.complexity = Some(c);
                }
            }
        }
        if let Some((p, ev)) = acc.fact(ip) {
            em.push(Fact::PasswordPolicy(p), Confidence::Observed, &format!("enum4linux-ng policy: {}", ev));
        }
        em.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::super::net_text::testkit::*;
    use super::*;
    use crate::fact::model::{Proto, ShareProto};

    fn shares(recs: &[FactRecord]) -> Vec<&Share> {
        recs.iter().filter_map(|r| if let Fact::Share(s) = &r.fact { Some(s) } else { None }).collect()
    }

    fn box_svc(port: u16) -> Fact {
        service("10.129.100.177", port, Proto::Tcp, "smb")
    }

    #[test]
    fn split_nxc_columns_and_log_prefix() {
        let l = split_nxc("SMB                      10.129.100.177  139    IRONCLAD         [*] Unix - Samba (name:IRONCLAD) (domain:IRONCLAD) (signing:False) (SMBv1:False)").unwrap();
        assert_eq!((l.proto.as_str(), l.ip, l.port), ("SMB", Some(ip("10.129.100.177")), 139));
        assert!(l.content.starts_with("[*] Unix - Samba"));
        let t = split_nxc("SMB         10.0.0.5        445    FILES            Share           Permissions     Remark").unwrap();
        assert_eq!(t.content, "Share           Permissions     Remark");
        let g = split_nxc("2026-12-20 10:00:01,123 - INFO - SMB 10.0.0.5 445 FILES [+] FILES\\: ").unwrap();
        assert_eq!((g.port, g.content.as_str()), (445, "[+] FILES\\: "));
        assert!(split_nxc("[*] Initializing SMB protocol database").is_none());
        assert!(split_nxc("").is_none());
    }

    #[test]
    fn share_row_fixed_and_overflow() {
        let hdr = "Share           Permissions     Remark";
        let pc = char_at(hdr, "Permissions").unwrap();
        let rc = char_at(hdr, "Remark").unwrap();
        let row = |s: &str| share_row(&s.chars().collect::<Vec<_>>(), pc, rc);
        assert_eq!(row("print$                          Printer Drivers"), ("print$".into(), "".into(), "Printer Drivers".into()));
        assert_eq!(row("Shared          READ,WRITE      "), ("Shared".into(), "READ,WRITE".into(), "".into()));
        assert_eq!(row("Shared Docs     READ            Team docs"), ("Shared Docs".into(), "READ".into(), "Team docs".into()));
        assert_eq!(row("AVeryLongShareName READ            x"), ("AVeryLongShareName".into(), "READ".into(), "x".into()));
    }

    #[test]
    fn netexec_smb_synthetic_full_enum() {
        // nxc 1.4 layout for every block netexec_smb reads; real captures are in the golden tests
        let txt = "SMB         10.0.0.5        445    FILES            [*] Unix - Samba (name:FILES) (domain:FILES) (signing:False) (SMBv1:True) (Null Auth:True)\n\
SMB         10.0.0.5        445    FILES            [+] FILES\\: \n\
SMB         10.0.0.5        445    FILES            [*] Enumerated shares\n\
SMB         10.0.0.5        445    FILES            Share           Permissions     Remark\n\
SMB         10.0.0.5        445    FILES            -----           -----------     ------\n\
SMB         10.0.0.5        445    FILES            public          READ            Public documents\n\
SMB         10.0.0.5        445    FILES            ../../x         READ            hostile\n\
SMB         10.0.0.5        445    FILES            IPC$                            IPC Service (Forge File Server)\n\
SMB         10.0.0.5        445    FILES            [+] Dumping password info for domain: FILES\n\
SMB         10.0.0.5        445    FILES            Minimum password length: 5\n\
SMB         10.0.0.5        445    FILES            Reset Account Lockout Counter: 30 minutes \n\
SMB         10.0.0.5        445    FILES            Domain Password Complex: 0\n\
SMB         10.0.0.5        445    FILES            Account Lockout Threshold: None\n\
SMB         10.0.0.5        445    FILES            [*] Enumerated 2 local users: FILES\n\
SMB         10.0.0.5        445    FILES            -Username-                    -Last PW Set-       -BadPW- -Description-\n\
SMB         10.0.0.5        445    FILES            jdoe                          2026-12-19 20:00:00 0       IT Operations\n\
SMB         10.0.0.5        445    FILES            FILES$                        <never>             0\n\
SMB         10.0.0.5        445    FILES            1001: FILES\\asmith (SidTypeUser)\n\
SMB         10.0.0.5        445    FILES            513: FILES\\None (SidTypeGroup)\n\
SMB         10.0.0.5        445    FILES            [+] FILES\\admin:Winter2026! (Pwn3d!)\n\
MS17-010    10.0.0.5        445    FILES            [+] VULNERABLE\n\
ZEROLOGON   10.0.0.5        445    FILES            [-] Not vulnerable\n";
        let l = lane("smb-enum-loud", "nxc", "netexec_smb", vec![]);
        let recs = run_bytes("netexec_smb", &l, service("10.0.0.5", 445, Proto::Tcp, "smb"), txt.as_bytes());
        let f = facts(&recs);
        let sh = shares(&recs);
        assert_eq!(sh.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), vec!["IPC$", "public"], "header, dashes and hostile names are never shares");
        assert!(sh.iter().any(|s| s.name == "public" && s.access == ShareAccess::Read && s.via.as_deref() == Some("null")));
        assert!(sh.iter().any(|s| s.name == "IPC$" && s.share_type.as_deref() == Some("IPC") && s.access == ShareAccess::Listed));
        assert!(f.iter().any(|f| matches!(f, Fact::Misconfig(m) if m.kind == "smbv1_enabled")));
        assert!(f.iter().any(|f| matches!(f, Fact::Access(a) if a.principal.is_empty() && a.level == "anonymous")));
        assert!(f.iter().any(|f| matches!(f, Fact::PasswordPolicy(p) if p.min_length == Some(5) && p.lockout_threshold == Some(0) && p.lockout_window_min == Some(30) && p.complexity == Some(false))));
        let users: BTreeSet<(&str, &str)> = f.iter().filter_map(|f| if let Fact::User(u) = f { Some((u.principal.as_str(), u.domain.as_deref().unwrap_or(""))) } else { None }).collect();
        assert_eq!(users, BTreeSet::from([("jdoe", "FILES"), ("asmith", "FILES")]));
        assert!(f.iter().any(|f| matches!(f, Fact::Vuln(v) if v.reference == "CVE-2017-0143" && v.cves.contains("CVE-2017-0144"))));
        assert!(!f.iter().any(|f| matches!(f, Fact::Vuln(v) if v.title == "Zerologon")));
        assert!(recs.iter().any(|r| matches!(&r.fact, Fact::Cred(c) if c.secret == "Winter2026!" && c.principal == "admin")));
        for r in &recs {
            assert!(!r.prov.evidence.contains("Winter2026!"), "secret in evidence: {}", r.prov.evidence);
        }
        assert!(f.iter().any(|f| matches!(f, Fact::Access(a) if a.principal == "admin" && a.level == "admin")));
        assert_clean(&recs);
        fuzz("netexec_smb", &l, service("10.0.0.5", 445, Proto::Tcp, "smb"), txt.as_bytes());
    }

    #[test]
    fn netexec_smb_generated_files() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("files")).unwrap();
        std::fs::write(d.path().join("files/hosts"), "10.0.0.5 FILES\n").unwrap();
        std::fs::write(d.path().join("files/krb5.conf"), "[libdefaults]\n").unwrap();
        std::fs::write(d.path().join("out"), "").unwrap();
        let l = lane("smb-enum-loud", "nxc", "netexec_smb", vec![]);
        let recs = run("netexec_smb", &l, service("10.0.0.5", 445, Proto::Tcp, "smb"), &d.path().join("out"), None);
        let kinds: BTreeSet<&str> = recs.iter().filter_map(|r| if let Fact::GeneratedFile(g) = &r.fact { Some(g.kind.as_str()) } else { None }).collect();
        assert_eq!(kinds, BTreeSet::from(["hosts_file", "krb5_conf"]));
    }

    #[test]
    fn smbclient_list_table_and_grepable_synthetic() {
        let l = lane("smb-list-fallback", "smbclient", "smbclient_list", vec![]);
        let table = "Anonymous login successful\n\n\tSharename       Type      Comment\n\t---------       ----      -------\n\tprint$          Disk      Printer Drivers\n\tShared Docs     Disk      \n\tAVeryLongShareName Disk      long one\n\tIPC$            IPC       IPC Service (Samba 4.15.13-Ubuntu)\nReconnecting with SMB1 for workgroup listing.\n\n\tServer               Comment\n\t---------            -------\n\n\tWorkgroup            Master\n\t---------            -------\n\tWORKGROUP            IRONCLAD\n";
        let recs = run_bytes("smbclient_list", &l, box_svc(445), table.as_bytes());
        let names: Vec<(&str, Option<&str>)> = shares(&recs).iter().map(|s| (s.name.as_str(), s.share_type.as_deref())).collect();
        assert_eq!(names, vec![("print$", Some("Disk")), ("Shared Docs", Some("Disk")), ("AVeryLongShareName", Some("Disk")), ("IPC$", Some("IPC"))]);
        let header_only = "\tSharename       Type      Comment\n\t---------       ----      -------\n";
        assert!(run_bytes("smbclient_list", &l, box_svc(445), header_only.as_bytes()).is_empty(), "a header is never a share");
        let grep = "Disk|print$|Printer Drivers\nDisk|Shared|\nIPC|IPC$|IPC Service (Samba)\nDisk|a;b|hostile\nWorkgroup|WORKGROUP|IRONCLAD\n";
        let recs = run_bytes("smbclient_list", &l, box_svc(445), grep.as_bytes());
        assert_eq!(shares(&recs).iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), vec!["print$", "Shared", "IPC$"]);
        assert!(shares(&recs).iter().all(|s| s.access == ShareAccess::Listed && s.proto == ShareProto::Smb));
        fuzz("smbclient_list", &l, box_svc(445), table.as_bytes());
    }

    #[test]
    fn smbclient_ls_listing_and_denied() {
        let l = lane("smb-share-ls", "smbclient", "smbclient_ls", vec![]);
        let trig = Fact::Share(smb_share(ip("172.30.77.20"), "public".into(), Some("Disk".into()), Some("Public documents".into()), ShareAccess::Listed, Some("null")));
        let ls = "Anonymous login successful\n  .                                   D        0  Sat Dec 19 20:00:00 2026\n  ..                                  D        0  Sat Dec 19 20:00:00 2026\n  Welcome.txt                         N      210  Sat Dec 19 20:00:00 2026\n  IT                                  D        0  Sat Dec 19 20:00:00 2026\n\n\\IT\n  .                                   D        0  Sat Dec 19 20:00:00 2026\n  ..                                  D        0  Sat Dec 19 20:00:00 2026\n  network-notes.txt                   N      480  Sat Dec 19 20:00:00 2026\n\n\t\t102350 blocks of size 1024. 50000 blocks available\n";
        let recs = run_bytes("smbclient_ls", &l, trig.clone(), ls.as_bytes());
        let s = shares(&recs);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].access, ShareAccess::Read);
        assert_eq!(s[0].entry_count, Some(3));
        assert_eq!(s[0].entries_sample, vec!["Welcome.txt", "IT/", "IT/network-notes.txt"]);
        assert_eq!(s[0].comment.as_deref(), Some("Public documents"));
        let denied = "tree connect failed: NT_STATUS_ACCESS_DENIED\n";
        assert!(run_bytes("smbclient_ls", &l, trig.clone(), denied.as_bytes()).is_empty());
        fuzz("smbclient_ls", &l, trig, ls.as_bytes());
    }

    // ---- golden tests: fixtures copied verbatim from a real run (see the fixture READMEs) ----

    fn fx(parser: &str, file: &str, l: &crate::lane::model::Lane, trig: Fact) -> Vec<FactRecord> {
        run(parser, l, trig, &fixture(parser, file), None)
    }

    #[test]
    fn smbclient_list_baseline_header_only() {
        // `smb-null-shares-445-tcp.txt`: the old rule recorded only its header line
        let l = lane("smb-list-fallback", "smbclient", "smbclient_list", vec![]);
        let recs = fx("smbclient_list", "baseline-smb-null-shares-445-tcp.txt", &l, box_svc(445));
        let got: Vec<(&str, Option<&str>, Option<&str>)> = shares(&recs).iter().map(|s| (s.name.as_str(), s.share_type.as_deref(), s.comment.as_deref())).collect();
        assert_eq!(
            got,
            vec![
                ("HP-Frontdesk", Some("Printer"), Some("Frontdesk printer")),
                ("projects", Some("Disk"), Some("Ironway Group Project Files")),
                ("transfer", Some("Disk"), Some("Staff file transfer")),
                ("IPC$", Some("IPC"), Some("IPC Service (Ironway Group Document Services)")),
            ],
            "exactly the listed rows, never the header"
        );
        assert!(recs.iter().all(|r| matches!(&r.fact, Fact::Share(s) if s.name != "Sharename" && s.access == ShareAccess::Listed)));
        assert!(recs.iter().all(|r| r.prov.parser == "smbclient_list" && r.prov.run_id == Some(7) && r.confidence == Confidence::Observed));
    }

    #[test]
    fn smbclient_list_grepable() {
        let l = lane("smb-list-fallback", "smbclient", "smbclient_list", vec![]);
        let recs = fx("smbclient_list", "box-smbclient-g-L.txt", &l, box_svc(445));
        let got: Vec<(&str, Option<&str>)> = shares(&recs).iter().map(|s| (s.name.as_str(), s.share_type.as_deref())).collect();
        assert_eq!(got, vec![("HP-Frontdesk", Some("Printer")), ("projects", Some("Disk")), ("transfer", Some("Disk")), ("IPC$", Some("IPC"))]);
        assert_eq!(shares(&recs).iter().filter(|s| s.share_type.as_deref() == Some("Disk")).count(), 2, "one Share per Disk row");
        let lab = fx("smbclient_list", "lab-files-smbclient-g-L.txt", &l, service("172.30.77.20", 445, Proto::Tcp, "smb"));
        assert_eq!(shares(&lab).iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), vec!["public", "deploy", "finance", "IPC$"]);
        assert_clean(&recs);
    }

    #[test]
    fn netexec_smb_shares_ironclad() {
        let l = lane("smb-anon-null", "nxc", "netexec_smb", vec![]);
        // smb-fingerprint per port (raw loot), then the null and guest share passes
        let mut recs = Vec::new();
        for file in ["baseline-smb-netexec-139-tcp.txt", "baseline-smb-netexec-445-tcp.txt", "box-nxc-shares-null.txt", "box-nxc-shares-guest.txt"] {
            recs.extend(fx("netexec_smb", file, &l, box_svc(445)));
        }
        let f = facts(&recs);
        let got: BTreeMap<&str, ShareAccess> = shares(&recs).iter().map(|s| (s.name.as_str(), s.access)).collect();
        assert_eq!(
            got,
            BTreeMap::from([("HP-Frontdesk", ShareAccess::ReadWrite), ("IPC$", ShareAccess::Listed), ("projects", ShareAccess::Listed), ("transfer", ShareAccess::Listed)]),
            "READ/WRITE mapped to ShareAccess; no permission = listed"
        );
        assert!(shares(&recs).iter().all(|s| s.via.as_deref() == Some("null")));
        for port in [139, 445] {
            assert!(f.iter().any(|f| matches!(f, Fact::NtlmInfo(n) if n.port == port && n.netbios_domain == "IRONCLAD" && n.dns_computer == "ironclad" && n.os_build == "Unix - Samba")), "NtlmInfo {}", port);
        }
        assert!(f.iter().any(|f| matches!(f, Fact::DomainInfo(d) if d.netbios.as_deref() == Some("IRONCLAD") && d.dns_name == "ironclad")));
        let signing: Vec<Option<u16>> = f.iter().filter_map(|f| if let Fact::Misconfig(m) = f { (m.kind == "smb_signing_not_required").then_some(m.port) } else { None }).collect();
        assert_eq!(signing, vec![Some(139)], "signing misconfig only for port 139");
        assert!(f.iter().any(|f| matches!(f, Fact::Access(a) if a.principal.is_empty() && a.level == "anonymous")), "null session");
        assert!(f.iter().any(|f| matches!(f, Fact::Access(a) if a.principal == "guest" && a.level == "guest")), "guest session");
        assert!(!f.iter().any(|f| matches!(f, Fact::Cred(_))), "an empty password is not a secret");
        assert_clean(&recs);
        fuzz("netexec_smb", &l, box_svc(445), &std::fs::read(fixture("netexec_smb", "box-nxc-shares-null.txt")).unwrap());
    }

    #[test]
    fn netexec_smb_lab_files() {
        let l = lane("smb-anon-null", "nxc", "netexec_smb", vec![]);
        let files = || service("172.30.77.20", 445, Proto::Tcp, "smb");
        let recs = fx("netexec_smb", "lab-files-shares-null.txt", &l, files());
        let got: BTreeMap<&str, ShareAccess> = shares(&recs).iter().map(|s| (s.name.as_str(), s.access)).collect();
        assert_eq!(got, BTreeMap::from([("IPC$", ShareAccess::Listed), ("deploy", ShareAccess::Read), ("finance", ShareAccess::Listed), ("public", ShareAccess::Read)]));
        let recs = fx("netexec_smb", "lab-files-enum-null.txt", &l, files());
        let f = facts(&recs);
        let users: BTreeSet<(&str, &str)> = f.iter().filter_map(|f| if let Fact::User(u) = f { Some((u.principal.as_str(), u.domain.as_deref().unwrap_or(""))) } else { None }).collect();
        assert_eq!(users, BTreeSet::from([("asmith", "FILES"), ("jdoe", "FILES"), ("svc_deploy", "FILES")]));
        assert!(f.iter().any(|f| matches!(f, Fact::PasswordPolicy(p) if p.min_length == Some(5) && p.lockout_threshold == Some(0) && p.lockout_window_min == Some(30) && p.complexity == Some(false))), "{:?}", f);
        assert!(!f.iter().any(|f| matches!(f, Fact::Misconfig(m) if m.kind == "smb_signing_not_required")), "nxc 1.5 says signing:True here (the lab notes it)");
    }

    #[test]
    fn smbclient_ls_lab_captures() {
        let l = lane("smb-share-ls", "smbclient", "smbclient_ls", vec![]);
        let public = Fact::Share(smb_share(ip("172.30.77.20"), "public".into(), Some("Disk".into()), Some("Public documents".into()), ShareAccess::Listed, Some("null")));
        let recs = fx("smbclient_ls", "lab-public-recurse.txt", &l, public);
        let s = shares(&recs);
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].access, s[0].entry_count), (ShareAccess::Read, Some(3)));
        assert_eq!(s[0].entries_sample, vec!["Welcome.txt", "IT/", "IT/network-notes.txt"]);
        let finance = Fact::Share(smb_share(ip("172.30.77.20"), "finance".into(), Some("Disk".into()), None, ShareAccess::Listed, Some("null")));
        assert!(fx("smbclient_ls", "lab-finance-denied.txt", &l, finance).is_empty(), "NT_STATUS_ACCESS_DENIED is negative evidence, no upgrade");
    }

    /// Two parsers that see one share produce one identity, and the store merges them.
    #[tokio::test]
    async fn smbclient_and_netexec_merge_in_the_store() {
        use crate::fact::store::{FactQuery, RunStart};
        use crate::fact::{FactKind, StoreHandle};
        use crate::lane::model::{Mode, Risk};
        let d = tempfile::tempdir().unwrap();
        let store = StoreHandle::open(&d.path().join("beskar-v2.db")).unwrap();
        let eng = store.create_engagement(Some("t3b".into())).await.unwrap();
        let start = |lane_id: &str, parser: &str| RunStart {
            eng,
            target: "10.129.100.177".into(),
            port: Some(445),
            proto: Some(Proto::Tcp),
            lane_id: lane_id.into(),
            lane_run_id: 0,
            fingerprint: "smb|samba smbd|4|".into(),
            risk: Risk::Safe,
            mode: Mode::Loud,
            parser: parser.into(),
            why: "golden".into(),
            argv: vec![],
            started: 1_700_000_000,
        };
        let r1 = store.begin_run(start("smb-list-fallback", "smbclient_list")).await.unwrap();
        let r2 = store.begin_run(start("smb-anon-null", "netexec_smb")).await.unwrap();
        let l1 = lane("smb-list-fallback", "smbclient", "smbclient_list", vec![]);
        let l2 = lane("smb-anon-null", "nxc", "netexec_smb", vec![]);
        let a = run_as("smbclient_list", &l1, box_svc(445), &fixture("smbclient_list", "box-smbclient-g-L.txt"), None, r1);
        let b = run_as("netexec_smb", &l2, box_svc(445), &fixture("netexec_smb", "box-nxc-shares-null.txt"), None, r2);
        store.upsert_facts(eng, a).await.unwrap();
        store.upsert_facts(eng, b).await.unwrap();
        let rows = store.query_facts(FactQuery { eng, kinds: vec![FactKind::Share], ..Default::default() }).await.unwrap();
        let got: BTreeMap<String, (ShareAccess, Option<String>)> = rows
            .iter()
            .filter_map(|r| if let Fact::Share(s) = &r.rec.fact { Some((s.name.clone(), (s.access, s.share_type.clone()))) } else { None })
            .collect();
        assert_eq!(got.len(), 4, "one fact per share across both parsers: {:?}", got);
        assert_eq!(got["HP-Frontdesk"], (ShareAccess::ReadWrite, Some("Printer".into())), "nxc's access + smbclient's type");
        assert_eq!(got["projects"], (ShareAccess::Listed, Some("Disk".into())));
    }

    #[test]
    fn enum4linux_ng_json() {
        let l = lane("smb-e4l", "enum4linux-ng", "enum4linux_json", vec![]);
        let p = fixture("enum4linux_json", "files-e4l.json");
        let recs = run("enum4linux_json", &l, service("172.30.77.20", 445, Proto::Tcp, "smb"), &p, Some(p.clone()));
        let f = facts(&recs);
        assert!(shares(&recs).iter().any(|s| s.name == "public" && s.access == ShareAccess::Read && s.share_type.as_deref() == Some("Disk")), "{:?}", shares(&recs));
        assert!(shares(&recs).iter().any(|s| s.name == "finance" && s.access == ShareAccess::Listed));
        assert!(shares(&recs).iter().any(|s| s.name == "IPC$" && s.share_type.as_deref() == Some("IPC")));
        let users: BTreeSet<String> = f.iter().filter_map(|f| if let Fact::User(u) = f { u.sources.contains("samr").then(|| f.identity()) } else { None }).collect();
        assert_eq!(users, BTreeSet::from(["forge|asmith".to_string(), "forge|jdoe".to_string(), "forge|svc_deploy".to_string()]), "lab user identities");
        assert!(f.iter().any(|f| matches!(f, Fact::DomainInfo(d) if d.netbios.as_deref() == Some("FORGE") && d.sid.is_none())), "{:?}", f);
        assert!(f.iter().any(|f| matches!(f, Fact::PasswordPolicy(p) if p.min_length == Some(5) && p.lockout_threshold == Some(0) && p.lockout_window_min == Some(30) && p.complexity == Some(false))));
        assert!(f.iter().any(|f| matches!(f, Fact::Misconfig(m) if m.kind == "smb_null_session" && m.port == Some(445))));
        assert!(!f.iter().any(|f| matches!(f, Fact::Misconfig(m) if m.kind == "smb_signing_not_required" || m.kind == "smbv1_enabled")));
        assert_clean(&recs);
        fuzz("enum4linux_json", &l, service("172.30.77.20", 445, Proto::Tcp, "smb"), &std::fs::read(&p).unwrap());
    }
}
