//! Stealth's logon guard: in stealth no lane may present an identity to a service. Anonymous access
//! stays (SMB null session, anonymous LDAP bind, FTP, rsync, Redis without auth, SNMP `public`); a
//! user, password, hash, key or guest account is a logon attempt in the target's log, so the lane is
//! skipped. Fail closed: a tool with no rule and not in [`HARMLESS`] is skipped too.
use crate::lane::model::Lane;

/// Probes that log in by themselves on these ports.
const PROBES: &[(&str, &[u16], &str)] = &[
    ("nerva", &[389, 636, 3268, 3269], "nerva fingerprints LDAP with a bind as a random DN (svc-version identifies it anonymously)"),
    ("nerva", &[5432], "nerva fingerprints PostgreSQL with a startup message that names a user (svc-version identifies it without one)"),
];

/// Tools that send target traffic but never present an identity in the way beskar runs them:
/// resolvers, port and web probes, the content and screenshot tools, git-dumper, ssh-audit (key
/// exchange only), and nerva (whose logon-shaped probes are the port rules in [`PROBES`]).
pub const HARMLESS: &[&str] = &["dig", "dnsx", "naabu", "httpx", "tlsx", "ffuf", "gowitness", "git-dumper", "ssh-audit", "nerva"];

/// Tools whose whole purpose is logging in.
const LOGIN_TOOLS: &[&str] = &["hydra", "medusa", "ncrack", "patator", "sshpass", "kerbrute", "evil-winrm", "crackmapexec", "mssqlclient.py", "psexec.py", "wmiexec.py", "smbexec.py"];

/// Flags that carry an identity or a secret, per binary.
struct Flags {
    bins: &'static [&'static str],
    /// flags that take a value; an identity unless the value is empty (`''`, `%`)
    valued: &'static [&'static str],
    /// flags that mean a logon whatever follows
    always: &'static [&'static str],
}

const FLAGS: &[Flags] = &[
    Flags { bins: &["smbclient", "rpcclient", "smbget"], valued: &["-U", "--user"], always: &["-A", "--authentication-file", "--password", "--pw-nt-hash", "-k", "--use-kerberos"] },
    Flags { bins: &["smbmap"], valued: &["-u", "-p"], always: &["--prompt"] },
    Flags { bins: &["nxc", "netexec"], valued: &["-u", "--username", "-p", "--password"], always: &["-H", "--hash", "--aesKey", "--use-kcache", "-k", "--kerberos", "--local-auth"] },
    Flags { bins: &["ldapsearch", "ldapwhoami", "ldapcompare", "ldapmodify", "ldapadd", "ldapdelete"], valued: &["-D"], always: &["-w", "-W", "-y", "-U", "-Y", "-X"] },
    Flags { bins: &["curl"], valued: &[], always: &["-u", "--user", "--oauth2-bearer", "--ntlm", "--negotiate", "--digest", "--anyauth", "--basic", "-E", "--cert", "--key"] },
    Flags { bins: &["wget"], valued: &[], always: &["--user", "--password", "--http-user", "--http-password", "--http-passwd", "--ftp-user", "--ftp-password", "--ftp-passwd", "--ask-password"] },
    Flags { bins: &["redis-cli"], valued: &[], always: &["-a", "--pass", "--user", "--askpass"] },
    Flags { bins: &["rsync"], valued: &[], always: &["--password-file"] },
    Flags { bins: &["snmpwalk", "snmpbulkwalk", "snmpget", "snmpgetnext", "snmptable"], valued: &[], always: &["-u", "-A", "-X", "-a", "-x", "-l"] },
    Flags { bins: &["mysql", "mariadb", "psql", "sqlcmd", "mongo", "mongosh"], valued: &[], always: &["-u", "-U", "--user", "--username", "--password", "-W"] },
    Flags { bins: &["ssh", "scp", "sftp"], valued: &[], always: &["-l", "-i"] },
    Flags {
        bins: &["wpscan"],
        valued: &[],
        always: &["-P", "--passwords", "-U", "--usernames", "--password-attack", "--http-auth", "--login-uri", "--multicall-max-passwords"],
    },
];

/// Tools with rules beyond [`FLAGS`] (script names, commands, communities).
const RULED: &[&str] = &["nmap", "redis-cli"];

/// nmap scripts that try a login, by name.
fn login_script(name: &str) -> bool {
    let n = name.trim().trim_start_matches('+').to_ascii_lowercase();
    n.ends_with("-brute") || n.contains("empty-password") || n.contains("default-accounts") || n.contains("default-login") || n == "ssh-auth-methods" || n == "brute" || n == "auth"
}

/// `--script-args` keys that hand a script an identity.
fn credential_arg(args: &str) -> bool {
    args.split(',').filter_map(|kv| kv.split('=').next()).map(|k| k.trim().to_ascii_lowercase()).any(|k| {
        let leaf = k.rsplit('.').next().unwrap_or(&k).to_string();
        k.starts_with("creds.") || matches!(leaf.as_str(), "user" | "username" | "pass" | "password" | "passwd" | "smbusername" | "smbpassword" | "smbhash" | "domain_user" | "binddn" | "bindpw")
    })
}

fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

/// An empty value: a null session's `''`, smbclient's `%`.
fn empty_value(v: &str) -> bool {
    v.is_empty() || v == "%" || v == "''" || v == "\"\""
}

/// `scheme://user[:pass]@host…` (an anonymous FTP user is no identity).
fn url_userinfo(a: &str) -> bool {
    let Some((scheme, rest)) = a.split_once("://") else { return false };
    if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    match authority.rsplit_once('@') {
        Some((user, _)) => {
            let name = user.split(':').next().unwrap_or("");
            !name.is_empty() && !name.eq_ignore_ascii_case("anonymous") && !name.eq_ignore_ascii_case("ftp")
        }
        None => false,
    }
}

/// Why this lane would log in, in stealth, or `None`. `argv` is the rendered argv (a graftcp
/// wrapper in front is skipped); `port` the trigger's port.
pub fn logon(lane: &Lane, argv: &[String], port: Option<u16>) -> Option<String> {
    if let Some(p) = port {
        if let Some((_, _, why)) = PROBES.iter().find(|(tool, ports, _)| lane.tool == *tool && ports.contains(&p)) {
            return Some(format!("stealth_no_logon: {}", why));
        }
    }
    // the program: the first element, or the lane's binary behind a graftcp wrapper
    let start = if argv.first().map(|a| basename(a)) == Some("graftcp") {
        let bins: Vec<&str> = crate::tools::def_for(&lane.tool).map(|d| d.bins.to_vec()).unwrap_or_else(|| vec![lane.tool.as_str()]);
        argv.iter().position(|a| bins.contains(&basename(a))).unwrap_or(0)
    } else {
        0
    };
    let prog = argv.get(start).map(|a| basename(a)).unwrap_or("");
    let rest = argv.get(start + 1..).unwrap_or(&[]);
    if LOGIN_TOOLS.contains(&prog) || LOGIN_TOOLS.contains(&lane.tool.as_str()) {
        return Some(format!("stealth_no_logon: `{}` is a login tool", prog));
    }
    // a lane that sends nothing to a target logs in nowhere (lookups, loot analysis)
    if !lane.sends_target_traffic() {
        return None;
    }
    if let Some(a) = rest.iter().find(|a| a.trim_start().to_ascii_lowercase().starts_with("authorization:") || a.trim_start().to_ascii_lowercase().starts_with("proxy-authorization:")) {
        return Some(format!("stealth_no_logon: `{}` sends an {} header", prog, a.split(':').next().unwrap_or("Authorization").trim()));
    }
    if let Some(a) = rest.iter().find(|a| url_userinfo(a)) {
        return Some(format!("stealth_no_logon: `{}` names a user in a URL ({})", prog, a.split('@').next_back().unwrap_or("")));
    }
    if let Some(f) = FLAGS.iter().find(|f| f.bins.contains(&prog)) {
        for (i, a) in rest.iter().enumerate() {
            let (flag, inline) = match a.split_once('=') {
                Some((k, v)) if k.starts_with("--") => (k, Some(v)),
                _ => (a.as_str(), None),
            };
            if f.always.contains(&flag) {
                return Some(format!("stealth_no_logon: `{} {}` presents an identity", prog, flag));
            }
            if f.valued.contains(&flag) {
                let v = inline.or_else(|| rest.get(i + 1).map(String::as_str)).unwrap_or("");
                if !empty_value(v) {
                    return Some(format!("stealth_no_logon: `{} {} {}` logs in as a named user", prog, flag, v.split('%').next().unwrap_or("")));
                }
            }
            // short flags glued to their value: -Uuser%pass, -Dcn=…
            for fl in f.valued.iter().chain(f.always.iter()).filter(|fl| fl.len() == 2 && !fl.starts_with("--")) {
                if a.len() > 2 && a.starts_with(fl) && !a.starts_with("--") {
                    let v = &a[2..];
                    if f.always.contains(fl) || !empty_value(v) {
                        return Some(format!("stealth_no_logon: `{} {}` presents an identity", prog, fl));
                    }
                }
            }
        }
        // smbclient -N without -U: the local user's name, an empty password, then anonymous
        if matches!(prog, "smbclient" | "rpcclient" | "smbget") && rest.iter().any(|a| a == "-N" || a == "--no-pass") && !rest.iter().any(|a| a == "-U" || a.starts_with("-U") || a.starts_with("--user")) {
            return Some(format!("stealth_no_logon: `{} -N` first tries the local user's name with an empty password", prog));
        }
    }
    match prog {
        "nmap" => {
            for (i, a) in rest.iter().enumerate() {
                let val = |flag: &str| -> Option<&str> {
                    if a == flag {
                        rest.get(i + 1).map(String::as_str)
                    } else {
                        a.strip_prefix(&format!("{}=", flag))
                    }
                };
                if let Some(scripts) = val("--script") {
                    if let Some(s) = scripts.split(',').find(|s| login_script(s)) {
                        return Some(format!("stealth_no_logon: nmap script `{}` tries a login", s.trim()));
                    }
                }
                if let Some(args) = val("--script-args") {
                    if credential_arg(args) {
                        return Some("stealth_no_logon: nmap script arguments carry credentials".into());
                    }
                }
            }
        }
        "redis-cli" => {
            if rest.iter().any(|a| a.eq_ignore_ascii_case("AUTH")) {
                return Some("stealth_no_logon: `redis-cli AUTH`".into());
            }
        }
        "snmpwalk" | "snmpbulkwalk" | "snmpget" | "snmpgetnext" | "snmptable" => {
            if let Some(i) = rest.iter().position(|a| a == "-c") {
                let c = rest.get(i + 1).map(String::as_str).unwrap_or("");
                if c != "public" {
                    return Some(format!("stealth_no_logon: SNMP community `{}` is a guess (only `public` in stealth)", c));
                }
            }
        }
        _ => {}
    }
    // fail closed: a tool the guard knows nothing about stays out of stealth
    let known = HARMLESS.contains(&prog) || RULED.contains(&prog) || FLAGS.iter().any(|f| f.bins.contains(&prog)) || matches!(prog, "snmpwalk" | "snmpbulkwalk" | "snmpget" | "snmpgetnext" | "snmptable");
    if !known {
        return Some(format!("stealth_no_logon: `{}` has no logon rule (a tool the guard does not know stays out of stealth)", if prog.is_empty() { lane.tool.as_str() } else { prog }));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lane::loader::load_str;
    use crate::lane::model::{Mode, Part, Placeholder, Token};

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn lane(tool: &str) -> Lane {
        let set = load_str(crate::lane::loader::BUILTIN).expect("the default catalogue loads");
        let mut l = set.lanes.iter().find(|l| l.id == "redis-info").unwrap().clone();
        l.tool = tool.into();
        l
    }

    #[test]
    fn anonymous_access_is_not_a_logon() {
        for (tool, argv) in [
            ("netexec", v(&["nxc", "smb", "10.0.0.5", "--port", "445", "-u", "", "-p", "", "--shares", "--no-write-check"])),
            ("netexec", v(&["nxc", "smb", "10.0.0.5", "--port", "445"])),
            ("smbclient", v(&["smbclient", "-U", "%", "-N", "//10.0.0.5/public", "-c", "ls"])),
            ("smbclient", v(&["smbclient", "-U", "", "-N", "-g", "-L", "//10.0.0.5"])),
            ("ldapsearch", v(&["ldapsearch", "-x", "-LLL", "-H", "ldap://10.0.0.5:389", "-b", "dc=x", "(objectClass=*)"])),
            ("ldapsearch", v(&["ldapsearch", "-x", "-H", "ldap://10.0.0.5:389", "-s", "base", "-b", "", "(objectClass=*)"])),
            ("redis-cli", v(&["redis-cli", "-h", "10.0.0.5", "-p", "6379", "--no-auth-warning", "INFO", "server"])),
            ("rsync", v(&["rsync", "--list-only", "rsync://10.0.0.5:873/"])),
            ("snmpwalk", v(&["snmpwalk", "-v2c", "-c", "public", "-t", "3", "-On", "10.0.0.5", "1.3.6.1.2.1.1"])),
            ("nmap", v(&["nmap", "-Pn", "-p", "21", "--script", "ftp-anon,ftp-syst", "10.0.0.5"])),
            ("nmap", v(&["nmap", "-p", "5985", "--script", "http-ntlm-info", "--script-args", "http-ntlm-info.root=/wsman", "10.0.0.5"])),
            ("curl", v(&["curl", "-sS", "--fail", "-k", "-H", "User-Agent: x", "--resolve", "www.x:80:10.0.0.5", "http://www.x:80/robots.txt"])),
            ("curl", v(&["curl", "ftp://anonymous@10.0.0.5/pub/"])),
            ("nerva", v(&["nerva", "-t", "10.0.0.5:22", "--json", "--fast"])),
        ] {
            assert_eq!(logon(&lane(tool), &argv, Some(22)), None, "{:?}", argv);
        }
    }

    #[test]
    fn every_identity_is_a_logon() {
        for (tool, argv, port) in [
            ("nerva", v(&["nerva", "-t", "10.0.0.5:389", "--json", "--fast"]), Some(389)),
            ("nerva", v(&["nerva", "-t", "10.0.0.5:5432", "--json", "--fast"]), Some(5432)),
            ("smbclient", v(&["smbclient", "-N", "//10.0.0.5/public", "-c", "ls"]), None),
            ("smbclient", v(&["smbclient", "-N", "-g", "-L", "//10.0.0.5"]), None),
            ("smbclient", v(&["smbclient", "-U", "guest%", "//10.0.0.5/public"]), None),
            ("smbclient", v(&["smbclient", "-Ualice%pw", "//10.0.0.5/public"]), None),
            ("smbclient", v(&["smbclient", "--user=alice", "//10.0.0.5/public"]), None),
            ("netexec", v(&["nxc", "smb", "10.0.0.5", "-u", "guest", "-p", ""]), None),
            ("netexec", v(&["nxc", "smb", "10.0.0.5", "-u", "admin", "-H", "aad3b435b51404ee"]), None),
            ("ldapsearch", v(&["ldapsearch", "-x", "-D", "cn=admin,dc=x", "-w", "pw", "-b", "dc=x"]), None),
            ("ldapsearch", v(&["ldapsearch", "-Y", "GSSAPI", "-b", "dc=x"]), None),
            ("curl", v(&["curl", "-u", "admin:admin", "http://10.0.0.5/"]), None),
            ("curl", v(&["curl", "http://admin:pw@10.0.0.5/"]), None),
            ("wget", v(&["wget", "--ftp-user=bob", "ftp://10.0.0.5/"]), None),
            ("redis-cli", v(&["redis-cli", "-h", "10.0.0.5", "-a", "secret", "INFO"]), None),
            ("redis-cli", v(&["redis-cli", "-h", "10.0.0.5", "AUTH", "x"]), None),
            ("rsync", v(&["rsync", "--list-only", "rsync://backup@10.0.0.5:873/"]), None),
            ("snmpwalk", v(&["snmpwalk", "-v2c", "-c", "private", "10.0.0.5"]), None),
            ("snmpwalk", v(&["snmpwalk", "-v3", "-u", "admin", "10.0.0.5"]), None),
            ("nmap", v(&["nmap", "-p", "22", "--script", "ssh-auth-methods,ssh-hostkey", "10.0.0.5"]), None),
            ("nmap", v(&["nmap", "-p", "3306", "--script=mysql-empty-password", "10.0.0.5"]), None),
            ("nmap", v(&["nmap", "-p", "21", "--script", "ftp-brute", "10.0.0.5"]), None),
            ("nmap", v(&["nmap", "-p", "445", "--script", "smb-enum-shares", "--script-args", "smbusername=bob,smbpassword=x", "10.0.0.5"]), None),
            ("hydra", v(&["hydra", "-l", "root", "-P", "x", "ssh://10.0.0.5"]), None),
        ] {
            let why = logon(&lane(tool), &argv, port);
            assert!(why.as_deref().is_some_and(|w| w.starts_with("stealth_no_logon: ")), "{:?} → {:?}", argv, why);
        }
    }

    #[test]
    fn unknown_tools_fail_closed_and_wpscan_has_a_rule() {
        for (tool, argv) in [
            ("enum4linux-ng", v(&["enum4linux-ng", "-A", "10.0.0.5"])),
            ("nuclei", v(&["nuclei", "-u", "http://10.0.0.5", "-t", "x.yaml"])),
            ("kerbrute-ng", v(&["kerbrute-ng", "userenum", "-d", "x", "users.txt"])),
        ] {
            let why = logon(&lane(tool), &argv, None);
            assert!(why.as_deref().is_some_and(|w| w.starts_with("stealth_no_logon: ") && w.contains("has no logon rule")), "{:?} → {:?}", argv, why);
        }
        // a lane that sends no target traffic is not the guard's business
        let mut offline = lane("exiftool");
        offline.target = crate::lane::model::TargetKind::None;
        assert_eq!(logon(&offline, &v(&["exiftool", "-j", "x"]), None), None);
        // wpscan as stealth runs it, and with a password list
        let quiet = v(&["wpscan", "--url", "http://10.0.0.5", "--stealthy", "--no-update", "--throttle", "1000", "--random-user-agent", "-f", "json", "-o", "out"]);
        assert_eq!(logon(&lane("wpscan"), &quiet, Some(80)), None);
        for extra in [&["--passwords", "rockyou.txt"][..], &["-P", "x"], &["--usernames", "admin"], &["--password-attack", "xmlrpc"], &["--http-auth", "a:b"]] {
            let mut a = quiet.clone();
            a.extend(extra.iter().map(|s| s.to_string()));
            assert!(logon(&lane("wpscan"), &a, Some(80)).is_some(), "{:?}", extra);
        }
        // an Authorization header, whatever the tool
        let h = v(&["httpx", "-u", "http://10.0.0.5", "-H", "Authorization: Basic YWRtaW46YWRtaW4="]);
        assert!(logon(&lane("httpx"), &h, None).is_some_and(|w| w.contains("Authorization")));
        let ua = v(&["httpx", "-u", "http://10.0.0.5", "-H", "User-Agent: x"]);
        assert_eq!(logon(&lane("httpx"), &ua, None), None);
    }

    #[test]
    fn a_graftcp_wrapper_is_looked_through() {
        let argv = v(&["graftcp", "--select_proxy_mode", "only_socks5", "--socks5", "127.0.0.1:9050", "smbclient", "-N", "//10.0.0.5/x"]);
        assert!(logon(&lane("smbclient"), &argv, None).is_some());
        let argv = v(&["/usr/bin/graftcp", "--select_proxy_mode", "only_socks5", "--socks5", "127.0.0.1:9050", "/usr/bin/ssh-audit", "-j", "10.0.0.5"]);
        assert_eq!(logon(&lane("ssh-audit"), &argv, Some(22)), None);
    }

    /// Every stealth lane of the catalogue, rendered with plain stand-in values: the guard refuses
    /// exactly the ones that present an identity, and keeps every anonymous read.
    #[test]
    fn the_stealth_catalogue_against_the_guard() {
        let set = load_str(crate::lane::loader::BUILTIN).expect("the default catalogue loads");
        let mut refused = Vec::new();
        for l in set.lanes.iter().filter(|l| l.modes.stealth) {
            let mut argv = Vec::new();
            for t in l.cmd_for(Mode::Stealth) {
                match t {
                    Token::Lit(s) => argv.push(s.clone()),
                    Token::Parts(parts) => argv.push(
                        parts
                            .iter()
                            .map(|p| match p {
                                Part::Lit(s) => s.clone(),
                                Part::Ph(Placeholder::BaseDn) => "dc=forge,dc=lab".into(),
                                Part::Ph(_) => "x".into(),
                            })
                            .collect::<String>(),
                    ),
                    Token::Multi(m) => match crate::lane::loader::multi_name(*m) {
                        // a share found through a null session, as stealth finds them
                        "{share_auth}" => argv.push("-N".into()),
                        "{share_auth_nxc}" => argv.extend(["-u".to_string(), String::new(), "-p".into(), String::new()]),
                        "{ports}" => argv.extend(["-p".to_string(), "22".into()]),
                        _ => {}
                    },
                }
            }
            for port in [None, Some(389)] {
                if let Some(why) = logon(l, &argv, port) {
                    refused.push(format!("{}@{:?}: {}", l.id, port, why));
                }
            }
        }
        refused.sort();
        // every stealth lane's tool is known: refused only on purpose, never for want of a rule
        assert!(!refused.iter().any(|r| r.contains("has no logon rule")), "{:#?}", refused);
        let ids: Vec<&str> = refused.iter().map(|r| r.split('@').next().unwrap()).collect();
        assert_eq!(ids, ["smb-list-fallback", "smb-list-fallback", "smb-share-ls", "smb-share-ls", "ssh-nse", "ssh-nse", "svc-id-dns", "svc-id"], "{:#?}", refused);
        assert!(refused.iter().any(|r| r.starts_with("svc-id@Some(389)")));
    }
}
