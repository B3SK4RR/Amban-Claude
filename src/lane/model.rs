//! The lane model. A lane is data: TOML in `lanes/default.toml` and `~/.config/beskar/lanes.d/*.toml`,
//! validated by `lane::loader` into these types.
use crate::fact::model::{FactKind, Proto};
use crate::sched::LaneState;
use regex::Regex;
use serde_json::Value;
use std::time::Duration;

/// The hunt profile. Stored as snake_case TEXT in `lane_runs.mode` and `runs.mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::EnumString, strum::IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum Mode {
    Loud,
    Stealth,
}

/// `modes = ["loud", "stealth"]`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Modes {
    pub loud: bool,
    pub stealth: bool,
}

impl Modes {
    pub fn has(&self, mode: Mode) -> bool {
        match mode {
            Mode::Loud => self.loud,
            Mode::Stealth => self.stealth,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Lane {
    pub id: String,
    pub why: String,
    pub tags: Vec<String>,
    pub when: FactPat,
    pub requires: Vec<Binding>,
    pub absent: Vec<FactPat>,
    pub fallback_for: Option<Fallback>,
    pub for_each_attr: Option<String>,
    pub dedup_on: DedupOn,
    pub key_attrs: Vec<String>,
    pub max_refires: u8,
    pub batch: Option<Batch>,
    pub modes: Modes,
    pub risk: Risk,
    pub scope: ScopeReq,
    pub evidence: bool,
    pub target: TargetKind,
    pub egress: Egress,
    pub needs_network: bool,
    pub needs_root: bool,
    pub needs_name_resolution: bool,
    pub post_access: bool,
    pub internal: bool,
    pub class: ConcurrencyClass,
    pub proto: Proto,
    pub pane: bool,
    /// loud: run once per page or per port, however many names lead there
    pub once: Option<Once>,
    pub tool: String,
    pub cmd: Vec<Token>,
    pub cmd_stealth: Option<Vec<Token>>,
    pub ok_exit: Vec<i32>,
    pub timeout: Duration,
    pub artifact: Artifact,
    pub parser: String,
    pub emits: Vec<FactKind>,
    pub success_when: Option<ClassPred>,
}

impl Lane {
    /// The token array for `mode`: `cmd_stealth` in stealth when the lane has one, else `cmd`.
    pub fn cmd_for(&self, mode: Mode) -> &[Token] {
        match (mode, &self.cmd_stealth) {
            (Mode::Stealth, Some(c)) => c,
            _ => &self.cmd,
        }
    }

    /// Whether the lane connects to the target at all (`target ≠ none`). Only these lanes consult
    /// a proxy style (shape request #7).
    pub fn sends_target_traffic(&self) -> bool {
        self.target != TargetKind::None
    }

    /// A `web_root` lane restricted to IP roots by a top-level `{ attr = "hostname", absent = true }`
    /// clause. Any other lane can see a name-based root.
    pub fn ip_roots_only(&self) -> bool {
        self.when.fact == FactKind::WebRoot && self.when.attrs.iter().any(|c| matches!(c, AttrClause::Absent(a) if a == "hostname"))
    }

    /// Every single-value placeholder in `cmd` and `cmd_stealth`.
    pub fn placeholders(&self) -> impl Iterator<Item = &Placeholder> {
        self.cmd.iter().chain(self.cmd_stealth.iter().flatten()).flat_map(|t| match t {
            Token::Parts(parts) => parts
                .iter()
                .filter_map(|p| match p {
                    Part::Ph(ph) => Some(ph),
                    Part::Lit(_) => None,
                })
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        })
    }

    /// Every multi-token placeholder in `cmd` and `cmd_stealth`.
    pub fn multis(&self) -> impl Iterator<Item = MultiPh> + '_ {
        self.cmd.iter().chain(self.cmd_stealth.iter().flatten()).filter_map(|t| match t {
            Token::Multi(m) => Some(*m),
            _ => None,
        })
    }

    /// nuclei choosing its own templates, intrusive ones included. The default-login lanes name
    /// each template they run, so they are not part of the question.
    pub fn nuclei_scan(&self) -> bool {
        self.tool == "nuclei" && !self.multis().any(|m| m == MultiPh::DefaultLogins)
    }
}

#[derive(Clone, Debug)]
pub struct FactPat {
    pub fact: FactKind,
    pub attrs: Vec<AttrClause>,
    /// limit the search to the trigger's subject
    pub same_subject: bool,
    /// limit the search to facts sharing the trigger's identity key fields (`ip|port|proto`)
    pub same_identity: bool,
}

#[derive(Clone, Debug)]
pub struct Binding {
    pub pat: FactPat,
    pub bind: String,
    pub for_each: bool,
    pub max_bindings: u16,
}

/// `when_attrs` operators. `Exists` treats `""`, `[]` and `{}` as absent.
#[derive(Clone, Debug)]
pub enum AttrClause {
    Eq(String, Value),
    Ne(String, Value),
    In(String, Vec<Value>),
    NotIn(String, Vec<Value>),
    Exists(String),
    Absent(String),
    Matches(String, Regex),
    PortIn(Vec<u16>),
    Any(Vec<AttrClause>),
}

/// `fallback_for = { lane = "tcp-sweep-loud", on = ["failed", "tool_unavailable"] }`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fallback {
    pub lane: String,
    pub on: Vec<LaneState>,
}

/// trigger (default) | subject | host
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DedupOn {
    #[default]
    Trigger,
    Subject,
    Host,
}

/// `batch = { max = 256, window_ms = 1500, group_by = "host" }`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Batch {
    pub max: u32,
    pub window_ms: u64,
    pub group_by: BatchGroup,
}

/// `group_by`: none | host | lane_dir (the loot lanes batch per lane loot dir)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BatchGroup {
    #[default]
    None,
    Host,
    LaneDir,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, strum::EnumString, strum::IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum Risk {
    #[default]
    Safe,
    Noisy,
    Intrusive,
}

/// in_scope | approved_third_party
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ScopeReq {
    #[default]
    InScope,
    ApprovedThirdParty,
}

/// What a lane connects to, for the endpoint check.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TargetKind {
    Host,
    WebRoot,
    Name,
    Dns,
    /// `"bound:<bind>"`: the IP of the bound fact with this bind name
    Bound(String),
    None,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Egress {
    #[default]
    None,
    VulnMeta,
    TargetOsint,
    Llm,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ConcurrencyClass {
    #[default]
    Probe,
    Nmap,
    Scanner,
    Fetch,
    Osint,
    /// a port sweep: many packets, so only a few at a time over all hosts
    Sweep,
    /// a wordlist against a web server, one at a time per host. Measured: 90,000 requests take 3 s with none
    /// lost, two scans at once 20 to 32 s each with hundreds lost, and a lost request is a folder missed.
    Flood,
}

/// What a web lane is about when many names lead to the same place (`once`, loud only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Once {
    /// names on one port that show the same page are one site
    Page,
    /// the same, with the bare IP apart from the names: a crawler stays on the host it starts from, so a
    /// crawl of the IP stops at the first link to the name
    HostPage,
    /// [`Once::Page`], and http on 80 counts with https on 443 (the long directory scan)
    Site,
    /// the port itself, whatever the name (TLS protocols and ciphers)
    Port,
}

/// stdout | file:{out} | dir:{loot_dir}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Artifact {
    #[default]
    Stdout,
    File,
    Dir,
}

/// `success_when = { emitted = ["share"], attr = "access", in = ["read", "read_write"] }`:
/// satisfied when a fact of one of `emitted` kinds matching every clause was emitted.
#[derive(Clone, Debug)]
pub struct ClassPred {
    pub emitted: Vec<FactKind>,
    pub attrs: Vec<AttrClause>,
}

/// One argv element of a template: a literal, a string with single-value placeholders
/// (`"//{host}/{share}"`), or exactly one multi-token placeholder (`"{rate}"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Token {
    Lit(String),
    Parts(Vec<Part>),
    Multi(MultiPh),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    Lit(String),
    Ph(Placeholder),
}

/// Single-value placeholders. Each is re-validated at render time.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Placeholder {
    Host,
    /// IPv6 in brackets for URL and `host:port` contexts
    HostUrl,
    /// `udp:{ip}:{port}` or `udp6:[{ip}]:{port}`
    SnmpTarget,
    Port,
    Proto,
    Scheme,
    Hostname,
    Domain,
    BaseUrl,
    Share,
    Community,
    Cpe23,
    /// an LDAP base DN from the trigger's or a bound `domain_info`; a whole argv element
    BaseDn,
    /// the trigger's (or a bound) `Url.url`, an http(s) URL to fetch; a whole argv
    /// element, pinned through `{url_pin}`
    Url,
    /// the Redis key of a `redis://` url fact; a whole argv element
    RedisKey,
    /// `{req.<bind>.<attr>}`
    Req { bind: String, attr: String },
    Out,
    LootDir,
    List,
    /// `{wl:NAME}`
    Wl(String),
}

/// Multi-token placeholders: whole element only, expanded from trusted tables or validated lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MultiPh {
    Rate,
    Timing,
    Jitter,
    ScanType,
    Ua,
    Proxy,
    Ports,
    ShareAuth,
    ShareAuthNxc,
    QueryTerms,
    Resolvers,
    /// `["-6"]` when the subject IP is IPv6, else nothing (nmap refuses IPv6 targets
    /// without `-6`)
    IpFamily,
    /// curl's pin for `{url}`: `["--resolve", "<host>:<port>:<ip>"]` for a name URL, with
    /// the IP of the URL's web root; nothing for an IP URL
    UrlPin,
    /// curl's pin for `{base_url}`: `["--resolve", "<host>:<port>:<ip>"]` for a name web
    /// root, with that root's own IP; nothing for an IP root. A lane that carries it may use
    /// `{base_url}` without `needs_name_resolution`: curl never asks DNS for the name
    RootPin,
    /// the read-only command for a typed `redis://` key: `GETRANGE k 0 65535`,
    /// `HGETALL k`, `LRANGE k 0 99`, `SMEMBERS k` or `ZRANGE k 0 99`
    RedisRead,
    /// `["-id", "<ids>"]`, the explicit nuclei default-login template allowlist for the
    /// product the trigger names (`tech.name`, or `service.canon` for network services); the
    /// instance is skipped `no_default_login_templates` for any other product
    /// (`render::DEFAULT_LOGINS`)
    DefaultLogins,
    /// `["-eid", "<id>", "-t", <file>]` for each of `render::SAFE_TEMPLATES`: nuclei's template out,
    /// beskar's harmless one in
    SafeTemplates,
}

/// The validated lane set the supervisor holds (`Arc<LaneSet>`).
#[derive(Clone, Debug, Default)]
pub struct LaneSet {
    pub lanes: Vec<Lane>,
}

impl LaneSet {
    pub fn get(&self, id: &str) -> Option<&Lane> {
        self.lanes.iter().find(|l| l.id == id)
    }
    pub fn len(&self) -> usize {
        self.lanes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.lanes.is_empty()
    }
}
