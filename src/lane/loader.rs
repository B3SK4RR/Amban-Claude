//! Lane loader: built-ins from `lanes/default.toml`, overrides from `~/.config/beskar/lanes.d/*.toml`
//! merged by id, validated at startup, failing fast with the lane id. Rules that matter: `cmd[0]` is the
//! tool's own binary (no lane can run a shell), `needs_root` only for raw-socket tools, and web lanes
//! are pinned to the root's IP or set `needs_name_resolution`.
use super::internal;
use super::model::*;
use super::render;
use crate::fact::model::{fields, FactKind, Proto};
use crate::fact::validate;
use crate::sched::LaneState;
use crate::tools;
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashSet;
use std::fmt;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

/// The built-in lane set.
pub const BUILTIN: &str = include_str!("../../lanes/default.toml");

/// Evidence probes: evidence lanes that touch the candidate itself (`target = host`). The supervisor
/// always parks them on a per-item `Endpoint` approval unless `--evidence-probes` is set (see
/// [`super::trigger::parks_on_endpoint`]). There is exactly one.
pub const EVIDENCE_PROBES: &[&str] = &["tls-evidence"];

/// Is `lane_id` an evidence probe?
pub fn is_evidence_probe(lane_id: &str) -> bool {
    EVIDENCE_PROBES.contains(&lane_id)
}

/// `timeout` when a lane sets none, in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 300;
/// The longest `timeout` a lane may set (the wall-clock budget is separate).
pub const MAX_TIMEOUT_SECS: u64 = 24 * 3600;
/// `max_bindings` when a binding sets none.
pub const DEFAULT_MAX_BINDINGS: u16 = 16;
/// `max_refires` when a lane sets none.
pub const DEFAULT_MAX_REFIRES: u8 = 3;
/// `batch.max` / `batch.window_ms` defaults.
pub const DEFAULT_BATCH_MAX: u32 = 256;
pub const DEFAULT_BATCH_WINDOW_MS: u64 = 1500;

/// Header flags a pinned lane may put before `"Host: {hostname}"`.
const HEADER_FLAGS: &[&str] = &["-H", "--header"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    NotImplemented,
    /// A lane failed validation; `lane` is its id.
    Invalid { lane: String, reason: String },
    /// A file could not be read or parsed as TOML.
    File { path: String, reason: String },
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::NotImplemented => f.write_str("not implemented yet"),
            LoadError::Invalid { lane, reason } => write!(f, "lane `{}`: {}", lane, reason),
            LoadError::File { path, reason } => write!(f, "{}: {}", path, reason),
        }
    }
}

impl std::error::Error for LoadError {}

/// The operator override directory, `~/.config/beskar/lanes.d`.
pub fn default_lanes_d() -> std::path::PathBuf {
    crate::store::config_dir().join("lanes.d")
}

/// Load `BUILTIN` plus every `*.toml` in `lanes_d` (file-name order) and validate. A lane whose id already
/// exists replaces it whole, any other is appended. A missing `lanes_d` means no overrides.
pub fn load(lanes_d: &Path) -> Result<LaneSet, LoadError> {
    load_with(BUILTIN, lanes_d)
}

/// [`load`] with a given built-in document (tests use a non-empty stand-in for `BUILTIN`).
fn load_with(builtin: &str, lanes_d: &Path) -> Result<LaneSet, LoadError> {
    let mut lanes = parse_doc(builtin, "lanes/default.toml")?;
    if lanes_d.is_dir() {
        let rd = std::fs::read_dir(lanes_d).map_err(|e| LoadError::File { path: lanes_d.display().to_string(), reason: e.to_string() })?;
        let mut files: Vec<_> = rd.flatten().map(|e| e.path()).filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "toml")).collect();
        files.sort();
        for f in files {
            let name = f.display().to_string();
            let txt = std::fs::read_to_string(&f).map_err(|e| LoadError::File { path: name.clone(), reason: e.to_string() })?;
            for lane in parse_doc(&txt, &name)? {
                match lanes.iter_mut().find(|l| l.id == lane.id) {
                    Some(slot) => *slot = lane,
                    None => lanes.push(lane),
                }
            }
        }
    }
    validate_set(&lanes)?;
    Ok(LaneSet { lanes })
}

/// Parse and validate one TOML document on its own (tests, `beskar lanes --check`).
pub fn load_str(src: &str) -> Result<LaneSet, LoadError> {
    let lanes = parse_doc(src, "<lanes>")?;
    validate_set(&lanes)?;
    Ok(LaneSet { lanes })
}

// Documents

/// One document: `[[lane]]` tables only. Duplicate ids inside one document are an error.
fn parse_doc(src: &str, origin: &str) -> Result<Vec<Lane>, LoadError> {
    let file = |reason: String| LoadError::File { path: origin.to_string(), reason };
    let table: toml::Table = toml::from_str(src).map_err(|e| file(e.to_string()))?;
    if let Some(k) = table.keys().find(|k| k.as_str() != "lane") {
        return Err(file(format!("unknown top-level key `{}` (only [[lane]] tables)", k)));
    }
    let raw = match table.get("lane") {
        None => return Ok(Vec::new()),
        Some(toml::Value::Array(a)) => a,
        Some(_) => return Err(file("`lane` must be an array of tables ([[lane]])".into())),
    };
    let mut seen = HashSet::new();
    let mut lanes = Vec::with_capacity(raw.len());
    for (i, v) in raw.iter().enumerate() {
        let id = v.get("id").and_then(|x| x.as_str()).map(str::to_string).unwrap_or_else(|| format!("#{} in {}", i + 1, origin));
        let invalid = |reason: String| LoadError::Invalid { lane: id.clone(), reason: if origin == "lanes/default.toml" { reason } else { format!("{} (in {})", reason, origin) } };
        let rl = RawLane::deserialize(v.clone()).map_err(|e| invalid(e.to_string()))?;
        let lane = build(rl).map_err(&invalid)?;
        if !seen.insert(lane.id.clone()) {
            return Err(invalid("duplicate lane id in one file".into()));
        }
        lanes.push(lane);
    }
    Ok(lanes)
}

/// Rules that span lanes: `fallback_for` targets exist.
fn validate_set(lanes: &[Lane]) -> Result<(), LoadError> {
    for l in lanes {
        if let Some(fb) = &l.fallback_for {
            if fb.lane == l.id {
                return Err(LoadError::Invalid { lane: l.id.clone(), reason: "fallback_for names the lane itself".into() });
            }
            if !lanes.iter().any(|o| o.id == fb.lane) {
                return Err(LoadError::Invalid { lane: l.id.clone(), reason: format!("fallback_for names an unknown lane `{}`", fb.lane) });
            }
        }
    }
    Ok(())
}

// Raw TOML shapes (unknown keys are errors, so a typo never silently changes a lane)

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLane {
    id: String,
    #[serde(default)]
    why: String,
    #[serde(default)]
    tags: Vec<String>,
    when: RawPat,
    #[serde(default)]
    requires: Vec<RawBinding>,
    #[serde(default)]
    absent: Vec<RawPat>,
    #[serde(default)]
    fallback_for: Option<RawFallback>,
    #[serde(default)]
    for_each_attr: Option<String>,
    #[serde(default)]
    dedup_on: Option<String>,
    #[serde(default)]
    key_attrs: Vec<String>,
    #[serde(default)]
    max_refires: Option<u8>,
    #[serde(default)]
    batch: Option<RawBatch>,
    #[serde(default)]
    modes: Vec<String>,
    #[serde(default)]
    risk: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    evidence: bool,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    egress: Option<String>,
    #[serde(default)]
    needs_network: bool,
    #[serde(default)]
    needs_root: bool,
    #[serde(default)]
    internal: bool,
    #[serde(default)]
    needs_name_resolution: bool,
    #[serde(default)]
    post_access: bool,
    #[serde(default)]
    class: Option<String>,
    #[serde(default)]
    proto: Option<String>,
    #[serde(default)]
    pane: bool,
    #[serde(default)]
    once: Option<String>,
    #[serde(default)]
    tool: String,
    #[serde(default)]
    cmd: Vec<String>,
    #[serde(default)]
    cmd_stealth: Option<Vec<String>>,
    #[serde(default)]
    ok_exit: Option<Vec<i32>>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    artifact: Option<String>,
    #[serde(default)]
    parser: String,
    #[serde(default)]
    emits: Vec<String>,
    #[serde(default)]
    success_when: Option<toml::Table>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPat {
    fact: String,
    #[serde(default)]
    attrs: Vec<toml::Table>,
    #[serde(default)]
    same_subject: bool,
    #[serde(default)]
    same_identity: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBinding {
    fact: String,
    #[serde(default)]
    attrs: Vec<toml::Table>,
    #[serde(default)]
    same_subject: bool,
    #[serde(default)]
    same_identity: bool,
    bind: String,
    #[serde(default)]
    for_each: bool,
    #[serde(default)]
    max_bindings: Option<u16>,
}

/// `fallback_for = { }` (the schema's default) means "none".
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFallback {
    #[serde(default)]
    lane: Option<String>,
    #[serde(default)]
    on: Vec<String>,
}

/// `batch = { }` means "not batched".
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBatch {
    #[serde(default)]
    max: Option<u32>,
    #[serde(default)]
    window_ms: Option<u64>,
    #[serde(default)]
    group_by: Option<String>,
}

// Building and validating one lane

fn build(r: RawLane) -> Result<Lane, String> {
    if r.id.is_empty() || r.id.len() > 64 || !r.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        return Err("id must be 1–64 chars of [a-z0-9_-]".into());
    }
    if r.why.trim().is_empty() {
        return Err("`why` is required (it is shown with every gate and in the report)".into());
    }
    let when = pat(&r.when).map_err(|e| format!("when: {}", e))?;
    let mut requires = Vec::with_capacity(r.requires.len());
    for b in &r.requires {
        let p = pat(&RawPat { fact: b.fact.clone(), attrs: b.attrs.clone(), same_subject: b.same_subject, same_identity: b.same_identity }).map_err(|e| format!("requires `{}`: {}", b.bind, e))?;
        if b.bind.is_empty() || !b.bind.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_') {
            return Err(format!("requires: bind name {:?} must be [a-z0-9_]+", b.bind));
        }
        if requires.iter().any(|x: &Binding| x.bind == b.bind) {
            return Err(format!("requires: duplicate bind name `{}`", b.bind));
        }
        let max_bindings = b.max_bindings.unwrap_or(DEFAULT_MAX_BINDINGS);
        if max_bindings == 0 {
            return Err(format!("requires `{}`: max_bindings must be ≥ 1", b.bind));
        }
        requires.push(Binding { pat: p, bind: b.bind.clone(), for_each: b.for_each, max_bindings });
    }
    let absent = r.absent.iter().map(pat).collect::<Result<Vec<_>, _>>().map_err(|e| format!("absent: {}", e))?;

    let fallback_for = match &r.fallback_for {
        None => None,
        Some(f) if f.lane.is_none() && f.on.is_empty() => None,
        Some(f) => {
            let lane = f.lane.clone().filter(|l| !l.is_empty()).ok_or("fallback_for needs `lane`")?;
            if f.on.is_empty() {
                return Err("fallback_for needs at least one state in `on`".into());
            }
            let on = f.on.iter().map(|s| LaneState::from_str(s).map_err(|_| format!("fallback_for: unknown lane state `{}`", s))).collect::<Result<Vec<_>, _>>()?;
            Some(Fallback { lane, on })
        }
    };

    let for_each_attr = r.for_each_attr.clone().filter(|a| !a.is_empty());
    if let Some(a) = &for_each_attr {
        check_attr(when.fact, a).map_err(|e| format!("for_each_attr: {}", e))?;
    }
    let dedup_on = match r.dedup_on.as_deref().unwrap_or("trigger") {
        "trigger" => DedupOn::Trigger,
        "subject" => DedupOn::Subject,
        "host" => DedupOn::Host,
        o => return Err(format!("dedup_on must be trigger | subject | host, not `{}`", o)),
    };
    if dedup_on == DedupOn::Host && !fields(when.fact).contains(&"ip") {
        return Err(format!("dedup_on = \"host\" needs a trigger with an ip (a {} fact has none)", kind_name(when.fact)));
    }
    for a in &r.key_attrs {
        check_attr(when.fact, a).map_err(|e| format!("key_attrs: {}", e))?;
    }
    let batch = match &r.batch {
        None => None,
        Some(b) if b.max.is_none() && b.window_ms.is_none() && b.group_by.is_none() => None,
        Some(b) => {
            let group_by = match b.group_by.as_deref().unwrap_or("none") {
                "none" => BatchGroup::None,
                "host" => BatchGroup::Host,
                "lane_dir" => BatchGroup::LaneDir,
                o => return Err(format!("batch.group_by must be none | host | lane_dir, not `{}`", o)),
            };
            let max = b.max.unwrap_or(DEFAULT_BATCH_MAX);
            let window_ms = b.window_ms.unwrap_or(DEFAULT_BATCH_WINDOW_MS);
            if max == 0 || max > 100_000 {
                return Err("batch.max must be 1–100000".into());
            }
            if window_ms > 600_000 {
                return Err("batch.window_ms must be ≤ 600000".into());
            }
            if group_by == BatchGroup::LaneDir && when.fact != FactKind::Loot {
                return Err("batch.group_by = \"lane_dir\" only batches loot".into());
            }
            Some(Batch { max, window_ms, group_by })
        }
    };

    let mut modes = Modes::default();
    for m in &r.modes {
        match Mode::from_str(m) {
            Ok(Mode::Loud) => modes.loud = true,
            Ok(Mode::Stealth) => modes.stealth = true,
            Err(_) => return Err(format!("modes: unknown mode `{}` (loud | stealth)", m)),
        }
    }
    if !modes.loud && !modes.stealth {
        return Err("modes must list loud and/or stealth".into());
    }
    let risk = match &r.risk {
        None => Risk::Safe,
        Some(s) => Risk::from_str(s).map_err(|_| format!("risk must be safe | noisy | intrusive, not `{}`", s))?,
    };
    let scope = match r.scope.as_deref().unwrap_or("in_scope") {
        "in_scope" => ScopeReq::InScope,
        "approved_third_party" => ScopeReq::ApprovedThirdParty,
        o => return Err(format!("scope must be in_scope | approved_third_party, not `{}`", o)),
    };
    let target = match r.target.as_deref().unwrap_or("host") {
        "host" => TargetKind::Host,
        "web_root" => TargetKind::WebRoot,
        "name" => TargetKind::Name,
        "dns" => TargetKind::Dns,
        "none" => TargetKind::None,
        o => match o.strip_prefix("bound:") {
            Some(b) if requires.iter().any(|x| x.bind == b) => TargetKind::Bound(b.to_string()),
            Some(b) => return Err(format!("target = \"bound:{}\" names no binding in `requires`", b)),
            None => return Err(format!("target must be host | web_root | name | dns | none | \"bound:<bind>\", not `{}`", o)),
        },
    };
    let egress = match r.egress.as_deref().unwrap_or("none") {
        "none" => Egress::None,
        "vuln_meta" => Egress::VulnMeta,
        "target_osint" => Egress::TargetOsint,
        "llm" => Egress::Llm,
        o => return Err(format!("egress must be none | vuln_meta | target_osint | llm, not `{}`", o)),
    };
    let class = match r.class.as_deref().unwrap_or("probe") {
        "probe" => ConcurrencyClass::Probe,
        "nmap" => ConcurrencyClass::Nmap,
        "scanner" => ConcurrencyClass::Scanner,
        "fetch" => ConcurrencyClass::Fetch,
        "osint" => ConcurrencyClass::Osint,
        "sweep" => ConcurrencyClass::Sweep,
        "flood" => ConcurrencyClass::Flood,
        o => return Err(format!("class must be probe | nmap | scanner | fetch | osint | sweep | flood, not `{}`", o)),
    };
    let once = match r.once.as_deref() {
        None => None,
        Some("page") => Some(Once::Page),
        Some("host_page") => Some(Once::HostPage),
        Some("site") => Some(Once::Site),
        Some("port") => Some(Once::Port),
        Some(o) => return Err(format!("once must be page | host_page | site | port, not `{}`", o)),
    };
    let proto = match &r.proto {
        None => Proto::Tcp,
        Some(p) => Proto::from_str(p).map_err(|_| format!("proto must be tcp | udp, not `{}`", p))?,
    };
    let artifact = match r.artifact.as_deref().unwrap_or("stdout") {
        "stdout" => Artifact::Stdout,
        "file" | "file:{out}" => Artifact::File,
        "dir" | "dir:{loot_dir}" => Artifact::Dir,
        o => return Err(format!("artifact must be stdout | file:{{out}} | dir:{{loot_dir}}, not `{}`", o)),
    };
    let ok_exit = r.ok_exit.clone().unwrap_or_else(|| vec![0]);
    if ok_exit.is_empty() {
        return Err("ok_exit must list at least one exit code".into());
    }
    let timeout_secs = r.timeout.unwrap_or(DEFAULT_TIMEOUT_SECS);
    if timeout_secs == 0 || timeout_secs > MAX_TIMEOUT_SECS {
        return Err(format!("timeout must be 1–{} seconds", MAX_TIMEOUT_SECS));
    }
    let emits = r.emits.iter().map(|k| kind(k)).collect::<Result<Vec<_>, _>>().map_err(|e| format!("emits: {}", e))?;
    let success_when = match &r.success_when {
        None => None,
        Some(t) if t.is_empty() => None,
        Some(t) => Some(success(t).map_err(|e| format!("success_when: {}", e))?),
    };
    let cmd = r.cmd.iter().map(|s| token(s)).collect::<Result<Vec<_>, _>>().map_err(|e| format!("cmd: {}", e))?;
    let cmd_stealth = match &r.cmd_stealth {
        None => None,
        Some(c) => Some(c.iter().map(|s| token(s)).collect::<Result<Vec<_>, _>>().map_err(|e| format!("cmd_stealth: {}", e))?),
    };

    let lane = Lane {
        id: r.id.clone(),
        why: r.why.clone(),
        tags: r.tags.clone(),
        when,
        requires,
        absent,
        fallback_for,
        for_each_attr,
        dedup_on,
        key_attrs: r.key_attrs.clone(),
        max_refires: r.max_refires.unwrap_or(DEFAULT_MAX_REFIRES),
        batch,
        modes,
        risk,
        scope,
        evidence: r.evidence,
        target,
        egress,
        needs_network: r.needs_network,
        needs_root: r.needs_root,
        needs_name_resolution: r.needs_name_resolution,
        post_access: r.post_access,
        internal: r.internal,
        class,
        proto,
        pane: r.pane,
        once,
        tool: r.tool.clone(),
        cmd,
        cmd_stealth,
        ok_exit,
        timeout: Duration::from_secs(timeout_secs),
        artifact,
        parser: r.parser.clone(),
        emits,
        success_when,
    };
    validate_lane(&lane)?;
    Ok(lane)
}

/// The rules that need the whole lane.
pub fn validate_lane(l: &Lane) -> Result<(), String> {
    if l.once.is_some() && (l.when.fact != FactKind::WebRoot || l.batch.is_some()) {
        return Err("once needs a web_root trigger and no batch".into());
    }
    // stealth form only for stealth lanes
    if l.cmd_stealth.is_some() && !l.modes.stealth {
        return Err("cmd_stealth is set but modes does not include stealth".into());
    }

    // internal lanes: validated against the registry, no process, no tool/parser checks
    if l.internal {
        if !internal::is_internal(&l.id) {
            return Err(format!("internal = true, but `{}` is not in the internal-lane registry (lane/internal.rs)", l.id));
        }
        if !l.cmd.is_empty() || l.cmd_stealth.is_some() {
            return Err("internal lanes run no process: cmd and cmd_stealth must be empty".into());
        }
        if l.needs_root {
            return Err("internal lanes run no process: needs_root makes no sense".into());
        }
    } else {
        if internal::is_internal(&l.id) {
            return Err(format!("`{}` is an internal lane (lane/internal.rs): set internal = true", l.id));
        }
        let def = tools::def_for(&l.tool).ok_or_else(|| format!("tool `{}` is not in the catalog", l.tool))?;
        if !crate::parse::registry().contains_key(l.parser.as_str()) {
            return Err(format!("parser `{}` is not registered", l.parser));
        }
        for (name, toks) in std::iter::once(("cmd", Some(&l.cmd))).chain(std::iter::once(("cmd_stealth", l.cmd_stealth.as_ref()))) {
            let Some(toks) = toks else { continue };
            match toks.first() {
                None => return Err(format!("{} is empty", name)),
                Some(Token::Lit(bin)) if bin == def.name || def.bins.contains(&bin.as_str()) => {}
                Some(t) => {
                    return Err(format!("{}[0] must be the binary of tool `{}` ({}), not {}", name, def.name, def.bins.join(" | "), describe(t)));
                }
            }
            check_tokens(l, toks).map_err(|e| format!("{}: {}", name, e))?;
        }
        // root only for raw-socket tools
        if l.needs_root && !def.raw_socket {
            return Err(format!("needs_root = true, but tool `{}` is not a raw-socket tool (only nmap and naabu are)", def.name));
        }
        // tool-specific placeholders
        if l.multis().any(|m| m == MultiPh::UrlPin) && def.name != "curl" {
            return Err(format!("{{url_pin}} renders curl's --resolve; tool `{}` is not curl", def.name));
        }
        if l.multis().any(|m| m == MultiPh::RootPin) && def.name != "curl" {
            return Err(format!("{{root_pin}} renders curl's --resolve; tool `{}` is not curl", def.name));
        }
        let redis_ph = l.multis().any(|m| m == MultiPh::RedisRead) || l.placeholders().any(|p| *p == Placeholder::RedisKey);
        if redis_ph && def.name != "redis-cli" {
            return Err(format!("{{redis_key}} and {{redis_read}} are redis-cli arguments; tool `{}` is not redis-cli", def.name));
        }
        if def.name == "redis-cli" {
            for (name, toks) in std::iter::once(("cmd", Some(&l.cmd))).chain(std::iter::once(("cmd_stealth", l.cmd_stealth.as_ref()))) {
                if let Some(toks) = toks {
                    check_redis_cli(toks).map_err(|e| format!("{}: {}", name, e))?;
                }
            }
        }
        check_default_creds(l, def.name)?;
        check_tech_cpe(l)?;
    }

    // evidence lanes
    if l.evidence {
        let ok_target = matches!(l.target, TargetKind::None | TargetKind::Dns) || (l.target == TargetKind::Host && is_evidence_probe(&l.id));
        if !ok_target {
            return Err(format!(
                "evidence = true needs target = none | dns, or target = host for an evidence probe ({}); this lane has target = {}",
                EVIDENCE_PROBES.join(", "),
                target_name(&l.target)
            ));
        }
        if l.class != ConcurrencyClass::Osint {
            return Err("evidence lanes run in the osint class (they obey --no-osint/--offline)".into());
        }
    }

    // pin or skip
    if l.target == TargetKind::WebRoot && !l.ip_roots_only() && !l.needs_name_resolution {
        for (name, toks) in std::iter::once(("cmd", Some(&l.cmd))).chain(std::iter::once(("cmd_stealth", l.cmd_stealth.as_ref()))) {
            let Some(toks) = toks else { continue };
            pinned_shape(toks).map_err(|e| {
                format!(
                    "pin-or-skip: a web_root lane that can match a name-based root must be pinned or set needs_name_resolution = true \
                     (or restrict it to IP roots with {{ attr = \"hostname\", absent = true }}); {}: {}",
                    name, e
                )
            })?;
        }
    }

    // a DNS lane asks only the resolvers `{resolvers}` lists (in-scope ones, or the operator's resolver for
    // public names under target_osint), never a default it picks itself
    if l.target == TargetKind::Dns && !l.internal {
        for (name, toks) in std::iter::once(("cmd", Some(&l.cmd))).chain(std::iter::once(("cmd_stealth", l.cmd_stealth.as_ref()))) {
            if toks.is_some_and(|t| !t.contains(&Token::Multi(MultiPh::Resolvers))) {
                return Err(format!("{}: a target = \"dns\" lane must pass {{resolvers}}", name));
            }
        }
    }

    // batched lanes carry their members in {list} or {ports}; a loot batch per lane dir may instead scan
    // {loot_dir} whole (trufflehog cannot take a list of literal paths)
    if let (Some(b), false) = (l.batch, l.internal) {
        for (name, toks) in std::iter::once(("cmd", Some(&l.cmd))).chain(std::iter::once(("cmd_stealth", l.cmd_stealth.as_ref()))) {
            let Some(toks) = toks else { continue };
            let whole_dir = b.group_by == BatchGroup::LaneDir && toks.iter().any(|t| matches!(t, Token::Parts(p) if p.as_slice() == [Part::Ph(Placeholder::LootDir)]));
            if !render::lists_members(toks) && !whole_dir {
                return Err(format!(
                    "{}: a batched lane must pass its members through {{list}} or {{ports}}, or (group_by = \"lane_dir\") scan {{loot_dir}} whole as one element",
                    name
                ));
            }
        }
    }
    Ok(())
}

/// nuclei flags that pick templates by themselves; a default-cred lane picks them only through
/// `{default_logins}`.
const NUCLEI_TEMPLATE_PICKERS: &[&str] = &[
    "-t", "-templates", "-tags", "-itags", "-include-tags", "-tl", "-w", "-workflows", "-u-t", "-tc", "-template-condition", "-id", "-template-id", "-pt", "-type", "-nt", "-new-templates", "-ntv",
];

/// Default credentials: default-cred checks are allowed, brute force is not; at most `render::CRED_CAP`
/// pairs per service per hunt, none in stealth. A `{default_logins}` lane is loud-only, picks no nuclei
/// templates any other way, runs `-c 1`, `-rl` at most 5 and `-ni`, and triggers only on names with an
/// allowlist entry.
fn check_default_creds(l: &Lane, tool: &str) -> Result<(), String> {
    let uses = l.multis().any(|m| m == MultiPh::DefaultLogins);
    let listed = render::CRED_LANES.iter().any(|(id, _)| *id == l.id);
    if (uses || listed) && l.modes.stealth {
        return Err("default credentials are loud-only: stealth tries none".into());
    }
    if tool == "nuclei" {
        for (name, toks) in std::iter::once(("cmd", Some(&l.cmd))).chain(std::iter::once(("cmd_stealth", l.cmd_stealth.as_ref()))) {
            let Some(toks) = toks else { continue };
            let lits: Vec<&str> = toks.iter().filter_map(|t| if let Token::Lit(s) = t { Some(s.as_str()) } else { None }).collect();
            let has_dl = toks.contains(&Token::Multi(MultiPh::DefaultLogins));
            if !has_dl && l.tags.iter().any(|t| t == "default-creds") {
                return Err(format!("{}: a default-creds nuclei lane picks its templates through {{default_logins}} only", name));
            }
            if has_dl {
                if let Some(p) = lits.iter().find(|s| NUCLEI_TEMPLATE_PICKERS.contains(s)) {
                    return Err(format!("{}: a {{default_logins}} lane picks templates only through it, not with `{}`", name, p));
                }
                let after = |flag: &str| lits.iter().position(|s| *s == flag).and_then(|i| lits.get(i + 1)).copied();
                if after("-c") != Some("1") {
                    return Err(format!("{}: a default-cred nuclei lane runs one template at a time (`-c 1`)", name));
                }
                if !after("-rl").and_then(|v| v.parse::<u32>().ok()).is_some_and(|r| (1..=5).contains(&r)) {
                    return Err(format!("{}: a default-cred nuclei lane needs a low rate limit (`-rl` 1..5)", name));
                }
                if !lits.contains(&"-ni") {
                    return Err(format!("{}: a default-cred nuclei lane runs without interactsh (`-ni`)", name));
                }
            }
        }
    }
    if uses {
        let (kind, attr) = match l.when.fact {
            FactKind::Tech => (FactKind::Tech, "name"),
            FactKind::Service => (FactKind::Service, "canon"),
            other => return Err(format!("{{default_logins}} needs a tech or service trigger, not {}", <&str>::from(other))),
        };
        let names: Vec<String> = l
            .when
            .attrs
            .iter()
            .find_map(|c| match c {
                AttrClause::In(a, vs) if a == attr => Some(vs.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()),
                AttrClause::Eq(a, v) if a == attr => v.as_str().map(|s| vec![s.to_string()]),
                _ => None,
            })
            .ok_or_else(|| format!("a {{default_logins}} lane names its products in the trigger (`{{ attr = \"{}\", in = [..] }}`)", attr))?;
        if names.is_empty() {
            return Err(format!("a {{default_logins}} lane names at least one product in `{}`", attr));
        }
        for n in &names {
            if render::default_logins_for(kind, n).is_none() {
                return Err(format!("`{}` has no default-login allowlist entry (render::DEFAULT_LOGINS_*): the lane could render without a tech-matched template list", n));
            }
        }
    }
    Ok(())
}

/// A tech-triggered `{cpe23}` lane names its products in the trigger (`name in [..]` or `eq`), and every
/// one has a CPE vendor:product in `render::TECH_CPE`, so it can never render a CPE for a product nobody
/// mapped; the version must be present (`version exists`).
fn check_tech_cpe(l: &Lane) -> Result<(), String> {
    if l.when.fact != FactKind::Tech || !l.placeholders().any(|p| *p == Placeholder::Cpe23) {
        return Ok(());
    }
    let names: Vec<String> = l
        .when
        .attrs
        .iter()
        .find_map(|c| match c {
            AttrClause::In(a, vs) if a == "name" => Some(vs.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()),
            AttrClause::Eq(a, v) if a == "name" => v.as_str().map(|s| vec![s.to_string()]),
            _ => None,
        })
        .ok_or("a tech {cpe23} lane names its products in the trigger (`{ attr = \"name\", in = [..] }`)")?;
    if names.is_empty() {
        return Err("a tech {cpe23} lane names at least one product".into());
    }
    if let Some(n) = names.iter().find(|n| render::tech_cpe(n).is_none()) {
        return Err(format!("`{}` has no CPE vendor:product in render::TECH_CPE", n));
    }
    if !l.when.attrs.iter().any(|c| matches!(c, AttrClause::Exists(a) if a == "version")) {
        return Err("a tech {cpe23} lane needs `{ attr = \"version\", exists = true }`: a CPE without a version is no lookup".into());
    }
    Ok(())
}

/// Placeholder rules for one token array.
fn check_tokens(l: &Lane, toks: &[Token]) -> Result<(), String> {
    for (i, t) in toks.iter().enumerate() {
        match t {
            Token::Lit(s) => {
                if s.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
                    return Err(format!("element {} holds a NUL or newline", i));
                }
            }
            Token::Multi(m) => match m {
                MultiPh::ShareAuth | MultiPh::ShareAuthNxc if !has_kind(l, FactKind::Share) => {
                    return Err(format!("{} needs a share trigger or binding", multi_name(*m)));
                }
                MultiPh::QueryTerms if !has_kind(l, FactKind::Service) && !has_kind(l, FactKind::Tech) => return Err("{query_terms} needs a service or tech trigger or binding".into()),
                MultiPh::IpFamily if !has_ip(l) => return Err("{ip_family} needs a trigger or binding that carries an ip".into()),
                MultiPh::UrlPin | MultiPh::RedisRead if !has_kind(l, FactKind::Url) => {
                    return Err(format!("{} needs a url trigger or binding", multi_name(*m)));
                }
                MultiPh::UrlPin if !toks.iter().any(is_url_el) => return Err("{url_pin} pins {url}: it goes only next to {url}".into()),
                MultiPh::RootPin if !has_kind(l, FactKind::WebRoot) => return Err("{root_pin} needs a web_root trigger or binding".into()),
                MultiPh::RootPin if !toks.iter().any(is_base_url_el) => return Err("{root_pin} pins {base_url}: it goes only next to {base_url}".into()),
                MultiPh::DefaultLogins if !matches!(l.when.fact, FactKind::Tech | FactKind::Service) => {
                    return Err("{default_logins} needs a tech (web) or service (network) trigger: the product picks the templates".into());
                }
                _ => {}
            },
            Token::Parts(parts) => {
                for (j, p) in parts.iter().enumerate() {
                    let Part::Ph(ph) = p else {
                        if let Part::Lit(s) = p {
                            if s.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
                                return Err(format!("element {} holds a NUL or newline", i));
                            }
                        }
                        continue;
                    };
                    let prev = j.checked_sub(1).and_then(|k| match &parts[k] {
                        Part::Lit(s) => Some(s.as_str()),
                        _ => None,
                    });
                    let next = parts.get(j + 1).and_then(|p| match p {
                        Part::Lit(s) => Some(s.as_str()),
                        _ => None,
                    });
                    match ph {
                        Placeholder::Req { bind, attr } => {
                            let b = l.requires.iter().find(|b| &b.bind == bind).ok_or_else(|| format!("{{req.{}.{}}} names no binding `{}` in requires", bind, attr, bind))?;
                            if validate::for_attr(b.pat.fact, attr).is_none() {
                                return Err(format!("{{req.{}.{}}}: `{}` of a {} fact has no registered validator", bind, attr, attr, kind_name(b.pat.fact)));
                            }
                        }
                        Placeholder::Host if next.is_some_and(|n| n.starts_with(':')) || prev.is_some_and(|p| p.ends_with("://") || p.ends_with('[')) => {
                            return Err("{host} inside a URL or before :port must be {host_url} (IPv6 needs brackets, r3)".into());
                        }
                        Placeholder::BaseUrl if !l.needs_name_resolution && !l.ip_roots_only() && !toks.contains(&Token::Multi(MultiPh::RootPin)) => {
                            return Err("{base_url} lets the tool resolve a name: it needs needs_name_resolution = true, or {root_pin} (curl), unless the lane is restricted to IP roots".into());
                        }
                        Placeholder::Hostname | Placeholder::Domain if prev.is_some_and(|p| p.ends_with("://")) && !l.needs_name_resolution => {
                            return Err("a name in a URL's host position lets the tool resolve it: pin the lane (IP URL + Host header) or set needs_name_resolution = true".into());
                        }
                        Placeholder::Share if !has_kind(l, FactKind::Share) => return Err("{share} needs a share trigger".into()),
                        Placeholder::Community if !has_kind(l, FactKind::Cred) => return Err("{community} needs a cred trigger".into()),
                        Placeholder::Cpe23 if !matches!(l.when.fact, FactKind::Service | FactKind::Tech) => return Err("{cpe23} needs a service or tech trigger".into()),
                        Placeholder::BaseDn if !has_kind(l, FactKind::DomainInfo) => return Err("{base_dn} needs a domain_info trigger or binding".into()),
                        Placeholder::BaseDn if parts.len() != 1 => return Err("{base_dn} must be a whole argv element (e.g. after -b)".into()),
                        Placeholder::Url | Placeholder::RedisKey if !has_kind(l, FactKind::Url) => {
                            return Err(format!("{} needs a url trigger or binding", if *ph == Placeholder::Url { "{url}" } else { "{redis_key}" }));
                        }
                        Placeholder::Url if parts.len() != 1 => return Err("{url} must be a whole argv element".into()),
                        Placeholder::RedisKey if parts.len() != 1 => return Err("{redis_key} must be a whole argv element (after a read command)".into()),
                        _ => {}
                    }
                }
            }
        }
    }
    // for fetches, a name URL is always pinned to its web root's IP
    if toks.iter().any(is_url_el) && !toks.contains(&Token::Multi(MultiPh::UrlPin)) {
        return Err("pin-or-skip: {url} can name a host the tool would resolve; add {url_pin} (curl --resolve to the web root's IP)".into());
    }
    Ok(())
}

/// `{url}` as an element.
fn is_url_el(t: &Token) -> bool {
    matches!(t, Token::Parts(p) if p.contains(&Part::Ph(Placeholder::Url)))
}

/// An element that starts with `{base_url}` (`{base_url}/path`).
fn is_base_url_el(t: &Token) -> bool {
    matches!(t, Token::Parts(p) if p.first() == Some(&Part::Ph(Placeholder::BaseUrl)))
}

/// The trigger or a binding carries an IP field (`{ip_family}`).
fn has_ip(l: &Lane) -> bool {
    std::iter::once(l.when.fact).chain(l.requires.iter().map(|b| b.pat.fact)).any(|k| fields(k).contains(&"ip") || k == FactKind::Url)
}

/// redis-cli commands a lane may run: reads only. `{redis_read}` expands to one of them.
pub const REDIS_READ_COMMANDS: &[&str] = &["INFO", "SCAN", "TYPE", "GET", "GETRANGE", "HGETALL", "LRANGE", "SMEMBERS", "ZRANGE"];

/// redis-cli options a lane may never pass: replication and RDB dumps (`--rdb` makes the server write a
/// snapshot), scripts, stdin input, credentials, endless monitors, and the whole-keyspace walkers.
const REDIS_CLI_FORBIDDEN: &[&str] = &[
    "--rdb",
    "--functions-rdb",
    "--replica",
    "--slave",
    "--pipe",
    "--pipe-timeout",
    "--eval",
    "--ldb",
    "--ldb-sync-mode",
    "-x",
    "-a",
    "--pass",
    "--user",
    "--askpass",
    "-u",
    "--cluster",
    "--stat",
    "--latency",
    "--latency-history",
    "--latency-dist",
    "--intrinsic-latency",
    "--lru-test",
    "--bigkeys",
    "--memkeys",
    "--memkeys-samples",
    "--keystats",
    "--keystats-samples",
    "--hotkeys",
    "--scan",
    "-r",
    "-i",
    "--quoted-input",
];

/// redis-cli options that take a value.
const REDIS_CLI_VALUE_OPTS: &[&str] = &["-h", "-p", "-n", "-t", "-s", "-d", "-D", "--sni", "--cacert", "--cacertdir", "--cert", "--key", "--tls-ciphers", "--tls-ciphersuites", "--count", "--pattern", "--quoted-pattern"];

/// A redis-cli lane runs exactly one read-only command: options first (none from
/// [`REDIS_CLI_FORBIDDEN`]), then a literal from [`REDIS_READ_COMMANDS`] or `{redis_read}` (last).
/// `{redis_key}` stands only as the first argument of a key command; `SCAN` and `INFO` take literals only.
fn check_redis_cli(toks: &[Token]) -> Result<(), String> {
    let mut i = 1;
    while i < toks.len() {
        match &toks[i] {
            Token::Lit(s) if s.starts_with('-') => {
                if REDIS_CLI_FORBIDDEN.contains(&s.as_str()) {
                    return Err(format!("redis-cli {} is not read-only recon", s));
                }
                i += if REDIS_CLI_VALUE_OPTS.contains(&s.as_str()) { 2 } else { 1 };
            }
            Token::Multi(MultiPh::RedisRead) => {
                if i + 1 != toks.len() {
                    return Err("{redis_read} is the whole command: nothing may follow it".into());
                }
                return Ok(());
            }
            Token::Lit(cmd) => {
                let c = cmd.to_ascii_uppercase();
                if !REDIS_READ_COMMANDS.contains(&c.as_str()) {
                    return Err(format!("redis-cli command `{}` is not one of the read-only commands {}", cmd, REDIS_READ_COMMANDS.join(", ")));
                }
                let args = &toks[i + 1..];
                let key_cmd = !matches!(c.as_str(), "INFO" | "SCAN");
                for (j, a) in args.iter().enumerate() {
                    match a {
                        Token::Lit(_) => {}
                        Token::Parts(p) if key_cmd && j == 0 && p.as_slice() == [Part::Ph(Placeholder::RedisKey)] => {}
                        _ => return Err(format!("redis-cli {}: argument {} must be a literal{}", c, j + 1, if key_cmd && j == 0 { " or {redis_key}" } else { "" })),
                    }
                }
                if key_cmd && !matches!(args.first(), Some(Token::Parts(_))) {
                    return Err(format!("redis-cli {} reads one key: its first argument is {{redis_key}}", c));
                }
                return Ok(());
            }
            Token::Parts(_) if i >= 2 && matches!(&toks[i - 1], Token::Lit(f) if REDIS_CLI_VALUE_OPTS.contains(&f.as_str())) => i += 1,
            t => return Err(format!("redis-cli: expected an option or a read-only command, got {}", describe(t))),
        }
    }
    Err("redis-cli lanes name a read-only command".into())
}

/// The pinned form, checked by shape: no `{base_url}`; the URL built from `{scheme}://{host_url}:{port}`;
/// one element exactly `Host: {hostname}` right after a header flag; `-sni {hostname}`; and `{hostname}`
/// nowhere else. nmap's own form: the target is a bare `{host}`, and `{hostname}` appears once, as
/// `http.host={hostname}` right after `--script-args`.
fn pinned_shape(toks: &[Token]) -> Result<(), String> {
    // curl pins `{base_url}` itself through `{root_pin}` (`--resolve` to the root's IP)
    if toks.contains(&Token::Multi(MultiPh::RootPin)) && toks.iter().any(is_base_url_el) {
        return Ok(());
    }
    if matches!(toks.first(), Some(Token::Lit(t)) if t == "nmap") {
        let named: Vec<usize> = toks.iter().enumerate().filter(|(_, t)| matches!(t, Token::Parts(p) if p.contains(&Part::Ph(Placeholder::Hostname)) || p.contains(&Part::Ph(Placeholder::BaseUrl)))).map(|(i, _)| i).collect();
        let by_ip = matches!(toks.last(), Some(Token::Parts(p)) if matches!(p.as_slice(), [Part::Ph(Placeholder::Host)]));
        let header = |i: usize| matches!(&toks[i - 1], Token::Lit(f) if f == "--script-args") && matches!(&toks[i], Token::Parts(p) if matches!(p.as_slice(), [Part::Lit(h), Part::Ph(Placeholder::Hostname)] if h == "http.host="));
        return match named.as_slice() {
            [i] if by_ip && header(*i) => Ok(()),
            _ => Err("nmap is pinned as `--script-args http.host={hostname}` with {host} as its last element".into()),
        };
    }
    let mut host_header = false;
    let mut sni = false;
    let mut ip_url = false;
    for (i, t) in toks.iter().enumerate() {
        let Token::Parts(parts) = t else { continue };
        let prev = i.checked_sub(1).map(|k| &toks[k]);
        if parts.contains(&Part::Ph(Placeholder::BaseUrl)) {
            return Err("it uses {base_url}".into());
        }
        let host_el = matches!(parts.as_slice(), [Part::Lit(h), Part::Ph(Placeholder::Hostname)] if h == "Host: ");
        let bare_name = matches!(parts.as_slice(), [Part::Ph(Placeholder::Hostname)]);
        if host_el {
            if !matches!(prev, Some(Token::Lit(f)) if HEADER_FLAGS.contains(&f.as_str())) {
                return Err("\"Host: {hostname}\" must follow a header flag (-H)".into());
            }
            host_header = true;
            continue;
        }
        if bare_name && matches!(prev, Some(Token::Lit(f)) if f == "-sni") {
            sni = true;
            continue;
        }
        if parts.contains(&Part::Ph(Placeholder::Hostname)) {
            return Err(format!("{{hostname}} may appear only as \"Host: {{hostname}}\" and after -sni (element {})", i));
        }
        if let [Part::Ph(Placeholder::Scheme), Part::Lit(sep), Part::Ph(Placeholder::HostUrl), Part::Lit(colon), Part::Ph(Placeholder::Port), ..] = parts.as_slice() {
            if sep == "://" && colon == ":" {
                ip_url = true;
            }
        }
    }
    match (ip_url, host_header, sni) {
        (true, true, true) => Ok(()),
        (false, _, _) => Err("no IP URL {scheme}://{host_url}:{port}".into()),
        (_, false, _) => Err("no -H \"Host: {hostname}\" element".into()),
        (_, _, false) => Err("no -sni {hostname} (HTTPS name roots need SNI)".into()),
    }
}

fn has_kind(l: &Lane, k: FactKind) -> bool {
    l.when.fact == k || l.requires.iter().any(|b| b.pat.fact == k)
}

fn describe(t: &Token) -> String {
    match t {
        Token::Lit(s) => format!("`{}`", s),
        Token::Multi(m) => multi_name(*m).to_string(),
        Token::Parts(_) => "a placeholder element".into(),
    }
}

fn target_name(t: &TargetKind) -> String {
    match t {
        TargetKind::Host => "host".into(),
        TargetKind::WebRoot => "web_root".into(),
        TargetKind::Name => "name".into(),
        TargetKind::Dns => "dns".into(),
        TargetKind::Bound(b) => format!("bound:{}", b),
        TargetKind::None => "none".into(),
    }
}

fn kind_name(k: FactKind) -> &'static str {
    k.into()
}

fn kind(s: &str) -> Result<FactKind, String> {
    FactKind::from_str(s).map_err(|_| format!("unknown fact kind `{}`", s))
}

/// An attribute path (`name` or `scripts.smb2-time`) whose first segment is a field of `k`.
fn check_attr(k: FactKind, attr: &str) -> Result<(), String> {
    let head = attr.split('.').next().unwrap_or_default();
    if attr.is_empty() || !fields(k).contains(&head) {
        return Err(format!("`{}` is not an attribute of a {} fact (fields: {})", attr, kind_name(k), fields(k).join(", ")));
    }
    Ok(())
}

fn pat(r: &RawPat) -> Result<FactPat, String> {
    let fact = kind(&r.fact)?;
    let attrs = r.attrs.iter().map(|t| clause(t, fact)).collect::<Result<Vec<_>, _>>()?;
    Ok(FactPat { fact, attrs, same_subject: r.same_subject, same_identity: r.same_identity })
}

fn to_json(v: &toml::Value) -> Result<Value, String> {
    serde_json::to_value(v).map_err(|e| e.to_string())
}

/// One `when_attrs` clause: `{ attr = "x", <op> = v }`, `{ port_in = [..] }` or `{ any = [..] }`.
pub(crate) fn clause(t: &toml::Table, k: FactKind) -> Result<AttrClause, String> {
    const OPS: &[&str] = &["eq", "ne", "in", "not_in", "exists", "absent", "matches", "port_in", "any"];
    if let Some(bad) = t.keys().find(|key| key.as_str() != "attr" && !OPS.contains(&key.as_str())) {
        return Err(format!("unknown clause key `{}` (ops: {})", bad, OPS.join(", ")));
    }
    let ops: Vec<&str> = OPS.iter().copied().filter(|o| t.contains_key(*o)).collect();
    let op = match ops.as_slice() {
        [one] => *one,
        [] => return Err("a clause needs one operator".into()),
        _ => return Err(format!("a clause takes exactly one operator, got {}", ops.join(", "))),
    };
    let attr = t.get("attr").map(|a| a.as_str().map(str::to_string).ok_or("`attr` must be a string")).transpose()?;
    let v = &t[op];
    match op {
        "port_in" | "any" => {
            if attr.is_some() {
                return Err(format!("`{}` takes no `attr`", op));
            }
        }
        _ => {
            let a = attr.as_deref().ok_or_else(|| format!("`{}` needs `attr`", op))?;
            check_attr(k, a)?;
        }
    }
    let attr = attr.unwrap_or_default();
    let list = |v: &toml::Value| -> Result<Vec<Value>, String> {
        match v {
            toml::Value::Array(a) => a.iter().map(to_json).collect(),
            _ => Err(format!("`{}` takes an array", op)),
        }
    };
    let flag = |v: &toml::Value| v.as_bool().ok_or_else(|| format!("`{}` takes true or false", op));
    Ok(match op {
        "eq" => AttrClause::Eq(attr, to_json(v)?),
        "ne" => AttrClause::Ne(attr, to_json(v)?),
        "in" => AttrClause::In(attr, list(v)?),
        "not_in" => AttrClause::NotIn(attr, list(v)?),
        "exists" => {
            if flag(v)? {
                AttrClause::Exists(attr)
            } else {
                AttrClause::Absent(attr)
            }
        }
        "absent" => {
            if flag(v)? {
                AttrClause::Absent(attr)
            } else {
                AttrClause::Exists(attr)
            }
        }
        "matches" => {
            let re = v.as_str().ok_or("`matches` takes a regex string")?;
            AttrClause::Matches(attr, Regex::new(re).map_err(|e| format!("bad regex {:?}: {}", re, e))?)
        }
        "port_in" => {
            if !fields(k).contains(&"port") {
                return Err(format!("port_in on a {} fact, which has no port", kind_name(k)));
            }
            let toml::Value::Array(a) = v else { return Err("`port_in` takes an array of ports".into()) };
            let ports = a
                .iter()
                .map(|p| p.as_integer().filter(|n| (1..=65535).contains(n)).map(|n| n as u16).ok_or_else(|| format!("port_in: {} is not a port 1–65535", p)))
                .collect::<Result<Vec<_>, _>>()?;
            AttrClause::PortIn(ports)
        }
        "any" => {
            let toml::Value::Array(a) = v else { return Err("`any` takes an array of clauses".into()) };
            if a.is_empty() {
                return Err("`any` needs at least one clause".into());
            }
            let inner = a.iter().map(|c| c.as_table().ok_or_else(|| "`any` items must be clause tables".to_string()).and_then(|t| clause(t, k))).collect::<Result<Vec<_>, _>>()?;
            AttrClause::Any(inner)
        }
        _ => unreachable!("op list"),
    })
}

/// `success_when = { emitted = ["share"], attr = "access", in = [..] }`, or with `attrs = [..]`.
fn success(t: &toml::Table) -> Result<ClassPred, String> {
    let emitted = match t.get("emitted") {
        Some(toml::Value::Array(a)) => a.iter().map(|k| k.as_str().ok_or_else(|| "emitted items are kind names".to_string()).and_then(kind)).collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err("`emitted` takes an array of kinds".into()),
        None => return Err("`emitted` is required".into()),
    };
    if emitted.is_empty() {
        return Err("`emitted` needs at least one kind".into());
    }
    let mut attrs = Vec::new();
    let check_all = |c: &toml::Table| -> Result<AttrClause, String> {
        // a clause must hold for at least one emitted kind's fields
        let errs: Vec<String> = emitted.iter().filter_map(|k| clause(c, *k).err()).collect();
        if errs.len() == emitted.len() {
            return Err(errs.join("; "));
        }
        emitted.iter().find_map(|k| clause(c, *k).ok()).ok_or_else(|| errs.join("; "))
    };
    if let Some(v) = t.get("attrs") {
        let toml::Value::Array(a) = v else { return Err("`attrs` takes an array of clauses".into()) };
        for c in a {
            attrs.push(check_all(c.as_table().ok_or("`attrs` items must be clause tables")?)?);
        }
    }
    let mut inline = t.clone();
    inline.remove("emitted");
    inline.remove("attrs");
    if !inline.is_empty() {
        attrs.push(check_all(&inline)?);
    }
    Ok(ClassPred { emitted, attrs })
}

// Tokens

/// The name a multi-token placeholder is written with.
pub fn multi_name(m: MultiPh) -> &'static str {
    match m {
        MultiPh::Rate => "{rate}",
        MultiPh::Timing => "{timing}",
        MultiPh::Jitter => "{jitter}",
        MultiPh::ScanType => "{scan_type}",
        MultiPh::Ua => "{ua}",
        MultiPh::Proxy => "{proxy}",
        MultiPh::Ports => "{ports}",
        MultiPh::ShareAuth => "{share_auth}",
        MultiPh::ShareAuthNxc => "{share_auth_nxc}",
        MultiPh::QueryTerms => "{query_terms}",
        MultiPh::Resolvers => "{resolvers}",
        MultiPh::IpFamily => "{ip_family}",
        MultiPh::UrlPin => "{url_pin}",
        MultiPh::RootPin => "{root_pin}",
        MultiPh::RedisRead => "{redis_read}",
        MultiPh::DefaultLogins => "{default_logins}",
        MultiPh::SafeTemplates => "{safe_templates}",
    }
}

fn multi(name: &str) -> Option<MultiPh> {
    Some(match name {
        "rate" => MultiPh::Rate,
        "timing" => MultiPh::Timing,
        "jitter" => MultiPh::Jitter,
        "scan_type" => MultiPh::ScanType,
        "ua" => MultiPh::Ua,
        "proxy" => MultiPh::Proxy,
        "ports" => MultiPh::Ports,
        "share_auth" => MultiPh::ShareAuth,
        "share_auth_nxc" => MultiPh::ShareAuthNxc,
        "query_terms" => MultiPh::QueryTerms,
        "resolvers" => MultiPh::Resolvers,
        "ip_family" => MultiPh::IpFamily,
        "url_pin" => MultiPh::UrlPin,
        "root_pin" => MultiPh::RootPin,
        "redis_read" => MultiPh::RedisRead,
        "default_logins" => MultiPh::DefaultLogins,
        "safe_templates" => MultiPh::SafeTemplates,
        _ => return None,
    })
}

fn single(name: &str) -> Result<Placeholder, String> {
    Ok(match name {
        "host" => Placeholder::Host,
        "host_url" => Placeholder::HostUrl,
        "snmp_target" => Placeholder::SnmpTarget,
        "port" => Placeholder::Port,
        "proto" => Placeholder::Proto,
        "scheme" => Placeholder::Scheme,
        "hostname" => Placeholder::Hostname,
        "domain" => Placeholder::Domain,
        "base_url" => Placeholder::BaseUrl,
        "share" => Placeholder::Share,
        "community" => Placeholder::Community,
        "cpe23" => Placeholder::Cpe23,
        "base_dn" => Placeholder::BaseDn,
        "url" => Placeholder::Url,
        "redis_key" => Placeholder::RedisKey,
        "out" => Placeholder::Out,
        "loot_dir" => Placeholder::LootDir,
        "list" => Placeholder::List,
        _ => {
            if let Some(wl) = name.strip_prefix("wl:") {
                if render::wordlist_candidates(wl).is_none() {
                    return Err(format!("unknown wordlist {{wl:{}}} (known: {})", wl, render::WORDLISTS.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")));
                }
                return Ok(Placeholder::Wl(wl.to_string()));
            }
            if let Some(rest) = name.strip_prefix("req.") {
                let mut it = rest.splitn(2, '.');
                let (bind, attr) = (it.next().unwrap_or_default(), it.next().unwrap_or_default());
                if bind.is_empty() || attr.is_empty() {
                    return Err(format!("{{{}}} must be {{req.<bind>.<attr>}}", name));
                }
                return Ok(Placeholder::Req { bind: bind.to_string(), attr: attr.to_string() });
            }
            if multi(name).is_some() {
                return Err(format!("multi-token placeholder {{{}}} must stand alone in its element", name));
            }
            return Err(format!("unknown placeholder {{{}}}", name));
        }
    })
}

/// One argv element of a template. `{{` and `}}` are literal braces.
pub(crate) fn token(s: &str) -> Result<Token, String> {
    if let Some(inner) = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
        if !inner.contains(['{', '}']) {
            if let Some(m) = multi(inner) {
                return Ok(Token::Multi(m));
            }
        }
    }
    let mut parts: Vec<Part> = Vec::new();
    let mut lit = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '{' if it.peek() == Some(&'{') => {
                it.next();
                lit.push('{');
            }
            '}' if it.peek() == Some(&'}') => {
                it.next();
                lit.push('}');
            }
            '{' => {
                let mut name = String::new();
                loop {
                    match it.next() {
                        Some('}') => break,
                        Some('{') | None => return Err(format!("unclosed placeholder in {:?}", s)),
                        Some(ch) => name.push(ch),
                    }
                }
                let ph = single(&name).map_err(|e| format!("{} in {:?}", e, s))?;
                if !lit.is_empty() {
                    parts.push(Part::Lit(std::mem::take(&mut lit)));
                }
                parts.push(Part::Ph(ph));
            }
            '}' => return Err(format!("stray `}}` in {:?} (write `}}}}` for a literal brace)", s)),
            ch => lit.push(ch),
        }
    }
    if parts.is_empty() {
        return Ok(Token::Lit(lit));
    }
    if !lit.is_empty() {
        parts.push(Part::Lit(lit));
    }
    Ok(Token::Parts(parts))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal valid lane; tests patch one field at a time.
    fn lane(extra: &str) -> String {
        format!(
            r#"
[[lane]]
id = "t"
why = "test lane"
when = {{ fact = "service", attrs = [{{ attr = "canon", eq = "smb" }}] }}
modes = ["loud", "stealth"]
tool = "nmap"
parser = "nmap_xml"
emits = ["service"]
{}
"#,
            extra
        )
    }

    fn ok(src: &str) -> LaneSet {
        load_str(src).unwrap_or_else(|e| panic!("should load: {}\n{}", e, src))
    }

    fn err(src: &str) -> String {
        match load_str(src) {
            Ok(_) => panic!("should be rejected:\n{}", src),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn builtin_and_minimal_lane_load() {
        // the built-in lane file must load
        assert!(load_str(BUILTIN).is_ok(), "{:?}", load_str(BUILTIN).err());
        let set = ok(&lane(r#"cmd = ["nmap", "-Pn", "-n", "-p", "{port}", "{timing}", "-oX", "{out}", "{host}"]"#));
        let l = set.get("t").unwrap();
        assert_eq!(l.cmd.len(), 9);
        assert_eq!(l.cmd[4], Token::Parts(vec![Part::Ph(Placeholder::Port)]));
        assert_eq!(l.cmd[5], Token::Multi(MultiPh::Timing));
        assert_eq!(l.timeout, Duration::from_secs(DEFAULT_TIMEOUT_SECS));
        assert_eq!(l.target, TargetKind::Host);
        assert_eq!(l.ok_exit, vec![0]);
        assert_eq!(l.max_refires, DEFAULT_MAX_REFIRES);
        assert!(l.fallback_for.is_none() && l.batch.is_none());
    }

    #[test]
    fn bad_kind_parser_tool_regex_placeholder_are_rejected() {
        let base = r#"cmd = ["nmap", "{host}"]"#;
        // kind
        let e = err(&lane(base).replace(r#"fact = "service""#, r#"fact = "servise""#));
        assert!(e.contains("lane `t`") && e.contains("unknown fact kind `servise`"), "{}", e);
        assert!(err(&lane(base).replace(r#"emits = ["service"]"#, r#"emits = ["finding"]"#)).contains("unknown fact kind `finding`"));
        // parser
        assert!(err(&lane(base).replace("nmap_xml", "nmap_html")).contains("parser `nmap_html` is not registered"));
        // tool
        assert!(err(&lane(base).replace(r#"tool = "nmap""#, r#"tool = "hydra""#)).contains("tool `hydra` is not in the catalog"));
        // cmd[0] is the tool's own binary: no shell, no other program
        assert!(err(&lane(r#"cmd = ["sh", "-c", "nmap {host}"]"#)).contains("cmd[0] must be the binary of tool `nmap`"));
        assert!(err(&lane(r#"cmd = ["{host}"]"#)).contains("cmd[0] must be"));
        // regex
        let e = err(&lane(base).replace(r#"{ attr = "canon", eq = "smb" }"#, r#"{ attr = "product", matches = "(unclosed" }"#));
        assert!(e.contains("bad regex"), "{}", e);
        // placeholders
        assert!(err(&lane(r#"cmd = ["nmap", "{hots}"]"#)).contains("unknown placeholder {hots}"));
        assert!(err(&lane(r#"cmd = ["nmap", "-p{ports}"]"#)).contains("must stand alone"));
        assert!(err(&lane(r#"cmd = ["nmap", "{host"]"#)).contains("unclosed placeholder"));
        assert!(err(&lane(r#"cmd = ["nmap", "a}b"]"#)).contains("stray"));
        assert!(err(&lane(r#"cmd = ["nmap", "{wl:passwords}"]"#)).contains("unknown wordlist"));
        // attribute names are fields of the kind
        assert!(err(&lane(base).replace(r#"attr = "canon""#, r#"attr = "kanon""#)).contains("`kanon` is not an attribute of a service fact"));
        assert!(err(&lane(&format!("{}\nkey_attrs = [\"prodcut\"]", base))).contains("key_attrs"));
        // unknown keys are typos, not silently ignored
        assert!(err(&lane(&format!("{}\nneeds_rot = true", base))).contains("unknown field `needs_rot`"));
        // literal braces
        let set = ok(&lane(r#"cmd = ["nmap", "{{x}}", "{host}"]"#));
        assert_eq!(set.lanes[0].cmd[1], Token::Lit("{x}".into()));
    }

    #[test]
    fn req_placeholders_need_a_binding_and_a_validated_attr() {
        let with_req = |attr: &str| {
            lane(&format!(
                r#"requires = [{{ fact = "domain", attrs = [{{ attr = "kind", eq = "internal" }}], bind = "domain", for_each = true }}]
cmd = ["nmap", "--script-args", "x={{req.domain.{}}}", "{{host}}"]"#,
                attr
            ))
        };
        let set = ok(&with_req("name"));
        assert_eq!(set.lanes[0].requires[0].max_bindings, DEFAULT_MAX_BINDINGS);
        // `kind` exists on Domain but has no registered validator
        let e = err(&with_req("kind"));
        assert!(e.contains("no registered validator"), "{}", e);
        assert!(err(&lane(r#"cmd = ["nmap", "{req.nope.name}"]"#)).contains("names no binding `nope`"));
        assert!(err(&lane(r#"cmd = ["nmap", "{req.x}"]"#)).contains("{req.<bind>.<attr>}"));
    }

    #[test]
    fn needs_root_only_for_raw_socket_tools() {
        ok(&lane(r#"cmd = ["nmap", "-sU", "{host}"]
needs_root = true"#));
        let e = err(&lane(r#"cmd = ["smbclient", "-L", "{host}"]
needs_root = true"#)
        .replace(r#"tool = "nmap""#, r#"tool = "smbclient""#)
        .replace("nmap_xml", "smbclient_list"));
        assert!(e.contains("not a raw-socket tool"), "{}", e);
    }

    #[test]
    fn evidence_only_on_none_dns_or_an_evidence_probe() {
        let ev = |id: &str, target: &str, class: &str| {
            format!(
                r#"
[[lane]]
id = "{id}"
why = "evidence"
when = {{ fact = "host" }}
modes = ["loud"]
evidence = true
target = "{target}"
class = "{class}"
tool = "tlsx"
cmd = ["tlsx", "-u", "{{host_url}}:443", "-j"]
parser = "tlsx_jsonl"
"#
            )
        };
        ok(&ev("tls-evidence", "host", "osint"));
        ok(&ev("rdap-ish", "none", "osint"));
        let e = err(&ev("dns-ish", "dns", "osint"));
        assert!(e.contains("must pass {resolvers}"), "{}", e);
        ok(&ev("dns-ish", "dns", "osint").replace(r#""-j"]"#, r#""-j", "{resolvers}"]"#));
        let e = err(&ev("not-a-probe", "host", "osint"));
        assert!(e.contains("evidence = true needs target = none | dns"), "{}", e);
        assert!(err(&ev("web-ev", "web_root", "osint")).contains("evidence = true needs"));
        assert!(err(&ev("tls-evidence", "host", "probe")).contains("osint class"));
        assert!(is_evidence_probe("tls-evidence") && !is_evidence_probe("dns-resolve"));
    }

    #[test]
    fn internal_lanes_are_checked_against_the_registry() {
        let internal = |id: &str, flag: bool| {
            format!(
                r#"
[[lane]]
id = "{id}"
why = "llm"
when = {{ fact = "unmatched" }}
modes = ["loud"]
egress = "llm"
target = "none"
internal = {flag}
"#
            )
        };
        let set = ok(&internal("llm-suggest", true));
        assert!(set.lanes[0].internal && set.lanes[0].cmd.is_empty());
        assert!(err(&internal("llm-other", true)).contains("not in the internal-lane registry"));
        // an internal id declared as a normal lane fails (no tool, and it must be internal)
        assert!(err(&internal("llm-suggest", false)).contains("is an internal lane"));
        let with_cmd = internal("llm-suggest", true) + "cmd = [\"nmap\"]\n";
        assert!(err(&with_cmd).contains("run no process"));
    }

    #[test]
    fn mode_fallback_bound_and_batch_rules() {
        let stealth_only_cmd = lane(r#"cmd = ["nmap", "{host}"]
cmd_stealth = ["nmap", "-sT", "{host}"]"#)
        .replace(r#"modes = ["loud", "stealth"]"#, r#"modes = ["loud"]"#);
        assert!(err(&stealth_only_cmd).contains("cmd_stealth is set but modes does not include stealth"));
        assert!(err(&lane(r#"cmd = ["nmap", "{host}"]
modes = []"#)
        .replace(r#"modes = ["loud", "stealth"]"#, "")).contains("modes must list"));
        // fallback_for names an existing lane
        let fb = lane(r#"cmd = ["nmap", "{host}"]
fallback_for = { lane = "tcp-sweep-loud", on = ["failed", "tool_unavailable"] }"#);
        assert!(err(&fb).contains("fallback_for names an unknown lane `tcp-sweep-loud`"));
        let both = fb.clone() + &lane(r#"cmd = ["nmap", "{host}"]"#).replace(r#"id = "t""#, r#"id = "tcp-sweep-loud""#);
        let set = ok(&both);
        assert_eq!(set.get("t").unwrap().fallback_for, Some(Fallback { lane: "tcp-sweep-loud".into(), on: vec![LaneState::Failed, LaneState::ToolUnavailable] }));
        assert!(err(&lane(r#"cmd = ["nmap", "{host}"]
fallback_for = { lane = "t", on = ["failed"] }"#)).contains("names the lane itself"));
        assert!(err(&lane(r#"cmd = ["nmap", "{host}"]
fallback_for = { lane = "x", on = ["exploded"] }"#)).contains("unknown lane state"));
        // empty tables mean "none"
        let set = ok(&lane(r#"cmd = ["nmap", "{host}"]
fallback_for = { }
batch = { }
for_each_attr = """#));
        assert!(set.lanes[0].fallback_for.is_none() && set.lanes[0].batch.is_none() && set.lanes[0].for_each_attr.is_none());
        // bound:<bind>
        assert!(err(&lane(r#"cmd = ["nmap", "{host}"]
target = "bound:ns""#)).contains("names no binding"));
        // batched lanes need {list} or {ports}
        assert!(err(&lane(r#"cmd = ["nmap", "{host}"]
batch = { max = 64, group_by = "host" }"#)).contains("batched lane"));
        ok(&lane(r#"cmd = ["nmap", "{ports}", "{host}"]
batch = { max = 64, group_by = "host" }"#));
        // duplicate ids in one document
        let dup = lane(r#"cmd = ["nmap", "{host}"]"#).repeat(2);
        assert!(err(&dup).contains("duplicate lane id"));
        // {host} in a URL must be {host_url}
        assert!(err(&lane(r#"cmd = ["nmap", "http://{host}:{port}/"]"#)).contains("must be {host_url}"));
        assert!(err(&lane(r#"cmd = ["nmap", "{host}:{port}"]"#)).contains("must be {host_url}"));
        ok(&lane(r#"cmd = ["nmap", "{host_url}:{port}"]"#));
        // a name in a URL's host position needs needs_name_resolution
        assert!(err(&lane(r#"cmd = ["nmap", "http://{hostname}/"]"#)).contains("URL's host position"));
    }

    /// `{base_dn}` only where a `domain_info` can supply it, and only as a whole element.
    #[test]
    fn base_dn_needs_a_domain_info_and_a_whole_element() {
        let ldap = |when: &str, requires: &str, b: &str| {
            format!(
                r#"
[[lane]]
id = "ldap-users-anon"
why = "anonymous LDAP users"
when = {when}
{requires}
modes = ["loud"]
tool = "ldapsearch"
cmd = ["ldapsearch", "-x", "-LLL", "-H", "ldap://{{host_url}}:{{port}}", "-b", "{b}"]
parser = "ldif_users"
"#
            )
        };
        let svc = r#"{ fact = "service", attrs = [{ attr = "canon", eq = "ldap" }] }"#;
        let bind_di = r#"requires = [{ fact = "domain_info", bind = "di" }]"#;
        ok(&ldap(svc, bind_di, "{base_dn}"));
        ok(&ldap(r#"{ fact = "domain_info" }"#, r#"requires = [{ fact = "service", bind = "svc" }]"#, "{base_dn}"));
        assert!(err(&ldap(svc, "", "{base_dn}")).contains("{base_dn} needs a domain_info trigger or binding"));
        assert!(err(&ldap(svc, r#"requires = [{ fact = "domain", bind = "d" }]"#, "{base_dn}")).contains("needs a domain_info"));
        assert!(err(&ldap(svc, bind_di, "-b{base_dn}")).contains("whole argv element"));
        assert!(err(&ldap(svc, bind_di, "{base_dn},dc=x")).contains("whole argv element"));
        let set = ok(&ldap(svc, bind_di, "{base_dn}"));
        assert_eq!(set.lanes[0].cmd[6], Token::Parts(vec![Part::Ph(Placeholder::BaseDn)]));
    }

    /// `{ip_family}` is a whole element on a lane whose trigger or binding has an IP.
    #[test]
    fn ip_family_is_whole_and_needs_an_ip() {
        let set = ok(&lane(r#"cmd = ["nmap", "-Pn", "{ip_family}", "-p", "{port}", "-oX", "{out}", "{host}"]"#));
        assert_eq!(set.lanes[0].cmd[2], Token::Multi(MultiPh::IpFamily));
        assert!(err(&lane(r#"cmd = ["nmap", "-x{ip_family}", "{host}"]"#)).contains("must stand alone"));
        let no_ip = lane(r#"cmd = ["nmap", "{ip_family}", "{domain}"]"#).replace(r#"when = { fact = "service", attrs = [{ attr = "canon", eq = "smb" }] }"#, r#"when = { fact = "domain" }"#);
        assert!(err(&no_ip).contains("{ip_family} needs a trigger or binding that carries an ip"), "{}", err(&no_ip));
        // a binding with an IP is enough
        ok(&no_ip.replace("modes =", "requires = [{ fact = \"host\", bind = \"h\" }]\nmodes ="));
    }

    fn loot_lane(cmd: &str, batch: &str) -> String {
        format!(
            r#"
[[lane]]
id = "loot-secrets"
why = "secrets in loot"
when = {{ fact = "loot" }}
batch = {batch}
modes = ["loud", "stealth"]
target = "none"
tool = "trufflehog"
cmd = {cmd}
parser = "trufflehog_json"
"#
        )
    }

    /// A lane_dir loot batch may scan `{loot_dir}` whole instead of listing its members.
    #[test]
    fn lane_dir_batches_may_scan_the_whole_dir() {
        let by_dir = r#"{ max = 512, window_ms = 5000, group_by = "lane_dir" }"#;
        let whole = r#"["trufflehog", "filesystem", "{loot_dir}", "--json", "--no-verification", "--no-update"]"#;
        ok(&loot_lane(whole, by_dir));
        // only per lane dir, and only with {loot_dir} as a whole element
        let e = err(&loot_lane(whole, r#"{ max = 512, group_by = "none" }"#));
        assert!(e.contains("must pass its members through {list}"), "{}", e);
        assert!(err(&loot_lane(r#"["trufflehog", "filesystem", "{loot_dir}/x", "--json"]"#, by_dir)).contains("scan {loot_dir} whole"));
        // the listed form still loads
        ok(&loot_lane(r#"["trufflehog", "filesystem", "{loot_dir}", "--include-paths", "{list}", "--json"]"#, by_dir));
        // a list where the tool reads literal paths stays fine (exiftool -@)
        let exif = loot_lane(r#"["exiftool", "-j", "-q", "-@", "{list}"]"#, by_dir).replace(r#"tool = "trufflehog""#, r#"tool = "exiftool""#).replace("trufflehog_json", "exiftool_json");
        ok(&exif);
    }

    fn fetch_lane(cmd: &str, extra: &str) -> String {
        format!(
            r#"
[[lane]]
id = "web-fetch-text"
why = "fetch a small text file"
when = {{ fact = "url", attrs = [{{ attr = "url", matches = '^https?://' }}] }}
requires = [{{ fact = "web_root", bind = "root", same_subject = true }}]
modes = ["loud", "stealth"]
target = "bound:root"
class = "fetch"
tool = "curl"
cmd = {cmd}
parser = "http_fetch"
{extra}
"#
        )
    }

    const FETCH: &str = r#"["curl", "-sS", "--fail", "{ua}", "{proxy}", "{url_pin}", "--output-dir", "{loot_dir}", "-O", "{url}"]"#;

    /// `{url}` is a whole element on a url lane, always next to `{url_pin}`, and `{url_pin}` is curl's.
    #[test]
    fn url_fetch_is_pinned_and_curl_only() {
        let set = ok(&fetch_lane(FETCH, ""));
        let l = &set.lanes[0];
        assert!(l.cmd.contains(&Token::Multi(MultiPh::UrlPin)) && l.cmd.contains(&Token::Parts(vec![Part::Ph(Placeholder::Url)])));
        let e = err(&fetch_lane(r#"["curl", "-sS", "-O", "{url}"]"#, ""));
        assert!(e.contains("pin-or-skip") && e.contains("{url_pin}"), "{}", e);
        // needs_name_resolution does not lift the pin: a fetch is always pinned
        assert!(err(&fetch_lane(r#"["curl", "-sS", "-O", "{url}"]"#, "needs_name_resolution = true")).contains("{url_pin}"));
        assert!(err(&fetch_lane(r#"["curl", "{url_pin}", "-O", "x{url}"]"#, "")).contains("{url} must be a whole argv element"));
        assert!(err(&fetch_lane(r#"["curl", "{url_pin}", "-O", "http://x/"]"#, "")).contains("{url_pin} pins {url}"));
        let wget = fetch_lane(r#"["wget", "{url_pin}", "{url}"]"#, "").replace(r#"tool = "curl""#, r#"tool = "wget""#);
        assert!(err(&wget).contains("{url_pin} renders curl's --resolve"), "{}", err(&wget));
        // only a url trigger or binding supplies {url}
        let svc = fetch_lane(FETCH, "").replace(r#"when = { fact = "url", attrs = [{ attr = "url", matches = '^https?://' }] }"#, r#"when = { fact = "service" }"#);
        assert!(err(&svc).contains("needs a url trigger or binding"));
    }

    fn redis_lane(cmd: &str) -> String {
        format!(
            r#"
[[lane]]
id = "redis-key-read"
why = "read one redis key"
when = {{ fact = "url", attrs = [{{ attr = "url", matches = '^redis://' }}] }}
modes = ["loud"]
tool = "redis-cli"
cmd = {cmd}
parser = "redis_value"
"#
        )
    }

    /// redis-cli lanes run one read-only command and never write, replicate or script.
    #[test]
    fn redis_cli_lanes_are_read_only() {
        ok(&redis_lane(r#"["redis-cli", "-h", "{host}", "-p", "{port}", "--no-auth-warning", "--json", "TYPE", "{redis_key}"]"#));
        ok(&redis_lane(r#"["redis-cli", "-h", "{host}", "-p", "{port}", "--no-auth-warning", "--json", "{redis_read}"]"#));
        let scan = redis_lane(r#"["redis-cli", "-h", "{host}", "-p", "{port}", "--no-auth-warning", "--json", "SCAN", "0", "COUNT", "200"]"#)
            .replace(r#"when = { fact = "url", attrs = [{ attr = "url", matches = '^redis://' }] }"#, r#"when = { fact = "service", attrs = [{ attr = "canon", eq = "redis" }] }"#)
            .replace("redis_value", "redis_scan");
        ok(&scan);
        ok(&scan.replace(r#""--json", "SCAN", "0", "COUNT", "200""#, r#""INFO", "server""#));
        for (cmd, why) in [
            (r#"["redis-cli", "-h", "{host}", "KEYS", "*"]"#, "not one of the read-only commands"),
            (r#"["redis-cli", "-h", "{host}", "CONFIG", "GET", "*"]"#, "not one of the read-only commands"),
            (r#"["redis-cli", "-h", "{host}", "EVAL", "return 1", "0"]"#, "not one of the read-only commands"),
            (r#"["redis-cli", "-h", "{host}", "MONITOR"]"#, "not one of the read-only commands"),
            (r#"["redis-cli", "-h", "{host}", "SET", "{redis_key}", "x"]"#, "not one of the read-only commands"),
            (r#"["redis-cli", "-h", "{host}", "SYNC"]"#, "not one of the read-only commands"),
            (r#"["redis-cli", "-h", "{host}", "--rdb", "/tmp/x.rdb"]"#, "--rdb"),
            (r#"["redis-cli", "-h", "{host}", "--replica"]"#, "--replica"),
            (r#"["redis-cli", "-h", "{host}", "--eval", "x.lua"]"#, "--eval"),
            (r#"["redis-cli", "-h", "{host}", "-a", "pw", "TYPE", "{redis_key}"]"#, "-a"),
            (r#"["redis-cli", "-h", "{host}", "--scan"]"#, "--scan"),
            (r#"["redis-cli", "-h", "{host}", "-x", "TYPE", "{redis_key}"]"#, "-x"),
            (r#"["redis-cli", "-h", "{host}", "{redis_read}", "WITHSCORES"]"#, "nothing may follow"),
            (r#"["redis-cli", "-h", "{host}", "TYPE"]"#, "its first argument is {redis_key}"),
            (r#"["redis-cli", "-h", "{host}", "GET", "{redis_key}", "{redis_key}"]"#, "must be a literal"),
            (r#"["redis-cli", "-h", "{host}", "SCAN", "{redis_key}"]"#, "must be a literal"),
            (r#"["redis-cli", "-h", "{host}"]"#, "name a read-only command"),
        ] {
            let e = err(&redis_lane(cmd));
            assert!(e.contains(why), "{}: {}", cmd, e);
        }
        // {redis_key} / {redis_read} belong to redis-cli and to url facts
        let nmap = redis_lane(r#"["nmap", "{redis_key}"]"#).replace(r#"tool = "redis-cli""#, r#"tool = "nmap""#).replace("redis_value", "nmap_xml");
        assert!(err(&nmap).contains("not redis-cli"));
        assert!(err(&scan.replace(r#""--json", "SCAN", "0", "COUNT", "200""#, r#""TYPE", "{redis_key}""#)).contains("needs a url trigger"));
    }

    /// Lane shapes that must load as written.
    const SHAPES: &str = r#"
[[lane]]
id = "dns-recursion"
why = "Open-recursion check over UDP (the old TCP rule never ran the UDP-only script)"
tags = ["dns"]
when = { fact = "service", attrs = [{ attr = "canon", eq = "dns" }] }
dedup_on = "host"
modes = ["loud", "stealth"]
target = "host"
needs_root = true
proto = "udp"
class = "nmap"
tool = "nmap"
cmd = ["nmap", "-Pn", "-n", "-sU", "{ip_family}", "{timing}", "-p", "53", "--script", "dns-recursion", "-oX", "{out}", "{host}"]
timeout = 300
artifact = "file:{out}"
parser = "nmap_xml"
emits = ["port", "service", "misconfig"]

[[lane]]
id = "loot-secrets"
why = "Secrets in downloaded loot (keys, passwords, tokens), unverified: nothing is ever tried"
tags = ["loot", "secrets"]
when = { fact = "loot" }
batch = { max = 512, window_ms = 5000, group_by = "lane_dir" }
modes = ["loud", "stealth"]
target = "none"
tool = "trufflehog"
cmd = ["trufflehog", "filesystem", "{loot_dir}", "--json", "--no-verification", "--no-update"]
timeout = 900
parser = "trufflehog_json"
emits = ["cred"]

[[lane]]
id = "redis-keys"
why = "List up to 200 Redis keys with one SCAN (read-only: never KEYS, CONFIG or a write)"
tags = ["redis", "db", "loot"]
when = { fact = "service", attrs = [{ attr = "canon", eq = "redis" }] }
requires = [{ fact = "access", same_identity = true, attrs = [{ attr = "level", eq = "anonymous" }], bind = "anon" }]
modes = ["loud"]
target = "host"
tool = "redis-cli"
cmd = ["redis-cli", "-h", "{host}", "-p", "{port}", "--no-auth-warning", "--json", "SCAN", "0", "COUNT", "200"]
timeout = 60
parser = "redis_scan"
emits = ["access", "url"]

[[lane]]
id = "redis-key-type"
why = "TYPE of one listed Redis key, so the read uses that type's read-only command"
tags = ["redis", "db", "loot"]
when = { fact = "url", attrs = [{ attr = "url", matches = '^redis://[^?]+$' }] }
modes = ["loud"]
target = "host"
tool = "redis-cli"
cmd = ["redis-cli", "-h", "{host}", "-p", "{port}", "--no-auth-warning", "--json", "TYPE", "{redis_key}"]
timeout = 30
parser = "redis_type"
emits = ["url"]

[[lane]]
id = "redis-key-read"
why = "Read one Redis value (GETRANGE, HGETALL, LRANGE, SMEMBERS or ZRANGE, capped) into loot"
tags = ["redis", "db", "loot"]
when = { fact = "url", attrs = [{ attr = "url", matches = '^redis://[^?]+\?type=(string|hash|list|set|zset)$' }] }
modes = ["loud"]
target = "host"
tool = "redis-cli"
cmd = ["redis-cli", "-h", "{host}", "-p", "{port}", "--no-auth-warning", "--json", "{redis_read}"]
timeout = 60
parser = "redis_value"
emits = ["loot", "cred", "host", "hostname", "user"]

[[lane]]
id = "web-fetch-text"
why = "Fetch one small text file the crawl or content discovery found (notes, configs, backups): a pinned GET"
tags = ["web", "loot"]
when = { fact = "url", attrs = [{ attr = "url", matches = '^https?://[^?#]*/[^/?#]+\.(?i:txt|md|log|conf|cfg|ini|env|bak|old|sql|xml|json|ya?ml|csv|properties|config)$' }, { attr = "status", eq = 200 }] }
requires = [{ fact = "web_root", same_subject = true, bind = "root" }]
modes = ["loud", "stealth"]
target = "bound:root"
class = "fetch"
tool = "curl"
cmd = ["curl", "-sS", "--fail", "--proto", "=http,https", "--max-time", "20", "--max-filesize", "1048576", "--remove-on-error", "-k", "{ua}", "{proxy}", "{url_pin}", "--output-dir", "{loot_dir}", "-O", "-w", '%{{http_code}} %{{size_download}} %{{content_type}}\n', "{url}"]
ok_exit = [0, 22, 63]
timeout = 60
parser = "http_fetch"
emits = ["loot", "cred", "host", "hostname", "user"]
"#;

    #[test]
    fn lane_gaps_shapes_for_t13_load() {
        let set = ok(SHAPES);
        let ids: Vec<&str> = set.lanes.iter().map(|l| l.id.as_str()).collect();
        assert_eq!(ids, ["dns-recursion", "loot-secrets", "redis-keys", "redis-key-type", "redis-key-read", "web-fetch-text"]);
        let fetch = set.get("web-fetch-text").unwrap();
        assert!(fetch.cmd.contains(&Token::Lit("%{http_code} %{size_download} %{content_type}\\n".into())), "literal braces, curl's own \\n");
    }

    /// Two built-in lanes, so the merge checks below can't pass only because `BUILTIN` is empty.
    fn stand_in_builtin() -> String {
        lane(r#"cmd = ["nmap", "{host}"]"#).replace(r#"id = "t""#, r#"id = "b1""#) + &lane(r#"cmd = ["nmap", "-sU", "{host}"]"#).replace(r#"id = "t""#, r#"id = "b2""#)
    }

    #[test]
    fn lanes_d_overrides_merge_by_id_in_file_order() {
        let ids = |set: &LaneSet| set.lanes.iter().map(|l| l.id.clone()).collect::<Vec<_>>();
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let builtin_ids = ids(&load_str(BUILTIN).unwrap());
        assert_eq!(ids(&load(&missing).unwrap()), builtin_ids, "no lanes.d: exactly the built-ins");
        let stand_in = stand_in_builtin();
        assert_eq!(ids(&load_with(&stand_in, &missing).unwrap()), vec!["b1", "b2"]);
        let a = lane(r#"cmd = ["nmap", "-sV", "{host}"]"#);
        let b = lane(r#"cmd = ["nmap", "-sT", "{host}"]"#).replace(r#"why = "test lane""#, r#"why = "operator override""#)
            + &lane(r#"cmd = ["nmap", "{host}"]"#).replace(r#"id = "t""#, r#"id = "extra""#);
        std::fs::write(dir.path().join("10-a.toml"), a).unwrap();
        std::fs::write(dir.path().join("20-b.toml"), b).unwrap();
        std::fs::write(dir.path().join("notes.txt"), "not toml").unwrap();
        // the user lanes come after every built-in, in file order
        for (builtin, want_head) in [(BUILTIN.to_string(), builtin_ids.clone()), (stand_in.clone(), vec!["b1".to_string(), "b2".into()])] {
            let set = load_with(&builtin, dir.path()).unwrap();
            let got = ids(&set);
            assert_eq!(got.len(), want_head.len() + 2);
            assert_eq!(&got[..want_head.len()], &want_head[..]);
            assert_eq!(&got[want_head.len()..], &["t".to_string(), "extra".into()]);
            assert_eq!(set.get("t").unwrap().why, "operator override");
            assert_eq!(set.get("t").unwrap().cmd[1], Token::Lit("-sT".into()));
        }
        assert_eq!(ids(&load(dir.path()).unwrap())[builtin_ids.len()..], ["t".to_string(), "extra".into()]);
        // an override of a built-in id replaces it in place
        std::fs::write(dir.path().join("15-b1.toml"), lane(r#"cmd = ["nmap", "-6", "{host}"]"#).replace(r#"id = "t""#, r#"id = "b1""#)).unwrap();
        let set = load_with(&stand_in, dir.path()).unwrap();
        assert_eq!(ids(&set), vec!["b1", "b2", "t", "extra"]);
        assert_eq!(set.get("b1").unwrap().cmd[1], Token::Lit("-6".into()));
        std::fs::remove_file(dir.path().join("15-b1.toml")).unwrap();
        // a broken operator file fails fast and names the lane and the file
        std::fs::write(dir.path().join("30-c.toml"), lane(r#"cmd = ["nmap", "{nope}"]"#).replace(r#"id = "t""#, r#"id = "broken""#)).unwrap();
        let e = load(dir.path()).unwrap_err().to_string();
        assert!(e.contains("lane `broken`") && e.contains("30-c.toml") && e.contains("unknown placeholder {nope}"), "{}", e);
        std::fs::write(dir.path().join("30-c.toml"), "[[lane]\nid = ").unwrap();
        assert!(matches!(load(dir.path()), Err(LoadError::File { .. })));
        assert!(matches!(load_str("[settings]\nx = 1"), Err(LoadError::File { .. })));
    }

    fn web(id: &str, when_attrs: &str, cmd: &str, extra: &str) -> String {
        format!(
            r#"
[[lane]]
id = "{id}"
why = "web"
when = {{ fact = "web_root", attrs = [{when_attrs}] }}
modes = ["loud"]
target = "web_root"
tool = "{tool}"
cmd = {cmd}
parser = "nuclei_jsonl"
{extra}
"#,
            tool = if cmd.contains("\"katana\"") { "katana" } else { "nuclei" }
        )
    }

    #[test]
    fn pin_or_skip_for_web_lanes() {
        // IP-root lanes may use {base_url}
        ok(&web("web-nuclei", r#"{ attr = "hostname", absent = true }"#, r#"["nuclei", "-u", "{base_url}", "-j"]"#, ""));
        ok(&web("web-nuclei-b", r#"{ attr = "hostname", exists = false }"#, r#"["nuclei", "-u", "{base_url}", "-j"]"#, ""));
        // a name root without either form is rejected at load
        let e = err(&web("web-nuclei-name", r#"{ attr = "hostname", exists = true }"#, r#"["nuclei", "-u", "{base_url}", "-j"]"#, ""));
        assert!(e.contains("{base_url} lets the tool resolve a name") || e.contains("pin-or-skip"), "{}", e);
        // the resolution form
        ok(&web("web-crawl-name", r#"{ attr = "hostname", exists = true }"#, r#"["katana", "-u", "{base_url}", "-j"]"#, "needs_name_resolution = true").replace("nuclei_jsonl", "katana_jsonl"));
        // the pinned form
        let pinned = r#"["nuclei", "-u", "{scheme}://{host_url}:{port}", "-H", "Host: {hostname}", "-sni", "{hostname}", "-j"]"#;
        ok(&web("web-nuclei-name", r#"{ attr = "hostname", exists = true }"#, pinned, ""));
        // a lane with no hostname clause at all can also match a name root
        ok(&web("web-any", "", pinned, ""));
        let e = err(&web("web-any", "", r#"["nuclei", "-u", "{scheme}://{host_url}:{port}", "-j"]"#, ""));
        assert!(e.contains("pin-or-skip") && e.contains("Host: {hostname}"), "{}", e);
        // half-pinned forms fail
        let no_sni = r#"["nuclei", "-u", "{scheme}://{host_url}:{port}", "-H", "Host: {hostname}", "-j"]"#;
        assert!(err(&web("w", "", no_sni, "")).contains("-sni"));
        let no_flag = r#"["nuclei", "-u", "{scheme}://{host_url}:{port}", "Host: {hostname}", "-sni", "{hostname}"]"#;
        assert!(err(&web("w", "", no_flag, "")).contains("header flag"));
        let name_url = r#"["nuclei", "-u", "{scheme}://{host_url}:{port}", "-H", "Host: {hostname}", "-sni", "{hostname}", "-target", "x{hostname}"]"#;
        assert!(err(&web("w", "", name_url, "")).contains("may appear only"));
        let no_ip_url = r#"["nuclei", "-H", "Host: {hostname}", "-sni", "{hostname}"]"#;
        assert!(err(&web("w", "", no_ip_url, "")).contains("no IP URL"));
        // nmap's form: the address is the target, the name only a header
        let nmap = |args: &str| web("w", "", &format!(r#"["nmap", "-p", "{{port}}", "--script", "+http-git", {}]"#, args), "").replace("tool = \"nuclei\"", "tool = \"nmap\"").replace("nuclei_jsonl", "nmap_xml");
        ok(&nmap(r#""--script-args", "http.host={hostname}", "{host}""#));
        for bad in [r#""{hostname}""#, r#""--script-args", "http.host={hostname}", "{hostname}""#, r#""--script-args", "x={hostname}", "{host}""#, r#""http.host={hostname}", "{host}""#, r#""--script-args", "http.host={hostname}""#, r#""{host}""#] {
            assert!(err(&nmap(bad)).contains("http.host="), "{}", bad);
        }
        // vhost-probe: a vhost trigger always carries a name, and the pinned form is legal
        let vp = r#"
[[lane]]
id = "vhost-probe"
why = "probe a vhost"
when = { fact = "vhost" }
modes = ["loud", "stealth"]
target = "web_root"
tool = "httpx"
cmd = ["httpx", "-u", "{scheme}://{host_url}:{port}", "-H", "Host: {hostname}", "-sni", "{hostname}", "-j"]
parser = "httpx_jsonl"
requires = [{ fact = "service", same_identity = true, bind = "svc" }]
"#;
        ok(vp);
        assert!(err(&vp.replace(r#""-sni", "{hostname}", "#, "")).contains("pin-or-skip"));
    }
}
