//! Trigger evaluation: for a `New`/`Changed`/scope-flipped fact, match `when`, check `absent`, bind
//! `requires`, and return the claims. A pure function of the lane set, the fact and the `FactIndex`; the
//! caller decides when to evaluate. Scope: InScope fires; PendingApproval only `evidence = true` lanes;
//! approved ThirdParty only `approved_third_party` lanes; never OutOfScope. Bindings are InScope only.
use super::loader::is_evidence_probe;
use super::model::{AttrClause, DedupOn, FactPat, Lane, LaneSet, Mode, ScopeReq, TargetKind};
use super::render::ip_of;
use crate::fact::merge::canonical_json;
use crate::fact::model::{fields, Fact, FactKind, ScopeStatus, Subject};
use crate::fact::store::{LaneClaim, StoredFact, UpsertResult};
use crate::fact::FactIndex;
use crate::sched::LaneState;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// The hunt-level inputs evaluation needs besides the fact itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvalCtx {
    pub eng: i64,
    pub mode: Mode,
    /// facts deeper than this are stored but fire nothing
    pub max_depth: u16,
}

/// A ThirdParty fact counts as **approved** for `scope = "approved_third_party"` lanes once its
/// `scope_reason` starts with this (the supervisor stamps it when the operator approves the
/// `ScopeThirdParty` row; the scope itself stays ThirdParty).
pub const APPROVED_REASON_PREFIX: &str = "approved";

/// Claims evaluated in one call are capped per lane (a binding product can't explode).
pub const MAX_CLAIMS_PER_LANE: usize = 1024;

/// Every claim `result`'s fact produces: as the primary of each lane whose `when` it matches, and by
/// reverse evaluation as a new binding for every stored primary of each lane whose `requires` it matches.
/// Lanes with `fallback_for` fire only through [`fallbacks`].
pub fn evaluate(lanes: &LaneSet, ctx: &EvalCtx, result: &UpsertResult, index: &FactIndex) -> Vec<LaneClaim> {
    let Some(fact) = index.get(result.fact_id) else { return Vec::new() };
    let kind = fact.rec.fact.kind();
    let mut out: Vec<LaneClaim> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut push = |c: LaneClaim, out: &mut Vec<LaneClaim>| {
        if seen.insert((c.lane_id.clone(), c.instance_key.clone())) {
            out.push(c);
        }
    };
    for lane in &lanes.lanes {
        if lane.fallback_for.is_some() || !lane.modes.has(ctx.mode) {
            continue;
        }
        if lane.when.fact == kind {
            for c in instances(lane, ctx, fact, index) {
                push(c, &mut out);
            }
        }
        // reverse evaluation: a new binding reaches every stored primary
        let binds_it = fact.rec.scope == ScopeStatus::InScope && lane.requires.iter().any(|b| b.pat.fact == kind && attrs_match(&b.pat.attrs, &fact.rec.fact));
        if binds_it {
            for primary in index.of_kind(lane.when.fact) {
                if primary.id == fact.id {
                    continue;
                }
                for c in instances(lane, ctx, primary, index) {
                    if c.bound_fact_ids.contains(&fact.id) {
                        push(c, &mut out);
                    }
                }
            }
        }
    }
    out
}

/// Claims for the lanes whose `fallback_for` names `failed_lane` with `state` among its `on` states, on
/// the failed instance's trigger (`tcp-sweep-fallback` after a failed sweep).
pub fn fallbacks(lanes: &LaneSet, ctx: &EvalCtx, failed_lane: &str, state: LaneState, trigger_fact_id: i64, index: &FactIndex) -> Vec<LaneClaim> {
    let Some(trigger) = index.get(trigger_fact_id) else { return Vec::new() };
    lanes
        .lanes
        .iter()
        .filter(|l| l.modes.has(ctx.mode) && l.fallback_for.as_ref().is_some_and(|f| f.lane == failed_lane && f.on.contains(&state)))
        .flat_map(|l| instances(l, ctx, trigger, index))
        .collect()
}

/// An evidence probe (`tls-evidence`) touches the candidate, so the supervisor parks every instance on a
/// per-item `Endpoint` approval unless the operator passed `--evidence-probes`.
pub fn parks_on_endpoint(lane: &Lane, evidence_probes: bool) -> bool {
    lane.evidence && lane.target == TargetKind::Host && is_evidence_probe(&lane.id) && !evidence_probes
}

/// Does `lane` fire on a trigger with this scope?
pub fn fires_on(lane: &Lane, fact: &StoredFact) -> bool {
    match fact.rec.scope {
        ScopeStatus::InScope => true,
        // an address or name only an earlier run knew waits for this run's scope or an approval; not even an
        // evidence lane touches it before that
        ScopeStatus::PendingApproval => lane.evidence && !fact.recalled(),
        ScopeStatus::ThirdParty => !lane.evidence && lane.scope == ScopeReq::ApprovedThirdParty && fact.scope_reason.starts_with(APPROVED_REASON_PREFIX),
        ScopeStatus::OutOfScope => false,
    }
}

/// Steps 1–3 and 5 for one lane and one primary fact.
fn instances(lane: &Lane, ctx: &EvalCtx, p: &StoredFact, index: &FactIndex) -> Vec<LaneClaim> {
    if p.rec.depth > ctx.max_depth || !fires_on(lane, p) || !pat_matches(&lane.when, &p.rec.fact) {
        return Vec::new();
    }
    // post_access lanes are suppressed once the subject has a Handoff
    if lane.post_access && has_handoff(p, index) {
        return Vec::new();
    }
    // step 2: absent
    for a in &lane.absent {
        if candidates(a, p, index).any(|c| c.id != p.id && pat_matches(a, &c.rec.fact)) {
            return Vec::new();
        }
    }
    // step 3: requires (in-scope facts only)
    let mut choices: Vec<Vec<&StoredFact>> = Vec::with_capacity(lane.requires.len());
    for b in &lane.requires {
        let mut m: Vec<&StoredFact> = candidates(&b.pat, p, index).filter(|c| c.id != p.id && c.rec.scope == ScopeStatus::InScope && pat_matches(&b.pat, &c.rec.fact)).collect();
        m.sort_by_key(|c| c.id);
        if m.is_empty() {
            return Vec::new(); // the binding arrives later (reverse evaluation)
        }
        if b.for_each {
            m.truncate(b.max_bindings as usize);
        } else {
            m = vec![*m.last().expect("non-empty")];
        }
        choices.push(m);
    }
    let mut combos: Vec<Vec<&StoredFact>> = vec![Vec::new()];
    for c in &choices {
        let mut next = Vec::with_capacity(combos.len() * c.len());
        'outer: for prefix in &combos {
            for f in c {
                if next.len() >= MAX_CLAIMS_PER_LANE {
                    break 'outer;
                }
                let mut v = prefix.clone();
                v.push(*f);
                next.push(v);
            }
        }
        combos = next;
    }
    // step 5: instance keys
    let elements: Vec<Option<String>> = match &lane.for_each_attr {
        None => vec![None],
        Some(a) => for_each_values(&p.rec.fact, a).into_iter().map(Some).collect(),
    };
    let base = primary_identity(lane, p);
    let hash = key_attrs_hash(lane, &p.rec.fact);
    let mut out = Vec::new();
    for combo in &combos {
        let bound = bound_key(lane, combo);
        for el in &elements {
            if out.len() >= MAX_CLAIMS_PER_LANE {
                return out;
            }
            let mut primary = base.clone();
            if !bound.is_empty() {
                primary.push('|');
                primary.push_str(&bound);
            }
            if let Some(e) = el {
                primary.push_str(EACH);
                primary.push_str(&encode_each(e));
            }
            let instance_key = match &hash {
                // primary identity [#key_attrs hash] [|sorted bound identities] [|each=element]
                Some(h) => {
                    let (head, tail) = primary.split_at(base.len());
                    format!("{}#{}{}", head, h, tail)
                }
                None => primary.clone(),
            };
            out.push(LaneClaim {
                eng: ctx.eng,
                lane_id: lane.id.clone(),
                instance_key,
                primary,
                trigger_fact_id: p.id,
                bound_fact_ids: combo.iter().map(|f| f.id).collect(),
                mode: ctx.mode,
                max_refires: lane.max_refires,
            });
        }
    }
    out
}

/// Marker of a `for_each_attr` element in an instance key.
const EACH: &str = "|each=";

fn encode_each(e: &str) -> String {
    e.replace('%', "%25").replace('|', "%7C")
}

/// The `for_each_attr` element an instance key was claimed for (render with
/// `render::narrow_for_each`).
pub fn for_each_element(instance_key: &str) -> Option<String> {
    instance_key.rsplit_once(EACH).map(|(_, e)| e.replace("%7C", "|").replace("%25", "%"))
}

/// The primary identity: the trigger's identity, its subject, or for `dedup_on = "host"` the subject IP,
/// so a host-level tool runs once per host.
fn primary_identity(lane: &Lane, p: &StoredFact) -> String {
    match lane.dedup_on {
        DedupOn::Trigger => p.rec.fact.identity(),
        DedupOn::Subject => p.rec.fact.subject().to_string(),
        DedupOn::Host => ip_of(&p.rec.fact).map(|a| a.to_string()).unwrap_or_else(|| p.rec.fact.subject().to_string()),
    }
}

/// `#<hash>` of the `key_attrs` values, so a refined fact (a better product/version) is a new instance.
/// `None` when the lane has no `key_attrs`.
fn key_attrs_hash(lane: &Lane, f: &Fact) -> Option<String> {
    if lane.key_attrs.is_empty() {
        return None;
    }
    let attrs = f.to_attrs();
    let vals: Vec<Value> = lane.key_attrs.iter().map(|k| get(&attrs, k).cloned().unwrap_or(Value::Null)).collect();
    let digest = Sha256::digest(canonical_json(&Value::Array(vals)).as_bytes());
    Some(hex::encode(&digest[..8]))
}

/// Sorted `bind=kind:identity` pairs.
fn bound_key(lane: &Lane, combo: &[&StoredFact]) -> String {
    let mut v: Vec<String> = lane.requires.iter().zip(combo).map(|(b, f)| format!("{}={}:{}", b.bind, <&str>::from(f.rec.fact.kind()), f.rec.fact.identity())).collect();
    v.sort();
    v.join(",")
}

/// The elements of a set attribute (or a scalar's one value) for `for_each_attr`.
fn for_each_values(f: &Fact, attr: &str) -> Vec<String> {
    let attrs = f.to_attrs();
    let mut out: Vec<String> = match get(&attrs, attr) {
        Some(Value::Array(a)) => a.iter().filter_map(scalar_string).collect(),
        Some(v) => scalar_string(v).into_iter().collect(),
        None => Vec::new(),
    };
    out.retain(|s| !s.is_empty());
    out.sort();
    out.dedup();
    out
}

fn scalar_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn has_handoff(p: &StoredFact, index: &FactIndex) -> bool {
    let subject = match ip_of(&p.rec.fact) {
        Some(ip) => Subject::Ip(ip),
        None => p.rec.fact.subject(),
    };
    index.of_subject(&subject).iter().any(|f| f.rec.fact.kind() == FactKind::Handoff)
}

/// The facts a pattern may look at for primary `p`: its subject's facts (`same_subject`) or every fact of
/// the kind narrowed to the trigger's identity fields. For a name that carries an IP, `same_subject`
/// covers the IP's facts too, so `absent dc same_subject` skips a DC's name roots as well as its IP roots.
fn candidates<'i>(pat: &'i FactPat, p: &'i StoredFact, index: &'i FactIndex) -> impl Iterator<Item = &'i StoredFact> + 'i {
    let pool: Vec<&StoredFact> = if pat.same_subject {
        let subject = p.rec.fact.subject();
        let mut v = index.of_subject(&subject);
        if let Some(ip) = ip_of(&p.rec.fact).map(Subject::Ip).filter(|s| *s != subject) {
            v.extend(index.of_subject(&ip));
        }
        v
    } else {
        index.of_kind(pat.fact)
    };
    pool.into_iter().filter(move |c| c.rec.fact.kind() == pat.fact && (!pat.same_identity || same_identity(&p.rec.fact, &c.rec.fact)))
}

/// The identity key fields of a kind.
pub fn identity_fields(k: FactKind) -> &'static [&'static str] {
    match k {
        FactKind::Host | FactKind::PasswordPolicy | FactKind::Dc | FactKind::ClockSkew => &["ip"],
        FactKind::Network => &["cidr"],
        FactKind::Port | FactKind::Service | FactKind::Unmatched => &["ip", "port", "proto"],
        FactKind::Hostname => &["fqdn"],
        FactKind::Resolution => &["name", "ip"],
        FactKind::DnsRecord => &["name", "rtype", "value"],
        FactKind::Nameserver => &["domain", "ip"],
        FactKind::Domain => &["name"],
        FactKind::DomainInfo => &["dns_name"],
        FactKind::Vhost => &["ip", "port", "hostname"],
        FactKind::WebRoot => &["base_url"],
        FactKind::Url => &["url"],
        FactKind::Tech => &["web_root", "name"],
        FactKind::Cert => &["sha256"],
        FactKind::Ownership => &["subject", "source"],
        FactKind::Share => &["ip", "proto", "name"],
        FactKind::Loot => &["path"],
        FactKind::User => &["domain", "principal"],
        FactKind::Vuln => &["ip", "port", "web_root", "source", "reference"],
        FactKind::Cred => &["ip", "principal", "secret"],
        FactKind::Access => &["ip", "port", "principal", "level"],
        FactKind::AuthSurface | FactKind::Misconfig => &["ip", "port", "kind"],
        FactKind::NtlmInfo => &["ip", "port"],
        FactKind::GeneratedFile => &["kind", "path"],
        FactKind::Handoff => &["subject", "reason"],
    }
}

/// `cand` shares the trigger's identity key fields: every identity field of the trigger that `cand`'s kind
/// also has is equal, and there is at least one. Web kinds share their origin (`scheme://host:port`), so a
/// port-80 URL binds the port-80 root and not the :41337 root of the same name.
pub fn same_identity(trigger: &Fact, cand: &Fact) -> bool {
    if trigger.kind() != cand.kind() {
        if let (Some(a), Some(b)) = (web_origin(trigger), web_origin(cand)) {
            return a == b;
        }
    }
    let (ta, ca) = (trigger.to_attrs(), cand.to_attrs());
    let ck = fields(cand.kind());
    let shared: Vec<&str> = identity_fields(trigger.kind()).iter().copied().filter(|f| ck.contains(f)).collect();
    !shared.is_empty() && shared.iter().all(|f| matches!((ta.get(*f), ca.get(*f)), (Some(a), Some(b)) if veq(a, b)))
}

/// The origin identity of a web fact (`identity::web_root` of its root or URL).
fn web_origin(f: &Fact) -> Option<String> {
    let id = match f {
        Fact::WebRoot(w) => crate::fact::identity::web_root(&w.base_url),
        Fact::Tech(t) => crate::fact::identity::web_root(&t.web_root),
        Fact::Url(u) if u.url.starts_with("http://") || u.url.starts_with("https://") => crate::fact::identity::web_root(&u.url),
        _ => return None,
    };
    (!id.is_empty()).then_some(id)
}

// Clause matching

/// Kind and every attribute clause.
pub fn pat_matches(pat: &FactPat, f: &Fact) -> bool {
    f.kind() == pat.fact && attrs_match(&pat.attrs, f)
}

pub fn attrs_match(clauses: &[AttrClause], f: &Fact) -> bool {
    if clauses.is_empty() {
        return true;
    }
    let attrs = f.to_attrs();
    clauses.iter().all(|c| clause_matches(c, f, &attrs))
}

/// One clause against a fact's attrs. Strings compare case-insensitively; a scalar against a set attribute
/// means "contains"; a missing attribute satisfies `ne`, `not_in` and `absent` only; `exists` treats `""`,
/// `[]`, `{}` and `null` as absent.
pub fn clause_matches(c: &AttrClause, f: &Fact, attrs: &Value) -> bool {
    match c {
        AttrClause::Eq(a, v) => get(attrs, a).is_some_and(|x| has(x, v)),
        AttrClause::Ne(a, v) => !get(attrs, a).is_some_and(|x| has(x, v)),
        AttrClause::In(a, vs) => get(attrs, a).is_some_and(|x| vs.iter().any(|v| has(x, v))),
        AttrClause::NotIn(a, vs) => !get(attrs, a).is_some_and(|x| vs.iter().any(|v| has(x, v))),
        AttrClause::Exists(a) => get(attrs, a).is_some_and(|x| !emptyish(x)),
        AttrClause::Absent(a) => !get(attrs, a).is_some_and(|x| !emptyish(x)),
        AttrClause::Matches(a, re) => get(attrs, a).is_some_and(|x| match x {
            Value::Array(items) => items.iter().filter_map(scalar_string).any(|s| re.is_match(&s)),
            other => scalar_string(other).is_some_and(|s| re.is_match(&s)),
        }),
        AttrClause::PortIn(ports) => f.port().is_some_and(|p| ports.contains(&p)),
        AttrClause::Any(cs) => cs.iter().any(|c| clause_matches(c, f, attrs)),
    }
}

/// An attribute by name, or by a dotted path into nested objects (`scripts.smb2-time`,
/// `via.observed`).
fn get<'v>(attrs: &'v Value, path: &str) -> Option<&'v Value> {
    if let Some(v) = attrs.get(path) {
        return Some(v);
    }
    let mut cur = attrs;
    for seg in path.split('.') {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

fn emptyish(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

fn has(actual: &Value, want: &Value) -> bool {
    match (actual, want) {
        (Value::Array(items), w) if !w.is_array() => items.iter().any(|i| veq(i, w)),
        _ => veq(actual, want),
    }
}

fn veq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(x), Value::String(y)) => x.eq_ignore_ascii_case(y),
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Number(n), Value::String(s)) | (Value::String(s), Value::Number(n)) => n.to_string() == *s,
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| veq(p, q)),
        (Value::Object(x), Value::Object(y)) => x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| veq(v, w))),
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::super::loader::load_str;
    use super::*;
    use crate::fact::model::*;
    use crate::fact::store::{FactQuery, Novelty, StoreHandle};
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn sf(id: i64, fact: Fact, scope: ScopeStatus) -> StoredFact {
        StoredFact {
            id,
            eng: 1,
            rec: FactRecord { fact, prov: Provenance::default(), confidence: Confidence::Observed, depth: 0, scope },
            scope_reason: String::new(),
            first_seen: 0,
            last_seen: 0,
        }
    }

    fn service(addr: &str, port: u16, canon: &str, product: &str, version: &str) -> Fact {
        Fact::Service(Service {
            ip: ip(addr),
            port,
            proto: Proto::Tcp,
            canon: canon.into(),
            name: canon.into(),
            product: product.into(),
            version: version.into(),
            extra: String::new(),
            tunnel: String::new(),
            cpe: BTreeSet::new(),
            scripts: BTreeMap::new(),
            fingerprint: String::new(),
        })
    }

    fn port(addr: &str, p: u16) -> Fact {
        Fact::Port(Port { ip: ip(addr), port: p, proto: Proto::Tcp, state: PortState::Open })
    }

    fn up(id: i64) -> UpsertResult {
        UpsertResult { fact_id: id, novelty: Novelty::New, scope: ScopeStatus::InScope, depth: 0 }
    }

    const LOUD: EvalCtx = EvalCtx { eng: 1, mode: Mode::Loud, max_depth: 6 };

    fn lanes(src: &str) -> LaneSet {
        load_str(src).unwrap_or_else(|e| panic!("{}", e))
    }

    fn eval(set: &LaneSet, idx: &FactIndex, id: i64) -> Vec<LaneClaim> {
        evaluate(set, &LOUD, &up(id), idx)
    }

    fn clause(src: &str, k: FactKind) -> AttrClause {
        let t: toml::Table = toml::from_str(&format!("c = {}", src)).unwrap();
        super::super::loader::clause(t["c"].as_table().unwrap(), k).unwrap()
    }

    #[test]
    fn every_operator_including_exists_on_empty() {
        let mut s = service("10.0.0.5", 445, "smb", "", "4");
        if let Fact::Service(x) = &mut s {
            x.cpe = BTreeSet::from(["cpe:/a:samba:samba:4".to_string()]);
        }
        let attrs = s.to_attrs();
        let m = |src: &str| clause_matches(&clause(src, FactKind::Service), &s, &attrs);
        assert!(m(r#"{ attr = "canon", eq = "smb" }"#));
        assert!(m(r#"{ attr = "canon", eq = "SMB" }"#), "strings compare case-insensitively");
        assert!(!m(r#"{ attr = "canon", ne = "smb" }"#));
        assert!(m(r#"{ attr = "canon", ne = "unknown" }"#));
        assert!(m(r#"{ attr = "canon", in = ["http", "smb"] }"#));
        assert!(!m(r#"{ attr = "canon", not_in = ["http", "smb"] }"#));
        assert!(m(r#"{ attr = "port", eq = 445 }"#) && m(r#"{ attr = "port", in = [139, 445] }"#));
        // exists treats "", [] and {} as absent
        assert!(!m(r#"{ attr = "product", exists = true }"#), "product is the empty string");
        assert!(m(r#"{ attr = "product", absent = true }"#));
        assert!(m(r#"{ attr = "product", exists = false }"#));
        assert!(!m(r#"{ attr = "scripts", exists = true }"#), "an empty map");
        assert!(!m(r#"{ attr = "extra", exists = true }"#));
        assert!(m(r#"{ attr = "cpe", exists = true }"#));
        assert!(m(r#"{ attr = "version", exists = true }"#));
        // a scalar against a set means "contains"; matches scans set elements
        assert!(m(r#"{ attr = "cpe", eq = "cpe:/a:samba:samba:4" }"#));
        assert!(m(r#"{ attr = "cpe", matches = "^cpe:/a:samba" }"#));
        assert!(!m(r#"{ attr = "cpe", matches = "^cpe:/a:apache" }"#));
        assert!(m(r#"{ attr = "version", matches = "^[0-9]+$" }"#));
        assert!(m(r#"{ port_in = [139, 445] }"#) && !m(r#"{ port_in = [80] }"#));
        assert!(m(r#"{ any = [{ attr = "canon", eq = "http" }, { port_in = [445] }] }"#));
        assert!(!m(r#"{ any = [{ attr = "canon", eq = "http" }, { port_in = [80] }] }"#));
        // nested values: a Resolution's via, by value and by dotted path
        let r = Fact::Resolution(Resolution { name: "box.htb".into(), ip: ip("10.0.0.5"), via: ResolveVia::Observed(HostnameSource::Redirect) });
        let ra = r.to_attrs();
        let mr = |src: &str| clause_matches(&clause(src, FactKind::Resolution), &r, &ra);
        assert!(mr(r#"{ attr = "via", eq = { observed = "redirect" } }"#));
        assert!(mr(r#"{ attr = "via.observed", eq = "redirect" }"#));
        assert!(!mr(r#"{ attr = "via", eq = "target_dns" }"#));
        // a missing nested attribute satisfies only the negative operators
        assert!(mr(r#"{ attr = "via.nope", absent = true }"#) && mr(r#"{ attr = "via.nope", ne = "x" }"#) && !mr(r#"{ attr = "via.nope", eq = "x" }"#));
        // a set of enums: hostname via contains
        let h = Fact::Hostname(Hostname { fqdn: "box.htb".into(), via: BTreeSet::from([HostnameSource::CertSan, HostnameSource::Redirect]) });
        let ha = h.to_attrs();
        assert!(clause_matches(&clause(r#"{ attr = "via", eq = "redirect" }"#, FactKind::Hostname), &h, &ha));
        assert!(clause_matches(&clause(r#"{ attr = "via", not_in = ["body", "js"] }"#, FactKind::Hostname), &h, &ha));
    }

    const SVC_ID: &str = r#"
[[lane]]
id = "svc-id"
why = "identify the service on an open port"
when = { fact = "port" }
absent = [{ fact = "service", same_identity = true, attrs = [{ attr = "canon", ne = "unknown" }] }]
modes = ["loud", "stealth"]
tool = "nerva"
cmd = ["nerva", "-t", "{host_url}:{port}", "--json"]
parser = "nerva_json"
"#;

    #[test]
    fn absent_with_same_identity_r1() {
        let set = lanes(SVC_ID);
        let mut idx = FactIndex::new();
        idx.insert(sf(1, port("10.0.0.5", 22), ScopeStatus::InScope));
        idx.insert(sf(2, port("10.0.0.5", 80), ScopeStatus::InScope));
        idx.insert(sf(3, port("10.0.0.5", 445), ScopeStatus::InScope));
        idx.insert(sf(4, service("10.0.0.5", 80, "http", "nginx", ""), ScopeStatus::InScope));
        idx.insert(sf(5, service("10.0.0.5", 22, "unknown", "", ""), ScopeStatus::InScope));
        // another host's known service on 445 blocks nothing here
        idx.insert(sf(6, service("10.0.0.6", 445, "smb", "", ""), ScopeStatus::InScope));
        assert_eq!(eval(&set, &idx, 1).len(), 1, "an unknown service on 22 does not block");
        assert!(eval(&set, &idx, 2).is_empty(), "a known service on this ip|port|proto blocks");
        assert_eq!(eval(&set, &idx, 3).len(), 1, "a known service on another port or host does not block");
        assert!(same_identity(&port("10.0.0.5", 80), &service("10.0.0.5", 80, "http", "", "")));
        assert!(!same_identity(&port("10.0.0.5", 80), &service("10.0.0.5", 8080, "http", "", "")));
        // a Vhost shares ip|port with a Service (no proto on a vhost)
        let v = Fact::Vhost(Vhost { ip: ip("10.0.0.5"), port: 80, hostname: "box.htb".into() });
        assert!(same_identity(&v, &service("10.0.0.5", 80, "http", "", "")));
        assert!(!same_identity(&v, &Fact::Domain(Domain { name: "box.htb".into(), kind: DomainKind::Internal })));
    }

    #[test]
    fn web_kinds_share_their_origin() {
        let root = |b: &str, h: Option<&str>| Fact::WebRoot(WebRoot { base_url: b.into(), ip: ip("172.30.77.10"), port: 0, hostname: h.map(str::to_string), status: None, title: None, page: None, redirect_target: None, reach: Reach::Direct });
        let url = Fact::Url(Url { url: "http://www.forge.lab:80/backup/notes.txt".into(), status: Some(200), kind: UrlKind::File });
        // the port-80 URL binds the port-80 root, never the 41337 one of the same name
        assert!(same_identity(&url, &root("http://www.forge.lab:80", Some("www.forge.lab"))));
        assert!(same_identity(&url, &root("http://www.forge.lab", Some("www.forge.lab"))));
        assert!(!same_identity(&url, &root("http://www.forge.lab:41337", Some("www.forge.lab"))));
        assert!(!same_identity(&url, &root("https://www.forge.lab:443", Some("www.forge.lab"))));
        let tech = Fact::Tech(Tech { web_root: "http://172.30.77.10:8080".into(), name: "jenkins".into(), version: None });
        assert!(same_identity(&tech, &root("http://172.30.77.10:8080", None)));
        assert!(!same_identity(&tech, &root("http://172.30.77.10:80", None)));
        // two facts of one kind still compare their own identity fields
        assert!(!same_identity(&root("http://a.lab:80", None), &root("http://a.lab:8080", None)));
    }

    const DEFAULT_CREDS: &str = r#"
[[lane]]
id = "web-default-creds-name"
why = "default logins on panels"
when = { fact = "web_root", attrs = [{ attr = "hostname", exists = true }] }
absent = [{ fact = "dc", same_subject = true }, { fact = "domain_info", same_subject = true }]
modes = ["loud"]
target = "web_root"
tool = "nuclei"
cmd = ["nuclei", "-u", "{scheme}://{host_url}:{port}", "-H", "Host: {hostname}", "-sni", "{hostname}", "-tags", "default-login", "-j", "-o", "{out}"]
parser = "nuclei_jsonl"
"#;

    fn root(base: &str, addr: &str, p: u16, host: Option<&str>) -> Fact {
        Fact::WebRoot(WebRoot { base_url: base.into(), ip: ip(addr), port: p, hostname: host.map(str::to_string), status: Some(200), title: None, page: None, redirect_target: None, reach: Reach::HostsBlock })
    }

    fn dc(addr: &str) -> Fact {
        Fact::Dc(Dc { ip: ip(addr), domain: "corp.htb".into(), roles: BTreeSet::new(), srv_evidence: BTreeSet::new() })
    }

    #[test]
    fn absent_with_same_subject_covers_the_host_of_a_name_root() {
        let set = lanes(DEFAULT_CREDS);
        let mut idx = FactIndex::new();
        idx.insert(sf(1, root("http://intranet.corp.htb:80", "10.0.0.5", 80, Some("intranet.corp.htb")), ScopeStatus::InScope));
        idx.insert(sf(2, root("http://app.corp.htb:80", "10.0.0.6", 80, Some("app.corp.htb")), ScopeStatus::InScope));
        assert_eq!(eval(&set, &idx, 1).len(), 1);
        // a DC on 10.0.0.6 blocks only 10.0.0.6's roots
        idx.insert(sf(3, dc("10.0.0.6"), ScopeStatus::InScope));
        assert_eq!(eval(&set, &idx, 1).len(), 1);
        assert!(eval(&set, &idx, 2).is_empty());
    }

    const VHOST_FUZZ: &str = r#"
[[lane]]
id = "web-vhost-fuzz"
why = "fuzz Host headers on an IP root"
when = { fact = "web_root", attrs = [{ attr = "hostname", absent = true }] }
requires = [{ fact = "domain", bind = "domain", for_each = true, max_bindings = 2 }]
modes = ["loud"]
target = "web_root"
tool = "ffuf"
cmd = ["ffuf", "-u", "{scheme}://{host_url}:{port}/", "-H", "Host: FUZZ.{req.domain.name}", "-w", "{wl:vhosts}", "-of", "json", "-o", "{out}"]
parser = "ffuf_vhost_json"
"#;

    fn domain(n: &str) -> Fact {
        Fact::Domain(Domain { name: n.into(), kind: DomainKind::Internal })
    }

    #[test]
    fn requires_binding_that_arrives_later_reaches_existing_primaries() {
        let set = lanes(VHOST_FUZZ);
        let mut idx = FactIndex::new();
        idx.insert(sf(1, root("http://10.0.0.5:80", "10.0.0.5", 80, None), ScopeStatus::InScope));
        idx.insert(sf(2, root("http://10.0.0.6:8080", "10.0.0.6", 8080, None), ScopeStatus::InScope));
        assert!(eval(&set, &idx, 1).is_empty(), "no domain yet: no instance");
        // a pending domain binds nothing (bindings are in-scope facts only)
        idx.insert(sf(3, domain("other.htb"), ScopeStatus::PendingApproval));
        assert!(eval(&set, &idx, 3).is_empty());
        // corp.htb arrives later: reverse evaluation reaches both existing roots
        idx.insert(sf(4, domain("corp.htb"), ScopeStatus::InScope));
        let c = eval(&set, &idx, 4);
        assert_eq!(c.iter().map(|c| c.trigger_fact_id).collect::<Vec<_>>(), vec![1, 2]);
        assert!(c.iter().all(|c| c.bound_fact_ids == vec![4] && c.instance_key.ends_with("|domain=domain:corp.htb")));
        assert_eq!(c[0].instance_key, "http://10.0.0.5:80|domain=domain:corp.htb");
        assert_eq!(c[0].primary, c[0].instance_key, "no key_attrs: the refire key is the instance key");
        // box.htb after corp.htb: only the new binding's instances come back
        idx.insert(sf(5, domain("box.htb"), ScopeStatus::InScope));
        let c = eval(&set, &idx, 5);
        assert_eq!(c.len(), 2);
        assert!(c.iter().all(|c| c.bound_fact_ids == vec![5]));
        // evaluating a root now binds both domains (for_each), capped at max_bindings = 2
        idx.insert(sf(6, domain("third.htb"), ScopeStatus::InScope));
        let c = eval(&set, &idx, 1);
        assert_eq!(c.iter().map(|c| c.bound_fact_ids[0]).collect::<Vec<_>>(), vec![4, 5]);
        // for_each = false binds the newest only
        let newest = lanes(&VHOST_FUZZ.replace("for_each = true, max_bindings = 2", "for_each = false"));
        let c = eval(&newest, &idx, 1);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].bound_fact_ids, vec![6]);
    }

    const SMB_HOST: &str = r#"
[[lane]]
id = "smb-e4l"
why = "enum4linux"
when = { fact = "service", attrs = [{ attr = "canon", eq = "smb" }] }
dedup_on = "host"
modes = ["loud"]
tool = "enum4linux-ng"
cmd = ["enum4linux-ng", "-A", "-oJ", "{out}", "{host}"]
parser = "enum4linux_json"
"#;

    #[test]
    fn dedup_on_host_and_subject() {
        let set = lanes(SMB_HOST);
        let mut idx = FactIndex::new();
        idx.insert(sf(1, service("10.0.0.5", 139, "smb", "", ""), ScopeStatus::InScope));
        idx.insert(sf(2, service("10.0.0.5", 445, "smb", "", ""), ScopeStatus::InScope));
        let (a, b) = (eval(&set, &idx, 1), eval(&set, &idx, 2));
        assert_eq!(a[0].instance_key, "10.0.0.5");
        assert_eq!(a[0].instance_key, b[0].instance_key, "one run per host, not per port");
        let per_port = lanes(&SMB_HOST.replace("dedup_on = \"host\"", "dedup_on = \"trigger\""));
        assert_ne!(eval(&per_port, &idx, 1)[0].instance_key, eval(&per_port, &idx, 2)[0].instance_key);
        assert_eq!(eval(&per_port, &idx, 1)[0].instance_key, "10.0.0.5|139|tcp");
        let per_subject = lanes(&SMB_HOST.replace("dedup_on = \"host\"", "dedup_on = \"subject\""));
        assert_eq!(eval(&per_subject, &idx, 2)[0].instance_key, "ip:10.0.0.5");
    }

    const SEARCHSPLOIT: &str = r#"
[[lane]]
id = "searchsploit"
why = "known exploits"
when = { fact = "service", attrs = [{ attr = "product", exists = true }] }
key_attrs = ["product", "version"]
modes = ["loud", "stealth"]
target = "none"
tool = "searchsploit"
cmd = ["searchsploit", "-j", "{query_terms}"]
parser = "searchsploit_json"
"#;

    #[test]
    fn key_attrs_make_a_refined_fact_a_new_instance() {
        let set = lanes(SEARCHSPLOIT);
        let mut idx = FactIndex::new();
        idx.insert(sf(1, service("10.0.0.5", 445, "smb", "", ""), ScopeStatus::InScope));
        assert!(eval(&set, &idx, 1).is_empty(), "no product yet");
        idx.insert(sf(1, service("10.0.0.5", 445, "smb", "Samba smbd", "4"), ScopeStatus::InScope));
        let k1 = eval(&set, &idx, 1).remove(0);
        idx.insert(sf(1, service("10.0.0.5", 445, "smb", "Samba smbd", "4"), ScopeStatus::InScope));
        assert_eq!(eval(&set, &idx, 1)[0].instance_key, k1.instance_key, "same values, same instance");
        idx.insert(sf(1, service("10.0.0.5", 445, "smb", "Samba smbd", "4.15.13"), ScopeStatus::InScope));
        let k2 = eval(&set, &idx, 1).remove(0);
        assert_ne!(k1.instance_key, k2.instance_key);
        assert_eq!(k1.primary, k2.primary, "refires are counted per (lane, primary)");
        assert!(k1.instance_key.starts_with("10.0.0.5|445|tcp#"));
        assert_eq!(k1.max_refires, 3);
    }

    const EVIDENCE: &str = r#"
[[lane]]
id = "dns-resolve"
why = "resolve names through in-scope resolvers"
when = { fact = "hostname" }
modes = ["loud", "stealth"]
evidence = true
class = "osint"
target = "dns"
egress = "target_osint"
tool = "dnsx"
cmd = ["dnsx", "-l", "{list}", "-a", "-resp", "-j", "-o", "{out}", "{resolvers}"]
parser = "dnsx_jsonl"

[[lane]]
id = "name-probe"
why = "a non-evidence lane on names"
when = { fact = "hostname" }
modes = ["loud"]
target = "name"
tool = "httpx"
cmd = ["httpx", "-l", "{list}", "-j"]
parser = "httpx_jsonl"
needs_name_resolution = true

[[lane]]
id = "third-party-probe"
why = "only for approved third parties"
when = { fact = "hostname" }
modes = ["loud"]
scope = "approved_third_party"
target = "name"
tool = "httpx"
cmd = ["httpx", "-l", "{list}", "-j"]
parser = "httpx_jsonl"
needs_name_resolution = true

[[lane]]
id = "tls-evidence"
why = "one handshake for the candidate's cert org"
when = { fact = "host" }
modes = ["loud", "stealth"]
evidence = true
class = "osint"
target = "host"
tool = "tlsx"
cmd = ["tlsx", "-u", "{host_url}:443", "-j", "-san", "-cn", "-so"]
parser = "tlsx_jsonl"
"#;

    fn name(n: &str) -> Fact {
        Fact::Hostname(Hostname { fqdn: n.into(), via: BTreeSet::from([HostnameSource::Redirect]) })
    }

    fn fired(set: &LaneSet, f: StoredFact) -> Vec<String> {
        let mut idx = FactIndex::new();
        let id = f.id;
        idx.insert(f);
        eval(set, &idx, id).into_iter().map(|c| c.lane_id).collect()
    }

    #[test]
    fn evidence_lanes_fire_on_pending_never_on_out_of_scope_or_third_party_r5() {
        let set = lanes(EVIDENCE);
        assert_eq!(fired(&set, sf(1, name("box.htb"), ScopeStatus::InScope)), vec!["dns-resolve", "name-probe", "third-party-probe"]);
        assert_eq!(fired(&set, sf(1, name("box.htb"), ScopeStatus::PendingApproval)), vec!["dns-resolve"]);
        assert!(fired(&set, sf(1, name("box.htb"), ScopeStatus::OutOfScope)).is_empty());
        assert!(fired(&set, sf(1, name("cdn.example.net"), ScopeStatus::ThirdParty)).is_empty(), "an unapproved third party fires nothing");
        let mut approved = sf(1, name("cdn.example.net"), ScopeStatus::ThirdParty);
        approved.scope_reason = "approved:provider:cloudflare".into();
        assert_eq!(fired(&set, approved), vec!["third-party-probe"], "an approved third party: never an evidence lane");
        // the evidence probe parks on an Endpoint approval unless --evidence-probes
        let probe = set.get("tls-evidence").unwrap();
        assert!(parks_on_endpoint(probe, false) && !parks_on_endpoint(probe, true));
        assert!(!parks_on_endpoint(set.get("dns-resolve").unwrap(), false));
        let host = Fact::Host(Host { ip: ip("203.0.113.7"), provider: None, cdn: false });
        assert_eq!(fired(&set, sf(2, host.clone(), ScopeStatus::PendingApproval)), vec!["tls-evidence"]);
        assert!(fired(&set, sf(2, host, ScopeStatus::ThirdParty)).is_empty());
    }

    #[test]
    fn depth_mode_post_access_and_fallbacks() {
        let set = lanes(EVIDENCE);
        let mut deep = sf(1, name("a1.box.htb"), ScopeStatus::InScope);
        deep.rec.depth = 7;
        assert!(fired(&set, deep).is_empty(), "past max_depth: stored, fires nothing");
        let mut idx = FactIndex::new();
        idx.insert(sf(1, name("box.htb"), ScopeStatus::InScope));
        let stealth = EvalCtx { mode: Mode::Stealth, ..LOUD };
        let ids: Vec<String> = evaluate(&set, &stealth, &up(1), &idx).into_iter().map(|c| c.lane_id).collect();
        assert_eq!(ids, vec!["dns-resolve"], "loud-only lanes don't exist in stealth");
        assert!(evaluate(&set, &LOUD, &up(99), &idx).is_empty(), "unknown fact id");

        let post = lanes(&SMB_HOST.replace("modes = [\"loud\"]", "modes = [\"loud\"]\npost_access = true"));
        let mut idx = FactIndex::new();
        idx.insert(sf(1, service("10.0.0.5", 445, "smb", "", ""), ScopeStatus::InScope));
        assert_eq!(eval(&post, &idx, 1).len(), 1);
        idx.insert(sf(2, Fact::Handoff(Handoff { subject: "10.0.0.5".into(), reason: HandoffReason::Password, fact_id: 9 }), ScopeStatus::InScope));
        assert!(eval(&post, &idx, 1).is_empty(), "post_access lanes stop once the subject is handed off");

        let fb = lanes(
            r#"
[[lane]]
id = "tcp-sweep-loud"
why = "sweep"
when = { fact = "host" }
modes = ["loud"]
tool = "naabu"
cmd = ["naabu", "-host", "{host}", "-j"]
parser = "naabu_jsonl"

[[lane]]
id = "tcp-sweep-fallback"
why = "nmap when the sweep failed"
when = { fact = "host" }
fallback_for = { lane = "tcp-sweep-loud", on = ["failed", "tool_unavailable"] }
modes = ["loud", "stealth"]
tool = "nmap"
cmd = ["nmap", "-Pn", "-n", "-sT", "-oX", "{out}", "{host}"]
parser = "nmap_xml"
"#,
        );
        let mut idx = FactIndex::new();
        idx.insert(sf(1, Fact::Host(Host { ip: ip("10.0.0.5"), provider: None, cdn: false }), ScopeStatus::InScope));
        assert_eq!(eval(&fb, &idx, 1).into_iter().map(|c| c.lane_id).collect::<Vec<_>>(), vec!["tcp-sweep-loud"]);
        assert_eq!(fallbacks(&fb, &LOUD, "tcp-sweep-loud", LaneState::ToolUnavailable, 1, &idx).len(), 1);
        assert!(fallbacks(&fb, &LOUD, "tcp-sweep-loud", LaneState::Done, 1, &idx).is_empty());
        assert!(fallbacks(&fb, &LOUD, "other", LaneState::Failed, 1, &idx).is_empty());
    }

    #[test]
    fn for_each_attr_gives_one_instance_per_element() {
        let set = lanes(
            r#"
[[lane]]
id = "vulnx"
why = "cves per cpe"
when = { fact = "service", attrs = [{ attr = "cpe", exists = true }] }
for_each_attr = "cpe"
modes = ["loud"]
target = "none"
egress = "vuln_meta"
tool = "vulnx"
cmd = ["vulnx", "search", "--cpe", "{cpe23}", "--json"]
parser = "vulnx_json"
"#,
        );
        let mut s = service("10.0.0.5", 80, "http", "Apache httpd", "2.4.49");
        if let Fact::Service(x) = &mut s {
            x.cpe = BTreeSet::from(["cpe:/a:apache:http_server:2.4.49".into(), "cpe:/a:odd|pipe:x".into()]);
        }
        let mut idx = FactIndex::new();
        idx.insert(sf(1, s, ScopeStatus::InScope));
        let c = eval(&set, &idx, 1);
        assert_eq!(c.len(), 2);
        let els: Vec<String> = c.iter().map(|c| for_each_element(&c.instance_key).unwrap()).collect();
        assert_eq!(els, vec!["cpe:/a:apache:http_server:2.4.49", "cpe:/a:odd|pipe:x"]);
        assert_ne!(c[0].primary, c[1].primary, "each element counts its own refires");
        assert_eq!(for_each_element("10.0.0.5|80|tcp"), None);
    }

    /// The store path end to end with real rows (foreign keys are enforced): upsert facts, rebuild the index
    /// from the store, evaluate, claim; a second claim is a no-op, and refires stop at `max_refires`.
    #[tokio::test]
    async fn claims_go_through_the_store_with_real_rows() {
        let dir = tempfile::tempdir().unwrap();
        let store = StoreHandle::open(&dir.path().join("beskar-v2.db")).unwrap();
        let eng = store.create_engagement(Some("t4".into())).await.unwrap();
        let rec = |fact: Fact, scope: ScopeStatus| FactRecord { fact, prov: Provenance { parser: "nmap_xml".into(), ..Default::default() }, confidence: Confidence::Observed, depth: 0, scope };
        let res = store
            .upsert_facts(eng, vec![rec(service("10.0.0.5", 445, "smb", "Samba smbd", "4"), ScopeStatus::InScope), rec(port("10.0.0.5", 22), ScopeStatus::PendingApproval)])
            .await
            .unwrap();
        let mut idx = FactIndex::new();
        for f in store.query_facts(FactQuery { eng, ..Default::default() }).await.unwrap() {
            idx.insert(f);
        }
        let ctx = EvalCtx { eng, mode: Mode::Loud, max_depth: 6 };
        let set = lanes(&format!("{}{}{}", SEARCHSPLOIT, SMB_HOST, SVC_ID));
        let claims = evaluate(&set, &ctx, &res[0], &idx);
        assert_eq!(claims.iter().map(|c| c.lane_id.as_str()).collect::<Vec<_>>(), vec!["searchsploit", "smb-e4l"]);
        for c in &claims {
            assert!(store.claim_lane_run(c.clone()).await.unwrap().is_some(), "{}", c.lane_id);
            assert!(store.claim_lane_run(c.clone()).await.unwrap().is_none(), "already claimed");
        }
        // the pending port fires nothing until its scope flips (Unchanged novelty, new scope)
        assert!(evaluate(&set, &ctx, &res[1], &idx).is_empty());
        store.set_scope(res[1].fact_id, ScopeStatus::InScope, "explicit").await.unwrap();
        let mut idx = FactIndex::new();
        for f in store.query_facts(FactQuery { eng, ..Default::default() }).await.unwrap() {
            idx.insert(f);
        }
        let flip = UpsertResult { novelty: Novelty::Unchanged, scope: ScopeStatus::InScope, ..res[1].clone() };
        let c = evaluate(&set, &ctx, &flip, &idx);
        assert_eq!(c.len(), 1);
        assert!(store.claim_lane_run(c[0].clone()).await.unwrap().is_some());
        // refires: the first instance plus max_refires = 3 refined versions, then nothing
        let mut accepted = 0;
        for v in ["4.1", "4.2", "4.3", "4.4", "4.5"] {
            let r = store.upsert_facts(eng, vec![rec(service("10.0.0.5", 445, "smb", "Samba smbd", v), ScopeStatus::InScope)]).await.unwrap();
            assert!(matches!(r[0].novelty, Novelty::Changed { .. }));
            let mut idx = FactIndex::new();
            for f in store.query_facts(FactQuery { eng, ..Default::default() }).await.unwrap() {
                idx.insert(f);
            }
            for c in evaluate(&set, &ctx, &r[0], &idx).into_iter().filter(|c| c.lane_id == "searchsploit") {
                if store.claim_lane_run(c).await.unwrap().is_some() {
                    accepted += 1;
                }
            }
        }
        assert_eq!(accepted, 3, "1 original + 3 refires");
    }
}
