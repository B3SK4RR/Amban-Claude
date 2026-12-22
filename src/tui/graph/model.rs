//! The fact to graph mapping. Pure: the caller reads rows from the store and calls this.
//! Nodes are facts of kinds host, port, service, vhost, share, loot and cred; a port with a service of the
//! same identity (`ip|port|proto`) folds into the service node. Other kinds are not nodes: edges pass through
//! them to the nearest node-kind ancestor. An edge runs from the trigger fact of the lane run (a fact's
//! `run_id`) to the fact it produced. A running lane with no product node yet is drawn as a `lane` node.
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use super::{EdgeState, GraphEdge, GraphNode, NodeState};
use crate::fact::{FactKind, ScopeStatus};
use crate::sched::LaneState;

/// One fact as the graph reads it (a `facts` row plus the two display lines).
#[derive(Clone, Debug, PartialEq)]
pub struct FactRow {
    pub id: i64,
    pub kind: FactKind,
    /// `facts.identity`, e.g. `10.129.100.177|445|tcp`
    pub identity: String,
    /// first line (`445/tcp smb`, `share Public`, `IT/deploy.ps1`, `svc_backup`); the graph runs
    /// it through [`display_line`]
    pub label: String,
    /// second line (`Samba smbd 4`, `READ · null`, `loot · 3.4K`), through [`display_line`] too
    pub sub: String,
    pub scope: ScopeStatus,
    /// `facts.run_id`: the run that produced the fact (`None` for the seed and operator input)
    pub run_id: Option<i64>,
    /// the engagement's seed
    pub seed: bool,
    /// access was refused (a share that denied the null session, …)
    pub denied: bool,
}

/// One lane run as the graph reads it.
#[derive(Clone, Debug, PartialEq)]
pub struct LaneRunRow {
    pub id: i64,
    pub lane_id: String,
    pub trigger_fact_id: i64,
    /// `lane_runs.run_id`
    pub run_id: Option<i64>,
    pub state: LaneState,
    /// progress for a running lane (`1.2k / 30k`), the sub-line of its lane node
    pub progress: String,
}

/// What [`super::ChaseGraph::sync`] and [`super::ChaseGraph::set_lane_names`] take.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChaseModel {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    /// lane-run id → lane id (the edges carry it too, in `GraphEdge::lane`)
    pub lane_names: Vec<(i64, String)>,
}

/// Display cap for one node line, in characters.
const LINE_CHARS: usize = 256;

/// A node's display line: sanitised first (escape sequences, controls, bidi overrides;
/// newlines and tabs as spaces), then percent-escapes decoded for reading, so a Redis key's loot
/// file `forge%3Asso%3Abackend` reads `forge:sso:backend`. A `%XX` sequence is decoded only into a
/// printable character: one that would decode to a control, a bidi control or invalid UTF-8 stays
/// as written, so decoding never brings back anything sanitising removed. The result is scrubbed
/// once more, as a backstop.
pub fn display_line(s: &str) -> String {
    let flat = |t: &str| -> String { crate::fact::sanitize::clean_max(t.as_bytes(), LINE_CHARS).chars().map(|c| if c == '\n' || c == '\t' { ' ' } else { c }).collect() };
    flat(&pct_decode_printable(&flat(s)))
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

fn unsafe_char(c: char) -> bool {
    c.is_control() || c == '\u{fffd}' || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Decode `%XX` runs one character at a time, keeping the escape text of any byte sequence that
/// is not a printable UTF-8 character.
fn pct_decode_printable(s: &str) -> String {
    let b = s.as_bytes();
    let byte_at = |i: usize| -> Option<u8> { (b.get(i) == Some(&b'%')).then(|| Some(hex(*b.get(i + 1)?)? * 16 + hex(*b.get(i + 2)?)?)).flatten() };
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        let Some(lead) = byte_at(i) else {
            // copy one whole character of the (valid UTF-8) input
            let ch = s[i..].chars().next().unwrap_or('\u{fffd}');
            out.push(ch);
            i += ch.len_utf8().max(1);
            continue;
        };
        let width = match lead {
            0x00..=0x7f => 1,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 0,
        };
        let bytes: Option<Vec<u8>> = (width > 0).then(|| (0..width).map(|k| byte_at(i + 3 * k)).collect()).flatten();
        match bytes.as_deref().and_then(|v| std::str::from_utf8(v).ok()).and_then(|t| t.chars().next()).filter(|c| !unsafe_char(*c)) {
            Some(c) => {
                out.push(c);
                i += 3 * width;
            }
            None => {
                out.push_str(&s[i..i + 3]);
                i += 3;
            }
        }
    }
    out
}

fn is_node_kind(k: FactKind) -> bool {
    matches!(k, FactKind::Host | FactKind::Port | FactKind::Service | FactKind::Vhost | FactKind::Share | FactKind::Loot | FactKind::Cred)
}

/// Build the chase graph model from fact and lane-run rows.
pub fn chase_model(facts: &[FactRow], runs: &[LaneRunRow]) -> ChaseModel {
    let by_id: HashMap<i64, &FactRow> = facts.iter().map(|f| (f.id, f)).collect();
    let run_of: HashMap<i64, &LaneRunRow> = runs.iter().filter_map(|r| r.run_id.map(|x| (x, r))).collect();

    // a port folds into the service with the same identity
    let services: HashMap<&str, i64> = facts.iter().filter(|f| f.kind == FactKind::Service).map(|f| (f.identity.as_str(), f.id)).collect();
    let fold = |id: i64| -> i64 {
        match by_id.get(&id) {
            Some(f) if f.kind == FactKind::Port => services.get(f.identity.as_str()).copied().unwrap_or(id),
            _ => id,
        }
    };
    let is_node = |id: i64| by_id.get(&id).is_some_and(|f| is_node_kind(f.kind));
    // the nearest node-kind ancestor of a fact (itself if it is one), never `me`: a service's
    // trigger is usually its own port, so the walk goes on to whatever found the port
    let node_ancestor = |mut id: i64, me: i64| -> Option<i64> {
        for _ in 0..64 {
            if is_node(id) && fold(id) != me {
                return Some(fold(id));
            }
            let f = by_id.get(&id)?;
            let r = run_of.get(&f.run_id?)?;
            id = r.trigger_fact_id;
        }
        None
    };

    let mut out = ChaseModel::default();
    let mut names: HashSet<i64> = HashSet::new();
    let mut edge_seen: HashSet<(i64, i64)> = HashSet::new();
    let mut has_product: HashSet<i64> = HashSet::new();
    for f in facts {
        if !is_node_kind(f.kind) || fold(f.id) != f.id {
            continue;
        }
        let producer = f.run_id.and_then(|r| run_of.get(&r)).copied();
        // a folded port's producer counts for its service when the service has none
        let producer = producer.or_else(|| {
            facts.iter().find(|p| p.kind == FactKind::Port && p.identity == f.identity && f.kind == FactKind::Service).and_then(|p| p.run_id).and_then(|r| run_of.get(&r)).copied()
        });
        let ready_lane = producer.is_some_and(|r| r.state == LaneState::ReadyForWbird);
        let state = if f.seed {
            NodeState::Seed
        } else if f.scope == ScopeStatus::PendingApproval {
            NodeState::Pending
        } else if f.denied || matches!(f.scope, ScopeStatus::OutOfScope | ScopeStatus::ThirdParty) {
            NodeState::Denied
        } else if f.kind == FactKind::Cred || ready_lane {
            NodeState::Bounty
        } else {
            NodeState::Normal
        };
        let kind: &'static str = f.kind.into();
        out.nodes.push(GraphNode { fact_id: f.id, kind: kind.to_string(), label: display_line(&f.label), sub: display_line(&f.sub), state });
        if let Some(r) = producer {
            has_product.insert(r.id);
            if let Some(from) = node_ancestor(r.trigger_fact_id, f.id) {
                let es = if f.scope == ScopeStatus::PendingApproval {
                    EdgeState::PendingScope
                } else {
                    edge_state(r.state)
                };
                if edge_seen.insert((from, f.id)) {
                    out.edges.push(GraphEdge { from, to: f.id, lane_run: Some(r.id), lane: Some(r.lane_id.clone()), state: es });
                    if names.insert(r.id) {
                        out.lane_names.push((r.id, r.lane_id.clone()));
                    }
                }
            }
        }
    }
    // running lanes with no product node yet
    for r in runs {
        if r.state != LaneState::Running || has_product.contains(&r.id) {
            continue;
        }
        let id = -r.id.abs().max(1);
        let Some(from) = node_ancestor(r.trigger_fact_id, id) else { continue };
        out.nodes.push(GraphNode { fact_id: id, kind: "lane".into(), label: r.lane_id.clone(), sub: r.progress.clone(), state: NodeState::Normal });
        out.edges.push(GraphEdge { from, to: id, lane_run: Some(r.id), lane: Some(r.lane_id.clone()), state: EdgeState::Running });
        if names.insert(r.id) {
            out.lane_names.push((r.id, r.lane_id.clone()));
        }
    }
    out
}

fn edge_state(s: LaneState) -> EdgeState {
    match s {
        LaneState::Running | LaneState::Pending => EdgeState::Running,
        LaneState::ReadyForWbird => EdgeState::Bounty,
        LaneState::WaitingApproval => EdgeState::PendingScope,
        _ => EdgeState::Done,
    }
}

/// The network map's input from the same rows: every host fact (identity = its IP) with its
/// state as in [`chase_model`] and its count of open-port facts.
pub fn netmap_hosts(facts: &[FactRow]) -> Vec<(IpAddr, NodeState, u16)> {
    let mut out = Vec::new();
    for f in facts.iter().filter(|f| f.kind == FactKind::Host) {
        let Ok(ip) = f.identity.parse::<IpAddr>() else { continue };
        let prefix = format!("{}|", f.identity);
        let ports = facts.iter().filter(|p| p.kind == FactKind::Port && p.identity.starts_with(&prefix)).count();
        let state = if f.seed {
            NodeState::Seed
        } else if f.scope == ScopeStatus::PendingApproval {
            NodeState::Pending
        } else if f.denied || matches!(f.scope, ScopeStatus::OutOfScope | ScopeStatus::ThirdParty) {
            NodeState::Denied
        } else {
            NodeState::Normal
        };
        out.push((ip, state, u16::try_from(ports).unwrap_or(u16::MAX)));
    }
    out
}
