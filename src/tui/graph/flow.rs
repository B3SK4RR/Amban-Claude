//! The lane-trigger catalogue as a read-only flowchart: fact kind, rule (the lane's `when` pattern),
//! lane, drawn with the chase-graph renderer. A fallback lane hangs off the lane it backs up,
//! through a `fallback` rule node.
use std::collections::BTreeMap;

use serde_json::Value;

use super::{EdgeState, GraphEdge, GraphNode, NodeState};
use crate::lane::model::{AttrClause, LaneSet};

/// Synthetic id bases: the flowchart has no facts, so its nodes get ids in disjoint ranges.
const FACT_BASE: i64 = 1_000_000;
const RULE_BASE: i64 = 2_000_000;
const LANE_BASE: i64 = 3_000_000;

fn value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        o => o.to_string(),
    }
}

fn list(vs: &[Value]) -> String {
    let items: Vec<String> = vs.iter().take(4).map(value).collect();
    let more = if vs.len() > 4 { ",…" } else { "" };
    format!("{{{}{more}}}", items.join(","))
}

/// One `when_attrs` clause in a short readable form.
pub(crate) fn clause(c: &AttrClause) -> String {
    match c {
        AttrClause::Eq(a, v) => format!("{a}={}", value(v)),
        AttrClause::Ne(a, v) => format!("{a}≠{}", value(v)),
        AttrClause::In(a, vs) => format!("{a}∈{}", list(vs)),
        AttrClause::NotIn(a, vs) => format!("{a}∉{}", list(vs)),
        AttrClause::Exists(a) => format!("{a}?"),
        AttrClause::Absent(a) => format!("no {a}"),
        AttrClause::Matches(a, re) => format!("{a}~/{}/", re.as_str()),
        AttrClause::PortIn(ps) => {
            let items: Vec<String> = ps.iter().take(4).map(u16::to_string).collect();
            let more = if ps.len() > 4 { ",…" } else { "" };
            format!("port∈{{{}{more}}}", items.join(","))
        }
        AttrClause::Any(cs) => format!("({})", cs.iter().map(clause).collect::<Vec<_>>().join(" | ")),
    }
}

/// Nodes and edges of the trigger flowchart. Pure: the lane set is the only input.
pub fn trigger_flowchart(lanes: &LaneSet) -> (Vec<GraphNode>, Vec<GraphEdge>) {
    let mut nodes: Vec<GraphNode> = Vec::new();
    let mut edges: Vec<GraphEdge> = Vec::new();
    let mut facts: BTreeMap<&'static str, i64> = BTreeMap::new();
    let mut rules: BTreeMap<String, (i64, usize)> = BTreeMap::new();
    let lane_ids: BTreeMap<&str, i64> = lanes.lanes.iter().enumerate().map(|(i, l)| (l.id.as_str(), LANE_BASE + i as i64)).collect();

    for (i, lane) in lanes.lanes.iter().enumerate() {
        let lane_node = LANE_BASE + i as i64;
        let emits: Vec<&'static str> = lane.emits.iter().map(|k| <&'static str>::from(*k)).collect();
        let sub = if emits.is_empty() { lane.tool.clone() } else { format!("emits {}", emits.join(", ")) };
        nodes.push(GraphNode { fact_id: lane_node, kind: "lane".into(), label: lane.id.clone(), sub, state: NodeState::Normal });

        let (key, label, from) = match &lane.fallback_for {
            Some(fb) => {
                let parent = lane_ids.get(fb.lane.as_str()).copied();
                (format!("fallback:{}", fb.lane), format!("fallback for {}", fb.lane), parent)
            }
            None => {
                let kind: &'static str = lane.when.fact.into();
                let fact_node = *facts.entry(kind).or_insert_with(|| {
                    let id = FACT_BASE + nodes.len() as i64;
                    nodes.push(GraphNode { fact_id: id, kind: "fact".into(), label: kind.to_string(), sub: "fact".into(), state: NodeState::Normal });
                    id
                });
                let attrs: Vec<String> = lane.when.attrs.iter().map(clause).collect();
                let label = if attrs.is_empty() { format!("any {kind}") } else { attrs.join(" · ") };
                (format!("{kind}|{label}"), label, Some(fact_node))
            }
        };
        let next_rule = RULE_BASE + rules.len() as i64;
        let (rule_id, _) = *rules.entry(key).or_insert_with(|| {
            nodes.push(GraphNode { fact_id: next_rule, kind: "rule".into(), label, sub: String::new(), state: NodeState::Normal });
            if let Some(f) = from {
                edges.push(GraphEdge { from: f, to: next_rule, lane_run: None, lane: None, state: EdgeState::Done });
            }
            (next_rule, nodes.len() - 1)
        });
        edges.push(GraphEdge { from: rule_id, to: lane_node, lane_run: None, lane: None, state: EdgeState::Done });
    }
    // rule sub-lines: how many lanes each rule fires
    for (rule_id, at) in rules.values() {
        let n = edges.iter().filter(|e| e.from == *rule_id).count();
        nodes[*at].sub = if n == 1 { "1 lane".into() } else { format!("{n} lanes") };
    }
    (nodes, edges)
}
