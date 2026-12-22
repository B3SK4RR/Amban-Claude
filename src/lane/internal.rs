//! The internal-lane registry: lanes with `internal = true` run no process and skip the tool and
//! parser checks; the loader validates them against this list. There is one, `llm-suggest`.

pub const INTERNAL_LANES: &[&str] = &["llm-suggest"];

pub fn is_internal(lane_id: &str) -> bool {
    INTERNAL_LANES.contains(&lane_id)
}
