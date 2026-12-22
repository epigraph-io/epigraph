//! The label-family dedup tools are removed from the kernel (backlog
//! 1b77ddf8): planning which items of an index are duplicates belongs to the
//! feature that keeps the index. None of the five names is served, mapped to a
//! scope, or recommended by another tool's schema. The primitives they were
//! built on, `mark_duplicate`, `unmark_duplicate` and `update_labels`, stay.
//!
//! No DB: asserted against the router-derived tool JSON `tools/list` serves
//! and the static scope map. A stale call takes the dispatch path
//! `theme_cluster_retired_dispatch.rs` drives.

use epigraph_mcp::EpiGraphMcpFull;

/// The five tools backlog 1b77ddf8 removed.
const REMOVED: [&str; 5] = [
    "plan_label_dedup",
    "probe_label_dedup",
    "apply_label_dedup",
    "revert_label_dedup",
    "label_dedup_index_view",
];

/// The primitives that stay.
const KEPT: [&str; 3] = ["mark_duplicate", "unmark_duplicate", "update_labels"];

fn tools() -> Vec<serde_json::Value> {
    EpiGraphMcpFull::all_tools_json()
        .as_array()
        .expect("all_tools_json returns an array")
        .clone()
}

fn names() -> Vec<String> {
    tools()
        .iter()
        .filter_map(|t| t.get("name").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect()
}

#[test]
fn the_removed_tools_are_not_served() {
    let served = names();
    for name in REMOVED {
        assert!(
            !served.iter().any(|n| n == name),
            "{name} must not be registered on the router; served: {served:?}"
        );
    }
    for name in KEPT {
        assert!(
            served.iter().any(|n| n == name),
            "{name} must still be served"
        );
    }
}

/// An unmapped tool fails closed at the HTTP scope gate.
#[test]
fn the_removed_tools_have_no_scope_mapping() {
    for name in REMOVED {
        assert_eq!(
            epigraph_mcp::scope_map::required_scope(name),
            None,
            "{name} must have no SCOPE_MAP row"
        );
    }
    // Calibration: a kept tool is still mapped, so `None` above is the removal
    // and not a broken lookup.
    for name in KEPT {
        assert!(
            epigraph_mcp::scope_map::required_scope(name).is_some(),
            "{name} must still have a SCOPE_MAP row"
        );
    }
}

/// Nothing an agent reads may still point it at the removed family, by a tool
/// name or by `label_dedup` in any other form.
#[test]
fn no_served_schema_names_the_removed_family() {
    let all = tools();
    assert!(all.len() > KEPT.len(), "the manifest is empty");
    for t in all {
        let text = t.to_string();
        assert!(
            !text.contains("label_dedup"),
            "{}'s served schema still names label dedup: {text}",
            t["name"]
        );
    }
}
