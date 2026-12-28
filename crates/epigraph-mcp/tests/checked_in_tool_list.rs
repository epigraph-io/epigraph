//! The checked-in MCP tool list equals the server's tool router (backlog
//! 2c0d2ea9).
//!
//! `GET /api/v1/mcp/tools` serves `crates/epigraph-service/catalog/mcp_tools.json`
//! (`epigraph_service::catalog::mcp_tools`), so that the HTTP API does not link
//! this crate. This test fails when the file and the router differ in any
//! tool, name, description or parameter schema.
//!
//! After adding, removing or changing a tool, or on a merge conflict in the
//! file, write it again and commit the result:
//!
//! ```text
//! EPIGRAPH_UPDATE_GOLDEN=1 cargo test -p epigraph-mcp --test checked_in_tool_list
//! ```

use std::collections::BTreeMap;
use std::path::PathBuf;

use epigraph_mcp::EpiGraphMcpFull;
use serde_json::Value;

const REGENERATE: &str =
    "EPIGRAPH_UPDATE_GOLDEN=1 cargo test -p epigraph-mcp --test checked_in_tool_list";

fn list_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../epigraph-service/catalog/mcp_tools.json")
}

/// Whether this run writes the file instead of checking it.
fn updating() -> bool {
    std::env::var_os("EPIGRAPH_UPDATE_GOLDEN").is_some()
}

/// `value` with every object's keys in sorted order. `serde_json` keeps
/// insertion order or sorts depending on a feature another crate in the build
/// may turn on, and the file must not depend on which crates were built.
fn sorted(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let keys: BTreeMap<String, Value> =
                map.into_iter().map(|(k, v)| (k, sorted(v))).collect();
            Value::Object(keys.into_iter().collect())
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
        other => other,
    }
}

fn render(tools: Value) -> String {
    serde_json::to_string_pretty(&sorted(tools)).expect("the tool list serializes") + "\n"
}

/// What differs between two tool lists, one line per tool, by name.
fn differences(file: &Value, router: &Value) -> Vec<String> {
    let by_name = |list: &Value| -> BTreeMap<String, Value> {
        list.as_array()
            .expect("a tool list is an array")
            .iter()
            .map(|t| {
                let name = t["name"].as_str().expect("a tool has a name");
                (name.to_string(), t.clone())
            })
            .collect()
    };
    let (file, router) = (by_name(file), by_name(router));
    let mut out = Vec::new();
    for (name, tool) in &router {
        match file.get(name) {
            None => out.push(format!("{name}: missing from the file")),
            Some(old) if old != tool => out.push(format!("{name}: changed")),
            Some(_) => {}
        }
    }
    for name in file.keys().filter(|n| !router.contains_key(*n)) {
        out.push(format!("{name}: in the file, not in the router"));
    }
    out
}

#[test]
fn the_checked_in_tool_list_equals_the_router() {
    let router = EpiGraphMcpFull::all_tools_json();
    let rendered = render(router.clone());
    let path = list_path();
    if updating() {
        std::fs::write(&path, &rendered)
            .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        return;
    }
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let file: Value = serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "{} is not JSON ({e}); write it again:\n\n    {REGENERATE}\n",
            path.display()
        )
    });
    let differences = differences(&file, &router);
    assert!(
        differences.is_empty(),
        "the checked-in MCP tool list differs from the server's router:\n  {}\n\
         Write it again and commit the result:\n\n    {REGENERATE}\n",
        differences.join("\n  ")
    );
    // Same tools, other bytes (order, spacing, a repeated entry): the next
    // person to write the file would get an unrelated diff.
    assert!(
        text == rendered,
        "{} holds the right tools but not the bytes the command writes:\n\n    {REGENERATE}\n",
        path.display()
    );
}

/// The API serves the file through `epigraph_service::catalog::mcp_tools`:
/// that is the same list, so the check above covers what a caller reads.
#[test]
fn the_service_crate_serves_the_checked_in_list() {
    if updating() {
        return; // the list compiled into this binary is the one being replaced
    }
    let served = Value::Array(epigraph_service::catalog::mcp_tools().to_vec());
    assert_eq!(
        differences(&served, &EpiGraphMcpFull::all_tools_json()),
        Vec::<String>::new()
    );
}

/// [`differences`] reports each kind of drift, and nothing on equal lists.
#[test]
fn every_kind_of_drift_is_reported() {
    let tool = |name: &str, description: &str| serde_json::json!({ "name": name, "description": description });
    let router = Value::Array(vec![tool("a", "one"), tool("b", "two"), tool("c", "three")]);
    let file = Value::Array(vec![tool("a", "one"), tool("b", "old"), tool("gone", "x")]);
    assert_eq!(
        differences(&file, &router),
        [
            "b: changed",
            "c: missing from the file",
            "gone: in the file, not in the router"
        ]
    );
    assert!(differences(&router, &router).is_empty());
}
