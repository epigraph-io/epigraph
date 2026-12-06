//! The three triple/entity read tools are not advertised (backlog 164ff184).
//!
//! No pipeline populates the triple/entity index, so `query_triples`,
//! `search_triples` and `entity_neighborhood` answered nothing while every
//! client paid for their descriptions in its tool list, and an agent that
//! called one could read the empty answer as evidence about the corpus. The
//! ruling on 164ff184: take them out of the MCP manifest and keep the layer
//! dormant (`tools::rdf`, the HTTP entity routes and the tables stay). A
//! revival goes through the ontology-aligned pilot (backlog d2b1de93).
//!
//! No database: the manifest is static router metadata.

const RETIRED: [&str; 3] = ["query_triples", "search_triples", "entity_neighborhood"];

#[test]
fn the_triple_tools_are_not_in_the_manifest() {
    let tools = epigraph_mcp::EpiGraphMcpFull::all_tools_json();
    let names: Vec<&str> = tools
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(
        names.len() > 50,
        "CALIBRATION: expected the full kernel tool list, got {}",
        names.len()
    );
    for tool in RETIRED {
        assert!(
            !names.contains(&tool),
            "{tool} is advertised again; it is dormant until the index is populated \
             (backlogs 164ff184, d2b1de93)"
        );
    }
}

/// A dormant tool keeps no scope row: a row for an unlisted tool is the
/// stale entry `scope_map`'s coverage test refuses, and keeping one would make
/// re-registering the tool look already reviewed.
#[test]
fn the_triple_tools_have_no_scope_row() {
    for tool in RETIRED {
        assert_eq!(
            epigraph_mcp::scope_map::required_scope(tool),
            None,
            "{tool} still has a SCOPE_MAP row"
        );
    }
}

/// The layer stays compiled: the tool functions remain reachable for tests
/// and for a revival, so taking the tools out of the router did not delete
/// them.
#[test]
fn the_rdf_tool_functions_stay_compiled() {
    let _ = epigraph_mcp::tools::rdf::query_triples;
    let _ = epigraph_mcp::tools::rdf::search_triples;
    let _ = epigraph_mcp::tools::rdf::entity_neighborhood;
}
