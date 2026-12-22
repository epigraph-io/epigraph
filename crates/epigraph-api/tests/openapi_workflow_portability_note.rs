//! The OpenAPI document must say what the REST workflow reads promise about
//! the portability marker (backlog 893cb6d6), which is less than the MCP tools
//! do: `GET /api/v1/workflows/hierarchical/search` takes no portability
//! filter, by design, and the `metadata.portability` it returns is the raw
//! stored text, not checked against the plan, so not a guarantee that the
//! plan runs in any harness.

use epigraph_api::openapi::openapi_spec;

/// `text` with its doc-comment line wraps collapsed.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn hierarchical_search_documents_that_the_marker_is_raw_and_unfiltered() {
    let spec = serde_json::to_value(openapi_spec()).expect("spec serializes");
    let get = &spec["paths"]["/api/v1/workflows/hierarchical/search"]["get"];
    let d = get["description"]
        .as_str()
        .map(one_line)
        .unwrap_or_else(|| panic!("hierarchical search carries a description: {get}"));
    for needle in [
        "takes no portability filter",
        "features of the MCP tools",
        "`metadata.portability`",
        "raw stored text, not a guarantee",
        "`start_workflow_run`",
    ] {
        assert!(d.contains(needle), "it must say {needle:?}; got: {d}");
    }

    assert!(
        !get["parameters"]
            .as_array()
            .expect("parameters")
            .iter()
            .any(|p| p["name"] == "portability"),
        "no portability parameter is documented, because none is read"
    );

    let field = spec["components"]["schemas"]["HierarchicalWorkflowResult"]["properties"]
        ["metadata"]["description"]
        .as_str()
        .map(one_line)
        .expect("the returned metadata field carries a description");
    assert!(
        field.contains("portability") && field.contains("raw stored text"),
        "{field}"
    );
}
