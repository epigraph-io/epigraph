//! The novelty gate's documented contract matches what it does
//! (backlog 430124ad, split 4/4 of 1d462f08).
//!
//! The module doc said "No HTTP claim-write route runs this gate" as if that
//! were an oversight, and the `submit_claim` / `memorize` descriptions said a
//! novelty-gate hit writes "nothing from this call". Both are stale: HTTP
//! `POST /api/v1/claims` is the raw write surface by decision (backlog
//! 9cd904df), so the gate is MCP policy, and a hit now CORROBORATES the
//! existing claim (an evidence row, its BBA and, since ownership spec P4, a
//! CORROBORATED edge rather than an AUTHORED one) instead of dropping the
//! submission.
//!
//! No database: the module doc is read from source, the descriptions from the
//! router metadata.

fn description(tool: &str) -> String {
    epigraph_mcp::EpiGraphMcpFull::all_tools_json()
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .find(|t| t["name"] == tool)
        .and_then(|t| t["description"].as_str())
        .unwrap_or_else(|| panic!("{tool} is registered with a description"))
        .to_string()
}

#[test]
fn the_module_doc_states_the_transport_ruling_and_the_outcomes() {
    let src = include_str!("../src/tools/novelty_gate.rs");
    let doc: String = src
        .lines()
        .take_while(|l| l.starts_with("//!") || l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !doc.contains(concat!("No HTTP claim-write route runs", " this gate")),
        "the module doc still presents the MCP-only gate as an oversight"
    );
    for needle in [
        "9cd904df",
        "deliberate raw write surface",
        "MCP policy",
        "corroborate",
        "flagged insert",
        "gate_skipped",
        "1d462f08",
    ] {
        assert!(doc.contains(needle), "the module doc must name {needle:?}");
    }
}

#[test]
fn submit_claim_and_memorize_state_the_corroboration_contract() {
    for tool in ["submit_claim", "memorize"] {
        let d = description(tool);
        assert!(
            !d.contains(concat!(
                "novelty_gate: nothing from this call",
                " is written"
            )) && !d.contains(concat!(
                "possibly another agent's): nothing from",
                " this call"
            )),
            "{tool}'s description still says a novelty-gate hit writes nothing: {d}"
        );
        for needle in [
            "your evidence corroborates it",
            "corroboration.refused",
            "gate_skipped",
            "HTTP POST /api/v1/claims runs no novelty gate",
        ] {
            assert!(
                d.contains(needle),
                "{tool}'s description must say {needle:?}; got: {d}"
            );
        }
    }
}

/// Ownership spec P4: a re-assertion (a novelty-gate attach, a content-hash
/// resubmit) is recorded as `CORROBORATED`, never as a second `AUTHORED`, and
/// every surface that describes it says so.
#[test]
fn the_corroboration_surfaces_name_the_corroborated_edge() {
    let src = include_str!("../src/tools/novelty_gate.rs");
    let doc: String = src
        .lines()
        .take_while(|l| l.starts_with("//!") || l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        doc.contains("`CORROBORATED` edge"),
        "the module doc must name the CORROBORATED edge a corroboration writes"
    );
    assert!(
        !doc.contains(concat!(
            "an `AUTHORED` edge marked",
            "\n//!   `corroboration: true`"
        )),
        "the module doc still says a corroboration writes AUTHORED"
    );
    for tool in ["submit_claim", "memorize", "batch_submit_claims"] {
        let d = description(tool);
        assert!(
            d.contains("CORROBORATED edge"),
            "{tool}'s description must name the CORROBORATED edge a repeat writes; got: {d}"
        );
        assert!(
            !d.contains(concat!("its BBA and an AUTHORED", " edge")),
            "{tool}'s description still says a corroboration writes AUTHORED: {d}"
        );
    }
    let d = description("memory_health_stats");
    assert!(
        d.contains("CORROBORATED for a corroboration or exact resubmit")
            && d.contains("AUTHORED before that verb existed"),
        "memory_health_stats must say it counts both the new and the legacy edge; got: {d}"
    );
}
