//! Every tool description opens with a sentence saying plainly what the tool
//! does.
//!
//! Tool search ranks a tool by its description and an agent skims the first
//! sentence to decide whether to load the rest (MCP clients use progressive
//! disclosure). An opening that leads with a caveat ("READ-ONLY", "Admin
//! only"), a mechanic ("Phase 1 of ..."), a bare count ("Up to 1000 ...") or a
//! noun phrase ("The ... view") hides what the call does from both (backlog
//! 979ff4dd). The caveat still belongs in the description, after the opening.
//!
//! One opening is a deliberate exception: a deprecated alias leads with
//! "DEPRECATED: use <replacement>", so tool search steers an agent to the
//! replacement instead of the alias (`get_provenance_chain`, pinned by
//! `provenance_chain_tool.rs`).
//!
//! Asserted against `EpiGraphMcpFull::all_tools_json()`, the same
//! router-derived JSON `tools/list` serves. No DB.

use epigraph_mcp::EpiGraphMcpFull;

/// Openings that lead with something other than what the tool does, each with
/// the reason. A description may still carry these words later on.
const NOT_AN_OPENING: &[(&str, &str)] = &[
    ("READ-ONLY", "a caveat"),
    ("WRITE-ONLY", "a caveat"),
    ("Admin only", "a caveat"),
    ("MOVED", "a caveat"),
    ("FAST PATH", "a caveat"),
    ("Requires", "a precondition"),
    ("Refused", "a refusal"),
    ("Only ", "a restriction"),
    ("Over HTTP", "a transport rule"),
    ("On stdio", "a transport rule"),
    ("Idempotent", "a property of the call"),
    ("All-or-nothing", "a property of the call"),
    ("Phase ", "a step of a flow"),
    ("Multi-hop", "a noun phrase"),
    ("Up to ", "a count"),
    ("The ", "a noun phrase"),
    ("A ", "a noun phrase"),
    ("An ", "a noun phrase"),
    ("Note", "a caveat"),
    ("NOTE", "a caveat"),
    ("Use ", "advice about another call"),
];

/// Tools whose opening was rewritten to say what they do, with the opening
/// each now has.
const OPENINGS: &[(&str, &str)] = &[
    ("consolidate_claims", "Combine 2..=20 claims in one of three explicit modes: identity marks restatements as duplicates of a survivor, merge replaces them with one synthesized claim, abstract adds one more general claim above them."),
    ("ingest_document_spine", "Ingest the structure of a document (thesis, sections and paragraphs) from a DocumentExtraction with EMPTY atoms"),
    ("batch_link_epistemic", "Create up to 1000 link_epistemic edges in one call, under link_epistemic's rules."),
    ("claim_context", "Read the document context of ONE claim, looked up by id:"),
    ("get_theme", "Read the detail of ONE theme (READ-ONLY):"),
    ("list_themes", "List the themes of the theme layer, page by page (READ-ONLY):"),
    ("label_dedup_index_view", "List up to 100 canonical claims by id, each with every claim marked a duplicate of it"),
    ("link_agent_identity", "Link a document ingest's person author record to the registered human it is, so get_agent and find_agent show one person."),
    ("unlink_agent_identity", "End a link_agent_identity link"),
    ("traverse", "Walk the graph from a starting node of any entity type (multi-hop)."),
    ("embedding_neighborhood_density", "Measure how densely claims cluster around a free-text query:"),
];

fn tools() -> Vec<(String, String)> {
    EpiGraphMcpFull::all_tools_json()
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .map(|t| {
            (
                t["name"]
                    .as_str()
                    .expect("every tool has a name")
                    .to_string(),
                t["description"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// The opening phrase of `d` that `NOT_AN_OPENING` refuses, if any.
fn bad_opening(d: &str) -> Option<&'static (&'static str, &'static str)> {
    NOT_AN_OPENING.iter().find(|(p, _)| d.starts_with(p))
}

#[test]
fn every_description_opens_with_what_the_tool_does() {
    let all = tools();
    assert!(
        all.len() > 100,
        "CALIBRATION: only {} tools listed",
        all.len()
    );
    let offenders: Vec<String> = all
        .iter()
        .filter_map(|(name, d)| {
            bad_opening(d).map(|(p, why)| {
                let head: String = d.chars().take(80).collect();
                format!("`{name}` opens with {p:?} ({why}): {head:?}")
            })
        })
        .collect();
    assert!(
        offenders.is_empty(),
        "a description's first sentence must say plainly what the tool does; move \
         the caveat after it:\n  {}",
        offenders.join("\n  ")
    );
}

#[test]
fn the_rewritten_openings_stay() {
    let all = tools();
    let missing: Vec<String> = OPENINGS
        .iter()
        .filter(|(tool, opening)| {
            let (_, d) = all
                .iter()
                .find(|(n, _)| n == tool)
                .unwrap_or_else(|| panic!("{tool} is registered"));
            !d.starts_with(opening)
        })
        .map(|(tool, opening)| format!("`{tool}` does not open with {opening:?}"))
        .collect();
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

/// The opening check must be able to fail, and must not refuse an opening
/// that says what the tool does.
#[test]
fn the_opening_check_refuses_caveats_and_admits_verbs() {
    for d in [
        "READ-ONLY detail for ONE theme.",
        "Admin only: end a link.",
        "Phase 1 of the two-phase ingest.",
        "Up to 1000 edges per call.",
        "The label-dedup index view.",
    ] {
        assert!(bad_opening(d).is_some(), "admitted {d:?}");
    }
    for d in [
        "Read ONE theme (READ-ONLY).",
        "Link two records. Admin only.",
        "Semantic search over every embedded claim.",
        "Quick-store a memory as a testimonial claim.",
        "DEPRECATED: use get_provenance with shape=\"chain\".",
    ] {
        assert!(bad_opening(d).is_none(), "refused {d:?}");
    }
}

/// A tool this server always refuses (its work MOVED to an operator CLI) says
/// so in its second sentence, right after the opening, so an agent that reads
/// only the first lines does not call it expecting it to run.
#[test]
fn a_moved_tool_says_so_right_after_its_opening() {
    let mut seen = 0;
    for (name, d) in tools() {
        if let Some(at) = d.find("MOVED:") {
            seen += 1;
            let second = d.find(". ").map(|i| i + 2);
            assert_eq!(
                second,
                Some(at),
                "`{name}`'s MOVED refusal must be its second sentence: {d}"
            );
        }
    }
    assert!(
        seen >= 3,
        "CALIBRATION: expected at least 3 MOVED tools, found {seen}"
    );
}
