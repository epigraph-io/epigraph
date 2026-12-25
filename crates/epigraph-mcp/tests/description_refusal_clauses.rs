//! Every refusal a caller can hit stays in its tool's description.
//!
//! A trim of a description (`tool_description_budget.rs` now holds only
//! loose backstops, 3,000 characters per tool, ruling b5a6b4b5) moves
//! mechanics to docs/architecture/mcp-tool-reference.md. A refusal is not
//! mechanics: an agent reads only `tools/list`, so a call the server refuses
//! must be named where the agent looks before calling. The first trim to the cap dropped
//! the clauses below while the server kept enforcing every one of them; this
//! file pins them so the next trim cannot drop them again. The visibility
//! rule `find_agent` states is pinned for the same reason: a shortened rule
//! told callers a person was hidden from readers who can in fact see it.
//!
//! Each needle is a phrase of the contract, not a whole sentence, so the
//! wording around it may still be trimmed. Asserted against
//! `EpiGraphMcpFull::all_tools_json()`, the same router-derived JSON
//! `tools/list` serves. No DB.

use epigraph_mcp::EpiGraphMcpFull;

/// (tool, phrase its description must carry, what the phrase tells a caller).
const CLAUSES: &[(&str, &str, &str)] = &[
    (
        "update_with_evidence",
        "one you can read but not write is refused",
        "a readable group-private claim the caller cannot write is refused",
    ),
    // Ownership P1 replaced the stdio 'resolved' gate (author, same operator,
    // or a declared signer) with the owner group's rule on every transport.
    (
        "update_with_evidence",
        "an author outside that group is refused",
        "label control is the owner group's, not authorship",
    ),
    (
        "update_labels",
        "Authorship alone is not write authority",
        "label control is the owner group's, not authorship",
    ),
    (
        "update_labels",
        "data.rule=\"not_claim_writer\"",
        "the coded refusal a caller without owner-group control gets",
    ),
    (
        "patch_claim",
        "authorship alone is not write authority",
        "patch control is the owner group's, not authorship",
    ),
    (
        "patch_claim",
        "data.rule=\"not_claim_writer\"",
        "the coded refusal a caller without owner-group control gets",
    ),
    (
        "publish_event",
        "the server records itself",
        "a type the server records itself is refused with EVT01",
    ),
    (
        "retract_claim",
        "data.rule=\"not_claim_admin\"",
        "a writer of the owning group may not retract: it needs an admin",
    ),
    (
        "ingest_document_inline",
        "(a `$` in one is refused)",
        "a label containing `$` is refused",
    ),
    (
        "ingest_document",
        "this server refuses to replace a name-derived author",
        "a name-derived author is never replaced",
    ),
    (
        "report_hierarchical_outcome",
        "(refused if it has none)",
        "a non-owner reporter with no group is refused",
    ),
    (
        "submit_bug_report",
        "(or are a system agent)",
        "a system agent may not file a bug report",
    ),
    (
        "store_workflow",
        "which is provenance and grants nothing: only a live writer of the owner group",
        "who may change a workflow or add a generation (the submitter grants nothing)",
    ),
    (
        "store_workflow",
        "parent_canonical_name is checked against the parent row it links",
        "a parent_canonical_name that does not match its parent row is refused",
    ),
    (
        "store_workflow",
        "A refusal writes nothing",
        "a refused store leaves no partial rows",
    ),
    (
        "mark_duplicate",
        "(authorship is not enough)",
        "authoring the claim does not admit the mark",
    ),
    (
        "mark_duplicate",
        "data.rule=\"not_claim_writer\"",
        "the refusal's machine-readable rule",
    ),
    (
        "mark_duplicate",
        "already retired (superseded, retracted or deprecated) is refused",
        "a claim another act retired is not marked a duplicate",
    ),
    (
        "supersede_claim",
        "(authorship is not enough)",
        "authoring the claim does not admit the supersede",
    ),
    (
        "supersede_claim",
        "data.rule=\"not_claim_writer\"",
        "the refusal's machine-readable rule",
    ),
    (
        "supersede_claim",
        "data.error=\"borrow_server_cannot_write_group\"",
        "a claims:admin borrow onto a group the server's agent cannot write either",
    ),
    (
        "find_agent",
        "or made a public assertion",
        "a person who made a public assertion is visible to everyone",
    ),
    (
        "find_agent",
        "or countersigned",
        "readers of what a person countersigned may see it",
    ),
    (
        "find_agent",
        "kind unknown, no roles",
        "how a hidden person is rendered",
    ),
];

fn description(name: &str) -> String {
    EpiGraphMcpFull::all_tools_json()
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .find(|t| t["name"] == name)
        .unwrap_or_else(|| panic!("{name} is registered on the router"))["description"]
        .as_str()
        .unwrap_or_else(|| panic!("{name} has a description"))
        .to_string()
}

#[test]
fn every_refusal_clause_is_in_its_tools_description() {
    let missing: Vec<String> = CLAUSES
        .iter()
        .filter(|(tool, needle, _)| !description(tool).contains(needle))
        .map(|(tool, needle, why)| format!("`{tool}` lacks {needle:?} ({why})"))
        .collect();
    assert!(
        missing.is_empty(),
        "a tool description dropped a refusal or visibility clause the server still \
         enforces; trim other wording instead:\n  {}",
        missing.join("\n  ")
    );
}
