//! The `link_epistemic` tool description is the contract an agent reads before
//! it files an edge, so it must not promise a belief movement the engine does
//! not deliver (backlog 9e95689e, drain U028).
//!
//! The engine transmits a positive edge's source as a restricted interval
//! (`restrict_epistemic_positive`): its belief scaled by the edge factor, but
//! ALSO its disbelief (`1 - Pl`) and its open-world (frame-incompleteness)
//! mass, each scaled by the same factor. Measured through the production
//! `discount` + `combine_multiple` pipeline (supports, f = 0.80):
//!
//! - target [0.75, 1.0, ow 0] from a disbelieved source [0.0, 0.2, ow 0]:
//!   Bel 0.75 -> 0.5942, BetP 0.8750 -> 0.6932;
//! - target [0.70, 1.0, ow 0.30] from a frame-incomplete source
//!   [0.10, 1.0, ow 0.90] that carries no disbelief at all:
//!   Bel and BetP 0.70 -> 0.6320.
//!
//! So "these STRENGTHEN the target's belief" is false for Bel and for BetP.
//!
//! Since the description trim of backlog 12244c11 the contract is in two
//! parts: the served description states each rule in short and ends with a
//! pointer to `docs/architecture/mcp-tool-reference.md#link_epistemic`, and
//! that section carries the mechanism (the text the description carried
//! before the trim). Each rule below is pinned where it now lives; the
//! pointer is pinned too, so the long form stays reachable from the text an
//! agent reads.

fn link_epistemic_description() -> String {
    epigraph_mcp::server::EpiGraphMcpFull::static_tools()
        .iter()
        .find(|t| t.name == "link_epistemic")
        .and_then(|t| t.description.as_deref().map(str::to_string))
        .expect("link_epistemic is in the manifest and has a description")
}

const DOC: &str = "docs/architecture/mcp-tool-reference.md";

/// The `## link_epistemic` section of the reference doc (up to the next
/// `## ` heading), whitespace collapsed so a re-wrap does not move a needle.
fn reference_section() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(DOC);
    let doc = std::fs::read_to_string(&path).expect("the tool reference doc exists");
    let start = doc
        .find("\n## link_epistemic\n")
        .expect("the doc has a `## link_epistemic` section");
    let rest = &doc[start + 1..];
    let end = rest[3..].find("\n## ").map_or(rest.len(), |i| i + 3);
    rest[..end].split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The description points at its section, so the mechanism pinned there is
/// part of the contract an agent reaches.
fn assert_points_at_its_section(d: &str) {
    let pointer = format!("Details: {DOC}#link_epistemic");
    assert!(d.contains(&pointer), "description lacks {pointer:?}: {d}");
}

#[test]
fn link_epistemic_description_does_not_promise_positive_edges_raise_belief() {
    for (what, text) in [
        ("description", link_epistemic_description()),
        ("reference section", reference_section()),
    ] {
        assert!(
            !text.contains("STRENGTHEN the target's belief"),
            "the unconditional STRENGTHEN promise must be gone from the {what}: {text}"
        );
        assert!(
            !text.contains("(these WEAKEN it)"),
            "the unconditional WEAKEN promise must be gone from the {what}: {text}"
        );
    }
}

#[test]
fn link_epistemic_description_states_how_a_positive_edge_can_lower_belief() {
    let d = link_epistemic_description();
    assert_points_at_its_section(&d);
    for needle in [
        // The polarity split is still stated: an agent needs it to pick a relationship.
        "Positive: supports, corroborates, elaborates, generalizes, specializes",
        "Negative (mutual exclusion): contradicts, refutes",
        // The consequence, in short.
        "it can LOWER the target's belief",
    ] {
        assert!(d.contains(needle), "description lacks {needle:?}: {d}");
    }
    let s = reference_section();
    for needle in [
        // The mechanism: the source's doubt travels with its belief.
        "open-world (frame-incompleteness) mass",
        "scaled by the relationship's factor",
        // The consequence, for both measures the API reports.
        "a positive edge can LOWER the target's belief and pignistic_prob",
    ] {
        assert!(
            s.contains(needle),
            "the reference section lacks {needle:?}: {s}"
        );
    }
}

/// `contradicts` / `refutes` transfer belief by MUTUAL EXCLUSION (drain U075):
/// only the source's belief crosses the edge, as disbelief in the target; the
/// source's disbelief transfers nothing. So, unlike a positive edge, a
/// negative edge cannot move its target the "wrong" way, and the contract an
/// agent reads must say so (the smoke test
/// `contradicts_from_disbelieved_source_does_not_raise_target_belief`
/// measures it through the real write path).
#[test]
fn link_epistemic_description_states_a_negative_edge_cannot_raise_belief() {
    let d = link_epistemic_description();
    assert_points_at_its_section(&d);
    assert!(
        d.contains("A negative edge cannot raise it"),
        "description lacks the short rule: {d}"
    );
    let s = reference_section();
    for needle in [
        "A negative edge means mutual exclusion",
        "the source's disbelief transfers nothing",
        "a negative edge puts no mass on the target being true",
        "a negative edge cannot RAISE the target's belief or pignistic_prob",
    ] {
        assert!(
            s.contains(needle),
            "the reference section lacks {needle:?}: {s}"
        );
    }
    // The old blanket claim covered negative edges too; it must now be scoped
    // to positive ones.
    for (what, text) in [("description", d), ("reference section", s)] {
        assert!(
            !text.contains("Polarity is not a guarantee of direction: the edge carries"),
            "the unscoped 'whole interval' claim must be gone from the {what}: {text}"
        );
    }
}

/// Under mutual exclusion a refuted or ~unbelieved contradictor restricts to
/// the vacuous [0, 1] and writes no mass function (drain U075), so
/// `belief_wired=false` has one more ordinary cause the contract must list
/// (pinned end to end by `contradicts_from_refuted_source_writes_no_belief`).
#[test]
fn link_epistemic_description_lists_vacuous_restriction_as_a_no_wire_reason() {
    let d = link_epistemic_description();
    assert!(
        d.contains("vacuous_source_mass"),
        "description lacks the vacuous_source_mass reason: {d}"
    );
    let s = reference_section();
    let needle = "the source's restricted mass is vacuous (e.g. a contradictor with ~no belief)";
    assert!(
        s.contains(needle),
        "the reference section lacks {needle:?}: {s}"
    );
}

/// `belief_wired=false` names its cause in the response (backlog 0a996437),
/// and the contract an agent reads says so, with every value the tool emits.
#[test]
fn link_epistemic_description_names_the_belief_wired_reason_values() {
    let d = link_epistemic_description();
    assert_points_at_its_section(&d);
    for needle in [
        "belief_wired_reason says why",
        "source_has_no_belief",
        "vacuous_source_mass",
        "already_wired",
        "structural_relationship",
        "refused_or_failed",
        "edge_retracted",
        "source_author_unresolved",
    ] {
        assert!(d.contains(needle), "description lacks {needle:?}: {d}");
    }
    let s = reference_section();
    for needle in [
        "belief_wired_reason names which, and is omitted when belief_wired is true",
        "refused_or_failed (a refused or failed wiring)",
        // Not producible by a single call (both dedup probes return only
        // in-force rows, and every claims row has an author), so the contract
        // names them as defensive rather than as ordinary outcomes.
        "Two further values are defensive and appear only when the edge or its source \
         changes underneath the call (a concurrent retraction or removal): edge_retracted \
         and source_author_unresolved.",
    ] {
        assert!(
            s.contains(needle),
            "the reference section lacks {needle:?}: {s}"
        );
    }
}

/// A contradiction onto an undecomposed compound-looking target is flagged
/// or refused (backlog b4c2fc2f): the description names the response field,
/// the refusal code and the flag, so an agent can act on either.
#[test]
fn link_epistemic_description_names_the_contradiction_guard() {
    let d = link_epistemic_description();
    for needle in [
        "partial_contradiction_risk",
        "compound_contradiction_target",
        "EPIGRAPH_CONTRADICT_COMPOUND_GUARD=refuse",
        "undecomposed compound",
    ] {
        assert!(d.contains(needle), "description lacks {needle:?}: {d}");
    }
    let s = reference_section();
    assert!(
        s.contains("decomposes_to children"),
        "the reference section lacks what an undecomposed compound is: {s}"
    );
}
