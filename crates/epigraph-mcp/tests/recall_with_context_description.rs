//! The `recall_with_context` tool description is the contract an agent reads
//! before it decides which recall tool to call, so it must describe the
//! candidate population the tool actually searches (drain U082, backlog
//! a1d89aab; operator ruling 2026-10-14: whole-corpus seeding, `paper`
//! optional).
//!
//! Before the ruling it opened "Paragraph-primary semantic search", which was
//! accurate then; now every embedded claim is a candidate and a parentless
//! hit omits `paper`, so an agent reading the old text would conclude a
//! `submit_claim` claim cannot be found here, and would read `paper.title`
//! unconditionally.

fn recall_with_context_description() -> String {
    epigraph_mcp::server::EpiGraphMcpFull::static_tools()
        .iter()
        .find(|t| t.name == "recall_with_context")
        .and_then(|t| t.description.as_deref().map(str::to_string))
        .expect("recall_with_context is in the manifest and has a description")
}

#[test]
fn recall_with_context_description_no_longer_claims_paragraph_primary_search() {
    for (what, text) in [
        ("description", recall_with_context_description()),
        (
            "reference section",
            reference_section("recall_with_context"),
        ),
    ] {
        assert!(
            !text.contains("Paragraph-primary"),
            "the seed is the whole corpus; the paragraph-primary claim must be gone from the \
             {what}: {text}"
        );
    }
}

/// Since the description trim of backlog 12244c11 the served description
/// states the population in short and points at its reference section, which
/// carries the long form.
#[test]
fn recall_with_context_description_states_the_whole_corpus_seed_and_optional_paper() {
    let d = recall_with_context_description();
    for needle in [
        "Semantic search over every embedded claim",
        "submit_claim / memorize claims",
        "A hit with no paper omits `paper` and has `section: null`",
        "Details: docs/architecture/mcp-tool-reference.md#recall_with_context",
    ] {
        assert!(d.contains(needle), "description lacks {needle:?}: {d}");
    }
    let s = reference_section("recall_with_context");
    for needle in [
        "Semantic search over every embedded claim in the graph",
        "submit_claim / memorize claims",
        "a hit with no paper attribution omits `paper` and has `section: null`",
        "`paragraph_id` is the hit's claim id whatever its level",
        "Always searches the 1536-d embedding every write path fills",
    ] {
        assert!(
            s.contains(needle),
            "the reference section lacks {needle:?}: {s}"
        );
    }
}

/// Which context lists a non-paragraph hit gets. `fetch_batched_context` keys
/// `atoms`, `siblings` and `neighbor_paragraphs` by the paper hierarchy's
/// edges, but `corroborates` and `epistemic_edges` by the hit's OWN edges
/// with no level or paper predicate. An earlier wording said a parentless
/// hit's "structural lists come back empty", which would tell an agent to
/// skip the epistemic context a `submit_claim` claim with supports / refutes
/// edges does carry.
#[test]
fn recall_with_context_description_says_which_lists_a_non_paragraph_hit_gets() {
    let d = recall_with_context_description();
    let s = reference_section("recall_with_context");
    for (what, text) in [("description", &d), ("reference section", &s)] {
        assert!(
            !text.contains("structural lists come back empty"),
            "a parentless hit's corroborates / epistemic_edges are NOT empty ({what}): {text}"
        );
    }
    assert!(
        d.contains("atoms, siblings and neighbors are filled for level-2 paragraph hits only"),
        "description lacks which lists only paragraph hits get: {d}"
    );
    for needle in [
        "only level-2 paragraph hits get them filled",
        "an atom or section hit still carries `paper`",
        "corroborates and epistemic_edges come from the hit's own edges at any level",
    ] {
        assert!(
            s.contains(needle),
            "the reference section lacks {needle:?}: {s}"
        );
    }
}

/// The coverage fields share their names with `recall`'s but count embedded
/// candidates only, so both texts must say so, and when they are absent.
#[test]
fn recall_with_context_description_states_the_coverage_fields_and_their_limits() {
    let d = recall_with_context_description();
    for needle in [
        "n_total_candidates counts embedded candidates with similarity >= 0.40",
        "never text-only matches",
        "all three are absent with diverse=true",
    ] {
        assert!(d.contains(needle), "description lacks {needle:?}: {d}");
    }
    let s = reference_section("recall_with_context");
    for needle in [
        "The count is dense only",
        "All three fields are absent with `diverse=true`",
    ] {
        assert!(
            s.contains(needle),
            "the reference section lacks {needle:?}: {s}"
        );
    }
}

/// The `## {tool}` section of `docs/architecture/mcp-tool-reference.md` (up to
/// the next `## ` heading), whitespace collapsed so a re-wrap does not move a
/// needle. Since the description trim of backlog 12244c11 the served
/// description states the rule in short and points here for the long form.
fn reference_section(tool: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/architecture/mcp-tool-reference.md");
    let doc = std::fs::read_to_string(&path).expect("the tool reference doc exists");
    let heading = format!("\n## {tool}\n");
    let start = doc
        .find(&heading)
        .unwrap_or_else(|| panic!("the doc has a `## {tool}` section"));
    let rest = &doc[start + 1..];
    let end = rest[3..].find("\n## ").map_or(rest.len(), |i| i + 3);
    rest[..end].split_whitespace().collect::<Vec<_>>().join(" ")
}
