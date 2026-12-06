//! `recall`'s historical path is documented where callers read it
//! (backlog 4a76e787).
//!
//! A retired claim has no embedding (`chk_deprecated_no_embedding`,
//! migrations 052 and 144), so recall's dense leg can never return it. The
//! `include_superseded` parameter is how recall reaches retired claims, by
//! lineage or by lexical match, but neither the tool description nor the
//! CLAUDE.md embedding policy said so: an agent asking about an earlier state
//! of a fact had no way to learn the path exists.
//!
//! No database: the description is static router metadata, and CLAUDE.md is
//! read from the repository.

use std::path::PathBuf;

fn recall_description() -> String {
    epigraph_mcp::EpiGraphMcpFull::all_tools_json()
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .find(|t| t["name"] == "recall")
        .and_then(|t| t["description"].as_str())
        .expect("recall is registered with a description")
        .to_string()
}

#[test]
fn the_recall_description_names_the_historical_path() {
    let d = recall_description();
    for needle in [
        "include_superseded=true",
        "retired claims carry no embedding",
        "by lineage or lexical match",
    ] {
        assert!(
            d.contains(needle),
            "recall's description must say {needle:?}; got: {d}"
        );
    }
}

/// `results` is current-only because every leg filters to current rows (the
/// lexical leg and the embedder-down fallback included), not because retired
/// rows lack an embedding: a lexical-only recall would otherwise look like a
/// way to reach retired rows in `results`. Review finding on 4a76e787.
#[test]
fn the_recall_description_gives_the_right_reason_results_are_current() {
    let d = recall_description();
    assert!(
        d.contains("`results` holds current claims only, on every leg"),
        "recall's description must say `results` is current-only on every leg; got: {d}"
    );
    assert!(
        !d.contains("Because retired claims carry no embedding"),
        "recall's description must not give the missing embedding as the reason `results` \
         is current-only (the lexical leg filters to current rows too); got: {d}"
    );
}

#[test]
fn the_embedding_policy_names_the_historical_path() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../CLAUDE.md");
    let doc = std::fs::read_to_string(&path).expect("CLAUDE.md is readable");
    let start = doc
        .find("## Embedding policy")
        .expect("CLAUDE.md has an Embedding policy section");
    let section = &doc[start..];
    let end = section[3..].find("\n## ").map_or(section.len(), |i| i + 3);
    let section = &section[..end];
    for needle in [
        "include_superseded",
        "lineage",
        "lexical match",
        "no embedding",
    ] {
        assert!(
            section.contains(needle),
            "CLAUDE.md's Embedding policy must say {needle:?} about retired claims"
        );
    }
}
