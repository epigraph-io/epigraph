//! The two documents that tell a caller which words a belief input on a sealed
//! claim may carry (`epigraph-engine/src/sealed_bba.rs`) name every fixed word.
//!
//! A test target of its own, with each document's whole path in one literal:
//! `.github/scripts/test-shard.py` reads those to choose what a change runs. A
//! unit test that names a directory makes every document in it an input of the
//! whole crate.

use epigraph_engine::edge_factor::{KNOWN_LOCALITY_TAGS, RELATIONSHIP_VOCAB_ALLOWLIST};

#[test]
fn the_documents_name_the_fixed_words() {
    for (file, text, from) in [
        (
            "mcp-tool-reference.md",
            include_str!("../../../docs/architecture/mcp-tool-reference.md"),
            "on a sealed claim each must be a listed value",
        ),
        (
            "tenancy.md",
            include_str!("../../../docs/tenancy.md"),
            "**A belief input on a sealed claim carries no words of the caller's own.**",
        ),
    ] {
        let at = text.find(from).unwrap_or_else(|| panic!("{file}: {from}"));
        let rest = &text[at..];
        let end = rest.find("nothing written").or(rest.find("writes nothing"));
        let part = &rest[..end.expect("the end of the rule")];
        for word in RELATIONSHIP_VOCAB_ALLOWLIST
            .iter()
            .chain(KNOWN_LOCALITY_TAGS)
        {
            assert!(part.contains(&format!("`{word}`")), "{file}: {word}");
        }
    }
}
