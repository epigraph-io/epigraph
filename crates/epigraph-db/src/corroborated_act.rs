//! `CORROBORATED` is written only by the re-assertion acts (ownership spec
//! P4).
//!
//! `agent -CORROBORATED-> claim` records that an agent said again what a claim
//! already says without writing or restating it: an MCP `submit_claim` /
//! `memorize` / `batch_submit_claims` content-hash dedup hit, a novelty-gate
//! attach (`epigraph_mcp::tools::novelty_gate::corroborate`), an author's
//! REST `POST /api/v1/claims` re-submit, and a public external import whose
//! text is another owner group's public claim
//! ([`crate::repos::external_identity`]). `AUTHORED` keeps only "wrote or
//! restated" ([`crate::authored_act`]), so credit read from it no longer
//! counts a repeat. The edge carries no belief mass (no factor type, no
//! recompute, no sheaf restriction).
//!
//! A generic edge writer (`POST /api/v1/edges`, MCP `link_epistemic` and
//! `batch_link_epistemic`) and every document ingest never write it, in any spelling
//! (the lower-case `corroborated` included, unlike `authored`): they call
//! [`corroborated_act_only_refusal`] (or, in the ingest crate, the shared
//! predicate in `epigraph_core::edge::relationships`) and answer
//! [`CORROBORATED_ACT_ONLY_REFUSAL`]: the name is absent from every
//! allow-list and refused by name. Its entry in
//! `epigraph_core::relation_registry` describes the relation and opens it to
//! no writer.
//!
//! The database half is migration 438's `edges_corroborated_source_guard`: a
//! stamped session writes the edge only from its own principal onto a claim,
//! and an unstamped one only when it is privileged (`COR02`,
//! [`crate::refusal_codes::CORROBORATED_SOURCE_REFUSED`]). So an act path
//! must run in a transaction stamped with the agent it credits. The guard
//! cannot tell that a re-assertion happened: a principal's own raw edge is
//! admitted, and gives no credit of authorship, no belief and no control.
//!
//! Not the claim -> claim `corroborates`, which is independent evidence.

pub use epigraph_core::edge::relationships::{
    is_act_only_corroborated, CORROBORATED as CORROBORATED_RELATIONSHIP,
    CORROBORATED_ACT_ONLY as CORROBORATED_ACT_ONLY_REFUSAL, CORROBORATED_ACT_ONLY_CODE,
};

/// The refusal for a generic edge write of `relationship`, when it is the
/// act-only `CORROBORATED` ([`is_act_only_corroborated`]).
#[must_use]
pub fn corroborated_act_only_refusal(relationship: &str) -> Option<&'static str> {
    is_act_only_corroborated(relationship).then_some(CORROBORATED_ACT_ONLY_REFUSAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_is_refused_and_the_evidence_relationship_is_not() {
        for r in [
            "CORROBORATED",
            "Corroborated",
            "corroborated",
            "CoRrObOrAtEd",
        ] {
            assert_eq!(
                corroborated_act_only_refusal(r),
                Some(CORROBORATED_ACT_ONLY_REFUSAL),
                "{r}"
            );
        }
        for r in ["corroborates", "CORROBORATES", "AUTHORED", "authored", ""] {
            assert_eq!(corroborated_act_only_refusal(r), None, "{r}");
        }
    }

    #[test]
    fn the_refusal_opens_with_its_code() {
        assert!(
            CORROBORATED_ACT_ONLY_REFUSAL.starts_with(&format!("{CORROBORATED_ACT_ONLY_CODE}: "))
        );
    }
}
