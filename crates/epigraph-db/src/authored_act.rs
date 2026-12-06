//! `AUTHORED` is written only by the act paths (backlog 5fb527c4).
//!
//! `agent -AUTHORED-> claim` records who wrote or restated a claim, and credit
//! is read from it. Only the acts that create or restate a claim write it:
//! the claim-submission helpers (REST `POST /api/v1/claims`, the packet and
//! convention routes, MCP `submit_claim` and its batch twins), the workflow
//! writes (`epigraph_ingest_executor::record_caller_authorship`) and the
//! supersede act (`ClaimRepository::supersede_act_conn`, its act edge). A
//! generic edge writer (`POST /api/v1/edges`, MCP `link_epistemic`) never
//! writes it, whoever the caller is and whatever source it names: it calls
//! [`authored_act_only_refusal`] and answers [`AUTHORED_ACT_ONLY_REFUSAL`].
//!
//! The database half is migration 391's `edges_authored_source_guard`: on an
//! application session an `AUTHORED` insert is admitted only from the writing
//! principal (or an agent it operates, the claim's own recorded author, or a
//! supersession's actor in its act), refused `AUT02` otherwise, so a writer
//! that skips this check still cannot credit another agent.
//!
//! The lower-case `authored` is a different relationship (an author's edge
//! into a paper, which only the document ingest writes:
//! `crate::ingest_only_edge_refusal`) and is not refused here.

/// The act-written authorship relationship, as the act paths spell it.
pub const AUTHORED_RELATIONSHIP: &str = "AUTHORED";

/// The code [`AUTHORED_ACT_ONLY_REFUSAL`] opens with.
pub const AUTHORED_ACT_ONLY_CODE: &str = "AUT01";

/// The refusal a generic edge writer answers for [`AUTHORED_RELATIONSHIP`] in
/// any spelling but the lower-case `authored`.
pub const AUTHORED_ACT_ONLY_REFUSAL: &str =
    "AUT01: an AUTHORED edge records who wrote or restated a claim, so only the act that \
     does (submit_claim, POST /api/v1/claims, a workflow write, supersede_claim) writes it; \
     a generic edge writer never does, in any spelling. Nothing was written";

/// Whether `relationship` is [`AUTHORED_RELATIONSHIP`] in some ASCII case
/// other than the lower-case `authored` (a different relationship).
#[must_use]
pub fn is_act_only_authored(relationship: &str) -> bool {
    relationship.eq_ignore_ascii_case(AUTHORED_RELATIONSHIP) && relationship != "authored"
}

/// The refusal for a generic edge write of `relationship`, when it is the
/// act-only `AUTHORED` ([`is_act_only_authored`]).
#[must_use]
pub fn authored_act_only_refusal(relationship: &str) -> Option<&'static str> {
    is_act_only_authored(relationship).then_some(AUTHORED_ACT_ONLY_REFUSAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_but_the_lower_case_one_is_refused() {
        for r in ["AUTHORED", "Authored", "aUTHORED", "AuThOrEd"] {
            assert_eq!(
                authored_act_only_refusal(r),
                Some(AUTHORED_ACT_ONLY_REFUSAL),
                "{r}"
            );
        }
        for r in [
            "authored",
            "authored_by",
            "AUTHORED_BY",
            "asserts",
            "",
            "AUTHORE",
        ] {
            assert_eq!(authored_act_only_refusal(r), None, "{r}");
        }
    }

    #[test]
    fn the_refusal_opens_with_its_code() {
        assert!(AUTHORED_ACT_ONLY_REFUSAL.starts_with(&format!("{AUTHORED_ACT_ONLY_CODE}: ")));
    }
}
