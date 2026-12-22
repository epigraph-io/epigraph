//! The relationship vocabulary for rows in the `edges` table.
//!
//! An edge is a row in `edges` (its endpoints, a `relationship` name and a
//! JSONB `properties` map), written and read through `epigraph-db`; this
//! crate does not model it as an in-memory type. What the kernel shares
//! across crates is the [`relationships`] module: the
//! well-known relationship names, which of them are stored in two spellings
//! ([`relationships::CASE_FOLDED_RELATIONSHIPS`]), the spelling a writer stores
//! ([`relationships::canonical_relationship`]), the spellings a reader matches
//! ([`relationships::relationship_spellings`]), the symmetric claim/claim
//! relationships, and the lineage relationship only the supersession act may
//! write.

/// Well-known relationship types for `EpiGraph`
pub mod relationships {
    // ── Case-folded relationships ────────────────────────────────────

    /// Relationships stored today in TWO spellings that mean the same thing:
    /// the lower-case form written by MCP `link_epistemic` (and named by this
    /// module's constants) and the upper-case form written by the HTTP edge
    /// route, the DS evidence writers and the cross-source matcher
    /// (`SUPPORTS`, `CONTRADICTS`, `CORROBORATES`, `REFUTES`).
    ///
    /// A closed list, never a blanket `lower()`: other upper/lower pairs are
    /// DIFFERENT relationships (`REFINES` is synthesis→synthesis while
    /// `refines` is claim→claim; `DERIVED_FROM` and `derived_from` carry
    /// different factor strengths), so folding them would merge distinct
    /// meanings.
    pub const CASE_FOLDED_RELATIONSHIPS: &[&str] =
        &["supports", "contradicts", "corroborates", "refutes"];

    /// Every stored spelling a reader must match to see all rows of
    /// `relationship`.
    ///
    /// For a member of [`CASE_FOLDED_RELATIONSHIPS`] (in any ASCII case) this
    /// is its lower-case and upper-case spelling; any other relationship is
    /// returned unchanged as the single spelling, so `REFINES` never matches
    /// `refines`. Bind the result as an array (`relationship = ANY($n)`) to
    /// keep the btree index on `edges.relationship` usable.
    #[must_use]
    pub fn relationship_spellings(relationship: &str) -> Vec<String> {
        match CASE_FOLDED_RELATIONSHIPS
            .iter()
            .find(|r| r.eq_ignore_ascii_case(relationship))
        {
            Some(r) => vec![(*r).to_string(), r.to_ascii_uppercase()],
            None => vec![relationship.to_string()],
        }
    }

    /// The spelling a writer STORES `relationship` with.
    ///
    /// A member of [`CASE_FOLDED_RELATIONSHIPS`], in any ASCII case, is
    /// returned in its lower-case canonical spelling (the one the MCP tools,
    /// this module's constants and [`SYMMETRIC_CLAIM_RELATIONSHIPS`] use); any
    /// other relationship is returned unchanged, so `REFINES` stays `REFINES`
    /// and `DERIVED_FROM` stays distinct from `derived_from`.
    ///
    /// Every edge writer calls this before it inserts, so new rows carry one
    /// spelling; readers still match [`relationship_spellings`] because rows
    /// written before the canonical spelling keep the upper-case form until
    /// the operator case-fold (`docs/runbooks/edge-relationship-casefold.sql`)
    /// rewrites them.
    #[must_use]
    pub fn canonical_relationship(relationship: &str) -> &str {
        CASE_FOLDED_RELATIONSHIPS
            .iter()
            .find(|r| r.eq_ignore_ascii_case(relationship))
            .copied()
            .unwrap_or(relationship)
    }

    /// Claim A supports Claim B (evidence relationship)
    pub const SUPPORTS: &str = "supports";

    /// Claim A refutes Claim B (contradiction)
    pub const REFUTES: &str = "refutes";

    /// Claim A relates to Claim B (general semantic link)
    pub const RELATES_TO: &str = "relates_to";

    /// Claim A generalizes Claim B (abstraction)
    pub const GENERALIZES: &str = "generalizes";

    /// Claim A specializes Claim B (instantiation)
    pub const SPECIALIZES: &str = "specializes";

    /// Claim A elaborates on Claim B (provides detail)
    pub const ELABORATES: &str = "elaborates";

    /// Agent authored this Claim/Evidence
    pub const AUTHORED_BY: &str = "authored_by";

    /// Claim was derived from this `ReasoningTrace`
    pub const DERIVED_FROM: &str = "derived_from";

    /// `ReasoningTrace` uses this Evidence as input
    pub const USES_EVIDENCE: &str = "uses_evidence";

    /// Claim supersedes an older version
    pub const SUPERSEDES: &str = "supersedes";

    /// The refusal every generic edge writer answers a [`SUPERSEDES`] edge
    /// with, in any spelling (supersede SPEC K12a, ruling R-132): the lineage
    /// edge is written only by the supersession act, in the same write as the
    /// retirement it records, so a generic writer never creates one.
    pub const SUPERSEDES_ACT_ONLY: &str =
        "relationship 'supersedes' (in any spelling) is written only by the supersession act \
         (POST /api/v1/claims/{id}/supersede, MCP supersede_claim), which retires the claim it \
         replaces in the same write; a generic edge write cannot create it; nothing was written";

    /// Whether `relationship` is the lineage relationship [`SUPERSEDES`], in
    /// any ASCII case. The one predicate every generic writer refuses on.
    #[must_use]
    pub fn is_lineage_relationship(relationship: &str) -> bool {
        relationship.eq_ignore_ascii_case(SUPERSEDES)
    }

    /// `agent -CORROBORATED-> claim`: the agent said again what the claim
    /// already says, without writing or restating it (ownership spec P4).
    /// The re-assertion acts write it: an MCP content-hash dedup hit, a
    /// novelty-gate attach and an author's REST re-submit. `AUTHORED` keeps
    /// only "wrote or restated". It carries no belief mass: no factor type,
    /// no recompute, no sheaf restriction (the evidence row a corroboration
    /// writes is what counts).
    ///
    /// Not the claim -> claim `corroborates` ([`CASE_FOLDED_RELATIONSHIPS`]),
    /// which is independent evidence and moves belief. Relationships are
    /// never case-folded beyond that closed list, so the two names stay
    /// distinct; this one must never join a folded or `lower()`-keyed list.
    pub const CORROBORATED: &str = "CORROBORATED";

    /// The code [`CORROBORATED_ACT_ONLY`] opens with.
    pub const CORROBORATED_ACT_ONLY_CODE: &str = "COR01";

    /// The refusal every generic edge writer (and every ingest) answers a
    /// [`CORROBORATED`] edge with, in any spelling.
    pub const CORROBORATED_ACT_ONLY: &str =
        "COR01: a CORROBORATED edge records that an agent re-asserted a claim it did not write \
         (a submit_claim or memorize dedup hit, a novelty-gate attach, an author's POST \
         /api/v1/claims re-submit), so only that act writes it; a generic edge write or an \
         ingest never does, in any spelling (the claim -> claim evidence relationship is \
         'corroborates'). Nothing was written";

    /// Whether `relationship` is [`CORROBORATED`] in any ASCII case, the
    /// lower-case `corroborated` included. An exact match, never a prefix:
    /// `corroborates` is not it.
    #[must_use]
    pub fn is_act_only_corroborated(relationship: &str) -> bool {
        relationship.eq_ignore_ascii_case(CORROBORATED)
    }

    /// EVIDENCE OF EQUIVALENCE between two claims (lower case): the
    /// `edges_auto_factor` trigger maps it to a 0.95 `evidential_support`
    /// belief-propagation factor, so it moves belief. Written over HTTP
    /// `POST /api/v1/edges`. Not the identity assertion: that is
    /// [`SAME_MEANING_AS`].
    pub const EQUIVALENT_TO: &str = "equivalent_to";

    /// The BELIEF-NEUTRAL IDENTITY LINK (backlog c64875db): `A SAME_MEANING_AS
    /// B` asserts that the two claims say the same thing while BOTH stay
    /// current. It moves no belief: the DS restriction maps it to `Neutral`
    /// and `edge_to_factor_type` has no row for it, so no BBA and no BP factor
    /// is created. Directional (it is not in [`SYMMETRIC_CLAIM_RELATIONSHIPS`])
    /// and stored in this one upper-case spelling; it is not case-folded.
    ///
    /// It replaces [`LEGACY_EQUIVALENT_TO`] for new writes: that spelling
    /// differed from the evidential [`EQUIVALENT_TO`] only by case, so the
    /// one relationship name meant two opposite things depending on how it
    /// was capitalised.
    pub const SAME_MEANING_AS: &str = "SAME_MEANING_AS";

    /// The legacy spelling of the belief-neutral identity link. Rows written
    /// with it are kept as they are (and keep their signatures) and the graph
    /// view still lists them as the neutral link. New writes use
    /// `SAME_MEANING_AS`: MCP `link_epistemic` and HTTP `POST /api/v1/edges`
    /// refuse this spelling with [`EQUIVALENT_TO_NOT_WRITTEN`]. Two writers do
    /// not refuse it yet and store it as given: the relationships of a
    /// document ingest, and `POST /api/v1/edges-staging/promote` for a staged
    /// row.
    pub const LEGACY_EQUIVALENT_TO: &str = "EQUIVALENT_TO";

    /// The refusal a writer answers a new `EQUIVALENT_TO` edge with (any
    /// spelling the writer does not accept as the evidential
    /// [`EQUIVALENT_TO`]). It names both choices, so the caller can pick the
    /// one it meant.
    pub const EQUIVALENT_TO_NOT_WRITTEN: &str =
        "relationship 'EQUIVALENT_TO' is no longer written: its name differed from the \
         evidential 'equivalent_to' only by case. Choose one: SAME_MEANING_AS, the identity \
         assertion (the two claims say the same thing and both stay current; moves no belief), \
         accepted by MCP link_epistemic and POST /api/v1/edges; or equivalent_to (lower case), \
         evidence of equivalence that feeds an evidential_support belief-propagation factor, \
         accepted by POST /api/v1/edges. Existing EQUIVALENT_TO edges are kept and still read \
         as the identity link; nothing was written";

    /// Whether `relationship` names the equivalence link in a spelling other
    /// than the lower-case evidential [`EQUIVALENT_TO`] (`EQUIVALENT_TO`,
    /// `Equivalent_To`, ...). Such a write is refused with
    /// [`EQUIVALENT_TO_NOT_WRITTEN`].
    #[must_use]
    pub fn is_retired_equivalence_spelling(relationship: &str) -> bool {
        relationship.eq_ignore_ascii_case(EQUIVALENT_TO) && relationship != EQUIVALENT_TO
    }

    /// A product/material is used in an experiment or process
    pub const USED_IN: &str = "used_in";

    /// A product is supplied by a vendor/manufacturer
    pub const SUPPLIED_BY: &str = "supplied_by";

    // ── Political Network Monitoring edge types ──────────────────────────

    /// Claim was first publicly asserted by this agent (origination, not amplification)
    pub const ORIGINATED_BY: &str = "ORIGINATED_BY";

    /// Agent repeated, endorsed, or spread an existing claim
    pub const AMPLIFIED_BY: &str = "AMPLIFIED_BY";

    /// Two claims from different agents are structurally similar and temporally close
    pub const COORDINATED_WITH: &str = "COORDINATED_WITH";

    /// Claim employs a specific propaganda technique
    pub const USES_TECHNIQUE: &str = "USES_TECHNIQUE";

    /// Two narrative coalitions are structural mirrors with opposite factual content
    pub const MIRROR_NARRATIVE: &str = "MIRROR_NARRATIVE";

    // ── PROV-O Agent Relationship Types ──────────────────────────

    /// Person is affiliated with an organization (temporal)
    pub const AFFILIATED_WITH: &str = "AFFILIATED_WITH";

    /// Person is employed by an organization (temporal)
    pub const EMPLOYED_BY: &str = "EMPLOYED_BY";

    /// Software agent or instrument is operated by a person (prov:actedOnBehalfOf)
    pub const OPERATED_BY: &str = "OPERATED_BY";

    /// Organization is a member of another organization (temporal)
    /// Note: already exists in edges API as uppercase MEMBER_OF, but adding here for completeness
    pub const MEMBER_OF: &str = "MEMBER_OF";

    /// Instrument is manufactured by an organization
    pub const MANUFACTURED_BY: &str = "MANUFACTURED_BY";

    // ── Symmetric claim/claim relationships ──────────────────────────

    /// Relationships that state ONE fact about an unordered pair of claims:
    /// "A contradicts B" is "B contradicts A". Writers dedup them on the
    /// unordered pair (MCP `link_epistemic`, HTTP `POST /api/v1/edges`), so the
    /// two call orders collapse onto one row instead of double-counting one
    /// disagreement in DS / BP.
    ///
    /// Listed in the lower-case canonical spelling; use
    /// [`is_symmetric_claim_relationship`] to test membership, which ignores
    /// ASCII case so a legacy upper-case `CONTRADICTS` / `CORROBORATES` is
    /// recognised too. The writers store [`canonical_relationship`] and their
    /// dedup probes match every [`relationship_spellings`] entry, so a legacy
    /// upper-case row and a new lower-case one over the same pair are one edge.
    ///
    /// The other epistemic relations (`supports`, `refutes`, `elaborates`,
    /// `generalizes`, `specializes`) are directional and MUST NOT be added:
    /// collapsing their orderings would erase information, not a duplicate.
    pub const SYMMETRIC_CLAIM_RELATIONSHIPS: &[&str] = &["contradicts", "corroborates"];

    /// Whether `relationship` is one of [`SYMMETRIC_CLAIM_RELATIONSHIPS`],
    /// ignoring ASCII case.
    #[must_use]
    pub fn is_symmetric_claim_relationship(relationship: &str) -> bool {
        SYMMETRIC_CLAIM_RELATIONSHIPS
            .iter()
            .any(|r| r.eq_ignore_ascii_case(relationship))
    }
}

#[cfg(test)]
mod tests {
    use super::relationships;

    #[test]
    fn symmetric_claim_relationships_match_either_case_and_exclude_directional_ones() {
        use relationships::is_symmetric_claim_relationship as sym;
        // Both spellings each writer admits: MCP lower case, HTTP upper case.
        for rel in ["contradicts", "CONTRADICTS", "corroborates", "CORROBORATES"] {
            assert!(sym(rel), "{rel} is symmetric");
        }
        // Directional epistemic relations, in both cases, and a near-miss.
        for rel in [
            "supports",
            "SUPPORTS",
            "refutes",
            "elaborates",
            "generalizes",
            "specializes",
            "alternative_of",
            "contradict",
        ] {
            assert!(!sym(rel), "{rel} is directional or unknown");
        }
    }

    /// The neutral identity link and the evidential equivalence differ by
    /// more than case (backlog c64875db): every spelling of the equivalence
    /// name except the evidential lower-case one is the retired neutral
    /// spelling, and the new neutral name is untouched by the case-folding
    /// helpers, so a writer stores it, and a reader matches it, byte-exactly.
    #[test]
    fn same_meaning_as_is_distinct_from_both_equivalence_spellings() {
        use relationships::{
            canonical_relationship, is_retired_equivalence_spelling,
            is_symmetric_claim_relationship, relationship_spellings, EQUIVALENT_TO,
            LEGACY_EQUIVALENT_TO, SAME_MEANING_AS,
        };
        assert_eq!(SAME_MEANING_AS, "SAME_MEANING_AS");
        assert!(!SAME_MEANING_AS.eq_ignore_ascii_case(EQUIVALENT_TO));
        for retired in [LEGACY_EQUIVALENT_TO, "Equivalent_To", "EQUIVALENT_to"] {
            assert!(is_retired_equivalence_spelling(retired), "{retired}");
        }
        for kept in [EQUIVALENT_TO, SAME_MEANING_AS, "same_as", "equivalent"] {
            assert!(!is_retired_equivalence_spelling(kept), "{kept}");
        }
        assert_eq!(canonical_relationship(SAME_MEANING_AS), SAME_MEANING_AS);
        assert_eq!(
            canonical_relationship(LEGACY_EQUIVALENT_TO),
            LEGACY_EQUIVALENT_TO
        );
        assert_eq!(
            relationship_spellings(SAME_MEANING_AS),
            vec![SAME_MEANING_AS.to_string()]
        );
        assert!(!is_symmetric_claim_relationship(SAME_MEANING_AS));
    }

    /// P4: `CORROBORATED` is refused in every spelling, is an exact match
    /// (the evidence relationship `corroborates` is not it, in any case), and
    /// never folds: it is outside the closed case-folded list, so it is stored
    /// and matched byte for byte.
    #[test]
    fn corroborated_is_exact_and_never_folded() {
        use relationships::{
            canonical_relationship, is_act_only_corroborated, relationship_spellings,
            CASE_FOLDED_RELATIONSHIPS, CORROBORATED, CORROBORATED_ACT_ONLY,
            CORROBORATED_ACT_ONLY_CODE,
        };
        for r in [
            "CORROBORATED",
            "Corroborated",
            "corroborated",
            "cOrRoBoRaTeD",
        ] {
            assert!(is_act_only_corroborated(r), "{r}");
        }
        for r in [
            "corroborates",
            "CORROBORATES",
            "corroborate",
            "corroborated_by",
            "CORROBORATED ",
            "authored",
            "AUTHORED",
            "",
        ] {
            assert!(!is_act_only_corroborated(r), "{r}");
        }
        assert!(!CASE_FOLDED_RELATIONSHIPS
            .iter()
            .any(|f| f.eq_ignore_ascii_case(CORROBORATED)));
        assert_eq!(canonical_relationship(CORROBORATED), CORROBORATED);
        assert_eq!(
            relationship_spellings(CORROBORATED),
            vec![CORROBORATED.to_string()]
        );
        assert!(CORROBORATED_ACT_ONLY.starts_with(&format!("{CORROBORATED_ACT_ONLY_CODE}: ")));
    }

    #[test]
    fn new_relationship_constants_exist() {
        assert_eq!(relationships::AFFILIATED_WITH, "AFFILIATED_WITH");
        assert_eq!(relationships::EMPLOYED_BY, "EMPLOYED_BY");
        assert_eq!(relationships::OPERATED_BY, "OPERATED_BY");
        assert_eq!(relationships::MANUFACTURED_BY, "MANUFACTURED_BY");
    }

    #[test]
    fn canonical_relationship_lowers_only_the_case_folded_relationships() {
        use relationships::canonical_relationship as canon;
        // Every case of a folded relationship stores as its lower-case spelling.
        for (asked, stored) in [
            ("SUPPORTS", "supports"),
            ("supports", "supports"),
            ("Contradicts", "contradicts"),
            ("CONTRADICTS", "contradicts"),
            ("CORROBORATES", "corroborates"),
            ("REFUTES", "refutes"),
        ] {
            assert_eq!(canon(asked), stored, "{asked}");
        }
        // Distinct relationships that differ only in case are left alone, and
        // so is everything outside the folded list.
        for rel in [
            "REFINES",
            "refines",
            "DERIVED_FROM",
            "derived_from",
            "SUPERSEDES",
            "supersedes",
            "WITHIN_FRAME",
            "supporting",
        ] {
            assert_eq!(canon(rel), rel, "{rel} must not change");
        }
    }

    #[test]
    fn relationship_spellings_pairs_only_the_case_folded_relationships() {
        use relationships::relationship_spellings as spell;
        // A folded relationship, asked for in any case, yields both stored
        // spellings: lower (MCP / core) and UPPER (HTTP route, DS writers,
        // cross-source matcher).
        for (asked, lower, upper) in [
            ("supports", "supports", "SUPPORTS"),
            ("SUPPORTS", "supports", "SUPPORTS"),
            ("Contradicts", "contradicts", "CONTRADICTS"),
            ("CORROBORATES", "corroborates", "CORROBORATES"),
            ("refutes", "refutes", "REFUTES"),
        ] {
            let mut got = spell(asked);
            got.sort();
            assert_eq!(got, vec![upper.to_string(), lower.to_string()], "{asked}");
        }
        // Upper/lower pairs that are DIFFERENT relationships stay byte-exact.
        for rel in [
            "REFINES",
            "refines",
            "DERIVED_FROM",
            "derived_from",
            "supersedes",
        ] {
            assert_eq!(spell(rel), vec![rel.to_string()], "{rel} must not fold");
        }
    }
}
