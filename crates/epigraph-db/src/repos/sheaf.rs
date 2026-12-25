//! Sheaf consistency queries.
//!
//! Joins claims with their edge neighbors to compute sheaf sections.
//!
//! # A positive edge into a workflow step is not read
//!
//! Both readers leave out a POSITIVE edge whose TARGET claim carries the
//! `workflow_step` label (backlog cfebefb5, the code half of 44f88de7). A
//! workflow step (a level-1 or level-2 claim of an ingested workflow; the
//! ingester labels both `workflow_step`) holds no evidence of its own unless
//! someone attaches some, so its belief interval is vacuous: belief 0,
//! plausibility 1. A positive restriction (`supports`, `corroborates`,
//! `elaborates`, `specializes`, `generalizes`: the relationships of this scan
//! that `epigraph_engine::restriction_kind_with_profile` maps to `Positive`)
//! floors the target's belief at a fraction of the source's, so an edge from
//! any well-believed claim into a step reported a `BeliefConflict`
//! obstruction made of nothing but that gap. Such an edge says what the step
//! is for, not that the step is true.
//!
//! `corroborates` is symmetric: the engine keeps its row from BOTH ends
//! (`epigraph_engine::cdst_sheaf::DIRECTIONAL_POSITIVE_RELATIONSHIPS` leaves
//! it out), so a step on EITHER end of one is floored by the other end and
//! the edge is dropped whichever way it points. The four directional kinds
//! constrain only their target, so they are dropped only when the step is
//! the target.
//!
//! Nothing else is dropped: a negative edge (`refutes`, `contradicts`) into
//! a step, and a directional positive edge FROM a step, are read as before.
//! The relationship is matched case-insensitively, as the scan's list is.

use uuid::Uuid;

/// Raw row: a claim and one of its neighbors' BetP values.
#[derive(Debug, sqlx::FromRow)]
pub struct ClaimNeighborBetpRow {
    pub claim_id: Uuid,
    pub claim_betp: Option<f64>,
    pub claim_belief: Option<f64>,
    pub claim_plausibility: Option<f64>,
    pub claim_open_world: Option<f64>,
    pub neighbor_id: Uuid,
    pub neighbor_betp: Option<f64>,
    /// The neighbour's Bel / Pl, so a consumer builds its real interval (a
    /// Positive restriction's floor is `f * Bel_n`, not `f * BetP_n`).
    pub neighbor_belief: Option<f64>,
    pub neighbor_plausibility: Option<f64>,
    pub neighbor_open_world: Option<f64>,
    /// As stored. Matching is case-insensitive, so this may be `SUPPORTS`;
    /// `epigraph_engine::restriction_kind_with_profile` lowercases it.
    pub relationship: String,
    /// `outgoing` when `claim_id` is the edge's source, else `incoming`.
    pub direction: String,
}

/// Raw row: an epistemic edge pair for cohomology computation.
#[derive(Debug, sqlx::FromRow)]
pub struct EpistemicEdgePairRow {
    pub source_id: Uuid,
    pub target_id: Uuid,
    /// As stored. Matching is case-insensitive, so this may be `SUPPORTS`;
    /// `epigraph_engine::restriction_kind_with_profile` lowercases it.
    pub relationship: String,
    pub source_betp: Option<f64>,
    pub target_betp: Option<f64>,
    pub source_open_world: Option<f64>,
    pub target_open_world: Option<f64>,
    pub source_belief: Option<f64>,
    pub source_plausibility: Option<f64>,
    pub target_belief: Option<f64>,
    pub target_plausibility: Option<f64>,
}

pub struct SheafRepository;

impl SheafRepository {
    /// Fetch every visible claim's whole epistemic neighbourhood for sheaf
    /// consistency: one row per (claim, in-force incident edge), read from
    /// each endpoint's side, for edges whose relationship is epistemic
    /// (supports, refutes, contradicts, corroborates, elaborates, specializes,
    /// generalizes, frame_validates), compared CASE-INSENSITIVELY.
    ///
    /// A full scan (drain U030): the old `ORDER BY c.id LIMIT $1` read only a
    /// UUID-prefix slice of the corpus and cut the last claim's neighbour list
    /// mid-claim. Callers truncate their OUTPUT instead. Measured on prod
    /// 2026-10-12: 21,717 claim<->claim epistemic edges (case-insensitive), so
    /// about 43k rows; `get_epistemic_edge_pairs` already full-scans the same set.
    ///
    /// Case-insensitive because most prod edges carry UPPER-case spellings
    /// (4,409 match the lowercase list exactly; 21,717 case-insensitively).
    /// Two spellings of one relationship between the same pair are two rows.
    ///
    /// Both the claim and its neighbour must be current (`is_current`): a
    /// retired claim gets no section and constrains no neighbour (DD-20,
    /// backlog 174ffd23).
    pub async fn get_claim_neighbor_betp_pairs<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        _frame_id: Option<Uuid>,
    ) -> Result<Vec<ClaimNeighborBetpRow>, crate::DbError> {
        // Three aliases, three markers: the claim, the neighbour, and the edge
        // between them. Filtering only `c` would still disclose that an
        // invisible claim `n` exists and what its belief interval is.
        let sql = viewer.splice(
            r#"
            SELECT
                c.id AS claim_id,
                c.pignistic_prob AS claim_betp,
                c.belief AS claim_belief,
                c.plausibility AS claim_plausibility,
                c.open_world_mass AS claim_open_world,
                n.id AS neighbor_id,
                n.pignistic_prob AS neighbor_betp,
                n.belief AS neighbor_belief,
                n.plausibility AS neighbor_plausibility,
                n.open_world_mass AS neighbor_open_world,
                e.relationship,
                CASE WHEN e.source_id = c.id THEN 'outgoing' ELSE 'incoming' END AS direction
            FROM claims c
            JOIN edges e ON (
                (e.source_id = c.id AND e.source_type = 'claim' AND e.target_type = 'claim')
                OR
                (e.target_id = c.id AND e.source_type = 'claim' AND e.target_type = 'claim')
            )
            JOIN claims n ON n.id = CASE WHEN e.source_id = c.id THEN e.target_id ELSE e.source_id END
            WHERE lower(e.relationship) IN ('supports', 'refutes', 'contradicts', 'corroborates', 'elaborates', 'specializes', 'generalizes', 'frame_validates')
            -- A retracted edge is no longer asserted by anyone, so it must not
            -- manufacture an inconsistency (as in get_epistemic_edge_pairs).
            AND (e.valid_to IS NULL OR e.valid_to > now())
            -- An edge marked `"moves_belief": false` (an abstract
            -- consolidation's `generalizes`) is a typed link, not evidence.
            AND (e.properties->>'moves_belief') IS DISTINCT FROM 'false'
            AND c.pignistic_prob IS NOT NULL
            AND n.pignistic_prob IS NOT NULL
            -- A retired claim (superseded, marked duplicate, deprecated) takes
            -- no part in the factor graph (DD-20), on either side of the edge.
            AND c.is_current
            AND n.is_current
            -- Nor does a link or a claim that waits for review or was
            -- rejected (migration 417): it moves no belief yet.
            AND e.candidate_state = 'committed'
            AND c.candidate_state = 'committed' AND n.candidate_state = 'committed'
            -- A positive edge into a workflow step is no obstruction (backlog
            -- cfebefb5; module docs). The edge's target is `c` on an incoming
            -- row and `n` on an outgoing one, so the edge's rows from both
            -- ends are dropped. `corroborates` is symmetric: a step on either
            -- end drops it.
            AND NOT COALESCE((lower(e.relationship) = ANY (ARRAY['supports', 'elaborates', 'specializes', 'generalizes'])
                              AND 'workflow_step' = ANY(CASE WHEN e.target_id = c.id THEN c.labels ELSE n.labels END))
                             OR (lower(e.relationship) = 'corroborates'
                                 AND ('workflow_step' = ANY(c.labels) OR 'workflow_step' = ANY(n.labels))), false)
            /* {VISIBILITY:c} */ /* {VISIBILITY:n} */ /* {EDGE_VISIBILITY:e} */
            ORDER BY c.id
            "#,
            1,
        );
        let mut q = sqlx::query_as::<_, ClaimNeighborBetpRow>(&sql);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(executor).await.map_err(crate::DbError::from)?;

        Ok(rows)
    }

    /// Fetch all in-force claim-to-claim epistemic edges with both endpoints'
    /// BetP: one row per edge, for MCP `sheaf_cohomology` and `reconcile_sheaf`.
    ///
    /// The relationship list is compared CASE-INSENSITIVELY, exactly as in
    /// [`Self::get_claim_neighbor_betp_pairs`], so the cohomology scan and the
    /// consistency scan see the same edge set. Writers store both `supports`
    /// and `SUPPORTS` (likewise `corroborates` / `CORROBORATES`); an exact
    /// match skipped every upper-case edge. The relationship is returned as
    /// stored, and two spellings of one relationship between the same pair
    /// are two rows.
    ///
    /// Both endpoints must be current (`is_current`), as in
    /// [`Self::get_claim_neighbor_betp_pairs`]: an edge to or from a retired
    /// claim is no obstruction (DD-20, backlog 174ffd23).
    pub async fn get_epistemic_edge_pairs<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        _frame_id: Option<Uuid>,
    ) -> Result<Vec<EpistemicEdgePairRow>, crate::DbError> {
        let sql = viewer.splice(
            r#"
            SELECT
                e.source_id,
                e.target_id,
                e.relationship,
                src.pignistic_prob AS source_betp,
                tgt.pignistic_prob AS target_betp,
                src.open_world_mass AS source_open_world,
                tgt.open_world_mass AS target_open_world,
                src.belief AS source_belief,
                src.plausibility AS source_plausibility,
                tgt.belief AS target_belief,
                tgt.plausibility AS target_plausibility
            FROM edges e
            JOIN claims src ON src.id = e.source_id
            JOIN claims tgt ON tgt.id = e.target_id
            WHERE e.source_type = 'claim'
            AND e.target_type = 'claim'
            AND lower(e.relationship) IN ('supports', 'refutes', 'contradicts', 'corroborates', 'elaborates', 'specializes', 'generalizes', 'frame_validates')
            -- A retracted edge must not manufacture a sheaf obstruction: the
            -- assertion has been withdrawn, so the inconsistency it implied is
            -- no longer claimed by anyone.
            AND (e.valid_to IS NULL OR e.valid_to > now())
            -- An edge marked `"moves_belief": false` (an abstract
            -- consolidation's `generalizes`) is a typed link, not evidence.
            AND (e.properties->>'moves_belief') IS DISTINCT FROM 'false'
            AND src.pignistic_prob IS NOT NULL
            AND tgt.pignistic_prob IS NOT NULL
            -- Neither may an edge to or from a retired claim (DD-20). Supersession
            -- leaves `contradicts` / `refutes` on the retired claim by design
            -- (issue #398), so without this the conflict a supersession resolved
            -- stays an obstruction (backlog 174ffd23).
            AND src.is_current
            AND tgt.is_current
            -- As in `get_claim_neighbor_betp_pairs`: only what is committed.
            AND e.candidate_state = 'committed'
            AND src.candidate_state = 'committed' AND tgt.candidate_state = 'committed'
            -- A positive edge into a workflow step is no obstruction (backlog
            -- cfebefb5; module docs); `corroborates` is symmetric, so a step
            -- on either end drops it.
            AND NOT COALESCE((lower(e.relationship) = ANY (ARRAY['supports', 'elaborates', 'specializes', 'generalizes'])
                              AND 'workflow_step' = ANY(tgt.labels))
                             OR (lower(e.relationship) = 'corroborates'
                                 AND ('workflow_step' = ANY(src.labels) OR 'workflow_step' = ANY(tgt.labels))), false)
            /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:src} */ /* {VISIBILITY:tgt} */
            "#,
            1,
        );
        let mut q = sqlx::query_as::<_, EpistemicEdgePairRow>(&sql);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(executor).await.map_err(crate::DbError::from)?;

        Ok(rows)
    }
}
