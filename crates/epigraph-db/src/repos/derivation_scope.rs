//! Which stored BBAs a belief may be computed from, by where the BBAs CAME
//! FROM (operator ruling R-22, backlog fef24216).
//!
//! A `mass_functions` row inherits its CLAIM's tenancy (migration 070 arm (c),
//! or migration 114's public writer-owned row), so every row on a public claim
//! is itself public. Visibility of the row therefore says nothing about the
//! evidence it was derived from:
//!
//! * an edge-factor row (`combination_method = 'edge_factor'`, keyed on the
//!   edge's slot, `slot_kind = 'edge'` and `slot_id` = the edge, migration
//!   267) carries the belief of the edge's SOURCE
//!   claim, which may be group-private, through an edge that may be
//!   group-private;
//! * an evidence-derived row (`evidence_id`) may cite an evidence row narrowed
//!   to a private group (`epigraph-operator hide-evidence`, migration 110).
//!
//! A Bel/Pl folded from such a row leaks the existence, direction and weight
//! of the restricted evidence even when nothing restricted is displayed. The
//! same holds one level down: a GROUP claim's cache is read by every member of
//! its group, so a BBA derived from ANOTHER group's private source leaks that
//! source to them (the security review's generalisation of R-22: a BBA enters
//! a claim's cached belief only if every source is at least as widely readable
//! as the claim). The reads here decide ADMISSIBILITY by derivation, and they
//! are written as
//! "include iff the source is visible" (an `EXISTS` over the visible source),
//! never "exclude iff a private source exists": row security hides private
//! rows from some sessions, so only the inclusive form gives the same answer
//! on a maintenance connection and on an application session.
//!
//! A consequence, recorded: an edge-factor row whose edge (or source claim) no
//! longer exists is not admissible either, since nothing visible vouches for
//! it. The edge arm FAILS CLOSED on the key: an edge-factor row is admitted
//! only when it is keyed on nothing at all (no perspective, no slot) or on an
//! edge slot whose edge and source are visible. A row keyed on a perspective
//! or on another slot kind (a legacy shape migration 267 could not place on an
//! edge slot) names no edge to vouch for it, so it stays out, as it did when
//! the edge arm read `perspective_id`.

use std::collections::{HashMap, HashSet};

use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::mass_function::{
    cached_combination_predicate, ingest_template_predicate, not_retracted_predicate,
    IS_COMPOUND_DEFINER_CALL,
};
use crate::visibility::Viewer;

/// A source `x` is at least as widely readable as the claim `c` when it is
/// public, or when the claim is not public and the source belongs to the
/// claim's own owner group (an edge only as a single-owner edge: a co-owned
/// edge is readable by the members of BOTH groups, fewer than the claim's).
///
/// The ONE spelling of cache admissibility, as a boolean SQL expression over
/// the `mass_functions` row aliased `mf` and ITS claim aliased `c` (both
/// already in scope; pass the aliases without a dot). It is read by
/// [`DerivationScopeRepository::cache_admissible`] (the fold's filter) and by
/// `MassFunctionRepository::cache_owner_frame_for_claim` (which frame owns
/// the cache), so the two cannot disagree about a row. Written inclusively
/// (an `EXISTS` over the visible source, see the module doc): it gives the
/// same answer on a maintenance connection and on an application session.
#[must_use]
pub fn cache_admissible_predicate(mf: &str, c: &str) -> String {
    format!(
        "({mf}.retracted_at IS NULL \
       AND ({mf}.visibility = 'public' \
            OR ({c}.visibility <> 'public' AND {mf}.owner_group_id = {c}.owner_group_id)) \
       AND ({mf}.evidence_id IS NULL \
            OR EXISTS (SELECT 1 FROM evidence e \
                        WHERE e.id = {mf}.evidence_id \
                          AND (e.visibility = 'public' \
                               OR ({c}.visibility <> 'public' \
                                   AND e.owner_group_id = {c}.owner_group_id)))) \
       AND ({mf}.combination_method IS DISTINCT FROM 'edge_factor' \
            OR ({mf}.perspective_id IS NULL AND {mf}.slot_id IS NULL) \
            OR ({mf}.slot_kind = 'edge' \
                AND EXISTS (SELECT 1 FROM edges ed \
                        WHERE ed.id = {mf}.slot_id \
                          AND (ed.visibility = 'public' \
                               OR ({c}.visibility <> 'public' \
                                   AND ed.owner_group_id = {c}.owner_group_id \
                                   AND ed.co_owner_group_id IS NULL)) \
                          AND EXISTS (SELECT 1 FROM claims s \
                                       WHERE s.id = ed.source_id \
                                         AND (s.visibility = 'public' \
                                              OR ({c}.visibility <> 'public' \
                                                  AND s.owner_group_id = {c}.owner_group_id)))))))"
    )
}

/// The derivation half of [`DerivationScopeRepository::viewer_derived`], over
/// a `mass_functions mf` already in scope: every source the row was derived
/// from (the evidence it cites; for an edge-factor row, the edge and the
/// edge's source claim) is visible to the viewer. Placeholders are
/// `Viewer::splice`'s.
pub(crate) const VIEWER_DERIVED_PREDICATE: &str = "(mf.evidence_id IS NULL \
            OR EXISTS (SELECT 1 FROM evidence e \
                        WHERE e.id = mf.evidence_id /* {VISIBILITY:e} */)) \
       AND (mf.combination_method IS DISTINCT FROM 'edge_factor' \
            OR (mf.perspective_id IS NULL AND mf.slot_id IS NULL) \
            OR (mf.slot_kind = 'edge' \
                AND EXISTS (SELECT 1 FROM edges ed \
                        WHERE ed.id = mf.slot_id /* {EDGE_VISIBILITY:ed} */ \
                          AND EXISTS (SELECT 1 FROM claims s \
                                       WHERE s.id = ed.source_id \
                                         /* {VISIBILITY:s} */))))";

/// A cached belief as [`DerivationScopeRepository::cache_to_judge`] reads it:
/// the columns a fold writes, and the frames it may be a fold on.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct CacheToJudge {
    pub belief: Option<f64>,
    pub plausibility: Option<f64>,
    pub pignistic_prob: Option<f64>,
    pub mass_on_empty: Option<f64>,
    pub mass_on_missing: Option<f64>,
    pub open_world_mass: Option<f64>,
    pub classification: Option<String>,
    /// The frame the cache records. When it records none: for a current
    /// non-compound, every frame a live row of it sits on; for a compound or a retired
    /// claim, none.
    pub frames: Vec<Uuid>,
}

/// Repository for derivation-scoped belief reads.
pub struct DerivationScopeRepository;

impl DerivationScopeRepository {
    /// Of the `mass_functions` rows `row_ids`, those that may enter THEIR
    /// claim's cached belief (and anything stored from the same fold): every
    /// derivation source (the row itself, the evidence it cites and, for an
    /// edge-factor row, the edge and the edge's source claim) is at least as
    /// widely readable as the claim. For a public claim that is "public"; for
    /// a group claim, "public, or owned by the claim's own group".
    ///
    /// A row whose claim this session cannot see is not admitted (no session
    /// that cannot see a claim folds its rows).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn cache_admissible<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        row_ids: &[Uuid],
    ) -> Result<HashSet<Uuid>, DbError> {
        if row_ids.is_empty() {
            return Ok(HashSet::new());
        }
        let sql = format!(
            "SELECT mf.id FROM mass_functions mf \
               JOIN claims c ON c.id = mf.claim_id \
             WHERE mf.id = ANY($1) AND mf.retracted_at IS NULL AND {admissible}",
            admissible = cache_admissible_predicate("mf", "c"),
        );
        let ids: Vec<Uuid> = sqlx::query_scalar(&sql)
            .bind(row_ids)
            .fetch_all(executor)
            .await?;
        Ok(ids.into_iter().collect())
    }

    /// Whether the edge factor of `edge_id` on `target_id`, were it stored now
    /// with the tenancy of its target claim (what an ordinary writer's row
    /// gets), could enter that claim's cached belief: the rule
    /// [`Self::cache_admissible`] applies to the stored row, asked before
    /// there is one. Read-only; for a dry run that predicts a wire.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn edge_factor_would_be_admissible<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        edge_id: Uuid,
        target_id: Uuid,
    ) -> Result<bool, DbError> {
        let sql = format!(
            "SELECT EXISTS (SELECT 1 FROM claims c \
               CROSS JOIN LATERAL (SELECT NULL::timestamptz AS retracted_at, \
                      c.visibility, c.owner_group_id, NULL::uuid AS evidence_id, \
                      'edge_factor'::text AS combination_method, \
                      NULL::uuid AS perspective_id, 'edge'::text AS slot_kind, \
                      $1::uuid AS slot_id) mf \
              WHERE c.id = $2 AND {admissible})",
            admissible = cache_admissible_predicate("mf", "c"),
        );
        Ok(sqlx::query_scalar(&sql)
            .bind(edge_id)
            .bind(target_id)
            .fetch_one(executor)
            .await?)
    }

    /// The tenancy (`is public`, owner group) of each claim among `ids` that
    /// `viewer` can read; an id that is no claim, or one the viewer cannot
    /// read, is absent.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn claim_tenancy_among<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, (bool, Uuid)>, DbError> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let sql = viewer.splice(
            "SELECT c.id, c.visibility = 'public', c.owner_group_id FROM claims c \
             WHERE c.id = ANY($1) /* {VISIBILITY:c} */",
            2,
        );
        let mut q = sqlx::query_as::<_, (Uuid, bool, Uuid)>(&sql).bind(ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor)
            .await?
            .into_iter()
            .map(|(id, public, owner)| (id, (public, owner)))
            .collect())
    }

    /// Of the `mass_functions` rows `row_ids`, those whose every derivation
    /// source `viewer` can read (the same sources as [`Self::cache_admissible`],
    /// under the viewer's predicates; `edges` under the co-ownership
    /// intersection). A group member gets the rows derived from its group's
    /// private sources; a reader outside the group does not. A bypass viewer
    /// admits every row it is given.
    ///
    /// The session's own row security applies on top of the predicate, so
    /// on an UNSTAMPED application session a private source is invisible and
    /// its rows are not admitted for anyone, which is what that session can
    /// show.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn viewer_derived<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        row_ids: &[Uuid],
    ) -> Result<HashSet<Uuid>, DbError> {
        if row_ids.is_empty() {
            return Ok(HashSet::new());
        }
        let sql = viewer.splice(
            &format!(
                "SELECT mf.id FROM mass_functions mf \
                 WHERE mf.id = ANY($1) AND mf.retracted_at IS NULL /* {{VISIBILITY:mf}} */ \
                   AND {VIEWER_DERIVED_PREDICATE}"
            ),
            2,
        );
        let mut q = sqlx::query_scalar(&sql).bind(row_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let ids: Vec<Uuid> = q.fetch_all(executor).await?;
        Ok(ids.into_iter().collect())
    }

    /// How many of `claim_id`'s `mass_functions` rows `viewer` may see a
    /// belief folded from: rows it can see whose every derivation source it
    /// can read (the [`Self::viewer_derived`] rule). This is the count a
    /// reader is told (`GET /api/v1/claims/:id/belief`'s
    /// `mass_function_count`): a row on a public claim is public whatever it
    /// was derived from, so a plain visible-row count rose when a private
    /// edge was wired, an existence oracle over the private source.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn count_viewer_derived_for_claim<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_id: Uuid,
    ) -> Result<i64, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT COUNT(*) FROM mass_functions mf \
                 WHERE mf.claim_id = $1 AND mf.retracted_at IS NULL /* {{VISIBILITY:mf}} */ \
                   AND {VIEWER_DERIVED_PREDICATE}"
            ),
            2,
        );
        let mut q = sqlx::query_scalar(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }

    /// The ids of `claim_id`'s combine inputs on every frame, as the cache
    /// owner rule counts them (`MassFunctionRepository::cache_owner_frame_for_claim`):
    /// rows `viewer` can see, on a frame it can see, that are neither a cached
    /// combination, nor retracted (migration 184), nor an ingest template.
    /// Pass them to
    /// [`Self::cache_admissible`] to learn whether ANY of the claim's BBAs may
    /// enter its cache (ruling R-80).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn combine_input_ids_for_claim<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT mf.id FROM mass_functions mf \
                   JOIN frames f ON f.id = mf.frame_id \
                 WHERE mf.claim_id = $1 \
                   AND NOT {cached} \
                   AND {not_retracted} \
                   AND NOT {template} \
                   /* {{VISIBILITY:mf}} */ /* {{VISIBILITY:f}} */",
                cached = cached_combination_predicate("mf."),
                not_retracted = not_retracted_predicate("mf."),
                template = ingest_template_predicate("mf.", "f."),
            ),
            2,
        );
        let mut q = sqlx::query_scalar(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Whether `claim_id`, as `viewer` reads it, is a NON-compound claim with
    /// a cached belief (any of `belief`, `plausibility`, `pignistic_prob`
    /// set): a cache the recomputes keep as a fold of the claim's own BBAs. A
    /// compound's is not one (its belief is a query over its leaves, and the
    /// cache owner rule never refolds it, though `update_with_evidence` writes
    /// it as a fold of the compound's own BBAs), so it is never a fold cache
    /// here; [`Self::cache_to_judge`] reads it. A claim the viewer cannot read
    /// has none.
    ///
    /// The compound role is read with definer rights, through migration 193's
    /// [`IS_COMPOUND_DEFINER_CALL`] (the cache owner rule's own test): role is
    /// structure. On an application connection row security filters `edges`
    /// and `claims`, so the inline `claim_role::IS_COMPOUND_SQL` read there
    /// found no compound when every child was private to a group the caller
    /// is not in, and a vacate gate then took the compound's cache for a fold
    /// of its own BBAs (backlog bbece56a). The definer decides the role on the
    /// whole graph on every connection.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn claim_has_fold_cache<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_id: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM claims c \
                     WHERE c.id = $1 \
                       AND (c.belief IS NOT NULL OR c.plausibility IS NOT NULL \
                            OR c.pignistic_prob IS NOT NULL) \
                       AND NOT (SELECT {is_compound}) \
                       /* {{VISIBILITY:c}} */)",
                // Named in code, not only inside the format string, so the
                // role-blind belief-read lint sees the role dispatch.
                is_compound = IS_COMPOUND_DEFINER_CALL,
            ),
            2,
        );
        let mut q = sqlx::query_scalar(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }

    /// Whether `claim_id`, as `viewer` reads it, holds a fold cache
    /// ([`Self::claim_has_fold_cache`]: a non-compound claim with a cached
    /// belief) that COULD HAVE FOLDED one of the `mass_functions` rows
    /// `row_ids` (ruling R-80 as amended for backlog d96bf019, migration 415):
    /// the cache's fold time is unknown (`claims.belief_folded_at` NULL), or
    /// one of the rows was first stored no later than it
    /// (`mass_functions.first_stored_at <= claims.belief_folded_at`).
    ///
    /// A cache cannot carry the direction and weight of an input that did not
    /// exist when it was written, so a row first stored after the cache was
    /// last written never makes it vacatable. `first_stored_at`, not
    /// `created_at`: the BBA upsert resets `created_at` when it rewrites a row
    /// in place, and a row folded while admissible, narrowed, then rewritten
    /// must still count. A narrowing after the fold changes neither time, so a
    /// cache that folded a since-narrowed input still could have folded it.
    ///
    /// Empty `row_ids`: `false` unless the fold time is unknown, since then no
    /// row is in question. Callers pass the inputs they found inadmissible.
    /// A retracted row is no input: it never counts as one the cache could
    /// have folded (the callers' reads already exclude retracted rows).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn cache_could_have_folded<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_id: Uuid,
        row_ids: &[Uuid],
    ) -> Result<bool, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM claims c \
                     WHERE c.id = $1 \
                       AND (c.belief IS NOT NULL OR c.plausibility IS NOT NULL \
                            OR c.pignistic_prob IS NOT NULL) \
                       AND NOT (SELECT {is_compound}) \
                       AND (c.belief_folded_at IS NULL \
                            OR EXISTS (SELECT 1 FROM mass_functions mf \
                                        WHERE mf.id = ANY($2) \
                                          AND mf.claim_id = c.id \
                                          AND {not_retracted} \
                                          AND mf.first_stored_at <= c.belief_folded_at)) \
                       /* {{VISIBILITY:c}} */)",
                // Named in code, as in `claim_has_fold_cache`, so the
                // role-blind belief-read lint sees the role dispatch.
                is_compound = IS_COMPOUND_DEFINER_CALL,
                not_retracted = not_retracted_predicate("mf."),
            ),
            3,
        );
        let mut q = sqlx::query_scalar(&sql).bind(claim_id).bind(row_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }

    /// Whether the cached belief of `claim_id` MAY HAVE BEEN WRITTEN SINCE
    /// `since`, OR FOR ANOTHER AUDIENCE THAN THE CLAIM HAS NOW, as far as the
    /// record shows. One of:
    ///
    /// * its fold time (`claims.belief_folded_at`, migration 415) is `since` or
    ///   later, or unknown (NULL), or the interval is certain (Bel 1 or Pl 0):
    ///   the fold time moves only with a changed value, and further input
    ///   leaves a certain interval as it is while the mass on the empty set
    ///   changes;
    /// * a publicize or a share moved the claim, at any time
    ///   (`security_events`, `details.claim_ids`: every claim the act moved,
    ///   the revisions a share brought along included), so the value may have
    ///   been folded for the audience of before;
    /// * a privatization plan moved it from one group into another or back to
    ///   where it was (`privatization_audit`), at any time.
    ///
    /// The fold time is the moment of the write (`clock_timestamp()`), and a
    /// fold reads its input before it writes, so a value dated before `since`
    /// was read before `since`. A move's record bears the time its transaction
    /// BEGAN, and nothing stored says when it ended, so no comparison of that
    /// time with `since` or with the fold time tells which came first: a
    /// recorded move counts whenever it was. The answer errs towards `true`,
    /// also for a claim that was folded again after its move.
    ///
    /// Not seen: a move whose record does not name its claims. The operator
    /// commands that move claims between groups, or reverse a restriction, name
    /// them in a manifest file only. A narrowing adds no reader and is left out.
    ///
    /// Asked of a compound's cache only: an atom's is refolded, not judged, so
    /// the answer for a claim that is no compound is `true`, as it is for a
    /// claim the viewer cannot read. Maintenance connection only:
    /// row security hides both audit tables from any other session, which
    /// would be answered from the claim row alone.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn cache_may_be_written_since<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_id: Uuid,
        since: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, DbError> {
        Self::cache_age_unproven(
            executor,
            viewer,
            claim_id,
            since,
            "AND NOT EXISTS (SELECT 1 FROM security_events e \
                   WHERE e.event_type IN ('claim.publicized', 'claim.shared_with_team') \
                     AND e.success \
                     AND (e.details->'claim_ids') @> jsonb_build_array(c.id)) \
             AND NOT EXISTS (SELECT 1 FROM privatization_audit a \
                   WHERE a.entity_id = c.id AND a.kind = 'claim' \
                     AND a.action IN ('item.reassign', 'item.revert'))",
        )
        .await
    }

    /// The first part of [`Self::cache_may_be_written_since`] alone: whether
    /// the cached belief of `claim_id` may have been written since `since`, by
    /// its fold time and its interval. The claim's moves are not asked about.
    ///
    /// `true` for a claim the viewer cannot read.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn cache_age_may_be_since<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_id: Uuid,
        since: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, DbError> {
        Self::cache_age_unproven(executor, viewer, claim_id, since, "").await
    }

    /// Whether the claim row does not show a cache older than `since`, or
    /// `unmoved` (a condition on the claim `c`, a literal of this module) does
    /// not hold.
    async fn cache_age_unproven<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_id: Uuid,
        since: chrono::DateTime<chrono::Utc>,
        unmoved: &'static str,
    ) -> Result<bool, DbError> {
        // belief-profile: allow-literal (rounding tolerance for a certain interval)
        let sql = viewer.splice(
            &format!(
                "SELECT NOT EXISTS (SELECT 1 FROM claims c \
                     WHERE c.id = $1 \
                       AND (SELECT {is_compound}) \
                       AND c.belief_folded_at < $2 \
                       AND COALESCE(c.belief, 0) < 1 - 1e-9 \
                       AND COALESCE(c.plausibility, 1) > 1e-9 \
                       {unmoved} \
                       /* {{VISIBILITY:c}} */)",
                // Named in code, as in `cache_to_judge`, so the role-blind
                // belief-read lint sees the role dispatch.
                is_compound = IS_COMPOUND_DEFINER_CALL,
            ),
            3,
        );
        let mut q = sqlx::query_scalar(&sql).bind(claim_id).bind(since);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }

    /// The cached belief of `claim_id`, as `viewer` reads it, with what a
    /// widening act needs to judge it when it cannot refold it. `None` for a
    /// claim with no cache (none of `belief`, `plausibility`, `pignistic_prob`)
    /// and for one the viewer cannot read. Whatever the claim's role now: a
    /// claim that was a compound when its cache was kept answers like one that
    /// still is.
    ///
    /// Nothing here says where the value came from, because nothing stored does:
    /// a propagation writes the value columns and leaves the recorded frame, a
    /// fold's input can be deleted, and a row the viewer cannot read is not
    /// seen. Compare the value with a fold instead. The compound role is read
    /// with definer rights, as in [`Self::claim_has_fold_cache`].
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn cache_to_judge<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_id: Uuid,
    ) -> Result<Option<CacheToJudge>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT c.belief, c.plausibility, c.pignistic_prob, c.mass_on_empty, \
                        c.mass_on_missing, c.open_world_mass, c.classification, \
                        CASE WHEN c.belief_frame_id IS NOT NULL \
                                 THEN ARRAY[c.belief_frame_id] \
                             WHEN c.is_current AND NOT (SELECT {is_compound}) \
                                 THEN ARRAY(SELECT DISTINCT mf.frame_id \
                                              FROM mass_functions mf \
                                             WHERE mf.claim_id = c.id \
                                               AND {not_retracted} \
                                             ORDER BY mf.frame_id) \
                             ELSE ARRAY[]::uuid[] END AS frames \
                   FROM claims c \
                  WHERE c.id = $1 \
                    AND (c.belief IS NOT NULL OR c.plausibility IS NOT NULL \
                         OR c.pignistic_prob IS NOT NULL) \
                    /* {{VISIBILITY:c}} */",
                // Named in code, as in `claim_has_fold_cache`, so the
                // role-blind belief-read lint sees the role dispatch.
                is_compound = IS_COMPOUND_DEFINER_CALL,
                not_retracted = not_retracted_predicate("mf."),
            ),
            2,
        );
        let mut q = sqlx::query_as(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(executor).await?)
    }

    /// Whether the scope row `scope_id` of `scope_type` (`community` or
    /// `perspective`) is at least as widely readable as the claim `claim_id`,
    /// both as `viewer` reads them: the scope is public, or the claim is not
    /// public and the scope belongs to the claim's own owner group (the rule
    /// of [`cache_admissible_predicate`], applied to the scope row). Any other
    /// scope type, a scope or claim the viewer cannot read: `false`.
    ///
    /// A `ds_combined_beliefs` row takes its claim's tenancy (migrations 168
    /// and 218), so a row keyed by a scope its claim's readers may not read
    /// tells them the scope's id, that it scopes the claim, and its fold. A
    /// widening act asks this, against the claim's tenancy after the act,
    /// before it writes such a row afresh (backlog 4d8df0cf).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn scope_reaches_claim_audience<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_id: Uuid,
        scope_type: &str,
        scope_id: Uuid,
    ) -> Result<bool, DbError> {
        let template = match scope_type {
            "community" => {
                "SELECT EXISTS (SELECT 1 FROM claims c, communities k \
                   WHERE c.id = $1 AND k.id = $2 \
                     AND (k.visibility = 'public' \
                          OR (c.visibility <> 'public' AND k.owner_group_id = c.owner_group_id)) \
                     /* {VISIBILITY:c} */ /* {VISIBILITY:k} */)"
            }
            "perspective" => {
                "SELECT EXISTS (SELECT 1 FROM claims c, perspectives k \
                   WHERE c.id = $1 AND k.id = $2 \
                     AND (k.visibility = 'public' \
                          OR (c.visibility <> 'public' AND k.owner_group_id = c.owner_group_id)) \
                     /* {VISIBILITY:c} */ /* {VISIBILITY:k} */)"
            }
            _ => return Ok(false),
        };
        let sql = viewer.splice(template, 3);
        let mut q = sqlx::query_scalar(&sql).bind(claim_id).bind(scope_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }
}
