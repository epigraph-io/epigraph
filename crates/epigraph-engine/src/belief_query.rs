//! Library-level `get_belief` function.
//!
//! Lifted from `epigraph-mcp/src/tools/ds.rs` so episcience and other crates
//! can call it with `(pool, claim_id, frame_id)` without spawning MCP-over-stdio.
//!
//! The MCP handler in `tools/ds.rs` becomes a thin adapter that delegates here
//! and shapes the result into a `CallToolResult`.

use std::collections::{BTreeSet, HashMap, HashSet};

use epigraph_core::ClaimId;
use epigraph_db::{
    ClaimRepository, FrameRepository, MassFunctionRepository, MassFunctionRow,
    PerspectiveRepository, PgPool,
};
use epigraph_ds::{combination, FocalElement, FrameOfDiscernment, MassFunction};
use thiserror::Error;

use crate::atom_items::AxiomRow;
use crate::belief_modes::BeliefModes;
use crate::belief_profile::{
    overrides_in, BeliefProfile, FrameTier, PerspectiveTier, ProfileIdentity, DEFAULT_PROFILE_NAME,
};
use crate::edge_factor::{effective_source_strength_profiled, PerspectiveReliability};
use epigraph_db::FrameRow;
use uuid::Uuid;

/// Errors from the library-level `get_belief` function.
#[derive(Debug, Error)]
pub enum BeliefQueryError {
    /// Database access failed.
    #[error("database error: {0}")]
    Db(#[from] epigraph_db::DbError),

    /// Dempster-Shafer computation failed (e.g. total conflict, empty frame).
    #[error("DS computation error: {0}")]
    Ds(#[from] epigraph_ds::DsError),

    /// Failed to parse mass function JSON (returned as `String` by `from_json_masses`).
    #[error("failed to parse mass function: {0}")]
    ParseMasses(String),

    /// The requested frame does not exist.
    #[error("frame {0} not found")]
    FrameNotFound(Uuid),

    /// The requested claim does not exist.
    #[error("claim {0} not found")]
    ClaimNotFound(Uuid),

    /// The atom evidence fold of a framed read failed: the read of the
    /// atom's AEF input, or the fold itself (see [`get_framed_belief_conn_under`]).
    #[error("atom fold error: {0}")]
    AtomFold(String),
}

/// Result of a belief query.
///
/// Mirrors the fields returned by the MCP `get_belief` tool.
#[derive(Debug, Clone, PartialEq)]
pub struct BeliefInterval {
    /// Dempster-Shafer belief (lower bound on probability).
    pub belief: f64,
    /// Dempster-Shafer plausibility (upper bound on probability).
    pub plausibility: f64,
    /// Pignistic probability (BetP) — use this for ordering claims.
    pub pignistic_prob: f64,
    /// Mass on the conflict focal element.
    pub mass_on_conflict: f64,
    /// Mass on the missing focal element.
    pub mass_on_missing: f64,
    /// `true` when the result was computed from a specific frame; `false` for
    /// the unframed cached fallback.
    pub framed: bool,
    /// Short string describing how the value was derived.
    ///
    /// Possible values: `"recomputed"`, `"no_bbas"`, `"cached"`.
    pub source: String,
}

impl BeliefInterval {
    /// Default returned when the frame exists but has no BBAs for this claim.
    pub fn empty_frame(hypothesis_count: usize) -> Self {
        Self {
            belief: 0.0,
            plausibility: 1.0,
            // belief-profile: allow-literal (the uniform 1/n BetP of a frame with no evidence)
            pignistic_prob: 1.0 / hypothesis_count as f64,
            mass_on_conflict: 0.0,
            mass_on_missing: 0.0,
            framed: true,
            source: "no_bbas".to_string(),
        }
    }

    /// Default returned when no frame is specified and the claim has no DS data:
    /// the interval of the LEAST-COMMITTED binary BBA whose pignistic
    /// probability is `truth_value` (backlog 3c4ddac0).
    ///
    /// That BBA is [`MassFunction::from_pignistic_prior`], the same shape
    /// `ds_auto` seeds from a claim's `truth_value`, read here through the same
    /// `epigraph_ds::measures` the framed path uses:
    ///
    /// | `t` | BBA | Bel | Pl | BetP |
    /// |---|---|---|---|---|
    /// | `t > ½` | m(true) = 2t−1, m(Θ) = 2−2t | 2t−1 | 1 | t |
    /// | `t = ½` | vacuous | 0 | 1 | ½ |
    /// | `t < ½` | m(false) = 1−2t, m(Θ) = 2t | 0 | 2t | t |
    /// | `t = 1` / `t = 0` | dogmatic | 1 / 0 | 1 / 0 | 1 / 0 |
    ///
    /// The earlier `{belief: t, plausibility: 1, pignistic_prob: t}` was no
    /// BBA at all: on a binary frame BetP = Bel + (Pl − Bel)/2, so Bel = t with
    /// Pl = 1 has BetP (1+t)/2, not t. BetP is still exactly `t`, which keeps
    /// this read in agreement with `EFFECTIVE_BELIEF_SCORE_SQL`'s no-DS arm
    /// (the score the recall / traverse / query_claims gates compare). Bel and
    /// Pl are LOWER than before for every `t < 1`.
    ///
    /// Unlike the `ds_auto` seed, `t` is not capped to the profile's
    /// truth-seed bounds: that cap keeps a stored BBA from absorbing later
    /// evidence under Dempster's rule, and nothing is combined here, while a
    /// cap would move BetP off the gates' `truth_value`. A `t` outside
    /// `[0, 1]` is clamped; a NaN reads as total ignorance.
    #[must_use]
    pub fn cached_from_truth(truth_value: f64) -> Self {
        let frame = truth_prior_frame();
        let target = FocalElement::positive(BTreeSet::from([TRUTH_PRIOR_TRUE]));
        let prior = MassFunction::from_pignistic_prior(
            frame.clone(),
            TRUTH_PRIOR_TRUE,
            truth_value.clamp(0.0, 1.0),
        )
        // `Ok(None)`: t = ½, the vacuous BBA. `Err`: only a NaN `t` reaches
        // here (the frame is binary and the index valid), which carries no
        // information either.
        .ok()
        .flatten()
        .unwrap_or_else(|| MassFunction::vacuous(frame));
        Self {
            belief: epigraph_ds::measures::belief(&prior, &target),
            plausibility: epigraph_ds::measures::plausibility(&prior, &target),
            pignistic_prob: epigraph_ds::measures::pignistic_probability(&prior, TRUTH_PRIOR_TRUE),
            mass_on_conflict: 0.0,
            mass_on_missing: 0.0,
            framed: false,
            source: "cached".to_string(),
        }
    }
}

/// Hypothesis index of "the claim is true" in [`truth_prior_frame`].
const TRUTH_PRIOR_TRUE: usize = 0;

/// The binary frame [`BeliefInterval::cached_from_truth`] reads its prior on:
/// `truth_value` is a scalar about one proposition, so its BBA lives on
/// {true, false}. Built as a literal rather than through the fallible
/// `FrameOfDiscernment::new`, whose only refusal (an empty frame) cannot
/// apply to two distinct names.
fn truth_prior_frame() -> FrameOfDiscernment {
    FrameOfDiscernment {
        id: "truth_value_prior".to_string(),
        hypotheses: vec!["true".to_string(), "false".to_string()],
        version: 1,
    }
}

/// Query belief for `claim_id`, optionally scoped to `frame_id`.
///
/// - If `frame_id` is `Some`, live-recomputes Bel/Pl/BetP from stored BBAs
///   using Dempster's combination rule (mirrors the MCP framed path).
/// - If `frame_id` is `None`, returns the cached DS columns from the claim row
///   (mirrors the MCP unframed path). When no DS write has ever populated those
///   columns, falls back to the least-committed interval whose BetP is
///   `truth_value` ([`BeliefInterval::cached_from_truth`]), reported with the
///   same `source: "cached"`.
///
/// # Errors
///
/// Returns `BeliefQueryError::FrameNotFound` when `frame_id` is specified but
/// the frame does not exist.  Returns `BeliefQueryError::ClaimNotFound` when
/// the claim does not exist (unframed path only).
pub async fn get_belief(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    frame_id: Option<Uuid>,
) -> Result<BeliefInterval, BeliefQueryError> {
    get_belief_scoped(pool, None, viewer, claim_id, frame_id).await
}

/// [`get_belief`] on a caller-supplied connection, every read of it: the
/// form a request reaches through `ScopedPool::read_as`, so the session's
/// row security and the in-query predicates agree under FORCE (a member reads
/// its own group's claim, frame and BBAs). The pool forms delegate here.
///
/// In `SessionGucMode::Transaction` the connection is one transaction, so a
/// failed statement aborts the rest of the read; the best-effort per-frame
/// tier loads ([`FramedBeliefContext`]) then fail the read rather than
/// falling back. Session mode has no transaction and is unaffected.
///
/// # Errors
/// As [`get_belief`].
pub async fn get_belief_conn(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    frame_id: Option<Uuid>,
) -> Result<BeliefInterval, BeliefQueryError> {
    if let Some(frame_id) = frame_id {
        return framed_belief(conn, viewer, claim_id, frame_id, crate::atom_items::modes()).await;
    }

    // ── Unframed path: cached DS columns from claim row ───────────────────
    //
    // Backlog 152d9af6. This previously returned
    // `BeliefInterval::cached_from_truth(claim.truth_value)` unconditionally, so the
    // persisted DS columns were never read and plausibility was always the hardcoded
    // 1.0. Both the MCP tool schema and the doc comment above already promised the
    // cached columns, and `link_epistemic`'s readback already consulted them via
    // `ClaimRepository::get_belief_columns` — so the two channels disagreed, and a
    // claim moved by epistemic edges reported its pre-edge truth_value here while
    // reporting the edge-derived value there.
    let cols =
        ClaimRepository::get_belief_columns(&mut *conn, viewer, ClaimId::from_uuid(claim_id))
            .await?;

    // A claim row must exist even when its DS columns are NULL, so absence of the row
    // — not absence of the columns — is what ClaimNotFound means.
    let Some(cols) = cols else {
        return Err(BeliefQueryError::ClaimNotFound(claim_id));
    };

    // `belief` and `plausibility` together are the load-bearing pair: a DS write sets
    // both, so requiring both prevents reporting a half-written row as authoritative.
    if let (Some(belief), Some(plausibility)) = (cols.belief, cols.plausibility) {
        return Ok(BeliefInterval {
            belief,
            plausibility,
            // BetP is derived, and older rows predate the column being populated;
            // fall back to belief rather than to truth_value, which is the scalar this
            // whole read path exists to stop conflating with the DS state.
            pignistic_prob: cols.pignistic_prob.unwrap_or(belief),
            // belief-profile: allow-literal (a NULL cached mass is no mass)
            mass_on_conflict: cols.mass_on_empty.unwrap_or(0.0),
            // belief-profile: allow-literal (a NULL cached mass is no mass)
            mass_on_missing: cols.mass_on_missing.unwrap_or(0.0),
            framed: false,
            source: "cached".to_string(),
        });
    }

    // No DS state has ever been written for this claim. Fall back to the truth_value
    // reconstruction rather than reporting zeros — a belief of 0.0 would make an
    // unassessed claim indistinguishable from a refuted one. The reconstruction is
    // the least-committed BBA with BetP = truth_value (backlog 3c4ddac0), so BetP
    // here equals the score the truth gates read for the same row.
    let claim = ClaimRepository::get_by_id(&mut *conn, viewer, ClaimId::from_uuid(claim_id))
        .await?
        .ok_or(BeliefQueryError::ClaimNotFound(claim_id))?;

    Ok(BeliefInterval::cached_from_truth(claim.truth_value.value()))
}

/// [`get_belief`] with the caller's tenancy-aware pool, when it has one.
///
/// Ruling R-22: a framed read folds only the BBAs whose sources `viewer` can
/// read, and that is decided by a read the SESSION's row security also
/// filters. On an unstamped application pool every group-private row is
/// invisible, so a group member's read would drop its own group's claim,
/// frame and BBAs. With `scoped`, EVERY read of the call (the claim's cached
/// columns, the frame, the assignment, the BBAs, the lens tiers, the
/// derivation and source reads) runs on one connection stamped with `viewer`
/// ([`get_belief_conn`]); without it, on one connection of `pool`, as before.
///
/// # Errors
/// As [`get_belief`].
pub async fn get_belief_scoped(
    pool: &PgPool,
    scoped: Option<&epigraph_db::ScopedPool>,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    frame_id: Option<Uuid>,
) -> Result<BeliefInterval, BeliefQueryError> {
    let mut conn = scope_conn(pool, scoped, viewer).await?;
    get_belief_conn(&mut conn, viewer, claim_id, frame_id).await
}

/// The framed path of [`get_belief_conn`] (`frame_id` given) under explicit
/// belief modes, where [`get_belief_conn`] reads this process's
/// ([`crate::atom_items::modes`]).
///
/// Which fold the read runs depends on `modes.atom_fold()` and the claim's
/// role, exactly as the single atom-cache writer
/// ([`crate::edge_factor::recompute_atom_cache_with`]) scopes the AEF, so
/// every atom read under one `EPIGRAPH_ATOM_FOLD` mode groups its evidence
/// the same way the cache does:
///
/// * **the AEF**, on a 2-hypothesis frame, for a standalone under
///   `aef_standalone` or `aef` and for a leaf atom under `aef`: the claim's
///   [`crate::atom_items::AxiomMode::Display`] rows that sit on this frame
///   and whose every derivation source the viewer can read, folded by
///   [`crate::atom_items::atom_fold_under`] (one item per canonical source
///   key, the within-group rule, the same-human rule across items). The rows
///   are the AEF's: an ingest template and a compound-source edge row read
///   one-sided are treated as the atom's cache fold treats them, and a seed
///   is kept only while it is the sole input among THOSE rows (the frame
///   and the viewer's scope rule apply before the seed rule, so a seed is
///   never dropped for input on another frame or for a row the viewer may
///   not fold, which would disclose that the row exists). So for a public
///   viewer of a public atom whose AEF input is all on this frame, the read
///   equals the cache [`crate::edge_factor::recompute_atom_cache`] writes; a
///   member of a private source's group folds that source's rows, as on the
///   legacy read. Input on other frames is not read: a framed read stays a
///   per-frame read;
/// * **the legacy fold** everywhere else (any claim under `legacy`, a leaf
///   under `aef_standalone`, a compound, a procedural or rule claim, and any
///   frame of another size such as `claim_validity`):
///   [`combine_framed_bbas`], ignoring every
///   [`crate::source_dependence::ATTRIBUTED_METHOD`] row, so an attribution
///   moves no served read before the fold that groups it is switched on.
///
/// Under `legacy` no role is read and the read issues no statement it did
/// not issue before.
///
/// **Row security** (the `claim_role` module doc): on an application session
/// a compound whose whole decomposition the viewer cannot see reads as a
/// standalone, so under an AEF mode its own rows are grouped by item key for
/// that viewer. Nothing is written by a read.
///
/// # Errors
/// As [`get_belief`]; [`BeliefQueryError::AtomFold`] when the AEF input
/// read or the fold fails.
pub async fn get_framed_belief_conn_under(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    frame_id: Uuid,
    modes: &BeliefModes,
) -> Result<BeliefInterval, BeliefQueryError> {
    framed_belief(conn, viewer, claim_id, frame_id, modes).await
}

/// The **viewer lens** of a claim (backlog c08ba5fa): its belief folded on
/// read from the inputs `viewer` may read, on the frame the shared cache
/// folds. Returns that frame and the interval; `None` when `viewer` may read
/// no input of the claim, and on a compound. A claim whose inputs `viewer`
/// may not read answers exactly as a claim with none.
///
/// The shared cache (`claims.belief`, `ds_combined_beliefs`) holds the fold
/// of the inputs EVERY reader of the claim may read, so an input narrower
/// than the claim (a co-owned edge, which a reader sees only from inside
/// both of its groups) never reaches it. A reader inside that input's
/// audience is owed the fold that includes it; this is that fold, computed
/// for `viewer` and never stored:
///
/// * the frame is the cache's: [`MassFunctionRepository::viewer_lens_frame`],
///   so the recorded owner while it holds an input `viewer` may read, else
///   the one the owner rule elects among the inputs `viewer` may read;
/// * the fold is the framed read of [`get_framed_belief_conn_under`] on that
///   frame with no perspective, which keeps exactly the rows whose
///   derivation sources `viewer` can read;
/// * nothing is written: every statement is a `SELECT` on `conn`, which the
///   caller stamps for `viewer`.
///
/// # Errors
/// As [`get_framed_belief_conn_under`].
pub async fn viewer_lensed_belief_conn(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    modes: &BeliefModes,
) -> Result<Option<(Uuid, BeliefInterval)>, BeliefQueryError> {
    let Some(frame_id) =
        MassFunctionRepository::viewer_lens_frame(&mut *conn, viewer, claim_id).await?
    else {
        return Ok(None);
    };
    let interval = framed_belief(conn, viewer, claim_id, frame_id, modes).await?;
    Ok(Some((frame_id, interval)))
}

/// One claim of a [`viewer_lensed_belief_batch_conn`] page that has an input
/// the viewer may read.
#[derive(Debug)]
pub struct ViewerLensedClaim {
    pub claim_id: Uuid,
    /// The frame the fold ran on.
    pub frame_id: Uuid,
    /// The fold, or why this one claim could not be folded.
    pub interval: Result<BeliefInterval, BeliefQueryError>,
}

/// [`viewer_lensed_belief_conn`] for a page of claims: each claim's entry is
/// the value that function returns for it, and a claim it answers `None` for
/// (no input `viewer` may read, or a compound) has no entry.
///
/// The number of statements does not grow with the page. The owner frames,
/// the BBAs, the assignments, the derivation scope and the sources are each
/// read once for the whole page; the frame row, its profile overrides and,
/// under an AEF mode, the page's roles and AEF input are read once per
/// DISTINCT owner frame.
///
/// A malformed stored BBA fails its own claim's entry only. A database error
/// fails the call. Like the single form it issues only `SELECT`s on `conn`,
/// which the caller stamps for `viewer`.
///
/// # Errors
/// `Db` on a query failure; [`BeliefQueryError::AtomFold`] when the page's
/// AEF input read fails.
pub async fn viewer_lensed_belief_batch_conn(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    modes: &BeliefModes,
) -> Result<Vec<ViewerLensedClaim>, BeliefQueryError> {
    let owners = MassFunctionRepository::viewer_lens_frames(&mut *conn, viewer, claim_ids).await?;
    if owners.is_empty() {
        return Ok(Vec::new());
    }
    // (claim, owner frame), in page order, each claim once.
    let mut seen = HashSet::new();
    let page: Vec<(Uuid, Uuid)> = claim_ids
        .iter()
        .filter(|id| seen.insert(**id))
        .filter_map(|id| owners.get(id).map(|frame_id| (*id, *frame_id)))
        .collect();
    let ids: Vec<Uuid> = page.iter().map(|(claim, _)| *claim).collect();

    let mut rows_of: HashMap<Uuid, Vec<MassFunctionRow>> = HashMap::new();
    for row in MassFunctionRepository::get_for_claims(&mut *conn, viewer, &ids).await? {
        if owners.get(&row.claim_id) == Some(&row.frame_id) {
            rows_of.entry(row.claim_id).or_default().push(row);
        }
    }
    let assigned: HashMap<Uuid, Option<i32>> =
        FrameRepository::get_claim_assignments(&mut *conn, viewer, &page)
            .await?
            .into_iter()
            .map(|a| (a.claim_id, a.hypothesis_index))
            .collect();

    // Per distinct frame: its row, its resolved lens, its claims' AEF rows.
    let mut frames: HashMap<Uuid, (FrameOfDiscernment, FramedBeliefContext)> = HashMap::new();
    let mut aef: HashMap<Uuid, Vec<AxiomRow>> = HashMap::new();
    for frame_id in page.iter().map(|(_, f)| *f).collect::<BTreeSet<_>>() {
        let frame_row = FrameRepository::get_by_id(&mut *conn, viewer, frame_id)
            .await?
            .ok_or(BeliefQueryError::FrameNotFound(frame_id))?;
        let frame = FrameOfDiscernment::new(frame_row.name.clone(), frame_row.hypotheses.clone())?;
        let ctx = FramedBeliefContext::resolve(&mut *conn, viewer, &frame_row, None).await?;
        let on_frame: Vec<Uuid> = page
            .iter()
            .filter(|(_, f)| *f == frame_id)
            .map(|(claim, _)| *claim)
            .collect();
        aef.extend(
            aef_rows_for(&mut *conn, viewer, &on_frame, frame_id, &frame, &ctx, modes).await?,
        );
        frames.insert(frame_id, (frame, ctx));
    }

    // The legacy folds' rows and sources, the whole page at once.
    let legacy: Vec<MassFunctionRow> = ids
        .iter()
        .filter(|id| !aef.contains_key(id))
        .flat_map(|id| rows_of.get(id).cloned().unwrap_or_default())
        .collect();
    let legacy = crate::derivation_scope::retain_for_viewer(
        &mut *conn,
        viewer,
        without_attributions(legacy),
    )
    .await?;
    let sources =
        crate::source_dependence::bba_sources_for_rows(&mut *conn, viewer, &legacy).await?;
    let mut legacy_of: HashMap<Uuid, (Vec<MassFunctionRow>, Vec<_>)> = HashMap::new();
    for (row, source) in legacy.into_iter().zip(sources) {
        let entry = legacy_of.entry(row.claim_id).or_default();
        entry.0.push(row);
        entry.1.push(source);
    }

    Ok(page
        .into_iter()
        .map(|(claim_id, frame_id)| {
            let (frame, ctx) = &frames[&frame_id];
            let interval = if let Some(aef) = aef.get(&claim_id) {
                let rows = rows_of.get(&claim_id).map_or(&[][..], Vec::as_slice);
                aef_interval(frame, rows, ctx, aef, "recomputed")
            } else {
                let (rows, sources) = legacy_of.remove(&claim_id).unwrap_or_default();
                let hypothesis_index = crate::edge_factor::resolve_hypothesis_index(
                    assigned.get(&claim_id).copied().flatten(),
                    frame.hypothesis_count(),
                );
                legacy_interval(frame, hypothesis_index, &rows, sources, ctx, "recomputed")
            };
            ViewerLensedClaim {
                claim_id,
                frame_id,
                interval,
            }
        })
        .collect())
}

/// The framed path of [`get_belief_conn`]: live recomputation from stored
/// BBAs (see [`get_framed_belief_conn_under`] for the fold it runs).
async fn framed_belief(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    frame_id: Uuid,
    modes: &BeliefModes,
) -> Result<BeliefInterval, BeliefQueryError> {
    // ── Framed path: live recomputation from stored BBAs ──────────────
    let frame_row = FrameRepository::get_by_id(&mut *conn, viewer, frame_id)
        .await?
        .ok_or(BeliefQueryError::FrameNotFound(frame_id))?;

    let frame = FrameOfDiscernment::new(frame_row.name.clone(), frame_row.hypotheses.clone())?;

    let assignment =
        FrameRepository::get_claim_assignment(&mut *conn, viewer, claim_id, frame_id).await?;
    let hypothesis_index = crate::edge_factor::resolve_hypothesis_index(
        assignment.and_then(|a| a.hypothesis_index),
        frame.hypothesis_count(),
    );

    let all_bbas =
        MassFunctionRepository::get_for_claim_frame(&mut *conn, viewer, claim_id, frame_id).await?;

    if all_bbas.is_empty() {
        return Ok(BeliefInterval::empty_frame(frame.hypothesis_count()));
    }

    // Discount each BBA by its calibrated reliability (evidence-type weight
    // × locality, via the resolved belief profile) before combining, so the
    // framed read agrees with the cached `claims.pignistic_prob` that the
    // recompute path writes. No perspective → the served profile with this
    // frame's overrides, exactly what the recompute resolves.
    let ctx = FramedBeliefContext::resolve(&mut *conn, viewer, &frame_row, None).await?;
    let aef = aef_rows_for(
        &mut *conn,
        viewer,
        &[claim_id],
        frame_id,
        &frame,
        &ctx,
        modes,
    )
    .await?;
    framed_interval(
        conn,
        viewer,
        &frame,
        hypothesis_index,
        all_bbas,
        &ctx,
        aef.get(&claim_id).map(Vec::as_slice),
        "recomputed",
    )
    .await
}

/// Compute a **perspective-scoped** belief on demand — the "frame function".
///
/// This is `get_belief`'s framed path re-weighted from one observer's
/// viewpoint: every stored BBA on `(claim, frame)` is Shafer-discounted by its
/// reliability *for this perspective* before combination, where the perspective
/// may override both the evidence-type weight (`source_reliability`) and the
/// locality factor (`locality_reliability`) on top of the per-frame / global
/// calibration tiers. Because it recomputes from the labelled BBAs, it works
/// regardless of how the evidence was ingested — no cache, no write-path
/// dependency. A perspective with neither map (or an absent perspective)
/// expresses no opinion, so the result reduces exactly to the global
/// `get_belief`.
///
/// # Errors
/// `FrameNotFound` if `frame_id` is absent; `ClaimNotFound` if `claim_id` names
/// no claim row (checked only when the claim carries no BBAs in this frame —
/// see below); `ParseMasses`/`Ds` on malformed or uncombinable BBAs; `Db` on
/// query failure.
pub async fn get_perspective_belief(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    frame_id: Uuid,
    perspective_id: Uuid,
) -> Result<BeliefInterval, BeliefQueryError> {
    get_perspective_belief_scoped(pool, None, viewer, claim_id, frame_id, perspective_id).await
}

/// [`get_perspective_belief`] with the caller's tenancy-aware pool, when it
/// has one: every read on one connection stamped with `viewer` (see
/// [`get_belief_scoped`]).
///
/// # Errors
/// As [`get_perspective_belief`].
pub async fn get_perspective_belief_scoped(
    pool: &PgPool,
    scoped: Option<&epigraph_db::ScopedPool>,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    frame_id: Uuid,
    perspective_id: Uuid,
) -> Result<BeliefInterval, BeliefQueryError> {
    let mut conn = scope_conn(pool, scoped, viewer).await?;
    get_perspective_belief_conn(&mut conn, viewer, claim_id, frame_id, perspective_id).await
}

/// [`get_perspective_belief`] on a caller-supplied connection, every read of
/// it (see [`get_belief_conn`]). The pool forms delegate here.
///
/// # Errors
/// As [`get_perspective_belief`].
pub async fn get_perspective_belief_conn(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    frame_id: Uuid,
    perspective_id: Uuid,
) -> Result<BeliefInterval, BeliefQueryError> {
    get_perspective_belief_conn_under(
        conn,
        viewer,
        claim_id,
        frame_id,
        perspective_id,
        crate::atom_items::modes(),
    )
    .await
}

/// [`get_perspective_belief_conn`] under explicit belief modes: the fold
/// each claim runs is chosen as [`get_framed_belief_conn_under`] chooses it,
/// under the lens of `perspective_id`.
///
/// # Errors
/// As [`get_perspective_belief`]; [`BeliefQueryError::AtomFold`] when the
/// AEF input read or the fold fails.
pub async fn get_perspective_belief_conn_under(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    frame_id: Uuid,
    perspective_id: Uuid,
    modes: &BeliefModes,
) -> Result<BeliefInterval, BeliefQueryError> {
    let frame_row = FrameRepository::get_by_id(&mut *conn, viewer, frame_id)
        .await?
        .ok_or(BeliefQueryError::FrameNotFound(frame_id))?;
    let frame = FrameOfDiscernment::new(frame_row.name.clone(), frame_row.hypotheses.clone())?;

    let assignment =
        FrameRepository::get_claim_assignment(&mut *conn, viewer, claim_id, frame_id).await?;
    let hypothesis_index = crate::edge_factor::resolve_hypothesis_index(
        assignment.and_then(|a| a.hypothesis_index),
        frame.hypothesis_count(),
    );

    let all_bbas =
        MassFunctionRepository::get_for_claim_frame(&mut *conn, viewer, claim_id, frame_id).await?;
    if all_bbas.is_empty() {
        // An empty BBA set is ambiguous on its own: it is equally the signature
        // of a real claim with no evidence in this frame AND of a `claim_id`
        // that names nothing at all, so without this probe a typo'd UUID
        // returns a byte-identical `empty_frame` body and the caller cannot
        // tell the two apart. Probe ONLY on this branch — `mass_functions
        // .claim_id` is `REFERENCES claims(id)`, so a non-empty BBA set already
        // proves the claim row exists — which keeps the evidence-bearing path
        // at zero extra queries.
        if ClaimRepository::get_by_id(&mut *conn, viewer, ClaimId::from_uuid(claim_id))
            .await?
            .is_none()
        {
            return Err(BeliefQueryError::ClaimNotFound(claim_id));
        }
        return Ok(BeliefInterval::empty_frame(frame.hypothesis_count()));
    }

    // The perspective's frame-function config: its `belief_profile` override
    // object, source-reliability (evidence type) and locality-reliability
    // (pathway). Absent/empty → no opinion → the computation reduces to the
    // global `get_belief`.
    let ctx =
        FramedBeliefContext::resolve(&mut *conn, viewer, &frame_row, Some(perspective_id)).await?;
    let aef = aef_rows_for(
        &mut *conn,
        viewer,
        &[claim_id],
        frame_id,
        &frame,
        &ctx,
        modes,
    )
    .await?;
    framed_interval(
        conn,
        viewer,
        &frame,
        hypothesis_index,
        all_bbas,
        &ctx,
        aef.get(&claim_id).map(Vec::as_slice),
        "recomputed_perspective",
    )
    .await
}

/// The lens a framed-belief combination runs under: one resolved
/// [`BeliefProfile`], resolved ONCE per `(frame, perspective)` and reused
/// across every claim on a page.
///
/// The profile carries every parameter the fold reads (the served profile,
/// then the frame tier, then the perspective tier; see
/// [`crate::belief_profile`]). Hoisting the resolution out of the per-claim
/// combine is what eliminates the lensed recall N+1: the perspective row, the
/// per-frame override lookups and the calibration are frame/perspective-scoped,
/// not claim-scoped. [`get_perspective_belief_batch`] resolves the context
/// once and the pure combine ([`combine_framed_bbas`]) touches the DB zero
/// more times.
///
/// It is also the lens context of the atom fold
/// ([`crate::atom_items::atom_axiom_rows`], SPEC §3.3 "Lens context"): there
/// the global profile and the perspective tier apply, while each row's frame
/// tier comes from that row's own frame, because the atom fold reads several
/// frames at once. That is what [`Self::profile_for_frame`] resolves: the
/// context's base profile, the row frame's tier, then this context's
/// perspective tier, in one resolution, so the tier order (perspective over
/// frame over global) holds per row. The context's own frame tier (from
/// [`Self::resolve`]) is not read there. A context built by [`Self::new`],
/// [`Self::global`] or [`Self::for_perspective`] carries no frame tier.
#[derive(Debug, Clone)]
pub struct FramedBeliefContext {
    /// The global profile, before any frame or perspective tier: what
    /// [`Self::profile_for_frame`] resolves a row's frame tier over.
    base: BeliefProfile,
    /// The perspective tier's reliability maps (`None`: no lens).
    perspective: Option<PerspectiveReliability>,
    /// The perspective tier's `belief_profile` override object.
    perspective_overrides: Option<serde_json::Value>,
    /// The resolved profile: `base`, then this context's frame tier (if any),
    /// then the perspective tier.
    profile: BeliefProfile,
    /// The named global profile the lens was resolved over (provenance; not
    /// part of the hash).
    name: &'static str,
}

impl FramedBeliefContext {
    /// A lens context with no frame tier: the global profile of
    /// `calibration` ([`BeliefProfile::from_calibration`]), and the querying
    /// perspective's reliability overrides when there is a lens (`None` is
    /// the global, no-lens read).
    #[must_use]
    pub fn new(
        calibration: crate::calibration::CalibrationConfig,
        perspective: Option<PerspectiveReliability>,
    ) -> Self {
        Self::over(
            BeliefProfile::from_calibration(&calibration),
            FrameTier::default(),
            perspective,
            None,
        )
    }

    /// A context over an already-resolved profile, resolved over the default
    /// named profile ([`DEFAULT_PROFILE_NAME`], the only one served today).
    /// It carries no tier inputs of its own: [`Self::profile_for_frame`]
    /// resolves a frame tier over `profile` itself.
    #[must_use]
    pub fn from_profile(profile: BeliefProfile) -> Self {
        Self {
            base: profile.clone(),
            perspective: None,
            perspective_overrides: None,
            profile,
            name: DEFAULT_PROFILE_NAME,
        }
    }

    /// The global (no-lens) context over the served profile
    /// ([`BeliefProfile::served`]: `CALIBRATION_PATH`, else the calibration
    /// compiled into the binary, exactly as the cache recompute does).
    #[must_use]
    pub fn global() -> Self {
        Self::from_profile(BeliefProfile::served().clone())
    }

    /// The lens context of `perspective_id` with no frame tier: the served
    /// profile (as [`Self::global`]) under the perspective's tier (its
    /// reliability maps and its `belief_profile` override object), resolved
    /// exactly as [`get_perspective_belief`] resolves them (an unknown or
    /// empty perspective is no opinion). `None` is the global context.
    ///
    /// This is the context a compound read under a lens passes to
    /// [`crate::compound_belief::derive_compound_belief_batch`], so a compound
    /// under lens P is derived from its leaves under lens P (SPEC §3.3).
    ///
    /// # Errors
    /// `Db` if the perspective read fails.
    pub async fn for_perspective(
        pool: &PgPool,
        viewer: &epigraph_db::visibility::Viewer,
        perspective_id: Option<Uuid>,
    ) -> Result<Self, BeliefQueryError> {
        let Some(pid) = perspective_id else {
            return Ok(Self::global());
        };
        let (perspective, perspective_overrides) =
            perspective_tier_inputs(pool, viewer, pid).await?;
        Ok(Self::over(
            BeliefProfile::served().clone(),
            FrameTier::default(),
            Some(perspective),
            perspective_overrides,
        ))
    }

    /// `base` resolved under `frame`, then the perspective tier; the
    /// perspective tier inputs are kept for [`Self::profile_for_frame`].
    fn over(
        base: BeliefProfile,
        frame: FrameTier<'_>,
        perspective: Option<PerspectiveReliability>,
        perspective_overrides: Option<serde_json::Value>,
    ) -> Self {
        let profile = base.resolve(
            frame,
            PerspectiveTier {
                overrides: perspective_overrides.as_ref(),
                reliability: perspective.as_ref(),
            },
        );
        Self {
            base,
            perspective,
            perspective_overrides,
            profile,
            name: DEFAULT_PROFILE_NAME,
        }
    }

    /// The profile a row of the frame whose tier is `frame` folds under in
    /// this lens: the context's base profile, then `frame`, then this
    /// context's perspective tier (one [`BeliefProfile::resolve`], so a
    /// perspective's named weight still displaces the frame's dedicated
    /// weight). The context's own frame tier, if any, is not applied.
    #[must_use]
    pub fn profile_for_frame(&self, frame: FrameTier<'_>) -> BeliefProfile {
        self.base.resolve(
            frame,
            PerspectiveTier {
                overrides: self.perspective_overrides.as_ref(),
                reliability: self.perspective.as_ref(),
            },
        )
    }

    /// The read's profile identity `{name, hash}`: what `BeliefView.profile`
    /// reports (SPEC §3.5).
    #[must_use]
    pub fn profile_identity(&self) -> ProfileIdentity {
        ProfileIdentity {
            name: self.name.to_string(),
            hash: self.profile_hash(),
        }
    }

    /// The resolved profile every fold under this context reads.
    #[must_use]
    pub fn profile(&self) -> &BeliefProfile {
        &self.profile
    }

    /// BLAKE3 hash of the resolved profile (see
    /// [`BeliefProfile::profile_hash`]): what a belief read under this
    /// context reports as its profile identity.
    #[must_use]
    pub fn profile_hash(&self) -> String {
        self.profile.profile_hash()
    }

    /// Resolve the lens from the DB exactly once.
    ///
    /// Per-frame loads are best-effort: a DB error there falls back to the
    /// tier below (`.ok().flatten()`) rather than failing the read, matching
    /// the recompute path. The frame's generic override object comes from the
    /// `frame_row` the caller already holds. When `perspective_id` is `Some`,
    /// the perspective row is resolved and an unknown perspective reduces to
    /// no opinion, so a lensed read over an un-configured observer equals the
    /// global read.
    ///
    /// On the caller's connection, so a group-private perspective is read
    /// under the viewer's own session (see [`get_belief_conn`] for what a
    /// swallowed error costs in transaction mode).
    pub(crate) async fn resolve(
        conn: &mut sqlx::PgConnection,
        viewer: &epigraph_db::visibility::Viewer,
        frame_row: &FrameRow,
        perspective_id: Option<Uuid>,
    ) -> Result<Self, BeliefQueryError> {
        let frame_id = frame_row.id;
        let per_frame_intra =
            FrameRepository::get_intra_evidence_locality_factor(&mut *conn, frame_id)
                .await
                .ok()
                .flatten();
        let per_frame_weights =
            FrameRepository::get_per_frame_evidence_type_weights(&mut *conn, frame_id)
                .await
                .ok()
                .flatten();
        let (perspective, perspective_overrides) = match perspective_id {
            Some(pid) => {
                let (p, o) = perspective_tier_inputs(&mut *conn, viewer, pid).await?;
                (Some(p), o)
            }
            None => (None, None),
        };
        Ok(Self::over(
            BeliefProfile::served().clone(),
            FrameTier {
                overrides: overrides_in(&frame_row.properties),
                intra_evidence_locality_factor: per_frame_intra,
                evidence_type_weights: per_frame_weights.as_ref(),
            },
            perspective,
            perspective_overrides,
        ))
    }
}

/// The perspective tier's inputs from its row: the reliability maps and the
/// `belief_profile` override object. An unknown perspective is no opinion
/// (empty maps, no object), so a lensed read over an un-configured observer
/// equals the global read.
async fn perspective_tier_inputs<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    viewer: &epigraph_db::visibility::Viewer,
    perspective_id: Uuid,
) -> Result<(PerspectiveReliability, Option<serde_json::Value>), BeliefQueryError> {
    Ok(
        match PerspectiveRepository::get_by_id(executor, viewer, perspective_id).await? {
            Some(p) => (
                PerspectiveReliability {
                    source_reliability: p.source_reliability().unwrap_or_default(),
                    locality_reliability: p.locality_reliability().unwrap_or_default(),
                },
                p.properties.as_ref().and_then(overrides_in).cloned(),
            ),
            None => (PerspectiveReliability::default(), None),
        },
    )
}

/// Combine a claim's stored BBAs into one mass function — the pure (no-DB) core
/// shared by the single-claim and batch framed-belief paths.
///
/// Each BBA is discounted by its effective reliability under the context's
/// profile ([`effective_source_strength_profiled`]: perspective → per-frame →
/// profile tables → stored `source_strength` → unknown-type weight, with
/// locality applied) before the SAME combination the recompute/write path
/// uses ([`crate::source_dependence::combine_with_owner_dependence`], with
/// the profile's conflict threshold). The rows' sources arrive in
/// `source_keys` (one per row, from
/// [`crate::source_dependence::bba_sources_for_rows`]; a bare
/// `Option<SourceKey>` carries no owner and gets only the same-source rule),
/// so this function issues no queries.
///
/// Returns `Ok(None)` only when `rows` is empty.
///
/// # Errors
/// `ParseMasses` on a malformed stored BBA; `Ds` when discounting or the fold
/// fails.
pub fn combine_framed_bbas<S: Into<crate::source_dependence::BbaSource>>(
    frame: &FrameOfDiscernment,
    rows: &[MassFunctionRow],
    source_keys: Vec<S>,
    ctx: &FramedBeliefContext,
) -> Result<Option<(MassFunction, f64)>, BeliefQueryError> {
    if rows.is_empty() {
        return Ok(None);
    }
    let items = discounted_items(frame, rows, source_keys, ctx)?;

    // Combine via the SAME function the recompute/write path uses: same-source
    // repeats (one agent re-reading one `source_url`) are folded cautiously
    // into one, agreeing BBAs of sibling agents of one human are folded
    // cautiously (ruling R-36), then everything is Dempster-folded
    // (`combine_multiple`). Using
    // that one function is what makes this compute-on-read result reproduce
    // the cached value for the same stored BBAs (backlog 4c42c0bf); a plain
    // `combine_multiple` here served the inflated same-source value while the
    // cache held the honest one.
    //
    // The conflict is reported the same way the recompute caches it
    // (`edge_factor::compute_combined_belief` -> `claims.mass_on_empty`): the
    // fold's `aggregate_conflict`, because Dempster normalises it out of the
    // combined mass. A single BBA is not folded; its own empty-set mass is
    // the conflict.
    let (combined, conflict) = crate::source_dependence::combine_with_owner_dependence(
        items,
        ctx.profile.combination.conflict_threshold,
    )
    .map_err(BeliefQueryError::Ds)?;
    Ok(Some((combined, conflict)))
}

/// Each row's BBA, discounted by its effective reliability under the
/// context's profile ([`effective_source_strength_profiled`]), paired with
/// its source, in row order: the inputs [`combine_framed_bbas`] folds, and
/// the ones `crate::rule_comparison` compares every rule on.
///
/// # Errors
/// `ParseMasses` on a malformed stored BBA; `Ds` when discounting fails.
pub(crate) fn discounted_items<S: Into<crate::source_dependence::BbaSource>>(
    frame: &FrameOfDiscernment,
    rows: &[MassFunctionRow],
    source_keys: Vec<S>,
    ctx: &FramedBeliefContext,
) -> Result<Vec<(crate::source_dependence::BbaSource, MassFunction)>, BeliefQueryError> {
    debug_assert_eq!(rows.len(), source_keys.len(), "one source key per row");
    let mut items = Vec::with_capacity(rows.len());
    for (row, key) in rows.iter().zip(source_keys) {
        let key: crate::source_dependence::BbaSource = key.into();
        let mf = MassFunction::from_json_masses(frame.clone(), &row.masses)
            .map_err(BeliefQueryError::ParseMasses)?;
        let alpha = effective_source_strength_profiled(row, &ctx.profile);
        items.push((
            key,
            combination::discount(&mf, alpha).map_err(BeliefQueryError::Ds)?,
        ));
    }
    Ok(items)
}

/// The ONE connection every read of a pool-form belief call runs on: a read
/// stamped with `viewer` when the caller has a tenancy-aware pool (row
/// security then admits the viewer's own groups' rows), else one from `pool`,
/// as before (ruling R-22; see [`get_belief_scoped`]).
enum ScopeConn<'a> {
    Stamped(epigraph_db::ScopedRead<'a>),
    Plain(sqlx::pool::PoolConnection<sqlx::Postgres>),
}

impl std::ops::Deref for ScopeConn<'_> {
    type Target = sqlx::PgConnection;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Stamped(r) => r,
            Self::Plain(c) => c,
        }
    }
}

impl std::ops::DerefMut for ScopeConn<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Stamped(r) => r,
            Self::Plain(c) => c,
        }
    }
}

async fn scope_conn<'a>(
    pool: &PgPool,
    scoped: Option<&'a epigraph_db::ScopedPool>,
    viewer: &epigraph_db::visibility::Viewer,
) -> Result<ScopeConn<'a>, BeliefQueryError> {
    Ok(match scoped {
        Some(sp) => ScopeConn::Stamped(sp.read_as(viewer).await?),
        None => ScopeConn::Plain(pool.acquire().await.map_err(epigraph_db::DbError::from)?),
    })
}

/// One claim's framed interval from its stored rows on `frame`, under the
/// lens `ctx`: the fold [`get_framed_belief_conn_under`] describes. `aef` is
/// `Some` (the claim's AEF display rows on this frame, from
/// [`aef_rows_for`]) exactly when the claim folds with the AEF; `None` runs
/// the legacy fold without the attribution rows.
///
/// Either way only the rows whose derivation sources `viewer` can read are
/// folded; none left reads as an empty frame. The AEF rows had that rule
/// applied before their seed rule ([`aef_rows_for`]); the legacy rows have it
/// applied here.
#[allow(clippy::too_many_arguments)]
async fn framed_interval(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame: &FrameOfDiscernment,
    hypothesis_index: usize,
    rows: Vec<MassFunctionRow>,
    ctx: &FramedBeliefContext,
    aef: Option<&[AxiomRow]>,
    source: &str,
) -> Result<BeliefInterval, BeliefQueryError> {
    if let Some(aef) = aef {
        return aef_interval(frame, &rows, ctx, aef, source);
    }

    let rows = without_attributions(rows);
    // Only the BBAs whose sources this viewer can read.
    let rows = crate::derivation_scope::retain_for_viewer(&mut *conn, viewer, rows).await?;
    let sources = crate::source_dependence::bba_sources_for_rows(conn, viewer, &rows).await?;
    legacy_interval(frame, hypothesis_index, &rows, sources, ctx, source)
}

/// The AEF arm of [`framed_interval`]: one claim's fold from its AEF display
/// rows `aef`, already scoped to the viewer. `rows` are the claim's fetched
/// rows on the frame. Issues no statement.
fn aef_interval(
    frame: &FrameOfDiscernment,
    rows: &[MassFunctionRow],
    ctx: &FramedBeliefContext,
    aef: &[AxiomRow],
    source: &str,
) -> Result<BeliefInterval, BeliefQueryError> {
    // The AEF rows are already this frame's, scoped to the viewer before
    // the seed rule; keeping only those among the fetched rows is a guard
    // that issues no statement. The AEF coarsens each to `binary_truth`
    // with TRUE = the claim's own hypothesis on this frame, so its
    // Bel/Pl/BetP of TRUE are this read's at `hypothesis_index`.
    let fetched: HashSet<Uuid> = rows.iter().map(|r| r.id).collect();
    let kept: Vec<AxiomRow> = aef
        .iter()
        .filter(|r| fetched.contains(&r.row_id()))
        .cloned()
        .collect();
    if kept.is_empty() {
        return Ok(BeliefInterval::empty_frame(frame.hypothesis_count()));
    }
    let folded = crate::atom_items::atom_fold_under(&kept, ctx.profile())
        .map_err(BeliefQueryError::AtomFold)?;
    Ok(BeliefInterval {
        belief: folded.belief(),
        plausibility: folded.plausibility(),
        pignistic_prob: folded.pignistic_prob(),
        mass_on_conflict: folded.mass_on_conflict(),
        mass_on_missing: folded.mass_on_missing(),
        framed: true,
        source: source.to_string(),
    })
}

/// The legacy arm of [`framed_interval`]: one claim's fold from the rows its
/// viewer may fold ([`crate::derivation_scope::retain_for_viewer`], without
/// attributions), each with its source. Issues no statement.
fn legacy_interval(
    frame: &FrameOfDiscernment,
    hypothesis_index: usize,
    rows: &[MassFunctionRow],
    sources: Vec<crate::source_dependence::BbaSource>,
    ctx: &FramedBeliefContext,
    source: &str,
) -> Result<BeliefInterval, BeliefQueryError> {
    if rows.is_empty() {
        return Ok(BeliefInterval::empty_frame(frame.hypothesis_count()));
    }
    let (combined, fold_conflict) = combine_framed_bbas(frame, rows, sources, ctx)?
        .expect("rows is non-empty so combination yields Some");
    let target = FocalElement::positive(BTreeSet::from([hypothesis_index]));
    Ok(BeliefInterval {
        belief: epigraph_ds::measures::belief(&combined, &target),
        plausibility: epigraph_ds::measures::plausibility(&combined, &target),
        pignistic_prob: epigraph_ds::measures::pignistic_probability(&combined, hypothesis_index),
        mass_on_conflict: fold_conflict,
        mass_on_missing: combined.mass_of_missing(),
        framed: true,
        source: source.to_string(),
    })
}

/// `rows` without the attribution rows
/// ([`crate::source_dependence::ATTRIBUTED_METHOD`]), which the legacy fold
/// never reads (a leaf atom stays on the legacy fold until `aef` is set).
///
/// An attribution re-cites an original BBA's evidence onto an atom. The
/// legacy fold keys a source by (agent, `source_url`), so it cannot tell an
/// attribution from independent corroboration of the row it re-cites, and
/// would count one paper twice. Only the atom evidence fold groups the two
/// (one canonical key per paper), so attribution reaches a served read only
/// through that fold, and an attribution written before an atom is folded by
/// it moves none of the atom's framed or lens reads.
fn without_attributions(mut rows: Vec<MassFunctionRow>) -> Vec<MassFunctionRow> {
    rows.retain(|r| {
        r.combination_method.as_deref() != Some(crate::source_dependence::ATTRIBUTED_METHOD)
    });
    rows
}

/// The claims of `ids` whose framed read on `frame` (id `frame_id`) folds
/// with the AEF under `modes`, each with the
/// [`crate::atom_items::AxiomMode::Display`] rows that read folds under `ctx`
/// (empty when it has none): the rows on this frame whose every derivation
/// source `viewer` can read, with the seed rule decided over those rows only
/// (`atom_items::atom_framed_rows_under`). A claim absent from the map runs
/// the legacy fold.
///
/// The scope is the single atom-cache writer's
/// ([`crate::edge_factor::recompute_atom_cache_with`]): a standalone under
/// `aef_standalone` or `aef`, a leaf atom under `aef`. Only a 2-hypothesis
/// frame is read with the AEF: the fold coarsens to `binary_truth`, which
/// would change what a read of a larger frame (`claim_validity`) measures.
///
/// Under `legacy`, or on a larger frame, no statement is issued. Otherwise
/// one role read and one AEF input read (with its derivation-scope read)
/// cover every claim of `ids`.
async fn aef_rows_for(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[Uuid],
    frame_id: Uuid,
    frame: &FrameOfDiscernment,
    ctx: &FramedBeliefContext,
    modes: &BeliefModes,
) -> Result<HashMap<Uuid, Vec<AxiomRow>>, BeliefQueryError> {
    use crate::atom_items::AtomFoldMode;
    use epigraph_db::repos::claim_role::{roles_batch, ClaimRole};

    let fold = modes.atom_fold();
    // belief-profile: allow-literal (the binary frame's hypothesis count)
    let binary = frame.hypothesis_count() == 2;
    if fold == AtomFoldMode::Legacy || !binary || ids.is_empty() {
        return Ok(HashMap::new());
    }
    let roles = roles_batch(&mut *conn, viewer, ids).await?;
    let covered: Vec<Uuid> = ids
        .iter()
        .copied()
        .filter(|id| match roles.get(id) {
            // `fold` is `aef_standalone` or `aef` here.
            Some(ClaimRole::Standalone) => true,
            Some(ClaimRole::Atom) => fold == AtomFoldMode::Aef,
            _ => false,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if covered.is_empty() {
        return Ok(HashMap::new());
    }
    let mut rows = crate::atom_items::atom_framed_rows_under(
        &mut *conn,
        viewer,
        &covered,
        frame_id,
        ctx,
        modes.compound_source_edges(),
    )
    .await
    .map_err(BeliefQueryError::AtomFold)?;
    Ok(covered
        .into_iter()
        .map(|id| {
            let r = rows.remove(&id).unwrap_or_default();
            (id, r)
        })
        .collect())
}

/// Batch sibling of [`get_perspective_belief`]: compute the lensed belief for a
/// whole page of claims under one `(frame, perspective)` lens, resolving the
/// perspective row + per-frame overrides + calibration **exactly once** for the
/// entire page instead of once per claim.
///
/// This is the fix for the lensed-recall N+1 (backlog
/// `9e33ddf7-53cb-4a5f-bcd3-1396f55c0f99`): the per-hit `recall`/`memory` loops
/// previously called [`get_perspective_belief`] once per hit, and each call
/// re-resolved the same frame row, perspective row, and per-frame override rows
/// from the DB. Here [`FramedBeliefContext::resolve`] runs once; only the
/// per-claim frame-assignment and BBA fetches (genuinely claim-scoped) remain in
/// the loop, and the combine ([`combine_framed_bbas`]) is pure.
///
/// Degrade-not-fail is preserved at the item level: the result is a per-claim
/// `Result`, so a single malformed claim's error is isolated and the caller can
/// warn + serve a null lens for that claim without aborting the page (spec §8).
/// A hard `Err` on the whole call means only that the frame or a page-level
/// resolution failed. Each `Ok(BeliefInterval)` is byte-identical to the value
/// [`get_perspective_belief`] would return for that claim.
///
/// # Errors
/// `FrameNotFound` if `frame_id` is absent; `Db` on a page-level query failure.
pub async fn get_perspective_belief_batch(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    frame_id: Uuid,
    perspective_id: Uuid,
) -> Result<Vec<(Uuid, Result<BeliefInterval, BeliefQueryError>)>, BeliefQueryError> {
    get_perspective_belief_batch_scoped(pool, None, viewer, claim_ids, frame_id, perspective_id)
        .await
}

/// [`get_perspective_belief_batch`] with the caller's tenancy-aware pool, when
/// it has one: the whole page on one connection stamped with `viewer` (see
/// [`get_belief_scoped`]).
///
/// # Errors
/// As [`get_perspective_belief_batch`].
pub async fn get_perspective_belief_batch_scoped(
    pool: &PgPool,
    scoped: Option<&epigraph_db::ScopedPool>,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    frame_id: Uuid,
    perspective_id: Uuid,
) -> Result<Vec<(Uuid, Result<BeliefInterval, BeliefQueryError>)>, BeliefQueryError> {
    let mut conn = scope_conn(pool, scoped, viewer).await?;
    get_perspective_belief_batch_conn(&mut conn, viewer, claim_ids, frame_id, perspective_id).await
}

/// [`get_perspective_belief_batch`] on a caller-supplied connection, every
/// read of it (see [`get_belief_conn`]). The pool forms delegate here.
///
/// In `SessionGucMode::Transaction` a DATABASE error on one claim aborts the
/// transaction, so the claims after it fail too; the item-level isolation
/// holds for a malformed BBA (a parse or fold error), which issues no
/// statement.
///
/// # Errors
/// As [`get_perspective_belief_batch`].
pub async fn get_perspective_belief_batch_conn(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    frame_id: Uuid,
    perspective_id: Uuid,
) -> Result<Vec<(Uuid, Result<BeliefInterval, BeliefQueryError>)>, BeliefQueryError> {
    get_perspective_belief_batch_conn_under(
        conn,
        viewer,
        claim_ids,
        frame_id,
        perspective_id,
        crate::atom_items::modes(),
    )
    .await
}

/// [`get_perspective_belief_batch_conn`] under explicit belief modes: each
/// claim's fold is chosen as [`get_framed_belief_conn_under`] chooses it. The
/// roles and the AEF input of the whole page are read once, with the lens;
/// a failure of that read fails the page, like the lens resolution.
///
/// # Errors
/// As [`get_perspective_belief_batch`]; [`BeliefQueryError::AtomFold`] when
/// the page's AEF input read fails.
pub async fn get_perspective_belief_batch_conn_under(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    frame_id: Uuid,
    perspective_id: Uuid,
    modes: &BeliefModes,
) -> Result<Vec<(Uuid, Result<BeliefInterval, BeliefQueryError>)>, BeliefQueryError> {
    let frame_row = FrameRepository::get_by_id(&mut *conn, viewer, frame_id)
        .await?
        .ok_or(BeliefQueryError::FrameNotFound(frame_id))?;
    let frame = FrameOfDiscernment::new(frame_row.name.clone(), frame_row.hypotheses.clone())?;

    // Resolve perspective + per-frame overrides + calibration ONCE per page.
    // This is the hoist that removes the N+1.
    let ctx =
        FramedBeliefContext::resolve(&mut *conn, viewer, &frame_row, Some(perspective_id)).await?;
    // The page's roles and AEF input, once (nothing under `legacy`).
    let aef = aef_rows_for(&mut *conn, viewer, claim_ids, frame_id, &frame, &ctx, modes).await?;

    let mut out = Vec::with_capacity(claim_ids.len());
    for &claim_id in claim_ids {
        out.push((
            claim_id,
            perspective_belief_for_claim(
                &mut *conn,
                viewer,
                claim_id,
                frame_id,
                &frame,
                &ctx,
                aef.get(&claim_id).map(Vec::as_slice),
            )
            .await,
        ));
    }
    Ok(out)
}

/// Compute one claim's lensed belief given an already-resolved
/// [`FramedBeliefContext`]. Only the frame-assignment and BBA fetches here are
/// claim-scoped; everything else was hoisted into `ctx`. Mirrors the tail of
/// [`get_perspective_belief`] exactly so the two produce identical intervals.
async fn perspective_belief_for_claim(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    frame_id: Uuid,
    frame: &FrameOfDiscernment,
    ctx: &FramedBeliefContext,
    aef: Option<&[AxiomRow]>,
) -> Result<BeliefInterval, BeliefQueryError> {
    let assignment =
        FrameRepository::get_claim_assignment(&mut *conn, viewer, claim_id, frame_id).await?;
    let hypothesis_index = crate::edge_factor::resolve_hypothesis_index(
        assignment.and_then(|a| a.hypothesis_index),
        frame.hypothesis_count(),
    );

    let all_bbas =
        MassFunctionRepository::get_for_claim_frame(&mut *conn, viewer, claim_id, frame_id).await?;
    if all_bbas.is_empty() {
        return Ok(BeliefInterval::empty_frame(frame.hypothesis_count()));
    }

    // Claim-scoped like the BBA fetch above (the scope and source reads are
    // one query each, skipped when no row needs them), so the page-level
    // hoist is unchanged.
    framed_interval(
        conn,
        viewer,
        frame,
        hypothesis_index,
        all_bbas,
        ctx,
        aef,
        "recomputed_perspective",
    )
    .await
}

// The frame-function reliability composition (perspective × per-frame ×
// profile, at both the evidence-type and locality tiers) is unit-tested at
// its source (`effective_source_strength_unit`, `belief_profile_golden`).
// The full DB chain — get_perspective_belief vs get_belief over stored BBAs —
// is covered by the `perspective_frame_function` sqlx integration test.

/// The `shadow` view of one claim under `mode` (SPEC §7.1): `None` in
/// [`CompoundBeliefMode::Legacy`](crate::belief_view::CompoundBeliefMode),
/// which issues no query at all. In `Shadow`, the claim's
/// [`BeliefView`](crate::belief_view::BeliefView) under the global lens: a
/// compound's derived value (R-DEP over the viewer's visible leaves, with its
/// `not_all` valuation), or an atom's or standalone's AEF value. A procedural
/// or rule claim, or a claim the viewer cannot see, has none.
///
/// The shadow never changes or fails the served read: a computation error is
/// logged and the view omitted. It is always the `binary_truth` value under
/// the global lens, whatever frame or lens the served read used.
///
/// **Known gap, carried from the atom reader** (`atom_axiom`'s module doc):
/// on an application session row security can hide a compound's whole
/// decomposition from a viewer; the role read then finds no compound, so that
/// compound's own rows fold as an atom's and its frozen cache can be read as a
/// `Legacy` leaf. The derivation is exact on a connection that bypasses row
/// security. Per-request reads close this before any mode serves derived
/// values (the read-dispatch PR fails closed or reads roles with definer
/// rights); the shadow, off by default, is diagnostic only until then.
pub async fn shadow_belief(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    mode: crate::belief_view::CompoundBeliefMode,
) -> Option<crate::belief_view::BeliefView> {
    if mode != crate::belief_view::CompoundBeliefMode::Shadow {
        return None;
    }
    let mut conn = match pool.acquire().await {
        Ok(conn) => conn,
        Err(error) => {
            tracing::warn!(claim = %claim_id, %error, "shadow belief omitted: acquire failed");
            return None;
        }
    };
    shadow_belief_conn(&mut conn, viewer, claim_id, mode).await
}

/// [`shadow_belief`] on a caller-supplied connection: the form a request
/// reaches through `ScopedPool::read_as`, so the compound and atom reads run
/// under the viewer's own session (row security on an unstamped session
/// admits public rows only). Issues no statement outside `Shadow` mode.
pub async fn shadow_belief_conn(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    mode: crate::belief_view::CompoundBeliefMode,
) -> Option<crate::belief_view::BeliefView> {
    if mode != crate::belief_view::CompoundBeliefMode::Shadow {
        return None;
    }
    match shadow_view(conn, viewer, claim_id).await {
        Ok(view) => view,
        Err(error) => {
            tracing::warn!(claim = %claim_id, %error, "shadow belief omitted");
            None
        }
    }
}

/// [`shadow_belief`]'s computation: the compound derivation first, then the
/// atom view.
async fn shadow_view(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
) -> Result<Option<crate::belief_view::BeliefView>, String> {
    let ctx = FramedBeliefContext::global();
    let ids = [claim_id];
    if let Some(view) =
        crate::compound_belief::derive_compound_belief_batch(&mut *conn, viewer, &ids, &ctx)
            .await?
            .remove(&claim_id)
    {
        return Ok(Some(view));
    }
    Ok(
        crate::compound_belief::atom_belief_view_batch(conn, viewer, &ids, &ctx)
            .await?
            .remove(&claim_id),
    )
}

#[cfg(test)]
mod tests {
    use super::BeliefInterval;

    const EPS: f64 = 1e-9;

    fn near(a: f64, b: f64) -> bool {
        (a - b).abs() < EPS
    }

    /// Backlog 3c4ddac0: the no-DS fallback must be the interval of SOME
    /// binary BBA. On {true, false}, BetP(true) = Bel + (Pl − Bel)/2, so
    /// BetP is the midpoint of [Bel, Pl]. The old `{t, 1, t}` breaks this for
    /// every t < 1 (its midpoint is (1+t)/2).
    #[test]
    fn cached_from_truth_is_the_interval_of_a_binary_bba() {
        for i in 0..=100 {
            let t = f64::from(i) / 100.0;
            let b = BeliefInterval::cached_from_truth(t);
            assert!(
                b.belief <= b.pignistic_prob + EPS && b.pignistic_prob <= b.plausibility + EPS,
                "t={t}: Bel {} <= BetP {} <= Pl {} must hold",
                b.belief,
                b.pignistic_prob,
                b.plausibility
            );
            assert!(
                near(b.pignistic_prob, (b.belief + b.plausibility) / 2.0),
                "t={t}: on a binary frame BetP must be the midpoint of [Bel, Pl], \
                 got Bel {} Pl {} BetP {} — no BBA has this interval",
                b.belief,
                b.plausibility,
                b.pignistic_prob
            );
        }
    }

    /// The fallback is the LEAST-committed BBA with BetP = t (the
    /// `from_pignistic_prior` shape), spelled here independently in closed
    /// form: Bel = max(0, 2t−1), Pl = min(1, 2t), BetP = t. BetP staying t is
    /// what keeps `get_belief` in agreement with the gates'
    /// `EFFECTIVE_BELIEF_SCORE_SQL` no-DS arm (`truth_value`).
    #[test]
    fn cached_from_truth_matches_the_least_committed_closed_form() {
        for i in 0..=100 {
            let t = f64::from(i) / 100.0;
            let b = BeliefInterval::cached_from_truth(t);
            let (bel, pl) = ((2.0 * t - 1.0).max(0.0), (2.0 * t).min(1.0));
            assert!(
                near(b.belief, bel) && near(b.plausibility, pl) && near(b.pignistic_prob, t),
                "t={t}: want (Bel {bel}, Pl {pl}, BetP {t}), got ({}, {}, {})",
                b.belief,
                b.plausibility,
                b.pignistic_prob
            );
            assert!(!b.framed);
            assert_eq!(b.source, "cached");
            assert!(near(b.mass_on_conflict, 0.0) && near(b.mass_on_missing, 0.0));
        }
    }

    /// Named points, both sides of ½ and both dogmatic ends.
    #[test]
    fn cached_from_truth_named_points() {
        for (t, bel, pl) in [
            (0.73, 0.46, 1.0),
            (0.3, 0.0, 0.6),
            (0.5, 0.0, 1.0),
            (1.0, 1.0, 1.0),
            (0.0, 0.0, 0.0),
        ] {
            let b = BeliefInterval::cached_from_truth(t);
            assert!(
                near(b.belief, bel) && near(b.plausibility, pl) && near(b.pignistic_prob, t),
                "t={t}: want ({bel}, {pl}, {t}), got ({}, {}, {})",
                b.belief,
                b.plausibility,
                b.pignistic_prob
            );
        }
    }

    /// `cached_from_truth` is public and takes a bare f64: an out-of-range
    /// value clamps to the dogmatic end, and a NaN reads as total ignorance
    /// rather than leaking into the interval.
    #[test]
    fn cached_from_truth_out_of_range_and_nan() {
        let hi = BeliefInterval::cached_from_truth(1.7);
        assert!(near(hi.belief, 1.0) && near(hi.plausibility, 1.0) && near(hi.pignistic_prob, 1.0));
        let lo = BeliefInterval::cached_from_truth(-0.2);
        assert!(near(lo.belief, 0.0) && near(lo.plausibility, 0.0) && near(lo.pignistic_prob, 0.0));
        let nan = BeliefInterval::cached_from_truth(f64::NAN);
        assert!(
            near(nan.belief, 0.0) && near(nan.plausibility, 1.0) && near(nan.pignistic_prob, 0.5),
            "NaN must read as vacuous, got ({}, {}, {})",
            nan.belief,
            nan.plausibility,
            nan.pignistic_prob
        );
    }
}
