//! The stored scoped folds of a claim (`ds_combined_beliefs`): one row per
//! `(frame, claim, scope)`, where the scope is `global` (every BBA of the
//! frame), a `perspective` (that perspective's BBAs) or a `community`.
//!
//! The REST evidence route (`POST /frames/:id/evidence`) writes them as it
//! stores a BBA. A widening act (`crate::visibility_act`) deletes a moved
//! claim's rows as folded for its old audience (migration 215) and then
//! writes them afresh here, for the new audience, so a scoped read right after
//! the act finds a value rather than nothing (backlog 4d8df0cf). Both use the
//! same folds:
//!
//! * the `global` row is [`crate::edge_factor::preview_claim_belief_on_frame`],
//!   the value the REST route stores for it ([`global_fold`]);
//! * a `perspective` or `community` row is [`fold_scope_rows`] over the
//!   scope's BBAs, which the REST route calls too.
//!
//! Every fold keeps only the BBAs the claim's stored beliefs may be computed
//! from (`crate::derivation_scope::retain_for_cache`: every source at least
//! as widely readable as the claim), read against the claim's tenancy at the
//! time of the fold.

use epigraph_db::repos::derivation_scope::DerivationScopeRepository;
use epigraph_db::visibility::Viewer;
use epigraph_db::{CommunityRepository, FrameRepository, MassFunctionRepository, MassFunctionRow};
use epigraph_ds::{FrameOfDiscernment, MassFunction};
use sqlx::Acquire as _;
use uuid::Uuid;

/// The conflict threshold the REST evidence route folds a scope with when
/// its request names none, and the one a recompute uses.
pub const DEFAULT_CONFLICT_THRESHOLD: f64 = 0.3;

/// The values one `ds_combined_beliefs` row stores.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopedFold {
    pub belief: f64,
    pub plausibility: f64,
    pub pignistic_prob: f64,
    /// The conflict the whole fold saw (for one BBA, its own empty-set mass).
    pub mass_on_empty: f64,
    pub mass_on_missing: f64,
    /// The fold's conflict; `None` when one BBA was not folded.
    pub conflict_k: Option<f64>,
    /// The rule that produced the fold; `None` when one BBA was not folded.
    pub strategy: Option<String>,
}

/// Belief, plausibility, pignistic probability and missing mass of the
/// claim's hypothesis in `combined`. A missing, negative or out-of-range index
/// reads as hypothesis 0, as the cache writer resolves it.
#[must_use]
pub fn hypothesis_belief(
    combined: &MassFunction,
    ds_frame: &FrameOfDiscernment,
    hypothesis_index: Option<i32>,
) -> (f64, f64, f64, f64) {
    use epigraph_ds::{measures, FocalElement};

    let h_idx =
        crate::edge_factor::resolve_hypothesis_index(hypothesis_index, ds_frame.hypothesis_count());
    let supported = FocalElement::positive(std::collections::BTreeSet::from([h_idx]));
    let bel = measures::belief(combined, &supported);
    let pl = measures::plausibility(combined, &supported);
    let betp = measures::pignistic_probability(combined, h_idx);
    let m_missing = combined.mass_of_missing();
    (bel, pl, betp, m_missing)
}

/// The scoped fold of `rows` (a scope's stored BBAs of one claim and frame):
/// raw masses, no discount, restricted to the rows the claim's stored beliefs
/// may be computed from, folded by the owner-aware rule (sibling agents of one
/// human are reduced cautiously, never multiplied). `Ok(None)` when no row is
/// left or none parses on `ds_frame`.
///
/// Stored-row semantics: `mass_on_empty` and `conflict_k` are both the
/// conflict the whole fold saw; a single BBA is not folded, so its
/// `mass_on_empty` is its own conflict mass and `conflict_k` / `strategy` are
/// `None`. `strategy` is `Dempster`, or `cautious+Dempster` when a same-human
/// sibling group was reduced.
///
/// # Errors
/// A read of the rows' admissibility or sources, or the fold, fails.
pub async fn fold_scope_rows(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    ds_frame: &FrameOfDiscernment,
    hypothesis_index: Option<i32>,
    rows: Vec<MassFunctionRow>,
    conflict_threshold: f64,
) -> Result<Option<ScopedFold>, String> {
    let mut rows = crate::derivation_scope::retain_for_cache(&mut *conn, rows)
        .await
        .map_err(|e| format!("scope rows: {e}"))?;
    rows.sort_by_key(|r| r.id);
    let rows: Vec<(MassFunctionRow, MassFunction)> = rows
        .into_iter()
        .filter_map(|row| {
            MassFunction::from_json_masses(ds_frame.clone(), &row.masses)
                .ok()
                .map(|m| (row, m))
        })
        .collect();
    if rows.is_empty() {
        return Ok(None);
    }
    let stored: Vec<MassFunctionRow> = rows.iter().map(|(r, _)| r.clone()).collect();
    let sources = crate::source_dependence::bba_sources_for_rows(&mut *conn, viewer, &stored)
        .await
        .map_err(|e| format!("scope sources: {e}"))?;
    let folded = rows.len() >= 2;
    let cautious = crate::source_dependence::has_same_owner_siblings(&sources);
    let items = sources
        .into_iter()
        .zip(rows.into_iter().map(|(_, m)| m))
        .collect();
    let (combined, k) =
        crate::source_dependence::combine_with_owner_dependence(items, conflict_threshold)
            .map_err(|e| format!("scope fold: {e}"))?;
    let (belief, plausibility, pignistic_prob, mass_on_missing) =
        hypothesis_belief(&combined, ds_frame, hypothesis_index);
    Ok(Some(ScopedFold {
        belief,
        plausibility,
        pignistic_prob,
        mass_on_empty: k,
        mass_on_missing,
        conflict_k: folded.then_some(k),
        // The rule that produced the stored fold, in the spelling `/assess`
        // stores for a cautious-then-Dempster fold.
        strategy: folded.then(|| {
            if cautious {
                "cautious+Dempster".to_string()
            } else {
                "Dempster".to_string()
            }
        }),
    }))
}

/// The `global` row of `(claim_id, frame_id)`, as the REST evidence route
/// stores it: the frame's combination by the shared pipeline
/// ([`crate::edge_factor::preview_claim_belief_on_frame`], which is full
/// ignorance where the cache would be vacated), with `conflict_k` and
/// `strategy` set only when more than one admissible BBA was folded.
/// `Ok(None)` when the preview has no value.
///
/// # Errors
/// As [`crate::edge_factor::preview_claim_belief_on_frame`].
pub async fn global_fold(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    claim_id: Uuid,
    frame_id: Uuid,
) -> Result<Option<ScopedFold>, String> {
    let Some(preview) =
        crate::edge_factor::preview_claim_belief_on_frame(&mut *conn, viewer, claim_id, frame_id)
            .await?
    else {
        return Ok(None);
    };
    let rows = MassFunctionRepository::get_for_claim_frame(&mut *conn, viewer, claim_id, frame_id)
        .await
        .map_err(|e| format!("get_for_claim_frame: {e}"))?;
    let admitted = crate::derivation_scope::retain_for_cache(&mut *conn, rows)
        .await
        .map_err(|e| format!("derivation scope read: {e}"))?
        .len();
    let folded = admitted > 1;
    Ok(Some(ScopedFold {
        belief: preview.belief,
        plausibility: preview.plausibility,
        pignistic_prob: preview.pignistic_prob,
        mass_on_empty: preview.conflict_k,
        mass_on_missing: preview.missing_mass,
        conflict_k: folded.then_some(preview.conflict_k),
        strategy: folded.then(|| "Dempster".to_string()),
    }))
}

/// One `ds_combined_beliefs` key of a claim: `(frame_id, scope_type,
/// scope_id)`.
pub type ScopeKey = (Uuid, String, Option<Uuid>);

/// Hold off every change of membership of the communities among `keys` until
/// the caller's transaction ends ([`CommunityRepository::lock_members`]), so a
/// `community` row it writes counts no member that has left by the time it is
/// read.
///
/// A removal deletes the stored rows that count its member once it holds the
/// membership. So a caller that deletes the rows of `keys` before
/// [`refresh_scoped_beliefs`] writes them afresh calls this first, once for
/// all its claims, with the claims locked: the order the REST route takes too.
///
/// # Errors
/// A failed lock, a deadlock or a `lock_timeout` included.
pub async fn lock_community_scopes<'k>(
    conn: &mut sqlx::PgConnection,
    keys: impl IntoIterator<Item = &'k ScopeKey>,
) -> Result<(), epigraph_db::DbError> {
    let communities: std::collections::BTreeSet<Uuid> = keys
        .into_iter()
        .filter(|(_, scope_type, _)| scope_type == "community")
        .filter_map(|(_, _, scope_id)| *scope_id)
        .collect();
    let communities: Vec<Uuid> = communities.into_iter().collect();
    CommunityRepository::lock_members(&mut *conn, &communities)
        .await
        .map(|_| ())
}

/// What [`refresh_scoped_beliefs`] did with a claim's keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopedRefresh {
    /// Rows written for the claim's current audience.
    pub written: usize,
    /// Keys with nothing admissible to fold: no row.
    pub empty: usize,
    /// Keys not recomputed here (a perspective or community the claim's
    /// readers may not read, a community with a mass override on the frame or
    /// that the caller does not read, an unknown scope type),
    /// or whose fold or write failed (logged): no row until the next
    /// computation that stores one.
    pub skipped: usize,
}

/// Write the `ds_combined_beliefs` rows of `claim_id` at `keys` afresh, for
/// the claim's current audience, on `conn` (the caller's stamped
/// transaction). Each key is folded and written under its own SAVEPOINT, so a
/// refused or failed key is logged and skipped without aborting the caller's
/// transaction, as the REST route writes these derived rows best-effort.
///
/// `global` keys take [`global_fold`], `perspective` keys [`fold_scope_rows`]
/// over the perspective's BBAs, and `community` keys [`fold_scope_rows`] over
/// the BBAs of the community's member perspectives, as the REST route folds
/// them, with the members read and locked on `conn`. A community with a mass override on
/// the key's frame, or one the caller does not read, is NOT rewritten and is
/// counted as skipped: the REST route stores the override itself there, the
/// community's own frame-wide masses rather than a fold of the claim's
/// evidence, and a widening act does not carry it to the new audience.
///
/// Neither is a `perspective` or `community` key whose scope is less widely
/// readable than the claim is now (not public, and not owned by a non-public
/// claim's owner group): the row takes the claim's tenancy, so it would show
/// the claim's readers a scope they may not read, its id, that it scopes the
/// claim, and its fold (backlog 4d8df0cf).
///
/// # Errors
/// Only when a savepoint cannot be opened or closed (the connection is then
/// unusable).
pub async fn refresh_scoped_beliefs(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    claim_id: Uuid,
    keys: &[ScopeKey],
) -> Result<ScopedRefresh, String> {
    let mut report = ScopedRefresh::default();
    for (frame_id, scope_type, scope_id) in keys {
        let mut sp = conn
            .begin()
            .await
            .map_err(|e| format!("open a scoped-belief savepoint: {e}"))?;
        let outcome =
            refresh_one(&mut sp, viewer, claim_id, *frame_id, scope_type, *scope_id).await;
        let close = match &outcome {
            Ok(_) => sp.commit().await,
            Err(e) => {
                tracing::warn!(
                    %claim_id, %frame_id, scope_type = %scope_type, ?scope_id,
                    "scoped belief not recomputed after the visibility act: {e}"
                );
                sp.rollback().await
            }
        };
        close.map_err(|e| format!("close a scoped-belief savepoint: {e}"))?;
        match outcome {
            Ok(Some(true)) => report.written += 1,
            Ok(Some(false)) => report.empty += 1,
            Ok(None) | Err(_) => report.skipped += 1,
        }
    }
    Ok(report)
}

/// The frame of `frame_id` and the claim's hypothesis index on it.
async fn frame_and_hypothesis(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    claim_id: Uuid,
    frame_id: Uuid,
) -> Result<(FrameOfDiscernment, Option<i32>), String> {
    let row = FrameRepository::get_by_id(&mut *conn, viewer, frame_id)
        .await
        .map_err(|e| format!("frame get_by_id: {e}"))?
        .ok_or_else(|| format!("frame {frame_id} not found"))?;
    let ds_frame = FrameOfDiscernment::new(row.name.clone(), row.hypotheses.clone())
        .map_err(|e| format!("build frame {}: {e}", row.name))?;
    let h_idx = FrameRepository::get_claim_assignment(&mut *conn, viewer, claim_id, frame_id)
        .await
        .map_err(|e| format!("get_claim_assignment: {e}"))?
        .and_then(|a| a.hypothesis_index);
    Ok((ds_frame, h_idx))
}

/// Whether the scope row `scope_id` is at least as widely readable as the
/// claim, read against the claim's tenancy as it is now (after the act):
/// [`DerivationScopeRepository::scope_reaches_claim_audience`]. A row keyed by
/// a scope the claim's readers may not read is not written (backlog 4d8df0cf).
async fn scope_reaches_audience(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    claim_id: Uuid,
    scope_type: &str,
    scope_id: Uuid,
) -> Result<bool, String> {
    DerivationScopeRepository::scope_reaches_claim_audience(
        &mut *conn, viewer, claim_id, scope_type, scope_id,
    )
    .await
    .map_err(|e| format!("scope_reaches_claim_audience: {e}"))
}

/// Whether every `perspective` and `community` scope among `keys` is at least as
/// widely readable as the claim is now ([`scope_reaches_audience`]).
///
/// # Errors
/// A failed read.
pub(crate) async fn scopes_reach_audience(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    claim_id: Uuid,
    keys: &[ScopeKey],
) -> Result<bool, String> {
    for (_, scope_type, scope_id) in keys {
        if let Some(scope_id) = scope_id {
            if !scope_reaches_audience(&mut *conn, viewer, claim_id, scope_type, *scope_id).await? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Whether a community's `mass_override` holds masses for `frame_id` (the
/// override is keyed by the frame id's string form).
fn overrides_frame(mass_override: Option<&serde_json::Value>, frame_id: Uuid) -> bool {
    mass_override
        .and_then(serde_json::Value::as_object)
        .is_some_and(|o| o.contains_key(&frame_id.to_string()))
}

/// One key: `Some(true)` written, `Some(false)` nothing admissible, `None`
/// not a scope recomputed here.
async fn refresh_one(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    claim_id: Uuid,
    frame_id: Uuid,
    scope_type: &str,
    scope_id: Option<Uuid>,
) -> Result<Option<bool>, String> {
    let fold = match (scope_type, scope_id) {
        ("global", None) => global_fold(&mut *conn, viewer, claim_id, frame_id).await?,
        ("perspective", Some(perspective_id)) => {
            if !scope_reaches_audience(&mut *conn, viewer, claim_id, "perspective", perspective_id)
                .await?
            {
                return Ok(None);
            }
            let (ds_frame, h_idx) =
                frame_and_hypothesis(&mut *conn, viewer, claim_id, frame_id).await?;
            let rows = MassFunctionRepository::get_for_claim_frame_perspective(
                &mut *conn,
                viewer,
                claim_id,
                frame_id,
                perspective_id,
            )
            .await
            .map_err(|e| format!("get_for_claim_frame_perspective: {e}"))?;
            fold_scope_rows(
                &mut *conn,
                viewer,
                &ds_frame,
                h_idx,
                rows,
                DEFAULT_CONFLICT_THRESHOLD,
            )
            .await?
        }
        ("community", Some(community_id)) => {
            // A community with a mass override on this frame stores the
            // override, the community's own frame-wide masses, not a fold of
            // the claim's evidence. It is not rewritten onto a claim whose
            // audience has just widened (the override may be one the new
            // audience may not read), and neither is a community the caller
            // does not read (whether it has an override is unknown). Nor is a
            // community the claim's new readers may not read: the row takes
            // the claim's tenancy, so it would show them the community.
            if !scope_reaches_audience(&mut *conn, viewer, claim_id, "community", community_id)
                .await?
            {
                return Ok(None);
            }
            let Some(community) = CommunityRepository::get_by_id(&mut *conn, viewer, community_id)
                .await
                .map_err(|e| format!("community get_by_id: {e}"))?
            else {
                return Ok(None);
            };
            if overrides_frame(community.mass_override.as_ref(), frame_id) {
                return Ok(None);
            }
            let (ds_frame, h_idx) =
                frame_and_hypothesis(&mut *conn, viewer, claim_id, frame_id).await?;
            // Locked, so that none of them leaves between this read and the
            // caller's commit ([`lock_community_scopes`]).
            let members = CommunityRepository::lock_members(&mut *conn, &[community_id])
                .await
                .map_err(|e| format!("lock_members: {e}"))?
                .remove(&community_id)
                .unwrap_or_default();
            let rows = MassFunctionRepository::get_for_claim_frame_perspectives(
                &mut *conn, viewer, claim_id, frame_id, &members,
            )
            .await
            .map_err(|e| format!("get_for_claim_frame_perspectives: {e}"))?;
            fold_scope_rows(
                &mut *conn,
                viewer,
                &ds_frame,
                h_idx,
                rows,
                DEFAULT_CONFLICT_THRESHOLD,
            )
            .await?
        }
        _ => return Ok(None),
    };
    let Some(f) = fold else {
        return Ok(Some(false));
    };
    epigraph_db::ScopedBeliefRepository::upsert(
        &mut *conn,
        frame_id,
        claim_id,
        scope_type,
        scope_id,
        f.belief,
        f.plausibility,
        f.mass_on_empty,
        f.mass_on_missing,
        f.conflict_k,
        f.strategy.as_deref(),
        Some(f.pignistic_prob),
    )
    .await
    .map_err(|e| format!("upsert: {e}"))?;
    Ok(Some(true))
}
