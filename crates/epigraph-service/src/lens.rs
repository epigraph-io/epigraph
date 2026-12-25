//! Shared validation for the optional `(frame, perspective)` read lens.
//!
//! Here rather than in a front end because the recall core
//! ([`crate::recall`]) runs it; `epigraph-mcp`'s `tools::lens` wraps it.
//!
//! The four context-delivery read tools (`recall`, `recall_with_context`,
//! `get_claim`, `get_belief`) accept an optional `(frame_id, perspective_id)`
//! pair. This module centralises the parse + both-or-neither + existence
//! checks so the rule is identical across tools and the existence round-trips
//! run ONCE per call (before any per-claim page loop), not per claim.
//!
//! Note on not-found semantics: `get_perspective_belief` silently reduces an
//! unknown `perspective_id` to the global belief (the engine `unwrap_or_default`
//! reduce-to-global guarantee), so a typo'd UUID would otherwise return
//! global-as-lensed. The existence checks here surface that as an error instead.
//! The codebase has no dedicated not-found `ErrorCode`; per convention
//! (`ds.rs::get_belief`, `claims.rs::get_claim`) not-found is `INVALID_PARAMS`.

use std::collections::HashMap;

use epigraph_db::{FrameRepository, PerspectiveRepository};
use serde::Serialize;
use uuid::Uuid;

use crate::errors::{Fault, ServiceError};

fn invalid_params(msg: impl Into<String>) -> ServiceError {
    ServiceError::InvalidParams(msg.into())
}

#[allow(clippy::needless_pass_by_value)] // the `map_err` shape
fn internal_error(e: epigraph_db::DbError) -> ServiceError {
    ServiceError::Fault(Fault::Db(e))
}

/// Parse one optional lens UUID, naming the field on failure (spec §8 wants the
/// error to say *which* id was malformed).
fn parse_lens_uuid(field: &str, raw: &str) -> Result<Uuid, ServiceError> {
    Uuid::parse_str(raw).map_err(|e| invalid_params(format!("invalid {field} UUID: {e}")))
}

/// Resolve the both-or-neither lens pair to `Option<(frame_id, perspective_id)>`.
///
/// - both `None` → `Ok(None)` (today's lens-free behaviour).
/// - both `Some` → parse each (naming the field on error) → `Ok(Some((f, p)))`.
/// - exactly one `Some` → `invalid_params` (a lens needs both).
///
/// This is the rule for `recall`, `recall_with_context`, and `get_claim`.
/// `get_belief` has a one-sided rule (frame may appear alone); use
/// [`resolve_lens_get_belief`] there.
///
/// # Errors
/// `INVALID_PARAMS` when exactly one of the pair is supplied, or when a present
/// id is not a valid UUID.
pub fn resolve_lens(
    frame_id: Option<&str>,
    perspective_id: Option<&str>,
) -> Result<Option<(Uuid, Uuid)>, ServiceError> {
    match (frame_id, perspective_id) {
        (None, None) => Ok(None),
        (Some(f), Some(p)) => {
            let frame = parse_lens_uuid("frame_id", f)?;
            let perspective = parse_lens_uuid("perspective_id", p)?;
            Ok(Some((frame, perspective)))
        }
        (Some(_), None) | (None, Some(_)) => Err(invalid_params(
            "a lens needs both frame_id and perspective_id",
        )),
    }
}

/// Resolve the lens for `get_belief`, whose `frame_id` may legitimately appear
/// alone (its pre-existing framed-but-unlensed behaviour). The lens is active
/// only when `perspective_id` is present, and then `frame_id` is required.
///
/// Returns `Ok(None)` when no `perspective_id` was supplied (the caller keeps
/// its existing global/framed path); `Ok(Some((frame, perspective)))` when a
/// full lens is requested.
///
/// # Errors
/// `INVALID_PARAMS` when `perspective_id` is present without `frame_id`, or when
/// a present id is not a valid UUID.
pub fn resolve_lens_get_belief(
    frame_id: Option<&str>,
    perspective_id: Option<&str>,
) -> Result<Option<(Uuid, Uuid)>, ServiceError> {
    match perspective_id {
        None => Ok(None),
        Some(p) => {
            let frame = frame_id
                .ok_or_else(|| invalid_params("perspective_id requires frame_id for a lens"))?;
            let frame = parse_lens_uuid("frame_id", frame)?;
            let perspective = parse_lens_uuid("perspective_id", p)?;
            Ok(Some((frame, perspective)))
        }
    }
}

/// Whether the caller asked for its viewer lens (`viewer_lens: true`; backlog
/// c08ba5fa). A response carries one `lensed_belief`, so the viewer lens and
/// a perspective lens are exclusive. The viewer lens folds on the frame the
/// shared cache folds, not on a caller's `frame_id`, so the two are
/// exclusive too: `get_belief` would otherwise frame its main value on
/// `frame_id` and the lens on another frame, and a caller comparing them
/// would compare two frames.
///
/// # Errors
/// `INVALID_PARAMS` when `viewer_lens` is true and `frame_id` or
/// `perspective_id` is given.
pub fn wants_viewer_lens(
    viewer_lens: Option<bool>,
    frame_id: Option<&str>,
    perspective_id: Option<&str>,
) -> Result<bool, ServiceError> {
    match (viewer_lens.unwrap_or(false), frame_id, perspective_id) {
        (true, _, Some(_)) => Err(invalid_params(
            "viewer_lens and perspective_id each select the lensed_belief; pass one",
        )),
        (true, Some(_), None) => Err(invalid_params(
            "viewer_lens folds on the frame the shared belief folds (echoed as \
             lensed_belief.frame_id); drop frame_id",
        )),
        (wanted, _, _) => Ok(wanted),
    }
}

/// The caller's viewer lens of every claim on a recall page
/// ([`epigraph_engine::belief_query::viewer_lensed_belief_batch_conn`]), and
/// whether any part of it failed. A claim with no input the
/// caller may read, or a compound, is absent from the map and is not a
/// failure.
///
/// Degrade-not-fail, as the perspective post-pass: a claim that cannot be
/// folded, or a failed batch, is logged and left out. `conn` is the page's
/// stamped read; the batch runs in a savepoint that is always rolled back, so
/// a failed statement cannot abort the reads after it and nothing it did
/// could be kept.
///
/// # Errors
/// A fault when the savepoint cannot be opened or rolled back.
pub(crate) async fn viewer_lensed_page(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
) -> Result<(HashMap<Uuid, LensedBelief>, bool), ServiceError> {
    let mut sp = crate::recall::optional_read(conn).await?;
    let got = epigraph_engine::belief_query::viewer_lensed_belief_batch_conn(
        &mut sp,
        viewer,
        claim_ids,
        epigraph_engine::atom_items::modes(),
    )
    .await;
    sp.rollback()
        .await
        .map_err(|e| ServiceError::Fault(Fault::Sqlx(e)))?;

    let mut failed = false;
    let mut by_claim = HashMap::new();
    match got {
        Ok(page) => {
            for c in page {
                match c.interval {
                    Ok(interval) => {
                        by_claim.insert(c.claim_id, LensedBelief::viewer(c.frame_id, &interval));
                    }
                    Err(e) => {
                        tracing::warn!(
                            claim_id = %c.claim_id,
                            error = %e,
                            "viewer lens compute failed; serving no lens for this claim"
                        );
                        failed = true;
                    }
                }
            }
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "viewer lens batch failed; serving no lens for this page"
            );
            failed = true;
        }
    }
    Ok((by_claim, failed))
}

/// Verify both the frame and perspective exist BEFORE any belief compute, so a
/// typo'd UUID fails fast (and the page loop is never entered with a bad lens).
///
/// Must be called once per tool invocation, not per claim. `conn` is the
/// caller's viewer-stamped read (`Ctx::read_as`), so a frame or
/// perspective private to the caller's group is found.
///
/// # Errors
/// `INVALID_PARAMS` naming the missing entity (codebase convention surfaces
/// not-found as `INVALID_PARAMS`; there is no separate not-found code).
/// `INTERNAL_ERROR` on a database failure.
pub async fn validate_lens_exists(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    perspective_id: Uuid,
) -> Result<(), ServiceError> {
    if FrameRepository::get_by_id(&mut *conn, viewer, frame_id)
        .await
        .map_err(internal_error)?
        .is_none()
    {
        return Err(invalid_params(format!("frame {frame_id} not found")));
    }
    if PerspectiveRepository::get_by_id(&mut *conn, viewer, perspective_id)
        .await
        .map_err(internal_error)?
        .is_none()
    {
        return Err(invalid_params(format!(
            "perspective {perspective_id} not found"
        )));
    }
    Ok(())
}

/// Additive per-claim belief computed under a read lens.
///
/// Attached as an `Option<LensedBelief>` on the four context-delivery read
/// tools (`recall`, `recall_with_context`, `get_claim`, `get_belief`), and on
/// `GET /api/v1/claims/:id/belief`, ONLY when a valid lens is supplied.
/// Serialize-only with
/// `#[serde(skip_serializing_if = "Option::is_none")]` on the field so a
/// lens-free call is byte-identical to today (the key is omitted, never `null`).
///
/// `kind` names the lens:
/// * `"perspective"`: `epigraph_engine::belief_query::get_perspective_belief`
///   recomputes the claim's belief on-read, re-discounting every stored BBA
///   by the perspective's reliability maps;
/// * `"viewer"` (`viewer_lens: true`; backlog c08ba5fa):
///   `epigraph_engine::belief_query::viewer_lensed_belief_conn`, or its batch
///   form on a recall page, folds on read every input the CALLER may read, on
///   the frame the shared cache folds, including an input narrower than the claim (a co-owned
///   edge) that the shared belief never folds. Never stored; no
///   `perspective_id`.
///
/// Order claims by `pignistic_prob` (BetP).
#[derive(Debug, Clone, Serialize)]
pub struct LensedBelief {
    /// Which lens computed this value: `"perspective"` or `"viewer"`.
    pub kind: &'static str,
    /// Echoes the lens frame UUID (for a viewer lens, the frame the shared
    /// cache folds).
    pub frame_id: String,
    /// Echoes the lens perspective UUID; absent for a viewer lens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub perspective_id: Option<String>,
    /// Dempster-Shafer belief (lower probability bound) under the lens.
    pub belief: f64,
    /// Dempster-Shafer plausibility (upper probability bound) under the lens.
    pub plausibility: f64,
    /// Pignistic probability (BetP) under the lens — use for ordering.
    pub pignistic_prob: f64,
}

impl LensedBelief {
    /// The `kind` of a `(frame, perspective)` lens.
    pub const PERSPECTIVE: &'static str = "perspective";
    /// The `kind` of the caller's viewer lens.
    pub const VIEWER: &'static str = "viewer";

    /// Build a perspective lens from a computed `BeliefInterval`, carrying
    /// only the lens fields (spec §5 names exactly frame_id, perspective_id,
    /// belief, plausibility, pignistic_prob — not mass/source/framed).
    #[must_use]
    pub fn from_interval(
        frame_id: uuid::Uuid,
        perspective_id: uuid::Uuid,
        interval: &epigraph_engine::BeliefInterval,
    ) -> Self {
        Self {
            kind: Self::PERSPECTIVE,
            perspective_id: Some(perspective_id.to_string()),
            ..Self::viewer(frame_id, interval)
        }
    }

    /// Build the caller's viewer lens: `interval` folded on `frame_id` (the
    /// shared cache's frame) from the inputs the caller may read.
    #[must_use]
    pub fn viewer(frame_id: uuid::Uuid, interval: &epigraph_engine::BeliefInterval) -> Self {
        Self {
            kind: Self::VIEWER,
            frame_id: frame_id.to_string(),
            perspective_id: None,
            belief: interval.belief,
            plausibility: interval.plausibility,
            pignistic_prob: interval.pignistic_prob,
        }
    }
}
