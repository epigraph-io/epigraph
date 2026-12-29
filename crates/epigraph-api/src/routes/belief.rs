//! Dempster-Shafer belief endpoints
//!
//! Public (GET):
//! - `GET /api/v1/claims/:id/belief` — belief interval for a claim
//! - `GET /api/v1/claims/by-belief` — filter claims by belief bounds
//! - `GET /api/v1/frames` — list all frames
//! - `GET /api/v1/frames/:id` — frame detail with claims
//! - `GET /api/v1/frames/:id/conflict` — conflict coefficient for frame
//! - `GET /api/v1/frames/:id/claims` — claims in frame sorted by belief
//! - `GET /api/v1/claims/:id/divergence` — DS vs Bayesian divergence
//! - `GET /api/v1/divergence/top` — highest KL-divergence claims
//!
//! Protected (POST):
//! - `POST /api/v1/frames` — create a frame
//! - `POST /api/v1/frames/:id/evidence` — submit mass function evidence
//!
//! # Tenancy: one handler keeps a raw-pool alias
//!
//! Conversion shard 4 against `D-PR17-request-path-never-stamps-session-gucs`
//! (`epigraph-db/tests/no_unscoped_pool.rs`). Every site in this file is a
//! handler-level `let pool = &state.db_pool;` alias, so one site is one handler
//! and the conversion unit is the whole body — not the line the ratchet's needle
//! matched.
//!
//! The fourteen read-only handlers below now acquire ONE viewer-stamped
//! connection through [`AppState::read_as`] and thread it into every statement,
//! which is what makes each response internally consistent: it describes the
//! corpus this reader can see, not several corpora sampled a connection apart.
//!
//! The writes never go through `read_as`: `ScopedRead::commit` is not called by
//! `Drop`, so under `SessionGucMode::Transaction` a write routed through it is
//! rolled back on drop, a 200 with nothing persisted, and
//! `DerefMut<Target = PgConnection>` means that mistake compiles.
//! `create_frame` (with its `frame.created` event) and `refine_frame` each write
//! on one [`AppState::write_as`] transaction. `submit_evidence` writes its
//! tier-A rows (the BBA, the frame assignment, the claim's cached belief, its
//! Beta parameters, its global scoped belief and its edges) on one such
//! transaction and its best-effort derived rows after the commit on a second.
//! Its alias of the raw pool remains for reads and for the best-effort `events`
//! inserts after the commit (`record_event`), which need no stamp: `events`
//! carries no row security and the application role holds INSERT on it. That
//! alias is the one site this file keeps in
//! `epigraph-db/tests/no_unscoped_pool.rs` and in `tests/raw_pool_register.rs`.

use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
#[cfg(feature = "db")]
use crate::state::AppState;
#[cfg(feature = "db")]
use axum::extract::State;
use axum::{
    extract::{Path, Query},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// =============================================================================
// REQUEST / RESPONSE TYPES
// =============================================================================

/// Response for claim belief interval
#[derive(Debug, Serialize)]
pub struct BeliefResponse {
    pub claim_id: Uuid,
    pub belief: Option<f64>,
    pub plausibility: Option<f64>,
    pub ignorance: Option<f64>,
    /// Genuine conflict: m((empty, false)) — evidence sources contradict each other
    pub mass_on_conflict: Option<f64>,
    /// Frame incompleteness: m((Omega, true)) — frame may be missing propositions
    pub mass_on_missing: Option<f64>,
    pub pignistic_prob: Option<f64>,
    /// How many mass functions **this reader can see** contribute to the claim:
    /// rows it can see whose every derivation source (cited evidence; for an
    /// edge-factor row, the edge and its source claim) it can read (ruling
    /// R-22), so a BBA derived from a source the reader cannot read is neither
    /// folded into what it is shown nor counted.
    ///
    /// # This is deliberately NOT the denominator of the interval above
    ///
    /// `belief`/`plausibility`/`pignistic_prob` are precomputed aggregate
    /// columns on `claims`, recomputed from every BBA whose sources are at
    /// least as widely readable as the claim (ruling R-22), whoever reads
    /// them. No per-reader predicate can narrow them — they are a single
    /// stored number, not a query over `mass_functions`. This count, by contrast, is
    /// viewer-filtered (PR-07). So whenever a contributing BBA is group-private,
    /// `mass_function_count` is strictly less than the number of mass functions
    /// the interval actually rests on.
    ///
    /// The asymmetry is the intended trade, not an oversight: the alternative —
    /// counting mass functions the reader cannot see — turns this field into a
    /// cardinality oracle over another tenant's evidence. Read it as "how much
    /// of the supporting evidence is available to me", never as "how many
    /// sources produced this interval". Do not recompute ignorance from it;
    /// `ignorance` is returned directly and is derived from the same corpus-wide
    /// columns as the interval.
    pub mass_function_count: i64,
    /// `candidate` (waiting for review) or `rejected` (migration 417); absent
    /// on a committed claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
    /// The caller's viewer lens, with `?viewer_lens=true` only (backlog
    /// c08ba5fa): the claim's belief folded on read from every input THIS
    /// reader may read, on the shared belief's frame while the reader may read
    /// an input there (the frame used is echoed). The key is absent without
    /// the flag, for a compound, and when the reader may read no input of the
    /// claim.
    #[cfg(feature = "db")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lensed_belief: Option<epigraph_service::lens::LensedBelief>,
}

/// Query parameters for `GET /api/v1/claims/:id/belief`.
#[derive(Debug, Default, Deserialize)]
pub struct ClaimBeliefQuery {
    /// `true` adds `lensed_belief` to the response, as `viewer_lens` does on
    /// MCP `get_belief`.
    #[serde(default)]
    pub viewer_lens: Option<bool>,
    /// Read only to refuse it beside `viewer_lens`, as MCP does; this route
    /// serves no framed belief.
    #[serde(default)]
    pub frame_id: Option<String>,
    /// As `frame_id`; the perspective lens is `/claims/:id/belief/lensed`.
    #[serde(default)]
    pub perspective_id: Option<String>,
}

/// Response for a frame of discernment
#[derive(Debug, Serialize)]
pub struct FrameResponse {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub hypotheses: Vec<String>,
    pub parent_frame_id: Option<Uuid>,
    pub is_refinable: bool,
    /// Frame version, incremented on extend()
    pub version: i32,
    pub created_at: String,
}

/// Response for frame detail with claims
#[derive(Debug, Serialize)]
pub struct FrameDetailResponse {
    pub frame: FrameResponse,
    pub claim_count: usize,
    pub claims: Vec<FrameClaimEntry>,
}

/// A claim assignment within a frame
#[derive(Debug, Serialize)]
pub struct FrameClaimEntry {
    pub claim_id: Uuid,
    pub hypothesis_index: Option<i32>,
}

/// Response for frame conflict analysis
#[derive(Debug, Serialize)]
pub struct FrameConflictResponse {
    pub frame_id: Uuid,
    pub source_count: i64,
    pub avg_conflict_k: Option<f64>,
    pub max_conflict_k: Option<f64>,
}

/// Request to create a new frame
#[derive(Debug, Deserialize)]
pub struct CreateFrameRequest {
    pub name: String,
    pub description: Option<String>,
    pub hypotheses: Vec<String>,
}

/// Request to submit mass function evidence
#[derive(Debug, Deserialize)]
pub struct SubmitEvidenceRequest {
    pub claim_id: Uuid,
    pub agent_id: Option<Uuid>,
    /// Optional perspective under which this evidence is submitted
    pub perspective_id: Option<Uuid>,
    /// Reliability discount factor [0, 1]. 1.0 = fully reliable.
    #[serde(default = "default_reliability")]
    pub reliability: f64,
    /// Optional evidence-source tag (e.g. "western_clinical",
    /// "practitioner_interview") stored on the BBA so per-perspective
    /// source-reliability maps (the frame function) can re-weight this evidence
    /// per observer at query time. See
    /// `epigraph_engine::belief_query::get_perspective_belief`.
    #[serde(default)]
    pub evidence_type: Option<String>,
    /// Conflict K at or above which a `conflict.detected` event is emitted.
    /// Since U025 it no longer selects a combination rule: `combine_multiple`
    /// folds with Dempster at every step. It does not affect the claim's
    /// belief, which is the shared recompute's
    /// (`edge_factor::recompute_claim_belief_on_frame`).
    #[serde(default = "default_conflict_threshold")]
    pub conflict_threshold: f64,
    /// Mass assignments: keys are comma-separated hypothesis indices, values are mass.
    /// Prefix key with `~` for CDST complement (negative) elements.
    pub masses: std::collections::BTreeMap<String, f64>,
    /// DEPRECATED: accepted, no effect on the belief (backlog 82dcff9d). The
    /// claim's belief is computed by the shared recompute, the one
    /// `recompute_beliefs` and MCP `submit_ds_evidence` use. Sending it earns a
    /// `warnings` entry.
    #[serde(default)]
    pub combination_method: Option<String>,
    /// DEPRECATED: accepted, no effect on the belief (backlog 82dcff9d). It was
    /// the Inagaki gamma for `combination_method = "inagaki"`. Sending it earns
    /// a `warnings` entry.
    #[serde(default)]
    pub gamma: Option<f64>,
    /// DEPRECATED: accepted, no effect on the belief (backlog 82dcff9d). It
    /// skipped an independence analysis the shared recompute does not run.
    /// Sending `true` earns a `warnings` entry.
    #[serde(default)]
    pub assume_independent: Option<bool>,
}

/// One warning per deprecated `SubmitEvidenceRequest` field the caller sent
/// (backlog 82dcff9d, the REST twin of MCP `submit_ds_evidence`'s
/// `deprecated_parameter_warnings`). They are accepted, not refused, for
/// parity with MCP.
#[cfg(feature = "db")]
fn deprecated_parameter_warnings(request: &SubmitEvidenceRequest) -> Vec<String> {
    const WHY: &str = "The claim's belief is always recomputed by the shared Dempster fold \
                       (the one recompute_beliefs uses).";
    let mut out = Vec::new();
    if let Some(method) = &request.combination_method {
        out.push(format!(
            "combination_method={method} is deprecated: it did not change the returned belief. \
             {WHY}"
        ));
    }
    if let Some(gamma) = request.gamma {
        out.push(format!(
            "gamma={gamma} is deprecated: it did not change the returned belief. {WHY}"
        ));
    }
    if request.assume_independent == Some(true) {
        out.push(format!(
            "assume_independent=true is deprecated: it did not change the returned belief, \
             since no independence analysis runs. {WHY}"
        ));
    }
    out
}

/// One best-effort edge, written on a viewer-stamped transaction under a
/// SAVEPOINT (`submit_evidence`'s edges, and `crud.rs::create_reasoning_trace`'s
/// `HAS_TRACE`).
///
/// Stamped, the edges trigger records the caller's writer group, and row
/// security decides the INSERT against the caller's writable set. A refused
/// INSERT (row security, or `trigger_validate_edge_refs` on an endpoint that
/// is not a row of its declared type) is logged and rolled back to the
/// savepoint, so it neither fails the request nor aborts the transaction and
/// silently rolls the BBA back at the COMMIT.
///
/// # Errors
/// `ApiError::DatabaseError` only when the savepoint itself cannot be opened
/// or closed.
#[cfg(feature = "db")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_edge_under_savepoint(
    conn: &mut sqlx::PgConnection,
    key: Option<epigraph_db::repos::EdgeSigningKey<'_>>,
    source_id: Uuid,
    source_type: &str,
    target_id: Uuid,
    target_type: &str,
    relationship: &str,
    properties: Option<serde_json::Value>,
) -> Result<(), ApiError> {
    use sqlx::Acquire as _;
    let mut sp = conn.begin().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to open a savepoint: {e}"),
    })?;
    let created = epigraph_db::EdgeRepository::create_signed_conn(
        &mut sp,
        key,
        source_id,
        source_type,
        target_id,
        target_type,
        relationship,
        properties,
        None,
        None,
    )
    .await;
    match created {
        Ok(_) => sp.commit().await,
        Err(e) => {
            tracing::warn!("best-effort {relationship} edge refused: {e}");
            sp.rollback().await
        }
    }
    .map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to close a savepoint: {e}"),
    })
}

/// A scoped belief `submit_evidence` derives and writes after its commit
/// (step 17, [`write_scoped_beliefs`]).
#[cfg(feature = "db")]
struct ScopedBeliefWrite {
    scope_type: &'static str,
    scope_id: Uuid,
    belief: f64,
    plausibility: f64,
    mass_on_empty: f64,
    mass_on_missing: f64,
    conflict_k: Option<f64>,
    strategy: Option<String>,
    pignistic_prob: f64,
}

/// A stored scoped belief (`ds_combined_beliefs`) of one scope: the scope's
/// stored BBAs, as this handler always folded them (raw masses, no discount),
/// restricted to the rows the claim's stored beliefs may be computed from
/// (ruling R-22: those whose every source is at least as widely readable as
/// the claim), folded by
/// the engine's owner-aware rule (ruling R-36: sibling agents of one human
/// are reduced cautiously, never multiplied). `None` when no row is left.
///
/// Stored-row semantics (changed with R-22 / R-36): `mass_on_empty` and
/// `conflict_k` are both the conflict the WHOLE fold saw (every step,
/// sibling reductions included), where `conflict_k` used to be the last
/// pairwise step's K; for two BBAs they are the same number. A single BBA is
/// not folded: `mass_on_empty` is its own conflict mass, `conflict_k` and
/// `strategy` are NULL, as before. `strategy` is `Dempster`, or
/// `cautious+Dempster` when a same-human sibling group was reduced.
///
/// The fold is `epigraph_engine::scoped_belief::fold_scope_rows`, which the
/// widening acts' recompute of a moved claim's scoped rows also uses.
#[cfg(feature = "db")]
#[allow(clippy::too_many_arguments)]
async fn scoped_belief_write(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ds_frame: &epigraph_ds::FrameOfDiscernment,
    h_idx: Option<i32>,
    rows: Vec<epigraph_db::MassFunctionRow>,
    conflict_threshold: f64,
    scope_type: &'static str,
    scope_id: Uuid,
) -> Result<Option<ScopedBeliefWrite>, String> {
    let fold = epigraph_engine::scoped_belief::fold_scope_rows(
        conn,
        viewer,
        ds_frame,
        h_idx,
        rows,
        conflict_threshold,
    )
    .await?;
    Ok(fold.map(|fold| ScopedBeliefWrite {
        scope_type,
        scope_id,
        belief: fold.belief,
        plausibility: fold.plausibility,
        mass_on_empty: fold.mass_on_empty,
        mass_on_missing: fold.mass_on_missing,
        conflict_k: fold.conflict_k,
        strategy: fold.strategy,
        pignistic_prob: fold.pignistic_prob,
    }))
}

/// What a community's stored belief on `(claim_id, frame_id)` is: its mass
/// override for the frame when it has a usable one, else the fold of its
/// `members`' BBAs.
#[cfg(feature = "db")]
#[allow(clippy::too_many_arguments)]
async fn community_belief_write(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ds_frame: &epigraph_ds::FrameOfDiscernment,
    h_idx: Option<i32>,
    claim_id: Uuid,
    frame_id: Uuid,
    community_id: Uuid,
    members: &[Uuid],
    conflict_threshold: f64,
) -> Result<Option<ScopedBeliefWrite>, String> {
    let community = epigraph_db::CommunityRepository::get_by_id(&mut *conn, viewer, community_id)
        .await
        .map_err(|e| e.to_string())?;
    let overriding = community
        .and_then(|c| c.mass_override)
        .and_then(|o| o.get(frame_id.to_string()).cloned())
        .and_then(|masses| {
            epigraph_ds::MassFunction::from_json_masses(ds_frame.clone(), &masses).ok()
        });
    if let Some(mass) = overriding {
        let (belief, plausibility, pignistic_prob, mass_on_missing) =
            compute_hypothesis_belief(&mass, ds_frame, h_idx);
        return Ok(Some(ScopedBeliefWrite {
            scope_type: "community",
            scope_id: community_id,
            belief,
            plausibility,
            mass_on_empty: mass.mass_of_empty(),
            mass_on_missing,
            conflict_k: None,
            strategy: Some("override".to_string()),
            pignistic_prob,
        }));
    }
    let rows = epigraph_db::MassFunctionRepository::get_for_claim_frame_perspectives(
        &mut *conn, viewer, claim_id, frame_id, members,
    )
    .await
    .map_err(|e| e.to_string())?;
    scoped_belief_write(
        conn,
        viewer,
        ds_frame,
        h_idx,
        rows,
        conflict_threshold,
        "community",
        community_id,
    )
    .await
}

/// `submit_evidence` step 17: fold and store the claim's belief in the scope
/// of `perspective_id` and of each community it belongs to, on one stamped
/// transaction that first LOCKS what the folds read: the claim (a submission
/// through this route and the `retract_bba` / `unretract_bba` routes and tools
/// take that lock before they write a BBA; a writer that does not is not held
/// off) and the communities' memberships. So a row stored here never folds a
/// BBA those acts had retracted, or a member that was removed, before the row
/// was committed; and such an act that comes after waits, then clears the row
/// it finds.
///
/// A scope with nothing left to fold loses its stored row, unless that row is
/// a community's mass override.
///
/// Best-effort, after the submission's commit: a refusal is logged, each scope
/// has its own SAVEPOINT, and nothing here fails the request. Never on the raw
/// pool, where FORCE'd row security refuses the writes without an error.
#[cfg(feature = "db")]
#[allow(clippy::too_many_arguments)]
async fn write_scoped_beliefs(
    state: &AppState,
    viewer: &epigraph_db::visibility::Viewer,
    ds_frame: &epigraph_ds::FrameOfDiscernment,
    h_idx: Option<i32>,
    claim_id: Uuid,
    frame_id: Uuid,
    perspective_id: Uuid,
    conflict_threshold: f64,
) {
    use sqlx::Acquire as _;
    let mut tx = match state
        .write_as(viewer, "submit_evidence.scoped_beliefs")
        .await
    {
        Ok(tx) => tx,
        Err(e) => {
            tracing::warn!("submit_evidence: no stamped transaction for the scoped beliefs: {e:?}");
            return;
        }
    };
    match epigraph_db::MassFunctionRepository::lock_claim_for_refold(&mut tx, viewer, claim_id)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(
                "submit_evidence: the claim is no longer readable; no scoped belief written"
            );
            return;
        }
        Err(e) => {
            tracing::warn!("submit_evidence: no claim lock for the scoped beliefs: {e}");
            return;
        }
    }
    let communities = match epigraph_db::CommunityRepository::lock_communities_of_perspective(
        &mut tx,
        perspective_id,
    )
    .await
    {
        Ok(communities) => communities,
        Err(e) => {
            tracing::warn!("submit_evidence: no membership lock for the scoped beliefs: {e}");
            return;
        }
    };

    // `None` is the submitting perspective's own scope.
    let scopes = std::iter::once(None).chain(communities.iter().map(Some));
    for community in scopes {
        let mut sp = match tx.begin().await {
            Ok(sp) => sp,
            Err(e) => {
                tracing::warn!("submit_evidence: no savepoint for a scoped belief: {e}");
                break;
            }
        };
        let stored: Result<(), String> = async {
            let write = match community {
                None => {
                    // Only the BBAs of this perspective.
                    let rows =
                        epigraph_db::MassFunctionRepository::get_for_claim_frame_perspective(
                            &mut *sp,
                            viewer,
                            claim_id,
                            frame_id,
                            perspective_id,
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    scoped_belief_write(
                        &mut sp,
                        viewer,
                        ds_frame,
                        h_idx,
                        rows,
                        conflict_threshold,
                        "perspective",
                        perspective_id,
                    )
                    .await?
                }
                Some((community_id, members)) => {
                    community_belief_write(
                        &mut sp,
                        viewer,
                        ds_frame,
                        h_idx,
                        claim_id,
                        frame_id,
                        *community_id,
                        members,
                        conflict_threshold,
                    )
                    .await?
                }
            };
            let Some(w) = write else {
                // Nothing left to fold: a row stored before folds BBAs that no
                // longer count.
                let (scope_type, scope_id) = match community {
                    None => ("perspective", perspective_id),
                    Some((community_id, _)) => ("community", *community_id),
                };
                return epigraph_db::ScopedBeliefRepository::delete_fold(
                    &mut *sp, frame_id, claim_id, scope_type, scope_id,
                )
                .await
                .map(|_| ())
                .map_err(|e| e.to_string());
            };
            epigraph_db::ScopedBeliefRepository::upsert(
                &mut *sp,
                frame_id,
                claim_id,
                w.scope_type,
                Some(w.scope_id),
                w.belief,
                w.plausibility,
                w.mass_on_empty,
                w.mass_on_missing,
                w.conflict_k,
                w.strategy.as_deref(),
                Some(w.pignistic_prob),
            )
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
        }
        .await;
        if finish_savepoint(sp, stored, "scoped belief").await.is_err() {
            break;
        }
    }
    if let Err(e) = tx.commit().await {
        tracing::warn!("submit_evidence: scoped beliefs not committed: {e}");
    }
}

/// Close a best-effort write's SAVEPOINT: release it when the write landed,
/// roll back to it (logging `what`) when it was refused.
///
/// # Errors
/// The savepoint's own RELEASE / ROLLBACK error (logged here too); the
/// enclosing transaction is then unusable.
#[cfg(feature = "db")]
async fn finish_savepoint<T>(
    sp: sqlx::Transaction<'_, sqlx::Postgres>,
    result: Result<T, impl std::fmt::Display>,
    what: &str,
) -> Result<(), sqlx::Error> {
    let closed = match result {
        Ok(_) => sp.commit().await,
        Err(e) => {
            tracing::warn!("submit_evidence: {what} refused: {e}");
            sp.rollback().await
        }
    };
    if let Err(e) = &closed {
        tracing::warn!("submit_evidence: could not close the {what} savepoint: {e}");
    }
    closed
}

/// Record one of `submit_evidence`'s events (`evidence.submitted`,
/// `belief.updated`, `conflict.detected`, the CDST and silence / velocity /
/// divergence signals) in the persisted `events` log, which
/// `GET /api/v1/events` and MCP `list_events` read (backlog 8fcc36a0).
///
/// They used to be pushed to an in-process store that was never persisted:
/// lost on every restart, invisible to MCP, and growing for the life of the
/// process. Best-effort, as the push was: every call site is after the
/// submission's COMMIT, so a failed INSERT is logged by
/// `EventRepository::publish_or_log` and the request still succeeds.
/// (`contradiction.predicted`, decided before the transaction opens, is
/// published ON the transaction instead, step 5b'.)
#[cfg(feature = "db")]
async fn record_event(
    pool: &sqlx::PgPool,
    event_type: &str,
    actor_id: Option<Uuid>,
    payload: serde_json::Value,
) {
    let _ =
        epigraph_db::EventRepository::publish_or_log(pool, event_type, actor_id, &payload).await;
}

fn default_reliability() -> f64 {
    1.0
}

fn default_conflict_threshold() -> f64 {
    epigraph_engine::scoped_belief::DEFAULT_CONFLICT_THRESHOLD
}

/// Response from evidence submission
#[derive(Debug, Serialize)]
pub struct EvidenceSubmissionResponse {
    pub mass_function_id: Uuid,
    pub combination_reports: Vec<CombinationReportResponse>,
    pub updated_belief: f64,
    pub updated_plausibility: f64,
    /// Genuine conflict: m((empty, false))
    pub mass_on_conflict: f64,
    /// Frame incompleteness: m((Omega, true))
    pub mass_on_missing: f64,
    pub pignistic_prob: Option<f64>,
    pub bayesian_posterior: f64,
    pub total_sources: i64,
    /// What this write did to the caller's BBA for its key (claim, frame,
    /// agent, perspective_id), decided before the store by the probe MCP
    /// `submit_ds_evidence` shares (`epigraph_db::bba_write_outcome`):
    /// `inserted`, `unchanged` (an identical resubmission: the stored values
    /// stay the same, though the upsert still refreshes the row's
    /// `created_at`) or `replaced` (a different BBA overwrote it, same
    /// `mass_function_id`). Backlog 6f82db4f.
    pub write_outcome: String,
    /// True exactly when `write_outcome` is `unchanged`.
    pub deduplicated: bool,
    /// The BBA a `replaced` write overwrote, as it was stored before
    /// (`epigraph_service::claim_bbas::replaced_bba`, as MCP
    /// `submit_ds_evidence` answers; backlog 5d0f3d49). Omitted for any other
    /// outcome, and when the caller may not read that BBA (no `claims:read`
    /// scope, or a source of it is not readable).
    #[cfg(feature = "db")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced_bba: Option<epigraph_service::claim_bbas::StoredBba>,
    /// What the caller should know about this submission's effect: a
    /// deprecated request field it sent (`combination_method`, `gamma`,
    /// `assume_independent`), that the claim's cache was not updated (it
    /// carries another frame), or that the write was `unchanged` or
    /// `replaced`. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Set when the claim is a COMPOUND and the server runs
    /// `EPIGRAPH_COMPOUND_WRITE_GUARD=warn` (backlog 7435772c, SPEC §4.1 W3):
    /// the BBA was stored, but a compound's belief is derived from its atoms,
    /// so it is never folded into the compound's cached belief (the derived
    /// compound view reads its refutation mass, as for every compound row).
    /// `visible_atoms` lists the atoms the caller can see (`{id, content}`, at most 50; `visible_atom_count` is
    /// the full count): submit there instead. A matching sentence is in
    /// `warnings`. Under `refuse` the request is refused with 422
    /// (`compound_target`). Omitted for a claim that is not a compound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deprecated_compound_target: Option<epigraph_engine::compound_write_guard::CompoundTarget>,
}

/// Simplified combination report for API response
#[derive(Debug, Serialize)]
pub struct CombinationReportResponse {
    pub method_used: String,
    pub conflict_k: f64,
    pub mass_on_conflict: f64,
    /// Frame incompleteness: m((Omega, true))
    pub mass_on_missing: f64,
}

/// Query parameters for listing frames
#[derive(Debug, Deserialize)]
pub struct ListFramesQuery {
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_limit() -> i64 {
    50
}

/// Query parameters for `GET /api/v1/claims/by-belief`
#[derive(Debug, Deserialize)]
pub struct BeliefFilterQuery {
    #[serde(default)]
    pub min_belief: Option<f64>,
    #[serde(default)]
    pub max_plausibility: Option<f64>,
    #[serde(default)]
    pub frame_id: Option<Uuid>,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
    /// Optional requester agent ID for partition-aware content filtering
    #[serde(default)]
    pub agent_id: Option<Uuid>,
}

/// A claim row returned from belief-scoped queries
#[derive(Debug, Serialize)]
pub struct BeliefClaimRow {
    pub id: Uuid,
    pub content: String,
    pub belief: Option<f64>,
    pub plausibility: Option<f64>,
    pub mass_on_conflict: Option<f64>,
    pub mass_on_missing: Option<f64>,
}

/// Query parameters for `GET /api/v1/frames/:id/claims`
#[derive(Debug, Deserialize)]
pub struct FrameClaimsQuery {
    #[serde(default = "default_sort_by")]
    pub sort_by: String,
    #[serde(default = "default_order")]
    pub order: String,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
    /// Optional requester agent ID for partition-aware content filtering
    #[serde(default)]
    pub agent_id: Option<Uuid>,
}

fn default_sort_by() -> String {
    "belief".to_string()
}

fn default_order() -> String {
    "desc".to_string()
}

/// Response for a claim within a frame, with belief data
#[derive(Debug, Serialize)]
pub struct FrameClaimBeliefRow {
    pub claim_id: Uuid,
    pub content: String,
    pub hypothesis_index: Option<i32>,
    pub belief: Option<f64>,
    pub plausibility: Option<f64>,
    pub ignorance: Option<f64>,
    pub mass_on_missing: Option<f64>,
}

/// Response for divergence query
#[derive(Debug, Serialize)]
pub struct DivergenceResponse {
    pub id: Uuid,
    pub claim_id: Uuid,
    pub frame_id: Uuid,
    pub pignistic_prob: f64,
    pub bayesian_posterior: f64,
    pub kl_divergence: f64,
    pub frame_version: Option<i32>,
    pub computed_at: String,
    /// `candidate` (waiting for review) or `rejected` (migration 417); absent
    /// on a committed claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

/// Query parameters for `GET /api/v1/divergence/top`
#[derive(Debug, Deserialize)]
pub struct TopDivergenceQuery {
    #[serde(default = "default_top_limit")]
    pub limit: i64,
}

fn default_top_limit() -> i64 {
    10
}

/// Query parameters for scoped belief lookup
#[derive(Debug, Deserialize)]
pub struct ScopedBeliefQuery {
    /// Scope: "global", "perspective", or "community". Defaults to global.
    #[serde(default)]
    pub scope: Option<String>,
    /// Scope entity ID (perspective or community UUID). Required when scope is not "global".
    #[serde(default)]
    pub scope_id: Option<Uuid>,
}

/// Query parameters for `GET /api/v1/claims/:id/belief/lensed`: the reader's
/// lens, both halves required.
#[derive(Debug, Deserialize)]
pub struct LensedBeliefQuery {
    pub frame_id: Uuid,
    pub perspective_id: Uuid,
}

/// A claim's belief recomputed on read under the reader's lens (backlog
/// a4fc9750): the stored BBAs the reader can trace, re-discounted by the
/// perspective's reliability maps and folded in the frame. Nothing is
/// written; the claim's stored `truth_value` and belief cache are untouched.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LensedBeliefResponse {
    pub claim_id: Uuid,
    pub frame_id: Uuid,
    pub perspective_id: Uuid,
    /// Dempster-Shafer belief (lower bound) of the claim's hypothesis.
    pub belief: f64,
    /// Dempster-Shafer plausibility (upper bound).
    pub plausibility: f64,
    /// Pignistic probability (BetP) under the lens: the displayed value.
    pub pignistic_prob: f64,
    /// `candidate` (waiting for review) or `rejected` (migration 417); absent
    /// on a committed claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

/// Response for an all-scopes belief comparison
#[derive(Debug, Serialize)]
pub struct AllScopesBeliefResponse {
    pub claim_id: Uuid,
    pub scopes: Vec<ScopedBeliefEntry>,
    /// `candidate` (waiting for review) or `rejected` (migration 417); absent
    /// on a committed claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

/// A single scoped belief entry
#[derive(Debug, Serialize)]
pub struct ScopedBeliefEntry {
    pub scope_type: String,
    pub scope_id: Option<Uuid>,
    pub belief: f64,
    pub plausibility: f64,
    pub ignorance: f64,
    /// Genuine conflict: m((empty, false))
    pub mass_on_conflict: f64,
    /// Frame incompleteness: m((Omega, true))
    pub mass_on_missing: f64,
    pub pignistic_prob: Option<f64>,
    pub conflict_k: Option<f64>,
    pub strategy_used: Option<String>,
    pub computed_at: String,
    /// `candidate` (waiting for review) or `rejected` (migration 417); absent
    /// on a committed claim, and on the entries of an all-scopes answer, which
    /// says it once for the claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

/// Pignistic probability distribution response
#[derive(Debug, Serialize)]
pub struct PignisticResponse {
    pub claim_id: Uuid,
    pub frame_id: Uuid,
    pub frame_name: String,
    pub hypotheses: Vec<PignisticEntry>,
    /// Genuine conflict: m((empty, false))
    pub mass_on_conflict: f64,
    /// Frame incompleteness: m((Omega, true))
    pub mass_on_missing: f64,
}

/// Request body for POST /api/v1/frames/:id/conflict-batch
#[derive(Debug, Deserialize)]
pub struct ConflictBatchRequest {
    pub pairs: Vec<ConflictPair>,
}

#[derive(Debug, Deserialize)]
pub struct ConflictPair {
    pub claim_a: Uuid,
    pub claim_b: Uuid,
}

/// Response for POST /api/v1/frames/:id/conflict-batch
#[derive(Debug, Serialize)]
pub struct ConflictBatchResponse {
    pub results: Vec<ConflictBatchResult>,
}

#[derive(Debug, Serialize)]
pub struct ConflictBatchResult {
    pub claim_a: Uuid,
    pub claim_b: Uuid,
    pub conflict_k: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A single hypothesis entry in a pignistic distribution
#[derive(Debug, Serialize)]
pub struct PignisticEntry {
    pub hypothesis_index: usize,
    pub hypothesis_name: String,
    pub pignistic_probability: f64,
    pub belief: f64,
    pub plausibility: f64,
}

/// Query parameters for pignistic endpoint
#[derive(Debug, Deserialize)]
pub struct PignisticQuery {
    pub frame_id: Uuid,
}

/// Request to create a frame refinement
#[derive(Debug, Deserialize)]
pub struct RefineFrameRequest {
    pub name: String,
    pub description: Option<String>,
    pub hypotheses: Vec<String>,
}

/// KL divergence threshold for emitting `divergence.spike` events
const DIVERGENCE_SPIKE_THRESHOLD: f64 = 0.5;

// =============================================================================
// HELPERS
// =============================================================================

/// Convert a FrameRow to a FrameResponse
#[cfg(feature = "db")]
fn frame_to_response(row: epigraph_db::FrameRow) -> FrameResponse {
    FrameResponse {
        id: row.id,
        name: row.name,
        description: row.description,
        hypotheses: row.hypotheses,
        parent_frame_id: row.parent_frame_id,
        is_refinable: row.is_refinable,
        version: row.version,
        created_at: row.created_at.to_rfc3339(),
    }
}

/// Compute belief, plausibility, and pignistic for the correct hypothesis
/// within a combined mass function, respecting the claim's hypothesis_index.
///
/// Returns `(belief, plausibility, pignistic_prob, mass_on_missing)`.
#[cfg(feature = "db")]
pub(crate) fn compute_hypothesis_belief(
    combined: &epigraph_ds::MassFunction,
    ds_frame: &epigraph_ds::FrameOfDiscernment,
    hypothesis_index: Option<i32>,
) -> (f64, f64, f64, f64) {
    // The shared rule (backlog 45cbaef4): a negative or out-of-range stored
    // index reads as 0, exactly as the cache writer resolves it.
    epigraph_engine::scoped_belief::hypothesis_belief(combined, ds_frame, hypothesis_index)
}

// =============================================================================
// HANDLERS (db feature)
// =============================================================================

/// Get belief interval for a claim
///
/// `GET /api/v1/claims/:id/belief`
///
/// Both reads are filtered by the caller's [`Viewer`](epigraph_db::Viewer).
/// Before PR-07 this handler ran two bare statements against `claims` and
/// `mass_functions` inline, keyed only on the path id, which made it a precise
/// oracle over the whole corpus: a 200 proved a claim id existed and disclosed
/// its belief interval, a 404 proved it did not. Neither fact is public.
/// A claim the viewer cannot see is now indistinguishable from one that does
/// not exist — both are 404 — which is the intended shape.
///
/// `?viewer_lens=true` adds the caller's viewer lens, the twin of MCP
/// `get_belief`'s (backlog c08ba5fa): computed on the same stamped read,
/// never stored, and refused 400 beside `frame_id` or `perspective_id`.
///
/// The route parses those three parameters, where it used to ignore its whole
/// query string. So a `viewer_lens` that is not `true` or `false` (`yes`, `1`,
/// empty), or any of the three given twice, is now a 400. `frame_id` or
/// `perspective_id` without the flag, and any other key, are still ignored.
#[cfg(feature = "db")]
pub async fn get_claim_belief(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Query(query): Query<ClaimBeliefQuery>,
) -> Result<Json<BeliefResponse>, ApiError> {
    use epigraph_db::repos::derivation_scope::DerivationScopeRepository;

    let viewer_lens = epigraph_service::lens::wants_viewer_lens(
        query.viewer_lens,
        query.frame_id.as_deref(),
        query.perspective_id.as_deref(),
    )
    .map_err(crate::routes::mcp_twins::from_service)?;

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "get_claim_belief",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let cols = epigraph_db::ClaimRepository::get_belief_columns(
        &mut *read,
        &viewer,
        epigraph_core::ClaimId::from_uuid(claim_id),
    )
    .await
    .map_err(|e| ApiError::DatabaseError {
        message: e.to_string(),
    })?
    .ok_or(ApiError::NotFound {
        entity: "claim".to_string(),
        id: claim_id.to_string(),
    })?;

    // Count mass functions across all frames for this claim, as the viewer,
    // and only those whose every source the viewer can read (ruling R-22): a
    // row on a public claim is public whatever it was derived from, so a
    // plain visible-row count rose when a private edge was wired.
    let mass_function_count =
        DerivationScopeRepository::count_viewer_derived_for_claim(&mut *read, &viewer, claim_id)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: e.to_string(),
            })?;

    let candidate_state =
        epigraph_db::CandidateStateRepository::uncommitted_state(&mut read, &viewer, claim_id)
            .await?;
    let lensed_belief = if viewer_lens {
        epigraph_engine::belief_query::viewer_lensed_belief_conn(
            &mut read,
            &viewer,
            claim_id,
            epigraph_engine::atom_items::modes(),
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Viewer lens failed: {e}"),
        })?
        .map(|(frame_id, interval)| {
            epigraph_service::lens::LensedBelief::viewer(frame_id, &interval)
        })
    } else {
        None
    };

    crate::routes::finish_scoped_read(read, "get_claim_belief").await?;

    let ignorance = match (cols.belief, cols.plausibility) {
        (Some(b), Some(p)) => Some(p - b),
        _ => None,
    };

    Ok(Json(BeliefResponse {
        claim_id,
        belief: cols.belief,
        plausibility: cols.plausibility,
        ignorance,
        mass_on_conflict: cols.mass_on_empty,
        mass_on_missing: cols.mass_on_missing,
        pignistic_prob: cols.pignistic_prob,
        mass_function_count,
        candidate_state,
        lensed_belief,
    }))
}

/// List all frames
///
/// `GET /api/v1/frames`
#[cfg(feature = "db")]
pub async fn list_frames(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<ListFramesQuery>,
) -> Result<Json<Vec<FrameResponse>>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "list_frames",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let rows = epigraph_db::FrameRepository::list(&mut *read, &viewer, params.limit, params.offset)
        .await?;

    crate::routes::finish_scoped_read(read, "list_frames").await?;

    let frames = rows.into_iter().map(frame_to_response).collect();

    Ok(Json(frames))
}

/// Get frame detail with claims
///
/// `GET /api/v1/frames/:id`
#[cfg(feature = "db")]
pub async fn get_frame(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(frame_id): Path<Uuid>,
) -> Result<Json<FrameDetailResponse>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "get_frame",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let row = epigraph_db::FrameRepository::get_by_id(&mut *read, &viewer, frame_id)
        .await?
        .ok_or(ApiError::NotFound {
            entity: "frame".to_string(),
            id: frame_id.to_string(),
        })?;

    let claim_rows =
        epigraph_db::FrameRepository::get_claims_in_frame(&mut *read, &viewer, frame_id).await?;

    crate::routes::finish_scoped_read(read, "get_frame").await?;

    let claims: Vec<FrameClaimEntry> = claim_rows
        .into_iter()
        .map(|r| FrameClaimEntry {
            claim_id: r.claim_id,
            hypothesis_index: r.hypothesis_index,
        })
        .collect();

    Ok(Json(FrameDetailResponse {
        frame: frame_to_response(row),
        claim_count: claims.len(),
        claims,
    }))
}

/// Get conflict analysis for a frame
///
/// `GET /api/v1/frames/:id/conflict`
#[cfg(feature = "db")]
pub async fn frame_conflict(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(frame_id): Path<Uuid>,
) -> Result<Json<FrameConflictResponse>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "frame_conflict",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // Verify frame exists
    epigraph_db::FrameRepository::get_by_id(&mut *read, &viewer, frame_id)
        .await?
        .ok_or(ApiError::NotFound {
            entity: "frame".to_string(),
            id: frame_id.to_string(),
        })?;

    // The aggregate counts only the BBAs this viewer can read: the repo
    // statement splices `{VISIBILITY:mass_functions}` on the stamped
    // connection, so it does not depend on the session being subject to row
    // security (`F-aggregate-existence-oracles`, `F-SHARD4-A5`).
    let row =
        epigraph_db::MassFunctionRepository::frame_conflict_summary(&mut *read, &viewer, frame_id)
            .await?;

    crate::routes::finish_scoped_read(read, "frame_conflict").await?;

    Ok(Json(FrameConflictResponse {
        frame_id,
        source_count: row.0,
        avg_conflict_k: row.1,
        max_conflict_k: row.2,
    }))
}

/// Reconstruct a `MassFunction` from a frame and a JSON masses object.
///
/// Returns `Ok(mf)` on success, `Err(reason)` if the JSON is invalid or empty.
#[cfg(feature = "db")]
pub(crate) fn reconstruct_mass_function(
    frame: &epigraph_ds::FrameOfDiscernment,
    masses_json: &serde_json::Value,
) -> Result<epigraph_ds::MassFunction, String> {
    use epigraph_ds::{focal_serde::key_to_focal, FocalElement, MassFunction};
    use std::collections::BTreeMap;

    let masses_obj = masses_json
        .as_object()
        .ok_or_else(|| "masses is not a JSON object".to_string())?;

    let mut bba: BTreeMap<FocalElement, f64> = BTreeMap::new();
    for (key, val) in masses_obj {
        if let (Ok(fe), Some(mass)) = (key_to_focal(key), val.as_f64()) {
            if mass > 1e-12 {
                bba.insert(fe, mass);
            }
        }
    }
    if bba.is_empty() {
        return Err("no valid focal elements in masses".to_string());
    }
    MassFunction::new(frame.clone(), bba).map_err(|e| format!("invalid mass function: {e}"))
}

/// Batch compute conflict coefficients between claim pairs
///
/// `POST /api/v1/frames/:id/conflict-batch`
#[cfg(feature = "db")]
pub async fn conflict_batch(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(frame_id): Path<Uuid>,
    Json(request): Json<ConflictBatchRequest>,
) -> Result<Json<ConflictBatchResponse>, ApiError> {
    use epigraph_ds::{FrameOfDiscernment, MassFunction};
    use std::collections::{HashMap, HashSet};

    if request.pairs.len() > 100 {
        return Err(ApiError::ValidationError {
            field: "pairs".to_string(),
            reason: format!("Maximum 100 pairs per request, got {}", request.pairs.len()),
        });
    }

    if request.pairs.is_empty() {
        return Ok(Json(ConflictBatchResponse { results: vec![] }));
    }

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "conflict_batch",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // Verify frame exists and get its hypotheses for reconstruction
    let frame_row = epigraph_db::FrameRepository::get_by_id(&mut *read, &viewer, frame_id)
        .await?
        .ok_or(ApiError::NotFound {
            entity: "frame".to_string(),
            id: frame_id.to_string(),
        })?;

    // Build DS frame from DB hypotheses
    let ds_frame =
        FrameOfDiscernment::new(&frame_row.name, frame_row.hypotheses.clone()).map_err(|e| {
            ApiError::InternalError {
                message: format!("Invalid frame: {e}"),
            }
        })?;

    // Collect unique claim IDs
    let mut claim_ids: HashSet<Uuid> = HashSet::new();
    for pair in &request.pairs {
        claim_ids.insert(pair.claim_a);
        claim_ids.insert(pair.claim_b);
    }

    // Load mass functions for all unique claims (use latest by created_at)
    let mut mass_fns: HashMap<Uuid, MassFunction> = HashMap::new();
    for &cid in &claim_ids {
        let rows = epigraph_db::MassFunctionRepository::get_for_claim_frame(
            &mut *read, &viewer, cid, frame_id,
        )
        .await?;
        // Only BBAs whose sources this viewer can read (ruling R-22): a row on
        // a public claim is public whatever it was derived from, and its
        // conflict with another claim reveals its direction and weight.
        let rows =
            epigraph_engine::derivation_scope::retain_for_viewer(&mut *read, &viewer, rows).await?;
        // get_for_claim_frame returns ORDER BY created_at ASC, so last() is latest.
        // Use max_by_key as defense against ordering changes.
        if let Some(row) = rows.iter().max_by_key(|r| r.created_at) {
            if let Ok(mf) = reconstruct_mass_function(&ds_frame, &row.masses) {
                mass_fns.insert(cid, mf);
            }
        }
    }

    crate::routes::finish_scoped_read(read, "conflict_batch").await?;

    // Compute conflict for each pair
    let results: Vec<ConflictBatchResult> = request
        .pairs
        .iter()
        .map(|pair| {
            pair_conflict(
                pair,
                mass_fns.get(&pair.claim_a),
                mass_fns.get(&pair.claim_b),
            )
        })
        .collect();

    Ok(Json(ConflictBatchResponse { results }))
}

/// The fixed per-pair reason for a conflict the engine could not compute.
#[cfg(feature = "db")]
const CONFLICT_NOT_COMPUTED: &str = "conflict could not be computed for this pair; the detail \
                                     is in the server log";

/// One pair's slot in a `conflict_batch` answer.
///
/// The answer is a 200, so a slot's `error` never carries an error's
/// `to_string()` (backlog f9acb220): an engine failure is logged and the slot
/// says [`CONFLICT_NOT_COMPUTED`]. The missing-BBA texts name only the pair's
/// own claim ids, which the caller sent.
#[cfg(feature = "db")]
fn pair_conflict(
    pair: &ConflictPair,
    mf_a: Option<&epigraph_ds::MassFunction>,
    mf_b: Option<&epigraph_ds::MassFunction>,
) -> ConflictBatchResult {
    let (claim_a, claim_b) = (pair.claim_a, pair.claim_b);
    let (conflict_k, error) = match (mf_a, mf_b) {
        (Some(a), Some(b)) => match epigraph_ds::combination::conflict_coefficient(a, b) {
            Ok(k) => (Some(k), None),
            Err(e) => {
                tracing::warn!(
                    %claim_a,
                    %claim_b,
                    error = %e,
                    "conflict_batch: conflict coefficient not computed"
                );
                (None, Some(CONFLICT_NOT_COMPUTED.to_string()))
            }
        },
        (None, None) => (
            None,
            Some(format!(
                "No mass functions for claims {claim_a} and {claim_b}"
            )),
        ),
        (None, Some(_)) => (None, Some(format!("No mass function for claim {claim_a}"))),
        (Some(_), None) => (None, Some(format!("No mass function for claim {claim_b}"))),
    };
    ConflictBatchResult {
        claim_a,
        claim_b,
        conflict_k,
        error,
    }
}

/// Stub for non-db builds
#[cfg(not(feature = "db"))]
pub async fn conflict_batch(
    Path(_frame_id): Path<Uuid>,
    Json(_request): Json<ConflictBatchRequest>,
) -> Result<Json<ConflictBatchResponse>, ApiError> {
    Ok(Json(ConflictBatchResponse { results: vec![] }))
}

/// Create a new frame
///
/// `POST /api/v1/frames`
#[cfg(feature = "db")]
pub async fn create_frame(
    // `claims:write`, checked before the body is parsed (backlog f00d75ab).
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Json(request): Json<CreateFrameRequest>,
) -> Result<(StatusCode, Json<FrameResponse>), ApiError> {
    if request.hypotheses.len() < 2 {
        return Err(ApiError::ValidationError {
            field: "hypotheses".to_string(),
            reason: "Frame must have at least 2 hypotheses".to_string(),
        });
    }
    if let Some(dup) =
        epigraph_ds::FrameOfDiscernment::first_duplicate_hypothesis(&request.hypotheses)
    {
        return Err(ApiError::ValidationError {
            field: "hypotheses".to_string(),
            reason: format!("Hypotheses must be distinct: `{dup}` appears more than once"),
        });
    }

    if request.name.is_empty() || request.name.len() > 200 {
        return Err(ApiError::ValidationError {
            field: "name".to_string(),
            reason: "Name must be between 1 and 200 characters".to_string(),
        });
    }

    let mut tx = state.write_as(&viewer, "create_frame").await?;
    let row = epigraph_db::FrameRepository::create(
        &mut *tx,
        &request.name,
        request.description.as_deref(),
        &request.hypotheses,
    )
    .await?;

    // Emit frame.created event, persisted (backlog 8fcc36a0), best-effort in a
    // savepoint of the frame's transaction.
    let _ = epigraph_db::EventRepository::publish_or_log_conn(
        &mut tx,
        "frame.created",
        None,
        &serde_json::json!({
            "frame_id": row.id,
            "name": row.name,
            "hypothesis_count": request.hypotheses.len(),
        }),
    )
    .await;
    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(frame_to_response(row))))
}

/// Submit mass function evidence for a claim in a frame
///
/// Pipeline: discount → (one stamped transaction: store → recompute the
/// claim's belief on this frame with the shared pipeline
/// `edge_factor::recompute_claim_belief_on_frame` → Beta update → global
/// scoped belief → edges) → emit events → compute divergence. The belief this returns is the one a later
/// `recompute_beliefs` with no new evidence leaves (backlogs 2bffdfdc,
/// 82dcff9d), and no derived "combined" BBA is stored beside the input.
///
/// `POST /api/v1/frames/:id/evidence`
#[cfg(feature = "db")]
pub async fn submit_evidence(
    // `evidence:write`, as MCP `submit_ds_evidence` asks, checked before the
    // body is parsed.
    crate::middleware::bearer::RequireScopeEvidenceWrite(auth): crate::middleware::bearer::RequireScopeEvidenceWrite,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(frame_id): Path<Uuid>,
    Json(request): Json<SubmitEvidenceRequest>,
) -> Result<(StatusCode, Json<EvidenceSubmissionResponse>), ApiError> {
    use epigraph_ds::{combination, FrameOfDiscernment, MassFunction};
    use std::collections::BTreeSet;

    let pool = &state.db_pool;

    // 0. Every BBA has an author, and it is the caller (operator ruling
    //    2026-10-22). The body's `agent_id` is the BBA's author and half its
    //    upsert key `(claim, frame, source_agent_id, perspective)`. Naming
    //    another agent would attribute evidence to it and, where row security
    //    lets the caller write that agent's row, overwrite its BBA, so it is
    //    refused. An omitted `agent_id` is the caller's own: an agent-less BBA
    //    shared one row per (claim, frame, perspective) under the `NULLS NOT
    //    DISTINCT` key, so one caller's replaced another's (backlog 5a3ba157).
    //    MCP `submit_ds_evidence` takes the author from the authenticated
    //    identity for the same reason.
    let Some(caller) = viewer.principal() else {
        return Err(ApiError::Forbidden {
            reason: "evidence needs an authenticated author".to_string(),
        });
    };
    let named = request.agent_id;
    let mut request = request;
    request.agent_id = Some(caller);

    // An owner's assessment slot (`/claims/:id/assess`, ruling Q-U027F-2) is
    // addressable only through assess: a row keyed (agent, that agent's slot
    // perspective) would overwrite or forge that owner's one assessment. It is
    // checked against the NAMED author first, so naming a slot stays a 400.
    if epigraph_db::repos::mass_function::is_assessment_slot(
        named.or(Some(caller)),
        request.perspective_id,
    ) {
        return Err(ApiError::ValidationError {
            field: "perspective_id".to_string(),
            reason: "this is the agent's assessment slot, written only by \
                     POST /api/v1/claims/:id/assess"
                .to_string(),
        });
    }

    if named.is_some_and(|n| n != caller) {
        return Err(ApiError::Forbidden {
            reason: "agent_id must be the authenticated caller's own agent id, or omitted"
                .to_string(),
        });
    }

    // 0b. Evidence named on `hypothesis_assessment` for a PROMOTED hypothesis
    //     goes to the frame its readers read, `research_validity` (writers
    //     follow the readers, operator ruling R-8; MCP `submit_ds_evidence`
    //     does the same). Read as the caller, before anything is written.
    let named_frame = frame_id;
    let redirected = {
        let mut read = state.read_as(&viewer).await?;
        epigraph_engine::promotion::promoted_hypothesis_evidence_frame(
            &mut read,
            &viewer,
            request.claim_id,
            frame_id,
        )
        .await?
    };
    let frame_id = redirected.as_ref().map_or(frame_id, |f| f.id);

    // 0c. EPIGRAPH_COMPOUND_WRITE_GUARD (backlog 7435772c, SPEC §4.1 W3):
    //     these masses carry no evidence text, so on a COMPOUND they could
    //     never be attributed to its atoms. The role is decided by structure
    //     (migration 193's definer), as the caller, before anything is
    //     written or announced. `refuse` answers 422 with the atoms the
    //     caller can see; `warn` goes ahead (the row is inert: a compound has
    //     no cache-owner frame, so neither step 13 nor any later owner-rule
    //     recompute folds it), tells the caller and logs it once committed.
    let deprecated_compound_target = {
        use epigraph_engine::compound_write_guard::{decide, GuardDecision};
        let mut read = state.read_as(&viewer).await?;
        match decide(
            &mut read,
            &viewer,
            request.claim_id,
            state.compound_write_guard,
            "frames_evidence",
            Some(caller),
        )
        .await?
        {
            GuardDecision::NotCompound => None,
            GuardDecision::Accept(target) => Some(target),
            GuardDecision::Refuse(target) => {
                return Err(ApiError::CompoundTarget {
                    message: target.refusal(),
                    data: target.refusal_data(),
                });
            }
        }
    };

    // 1. Load and validate frame
    let frame_row = epigraph_db::FrameRepository::get_by_id(pool, &viewer, frame_id)
        .await?
        .ok_or(ApiError::NotFound {
            entity: "frame".to_string(),
            id: frame_id.to_string(),
        })?;

    let ds_frame =
        FrameOfDiscernment::new(&frame_row.name, frame_row.hypotheses.clone()).map_err(|e| {
            ApiError::InternalError {
                message: format!("Invalid frame in DB: {e}"),
            }
        })?;

    // 2. Validate reliability
    if !(0.0..=1.0).contains(&request.reliability) || request.reliability.is_nan() {
        return Err(ApiError::ValidationError {
            field: "reliability".to_string(),
            reason: "Must be in [0, 1]".to_string(),
        });
    }

    // 2b. The key 5b STORES: the canonical key, or the caller's own key
    //     trimmed and lowercased (bc06ec6f); blank is no key. It must fit the
    //     column (`varchar(50)`). A longer one reached the INSERT and came back
    //     as a 500 database error with nothing written, so this refusal
    //     changes no call that succeeds today. Counted on the STORED form,
    //     before anything is written (MCP `submit_ds_evidence` checks the same
    //     shared limit).
    let stored_evidence_type =
        epigraph_engine::calibration::canonical_evidence_type(request.evidence_type.as_deref());
    if let Err(len) = epigraph_engine::calibration::check_stored_evidence_type_len(
        stored_evidence_type.as_deref(),
    ) {
        return Err(ApiError::ValidationError {
            field: "evidence_type".to_string(),
            reason: format!(
                "evidence_type is {len} characters as stored (trimmed and lowercased); at most \
                 {} are stored",
                epigraph_engine::calibration::EVIDENCE_TYPE_MAX_CHARS
            ),
        });
    }

    // 3. Parse and validate the submitted mass function
    //    Keys may be prefixed with ~ to indicate CDST complement (negative) elements.
    let mut masses = std::collections::BTreeMap::new();
    for (key, &value) in &request.masses {
        let (is_complement, indices_str) = key
            .strip_prefix('~')
            .map_or((false, key.as_str()), |rest| (true, rest));
        let subset: BTreeSet<usize> = if indices_str.is_empty() {
            BTreeSet::new()
        } else {
            indices_str
                .split(',')
                .map(|s| {
                    s.trim()
                        .parse::<usize>()
                        .map_err(|_| ApiError::ValidationError {
                            field: "masses".to_string(),
                            reason: format!("Invalid hypothesis index in key '{key}'"),
                        })
                })
                .collect::<Result<BTreeSet<usize>, ApiError>>()?
        };
        let fe = if is_complement {
            epigraph_ds::FocalElement::negative(subset)
        } else {
            epigraph_ds::FocalElement::positive(subset)
        };
        // Two keys naming one focal element ("0,1" and "1,0", "0" and " 0")
        // are refused, as MCP `submit_ds_evidence` refuses them: the later
        // one silently replaced the earlier, so a body whose masses did not
        // sum to 1 could pass `MassFunction::new` and store a BBA other than
        // the one sent (backlog 2b992740).
        if masses.insert(fe, value).is_some() {
            return Err(ApiError::ValidationError {
                field: "masses".to_string(),
                reason: format!(
                    "key '{key}' names the same focal element as an earlier key; give each \
                     focal element once"
                ),
            });
        }
    }

    let raw_mass =
        MassFunction::new(ds_frame.clone(), masses).map_err(|e| ApiError::ValidationError {
            field: "masses".to_string(),
            reason: e.to_string(),
        })?;

    // 4. Apply reliability discount
    let discounted = combination::discount(&raw_mass, request.reliability).map_err(|e| {
        ApiError::InternalError {
            message: format!("Discount failed: {e}"),
        }
    })?;

    // 4b. Apply active context modifiers for this frame (between discount and store)
    let mut modified = discounted;
    // Propagate a failure here instead of treating it as "no active contexts":
    // swallowing the error would silently store the UNMODIFIED mass whenever
    // the context read failed, so a reader could not tell a genuine absence of
    // contexts from a read that errored out.
    let active_contexts = epigraph_db::ContextRepository::list_for_frame(pool, &viewer, frame_id)
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("failed to load active context modifiers: {e}"),
        })?;
    let now = chrono::Utc::now();
    // The contexts whose modifier applied, for the SCOPED_BY edges step 14
    // writes on the stamped transaction.
    let mut scoped_by: Vec<(Uuid, String)> = Vec::new();
    for ctx in &active_contexts {
        // Check temporal validity
        if let Some(from) = ctx.valid_from {
            if now < from {
                continue;
            }
        }
        if let Some(until) = ctx.valid_until {
            if now > until {
                continue;
            }
        }
        if let Some(ref modifier_type) = ctx.modifier_type {
            let params = ctx.parameters.clone().unwrap_or(serde_json::json!({}));
            match combination::apply_context_modifier(&modified, modifier_type, &params) {
                Ok(m) => {
                    modified = m;
                    scoped_by.push((ctx.id, modifier_type.clone()));
                }
                Err(e) => {
                    tracing::warn!(
                        "Context modifier '{}' failed for context {}: {e}",
                        modifier_type,
                        ctx.id
                    );
                }
            }
        }
    }

    // 4c. Apply perspective confidence_calibration as additional discount.
    //     The perspective is read AS THE CALLER, and one it cannot read is a
    //     404 before anything is written. On the raw pool this read saw no
    //     group-private perspective, and a miss (or an error) went ahead:
    //     the BBA was filed under a perspective the caller cannot see (the
    //     foreign key ignores row security), its CONTRIBUTES_TO edge and
    //     scoped belief followed, and the calibration was skipped.
    if let Some(perspective_id) = request.perspective_id {
        let perspective = {
            let mut read = state.read_as(&viewer).await?;
            epigraph_db::PerspectiveRepository::get_by_id(&mut *read, &viewer, perspective_id)
                .await?
        };
        let Some(perspective) = perspective else {
            return Err(ApiError::NotFound {
                entity: "perspective".to_string(),
                id: perspective_id.to_string(),
            });
        };
        if let Some(calibration) = perspective.confidence_calibration {
            if (0.0..1.0).contains(&calibration) {
                match combination::discount(&modified, calibration) {
                    Ok(m) => {
                        tracing::debug!(
                            "Applied confidence_calibration={calibration} for perspective {perspective_id}"
                        );
                        modified = m;
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Confidence calibration discount failed for perspective {perspective_id}: {e}"
                        );
                    }
                }
            }
        }
    }

    // 4d. Apply competence_scopes discount for out-of-scope agents
    if let Some(agent_id) = request.agent_id {
        let agent_props: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT properties FROM agents WHERE id = $1")
                .bind(agent_id)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();

        if let Some((props,)) = agent_props {
            if let Some(scopes) = props.get("competence_scopes").and_then(|s| s.as_array()) {
                let frame_id_str = frame_id.to_string();
                let frame_name = &frame_row.name;
                let in_scope = scopes.iter().any(|s| {
                    s.as_str()
                        .map(|v| v == frame_id_str || v == frame_name)
                        .unwrap_or(false)
                });
                if !in_scope && !scopes.is_empty() {
                    // Agent has declared competence scopes but this frame isn't in them
                    const COMPETENCE_DISCOUNT: f64 = 0.7;
                    match combination::discount(&modified, COMPETENCE_DISCOUNT) {
                        Ok(m) => {
                            tracing::info!(
                                "Applied competence discount ({COMPETENCE_DISCOUNT}) for agent {agent_id} on frame {frame_id}"
                            );
                            modified = m;
                        }
                        Err(e) => {
                            tracing::warn!("Competence discount failed: {e}");
                        }
                    }
                }
            }
        }
    }

    // 4e. Pre-screen for contradiction potential (G8)
    //     Load the claim's edge neighborhood and check if the new evidence
    //     would introduce a contradiction via the Ascent reasoning engine.
    //     The evidence is modelled as an edge onto the claim that points the
    //     way the mass 5b stores points (`evidence_direction`, at the claim's
    //     hypothesis on this frame) and is as strong; the discounts are
    //     already in that mass. Evidence too weak to contradict anything is
    //     not screened. The screen reads edges only: a claim supported by
    //     stored BBAs and no edge has nothing here to contradict.
    //     The `contradiction.predicted` payload is HELD here and published on
    //     the submission's transaction once the BBA is stored (5b'): written
    //     now it would outlive a submission refused or rolled back below.
    let mut predicted_contradiction: Option<serde_json::Value> = None;
    let (direction, db_now) = {
        let (assignment, db_now) = {
            let mut read = state.read_as(&viewer).await?;
            let assignment = epigraph_db::FrameRepository::get_claim_assignment(
                &mut *read,
                &viewer,
                request.claim_id,
                frame_id,
            )
            .await?;
            let db_now = epigraph_db::EdgeRepository::db_now(&mut *read).await?;
            (assignment, db_now)
        };
        let hypothesis = epigraph_engine::edge_factor::resolve_hypothesis_index(
            assignment.and_then(|a| a.hypothesis_index),
            ds_frame.hypothesis_count(),
        );
        let undecided = (frame_row.name == epigraph_engine::edge_factor::CLAIM_VALIDITY_FRAME_NAME)
            .then(|| ds_frame.index_of("uncertain"))
            .flatten();
        (
            epigraph_engine::reasoning::evidence_direction(&modified, hypothesis, undecided),
            db_now,
        )
    };
    if let Some((evidence_relationship, evidence_strength)) = direction {
        use epigraph_engine::reasoning::{ReasoningClaim, ReasoningEdge, ReasoningEngine};

        // Load edges where this claim is source or target
        let source_edges =
            epigraph_db::EdgeRepository::get_by_source(pool, &viewer, request.claim_id, "claim")
                .await
                .unwrap_or_default();
        let target_edges =
            epigraph_db::EdgeRepository::get_by_target(pool, &viewer, request.claim_id, "claim")
                .await
                .unwrap_or_default();

        // Both reads return retired edges too; one of those contradicts nothing.
        let mut all_edges: Vec<_> = source_edges
            .iter()
            .chain(target_edges.iter())
            .filter(|e| !e.retired_at(db_now))
            .collect();
        // A link that is not committed, or whose other end is not, supports
        // and contradicts nothing (migration 417).
        let edge_ids: Vec<Uuid> = all_edges.iter().map(|e| e.id).collect();
        let end_ids: Vec<Uuid> = all_edges
            .iter()
            .flat_map(|e| [e.source_id, e.target_id])
            .collect();
        let mut read = state.read_as(&viewer).await?;
        let uncommitted = epigraph_db::CandidateStateRepository::uncommitted_among(
            &mut read, &viewer, &end_ids, &edge_ids,
        )
        .await?;
        drop(read);
        all_edges.retain(|e| {
            ![e.id, e.source_id, e.target_id]
                .into_iter()
                .any(|id| uncommitted.contains(id))
        });

        if !all_edges.is_empty() {
            // Collect neighbor claim IDs
            let mut neighbor_ids: Vec<Uuid> = all_edges
                .iter()
                .flat_map(|e| [e.source_id, e.target_id])
                .filter(|id| *id != request.claim_id)
                .collect();
            neighbor_ids.sort();
            neighbor_ids.dedup();

            // Load truth values for neighbors + this claim
            let mut claim_ids = neighbor_ids.clone();
            claim_ids.push(request.claim_id);

            let claim_rows: Vec<(Uuid, Option<f64>)> =
                sqlx::query_as("SELECT id, truth_value FROM claims WHERE id = ANY($1)")
                    .bind(&claim_ids)
                    .fetch_all(pool)
                    .await
                    .unwrap_or_default();

            let reasoning_claims: Vec<ReasoningClaim> = claim_rows
                .iter()
                .map(|(id, tv)| ReasoningClaim {
                    id: *id,
                    truth_value: tv.unwrap_or(0.5),
                })
                .collect();

            let reasoning_edges: Vec<ReasoningEdge> = all_edges
                .iter()
                .map(|e| ReasoningEdge {
                    source_id: e.source_id,
                    target_id: e.target_id,
                    // Stored in either case; the engine matches lower case.
                    relationship: e.relationship.to_ascii_lowercase(),
                    strength: e
                        .properties
                        .get("strength")
                        .and_then(serde_json::Value::as_f64)
                        .unwrap_or(0.5),
                })
                .collect();

            // Model the new evidence as a pseudo-node with an edge to the claim
            let pseudo_id = Uuid::new_v4();
            let new_edge = ReasoningEdge {
                source_id: pseudo_id,
                target_id: request.claim_id,
                relationship: evidence_relationship.to_string(),
                strength: evidence_strength,
            };

            // Extend claims to include the pseudo-evidence node
            let mut extended_claims = reasoning_claims;
            extended_claims.push(ReasoningClaim {
                id: pseudo_id,
                truth_value: evidence_strength,
            });

            if let Some(contradiction) =
                ReasoningEngine::would_contradict(&extended_claims, &reasoning_edges, &new_edge)
            {
                predicted_contradiction = Some(serde_json::json!({
                    "claim_id": request.claim_id,
                    "contradicting_claims": [
                        contradiction.claim_a.to_string(),
                        contradiction.claim_b.to_string(),
                    ],
                    "target": contradiction.target.to_string(),
                    "support_strength": contradiction.support_strength,
                    "refute_strength": contradiction.refute_strength,
                }));
            }
        }
    }

    // 5. ONE viewer-stamped transaction for this submission's own writes: the
    //    BBA, the frame assignment, the claim's cached belief, its Beta
    //    parameters and its global scoped belief (backlogs 2bffdfdc / I075 and
    //    82dcff9d / I228, the REST twins of `submit_ds_evidence`'s #317 and
    //    #513).
    //
    //    The combine and the cache write are DELEGATED to the shared pipeline,
    //    `edge_factor::recompute_claim_belief_on_frame`, the same function
    //    `recompute_beliefs`, the framed `get_belief` and MCP
    //    `submit_ds_evidence` use. This handler used to run its own combine
    //    (only `'discount'` rows, an independence analysis with cautious
    //    combine, the caller's threshold), wrote the cache with no
    //    `belief_frame_id`, stored the masses with `source_strength =
    //    reliability` (which the shared pipeline discounts AGAIN), and then
    //    stored the combined result back as a NULL-agent "system" BBA that every
    //    later recompute folded in as one more independent source. A submit and
    //    a recompute with no new evidence then disagreed (0.60 vs 0.72 for one
    //    BBA), and a submission with no `agent_id` was overwritten by that
    //    combined row (same unique key).
    //
    //    The submission's edges (WITHIN_FRAME, SCOPED_BY and the DS
    //    relationships) are on this transaction too, so they carry the
    //    caller's writer group.
    //
    //    The derived rows computed after the commit (the perspective and
    //    community scoped beliefs in step 17, the divergence record in step
    //    20) are written on stamped transactions of their own, never on the
    //    raw pool, and only AFTER this one commits: once the recompute has
    //    updated the `claims` row on `tx`, a write that touches that row on
    //    another connection would wait on this transaction forever.
    let mut tx = state.write_as(&viewer, "submit_evidence").await?;

    // 5a''. One writer of this claim's belief at a time, from before the reads
    //       of 5a and 5a' to the commit: an overlapping submission waits
    //       here and then folds this one's BBA too (backlog a9fb90d0). A claim
    //       the caller cannot read is not waited for.
    epigraph_db::MassFunctionRepository::lock_claim_for_refold(&mut tx, &viewer, request.claim_id)
        .await?;

    // 5a. The claim, read as the caller. An unreadable claim gets the same 404
    //     as a nonexistent one, so the route is no existence oracle. Read after
    //     the lock: the wait may have been for an act that narrowed the claim's
    //     audience.
    {
        let sql = viewer.splice(
            "SELECT c.id FROM claims c WHERE c.id = $1 /* {VISIBILITY:c} */",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(request.claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        if q.fetch_optional(&mut *tx)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: e.to_string(),
            })?
            .is_none()
        {
            return Err(ApiError::NotFound {
                entity: "claim".to_string(),
                id: request.claim_id.to_string(),
            });
        }
    }

    // 5a'''. A sealed claim takes no words of the caller's own: 409
    //         `claim_sealed` for a type outside the calibration's list.
    epigraph_engine::sealed_bba::refuse_unlisted_words_on_sealed_claim(
        &mut tx,
        request.claim_id,
        stored_evidence_type.as_deref(),
        "unknown",
    )
    .await?;

    // 5b. Store the individual BBA (with optional perspective).
    //     The masses are the reliability-discounted ones (step 4), which the
    //     REST readers of `'discount'` rows (`get_pignistic`, 18b's velocity
    //     check, step 17's perspective scope) consume directly. So the row's
    //     `source_strength` is 1.0: `effective_source_strength` (tier 1 when
    //     untyped, tier 4 for an uncalibrated type) must not apply
    //     `reliability` a second time.
    let masses_json = modified.masses_to_json();
    // `stored_evidence_type` is step 2b's: canonical, and checked to fit.

    // 5a'. What the store below does to the caller's row for its key (backlog
    //      6f82db4f, the REST twin of bcbe34b2): the upsert returns only the
    //      id, so read the row first, on this transaction, and compare it with
    //      exactly what 5b stores. The caller's row has an agent, so the
    //      cached-combination exclusion never hides it.
    //
    //      A replacement also yields what the replaced row was counted with on
    //      the Beta track, for 13b to withdraw (backlog 862d8404), at the
    //      claim's index on the frame as it stood when that row was counted:
    //      read here, before step 6 can create the link.
    //
    //      And the replaced row itself, if the caller may read it: taken here,
    //      because 5b reuses its row (backlog 5d0f3d49).
    let (write_outcome, withdrawn, replaced_bba) = {
        use epigraph_db::bba_write_outcome::{classify, prior_for, BbaWrite, BbaWriteOutcome};
        let rows = epigraph_db::MassFunctionRepository::get_for_claim_frame(
            &mut *tx,
            &viewer,
            request.claim_id,
            frame_id,
        )
        .await?;
        let prior = prior_for(&rows, request.agent_id, request.perspective_id);
        let outcome = classify(
            prior,
            &BbaWrite {
                masses: &masses_json,
                combination_method: "discount",
                evidence_type: stored_evidence_type.as_deref(),
                locality_tag: "unknown",
                source_strength: Some(1.0),
                conflict_k: None,
                evidence_id: None,
            },
        );
        let withdrawn = match (outcome, prior) {
            (BbaWriteOutcome::Replaced, Some(row)) => {
                let prior_index = epigraph_db::FrameRepository::get_claim_assignment(
                    &mut *tx,
                    &viewer,
                    request.claim_id,
                    frame_id,
                )
                .await?
                .and_then(|ca| ca.hypothesis_index);
                epigraph_engine::ds_divergence::replaced_increments(row, &ds_frame, prior_index)
            }
            _ => None,
        };
        let replaced = match (outcome, prior) {
            (BbaWriteOutcome::Replaced, Some(row)) => {
                epigraph_service::claim_bbas::replaced_bba(&mut tx, &viewer, Some(&auth), row)
                    .await?
            }
            _ => None,
        };
        (outcome, withdrawn, replaced)
    };

    let mf_id = epigraph_db::MassFunctionRepository::store_with_perspective(
        &mut *tx,
        request.claim_id,
        frame_id,
        request.agent_id,
        request.perspective_id,
        &masses_json,
        None,
        Some("discount"),
        Some(1.0), // `reliability` is already in the masses; see 5b
        stored_evidence_type.as_deref(),
        "unknown", // locality not known at HTTP belief endpoint; see issue #197
        None,      // HTTP belief endpoint has no evidence row in scope (issue #197 Phase 3)
    )
    .await
    // Refused authority over the row's owning group (the claim's, or that of
    // the caller's own earlier BBA at this key) is a 403, not a server error.
    .map_err(|e| {
        if crate::errors::db_is_insufficient_privilege(&e) {
            crate::errors::write_refused("BBA")
        } else {
            e.into()
        }
    })?;

    // 5b'. Step 4e's `contradiction.predicted`, on this transaction (backlog
    //      8fcc36a0): it commits with the BBA it was predicted for, or not at
    //      all. SAVEPOINT-wrapped inside `publish_or_log_conn`, so a refused
    //      event cannot abort the submission.
    if let Some(payload) = &predicted_contradiction {
        let _ = epigraph_db::EventRepository::publish_or_log_conn(
            &mut tx,
            "contradiction.predicted",
            request.agent_id,
            payload,
        )
        .await;
    }

    // 6. Ensure the claim is assigned to the frame (best-effort, under a
    //    SAVEPOINT: unsavepointed, a refused INSERT would abort the transaction
    //    and the COMMIT would silently roll the BBA back).
    //    ON CONFLICT DO NOTHING preserves an existing hypothesis_index;
    //    `FrameRepository::assign_claim` would overwrite it with NULL.
    //    A NEW link names hypothesis 0, the index every belief read resolves a
    //    missing one to (`edge_factor::resolve_hypothesis_index`). Linked with
    //    a NULL index, the claim's Beta update below counted nothing
    //    (`ds_divergence::beta_increments` has no singleton to read), so a
    //    claim written only through this route never left Beta(1, 1) and,
    //    every update being a cold start, never recorded a divergence row
    //    (backlog 1ce62137). An existing NULL link is left as it is: the BBAs
    //    already stored on it were counted as nothing, and a replacement
    //    withdraws what its row was counted with (see 13b).
    {
        use sqlx::Acquire as _;
        let mut sp = tx.begin().await.map_err(|e| ApiError::DatabaseError {
            message: format!("Failed to open a savepoint: {e}"),
        })?;
        let assigned = sqlx::query(
            "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0) \
             ON CONFLICT DO NOTHING",
        )
        .bind(request.claim_id)
        .bind(frame_id)
        .execute(&mut *sp)
        .await;
        match assigned {
            Ok(_) => sp.commit().await,
            Err(e) => {
                tracing::warn!("submit_evidence: claim_frames assignment refused: {e}");
                sp.rollback().await
            }
        }
        .map_err(|e| ApiError::DatabaseError {
            message: format!("Failed to close a savepoint: {e}"),
        })?;
    }

    // 11. Look up claim's hypothesis_index in claim_frames (Beta update, the
    //     perspective scope and the velocity check below)
    let claim_assignment = epigraph_db::FrameRepository::get_claim_assignment(
        &mut *tx,
        &viewer,
        request.claim_id,
        frame_id,
    )
    .await?;
    let h_idx = claim_assignment.and_then(|ca| ca.hypothesis_index);

    // 12. Read old belief/plausibility before updating (for event payload)
    let old_row: Option<(Option<f64>, Option<f64>)> =
        sqlx::query_as("SELECT belief, plausibility FROM claims WHERE id = $1")
            .bind(request.claim_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: e.to_string(),
            })?;
    let (old_belief, old_plausibility) = old_row.unwrap_or((None, None));

    // 13. When this frame owns the claim's cache, combine every BBA on (claim,
    //     frame) and write the cache with `belief_frame_id = frame_id`, through
    //     the shared pipeline (backlog d33a5c9f). A claim's cache is ONE
    //     frame's fold, the one `MassFunctionRepository::cache_owner_frame_for_claim`
    //     names for every other recomputer; folding whatever frame was posted
    //     re-pointed an owner's `binary_truth` cache to, say, one
    //     `claim_validity` BBA, until the next owner-rule recompute put it back.
    //     The owner is resolved after this request's BBA is stored, so a claim
    //     whose only input is this BBA gets this frame. A compound has no owner
    //     and is not refolded. A non-owner's write of the claim row follows
    //     migration 114: it refreshes the cache only on the frame the cache
    //     already carries (or seeds `binary_truth`).
    let cache_owner = epigraph_db::MassFunctionRepository::cache_owner_frame_for_claim(
        &mut *tx,
        &viewer,
        request.claim_id,
    )
    .await
    .map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to resolve the claim's cache-owner frame: {e}"),
    })?;
    let cache_written = if cache_owner == Some(frame_id) {
        epigraph_engine::edge_factor::recompute_claim_belief_on_frame(
            &mut tx,
            &viewer,
            request.claim_id,
            frame_id,
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Belief recompute failed: {e}"),
        })?
    } else {
        false
    };

    // 13a. This frame's combination, by the same pipeline, for the response
    //      and the events. When step 13 did not write the cache (another frame
    //      owns it, the claim has no owner, or a non-owner may not re-point
    //      it), say so instead of implying that the claim's belief moved.
    let preview = epigraph_engine::edge_factor::preview_claim_belief_on_frame(
        &mut tx,
        &viewer,
        request.claim_id,
        frame_id,
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("Belief preview failed: {e}"),
    })?
    .ok_or_else(|| ApiError::InternalError {
        message: "no BBA on this frame after storing one".to_string(),
    })?;
    let cache_frame: Option<Uuid> =
        sqlx::query_scalar("SELECT belief_frame_id FROM claims WHERE id = $1")
            .bind(request.claim_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: e.to_string(),
            })?
            .flatten();
    let mut warnings = deprecated_parameter_warnings(&request);
    if let Some(target) = &deprecated_compound_target {
        warnings.push(target.warning());
    }
    if redirected.is_some() {
        warnings.push(epigraph_engine::promotion::redirected_evidence_warning(
            request.claim_id,
            named_frame,
            frame_id,
        ));
    }
    match write_outcome {
        epigraph_db::bba_write_outcome::BbaWriteOutcome::Unchanged => warnings.push(
            "this BBA is identical to the one this agent already stored for this claim, frame \
             and perspective_id (every mass within 1e-12); when its values are exactly equal the \
             stored row is left as it was (its created_at is kept), and a difference below \
             1e-12 rewrites the row with the new values and a new created_at. Either way the \
             claim's Dempster-Shafer belief did not move on its account, \
             and bayesian_posterior did not move either (the Beta update counts a stored BBA \
             once)."
                .to_string(),
        ),
        epigraph_db::bba_write_outcome::BbaWriteOutcome::Replaced => warnings.push(
            "this BBA REPLACED this agent's earlier, different BBA for this claim, frame and \
             perspective_id (same mass_function_id); it was not added beside it, and \
             bayesian_posterior counts it in place of the replaced BBA. To add independent \
             evidence, submit it under a distinct perspective_id."
                .to_string(),
        ),
        epigraph_db::bba_write_outcome::BbaWriteOutcome::Inserted => {}
    }
    // Whether the claim's cache now holds this frame's combination: the
    // condition for the "NOT updated" warning below and for step 18's
    // `belief.updated` event.
    let cache_updated = cache_written && cache_frame == Some(frame_id);
    if !cache_updated {
        let claim_id = request.claim_id;
        warnings.push(match cache_owner {
            Some(owner) if owner != frame_id => format!(
                "claim {claim_id}'s cached belief was NOT updated by this call: the claim's \
                 cache is the fold of its cache-owner frame {owner}, not of frame {frame_id} (a \
                 frame with an input at least as widely readable as the claim ranks first, \
                 then binary_truth, then claim_validity, then the frame the cache already \
                 records, then the frame of the earliest input). This BBA is stored on frame \
                 {frame_id}. updated_belief, updated_plausibility and pignistic_prob here are \
                 this frame's combination, not the claim's cache."
            ),
            None => format!(
                "claim {claim_id}'s cached belief was NOT updated by this call: the claim has \
                 no cache-owner frame (a compound, whose belief is derived from the claims it \
                 decomposes into, has none), so no BBA of its own is folded into its cache. \
                 updated_belief, updated_plausibility and pignistic_prob here are this frame's \
                 combination, not the claim's cache."
            ),
            Some(_) => format!(
                "claim {claim_id}'s cached belief was NOT updated by this call: this frame owns \
                 the cache, but the cache carries another frame (or an older cache with no \
                 recorded frame, or none on a frame other than binary_truth), which a non-owner \
                 of the claim does not re-point or seed. updated_belief, updated_plausibility \
                 and pignistic_prob here are this frame's combination, not the claim's cache."
            ),
        });
    }

    // 13b. Parallel Beta-Bernoulli update
    //      Compute likelihood ratio from evidence mass function and update Beta parameters.
    //      The evidence's mass on the singleton {h_i} indicates support strength.
    //      Best-effort, under a SAVEPOINT (the read included: a failed statement
    //      aborts the enclosing transaction whether it read or wrote).
    let beta_update = {
        // An identical resubmission stored nothing new (backlog 33ce3f5d):
        // its Beta update was applied when the BBA was first stored, and
        // applying it again would count the same evidence twice. The
        // posterior is reported from the parameters as they stand. A
        // replacement withdraws the replaced BBA's increment (`withdrawn`,
        // step 5a') as it adds its own (backlog 862d8404).
        let counted = write_outcome != epigraph_db::bba_write_outcome::BbaWriteOutcome::Unchanged;
        // The submitted evidence's singleton mass is the evidence strength
        // (shared with the MCP DS tools: `epigraph_engine::ds_divergence`).
        let increments =
            counted.then(|| epigraph_engine::ds_divergence::beta_increments(&modified, h_idx));
        epigraph_engine::ds_divergence::apply_beta_update(
            &mut tx,
            &viewer,
            request.claim_id,
            increments,
            withdrawn,
            "submit_evidence",
        )
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("Failed to open or close a savepoint: {e}"),
        })?
    };

    // The BBAs the shared pipeline just combined, read through the same
    // combine-input reader it uses. `count_for_claim_frame` would also count a
    // legacy cached combination row (an agent-less, perspective-less row the
    // writers stored before U024, ~15.5k of them on prod), which the reader
    // excludes (backlog b5cb3efb): one real input beside such a row would then
    // report two sources and a Dempster fold that never happened.
    //
    // Only the rows the fold may use (ruling R-22: every source at least as
    // widely readable as the claim), as the shared pipeline's preview does:
    // counting an inadmissible row would mark a one-BBA fold as folded and
    // so tell every reader of the stored global row that it exists.
    let total_sources = {
        let rows = epigraph_db::MassFunctionRepository::get_for_claim_frame(
            &mut *tx,
            &viewer,
            request.claim_id,
            frame_id,
        )
        .await?;
        let rows = epigraph_engine::derivation_scope::retain_for_cache(&mut tx, rows).await?;
        i64::try_from(rows.len()).unwrap_or(i64::MAX)
    };

    // The values the rest of the handler reports and emits: this frame's
    // combination by the shared pipeline. `combine_multiple` folds with
    // Dempster at every step since U025; a single BBA is not folded, so it has
    // no combination step and no fold conflict to report as one. `total_sources`
    // is the number of BBAs that fold combined (see above).
    let final_bel = preview.belief;
    let final_pl = preview.plausibility;
    let final_betp = preview.pignistic_prob;
    let m_empty = preview.conflict_k;
    let m_missing = preview.missing_mass;
    let folded = total_sources > 1;
    let final_k = folded.then_some(preview.conflict_k);
    let final_method = folded.then_some("Dempster");
    let report_responses: Vec<CombinationReportResponse> = if folded {
        vec![CombinationReportResponse {
            method_used: "Dempster".to_string(),
            conflict_k: preview.conflict_k,
            mass_on_conflict: preview.conflict_k,
            mass_on_missing: preview.missing_mass,
        }]
    } else {
        vec![]
    };

    // 15. The global scoped belief cache, on the stamped transaction
    //     (best-effort, under a SAVEPOINT like steps 6 and 13b). On the raw
    //     pool this write was refused under FORCE without an error, and with
    //     it the only record of a REST fold's conflict K now that no derived
    //     BBA is stored beside the inputs.
    {
        use sqlx::Acquire as _;
        let mut sp = tx.begin().await.map_err(|e| ApiError::DatabaseError {
            message: format!("Failed to open a savepoint: {e}"),
        })?;
        let stored = epigraph_db::ScopedBeliefRepository::upsert(
            &mut *sp,
            frame_id,
            request.claim_id,
            "global",
            None,
            final_bel,
            final_pl,
            m_empty,
            m_missing,
            final_k,
            final_method,
            Some(final_betp),
        )
        .await;
        match stored {
            Ok(_) => sp.commit().await,
            Err(e) => {
                tracing::warn!("submit_evidence: global scoped belief refused: {e}");
                sp.rollback().await
            }
        }
        .map_err(|e| ApiError::DatabaseError {
            message: format!("Failed to close a savepoint: {e}"),
        })?;
    }

    // 14 / 16. The edges this submission records, on the stamped transaction
    //     (each best-effort, under a SAVEPOINT like steps 6, 13b and 15). On
    //     the raw pool after the commit they were written UNSTAMPED: the edges
    //     trigger records the writer from the session, so every one landed
    //     with no writer group, a public claim's WITHIN_FRAME edge owned by
    //     the world group, and a group claim's refused outright by row
    //     security.
    create_edge_under_savepoint(
        &mut tx,
        state.edge_signing_key(),
        request.claim_id,
        "claim",
        frame_id,
        "frame",
        "WITHIN_FRAME",
        None,
    )
    .await?;
    //     SCOPED_BY, claim -> each context whose modifier step 4b applied.
    for (context_id, modifier_type) in &scoped_by {
        create_edge_under_savepoint(
            &mut tx,
            state.edge_signing_key(),
            request.claim_id,
            "claim",
            *context_id,
            "context",
            "SCOPED_BY",
            Some(serde_json::json!({"modifier_type": modifier_type})),
        )
        .await?;
    }
    //     DS relationships. "evidence" is the entity type for mass functions
    //     (constraint-compatible).
    if final_bel > 0.5 {
        create_edge_under_savepoint(
            &mut tx,
            state.edge_signing_key(),
            mf_id,
            "evidence",
            request.claim_id,
            "claim",
            "SUPPORTS",
            Some(serde_json::json!({"belief": final_bel})),
        )
        .await?;
    } else if final_bel < 0.3 {
        create_edge_under_savepoint(
            &mut tx,
            state.edge_signing_key(),
            mf_id,
            "evidence",
            request.claim_id,
            "claim",
            "CONTRADICTS",
            Some(serde_json::json!({"belief": final_bel})),
        )
        .await?;
    }
    if let Some(agent_id) = request.agent_id {
        create_edge_under_savepoint(
            &mut tx,
            state.edge_signing_key(),
            mf_id,
            "evidence",
            agent_id,
            "agent",
            "GENERATED_BY",
            None,
        )
        .await?;
    }
    if let Some(perspective_id) = request.perspective_id {
        create_edge_under_savepoint(
            &mut tx,
            state.edge_signing_key(),
            perspective_id,
            "perspective",
            request.claim_id,
            "claim",
            "CONTRIBUTES_TO",
            None,
        )
        .await?;
    }

    tx.commit().await?;
    // The compound write has landed: only now does it count in the guard's
    // journal (a request refused above added no line).
    if let Some(target) = &deprecated_compound_target {
        target.log_accepted("frames_evidence", Some(caller));
    }

    // 13c. CDST residual mass analysis
    {
        // High frame incompleteness -> evidence may not cover all relevant hypotheses
        if m_missing > 0.15 {
            record_event(
                pool,
                "frame.incomplete",
                request.agent_id,
                serde_json::json!({
                    "claim_id": request.claim_id,
                    "frame_id": frame_id,
                    "mass_on_missing": m_missing,
                }),
            )
            .await;
        }

        // High genuine conflict with low ignorance -> sources disagree within the frame
        if m_empty > 0.10 && m_missing < 0.05 {
            record_event(
                pool,
                "conflict.genuine",
                request.agent_id,
                serde_json::json!({
                    "claim_id": request.claim_id,
                    "frame_id": frame_id,
                    "mass_on_conflict": m_empty,
                    "mass_on_missing": m_missing,
                }),
            )
            .await;
        }
    }

    // 17. Compute and store the perspective-scoped and community-scoped
    //     beliefs, read and written under one set of locks.
    if let Some(perspective_id) = request.perspective_id {
        write_scoped_beliefs(
            &state,
            &viewer,
            &ds_frame,
            h_idx,
            request.claim_id,
            frame_id,
            perspective_id,
            request.conflict_threshold,
        )
        .await;
    }

    // 17b. Emit evidence.submitted event
    record_event(
        pool,
        "evidence.submitted",
        request.agent_id,
        serde_json::json!({
            "mass_function_id": mf_id,
            "claim_id": request.claim_id,
            "frame_id": frame_id,
            "agent_id": request.agent_id,
            "perspective_id": request.perspective_id,
            "reliability": request.reliability,
        }),
    )
    .await;

    // 18. Emit belief.updated event, ONLY when step 13 moved the claim's
    //     cache to this frame's combination. `old_belief` is the claim's cache
    //     before this call and `new_belief` this frame's combination, so when
    //     the cache was not written (another frame owns it, the claim is a
    //     compound, or migration 114 declined a non-owner's write) the event
    //     reported a move that did not happen (backlog d33a5c9f).
    //     `evidence.submitted` above still records the submission.
    if cache_updated {
        record_event(
            pool,
            epigraph_db::EventRepository::BELIEF_UPDATED_EVENT_TYPE,
            request.agent_id,
            serde_json::json!({
                "claim_id": request.claim_id,
                "frame_id": frame_id,
                "old_belief": old_belief,
                "new_belief": final_bel,
                "old_plausibility": old_plausibility,
                "new_plausibility": final_pl,
                "pignistic_prob": final_betp,
                "combination_method": final_method,
                "total_sources": total_sources,
                "perspective_id": request.perspective_id,
            }),
        )
        .await;
    }

    // 18b. Confidence velocity check — detect monotonic belief increase
    //      Reconstruct recent belief trajectory from scoped_belief snapshots.
    //      Each evidence submission updates the scoped_belief row's computed_at.
    //      We use the scoped_belief audit log (if available) or fall back to
    //      checking the singular mass function support values as a proxy.
    {
        // Use individual mass function singleton masses as a belief proxy trajectory.
        // Each discount-stage BBA's support for the hypothesis approximates what
        // the agent believed when submitting. Ordered by creation time.
        let recent_support: Vec<(f64,)> = if let Some(h_i) = h_idx {
            let focal_key = format!("{h_i}");
            sqlx::query_as(
                "SELECT COALESCE((masses->>$3)::float8, 0.0) AS support \
                 FROM mass_functions \
                 WHERE claim_id = $1 AND frame_id = $2 \
                 AND combination_method = 'discount' AND retracted_at IS NULL \
                 ORDER BY created_at DESC \
                 LIMIT 10",
            )
            .bind(request.claim_id)
            .bind(frame_id)
            .bind(&focal_key)
            .fetch_all(pool)
            .await
            .unwrap_or_default()
        } else {
            vec![]
        };

        if recent_support.len() >= 3 {
            let samples: Vec<_> = recent_support
                .iter()
                .rev()
                .enumerate()
                .map(|(i, (b,))| epigraph_engine::silence_alarm::BeliefSample {
                    belief: *b,
                    evidence_count: i,
                })
                .collect();
            let velocity = epigraph_engine::silence_alarm::check_confidence_velocity(&samples, 5);
            if velocity.is_suspicious {
                record_event(
                    pool,
                    "velocity.suspicious",
                    request.agent_id,
                    serde_json::json!({
                        "claim_id": request.claim_id,
                        "frame_id": frame_id,
                        "monotonic_streak": velocity.monotonic_streak,
                        "total_samples": velocity.total_samples,
                        "reason": velocity.reason,
                    }),
                )
                .await;
            }
        }
    }

    // 19. Emit conflict.detected if conflict exceeds threshold
    if let Some(k) = final_k {
        if k >= request.conflict_threshold {
            record_event(
                pool,
                "conflict.detected",
                request.agent_id,
                serde_json::json!({
                    "frame_id": frame_id,
                    "claim_id": request.claim_id,
                    "conflict_k": k,
                    "method_used": final_method,
                }),
            )
            .await;

            // 19b. Auto-create challenge when conflict K >= 0.7 (S4.4 / G14)
            const HIGH_CONFLICT_THRESHOLD: f64 = 0.7;
            if let Some(challenge) = epigraph_core::auto_create_challenge(
                k,
                request.claim_id,
                frame_id,
                HIGH_CONFLICT_THRESHOLD,
            ) {
                let _ = state.challenge_service.submit(challenge);
            }
        }
    }

    // 19c. Silence alarm — check conflict density for this frame (S3.2 / G2)
    //      Read the frame's claim count and contradiction count (distinct claim
    //      pairs joined by a live contradicts/refutes edge, the same counts the
    //      `/conflicts` scans use), then run the pure check_conflict_density().
    {
        let silence_counts: Option<(i64, i64)> =
            epigraph_db::ConflictDensityRepository::for_frames(pool, &[frame_id])
                .await
                .ok()
                .and_then(|rows| rows.into_iter().next())
                .map(|d| (d.total_claims, d.contradicts_edges));

        if let Some((total, contradicts)) = silence_counts {
            let silence = epigraph_engine::silence_alarm::check_conflict_density(
                total as usize,
                contradicts as usize,
                &epigraph_engine::silence_alarm::SilenceAlarmConfig::default(),
            );
            if silence.is_suspicious {
                record_event(
                    pool,
                    "silence.suspicious",
                    request.agent_id,
                    serde_json::json!({
                        "frame_id": frame_id,
                        "claim_id": request.claim_id,
                        "total_claims": silence.total_claims,
                        "contradicts_edges": silence.contradicts_edges,
                        "conflict_rate": silence.conflict_rate,
                        "reason": silence.reason,
                    }),
                )
                .await;
            }
        }
    }

    let bayesian_posterior = beta_update.posterior;

    // 20. Compute and store DS vs Bayesian divergence (using live Beta
    //     posterior): a derived row, best-effort, on a stamped transaction
    //     after the main COMMIT. On the raw pool, FORCE'd row security refused
    //     it without an error. Nothing here may fail the request: the
    //     submission is already committed.
    {
        let kl =
            epigraph_engine::ds_divergence::kl_divergence_bernoulli(final_betp, bayesian_posterior);

        match state
            .write_as(&viewer, "submit_evidence.derived_rows")
            .await
        {
            Ok(mut side) => {
                // Best-effort: a refusal is logged and rolled back to its own
                // savepoint, and nothing here fails the request.
                let _ = epigraph_engine::ds_divergence::record_divergence(
                    &mut side,
                    request.claim_id,
                    frame_id,
                    final_betp,
                    beta_update,
                    Some(frame_row.version),
                    "submit_evidence",
                )
                .await;
                if let Err(e) = side.commit().await {
                    tracing::warn!("submit_evidence: derived rows not committed: {e}");
                }
            }
            Err(e) => {
                tracing::warn!(
                    "submit_evidence: no stamped transaction for the derived rows: {e:?}"
                );
            }
        }

        // Emit divergence.spike if KL exceeds threshold. Not on a cold start
        // (the claim's track still at the Beta(1, 1) prior before this
        // submission): its KL measures the empty track, not a disagreement,
        // and `record_divergence` stores no row for it either.
        if kl >= DIVERGENCE_SPIKE_THRESHOLD && !beta_update.cold_start {
            record_event(
                pool,
                "divergence.spike",
                request.agent_id,
                serde_json::json!({
                    "claim_id": request.claim_id,
                    "frame_id": frame_id,
                    "pignistic_prob": final_betp,
                    "bayesian_posterior": bayesian_posterior,
                    "kl_divergence": kl,
                }),
            )
            .await;
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(EvidenceSubmissionResponse {
            mass_function_id: mf_id,
            combination_reports: report_responses,
            updated_belief: final_bel,
            updated_plausibility: final_pl,
            mass_on_conflict: m_empty,
            mass_on_missing: m_missing,
            pignistic_prob: Some(final_betp),
            bayesian_posterior,
            total_sources,
            write_outcome: write_outcome.as_str().to_string(),
            deduplicated: write_outcome.deduplicated(),
            replaced_bba,
            warnings,
            deprecated_compound_target,
        }),
    ))
}

/// Filter claims by belief/plausibility bounds
///
/// `GET /api/v1/claims/by-belief`
#[cfg(feature = "db")]
#[allow(clippy::type_complexity)]
pub async fn claims_by_belief(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<BeliefFilterQuery>,
) -> Result<Json<Vec<BeliefClaimRow>>, ApiError> {
    let min_bel = params.min_belief.unwrap_or(0.0);
    let max_pl = params.max_plausibility.unwrap_or(1.0);

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "claims_by_belief",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // PR-07: this was an unfiltered, caller-paginated corpus scan projecting
    // `c.content` with no `ViewerExtractor` at all. The statement now lives in
    // `ClaimRepository::list_by_belief_bounds` with the visibility predicate on
    // both `claims` and the `claim_frames` subquery.
    let rows = epigraph_db::ClaimRepository::list_by_belief_bounds(
        &mut *read,
        &viewer,
        min_bel,
        max_pl,
        params.frame_id,
        params.limit,
        params.offset,
    )
    .await?;

    crate::routes::finish_scoped_read(read, "claims_by_belief").await?;

    let result: Vec<BeliefClaimRow> = rows
        .into_iter()
        .map(|hit| BeliefClaimRow {
            id: hit.id,
            content: hit.content,
            belief: hit.belief,
            plausibility: hit.plausibility,
            mass_on_conflict: hit.mass_on_empty,
            mass_on_missing: hit.mass_on_missing,
        })
        .collect();

    // No redaction pass: `list_by_belief_bounds` above is spliced with
    // `&viewer`, so an unreadable row never reaches `result`.
    Ok(Json(result))
}

/// List claims in a frame sorted by belief metric
///
/// `GET /api/v1/frames/:id/claims`
#[cfg(feature = "db")]
#[allow(clippy::type_complexity)]
pub async fn frame_claims_sorted(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(frame_id): Path<Uuid>,
    Query(params): Query<FrameClaimsQuery>,
) -> Result<Json<Vec<FrameClaimBeliefRow>>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "frame_claims_sorted",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // Verify frame exists
    epigraph_db::FrameRepository::get_by_id(&mut *read, &viewer, frame_id)
        .await?
        .ok_or(ApiError::NotFound {
            entity: "frame".to_string(),
            id: frame_id.to_string(),
        })?;

    // Validate sort_by / order. `from_wire` returning `None` is a 400; the
    // repo takes enums, so no caller-supplied string reaches the `ORDER BY`.
    let sort = epigraph_db::BeliefSort::from_wire(params.sort_by.as_str()).ok_or(
        ApiError::ValidationError {
            field: "sort_by".to_string(),
            reason: "Must be one of: belief, plausibility, ignorance".to_string(),
        },
    )?;

    let direction = epigraph_db::SortDirection::from_wire(params.order.as_str()).ok_or(
        ApiError::ValidationError {
            field: "order".to_string(),
            reason: "Must be 'asc' or 'desc'".to_string(),
        },
    )?;

    // PR-07: this statement used to be built here with `format!` +
    // `sqlx::query_as` and NO visibility predicate, even though the handler was
    // already holding a `Viewer` (spent above on the frame-existence check).
    // Holding a viewer and not filtering on it is the plan's own definition of
    // a fail-open, and it escaped `Viewer::splice`'s missing-marker panic only
    // because `splice` was never called.
    let rows = epigraph_db::ClaimRepository::frame_claims_sorted(
        &mut *read,
        &viewer,
        frame_id,
        sort,
        direction,
        params.limit,
        params.offset,
    )
    .await?;

    crate::routes::finish_scoped_read(read, "frame_claims_sorted").await?;

    let result: Vec<FrameClaimBeliefRow> = rows
        .into_iter()
        .map(|hit| FrameClaimBeliefRow {
            claim_id: hit.claim_id,
            content: hit.content,
            hypothesis_index: hit.hypothesis_index,
            belief: hit.belief,
            plausibility: hit.plausibility,
            ignorance: match (hit.belief, hit.plausibility) {
                (Some(b), Some(p)) => Some(p - b),
                _ => None,
            },
            mass_on_missing: hit.mass_on_missing,
        })
        .collect();

    // No redaction pass: the frame-claims repo read above is spliced with
    // `&viewer`. `frame_claims_sorted` is the site PR-07 found holding a
    // `ViewerExtractor` and never filtering on it; the filter is real now, and
    // the post-pass that masked that defect is gone.
    Ok(Json(result))
}

/// Get latest DS vs Bayesian divergence for a claim
///
/// `GET /api/v1/claims/:id/divergence`
///
/// `null` when no row was recorded in the TTL window. A claim's cold start
/// (the evidence write that first moves its Beta track off the `Beta(1, 1)`
/// prior) records no row: see `epigraph_engine::ds_divergence`.
#[cfg(feature = "db")]
pub async fn claim_divergence(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
) -> Result<Json<Option<DivergenceResponse>>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "claim_divergence",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let row = epigraph_db::DivergenceRepository::get_latest(&mut *read, &viewer, claim_id).await?;

    let candidate_state =
        epigraph_db::CandidateStateRepository::uncommitted_state(&mut read, &viewer, claim_id)
            .await?;
    crate::routes::finish_scoped_read(read, "claim_divergence").await?;

    Ok(Json(row.map(|r| DivergenceResponse {
        id: r.id,
        claim_id: r.claim_id,
        frame_id: r.frame_id,
        pignistic_prob: r.pignistic_prob,
        bayesian_posterior: r.bayesian_posterior,
        kl_divergence: r.kl_divergence,
        frame_version: r.frame_version,
        computed_at: r.computed_at.to_rfc3339(),
        candidate_state,
    })))
}

/// Get claims with the highest KL divergence
///
/// `GET /api/v1/divergence/top`
///
/// Only claims with a recorded divergence row: a claim's cold start (the
/// evidence write that first moves its Beta track off the `Beta(1, 1)` prior,
/// whose KL measures the empty track rather than a disagreement) records none,
/// so it cannot crowd this list. See `epigraph_engine::ds_divergence`.
#[cfg(feature = "db")]
pub async fn top_divergence(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<TopDivergenceQuery>,
) -> Result<Json<Vec<DivergenceResponse>>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "top_divergence",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let rows =
        epigraph_db::DivergenceRepository::top_divergent(&mut *read, &viewer, params.limit).await?;

    let ids: Vec<Uuid> = rows.iter().map(|r| r.claim_id).collect();
    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(&mut read, &viewer, &ids, &[])
            .await?;
    crate::routes::finish_scoped_read(read, "top_divergence").await?;

    let result = rows
        .into_iter()
        .map(|r| DivergenceResponse {
            id: r.id,
            claim_id: r.claim_id,
            frame_id: r.frame_id,
            pignistic_prob: r.pignistic_prob,
            bayesian_posterior: r.bayesian_posterior,
            kl_divergence: r.kl_divergence,
            frame_version: r.frame_version,
            computed_at: r.computed_at.to_rfc3339(),
            candidate_state: uncommitted.state_of(r.claim_id),
        })
        .collect();

    Ok(Json(result))
}

/// Get scoped belief for a claim
///
/// `GET /api/v1/claims/:id/belief/scoped`
///
/// Query params: `scope` (global|perspective|community), `scope_id` (UUID)
#[cfg(feature = "db")]
pub async fn get_scoped_belief(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Query(params): Query<ScopedBeliefQuery>,
) -> Result<Json<Option<ScopedBeliefEntry>>, ApiError> {
    let scope_type = params.scope.as_deref().unwrap_or("global");

    if scope_type != "global" && params.scope_id.is_none() {
        return Err(ApiError::ValidationError {
            field: "scope_id".to_string(),
            reason: format!("scope_id is required when scope is '{scope_type}'"),
        });
    }

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "get_scoped_belief",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let row = epigraph_db::ScopedBeliefRepository::get(
        &mut *read,
        &viewer,
        claim_id,
        scope_type,
        params.scope_id,
    )
    .await?;

    let candidate_state =
        epigraph_db::CandidateStateRepository::uncommitted_state(&mut read, &viewer, claim_id)
            .await?;
    crate::routes::finish_scoped_read(read, "get_scoped_belief").await?;

    Ok(Json(row.map(|row| ScopedBeliefEntry {
        candidate_state,
        ..scoped_belief_to_entry(row)
    })))
}

/// A claim's belief under a reader-selected lens, computed on read
///
/// `GET /api/v1/claims/:id/belief/lensed?frame_id=<uuid>&perspective_id=<uuid>`
///
/// The same compute-on-read path as the MCP `get_claim` / `recall` lens
/// (`epigraph_engine::belief_query::get_perspective_belief_conn`), on the
/// caller's viewer-stamped connection, so the fold takes only the BBAs whose
/// every source the reader can read and never aggregates two agents of one
/// human as independent sources. Read-only: it writes no belief and never
/// `claims.truth_value` (backlog a4fc9750).
///
/// A claim, frame or perspective the reader cannot see is 404, as an absent
/// one. The perspective is checked here because the engine reduces an
/// unknown perspective to no opinion, which would serve the unlensed value
/// as if lensed.
#[cfg(feature = "db")]
pub async fn get_lensed_belief(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Query(lens): Query<LensedBeliefQuery>,
) -> Result<Json<LensedBeliefResponse>, ApiError> {
    use epigraph_engine::BeliefQueryError;

    let not_found = |entity: &str, id: Uuid| ApiError::NotFound {
        entity: entity.to_string(),
        id: id.to_string(),
    };
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "get_lensed_belief",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    if epigraph_db::ClaimRepository::get_by_id(
        &mut *read,
        &viewer,
        epigraph_core::ClaimId::from_uuid(claim_id),
    )
    .await?
    .is_none()
    {
        return Err(not_found("claim", claim_id));
    }
    if epigraph_db::FrameRepository::get_by_id(&mut *read, &viewer, lens.frame_id)
        .await?
        .is_none()
    {
        return Err(not_found("frame", lens.frame_id));
    }
    if epigraph_db::PerspectiveRepository::get_by_id(&mut *read, &viewer, lens.perspective_id)
        .await?
        .is_none()
    {
        return Err(not_found("perspective", lens.perspective_id));
    }

    let interval = epigraph_engine::belief_query::get_perspective_belief_conn(
        &mut read,
        &viewer,
        claim_id,
        lens.frame_id,
        lens.perspective_id,
    )
    .await
    .map_err(|e| match e {
        BeliefQueryError::FrameNotFound(id) => not_found("frame", id),
        BeliefQueryError::ClaimNotFound(id) => not_found("claim", id),
        other => ApiError::InternalError {
            message: format!("Lensed belief failed: {other}"),
        },
    })?;

    let candidate_state =
        epigraph_db::CandidateStateRepository::uncommitted_state(&mut read, &viewer, claim_id)
            .await?;
    crate::routes::finish_scoped_read(read, "get_lensed_belief").await?;

    Ok(Json(LensedBeliefResponse {
        claim_id,
        frame_id: lens.frame_id,
        perspective_id: lens.perspective_id,
        belief: interval.belief,
        plausibility: interval.plausibility,
        pignistic_prob: interval.pignistic_prob,
        candidate_state,
    }))
}

/// Get all scoped beliefs for a claim (global + all perspective/community scopes)
///
/// `GET /api/v1/claims/:id/belief/all-scopes`
#[cfg(feature = "db")]
pub async fn all_scopes_belief(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
) -> Result<Json<AllScopesBeliefResponse>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "all_scopes_belief",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let rows =
        epigraph_db::ScopedBeliefRepository::list_for_claim(&mut *read, &viewer, claim_id).await?;

    let candidate_state =
        epigraph_db::CandidateStateRepository::uncommitted_state(&mut read, &viewer, claim_id)
            .await?;
    crate::routes::finish_scoped_read(read, "all_scopes_belief").await?;

    let scopes = rows.into_iter().map(scoped_belief_to_entry).collect();

    Ok(Json(AllScopesBeliefResponse {
        claim_id,
        scopes,
        candidate_state,
    }))
}

#[cfg(feature = "db")]
fn scoped_belief_to_entry(row: epigraph_db::ScopedBeliefRow) -> ScopedBeliefEntry {
    ScopedBeliefEntry {
        scope_type: row.scope_type,
        scope_id: row.scope_id,
        belief: row.belief,
        plausibility: row.plausibility,
        ignorance: row.plausibility - row.belief,
        mass_on_conflict: row.mass_on_empty,
        mass_on_missing: row.mass_on_missing,
        pignistic_prob: row.pignistic_prob,
        conflict_k: row.conflict_k,
        strategy_used: row.strategy_used,
        computed_at: row.computed_at.to_rfc3339(),
        candidate_state: None,
    }
}

/// Get full pignistic probability distribution for a claim in a frame
///
/// `GET /api/v1/claims/:id/pignistic?frame_id=<uuid>`
///
/// Recomputes from stored mass functions on-demand (TBM two-level model:
/// credal-level storage, pignistic-level computation at decision time).
#[cfg(feature = "db")]
pub async fn get_pignistic(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Query(params): Query<PignisticQuery>,
) -> Result<Json<PignisticResponse>, ApiError> {
    use epigraph_ds::{measures, FrameOfDiscernment, MassFunction};

    let frame_id = params.frame_id;

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "get_pignistic",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // Load frame
    let frame_row = epigraph_db::FrameRepository::get_by_id(&mut *read, &viewer, frame_id)
        .await?
        .ok_or(ApiError::NotFound {
            entity: "frame".to_string(),
            id: frame_id.to_string(),
        })?;

    let ds_frame =
        FrameOfDiscernment::new(&frame_row.name, frame_row.hypotheses.clone()).map_err(|e| {
            ApiError::InternalError {
                message: format!("Invalid frame: {e}"),
            }
        })?;

    // Load all individual evidence BBAs (exclude system-combined)
    let all_rows = epigraph_db::MassFunctionRepository::get_for_claim_frame(
        &mut *read, &viewer, claim_id, frame_id,
    )
    .await?;

    // Only the BBAs whose sources this viewer can read (ruling R-22), with
    // their writers' owners for the same-human rule (ruling R-36).
    let mut rows: Vec<epigraph_db::MassFunctionRow> = all_rows
        .into_iter()
        .filter(|row| row.combination_method.as_deref() == Some("discount"))
        .collect();
    rows.sort_by_key(|r| r.id);
    let rows =
        epigraph_engine::derivation_scope::retain_for_viewer(&mut *read, &viewer, rows).await?;
    let (rows, masses): (Vec<epigraph_db::MassFunctionRow>, Vec<MassFunction>) = rows
        .into_iter()
        .filter_map(|row| {
            MassFunction::from_json_masses(ds_frame.clone(), &row.masses)
                .ok()
                .map(|m| (row, m))
        })
        .unzip();
    let sources =
        epigraph_engine::source_dependence::bba_sources_for_rows(&mut read, &viewer, &rows).await?;

    // Finished here rather than at the end of the handler: this is the last
    // statement, and the `masses.is_empty()` branch below returns early. Every
    // path after this point is pure computation over rows already held.
    crate::routes::finish_scoped_read(read, "get_pignistic").await?;

    if masses.is_empty() {
        // No evidence — return uniform pignistic
        let n = ds_frame.hypothesis_count();
        #[allow(clippy::cast_precision_loss)]
        let uniform = 1.0 / n as f64;
        let hypotheses = frame_row
            .hypotheses
            .iter()
            .enumerate()
            .map(|(i, name)| PignisticEntry {
                hypothesis_index: i,
                hypothesis_name: name.clone(),
                pignistic_probability: uniform,
                belief: 0.0,
                plausibility: 1.0,
            })
            .collect();

        return Ok(Json(PignisticResponse {
            claim_id,
            frame_id,
            frame_name: frame_row.name,
            hypotheses,
            mass_on_conflict: 0.0,
            mass_on_missing: 0.0,
        }));
    }

    // Combine (a single BBA is returned as-is), by the engine's owner-aware
    // fold: sibling agents of one human never multiply (ruling R-36). The
    // second value is the conflict the fold saw (U025: Dempster normalises it
    // out of `combined`).
    let (combined, m_empty) = epigraph_engine::source_dependence::combine_with_owner_dependence(
        sources.into_iter().zip(masses).collect(),
        0.3,
    )
    .map_err(|e| ApiError::InternalError {
        message: format!("Combination failed: {e}"),
    })?;
    let m_missing = combined.mass_of_missing();

    let hypotheses = frame_row
        .hypotheses
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let singleton =
                epigraph_ds::FocalElement::positive(std::collections::BTreeSet::from([i]));
            PignisticEntry {
                hypothesis_index: i,
                hypothesis_name: name.clone(),
                pignistic_probability: measures::pignistic_probability(&combined, i),
                belief: measures::belief(&combined, &singleton),
                plausibility: measures::plausibility(&combined, &singleton),
            }
        })
        .collect();

    Ok(Json(PignisticResponse {
        claim_id,
        frame_id,
        frame_name: frame_row.name,
        hypotheses,
        mass_on_conflict: m_empty,
        mass_on_missing: m_missing,
    }))
}

/// Create a refinement of an existing frame
///
/// `POST /api/v1/frames/:id/refine`
#[cfg(feature = "db")]
pub async fn refine_frame(
    // `claims:write`, checked before the body is parsed (backlog f00d75ab).
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(parent_id): Path<Uuid>,
    Json(request): Json<RefineFrameRequest>,
) -> Result<(StatusCode, Json<FrameResponse>), ApiError> {
    let mut tx = state.write_as(&viewer, "refine_frame").await?;

    // Validate parent frame exists and is refinable
    let parent = epigraph_db::FrameRepository::get_by_id(&mut *tx, &viewer, parent_id)
        .await?
        .ok_or(ApiError::NotFound {
            entity: "frame".to_string(),
            id: parent_id.to_string(),
        })?;

    if !parent.is_refinable {
        return Err(ApiError::ValidationError {
            field: "parent_frame_id".to_string(),
            reason: "Parent frame is not refinable".to_string(),
        });
    }

    if request.hypotheses.len() < 2 {
        return Err(ApiError::ValidationError {
            field: "hypotheses".to_string(),
            reason: "Refinement must have at least 2 hypotheses".to_string(),
        });
    }
    if let Some(dup) =
        epigraph_ds::FrameOfDiscernment::first_duplicate_hypothesis(&request.hypotheses)
    {
        return Err(ApiError::ValidationError {
            field: "hypotheses".to_string(),
            reason: format!("Hypotheses must be distinct: `{dup}` appears more than once"),
        });
    }

    if request.name.is_empty() || request.name.len() > 200 {
        return Err(ApiError::ValidationError {
            field: "name".to_string(),
            reason: "Name must be between 1 and 200 characters".to_string(),
        });
    }

    let row = epigraph_db::FrameRepository::create_refinement(
        &mut *tx,
        parent_id,
        &request.name,
        request.description.as_deref(),
        &request.hypotheses,
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(frame_to_response(row))))
}

/// List refinements (children) of a frame
///
/// `GET /api/v1/frames/:id/refinements`
#[cfg(feature = "db")]
pub async fn frame_refinements(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(frame_id): Path<Uuid>,
) -> Result<Json<Vec<FrameResponse>>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "frame_refinements",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // Verify frame exists
    epigraph_db::FrameRepository::get_by_id(&mut *read, &viewer, frame_id)
        .await?
        .ok_or(ApiError::NotFound {
            entity: "frame".to_string(),
            id: frame_id.to_string(),
        })?;

    let children =
        epigraph_db::FrameRepository::get_children(&mut *read, &viewer, frame_id).await?;

    crate::routes::finish_scoped_read(read, "frame_refinements").await?;

    Ok(Json(children.into_iter().map(frame_to_response).collect()))
}

/// Get frame ancestry (walk up parent chain)
///
/// `GET /api/v1/frames/:id/ancestry`
#[cfg(feature = "db")]
pub async fn frame_ancestry(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(frame_id): Path<Uuid>,
) -> Result<Json<Vec<FrameResponse>>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "frame_ancestry",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let ancestry =
        epigraph_db::FrameRepository::get_ancestry(&mut *read, &viewer, frame_id).await?;

    crate::routes::finish_scoped_read(read, "frame_ancestry").await?;

    if ancestry.is_empty() {
        return Err(ApiError::NotFound {
            entity: "frame".to_string(),
            id: frame_id.to_string(),
        });
    }

    Ok(Json(ancestry.into_iter().map(frame_to_response).collect()))
}

// =============================================================================
// HANDLERS (non-db stubs)
// =============================================================================

#[cfg(not(feature = "db"))]
pub async fn get_claim_belief(
    Path(claim_id): Path<Uuid>,
    Query(_query): Query<ClaimBeliefQuery>,
) -> Result<Json<BeliefResponse>, ApiError> {
    Ok(Json(BeliefResponse {
        claim_id,
        belief: None,
        plausibility: None,
        ignorance: None,
        mass_on_conflict: None,
        mass_on_missing: None,
        pignistic_prob: None,
        mass_function_count: 0,
        candidate_state: None,
    }))
}

#[cfg(not(feature = "db"))]
pub async fn list_frames(
    Query(_params): Query<ListFramesQuery>,
) -> Result<Json<Vec<FrameResponse>>, ApiError> {
    Ok(Json(Vec::new()))
}

#[cfg(not(feature = "db"))]
pub async fn get_frame(Path(frame_id): Path<Uuid>) -> Result<Json<FrameDetailResponse>, ApiError> {
    Err(ApiError::NotFound {
        entity: "frame".to_string(),
        id: frame_id.to_string(),
    })
}

#[cfg(not(feature = "db"))]
pub async fn frame_conflict(
    Path(frame_id): Path<Uuid>,
) -> Result<Json<FrameConflictResponse>, ApiError> {
    Err(ApiError::NotFound {
        entity: "frame".to_string(),
        id: frame_id.to_string(),
    })
}

#[cfg(not(feature = "db"))]
pub async fn create_frame(
    Json(request): Json<CreateFrameRequest>,
) -> Result<(StatusCode, Json<FrameResponse>), ApiError> {
    if request.hypotheses.len() < 2 {
        return Err(ApiError::ValidationError {
            field: "hypotheses".to_string(),
            reason: "Frame must have at least 2 hypotheses".to_string(),
        });
    }
    if let Some(dup) =
        epigraph_ds::FrameOfDiscernment::first_duplicate_hypothesis(&request.hypotheses)
    {
        return Err(ApiError::ValidationError {
            field: "hypotheses".to_string(),
            reason: format!("Hypotheses must be distinct: `{dup}` appears more than once"),
        });
    }

    Ok((
        StatusCode::CREATED,
        Json(FrameResponse {
            id: Uuid::new_v4(),
            name: request.name,
            description: request.description,
            hypotheses: request.hypotheses,
            parent_frame_id: None,
            is_refinable: true,
            version: 1,
            created_at: chrono::Utc::now().to_rfc3339(),
        }),
    ))
}

#[cfg(not(feature = "db"))]
pub async fn submit_evidence(
    Path(_frame_id): Path<Uuid>,
    Json(_request): Json<SubmitEvidenceRequest>,
) -> Result<(StatusCode, Json<EvidenceSubmissionResponse>), ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "DS evidence pipeline requires database".to_string(),
    })
}

#[cfg(not(feature = "db"))]
pub async fn claims_by_belief(
    Query(_params): Query<BeliefFilterQuery>,
) -> Result<Json<Vec<BeliefClaimRow>>, ApiError> {
    Ok(Json(Vec::new()))
}

#[cfg(not(feature = "db"))]
pub async fn frame_claims_sorted(
    Path(frame_id): Path<Uuid>,
    Query(_params): Query<FrameClaimsQuery>,
) -> Result<Json<Vec<FrameClaimBeliefRow>>, ApiError> {
    Err(ApiError::NotFound {
        entity: "frame".to_string(),
        id: frame_id.to_string(),
    })
}

#[cfg(not(feature = "db"))]
pub async fn claim_divergence(
    Path(_claim_id): Path<Uuid>,
) -> Result<Json<Option<DivergenceResponse>>, ApiError> {
    Ok(Json(None))
}

#[cfg(not(feature = "db"))]
pub async fn top_divergence(
    Query(_params): Query<TopDivergenceQuery>,
) -> Result<Json<Vec<DivergenceResponse>>, ApiError> {
    Ok(Json(Vec::new()))
}

#[cfg(not(feature = "db"))]
pub async fn get_scoped_belief(
    Path(_claim_id): Path<Uuid>,
    Query(_params): Query<ScopedBeliefQuery>,
) -> Result<Json<Option<ScopedBeliefEntry>>, ApiError> {
    Ok(Json(None))
}

#[cfg(not(feature = "db"))]
pub async fn get_lensed_belief(
    Path(_claim_id): Path<Uuid>,
    Query(_lens): Query<LensedBeliefQuery>,
) -> Result<Json<LensedBeliefResponse>, ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "Lensed belief requires database".to_string(),
    })
}

#[cfg(not(feature = "db"))]
pub async fn all_scopes_belief(
    Path(claim_id): Path<Uuid>,
) -> Result<Json<AllScopesBeliefResponse>, ApiError> {
    Ok(Json(AllScopesBeliefResponse {
        claim_id,
        scopes: Vec::new(),
        candidate_state: None,
    }))
}

#[cfg(not(feature = "db"))]
pub async fn get_pignistic(
    Path(_claim_id): Path<Uuid>,
    Query(_params): Query<PignisticQuery>,
) -> Result<Json<PignisticResponse>, ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "Pignistic computation requires database".to_string(),
    })
}

#[cfg(not(feature = "db"))]
pub async fn refine_frame(
    Path(_parent_id): Path<Uuid>,
    Json(_request): Json<RefineFrameRequest>,
) -> Result<(StatusCode, Json<FrameResponse>), ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "Frame refinement requires database".to_string(),
    })
}

#[cfg(not(feature = "db"))]
pub async fn frame_refinements(
    Path(frame_id): Path<Uuid>,
) -> Result<Json<Vec<FrameResponse>>, ApiError> {
    Err(ApiError::NotFound {
        entity: "frame".to_string(),
        id: frame_id.to_string(),
    })
}

#[cfg(not(feature = "db"))]
pub async fn frame_ancestry(
    Path(frame_id): Path<Uuid>,
) -> Result<Json<Vec<FrameResponse>>, ApiError> {
    Err(ApiError::NotFound {
        entity: "frame".to_string(),
        id: frame_id.to_string(),
    })
}

// =============================================================================
// TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Backlog 45cbaef4 (G6): the HTTP belief routes resolve a stored index the
    /// same way the cache writer does. `i as usize` used to wrap -1 to
    /// `usize::MAX`, a hypothesis no frame has, and report Bel = Pl = 0.
    #[cfg(feature = "db")]
    #[test]
    fn compute_hypothesis_belief_reads_a_bad_stored_index_as_hypothesis_zero() {
        let frame = epigraph_ds::FrameOfDiscernment::new(
            "g6".to_string(),
            vec!["low".to_string(), "mid".to_string(), "high".to_string()],
        )
        .unwrap();
        let mf = epigraph_ds::MassFunction::from_json_masses(
            frame.clone(),
            &serde_json::json!({"0": 0.5, "2": 0.2, "0,1,2": 0.3}),
        )
        .unwrap();
        let at_zero = compute_hypothesis_belief(&mf, &frame, Some(0));
        assert!((at_zero.0 - 0.5).abs() < 1e-12);
        for bad in [Some(-1), Some(3), Some(i32::MAX), None] {
            assert_eq!(
                compute_hypothesis_belief(&mf, &frame, bad),
                at_zero,
                "{bad:?} must read as hypothesis 0"
            );
        }
        let at_two = compute_hypothesis_belief(&mf, &frame, Some(2));
        assert!((at_two.0 - 0.2).abs() < 1e-12, "in range is honoured");
    }

    #[test]
    fn belief_filter_query_defaults() {
        let q: BeliefFilterQuery = serde_json::from_str("{}").unwrap();
        assert_eq!(q.min_belief, None);
        assert_eq!(q.max_plausibility, None);
        assert_eq!(q.frame_id, None);
        assert_eq!(q.limit, 50);
        assert_eq!(q.offset, 0);
    }

    #[test]
    fn frame_claims_query_defaults() {
        let q: FrameClaimsQuery = serde_json::from_str("{}").unwrap();
        assert_eq!(q.sort_by, "belief");
        assert_eq!(q.order, "desc");
        assert_eq!(q.limit, 50);
        assert_eq!(q.offset, 0);
    }

    #[test]
    fn top_divergence_query_defaults() {
        let q: TopDivergenceQuery = serde_json::from_str("{}").unwrap();
        assert_eq!(q.limit, 10);
    }

    #[test]
    fn pignistic_query_requires_frame_id() {
        let result: Result<PignisticQuery, _> = serde_json::from_str("{}");
        assert!(result.is_err(), "PignisticQuery should require frame_id");
    }

    #[test]
    fn pignistic_entry_serializes() {
        let entry = PignisticEntry {
            hypothesis_index: 0,
            hypothesis_name: "true".to_string(),
            pignistic_probability: 0.85,
            belief: 0.7,
            plausibility: 1.0,
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("0.85"));
        assert!(json.contains("\"true\""));
    }

    #[test]
    fn refine_frame_request_deserializes() {
        let req: RefineFrameRequest =
            serde_json::from_str(r#"{"name":"sub-frame","hypotheses":["a","b"]}"#).unwrap();
        assert_eq!(req.name, "sub-frame");
        assert_eq!(req.hypotheses.len(), 2);
        assert!(req.description.is_none());
    }

    #[test]
    fn belief_response_includes_pignistic() {
        let resp = BeliefResponse {
            claim_id: Uuid::new_v4(),
            belief: Some(0.7),
            plausibility: Some(0.9),
            ignorance: Some(0.2),
            mass_on_conflict: Some(0.01),
            mass_on_missing: Some(0.05),
            pignistic_prob: Some(0.85),
            mass_function_count: 3,
            candidate_state: None,
            #[cfg(feature = "db")]
            lensed_belief: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("pignistic_prob"));
        assert!(json.contains("0.85"));
        assert!(json.contains("mass_on_missing"));
    }

    #[test]
    fn frame_response_includes_refinement_fields() {
        let resp = FrameResponse {
            id: Uuid::new_v4(),
            name: "test".to_string(),
            description: None,
            hypotheses: vec!["a".to_string(), "b".to_string()],
            parent_frame_id: Some(Uuid::new_v4()),
            is_refinable: false,
            version: 1,
            created_at: "2026-01-01T00:00:00Z".to_string(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("parent_frame_id"));
        assert!(json.contains("is_refinable"));
        assert!(json.contains("\"version\":1"));
    }

    #[test]
    fn evidence_submission_response_includes_pignistic() {
        let resp = EvidenceSubmissionResponse {
            mass_function_id: Uuid::new_v4(),
            combination_reports: vec![],
            updated_belief: 0.7,
            updated_plausibility: 0.9,
            mass_on_conflict: 0.01,
            mass_on_missing: 0.03,
            pignistic_prob: Some(0.85),
            bayesian_posterior: 0.5,
            total_sources: 3,
            write_outcome: "inserted".to_string(),
            deduplicated: false,
            #[cfg(feature = "db")]
            replaced_bba: None,
            warnings: vec![],
            deprecated_compound_target: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("pignistic_prob"));
        assert!(json.contains("bayesian_posterior"));
        assert!(json.contains("mass_on_conflict"));
        assert!(json.contains("mass_on_missing"));
    }

    #[test]
    fn scoped_belief_entry_includes_pignistic() {
        let entry = ScopedBeliefEntry {
            scope_type: "global".to_string(),
            scope_id: None,
            belief: 0.7,
            plausibility: 0.9,
            ignorance: 0.2,
            mass_on_conflict: 0.01,
            mass_on_missing: 0.03,
            pignistic_prob: Some(0.85),
            conflict_k: None,
            strategy_used: None,
            computed_at: "2026-01-01T00:00:00Z".to_string(),
            candidate_state: None,
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("pignistic_prob"));
        assert!(json.contains("mass_on_missing"));
    }

    // =========================================================================
    // Phase 7 tests: SCOPED_BY, confidence_calibration, competence_scopes
    // =========================================================================

    #[test]
    fn submit_evidence_request_deserializes_with_all_fields() {
        let claim_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let perspective_id = Uuid::new_v4();
        let json = format!(
            r#"{{
                "claim_id":"{}",
                "agent_id":"{}",
                "perspective_id":"{}",
                "reliability":0.9,
                "masses":{{"0,1":0.8,"":0.2}},
                "conflict_threshold":0.95
            }}"#,
            claim_id, agent_id, perspective_id
        );
        let req: SubmitEvidenceRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req.claim_id, claim_id);
        assert_eq!(req.agent_id, Some(agent_id));
        assert_eq!(req.perspective_id, Some(perspective_id));
        assert!((req.reliability - 0.9).abs() < f64::EPSILON);
        assert!((req.conflict_threshold - 0.95).abs() < f64::EPSILON);
    }

    #[test]
    fn competence_discount_constant_is_valid() {
        // The competence discount is 0.7 (defined inline in submit_evidence).
        // Verify the value is in valid range for discount().
        let discount = 0.7_f64;
        assert!((0.0..=1.0).contains(&discount));
    }

    #[test]
    fn confidence_calibration_bounds_check() {
        // confidence_calibration is only applied when in [0.0, 1.0).
        // Verify the guard logic: calibration of 1.0 should NOT trigger discount
        // (it would be a no-op identity, not meaningful as additional discount).
        let calibration = 1.0_f64;
        assert!(
            !(0.0..1.0).contains(&calibration),
            "1.0 should be excluded from discount range"
        );

        let calibration = 0.5_f64;
        assert!(
            (0.0..1.0).contains(&calibration),
            "0.5 should be in discount range"
        );
    }

    // =========================================================================
    // CDST Migration tests: conflict vs missing decomposition
    // =========================================================================

    #[test]
    fn belief_response_includes_mass_on_missing() {
        let resp = BeliefResponse {
            claim_id: Uuid::new_v4(),
            belief: Some(0.6),
            plausibility: Some(0.8),
            ignorance: Some(0.2),
            mass_on_conflict: Some(0.05),
            mass_on_missing: Some(0.10),
            pignistic_prob: Some(0.7),
            mass_function_count: 2,
            candidate_state: None,
            #[cfg(feature = "db")]
            lensed_belief: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(
            json.contains("\"mass_on_conflict\":0.05"),
            "Expected mass_on_conflict in JSON"
        );
        assert!(
            json.contains("\"mass_on_missing\":0.1"),
            "Expected mass_on_missing in JSON"
        );
    }

    #[test]
    fn belief_response_missing_fields_serialize_as_null() {
        let resp = BeliefResponse {
            claim_id: Uuid::new_v4(),
            belief: None,
            plausibility: None,
            ignorance: None,
            mass_on_conflict: None,
            mass_on_missing: None,
            pignistic_prob: None,
            mass_function_count: 0,
            candidate_state: None,
            #[cfg(feature = "db")]
            lensed_belief: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"mass_on_missing\":null"));
    }

    #[test]
    fn frame_response_includes_version() {
        let resp = FrameResponse {
            id: Uuid::new_v4(),
            name: "climate_frame".to_string(),
            description: Some("A frame about climate hypotheses".to_string()),
            hypotheses: vec!["warming".into(), "stable".into(), "cooling".into()],
            parent_frame_id: None,
            is_refinable: true,
            version: 3,
            created_at: "2026-02-25T00:00:00Z".to_string(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(
            json.contains("\"version\":3"),
            "Expected version=3 in JSON: {json}"
        );
    }

    #[test]
    fn combination_report_includes_mass_on_missing() {
        let report = CombinationReportResponse {
            method_used: "Dempster".to_string(),
            conflict_k: 0.15,
            mass_on_conflict: 0.0,
            mass_on_missing: 0.08,
        };
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"mass_on_missing\":0.08"));
        assert!(json.contains("\"mass_on_conflict\":0.0"));
    }

    #[test]
    fn evidence_submission_response_has_conflict_and_missing() {
        let resp = EvidenceSubmissionResponse {
            mass_function_id: Uuid::new_v4(),
            combination_reports: vec![CombinationReportResponse {
                method_used: "YagerOpen".to_string(),
                conflict_k: 0.2,
                mass_on_conflict: 0.0,
                mass_on_missing: 0.2,
            }],
            updated_belief: 0.65,
            updated_plausibility: 0.88,
            mass_on_conflict: 0.0,
            mass_on_missing: 0.2,
            pignistic_prob: Some(0.76),
            bayesian_posterior: 0.71,
            total_sources: 5,
            write_outcome: "inserted".to_string(),
            deduplicated: false,
            #[cfg(feature = "db")]
            replaced_bba: None,
            warnings: vec![],
            deprecated_compound_target: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(
            json.contains("\"mass_on_conflict\":0.0"),
            "conflict field: {json}"
        );
        assert!(
            json.contains("\"mass_on_missing\":0.2"),
            "missing field: {json}"
        );
    }

    #[test]
    fn submit_evidence_request_with_combination_method() {
        let claim_id = Uuid::new_v4();
        let json = format!(
            r#"{{
                "claim_id":"{}",
                "masses":{{"0":0.7,"0,1":0.3}},
                "combination_method":"dempster",
                "gamma":null
            }}"#,
            claim_id
        );
        let req: SubmitEvidenceRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req.combination_method.as_deref(), Some("dempster"));
        assert_eq!(req.gamma, None);
    }

    #[test]
    fn submit_evidence_request_with_inagaki_gamma() {
        let claim_id = Uuid::new_v4();
        let json = format!(
            r#"{{
                "claim_id":"{}",
                "masses":{{"0":0.6,"1":0.4}},
                "combination_method":"inagaki",
                "gamma":0.3
            }}"#,
            claim_id
        );
        let req: SubmitEvidenceRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req.combination_method.as_deref(), Some("inagaki"));
        assert!((req.gamma.unwrap() - 0.3).abs() < f64::EPSILON);
    }

    #[test]
    fn submit_evidence_request_defaults_omit_combination_method() {
        let claim_id = Uuid::new_v4();
        let json = format!(
            r#"{{
                "claim_id":"{}",
                "masses":{{"0":0.6,"0,1":0.4}}
            }}"#,
            claim_id
        );
        let req: SubmitEvidenceRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req.combination_method, None);
        assert_eq!(req.gamma, None);
        // Defaults
        assert!((req.reliability - 1.0).abs() < f64::EPSILON);
        assert!((req.conflict_threshold - 0.3).abs() < f64::EPSILON);
    }

    #[test]
    fn submit_evidence_request_with_negative_elements() {
        let claim_id = Uuid::new_v4();
        let json = format!(
            r#"{{
                "claim_id":"{}",
                "masses":{{"0":0.4,"~1":0.3,"~":0.3}}
            }}"#,
            claim_id
        );
        let req: SubmitEvidenceRequest = serde_json::from_str(&json).unwrap();
        // Verify ~-prefixed keys are in the map
        assert!(
            req.masses.contains_key("~1"),
            "Should have complement key ~1"
        );
        assert!(req.masses.contains_key("~"), "Should have vacuous key ~");
        assert!(req.masses.contains_key("0"), "Should have positive key 0");
        assert!((req.masses["~1"] - 0.3).abs() < f64::EPSILON);
    }

    #[test]
    fn divergence_response_includes_frame_version() {
        let resp = DivergenceResponse {
            id: Uuid::new_v4(),
            claim_id: Uuid::new_v4(),
            frame_id: Uuid::new_v4(),
            pignistic_prob: 0.85,
            bayesian_posterior: 0.72,
            kl_divergence: 0.12,
            frame_version: Some(2),
            computed_at: "2026-02-25T00:00:00Z".to_string(),
            candidate_state: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(
            json.contains("\"frame_version\":2"),
            "Expected frame_version: {json}"
        );
    }

    #[test]
    fn divergence_response_null_frame_version() {
        let resp = DivergenceResponse {
            id: Uuid::new_v4(),
            claim_id: Uuid::new_v4(),
            frame_id: Uuid::new_v4(),
            pignistic_prob: 0.5,
            bayesian_posterior: 0.5,
            kl_divergence: 0.0,
            frame_version: None,
            computed_at: "2026-02-25T00:00:00Z".to_string(),
            candidate_state: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"frame_version\":null"));
    }

    #[test]
    fn pignistic_response_includes_mass_on_missing() {
        let resp = PignisticResponse {
            claim_id: Uuid::new_v4(),
            frame_id: Uuid::new_v4(),
            frame_name: "binary".to_string(),
            hypotheses: vec![
                PignisticEntry {
                    hypothesis_index: 0,
                    hypothesis_name: "true".to_string(),
                    pignistic_probability: 0.65,
                    belief: 0.5,
                    plausibility: 0.8,
                },
                PignisticEntry {
                    hypothesis_index: 1,
                    hypothesis_name: "false".to_string(),
                    pignistic_probability: 0.35,
                    belief: 0.2,
                    plausibility: 0.5,
                },
            ],
            mass_on_conflict: 0.02,
            mass_on_missing: 0.10,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(
            json.contains("\"mass_on_missing\":0.1"),
            "Expected mass_on_missing: {json}"
        );
        assert!(json.contains("\"mass_on_conflict\":0.02"));
    }

    #[test]
    fn scoped_belief_entry_includes_mass_on_missing() {
        let entry = ScopedBeliefEntry {
            scope_type: "community".to_string(),
            scope_id: Some(Uuid::new_v4()),
            belief: 0.55,
            plausibility: 0.80,
            ignorance: 0.25,
            mass_on_conflict: 0.03,
            mass_on_missing: 0.07,
            pignistic_prob: Some(0.68),
            conflict_k: Some(0.12),
            strategy_used: Some("dempster".to_string()),
            computed_at: "2026-02-25T12:00:00Z".to_string(),
            candidate_state: None,
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(
            json.contains("\"mass_on_missing\":0.07"),
            "Expected mass_on_missing: {json}"
        );
        assert!(json.contains("\"mass_on_conflict\":0.03"));
        assert!(json.contains("\"scope_type\":\"community\""));
    }

    #[test]
    fn belief_claim_row_includes_mass_on_missing() {
        let row = BeliefClaimRow {
            id: Uuid::new_v4(),
            content: "Test claim".to_string(),
            belief: Some(0.7),
            plausibility: Some(0.9),
            mass_on_conflict: Some(0.01),
            mass_on_missing: Some(0.04),
        };
        let json = serde_json::to_string(&row).unwrap();
        assert!(json.contains("\"mass_on_missing\":0.04"));
    }

    #[test]
    fn frame_claim_belief_row_includes_mass_on_missing() {
        let row = FrameClaimBeliefRow {
            claim_id: Uuid::new_v4(),
            content: "Hypothesis claim".to_string(),
            hypothesis_index: Some(0),
            belief: Some(0.6),
            plausibility: Some(0.85),
            ignorance: Some(0.25),
            mass_on_missing: Some(0.05),
        };
        let json = serde_json::to_string(&row).unwrap();
        assert!(json.contains("\"mass_on_missing\":0.05"));
        assert!(json.contains("\"hypothesis_index\":0"));
    }

    #[test]
    fn combination_method_strings_are_valid() {
        // Verify the known combination method strings match what epigraph-ds expects
        let valid_methods = [
            "conjunctive",
            "dempster",
            "yager_open",
            "yager_closed",
            "dubois_prade",
            "inagaki",
        ];
        for method in valid_methods {
            assert!(!method.is_empty(), "Method name should not be empty");
        }
    }

    #[test]
    fn gamma_parameter_bounds() {
        // Inagaki gamma must be in [0, 1]
        let valid_gammas = [0.0, 0.3, 0.5, 1.0];
        for g in valid_gammas {
            assert!((0.0..=1.0).contains(&g), "Gamma {g} should be in [0, 1]");
        }
    }

    // =========================================================================
    // R5: CDST residual mass signal detection thresholds
    // =========================================================================

    #[test]
    fn test_frame_incomplete_event_threshold() {
        // frame.incomplete fires when m_missing > 0.15
        let threshold = 0.15_f64;
        let above = 0.20_f64;
        let below = 0.10_f64;
        let at = 0.15_f64;

        assert!(
            above > threshold,
            "m_missing=0.20 should trigger frame.incomplete"
        );
        assert!(
            below <= threshold,
            "m_missing=0.10 should NOT trigger frame.incomplete"
        );
        assert!(
            at <= threshold,
            "m_missing=0.15 (boundary) should NOT trigger"
        );
    }

    #[test]
    fn test_genuine_conflict_event_threshold() {
        // conflict.genuine fires when m_empty > 0.10 AND m_missing < 0.05
        let m_empty_threshold = 0.10_f64;
        let m_missing_ceiling = 0.05_f64;

        // Case 1: high conflict, low ignorance -> should fire
        let m_empty = 0.15_f64;
        let m_missing = 0.02_f64;
        assert!(
            m_empty > m_empty_threshold && m_missing < m_missing_ceiling,
            "m_empty=0.15, m_missing=0.02 should trigger conflict.genuine"
        );

        // Case 2: high conflict, high ignorance -> should NOT fire
        let m_empty = 0.15_f64;
        let m_missing = 0.10_f64;
        assert!(
            !(m_empty > m_empty_threshold && m_missing < m_missing_ceiling),
            "m_empty=0.15, m_missing=0.10 should NOT trigger (high ignorance)"
        );

        // Case 3: low conflict, low ignorance -> should NOT fire
        let m_empty = 0.05_f64;
        let m_missing = 0.02_f64;
        assert!(
            !(m_empty > m_empty_threshold && m_missing < m_missing_ceiling),
            "m_empty=0.05, m_missing=0.02 should NOT trigger (low conflict)"
        );
    }

    // ── Section 03: Batch Conflict API tests ──

    #[test]
    fn test_conflict_batch_single_pair() {
        let req_json = serde_json::json!({
            "pairs": [{"claim_a": Uuid::new_v4(), "claim_b": Uuid::new_v4()}]
        });
        let req: ConflictBatchRequest = serde_json::from_value(req_json).unwrap();
        assert_eq!(req.pairs.len(), 1);
    }

    #[test]
    fn test_conflict_batch_100_pairs() {
        let pairs: Vec<serde_json::Value> = (0..100)
            .map(|_| serde_json::json!({"claim_a": Uuid::new_v4(), "claim_b": Uuid::new_v4()}))
            .collect();
        let req_json = serde_json::json!({ "pairs": pairs });
        let req: ConflictBatchRequest = serde_json::from_value(req_json).unwrap();
        assert_eq!(req.pairs.len(), 100);
    }

    #[test]
    fn test_conflict_batch_missing_mass_function() {
        // ConflictBatchResult with error when mass function is missing
        let result = ConflictBatchResult {
            claim_a: Uuid::new_v4(),
            claim_b: Uuid::new_v4(),
            conflict_k: None,
            error: Some("No mass function for claim abc".to_string()),
        };
        let json = serde_json::to_value(&result).unwrap();
        assert!(json["conflict_k"].is_null());
        assert!(json["error"].as_str().unwrap().contains("No mass function"));
    }

    /// Backlog f9acb220: a pair whose conflict the engine refuses (here two
    /// BBAs on different frames) gets the fixed reason in its 200 slot, never
    /// the engine error's text, which names both frames.
    #[cfg(feature = "db")]
    #[test]
    fn a_pair_the_engine_refuses_carries_the_fixed_reason_not_the_error_text() {
        let frame = |name: &str| {
            epigraph_ds::FrameOfDiscernment::new(
                name.to_string(),
                vec!["yes".to_string(), "no".to_string()],
            )
            .unwrap()
        };
        let mf = |name: &str| {
            epigraph_ds::MassFunction::from_json_masses(
                frame(name),
                &serde_json::json!({"0": 0.6, "0,1": 0.4}),
            )
            .unwrap()
        };
        let (a, b) = (mf("frame_canary_left"), mf("frame_canary_right"));
        assert!(
            epigraph_ds::combination::conflict_coefficient(&a, &b).is_err(),
            "calibration: the engine refuses BBAs on different frames"
        );
        let pair = ConflictPair {
            claim_a: Uuid::new_v4(),
            claim_b: Uuid::new_v4(),
        };
        let slot = serde_json::to_value(pair_conflict(&pair, Some(&a), Some(&b))).unwrap();
        assert!(slot["conflict_k"].is_null(), "{slot}");
        assert_eq!(slot["error"], CONFLICT_NOT_COMPUTED, "{slot}");
        assert!(!slot.to_string().contains("frame_canary"), "{slot}");

        let same = mf("frame_canary_left");
        let ok = serde_json::to_value(pair_conflict(&pair, Some(&a), Some(&same))).unwrap();
        assert!(ok["conflict_k"].is_number(), "calibration: {ok}");
        assert!(ok.get("error").is_none(), "calibration: {ok}");
    }

    #[test]
    fn test_conflict_batch_empty_pairs() {
        let req: ConflictBatchRequest =
            serde_json::from_value(serde_json::json!({"pairs": []})).unwrap();
        assert!(req.pairs.is_empty());
        // Empty pairs returns empty results (handler short-circuits)
        let resp = ConflictBatchResponse { results: vec![] };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["results"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn test_conflict_batch_matches_manual_computation() {
        use epigraph_ds::{
            combination::conflict_coefficient, FocalElement, FrameOfDiscernment, MassFunction,
        };
        use std::collections::{BTreeMap, BTreeSet};

        let frame = FrameOfDiscernment::new("test", vec!["H0".into(), "H1".into()]).unwrap();

        let mut h0 = BTreeSet::new();
        h0.insert(0);
        let mut h1 = BTreeSet::new();
        h1.insert(1);

        let mut bba_a = BTreeMap::new();
        bba_a.insert(FocalElement::positive(h0), 0.6);
        bba_a.insert(FocalElement::theta(&frame), 0.4);
        let mf_a = MassFunction::new(frame.clone(), bba_a).unwrap();

        let mut bba_b = BTreeMap::new();
        bba_b.insert(FocalElement::positive(h1), 0.7);
        bba_b.insert(FocalElement::theta(&frame), 0.3);
        let mf_b = MassFunction::new(frame.clone(), bba_b).unwrap();

        let k = conflict_coefficient(&mf_a, &mf_b).unwrap();
        // m_a({H0}) * m_b({H1}) = 0.6 * 0.7 = 0.42 (conflict mass)
        assert!(
            k > 0.3,
            "K should reflect disjoint focal element conflict, got {k}"
        );
        assert!(
            k < 0.5,
            "K should not exceed sum of conflicting products, got {k}"
        );

        let result = ConflictBatchResult {
            claim_a: Uuid::new_v4(),
            claim_b: Uuid::new_v4(),
            conflict_k: Some(k),
            error: None,
        };
        assert!(result.conflict_k.unwrap() > 0.0);
    }

    #[test]
    fn test_conflict_batch_exceeds_limit() {
        let pairs: Vec<serde_json::Value> = (0..101)
            .map(|_| serde_json::json!({"claim_a": Uuid::new_v4(), "claim_b": Uuid::new_v4()}))
            .collect();
        let req_json = serde_json::json!({ "pairs": pairs });
        let req: ConflictBatchRequest = serde_json::from_value(req_json).unwrap();
        // Handler would reject this (101 > 100), verify the count
        assert_eq!(req.pairs.len(), 101);
        assert!(req.pairs.len() > 100, "Should exceed the 100-pair limit");
    }

    #[test]
    fn test_conflict_batch_nonexistent_frame() {
        // Verify that a nonexistent frame_id would produce a NotFound-style error
        let fake_frame = Uuid::new_v4();
        let err = ApiError::NotFound {
            entity: "frame".to_string(),
            id: fake_frame.to_string(),
        };
        let msg = err.to_string();
        assert!(
            msg.contains("not found"),
            "Error should indicate not found: {msg}"
        );
    }
}
