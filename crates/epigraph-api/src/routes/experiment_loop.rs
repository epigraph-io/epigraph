//! Experiment lifecycle endpoints.
//!
//! - POST /api/v1/experiments/new — Create experiment for hypothesis
//! - POST /api/v1/experiments/:id/start — Set status to running
//! - POST /api/v1/experiments/:id/results — Submit results with measurements
//! - POST /api/v1/experiments/:eid/results/:rid/measurements — Add more measurements
//! - POST /api/v1/experiments/:eid/results/:rid/analyze — Trigger analysis
//! - GET  /api/v1/experiments?hypothesis_id= — List experiments for a hypothesis
//! - GET  /api/v1/experiments/:id — One experiment
//!
//! Every route gates on the HYPOTHESIS claim through the caller's viewer
//! (operator ruling R-51): reads need it readable, writes need it writable,
//! and a hypothesis the caller cannot read is the same 404 as a missing one.
//! A run without a hypothesis (migration 494, `runs.rs`) is gated on its own
//! group and visibility the same way; it has nothing to analyze onto.
//!
//! Every WRITE route also requires the `claims:write` scope (R-52, extended to
//! all of them by R-52a), checked before the hypothesis is read so a token
//! without it learns nothing about the hypothesis.
//!
//! Each handler is that gate, one transaction stamped with the caller's viewer
//! and the answer. What the loop writes is `epigraph_engine::hypothesis_loop`,
//! which the `experiment` command runs too (backlog 2e64b8a2).

#[cfg(feature = "db")]
use axum::{
    extract::{Path, State},
    Json,
};
#[cfg(feature = "db")]
use serde::Deserialize;
#[cfg(feature = "db")]
use uuid::Uuid;

#[cfg(feature = "db")]
use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
#[cfg(feature = "db")]
use crate::state::AppState;
#[cfg(feature = "db")]
use epigraph_engine::hypothesis_loop::{self, LoopError, Step};
#[cfg(feature = "db")]
use epigraph_engine::EvidenceDirection;

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct CreateExperimentRequest {
    pub hypothesis_id: Uuid,
    /// The experiment's creator. Omitted, it is the caller; named, it must BE
    /// the caller ([`caller_author`], backlog d817613e).
    pub agent_id: Option<Uuid>,
    pub method_ids: Option<Vec<Uuid>>,
    pub protocol: Option<String>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct SubmitResultsRequest {
    pub data_source: String,
    pub measurements: Vec<serde_json::Value>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct AddMeasurementsRequest {
    pub measurements: Vec<serde_json::Value>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct AnalyzeRequest {
    /// The analysis's and the BBA's author. Omitted, it is the caller; named,
    /// it must BE the caller ([`caller_author`], backlog d817613e).
    pub agent_id: Option<Uuid>,
    /// `supports` or `refutes`; any other value is `422` and nothing is read
    /// or written.
    pub direction: EvidenceDirection,
    pub scope_limitations: Vec<serde_json::Value>,
    /// Expected value under hypothesis — effect_size = |measured - expected|.
    /// If omitted, raw measurement value is used (assumes expected = 0).
    pub expected_value: Option<f64>,
}

// ── The hypothesis gate (operator ruling R-51) ──
//
// An experiment, its results and their analyses take their tenancy from the
// hypothesis claim they test (migrations 426 and 472). Every route here
// therefore reads that hypothesis through the caller's viewer before it reads
// or writes anything else. A read needs the hypothesis readable; a write needs
// it writable (its owning group in the caller's writable set). A hypothesis the
// caller cannot read is the same 404 as a missing one, on every route.

/// The scope every experiment write takes (operator rulings R-52, R-52a):
/// `claims:write`, checked before the hypothesis is read, so a token without
/// it gets the same refusal whatever the hypothesis.
#[cfg(feature = "db")]
fn require_write_scope(
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    route: &str,
) -> Result<(), ApiError> {
    let auth = auth_ctx
        .ok_or_else(|| ApiError::Unauthorized {
            reason: format!("{route} requires authentication"),
        })?
        .0;
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])
}

/// The author of what an experiment write records: the authenticated caller
/// (backlog d817613e; the evidence-author rule `belief.rs::submit_evidence`
/// follows since 2026-10-22).
///
/// `experiments.created_by`, `analyses.agent_id` and the analysis BBA's
/// `source_agent_id` took the body's `agent_id`, so a caller holding
/// `claims:write` on the hypothesis could file an experiment, or evidence on
/// the hypothesis, in another agent's name. An omitted `agent_id` is the
/// caller's own; a named one that is not the caller is `403`. Checked after
/// the scope and before anything is read, so the refusal says nothing about
/// the hypothesis, and before anything is written.
///
/// Shared with `crud.rs::create_reasoning_trace` (backlog f64cf9c6); `what`
/// names the write in the no-principal refusal ("an experiment write").
#[cfg(feature = "db")]
pub(crate) fn caller_author(
    viewer: &epigraph_db::visibility::Viewer,
    named: Option<Uuid>,
    what: &str,
) -> Result<Uuid, ApiError> {
    let Some(caller) = viewer.principal() else {
        return Err(ApiError::Forbidden {
            reason: format!("{what} needs an authenticated author"),
        });
    };
    if named.is_some_and(|n| n != caller) {
        return Err(ApiError::Forbidden {
            reason: "agent_id must be the authenticated caller's own agent id, or omitted"
                .to_string(),
        });
    }
    Ok(caller)
}

/// What a route does with the hypothesis it reaches.
#[cfg(feature = "db")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HypothesisAccess {
    Read,
    Write,
}

/// Refuse a WRITE to a hypothesis the caller can read but whose owning group
/// is not in its writable set: `403 not_owner`, as `entities.rs` answers for a
/// claim it may not attach to.
#[cfg(feature = "db")]
fn admit(
    writable_groups: &[Uuid],
    hypothesis_id: Uuid,
    owner_group: Uuid,
    access: HypothesisAccess,
    action: &str,
) -> Result<(), ApiError> {
    if access == HypothesisAccess::Write && !writable_groups.contains(&owner_group) {
        return Err(hypothesis_not_writable(hypothesis_id, action));
    }
    Ok(())
}

/// The `403 not_owner` a WRITE to hypothesis `hypothesis_id` answers when the
/// hypothesis's owning group is outside the caller's writable set. One
/// constructor for every hypothesis write route ([`admit`] here, and
/// `hypothesis.rs::promote_hypothesis`), so their refusals stay one contract.
#[cfg(feature = "db")]
pub(crate) fn hypothesis_not_writable(hypothesis_id: Uuid, action: &str) -> ApiError {
    ApiError::ClaimNotWritable {
        claim_id: hypothesis_id,
        message: format!(
            "cannot {action}: the caller holds no admin or writer membership in the \
             group that owns hypothesis {hypothesis_id}; nothing was written"
        ),
    }
}

/// Read the hypothesis `hypothesis_id` through `viewer` and admit `access`.
///
/// A missing or unreadable hypothesis is one `404` (`hypothesis`).
#[cfg(feature = "db")]
pub(crate) async fn require_hypothesis(
    state: &AppState,
    viewer: &epigraph_db::visibility::Viewer,
    hypothesis_id: Uuid,
    access: HypothesisAccess,
    action: &str,
) -> Result<(), ApiError> {
    let target = {
        let mut read = state.read_as(viewer).await?;
        epigraph_db::ClaimRepository::write_target_of(&mut *read, viewer, hypothesis_id).await?
    };
    let Some((_author, owner_group)) = target else {
        return Err(ApiError::NotFound {
            entity: "hypothesis".into(),
            id: hypothesis_id.to_string(),
        });
    };
    admit(
        viewer.writable_groups(),
        hypothesis_id,
        owner_group,
        access,
        action,
    )
}

/// Read the hypothesis of experiment `experiment_id` through `viewer` and admit
/// `access`; returns the hypothesis id. A run without one (migration 494) is
/// read and admitted on its own group, and returns `None`. With `result_id`, the result must
/// belong to that experiment.
///
/// A missing experiment, an experiment on an unreadable hypothesis and (with
/// `result_id`) a result that is missing or belongs to another experiment are
/// one `404`, naming the result when one was named and the experiment
/// otherwise.
#[cfg(feature = "db")]
async fn require_experiment_hypothesis(
    state: &AppState,
    viewer: &epigraph_db::visibility::Viewer,
    experiment_id: Uuid,
    result_id: Option<Uuid>,
    access: HypothesisAccess,
    action: &str,
) -> Result<Option<Uuid>, ApiError> {
    let target = {
        let mut read = state.read_as(viewer).await?;
        epigraph_db::ExperimentRepository::hypothesis_target_of(
            &mut *read,
            viewer,
            experiment_id,
            result_id,
        )
        .await?
    };
    let Some((hypothesis_id, owner_group)) = target else {
        return Err(match result_id {
            Some(rid) => ApiError::NotFound {
                entity: "result".into(),
                id: rid.to_string(),
            },
            None => ApiError::NotFound {
                entity: "experiment".into(),
                id: experiment_id.to_string(),
            },
        });
    };
    match hypothesis_id {
        Some(h) => admit(viewer.writable_groups(), h, owner_group, access, action)?,
        None if access == HypothesisAccess::Write
            && !viewer.writable_groups().contains(&owner_group) =>
        {
            return Err(crate::errors::write_refused("run"));
        }
        None => {}
    }
    Ok(hypothesis_id)
}

/// Map a failed write on the caller's stamped transaction (nothing commits in
/// any arm):
///
/// * a write-authority refusal (the role-holder check, an elevated viewer, the
///   operator binding) is the coded `403` `From<DbError>` answers, with the
///   database's text kept in the log. The stamp runs those checks with the
///   real principal, so they fire here where the unstamped pool never did;
/// * a repository's or a definer's `Refused` is answered by its kind: input
///   `400`, authority `403`, state `409`;
/// * a write row security stopped ([`row_security_refused`]) is `403` naming
///   the hypothesis;
/// * anything else is the `500` naming `what`.
///
/// Every arm logs the database's error: `From<DbError>` and
/// [`row_security_refused`] as a warning, the `500` when it is rendered.
#[cfg(feature = "db")]
pub(crate) fn stamped_write_failed(what: &str, e: epigraph_db::DbError) -> ApiError {
    if row_security_refused(what, &e) {
        return crate::errors::write_refused("hypothesis");
    }
    step_failed(what, e)
}

/// Whether `e`, the failure of a WRITE, is row security refusing this caller:
/// the database's `42501`, or a write that matched no row the caller can read
/// (`DbError::WriteRefused`). Logs the error when it is, because the `403` it
/// becomes does not carry it and a `42501` may also be a missing grant.
#[cfg(feature = "db")]
pub(crate) fn row_security_refused(what: &str, e: &epigraph_db::DbError) -> bool {
    let refused = !e.is_write_authority_refusal()
        && (crate::errors::db_is_insufficient_privilege(e)
            || matches!(e, epigraph_db::DbError::WriteRefused { .. }));
    if refused {
        tracing::warn!(target: "tenancy.scoped_write", error = %e, what, "write refused");
    }
    refused
}

/// The arms of [`stamped_write_failed`] a read shares. A `42501` on a read is
/// a grant the instance lacks, not the caller's authority: `500`.
#[cfg(feature = "db")]
fn step_failed(what: &str, e: epigraph_db::DbError) -> ApiError {
    use epigraph_db::DbError;
    match e {
        e if e.is_write_authority_refusal() || e.is_lock_conflict_refusal() => ApiError::from(e),
        DbError::Refused { kind, message } => ApiError::from(DbError::Refused {
            kind,
            message: format!("{message}; nothing was written"),
        }),
        e => ApiError::InternalError {
            message: format!("{what}: {e}"),
        },
    }
}

/// The answer to a step of the shared loop that did not happen.
#[cfg(feature = "db")]
pub(crate) fn loop_failed(e: LoopError) -> ApiError {
    match e {
        LoopError::Db {
            what,
            step: Step::Write,
            source,
        } => stamped_write_failed(what, source),
        LoopError::Db {
            what,
            step: Step::Read,
            source,
        } => step_failed(what, source),
        LoopError::NotFound { entity, id } => ApiError::NotFound {
            entity: entity.into(),
            id: id.to_string(),
        },
        LoopError::NotWritable(id) => hypothesis_not_writable(id, "promote"),
        LoopError::StatusWriteRefused(id) => crate::routes::hypothesis::status_write_refused(id),
        e @ (LoopError::AlreadyPromoted { .. } | LoopError::NotStartable { .. }) => {
            ApiError::Conflict {
                reason: e.to_string(),
            }
        }
        e @ (LoopError::NotReady(_)
        | LoopError::CircularSource
        | LoopError::UngroundedSources(_)) => ApiError::BadRequest {
            message: e.to_string(),
        },
        // An instance without its frames, measurements the error budget cannot
        // hold, or a belief that could not be folded.
        e @ (LoopError::FrameMissing(_) | LoopError::MassFunction(_) | LoopError::Fold { .. }) => {
            ApiError::InternalError {
                message: e.to_string(),
            }
        }
    }
}

/// The error a failed COMMIT of `handler`'s stamped transaction answers.
#[cfg(feature = "db")]
pub(crate) fn commit_failed(handler: &'static str, e: epigraph_db::DbError) -> ApiError {
    tracing::error!(
        target: "tenancy.scoped_write",
        error = %e,
        handler,
        "could not commit a viewer-stamped transaction"
    );
    stamped_write_failed("Failed to commit", e)
}

/// POST /api/v1/experiments
///
/// The experiment row and its `tests_hypothesis` edge are ONE transaction
/// stamped with the caller's viewer (backlog 30c84267). The edge takes the
/// hypothesis's tenancy, so on the unstamped application pool row security
/// refused it, and the old `.ok()` answered 200 with an experiment that no
/// edge tied to its hypothesis.
#[cfg(feature = "db")]
pub async fn create_experiment(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(req): Json<CreateExperimentRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_write_scope(auth_ctx, "POST /api/v1/experiments/new")?;
    let author = caller_author(&viewer, req.agent_id, "an experiment write")?;
    require_hypothesis(
        &state,
        &viewer,
        req.hypothesis_id,
        HypothesisAccess::Write,
        "create an experiment on this hypothesis",
    )
    .await?;

    let mut tx = state.write_as(&viewer, "create_experiment").await?;
    let id = hypothesis_loop::create_experiment(
        &mut tx,
        state.edge_signing_key(),
        req.hypothesis_id,
        author,
        req.method_ids.as_deref(),
        req.protocol.as_deref(),
    )
    .await
    .map_err(loop_failed)?;
    tx.commit()
        .await
        .map_err(|e| commit_failed("create_experiment", e))?;

    Ok(Json(
        serde_json::json!({ "experiment_id": id, "status": "designed" }),
    ))
}

/// POST /api/v1/experiments/:id/start
///
/// `409` for an experiment past `running` (it holds results, or it ended).
#[cfg(feature = "db")]
pub async fn start_experiment(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_write_scope(auth_ctx, "POST /api/v1/experiments/:id/start")?;
    require_experiment_hypothesis(
        &state,
        &viewer,
        id,
        None,
        HypothesisAccess::Write,
        "start this experiment",
    )
    .await?;
    let mut tx = state.write_as(&viewer, "start_experiment").await?;
    hypothesis_loop::start_experiment(&mut tx, id)
        .await
        .map_err(loop_failed)?;
    tx.commit()
        .await
        .map_err(|e| commit_failed("start_experiment", e))?;
    Ok(Json(
        serde_json::json!({ "experiment_id": id, "status": "running" }),
    ))
}

/// POST /api/v1/experiments/:id/results
///
/// The result row, its `result_of` edge and the experiment's `collecting`
/// status are ONE stamped transaction: all three land or none does.
#[cfg(feature = "db")]
pub async fn submit_results(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(experiment_id): Path<Uuid>,
    Json(req): Json<SubmitResultsRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_write_scope(auth_ctx, "POST /api/v1/experiments/:id/results")?;
    require_experiment_hypothesis(
        &state,
        &viewer,
        experiment_id,
        None,
        HypothesisAccess::Write,
        "submit results to this experiment",
    )
    .await?;

    let mut tx = state.write_as(&viewer, "submit_results").await?;
    let result_id = hypothesis_loop::submit_results(
        &mut tx,
        state.edge_signing_key(),
        experiment_id,
        &req.data_source,
        &req.measurements,
    )
    .await
    .map_err(loop_failed)?;
    tx.commit()
        .await
        .map_err(|e| commit_failed("submit_results", e))?;

    Ok(Json(serde_json::json!({
        "result_id": result_id,
        "measurement_count": req.measurements.len(),
    })))
}

/// POST /api/v1/experiments/:eid/results/:rid/measurements
#[cfg(feature = "db")]
pub async fn add_measurements(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path((experiment_id, result_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<AddMeasurementsRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_write_scope(
        auth_ctx,
        "POST /api/v1/experiments/:eid/results/:rid/measurements",
    )?;
    // The two path segments name ONE resource: a result of another experiment
    // is the same 404 as a missing result (R-51), checked with the hypothesis.
    require_experiment_hypothesis(
        &state,
        &viewer,
        experiment_id,
        Some(result_id),
        HypothesisAccess::Write,
        "add measurements to this result",
    )
    .await?;

    let mut tx = state.write_as(&viewer, "add_measurements").await?;
    let total = hypothesis_loop::add_measurements(&mut tx, result_id, &req.measurements)
        .await
        .map_err(loop_failed)?;
    tx.commit()
        .await
        .map_err(|e| commit_failed("add_measurements", e))?;

    Ok(Json(serde_json::json!({
        "result_id": result_id,
        "total_measurements": total,
    })))
}

/// POST /api/v1/experiments/:eid/results/:rid/analyze
///
/// Turns the result into evidence on its hypothesis; what it writes is
/// `hypothesis_loop::analyze`. Everything after the gate runs on ONE
/// transaction stamped with the caller's viewer (backlog 30c84267), so it
/// commits together or not at all.
#[cfg(feature = "db")]
pub async fn analyze_result(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path((experiment_id, result_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<AnalyzeRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // An analysis files evidence (an evidence row, an analysis node, its
    // `concludes` edge and a BBA) on the hypothesis, so it takes the scope
    // every other evidence writer takes (see `require_write_scope`),
    // before anything is read.
    let auth = auth_ctx
        .ok_or_else(|| ApiError::Unauthorized {
            reason: "POST /api/v1/experiments/:eid/results/:rid/analyze requires authentication"
                .into(),
        })?
        .0;
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;
    let author = caller_author(&viewer, req.agent_id, "an experiment write")?;

    // The hypothesis this analysis files evidence on, read as the caller, with
    // the result: the two path segments name ONE resource, so a missing result,
    // a result of another experiment and an experiment on a hypothesis the
    // caller cannot read are one `result` 404 (a `hypothesis` 404 would
    // confirm the pair exists and name the private hypothesis; backlog
    // 4815dcf7). One it can read but not write is 403 (R-51). Nothing is read
    // past this or written in either case.
    let hypothesis_id = require_experiment_hypothesis(
        &state,
        &viewer,
        experiment_id,
        Some(result_id),
        HypothesisAccess::Write,
        "analyze a result onto this hypothesis",
    )
    .await?
    .ok_or_else(|| ApiError::Conflict {
        reason: format!(
            "run {experiment_id} has no hypothesis, so an analysis has nothing to conclude on; \
             nothing was written"
        ),
    })?;

    let mut tx = state.write_as(&viewer, "analyze_result").await?;
    let (analysis_id, mass) = hypothesis_loop::analyze(
        &mut tx,
        &viewer,
        state.edge_signing_key(),
        &hypothesis_loop::AnalysisRequest {
            hypothesis_id,
            experiment_id,
            result_id,
            author,
            direction: req.direction,
            scope_limitations: &req.scope_limitations,
            expected_value: req.expected_value,
        },
    )
    .await
    .map_err(loop_failed)?;
    tx.commit()
        .await
        .map_err(|e| commit_failed("analyze_result", e))?;

    Ok(Json(serde_json::json!({
        "analysis_id": analysis_id,
        "hypothesis_id": hypothesis_id,
        "mass_function": {
            "precision_ratio": mass.precision_ratio,
            "evidence_strength": mass.evidence_strength,
            "m_evidence": mass.m_evidence,
            "m_frame_ignorance": mass.m_frame_ignorance,
            "m_open_world": mass.m_open_world,
        },
    })))
}

/// GET /api/v1/experiments?hypothesis_id=:id — List experiments for a hypothesis.
#[cfg(feature = "db")]
pub async fn list_experiments(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<ListExperimentsParams>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_hypothesis(
        &state,
        &viewer,
        params.hypothesis_id,
        HypothesisAccess::Read,
        "list the experiments of this hypothesis",
    )
    .await?;

    let mut read = crate::routes::open_scoped_read(&state, &viewer, "list_experiments").await?;
    let experiments =
        epigraph_db::ExperimentRepository::get_for_hypothesis(&mut *read, params.hypothesis_id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("{e}"),
            })?;
    crate::routes::finish_scoped_read(read, "list_experiments").await?;

    let results: Vec<serde_json::Value> = experiments
        .iter()
        .map(|exp| {
            serde_json::json!({
                "id": exp.id,
                "hypothesis_id": exp.hypothesis_id,
                "status": exp.status,
                "method_ids": exp.method_ids,
                "created_at": exp.created_at.to_rfc3339(),
            })
        })
        .collect();

    Ok(Json(serde_json::json!({ "experiments": results })))
}

/// GET /api/v1/experiments/:id — One experiment, with its protocol.
///
/// # Errors
/// 404 when no experiment has this id or the caller cannot read its
/// hypothesis, the same answer for both.
#[cfg(feature = "db")]
pub async fn get_experiment(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(experiment_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    use epigraph_db::ExperimentRepository;
    let mut read = crate::routes::open_scoped_read(&state, &viewer, "get_experiment").await?;
    // The hypothesis decides, read through the viewer; then the row itself.
    let readable =
        ExperimentRepository::hypothesis_target_of(&mut *read, &viewer, experiment_id, None)
            .await?
            .is_some();
    let row = if readable {
        ExperimentRepository::get(&mut *read, experiment_id).await?
    } else {
        None
    };
    crate::routes::finish_scoped_read(read, "get_experiment").await?;
    let exp = row.ok_or_else(|| ApiError::NotFound {
        entity: "experiment".to_string(),
        id: experiment_id.to_string(),
    })?;
    Ok(Json(serde_json::json!({
        "id": exp.id,
        "hypothesis_id": exp.hypothesis_id,
        "created_by": exp.created_by,
        "status": exp.status,
        "method_ids": exp.method_ids,
        "protocol": exp.protocol,
        "protocol_source": exp.protocol_source,
        "started_at": exp.started_at,
        "completed_at": exp.completed_at,
        "created_at": exp.created_at,
    })))
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct ListExperimentsParams {
    pub hypothesis_id: Uuid,
}

// The attribute must start `#[cfg(all(test` so that
// `epigraph-db/tests/maintenance_surface_register.rs` strips this module: the
// lease below is a test fixture, not a request-binary maintenance lease.
#[cfg(all(test, feature = "db"))]
mod caller_author_tests {
    use super::caller_author;
    use crate::errors::ApiError;
    use epigraph_db::{ScopedPool, SessionGucMode, SystemReason};
    use uuid::Uuid;

    fn forbidden_reason(r: Result<Uuid, ApiError>) -> String {
        match r {
            Err(ApiError::Forbidden { reason }) => reason,
            other => panic!("expected 403 Forbidden, got {other:?}"),
        }
    }

    /// Backlog 8672f843 (1): `caller_author`'s no-principal arm.
    ///
    /// A request viewer always carries a principal (`ViewerExtractor` answers
    /// 401 first, and the guest viewer's principal is the nil id), so the
    /// router cannot reach this arm; only a viewer with no principal can, and
    /// the one such shape is the unrestricted viewer of a maintenance session.
    /// Taken from a real session here, so the test pins the arm against the
    /// viewer that actually has no principal, not a stand-in.
    ///
    /// Pinned: such a viewer is refused 403 with the write named in the
    /// reason, whether or not the body names an `agent_id` (the no-principal
    /// check runs before the named-author check, so a named id is never
    /// compared against an absent caller). Calibration on a resolved viewer of
    /// the same database: an omitted `agent_id` is the caller's own, and a
    /// named id that is not the caller is the other 403.
    #[tokio::test]
    async fn a_viewer_with_no_principal_is_refused_by_name() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            eprintln!("Skipping DB test: DATABASE_URL not set");
            return;
        };
        let scoped = ScopedPool::connect(&url, SessionGucMode::Session)
            .await
            .expect("connect a ScopedPool")
            .with_application_pool_maintenance_for_tests();
        let session = scoped
            .maintenance_session(SystemReason::SchemaContractTest)
            .await
            .expect("a maintenance session");
        let no_principal = session.viewer();
        assert_eq!(
            no_principal.principal(),
            None,
            "fixture: the maintenance viewer must carry no principal"
        );

        for (named, what) in [
            (None, "an experiment write"),
            (Some(Uuid::new_v4()), "a reasoning trace"),
        ] {
            let reason = forbidden_reason(caller_author(no_principal, named, what));
            assert_eq!(
                reason,
                format!("{what} needs an authenticated author"),
                "named = {named:?}: the no-principal refusal, naming the write"
            );
        }

        let caller = Uuid::new_v4();
        let resolved = epigraph_db::Viewer::resolve(scoped.inner(), caller)
            .await
            .expect("resolve a viewer");
        assert_eq!(
            caller_author(&resolved, None, "an experiment write").expect("calibration"),
            caller,
            "calibration: an omitted agent_id is the caller's own"
        );
        assert_eq!(
            caller_author(&resolved, Some(caller), "an experiment write").expect("calibration"),
            caller,
            "calibration: the caller may name itself"
        );
        let reason = forbidden_reason(caller_author(
            &resolved,
            Some(Uuid::new_v4()),
            "an experiment write",
        ));
        assert!(
            reason.starts_with("agent_id must be the authenticated caller's own"),
            "calibration: another agent's id is the named-author refusal: {reason}"
        );
    }
}

#[cfg(all(test, feature = "db"))]
mod step_failure_tests {
    use super::{loop_failed, LoopError, Step};
    use axum::response::IntoResponse;
    use epigraph_db::{DbError, RefusalKind};
    use uuid::Uuid;

    fn status(step: Step, source: DbError) -> u16 {
        loop_failed(LoopError::Db {
            what: "a step",
            step,
            source,
        })
        .into_response()
        .status()
        .as_u16()
    }

    /// A `Refused` is answered by its kind (operator ruling R-55).
    #[test]
    fn a_refusal_is_answered_by_its_kind() {
        for (kind, wanted) in [
            (RefusalKind::Input, 400),
            (RefusalKind::Authority, 403),
            (RefusalKind::State, 409),
        ] {
            let refused = DbError::Refused {
                kind,
                message: "no".into(),
            };
            assert_eq!(status(Step::Write, refused), wanted, "{kind:?}");
        }
    }

    /// A write that matched no row the caller can read is the `403` of a
    /// row-security refusal. The `42501` arms need a database:
    /// `hypothesis_promote_standing_app_role.rs`.
    #[test]
    fn a_write_that_matched_no_row_is_403() {
        let refused = || DbError::WriteRefused {
            entity: "claim".into(),
            id: Uuid::new_v4(),
            action: "update".into(),
        };
        assert_eq!(status(Step::Write, refused()), 403);
        assert_eq!(status(Step::Read, refused()), 500);
    }
}
