//! Experiment lifecycle endpoints.
//!
//! - POST /api/v1/experiments/new — Create experiment for hypothesis
//! - POST /api/v1/experiments/:id/start — Set status to running
//! - POST /api/v1/experiments/:id/results — Submit results with measurements
//! - POST /api/v1/experiments/:eid/results/:rid/measurements — Add more measurements
//! - POST /api/v1/experiments/:eid/results/:rid/analyze — Trigger analysis
//! - GET  /api/v1/experiments?hypothesis_id= — List experiments for a hypothesis
//!
//! Every route gates on the HYPOTHESIS claim through the caller's viewer
//! (operator ruling R-51): reads need it readable, writes need it writable,
//! and a hypothesis the caller cannot read is the same 404 as a missing one.
//!
//! Every WRITE route also requires the `claims:write` scope (R-52, extended to
//! all of them by R-52a), checked before the hypothesis is read so a token
//! without it learns nothing about the hypothesis.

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
    pub direction: String,
    pub scope_limitations: Vec<serde_json::Value>,
    /// Expected value under hypothesis — effect_size = |measured - expected|.
    /// If omitted, raw measurement value is used (assumes expected = 0).
    pub expected_value: Option<f64>,
}

// ── The hypothesis gate (operator ruling R-51) ──
//
// An experiment, its results and their analyses carry no tenancy of their
// own: what they belong to is the hypothesis claim they test. Every route here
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
/// `access`; returns the hypothesis id. With `result_id`, the result must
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
) -> Result<Uuid, ApiError> {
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
    admit(
        viewer.writable_groups(),
        hypothesis_id,
        owner_group,
        access,
        action,
    )?;
    Ok(hypothesis_id)
}

/// Map a failed write on the caller's stamped transaction (nothing commits in
/// any arm):
///
/// * a write-authority refusal (the role-holder check, an elevated viewer, the
///   operator binding) is the coded `403` `From<DbError>` answers, with the
///   database's text kept in the log. The stamp runs those checks with the
///   real principal, so they fire here where the unstamped pool never did;
/// * the database's `42501` row-security refusal is `403` naming the
///   hypothesis;
/// * anything else is the `500` naming `what` that the handler answered before.
#[cfg(feature = "db")]
fn stamped_write_failed(what: &str, e: epigraph_db::DbError) -> ApiError {
    if e.is_write_authority_refusal() {
        return ApiError::from(e);
    }
    if crate::errors::db_is_insufficient_privilege(&e) {
        return crate::errors::write_refused("hypothesis");
    }
    ApiError::InternalError {
        message: format!("{what}: {e}"),
    }
}

/// The error a failed COMMIT of `handler`'s stamped transaction answers.
#[cfg(feature = "db")]
fn commit_failed(handler: &'static str, e: epigraph_db::DbError) -> ApiError {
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
    let id = epigraph_db::ExperimentRepository::create(
        &mut *tx,
        req.hypothesis_id,
        author,
        req.method_ids.as_deref(),
        req.protocol.as_deref(),
        None,
    )
    .await
    .map_err(|e| stamped_write_failed("Failed to create experiment", e))?;

    // Create tests_hypothesis edge
    epigraph_db::EdgeRepository::create_signed_conn(
        &mut tx,
        state.edge_signing_key(),
        id,
        "experiment",
        req.hypothesis_id,
        "claim",
        "tests_hypothesis",
        None,
        None,
        None,
    )
    .await
    .map_err(|e| stamped_write_failed("Failed to create tests_hypothesis edge", e))?;
    tx.commit()
        .await
        .map_err(|e| commit_failed("create_experiment", e))?;

    Ok(Json(
        serde_json::json!({ "experiment_id": id, "status": "designed" }),
    ))
}

/// POST /api/v1/experiments/:id/start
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
    epigraph_db::ExperimentRepository::update_status(&mut *tx, id, "running")
        .await
        .map_err(|e| stamped_write_failed("Failed to start experiment", e))?;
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

    let measurements_json =
        serde_json::to_value(&req.measurements).map_err(|e| ApiError::BadRequest {
            message: format!("Invalid measurements: {e}"),
        })?;

    let count = req.measurements.len() as i32;

    let mut tx = state.write_as(&viewer, "submit_results").await?;
    let result_id = epigraph_db::ExperimentResultRepository::create(
        &mut *tx,
        experiment_id,
        &req.data_source,
        &measurements_json,
        count,
    )
    .await
    .map_err(|e| stamped_write_failed("Failed to create result", e))?;

    // Create result_of edge
    epigraph_db::EdgeRepository::create_signed_conn(
        &mut tx,
        state.edge_signing_key(),
        result_id,
        "experiment_result",
        experiment_id,
        "experiment",
        "result_of",
        Some(serde_json::json!({"data_source": req.data_source})),
        None,
        None,
    )
    .await
    .map_err(|e| stamped_write_failed("Failed to create result_of edge", e))?;

    // Update experiment status to collecting
    epigraph_db::ExperimentRepository::update_status(&mut *tx, experiment_id, "collecting")
        .await
        .map_err(|e| stamped_write_failed("Failed to update experiment status", e))?;
    tx.commit()
        .await
        .map_err(|e| commit_failed("submit_results", e))?;

    Ok(Json(serde_json::json!({
        "result_id": result_id,
        "measurement_count": count,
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

    let new_json = serde_json::to_value(&req.measurements).map_err(|e| ApiError::BadRequest {
        message: format!("{e}"),
    })?;
    let new_count = req.measurements.len() as i32;

    // For v1, store raw measurements and let analysis compute effective error
    let effective_err = serde_json::json!(null);

    let mut tx = state.write_as(&viewer, "add_measurements").await?;
    epigraph_db::ExperimentResultRepository::add_measurements(
        &mut *tx,
        result_id,
        &new_json,
        new_count,
        &effective_err,
    )
    .await
    .map_err(|e| stamped_write_failed("Failed to add measurements", e))?;

    // Get updated count
    let result = epigraph_db::ExperimentResultRepository::get(&mut *tx, result_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("{e}"),
        })?
        .ok_or(ApiError::NotFound {
            entity: "result".into(),
            id: result_id.to_string(),
        })?;
    tx.commit()
        .await
        .map_err(|e| commit_failed("add_measurements", e))?;

    Ok(Json(serde_json::json!({
        "result_id": result_id,
        "total_measurements": result.measurement_count,
    })))
}

/// POST /api/v1/experiments/:eid/results/:rid/analyze
///
/// Files the result as an evidence row on the hypothesis, creates an
/// analysis node that interprets it, computes the error-derived mass
/// function, concludes on the hypothesis and submits the mass function to the
/// hypothesis's evidence frame.
///
/// # What it writes (backlog 6e68279f)
///
/// * an `evidence` row on the hypothesis (`observation`): the result's
///   experiment, id, data source and measurements as `raw_content`, hashed as
///   every evidence row is, with its own `evidence -> claim` edge in the
///   analysis's direction. A second analysis of the SAME result files nothing
///   new: the same-tenancy duplicate is found and interpreted again;
/// * `evidence --interpreted_by--> analysis`: the analysis's input, read back
///   by `AnalysisRepository` (the `input_evidence_ids` array is not written);
/// * `analysis --analyzes--> experiment_result`, as before;
/// * `analysis --concludes--> hypothesis`, carrying the direction and the
///   error-derived masses in its properties. It replaces the
///   `provides_evidence` edge this used to write, a relationship the edge
///   route does not admit and with no evidence row behind it. Readers of the
///   analysis's scope read both relationships, so analyses filed before this
///   still count. Neither edge mints a belief factor (factors are claim to
///   claim only).
///
/// Everything after the gate runs on ONE transaction stamped with the caller's
/// viewer (backlog 30c84267): the evidence row, the analysis, its edges, the
/// BBA and the two status marks commit together or not at all. On the
/// unstamped application pool row security refused the then
/// `provides_evidence` edge and the BBA (both take the hypothesis's tenancy),
/// so a group writer's analysis answered 500 after its analysis row, its
/// `analyzes` edge and the `analyzing` status had already committed.
#[cfg(feature = "db")]
pub async fn analyze_result(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path((experiment_id, result_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<AnalyzeRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    use epigraph_engine::{build_error_mass, ErrorBudget, EvidenceDirection, ScopeLimitation};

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
    .await?;

    let mut tx = state.write_as(&viewer, "analyze_result").await?;

    // Load result
    let result = epigraph_db::ExperimentResultRepository::get(&mut *tx, result_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("{e}"),
        })?
        .ok_or(ApiError::NotFound {
            entity: "result".into(),
            id: result_id.to_string(),
        })?;

    // ── Circularity guard ──
    // Reject if the hypothesis claim itself lacks grounded evidence AND
    // the measurements reference claim truth values (not raw experimental data).
    // A hypothesis cannot provide evidence for itself through claim-to-claim propagation.
    //
    // Check: does the experiment's data_source reference claims that are either
    // (a) the hypothesis itself, or (b) ungrounded (no paper/evidence/analysis provenance)?
    let empty_vec = vec![];
    let raw_measurements = result.raw_measurements.as_array().unwrap_or(&empty_vec);
    let mut ungrounded_sources: Vec<String> = Vec::new();
    for m in raw_measurements {
        if let Some(source) = m.get("source").and_then(|s| s.as_str()) {
            // Check if any measurement source references a claim by UUID
            if let Ok(source_claim_id) = source.parse::<Uuid>() {
                // Reject self-reference
                if source_claim_id == hypothesis_id {
                    return Err(ApiError::BadRequest {
                        message: "Circularity rejected: measurement source references the hypothesis itself. \
                                  A hypothesis cannot provide evidence for itself.".into(),
                    });
                }
                // Check if source claim is grounded. A failed read counts as
                // ungrounded, and every ungrounded source ends in the 400
                // below before anything is written, so the transaction it
                // aborts is never asked to write.
                let grounded = epigraph_db::ClaimRepository::has_grounded_evidence(
                    &mut *tx,
                    &viewer,
                    source_claim_id,
                )
                .await
                .unwrap_or(false);
                if !grounded {
                    ungrounded_sources.push(source.to_string());
                }
            }
        }
    }
    if !ungrounded_sources.is_empty() {
        return Err(ApiError::BadRequest {
            message: format!(
                "Evidence rejected: {} measurement source(s) lack grounded evidence \
                 (no paper, experimental data, or analysis provenance). \
                 Claim-to-claim propagation is not sufficient evidence. \
                 Ungrounded sources: {:?}",
                ungrounded_sources.len(),
                ungrounded_sources,
            ),
        });
    }

    // Compute aggregate error from measurements (reuse raw_measurements parsed above)
    let expected = req.expected_value.unwrap_or(0.0);
    let (random_err, systematic_err, effect_size) = aggregate_errors(raw_measurements, expected);

    // Update experiment status to 'analyzing'
    epigraph_db::ExperimentRepository::update_status(&mut *tx, experiment_id, "analyzing")
        .await
        .map_err(|e| stamped_write_failed("Failed to update experiment status", e))?;

    // Build scope limitations
    let scope_lims: Vec<ScopeLimitation> = req
        .scope_limitations
        .iter()
        .filter_map(|s| {
            s.get("type").and_then(|t| t.as_str()).map(|t| match t {
                "single_temperature_point" => ScopeLimitation::SingleTemperaturePoint,
                "single_material_system" => ScopeLimitation::SingleMaterialSystem,
                "non_standard_environment" => ScopeLimitation::NonStandardEnvironment,
                "small_sample_size" => ScopeLimitation::SmallSampleSize,
                "proxy_measurement" => ScopeLimitation::ProxyMeasurement,
                _ => ScopeLimitation::Custom(
                    s.get("weight").and_then(|w| w.as_f64()).unwrap_or(0.05),
                ),
            })
        })
        .collect();

    let direction = if req.direction == "supports" {
        EvidenceDirection::Supports
    } else {
        EvidenceDirection::Refutes
    };
    let supports = direction == EvidenceDirection::Supports;

    let budget = ErrorBudget {
        random_error: random_err,
        systematic_error: systematic_err,
        scope_limitations: scope_lims,
        effect_size,
        direction,
    };

    let mass_result = build_error_mass(&budget).map_err(|e| ApiError::InternalError {
        message: format!("Mass function error: {e}"),
    })?;

    // The result, filed as evidence on the hypothesis (backlog 6e68279f).
    let evidence_id = file_result_evidence(
        &mut tx,
        &state,
        &viewer,
        author,
        hypothesis_id,
        &result,
        supports,
    )
    .await?;

    // Create analysis node
    let analysis_id: (Uuid,) = sqlx::query_as(
        r#"
        INSERT INTO analyses (analysis_type, method_description, inference_path, agent_id, properties)
        VALUES ('automated', 'Error-derived mass function from experimental measurements',
                'novel', $1, $2)
        RETURNING id
        "#,
    )
    .bind(author)
    .bind(serde_json::json!({
        "scope_limitations": req.scope_limitations,
        "error_budget": {
            "random_contribution": random_err,
            "systematic_contribution": systematic_err,
            "scope_penalty": mass_result.m_open_world,
            "m_supported": if direction == EvidenceDirection::Supports { mass_result.m_evidence } else { 0.0 },
            "m_unsupported": if direction == EvidenceDirection::Refutes { mass_result.m_evidence } else { 0.0 },
            "m_frame_ignorance": mass_result.m_frame_ignorance,
            "m_open_world": mass_result.m_open_world,
        },
        "supports_hypothesis": req.direction == "supports",
    }))
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| stamped_write_failed("Failed to create analysis", epigraph_db::DbError::from(e)))?;

    // Create analyzes edge (analysis → result)
    epigraph_db::EdgeRepository::create_signed_conn(
        &mut tx,
        state.edge_signing_key(),
        analysis_id.0,
        "analysis",
        result_id,
        "experiment_result",
        "analyzes",
        None,
        None,
        None,
    )
    .await
    .map_err(|e| stamped_write_failed("Failed to create analyzes edge", e))?;

    // The analysis's input: the evidence row it interprets.
    epigraph_db::EdgeRepository::create_signed_conn(
        &mut tx,
        state.edge_signing_key(),
        evidence_id,
        "evidence",
        analysis_id.0,
        "analysis",
        "interpreted_by",
        None,
        None,
        None,
    )
    .await
    .map_err(|e| stamped_write_failed("Failed to create interpreted_by edge", e))?;

    // What the analysis concludes on the hypothesis, with its direction and
    // the error-derived masses (analysis → hypothesis).
    epigraph_db::EdgeRepository::create_signed_conn(
        &mut tx,
        state.edge_signing_key(),
        analysis_id.0,
        "analysis",
        hypothesis_id,
        "claim",
        "concludes",
        Some(serde_json::json!({
            "direction": if supports { "supports" } else { "refutes" },
            "precision_ratio": mass_result.precision_ratio,
            "evidence_strength": mass_result.evidence_strength,
            "m_evidence": mass_result.m_evidence,
            "m_frame_ignorance": mass_result.m_frame_ignorance,
            "m_open_world": mass_result.m_open_world,
        })),
        None,
        None,
    )
    .await
    .map_err(|e| stamped_write_failed("Failed to create concludes edge", e))?;

    // Submit the mass function to the frame the hypothesis's readers read:
    // hypothesis_assessment, or research_validity once it is promoted (writers
    // follow the readers, operator ruling R-8). The status is read as the
    // caller, on the same stamped transaction.
    let evidence_frame =
        epigraph_engine::promotion::hypothesis_evidence_frame(&mut tx, &viewer, hypothesis_id)
            .await?;
    // The frame is read through the caller's viewer. Frames are instance-wide
    // (public), so a missing row means the frame was never seeded: a 500.
    let frame_id = epigraph_db::FrameRepository::get_by_name(&mut *tx, &viewer, evidence_frame)
        .await?
        .ok_or_else(|| ApiError::InternalError {
            message: format!("{evidence_frame} frame not found"),
        })?
        .id;

    let masses_json = mass_result.mass_function.masses_to_json();
    // Keyed on the analysed RESULT's slot (migration 422, backlog 4146768d):
    // one row per (agent, result). Under the agent's unslotted key (267's
    // NULLS NOT DISTINCT unique key) an analysis of a second result by the
    // same agent replaced the first, so only the last result ever reached
    // the fold. Keyed on the result, not on the fresh `analyses` row, a
    // re-analysis of the SAME result replaces its row instead of adding a
    // copy the fold would count as independent evidence. The E3 observation
    // slot (backlog a9b886ca) replaces this key when it lands.
    epigraph_db::MassFunctionRepository::store_in_slot(
        &mut *tx,
        hypothesis_id,
        frame_id,
        Some(author),
        epigraph_db::BbaSlot::Analysis(result_id),
        &masses_json,
        None,
        Some("error_derived"),
        None, // source_strength: the fold derives the reliability from the type
        // Untyped on purpose (bc06ec6f): the only type source in scope is the
        // submitter-declared `data_source`, and typing from it would raise the
        // row above the 0.5 unknown-type weight.
        None,
        "unknown", // experiment-derived; no evidence-DOI vs paper comparison (issue #197)
        None,      // error-derived BBA has no evidence row (issue #197 Phase 3)
    )
    .await
    .map_err(|e| stamped_write_failed("Failed to store the mass function", e))?;

    // Refold the hypothesis's cache by the owner rule every recompute uses, so
    // `get_belief` serves the fold that holds this analysis (the status and
    // the promotion gate fold the same frame). Without it the cache kept
    // whatever the last other writer folded.
    epigraph_engine::edge_factor::recompute_claim_cached_belief(&mut tx, &viewer, hypothesis_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to refold the hypothesis's belief: {e}"),
        })?;

    // Update statuses
    epigraph_db::ExperimentResultRepository::update_status(&mut *tx, result_id, "complete")
        .await
        .map_err(|e| stamped_write_failed("Failed to update result status", e))?;
    epigraph_db::ExperimentRepository::update_status(&mut *tx, experiment_id, "complete")
        .await
        .map_err(|e| stamped_write_failed("Failed to update experiment status", e))?;
    tx.commit()
        .await
        .map_err(|e| commit_failed("analyze_result", e))?;

    Ok(Json(serde_json::json!({
        "analysis_id": analysis_id.0,
        "hypothesis_id": hypothesis_id,
        "mass_function": {
            "precision_ratio": mass_result.precision_ratio,
            "evidence_strength": mass_result.evidence_strength,
            "m_evidence": mass_result.m_evidence,
            "m_frame_ignorance": mass_result.m_frame_ignorance,
            "m_open_world": mass_result.m_open_world,
        },
    })))
}

/// File `result` as an `observation` evidence row on the hypothesis, on the
/// caller's stamped transaction, and return its id (backlog 6e68279f).
///
/// `raw_content` is the result's experiment, id, data source and
/// measurements as JSON, so the row says what was observed and is distinct
/// per result; `content_hash` is its BLAKE3, the convention every evidence
/// row follows. The row's `evidence -> claim` edge carries `supports`'s
/// direction ([`epigraph_db::EvidenceRepository::create`] writes it in the
/// same savepoint). The row takes the hypothesis's tenancy, so a caller that
/// may write the hypothesis may file it.
///
/// A second analysis of the same result is refused by `create` as a
/// same-tenancy duplicate and writes nothing; the stored row is then read back
/// as the caller and interpreted again, so one result is one evidence row
/// however often it is analyzed. Its edge keeps the direction of the analysis
/// that filed it; each analysis's own direction is on its `concludes` edge.
#[cfg(feature = "db")]
async fn file_result_evidence(
    tx: &mut sqlx::PgConnection,
    state: &AppState,
    viewer: &epigraph_db::visibility::Viewer,
    author: Uuid,
    hypothesis_id: Uuid,
    result: &epigraph_db::ExperimentResultRow,
    supports: bool,
) -> Result<Uuid, ApiError> {
    let raw_content = serde_json::json!({
        "experiment_id": result.experiment_id,
        "result_id": result.id,
        "data_source": result.data_source,
        "measurements": result.raw_measurements,
    })
    .to_string();
    let content_hash = epigraph_crypto::ContentHasher::hash(raw_content.as_bytes());
    let evidence = epigraph_core::Evidence::new(
        epigraph_core::AgentId::from_uuid(author),
        // Not stored: the evidence row records no public key.
        [0u8; 32],
        content_hash,
        epigraph_core::EvidenceType::Observation {
            observed_at: result.created_at,
            method: format!("experiment result ({})", result.data_source),
            location: None,
        },
        Some(raw_content),
        epigraph_core::ClaimId::from_uuid(hypothesis_id),
    );
    match epigraph_db::EvidenceRepository::create(
        &mut *tx,
        &evidence,
        epigraph_db::EvidenceEdge::new(state.edge_signing_key(), supports),
    )
    .await
    {
        Ok(created) => Ok(created.id.into()),
        Err(epigraph_db::DbError::DuplicateKey { .. }) => {
            epigraph_db::EvidenceRepository::id_by_content_on_claim(
                &mut *tx,
                viewer,
                hypothesis_id,
                content_hash.as_slice(),
            )
            .await
            .map_err(|e| stamped_write_failed("Failed to read the result's evidence", e))?
            .ok_or_else(|| ApiError::InternalError {
                message: "the result's evidence was refused as a duplicate, and no stored \
                          row with its content is readable on the hypothesis"
                    .into(),
            })
        }
        Err(e) => Err(stamped_write_failed(
            "Failed to file the result as evidence",
            e,
        )),
    }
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

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct ListExperimentsParams {
    pub hypothesis_id: Uuid,
}

/// Aggregate errors from measurement array.
/// Returns (random_error, systematic_error, effect_size) as RMS across parameters.
#[cfg(feature = "db")]
fn aggregate_errors(measurements: &[serde_json::Value], expected_value: f64) -> (f64, f64, f64) {
    if measurements.is_empty() {
        return (0.0, 0.0, 0.0);
    }

    let mut random_sum_sq = 0.0;
    let mut systematic_sum_sq = 0.0;
    let mut effect_sum = 0.0;
    let mut count = 0.0;

    for m in measurements {
        let random = m
            .get("random_error")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let systematic = m
            .get("systematic_error")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let n_avg = m
            .get("n_averaged")
            .and_then(|v| v.as_f64())
            .unwrap_or(1.0)
            .max(1.0);
        let value = m.get("value").and_then(|v| v.as_f64()).unwrap_or(0.0);

        // Effective random error after averaging
        let effective_random = random / n_avg.sqrt();
        random_sum_sq += effective_random.powi(2);
        systematic_sum_sq += systematic.powi(2);
        // effect_size = distance between measurement and hypothesis prediction
        effect_sum += (value - expected_value).abs();
        count += 1.0;
    }

    let random_rms = (random_sum_sq / count).sqrt();
    let systematic_rms = (systematic_sum_sq / count).sqrt();
    let avg_effect = effect_sum / count;

    (random_rms, systematic_rms, avg_effect)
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
