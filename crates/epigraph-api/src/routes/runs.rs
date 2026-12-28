//! Runs: what was done, under which conditions, by whom, and how it came out
//! (backlog 4e639884, migration 494).
//!
//! - POST /api/v1/runs - create a run, with its first recorded revision
//! - GET  /api/v1/runs/:id - one run
//! - GET  /api/v1/runs?parent_run_id= - the runs directly under one
//! - POST /api/v1/runs/:id/revisions - correct what a run recorded
//! - GET  /api/v1/runs/:id/revisions - every recorded revision, each checked
//!
//! A run is an `experiments` row, so the experiment loop's routes
//! (`experiment_loop.rs`) start one and file results on it. A run WITH a
//! hypothesis carries that claim's tenancy and its writer needs the claim
//! writable; a run without one is gated on the owner group and visibility it
//! was created with, and no analysis can conclude on it.
//!
//! What a revision records is the run's conditions, its operators and
//! controller, and its outcome, together with what the run is (hypothesis,
//! kind, parent). It does not cover the status, the times, the methods or the
//! protocol.

use crate::errors::ApiError;
use crate::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};
use crate::routes::experiment_loop::{
    caller_author, commit_failed, require_hypothesis, row_security_refused, stamped_write_failed,
    HypothesisAccess,
};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use epigraph_db::{
    CreatedRun, DbError, EdgeRepository, NewRun, RevisedRun, RunChain, RunFields, RunRecording,
    RunRepository, RunRevision, RunRow, RUN_KINDS,
};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use uuid::Uuid;

const MAX_KEY: usize = 200;
const MAX_OUTCOME: usize = 500;
const MAX_REASON: usize = 2000;
const MAX_OPERATORS: usize = 64;
const MAX_UNIT: usize = 64;
const DEFAULT_PAGE: i64 = 100;
const MAX_PAGE: i64 = 500;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRunRequest {
    /// The claim the run tests. The run then carries that claim's tenancy, and
    /// `owner_group_id` and `visibility` must be omitted.
    pub hypothesis_id: Option<Uuid>,
    /// One of `RUN_KINDS`; omitted, `experiment`.
    pub kind: Option<String>,
    /// The run this one is part of. The caller must be a writer of its group.
    pub parent_run_id: Option<Uuid>,
    /// One run per owner group and key: the same request again answers the run
    /// it made, another request with the key is `409`.
    pub idempotency_key: Option<String>,
    /// The group that owns a run without a hypothesis. Omitted, the parent's;
    /// without a parent it is required.
    pub owner_group_id: Option<Uuid>,
    /// `group` or `public`, for a run without a hypothesis. Omitted, the
    /// parent's when the owner was taken from it too, and `group` otherwise.
    pub visibility: Option<String>,
    /// `{"<name>": {"value": ..., "unit": "..."}}`; a number needs its unit
    /// (`1` when it has none).
    pub conditions: Option<Value>,
    pub operator_agent_ids: Option<Vec<Uuid>>,
    pub controller_agent_id: Option<Uuid>,
    pub outcome: Option<String>,
    pub outcome_details: Option<Value>,
    /// Omitted, the caller; named, it must BE the caller.
    pub agent_id: Option<Uuid>,
}

/// `Some(None)` for a member that is present and `null`, so a revision can
/// clear a field; an absent member (`None`, by `default`) keeps it.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::deserialize(d).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviseRunRequest {
    /// The revision the caller read. When the run has moved on: `409`.
    pub expected_revision: i32,
    /// Why the record is corrected.
    pub reason: String,
    #[serde(default, deserialize_with = "present")]
    pub conditions: Option<Option<Value>>,
    #[serde(default, deserialize_with = "present")]
    pub operator_agent_ids: Option<Option<Vec<Uuid>>>,
    #[serde(default, deserialize_with = "present")]
    pub controller_agent_id: Option<Option<Uuid>>,
    #[serde(default, deserialize_with = "present")]
    pub outcome: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    pub outcome_details: Option<Option<Value>>,
    /// Omitted, the caller; named, it must BE the caller.
    pub agent_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct ListRunsParams {
    pub parent_run_id: Uuid,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct ListRevisionsParams {
    /// Only revisions after this one.
    pub after: Option<i32>,
    pub limit: Option<i64>,
}

fn invalid(field: &str, reason: impl Into<String>) -> ApiError {
    ApiError::ValidationError {
        field: field.to_string(),
        reason: reason.into(),
    }
}

/// A text the database can store, of 1 to `max` characters.
fn check_text(field: &str, text: &str, max: usize) -> Result<(), ApiError> {
    if text.trim().is_empty() || text.chars().count() > max || text.contains('\0') {
        return Err(invalid(
            field,
            format!("must be 1 to {max} characters, not blank, without a NUL"),
        ));
    }
    Ok(())
}

fn holds_nul(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains('\0'),
        Value::Array(a) => a.iter().any(holds_nul),
        Value::Object(o) => o.iter().any(|(k, v)| k.contains('\0') || holds_nul(v)),
        _ => false,
    }
}

fn check_object<'v>(
    field: &str,
    v: &'v Value,
) -> Result<&'v serde_json::Map<String, Value>, ApiError> {
    if holds_nul(v) {
        return Err(invalid(field, "a string holds a NUL character"));
    }
    v.as_object()
        .ok_or_else(|| invalid(field, "must be a JSON object"))
}

/// `{"<name>": {"value", "unit"}}`. The unit's spelling is checked, not its
/// meaning: printable ASCII without spaces, as UCUM codes are written.
fn check_conditions(v: &Value) -> Result<(), ApiError> {
    for (name, condition) in check_object("conditions", v)? {
        let bad = |why: &str| Err(invalid("conditions", format!("{name:?}: {why}")));
        let Some(value) = condition.get("value").filter(|v| !v.is_null()) else {
            return bad("must be an object with a \"value\"");
        };
        match condition.get("unit") {
            None if value.is_number() => {
                return bad("a number needs a \"unit\" (\"1\" when it has none)")
            }
            None => {}
            Some(Value::String(u))
                if (1..=MAX_UNIT).contains(&u.len()) && u.bytes().all(|b| b.is_ascii_graphic()) => {
            }
            Some(_) => {
                return bad(
                    "the \"unit\" must be 1 to 64 printable ASCII characters without spaces, as a \
                     UCUM code is (degC as \"Cel\")",
                )
            }
        }
    }
    Ok(())
}

fn check_fields(f: &RunFields) -> Result<(), ApiError> {
    if let Some(c) = &f.conditions {
        check_conditions(c)?;
    }
    if let Some(d) = &f.outcome_details {
        check_object("outcome_details", d)?;
    }
    if let Some(o) = &f.outcome {
        check_text("outcome", o, MAX_OUTCOME)?;
    }
    if let Some(ids) = &f.operator_agent_ids {
        let distinct: std::collections::BTreeSet<_> = ids.iter().collect();
        if ids.is_empty() || ids.len() > MAX_OPERATORS || distinct.len() != ids.len() {
            return Err(invalid(
                "operator_agent_ids",
                format!("must name 1 to {MAX_OPERATORS} different agents"),
            ));
        }
    }
    Ok(())
}

async fn check_agents(
    conn: &mut sqlx::PgConnection,
    operators: Option<&[Uuid]>,
    controller: Option<Uuid>,
) -> Result<(), ApiError> {
    for (field, ids) in [
        ("operator_agent_ids", operators.unwrap_or_default().to_vec()),
        ("controller_agent_id", controller.into_iter().collect()),
    ] {
        if ids.is_empty() {
            continue;
        }
        if let Some(id) = RunRepository::unknown_agents(&mut *conn, &ids)
            .await?
            .first()
        {
            return Err(invalid(field, format!("{id} names no agent")));
        }
    }
    Ok(())
}

/// Who records the revision. Its ledger row names the token that wrote it, so
/// without one nothing can be recorded.
fn recording<'a>(
    state: &'a AppState,
    auth: &'a AuthContext,
    author: Uuid,
    reason: Option<&'a str>,
) -> Result<RunRecording<'a>, ApiError> {
    let credential = crate::middleware::provenance::write_actor(auth)
        .credential
        .ok_or_else(|| ApiError::Unauthorized {
            reason: "recording a run needs a token".to_string(),
        })?;
    Ok(RunRecording {
        author,
        reason,
        key: state.edge_signing_key(),
        credential,
    })
}

fn no_such_run(id: Uuid) -> ApiError {
    ApiError::NotFound {
        entity: "run".into(),
        id: id.to_string(),
    }
}

/// A failed write of a run; a row-security refusal names the run.
fn write_failed(what: &str, e: DbError) -> ApiError {
    if row_security_refused(what, &e) {
        return crate::errors::write_refused("run");
    }
    stamped_write_failed(what, e)
}

fn run_json(r: &RunRow) -> Value {
    json!({
        "id": r.id,
        "hypothesis_id": r.hypothesis_id,
        "kind": r.kind,
        "parent_run_id": r.parent_run_id,
        // There is a parent, and this caller does not read it.
        "parent_withheld": r.parent_withheld,
        "idempotency_key": r.idempotency_key,
        "owner_group_id": r.owner_group_id,
        "visibility": r.visibility,
        "created_by": r.created_by,
        "conditions": r.conditions,
        "operator_agent_ids": r.operator_agent_ids,
        "controller_agent_id": r.controller_agent_id,
        "outcome": r.outcome,
        "outcome_details": r.outcome_details,
        "status": r.status,
        "started_at": r.started_at.map(|t| t.to_rfc3339()),
        "completed_at": r.completed_at.map(|t| t.to_rfc3339()),
        "created_at": r.created_at.to_rfc3339(),
        "revision": r.revision,
        "revision_hash": r.revision_hash.as_deref().map(hex::encode),
    })
}

/// One revision. When the parent is withheld, its id is taken out of the record
/// and the exact text is left out with it: the checks were made here, over the
/// whole record.
fn revision_json(r: &RunRevision, parent_withheld: bool) -> Value {
    let mut record = r.record.clone();
    let mut withheld = Vec::new();
    if parent_withheld {
        if let Some(run) = record["run"].as_object_mut() {
            run.remove("parent_run_id");
            withheld.push("run.parent_run_id");
        }
    }
    json!({
        "revision": r.revision,
        "recorded_at": r.recorded_at.to_rfc3339(),
        "record": record,
        "record_text": (!parent_withheld).then_some(&r.record_text),
        "withheld": withheld,
        "content_hash": hex::encode(&r.content_hash),
        "signature": r.signature.as_deref().map(hex::encode),
        "signer_id": r.signer_id,
        "signed": r.signature.is_some(),
        "signature_valid": r.signature_valid,
        "content_matches": r.content_matches,
        // Only the current revision is compared with the run's own columns.
        "matches_run": r.matches_run,
    })
}

/// The chain of the revisions this caller reads, whatever page was asked for.
///
/// `status`: `broken` (`faults` says where and how), `incomplete` (`unseen`
/// lists revisions the run counts and the caller sees no record of: missing,
/// or withheld) or `unbroken`.
fn chain_json(c: &RunChain) -> Value {
    json!({
        "status": c.status(),
        "revision": c.revision,
        "faults": c.faults.iter()
            .map(|(revision, fault)| json!({"revision": revision, "fault": fault.as_str()}))
            .collect::<Vec<_>>(),
        "unseen": c.unseen.iter()
            .map(|(from, to)| json!({"from": from, "to": to}))
            .collect::<Vec<_>>(),
    })
}

/// The run's own pair, for a run without a hypothesis: what the caller named,
/// else the parent's. Never a guess at the caller's own group.
fn own_pair(req: &CreateRunRequest, parent: Option<&RunRow>) -> Result<(Uuid, String), ApiError> {
    let (group, default) = match (req.owner_group_id, parent) {
        (Some(g), _) => (g, "group"),
        (None, Some(p)) => (p.owner_group_id, p.visibility.as_str()),
        (None, None) => {
            return Err(invalid(
                "owner_group_id",
                "a run without a hypothesis or a parent must name the group that owns it",
            ))
        }
    };
    let visibility = req.visibility.as_deref().unwrap_or(default);
    if !matches!(visibility, "group" | "public") {
        return Err(invalid("visibility", "must be `group` or `public`"));
    }
    Ok((group, visibility.to_string()))
}

/// POST /api/v1/runs
///
/// The run, its first recorded revision and, with a hypothesis, the signed
/// `tests_hypothesis` edge are ONE transaction stamped with the caller's
/// viewer. `201` for a new run, `200` for the run the same request made before.
pub async fn create_run(
    RequireScopeWrite(auth): RequireScopeWrite,
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Json(req): Json<CreateRunRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let author = caller_author(&viewer, req.agent_id, "a run")?;
    let by = recording(&state, &auth, author, None)?;

    let kind = req.kind.as_deref().unwrap_or("experiment");
    if !RUN_KINDS.contains(&kind) {
        return Err(invalid(
            "kind",
            format!("must be one of {}", RUN_KINDS.join(", ")),
        ));
    }
    if let Some(key) = &req.idempotency_key {
        check_text("idempotency_key", key, MAX_KEY)?;
    }
    if req.hypothesis_id.is_some() && (req.owner_group_id.is_some() || req.visibility.is_some()) {
        return Err(invalid(
            "owner_group_id",
            "a run with a hypothesis carries that claim's group and visibility; omit both",
        ));
    }
    let fields = RunFields {
        conditions: req.conditions.clone(),
        operator_agent_ids: req.operator_agent_ids.clone(),
        controller_agent_id: req.controller_agent_id,
        outcome: req.outcome.clone(),
        outcome_details: req.outcome_details.clone(),
    };
    check_fields(&fields)?;

    if let Some(h) = req.hypothesis_id {
        require_hypothesis(
            &state,
            &viewer,
            h,
            HypothesisAccess::Write,
            "create a run on this hypothesis",
        )
        .await?;
    }

    let mut tx = state.write_as(&viewer, "create_run").await?;
    let parent = match req.parent_run_id {
        Some(p) => Some(
            RunRepository::get(&mut *tx, &viewer, p)
                .await?
                .ok_or_else(|| no_such_run(p))?,
        ),
        None => None,
    };
    let tenancy = match req.hypothesis_id {
        Some(_) => None,
        None => Some(own_pair(&req, parent.as_ref())?),
    };
    for group in parent
        .iter()
        .map(|p| p.owner_group_id)
        .chain(tenancy.iter().map(|t| t.0))
    {
        if !viewer.writable_groups().contains(&group) {
            return Err(crate::errors::write_refused("run"));
        }
    }
    check_agents(
        &mut tx,
        fields.operator_agent_ids.as_deref(),
        fields.controller_agent_id,
    )
    .await?;

    let created = RunRepository::create_conn(
        &mut tx,
        &NewRun {
            hypothesis_id: req.hypothesis_id,
            kind,
            parent_run_id: req.parent_run_id,
            idempotency_key: req.idempotency_key.as_deref(),
            tenancy: tenancy.as_ref().map(|(g, v)| (*g, v.as_str())),
        },
        &fields,
        &by,
    )
    .await
    .map_err(|e| write_failed("Failed to create the run", e))?;
    let (status, id) = match created {
        CreatedRun::Created(id) => (StatusCode::CREATED, id),
        CreatedRun::Replayed(id) => (StatusCode::OK, id),
        CreatedRun::KeyTaken(id) => {
            return Err(ApiError::Conflict {
                reason: format!(
                    "the owner group already used this idempotency_key for run {id}, created by \
                     another request; nothing was written"
                ),
            })
        }
    };
    if let (StatusCode::CREATED, Some(h)) = (status, req.hypothesis_id) {
        EdgeRepository::create_signed_conn(
            &mut tx,
            state.edge_signing_key(),
            id,
            "experiment",
            h,
            "claim",
            "tests_hypothesis",
            None,
            None,
            None,
        )
        .await
        .map_err(|e| write_failed("Failed to create the tests_hypothesis edge", e))?;
    }
    let run = RunRepository::get(&mut *tx, &viewer, id)
        .await?
        .ok_or_else(|| no_such_run(id))?;
    tx.commit()
        .await
        .map_err(|e| commit_failed("create_run", e))?;
    Ok((status, Json(json!({ "run": run_json(&run) }))))
}

/// GET /api/v1/runs/:id
pub async fn get_run(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let mut read = crate::routes::open_scoped_read(&state, &viewer, "get_run").await?;
    let run = RunRepository::get(&mut *read, &viewer, id).await?;
    crate::routes::finish_scoped_read(read, "get_run").await?;
    let run = run.ok_or_else(|| no_such_run(id))?;
    Ok(Json(json!({ "run": run_json(&run) })))
}

/// GET /api/v1/runs?parent_run_id=
pub async fn list_runs(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<ListRunsParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = params.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let offset = params.offset.unwrap_or(0).max(0);
    let mut read = crate::routes::open_scoped_read(&state, &viewer, "list_runs").await?;
    let parent = RunRepository::get(&mut *read, &viewer, params.parent_run_id).await?;
    let runs =
        RunRepository::children(&mut *read, &viewer, params.parent_run_id, limit, offset).await?;
    crate::routes::finish_scoped_read(read, "list_runs").await?;
    // Checked before anything is answered: children of a parent the caller does
    // not read are not listed under it.
    parent.ok_or_else(|| no_such_run(params.parent_run_id))?;
    Ok(Json(json!({
        "runs": runs.iter().map(run_json).collect::<Vec<_>>(),
        "limit": limit,
        "offset": offset,
    })))
}

/// POST /api/v1/runs/:id/revisions
///
/// A member that is absent keeps its value and one that is `null` clears it.
/// The new values and their signed record land together.
pub async fn revise_run(
    RequireScopeWrite(auth): RequireScopeWrite,
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<ReviseRunRequest>,
) -> Result<Json<Value>, ApiError> {
    let author = caller_author(&viewer, req.agent_id, "a run")?;
    check_text("reason", &req.reason, MAX_REASON)?;
    let by = recording(&state, &auth, author, Some(&req.reason))?;
    if req.conditions.is_none()
        && req.operator_agent_ids.is_none()
        && req.controller_agent_id.is_none()
        && req.outcome.is_none()
        && req.outcome_details.is_none()
    {
        return Err(invalid("reason", "the revision names nothing to change"));
    }
    check_fields(&RunFields {
        conditions: req.conditions.clone().flatten(),
        operator_agent_ids: req.operator_agent_ids.clone().flatten(),
        controller_agent_id: req.controller_agent_id.flatten(),
        outcome: req.outcome.clone().flatten(),
        outcome_details: req.outcome_details.clone().flatten(),
    })?;

    let mut tx = state.write_as(&viewer, "revise_run").await?;
    let run = RunRepository::get(&mut *tx, &viewer, id)
        .await?
        .ok_or_else(|| no_such_run(id))?;
    if !viewer.writable_groups().contains(&run.owner_group_id) {
        return Err(crate::errors::write_refused("run"));
    }
    check_agents(
        &mut tx,
        req.operator_agent_ids.as_ref().and_then(|o| o.as_deref()),
        req.controller_agent_id.flatten(),
    )
    .await?;
    let revised = RunRepository::revise_conn(
        &mut tx,
        id,
        req.expected_revision,
        |now| RunFields {
            conditions: req.conditions.unwrap_or(now.conditions),
            operator_agent_ids: req.operator_agent_ids.unwrap_or(now.operator_agent_ids),
            controller_agent_id: req.controller_agent_id.unwrap_or(now.controller_agent_id),
            outcome: req.outcome.unwrap_or(now.outcome),
            outcome_details: req.outcome_details.unwrap_or(now.outcome_details),
        },
        &by,
    )
    .await
    .map_err(|e| write_failed("Failed to revise the run", e))?;
    match revised {
        None => return Err(no_such_run(id)),
        Some(RevisedRun::Stale(now)) => {
            return Err(ApiError::Conflict {
                reason: format!(
                    "run {id} is at revision {now}, not {}; read it again, nothing was written",
                    req.expected_revision
                ),
            })
        }
        Some(RevisedRun::Revised(_)) => {}
    }
    let run = RunRepository::get(&mut *tx, &viewer, id)
        .await?
        .ok_or_else(|| no_such_run(id))?;
    tx.commit()
        .await
        .map_err(|e| commit_failed("revise_run", e))?;
    Ok(Json(json!({ "run": run_json(&run) })))
}

/// GET /api/v1/runs/:id/revisions
///
/// `revision` is the run's current one. A revision recorded while the run was
/// private stays with its group when the run is published, so a caller may be
/// answered fewer.
///
/// `chain` checks the links between the records ([`chain_json`]). A broken
/// chain is still a `200` with every record: the caller is told what is wrong
/// and keeps what there is. `unbroken` means that the numbers and the links fit
/// together: without signatures it does not show that the records were not all
/// rewritten, and removed LAST records, any number of them or all, leave a whole
/// chain when the run was set back with them. Keep a run's `revision_hash`
/// elsewhere to notice either. Nor does it cover the records' own checks (`content_matches`, `signature_valid`, `matches_run`).
pub async fn list_run_revisions(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(params): Query<ListRevisionsParams>,
) -> Result<Json<Value>, ApiError> {
    let after = params.after.unwrap_or(0);
    let limit = params.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let mut read = crate::routes::open_scoped_read(&state, &viewer, "list_run_revisions").await?;
    let run = RunRepository::get(&mut *read, &viewer, id).await?;
    let (revisions, chain) =
        RunRepository::revisions_conn(&mut read, &viewer, id, after, limit).await?;
    crate::routes::finish_scoped_read(read, "list_run_revisions").await?;
    let run = run.ok_or_else(|| no_such_run(id))?;
    Ok(Json(json!({
        "run_id": id,
        "revision": run.revision,
        "revisions": revisions
            .iter()
            .map(|r| revision_json(r, run.parent_withheld))
            .collect::<Vec<_>>(),
        "chain": chain.as_ref().map(chain_json),
        "limit": limit,
    })))
}

#[cfg(test)]
mod tests {
    use super::{check_conditions, ReviseRunRequest};
    use serde_json::json;

    /// Mutation: `check_conditions` without its arm for a number admits
    /// `{"value": 300}`.
    #[test]
    fn a_condition_is_a_value_and_a_number_has_a_unit() {
        for good in [
            json!({}),
            json!({"t": {"value": 300, "unit": "K"}, "gas": {"value": "argon"}}),
            json!({"ph": {"value": 7.4, "unit": "[pH]"}, "wet": {"value": false}}),
        ] {
            assert!(check_conditions(&good).is_ok(), "{good}");
        }
        for bad in [
            json!([]),
            json!({"t": 300}),
            json!({"t": {"unit": "K"}}),
            json!({"t": {"value": null, "unit": "K"}}),
            json!({"t": {"value": 300}}),
            json!({"t": {"value": 300, "unit": ""}}),
            json!({"t": {"value": 300, "unit": "deg C"}}),
            json!({"t": {"value": 300, "unit": "\u{b0}C"}}),
            json!({"t": {"value": 300, "unit": 1}}),
            json!({"t": {"value": "a\u{0}b"}}),
        ] {
            assert!(check_conditions(&bad).is_err(), "{bad}");
        }
    }

    /// Mutation: `outcome` without `present` reads `null` as absent.
    #[test]
    fn an_absent_member_keeps_and_a_null_one_clears() {
        let r: ReviseRunRequest = serde_json::from_value(json!({
            "expected_revision": 1, "reason": "typo", "outcome": null
        }))
        .expect("parses");
        assert_eq!(r.outcome, Some(None));
        assert_eq!(r.conditions, None);
        assert!(serde_json::from_value::<ReviseRunRequest>(json!({
            "expected_revision": 1, "reason": "typo", "protocol": "x"
        }))
        .is_err());
    }
}
