//! HTTP twins of the MCP visibility tools (docs/tenancy/claim-visibility-controls.md,
//! migration 206):
//!
//! * `POST /api/v1/claims/publicize`
//!   `{claim_ids | selection, workflow_ids?, dry_run?, reason}`: group → public,
//!   team admins only (owner decision D-V2), never an operated agent
//!   (migration 242); a workflow's row only when it is named (migration 568);
//! * `POST /api/v1/claims/share-with-team`
//!   `{claim_ids | selection | workflow_id, dry_run?, hull?, group_id, reason}`:
//!   private → a team the caller writes by its own membership, never by an
//!   operated agent (migration 242); a workflow's row moves with its plan
//!   (migration 524);
//! * `POST /api/v1/claims/narrow`
//!   `{claim_ids, workflow_ids?, to: group | private, reason}`, or without
//!   `reason` and with `dry_run: true` to rehearse:
//!   a person takes claims back from public to their group, or from a team
//!   to their home group, admitted when the claims are their own and no
//!   current reader loses them, or inside the undo window of their own
//!   publicize or share (migration 396; refused `SHR11` / `SHR13` otherwise).
//!   Taking a publicize or a share back needs a registered person's own
//!   sign-in, as those acts do (migration 455). The author names such an act
//!   had shown are hidden again unless something else names them (migration
//!   516): `authors` lists them. A document such an act had opened goes back
//!   too, unless something outside the group relies on it (migration 570):
//!   `documents` lists it;
//! * `PUT /api/v1/agents/me/default-group` `{group_id}` | `{private: true}` |
//!   `{}` / `null`: the caller's default (D-V1; private since migration 209);
//! * `PUT /api/v1/agents/:id/default-group`, the same body: the default of an
//!   agent the caller operates through a live, non-retired operator link (or
//!   of the caller itself), migration 209.
//!
//! Publicize and share PREVIEW by default: they act only on `dry_run: false`. Narrow
//! acts by default and previews on `dry_run: true`.
//!
//! A share lets the team read the EARLIER values of everything shared, not only
//! the current text. Earlier versions are included by default; `hull: false`
//! leaves them out, and the shared claims' own old values are still readable
//! then. Undoing the share ends that access.
//!
//! Each runs ONE transaction stamped as the caller (`AppState::write_as`) and
//! calls the migration-206 (or 209) definer on it. The definer makes the authority
//! decision and writes the audit row, so this file and `epigraph-mcp`'s
//! `tools/visibility.rs` cannot disagree about who may do what. A refusal maps
//! by its kind (`ApiError::from(DbError)`: input 400, authority 403, state 409),
//! and a claim the caller cannot read is a 404, exactly as a missing one.

use axum::{
    extract::{Path, State},
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::ApiError;
use crate::state::AppState;
use epigraph_db::{ClaimRepository, DefaultGroupSetting};
use epigraph_engine::visibility_act::{
    self, ActReport, ActTarget, NarrowRun, NarrowTo, Selection, WideningAct,
};

const fn yes() -> bool {
    true
}

/// `POST /api/v1/claims/publicize`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PublicizeClaimsRequest {
    /// 1 to 500 claim ids. All or nothing. Omit when giving `selection`.
    #[serde(default)]
    pub claim_ids: Vec<Uuid>,
    /// Instead of `claim_ids`: a root and the closure walked from it (backlog
    /// 02d9e9a1).
    #[serde(default)]
    pub selection: Option<SelectionRequest>,
    /// At most 500 workflows (any generation) to publish too, whole: every
    /// generation's row, its links, run records and outcome reports. Without
    /// it a workflow whose claims become public stays in its group. Each must
    /// have its whole plan public, by this call or already. May be given
    /// alone. `POST /api/v1/claims/narrow` does not take one back.
    #[serde(default)]
    pub workflow_ids: Vec<Uuid>,
    /// `true` (the default): change nothing, return the plan. `false`: act.
    #[serde(default = "yes")]
    pub dry_run: bool,
    /// Required; recorded in the `claim.publicized` audit event.
    pub reason: String,
}

/// `POST /api/v1/claims/share-with-team`.
///
/// The team will be able to read the earlier values of everything shared (what
/// each edit replaced), not only the current text. Earlier versions are
/// included by default; `hull: false` leaves them out, and the shared claims'
/// own old values are still readable then. Undoing the share ends that access.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ShareClaimsWithTeamRequest {
    /// 1 to 500 private claim ids. All or nothing. Omit when giving
    /// `selection`.
    #[serde(default)]
    pub claim_ids: Vec<Uuid>,
    /// Instead of `claim_ids`: a root and the closure walked from it (backlog
    /// 02d9e9a1).
    #[serde(default)]
    pub selection: Option<SelectionRequest>,
    /// Instead of both: a hierarchical workflow (any generation), shared whole
    /// or not at all: every generation's row, its edges and every plan claim
    /// (migration 524). So do the operation atoms only it uses;
    /// the others are listed in `plan.workflow.operation_atoms_left`.
    #[serde(default)]
    pub workflow_id: Option<Uuid>,
    /// `true` (the default): change nothing, return the plan. `false`: act.
    #[serde(default = "yes")]
    pub dry_run: bool,
    /// `true` (the default): the claims' saved revisions private to the same
    /// home group move with them. `false`: only the claims named. Either way
    /// the team can read the earlier values that edits replaced in every claim
    /// that moves.
    #[serde(default = "yes")]
    pub hull: bool,
    /// The team to move them into.
    pub group_id: Uuid,
    /// Required; recorded in the `claim.shared_with_team` audit event.
    pub reason: String,
}

/// `POST /api/v1/claims/narrow` (migration 396). An unknown field is refused, so
/// that one this build does not know never turns a rehearsal into an act.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NarrowClaimsRequest {
    /// 1 to 500 of the caller's own claim ids. All or nothing. May be empty
    /// with `workflow_ids`.
    #[serde(default)]
    pub claim_ids: Vec<Uuid>,
    /// With `to: private`: workflows the caller's own share moved, to take back
    /// with their claims (`undo.workflow_ids`). Nothing changes if one cannot.
    #[serde(default)]
    pub workflow_ids: Vec<Uuid>,
    /// `group` (leave public, keep the owning group) or `private` (leave a
    /// team, back to the caller's home group).
    pub to: String,
    /// `true`: say what would happen, the author names that would be hidden
    /// included, and change nothing. `false`, the default, acts.
    #[serde(default)]
    pub dry_run: bool,
    /// Why; recorded in the `claim.narrowed` audit event. Required to act, and
    /// refused with `dry_run: true`: a server that does not know `dry_run`
    /// requires a reason, and so refuses a rehearsal instead of acting.
    #[serde(default)]
    pub reason: Option<String>,
}

/// One narrowed claim.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct NarrowClaimsItem {
    pub claim_id: Uuid,
    /// `narrowed`.
    pub outcome: String,
    /// The readers the act removed.
    pub readers_losing: Option<i64>,
    /// `no_reader_loses`, `undo_window` or `undo_no_reader_loses`.
    pub admitted_by: Option<String>,
}

/// The response of `POST /api/v1/claims/narrow`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct NarrowClaimsResponse {
    /// Whether this was a dry run: nothing was changed, and the other fields
    /// say what would happen.
    pub dry_run: bool,
    pub results: Vec<NarrowClaimsItem>,
    /// Saved revisions of these claims still with the wider audience.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub revisions_left_behind: Vec<Uuid>,
    /// The workflows these claims are the plan of: `returned`, still with the
    /// team and why, or still public (`refused_stays_public`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub workflows: Vec<epigraph_db::WorkflowRowOutcome>,
    /// When a workflow's rows moved: whether some of its parts were left out
    /// because the caller may not read them. Never how many, or which.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unreadable_parts_left_out: Option<bool>,
    /// The authors the caller's publicize or share had made readable with these
    /// claims, `{agent_id, outcome, why?, display_name?}`: `hidden`, or `kept`
    /// with why (`epigraph_db::AuthorOutcome`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub authors: Vec<epigraph_db::AuthorOutcome>,
    /// The documents the caller's publicize or share had opened with these
    /// claims, `{paper_id, outcome, why?}`: `returned`, or `kept` with why
    /// (`epigraph_db::DocumentOutcome`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub documents: Vec<epigraph_db::DocumentOutcome>,
}

/// A root claim and the closure to walk from it
/// (`epigraph_engine::visibility_act::Selection`). Every claim reached that
/// the act may move goes with the root; every other is a boundary, reported
/// with its reason, left untouched and not walked through.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SelectionRequest {
    /// The claim to start from.
    pub root: Uuid,
    /// Edge types to follow (default `decomposes_to`, `supports`).
    #[serde(default)]
    pub edge_types: Option<Vec<String>>,
    /// `outgoing` (default), `incoming` or `both`.
    #[serde(default)]
    pub direction: Option<String>,
    /// Edges walked from the root, 0 to 10 (default 3).
    #[serde(default)]
    pub max_depth: Option<u32>,
}

/// `PUT /api/v1/agents/me/default-group` and `PUT /api/v1/agents/:id/default-group`.
///
/// `{"group_id": "<team>"}` sets a team; `{"private": true}` makes the default
/// private (a write that names no visibility lands in the agent's home group,
/// whatever its human's default); `{}`, `{"group_id": null}` or a `null` body
/// clears it, so the agent inherits its live human's default again. Both a
/// group and `private: true` is a 400.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
pub struct SetDefaultGroupRequest {
    /// The team, or `null`.
    #[serde(default)]
    pub group_id: Option<Uuid>,
    /// `true` for a private default (migration 209).
    #[serde(default)]
    pub private: bool,
}

impl SetDefaultGroupRequest {
    fn setting(&self) -> Result<DefaultGroupSetting, ApiError> {
        match (self.group_id, self.private) {
            (Some(_), true) => Err(ApiError::ValidationError {
                field: "private".to_string(),
                reason: "a default is a team (group_id) or private, not both".to_string(),
            }),
            (Some(g), false) => Ok(DefaultGroupSetting::Team(g)),
            (None, true) => Ok(DefaultGroupSetting::Private),
            (None, false) => Ok(DefaultGroupSetting::Clear),
        }
    }
}

/// One claim's outcome.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct VisibilityActItem {
    pub claim_id: Uuid,
    /// `publicized` / `already_public`, or `shared`.
    pub outcome: String,
    /// Set for a saved revision that moved along: the claim it belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision_of: Option<Uuid>,
}

/// The response of both claim acts.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct VisibilityActResponse {
    /// Present for a selection or a dry run: whether this was a dry run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<bool>,
    /// Present for a selection or a dry run: `{selection, claims,
    /// boundaries, capped, effects?}`
    /// (`epigraph_engine::visibility_act::VisibilityPlan`).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub plan: Option<serde_json::Value>,
    /// Empty on a dry run.
    pub results: Vec<VisibilityActItem>,
    /// Whether anything was changed.
    pub changed: bool,
    /// On a dry run, how to go ahead or why the call would be refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    /// The `POST /api/v1/claims/narrow` body (less its reason) that takes the
    /// act back (`epigraph_engine::visibility_act::Undo`).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub undo: Option<visibility_act::Undo>,
    /// Saved revisions the caller reads that the new audience cannot open.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub revisions_left_behind: Vec<Uuid>,
    /// The workflows the act touched: `shared` or `publicized` when the row
    /// moved with its plan, or still in its group and why.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub workflows: Vec<epigraph_db::WorkflowRowOutcome>,
    /// When a workflow's rows moved: whether some of its parts were left out
    /// because the caller may not read them. Never how many, or which.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unreadable_parts_left_out: Option<bool>,
    /// The authors of what moved, `{agent_id, outcome, why?, other_agent_id?,
    /// display_name?}`: `widened`, `merged` or `kept`; on a dry run, what
    /// would happen to them (`epigraph_db::AuthorOutcome`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub authors: Vec<epigraph_db::AuthorOutcome>,
}

/// The response of both default-group routes.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DefaultGroupResponse {
    /// The agent whose default it is.
    pub agent_id: Uuid,
    pub default_group_id: Option<Uuid>,
    /// `true` when the default is private (migration 209).
    pub default_private: bool,
    /// How the caller was admitted: `self`, or `operator` (its live human
    /// operator, through a live operator link).
    pub set_by: String,
    /// `[{group_id, via: own | operator}]`: the teams the agent may write.
    pub writable_teams: Vec<serde_json::Value>,
}

fn require_write(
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

/// Whether the request carries a person's own token.
fn is_own_sign_in(
    auth_ctx: Option<&axum::Extension<crate::middleware::bearer::AuthContext>>,
) -> bool {
    auth_ctx.is_some_and(|a| a.0.is_persons_own_token())
}

/// Refuse a request that is not a person making the call themselves
/// (spec ruling R1): a human client's own token, not an agent client's and
/// not a delegated run's. The act's definer then confirms the principal is a
/// registered human operator.
fn require_person(
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    act: &str,
) -> Result<(), ApiError> {
    if is_own_sign_in(auth_ctx.as_ref()) {
        Ok(())
    } else {
        Err(ApiError::from(
            epigraph_db::repos::claim_visibility::not_a_persons_request(act),
        ))
    }
}

fn bounded(ids: &[Uuid]) -> Result<(), ApiError> {
    if ids.is_empty() || ids.len() > 500 {
        return Err(ApiError::ValidationError {
            field: "claim_ids".to_string(),
            reason: "1 to 500 claim ids".to_string(),
        });
    }
    Ok(())
}

/// What the request names: `claim_ids` or a `selection`, exactly one.
fn target_of(
    claim_ids: &[Uuid],
    selection: Option<&SelectionRequest>,
) -> Result<ActTarget, ApiError> {
    match selection {
        None => {
            bounded(claim_ids)?;
            Ok(ActTarget::Ids(claim_ids.to_vec()))
        }
        Some(_) if !claim_ids.is_empty() => Err(ApiError::ValidationError {
            field: "selection".to_string(),
            reason: "give claim_ids or selection, not both".to_string(),
        }),
        Some(sel) => Selection::new(
            sel.root,
            sel.edge_types.as_deref(),
            sel.direction.as_deref(),
            sel.max_depth,
        )
        .map(ActTarget::Selection)
        .map_err(|reason| ApiError::ValidationError {
            field: "selection".to_string(),
            reason,
        }),
    }
}

fn respond(report: ActReport, dry_run: bool) -> Result<Json<VisibilityActResponse>, ApiError> {
    let changed = report.changed();
    let next_step = report.next_step(dry_run);
    let unreadable_parts_left_out = report.unreadable_parts_left_out();
    let plan = report
        .plan
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| ApiError::InternalError {
            message: format!("plan: {e}"),
        })?;
    Ok(Json(VisibilityActResponse {
        dry_run: plan.as_ref().map(|_| dry_run),
        plan,
        results: report
            .results
            .into_iter()
            .map(|o| VisibilityActItem {
                claim_id: o.claim_id,
                outcome: o.outcome,
                revision_of: o.revision_of,
            })
            .collect(),
        changed,
        next_step,
        undo: report.undo,
        revisions_left_behind: report.revisions_left_behind,
        unreadable_parts_left_out,
        workflows: report.workflows,
        authors: report.authors,
    }))
}

/// A widening act's failure: a refusal or database error as every
/// visibility route maps it, a failed cached-belief refold as a 500 (the
/// transaction is dropped, so nothing was changed).
fn act_error(e: epigraph_engine::visibility_act::VisibilityActError) -> ApiError {
    match e {
        epigraph_engine::visibility_act::VisibilityActError::Db(e) => ApiError::from(e),
        epigraph_engine::visibility_act::VisibilityActError::Cache(message) => {
            ApiError::InternalError { message }
        }
    }
}

/// `POST /api/v1/claims/publicize`: by `claim_ids`, or by a `selection`
/// walked from a root (backlog 02d9e9a1); `dry_run`, the default, returns the
/// plan and changes nothing.
///
/// # Errors
/// 400 bad request (or a selection over 500 claims), 404 a claim (or root)
/// the caller cannot read, 403 not a team admin or an operated agent
/// (migration 242), 409 a sealed claim or a named workflow whose plan is not
/// all public; nothing changes on any of them.
pub async fn publicize_claims(
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(body): Json<PublicizeClaimsRequest>,
) -> Result<Json<VisibilityActResponse>, ApiError> {
    require_write(auth_ctx.clone(), "POST /api/v1/claims/publicize")?;
    require_person(auth_ctx, "publicize_claims")?;
    if body.workflow_ids.len() > 500 {
        return Err(ApiError::ValidationError {
            field: "workflow_ids".to_string(),
            reason: "at most 500 workflow ids".to_string(),
        });
    }
    let rows_only =
        !body.workflow_ids.is_empty() && body.claim_ids.is_empty() && body.selection.is_none();
    let target = if rows_only {
        ActTarget::Ids(Vec::new())
    } else {
        target_of(&body.claim_ids, body.selection.as_ref())?
    };
    let mut tx = state.write_as(&viewer, "publicize_claims").await?;
    // The act and the moved claims' cached-belief refold, in this transaction
    // (`epigraph_engine::visibility_act`; backlog 31285392).
    let report = visibility_act::publicize_with_workflows(
        &mut tx,
        &viewer,
        &target,
        &body.workflow_ids,
        &body.reason,
        body.dry_run,
    )
    .await
    .map_err(act_error)?;
    // A dry run changes nothing: its transaction is dropped, not committed.
    let done = if body.dry_run {
        tx.rollback().await
    } else {
        tx.commit().await
    };
    done.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit: {e}"),
    })?;
    respond(report, body.dry_run)
}

/// `POST /api/v1/claims/narrow` (migration 396, backlog c83619e4): the
/// definer decides who may narrow what; this route stamps the caller and
/// says whether the request is the person's own, which taking back a share or
/// a publicize needs.
///
/// # Errors
/// 400 bad request, 404 a claim the caller cannot read, 403 `SHR11` (current
/// readers would lose it outside the undo window), `SHR13` (built on inside
/// it), not a person, an undo that is not a registered person's own request,
/// neither the caller's claim nor its act, or not a member of its group, 409 a claim not in the state the narrowing leaves or sealed;
/// nothing changes on any of them.
pub async fn narrow_claims(
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(body): Json<NarrowClaimsRequest>,
) -> Result<Json<NarrowClaimsResponse>, ApiError> {
    let own_sign_in = is_own_sign_in(auth_ctx.as_ref());
    require_write(auth_ctx, "POST /api/v1/claims/narrow")?;
    if !body.claim_ids.is_empty() || body.workflow_ids.is_empty() {
        bounded(&body.claim_ids)?;
    }
    let to = NarrowTo::parse(&body.to).ok_or_else(|| ApiError::ValidationError {
        field: "to".to_string(),
        reason: "\"group\" (leave public) or \"private\" (leave a team)".to_string(),
    })?;
    let run = NarrowRun::requested(body.reason.as_deref(), body.dry_run).map_err(|reason| {
        ApiError::ValidationError {
            field: "reason".to_string(),
            reason: reason.to_string(),
        }
    })?;
    let mut tx = state.write_as(&viewer, "narrow_claims").await?;
    let report = visibility_act::narrow_claims(
        &mut tx,
        &viewer,
        &body.claim_ids,
        to,
        run,
        own_sign_in,
        &body.workflow_ids,
    )
    .await
    .map_err(act_error)?;
    let done = if body.dry_run {
        tx.rollback().await
    } else {
        tx.commit().await
    };
    done.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit: {e}"),
    })?;
    Ok(Json(NarrowClaimsResponse {
        dry_run: body.dry_run,
        revisions_left_behind: report.revisions_left_behind,
        unreadable_parts_left_out: epigraph_db::unreadable_parts_left_out(&report.workflows),
        workflows: report.workflows,
        authors: report.authors,
        documents: report.documents,
        results: report
            .results
            .into_iter()
            .map(|o| NarrowClaimsItem {
                claim_id: o.claim_id,
                outcome: o.outcome,
                readers_losing: o.readers_losing,
                admitted_by: o.admitted_by,
            })
            .collect(),
    }))
}

/// `POST /api/v1/claims/share-with-team`
///
/// # Errors
/// As [`publicize_claims`].
pub async fn share_claims_with_team(
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(body): Json<ShareClaimsWithTeamRequest>,
) -> Result<Json<VisibilityActResponse>, ApiError> {
    require_write(auth_ctx.clone(), "POST /api/v1/claims/share-with-team")?;
    require_person(auth_ctx, "share_claims_with_team")?;
    let target = match body.workflow_id {
        None => target_of(&body.claim_ids, body.selection.as_ref())?,
        Some(id) if body.claim_ids.is_empty() && body.selection.is_none() => {
            ActTarget::Workflow(id)
        }
        Some(_) => {
            return Err(ApiError::ValidationError {
                field: "workflow_id".to_string(),
                reason: "give workflow_id, claim_ids or selection, only one of them".to_string(),
            })
        }
    };
    let mut tx = state.write_as(&viewer, "share_claims_with_team").await?;
    let report = visibility_act::act(
        &mut tx,
        &viewer,
        WideningAct::ShareWithTeam {
            group_id: body.group_id,
            hull: body.hull,
        },
        &target,
        &body.reason,
        body.dry_run,
    )
    .await
    .map_err(act_error)?;
    // A dry run changes nothing: its transaction is dropped, not committed.
    let done = if body.dry_run {
        tx.rollback().await
    } else {
        tx.commit().await
    };
    done.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit: {e}"),
    })?;
    respond(report, body.dry_run)
}

/// Set `agent`'s default on one transaction stamped as the caller; the
/// definer decides who may.
async fn set_default_for(
    state: &AppState,
    viewer: &epigraph_db::Viewer,
    agent: Uuid,
    body: Option<SetDefaultGroupRequest>,
) -> Result<Json<DefaultGroupResponse>, ApiError> {
    let setting = body.unwrap_or_default().setting()?;
    let mut tx = state.write_as(viewer, "set_default_group").await?;
    let set_by = ClaimRepository::set_agent_default_conn(&mut tx, agent, setting).await?;
    let teams = ClaimRepository::writable_teams(&mut tx, agent).await?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit: {e}"),
    })?;
    Ok(Json(DefaultGroupResponse {
        agent_id: agent,
        default_group_id: setting.group(),
        default_private: setting.private(),
        set_by,
        writable_teams: teams
            .into_iter()
            .map(|(g, via)| serde_json::json!({"group_id": g, "via": via}))
            .collect(),
    }))
}

/// `PUT /api/v1/agents/me/default-group`
///
/// # Errors
/// 400 for a group together with `private: true`; 403 for a group that is not
/// one of the caller's writable teams.
pub async fn set_default_group(
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(body): Json<Option<SetDefaultGroupRequest>>,
) -> Result<Json<DefaultGroupResponse>, ApiError> {
    require_write(auth_ctx, "PUT /api/v1/agents/me/default-group")?;
    let agent = viewer.principal().ok_or_else(|| ApiError::Unauthorized {
        reason: "a default team belongs to an authenticated agent".to_string(),
    })?;
    set_default_for(&state, &viewer, agent, body).await
}

/// `PUT /api/v1/agents/:id/default-group` (migration 209): the default of an
/// agent the caller operates through a live, non-retired operator link, or of
/// the caller itself.
///
/// # Errors
/// 400 for a group together with `private: true`; 403 when the caller is
/// neither the agent nor its live human operator (whether or not the agent
/// exists), or for a team the AGENT may not write. Nothing changes on either.
pub async fn set_agent_default_group(
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(agent): Path<Uuid>,
    Json(body): Json<Option<SetDefaultGroupRequest>>,
) -> Result<Json<DefaultGroupResponse>, ApiError> {
    require_write(auth_ctx, "PUT /api/v1/agents/:id/default-group")?;
    if viewer.principal().is_none() {
        return Err(ApiError::Unauthorized {
            reason: "setting a default needs an authenticated agent".to_string(),
        });
    }
    set_default_for(&state, &viewer, agent, body).await
}
