//! `evolve_step` — atomic creation of a versioned claim + supersedes/revises edge.
//!
//! See docs/superpowers/specs/2026-05-05-step-level-versioning-design.md §5, §9.9.
//!
//! Use `supersedes` for linear refinement (new claim takes over from parent);
//! use `revises` for a concurrent branch sharing a common ancestor. The new
//! claim shares the same `step_lineage_id` as the parent.

use rmcp::model::{CallToolResult, ContentBlock};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::{internal_error, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::tools::workflow_authority::{
    record_workflow_write, require_workflow_authority, WorkflowGrant,
};
use crate::write_identity::WriteIdentity;
use epigraph_engine::admin_cascade::{self, CascadeCause, CascadeStatus, CascadeTrigger};
use epigraph_engine::retraction_cascade::CascadeReport;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct EvolveStepParams {
    /// (id-mode) Claim being superseded or branched from. Provide this, OR both
    /// `canonical_name` and `step_index` to address the step by name.
    #[serde(default)]
    pub parent_id: String,
    /// (name-mode) Canonical workflow name; with `step_index`, resolves the
    /// parent to the current head of that step's lineage — the same
    /// `executes`-edge walk `report_hierarchical_outcome` uses. Alternative to
    /// `parent_id`.
    #[serde(default)]
    pub canonical_name: Option<String>,
    /// (name-mode) Zero-based step index within the workflow (used with
    /// `canonical_name`).
    #[serde(default)]
    pub step_index: Option<usize>,
    /// Deprecated / ignored: the lineage is derived from the parent claim, so
    /// this is retained only for backward compatibility with older callers.
    #[serde(default)]
    pub step_lineage_id: String,
    /// New step content.
    pub content: String,
    /// "supersedes" (linear refinement) or "revises" (concurrent branch).
    pub edge_type: String,
    /// Optional human-readable rationale.
    pub rationale: Option<String>,
    /// 2 (step) or 3 (operation). Default 2.
    pub level: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct EvolveStepResponse {
    pub claim_id: Uuid,
    pub step_lineage_id: Uuid,
    pub edge_id: Uuid,
    /// `supersedes` only: the Supersede admin cascade that carried the retired
    /// step's edges onto this one (applied, or deferred for the replay), as
    /// `supersede_claim` reports it. Absent for `revises`, which supersedes
    /// nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cascade: Option<CascadeStatus>,
    /// `supersedes` only: the belief re-derivation that cascade ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief_cascade: Option<CascadeReport>,
    /// Whether this call stored the new step's embedding. `false` when a
    /// workflow executing the step's lineage opted out of embedding
    /// (migration 382), in which case no text was sent to the embedder; also
    /// `false` when the best-effort embed stored nothing.
    pub embedded: bool,
}

/// The answer for a parent step that does not exist, shared by the act's
/// `NotFound` and the authority gate's unreadable workflow (backlog c831df4a),
/// so the two cannot be told apart.
fn parent_not_found(id: Uuid) -> McpError {
    invalid_params(format!("parent step {id} not found"))
}

/// `evolve_step_conn`'s refusals for the caller (backlog 769989ae): its
/// `Conflict` (superseding a step that is no longer current) is the caller's
/// to fix, INVALID_PARAMS as name-mode's retired-head refusal is, rather than
/// the INTERNAL_ERROR [`crate::errors::db_caller_error`] gives a variant it
/// does not know. So is its `NotFound`: the parent's `FOR UPDATE` read finds
/// no row both for a `parent_id` that names no claim and for one the caller
/// cannot see, and the two get the same wording (naming only the id the
/// caller sent), so the refusal does not tell them apart, as the HTTP route's
/// 404 does not. Everything else, including `InvalidData` (an edge_type
/// outside the vocabulary), maps as `db_caller_error` maps it.
fn evolve_caller_error(e: epigraph_db::DbError) -> McpError {
    match e {
        // Gave way to another change of the same step: worth sending again.
        e if e.is_deadlock() => crate::errors::deadlock_retry(),
        epigraph_db::DbError::Conflict { reason } => invalid_params(reason),
        // A sealed step (SEAL01, `claim_sealed`); the HTTP twin answers 409.
        epigraph_db::DbError::Refused { kind, message } => crate::errors::refused(kind, message),
        epigraph_db::DbError::NotFound { id, .. } => parent_not_found(id),
        // A parent the caller can READ but not write (backlog 50aa4027): the
        // claims tenancy policy refuses the retire or the successor INSERT at
        // its WITH CHECK (42501, the transaction aborted, nothing written).
        // The same denial class as a WriteRefused, so the same code; the
        // HTTP twin answers 403. Mapped here, not in `db_caller_error`, so no
        // other tool's 42501 changes meaning.
        epigraph_db::DbError::QueryFailed {
            source: sqlx::Error::Database(d),
        } if d.code().as_deref() == Some("42501") => crate::errors::denied(
            "evolve_step: no write authority over the group that owns this step. Nothing was \
             written.",
        ),
        other => crate::errors::db_caller_error(other),
    }
}

pub async fn evolve_step(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: EvolveStepParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let level = params.level.unwrap_or(2);
    if level != 2 && level != 3 {
        return Err(invalid_params(format!(
            "level must be 2 or 3 (got {level})"
        )));
    }
    if params.content.trim().is_empty() {
        return Err(invalid_params("content must not be empty".to_string()));
    }

    // Two addressing modes, exactly one required: id-mode (`parent_id`) or
    // name-mode (`canonical_name` + `step_index`), the latter resolved through
    // the same `executes`-edge walk `report_hierarchical_outcome` uses (#352).
    let parent_uuid = if !params.parent_id.trim().is_empty() {
        if params.canonical_name.is_some() || params.step_index.is_some() {
            return Err(invalid_params(
                "provide EITHER parent_id OR (canonical_name + step_index), not both",
            ));
        }
        parse_uuid(params.parent_id.trim())?
    } else if let (Some(name), Some(idx)) = (params.canonical_name.as_deref(), params.step_index) {
        // On the caller's stamped read, not the plain pool: the step walk's
        // claims and `executes` edges are tenancy-filtered, and an unstamped
        // application session admits public rows only, so a group-private
        // workflow's steps answered "no step" to the group's own members. The
        // read is released before anything below takes a write transaction.
        let mut read = server.read_as(viewer, "evolve_step").await?;
        let resolved = epigraph_db::WorkflowRepository::resolve_step_claim_conn(
            &mut read, viewer, name, idx, true,
        )
        .await
        // `InvalidData` (every head of the step's lineage is retired) is
        // the caller's to fix, not an internal error.
        .map_err(crate::errors::db_caller_error)?;
        drop(read);
        resolved.ok_or_else(|| {
            invalid_params(format!(
                "no step at index {idx} of workflow '{name}' (unknown workflow or index out of range)"
            ))
        })?
    } else {
        return Err(invalid_params(
            "provide a parent step: either `parent_id`, or both `canonical_name` and `step_index`",
        ));
    };
    let identity = server.write_identity(auth, viewer).await?;
    let agent_id = identity.agent_id();
    let parent = epigraph_core::ClaimId::from_uuid(parent_uuid);
    // The step edge is attested at INSERT with the server's key (backlog
    // `dae795f8`), resolved before the act's transaction opens.
    let edge_key = server.edge_signing_key().await?;
    let write_details = |r: &epigraph_db::EvolveStepResult| {
        serde_json::json!({
            "parent_claim_id": parent_uuid,
            "claim_id": r.new_claim_id,
            "step_lineage_id": r.step_lineage_id,
            "edge_type": r.edge_type,
            "level": level,
        })
    };

    // The step claim is written on a transaction STAMPED with its author's
    // viewer, so migration 122's claims trigger sees the writing principal:
    // once the database is armed it refuses a claim written by an application
    // session with no principal, which is what the raw pool is. A server built
    // without a ScopedPool is refused by `begin_author_stamped_tx` with nothing
    // written (backlog 4cbd4192); it used to write on `server.pool.begin()`.
    let (result, cascade, belief_cascade, embed_opt_out) = {
        let mut tx =
            crate::claim_helper::begin_author_stamped_tx(server, identity, "evolve_step").await?;
        let grants = require_lineage_authority_locked(
            server,
            &mut tx,
            auth,
            identity,
            viewer,
            parent_uuid,
            &params.content,
        )
        .await?;
        // The embed opt-out (migration 382) of every workflow executing the
        // lineage, the set the second (locked) authority pass decided on:
        // any one of them opted out, or one this stamp cannot read, and the
        // new step is not embedded.
        let executing: Vec<Uuid> = grants.iter().map(|(w, _)| *w).collect();
        let embed_opt_out =
            epigraph_db::WorkflowRepository::embed_opt_out_any(&mut *tx, &executing)
                .await
                .map_err(|e| {
                    crate::errors::internal_error_logged(
                        "evolve_step: could not read the embed opt-out",
                        e,
                    )
                })?;
        let r = epigraph_db::ClaimRepository::evolve_step_conn(
            &mut tx,
            Some(edge_key),
            parent,
            &params.content,
            &params.edge_type,
            params.rationale.as_deref(),
            level,
            agent_id,
        )
        .await
        .map_err(evolve_caller_error)?;
        record_lineage_writes(&mut tx, auth, identity, &grants, write_details(&r)).await?;
        if params.edge_type != "supersedes" {
            tx.commit().await.map_err(internal_error)?;
            (r, None, None, embed_opt_out)
        } else {
            // A `supersedes` step is a supersession (`claims.supersedes` names
            // the parent), so it runs `supersede_claim`'s cascade: the act
            // above moved no edge, and the retired step's decomposition,
            // argument and support edges belong to other writers, which only
            // the administrative cascade re-points (backlog 8d3b4527). The
            // step-lineage rule in `migrate_superseded_edges` leaves the
            // workflow's `executes` and its `step_follows` / `phase_follows`
            // chain, the lineage's `revises` history and agents' authorship
            // edges on the retired step. The maintenance session is acquired
            // before the act commits; without one the deferral commits with
            // the act, attributed to the principal this transaction is
            // stamped with.
            let trigger = CascadeTrigger::new(
                CascadeCause::Supersede,
                Some(agent_id),
                auth.map(epigraph_engine::admin_cascade::OauthPrincipal::from),
                parent_uuid,
                Some(r.new_claim_id),
            );
            let (mut session, deferred) =
                crate::tools::supersede::admin_session_or_deferral(server, &mut tx, &trigger)
                    .await?;
            tx.commit().await.map_err(internal_error)?;
            // Best-effort, as in `supersede_claim`: the act has committed.
            let (cascade, belief) = match (session.as_mut(), deferred) {
                (Some(session), _) => {
                    let (conn, v) = session.split();
                    admin_cascade::apply_after_supersede(
                        conn,
                        v,
                        viewer,
                        &trigger,
                        parent_uuid,
                        r.new_claim_id,
                    )
                    .await
                }
                (None, status) => (status, CascadeReport::default()),
            };
            (r, Some(cascade), Some(belief), embed_opt_out)
        }
    };

    // The new step is a current claim with no vector: embed it post-commit,
    // best-effort, as `add_step` does (CLAUDE.md "Embedding policy"; backlog
    // 7628ab2c). Stored through the caller, which authored it: a step of a
    // group plan is not readable as public, so the embedder's own store path
    // would store nothing for it. A lineage a workflow that opted out of
    // embedding executes sends no text at all.
    let embedded = !embed_opt_out
        && crate::tools::workflow_ingest::embed_created_workflow_claims(
            server,
            identity,
            &[(result.new_claim_id, params.content.clone())],
        )
        .await
            > 0;

    success_json(&EvolveStepResponse {
        claim_id: result.new_claim_id,
        step_lineage_id: result.step_lineage_id,
        edge_id: result.edge_id,
        cascade,
        belief_cascade,
        embedded,
    })
}

/// [`require_lineage_authority`] serialized against every concurrent
/// `executes` edge into the parent's lineage (backlog bf2e9aa6), on the act's
/// own transaction: AUTHORITY, THEN THE LOCKS, THEN AUTHORITY AGAIN, as
/// `deprecate_workflow` orders it (the REST twin is the same three steps in
/// `routes/workflows.rs::evolve_step`).
///
/// 1. The unlocked pass refuses a caller with no authority before it takes,
///    or queues for, any lock. The dedup locks of the new step
///    (`ClaimRepository::lock_claim_any_visibility`) are then the first ones
///    taken, as `add_step` takes them before its plan.
/// 2. `WorkflowRepository::lock_plans_for_evolve` takes the plan lock that
///    `add_step` and `delete_step` take, for every plan the first pass
///    admitted, so an evolve and an edit of one plan run one after the other.
///    It comes before the lineage lock because those two take the plan first.
/// 3. `WorkflowRepository::lock_step_lineage_for_evolve` locks the parent's
///    row and takes its lineage's advisory lock, which every writer of an
///    `executes` edge holds in share mode until it commits. Read before that
///    lock, the set could miss an edge in flight, and the evolve would change
///    what that workflow runs without authority over it.
/// 4. The set is re-read under the lock and authority decided again; only
///    these grants admit the act and drive [`record_lineage_writes`]. A plan
///    that attached since step 1 is locked too.
async fn require_lineage_authority_locked(
    server: &EpiGraphMcpFull,
    conn: &mut sqlx::PgConnection,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: WriteIdentity,
    viewer: &epigraph_db::visibility::Viewer,
    parent: Uuid,
    new_content: &str,
) -> Result<Vec<(Uuid, WorkflowGrant)>, McpError> {
    let first = require_lineage_authority(server, &mut *conn, auth, caller, viewer, parent).await?;
    epigraph_db::ClaimRepository::lock_claim_any_visibility(
        &mut *conn,
        &epigraph_crypto::ContentHasher::hash(new_content.as_bytes()),
        caller.agent_id(),
    )
    .await
    .map_err(|e| lock_error("evolve_step: could not lock the new step's content", e))?;
    lock_plans(&mut *conn, &first).await?;
    epigraph_db::WorkflowRepository::lock_step_lineage_for_evolve(&mut *conn, parent)
        .await
        .map_err(|e| lock_error("evolve_step: could not lock the step's lineage", e))?;
    let grants =
        require_lineage_authority(server, &mut *conn, auth, caller, viewer, parent).await?;
    lock_plans(&mut *conn, &grants).await?;
    Ok(grants)
}

/// `WorkflowRepository::lock_plans_for_evolve` over the plans of `grants`.
async fn lock_plans(
    conn: &mut sqlx::PgConnection,
    grants: &[(Uuid, WorkflowGrant)],
) -> Result<(), McpError> {
    let plans: Vec<Uuid> = grants.iter().map(|(w, _)| *w).collect();
    epigraph_db::WorkflowRepository::lock_plans_for_evolve(conn, &plans)
        .await
        .map_err(|e| lock_error("evolve_step: could not lock the step's plans", e))
}

/// A lock the evolve did not get: [`crate::errors::deadlock_retry`] when it
/// gave way to another change of the same plan or step, the retryable refusal
/// when it waited too long, else internal (logged, opaque).
fn lock_error(context: &'static str, e: epigraph_db::DbError) -> McpError {
    if e.is_deadlock() {
        return crate::errors::deadlock_retry();
    }
    if e.is_lock_conflict_refusal() {
        return crate::errors::internal_error(e);
    }
    crate::errors::internal_error_logged(context, e)
}

/// Lineage-wide authority: refuse the caller unless it has workflow authority
/// ([`require_workflow_authority`]: a live writer (or admin) of the
/// workflow's owner group, or the audited admin arm; since ownership P1 the
/// recorded submitter, its operator and their delegates are no arm) over
/// EVERY workflow that executes the parent's step
/// lineage (`WorkflowRepository::workflows_executing_step_lineage`: the
/// parent and every claim sharing its `step_lineage_id`, retracted `executes`
/// edges included). Evolving a step changes the heads of a lineage those
/// workflows run, so it needs what `add_step` and `delete_step` need, over
/// each of them: a step two workflows execute needs authority over both.
///
/// Runs on the act's own transaction, BEFORE the act, so a refusal writes
/// nothing. Returns each workflow with the grant that admitted the caller, for
/// [`record_lineage_writes`]. A lineage no workflow executes returns none and
/// is unaffected.
///
/// stdio (no token) is checked too (backlog 222289f3): the stdio arm of
/// `workflow_authority.rs` (the caller reads the workflow row on its own stamp
/// and is a live writer of its owner group; there is no admin arm).
///
/// The set is read under the caller's row security, and since migration 219
/// an `executes` edge takes its plan's tenancy, so a group plan reusing a
/// public step is invisible to a non-member, edge and all (as is any plan
/// whose edge or lineage member row security hides, a lineage split across
/// tenancies). The gate therefore also reads
/// `WorkflowRepository::step_lineage_executors` (219's definer: the same set,
/// read unfiltered, for the server only) and runs the same authority check
/// on every workflow the caller's own read did not find, answering any
/// refusal over one exactly as a missing parent, so its id is never handed
/// over. Its arms run as for any other workflow (the stdio arm, which refuses
/// a row the agent cannot read; the audited admin arm over HTTP). See the
/// REST twin, `routes/workflows.rs::require_api_lineage_authority`.
async fn require_lineage_authority(
    server: &EpiGraphMcpFull,
    conn: &mut sqlx::PgConnection,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: WriteIdentity,
    viewer: &epigraph_db::visibility::Viewer,
    parent: Uuid,
) -> Result<Vec<(Uuid, WorkflowGrant)>, McpError> {
    let workflows =
        epigraph_db::WorkflowRepository::workflows_executing_step_lineage(&mut *conn, parent)
            .await
            .map_err(|e| {
                crate::errors::internal_error_logged(
                    "evolve_step: could not read the workflows executing the step's lineage",
                    e,
                )
            })?;
    // A workflow the caller cannot read that executes the lineage (a group
    // plan reusing a public step) is answered as an unknown parent, never by
    // its id (backlog c831df4a).
    let not_found = || parent_not_found(parent);
    // Since migration 219 such a workflow's `executes` edge is hidden from the
    // caller too, so `workflows` above does not hold it: the definer returns
    // the whole set, unfiltered, to the server.
    let every = epigraph_db::WorkflowRepository::step_lineage_executors(&mut *conn, parent)
        .await
        .map_err(|e| {
            crate::errors::internal_error_logged(
                "evolve_step: could not read every workflow executing the step's lineage",
                e,
            )
        })?;
    let hidden: Vec<Uuid> = every
        .into_iter()
        .filter(|w| !workflows.contains(w))
        .collect();
    let mut grants = Vec::with_capacity(workflows.len() + hidden.len());
    for workflow in workflows {
        let grant = require_workflow_authority(
            server,
            &mut *conn,
            auth,
            caller,
            viewer,
            workflow,
            "evolve_step",
            epigraph_db::Control::Writer,
            &not_found,
        )
        .await?;
        grants.push((workflow, grant));
    }
    // A workflow the caller did not find: the same arms, but EVERY refusal is
    // the missing-parent answer, even over a row the caller can read (a
    // public plan whose edge onto a hidden lineage member is hidden), so the
    // answer never names it. Internal errors stay internal (logged, opaque).
    for workflow in hidden {
        let grant = require_workflow_authority(
            server,
            &mut *conn,
            auth,
            caller,
            viewer,
            workflow,
            "evolve_step",
            epigraph_db::Control::Writer,
            &not_found,
        )
        .await
        .map_err(|e| {
            if e.code == rmcp::model::ErrorCode::INTERNAL_ERROR {
                e
            } else {
                not_found()
            }
        })?;
        grants.push((workflow, grant));
    }
    Ok(grants)
}

/// Record the write once per workflow [`require_lineage_authority`] admitted
/// the caller over, on the act's own transaction: `workflows.caller_write` for
/// a live writer of the owner group, `workflows.admin_write` for the audited
/// admin arm (`record_workflow_write`). The rows are attributed to the
/// session principal, which here is the caller itself: the step claim is the
/// caller's, written on its own stamp.
async fn record_lineage_writes(
    conn: &mut sqlx::PgConnection,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: WriteIdentity,
    grants: &[(Uuid, WorkflowGrant)],
    details: serde_json::Value,
) -> Result<(), McpError> {
    for (workflow, grant) in grants {
        record_workflow_write(
            &mut *conn,
            auth,
            caller,
            "evolve_step",
            *workflow,
            *grant,
            details.clone(),
        )
        .await?;
    }
    Ok(())
}

fn success_json<T: Serialize>(value: &T) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}
