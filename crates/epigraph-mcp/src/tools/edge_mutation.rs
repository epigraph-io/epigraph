//! `patch_edge` / `delete_edge` — MCP wrappers for the edge lifecycle
//! mutations that previously existed only as HTTP routes.
//!
//! Counterparts to `epigraph-api::routes::edges::patch_edge` and
//! `epigraph-api::routes::edges::delete_edge`. Before these tools, an MCP-only
//! agent could **create** edges (`link_epistemic`, `link_hierarchical`,
//! `link_alternative`) but could never retire or remove one: the only way to
//! act on a self-diagnosed mislabeled edge was raw OAuth + `curl` against
//! `PATCH`/`DELETE /api/v1/edges/:id`, which the scheduled-agent workflows
//! forbid. Backlog claim `450236b0-f2f6-4058-9076-54944f4c975d`.
//!
//! # Parity with the HTTP routes
//!
//! Both tools go straight through `EdgeRepository` — the same repo calls the
//! routes make — and reproduce the routes' guards verbatim:
//!
//! * empty patch body (neither `valid_to` nor `properties`) → `INVALID_PARAMS`,
//!   mirroring the route's 400;
//! * non-object `properties` → `INVALID_PARAMS`. This one is load-bearing, not
//!   cosmetic: Postgres evaluates `'{"a":1}'::jsonb || '5'::jsonb` to
//!   `[{"a":1}, 5]`, silently converting the column from object to array. The
//!   repo's shallow-merge `||` relies on object-||-object semantics, so a
//!   non-object patch is a data-corruption path, not a user error;
//! * unknown edge id → `INVALID_PARAMS` naming the id. `DbError::NotFound` is
//!   mapped explicitly rather than through `internal_error`, because
//!   `epigraph-mcp::errors` has no 404 equivalent and an opaque
//!   `INTERNAL_ERROR` is exactly the failure an autonomous agent cannot
//!   recover from.
//!
//! Events mirror the routes' emissions (`edge.updated` always on patch,
//! `edge.retired` additionally when the patch closes the lifecycle window,
//! `edge.deleted` on delete) and travel through
//! `WriteRecord` on the mutation's own transaction —
//! the durable path `link_epistemic` and, since backlog 8fcc36a0, the HTTP
//! routes use too, so both transports write the same `events` rows.
//!
//! # Tenancy
//!
//! Both mutations run on ONE transaction stamped from the write identity (the
//! caller over HTTP, the server's own agent on stdio; batch H-b D1, via
//! `claim_helper::begin_author_stamped_tx`), with their events on the same
//! transaction. READ authority is the CALLER's: before either write, the edge is
//! looked up through the caller's viewer on that transaction
//! (`EdgeRepository::may_be_changed_by`), and an edge the caller cannot see is
//! reported as "not found" with nothing written. A caller who writes for the
//! edge's owner may end or relabel it also when an end is gone or no longer
//! readable to it, as over HTTP; the two answer alike. Before that gate (batch H-a
//! review) neither tool took a viewer, so any `claims:write` caller could
//! retire or relabel an edge touching a server-group-private claim it could not
//! read.
//!
//! WRITE authority is the edge's OWNER (migrations 117/120/482): an edge
//! between two public claims is owned by the group that owns its source claim,
//! so every session that writes for that group patches, retracts and deletes
//! it and nobody else does; a world-owned edge (legacy, principal-less, or structural) is
//! administrative. A write the database refuses on an edge the caller CAN read
//! answers the explicit `not_owner` refusal naming the rule
//! (`errors::edge_not_owner`), never "not found".
//!
//! One relationship is not the edge owner's to change: an `executes` edge whose
//! source is a workflow. A public edge of a PUBLIC workflow is refused to
//! everyone (`WEX01`, migration 413's guard, backlog 526f35fd): a public plan's
//! membership changes only through `delete_step` / `add_step`. Any other (a
//! group-private plan, or a public plan whose step was restricted into a group)
//! needs a live ADMIN of the WORKFLOW's owner group, whichever group owns the
//! edge (`WEX02`, ruling a0d4b610, backlog 8aa55f85). A workflow the caller
//! cannot read answers "not found". The check is in the repo calls both
//! transports make (`EdgeRepository::update_valid_to_and_properties` and
//! `retract_by_id`), and the refusal is a coded `INVALID_REQUEST` here, a 403
//! over HTTP.
//!
//! Closing an edge with a workflow at either end (`valid_to`) asks an HTTP
//! caller for `claims:write` beside the tool's `edges:write`
//! (`workflow_authority::require_workflow_edge_scope`); the HTTP routes ask the
//! same.
//!
//! # `valid_to: "now"`
//!
//! The one deliberate divergence from the HTTP contract. The route takes an
//! RFC3339 timestamp; an LLM-driven MCP client has no wall clock, so
//! requiring one would make the primary use case ("retire this wrong edge")
//! depend on the model guessing the time. `"now"` resolves server-side to
//! the database's `now()` inside the patch transaction: the clock that
//! `EDGE_IN_FORCE`, the BBA withdrawal and the `retired` answer read, and the
//! instant the call's events carry. Any other value must still parse as
//! RFC3339.
//!
//! # The record a call leaves
//!
//! Both tools record through `epigraph_db::WriteRecord`, as the HTTP routes do
//! (backlog 49efaec1): the domain events above and one `provenance_log` row
//! naming the caller's token, on the mutation's own transaction. Over stdio
//! there is no token, hence no row.
//!
//! # BBA cleanup on withdrawal (migration 120)
//!
//! A retract (`delete_edge`), or a patch whose `valid_to` takes the edge out
//! of force, runs `EdgeRepository::withdraw_edge_bbas_conn` in the same
//! transaction: a `cause = 'edge_retract'` deferral (whose re-derivation set
//! the database derives from the caller's own rows) hands every other writer's
//! edge-slot BBAs (`slot_kind = 'edge'`) to the maintenance replay, which removes
//! them and re-derives the affected beliefs (D1: the cross-owner half is
//! administrative), and then the caller's OWN are deleted
//! (`bba_cleanup.deleted`). Before
//! this, a retracted edge's BBA kept moving its target's belief. A future-dated
//! `valid_to` withdraws nothing yet and records nothing.

use chrono::{DateTime, Utc};
use rmcp::model::*;

use crate::errors::{internal_error, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::{DeleteEdgeParams, DeleteEdgeResponse, PatchEdgeParams, PatchEdgeResponse};

use epigraph_db::{DbError, EdgeRepository, WriteRecord};

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

/// A parsed `valid_to`: the literal `"now"`, or an explicit instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValidTo {
    /// Resolved later, from the database clock inside the patch transaction
    /// (see the module doc): the application clock can disagree with it.
    Now,
    At(DateTime<Utc>),
}

impl ValidTo {
    /// The instant to store, given the transaction's `now()`.
    fn at(self, db_now: DateTime<Utc>) -> DateTime<Utc> {
        match self {
            ValidTo::Now => db_now,
            ValidTo::At(t) => t,
        }
    }
}

/// Parse the `valid_to` parameter: the literal `"now"` (case-insensitive,
/// trimmed) is [`ValidTo::Now`]; anything else must be RFC3339.
fn resolve_valid_to(raw: Option<&str>) -> Result<Option<ValidTo>, McpError> {
    let Some(raw) = raw else { return Ok(None) };
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("now") {
        return Ok(Some(ValidTo::Now));
    }
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| Some(ValidTo::At(dt.with_timezone(&Utc))))
        .map_err(|e| {
            invalid_params(format!(
                "valid_to must be an RFC3339 timestamp or the literal \"now\"; got {raw:?} ({e})"
            ))
        })
}

/// Map a repo error to an MCP error, translating `DbError::NotFound` into a
/// caller-actionable `INVALID_PARAMS` instead of an opaque internal error.
fn map_edge_err(e: DbError) -> McpError {
    match e {
        DbError::NotFound { id, .. } => invalid_params(format!("edge {id} not found")),
        e @ DbError::WriteRefused { .. } => crate::errors::db_caller_error(e),
        // The repo's own refusal, e.g. `WEX01` / `WEX02` (a workflow's
        // `executes` edge): a coded `INVALID_REQUEST` whose `data` carries the kind and
        // the code, the caller's authority refusal as over HTTP (403).
        DbError::Refused { kind, message } => crate::errors::refused(kind, message),
        other => internal_error(other),
    }
}

pub async fn patch_edge(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: PatchEdgeParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    do_patch_edge(server, viewer, params, auth).await
}

/// Map a refused write on a VISIBLE edge to the explicit `not_owner` refusal
/// (the rule named: another writer's edge, or an administrative one), and every
/// other repo error through [`map_edge_err`]. Reads the edge's owner on the
/// same transaction, through the caller's viewer.
async fn refuse_or_map(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    edge_id: uuid::Uuid,
    action: &str,
    e: DbError,
) -> McpError {
    if !matches!(e, DbError::WriteRefused { .. }) {
        return map_edge_err(e);
    }
    match EdgeRepository::refusal_for(&mut *conn, viewer, edge_id).await {
        Ok(Some(refusal)) => crate::errors::edge_not_owner(refusal, edge_id, action),
        Ok(None) => invalid_params(format!("edge {edge_id} not found")),
        Err(read) => internal_error(read),
    }
}

/// The gate both tools apply for the caller, on the write transaction.
async fn require_edge_for_change(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    edge_id: uuid::Uuid,
) -> Result<(), McpError> {
    if EdgeRepository::may_be_changed_by(&mut *conn, viewer, edge_id)
        .await
        .map_err(internal_error)?
    {
        Ok(())
    } else {
        Err(invalid_params(format!("edge {edge_id} not found")))
    }
}

/// Core logic factored out so integration tests can call it directly without
/// round-tripping through the rmcp dispatch layer (mirrors
/// `do_link_epistemic`).
pub async fn do_patch_edge(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    mut params: PatchEdgeParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let edge_id = parse_uuid(&params.edge_id)?;

    if params.valid_to.is_none() && params.properties.is_none() {
        return Err(invalid_params(
            "patch_edge requires at least one of valid_to or properties",
        ));
    }

    // See the module doc: a non-object `properties` turns the JSONB column
    // into an array via `||` with no error from Postgres.
    if let Some(ref props) = params.properties {
        if !props.is_object() {
            return Err(invalid_params("properties must be a JSON object"));
        }
    }
    if let Some(reason) = params
        .properties
        .as_ref()
        .and_then(epigraph_db::reserved_edge_property_refusal)
    {
        return Err(invalid_params(reason));
    }

    let requested_valid_to = resolve_valid_to(params.valid_to.as_deref())?;

    // ONE TRANSACTION, STAMPED FROM THE WRITE IDENTITY (the caller over HTTP, the server's own agent on stdio; batch H-b D1): the UPDATE and
    // both events.
    //
    // The UPDATE used to run on the unstamped pool. `edges_tenancy` then let it
    // reach only a PUBLIC edge (USING) and keep it only if world-owned (WITH
    // CHECK's static arm). A group-owned edge (one touching a group-private claim)
    // read as "not found" on a cleanly-migrated schema. Production reached it only
    // through the orphan `edges_privacy` policy that R3 drops. Stamped, the
    // server agent's own group's edges are reachable too. An edge in another
    // agent's private group is still invisible to this session and reports "not
    // found", with nothing written. Whether a caller should carry write authority
    // into a group this process cannot write is the cross-agent ownership
    // question (#374), not a stamping one.
    //
    // The events used to be separate auto-committing statements after the
    // UPDATE. They now ride the UPDATE's transaction, each SAVEPOINT-wrapped
    // inside `WriteRecord`: a refused event cannot abort the patch, and
    // no `edge.updated` is emitted for a patch that was rolled back.
    let actor = server.write_identity(auth, viewer).await?;
    let actor_id = actor.agent_id();
    let mut tx = crate::claim_helper::begin_author_stamped_tx(server, actor, "patch_edge").await?;
    require_edge_for_change(&mut tx, viewer, edge_id).await?;
    // The transaction's `now()`: `"now"` resolves to it, and `retired` below
    // is judged on it, so a `"now"` retirement is retired by the same clock
    // that reads it (an application-clock instant ahead of the database's
    // stored an edge still in force).
    let now = EdgeRepository::db_now(&mut *tx)
        .await
        .map_err(internal_error)?;
    let valid_to = requested_valid_to.map(|v| v.at(now));
    // Closing a workflow's edge changes the workflow. Types that are not known
    // refuse, with the answer an unknown edge gets.
    if valid_to.is_some() {
        let (source, target) = EdgeRepository::end_types_for_change(&mut tx, viewer, edge_id)
            .await
            .map_err(internal_error)?
            .ok_or_else(|| invalid_params(format!("edge {edge_id} not found")))?;
        crate::tools::workflow_authority::require_workflow_edge_scope(
            auth,
            "patch_edge",
            [&source, &target],
        )?;
    }
    epigraph_db::withhold_patched_link_words_conn(&mut tx, edge_id, params.properties.as_mut())
        .await
        .map_err(internal_error)?;
    // Kept for the provenance row: the repo call below consumes the original.
    let patched_properties = params.properties.clone();
    let mut updated = match EdgeRepository::update_valid_to_and_properties(
        &mut tx,
        edge_id,
        valid_to,
        params.properties,
    )
    .await
    {
        Ok(updated) => updated,
        Err(e) => return Err(refuse_or_map(&mut tx, viewer, edge_id, "patch", e).await),
    };
    // The response is a read of the stored row: an `authored` edge shows its
    // author record to the same audience as REST `GET /api/v1/edges`.
    epigraph_db::AgentDisclosureRepository::redact_authored_edges(
        &mut tx,
        std::slice::from_mut(&mut updated),
    )
    .await
    .map_err(internal_error)?;
    // A patch that took the edge out of force withdraws it: its edge-keyed
    // BBAs are cleaned up in this transaction (migration 120). A future-dated
    // `valid_to` withdraws nothing yet, and the helper records nothing.
    let bba_cleanup = if valid_to.is_some() {
        let cleanup = EdgeRepository::withdraw_edge_bbas_conn(
            &mut tx,
            edge_id,
            epigraph_db::EdgeWithdrawal::Retracted,
            None,
            epigraph_db::EDGE_RETRACT_DEFERRAL_REASON,
        )
        .await
        .map_err(crate::errors::db_caller_error)?;
        cleanup.deferral_event_id.map(|_| cleanup)
    } else {
        None
    };

    // `edge.updated`, `edge.retired` when this call set `valid_to`, and the
    // patch's `provenance_log` row, as `PATCH /api/v1/edges/:id` records them.
    let recorded = crate::write_identity::write_actor(Some(actor_id), auth);
    WriteRecord::edge_patched(
        &mut tx,
        &recorded,
        &updated,
        valid_to,
        patched_properties.as_ref(),
    )
    .await;
    // `retired` reports the ROW, not the request: a properties-only patch of
    // an edge retired earlier is still retired, and a `valid_to` in the future
    // schedules a retirement without taking the edge out of force yet. Judged
    // on the database clock (`now`, read above), the one `EDGE_IN_FORCE` and
    // the BBA withdrawal above read.
    let retired = updated.retired_at(now);
    tx.commit().await.map_err(internal_error)?;

    success_json(&PatchEdgeResponse {
        edge_id: updated.id.to_string(),
        source_id: updated.source_id.to_string(),
        source_type: updated.source_type,
        target_id: updated.target_id.to_string(),
        target_type: updated.target_type,
        relationship: updated.relationship,
        properties: updated.properties,
        valid_from: updated.valid_from.map(|t| t.to_rfc3339()),
        valid_to: updated.valid_to.map(|t| t.to_rfc3339()),
        retired,
        bba_cleanup,
    })
}

pub async fn delete_edge(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: DeleteEdgeParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    do_delete_edge(server, viewer, params, auth).await
}

/// Core logic factored out for direct test invocation (see `do_patch_edge`).
pub async fn do_delete_edge(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: DeleteEdgeParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let edge_id = parse_uuid(&params.edge_id)?;

    // ONE TRANSACTION, STAMPED FROM THE WRITE IDENTITY (the caller over HTTP, the server's own agent on stdio; batch H-b D1): the retraction
    // and its event. Same reasoning as `do_patch_edge`. On the unstamped pool
    // only a public, world-owned edge was retractable on a cleanly-migrated
    // schema. Stamped, the server agent's own group's edges are too, and an edge
    // in another agent's private group still reports "not found" with nothing
    // written (#374 owns whether it should).
    let actor = server.write_identity(auth, viewer).await?;
    let actor_id = actor.agent_id();
    let mut tx = crate::claim_helper::begin_author_stamped_tx(server, actor, "delete_edge").await?;
    require_edge_for_change(&mut tx, viewer, edge_id).await?;

    // `EdgeRepository::delete` reports absence as `Ok(false)`, not
    // `DbError::NotFound`, so the 404-equivalent is raised here. Returning
    // before COMMIT drops `tx`, which rolls back; nothing was written anyway.
    let deleted = match EdgeRepository::retract_by_id(&mut tx, edge_id).await {
        Ok(deleted) => deleted,
        Err(e) => return Err(refuse_or_map(&mut tx, viewer, edge_id, "delete", e).await),
    };
    if !deleted {
        return Err(invalid_params(format!("edge {edge_id} not found")));
    }
    // The owner's retraction withdraws the edge: (a) its own edge-keyed BBAs
    // go now, (b) every other writer's go through the maintenance replay
    // (cause `edge_retract`), both recorded in this transaction (migration
    // 120; D1 makes the cross-owner half administrative).
    let bba_cleanup = EdgeRepository::withdraw_edge_bbas_conn(
        &mut tx,
        edge_id,
        epigraph_db::EdgeWithdrawal::Retracted,
        None,
        epigraph_db::EDGE_RETRACT_DEFERRAL_REASON,
    )
    .await
    .map_err(crate::errors::db_caller_error)?;

    // `edge.deleted` and the retraction's `provenance_log` row, sharing the
    // retraction's fate: a refused one cannot abort it (SAVEPOINTs inside
    // `WriteRecord`).
    let recorded = crate::write_identity::write_actor(Some(actor_id), auth);
    WriteRecord::edge_deleted(&mut tx, &recorded, edge_id).await;
    tx.commit().await.map_err(internal_error)?;

    success_json(&DeleteEdgeResponse {
        edge_id: edge_id.to_string(),
        deleted: true,
        bba_cleanup,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `"now"` is the documented divergence from the HTTP contract — an MCP
    /// client has no wall clock. It is accepted case-insensitively and
    /// tolerant of surrounding whitespace, and resolves to the database
    /// instant it is given, not to the application clock.
    #[test]
    fn valid_to_now_resolves_to_the_database_instant() {
        let db_now = DateTime::parse_from_rfc3339("2001-02-03T04:05:06Z")
            .unwrap()
            .with_timezone(&Utc);
        for literal in ["now", "NOW", "  Now  "] {
            let resolved = resolve_valid_to(Some(literal))
                .expect("\"now\" must be accepted")
                .expect("\"now\" must resolve to Some");
            assert_eq!(resolved, ValidTo::Now, "{literal:?}");
            assert_eq!(resolved.at(db_now), db_now, "{literal:?}");
        }
    }

    /// RFC3339 passes through with its offset normalised to UTC — the caller's
    /// timestamp must not be silently reinterpreted as local time.
    #[test]
    fn valid_to_rfc3339_is_normalised_to_utc() {
        let resolved = resolve_valid_to(Some("2026-01-02T03:04:05+02:00"))
            .expect("RFC3339 must be accepted")
            .expect("must resolve to Some")
            .at(Utc::now());
        assert_eq!(
            resolved.to_rfc3339(),
            "2026-01-02T01:04:05+00:00",
            "a +02:00 offset must be converted to the equivalent UTC instant"
        );
    }

    /// A garbage timestamp must be a caller-fixable INVALID_PARAMS, not an
    /// opaque internal error, and must not be silently coerced to `None`
    /// (which would turn "retire this edge" into a no-op patch).
    #[test]
    fn valid_to_garbage_is_invalid_params() {
        let err = resolve_valid_to(Some("yesterday")).expect_err("garbage must be rejected");
        assert_eq!(err.code, ErrorCode::INVALID_PARAMS);
        assert!(
            err.message.contains("RFC3339"),
            "error must tell the caller the expected format, got: {}",
            err.message
        );
        // A bare date is not a valid instant either.
        assert!(resolve_valid_to(Some("2026-01-02")).is_err());
        // Empty string must not be mistaken for "unset".
        assert!(resolve_valid_to(Some("")).is_err());
    }

    /// Absent `valid_to` stays absent — `COALESCE($2, valid_to)` in the repo
    /// relies on NULL meaning "leave the existing value alone".
    #[test]
    fn valid_to_absent_resolves_to_none() {
        assert!(resolve_valid_to(None).expect("None is valid").is_none());
    }

    /// `DbError::NotFound` must surface as INVALID_PARAMS naming the edge, so
    /// an agent can distinguish "wrong id" from "server broken"; every other
    /// DbError must stay INTERNAL_ERROR.
    #[test]
    fn not_found_maps_to_invalid_params_other_errors_stay_internal() {
        let id = uuid::Uuid::new_v4();
        let err = map_edge_err(DbError::NotFound {
            entity: "edge".to_string(),
            id,
        });
        assert_eq!(err.code, ErrorCode::INVALID_PARAMS);
        assert!(
            err.message.contains(&id.to_string()),
            "not-found message must name the edge id, got: {}",
            err.message
        );

        let other = map_edge_err(DbError::InvalidData {
            reason: "connection reset".to_string(),
        });
        assert_eq!(
            other.code,
            ErrorCode::INTERNAL_ERROR,
            "non-NotFound repo failures must not be reported as caller errors"
        );
    }
}
