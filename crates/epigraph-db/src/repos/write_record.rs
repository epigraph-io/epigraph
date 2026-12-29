//! The one record a write leaves, whichever front end it came through
//! (backlog 49efaec1).
//!
//! HTTP routes and MCP tools used to record the same write differently: every
//! MCP call left a `tool.invoked` event naming its caller and an HTTP write
//! left none, while an HTTP write appended a `provenance_log` row and an MCP
//! write did not. Both now call this module, so a covered write leaves
//!
//! 1. the caller's `tool.invoked` event ([`WriteRecord::record_call`]), before the
//!    write and whatever becomes of it;
//! 2. the domain events (`edge.added`; `edge.updated` and `edge.retired`;
//!    `edge.deleted`; a claim's `claim.created`, which `ClaimRepository`
//!    publishes itself, and `claim.updated` for a patch that changed
//!    something), on the write's own transaction;
//! 3. one `provenance_log` row, on that transaction too.
//!
//! # Best-effort, and it shares the write's fate
//!
//! Each statement of 2 and 3 runs under its own SAVEPOINT: a refused one is
//! logged and rolled back alone, so it never costs the caller its write, and
//! a write that rolls back leaves none of them. The refusal that does happen
//! is migration 421's: a co-owned edge's row is admitted only to a session in
//! BOTH of its groups.
//!
//! One exception: [`WriteRecord::claim_patched`] hands a refused row back,
//! because `PATCH /api/v1/claims/:id` commits a patch and its row together or
//! not at all. MCP `patch_claim` logs it and keeps the patch.
//!
//! # A write with no token leaves no `provenance_log` row
//!
//! `submitted_by` and `principal_id` reference `oauth_clients`, so a stdio MCP
//! server, whose caller presents no token, has nothing to put there. Its
//! writes keep the two events ([`WriteActor::credential`] is `None`).
//!
//! # Coverage
//!
//! - Edges: create, patch and delete.
//! - Claim create: `POST /api/v1/claims` and `POST /api/v1/submit/packet`; MCP
//!   `submit_claim`, `batch_submit_claims`, `memorize` and the resolution claim
//!   of `resolve_backlog_item`.
//! - Claim patch: `PATCH /api/v1/claims/:id`; MCP `patch_claim`.
//!
//! A write of labels alone (`PATCH /api/v1/claims/:id/labels`, MCP
//! `update_labels`) leaves no `provenance_log` row and no `claim.updated` on
//! either front end. The
//! other claim creators (conventions, the docket, resolutions, workflows,
//! document ingest) do not use this module.

use uuid::Uuid;

use super::claim::PatchClaimDiff;
use super::edge::EdgeRow;
use super::event::EventRepository;
use super::provenance::{ProvenanceRepository, AUTO_POLICY_AUTHORIZER_ID};
use crate::errors::DbError;

/// The token a write was made with, as `provenance_log` records it.
///
/// Built from an `AuthContext` by
/// `epigraph_service::write_identity::write_actor`, the one place that
/// says which of a token's ids is the principal.
#[derive(Debug, Clone, Copy)]
pub struct WriteCredential<'a> {
    /// `submitted_by`: the OAuth client.
    pub client_id: Uuid,
    /// `principal_id`: the client's owner, or the client itself.
    pub principal_id: Uuid,
    pub token_jti: Uuid,
    pub scopes: &'a [String],
}

/// Who made a write.
#[derive(Debug, Clone, Copy)]
pub struct WriteActor<'a> {
    /// The `agents.id` the domain events name.
    pub agent_id: Option<Uuid>,
    /// `None` when no token was presented (stdio).
    pub credential: Option<WriteCredential<'a>>,
}

/// One call to a front end, for its `tool.invoked` event.
#[derive(Debug, Clone, Copy)]
pub struct CallRecord<'a> {
    /// The MCP tool, or the HTTP write route's handler.
    pub tool: &'a str,
    /// `stdio` or `http` for an MCP call, [`REST_TRANSPORT`] for an HTTP route.
    pub transport: &'a str,
    pub read_only: bool,
    pub actor_id: Option<Uuid>,
    pub client_id: Option<Uuid>,
}

/// [`CallRecord::transport`] of an HTTP API route. Not `http`, which is an MCP
/// call over the streamable-HTTP listener: `patch_edge` and `delete_edge` name
/// both a route and a tool, and this is what tells them apart.
pub const REST_TRANSPORT: &str = "rest";

/// The write-record writer. See the module doc.
pub struct WriteRecord;

impl WriteRecord {
    /// The caller's `tool.invoked` event, readable only by that caller
    /// ([`EventRepository::ACTOR_PRIVATE_EVENT_TYPES`]).
    ///
    /// Best-effort: a failed INSERT is logged, never returned. On a
    /// transaction it aborts that transaction, so give it one of its own.
    pub async fn record_call<'e, E: sqlx::PgExecutor<'e>>(executor: E, call: &CallRecord<'_>) {
        let payload = serde_json::json!({
            "tool": call.tool,
            "read_only": call.read_only,
            "transport": call.transport,
            "client_id": call.client_id,
        });
        if let Err(e) =
            EventRepository::insert_on(executor, "tool.invoked", call.actor_id, &payload).await
        {
            tracing::warn!(
                tool = call.tool,
                transport = call.transport,
                error = %e,
                "tool.invoked: failed to persist the call event"
            );
        }
    }

    /// An edge this transaction INSERTED, as stored. Never for a dedup hit:
    /// that call created nothing.
    pub async fn edge_created(
        conn: &mut sqlx::PgConnection,
        actor: &WriteActor<'_>,
        edge: &EdgeRow,
    ) {
        let _ = EventRepository::publish_or_log_conn(
            &mut *conn,
            "edge.added",
            actor.agent_id,
            &edge_payload(edge),
        )
        .await;
        let hashed = format!(
            "{}:{}:{}",
            edge.source_id, edge.relationship, edge.target_id
        );
        append_or_log(
            conn,
            actor,
            "edge",
            edge.id,
            "create",
            blake3::hash(hashed.as_bytes()).as_bytes(),
            None,
        )
        .await;
    }

    /// An edge this transaction patched. `edge` is the row as it now stands,
    /// `requested_valid_to` and `requested_properties` what the patch set; the
    /// two form the row's `patch_payload`, whose hash is the row's
    /// `content_hash`.
    pub async fn edge_patched(
        conn: &mut sqlx::PgConnection,
        actor: &WriteActor<'_>,
        edge: &EdgeRow,
        requested_valid_to: Option<chrono::DateTime<chrono::Utc>>,
        requested_properties: Option<&serde_json::Value>,
    ) {
        let _ = EventRepository::publish_or_log_conn(
            &mut *conn,
            "edge.updated",
            actor.agent_id,
            &edge_payload(edge),
        )
        .await;
        // The more specific signal: only when the patch set `valid_to`.
        if requested_valid_to.is_some() {
            let _ = EventRepository::publish_or_log_conn(
                &mut *conn,
                "edge.retired",
                actor.agent_id,
                &serde_json::json!({ "edge_id": edge.id, "valid_to": edge.valid_to }),
            )
            .await;
        }
        let diff = serde_json::json!({
            "valid_to": requested_valid_to,
            "properties": requested_properties,
        });
        let hashed = serde_json::to_vec(&diff).unwrap_or_default();
        append_or_log(
            conn,
            actor,
            "edge",
            edge.id,
            "patch",
            blake3::hash(&hashed).as_bytes(),
            Some(&diff),
        )
        .await;
    }

    /// An edge this transaction retracted.
    pub async fn edge_deleted(
        conn: &mut sqlx::PgConnection,
        actor: &WriteActor<'_>,
        edge_id: Uuid,
    ) {
        let _ = EventRepository::publish_or_log_conn(
            &mut *conn,
            "edge.deleted",
            actor.agent_id,
            &serde_json::json!({ "edge_id": edge_id }),
        )
        .await;
        append_or_log(
            conn,
            actor,
            "edge",
            edge_id,
            "delete",
            blake3::hash(edge_id.as_bytes()).as_bytes(),
            None,
        )
        .await;
    }

    /// A claim this transaction INSERTED. Never for a dedup hit: that call
    /// created nothing. `content_digest` is BLAKE3 of the stored content.
    ///
    /// The row only: `ClaimRepository` publishes `claim.created` itself, where
    /// it inserts the claim.
    pub async fn claim_created(
        conn: &mut sqlx::PgConnection,
        actor: &WriteActor<'_>,
        claim_id: Uuid,
        content_digest: &[u8; 32],
    ) {
        append_or_log(
            conn,
            actor,
            "claim",
            claim_id,
            "create",
            content_digest,
            None,
        )
        .await;
    }

    /// A claim this transaction patched. The row's `patch_payload` lists the
    /// fields the patch changed, each with its value before and after (`[]`
    /// when it changed none), and its `content_hash` is that list's.
    ///
    /// A patch that changed something also publishes `claim.updated` with the
    /// claim's id and the NAMES of the changed fields: an event's readers are
    /// not the row's, so the values stay in the row.
    ///
    /// # Errors
    /// The refusal of the row. It is rolled back alone, so the transaction is
    /// still good, and the caller decides whether the patch stands without it.
    pub async fn claim_patched(
        conn: &mut sqlx::PgConnection,
        actor: &WriteActor<'_>,
        claim_id: Uuid,
        diff: &PatchClaimDiff,
    ) -> Result<(), DbError> {
        let payload = claim_patch_payload(diff);
        let changed: Vec<&serde_json::Value> = payload
            .as_array()
            .into_iter()
            .flatten()
            .map(|change| &change["field"])
            .collect();
        if !changed.is_empty() {
            EventRepository::publish_or_log_conn(
                &mut *conn,
                "claim.updated",
                actor.agent_id,
                &serde_json::json!({ "claim_id": claim_id, "changed": changed }),
            )
            .await;
        }
        let hashed = serde_json::to_vec(&payload).unwrap_or_default();
        append(
            conn,
            actor,
            "claim",
            claim_id,
            "patch",
            blake3::hash(&hashed).as_bytes(),
            Some(&payload),
        )
        .await
    }
}

fn edge_payload(edge: &EdgeRow) -> serde_json::Value {
    serde_json::json!({
        "edge_id": edge.id,
        "source_type": edge.source_type,
        "source_id": edge.source_id,
        "target_type": edge.target_type,
        "target_id": edge.target_id,
        "relationship": edge.relationship,
    })
}

fn claim_patch_payload(diff: &PatchClaimDiff) -> serde_json::Value {
    let mut changed = Vec::new();
    if diff.before_trace != diff.after_trace {
        changed.push(serde_json::json!({
            "field": "trace_id",
            "before": diff.before_trace,
            "after": diff.after_trace,
        }));
    }
    if diff.before_props != diff.after_props {
        changed.push(serde_json::json!({
            "field": "properties",
            "before": diff.before_props,
            "after": diff.after_props,
        }));
    }
    // Labels are a set: a new order alone is no change.
    let sorted = |labels: &[String]| {
        let mut labels = labels.to_vec();
        labels.sort();
        labels
    };
    let (before, after) = (sorted(&diff.before_labels), sorted(&diff.after_labels));
    if before != after {
        changed.push(serde_json::json!({
            "field": "labels",
            "before": before,
            "after": after,
        }));
    }
    serde_json::Value::Array(changed)
}

/// [`append`], or a log line saying why not.
async fn append_or_log(
    conn: &mut sqlx::PgConnection,
    actor: &WriteActor<'_>,
    record_type: &str,
    record_id: Uuid,
    action: &str,
    content_hash: &[u8; 32],
    patch_payload: Option<&serde_json::Value>,
) {
    if let Err(e) = append(
        conn,
        actor,
        record_type,
        record_id,
        action,
        content_hash,
        patch_payload,
    )
    .await
    {
        tracing::warn!(record_type, %record_id, action, error = %e, "Failed to record provenance");
    }
}

/// Append a record's `provenance_log` row under a SAVEPOINT, so that a refused
/// row leaves the transaction good. `content_hash` is the row's, 32 bytes.
/// Nothing to do for a write with no token.
async fn append(
    conn: &mut sqlx::PgConnection,
    actor: &WriteActor<'_>,
    record_type: &str,
    record_id: Uuid,
    action: &str,
    content_hash: &[u8; 32],
    patch_payload: Option<&serde_json::Value>,
) -> Result<(), DbError> {
    use sqlx::Acquire as _;

    let Some(credential) = actor.credential else {
        return Ok(());
    };
    let mut sp = conn.begin().await?;
    let appended = ProvenanceRepository::append_conn(
        &mut sp,
        record_type,
        record_id,
        action,
        credential.client_id,
        credential.principal_id,
        &[AUTO_POLICY_AUTHORIZER_ID],
        "auto_policy",
        content_hash,
        &[],
        credential.token_jti,
        credential.scopes,
        patch_payload,
    )
    .await;
    match appended {
        Ok(_) => sp.commit().await?,
        Err(e) => {
            if let Err(rollback) = sp.rollback().await {
                tracing::warn!(
                    record_type,
                    %record_id,
                    action,
                    error = %rollback,
                    "provenance: savepoint not rolled back"
                );
            }
            return Err(e);
        }
    }
    Ok(())
}
