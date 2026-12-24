#![allow(clippy::wildcard_imports)]

use rmcp::model::*;

use crate::caller_authority::CallerAuthority;
use crate::errors::{db_caller_error, internal_error, invalid_params, refused, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::*;

use epigraph_db::EventRepository;

/// The overlap window `ListEventsParams::since`'s description names in words
/// ("5 minutes"). A schemars description must be a literal, so this pins the
/// two together: change the window and this stops compiling until the text
/// is updated.
const _: () = assert!(
    epigraph_db::EventCursor::SINCE_OVERLAP_SECS == 300,
    "update ListEventsParams::since's description to the new overlap window"
);

/// List events with optional filtering.
///
/// # Tenancy (PR-09)
///
/// Viewer-scoped via `EventRepository::list_query`: an event whose payload
/// names a claim the viewer cannot read is absent. The payload is not
/// metadata — it carries `claim_id`, `agent_id` and `initial_truth`.
///
/// # Cursor and group filter (backlog 5dbfa597)
///
/// Without `since` this is the "recent events" view it always was (the newest
/// `limit`, newest first). With `since` (and `after_id`) it is the cursor of
/// `GET /api/v1/events`, through the same codec
/// (`epigraph_db::EventCursor::from_parts`) and the same SQL: the OLDEST
/// `limit` events after the cursor, oldest first, plus a `next_cursor` to pass
/// back. That cursor is not commit-ordered and can miss an event that commits
/// late. `after` is the commit-safe one (`EventRepository::list_after`): its
/// `next_cursor` is an opaque string, a consumer that passes it back is served
/// each event exactly once, and `caught_up` (under `after` only) says whether to
/// page again at once. `group_id` narrows to events naming a
/// readable claim of one of the caller's groups.
pub async fn list_events(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ListEventsParams,
) -> Result<CallToolResult, McpError> {
    let actor_id = params
        .actor_id
        .as_ref()
        .map(|s| {
            uuid::Uuid::parse_str(s)
                .map_err(|_| invalid_params(format!("Invalid actor_id UUID: {s}")))
        })
        .transpose()?;
    let group_id = params
        .group_id
        .as_ref()
        .map(|s| {
            uuid::Uuid::parse_str(s)
                .map_err(|_| invalid_params(format!("Invalid group_id UUID: {s}")))
        })
        .transpose()?;
    let since = params
        .since
        .as_ref()
        .map(|s| {
            chrono::DateTime::parse_from_rfc3339(s)
                .map(|t| t.with_timezone(&chrono::Utc))
                .map_err(|_| invalid_params(format!("Invalid since timestamp (RFC 3339): {s}")))
        })
        .transpose()?;
    let after_id = params
        .after_id
        .as_ref()
        .map(|s| {
            uuid::Uuid::parse_str(s)
                .map_err(|_| invalid_params(format!("Invalid after_id UUID: {s}")))
        })
        .transpose()?;
    let cursor = epigraph_db::EventCursor::from_parts(since, after_id).map_err(invalid_params)?;

    let after = params
        .after
        .as_deref()
        .map(str::parse::<epigraph_db::EventAfter>)
        .transpose()
        .map_err(invalid_params)?;

    let query = epigraph_db::EventQuery {
        event_type: params.event_type.as_deref(),
        actor_id,
        group_id,
        cursor,
        max_version: None,
        limit: params.limit.unwrap_or(50).clamp(1, 500),
    };

    let mut read = server.read_as(viewer, "list_events").await?;
    let page = match after {
        Some(after) => EventRepository::list_after(&mut read, viewer, &query, after)
            .await
            .map(|p| {
                (
                    p.events,
                    serde_json::json!(p.next_cursor.to_string()),
                    Some(p.caught_up),
                )
            }),
        None => EventRepository::list_query(&mut *read, viewer, &query)
            .await
            .map(|events| {
                // Under `since` the page is oldest first, so its last event is
                // where the next page starts; an empty page leaves the cursor
                // where it was.
                let next = cursor.map(|c| {
                    events
                        .last()
                        .map_or(c, |e| epigraph_db::EventCursor::after(e.created_at, e.id))
                });
                (events, serde_json::json!(next), None)
            }),
    };
    let (events, next_cursor, caught_up) = page.map_err(|e| match e {
        // A group the caller is not in, or a cursor this log did not issue:
        // the repo's designed refusal, as a caller error with its own text.
        epigraph_db::DbError::Refused { kind, message } => refused(kind, message),
        other => db_caller_error(other),
    })?;

    let results: Vec<serde_json::Value> = events
        .into_iter()
        .map(|e| {
            serde_json::json!({
                "id": e.id,
                "event_type": e.event_type,
                "actor_id": e.actor_id,
                "payload": e.payload,
                "graph_version": e.graph_version,
                "created_at": e.created_at.to_rfc3339(),
            })
        })
        .collect();

    let mut body = serde_json::json!({
        "events": results,
        "total": results.len(),
        "next_cursor": next_cursor,
    });
    if let Some(caught_up) = caught_up {
        body["caught_up"] = caught_up.into();
    }
    Ok(CallToolResult::success(vec![ContentBlock::text(
        body.to_string(),
    )]))
}

/// Publish a manual event.
/// Publish one event to the log.
///
/// # The actor is the caller over HTTP (batch H-b review)
///
/// `actor_id` used to be taken from the caller verbatim on every transport, so
/// an OAuth caller recorded events attributed to ANOTHER agent (measured: one
/// event with `actor_id` = a foreign agent, config A and B). Over the
/// authenticated transport the actor is now the write identity: an omitted
/// `actor_id` defaults to it, and a different one is refused with nothing
/// written. stdio keeps the parameter as given (the batch H-b bar: stdio
/// changes only for #374).
pub async fn publish_event(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: PublishEventParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    if params.event_type.trim().is_empty() {
        return Err(invalid_params("event_type cannot be empty"));
    }
    // Before any identity work, on every transport: a reserved type is the
    // server's own record of a write (the assess route's `claim.assessed`),
    // and a caller-filed one would be trusted as that record.
    if EventRepository::is_reserved_type(&params.event_type) {
        return Err(invalid_params(format!(
            "event_type {:?} is reserved for the server's own records and cannot be \
             published. Nothing was written.",
            params.event_type
        )));
    }

    let requested = params
        .actor_id
        .as_ref()
        .map(|s| {
            uuid::Uuid::parse_str(s)
                .map_err(|_| invalid_params(format!("Invalid actor_id UUID: {s}")))
        })
        .transpose()?;
    let actor_id = if CallerAuthority::of(auth).is_http() {
        let me = server.write_identity(auth, viewer).await?.agent_id();
        if let Some(other) = requested.filter(|a| *a != me) {
            return Err(invalid_params(format!(
                "actor_id {other} is not the calling agent ({me}); over an authenticated \
                 connection an event is attributed to its caller. Omit actor_id or pass your \
                 own. Nothing was written."
            )));
        }
        Some(me)
    } else {
        requested
    };

    let event_id =
        EventRepository::insert(&server.pool, &params.event_type, actor_id, &params.payload)
            .await
            .map_err(internal_error)?;

    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::json!({
            "event_id": event_id,
            "event_type": params.event_type,
        })
        .to_string(),
    )]))
}
