//! Event sourcing endpoints for the epistemic knowledge graph.
//!
//! Provides an append-only event log that records all graph mutations,
//! enabling auditability, replay, and time-travel queries.
//!
//! ## Endpoints
//!
//! - `GET  /api/v1/events`                - Paginated event log with filtering
//! - `POST /api/v1/events`                - Record a new graph event
//! - `GET  /api/v1/graph/snapshot/:version` - Reconstruct graph state at a version
//!
//! ## Design
//!
//! Under the `db` feature the log is the persisted `events` table
//! (`epigraph_db::EventRepository`), the one MCP `list_events` reads too, and
//! every route handler that records an event writes it there (backlog
//! 8fcc36a0). Each event receives a monotonically increasing `graph_version`,
//! which orders [`graph_snapshot`]. Incremental synchronisation through
//! `GET /api/v1/events` (and MCP `list_events`) is by the opaque `after`
//! cursor, which serves each event exactly once. The older `(since, after_id)`
//! cursor is NOT commit-ordered: see [`list_events`] for both contracts.
//!
//! Without `db` there is no table, and the in-memory `EventStore` (a
//! module-level `OnceLock`) is the log. It is compiled ONLY under `not(db)`:
//! a db build used to keep it beside the table as a second, unbounded store
//! that db handlers pushed to, which nothing persisted and every
//! `GET /api/v1/events` rescanned in full.

use crate::errors::ApiError;
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
#[cfg(not(feature = "db"))]
use std::sync::{atomic::AtomicI64, atomic::Ordering, Arc, OnceLock};
#[cfg(not(feature = "db"))]
use tokio::sync::RwLock;
use uuid::Uuid;

// ── Event store singleton ────────────────────────────────────────────────────

/// Module-level singleton so all handlers share the same store: the event
/// log of a build WITHOUT a database.
///
/// Not compiled under `db`, where the log is the `events` table: a handler
/// that records an event writes it through `epigraph_db::EventRepository`
/// (backlog 8fcc36a0), so a db build cannot grow a second, unpersisted store.
#[cfg(not(feature = "db"))]
pub fn global_event_store() -> &'static Arc<EventStore> {
    static STORE: OnceLock<Arc<EventStore>> = OnceLock::new();
    STORE.get_or_init(|| Arc::new(EventStore::new()))
}

// ── Core types ───────────────────────────────────────────────────────────────

/// A single event in the epistemic graph's history.
///
/// Events are immutable once created. The `graph_version` field provides
/// a total ordering that is cheaper to compare than timestamps.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEvent {
    /// Unique identifier for this event
    pub id: Uuid,
    /// The kind of mutation (e.g. "claim.created", "edge.deleted")
    pub event_type: String,
    /// The agent that triggered the event, if attributable
    pub actor_id: Option<Uuid>,
    /// Arbitrary structured payload describing the mutation
    pub payload: serde_json::Value,
    /// Monotonically increasing version counter for ordering
    pub graph_version: i64,
    /// When this event was recorded
    pub created_at: DateTime<Utc>,
}

/// Thread-safe, append-only event store backed by a `Vec`: the no-db build's
/// log (see [`global_event_store`]). Uncapped, which is acceptable only
/// because a no-db build is a development configuration with no durable state.
///
/// The atomic version counter guarantees monotonicity even under
/// concurrent writes (each event gets a unique, increasing version).
#[cfg(not(feature = "db"))]
pub struct EventStore {
    events: RwLock<Vec<GraphEvent>>,
    version_counter: AtomicI64,
}

#[cfg(not(feature = "db"))]
impl EventStore {
    /// Create an empty event store starting at version 0.
    pub fn new() -> Self {
        Self {
            events: RwLock::new(Vec::new()),
            version_counter: AtomicI64::new(0),
        }
    }

    /// Append a new event, assigning it a monotonic version and timestamp.
    pub async fn push(
        &self,
        event_type: String,
        actor_id: Option<Uuid>,
        payload: serde_json::Value,
    ) -> GraphEvent {
        let version = self.version_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let event = GraphEvent {
            id: Uuid::new_v4(),
            event_type,
            actor_id,
            payload,
            graph_version: version,
            created_at: Utc::now(),
        };
        self.events.write().await.push(event.clone());
        event
    }

    /// List events matching the given filter, with pagination.
    pub async fn list(&self, filter: &EventFilter) -> (Vec<GraphEvent>, usize) {
        let events = self.events.read().await;
        let filtered: Vec<&GraphEvent> = events
            .iter()
            .filter(|e| {
                if let Some(ref event_type) = filter.event_type {
                    if e.event_type != *event_type {
                        return false;
                    }
                }
                filter.admits(e.created_at, e.id)
            })
            .collect();
        // Under a cursor, keyset order so `offset`/`limit` page exactly like
        // the table. Without one, insertion (= graph_version) order as before.
        let mut filtered = filtered;
        if filter.since.is_some() {
            filtered.sort_by_key(|e| (e.created_at, e.id));
        }

        let total = filtered.len();
        let offset = filter.offset.unwrap_or(0);
        let limit = filter.limit.unwrap_or(100).min(1000);

        let page: Vec<GraphEvent> = filtered
            .into_iter()
            .skip(offset)
            .take(limit)
            .cloned()
            .collect();

        (page, total)
    }

    /// Return all events with `graph_version <= target_version`.
    pub async fn get_up_to_version(&self, target_version: i64) -> Vec<GraphEvent> {
        let events = self.events.read().await;
        events
            .iter()
            .filter(|e| e.graph_version <= target_version)
            .cloned()
            .collect()
    }

    /// Current graph version (0 if no events recorded).
    pub fn current_version(&self) -> i64 {
        self.version_counter.load(Ordering::SeqCst)
    }
}

#[cfg(not(feature = "db"))]
impl Default for EventStore {
    fn default() -> Self {
        Self::new()
    }
}

// ── Request / Response types ─────────────────────────────────────────────────

/// Query parameters for `GET /api/v1/events`.
#[derive(Debug, Deserialize)]
pub struct EventFilter {
    /// The exactly-once cursor (backlog 5dbfa597): `start`, `now`, or the
    /// string `next_cursor` of an earlier `after` page. See [`list_events`],
    /// "Following the log". A 400 with `since`, `after_id` or `offset`, and in
    /// the no-db build, which has no transactions to order by.
    pub after: Option<String>,
    /// Only return events created at or after this timestamp (INCLUSIVE, and
    /// NOT commit-ordered — see [`list_events`]).
    pub since: Option<DateTime<Utc>>,
    /// Keyset tiebreaker for `since`: with both set, only events whose
    /// `(created_at, id)` is strictly greater than `(since, after_id)` are
    /// returned. The correct polling cursor is the pair
    /// `(since = last.created_at, after_id = last.id)`. Rejected (400) without
    /// `since`.
    pub after_id: Option<Uuid>,
    /// Only return events of this type
    pub event_type: Option<String>,
    /// Only return events whose payload names a claim owned by this group that
    /// the caller can read (backlog 5dbfa597). Must be one of the caller's
    /// groups (403 otherwise); needs the `db` build (400 without it, which has
    /// no groups).
    pub group_id: Option<Uuid>,
    /// Maximum number of events to return (default 100, max 1000)
    pub limit: Option<usize>,
    /// Number of events to skip for pagination
    pub offset: Option<usize>,
}

impl EventFilter {
    /// Whether an event at `(created_at, id)` lies at or after this filter's
    /// cursor. The in-process mirror of the predicate
    /// `epigraph_db::EventRepository::list` applies in SQL — inclusive
    /// `created_at >= since` without `after_id`, the strict keyset
    /// `(created_at, id) > (since, after_id)` with it — so the no-db store
    /// pages exactly as the table does, and the db route's defensive re-check
    /// agrees with the SQL. No `since`: everything is admitted (`after_id`
    /// alone is rejected by the handler).
    pub fn admits(&self, created_at: DateTime<Utc>, id: Uuid) -> bool {
        match (self.since, self.after_id) {
            (None, _) => true,
            (Some(since), None) => created_at >= since,
            (Some(since), Some(after)) => (created_at, id) > (since, after),
        }
    }
}

/// Response body for `GET /api/v1/events`.
#[derive(Debug, Serialize, Deserialize)]
pub struct EventListResponse {
    pub events: Vec<GraphEvent>,
    /// Size of the result before `offset`/`limit`. Under the `db` feature it
    /// is capped by the route's overfetch, so it is NOT a count of every
    /// matching event (see [`list_events`], "Cursor contract").
    pub total: usize,
    /// Where the next page starts, in the shape of the cursor the request
    /// used; MCP `list_events` returns the same. `None` without a cursor (the
    /// newest-first view has no "next").
    #[serde(default)]
    pub next_cursor: Option<EventNextCursor>,
    /// Under `after` only (absent otherwise): whether this page read to the
    /// end of what the log had released. `false` means page again at once,
    /// even if `events` is short or empty. See [`list_events`], "Following the
    /// log".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caught_up: Option<bool>,
}

/// The `next_cursor` of an [`EventListResponse`], as the request paged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EventNextCursor {
    /// Under `after`: an opaque string (`epigraph_db::EventLogCursor`) to pass
    /// back as `after`.
    Log(String),
    /// Under `since`: the strict cursor at the last event served, or the
    /// request's own cursor when the page is empty. Pass it back as `since`
    /// and `after_id`.
    Since(EventListCursor),
}

/// The cursor a [`EventListResponse`] hands back: `{since, after_id}`, the
/// wire form of `epigraph_db::EventCursor` (backlog 5dbfa597). Not opaque, so
/// a consumer can re-read [`EVENTS_SINCE_OVERLAP_SECS`] behind `since`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventListCursor {
    pub since: DateTime<Utc>,
    pub after_id: Option<Uuid>,
}

impl EventListCursor {
    /// The cursor after the last event of `page`, or the request's cursor
    /// (`since`, `after_id`) when the page is empty; `None` without `since`.
    fn next(filter: &EventFilter, page: &[GraphEvent]) -> Option<Self> {
        let since = filter.since?;
        Some(page.last().map_or(
            Self {
                since,
                after_id: filter.after_id,
            },
            |e| Self {
                since: e.created_at,
                after_id: Some(e.id),
            },
        ))
    }
}

/// Request body for `POST /api/v1/events`.
#[derive(Debug, Deserialize)]
pub struct CreateEventRequest {
    /// The event type, one of the caller's own (e.g. "analysis.completed").
    /// A type the server records itself is refused (`EVT01`).
    pub event_type: String,
    /// The agent that triggered the event, if attributable
    pub actor_id: Option<Uuid>,
    /// Arbitrary structured payload
    pub payload: serde_json::Value,
}

/// Response body for `GET /api/v1/graph/snapshot/:version`.
#[derive(Debug, Serialize, Deserialize)]
pub struct SnapshotResponse {
    /// The version this snapshot represents
    pub version: i64,
    /// Current latest version in the store
    pub current_version: i64,
    /// The events at or below the requested version, highest version first, at
    /// most [`MAX_SNAPSHOT_EVENTS`]
    pub events: Vec<GraphEvent>,
    /// Number of events in this snapshot
    pub event_count: usize,
    /// Whether older events were left out: ask again for the version below the
    /// last event's `graph_version`
    pub truncated: bool,
}

/// The most events one [`SnapshotResponse`] carries.
pub const MAX_SNAPSHOT_EVENTS: usize = 1000;

// ── Validation constants ─────────────────────────────────────────────────────

/// Maximum length of an event_type string in bytes.
const MAX_EVENT_TYPE_LENGTH: usize = 200;

/// Maximum payload size in bytes (64 KB, matching claim content limits).
const MAX_PAYLOAD_SIZE: usize = 65_536;

/// How far, in seconds, a `since` poller must re-read BEHIND its cursor (and
/// dedupe by event id) to catch events that became visible after it polled
/// but carry an earlier `created_at` — see [`list_events`], "Cursor contract".
///
/// Meant to be the longest expected write transaction. 300 s is PROVISIONAL
/// (drain U045, operator question Q3): it covers normal MCP/REST write
/// transactions but NOT a large whole-document ingest, whose transaction can
/// run longer than any fixed window. That is why this is a stopgap and not a
/// commit-ordered cursor; a consumer that must not miss events uses `after`
/// instead (see [`list_events`], "Following the log").
pub const EVENTS_SINCE_OVERLAP_SECS: u64 = 300;

// MCP `list_events` names the same window (`epigraph_db::EventCursor`).
#[cfg(feature = "db")]
const _: () = assert!(EVENTS_SINCE_OVERLAP_SECS == epigraph_db::EventCursor::SINCE_OVERLAP_SECS);

// ── Handlers ─────────────────────────────────────────────────────────────────

/// `GET /api/v1/events` - Paginated, filterable event log.
///
/// Returns events ordered by `(created_at, id)` ascending — NOT by
/// `graph_version`. Supports filtering by `event_type` and the
/// `(since, after_id)` cursor, with `limit`/`offset` pagination. Under `after`
/// the order is the log's own (below).
///
/// # Following the log (`after`, backlog 5dbfa597)
///
/// A consumer that must process every event exactly once pages with `after`:
/// first `start` (from the oldest event) or `now` (no events, only the cursor
/// of the log's current end), then each response's `next_cursor`, an opaque
/// string, unchanged. It may store that string and resume after a restart.
///
/// * Each event the caller may read is served once, whatever order concurrent
///   writers commit in: `epigraph_db::EventRepository::list_after` says why.
/// * An event waits until every older write transaction on the database
///   cluster has ended, so one long write transaction delays the feed. It
///   does not lose events.
/// * `caught_up` says when to wait. `false`: page again at once from
///   `next_cursor`, even if this page is short or EMPTY. A page examines at
///   most `epigraph_db::EventRepository::LOG_SCAN_BUDGET` events, so a filter
///   that matches little moves through the log over many such pages. `true`:
///   everything released has been read; poll again later. Newer events may
///   still be waiting behind an open write transaction (above).
/// * An event passed over while hidden from the caller is not served later, even
///   if the claim or edge it names becomes readable.
/// * `next_cursor` is never `null` here. `total` is the page's size.
/// * After a database restore that lost commits, start again from `start` and
///   drop repeats by event id. A cursor from before the restore is refused
///   only until the transaction counter catches up with it, and then silently
///   skips events.
/// * `limit` defaults to 100 and is clamped to `[1, 1000]`. `offset`, `since`
///   and `after_id` are each a 400 beside `after`, as is a cursor this server
///   did not issue.
///
/// # Cursor contract (`since`)
///
/// * `since` alone is INCLUSIVE (`created_at >= since`): re-polling with the
///   last event's `created_at` re-serves it, and every event sharing that
///   timestamp. Kept for compatibility.
/// * The correct polling cursor is the pair
///   `(since = last.created_at, after_id = last.id)`, which returns events
///   whose `(created_at, id)` is strictly greater. It pages through a block of
///   events that share one `created_at` (one transaction stamps all of its
///   events with the same `NOW()`), which `since` alone cannot. `after_id`
///   without `since` is a 400.
/// * With a cursor the page is the OLDEST matching events after it (the
///   cursor is applied in SQL, not to an already-truncated newest-N window).
/// * `total` is NOT the number of events after the cursor: it counts the
///   rows fetched before paging, which the route's overfetch caps. To drain a
///   cursor, page until a page comes back shorter than `limit`; do not compare
///   against `total`.
/// * Under a cursor the response carries `next_cursor`, `{since, after_id}`
///   at the last event served (the request's own cursor for an empty page):
///   pass it back as the next request's `since` and `after_id`. MCP
///   `list_events` takes and returns the same cursor through the same codec,
///   `epigraph_db::EventCursor` (backlog 5dbfa597).
///
/// **The cursor is NOT commit-ordered.** An event's `created_at` is its
/// transaction's START time and it becomes visible only at COMMIT, so an event
/// can appear after a poll carrying a timestamp behind a cursor that already
/// moved past it (`epigraph_db::EventRepository::publish_or_log_conn`, "An
/// event's `created_at` is NOT its visibility order"). A consumer that must
/// not miss events uses `after`; one that stays on `since` re-reads an overlap
/// window of
/// [`EVENTS_SINCE_OVERLAP_SECS`] behind its cursor (`since = cursor - W`,
/// paging with `after_id` until a page comes back short) and dedupes by `id`.
/// That window is a stopgap: a transaction longer than it can still be missed.
///
/// # Group filter (backlog 5dbfa597)
///
/// `group_id` keeps only events whose payload names a claim owned by that
/// group which the caller can read (`EventRepository::list_query`). It is one
/// more conjunct beside the claim suppression below, so an event that also
/// names a claim the caller cannot read stays absent. Only one of the
/// caller's own groups may be named: any other is a 403, before anything is
/// read. The no-db build has no groups and answers `group_id` with a 400.
///
/// # Tenancy (PR-09)
///
/// Under `db` the route reads ONE source, the persisted `events` table,
/// through `EventRepository::list`, whose doc states the rule: an event is
/// returned unless some uuid appearing anywhere in its payload names a
/// `claims` row the caller cannot read.
///
/// It used to merge a second, in-process store that `#[cfg(feature = "db")]`
/// handlers pushed to (`edge.added`, `claim.superseded`, `frame.created`,
/// the evidence and community events) and filter that half in Rust with the
/// same uuid scan. Those handlers now write the table (backlog 8fcc36a0), so
/// every event the route serves passes the one SQL rule, and the merge, its
/// full rescan of an uncapped `Vec` on every call and its Rust filter are
/// gone. The no-db build has no claims to hide and serves its store as is.
///
/// This is the HTTP twin of MCP `list_events`; both are fixed in the same
/// change so the two transports agree.
///
/// The signature is deliberately **not** `#[cfg]`-split. `ViewerExtractor` is
/// defined in both configurations (`middleware/bearer.rs` — `epigraph_db::Viewer`
/// under `db`, `NoDbViewer` under `not(db)`, with the same two 401 branches in
/// the same order) precisely so a handler can name it once and branch only its
/// body, per the convention `routes/rag.rs` states verbatim. An earlier revision
/// split the signature on the false premise that the extractor is db-only; the
/// result was a `not(db)` build whose `/api/v1/events` had no authentication
/// precondition at all while the `db` build 401s an `agent_id`-less token —
/// "a strictly weaker second implementation of the same route table", which is
/// the exact divergence `bearer.rs`'s own doc says `NoDbViewer` exists to
/// prevent.
pub async fn list_events(
    State(_state): State<AppState>,
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    Query(filter): Query<EventFilter>,
) -> Result<Json<EventListResponse>, ApiError> {
    // Bound in both configurations so the extractor — and therefore its two
    // 401 branches — runs identically in both. Under `not(db)` the value is a
    // `NoDbViewer` unit and nothing reads it.
    let _ = &viewer;
    let refuse_after = |reason: &str| ApiError::ValidationError {
        field: "after".to_string(),
        reason: reason.to_string(),
    };
    #[cfg(not(feature = "db"))]
    if filter.after.is_some() {
        return Err(refuse_after(
            "after needs the database build; page this server's log with since and after_id",
        ));
    }
    #[cfg(feature = "db")]
    if let Some(after) = &filter.after {
        if filter.since.is_some() || filter.after_id.is_some() {
            return Err(refuse_after(epigraph_db::EventAfter::WITH_SINCE));
        }
        if filter.offset.is_some() {
            return Err(refuse_after(
                "after cannot be combined with offset: pass next_cursor back as after",
            ));
        }
        let after: epigraph_db::EventAfter = after.parse().map_err(refuse_after)?;
        return follow_log(&_state, &viewer, &filter, after).await;
    }
    if filter.after_id.is_some() && filter.since.is_none() {
        return Err(ApiError::ValidationError {
            field: "after_id".to_string(),
            reason: "after_id is a tiebreaker for since and requires it".to_string(),
        });
    }
    #[cfg(feature = "db")]
    {
        let limit = filter.limit.unwrap_or(100).min(1000);
        let offset = filter.offset.unwrap_or(0);
        // The one codec MCP `list_events` uses too; the check above already
        // refused the only input it rejects.
        let cursor = epigraph_db::EventCursor::from_parts(filter.since, filter.after_id).map_err(
            |reason| ApiError::ValidationError {
                field: "after_id".to_string(),
                reason: reason.to_string(),
            },
        )?;

        // 1. Pull from the persisted events table, the ONE source under `db`
        //    (backlog 8fcc36a0). The overfetch below is the window this route
        //    has always read; with `since` the cursor goes INTO the SQL, so the
        //    rows returned are the OLDEST after it (filtering the newest
        //    `overfetch` rows afterwards, the pre-U045 shape, lost the oldest
        //    whenever more than `overfetch` events sat after the cursor).
        let overfetch = (limit.saturating_add(offset)).saturating_mul(2).max(limit);
        //    On the caller's stamped connection: row security on `events` (538)
        //    judges a row by the session's groups.
        let mut read = super::open_scoped_read(&_state, &viewer, "list_events").await?;
        let rows = epigraph_db::EventRepository::list_query(
            &mut *read,
            &viewer,
            &epigraph_db::EventQuery {
                event_type: filter.event_type.as_deref(),
                actor_id: None, // not part of the public filter
                group_id: filter.group_id,
                cursor,
                max_version: None,
                limit: overfetch as i64,
            },
        )
        .await
        .map_err(list_error)?;
        super::finish_scoped_read(read, "list_events").await?;

        let mut events: Vec<GraphEvent> = rows.into_iter().map(GraphEvent::from).collect();

        // 2. Defensive cursor filter. The SQL already applied it; kept so the
        //    page cannot re-serve the cursor's own event if that ever drifts.
        events.retain(|e| filter.admits(e.created_at, e.id));

        // 3. Sort by the keyset `(created_at, id)` ascending: oldest first,
        //    and the same total order the SQL cursor uses, so the next cursor
        //    is the last event's `(created_at, id)`.
        events.sort_by_key(|e| (e.created_at, e.id));

        // 4. Apply offset + limit to the sorted set.
        let total = events.len();
        let events: Vec<GraphEvent> = events.into_iter().skip(offset).take(limit).collect();
        let next_cursor = EventListCursor::next(&filter, &events).map(EventNextCursor::Since);

        Ok(Json(EventListResponse {
            events,
            total,
            next_cursor,
            caught_up: None,
        }))
    }
    #[cfg(not(feature = "db"))]
    {
        // No database, no groups: a group filter has nothing to filter by,
        // and serving the unfiltered log would answer a narrower question
        // with a wider one.
        if filter.group_id.is_some() {
            return Err(ApiError::ValidationError {
                field: "group_id".to_string(),
                reason: "group_id needs the database build; this server has no groups".to_string(),
            });
        }
        let store = global_event_store();
        let (events, total) = store.list(&filter).await;
        let next_cursor = EventListCursor::next(&filter, &events).map(EventNextCursor::Since);
        Ok(Json(EventListResponse {
            events,
            total,
            next_cursor,
            caught_up: None,
        }))
    }
}

/// [`list_events`] under `after`: one page of the log in its own order.
#[cfg(feature = "db")]
async fn follow_log(
    state: &AppState,
    viewer: &epigraph_db::visibility::Viewer,
    filter: &EventFilter,
    after: epigraph_db::EventAfter,
) -> Result<Json<EventListResponse>, ApiError> {
    let limit = filter.limit.unwrap_or(100).clamp(1, 1000);
    let mut read = super::open_scoped_read(state, viewer, "list_events").await?;
    let page = epigraph_db::EventRepository::list_after(
        &mut read,
        viewer,
        &epigraph_db::EventQuery {
            event_type: filter.event_type.as_deref(),
            actor_id: None, // not part of the public filter
            group_id: filter.group_id,
            cursor: None,
            max_version: None,
            limit: limit as i64,
        },
        after,
    )
    .await
    .map_err(list_error)?;
    super::finish_scoped_read(read, "list_events").await?;
    let events: Vec<GraphEvent> = page.events.into_iter().map(GraphEvent::from).collect();
    Ok(Json(EventListResponse {
        total: events.len(),
        events,
        next_cursor: Some(EventNextCursor::Log(page.next_cursor.to_string())),
        caught_up: Some(page.caught_up),
    }))
}

/// A designed refusal (a group the caller is not in: 403; a cursor this log
/// did not issue: 400) keeps the repo's words; anything else is a 500.
#[cfg(feature = "db")]
fn list_error(e: epigraph_db::DbError) -> ApiError {
    match e {
        e @ epigraph_db::DbError::Refused { .. } => ApiError::from(e),
        e => ApiError::InternalError {
            message: format!("Failed to list persisted events: {e}"),
        },
    }
}

#[cfg(feature = "db")]
impl From<epigraph_db::EventRow> for GraphEvent {
    fn from(r: epigraph_db::EventRow) -> Self {
        Self {
            id: r.id,
            event_type: r.event_type,
            actor_id: r.actor_id,
            payload: r.payload,
            graph_version: r.graph_version,
            created_at: r.created_at,
        }
    }
}

/// Every uuid-shaped token anywhere in `payload`'s JSON text.
///
/// The Rust mirror of the `regexp_matches(e.payload::text, '<uuid>', 'g')` in
/// `epigraph_db::EventRepository::list`. Both are deliberately blunt — they
/// scan the *serialised document*, so nested objects, arrays, object keys and
/// uuids quoted inside free text are all found. Over-collecting is the safe
/// direction: a token that names no `claims` row cannot suppress anything,
/// because `ClaimRepository::hidden_claim_ids` returns only ids that exist
/// *and* are invisible.
///
/// Hand-written rather than a `regex` compile, because the shape is fixed: 36
/// characters, hex except for `-` at offsets 8, 13, 18 and 23.
///
/// # The two implementations are not identical, and the asymmetry is the safe
/// # one — do NOT "fix" it
///
/// Postgres `regexp_matches(..., 'g')` returns **non-overlapping** matches: it
/// resumes scanning after the end of each match. This scanner slides over
/// **every** byte offset, so on a long hex-and-dash run it collects overlapping
/// windows that Postgres skips. The Rust set is therefore a **superset** of the
/// SQL set, which means a suppression decided on this scan (the webhook
/// fan-out, below) can only drop MORE events than `EventRepository::list`
/// does — fail-closed.
///
/// Narrowing the Rust side to match Postgres exactly would make that
/// suppression the more permissive of the two, which is the direction that
/// produces a leak. The property to preserve is `rust ⊇ sql`, not `rust == sql`. Both
/// sides are pinned by
/// `payload_uuid_tests::an_over_long_hex_run_yields_its_prefix_in_both_implementations`,
/// which records the Postgres output verbatim.
///
/// ## Scope of that superset property — EXTRACTION only, still
///
/// `rust ⊇ sql` is a claim about which uuids each side *extracts*, and neither
/// PR-24 nor PR-25 changed either scanner. It says nothing about what each side
/// then does with them, and the two sides spent one PR disagreeing about THAT:
/// migration 086 moved `ClaimRepository::hidden_claim_ids` — the suppression
/// step the Rust side uses — inside a `SECURITY DEFINER` frame, while the
/// suppression predicate in `EventRepository::list` still read `claims` directly
/// on both of its arms. That was
/// `F-PR24-event-list-existence-arm-collapses-under-force`, and **PR-25 closed
/// it**: both sides now draw the same authority from the same definer. The
/// scope caveat itself stands — a future change to either suppression step can
/// reopen the gap without touching a scanner, so do not read the paragraph
/// above as covering authority. See the
/// `BOTH ARMS RUN INSIDE A DEFINER FRAME (PR-25)` section on
/// `EventRepository::list`.
///
/// # `pub(crate)` since PR-10 — and the asymmetry above is exactly why
///
/// `routes/webhooks.rs::deliver_event` applies the same rule to the webhook
/// fan-out, now this scanner's only caller (`list_events` used it to filter an
/// in-process store it no longer merges, backlog 8fcc36a0). It shares THIS
/// scanner rather than growing its own, and the
/// paragraph above is the reason that matters rather than being mere tidiness:
/// the fan-out wants the SUPERSET. An extra uuid can only cost it an extra
/// suppression, never an extra delivery, because
/// `ClaimRepository::hidden_claim_ids` returns only ids that name a real row
/// and are invisible. A third hand-rolled scanner would be a third thing to
/// keep on the safe side of `rust ⊇ sql`, and the one that drifted would drift
/// toward delivering.
pub(crate) fn payload_uuids(payload: &serde_json::Value) -> Vec<Uuid> {
    const DASHES: [usize; 4] = [8, 13, 18, 23];
    let text = payload.to_string();
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    if bytes.len() < 36 {
        return out;
    }
    for start in 0..=(bytes.len() - 36) {
        let w = &bytes[start..start + 36];
        let shaped = w.iter().enumerate().all(|(i, &b)| {
            if DASHES.contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
        if shaped {
            if let Ok(id) = std::str::from_utf8(w).unwrap_or("").parse::<Uuid>() {
                out.push(id);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The refusal for an event naming an agent the caller does not speak
/// for. Says nothing about whether that agent exists.
#[cfg(feature = "db")]
const NOT_SPOKEN_FOR: &str =
    "agent_id names an agent the caller does not speak for: activity may be attributed \
     only to the caller itself, or to an agent the caller operates through a live \
     binding; nothing was written";

/// The agent an event is attributed to (backlog 1dea9589): the
/// authenticated caller when the body names none, the named agent when the
/// caller speaks for it (`AgentRepository::speaks_for`: the agent itself, or
/// the human operating it through a live binding, the rule `POST
/// /api/v1/edges` applies to an edge that credits an agent), and `403`
/// otherwise. A delegated run token's principal is the agent it runs as, so
/// it is covered by the first arm. The body's `actor_id` used to
/// be stored as given, so any `claims:write` holder could credit another
/// agent's identity with activity it never performed.
///
/// `conn` is the caller's stamped connection; the binding read is a
/// `SECURITY DEFINER` function that does not depend on the stamp.
#[cfg(feature = "db")]
pub(crate) async fn attributed_agent(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    named: Option<Uuid>,
) -> Result<Uuid, ApiError> {
    let Some(caller) = viewer.principal() else {
        return Err(ApiError::Forbidden {
            reason: "attributed activity needs an authenticated caller".to_string(),
        });
    };
    let Some(named) = named.filter(|n| *n != caller) else {
        return Ok(caller);
    };
    let speaks = epigraph_db::AgentRepository::speaks_for(&mut *conn, caller, &[named]).await?;
    if speaks.contains_key(&named) {
        Ok(named)
    } else {
        Err(ApiError::Forbidden {
            reason: NOT_SPOKEN_FOR.to_string(),
        })
    }
}

/// `POST /api/v1/events` - Record a new graph event.
///
/// Auto-generates `id`, `graph_version` (monotonic), and `created_at`.
/// Validates that `event_type` is non-empty and payload is within size limits.
/// A type the server records itself (`EventRepository::RESERVED_EVENT_TYPES`)
/// is `400` (`EVT01`) with nothing written.
///
/// The event's `actor_id` is the caller when the body names none, and a named
/// actor must be the caller or an agent the caller speaks for
/// (`attributed_agent`, backlog 1dea9589); any other is `403` with
/// nothing written. The body's `actor_id` used to be stored as given.
pub async fn create_event(
    // `claims:write`, checked before the body is parsed (backlog f00d75ab).
    crate::middleware::bearer::RequireScopeWrite(_auth): crate::middleware::bearer::RequireScopeWrite,
    crate::middleware::bearer::ViewerExtractor(_viewer): crate::middleware::bearer::ViewerExtractor,
    State(_state): State<AppState>,
    Json(request): Json<CreateEventRequest>,
) -> Result<Json<GraphEvent>, ApiError> {
    // Validate event_type is non-empty and bounded
    let event_type = request.event_type.trim().to_string();
    if event_type.is_empty() {
        return Err(ApiError::ValidationError {
            field: "event_type".to_string(),
            reason: "event_type cannot be empty".to_string(),
        });
    }
    if event_type.len() > MAX_EVENT_TYPE_LENGTH {
        return Err(ApiError::ValidationError {
            field: "event_type".to_string(),
            reason: format!(
                "event_type exceeds maximum length of {} bytes",
                MAX_EVENT_TYPE_LENGTH
            ),
        });
    }

    // Validate payload size to prevent memory exhaustion
    let payload_str =
        serde_json::to_string(&request.payload).map_err(|e| ApiError::ValidationError {
            field: "payload".to_string(),
            reason: format!("Invalid payload: {e}"),
        })?;
    if payload_str.len() > MAX_PAYLOAD_SIZE {
        return Err(ApiError::ValidationError {
            field: "payload".to_string(),
            reason: format!("Payload exceeds maximum size of {} bytes", MAX_PAYLOAD_SIZE),
        });
    }

    #[cfg(feature = "db")]
    {
        // A reserved type is the server's own record of a write: a caller-filed
        // one would be trusted as that record. Without `db` there is no route
        // that writes one.
        if let Some(reason) = epigraph_db::EventRepository::reserved_type_refusal(&event_type) {
            return Err(ApiError::ValidationError {
                field: "event_type".to_string(),
                reason,
            });
        }
        // Who the event is attributed to, decided on the caller's stamped
        // connection before anything is written. The INSERT itself stays on
        // the pool: row security on `events` (538) accepts one from every
        // session, and nothing is read back.
        let actor_id = {
            let mut read = _state.read_as(&_viewer).await.map_err(|e| {
                tracing::error!(
                    target: "tenancy.scoped_read",
                    error = %e,
                    handler = "create_event",
                    "could not acquire a viewer-stamped connection"
                );
                ApiError::InternalError {
                    message: "Failed to acquire a scoped connection".to_string(),
                }
            })?;
            attributed_agent(&mut read, &_viewer, request.actor_id).await?
        };
        let id = epigraph_db::EventRepository::insert(
            &_state.db_pool,
            &event_type,
            Some(actor_id),
            &request.payload,
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to persist event: {e}"),
        })?;
        let event = GraphEvent {
            id,
            event_type,
            actor_id: Some(actor_id),
            payload: request.payload,
            graph_version: epigraph_db::EventRepository::get_latest_version(&_state.db_pool)
                .await
                .unwrap_or(0),
            created_at: Utc::now(),
        };
        Ok(Json(event))
    }
    #[cfg(not(feature = "db"))]
    {
        // No operator bindings without a database: the caller, or nothing.
        let caller = _auth.agent_id;
        if request.actor_id.is_some_and(|a| Some(a) != caller) {
            return Err(ApiError::Forbidden {
                reason: "actor_id must be the authenticated caller's own agent id, or omitted"
                    .to_string(),
            });
        }
        let store = global_event_store();
        let event = store
            .push(event_type, request.actor_id.or(caller), request.payload)
            .await;
        Ok(Json(event))
    }
}

/// `GET /api/v1/graph/snapshot/:version` - Graph state at a specific version.
///
/// Returns all events with `graph_version <= version`, providing the
/// information needed to reconstruct the graph as it existed at that point.
/// A future enhancement will replay events from periodic checkpoints for
/// efficiency.
///
/// # Tenancy (PR-09)
///
/// Viewer-scoped for the same reason `list_events` is — it replays the same
/// rows through the same repo function, so leaving it unfiltered would have
/// made it the trivial bypass for the filter added one function up.
///
/// Two consequences worth stating, because neither is a tenancy property:
/// `event_count` is now viewer-dependent (it counts the events *this* caller
/// may see, not the events that exist), and an event whose payload names a
/// claim the caller cannot read is absent from the replay. An event naming a
/// uuid that resolves to no `claims` row is deliberately **kept** (an `edge.*`
/// event whose own edge is gone excepted, migration 450) — see
/// `EventRepository::list` — so snapshot fidelity does not depend on
/// referential integrity.
///
/// # There is NO Rust backstop on this path (recorded by PR-25)
///
/// Like `list_events` (which merged an in-process store and filtered it with
/// `ClaimRepository::hidden_claim_ids` until backlog 8fcc36a0 moved every
/// route event into the table), this handler reads the table alone and never
/// reaches a Rust-side filter. The suppression predicate inside
/// `EventRepository::list` is the *entire* tenancy control over the event ROWS
/// this handler returns, and since migration 538 the row policies on `events`
/// state the same rule for the caller's stamped connection. That makes this a
/// third caller of that function — the PR-25 scope recon named only two — and it
/// inherits both halves of the consequence: the repair reaches this route
/// without a code change here, and a binary carrying that repair on a
/// **pre-086** database raises `42883` on every call to this route. Run
/// `epigraph-migrate` first.
///
/// Two scope limits on that "entire tenancy control" sentence, both deliberate:
/// it covers the event rows, NOT `SnapshotResponse.current_version`, which comes
/// from the viewer-less `EventRepository::get_latest_version` and is a single
/// global write counter over the whole log (see that function's doc); and
/// the predicate itself classifies payload uuids against `claims` and, since
/// migration 450, `edges`, so a payload naming a row in another tenanted table
/// is not classified — recorded
/// as `F-PR25-event-suppression-is-claims-keyed-only`.
///
/// # Bounded (backlog 8ec97b71)
///
/// The version bound and the cut to [`MAX_SNAPSHOT_EVENTS`] both run in SQL,
/// newest version first. `truncated` says older events were left out; a caller
/// replaying the whole log asks again for one below the last event's
/// `graph_version`.
///
/// The signature is **not** `#[cfg]`-split; see `list_events`'s doc for why.
pub async fn graph_snapshot(
    State(_state): State<AppState>,
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    Path(version): Path<i64>,
) -> Result<Json<SnapshotResponse>, ApiError> {
    let _ = &viewer;
    if version < 0 {
        return Err(ApiError::ValidationError {
            field: "version".to_string(),
            reason: "Version must be non-negative".to_string(),
        });
    }

    #[cfg(feature = "db")]
    {
        let mut read = super::open_scoped_read(&_state, &viewer, "graph_snapshot").await?;
        let current = epigraph_db::EventRepository::get_latest_version(&mut *read)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to get latest version: {e}"),
            })?;

        if version > current {
            return Err(ApiError::NotFound {
                entity: "graph_version".to_string(),
                id: format!("{version} (current version is {current})"),
            });
        }

        // One more than is served, so a cut snapshot says so.
        let mut rows = epigraph_db::EventRepository::list_query(
            &mut *read,
            &viewer,
            &epigraph_db::EventQuery {
                max_version: Some(version),
                limit: MAX_SNAPSHOT_EVENTS as i64 + 1,
                ..epigraph_db::EventQuery::default()
            },
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to fetch events for snapshot: {e}"),
        })?;
        super::finish_scoped_read(read, "graph_snapshot").await?;
        let truncated = rows.len() > MAX_SNAPSHOT_EVENTS;
        rows.truncate(MAX_SNAPSHOT_EVENTS);
        let events: Vec<GraphEvent> = rows
            .into_iter()
            .map(|r| GraphEvent {
                id: r.id,
                event_type: r.event_type,
                actor_id: r.actor_id,
                payload: r.payload,
                graph_version: r.graph_version,
                created_at: r.created_at,
            })
            .collect();
        let event_count = events.len();

        Ok(Json(SnapshotResponse {
            version,
            current_version: current,
            events,
            event_count,
            truncated,
        }))
    }
    #[cfg(not(feature = "db"))]
    {
        let store = global_event_store();
        let current = store.current_version();

        if version > current {
            return Err(ApiError::NotFound {
                entity: "graph_version".to_string(),
                id: format!("{version} (current version is {current})"),
            });
        }

        let mut events = store.get_up_to_version(version).await;
        events.sort_by_key(|e| std::cmp::Reverse(e.graph_version));
        let truncated = events.len() > MAX_SNAPSHOT_EVENTS;
        events.truncate(MAX_SNAPSHOT_EVENTS);
        let event_count = events.len();

        Ok(Json(SnapshotResponse {
            version,
            current_version: current,
            events,
            event_count,
            truncated,
        }))
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(all(test, not(feature = "db")))]
mod tests {
    use super::*;
    use crate::state::ApiConfig;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use http_body_util::BodyExt;
    use tower::ServiceExt as _;

    /// Build a minimal router with just the event endpoints for testing.
    fn test_router() -> Router {
        let state = AppState::new(ApiConfig::default());
        Router::new()
            .route("/api/v1/events", get(list_events).post(create_event))
            .route("/api/v1/graph/snapshot/:version", get(graph_snapshot))
            .layer(axum::Extension(write_auth()))
            .with_state(state)
    }

    /// What `bearer_auth_middleware` installs for a `claims:write` caller:
    /// `POST` is gated on that scope (backlog f00d75ab).
    fn write_auth() -> crate::middleware::bearer::AuthContext {
        let principal = uuid::Uuid::new_v4();
        crate::middleware::bearer::AuthContext {
            client_id: principal,
            agent_id: Some(principal),
            owner_id: Some(principal),
            client_type: crate::middleware::bearer::ClientType::Service,
            scopes: vec!["claims:write".to_string()],
            jti: uuid::Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        }
    }

    /// Helper: POST an event and return the response status and body as `Vec<u8>`.
    async fn post_event(
        router: &Router,
        event_type: &str,
        payload: serde_json::Value,
    ) -> (StatusCode, Vec<u8>) {
        let body = serde_json::json!({
            "event_type": event_type,
            "actor_id": null,
            "payload": payload,
        });
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/events")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, bytes.to_vec())
    }

    // Because the OnceLock is global, tests that share the same binary
    // share the same store. Each test uses a unique event_type prefix
    // to avoid cross-contamination when filtering.

    #[tokio::test]
    async fn recording_event_increments_graph_version() {
        let router = test_router();

        let (status1, body1) = post_event(
            &router,
            "test.version_increment_1",
            serde_json::json!({"step": 1}),
        )
        .await;
        assert_eq!(status1, StatusCode::OK);
        let event1: GraphEvent = serde_json::from_slice(&body1).unwrap();

        let (status2, body2) = post_event(
            &router,
            "test.version_increment_2",
            serde_json::json!({"step": 2}),
        )
        .await;
        assert_eq!(status2, StatusCode::OK);
        let event2: GraphEvent = serde_json::from_slice(&body2).unwrap();

        assert!(
            event2.graph_version > event1.graph_version,
            "Second event version ({}) should be greater than first ({})",
            event2.graph_version,
            event1.graph_version,
        );
    }

    #[tokio::test]
    async fn listing_events_returns_all_events() {
        let router = test_router();

        // Record a few events with a unique prefix
        post_event(&router, "test.list_all_a", serde_json::json!({"x": 1})).await;
        post_event(&router, "test.list_all_b", serde_json::json!({"x": 2})).await;

        // List without filter
        let request = Request::builder()
            .uri("/api/v1/events")
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let list: EventListResponse = serde_json::from_slice(&body).unwrap();

        // total should be >= 2 (may include events from other tests via shared store)
        assert!(
            list.total >= 2,
            "Expected at least 2 events, got {}",
            list.total
        );
    }

    #[tokio::test]
    async fn listing_with_event_type_filter_works() {
        let router = test_router();
        let unique_type = "test.filter_unique_xyz";

        post_event(&router, unique_type, serde_json::json!({"a": 1})).await;
        post_event(&router, "test.filter_other", serde_json::json!({"b": 2})).await;

        let request = Request::builder()
            .uri(format!("/api/v1/events?event_type={unique_type}"))
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let list: EventListResponse = serde_json::from_slice(&body).unwrap();

        // All returned events must match the filter
        for event in &list.events {
            assert_eq!(event.event_type, unique_type);
        }
        assert!(
            list.total >= 1,
            "Should find at least 1 event of type {unique_type}"
        );
    }

    #[tokio::test]
    async fn listing_with_limit_works() {
        let router = test_router();

        // Ensure at least 3 events exist
        for i in 0..3 {
            post_event(&router, "test.limit_check", serde_json::json!({"i": i})).await;
        }

        let request = Request::builder()
            .uri("/api/v1/events?limit=2")
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let list: EventListResponse = serde_json::from_slice(&body).unwrap();

        assert!(
            list.events.len() <= 2,
            "Limit=2 but got {} events",
            list.events.len()
        );
    }

    /// The no-db build has no groups: a `group_id` filter is a 400, never the
    /// unfiltered log (backlog 5dbfa597).
    #[tokio::test]
    async fn group_id_is_refused_without_the_database() {
        let router = test_router();
        let request = Request::builder()
            .uri(format!("/api/v1/events?group_id={}", Uuid::new_v4()))
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn snapshot_returns_events_up_to_version() {
        let router = test_router();

        // Record events and capture their versions
        let (_, body1) =
            post_event(&router, "test.snapshot_a", serde_json::json!({"v": "a"})).await;
        let event1: GraphEvent = serde_json::from_slice(&body1).unwrap();

        post_event(&router, "test.snapshot_b", serde_json::json!({"v": "b"})).await;

        // Request snapshot at the first event's version
        let request = Request::builder()
            .uri(format!("/api/v1/graph/snapshot/{}", event1.graph_version))
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let snapshot: SnapshotResponse = serde_json::from_slice(&body).unwrap();

        assert_eq!(snapshot.version, event1.graph_version);
        // All returned events should have version <= requested version
        for event in &snapshot.events {
            assert!(
                event.graph_version <= event1.graph_version,
                "Snapshot at version {} should not contain event at version {}",
                event1.graph_version,
                event.graph_version,
            );
        }
    }

    #[tokio::test]
    async fn empty_event_store_returns_empty_list() {
        // The global store may have events from other tests, but filtering
        // by a type that was never used should return empty.
        let router = test_router();
        let request = Request::builder()
            .uri("/api/v1/events?event_type=nonexistent.type.abc123")
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let list: EventListResponse = serde_json::from_slice(&body).unwrap();

        assert!(list.events.is_empty());
        assert_eq!(list.total, 0);
    }

    #[tokio::test]
    async fn create_event_rejects_empty_event_type() {
        let router = test_router();
        let (status, _) = post_event(&router, "   ", serde_json::json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn create_event_rejects_oversized_event_type() {
        let router = test_router();
        let long_type = "x".repeat(MAX_EVENT_TYPE_LENGTH + 1);
        let (status, _) = post_event(&router, &long_type, serde_json::json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn snapshot_rejects_future_version() {
        let router = test_router();
        let request = Request::builder()
            .uri("/api/v1/graph/snapshot/999999999")
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn graph_event_serialization_roundtrip() {
        let event = GraphEvent {
            id: Uuid::new_v4(),
            event_type: "claim.created".to_string(),
            actor_id: Some(Uuid::new_v4()),
            payload: serde_json::json!({"claim_id": "abc"}),
            graph_version: 42,
            created_at: Utc::now(),
        };
        let json = serde_json::to_string(&event).unwrap();
        let roundtripped: GraphEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtripped.event_type, "claim.created");
        assert_eq!(roundtripped.graph_version, 42);
    }

    #[tokio::test]
    async fn event_store_push_assigns_unique_ids() {
        let store = EventStore::new();
        let e1 = store.push("a".into(), None, serde_json::json!({})).await;
        let e2 = store.push("b".into(), None, serde_json::json!({})).await;
        assert_ne!(e1.id, e2.id, "Each event must have a unique id");
        assert_ne!(
            e1.graph_version, e2.graph_version,
            "Each event must have a unique version"
        );
    }
}

// ── payload_uuids unit tests ────────────────────────────────────────────────
//
// `payload_uuids` is hand-rolled (no `regex` compile) and must agree with the
// `regexp_matches(payload::text, '<uuid>', 'g')` in
// `epigraph_db::EventRepository::list`. It is the extraction step of the
// webhook fan-out's visibility rule, which a database test cannot reach, so it
// is pinned here.

#[cfg(all(test, feature = "db"))]
mod payload_uuid_tests {
    use super::payload_uuids;
    use uuid::Uuid;

    #[test]
    fn finds_a_uuid_under_any_key() {
        let a = Uuid::new_v4();
        let v = serde_json::json!({ "winner_id": a.to_string() });
        assert_eq!(payload_uuids(&v), vec![a]);
    }

    /// The blocker this rule exists for: the `conflict.resolved` shape names
    /// three claims and none of them under `claim_id`.
    #[test]
    fn finds_every_uuid_in_a_conflict_resolved_payload() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let v = serde_json::json!({
            "claim_a_id": a.to_string(),
            "claim_b_id": b.to_string(),
            "winner_id": a.to_string(),
        });
        let mut want = vec![a, b];
        want.sort();
        assert_eq!(payload_uuids(&v), want, "all three ids, deduplicated");
    }

    /// `publish_event` and `POST /api/v1/events` accept arbitrary payloads, so
    /// a one-level scan would be a fail-open one nesting level down.
    #[test]
    fn descends_into_nested_objects_and_arrays() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let v = serde_json::json!({
            "outer": { "inner": { "id": a.to_string() } },
            "list": [ { "id": b.to_string() } ],
        });
        let mut want = vec![a, b];
        want.sort();
        assert_eq!(payload_uuids(&v), want);
    }

    /// Deliberately blunt: a uuid quoted inside free text counts. That
    /// over-collects, which is the safe direction — an id naming no `claims`
    /// row cannot suppress anything.
    #[test]
    fn finds_a_uuid_embedded_in_free_text() {
        let a = Uuid::new_v4();
        let v = serde_json::json!({ "goal": format!("reconcile {a} with the log") });
        assert_eq!(payload_uuids(&v), vec![a]);
    }

    #[test]
    fn returns_nothing_for_a_payload_with_no_uuid() {
        let v = serde_json::json!({ "note": "no claim here", "n": 7 });
        assert!(payload_uuids(&v).is_empty());
    }

    /// A near-miss must not be reported, or every event would be dropped the
    /// moment one such string appeared beside a private id.
    #[test]
    fn rejects_strings_that_are_not_uuid_shaped() {
        for bad in [
            "not-a-uuid",
            "12345678-1234-1234-1234-12345678901",  // 35 chars
            "12345678_1234_1234_1234_123456789012", // wrong separators
            "gggggggg-1234-1234-1234-123456789012", // non-hex
        ] {
            let v = serde_json::json!({ "x": bad });
            assert!(
                payload_uuids(&v).is_empty(),
                "{bad} must not be read as a uuid"
            );
        }
    }

    /// An over-long hex-and-dash run DOES yield the 36-character prefix, from
    /// both implementations, and that is the correct outcome to pin.
    ///
    /// The SQL side is `regexp_matches(payload::text, '<uuid>', 'g')` with no
    /// anchors, so Postgres returns the same prefix — verified by hand against
    /// the test database:
    ///
    /// ```sql
    /// SELECT m[1] FROM regexp_matches(
    ///   '{"x": "12345678-1234-1234-1234-1234567890123"}',
    ///   '[0-9a-fA-F]{8}-...-[0-9a-fA-F]{12}', 'g') AS m;
    /// -- 12345678-1234-1234-1234-123456789012
    /// ```
    ///
    /// An earlier draft of this test asserted the opposite (that a 37-character
    /// run yields nothing) and failed. Tightening the Rust side to match that
    /// assertion would have been the wrong fix: it would have made the two
    /// halves of one visibility rule disagree, which is the only property here
    /// that can produce a leak. What matters is that neither side ever
    /// fabricates an id that is not literally present in the payload.
    #[test]
    fn an_over_long_hex_run_yields_its_prefix_in_both_implementations() {
        let v = serde_json::json!({
            "x": "12345678-1234-1234-1234-1234567890123"
        });
        let found = payload_uuids(&v);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].to_string(), "12345678-1234-1234-1234-123456789012");
        assert!(
            v.to_string().contains(&found[0].to_string()),
            "never fabricate an id that is not a substring of the payload"
        );
    }
}

/// The `(since, after_id)` cursor in Rust (drain U045): [`EventFilter::admits`],
/// the mirror of the SQL predicate, in every configuration, and the no-db
/// `EventStore`'s paging over it, which under `not(db)` is the ONLY cursor
/// implementation (the store is not compiled under `db`, backlog 8fcc36a0).
#[cfg(test)]
mod cursor_tests {
    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).expect("valid instant")
    }

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn cursor(since: Option<DateTime<Utc>>, after_id: Option<Uuid>) -> EventFilter {
        EventFilter {
            after: None,
            since,
            after_id,
            event_type: None,
            group_id: None,
            limit: None,
            offset: None,
        }
    }

    fn graph_event(created_at: DateTime<Utc>, id: Uuid) -> GraphEvent {
        GraphEvent {
            id,
            event_type: "t".to_string(),
            actor_id: None,
            payload: serde_json::json!({}),
            graph_version: 1,
            created_at,
        }
    }

    /// `next_cursor` (backlog 5dbfa597): the strict cursor at the page's last
    /// event, the request's own cursor for an empty page, nothing without one.
    #[test]
    fn next_cursor_is_the_last_event_or_the_request_cursor() {
        let page = [graph_event(at(1), id(5)), graph_event(at(2), id(3))];
        assert_eq!(
            EventListCursor::next(&cursor(Some(at(0)), None), &page),
            Some(EventListCursor {
                since: at(2),
                after_id: Some(id(3)),
            })
        );
        assert_eq!(
            EventListCursor::next(&cursor(Some(at(7)), Some(id(9))), &[]),
            Some(EventListCursor {
                since: at(7),
                after_id: Some(id(9)),
            })
        );
        assert_eq!(EventListCursor::next(&cursor(None, None), &page), None);
    }

    /// A store holding `events` exactly as given — fixed timestamps and ids,
    /// in this insertion order — which `EventStore::push` cannot produce.
    #[cfg(not(feature = "db"))]
    fn store_with(events: &[(DateTime<Utc>, Uuid)]) -> EventStore {
        let store = EventStore::new();
        let rows = events
            .iter()
            .enumerate()
            .map(|(i, &(created_at, id))| GraphEvent {
                id,
                event_type: "test.cursor".to_string(),
                actor_id: None,
                payload: serde_json::json!({}),
                graph_version: i as i64 + 1,
                created_at,
            })
            .collect();
        *store.events.try_write().expect("fresh store is unlocked") = rows;
        store
    }

    #[test]
    fn without_since_everything_is_admitted() {
        let f = cursor(None, None);
        assert!(f.admits(at(-1_000), id(0)));
        assert!(f.admits(at(1_000), id(u128::MAX)));
    }

    #[test]
    fn since_alone_is_inclusive_at_its_own_instant() {
        let f = cursor(Some(at(10)), None);
        assert!(f.admits(at(10), id(1)), "an event AT `since` is admitted");
        assert!(f.admits(at(10), id(0)), "whatever its id");
        assert!(f.admits(at(11), id(0)));
        assert!(!f.admits(at(9), id(u128::MAX)), "an earlier event is not");
    }

    #[test]
    fn since_with_after_id_is_a_strict_keyset() {
        let f = cursor(Some(at(10)), Some(id(5)));
        assert!(
            !f.admits(at(10), id(5)),
            "the cursor's own event must not be re-served"
        );
        assert!(
            !f.admits(at(10), id(4)),
            "a lower id at the cursor's instant was already passed"
        );
        assert!(
            f.admits(at(10), id(6)),
            "a higher id at the cursor's instant is next"
        );
        assert!(
            f.admits(at(11), id(0)),
            "any id at a later instant is admitted"
        );
        assert!(
            !f.admits(at(9), id(u128::MAX)),
            "any id at an earlier instant is not"
        );
    }

    /// One transaction stamps all of its events with one `created_at`, so a
    /// same-instant block can be larger than a page. Paging it with the
    /// documented cursor `(since = last.created_at, after_id = last.id)` must
    /// return every event exactly once, in `(created_at, id)` order, although
    /// the store holds them in descending-id insertion order and with a later
    /// event inserted first.
    #[cfg(not(feature = "db"))]
    #[tokio::test]
    async fn keyset_paging_through_a_same_instant_block_serves_each_event_once() {
        let mut rows = vec![(at(20), id(1))];
        rows.extend((1..=7).rev().map(|n| (at(10), id(n * 10))));
        rows.push((at(5), id(99)));
        let store = store_with(&rows);

        let mut served = Vec::new();
        let mut filter = cursor(Some(at(10)), None);
        filter.limit = Some(3);
        for _ in 0..5 {
            let (page, _) = store.list(&filter).await;
            served.extend(page.iter().map(|e| (e.created_at, e.id)));
            let Some(last) = page.last() else { break };
            filter.since = Some(last.created_at);
            filter.after_id = Some(last.id);
            if page.len() < 3 {
                break;
            }
        }

        let mut expected: Vec<_> = (1..=7).map(|n| (at(10), id(n * 10))).collect();
        expected.push((at(20), id(1)));
        assert_eq!(
            served, expected,
            "every event at or after the cursor, once each, in (created_at, id) order"
        );
    }

    /// `offset`/`limit` under a cursor must page over the keyset order, so
    /// consecutive pages neither overlap nor leave a gap.
    #[cfg(not(feature = "db"))]
    #[tokio::test]
    async fn offset_paging_under_a_cursor_follows_keyset_order() {
        let rows: Vec<_> = [(30, 3), (10, 9), (20, 1), (10, 2), (20, 7), (10, 5)]
            .iter()
            .map(|&(s, n)| (at(s), id(n)))
            .collect();
        let store = store_with(&rows);

        let mut served = Vec::new();
        for offset in [0, 2, 4] {
            let mut filter = cursor(Some(at(10)), None);
            filter.limit = Some(2);
            filter.offset = Some(offset);
            let (page, total) = store.list(&filter).await;
            assert_eq!(total, 6);
            served.extend(page.iter().map(|e| (e.created_at, e.id)));
        }

        let expected: Vec<_> = [(10, 2), (10, 5), (10, 9), (20, 1), (20, 7), (30, 3)]
            .iter()
            .map(|&(s, n)| (at(s), id(n)))
            .collect();
        assert_eq!(served, expected);
    }
}
