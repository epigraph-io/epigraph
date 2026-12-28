//! Repository for event log operations.
//!
//! Events track system-wide activity with monotonically increasing
//! graph versions for snapshotting.

use crate::errors::DbError;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

/// Full event row.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct EventRow {
    pub id: Uuid,
    pub event_type: String,
    pub actor_id: Option<Uuid>,
    pub payload: serde_json::Value,
    pub graph_version: i64,
    pub created_at: DateTime<Utc>,
}

/// A position in the event log for `since`-style polling: the keyset
/// `(created_at, id)` of the last event a consumer has processed.
///
/// `since` alone is the legacy, INCLUSIVE cursor (`created_at >= since`).
/// With `after_id` set the cursor becomes the strict keyset
/// `(created_at, id) > (since, after_id)`, which is what lets a poller page
/// through a block of events that share one `created_at` — one transaction
/// stamps every event it publishes with the same `NOW()`, so such blocks can
/// be larger than a page. `after_id` without `since` is meaningless, which is
/// why it lives inside this struct rather than beside it.
///
/// Neither form is commit-ordered: see [`EventRepository::publish_or_log_conn`]
/// ("An event's `created_at` is NOT its visibility order"). A consumer that
/// must not miss events uses [`EventLogCursor`] instead.
///
/// The ONE codec both transports use (backlog 5dbfa597): `GET /api/v1/events`
/// and MCP `list_events` take the cursor as the same two parts, check them
/// with [`Self::from_parts`], and hand the next page's cursor back as
/// [`Self::after`] of the last event served, serialised as
/// `{"since": <RFC 3339>, "after_id": <uuid>}`. It is deliberately NOT an
/// opaque token: a consumer that must not miss events re-reads an overlap
/// window behind `since` (see `epigraph_api::routes::events::list_events`,
/// "Cursor contract"), which it can only do while it can read `since`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct EventCursor {
    pub since: DateTime<Utc>,
    pub after_id: Option<Uuid>,
}

impl EventCursor {
    /// Why [`Self::from_parts`] refuses `after_id` without `since`. Both
    /// transports answer it as an input error with this text.
    pub const AFTER_ID_WITHOUT_SINCE: &'static str =
        "after_id is a tiebreaker for since and requires it";

    /// How far, in seconds, a poller must re-read BEHIND its cursor (and
    /// dedupe by event id) to catch events that became visible after it polled
    /// but carry an earlier `created_at`: the cursor is not commit-ordered.
    /// `epigraph_api::routes::events::EVENTS_SINCE_OVERLAP_SECS` is this value,
    /// and its doc says why it is provisional.
    pub const SINCE_OVERLAP_SECS: u64 = 300;

    /// The cursor a request names, from its two wire parts: `None` without
    /// `since` (no cursor: the newest events), `Err` for `after_id` without
    /// `since`, which has no position to break a tie at.
    ///
    /// # Errors
    ///
    /// [`Self::AFTER_ID_WITHOUT_SINCE`] when `after_id` is set and `since` is not.
    pub fn from_parts(
        since: Option<DateTime<Utc>>,
        after_id: Option<Uuid>,
    ) -> Result<Option<Self>, &'static str> {
        match (since, after_id) {
            (None, Some(_)) => Err(Self::AFTER_ID_WITHOUT_SINCE),
            (None, None) => Ok(None),
            (Some(since), after_id) => Ok(Some(Self { since, after_id })),
        }
    }

    /// The strict cursor positioned AT an event: the page it starts returns
    /// only events whose `(created_at, id)` is greater than this one's, so a
    /// consumer that resumes from the last event it processed is served each
    /// later event once.
    #[must_use]
    pub const fn after(created_at: DateTime<Utc>, id: Uuid) -> Self {
        Self {
            since: created_at,
            after_id: Some(id),
        }
    }
}

/// A position in the event log in the order [`EventRepository::list_after`]
/// pages: `(written_xact, graph_version, id)` (migration 499, backlog
/// 5dbfa597). Unlike [`EventCursor`] it is commit-safe: a consumer that passes
/// back each page's cursor is served every event it may read exactly once,
/// whatever order the writing transactions commit in.
///
/// OPAQUE to consumers: they hold the [`Display`](std::fmt::Display) string
/// and never build one. The position is one event the consumer was served, the
/// end of a whole transaction ([`Self::end_of`]), or a `graph_version` inside
/// one ([`Self::through_version`]). The last two carry no event id: a page that
/// ends on events the consumer may not read must not hand it their ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EventLogCursor {
    // Field order is the sort order.
    written_xact: u64,
    graph_version: i64,
    id: Uuid,
}

impl EventLogCursor {
    /// Before every event.
    pub const START: Self = Self {
        written_xact: 0,
        graph_version: i64::MIN,
        id: Uuid::nil(),
    };

    /// After every event transaction `written_xact` wrote.
    const fn end_of(written_xact: u64) -> Self {
        Self {
            written_xact,
            graph_version: i64::MAX,
            id: Uuid::max(),
        }
    }

    /// After every event of transaction `written_xact` up to and including
    /// `graph_version`, whatever their ids.
    const fn through_version(written_xact: u64, graph_version: i64) -> Self {
        Self {
            written_xact,
            graph_version,
            id: Uuid::max(),
        }
    }
}

/// The token's format tag; a change of order or fields needs a new one, so an
/// old token is refused rather than misread.
const EVENT_LOG_CURSOR_TAG: &str = "e1";

impl std::fmt::Display for EventLogCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{EVENT_LOG_CURSOR_TAG}.{}.{}.{}",
            self.written_xact,
            self.graph_version,
            self.id.simple()
        )
    }
}

/// Where a [`EventRepository::list_after`] page starts: the `after` parameter
/// of `GET /api/v1/events` and MCP `list_events`, parsed by both with
/// [`FromStr`](std::str::FromStr).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventAfter {
    /// `start`: from the oldest event.
    Start,
    /// `now`: serve nothing and return the cursor of the log's current end, for
    /// a consumer that wants only what comes next.
    Now,
    /// A cursor an earlier page returned.
    Cursor(EventLogCursor),
}

impl EventAfter {
    /// Why a malformed `after` is refused, on both transports.
    pub const MALFORMED: &'static str =
        "after must be \"start\", \"now\" or the next_cursor of an earlier `after` page, unchanged";

    /// Why `after` beside `since` / `after_id` is refused, on both transports:
    /// they are positions in two different orders.
    pub const WITH_SINCE: &'static str = "after cannot be combined with since or after_id";
}

impl std::str::FromStr for EventAfter {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "start" => return Ok(Self::Start),
            "now" => return Ok(Self::Now),
            _ => {}
        }
        let mut parts = s.split('.');
        let (Some(EVENT_LOG_CURSOR_TAG), Some(xact), Some(version), Some(id), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(Self::MALFORMED);
        };
        let cursor = EventLogCursor {
            written_xact: xact.parse().map_err(|_| Self::MALFORMED)?,
            graph_version: version.parse().map_err(|_| Self::MALFORMED)?,
            id: Uuid::try_parse(id).map_err(|_| Self::MALFORMED)?,
        };
        // Only the spelling this server writes.
        if cursor.to_string() == s {
            Ok(Self::Cursor(cursor))
        } else {
            Err(Self::MALFORMED)
        }
    }
}

/// One [`EventRepository::list_after`] page, oldest first.
#[derive(Debug, Clone)]
pub struct EventPage {
    pub events: Vec<EventRow>,
    /// Pass back as [`EventAfter::Cursor`]. Always set: the log is a live feed
    /// with no last page.
    pub next_cursor: EventLogCursor,
    /// `true` when this page read to the end of what was RELEASED (below the
    /// snapshot horizon) when it ran. `false` means more may be ready now: page
    /// again from `next_cursor`, even if `events` is short or empty. Newer
    /// events can exist when it is `true`, waiting for an open write
    /// transaction to end.
    pub caught_up: bool,
}

/// The part of the log one [`EventRepository::list_after`] page reads.
#[derive(Clone, Copy)]
struct LogRange {
    /// Exclusive.
    after: EventLogCursor,
    /// Inclusive, and below the snapshot horizon: its transaction and every
    /// earlier one have ended.
    through: EventLogCursor,
}

/// What [`EventRepository::log_bounds`] reads before a page.
struct LogBounds {
    /// Every transaction below it has ended.
    horizon: u64,
    /// The newest transaction below the horizon with an event in the log.
    head: Option<u64>,
    /// Where the scan budget ends, when more than the budget lies after the
    /// page's cursor or exactly fills it; `None` when the budget reaches the
    /// end of the log.
    budget_end: Option<EventLogCursor>,
}

/// An [`EventRow`] with its `written_xact`, which only a [`LogRange`] read
/// selects.
#[derive(sqlx::FromRow)]
struct PositionedEventRow {
    #[sqlx(flatten)]
    row: EventRow,
    written_xact: Option<String>,
}

fn parse_xact(text: &str) -> Result<u64, DbError> {
    text.parse().map_err(|_| DbError::InvalidData {
        reason: format!("the database returned {text:?} as a transaction id"),
    })
}

/// The filters of one [`EventRepository::list_query`] call.
///
/// `group_id` (backlog 5dbfa597) keeps only events whose payload names a
/// claim owned by that group which the viewer can read. It NARROWS the rows
/// the claim suppression already admitted and never widens them: an event
/// that also names a claim the viewer cannot read stays absent, so filtering
/// by a group cannot reveal an unreadable claim id. Only a group the viewer
/// is a member of (or a maintenance `Bypass` viewer) may be named; any other
/// is refused, with nothing read.
#[derive(Debug, Clone, Copy, Default)]
pub struct EventQuery<'a> {
    pub event_type: Option<&'a str>,
    pub actor_id: Option<Uuid>,
    pub group_id: Option<Uuid>,
    pub cursor: Option<EventCursor>,
    /// Only events with `graph_version <=` this. Without a `cursor` the page
    /// is then the highest versions at or below it, highest first, so a caller
    /// reads further back by asking again below the last version it was served.
    pub max_version: Option<i64>,
    pub limit: i64,
}

pub struct EventRepository;

impl EventRepository {
    /// The assess route's durable writer record (backlog 4a7f90f8): one per
    /// `POST /api/v1/claims/:id/assess`, written inside that call's slot
    /// transaction. See `epigraph_api::routes::assess::ASSESSMENT_EVENT_TYPE`.
    pub const ASSESSMENT_EVENT_TYPE: &'static str = "claim.assessed";

    /// A claim's cached belief moved: recorded by the evidence route
    /// (`epigraph_api::routes::belief::submit_evidence`) for its own write.
    pub const BELIEF_UPDATED_EVENT_TYPE: &'static str = "belief.updated";

    /// Event types that only a server write path may record: every type this
    /// workspace's own code writes. The caller-typed publish surfaces
    /// (`POST /api/v1/events`, the MCP `publish_event` tool) refuse them with
    /// [`Self::reserved_type_refusal`], because a reader takes a record of one
    /// of these types as the server's own account of a write: the assess route
    /// reads `claim.assessed` as "the previous record" of a slot, and an
    /// ingest reads an agent's registered name from its `agent.registered`.
    ///
    /// `tests/server_event_types_classified.rs` holds the list to the code: a
    /// new event type the server writes is added here, or to that test's list
    /// of types a caller may publish too, with the reason.
    ///
    /// The database enforces `claim.assessed` too (migration 250's
    /// `events_assessment_guard`): outside a maintenance session it admits the
    /// row only when the same transaction wrote the masses of the
    /// `mass_functions` row it names (`mass_function_masses_writes`), for the named
    /// claim, frame and owner, with `actor_id` equal to `assessed_by`, and
    /// refuses every other spelling, read as this function reads it
    /// (`epigraph_event_type_norm`: Unicode whitespace trimmed, lower-cased).
    /// Every type here is reserved at the publish surfaces.
    #[rustfmt::skip]
    pub const RESERVED_EVENT_TYPES: &'static [&'static str] = &[
        Self::ASSESSMENT_EVENT_TYPE,
        Self::BELIEF_UPDATED_EVENT_TYPE,
        // Agents and claims.
        "agent.registered",
        "claim.created", "claim.updated", "claim.superseded", "claim.challenged",
        // Edges (`WriteRecord`).
        "edge.added", "edge.updated", "edge.retired", "edge.deleted",
        // The evidence route's records and alarms, and the conflict routes.
        "evidence.submitted",
        "frame.created", "frame.incomplete",
        "conflict.detected", "conflict.genuine", "conflict.resolved",
        "contradiction.predicted",
        "divergence.spike", "silence.suspicious", "velocity.suspicious",
        // Communities and workflows.
        "community.formed",
        "workflow.created", "workflow.deprecated",
        // One per MCP tool call.
        "tool.invoked",
    ];

    /// The code [`Self::reserved_type_refusal`] opens with. Raised by this
    /// crate, never by the database, so it is not in `refusal_codes`.
    pub const RESERVED_TYPE_REFUSED: &'static str = "EVT01";

    /// Event types whose rows [`Self::list`] returns only to the agent they
    /// name as actor (or to a maintenance `Bypass` viewer), never to another
    /// caller (backlog 8c4908d6).
    ///
    /// `tool.invoked` is written for EVERY MCP tool call, attributed to the
    /// calling agent and carrying its OAuth `client_id`. Its payload names no
    /// claim, so the claim-keyed suppression below never hides it: served to
    /// every caller, the table was a per-person timeline of tool calls,
    /// refusals and client ids, which the caller never chose to publish. A row
    /// with no actor (a token naming no agent) is shown to no caller at all.
    pub const ACTOR_PRIVATE_EVENT_TYPES: &'static [&'static str] = &["tool.invoked"];

    /// Whether a caller-supplied `event_type` names a reserved type.
    ///
    /// Compared trimmed and ASCII-case-insensitively, so a padded or
    /// re-cased spelling is refused too: the MCP tool stores the type as
    /// given, and no caller has a reason to file a near-miss of a reserved
    /// name.
    pub fn is_reserved_type(event_type: &str) -> bool {
        let t = event_type.trim();
        Self::RESERVED_EVENT_TYPES
            .iter()
            .any(|r| t.eq_ignore_ascii_case(r))
    }

    /// The one refusal every caller-typed publish surface answers for a
    /// reserved `event_type` ([`Self::is_reserved_type`]), or `None` when a
    /// caller may publish it. Checked before anything is written.
    #[must_use]
    pub fn reserved_type_refusal(event_type: &str) -> Option<String> {
        Self::is_reserved_type(event_type).then(|| {
            format!(
                "{}: event_type {event_type:?} is reserved for the server's own records and \
                 cannot be published. Nothing was written.",
                Self::RESERVED_TYPE_REFUSED
            )
        })
    }

    /// Insert a new event, auto-incrementing graph_version.
    pub async fn insert(
        pool: &PgPool,
        event_type: &str,
        actor_id: Option<Uuid>,
        payload: &serde_json::Value,
    ) -> Result<Uuid, DbError> {
        Self::insert_on(pool, event_type, actor_id, payload).await
    }

    /// [`Self::insert`] on any executor, typically the caller's open
    /// transaction, so the event commits or rolls back with the write it
    /// records.
    ///
    /// Unlike [`Self::publish_or_log_conn`], a failure is the caller's error,
    /// not a log line. Use it where the event IS the durable record of the
    /// write (the assess route's writer record): there a swallowed failure
    /// would leave the write with no trace, which is the defect the event
    /// exists to close. Inside a transaction a failure aborts it, so the
    /// caller must propagate the error rather than carry on.
    pub async fn insert_on<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        event_type: &str,
        actor_id: Option<Uuid>,
        payload: &serde_json::Value,
    ) -> Result<Uuid, DbError> {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO events (id, event_type, actor_id, payload, graph_version, created_at) \
             VALUES ($1, $2, $3, $4, nextval('events_graph_version_seq'), NOW())",
        )
        .bind(id)
        .bind(event_type)
        .bind(actor_id)
        .bind(payload)
        .execute(executor)
        .await?;
        Ok(id)
    }

    /// Recent events, newest first, optionally filtered by type and actor.
    ///
    /// # Tenancy (PR-09)
    ///
    /// `events` is **not** in migration 062's `tier_a` array and has no
    /// `visibility` / `owner_group_id` of its own. Since migration 538 its row
    /// policies state the rules below too, for the SESSION's groups, so the
    /// connection must be stamped with `viewer`: on an unstamped application
    /// connection the policy hides every event about a private record, the
    /// viewer's own included. The predicates here stay: they are the rule for a
    /// privileged connection, and what the policy is measured against
    /// (`tests/event_log_row_security_538.rs`). But an event payload is not
    /// metadata: `epigraph-events/src/events.rs` puts `claim_id`, `agent_id`
    /// and `initial_truth` in it, so `list_events` was handing a stranger the
    /// id and asserted truth value of every claim written to the graph,
    /// corpus-wide, regardless of that claim's visibility.
    ///
    /// ## The rule, stated as the SQL actually implements it
    ///
    /// **An event is returned unless some uuid appearing anywhere in its
    /// payload names a `claims` row this viewer cannot read.**
    ///
    /// The first revision of this function keyed on `payload->>'claim_id'`
    /// alone, which was default-OPEN for every other payload shape and — worse
    /// — was documented as if it were not. The live emitters refute the
    /// narrower rule directly: `epigraph-api`'s `routes/conflicts.rs` writes
    /// `conflict.resolved` with `claim_a_id` / `claim_b_id` / `winner_id` and
    /// **no** `claim_id`; stored `gap.surfaced` rows (their route is deleted)
    /// may name only a `challenge_id`; and both MCP `publish_event` and
    /// `POST /api/v1/events` accept caller-supplied payloads, so the key set is
    /// open-ended by construction. Any rule written as an allowlist of keys is
    /// therefore a rule that the next emitter silently escapes.
    ///
    /// So the extraction is deliberately blunt: `regexp_matches` over
    /// `payload::text` with the `'g'` flag finds every uuid-shaped token in the
    /// whole document — nested objects, arrays, keys, and uuids embedded in
    /// free text alike. That over-collects (an `agent_id`, a `challenge_id`, a
    /// uuid quoted inside a `goal` string) and over-collecting is the safe
    /// direction: a token that names no `claims` row cannot suppress anything,
    /// because the `EXISTS` on the next line requires the row to exist first.
    ///
    /// [`crate::repos::ClaimRepository::hidden_claim_ids`] implements the same
    /// rule for the caller-side (in-memory) half of `epigraph-api`'s
    /// `list_events`, and `epigraph-api`'s `payload_uuids` is the Rust mirror
    /// of this regex. The three must agree; they are cross-referenced in all
    /// three places for that reason.
    ///
    /// # BOTH ARMS RUN INSIDE A DEFINER FRAME (PR-25)
    ///
    /// The two halves no longer differ in AUTHORITY. Nothing about the
    /// uuid-extraction rule the paragraph above pins has changed — the three
    /// scanners are untouched and `rust ⊇ sql` still holds; what PR-25 changed
    /// is where each arm of the suppression step draws its authority from.
    ///
    /// The predicate below is the same set difference `hidden_claim_ids` takes,
    /// written as `EXISTS(cx) AND NOT EXISTS(c …)`. It answers something only
    /// while the two arms have **different** authority. Read against `claims`
    /// directly they do not, once migration 079's FORCE posture is live on an
    /// application role: `claims_tenancy` (077) filters both arms identically,
    /// the conjunction can never be satisfied, the outer `EXISTS` is always
    /// false, and **nothing is suppressed**. An always-false suppression test
    /// is fail-OPEN, not conservative. That was
    /// `F-PR24-event-list-existence-arm-collapses-under-force`: PR-24 repaired
    /// the Rust half (`hidden_claim_ids`) and filed this, the SQL half, rather
    /// than leaving it silent. PR-25 closes it.
    ///
    /// Both arms now read `public.epigraph_claim_tenancy_by_ids(uuid[])`
    /// (migration **086**; no second migration was needed — its signature
    /// already takes an array, so an array-of-one call fits this per-match
    /// subquery directly), and the `/* {VISIBILITY:c} */` marker is spliced
    /// over **that function's output** rather than over `claims`. The only
    /// filter left on either arm is the viewer's own predicate, which is the
    /// authority this signature promises, and it is independent of whether the
    /// session is stamped, unstamped, or incoherently stamped.
    ///
    /// ## Why the existence arm alone was not enough
    ///
    /// Routing only `cx` through the definer and leaving arm 2 on `claims`
    /// looks sufficient and is not. Arm 2 would still be narrowed by the policy
    /// to `visibility = 'public'` whatever `$V` binds, because nothing on the
    /// request path stamps the session GUCs
    /// (`D-PR17-request-path-never-stamps-session-gucs`) — this function then
    /// took a raw `&PgPool` and all three callers handed it an unstamped one. A
    /// group-private claim a MEMBER viewer is entitled to read then looks
    /// invisible and the event carrying it is dropped: over-suppression, the
    /// opposite failure, silent and 200-shaped. PR-24 measured that as its
    /// Mutation B. The arm that catches it here is the member assertion in
    /// `epigraph-db/tests/rls_enforcement.rs::event_list_still_suppresses_on_the_app_role_under_force`.
    ///
    /// ## Two definer calls, not one CTE
    ///
    /// `hidden_claim_ids` classifies a caller-supplied array and can therefore
    /// hoist ONE call over both arms in a CTE. Here the ids arrive from a
    /// per-row, per-match `regexp_matches` correlation, which no CTE can be
    /// hoisted over, so the two arms call the definer separately. They cannot
    /// disagree about the row set: the function is `LANGUAGE sql STABLE`, so
    /// both calls within one statement are evaluated against one snapshot and
    /// return the same rows for the same argument. This is the snapshot
    /// argument, not PR-24's one-CTE argument, which is about making the
    /// symmetry legible rather than about a divergence risk.
    ///
    /// A `Bypass` viewer still short-circuits through the existing mechanism:
    /// `splice` renders it to a bare separator, the two arms coincide, and the
    /// difference is empty. Nothing hand-rolls that branch.
    ///
    /// ## Ordering: 086 must be applied before a binary carrying this serves traffic
    ///
    /// The call is unconditional and has no fallback, so on a pre-086 database
    /// it raises `42883` on **every** `GET /api/v1/events`, every
    /// `GET /api/v1/graph/snapshot/:version` and all of MCP `list_events` — the
    /// last two having no Rust backstop at all. 086's own header states this
    /// rule for `hidden_claim_ids`; it now covers three more surfaces.
    /// `server.rs::should_migrate_on_boot` is opt-in, so the ordering is
    /// enforced by running `epigraph-migrate` first.
    ///
    /// ## Edges (migration 450)
    ///
    /// A payload uuid naming an EDGE is held to the same rule: an event is
    /// returned only if the viewer may read every edge it names, through
    /// `public.epigraph_edge_tenancy_by_ids(uuid[])` and the viewer's own edge
    /// predicate (a co-owned edge is read by a member of BOTH groups). The
    /// claim rule alone let an event about a private link with no claim end
    /// (agent to agent, workflow to workflow) reach every reader.
    ///
    /// The edge is judged as it is NOW, as a claim is. An event is about the
    /// link, so it follows the link's present readers both ways.
    ///
    /// **An `edge.*` event whose `edge_id` names no edge is hidden** from
    /// everyone but a `Bypass` viewer, because nothing left says who could read
    /// that edge. Two shapes reach this. An edge that was hard-deleted (a
    /// deleted node's cascade; the product's own `delete_edge` RETIRES the row,
    /// so its `edge.deleted` stays readable to the edge's readers). And a
    /// caller-published `edge.*` event with no usable `edge_id`. The type is
    /// compared through 250's `epigraph_event_type_norm` (Unicode whitespace
    /// trimmed, lower-cased), as [`Self::is_reserved_type`] reads one.
    ///
    /// An array argument, so one definer call classifies every id of an event.
    /// Migrate to 450 before a binary carrying this serves traffic: without the
    /// function every event read raises `42883`.
    ///
    /// ## Scope limit: `claims` and `edges` only
    ///
    /// A payload uuid naming a row in any other tenanted table (`challenges`,
    /// `evidence`, `perspectives`, `communities`, `contexts`, `frames`) is not
    /// classified, and the event is delivered as one that names a uuid of no
    /// row is. An emitter naming such a row should also carry the `claim_id`
    /// it belongs to. What is left of
    /// `F-PR25-event-suppression-is-claims-keyed-only` in
    /// `docs/tenancy/progress.json`.
    ///
    /// ## Actor-private types (backlog 8c4908d6)
    ///
    /// A second, independent filter: a row whose type is in
    /// [`Self::ACTOR_PRIVATE_EVENT_TYPES`] (`tool.invoked`, one per MCP tool
    /// call, attributed to the caller) is returned only when its `actor_id` is
    /// the viewer's own principal, or to a `Bypass` viewer. A row with a NULL
    /// actor matches no principal and is therefore bypass-only. An `Elevated`
    /// viewer is held to its own rows too, here and in the restrictive policy
    /// `events_session_kind` (538): elevation widens which claims and edges are
    /// readable, not whose tool calls are. Filtering by `actor_id` does not get around it: the actor
    /// filter narrows the rows this predicate already admitted.
    ///
    /// ## Two shapes that deliberately survive the filter
    ///
    /// * **An event naming no claim at all** — most of them. `NOT EXISTS` over
    ///   an empty match set is true (an actor-private type is still subject to
    ///   the filter above).
    /// * **An event naming a uuid that resolves to no `claims` or `edges` row**
    ///   (a hard-deleted claim, an `agent_id`, a malformed or foreign id),
    ///   unless it is an `edge.*` event and the uuid its `edge_id`. There
    ///   is no row to classify, no owner to protect, and dropping it would make
    ///   `graph_snapshot`'s replay depend on referential integrity rather than
    ///   on visibility. The earlier revision dropped these; that was a
    ///   behaviour change unrelated to tenancy and it is reverted here.
    ///
    /// No `CASE` guard is needed around the cast, and its absence is not the
    /// short-circuit hazard the earlier revision documented: `regexp_matches`
    /// yields only substrings that already matched the uuid pattern, so
    /// `m[1]::uuid` cannot raise `22P02`. The hazard was real for
    /// `payload->>'claim_id'`, whose value is arbitrary text.
    ///
    /// ## Cost
    ///
    /// One regex pass over each event row the `created_at` ordering touches,
    /// plus — since PR-25 — **two definer invocations** per uuid found rather
    /// than two primary-key probes on `claims`, and since 450 one more pass and
    /// one definer call per EVENT for its edges (two on an `edge.*` event).
    /// `SECURITY DEFINER` blocks
    /// SQL-function inlining, so the planner cannot see through either call and
    /// falls back to its default row estimate for both. That is a real hot-path
    /// change and is accepted as the price of the arms having different
    /// authority; it is not made better here. The overwhelming majority of rows still pass, so `LIMIT n`
    /// stops after roughly `n` rows.
    ///
    /// # Cursor: which `limit` rows come back
    ///
    /// * `cursor = None` — the NEWEST `limit` rows (`created_at DESC`): a
    ///   "recent events" view.
    /// * `cursor = Some(c)` — the OLDEST `limit` rows at or after `c`
    ///   (`created_at ASC, id ASC`; inclusive `created_at >= since` without
    ///   `after_id`, the strict keyset `(created_at, id) > (since, after_id)`
    ///   with it). `epigraph-api`'s `EventFilter::admits` is the in-process
    ///   mirror of this predicate. A `since` poller needs exactly this page: fetching
    ///   the newest rows and dropping those before the cursor afterwards (the
    ///   route's behaviour before drain U045) silently loses the oldest events
    ///   whenever more than `limit` of them sit after the cursor.
    ///
    /// # Group filter
    ///
    /// [`Self::list_query`] with [`EventQuery::group_id`] set; this entry point
    /// never filters by group. See that function.
    ///
    /// # Errors
    ///
    /// Returns a [`DbError`] if the query fails.
    pub async fn list<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        event_type: Option<&str>,
        actor_id: Option<Uuid>,
        cursor: Option<EventCursor>,
        limit: i64,
    ) -> Result<Vec<EventRow>, DbError> {
        Self::list_query(
            executor,
            viewer,
            &EventQuery {
                event_type,
                actor_id,
                group_id: None,
                cursor,
                max_version: None,
                limit,
            },
        )
        .await
    }

    /// Whether `viewer` may filter the event log by `group` (backlog
    /// 5dbfa597): a maintenance `Bypass` viewer always, any other viewer only
    /// for a group in its own live group set.
    ///
    /// Refusing a stranger's group, rather than answering it with the public
    /// rows only, keeps the filter from becoming a probe of which public claims
    /// a group owns that the caller has no standing in.
    #[must_use]
    pub fn may_filter_by_group(viewer: &crate::visibility::Viewer, group: Uuid) -> bool {
        viewer.is_bypass() || viewer.session_groups().is_some_and(|g| g.contains(&group))
    }

    /// [`Self::list`] with every filter, including the group filter.
    ///
    /// Every rule of [`Self::list`] holds unchanged: the claim suppression
    /// (`NOT EXISTS` over the payload's uuids), the actor-private types and the
    /// cursor. `group_id` adds one more conjunct, so it can only remove rows:
    /// an event is kept only when some uuid in its payload names a claim
    /// owned by that group which the viewer can read (the same definer and the
    /// same spliced viewer predicate as the suppression arm). An event naming
    /// one of the group's claims AND a claim the viewer cannot read is still
    /// absent.
    ///
    /// # Errors
    ///
    /// [`DbError::Refused`] (`Authority`) when `group_id` names a group the
    /// viewer may not filter by ([`Self::may_filter_by_group`]), before any SQL
    /// runs. Otherwise a [`DbError`] if the query fails.
    pub async fn list_query<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        query: &EventQuery<'_>,
    ) -> Result<Vec<EventRow>, DbError> {
        let rows = Self::fetch(executor, viewer, query, None).await?;
        Ok(rows.into_iter().map(|r| r.row).collect())
    }

    /// The events after `after`, oldest first, for a consumer that must
    /// process each event exactly once (backlog 5dbfa597).
    ///
    /// Same filters and same tenancy rules as [`Self::list_query`], through the
    /// same statement; only the order and the position differ.
    /// `query.cursor` (the `since` cursor) must be `None`.
    ///
    /// # Why a cursor here cannot be overtaken
    ///
    /// The page is ordered by `(written_xact, graph_version, id)` and reads
    /// only transactions below the snapshot horizon
    /// (`pg_snapshot_xmin(pg_current_snapshot())`). Every one of those has
    /// ended, and a transaction that starts later gets a higher id, so nothing
    /// can appear at or before a position this function returned. A rolled-back
    /// transaction leaves no row.
    ///
    /// The horizon is read FIRST, in its own statement. The page statement's
    /// snapshot is the same or later, so it sees every event below it.
    ///
    /// # The scan budget
    ///
    /// The filters are judged per event and are not indexed (about 0.5 ms for
    /// an event naming a few claims), so a page for a filter that matches little
    /// would otherwise read the whole log before it answered, and a client that
    /// gave up would start again from nothing. A page therefore examines at
    /// most [`Self::LOG_SCAN_BUDGET`] events, matching or not. The position of
    /// the last one is read with the horizon, the page statement's range ends
    /// there, and a page that is not full returns it as the cursor: every event
    /// at or before the cursor was examined. Such a page can be short or empty
    /// with `caught_up` false.
    ///
    /// # What a consumer must know
    ///
    /// * **A long write transaction holds the feed back.** Events wait until
    ///   every older transaction in the CLUSTER that has written (in any
    ///   database) has ended. They arrive late, never lost.
    /// * Order is by transaction, then insertion within it. It is neither
    ///   `created_at` order nor commit order.
    /// * Visibility and the filters are judged when the page is read. An event
    ///   passed over because the viewer could not then read something it names
    ///   (a claim, an edge) is not delivered if that becomes readable later.
    /// * Only `caught_up` says whether to ask again at once; a short page does
    ///   not. When it is `true` the cursor is the end of the log, not the
    ///   page's last event, so the next poll does not rescan. That position is
    ///   the last WRITTEN event's transaction, not the horizon itself, because
    ///   an id that committed nothing can be handed out again after a crash.
    /// * **A restore that loses commits voids every cursor.** Point-in-time
    ///   recovery, or failover to a standby that was behind, turns the
    ///   transaction counter back, and new events reuse ids a cursor has
    ///   already passed. The consumer restarts from [`EventAfter::Start`] and
    ///   drops repeats by event id. The refusal below notices such a cursor
    ///   only until the counter catches up with it; after that the cursor is
    ///   accepted and the events behind it are skipped with no error.
    ///
    /// # Errors
    ///
    /// * [`DbError::Refused`] (`Authority`) for a group the viewer may not
    ///   filter by, as [`Self::list_query`].
    /// * [`DbError::Refused`] (`Input`) when `query.cursor` is set, or when the
    ///   cursor is at or past the horizon. This database never issued such a
    ///   cursor (it comes from before a restore, or was made up). This is a
    ///   temporary sign of a restore, not a check for one: see above.
    /// * Otherwise a [`DbError`] if a query fails.
    pub async fn list_after(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        query: &EventQuery<'_>,
        after: EventAfter,
    ) -> Result<EventPage, DbError> {
        let refuse = |message: &str| DbError::Refused {
            kind: crate::errors::RefusalKind::Input,
            message: message.to_string(),
        };
        if query.cursor.is_some() {
            return Err(refuse(EventAfter::WITH_SINCE));
        }
        Self::check_group_filter(viewer, query.group_id)?;

        let from = match after {
            EventAfter::Cursor(c) => c,
            EventAfter::Start | EventAfter::Now => EventLogCursor::START,
        };
        let bounds = Self::log_bounds(conn, from).await?;
        let end = bounds
            .head
            .map_or(EventLogCursor::START, EventLogCursor::end_of);

        let after = match after {
            EventAfter::Now => {
                return Ok(EventPage {
                    events: Vec::new(),
                    next_cursor: end,
                    caught_up: true,
                })
            }
            EventAfter::Cursor(c) if c.written_xact >= bounds.horizon => {
                return Err(refuse(
                    "after is ahead of this event log, so this database did not issue it (was \
                     it restored?). Restart from after=start and skip the event ids already \
                     processed.",
                ))
            }
            EventAfter::Start | EventAfter::Cursor(_) => from,
        };
        // `max`: retention can delete the log's newest events, and a cursor
        // must not move back.
        let through = bounds.budget_end.unwrap_or(end).max(after);

        let rows = Self::fetch(conn, viewer, query, Some(LogRange { after, through })).await?;
        let full = i64::try_from(rows.len()).is_ok_and(|n| n >= query.limit);
        let next_cursor = match rows.last() {
            // Full: the rest of the range is unread, so stop at the last event.
            Some(last) if full => EventLogCursor {
                written_xact: parse_xact(last.written_xact.as_deref().unwrap_or_default())?,
                graph_version: last.row.graph_version,
                id: last.row.id,
            },
            _ => through,
        };
        Ok(EventPage {
            events: rows.into_iter().map(|r| r.row).collect(),
            next_cursor,
            caught_up: !full && bounds.budget_end.is_none(),
        })
    }

    /// The most events one [`Self::list_after`] page examines, matching or not
    /// (its "The scan budget"). Above both transports' largest `limit`, so an
    /// unfiltered page can still be full. The database holds the same number, in
    /// `epigraph_event_log_bounds` (538): change both.
    pub const LOG_SCAN_BUDGET: i64 = 2_000;

    /// The horizon, the end of the log below it, and where the scan budget
    /// counted from `after` ends, from `public.epigraph_event_log_bounds`
    /// (migration 538), which holds the budget, [`Self::LOG_SCAN_BUDGET`], as a
    /// literal. A definer, so the positions are the log's and not those of the
    /// rows this session may read. Migrate to 538 before a binary carrying this
    /// serves.
    ///
    /// No viewer: it returns transaction ids and one `graph_version`. The
    /// horizon moves with every write transaction in the cluster. By replaying
    /// cursors, a caller can learn how many hidden events there are, their
    /// `graph_version` numbers, and which share a transaction with each other
    /// or with an event the caller can read. No event id, type, actor, payload
    /// or claim is returned.
    async fn log_bounds(
        conn: &mut sqlx::PgConnection,
        after: EventLogCursor,
    ) -> Result<LogBounds, DbError> {
        type Row = (String, Option<String>, Option<String>, Option<i64>);
        let (horizon, head, budget_xact, budget_version): Row = sqlx::query_as(
            "SELECT horizon::text, head_xact::text, budget_xact::text, budget_version \
             FROM public.epigraph_event_log_bounds($1::text::xid8, $2::bigint, $3::uuid)",
        )
        .bind(after.written_xact.to_string())
        .bind(after.graph_version)
        .bind(after.id)
        .fetch_one(conn)
        .await?;
        let budget_xact = budget_xact.as_deref().map(parse_xact).transpose()?;
        Ok(LogBounds {
            horizon: parse_xact(&horizon)?,
            head: head.as_deref().map(parse_xact).transpose()?,
            budget_end: budget_xact
                .zip(budget_version)
                .map(|(xact, version)| EventLogCursor::through_version(xact, version)),
        })
    }

    /// Refuse a group the viewer may not filter by ([`Self::may_filter_by_group`]).
    fn check_group_filter(
        viewer: &crate::visibility::Viewer,
        group: Option<Uuid>,
    ) -> Result<(), DbError> {
        match group {
            Some(group) if !Self::may_filter_by_group(viewer, group) => Err(DbError::Refused {
                kind: crate::errors::RefusalKind::Authority,
                message: format!(
                    "group_id {group} is not one of your groups: the event log can be \
                     filtered only by a group you are a member of"
                ),
            }),
            _ => Ok(()),
        }
    }

    /// The one statement behind [`Self::list_query`] (`range` is `None`) and
    /// [`Self::list_after`], so every tenancy rule holds for both.
    async fn fetch<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        query: &EventQuery<'_>,
        range: Option<LogRange>,
    ) -> Result<Vec<PositionedEventRow>, DbError> {
        Self::check_group_filter(viewer, query.group_id)?;
        // The position predicate, the order, and the bind index after the
        // position's own binds. Only a `LogRange` read names `written_xact`.
        let (xact, position, order, group_set_bind) = if range.is_some() {
            (
                "e.written_xact::text",
                "(e.written_xact, e.graph_version, e.id) \
                   > ($9::text::xid8, $10::bigint, $11::uuid) \
                 AND (e.written_xact, e.graph_version, e.id) \
                   <= ($12::text::xid8, $13::bigint, $14::uuid)",
                "e.written_xact ASC, e.graph_version ASC, e.id ASC",
                15,
            )
        } else {
            (
                "NULL::text",
                "($9::timestamptz IS NULL OR e.created_at > $9 \
                  OR (e.created_at = $9 AND ($10::uuid IS NULL OR e.id > $10)))",
                if query.cursor.is_some() {
                    "e.created_at ASC, e.id ASC"
                } else if query.max_version.is_some() {
                    "e.graph_version DESC, e.id"
                } else {
                    "e.created_at DESC"
                },
                11,
            )
        };
        // Token replace, not `format!`: the literal holds regex quantifiers
        // and the `{VISIBILITY:c}` marker, both of which are brace syntax.
        let sql = viewer.splice(
            &"SELECT e.id, e.event_type, e.actor_id, e.payload, e.graph_version, e.created_at, \
                    __EVENT_XACT__ AS written_xact \
             FROM events e \
             WHERE ($1::text IS NULL OR e.event_type = $1) \
               AND ($2::uuid IS NULL OR e.actor_id = $2) \
               AND __EVENT_POSITION__ \
               AND (e.event_type <> ALL($4::text[]) OR $5::bool \
                    OR (e.actor_id IS NOT NULL AND e.actor_id = $6::uuid)) \
               AND NOT EXISTS ( \
                     SELECT 1 \
                     FROM regexp_matches(e.payload::text, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-\
[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', 'g') AS m \
                     WHERE EXISTS ( \
                             SELECT 1 \
                             FROM public.epigraph_claim_tenancy_by_ids(ARRAY[m[1]::uuid]) cx \
                           ) \
                       AND NOT EXISTS ( \
                             SELECT 1 \
                             FROM public.epigraph_claim_tenancy_by_ids(ARRAY[m[1]::uuid]) c \
                             WHERE true /* {VISIBILITY:c} */ \
                           ) \
                   ) \
               AND NOT EXISTS ( \
                     SELECT 1 \
                     FROM public.epigraph_edge_tenancy_by_ids(ARRAY( \
                            SELECT me[1]::uuid \
                            FROM regexp_matches(e.payload::text, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-\
[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', 'g') AS me)) ed \
                     WHERE (true /* {EDGE_VISIBILITY:ed} */) IS NOT TRUE \
                   ) \
               AND ($5::bool OR public.epigraph_event_type_norm(e.event_type) NOT LIKE 'edge.%' OR EXISTS ( \
                     SELECT 1 \
                     FROM public.epigraph_edge_tenancy_by_ids(ARRAY( \
                            SELECT mi[1]::uuid \
                            FROM regexp_matches(e.payload->>'edge_id', \
'^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$') AS mi)) \
                   )) \
               AND ($7::uuid IS NULL OR EXISTS ( \
                     SELECT 1 \
                     FROM regexp_matches(e.payload::text, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-\
[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', 'g') AS mg \
                     CROSS JOIN LATERAL \
                          public.epigraph_claim_tenancy_by_ids(ARRAY[mg[1]::uuid]) g \
                     WHERE g.owner_group_id = $7::uuid /* {VISIBILITY:g} */ \
                   )) \
               AND e.graph_version <= COALESCE($8::bigint, 9223372036854775807) \
             ORDER BY __EVENT_ORDER__ LIMIT $3"
                .replace("__EVENT_XACT__", xact)
                .replace("__EVENT_POSITION__", position)
                .replace("__EVENT_ORDER__", order),
            group_set_bind,
        );
        let mut q = sqlx::query_as::<_, PositionedEventRow>(&sql)
            .bind(query.event_type)
            .bind(query.actor_id)
            .bind(query.limit)
            .bind(Self::ACTOR_PRIVATE_EVENT_TYPES)
            // Only the maintenance shape reads every actor's rows. Explicit,
            // not "no principal": a NULL bind below must never mean "all".
            .bind(viewer.is_bypass())
            .bind(viewer.principal())
            .bind(query.group_id)
            .bind(query.max_version);
        q = match range {
            Some(r) => q
                .bind(r.after.written_xact.to_string())
                .bind(r.after.graph_version)
                .bind(r.after.id)
                .bind(r.through.written_xact.to_string())
                .bind(r.through.graph_version)
                .bind(r.through.id),
            None => q
                .bind(query.cursor.map(|c| c.since))
                .bind(query.cursor.and_then(|c| c.after_id)),
        };
        // Guarded, not `unwrap_or(&[])`: `render_predicate` emits nothing for a
        // `Bypass` viewer, so an unconditional bind would send one more
        // parameter than the rendered statement references.
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(executor).await.map_err(DbError::from)
    }

    /// The latest graph version number: the highest `graph_version` of the whole
    /// log, 0 when it is empty.
    ///
    /// **Deliberately viewer-less** (recorded by PR-25). The projection is a
    /// single global counter of write activity, not a row anyone owns, so there
    /// is nothing here for a viewer predicate to narrow. It reads through
    /// `public.epigraph_events_latest_version()` (migration 538) because row
    /// security on `events` WOULD narrow a plain `MAX`: a caller would be told
    /// that a version it has seen elsewhere does not exist. Migrate to 538
    /// before a binary carrying this serves: without the function it raises
    /// `42883`.
    pub async fn get_latest_version<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
    ) -> Result<i64, DbError> {
        Ok(
            sqlx::query_scalar("SELECT public.epigraph_events_latest_version()")
                .fetch_one(executor)
                .await?,
        )
    }

    /// Fire-and-forget event publish: insert and swallow + log on failure.
    ///
    /// Used at persistence-side hooks (claim/agent creation, tool dispatch)
    /// where event emission must never roll back the underlying write.
    /// Returns the inserted event id on success, `None` on failure (after
    /// logging via `tracing::warn!`).
    ///
    /// This is the canonical sink for the MCP `list_events` surface and
    /// for HTTP `GET /api/v1/events`, and must be used wherever durable event
    /// observability is required. A db build has no other event log: the
    /// in-memory `EventStore` the REST handlers used to push to was never
    /// persisted and is compiled only without a database (backlog 8fcc36a0).
    pub async fn publish_or_log(
        pool: &PgPool,
        event_type: &str,
        actor_id: Option<Uuid>,
        payload: &serde_json::Value,
    ) -> Option<Uuid> {
        match Self::insert(pool, event_type, actor_id, payload).await {
            Ok(id) => Some(id),
            Err(err) => {
                tracing::warn!(
                    event_type = event_type,
                    actor_id = ?actor_id,
                    error = %err,
                    "EventRepository::publish_or_log: failed to persist event; \
                     downstream write succeeded but observability is degraded"
                );
                None
            }
        }
    }

    /// Connection-scoped variant of `publish_or_log` for repository methods
    /// that operate on `&mut PgConnection` (typically inside a caller's
    /// transaction). Mirrors `publish_or_log` semantics: fire-and-forget,
    /// errors are swallowed and logged.
    ///
    /// **Transactional semantics:** the event INSERT rides the caller's
    /// transaction. If the caller rolls back, the event is rolled back too —
    /// which is the correct behavior here, since we do not want to log
    /// `claim.created` for a claim that never persisted.
    ///
    /// # Why the INSERT runs inside a SAVEPOINT
    ///
    /// The `or_log` half of this method's contract is *"swallow the failure and
    /// let the caller's write proceed"*, and a bare `execute` on the caller's
    /// connection cannot honour it. Every caller reached here through
    /// `let _ = …` — `ClaimRepository::create_strict` and
    /// `ClaimRepository::supersede` — and while every statement ran on its own
    /// autocommit pool checkout a failed event INSERT cost exactly that
    /// statement. On a connection that is inside a transaction it costs the
    /// whole transaction: PostgreSQL aborts it on the first failed statement, so
    /// the swallowed error resurfaces at the NEXT statement as `25P02 current
    /// transaction is aborted, commands ignored until end of transaction block`
    /// with the real cause only in this log line. That is strictly worse than
    /// either honest alternative — the caller's write is lost *and* the
    /// diagnostic is gone — and it became reachable the moment a writer put a
    /// real transaction around `create_strict` (the MCP submission path).
    ///
    /// A savepoint keeps the contract in both shapes: the event row either lands
    /// or is rolled back alone, and the caller's transaction is still usable
    /// either way. Same construction and same reasoning as
    /// `epigraph-service/src/claims.rs::emit_verb_edge_best_effort`.
    ///
    /// Row security on `events` (538) admits an INSERT from every session, so
    /// what can refuse one is the grant and 250's `events_assessment_guard`.
    /// The savepoint is what keeps such a refusal from costing the caller's
    /// transaction.
    ///
    /// A failure to take or release the savepoint itself is also logged and
    /// swallowed: it means the caller's transaction was already unusable, which
    /// this method has no way to repair and must not mask by panicking.
    ///
    /// # An event's `created_at` is NOT its visibility order
    ///
    /// Stated because the transactional callers multiplied and the consequence
    /// is invisible from any one of them. `created_at` is `NOW()`, which inside
    /// a transaction is the transaction's START time, and `graph_version` is a
    /// `nextval` taken at INSERT time — but a reader sees the row only at
    /// COMMIT. So an event can become visible carrying a timestamp (and a
    /// version) EARLIER than events that were already visible. MEASURED: the
    /// review saw one transactional `ingest_workflow` write 18 `claim.created`
    /// events with ONE distinct `created_at`; `scripts/e2e/probe-unit-e.sh`'s
    /// TRANSACTIONAL EVENTS arm reads groups of up to 8 sharing one timestamp
    /// on this branch, against 1 on main, whose walk was not transactional.
    ///
    /// The consequence for a poller: `GET /api/v1/events` filters on
    /// `created_at >= since`. A consumer that advances `since` past the start
    /// of a transaction that is still open when it polls will never see that
    /// transaction's events. Inferred from the code, not observed. Not new in
    /// kind — `ClaimRepository::create_strict` and `::supersede` published
    /// through here inside transactions before the Unit E conversions — but
    /// those conversions put whole ingest walks (many events, long
    /// transactions) on this path.
    ///
    /// `clock_timestamp()` would narrow the window without closing it (it is
    /// still pre-commit). The commit-safe order is `written_xact` (migration
    /// 499), which this INSERT leaves to its column default: a consumer that
    /// must not miss events pages with [`Self::list_after`]. One that stays on
    /// `since` re-reads an overlap window behind its cursor
    /// ([`EventCursor::SINCE_OVERLAP_SECS`]) and dedupes by event id.
    ///
    /// Uses runtime `sqlx::query` (not the compile-time macro) to avoid
    /// adding offline-data churn for callers in transactional contexts.
    pub async fn publish_or_log_conn(
        conn: &mut sqlx::PgConnection,
        event_type: &str,
        actor_id: Option<Uuid>,
        payload: &serde_json::Value,
    ) -> Option<Uuid> {
        use sqlx::Acquire;

        let id = Uuid::new_v4();
        let mut sp = match conn.begin().await {
            Ok(sp) => sp,
            Err(err) => {
                tracing::warn!(
                    event_type = event_type,
                    actor_id = ?actor_id,
                    error = %err,
                    "EventRepository::publish_or_log_conn: could not open a savepoint for the \
                     event INSERT; the caller's transaction is already unusable"
                );
                return None;
            }
        };
        let inserted = sqlx::query(
            "INSERT INTO events (id, event_type, actor_id, payload, graph_version, created_at) \
             VALUES ($1, $2, $3, $4, nextval('events_graph_version_seq'), NOW())",
        )
        .bind(id)
        .bind(event_type)
        .bind(actor_id)
        .bind(payload)
        .execute(&mut *sp)
        .await;

        match inserted {
            Ok(_) => match sp.commit().await {
                Ok(()) => Some(id),
                Err(err) => {
                    tracing::warn!(
                        event_type = event_type,
                        actor_id = ?actor_id,
                        error = %err,
                        "EventRepository::publish_or_log_conn: the event INSERT succeeded but \
                         its savepoint could not be released"
                    );
                    None
                }
            },
            Err(err) => {
                tracing::warn!(
                    event_type = event_type,
                    actor_id = ?actor_id,
                    error = %err,
                    "EventRepository::publish_or_log_conn: failed to persist event; rolled back \
                     to the savepoint so the caller's write is unaffected"
                );
                if let Err(rb) = sp.rollback().await {
                    tracing::warn!(
                        event_type = event_type,
                        error = %rb,
                        "EventRepository::publish_or_log_conn: rollback to savepoint failed; the \
                         caller's transaction is aborted and its next statement will fail"
                    );
                }
                None
            }
        }
    }
}
