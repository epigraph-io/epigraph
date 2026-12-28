//! The audit trail of the administrative cascade (migration 117).
//!
//! A supersede, a dedup or a match-candidate retirement is the CALLER's act,
//! written with the caller's authority. What follows it -- re-pointing and
//! retracting other writers' edges, moving and invalidating their edge-keyed
//! BBAs, re-deriving belief -- runs on the server's privileged maintenance
//! connection (`epigraph_engine::admin_cascade`). Every such cascade leaves one
//! `security_events` row, and so does every cascade that could not run:
//!
//! * [`EVENT_APPLIED`]: written on the maintenance connection in the repair's
//!   own transaction, naming the triggering principal, the cause, and what the
//!   repair touched (counts and ids).
//! * [`EVENT_DEFERRED`]: written when the server has no maintenance connection
//!   (or could not use it). The caller's act still commits, in the SAME
//!   transaction as this row; the row is how the replay
//!   (`epigraph_engine::admin_cascade::replay_deferred`) finds the cascades to
//!   run. Written on the CALLER's session through [`record_deferral`], which
//!   calls 117's `epigraph_record_cascade_deferral` definer: the database
//!   attributes the row to the session principal and admits it only for an
//!   act that session made. A non-privileged session cannot INSERT any
//!   `cascade.*` row itself (117's `security_events_cascade_privileged`), so
//!   every row the replay reads was written by that definer or by a
//!   privileged session.
//! * [`EVENT_FAILED`]: the repair started on the maintenance connection and
//!   failed; nothing of it committed. Replayable like a deferral.
//! * [`EVENT_BELIEF`]: the belief re-derivation after an applied repair.
//! * [`EVENT_CONTINUED`]: a widening act's repair that committed a part of its
//!   work; it answers nothing, and the next replay goes on from it.
//! * [`EVENT_PLAN_REVERTED`]: a batch of a privatization plan's revert moved
//!   claims; the replay follows it up as it does a publicize or a share.
//! * [`EVENT_OPERATOR_MOVED`]: a batch of an operator's `restrict-claims`,
//!   `regroup-claims` or `reown-reverse` moved claims; followed up likewise.
//! * [`EVENT_RETIRED`]: an operator retired a pending cascade that will not
//!   replay ([`retire_pending`]), or the maintenance connection closed one that
//!   can never apply (outcome `obsolete`); it answers the pending rows like an
//!   applied one.
//!
//! The [`EVENT_APPLIED`] row is written INSIDE the repair's transaction, so an
//! applied cross-owner repair never exists without its audit row.
//!
//! The id is minted here and bound, rather than read back with `RETURNING`: a
//! session may append a row it cannot read (see
//! `SecurityEventRepository::log_conn`).

use crate::errors::DbError;
use uuid::Uuid;

/// `security_events.event_type` of an administrative cascade that ran.
pub const EVENT_APPLIED: &str = "cascade.admin_applied";

/// `security_events.event_type` of the row that keeps the ids an
/// [`EVENT_APPLIED`] row's `touched` counts (the edges the repair moved,
/// most of them other writers'). The applied row names the triggering
/// principal, so that row carries counts only (and since migration 169
/// `security_events_read` no longer shows a principal its applied or belief
/// rows: rows written before this split still carry the ids); this one has
/// `agent_id` NULL, readable by privileged and admin sessions only, and names
/// its applied row in `details.applied_event_id`. Written in the applied row's transaction,
/// on the maintenance connection only (117 refuses a `cascade.*` row
/// elsewhere).
pub const EVENT_APPLIED_IDS: &str = "cascade.admin_applied_ids";

/// `security_events.event_type` of a cascade that did not run.
pub const EVENT_DEFERRED: &str = "cascade.deferred";

/// `security_events.event_type` of a cascade whose repair started on the
/// maintenance connection and failed (rolled back). Like a deferral, it is
/// replayable: the repair is idempotent and re-verifies the committed act.
pub const EVENT_FAILED: &str = "cascade.admin_failed";

/// `security_events.event_type` of the belief re-derivation that follows an
/// applied repair. Written after the repair's own [`EVENT_APPLIED`] row has
/// committed (the belief cascade is best-effort and runs per claim), and
/// names that row in `details.applied_event_id`.
pub const EVENT_BELIEF: &str = "cascade.belief_rederived";

/// `security_events.event_type` of the row that keeps what an
/// [`EVENT_BELIEF`] row counts: the claim ids the re-derivation targeted,
/// recomputed and left unbacked, and its error texts, which can name claims
/// the triggering principal cannot read. Agent-less for the same reason as
/// [`EVENT_APPLIED_IDS`]; names the belief row in `details.belief_event_id`
/// and the applied row in `details.applied_event_id`. That of a widening act is
/// read on the maintenance connection only (migration 514).
pub const EVENT_BELIEF_IDS: &str = "cascade.belief_rederived_ids";

/// `security_events.event_type` of a pending cascade an operator retired
/// instead of replaying (its act was undone, say, so its repair can never
/// verify), or that the maintenance connection closed as obsolete
/// (`details.outcome = 'obsolete'`: a match-candidate retirement whose
/// candidate was decided again, `epigraph_engine::admin_cascade`). Written on
/// the maintenance connection only.
pub const EVENT_RETIRED: &str = "cascade.retired";

/// `security_events.event_type` of a widening act's repair that is not
/// finished: what the passes so far leave to the next one
/// ([`WideningProgress`]). Written in the transaction of the pass, on the
/// maintenance connection only. It names claims the act's caller may not read,
/// so its `agent_id` is NULL and only the maintenance connection reads it
/// (migration 514), and it answers no pending cascade.
pub const EVENT_CONTINUED: &str = "cascade.widening_continued";

/// `security_events.event_type` of one batch of a privatization plan's revert
/// that moved claims: a widening act for the replay
/// ([`unwalked_widening_acts`]). Written in the batch's transaction, on the
/// maintenance connection only. It names the plan and no claim (an instance
/// admin reads these rows, and a plan's items are only for an admin of its
/// target group): [`widening_act`] reads the claims from the plan's
/// `item.revert` records of the same transaction.
pub const EVENT_PLAN_REVERTED: &str = "cascade.plan_reverted";

/// `security_events.event_type` of one batch of an operator command that moved
/// claims to other readers ([`record_operator_move`]): a widening act for the
/// replay ([`unwalked_widening_acts`]). Written in the batch's transaction, on
/// the maintenance connection only. It names the command and no claim, since an
/// instance admin reads these rows. The claims whose belief is to be refolded
/// are in an [`EVENT_CONTINUED`] row of the same transaction, which only the
/// maintenance connection reads: the command and the replay start from them,
/// and [`widening_act`] reads them there.
pub const EVENT_OPERATOR_MOVED: &str = "cascade.operator_moved";

/// Since when claims have been away from the readers a reversal gives them back
/// to ([`unchanged_while_held`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldSince {
    /// Since this privatization plan moved each of them.
    Plan(Uuid),
    /// Since this moment, before which no command had moved any of them.
    Moment(chrono::DateTime<chrono::Utc>),
}

impl From<Uuid> for HeldSince {
    fn from(plan_id: Uuid) -> Self {
        Self::Plan(plan_id)
    }
}

/// The plan whose revert the row `event_id` records ([`EVENT_PLAN_REVERTED`]);
/// `None` for any other event. Maintenance connection only.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn reverted_plan<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    event_id: Uuid,
) -> Result<Option<Uuid>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT (e.details->>'plan_id')::uuid FROM security_events e \
          WHERE e.id = $1 AND e.success AND e.event_type = $2",
    )
    .bind(event_id)
    .bind(EVENT_PLAN_REVERTED)
    .fetch_optional(executor)
    .await?)
}

/// Which of `claims`, given back or being given back to the readers they were
/// taken from (`held`: a plan's id, or a moment), carry the cached belief they
/// had then: its fold time (`claims.belief_folded_at`, migration 415) is before
/// the plan's own move of the claim began, or before that moment, and the fold
/// time moves with every changed value.
///
/// A value a further input can leave as it is while the mass on the empty set
/// changes (nothing left on ignorance, a certain interval included) proves
/// nothing, and a claim with no cache has nothing to prove: neither is
/// returned. Maintenance connection only.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn unchanged_while_held<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    held: impl Into<HeldSince>,
    claims: &[Uuid],
) -> Result<Vec<Uuid>, DbError> {
    let (plan_id, moment) = match held.into() {
        HeldSince::Plan(id) => (Some(id), None),
        HeldSince::Moment(at) => (None, Some(at)),
    };
    // belief-profile: allow-literal (rounding tolerance for no mass on ignorance)
    Ok(sqlx::query_scalar(
        "SELECT c.id FROM claims c \
          WHERE c.id = ANY($2) \
            AND c.pignistic_prob IS NOT NULL \
            AND c.plausibility - c.belief > 1e-9 \
            AND c.belief_folded_at < CASE WHEN $1::uuid IS NULL THEN $3::timestamptz \
                                     ELSE (SELECT min(a.created_at) FROM privatization_audit a \
                                            WHERE a.plan_id = $1 AND a.entity_id = c.id \
                                              AND a.kind = 'claim' \
                                              AND a.action IN ('item.apply', 'item.reassign')) \
                                     END \
          ORDER BY 1",
    )
    .bind(plan_id)
    .bind(claims)
    .bind(moment)
    .fetch_all(executor)
    .await?)
}

/// Which of `among` an earlier batch of `plan_id`'s revert gave back and still
/// show their cached belief as `truth_value`, as that batch left them.
/// Maintenance connection only.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn reverted_and_showing_their_cache<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    plan_id: Uuid,
    among: &[Uuid],
) -> Result<Vec<Uuid>, DbError> {
    // belief-profile: allow-literal (rounding tolerance when comparing a copy)
    Ok(sqlx::query_scalar(
        "SELECT c.id FROM claims c \
          WHERE c.id = ANY($2) \
            AND abs(c.truth_value - c.pignistic_prob) <= 1e-9 \
            AND EXISTS (SELECT 1 FROM privatization_audit a \
                         WHERE a.plan_id = $1 AND a.entity_id = c.id \
                           AND a.kind = 'claim' AND a.action = 'item.revert') \
          ORDER BY 1",
    )
    .bind(plan_id)
    .bind(among)
    .fetch_all(executor)
    .await?)
}

/// Record that the caller's transaction reverted claims of `plan_id`
/// ([`EVENT_PLAN_REVERTED`]); its `item.revert` records are written in the same
/// transaction. Maintenance connection only. Returns the row's id.
///
/// # Errors
/// `DbError::QueryFailed` if the INSERT is refused or fails.
pub async fn record_plan_revert<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    plan_id: Uuid,
) -> Result<Uuid, DbError> {
    let details = serde_json::json!({ "plan_id": plan_id });
    record(executor, EVENT_PLAN_REVERTED, None, true, &details).await
}

/// Record that the caller's transaction, a batch of the operator command
/// `command`, moved claims ([`EVENT_OPERATOR_MOVED`]), and what follows it in
/// later ones: the belief of `refold`, and the stored folds of `rescope`, whose
/// cache stays. Which of `refold` show their cache as `truth_value` now is
/// recorded with them, so call it before anything else changes either.
/// Maintenance connection only. Returns the row's id.
///
/// # Errors
/// `DbError::QueryFailed` if a query is refused or fails.
pub async fn record_operator_move(
    conn: &mut sqlx::PgConnection,
    command: &str,
    refold: &[Uuid],
    rescope: &[Uuid],
) -> Result<Uuid, DbError> {
    let details = serde_json::json!({ "command": command });
    let id = record(&mut *conn, EVENT_OPERATOR_MOVED, None, true, &details).await?;
    let progress = WideningProgress {
        next: refold.to_vec(),
        refold: refold.to_vec(),
        rescope: rescope.to_vec(),
        shown: showing_their_cache(&mut *conn, refold, &[]).await?,
        ..WideningProgress::default()
    };
    let details = serde_json::json!({
        "cause": "widening",
        "trigger": { "subject_id": id },
        "progress": progress,
    });
    record(&mut *conn, EVENT_CONTINUED, None, true, &details).await?;
    Ok(id)
}

/// Whether the row `event_id` records a batch of an operator command
/// ([`EVENT_OPERATOR_MOVED`]). Maintenance connection only.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn is_operator_move<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    event_id: Uuid,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM security_events e \
                         WHERE e.id = $1 AND e.success AND e.event_type = $2)",
    )
    .bind(event_id)
    .bind(EVENT_OPERATOR_MOVED)
    .fetch_one(executor)
    .await?)
}

/// Which of `among` show their cached belief as `truth_value`, with that value.
/// One of `recorded` counts too while its `truth_value` is the recorded one: its
/// cache was written since, and nobody has set another truth. Maintenance
/// connection only.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn showing_their_cache<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    among: &[Uuid],
    recorded: &[(Uuid, f64)],
) -> Result<Vec<(Uuid, f64)>, DbError> {
    let (ids, truths): (Vec<Uuid>, Vec<f64>) = recorded.iter().copied().unzip();
    // belief-profile: allow-literal (rounding tolerance when comparing a copy)
    Ok(sqlx::query_as(
        "SELECT c.id, c.truth_value FROM claims c \
           LEFT JOIN unnest($2::uuid[], $3::float8[]) AS r(id, truth) ON r.id = c.id \
          WHERE c.id = ANY($1) \
            AND (abs(c.truth_value - c.pignistic_prob) <= 1e-9 \
                 OR abs(c.truth_value - r.truth) <= 1e-9) \
          ORDER BY 1",
    )
    .bind(among)
    .bind(ids)
    .bind(truths)
    .fetch_all(executor)
    .await?)
}

/// Record a deferred cascade on the CALLER's session, through 117's
/// `epigraph_record_cascade_deferral` definer, and return the row's id.
///
/// The definer builds the row itself: `agent_id` is the session principal, or
/// for a supersede, dedup or retraction the caller of the `claims:admin` borrow
/// recorded for that subject on this transaction (migration 439); any other
/// `agent_id` is refused, CX02. `created_at` is the time of the
/// write, and the act must be one the session made -- the subject (and, for a
/// supersede, its successor; for a consolidation, every source) written by the
/// session, a dedup's canonical public or written by it (CX03). Call it inside
/// the act's own transaction, after the act.
///
/// # Errors
/// `DbError::QueryFailed` if the definer refuses or the call fails; nothing is
/// recorded.
#[allow(clippy::too_many_arguments)]
pub async fn record_deferral<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    cause: &str,
    agent_id: Option<Uuid>,
    subject_id: Uuid,
    object_id: Option<Uuid>,
    sources: &[Uuid],
    oauth: Option<&serde_json::Value>,
    reason: &str,
) -> Result<Uuid, DbError> {
    let id: Uuid = sqlx::query_scalar(
        "SELECT public.epigraph_record_cascade_deferral($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(cause)
    .bind(agent_id)
    .bind(subject_id)
    .bind(object_id)
    .bind(sources)
    .bind(oauth)
    .bind(reason)
    .fetch_one(executor)
    .await?;
    Ok(id)
}

/// Append one cascade audit row and return its id.
///
/// On a non-privileged session 117 refuses every `cascade.*` row this writes;
/// a request path records its deferral with [`record_deferral`] instead. The
/// maintenance connection writes the applied, failed, belief and retired rows
/// through this.
///
/// # Errors
/// `DbError::QueryFailed` if the INSERT is refused or fails.
pub async fn record<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    event_type: &'static str,
    agent_id: Option<Uuid>,
    success: bool,
    details: &serde_json::Value,
) -> Result<Uuid, DbError> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO security_events (id, event_type, agent_id, success, details) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(event_type)
    .bind(agent_id)
    .bind(success)
    .bind(details)
    .execute(executor)
    .await?;
    Ok(id)
}

/// The pending cascades, keyed and counted. `open` is every
/// [`EVENT_DEFERRED`] / [`EVENT_FAILED`] row with no [`EVENT_APPLIED`] or
/// [`EVENT_RETIRED`] row for the same cause and subject at or after it (the
/// rows the next applied row for that cascade closes); `pend` keeps one per
/// (cause, subject), its oldest; `counted` adds the number of [`EVENT_FAILED`]
/// rows written for that cascade since. Binds: `$1` deferred, `$2` failed,
/// `$3` applied, `$4` retired.
///
/// The subject is compared NORMALISED (lower case, hex digits only, a
/// `urn:uuid:` prefix dropped): the replay parses it as a UUID, which accepts
/// every such spelling, so a textual comparison would leave a cascade whose
/// rows spell the subject differently pending forever. The normaliser is total,
/// so a malformed row cannot abort the window the way a `::uuid` cast would.
const PENDING_CTE: &str = "\
    WITH ev AS ( \
        SELECT e.id, e.event_type, e.details, e.created_at, \
               e.details->>'cause' AS cause, \
               regexp_replace(lower(e.details->'trigger'->>'subject_id'), \
                              '^urn:uuid:|[^0-9a-f]', '', 'g') AS subj \
          FROM security_events e \
         WHERE e.event_type IN ($1, $2, $3, $4)), \
    open AS ( \
        SELECT d.id, d.details, d.created_at, d.cause, d.subj \
          FROM ev d \
         WHERE d.event_type IN ($1, $2) \
           AND NOT EXISTS (SELECT 1 FROM ev a \
                            WHERE a.event_type IN ($3, $4) \
                              AND a.cause IS NOT DISTINCT FROM d.cause \
                              AND a.subj IS NOT DISTINCT FROM d.subj \
                              AND a.created_at >= d.created_at)), \
    pend AS ( \
        SELECT DISTINCT ON (o.cause, o.subj) o.id, o.details, o.created_at, o.cause, o.subj \
          FROM open o \
         ORDER BY o.cause, o.subj, o.created_at, o.id), \
    counted AS ( \
        SELECT p.id, p.details, p.created_at, \
               (SELECT count(*) FROM ev f \
                 WHERE f.event_type = $2 \
                   AND f.cause IS NOT DISTINCT FROM p.cause \
                   AND f.subj IS NOT DISTINCT FROM p.subj \
                   AND f.created_at >= p.created_at) AS failures \
          FROM pend p) ";

/// One pending cascade: the row to replay, its details, and how many times
/// its repair has failed since it was deferred.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingReplay {
    /// The oldest pending `cascade.deferred` / `cascade.admin_failed` row.
    pub event_id: Uuid,
    /// That row's `details` (the trigger the replay rebuilds).
    pub details: serde_json::Value,
    /// `cascade.admin_failed` rows written for this cascade since that row.
    pub failures: i64,
}

/// The pending cascades to replay now: those that have failed fewer than
/// `max_failures` times, FEWEST FAILURES FIRST and then oldest first, up to
/// `limit` cascades.
///
/// One entry per (cause, subject), and a cascade that keeps failing moves
/// behind every cascade that has failed less, then leaves the window at
/// `max_failures` ([`stuck_replays`] lists it for an operator, who retires it
/// with [`retire_pending`]). So neither one cascade nor many that can never
/// verify hold newer deferrals out of the window.
///
/// Runs on the maintenance connection (the replay's): application sessions
/// cannot read other principals' rows.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn pending_replays<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    limit: i64,
    max_failures: i64,
) -> Result<Vec<PendingReplay>, DbError> {
    let sql = format!(
        "{PENDING_CTE} SELECT id, details, failures FROM counted \
          WHERE failures < $5 ORDER BY failures, created_at, id LIMIT $6"
    );
    let rows: Vec<(Uuid, serde_json::Value, i64)> = sqlx::query_as(&sql)
        .bind(EVENT_DEFERRED)
        .bind(EVENT_FAILED)
        .bind(EVENT_APPLIED)
        .bind(EVENT_RETIRED)
        .bind(max_failures)
        .bind(limit)
        .fetch_all(executor)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(event_id, details, failures)| PendingReplay {
            event_id,
            details,
            failures,
        })
        .collect())
}

/// The pending cascades held out of the replay window: those that have failed
/// `max_failures` times or more, oldest first. An operator reads why (the
/// failed rows' `details.reason`) and retires each with [`retire_pending`].
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn stuck_replays<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    max_failures: i64,
) -> Result<Vec<PendingReplay>, DbError> {
    let sql = format!(
        "{PENDING_CTE} SELECT id, details, failures FROM counted \
          WHERE failures >= $5 ORDER BY created_at, id"
    );
    let rows: Vec<(Uuid, serde_json::Value, i64)> = sqlx::query_as(&sql)
        .bind(EVENT_DEFERRED)
        .bind(EVENT_FAILED)
        .bind(EVENT_APPLIED)
        .bind(EVENT_RETIRED)
        .bind(max_failures)
        .fetch_all(executor)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(event_id, details, failures)| PendingReplay {
            event_id,
            details,
            failures,
        })
        .collect())
}

/// The replay backlog at a glance (operator decision D9's staleness check,
/// `replay_deferred_cascades --report-only`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct PendingSummary {
    /// Pending cascades still inside the replay window (failed fewer than
    /// `max_failures` times).
    pub pending: i64,
    /// Pending cascades held out as stuck (failed `max_failures` times or
    /// more) until an operator retires them.
    pub stuck: i64,
    /// Seconds since the oldest unanswered `cascade.deferred` /
    /// `cascade.admin_failed` row of any pending cascade, stuck ones included;
    /// `None` when nothing is pending.
    pub oldest_age_s: Option<i64>,
    /// Widening acts whose follow-up has not finished
    /// ([`unwalked_widening_acts`]). They are not among `pending`.
    pub unwalked: i64,
    /// Seconds since the oldest of them; `None` when there is none.
    pub oldest_unwalked_age_s: Option<i64>,
    /// Widening acts whose follow-up waits for a client transaction that is
    /// still open ([`waiting_widening_acts`]).
    pub waiting: i64,
    /// Seconds the longest of them has waited; `None` when there is none.
    pub oldest_waiting_age_s: Option<i64>,
}

/// [`PendingSummary`] over the same pending set [`pending_replays`] and
/// [`stuck_replays`] read (the one `PENDING_CTE`), and the acts
/// [`unwalked_widening_acts`] lists. A read: it writes nothing.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn pending_summary<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    max_failures: i64,
) -> Result<PendingSummary, DbError> {
    let sql = format!(
        "{PENDING_CTE}, {waiting} \
                       SELECT count(*) FILTER (WHERE failures < $5), \
                              count(*) FILTER (WHERE failures >= $5), \
                              floor(extract(epoch FROM now() - min(created_at)))::bigint, \
                              (SELECT count(*) {unwalked}), \
                              (SELECT floor(extract(epoch FROM now() - min(e.created_at)))::bigint \
                                 {unwalked}), \
                              (SELECT count(*) FROM waiting), \
                              (SELECT max(waited_s) FROM waiting) \
                         FROM counted",
        unwalked = unwalked_from(),
        waiting = waiting_cte(),
    );
    let (
        pending,
        stuck,
        oldest_age_s,
        unwalked,
        oldest_unwalked_age_s,
        waiting,
        oldest_waiting_age_s,
    ): (i64, i64, Option<i64>, i64, Option<i64>, i64, Option<i64>) = sqlx::query_as(&sql)
        .bind(EVENT_DEFERRED)
        .bind(EVENT_FAILED)
        .bind(EVENT_APPLIED)
        .bind(EVENT_RETIRED)
        .bind(max_failures)
        .fetch_one(executor)
        .await?;
    Ok(PendingSummary {
        pending,
        stuck,
        oldest_age_s,
        unwalked,
        oldest_unwalked_age_s,
        waiting,
        oldest_waiting_age_s,
    })
}

/// The first widening act the replay follows up, by the time of its audit row.
/// Fixed, not a moving window: an act from then on is followed up however long
/// the replay was away, and counted in [`PendingSummary::unwalked`] until it
/// is. An act before it is historical: neither followed up nor counted. The
/// date is a week before this follow-up was written, so that the latest acts
/// made without it are followed up too.
pub const WIDENING_ACTS_FROM: &str = "2026-12-17T00:00:00Z";

/// `FROM ... WHERE ...` over `security_events e`: the widening acts from
/// [`WIDENING_ACTS_FROM`] on that no cascade of cause `widening` has answered
/// or failed yet.
fn unwalked_from() -> String {
    format!(
        "FROM security_events e \
          WHERE e.event_type IN ('claim.publicized', 'claim.shared_with_team', \
                                 '{EVENT_PLAN_REVERTED}', '{EVENT_OPERATOR_MOVED}') \
            AND e.success \
            AND e.created_at >= '{WIDENING_ACTS_FROM}'::timestamptz \
            AND NOT EXISTS (SELECT 1 FROM security_events a \
                             WHERE a.event_type IN ('{EVENT_FAILED}', '{EVENT_APPLIED}', \
                                                    '{EVENT_RETIRED}') \
                               AND a.details->>'cause' = 'widening' \
                               AND a.details->'trigger'->>'subject_id' = e.id::text)"
    )
}

/// The audit rows of the widening acts (publicize, share with a team, a batch
/// of a plan's revert, a batch of an operator's move) that no cascade of cause `widening` has answered or
/// failed yet, `(id, agent)`, from [`WIDENING_ACTS_FROM`] on: those with the
/// fewest passes behind them
/// ([`EVENT_CONTINUED`]) first, then oldest first, so a long repair holds no
/// newer act out of the window. Those in `except` are left out. A failed one is
/// a pending cascade like any other ([`pending_replays`]).
///
/// Only the acts' own definers and a privileged session write these rows
/// (migrations 396 and 117). Runs on the maintenance connection.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn unwalked_widening_acts<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    limit: i64,
    except: &[Uuid],
) -> Result<Vec<(Uuid, Option<Uuid>)>, DbError> {
    let sql = format!(
        "SELECT e.id, e.agent_id {} AND e.id <> ALL ($2) \
          ORDER BY (SELECT count(*) FROM security_events p \
                     WHERE p.event_type = '{EVENT_CONTINUED}' \
                       AND p.details->'trigger'->>'subject_id' = e.id::text), \
                   e.created_at, e.id \
          LIMIT $1",
        unwalked_from()
    );
    Ok(sqlx::query_as(&sql)
        .bind(limit)
        .bind(except)
        .fetch_all(executor)
        .await?)
}

/// The claims widening act `event_id` moved (of an operator's batch: those whose
/// belief follows it), sorted, and when it ran; `None` when no such row exists. Maintenance connection only.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn widening_act<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    event_id: Uuid,
) -> Result<Option<(Vec<Uuid>, chrono::DateTime<chrono::Utc>)>, DbError> {
    Ok(sqlx::query_as(
        "SELECT CASE WHEN e.event_type = $2 THEN \
                     ARRAY(SELECT DISTINCT a.entity_id \
                             FROM privatization_audit a \
                            WHERE a.plan_id = (e.details->>'plan_id')::uuid \
                              AND a.kind = 'claim' AND a.action = 'item.revert' \
                              AND a.created_at = e.created_at \
                            ORDER BY 1) \
                     WHEN e.event_type = $3 THEN \
                     ARRAY(SELECT DISTINCT n.id::uuid \
                             FROM security_events p, \
                                  jsonb_array_elements_text(p.details->'progress'->'next') AS n(id) \
                            WHERE p.event_type = $4 \
                              AND p.details->'trigger'->>'subject_id' = e.id::text \
                              AND p.details->'progress'->>'pass' = '0' \
                            ORDER BY 1) \
                ELSE ARRAY(SELECT DISTINCT c.id::uuid \
                             FROM jsonb_array_elements_text( \
                                  CASE WHEN jsonb_typeof(e.details->'claim_ids') = 'array' \
                                       THEN e.details->'claim_ids' ELSE '[]'::jsonb END) AS c(id) \
                            ORDER BY 1) END, \
                e.created_at \
           FROM security_events e \
          WHERE e.id = $1 AND e.success \
            AND e.event_type IN ('claim.publicized', 'claim.shared_with_team', $2, $3)",
    )
    .bind(event_id)
    .bind(EVENT_PLAN_REVERTED)
    .bind(EVENT_OPERATOR_MOVED)
    .bind(EVENT_CONTINUED)
    .fetch_optional(executor)
    .await?)
}

/// How far the repair of a widening act has come: the part of an
/// [`EVENT_CONTINUED`] row's `details` the next pass reads.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct WideningProgress {
    /// The passes so far.
    pub pass: i64,
    /// The claims whose edges are still to be derived anew: the next pass
    /// starts from them, and from the moved claims when there is none.
    pub next: Vec<Uuid>,
    /// Claims whose edges were derived anew already and that `next` leads back
    /// to over a cycle: the next pass does not follow them again.
    pub walked: Vec<Uuid>,
    /// The rounds before this one. A round is a walk from the moved claims
    /// until `next` is empty.
    pub round: i64,
    /// Whether this round has changed the cached belief of a claim so far.
    pub changed: bool,
    /// The client transactions that were open when this round began, or (with
    /// `waiting`) that the next pass waits for: they may commit a BBA derived
    /// from a value read before it changed. `None`: they are not listed yet.
    pub writers: Option<Vec<i64>>,
    /// Whether the next pass waits until `writers` have ended.
    pub waiting: bool,
    /// An operator's batch only ([`record_operator_move`]), what is left of it:
    /// the claims of `next` to refold before their edges are derived anew.
    pub refold: Vec<Uuid>,
    /// Claims whose stored folds are to be written anew, and nothing else.
    pub rescope: Vec<Uuid>,
    /// Those of `refold` that showed their cache as `truth_value`, with it.
    pub shown: Vec<(Uuid, f64)>,
}

/// What the latest [`EVENT_CONTINUED`] row of widening act `event_id` holds;
/// `None` when no pass has left one. Maintenance connection only.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query, `DbError::InvalidData` on a row
/// that cannot be read.
pub async fn widening_progress<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    event_id: Uuid,
) -> Result<Option<WideningProgress>, DbError> {
    let row: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT details->'progress' FROM security_events \
          WHERE event_type = $1 AND details->'trigger'->>'subject_id' = $2 \
          ORDER BY (details->'progress'->>'pass')::bigint DESC, created_at DESC, id LIMIT 1",
    )
    .bind(EVENT_CONTINUED)
    .bind(event_id.to_string())
    .fetch_optional(executor)
    .await?;
    row.map(serde_json::from_value)
        .transpose()
        .map_err(|e| DbError::InvalidData {
            reason: format!("the progress of widening act {event_id} is unreadable: {e}"),
        })
}

/// The claims that give one of `holders` a BBA over an edge while a widening act
/// has yet to derive that edge anew, as `(source, holder)`: the BBA is of the
/// value the source had for other readers. `except` are sources to leave out.
/// An act has claims to follow until its repair is recorded as applied, also
/// where it failed or was retired: those it moved and those a record of its
/// progress names, which an operator's batch begins with. A claim a plan's revert
/// gave back as the plan had taken it is none of them. A walk that is only to
/// be repeated counts too, since a client may have committed a BBA of the earlier
/// value meanwhile. Maintenance connection only.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn unfollowed_feeders(
    conn: &mut sqlx::PgConnection,
    holders: &[Uuid],
    except: &[Uuid],
) -> Result<Vec<(Uuid, Uuid)>, DbError> {
    let fed: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT DISTINCT ed.source_id, mf.claim_id \
           FROM mass_functions mf JOIN edges ed ON ed.id = mf.slot_id \
          WHERE mf.claim_id = ANY($1) AND mf.slot_kind = 'edge' AND mf.retracted_at IS NULL \
            AND ed.source_type = 'claim' AND ed.source_id <> ALL($2) \
          ORDER BY 1, 2",
    )
    .bind(holders)
    .bind(except)
    .fetch_all(&mut *conn)
    .await?;
    if fed.is_empty() {
        return Ok(fed);
    }
    let sources: Vec<Uuid> = fed.iter().map(|(source, _)| *source).collect();
    let sql = format!(
        "WITH open AS MATERIALIZED ( \
            SELECT e.id::text AS id, e.event_type, e.details, e.created_at \
              FROM security_events e \
             WHERE e.event_type IN ('claim.publicized', 'claim.shared_with_team', \
                                    '{EVENT_PLAN_REVERTED}', '{EVENT_OPERATOR_MOVED}') \
               AND e.success \
               AND e.created_at >= '{WIDENING_ACTS_FROM}'::timestamptz \
               AND NOT EXISTS (SELECT 1 FROM security_events a \
                                WHERE a.event_type = '{EVENT_APPLIED}' \
                                  AND a.details->>'cause' = 'widening' \
                                  AND a.details->'trigger'->>'subject_id' = e.id::text)), \
         lists AS ( \
            SELECT o.details->'claim_ids' AS ids FROM open o \
             UNION ALL \
            SELECT p.details->'progress'->'next' FROM open o \
              JOIN security_events p ON p.event_type = '{EVENT_CONTINUED}' \
                                    AND p.details->'trigger'->>'subject_id' = o.id), \
         listed AS MATERIALIZED ( \
            SELECT DISTINCT x.id FROM lists l CROSS JOIN LATERAL jsonb_array_elements_text( \
                CASE WHEN jsonb_typeof(l.ids) = 'array' THEN l.ids ELSE '[]' END) AS x(id)) \
         SELECT s.id, NULL::uuid AS plan_id FROM unnest($1::uuid[]) AS s(id) \
          WHERE s.id::text IN (SELECT id FROM listed) \
          UNION \
         SELECT a.entity_id, a.plan_id FROM open o \
           JOIN privatization_audit a ON a.plan_id = (o.details->>'plan_id')::uuid \
          WHERE o.event_type = '{EVENT_PLAN_REVERTED}' \
            AND a.kind = 'claim' AND a.action = 'item.revert' \
            AND a.created_at = o.created_at AND a.entity_id = ANY($1)"
    );
    let named: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(&sql)
        .bind(&sources)
        .fetch_all(&mut *conn)
        .await?;
    let mut open: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    let mut reverted: std::collections::BTreeMap<Uuid, Vec<Uuid>> =
        std::collections::BTreeMap::new();
    for (source, plan) in named {
        match plan {
            None => _ = open.insert(source),
            Some(plan) => reverted.entry(plan).or_default().push(source),
        }
    }
    // The replay of a plan's revert leaves what a claim nobody changed gives.
    for (plan, mut sources) in reverted {
        let unchanged = unchanged_while_held(&mut *conn, plan, &sources).await?;
        sources.retain(|s| !unchanged.contains(s));
        open.extend(sources);
    }
    Ok(fed.into_iter().filter(|(s, _)| open.contains(s)).collect())
}

/// `opn AS (...)`: the open client transactions that can have written a claim or
/// a BBA, or hold a row a repair locks, by id and server process. Such a
/// transaction has an id of its own and holds a lock on `claims`, `edges` or
/// `mass_functions` that a plain read does not take: a writer's row locks and
/// the foreign keys to `claims` both do. So one that only reads, one that has
/// done nothing yet and one of a role that may not write are none.
/// Read from `pg_locks`, which every role sees in full.
const OPEN_WRITERS_CTE: &str = "\
    lk AS MATERIALIZED (SELECT * FROM pg_locks WHERE granted), \
    opn AS ( \
        SELECT x.transactionid::text::bigint AS xid, x.pid \
          FROM lk x \
         WHERE x.locktype = 'transactionid' AND x.mode = 'ExclusiveLock' \
           AND x.pid IS DISTINCT FROM pg_backend_pid() \
           AND EXISTS (SELECT 1 FROM lk r \
                        WHERE r.virtualtransaction = x.virtualtransaction \
                          AND r.locktype = 'relation' \
                          AND r.relation IN ('public.claims'::regclass, \
                                             'public.edges'::regclass, \
                                             'public.mass_functions'::regclass) \
                          AND r.database = (SELECT d.oid FROM pg_database d \
                                             WHERE d.datname = current_database()) \
                          AND r.mode NOT IN ('AccessShareLock', 'ShareUpdateExclusiveLock')))";

/// The open client transactions that can have written a claim or a BBA, or
/// hold a row a repair locks (`OPEN_WRITERS_CTE`), this session's own left out. A transaction's
/// savepoints are listed with it.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn open_writers<'e, E: sqlx::PgExecutor<'e>>(executor: E) -> Result<Vec<i64>, DbError> {
    let sql = format!("WITH {OPEN_WRITERS_CTE} SELECT DISTINCT xid FROM opn ORDER BY 1");
    Ok(sqlx::query_scalar(&sql).fetch_all(executor).await?)
}

/// Those of `writers` ([`open_writers`]) that have not ended.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn still_open<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    writers: &[i64],
) -> Result<Vec<i64>, DbError> {
    let sql = format!(
        "WITH {OPEN_WRITERS_CTE} SELECT DISTINCT xid FROM opn WHERE xid = ANY($1) ORDER BY 1"
    );
    Ok(sqlx::query_scalar(&sql)
        .bind(writers)
        .fetch_all(executor)
        .await?)
}

/// `lk`, `opn` and `waiting AS (...)`: the unanswered widening acts whose latest
/// [`EVENT_CONTINUED`] row waits for a transaction that is still open, since
/// when, and the server processes of those transactions.
fn waiting_cte() -> String {
    format!(
        "{OPEN_WRITERS_CTE}, \
         latest AS ( \
            SELECT DISTINCT ON (p.details->'trigger'->>'subject_id') \
                   p.details->'trigger'->>'subject_id' AS act, \
                   p.details->'progress' AS progress, p.created_at \
              FROM security_events p \
             WHERE p.event_type = '{EVENT_CONTINUED}' \
             ORDER BY p.details->'trigger'->>'subject_id', \
                      (p.details->'progress'->>'pass')::bigint DESC, p.created_at DESC), \
         waiting AS ( \
            SELECT l.act::uuid AS act, \
                   floor(extract(epoch FROM now() - l.created_at))::bigint AS waited_s, \
                   array_remove(array_agg(DISTINCT o.pid), NULL) AS pids \
              FROM latest l \
             CROSS JOIN LATERAL jsonb_array_elements_text( \
                   CASE WHEN l.progress->>'waiting' = 'true' \
                         AND jsonb_typeof(l.progress->'writers') = 'array' \
                        THEN l.progress->'writers' ELSE '[]'::jsonb END) AS w(xid) \
              JOIN opn o ON o.xid = w.xid::bigint \
             WHERE NOT EXISTS (SELECT 1 FROM security_events a \
                                WHERE a.event_type IN ('{EVENT_APPLIED}', '{EVENT_RETIRED}') \
                                  AND a.details->>'cause' = 'widening' \
                                  AND a.details->'trigger'->>'subject_id' = l.act) \
             GROUP BY l.act, l.created_at)"
    )
}

/// A widening act whose follow-up waits for a client transaction that was open
/// when it, or the last pass, changed a value, and still is.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, sqlx::FromRow)]
pub struct WaitingAct {
    /// The act's audit row.
    pub act_event_id: Uuid,
    /// How long it has waited for them, in seconds.
    pub waited_s: i64,
    /// The server processes (`pg_stat_activity.pid`) of those transactions.
    pub pids: Vec<i32>,
}

/// The widening acts that wait for an open client transaction, the longest
/// waiting first. Maintenance connection only.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn waiting_widening_acts<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
) -> Result<Vec<WaitingAct>, DbError> {
    let sql = format!(
        "WITH {} SELECT act AS act_event_id, waited_s, pids FROM waiting \
          ORDER BY waited_s DESC, act",
        waiting_cte()
    );
    Ok(sqlx::query_as(&sql).fetch_all(executor).await?)
}

/// Bound every lock wait of the caller's transaction to `ms` milliseconds.
///
/// # Errors
/// `DbError::QueryFailed` if the setting is refused.
pub async fn bound_lock_waits<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    ms: u32,
) -> Result<(), DbError> {
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(ms.to_string())
        .execute(executor)
        .await?;
    Ok(())
}

/// The claims every OPEN `edge_retract` row of `edge` recorded as its
/// `sources` (the `open` set of [`PENDING_CTE`]: the rows the next applied row
/// for the edge closes), distinct and sorted.
///
/// Two acts on one edge before a replay record two deferrals, and the replay
/// runs only the oldest one's trigger; its applied row then closes both. The
/// replay re-derives this union, so the second act's claims are not lost.
/// Every row read here was written by 120's deferral definer, which derives the
/// sources from the session's own BBA rows, or by the maintenance connection:
/// no caller names them.
///
/// Maintenance connection only (an application session cannot read other
/// principals' audit rows). Run it in the replay's transaction after the edge
/// row is locked, so an act in flight on the edge has committed its deferral.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn open_edge_retract_sources<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    edge: Uuid,
) -> Result<Vec<Uuid>, DbError> {
    let sql = format!(
        "{PENDING_CTE} \
         SELECT DISTINCT s.v::uuid \
           FROM open o \
          CROSS JOIN LATERAL jsonb_array_elements_text( \
                CASE WHEN jsonb_typeof(o.details->'trigger'->'sources') = 'array' \
                     THEN o.details->'trigger'->'sources' ELSE '[]'::jsonb END) AS s(v) \
          WHERE o.cause = 'edge_retract' \
            AND s.v ~* '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' \
            AND o.subj = regexp_replace(lower($5::text), '^urn:uuid:|[^0-9a-f]', '', 'g') \
          ORDER BY 1"
    );
    Ok(sqlx::query_scalar(&sql)
        .bind(EVENT_DEFERRED)
        .bind(EVENT_FAILED)
        .bind(EVENT_APPLIED)
        .bind(EVENT_RETIRED)
        .bind(edge)
        .fetch_all(executor)
        .await?)
}

/// Retire the pending cascade that the `cascade.deferred` /
/// `cascade.admin_failed` row `event_id` belongs to, without replaying it: an
/// [`EVENT_RETIRED`] row carrying that row's cause and trigger, the operator's
/// label and reason. The cascade then leaves the pending set like an applied
/// one; a later deferral of the same (cause, subject) is pending again.
/// Returns the new row's id.
///
/// Maintenance connection only: 117 refuses a `cascade.*` row from any other
/// session.
///
/// # Errors
/// `DbError::NotFound` when `event_id` is not a deferred or failed cascade
/// row; `DbError::QueryFailed` on a failed or refused statement.
pub async fn retire_pending<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    event_id: Uuid,
    retired_by: &str,
    reason: &str,
) -> Result<Uuid, DbError> {
    let id = Uuid::new_v4();
    let done = sqlx::query(
        "INSERT INTO security_events (id, event_type, agent_id, success, details) \
         SELECT $1, $2, NULL, true, \
                jsonb_build_object('cause', d.details->'cause', \
                                   'trigger', d.details->'trigger', \
                                   'migration', 117, \
                                   'outcome', 'retired_by_operator', \
                                   'retired_event_id', d.id, \
                                   'retired_by', $4::text, \
                                   'reason', $5::text) \
           FROM security_events d \
          WHERE d.id = $3 AND d.event_type IN ($6, $7)",
    )
    .bind(id)
    .bind(EVENT_RETIRED)
    .bind(event_id)
    .bind(retired_by)
    .bind(reason)
    .bind(EVENT_DEFERRED)
    .bind(EVENT_FAILED)
    .execute(executor)
    .await?;
    if done.rows_affected() == 0 {
        return Err(DbError::NotFound {
            entity: "pending cascade row".to_string(),
            id: event_id,
        });
    }
    Ok(id)
}

/// The event type of a dedup's revert record: the before-state of the rows
/// its repair changed, kept beside the applied row it belongs to.
pub const EVENT_DEDUP_REVERT: &str = "cascade.dedup_revert_record";

/// The event type of the record that a retired claim was a workflow step with no
/// mark of its own left on its row or edges
/// (`claim/mod.rs::record_moved_steps`): the replay of that replacement reads
/// it to classify the claim as the first run did, and a replacement of a later
/// version reads it to know that version for a step's.
pub const EVENT_MOVED_STEP: &str = "cascade.moved_step";

/// Keep a dedup repair's revert record, in the transaction of its applied row
/// `applied_event_id`.
///
/// It names OTHER writers' rows (their BBAs whole, with masses and owner
/// groups), so it is its own row with `agent_id` NULL: `security_events_read`
/// lets a principal read the rows naming it (the applied row excepted since
/// migration 169), and this one must be readable by privileged and admin
/// sessions only.
///
/// Maintenance connection only (117 refuses a `cascade.*` row elsewhere).
///
/// # Errors
/// `DbError::QueryFailed` if the INSERT is refused or fails.
pub async fn record_dedup_revert<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    applied_event_id: Uuid,
    dup: Uuid,
    revert: &serde_json::Value,
) -> Result<Uuid, DbError> {
    let details = serde_json::json!({
        "cause": "dedup",
        "applied_event_id": applied_event_id,
        "subject_id": dup,
        "identity_edge": revert.get("identity_edge"),
        "revert": revert,
    });
    record(executor, EVENT_DEDUP_REVERT, None, true, &details).await
}

/// The revert record kept for the dedup of `dup` whose act wrote identity edge
/// `identity_edge` ([`record_dedup_revert`]), with the id of the applied row it
/// belongs to. The FIRST one: a later repair of the same mark (a stale replay)
/// finds nothing left to move, so its record is empty. `None` when there is none: the dedup was repaired before revert
/// records existed, or not through the administrative cascade.
///
/// Maintenance connection only.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query, or a record without a readable
/// applied row id.
pub async fn dedup_revert_record<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    dup: Uuid,
    identity_edge: Uuid,
) -> Result<Option<(Uuid, serde_json::Value)>, DbError> {
    let row: Option<(Option<Uuid>, serde_json::Value)> = sqlx::query_as(
        "SELECT (details->>'applied_event_id')::uuid, details->'revert' FROM security_events \
          WHERE event_type = $1 AND agent_id IS NULL \
            AND lower(details->>'subject_id') = $2 \
            AND lower(details->>'identity_edge') = $3 \
          ORDER BY created_at ASC, id ASC LIMIT 1",
    )
    .bind(EVENT_DEDUP_REVERT)
    .bind(dup.to_string())
    .bind(identity_edge.to_string())
    .fetch_optional(executor)
    .await?;
    match row {
        None => Ok(None),
        Some((Some(applied), record)) => Ok(Some((applied, record))),
        Some((None, _)) => Err(DbError::InvalidData {
            reason: "a dedup revert record names no applied row".to_string(),
        }),
    }
}

/// The OPEN (deferred or failed, not yet answered by an applied or retired
/// row) dedup cascades of `dup`, oldest first. An un-mark retires them: their
/// repair would otherwise run after the duplicate is current again, fail its
/// "is this a retired duplicate" check, and stay pending until an operator
/// retired it.
///
/// Maintenance connection only.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub async fn open_dedup_cascades<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    dup: Uuid,
) -> Result<Vec<Uuid>, DbError> {
    let sql = format!(
        "{PENDING_CTE} SELECT o.id FROM open o \
          WHERE o.cause = 'dedup' \
            AND o.subj = regexp_replace(lower($5), '[^0-9a-f]', '', 'g') \
          ORDER BY o.created_at, o.id"
    );
    Ok(sqlx::query_scalar(&sql)
        .bind(EVENT_DEFERRED)
        .bind(EVENT_FAILED)
        .bind(EVENT_APPLIED)
        .bind(EVENT_RETIRED)
        .bind(dup.to_string())
        .fetch_all(executor)
        .await?)
}
