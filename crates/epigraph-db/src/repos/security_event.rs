//! Repository for security event audit log persistence
//!
//! # Design Notes
//!
//! This repository mirrors the `SecurityAuditLog` trait from `epigraph-api` but
//! uses async methods and primitive types to avoid a circular dependency.
//! The API layer adapts these into the synchronous `SecurityAuditLog` trait.
//!
//! Row types use primitives only. The `details` column stores a JSONB blob that
//! captures event-variant-specific fields (e.g. failure_reason, rotation_reason).
//! The `ip_address` column is INET and is returned as `Option<String>` via ::text cast.
//! The `correlation_id` column is VARCHAR(64) nullable.

use crate::errors::DbError;
use chrono::{DateTime, Utc};
use serde_json::Value as JsonValue;
use sqlx::PgPool;
use tracing::instrument;
use uuid::Uuid;

/// A database row from the `security_events` table.
///
/// Uses primitive types to avoid importing `epigraph-api` types and creating
/// a circular dependency. The API layer converts this to `SecurityEvent`.
#[derive(Debug, Clone)]
pub struct SecurityEventRow {
    pub id: Uuid,
    /// Discriminator string: "auth_attempt", "signature_verification", etc.
    pub event_type: String,
    /// Optional agent UUID (nullable for events like SuspiciousActivity).
    pub agent_id: Option<Uuid>,
    /// Whether the event was a success (null for events that have no success concept).
    pub success: Option<bool>,
    /// Event-variant-specific fields stored as JSONB.
    pub details: JsonValue,
    /// IP address as text (INET stored as String for portability). Nullable.
    pub ip_address: Option<String>,
    /// User-agent header string from the request. Nullable.
    pub user_agent: Option<String>,
    /// Request correlation ID for distributed tracing. Nullable (VARCHAR(64)).
    pub correlation_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Filter criteria for querying `security_events`.
///
/// All fields are optional; omitting a field means "match any value".
#[derive(Debug, Clone, Default)]
pub struct SecurityEventFilter {
    /// Filter by agent UUID.
    pub agent_id: Option<Uuid>,
    /// Filter by event_type discriminator string.
    pub event_type: Option<String>,
    /// Filter events created on or after this time.
    pub from: Option<DateTime<Utc>>,
    /// Filter events created on or before this time.
    pub until: Option<DateTime<Utc>>,
    /// When true, only return rows where `success = false`.
    pub failures_only: bool,
    /// Maximum number of rows to return (ORDER BY created_at DESC).
    pub limit: Option<i64>,
}

/// The audit row of a retired claim that was made current again
/// (`epigraph_claims_reopen_audit`, migrations 446 and 489).
const EVENT_CLAIM_REOPENED: &str = "claim.reopen.transitional";

/// The ids an [`EVENT_CLAIM_REOPENED`] row keeps of the retirement that ended,
/// in `details.prior`: the retirer, the operator it acted for and the
/// successor. The table is their only copy once the claim is current; a read
/// answers them to no caller. `get_claim` does not name the two agents either,
/// and names a successor only to a caller that can read it, which this read
/// does not look up.
const UNANSWERED_OF_PRIOR: [&str; 3] = ["retired_by", "retired_on_behalf_of", "retired_into"];

/// `details` as [`SecurityEventRepository::query`] answers it.
fn answered_details(event_type: &str, mut details: JsonValue) -> JsonValue {
    if event_type == EVENT_CLAIM_REOPENED {
        if let Some(prior) = details.get_mut("prior").and_then(JsonValue::as_object_mut) {
            for key in UNANSWERED_OF_PRIOR {
                prior.remove(key);
            }
        }
    }
    details
}

/// Repository for `security_events` table operations.
///
/// All methods are async and take a `&PgPool`, following the project pattern.
/// No trait is implemented here to avoid circular dependencies with `epigraph-api`.
pub struct SecurityEventRepository;

impl SecurityEventRepository {
    /// Insert a new security event row. Returns the row as written.
    ///
    /// **The statement deliberately has no `RETURNING` clause.** PostgreSQL
    /// applies a table's SELECT policy to the rows a `RETURNING` produces, so
    /// once migration 077 gives `security_events` a principal-keyed
    /// `security_events_read`, an `INSERT … RETURNING` of an event whose
    /// `agent_id` is not the session principal is refused `42501 new row
    /// violates row-level security policy` — while the identical INSERT without
    /// `RETURNING` succeeds. That would have defeated the whole point of
    /// `security_events_append` being permissive, which exists so that an actor
    /// can never suppress its own audit record by failing a predicate. Both call
    /// sites (`middleware/rate_limit.rs` and `oauth/providers/provision.rs`)
    /// spawn this and discard the returned value behind a `tracing::warn!`, so
    /// the failure would not have surfaced as a 500 — the OAuth provisioning
    /// audit trail would simply have stopped being written. It is invisible to
    /// CI, which connects as a `BYPASSRLS` superuser.
    ///
    /// Echoing the input back is exact: every column is bound from `row`, and
    /// the database defaults nothing here.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the INSERT fails.
    #[instrument(skip(pool, row))]
    pub async fn log(pool: &PgPool, row: SecurityEventRow) -> Result<SecurityEventRow, DbError> {
        // ip_address is passed as text and cast to INET in the query.
        sqlx::query!(
            r#"
            INSERT INTO security_events (
                id, event_type, agent_id, success, details,
                ip_address, user_agent, correlation_id, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6::inet, $7, $8, $9)
            "#,
            row.id,
            row.event_type,
            row.agent_id,
            row.success,
            row.details,
            row.ip_address.clone() as Option<String>,
            row.user_agent,
            row.correlation_id,
            row.created_at,
        )
        .execute(pool)
        .await
        .map_err(DbError::from)?;

        Ok(row)
    }

    /// Whether `client_id` (a token's `sub`) is an ACTIVE `oauth_clients` row
    /// that GRANTS `claims:admin` and is bound to `agent_id`: the exact
    /// predicate migration 111's `epigraph_admin_patch_claim` re-checks
    /// (`ADM02`), for admin writes that do not go through that definer.
    ///
    /// Batch H-b review: the workflow step ops accepted `claims:admin` from the
    /// token's SCOPE alone, so a token whose client record grants nothing (or
    /// whose client was de-scoped after the mint) kept cross-owner workflow
    /// mutation while the same token was refused on `update_labels`.
    /// `oauth_clients` has no row security (077 section 9 keeps it policy-free
    /// so the token mint can update it), so the application login reads it
    /// directly; nothing here needs a viewer.
    ///
    /// # Once the admin-scope switch is armed (elevation plan EL-10)
    ///
    /// `armed` is the request's admin-scope posture (the caller's
    /// `AuthContext::admin_scopes`, read by its auth layer; never read here, on
    /// the caller's transaction, where a database without migration 128 would
    /// abort it). ARMED, a standing `claims:admin` grant is no longer admin
    /// authority: the predicate becomes "this connection is ELEVATED"
    /// (`epigraph_is_elevated()`, a live elevation session of this principal
    /// on the stamped family, re-checked by the database). A write
    /// transaction is never stamped elevated (an elevated viewer gets no write
    /// transaction), so armed, the audited admin WRITE paths are closed: they
    /// are maintenance-CLI-only (plan EQ-5). Unarmed: the grant, as before.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the SELECT fails.
    pub async fn admin_grant_is_live<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        client_id: Uuid,
        agent_id: Uuid,
        armed: bool,
    ) -> Result<bool, DbError> {
        if armed {
            let elevated: bool = sqlx::query_scalar("SELECT public.epigraph_is_elevated()")
                .fetch_one(executor)
                .await?;
            return Ok(elevated);
        }
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM oauth_clients c \
                             WHERE c.id = $1 AND c.agent_id = $2 AND c.status = 'active' \
                               AND 'claims:admin' = ANY (c.granted_scopes))",
        )
        .bind(client_id)
        .bind(agent_id)
        .fetch_one(executor)
        .await?;
        Ok(live)
    }

    /// Write an admin audit row through migration 112's SECURITY DEFINER
    /// `epigraph_admin_audit_write`, on the CALLER's transaction, so it commits
    /// or rolls back with the admin write it records.
    ///
    /// For an admin write whose rows need no definer of their own (the workflow
    /// admin arm: its rows are written on the system stamp). A plain INSERT is
    /// refused there by `security_events_append`, which admits an attributed
    /// row only for the SESSION principal (the system agent, not the admin);
    /// measured on config A. The definer re-checks the token's client record
    /// with migration 111's predicate (`ADM02`) and records `admin` as the
    /// event's agent. `event_type` must be one the function lists (`ADM03`).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` carrying the definer's `42501` (`ADM01` /
    /// `ADM02`) or `22023` (`ADM03`) refusal; nothing is written then.
    pub async fn admin_audit_write(
        conn: &mut sqlx::PgConnection,
        client_id: Uuid,
        token_jti: Uuid,
        admin: Uuid,
        event_type: &str,
        details: &JsonValue,
    ) -> Result<(), DbError> {
        sqlx::query("SELECT public.epigraph_admin_audit_write($1, $2, $3, $4, $5)")
            .bind(client_id)
            .bind(token_jti)
            .bind(admin)
            .bind(event_type)
            .bind(details)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// The `event_type` of the row [`Self::record_admin_borrow`] writes.
    pub const ADMIN_BORROW: &'static str = "claims.admin_borrow";

    /// Record a `claims:admin` BORROW of this MCP server's stamp on the
    /// borrowed transaction itself, through migration 439's SECURITY DEFINER
    /// `epigraph_record_admin_borrow`, so the record commits or rolls back
    /// with the act it admits.
    ///
    /// `conn` must be the borrowed transaction: stamped as the MCP server's
    /// own agent, which must be the registered `mcp-server` system agent. The
    /// definer re-checks that `client_id` (the token's `sub`, an
    /// `oauth_clients.id`) is active, bound to `caller` and grants
    /// `claims:admin` (migration 111's `ADM02` predicate), writes one
    /// [`Self::ADMIN_BORROW`] `security_events` row attributed to `caller`,
    /// and one `admin_borrow_acts` row for (this transaction, `claim`). Once
    /// the operator binding is armed, the claims trigger reads that row: a
    /// successor of `claim` written on this transaction and credited to
    /// `caller` is bound on `caller` (`OPL01`), still needs `caller`'s own
    /// declared claim_write scope (`AGS01`) and role-holder rule (`ROL01`),
    /// and is relieved only of the membership test of `caller`'s writer
    /// scope (`OPL02`). Row security still holds the act to the server
    /// agent's writable groups.
    ///
    /// The callers are the MCP server's `tools::supersede::begin_claim_act`,
    /// and `mark_duplicates_onto` for the further sources of a batch
    /// (`crates/epigraph-mcp/tests/write_identity_ratchet.rs` pins them).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` carrying the definer's refusal, nothing
    /// written: `42501` (`ABR02`) when the session principal is not the
    /// registered `mcp-server` agent, `42501` (`ADM02`) when the client grants
    /// `caller` no live `claims:admin`, and `23505` for a second record of
    /// `claim` on the same transaction.
    pub async fn record_admin_borrow(
        conn: &mut sqlx::PgConnection,
        caller: Uuid,
        client_id: Uuid,
        claim: Uuid,
    ) -> Result<(), DbError> {
        sqlx::query("SELECT public.epigraph_record_admin_borrow($1, $2, $3)")
            .bind(caller)
            .bind(client_id)
            .bind(claim)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// Write the [`Self::ADMIN_BORROW`] audit row of an UN-MARK admitted by a
    /// `claims:admin` borrow, on the un-mark's own transaction, and return
    /// whether it was written.
    ///
    /// `conn` must be the MAINTENANCE transaction the un-mark commits on. The
    /// request's gate already recorded the borrow through
    /// [`Self::record_admin_borrow`], which refuses any principal but the
    /// registered MCP server agent (`ABR02`), and rolled back; this connection
    /// carries no principal, so it cannot call the recorder. It inserts the
    /// row directly, which migration 439's
    /// `security_events_admin_borrow_privileged` admits from a privileged
    /// session only: on an application session the INSERT is refused.
    ///
    /// The row is the recorder's, plus `details.act = 'unmark_duplicate'`. It
    /// is written only while `server_agent` is the registered `mcp-server`
    /// system agent and `client_id` is active, bound to `caller` and grants
    /// `claims:admin` (the recorder's own `ADM02` predicate); otherwise
    /// `false`, nothing written, and the caller must refuse the un-mark. No
    /// `admin_borrow_acts` row is written: that record lends authority to a
    /// stamped transaction, and nothing is borrowed on this one.
    ///
    /// The one caller is the MCP server's `tools::supersede`
    /// `BorrowedUnmarkAudit` (`write_identity_ratchet.rs` pins it).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the INSERT fails or is refused.
    pub async fn audit_admin_borrowed_unmark(
        conn: &mut sqlx::PgConnection,
        caller: Uuid,
        client_id: Uuid,
        claim: Uuid,
        server_agent: Uuid,
    ) -> Result<bool, DbError> {
        let done = sqlx::query(
            "INSERT INTO public.security_events (event_type, agent_id, success, details) \
             SELECT $1, $2, true, jsonb_build_object( \
                        'admin_agent_id', $2, 'client_id', $3, 'claim_id', $4, \
                        'server_agent_id', $5, 'txid', pg_catalog.txid_current(), \
                        'act', 'unmark_duplicate') \
              WHERE EXISTS (SELECT 1 FROM public.system_agents s \
                             WHERE s.agent_id = $5 AND s.role = 'mcp-server') \
                AND EXISTS (SELECT 1 FROM public.oauth_clients c \
                             WHERE c.id = $3 AND c.agent_id = $2 AND c.status = 'active' \
                               AND 'claims:admin' = ANY (c.granted_scopes))",
        )
        .bind(Self::ADMIN_BORROW)
        .bind(caller)
        .bind(client_id)
        .bind(claim)
        .bind(server_agent)
        .execute(&mut *conn)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// The `event_type` of [`Self::workflow_caller_write`]'s row.
    pub const WORKFLOW_CALLER_WRITE: &'static str = "workflows.caller_write";

    /// Record the PROVENANCE of a hierarchical-workflow write admitted over the
    /// authenticated transport through a non-admin arm (the submitter or the
    /// submitter's operator), on the CALLER's transaction, so it commits or
    /// rolls back with the write.
    ///
    /// Those writes are authored by, and stamped from, the workflow-ingest
    /// system agent, so the rows they make name no caller; `details` carries
    /// who acted and on whose authority. The row is attributed (`agent_id`) to
    /// the SESSION principal, `epigraph_principal_id()`, which on that
    /// transaction is the system agent: migration 077's
    /// `security_events_append` admits an attributed row only for the session
    /// principal, and the acting agent is not it. Attributing it there is also
    /// the truth about who wrote the rows; the actor is `details`'
    /// `acting_agent`. (The admin arm's row goes through migration 112's
    /// definer instead, [`Self::admin_audit_write`], which re-checks the admin
    /// grant and records the admin as the event's agent.)
    ///
    /// No `RETURNING`, for the reason [`Self::log`] gives.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the INSERT fails; the caller's write
    /// then rolls back with it.
    pub async fn workflow_caller_write(
        conn: &mut sqlx::PgConnection,
        details: &JsonValue,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ($1, public.epigraph_principal_id(), true, $2)",
        )
        .bind(Self::WORKFLOW_CALLER_WRITE)
        .bind(details)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// The `event_type` of a plan whose link says what a reviewer rejected.
    pub const REJECTED_LINK_RESTATED: &'static str = "workflows.rejected_link_restated";

    /// Record, on the ingest's own transaction, which links of plan
    /// `workflow_id` were written where a reviewer had rejected the same one.
    /// Attributed to the session principal, as [`Self::workflow_caller_write`].
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the INSERT fails; the ingest then
    /// rolls back with it.
    pub async fn rejected_link_restated(
        conn: &mut sqlx::PgConnection,
        workflow_id: Uuid,
        links: &[crate::repos::candidate_state::RestoredLink],
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ($1, public.epigraph_principal_id(), true, \
                     jsonb_build_object('workflow_id', $2::uuid, 'links', $3::jsonb))",
        )
        .bind(Self::REJECTED_LINK_RESTATED)
        .bind(workflow_id)
        .bind(sqlx::types::Json(links))
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Query security events matching optional filter criteria.
    ///
    /// Results are ordered by `created_at DESC` (most recent first). `details`
    /// is as stored, except that the row of a reopened claim is answered
    /// without the retirer, the operator and the successor of the retirement
    /// that ended ([`UNANSWERED_OF_PRIOR`]), to every caller.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the SELECT fails.
    #[instrument(skip(executor))]
    pub async fn query<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        filter: SecurityEventFilter,
    ) -> Result<Vec<SecurityEventRow>, DbError> {
        let limit = filter.limit.unwrap_or(1000).min(10_000);

        // All filter parameters are passed to the parameterized query.
        // NULL parameters are treated as "match any" via IS NULL checks in WHERE.
        // failures_only: when true, only rows with success=false are returned;
        //   success IS NULL rows are excluded (they are not failures by default).
        let rows = sqlx::query!(
            r#"
            SELECT
                id,
                event_type,
                agent_id,
                success,
                details,
                ip_address::text AS ip_address,
                user_agent,
                correlation_id,
                created_at
            FROM security_events
            WHERE
                ($1::uuid IS NULL        OR agent_id   = $1)
            AND ($2::text IS NULL        OR event_type = $2)
            AND ($3::timestamptz IS NULL OR created_at >= $3)
            AND ($4::timestamptz IS NULL OR created_at <= $4)
            AND (NOT $5                  OR success = false)
            ORDER BY created_at DESC
            LIMIT $6
            "#,
            filter.agent_id as Option<Uuid>,
            filter.event_type as Option<String>,
            filter.from as Option<DateTime<Utc>>,
            filter.until as Option<DateTime<Utc>>,
            filter.failures_only,
            limit,
        )
        .fetch_all(executor)
        .await
        .map_err(DbError::from)?;

        Ok(rows
            .into_iter()
            .map(|r| SecurityEventRow {
                details: answered_details(&r.event_type, r.details),
                id: r.id,
                event_type: r.event_type,
                agent_id: r.agent_id,
                success: r.success,
                ip_address: r.ip_address,
                user_agent: r.user_agent,
                correlation_id: r.correlation_id,
                created_at: r.created_at,
            })
            .collect())
    }

    /// Whether the session on `executor` reads EVERY principal's security
    /// events: the administrator arm of the `security_events_read` policy
    /// (migration 169), a platform custodian, or, with the admin scopes armed,
    /// an elevated session. A route that pairs those events with a table that
    /// has no row security asks it, so both halves admit the same callers.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the SELECT fails.
    #[instrument(skip(executor))]
    pub async fn session_reads_every_principal<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
    ) -> Result<bool, DbError> {
        let admin: Option<bool> = sqlx::query_scalar(
            "SELECT CASE WHEN public.epigraph_admin_scopes_armed() \
                         THEN public.epigraph_is_elevated() \
                         ELSE public.epigraph_is_instance_admin(public.epigraph_principal_id()) \
                    END",
        )
        .fetch_one(executor)
        .await?;
        Ok(admin.unwrap_or(false))
    }

    /// Count failure events for a specific agent since a given timestamp.
    ///
    /// A row is counted as a failure when `success = false`.
    /// This is used for lockout detection (e.g. brute-force auth attempts).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the COUNT query fails.
    #[instrument(skip(pool))]
    pub async fn count_recent_failures(
        pool: &PgPool,
        agent_id: Uuid,
        since: DateTime<Utc>,
    ) -> Result<i64, DbError> {
        let row = sqlx::query!(
            r#"
            SELECT COUNT(*) AS "count!"
            FROM security_events
            WHERE agent_id   = $1
              AND success     = false
              AND created_at >= $2
            "#,
            agent_id,
            since,
        )
        .fetch_one(pool)
        .await
        .map_err(DbError::from)?;

        Ok(row.count)
    }

    /// Where THIS connection comes from, as the server sees it, for an audit
    /// row written on it: `(inet_client_addr(), application_name)`.
    ///
    /// `inet_client_addr()` is `NULL` on a Unix-socket connection, so the
    /// address is optional; `application_name` is whatever the client set
    /// (empty is returned as `None`). Both are recorded beside the login, not
    /// instead of it: neither is an identity, but together with the login and
    /// the OS uid they narrow down who ran an operator command.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    pub async fn connection_origin_conn(
        conn: &mut sqlx::PgConnection,
    ) -> Result<(Option<String>, Option<String>), DbError> {
        let (addr, app): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT host(inet_client_addr()), \
                    NULLIF(current_setting('application_name', true), '')",
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| DbError::QueryFailed { source: e })?;
        Ok((addr, app))
    }

    /// Append a security event on a CALLER-SUPPLIED connection.
    ///
    /// [`Self::log`] takes a `&PgPool` and is right for the two call sites that
    /// fire-and-forget from a middleware. This one exists because FINAL-PLAN
    /// §6.5.5's sixth re-validation condition requires the event and the plan
    /// state flip to be the SAME transaction: the handler refuses to dispatch
    /// unless `dispatched_by` matches the `agent_id` on the `security_events`
    /// row the HTTP layer wrote for this `correlation_id`, and an event written
    /// on a separate pool connection can commit while the flip rolls back —
    /// leaving a correlation id that authorises a plan nobody dispatched.
    ///
    /// No `RETURNING`, for the reason [`Self::log`] gives at length: PostgreSQL
    /// applies the SELECT policy to a `RETURNING` projection, so an event whose
    /// `agent_id` is not the session principal would be refused `42501` while
    /// the identical INSERT without it succeeds.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the INSERT fails.
    pub async fn log_conn(
        conn: &mut sqlx::PgConnection,
        row: &SecurityEventRow,
    ) -> Result<(), DbError> {
        sqlx::query(
            r#"
            INSERT INTO security_events (
                id, event_type, agent_id, success, details,
                ip_address, user_agent, correlation_id, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6::inet, $7, $8, $9)
            "#,
        )
        .bind(row.id)
        .bind(&row.event_type)
        .bind(row.agent_id)
        .bind(row.success)
        .bind(&row.details)
        .bind(row.ip_address.as_deref())
        .bind(row.user_agent.as_deref())
        .bind(row.correlation_id.as_deref())
        .bind(row.created_at)
        .execute(&mut *conn)
        .await
        .map_err(DbError::from)
        .map(|_| ())
    }

    /// Does a `security_events` row of this `event_type` and `correlation_id`
    /// exist, attributed to this agent AND to this subject?
    ///
    /// The machine form of FINAL-PLAN §6.5.5's sixth condition. It is written as
    /// an `EXISTS` rather than as "fetch the row and compare" so that the
    /// no-such-row case and the wrong-agent case are the SAME answer — `false` —
    /// and neither can be mistaken for the other by a caller that forgets to
    /// handle an `Option`. A job payload whose correlation id names no event is
    /// exactly the hand-enqueued job this condition exists to refuse, and it must
    /// fail CLOSED.
    ///
    /// `agent_id IS NOT DISTINCT FROM $3` rather than `=`, because `agent_id` is
    /// nullable and `NULL = <uuid>` is `NULL`, which an `EXISTS` reads as false
    /// — the right answer here, but by accident rather than by statement.
    ///
    /// # `subject_key` / `subject` bind the row to what it authorises
    ///
    /// §6.5.5's wording is "the `security_events` row the HTTP layer wrote for
    /// THIS `correlation_id`" for THIS dispatch. Without the subject predicate
    /// the question degrades to "did this agent ever dispatch SOMETHING under
    /// this correlation id", and a correlation id issued for one plan would
    /// satisfy the condition for a job naming another plan of the same
    /// dispatcher. The dispatching route already writes the subject into
    /// `details`, so binding it costs one comparison. A row missing the key, or
    /// carrying a different value, is `false` — the same fail-closed answer as
    /// no row at all.
    ///
    /// # Which connection
    ///
    /// The MAINTENANCE one. Migration 077's `security_events_read` is keyed on
    /// the session principal, and a job handler has no principal, so on an app
    /// connection this returns `false` for every correlation id and the handler
    /// refuses every plan.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    pub async fn correlation_is_attributed_to_conn(
        conn: &mut sqlx::PgConnection,
        event_type: &str,
        correlation_id: &str,
        agent_id: Uuid,
        subject: (&str, Uuid),
    ) -> Result<bool, DbError> {
        let (subject_key, subject_id) = subject;
        sqlx::query_scalar::<_, bool>(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM security_events e
                 WHERE e.event_type = $1
                   AND e.correlation_id = $2
                   AND e.agent_id IS NOT DISTINCT FROM $3
                   AND (e.details ->> $4) = $5::text)
            "#,
        )
        .bind(event_type)
        .bind(correlation_id)
        .bind(agent_id)
        .bind(subject_key)
        .bind(subject_id.to_string())
        .fetch_one(&mut *conn)
        .await
        .map_err(DbError::from)
    }
}

#[cfg(test)]
mod tests {
    #[sqlx::test(migrations = "../../migrations")]
    async fn test_security_event_placeholder(_pool: sqlx::PgPool) {
        // Integration tests live in tests/security_event_tests.rs once
        // the migration for security_events exists.
    }
}
