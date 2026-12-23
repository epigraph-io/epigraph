//! Database connection pool management.
//!
//! # `ScopedPool` — tenancy at connection checkout (plan §0.5)
//!
//! [`ScopedPool`] is the newtype that owns connection acquisition for
//! tenancy-aware work. It exists because the session GUCs the RLS policies read
//! (`epigraph.group_ids`, `epigraph.writable_group_ids`,
//! `epigraph.principal_id`, and since the elevation stack
//! `epigraph.elevation_id` / `epigraph.family_id`) must be stamped from the
//! **same** [`Viewer`] value
//! that supplies the in-query `$V` bind, and because the release-time scrub that
//! keeps a recycled connection from carrying one tenant's group set to the next
//! can only be installed at pool-construction time
//! (`PgPoolOptions::after_release`, which `PgPool` exposes no setter for).
//!
//! That second point is why `ScopedPool::connect` builds its own pool rather
//! than wrapping an existing `PgPool`: a scrub that cannot be attached is a
//! security control that exists only in the test suite.
//!
//! ## CLAUDE.md and "all SQL lives in `repos/`"
//!
//! The one statement this module emits — the five-GUC `set_config` — is
//! deliberately here and not under `repos/`. It is not a query against a domain
//! table; it is connection *configuration*, the transport for the predicate the
//! repo layer binds. Putting it in a repository would mean a repository function
//! callable with a `Viewer` different from the one the caller later binds, which
//! is precisely the drift plan §4.5 requirement 1 exists to prevent. Instead it
//! lives in one private function, [`apply_session_gucs`], with no other caller.

use crate::errors::DbError;
use crate::visibility::{MaintenanceLease, SystemReason, Viewer};
use sqlx::pool::PoolConnection;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use std::marker::PhantomData;
use std::str::FromStr;
use std::time::Duration;
use tracing::{info, instrument, warn};

/// Create a PostgreSQL connection pool with default settings
///
/// # Arguments
/// * `database_url` - PostgreSQL connection URL (e.g., "postgres://user:pass@host/db")
///
/// # Errors
/// Returns `DbError::ConnectionFailed` if the connection cannot be established.
#[instrument(skip(database_url))]
pub async fn create_pool(database_url: &str) -> Result<PgPool, DbError> {
    info!("Creating PostgreSQL connection pool");

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(5))
        .connect(database_url)
        .await
        .map_err(|source| DbError::ConnectionFailed { source })?;

    info!("PostgreSQL connection pool created successfully");
    Ok(pool)
}

/// Create a PostgreSQL connection pool with custom options
///
/// # Arguments
/// * `database_url` - PostgreSQL connection URL
/// * `max_connections` - Maximum number of connections in the pool
/// * `timeout` - Connection acquisition timeout in seconds
///
/// # Errors
/// Returns `DbError::ConnectionFailed` if the connection cannot be established.
#[instrument(skip(database_url))]
pub async fn create_pool_with_options(
    database_url: &str,
    max_connections: u32,
    timeout: u64,
) -> Result<PgPool, DbError> {
    info!(
        max_connections = max_connections,
        timeout_secs = timeout,
        "Creating PostgreSQL connection pool with custom options"
    );

    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(timeout))
        .connect(database_url)
        .await
        .map_err(|source| DbError::ConnectionFailed { source })?;

    info!("PostgreSQL connection pool created successfully");
    Ok(pool)
}

/// Create a PostgreSQL connection pool from parsed options
///
/// This allows for more fine-grained control over connection parameters.
///
/// # Errors
/// Returns `DbError::ConnectionFailed` if the connection cannot be established.
#[instrument]
pub async fn create_pool_from_options(
    options: PgConnectOptions,
    max_connections: u32,
) -> Result<PgPool, DbError> {
    info!(
        max_connections = max_connections,
        "Creating PostgreSQL connection pool from options"
    );

    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(options)
        .await
        .map_err(|source| DbError::ConnectionFailed { source })?;

    info!("PostgreSQL connection pool created successfully");
    Ok(pool)
}

// =============================================================================
// The maintenance DSN — plan PR-15
// =============================================================================

/// The environment variable naming the connection every background writer must
/// use once RLS is FORCEd (PR-17).
pub const MAINTENANCE_DATABASE_URL: &str = "MAINTENANCE_DATABASE_URL";

/// The refusal a REQUEST-SERVING process (`server`, `epigraph-mcp-full` on any
/// transport) prints when [`MAINTENANCE_DATABASE_URL`] is set in its
/// environment (operator decision D9, batch W12a).
pub const REQUEST_UNIT_HOLDS_MAINTENANCE_DSN: &str =
    "MAINTENANCE_DATABASE_URL is set; a request-serving process never holds the maintenance DSN \
     (operator decision D9). Remove it from this unit's EnvironmentFile; cascades are applied by \
     epigraph-cascade-replay.timer.";

/// The one INFO line a request-serving process logs (target
/// `tenancy.maintenance`) when it starts without a maintenance DSN, which is the
/// only state D9 supports.
pub const MAINTENANCE_SURFACE_NOT_SERVED: &str =
    "maintenance surface not served by this unit (D9); cascades defer to \
     epigraph-cascade-replay.timer, jobs run on epigraph-jobs-drain.timer";

/// Whether a REQUEST-SERVING process may start, given the value of
/// [`MAINTENANCE_DATABASE_URL`] in its environment (operator decision D9).
///
/// The maintenance DSN is held only by the timers (`replay_deferred_cascades`,
/// `drain_jobs`) and the operator's CLIs. A request-serving process that finds
/// the variable set is exactly the misconfiguration D9 forbids, and would
/// otherwise silently re-arm in-process cascades, so it refuses to start: one
/// code path, every environment, no override.
///
/// An exported-but-EMPTY (or whitespace) value is treated as unset, the same
/// rule [`resolve_maintenance_url`] applies: it carries no credential, so the
/// process holds nothing D9 removes.
///
/// # Errors
/// [`REQUEST_UNIT_HOLDS_MAINTENANCE_DSN`] when the variable carries a value.
pub fn request_unit_maintenance_dsn_check(configured: Option<&str>) -> Result<(), &'static str> {
    match configured {
        Some(v) if !v.trim().is_empty() => Err(REQUEST_UNIT_HOLDS_MAINTENANCE_DSN),
        _ => Ok(()),
    }
}

/// Where [`maintenance_database_url`] got its answer.
///
/// Carried rather than discarded because the two cases have different
/// consequences under FORCE, and the difference must reach the log line and the
/// verdict rather than being flattened at the call site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaintenanceDsnSource {
    /// `MAINTENANCE_DATABASE_URL` was set and used.
    Configured,
    /// `MAINTENANCE_DATABASE_URL` was unset or empty; the application DSN is
    /// being reused. Correct only while no protected table is FORCEd.
    FellBackToApplicationDsn,
}

impl MaintenanceDsnSource {
    /// A stable label for logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            MaintenanceDsnSource::Configured => "maintenance_database_url",
            MaintenanceDsnSource::FellBackToApplicationDsn => "database_url_fallback",
        }
    }
}

/// Resolve the DSN a background writer should connect on.
///
/// `MAINTENANCE_DATABASE_URL` if set; otherwise `app_url` with a WARN. The
/// fallback is deliberately *not* dead code and deliberately *not* silent: a
/// hard refusal here would brick every background writer on any cluster where
/// migration 060's `CREATE ROLE` only `RAISE NOTICE`d (060 downgrades
/// `insufficient_privilege` to a notice), and a silent fallback is how a
/// maintenance job ends up on an application connection without anyone
/// noticing. The refusal lives in [`maintenance_verdict`] instead, where it is
/// conditioned on RLS actually being FORCEd — see that function for the rule
/// and why it was chosen over an unconditional `epigraph_bypass()` assertion.
///
/// ## The database-name guard, and exactly what it does and does not cover
///
/// A maintenance DSN that points at a *different database* than the
/// application DSN is the worst outcome available: every read succeeds and
/// returns nothing, every write succeeds and lands nowhere. That is the same
/// vacuous-green shape a bypass viewer on an unprivileged connection produces,
/// relocated into configuration. It is also the realistic accident — an
/// operator (or an inherited environment in a test harness) exporting one
/// variable globally while `DATABASE_URL` varies per process. So the two DSNs
/// must name the same **effective database**, and disagreement is a hard error.
///
/// The name is the only axis that refuses. HOST and PORT are compared too, but
/// they only WARN, and the asymmetry is deliberate rather than an oversight:
/// `localhost` / `127.0.0.1` / a container DNS name / a unix-socket DSN
/// routinely denote the same server, so a host-equality *refusal* would
/// boot-fail correctly-configured deployments — a self-inflicted outage to
/// prevent a misconfiguration. A same-name/different-cluster DSN (a
/// `MAINTENANCE_DATABASE_URL` copy-pasted from staging while `DATABASE_URL`
/// points at production; every environment names its database `epigraph`)
/// therefore produces a warning naming both endpoints, not a refusal. That
/// residual is stated rather than papered over.
///
/// # Errors
/// `DbError::InvalidData` if either DSN is unparseable, or if the two name
/// different databases.
pub fn maintenance_database_url(app_url: &str) -> Result<(String, MaintenanceDsnSource), DbError> {
    let configured = std::env::var(MAINTENANCE_DATABASE_URL).ok();
    resolve_maintenance_url(app_url, configured.as_deref())
}

/// [`maintenance_database_url`] with the environment read already done.
///
/// Separated so the resolution rule — including the database-name guard, whose
/// whole job is to refuse a misconfiguration — is testable without a test
/// mutating a process-global that every other test in the binary shares.
///
/// # Errors
/// See [`maintenance_database_url`].
pub fn resolve_maintenance_url(
    app_url: &str,
    configured: Option<&str>,
) -> Result<(String, MaintenanceDsnSource), DbError> {
    // An exported-but-empty variable is a container default, not a decision.
    let configured = configured.filter(|v| !v.trim().is_empty());

    let Some(maintenance_url) = configured else {
        warn!(
            "{MAINTENANCE_DATABASE_URL} is not set; background writes will run on the \
             application DSN. That is correct only while no protected table has FORCE ROW \
             LEVEL SECURITY: from PR-17 on, an unprivileged connection makes a bypass viewer \
             read zero rows and write nothing, with no error. Set \
             {MAINTENANCE_DATABASE_URL} before enabling FORCE."
        );
        return Ok((
            app_url.to_string(),
            MaintenanceDsnSource::FellBackToApplicationDsn,
        ));
    };

    // The EFFECTIVE database, not the written one. A DSN with no path — e.g.
    // `postgres://epigraph_admin:pw@host:5432` — carries `database = None`, and
    // both libpq and sqlx then connect to a database named after the *user*. So
    // two pathless DSNs differing only in role name would compare equal here
    // (None == None) while connecting to two different databases, which is
    // exactly the silent misdirection this guard exists to catch. Resolving the
    // default the same way the driver does closes that.
    let parse = |url: &str, which: &str| -> Result<PgConnectOptions, DbError> {
        PgConnectOptions::from_str(url).map_err(|e| DbError::InvalidData {
            reason: format!("{which} is not a parseable PostgreSQL DSN: {e}"),
        })
    };
    let db_of = |opts: &PgConnectOptions| -> String {
        opts.get_database()
            .unwrap_or_else(|| opts.get_username())
            .to_string()
    };

    let app_opts = parse(app_url, "the application DSN")?;
    let maint_opts = parse(maintenance_url, MAINTENANCE_DATABASE_URL)?;
    let app_db = db_of(&app_opts);
    let maint_db = db_of(&maint_opts);

    if app_db != maint_db {
        return Err(DbError::InvalidData {
            reason: format!(
                "{MAINTENANCE_DATABASE_URL} names database {maint_db:?} but the application \
                 DSN names {app_db:?}. A maintenance connection to a different database does \
                 not error — it reads zero rows and writes nowhere. Refusing to start. Point \
                 both at the same database and vary only the role."
            ),
        });
    }

    // Same database NAME, possibly a different SERVER. The endpoint axis WARNS
    // and does not refuse — see the documentation on `maintenance_database_url`
    // for why the two axes are not treated alike. Loopback spellings are folded
    // together first, because `localhost` vs `127.0.0.1` is a spelling
    // difference, not a cluster difference, and warning on it would train
    // operators to ignore the line.
    let app_endpoint = normalized_endpoint(&app_opts);
    let maint_endpoint = normalized_endpoint(&maint_opts);
    if app_endpoint != maint_endpoint {
        warn!(
            "{MAINTENANCE_DATABASE_URL} points at {}:{} but the application DSN points at \
             {}:{}. Both name database {maint_db:?}, so this is not refused — but a maintenance \
             connection to a same-named database on a DIFFERENT cluster reads and writes rows \
             nobody is looking at, without erroring. Confirm this is intended.",
            maint_endpoint.0, maint_endpoint.1, app_endpoint.0, app_endpoint.1,
        );
    }

    Ok((
        maintenance_url.to_string(),
        MaintenanceDsnSource::Configured,
    ))
}

/// The server a DSN denotes, with loopback spellings folded together.
///
/// `localhost`, `127.0.0.1` and `::1` are the same server written three ways,
/// and a divergence warning that fires on ordinary local configuration is a
/// warning operators learn to skip. Pulled out of [`resolve_maintenance_url`]
/// so the folding rule is testable without a DSN round trip.
fn normalized_endpoint(opts: &PgConnectOptions) -> (String, u16) {
    let host = match opts.get_host() {
        // `[::1]` WITH the brackets, and that is a measurement rather than
        // defensiveness: `PgConnectOptions::from_str` keeps the RFC 3986
        // bracket form an IPv6 authority must be written in, so `get_host()`
        // returns `[::1]` and a bare `"::1"` arm never matches. The
        // bare spelling is kept for a DSN built programmatically via
        // `PgConnectOptions::new().host("::1")`, which does not add them.
        "localhost" | "127.0.0.1" | "::1" | "[::1]" => "localhost",
        h => h,
    };
    (host.to_string(), opts.get_port())
}

/// What a connection actually observed about its own maintenance privilege.
///
/// Split from the verdict so the I/O and the decision can be tested
/// separately — the same reason [`probe_verdict`] exists. The refusal branch is
/// otherwise untestable in this repo: CI and every developer host connect as a
/// superuser, for whom `pg_has_role(session_user, 'epigraph_maintenance',
/// 'MEMBER')` is unconditionally true, so `bypass` is always `true` and the
/// interesting combination never occurs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaintenancePrivilege {
    /// `epigraph_bypass()` — is `session_user` a member of
    /// `epigraph_maintenance`? `false` also when the function does not exist
    /// yet (a database below migration 067).
    pub bypass: bool,
    /// Does *any* table in `public` carry `relrowsecurity` **or**
    /// `relforcerowsecurity`? This is the arming signal: below it a bypass
    /// viewer on an ordinary connection is harmless, above it the same viewer
    /// silently returns nothing.
    ///
    /// ## Why ENABLE and not only FORCE
    ///
    /// An earlier revision of this probe keyed on `relforcerowsecurity` alone,
    /// on the reading that FORCE is what PR-17 arms. That is the wrong column
    /// for every role this fleet actually connects as. In PostgreSQL a policy
    /// filters every role except the table's owner and holders of `BYPASSRLS`;
    /// `FORCE` only *additionally* subjects the owner. Measured on the
    /// throwaway at head 91: `claims`, `edges`, `recall_events`,
    /// `group_memberships` and `agents` are all owned by `epigraph`
    /// (`rolsuper`, `rolbypassrls = t`), while `epigraph_app`, `epigraph_admin`
    /// and `epigraph_maintenance` are non-owner with `rolbypassrls = f`. So a
    /// plain `ENABLE ROW LEVEL SECURITY` already filters every background
    /// writer, and `relforcerowsecurity` is irrelevant to them.
    ///
    /// A FORCE-only predicate would therefore be disarmed in exactly the two
    /// states it exists for: the window in which policies are applied but FORCE
    /// is not yet, and the state an operator lands in after pulling the
    /// documented `NO FORCE ROW LEVEL SECURITY` kill switch, which drops FORCE
    /// and leaves the policies enabled.
    ///
    /// This is not a novel reading. `repos/entity_type.rs` already reads BOTH
    /// flags and pins the converse trap in
    /// `force_without_enable_is_not_satisfied` — *"with `relrowsecurity = false`
    /// it applies NO policy at all"*. This probe had regressed from that.
    ///
    /// Counts `relkind IN ('r', 'p')` — ordinary AND **partitioned** tables. A
    /// partitioned table is `'p'`, and row security is recorded on the parent,
    /// so an `'r'`-only predicate would leave `rls_active` false forever on a
    /// partitioned corpus. (Measured on the same throwaway: zero `'p'`/`'f'`
    /// relations in `public` today, so that half is forward protection.)
    pub rls_active: bool,
}

/// The non-refusing outcomes of [`maintenance_verdict`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MaintenanceVerdict {
    /// The connection satisfies `epigraph_bypass()`. Nothing to say.
    Privileged,
    /// Not privileged, but no protected table has row security on it at all,
    /// so a bypass viewer still reads and writes normally. Carries the warning
    /// to emit.
    UnprivilegedButRlsIsNotActive(String),
}

/// The PR-15 rule, as a pure function.
///
/// ## Why this rule and not the plan's
///
/// The plan asks the shared constructor to do two incompatible things: fall
/// back to `DATABASE_URL` **with a WARN**, and assert `epigraph_bypass()` is
/// true, **refusing to run otherwise**. The second makes the first dead code.
///
/// Refusing unconditionally is also wrong on its own terms. `epigraph_bypass()`
/// (migration 067) is `pg_has_role(session_user, 'epigraph_maintenance',
/// 'MEMBER')` guarded by an `EXISTS` on `pg_roles`, and migration 060 downgrades
/// `insufficient_privilege` on its `CREATE ROLE` to a `RAISE NOTICE`. On any
/// managed cluster where that fired, the role does not exist, the function
/// returns `false`, and an unconditional refusal takes every background writer
/// down on the first restart after deploy — to prevent a failure mode that
/// cannot occur, because no policy is filtering anything yet.
///
/// So the rule is: **refuse only when row security is actually active on a
/// protected table** — `ENABLE` or `FORCE`, see [`MaintenancePrivilege::rls_active`]
/// for why ENABLE is the operative half for every role this fleet connects as.
/// Below that the bypass is inert and the correct response is a warning; at and
/// above it an unprivileged maintenance connection is a silent-data-loss
/// generator and the correct response is to refuse to start. The rule is inert
/// on every environment that exists today (measured: zero relations in `public`
/// carry either flag at head 91) and arms itself the moment PR-17's policies
/// land, with no second deploy step and nothing for an operator to remember.
///
/// # Errors
/// `DbError::InvalidData` when row security is active and the connection does
/// not satisfy `epigraph_bypass()`.
pub fn maintenance_verdict(
    p: MaintenancePrivilege,
    source: MaintenanceDsnSource,
) -> Result<MaintenanceVerdict, DbError> {
    if p.bypass {
        return Ok(MaintenanceVerdict::Privileged);
    }
    if p.rls_active {
        return Err(DbError::InvalidData {
            reason: format!(
                "this connection does not satisfy epigraph_bypass() (session_user is not a \
                 member of epigraph_maintenance) and at least one table in `public` has ROW \
                 LEVEL SECURITY enabled. A maintenance job here would read zero rows and \
                 update zero rows, and exit 0. Refusing to run. DSN source: {}. Fix by setting \
                 {MAINTENANCE_DATABASE_URL} to a role that is a member of \
                 epigraph_maintenance.",
                source.as_str()
            ),
        });
    }
    Ok(MaintenanceVerdict::UnprivilegedButRlsIsNotActive(format!(
        "this connection does not satisfy epigraph_bypass(); no table has row security on it \
         yet, so maintenance work still sees the whole corpus. This becomes a silent no-op the \
         moment RLS policies land (PR-17). DSN source: {}.",
        source.as_str()
    )))
}

/// Ask the database the two questions [`maintenance_verdict`] decides on.
///
/// ## Why this SQL is here and not under `repos/`
///
/// CLAUDE.md keeps domain SQL in `crates/epigraph-db/src/repos/`. These two
/// statements are not domain queries: they read `pg_catalog` and the session's
/// own role membership, which is connection *configuration* in exactly the
/// sense the module documentation above uses to justify `SET_SESSION_GUCS`
/// living here. Keeping them next to the pool also keeps them to **one** site
/// rather than one per converted binary.
///
/// `epigraph_bypass()` ships in migration 067, but a database below that head —
/// or one where 060's `CREATE ROLE` only raised a notice — must not make the
/// probe itself fail, so its existence is checked first rather than caught as a
/// `42883`.
///
/// # Errors
/// `DbError::QueryFailed` if the catalog cannot be read at all.
pub async fn probe_maintenance_privilege(pool: &PgPool) -> Result<MaintenancePrivilege, DbError> {
    let mut conn = pool
        .acquire()
        .await
        .map_err(|source| DbError::ConnectionFailed { source })?;
    probe_maintenance_privilege_conn(&mut conn).await
}

/// [`probe_maintenance_privilege`] on one connection the caller already holds.
///
/// The same two statements, asked of the CONNECTION a maintenance job is about to
/// spend its bypass viewer on, rather than of whichever connection a pool hands
/// out. That is the form [`MaintenanceSession::assert_privileged`] needs: the
/// boot-time probe vouches for a pool's DSN, and this one vouches for the leased
/// connection itself.
///
/// # Errors
/// `DbError::QueryFailed` if the catalog cannot be read at all.
pub async fn probe_maintenance_privilege_conn(
    conn: &mut PgConnection,
) -> Result<MaintenancePrivilege, DbError> {
    let bypass_fn_exists: bool =
        sqlx::query_scalar("SELECT to_regprocedure('public.epigraph_bypass()') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;

    let bypass = if bypass_fn_exists {
        sqlx::query_scalar::<_, Option<bool>>("SELECT epigraph_bypass()")
            .fetch_one(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?
            .unwrap_or(false)
    } else {
        false
    };

    // ENABLE **or** FORCE. A policy filters every role except the owner and
    // BYPASSRLS holders, and every protected table here is owned by a superuser
    // no background writer connects as — so ENABLE alone is what arms the
    // failure this refusal exists to prevent. See
    // `MaintenancePrivilege::rls_active`.
    let rls_active: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_class c \
           JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') \
            AND (c.relrowsecurity OR c.relforcerowsecurity))",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(|source| DbError::QueryFailed { source })?;

    Ok(MaintenancePrivilege { bypass, rls_active })
}

/// Probe, decide, and either log or refuse.
///
/// The one call every background writer makes at startup. `context` names the
/// process in the log line so an operator reading a fleet's logs can tell which
/// binary is unprivileged.
///
/// # Errors
/// Propagates [`probe_maintenance_privilege`] and [`maintenance_verdict`].
pub async fn assert_maintenance_privilege(
    pool: &PgPool,
    source: MaintenanceDsnSource,
    context: &str,
) -> Result<(), DbError> {
    let privilege = probe_maintenance_privilege(pool).await?;
    match maintenance_verdict(privilege, source)? {
        MaintenanceVerdict::Privileged => {
            info!(
                context,
                dsn_source = source.as_str(),
                rls_active = privilege.rls_active,
                "maintenance connection satisfies epigraph_bypass()"
            );
        }
        MaintenanceVerdict::UnprivilegedButRlsIsNotActive(warning) => {
            warn!(context, dsn_source = source.as_str(), "{warning}");
        }
    }
    Ok(())
}

/// Bound every statement on this connection.
///
/// One definition, so the job pool's `after_connect` hook and any other pool
/// that wants the same bound are provably issuing the same statement — the
/// reason [`SET_SESSION_GUCS`] is a `const`. `epigraph_jobs::apply_job_connection_settings`
/// delegates here.
///
/// # Errors
/// Returns `sqlx::Error` if the `SET` fails.
pub async fn apply_statement_timeout(
    conn: &mut PgConnection,
    statement_timeout: Duration,
) -> Result<(), sqlx::Error> {
    // `SET` cannot be parameterized; the value is our own, not user input.
    let ms = statement_timeout.as_millis();
    sqlx::query(&format!("SET statement_timeout = {ms}"))
        .execute(conn)
        .await?;
    Ok(())
}

/// Lower the `statement_timeout` of the transaction `conn` is in to `at_most`.
/// It never raises it: a shorter bound already in force stays, and `0` (no
/// bound) counts as longer than any. So `at_most` may come from a request.
///
/// `SET LOCAL`: the bound ends with the transaction, on commit, rollback or
/// drop. Prefer it to [`apply_statement_timeout`] where the caller's future can
/// be dropped mid-statement (a handler whose client hung up): the rollback
/// queued by the dropped transaction then clears the bound, while a session
/// `SET` would stay on the pooled connection. Outside a transaction it has no
/// effect.
///
/// # Errors
/// Returns the driver error if the statement fails.
pub async fn lower_local_statement_timeout(
    conn: &mut PgConnection,
    at_most: Duration,
) -> Result<(), sqlx::Error> {
    // `0` would switch the timeout OFF, and the setting is an int4.
    let ms = at_most.as_millis().clamp(1, i32::MAX as u128) as i64;
    // `pg_settings.setting` is in milliseconds, whatever unit it was set in.
    sqlx::query(
        "SELECT set_config('statement_timeout', \
                (SELECT CASE WHEN s.setting::bigint = 0 THEN $1::bigint \
                             ELSE LEAST(s.setting::bigint, $1::bigint) END \
                   FROM pg_settings s WHERE s.name = 'statement_timeout')::text, \
                true)",
    )
    .bind(ms)
    .execute(conn)
    .await?;
    Ok(())
}

/// Read this connection's current `statement_timeout`.
///
/// # WHY THIS EXISTS AT ALL
///
/// [`apply_statement_timeout`] issues a SESSION-scope `SET`. On a pool
/// connection that outlives the caller — which every pooled connection does —
/// the bound therefore applies to whatever runs next on it. `after_connect`
/// cannot undo it: that hook fires once when a physical connection is
/// established, not on each checkout. [`ScopedPool`]'s `after_release` scrub is
/// [`SET_SESSION_GUCS`] and covers the five tenancy GUCs only.
///
/// So a caller that bounds one piece of work rather than a whole pool must
/// read the prior value, and restore it with [`restore_statement_timeout`] on
/// EVERY exit including the error ones. `SET LOCAL` is the alternative and it
/// is only available inside a transaction.
///
/// # Errors
/// Returns `sqlx::Error` if the `SHOW` fails.
pub async fn read_statement_timeout(conn: &mut PgConnection) -> Result<String, sqlx::Error> {
    sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(conn)
        .await
}

/// Put back a value [`read_statement_timeout`] returned.
///
/// The value is QUOTED. `SHOW` renders the setting with its unit (`0`, `30s`,
/// `45min`), and `SET statement_timeout = 45min` is a syntax error while
/// `SET statement_timeout = '45min'` is not.
///
/// # Errors
/// Returns `sqlx::Error` if the `SET` fails.
pub async fn restore_statement_timeout(
    conn: &mut PgConnection,
    value: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(&format!(
        "SET statement_timeout = '{}'",
        value.replace('\'', "''")
    ))
    .execute(conn)
    .await?;
    Ok(())
}

// =============================================================================
// ScopedPool — plan §0.5
// =============================================================================

/// The five session GUCs the row policies read, and the one statement that
/// stamps them. Kept as a `const` so the scrub, the probe and both stamping
/// paths are provably the *same* statement.
///
/// The first three are the tenancy context (migration 077). The last two are
/// the elevation pair migration 125's `epigraph_is_elevated()` reads:
/// `epigraph.elevation_id` (the live elevation session) and
/// `epigraph.family_id` (its refresh family). Every viewer that is not
/// elevated stamps both EMPTY, and the release scrub empties all five, so a
/// recycled connection can never carry one request's elevation into the next
/// checkout. The database stays authoritative either way: a stamped pair with
/// no live session behind it evaluates false.
///
/// `$6` is `is_local`, LAST, so every caller binds the five values in GUC
/// order and then the scope.
const SET_SESSION_GUCS: &str = "SELECT set_config('epigraph.group_ids',          $1, $6), \
                                       set_config('epigraph.writable_group_ids', $2, $6), \
                                       set_config('epigraph.principal_id',       $3, $6), \
                                       set_config('epigraph.elevation_id',       $4, $6), \
                                       set_config('epigraph.family_id',          $5, $6)";

/// The session setting by which a connection DECLARES that the process
/// holding it records every elevated access (elevation plan EL-8, the
/// per-access recorder). Migration 125's `epigraph_is_elevated()` and
/// `epigraph_elevation_live` answer "not elevated" on a connection that does
/// not carry it as `on`, whatever the database's recorder gate says.
///
/// Why a second key next to the gate (review cp3: COR-1): the gate is opened
/// by a MIGRATION, but the recorder lives in the BINARIES (the API response
/// layer and the MCP tool-call wrapper). A database function cannot tell
/// whether the process serving a request records, so with the gate alone a
/// unit whose build predates the recorder (a rollback, or units on different
/// builds) would elevate on a gate-opened database and serve unrecorded
/// foreign reads. With this key, a build that never declares never elevates.
///
/// One production constructor declares it,
/// [`ScopedPool::connect_recording_elevated_access`], for the binaries that
/// record every elevated access (the API server, the MCP server's HTTP
/// transport); every other constructor leaves it unset. Stamped once per
/// physical connection in `after_connect` (session scope,
/// outside the release scrub, the operator-binding valve's transport), so
/// behind a transaction-mode pooler it does not survive and the connection
/// fails closed (not elevated). Like every custom setting it is a transport,
/// not an authority boundary: a holder of the application DSN can set it,
/// and can stamp any group set anyway.
pub const ACCESS_RECORDER_GUC: &str = "epigraph.access_recorder";

/// The transaction-local setting by which a write on a BORROWED stamp names the
/// agent that called (migration 389, backlog 199f9c76). The MCP server's
/// `claims:admin` borrow writes on a transaction stamped as the server's own
/// agent; with this set, the claims trigger's operator binding checks this
/// agent (bound, a writer of the owner group, the attribution) in place of
/// the stamped principal. Row security still evaluates the stamp. Set only by
/// [`stamp_borrow_actor`]. Like every custom setting it is a transport, not an
/// authority boundary: a session that can set it can set the principal too.
pub const BORROW_ACTOR_GUC: &str = "epigraph.borrow_actor_id";

/// Name `actor` as the caller of a borrowed-stamp write ([`BORROW_ACTOR_GUC`])
/// for the rest of the transaction `tx` is in, and nothing longer: the value
/// is transaction-local, so it ends at COMMIT or ROLLBACK and a pooled
/// connection never carries it into the next checkout.
///
/// Fails closed: `set_config(…, is_local = true)` outside a transaction block
/// is silently gone by the next statement, and a borrow whose caller the
/// database never sees is bound on the borrowed stamp (the defect migration
/// 389 closes). So the value is read back as a SECOND statement, and a
/// connection not in a transaction is an error, before anything is written.
///
/// # Errors
/// [`DbError::QueryFailed`] if either statement fails;
/// [`DbError::Refused`] (`State`) if the value did not survive to the second
/// statement (`tx` is not in a transaction).
pub async fn stamp_borrow_actor(tx: &mut PgConnection, actor: uuid::Uuid) -> Result<(), DbError> {
    let actor = actor.to_string();
    sqlx::query("SELECT set_config($1, $2, true)")
        .bind(BORROW_ACTOR_GUC)
        .bind(&actor)
        .execute(&mut *tx)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
    let observed: Option<String> = sqlx::query_scalar("SELECT current_setting($1, true)")
        .bind(BORROW_ACTOR_GUC)
        .fetch_one(&mut *tx)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
    if observed.as_deref() != Some(actor.as_str()) {
        // State: the connection is not in a transaction, so the setting is gone.
        return Err(DbError::Refused {
            kind: crate::RefusalKind::State,
            message: format!(
                "{BORROW_ACTOR_GUC} did not survive to a second statement: the borrowed \
                 write is not in a transaction, so its caller would not be bound; nothing \
                 was written"
            ),
        });
    }
    Ok(())
}

/// Stamp the transaction `tx` is in with `v`'s tenancy context, for a pool that
/// is NOT a [`ScopedPool`]: the operator CLIs' privileged pool, which has no
/// scoped twin. It is [`ScopedPool::begin_as`]'s stamp, transaction-local, so it
/// ends at COMMIT or ROLLBACK and the pooled connection never carries it on.
///
/// On a login that bypasses row security the stamp grants nothing and hides
/// nothing. It names WHO is writing, for what reads the principal: the
/// owner-group control rule, and the edges trigger's recorded writer.
///
/// # Errors
/// * [`DbError::InvalidData`] for a bypass viewer and
///   [`DbError::ElevatedReadOnly`] for an elevated one, as `begin_as`.
/// * [`DbError::QueryFailed`] if either statement fails.
/// * [`DbError::Refused`] (`State`) if the principal did not survive to a second
///   statement: `tx` is not in a transaction, where the transaction-local
///   setting is silently gone.
pub async fn stamp_transaction_as(tx: &mut PgConnection, v: &Viewer) -> Result<(), DbError> {
    if v.is_bypass() {
        return Err(DbError::InvalidData {
            reason: "stamp_transaction_as refuses a Bypass viewer: it names no principal to stamp"
                .to_string(),
        });
    }
    if v.is_elevated() {
        return Err(DbError::ElevatedReadOnly);
    }
    apply_session_gucs(&mut *tx, v, true).await?;
    let observed: Option<String> =
        sqlx::query_scalar("SELECT current_setting('epigraph.principal_id', true)")
            .fetch_one(&mut *tx)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
    if observed.unwrap_or_default() != v.principal().map(|p| p.to_string()).unwrap_or_default() {
        // State: the connection is not in a transaction, so the setting is gone.
        return Err(DbError::Refused {
            kind: crate::RefusalKind::State,
            message: "the viewer's stamp did not survive to a second statement: this connection \
                      is not in a transaction, so its writes would name no principal; nothing \
                      was written"
                .to_string(),
        });
    }
    Ok(())
}

/// A role spliced into `SET SESSION AUTHORIZATION` (which takes no bind) must
/// be a plain lower-case identifier.
#[cfg(feature = "test-support")]
fn plain_role_identifier(role: &str) -> Result<(), DbError> {
    if role.is_empty()
        || !role
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
    {
        // Input: the role name is not one this statement can splice.
        return Err(DbError::Refused {
            kind: crate::RefusalKind::Input,
            message: format!("not a plain role identifier: {role}"),
        });
    }
    Ok(())
}

/// How a [`ScopedPool`] carries tenancy context to the database.
///
/// The default, [`SessionGucMode::Session`], is the fast path: one extra
/// statement at checkout and none afterwards, so an ordinary pooled `SELECT`
/// keeps working exactly as plan §4.3 describes.
///
/// [`SessionGucMode::Transaction`] is the supported, costed fallback for a
/// deployment behind a transaction-mode pooler (pgbouncer `pool_mode =
/// transaction`, RDS Proxy pinning off), where a session-scoped `set_config`
/// does not survive to the next statement. Every read then runs inside
/// [`ScopedPool::begin_as`], at a cost of two extra round trips (`BEGIN` plus
/// `COMMIT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionGucMode {
    /// Session-scoped `set_config`, stamped once at checkout.
    Session,
    /// Transaction-scoped `set_config`; every scoped statement runs in a
    /// transaction.
    Transaction,
}

impl SessionGucMode {
    /// Parse `EPIGRAPH_SESSION_GUC_MODE`.
    ///
    /// Only the exact value `transaction` (case-insensitive, trimmed) selects
    /// the fallback. Anything else — including unset, empty, and a typo —
    /// selects [`SessionGucMode::Session`], whose boot probe then *proves*
    /// whether the choice was right. Failing open to the slow-but-always-correct
    /// mode on a typo would be worse: it would hide the misconfiguration behind
    /// a permanent latency cost nobody attributes.
    #[must_use]
    pub fn from_env(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("transaction") {
            Self::Transaction
        } else {
            Self::Session
        }
    }
}

/// Render a group set as the comma-joined text form the GUC carries.
fn join_uuids(ids: Option<&[uuid::Uuid]>) -> String {
    ids.unwrap_or(&[])
        .iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Stamp the five session GUCs from **this** viewer.
///
/// Plan §4.5 requirement 1 is enforced structurally rather than by review: this
/// function is private, takes the `&Viewer` itself, and is reached only through
/// [`ScopedPool`] ([`ScopedPool::acquire_as`], [`ScopedPool::begin_as`] and its
/// read twin) and [`stamp_transaction_as`], each of which stamps the viewer it
/// was handed, so a `Viewer` cannot be constructed and a connection then stamped
/// from a different one.
///
/// `is_local = true` is a **silent no-op outside a transaction block**, which is
/// why `begin_as` verifies its effect in debug builds and
/// [`stamp_transaction_as`] in every build.
async fn apply_session_gucs(
    conn: &mut PgConnection,
    v: &Viewer,
    is_local: bool,
) -> Result<(), DbError> {
    // `session_groups`, not `group_bind`: an elevated viewer binds no `$V`
    // (its read fragment is always-true) but the row policies must still see
    // its own groups. The elevation pair is the SESSION the database answered
    // for at resolution, never a token claim; every other viewer stamps it
    // empty.
    let elevation = v.elevation();
    sqlx::query(SET_SESSION_GUCS)
        .bind(join_uuids(v.session_groups()))
        .bind(join_uuids(v.writable_bind()))
        .bind(v.principal().map(|p| p.to_string()).unwrap_or_default())
        .bind(
            elevation
                .map(|e| e.session_id.to_string())
                .unwrap_or_default(),
        )
        .bind(
            elevation
                .map(|e| e.family_id.to_string())
                .unwrap_or_default(),
        )
        .bind(is_local)
        .execute(conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
    Ok(())
}

/// A pool that hands out connections already stamped with a [`Viewer`]'s
/// tenancy context, and scrubs them on release.
///
/// See the [module documentation](self) for why this type owns pool
/// construction instead of wrapping an existing [`PgPool`].
/// Deployment knobs for [`ScopedPool::connect_with_options`].
///
/// `ScopedPool::connect`'s doc has said since PR-04 that "PR-15 threads
/// `EPIGRAPH_DB_*` through so these become deployment decisions rather than
/// constants". This is that thread, in the narrow form PR-15 actually needs:
/// the background job pool has its own sizing and its own per-connection
/// `statement_timeout`, and it cannot be routed through `ScopedPool` (which is
/// the PR-15 obligation recorded in `bin/server.rs`) unless the constructor can
/// express them.
///
/// `Default` reproduces [`ScopedPool::connect`] exactly, so the nine existing
/// call sites keep their behaviour without being touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopedPoolOptions {
    /// Maximum pooled connections.
    pub max_connections: u32,
    /// How long `acquire` waits before giving up.
    pub acquire_timeout: Duration,
    /// Per-connection `statement_timeout`, applied in `after_connect`.
    /// `None` leaves the server default in place.
    pub statement_timeout: Option<Duration>,
}

impl Default for ScopedPoolOptions {
    fn default() -> Self {
        // sqlx's own `PgPool::connect` defaults, which `bin/server.rs` used
        // before PR-04. See `ScopedPool::connect`'s doc for why this
        // constructor deliberately does not adopt `create_pool`'s 5s timeout.
        Self {
            max_connections: 10,
            acquire_timeout: Duration::from_secs(30),
            statement_timeout: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScopedPool {
    inner: PgPool,
    mode: SessionGucMode,
    /// The privileged pool [`ScopedPool::unscoped_for_maintenance`] draws from,
    /// when one has been attached by [`ScopedPool::with_maintenance_pool`].
    ///
    /// `None` means this pool issues NO maintenance connection:
    /// [`ScopedPool::unscoped_for_maintenance`] refuses with
    /// [`DbError::MaintenancePoolNotAttached`] (backlog e27ad9b6). It used to
    /// fall back to `inner`, the application pool, where row security filters
    /// a bypass viewer to zero rows with no error.
    maintenance: Option<PgPool>,
    /// TEST SUPPORT ONLY: whether [`ScopedPool::unscoped_for_maintenance`] may
    /// draw from `inner` when no maintenance pool is attached, the pre-refusal
    /// behaviour a `#[sqlx::test]` database (one DSN, a superuser role) wants.
    ///
    /// Set only by the `test-support` constructors and
    /// `ScopedPool::with_application_pool_maintenance_for_tests`; every
    /// production constructor leaves it `false`. Deliberately NOT the same as
    /// attaching `inner` with [`ScopedPool::with_maintenance_pool`]:
    /// [`ScopedPool::has_maintenance_pool`] stays `false`, so a request-serving
    /// surface that gates on it still answers "not served" in tests.
    application_pool_maintenance_for_tests: bool,
    /// Whether every connection of this pool DECLARES the per-access recorder
    /// ([`ACCESS_RECORDER_GUC`]), i.e. whether it was built by
    /// [`ScopedPool::connect_recording_elevated_access`] (or the test-support
    /// constructor). [`ScopedPool::record_elevated_access`] refuses on a pool
    /// that does not.
    records_elevated_access: bool,
}

impl ScopedPool {
    /// Build the pool, installing the release scrub.
    ///
    /// The same hook ends any transaction still open, so every checkout starts
    /// outside one.
    ///
    /// The scrub is the single mechanism standing between a recycled connection
    /// and a cross-tenant read, and `PgPoolOptions::after_release` can only be
    /// installed at build time — hence this constructor rather than a wrapper
    /// around a pool someone else built.
    ///
    /// ## Pool sizing is deliberately sqlx's default, not this crate's
    ///
    /// `max_connections = 10` and `acquire_timeout = 30s` are the values
    /// `PgPool::connect` uses, and `bin/server.rs` called exactly that before
    /// PR-04. This constructor exists to install a *security* hook; changing the
    /// API's availability characteristics in the same hunk would be an
    /// unreviewable second decision. In particular it does **not** copy
    /// [`create_pool`]'s 5-second acquire timeout, which would have made a
    /// saturated server surface `PoolTimedOut` six times sooner than the day
    /// before. PR-15 threads `EPIGRAPH_DB_*` through so these become deployment
    /// decisions rather than constants.
    ///
    /// # Errors
    /// Returns `DbError::ConnectionFailed` if the pool cannot be established.
    #[instrument(skip(database_url))]
    pub async fn connect(database_url: &str, mode: SessionGucMode) -> Result<Self, DbError> {
        Self::connect_with_options(database_url, mode, ScopedPoolOptions::default()).await
    }

    /// [`Self::connect`] with explicit sizing and an optional per-connection
    /// `statement_timeout`.
    ///
    /// Exists so a pool that needs those knobs — the background job pool — can
    /// still be built through this constructor and therefore still get the
    /// `after_release` scrub. Retrofitting either hook onto an existing
    /// `PgPool` is impossible for the same reason stated in the module doc, so
    /// without this the job pool's only options were "no scrub" or "no
    /// timeout".
    ///
    /// # Errors
    /// Returns `DbError::ConnectionFailed` if the pool cannot be established.
    #[instrument(skip(database_url))]
    pub async fn connect_with_options(
        database_url: &str,
        mode: SessionGucMode,
        options: ScopedPoolOptions,
    ) -> Result<Self, DbError> {
        Self::connect_inner(database_url, mode, options, None, false).await
    }

    /// TEST SUPPORT ONLY (the `test-support` feature, which only
    /// dev-dependencies enable): [`Self::connect`] whose every connection is
    /// DOWNGRADED to `role` with `SET SESSION AUTHORIZATION` right after it
    /// connects, before any checkout.
    ///
    /// Why: `#[sqlx::test]` hands out a superuser DSN, and a superuser session
    /// bypasses every RLS policy and counts as privileged everywhere
    /// (`epigraph_bypass()` reads `session_user`, so `SET ROLE` is not enough).
    /// A tool test driven through a `ScopedPool` on that DSN therefore cannot
    /// observe what the application role is refused. `SET SESSION
    /// AUTHORIZATION` changes `session_user` as well, exactly as the
    /// `downgraded_pool` test fixture does for a plain pool; this is the same
    /// move for the pool that carries the release scrub. The connecting role
    /// must be a superuser, which is why no production DSN can use it.
    ///
    /// # Errors
    /// `DbError::ConnectionFailed` if the pool cannot be established, or
    /// `DbError::Refused` for a `role` that is not a plain lower-case
    /// identifier (it is spliced into a statement that takes no bind).
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub async fn connect_downgraded_for_tests(
        database_url: &str,
        mode: SessionGucMode,
        role: &'static str,
    ) -> Result<Self, DbError> {
        plain_role_identifier(role)?;
        Ok(Self::connect_inner(
            database_url,
            mode,
            ScopedPoolOptions::default(),
            Some(role),
            false,
        )
        .await?
        .with_application_pool_maintenance_for_tests())
    }

    /// TEST SUPPORT ONLY (the `test-support` feature): a pool whose every
    /// connection DECLARES the per-access elevation recorder
    /// ([`ACCESS_RECORDER_GUC`]), optionally downgraded to `downgrade_to` as
    /// [`Self::connect_downgraded_for_tests`] does.
    ///
    /// The production declaring constructor is
    /// [`Self::connect_recording_elevated_access`], which cannot downgrade. A
    /// test of what a LIVE elevation does stands in for both keys: the
    /// database's gate (opened by migration 132 on a database at head;
    /// `viewer_fixture::open_elevated_access_gate` on one cut before it) and
    /// this declaration, on a pool it can downgrade to the application role.
    ///
    /// # Errors
    /// As [`Self::connect_downgraded_for_tests`].
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub async fn connect_with_access_recorder_for_tests(
        database_url: &str,
        mode: SessionGucMode,
        options: ScopedPoolOptions,
        downgrade_to: Option<&'static str>,
    ) -> Result<Self, DbError> {
        if let Some(role) = downgrade_to {
            plain_role_identifier(role)?;
        }
        Ok(
            Self::connect_inner(database_url, mode, options, downgrade_to, true)
                .await?
                .with_application_pool_maintenance_for_tests(),
        )
    }

    /// [`Self::connect_with_options`] for a process that RECORDS every
    /// elevated access (elevation plan EL-8): every connection DECLARES the
    /// per-access recorder ([`ACCESS_RECORDER_GUC`]), the second key without
    /// which migration 125 never elevates a connection.
    ///
    /// The ONE production constructor that declares it. Only a binary whose
    /// every elevated response passes through [`Self::record_elevated_access`]
    /// before it is sent may build it: the API server (its response layer
    /// records, and its viewer extractor refuses to hand an elevated viewer to
    /// a request the layer is not recording) and the MCP server's HTTP
    /// transport (its tool-call wrapper records). Every other binary builds
    /// its pool with [`Self::connect`] / [`Self::connect_with_options`] and so
    /// never elevates, whatever the database's gate says.
    ///
    /// # Errors
    /// Returns `DbError::ConnectionFailed` if the pool cannot be established.
    #[instrument(skip(database_url))]
    pub async fn connect_recording_elevated_access(
        database_url: &str,
        mode: SessionGucMode,
        options: ScopedPoolOptions,
    ) -> Result<Self, DbError> {
        Self::connect_inner(database_url, mode, options, None, true).await
    }

    /// Whether this pool declares the per-access recorder (built by
    /// [`Self::connect_recording_elevated_access`] or the test-support
    /// constructor): the only kind of pool on which a viewer can be elevated.
    #[must_use]
    pub fn records_elevated_access(&self) -> bool {
        self.records_elevated_access
    }

    /// RECORD one elevated request in the per-access log (migration 127's
    /// `epigraph_record_elevated_access`), on its own transaction stamped
    /// with `v`, BEFORE the caller sends the response. Works in either
    /// [`SessionGucMode`].
    ///
    /// The one write an ELEVATED viewer's connection makes: [`Self::begin_as`]
    /// refuses it every other transaction, and this one runs exactly the
    /// recorder (a definer, which the elevated write refusals of migration
    /// 126 do not apply to) and commits. Fail-closed: on ANY error the caller
    /// withholds the response.
    ///
    /// # Errors
    /// * `DbError::ElevatedAccessUnrecorded` if `v` is not elevated, if this
    ///   pool does not declare the recorder, or if the recorder refused
    ///   (`ELV07`: the session is no longer live) or the statement failed.
    pub async fn record_elevated_access(
        &self,
        v: &Viewer,
        access: &crate::repos::ElevatedAccess,
    ) -> Result<uuid::Uuid, DbError> {
        if !v.is_elevated() {
            return Err(DbError::ElevatedAccessUnrecorded {
                reason: "the viewer is not elevated".to_string(),
            });
        }
        if !self.records_elevated_access {
            return Err(DbError::ElevatedAccessUnrecorded {
                reason: "this pool does not declare the per-access recorder".to_string(),
            });
        }
        let unrecorded = |e: DbError| DbError::ElevatedAccessUnrecorded {
            reason: e.to_string(),
        };
        let mut tx = self.begin_stamped(v, "BEGIN").await.map_err(unrecorded)?;
        let id = crate::repos::elevated_access::record(&mut tx, access)
            .await
            .map_err(unrecorded)?;
        tx.commit().await.map_err(unrecorded)?;
        Ok(id)
    }

    /// PROPOSE one admin act (migration 130's `epigraph_propose_admin_act`)
    /// as `v`, on its own transaction stamped with `v`, committed. Works in
    /// either [`SessionGucMode`]. Returns the act id; its confirmation page
    /// is `/elevate/act/<id>`.
    ///
    /// The second (and last) write an ELEVATED viewer's connection makes
    /// (the first is [`Self::record_elevated_access`]): [`Self::begin_as`]
    /// refuses it every other transaction and [`Self::begin_read_as`] is
    /// READ ONLY, where the definer's insert fails. This one runs exactly the
    /// proposal definer, which writes only `pending_admin_acts` (a table
    /// migration 126 does not arm) and refuses a connection that is not
    /// elevated (ELV07). A viewer that is not elevated is passed through on
    /// purpose, so the database stays the one authority on who may propose.
    ///
    /// # Errors
    /// * `DbError::InvalidData` for a bypass viewer.
    /// * `DbError::QueryFailed` carrying the definer's refusal: `ELV07` (not
    ///   elevated), `22023` (args the kind does not take), `22004` (no
    ///   reason).
    pub async fn propose_admin_act(
        &self,
        v: &Viewer,
        kind: &str,
        args: &serde_json::Value,
        reason: &str,
        jti: Option<&str>,
    ) -> Result<uuid::Uuid, DbError> {
        if v.is_bypass() {
            return Err(DbError::InvalidData {
                reason: "propose_admin_act refuses a Bypass viewer: an act is proposed by an \
                         elevated person, never by a maintenance session"
                    .to_string(),
            });
        }
        let mut tx = self.begin_stamped(v, "BEGIN").await?;
        let id = crate::repos::admin_act_ceremony::AdminActCeremony::propose(
            &mut tx, kind, args, reason, jti,
        )
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// TEST SUPPORT ONLY (the `test-support` feature): [`Self::connect`]
    /// without the `async`, connecting LAZILY on first acquire with the
    /// options of a pool the caller already holds (a `#[sqlx::test]` pool's
    /// `connect_options()`), and with the same after-connect hooks and
    /// release scrub, because it is built by the same builder.
    ///
    /// Why: `epigraph-mcp`'s synchronous test-server constructor gives every
    /// fixture a `ScopedPool` (its read tools refuse without one, as a
    /// deployed server's would), and it cannot await a connect. Lazy, so a
    /// fixture that never reads opens no connection. The role is whatever
    /// `options` connects as; nothing is downgraded.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    #[must_use]
    pub fn connect_lazy_for_tests(
        options: sqlx::postgres::PgConnectOptions,
        mode: SessionGucMode,
    ) -> Self {
        let inner = Self::pool_options(ScopedPoolOptions::default(), None, false)
            .connect_lazy_with(options);
        Self {
            inner,
            mode,
            maintenance: None,
            application_pool_maintenance_for_tests: false,
            records_elevated_access: false,
        }
        .with_application_pool_maintenance_for_tests()
    }

    async fn connect_inner(
        database_url: &str,
        mode: SessionGucMode,
        options: ScopedPoolOptions,
        downgrade_to: Option<&'static str>,
        access_recorder: bool,
    ) -> Result<Self, DbError> {
        let inner = Self::pool_options(options, downgrade_to, access_recorder)
            .connect(database_url)
            .await
            .map_err(|source| DbError::ConnectionFailed { source })?;

        info!(
            mode = ?mode,
            max_connections = options.max_connections,
            statement_timeout_ms = options.statement_timeout.map(|t| t.as_millis() as u64),
            "ScopedPool created"
        );
        Ok(Self {
            inner,
            mode,
            maintenance: None,
            application_pool_maintenance_for_tests: false,
            records_elevated_access: access_recorder,
        })
    }

    /// The ONE builder every `ScopedPool` constructor connects through: the
    /// after-connect hooks (downgrade, statement timeout, operator-binding
    /// valve, recorder declaration) and the release scrub. Shared so a
    /// constructor cannot get the pool without the scrub.
    fn pool_options(
        options: ScopedPoolOptions,
        downgrade_to: Option<&'static str>,
        access_recorder: bool,
    ) -> PgPoolOptions {
        let statement_timeout = options.statement_timeout;
        // Read the operator-binding valve (migration 122) now, so a process
        // whose valve is off logs its WARN at boot, before any connection.
        crate::operator_binding::enforcement();
        PgPoolOptions::new()
            .max_connections(options.max_connections)
            .acquire_timeout(options.acquire_timeout)
            .after_connect(move |conn, _meta| {
                Box::pin(async move {
                    if let Some(role) = downgrade_to {
                        use sqlx::Executor;
                        conn.execute(format!("SET SESSION AUTHORIZATION {role}").as_str())
                            .await?;
                    }
                    if let Some(t) = statement_timeout {
                        apply_statement_timeout(conn, t).await?;
                    }
                    // The valve's transport (`crate::operator_binding`): a
                    // session setting, stamped once per physical connection
                    // and untouched by the release scrub, which resets only
                    // the five tenancy GUCs.
                    crate::operator_binding::apply_valve(conn).await?;
                    // The recorder declaration (see `ACCESS_RECORDER_GUC`):
                    // the same once-per-physical-connection transport as the
                    // valve, also untouched by the release scrub.
                    if access_recorder {
                        sqlx::query("SELECT set_config($1, 'on', false)")
                            .bind(ACCESS_RECORDER_GUC)
                            .execute(&mut *conn)
                            .await?;
                    }
                    Ok(())
                })
            })
            .after_release(|conn, _meta| {
                Box::pin(async move {
                    // A connection returns to the pool with no transaction
                    // open, whatever its last user left. sqlx rolls back only
                    // a transaction whose `BEGIN` it saw acknowledged, which a
                    // cancelled caller may not have waited for. This comes
                    // first because the scrub below must not run inside a
                    // transaction: a later rollback would undo it.
                    //
                    // The pair works whether or not a transaction is open,
                    // where a bare `ROLLBACK` would log a server warning on
                    // almost every release. In a FAILED transaction the server
                    // refuses the `BEGIN`, and the connection is closed.
                    if let Err(e) = sqlx::Executor::execute(&mut *conn, "BEGIN; ROLLBACK").await {
                        warn!(
                            error = %e,
                            "failed to end the open transaction on release; closing the connection"
                        );
                        return Ok(false);
                    }
                    // The identical statement, five empty strings, session
                    // scope: the elevation pair is scrubbed with the rest.
                    // `Ok(false)` makes sqlx CLOSE the connection instead of
                    // returning it to the pool: a connection whose group set we
                    // failed to clear must never be reused.
                    match sqlx::query(SET_SESSION_GUCS)
                        .bind("")
                        .bind("")
                        .bind("")
                        .bind("")
                        .bind("")
                        .bind(false)
                        .execute(&mut *conn)
                        .await
                    {
                        Ok(_) => Ok(true),
                        Err(e) => {
                            warn!(
                                error = %e,
                                "failed to scrub tenancy GUCs on release; closing the connection"
                            );
                            Ok(false)
                        }
                    }
                })
            })
    }

    /// Attach the privileged pool [`Self::unscoped_for_maintenance`] draws from.
    ///
    /// This is the PR-15 repoint. Before it, a maintenance connection came from
    /// the application pool, which plan §4.3 spells out is unsound from PR-17
    /// on: a bypass viewer emits no predicate but the policy still filters, so
    /// it returns zero rows rather than all rows.
    ///
    /// Attaching is explicit rather than automatic (a `ScopedPool::connect`
    /// that read `MAINTENANCE_DATABASE_URL` itself would silently repoint every
    /// `#[sqlx::test]` fixture in the workspace at whatever DSN happened to be
    /// exported, which is the same "reads nothing, writes nowhere" failure this
    /// PR exists to remove). A pool with nothing attached issues no
    /// maintenance connection at all (see [`Self::unscoped_for_maintenance`]).
    /// A request-serving process attaches none: it holds no maintenance DSN.
    ///
    /// The pool passed here should itself be built by [`Self::connect`] or
    /// [`Self::connect_with_options`] on the DSN [`maintenance_database_url`]
    /// returned, and vetted with [`assert_maintenance_privilege`]. A
    /// maintenance binary whose WHOLE pool is that vetted maintenance DSN
    /// attaches its own `inner()` (`epigraph-cli`'s `MaintenancePool` and
    /// `operator::connect`, `bin/drain_jobs.rs`), after the privilege check.
    #[must_use]
    pub fn with_maintenance_pool(mut self, maintenance: PgPool) -> Self {
        self.maintenance = Some(maintenance);
        self
    }

    /// TEST SUPPORT ONLY (the `test-support` feature, which only
    /// dev-dependencies enable): let [`Self::unscoped_for_maintenance`] draw
    /// from the APPLICATION pool when no maintenance pool is attached.
    ///
    /// A `#[sqlx::test]` database has one DSN and connects as a superuser, so
    /// its application pool is privileged and the fallback is sound there. In
    /// production it is not (row security filters a bypass viewer to zero
    /// rows, with no error), which is why no production constructor can set
    /// this. [`Self::has_maintenance_pool`] is unaffected: a surface that
    /// gates on it still refuses.
    ///
    /// The `*_for_tests` constructors set it themselves.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_application_pool_maintenance_for_tests(mut self) -> Self {
        self.application_pool_maintenance_for_tests = true;
        self
    }

    /// The pool a maintenance connection is drawn from: the attached
    /// maintenance pool, or (test support only) the application pool.
    ///
    /// # Errors
    /// [`DbError::MaintenancePoolNotAttached`] when neither applies.
    fn maintenance_source(&self, r: SystemReason) -> Result<&PgPool, DbError> {
        match self.maintenance.as_ref() {
            Some(p) => Ok(p),
            None if self.application_pool_maintenance_for_tests => Ok(&self.inner),
            None => Err(DbError::MaintenancePoolNotAttached { reason: r.as_str() }),
        }
    }

    /// Whether a distinct maintenance pool has been attached.
    ///
    /// `false` means [`Self::unscoped_for_maintenance`] refuses (outside the
    /// test-support opt-in, which does not change this answer).
    #[must_use]
    pub const fn has_maintenance_pool(&self) -> bool {
        self.maintenance.is_some()
    }

    /// The underlying pool.
    ///
    /// Present so PR-06/PR-07 call sites can migrate incrementally rather than
    /// in one commit. A connection taken from here carries **no** tenancy
    /// context; it is not a scoped acquire.
    #[must_use]
    pub const fn inner(&self) -> &PgPool {
        &self.inner
    }

    /// Which mechanism this pool uses to carry tenancy context.
    #[must_use]
    pub const fn mode(&self) -> SessionGucMode {
        self.mode
    }

    /// PRIMARY mechanism: acquire a connection and stamp it from `v`, in one
    /// extra statement and no transaction.
    ///
    /// # Errors
    /// * `DbError::InvalidData` if `v` is a bypass viewer — a bypass belongs on
    ///   [`Self::unscoped_for_maintenance`], because it emits no predicate and
    ///   would therefore read **zero** rows, not all rows, once RLS is FORCEd.
    /// * `DbError::InvalidData` if this pool is in
    ///   [`SessionGucMode::Transaction`], where a session-scoped `set_config`
    ///   does not survive to the next statement.
    /// * `DbError::ConnectionFailed` / `DbError::QueryFailed` on the acquire or
    ///   the stamp.
    pub async fn acquire_as(&self, v: &Viewer) -> Result<ScopedConn<'_>, DbError> {
        if v.is_bypass() {
            return Err(DbError::InvalidData {
                reason: "acquire_as refuses a Bypass viewer: an unrestricted viewer must come \
                         from ScopedPool::unscoped_for_maintenance, on a maintenance connection. \
                         A Bypass viewer on an application connection emits no predicate but is \
                         still filtered by RLS, so it returns zero rows, not all rows."
                    .to_string(),
            });
        }
        if self.mode == SessionGucMode::Transaction {
            return Err(DbError::InvalidData {
                reason: "EPIGRAPH_SESSION_GUC_MODE=transaction: session-scoped GUCs do not \
                         survive between statements behind a transaction-mode pooler. Use \
                         ScopedPool::begin_as instead."
                    .to_string(),
            });
        }

        let mut conn = self
            .inner
            .acquire()
            .await
            .map_err(|source| DbError::ConnectionFailed { source })?;
        apply_session_gucs(&mut conn, v, false).await?;
        Ok(ScopedConn(conn, PhantomData))
    }

    /// Transactional variant: `BEGIN`, then the identical statement with
    /// `is_local = true`.
    ///
    /// Required in [`SessionGucMode::Transaction`], and correct in either mode
    /// for writes and for anything that must be atomic.
    ///
    /// # Errors
    /// * `DbError::InvalidData` if `v` is a bypass viewer (see
    ///   [`Self::acquire_as`]).
    /// * `DbError::ConnectionFailed` / `DbError::QueryFailed` on `BEGIN` or the
    ///   stamp.
    ///
    /// # Panics
    /// In debug builds only, if the transaction-scoped `set_config` did not
    /// survive to a second statement — i.e. if the handle was somehow not inside
    /// a transaction block, where `set_config(…, true)` is a silent no-op
    /// (plan §4.5 requirement 2).
    pub async fn begin_as(&self, v: &Viewer) -> Result<ScopedTx<'_>, DbError> {
        if v.is_bypass() {
            return Err(DbError::InvalidData {
                reason: "begin_as refuses a Bypass viewer: an unrestricted viewer must come from \
                         ScopedPool::unscoped_for_maintenance, on a maintenance connection."
                    .to_string(),
            });
        }
        // An elevated viewer writes nothing (elevation plan EL-6). Every write
        // path begins here, so this is the Rust half of the refusal; the
        // database's half is the restrictive policies of the elevated arms.
        // A READ that must be transactional takes `begin_read_as`.
        if v.is_elevated() {
            return Err(DbError::ElevatedReadOnly);
        }
        self.begin_stamped(v, "BEGIN").await
    }

    /// [`Self::begin_as`] for a READ: `BEGIN READ ONLY`, then the identical
    /// stamp with `is_local = true`.
    ///
    /// The one transaction an ELEVATED viewer may open, and the arm
    /// [`Self::read_as`] takes for one in [`SessionGucMode::Transaction`]. The
    /// database itself then refuses any write the read reaches (SQLSTATE
    /// `25006`), a side-effect write through a definer included. Correct for
    /// any non-bypass viewer.
    ///
    /// # Errors
    /// * `DbError::InvalidData` if `v` is a bypass viewer (see
    ///   [`Self::acquire_as`]).
    /// * `DbError::ConnectionFailed` / `DbError::QueryFailed` on `BEGIN` or the
    ///   stamp.
    ///
    /// # Panics
    /// In debug builds only, as [`Self::begin_as`].
    pub async fn begin_read_as(&self, v: &Viewer) -> Result<ScopedTx<'_>, DbError> {
        if v.is_bypass() {
            return Err(DbError::InvalidData {
                reason: "begin_read_as refuses a Bypass viewer: an unrestricted viewer must come \
                         from ScopedPool::unscoped_for_maintenance, on a maintenance connection."
                    .to_string(),
            });
        }
        self.begin_stamped(v, "BEGIN READ ONLY").await
    }

    /// `begin` (`BEGIN` or `BEGIN READ ONLY`), then the transaction-local
    /// stamp from `v`, verified in debug builds. Shared by [`Self::begin_as`]
    /// and [`Self::begin_read_as`], which have checked the viewer, and by
    /// [`Self::record_elevated_access`], whose transaction runs only the
    /// recorder.
    async fn begin_stamped(
        &self,
        v: &Viewer,
        begin: &'static str,
    ) -> Result<ScopedTx<'_>, DbError> {
        let mut tx = self
            .inner
            .begin_with(begin)
            .await
            .map_err(|source| DbError::ConnectionFailed { source })?;
        apply_session_gucs(&mut tx, v, true).await?;

        // Plan §4.5 requirement 2. `set_config(…, is_local = true)` outside a
        // transaction block sets the value for the duration of the *implicit*
        // transaction — i.e. that one statement — and is invisible to the next.
        // Reading it back AS A SECOND STATEMENT is therefore a genuine test that
        // we are inside a transaction, not a restatement of the type.
        #[cfg(debug_assertions)]
        {
            let observed: (String,) =
                sqlx::query_as("SELECT current_setting('epigraph.principal_id', true)")
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|source| DbError::QueryFailed { source })?;
            let expected = v.principal().map(|p| p.to_string()).unwrap_or_default();
            debug_assert_eq!(
                observed.0, expected,
                "begin_as: the transaction-scoped session GUCs did not survive to a second \
                 statement. set_config(…, is_local = true) is a silent no-op outside a \
                 transaction block, so this handle is not in one."
            );
        }

        Ok(ScopedTx(tx, PhantomData))
    }

    /// THE MODE-DISPATCH HELPER: a stamped executor for a **read**, correct in
    /// either [`SessionGucMode`].
    ///
    /// This is the one entry point the request path is meant to convert onto,
    /// and it exists because neither primitive is usable on its own at a call
    /// site that must work in both modes:
    ///
    /// * [`Self::acquire_as`] hard-refuses [`SessionGucMode::Transaction`],
    ///   directing the caller to `begin_as`. So a site converted to a literal
    ///   `acquire_as` makes the transaction-pooler fallback that
    ///   `bin/server.rs` already advertises (`EPIGRAPH_SESSION_GUC_MODE=transaction`)
    ///   **unservable at that site** — and unservable is discovered in
    ///   production, because CI has no pgbouncer fixture.
    /// * [`Self::begin_as`] works in either mode but costs two extra round
    ///   trips (`BEGIN` + `COMMIT`) on every read, which is the whole reason
    ///   `Session` mode is the default.
    ///
    /// So the dispatch is: `Session` → [`Self::acquire_as`] (one extra
    /// statement, no transaction), `Transaction` → [`Self::begin_as`]. Both
    /// arms `DerefMut` to `PgConnection`, which is what makes a single call
    /// shape possible at all.
    ///
    /// # This helper is for READS. Writes call [`Self::begin_as`] directly.
    ///
    /// The two arms differ in a way that is invisible for a read and material
    /// for a write: in `Session` mode there is **no transaction**, so a
    /// multi-statement write through this helper is not atomic, while the same
    /// code in `Transaction` mode is. A helper whose atomicity depends on an
    /// environment variable is a data-integrity landmine, so it is deliberately
    /// not offered for writes — and it has no `rollback`, because a `Session`-arm
    /// rollback could only be a silent no-op. `begin_as` is correct in *both*
    /// modes and is what a write path should use. (The write-side predicate
    /// itself is 16b's, not this PR's.)
    ///
    /// # [`ScopedRead::commit`] is explicit on purpose
    ///
    /// Neither [`ScopedConn`] nor [`ScopedTx`] has a `Drop` impl, so an
    /// uncommitted sqlx `Transaction` rolls back when dropped. For a read that
    /// is correct-but-wasteful rather than wrong, which is precisely why the
    /// commit is not hidden inside the helper: a helper that papered over
    /// `commit` would make the `Session` and `Transaction` arms behave
    /// identically for reads and silently differently for anything else.
    ///
    /// # Errors
    /// Propagates [`Self::acquire_as`] / [`Self::begin_as`] — in particular
    /// `DbError::InvalidData` if `v` is a bypass viewer, which belongs on
    /// [`Self::unscoped_for_maintenance`] instead.
    pub async fn read_as(&self, v: &Viewer) -> Result<ScopedRead<'_>, DbError> {
        // Dispatch to the two existing primitives rather than stamping here.
        // `apply_session_gucs` is private and called only where the viewer
        // being stamped is the function's own argument; that is the structural
        // control behind plan §4.5 requirement 1. Stamping here too would add
        // a call site for nothing.
        //
        // An ELEVATED viewer's transaction arm is `begin_read_as`: `begin_as`
        // refuses it, and a read is all it may do.
        match self.mode {
            SessionGucMode::Session => Ok(ScopedRead::Conn(self.acquire_as(v).await?)),
            SessionGucMode::Transaction if v.is_elevated() => {
                Ok(ScopedRead::Tx(self.begin_read_as(v).await?))
            }
            SessionGucMode::Transaction => Ok(ScopedRead::Tx(self.begin_as(v).await?)),
        }
    }

    /// The maintenance escape hatch: an unstamped connection plus the
    /// [`MaintenanceLease`] that [`Viewer::system`] requires.
    ///
    /// `async` because it acquires a connection. (Plan §0.5 sketches this as a
    /// synchronous `fn`, which cannot.)
    ///
    /// **Repointed by PR-15; fails closed since backlog e27ad9b6.** This
    /// draws from the pool [`Self::with_maintenance_pool`] attached, and
    /// REFUSES when none was. It used to fall back to the application pool,
    /// which is unsound in exactly the way plan §4.3 warns once row security is
    /// on — a bypass viewer emits no predicate but the policy still filters,
    /// so it returned zero rows with no error. The only fallback left is the
    /// test-support opt-in (`with_application_pool_maintenance_for_tests`, `test-support` only).
    /// The lease makes the coupling unforgeable; it does not make the
    /// connection privileged, which is why the privilege is checked separately
    /// by [`assert_maintenance_privilege`] at process start.
    ///
    /// # Errors
    /// * [`DbError::MaintenancePoolNotAttached`] when no maintenance pool is
    ///   attached (and the test-support opt-in is not set).
    /// * `DbError::ConnectionFailed` if the connection cannot be acquired.
    pub async fn unscoped_for_maintenance(
        &self,
        r: SystemReason,
    ) -> Result<(MaintenanceConn<'_>, MaintenanceLease), DbError> {
        let source = self.maintenance_source(r).inspect_err(|_| {
            tracing::error!(
                target: "tenancy.maintenance",
                reason = r.as_str(),
                "maintenance connection refused: no maintenance pool is attached"
            );
        })?;
        let conn = source
            .acquire()
            .await
            .map_err(|source| DbError::ConnectionFailed { source })?;
        // Every bypass is logged at the point it is granted, with the closed-set
        // reason as the metric dimension.
        tracing::info!(
            reason = r.as_str(),
            dedicated_maintenance_pool = self.maintenance.is_some(),
            "maintenance connection issued"
        );
        Ok((MaintenanceConn(conn, PhantomData), MaintenanceLease::new()))
    }

    /// The maintenance escape hatch as ONE value: the privileged connection and
    /// the bypass [`Viewer`] that may only be spent on it, owned together.
    ///
    /// This is the constructor the three wrappers
    /// (`epigraph_cli::MaintenancePool::viewer`,
    /// `epigraph_api::AppState::maintenance_viewer`,
    /// `epigraph_mcp::maintenance::maintenance_viewer`) now call, so all three
    /// inherit the coupling instead of each re-deriving it from
    /// [`Self::unscoped_for_maintenance`] and handing the caller two separable
    /// values. See [`MaintenanceSession`] for what that buys and why it matters
    /// only from plan §9.2 step 11d onward.
    ///
    /// [`Self::unscoped_for_maintenance`] stays, and stays public: a caller that
    /// wants the unstamped connection WITHOUT minting a bypass viewer has no
    /// coupling to preserve, and forcing a viewer on it would mint a bypass
    /// nobody spends. The `SystemReason` is still recorded there, so the bypass
    /// metric is unchanged.
    ///
    /// RE-MEASURED 2026-09-18, AND THE PREVIOUS REVISION OF THIS PARAGRAPH WAS
    /// WRONG. It read "every remaining production caller of
    /// [`Self::unscoped_for_maintenance`] — the privatization job's four sites —
    /// really does mint no viewer", under the flag *MEASURED, because an
    /// enumeration is a claim*. A false enumeration published under that word is
    /// worse than no enumeration, so it is corrected here rather than quietly
    /// dropped.
    ///
    /// [`Self::unscoped_for_maintenance`] has **eight** call sites under
    /// `crates/*/src/` — excluding its own `pub async fn` line, and excluding
    /// the fifteen `#[sqlx::test]` fixture sites, which are the other
    /// population and are not production. **Four** of the eight mint a viewer,
    /// and one of those four is THIS FUNCTION, two lines below, whose mint is
    /// the sanctioned pairing and is the entire point of the constructor.
    ///
    /// So, stated the way the original paragraph meant it: **seven callers
    /// other than this constructor, of which four are the privatization job's
    /// and really do mint no viewer** — that half of the claim reproduces —
    /// **and three do mint one**. Those three lie outside what
    /// [`MaintenanceSession`] can guarantee. They are registered as `F-SBC-A1`
    /// in `docs/tenancy/progress.json` with their locations and owner; the
    /// analysis is held outside this repository.
    ///
    /// The constructor-exclusion clause is spelled out because without it the
    /// stated scope and the stated number disagree, and a reviewer re-running
    /// the obvious grep gets a different answer — which in THIS paragraph,
    /// whose subject is a false enumeration, would be the same defect twice.
    ///
    /// `privatization.rs::rescan_for_drift_inner` was converted to this
    /// constructor in the batch that wrote the original paragraph; that part is
    /// unchanged and still true.
    ///
    /// # Errors
    /// Propagates [`Self::unscoped_for_maintenance`]:
    /// [`DbError::MaintenancePoolNotAttached`] when no maintenance pool is
    /// attached, `DbError::ConnectionFailed` if the connection cannot be
    /// acquired.
    pub async fn maintenance_session(
        &self,
        r: SystemReason,
    ) -> Result<MaintenanceSession<'_>, DbError> {
        let (conn, lease) = self.unscoped_for_maintenance(r).await?;
        let viewer = Viewer::system(&lease, r);
        Ok(MaintenanceSession::new(conn, viewer))
    }

    /// The plan §0.5 boot probe: prove session GUCs survive between statements
    /// on one pooled connection, and prove the release scrub clears them.
    ///
    /// Lives here rather than on `AppState` because `AppState::with_db` is
    /// synchronous and receives a possibly-lazy pool — the same wall PR-02 hit,
    /// and the reason `load_entity_type_cache` is a separate async call.
    ///
    /// ## Why it stamps the REAL five, and not a scratch GUC
    ///
    /// An earlier draft set `epigraph.probe` in the first half and then checked
    /// that the three tenancy GUCs were empty in the second. That second check
    /// was **vacuous**: nothing in this pool had ever set those three, so they
    /// read empty whether or not `after_release` was installed, and the "scrub
    /// is not running" branch was unreachable. The probe now stamps
    /// [`PROBE_SENTINEL`] into all five through the *same* [`SET_SESSION_GUCS`]
    /// statement the request path uses, so the emptiness check after release is
    /// a genuine observation about the scrub.
    ///
    /// # Errors
    /// Returns `DbError::InvalidData` naming `EPIGRAPH_SESSION_GUC_MODE=transaction`
    /// if a value set on one statement is not visible to the next (a
    /// transaction-mode pooler), or if a freshly acquired connection still
    /// carries a previous checkout's value (the scrub is not running).
    pub async fn probe_session_gucs(&self) -> Result<(), DbError> {
        let persisted = {
            let mut conn = self
                .inner
                .acquire()
                .await
                .map_err(|source| DbError::ConnectionFailed { source })?;

            // THE PRODUCTION STATEMENT, with a sentinel payload. Using
            // SET_SESSION_GUCS rather than a bespoke `set_config` is the point:
            // the probe proves the mechanism the request path actually uses.
            sqlx::query(SET_SESSION_GUCS)
                .bind(PROBE_SENTINEL)
                .bind(PROBE_SENTINEL)
                .bind(PROBE_SENTINEL)
                .bind(PROBE_SENTINEL)
                .bind(PROBE_SENTINEL)
                .bind(false)
                .execute(&mut *conn)
                .await
                .map_err(|source| DbError::QueryFailed { source })?;

            // A SECOND statement on the same handle. This is the persistence half.
            let observed: (String,) = sqlx::query_as(READ_SESSION_GUCS)
                .fetch_one(&mut *conn)
                .await
                .map_err(|source| DbError::QueryFailed { source })?;
            observed.0
        }; // drop -> release -> the after_release scrub runs

        // Second half: the SAME five GUCs, on a fresh checkout, must be empty.
        // Non-vacuous precisely because the block above set them.
        let mut conn = self
            .inner
            .acquire()
            .await
            .map_err(|source| DbError::ConnectionFailed { source })?;
        let after: (String,) = sqlx::query_as(READ_SESSION_GUCS)
            .fetch_one(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;

        probe_verdict(&persisted, &after.0)?;

        info!("session-GUC probe passed: GUCs persist per statement and are scrubbed on release");
        Ok(())
    }
}

/// The sentinel the boot probe stamps into the five tenancy GUCs. A valid UUID
/// (so `epigraph_principal_id()` would parse it) that is not, and must never
/// be, a real group or principal.
const PROBE_SENTINEL: &str = "00000000-0000-0000-0000-00000000b0be";

/// Reads all five tenancy GUCs back as one concatenated string. Shared by both
/// halves of the probe so they observe exactly the same thing.
const READ_SESSION_GUCS: &str = "SELECT COALESCE(current_setting('epigraph.group_ids', true), '') \
     || COALESCE(current_setting('epigraph.writable_group_ids', true), '') \
     || COALESCE(current_setting('epigraph.principal_id', true), '') \
     || COALESCE(current_setting('epigraph.elevation_id', true), '') \
     || COALESCE(current_setting('epigraph.family_id', true), '')";

/// How many GUCs [`SET_SESSION_GUCS`] stamps (and the probe reads back).
const SESSION_GUC_COUNT: usize = 5;

/// The boot probe's verdict, factored out of the I/O.
///
/// The message is the artifact an on-call operator acts on, and the *refusal*
/// path cannot be exercised in this repo's CI (there is no pgbouncer fixture —
/// blocked measurement M5). Making the verdict a pure function means at least
/// the diagnosis and the remedy it names are covered by a unit test; only the
/// pooler's behaviour remains unproven.
fn probe_verdict(persisted: &str, after_release: &str) -> Result<(), DbError> {
    let expected: String = PROBE_SENTINEL.repeat(SESSION_GUC_COUNT);
    if persisted != expected {
        return Err(DbError::InvalidData {
            reason: format!(
                "session GUCs do not survive between statements on one pooled connection \
                 (stamped {expected:?}, read back {persisted:?}). This deployment is behind a \
                 transaction-mode pooler. Set EPIGRAPH_SESSION_GUC_MODE=transaction to switch \
                 every read to begin_as, or point DATABASE_URL at a session-mode endpoint."
            ),
        });
    }
    if !after_release.is_empty() {
        return Err(DbError::InvalidData {
            reason: format!(
                "a freshly acquired connection still carries tenancy GUCs ({after_release:?}). \
                 The after_release scrub is not running, which means a recycled connection can \
                 carry one principal's group set into another's request. Refusing to serve. If \
                 this deployment is behind a transaction-mode pooler, set \
                 EPIGRAPH_SESSION_GUC_MODE=transaction."
            ),
        });
    }
    Ok(())
}

/// A pooled connection stamped with a [`Viewer`]'s tenancy context.
///
/// The lifetime is tied to the [`ScopedPool`] it came from, so a stamped
/// connection cannot outlive the pool whose scrub is responsible for clearing
/// it.
pub struct ScopedConn<'a>(PoolConnection<Postgres>, PhantomData<&'a ()>);

// Opaque `Debug`, deliberately. `PoolConnection` has no `Debug` of its own, and
// a derived one would be a way to print a connection carrying a principal's
// group set into a log line. The impl exists so `Result<ScopedConn, _>` supports
// `expect_err` in tests.
impl std::fmt::Debug for ScopedConn<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ScopedConn")
    }
}

impl std::ops::Deref for ScopedConn<'_> {
    type Target = PgConnection;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ScopedConn<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// A transaction whose session GUCs are stamped transaction-locally.
pub struct ScopedTx<'a>(Transaction<'static, Postgres>, PhantomData<&'a ()>);

impl std::fmt::Debug for ScopedTx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ScopedTx")
    }
}

impl ScopedTx<'_> {
    /// Commit the transaction.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the commit fails.
    pub async fn commit(self) -> Result<(), DbError> {
        self.0
            .commit()
            .await
            .map_err(|source| DbError::QueryFailed { source })
    }

    /// Roll the transaction back.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the rollback fails.
    pub async fn rollback(self) -> Result<(), DbError> {
        self.0
            .rollback()
            .await
            .map_err(|source| DbError::QueryFailed { source })
    }
}

impl std::ops::Deref for ScopedTx<'_> {
    type Target = PgConnection;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ScopedTx<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// A stamped executor for a read, in whichever form the pool's
/// [`SessionGucMode`] requires. Returned by [`ScopedPool::read_as`].
///
/// The variants are public because a caller that genuinely needs to know which
/// mode it got (a test asserting the dispatch, chiefly) should be able to ask
/// without a second accessor. Ordinary call sites never match on it: they
/// `&mut *` it into a `&mut PgConnection` and pass that to the repo layer.
pub enum ScopedRead<'a> {
    /// [`SessionGucMode::Session`]: a pooled connection stamped at checkout.
    Conn(ScopedConn<'a>),
    /// [`SessionGucMode::Transaction`]: a transaction stamped
    /// transaction-locally.
    Tx(ScopedTx<'a>),
}

// Opaque, for the same reason `ScopedConn`'s is: a derived `Debug` would be a
// way to print a connection carrying a principal's group set into a log line.
// The variant name is carried because it is the dispatch decision, not tenancy.
impl std::fmt::Debug for ScopedRead<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScopedRead::Conn(_) => f.write_str("ScopedRead::Conn"),
            ScopedRead::Tx(_) => f.write_str("ScopedRead::Tx"),
        }
    }
}

impl ScopedRead<'_> {
    /// Finish the read: `COMMIT` on the transaction arm, nothing on the session
    /// arm.
    ///
    /// Not called by `Drop` and not hidden inside [`ScopedPool::read_as`] — see
    /// that function for why. Skipping it on a read is safe (sqlx rolls the
    /// transaction back on drop, and a read has nothing to lose), but it costs
    /// a wasted round trip in [`SessionGucMode::Transaction`].
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the commit fails.
    pub async fn commit(self) -> Result<(), DbError> {
        match self {
            // Dropping a `ScopedConn` returns it to the pool, where
            // `after_release` scrubs the five GUCs. There is nothing to commit.
            ScopedRead::Conn(_) => Ok(()),
            ScopedRead::Tx(tx) => tx.commit().await,
        }
    }

    /// Which arm the pool's mode selected. For tests that assert the dispatch.
    #[must_use]
    pub const fn mode(&self) -> SessionGucMode {
        match self {
            ScopedRead::Conn(_) => SessionGucMode::Session,
            ScopedRead::Tx(_) => SessionGucMode::Transaction,
        }
    }
}

impl std::ops::Deref for ScopedRead<'_> {
    type Target = PgConnection;
    fn deref(&self) -> &Self::Target {
        match self {
            ScopedRead::Conn(c) => c,
            ScopedRead::Tx(t) => t,
        }
    }
}

impl std::ops::DerefMut for ScopedRead<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            ScopedRead::Conn(c) => c,
            ScopedRead::Tx(t) => t,
        }
    }
}

/// An UNSTAMPED connection, handed out together with a [`MaintenanceLease`].
///
/// Distinct from [`ScopedConn`] at the type level so a maintenance connection
/// and a scoped one are never interchangeable at a call site.
pub struct MaintenanceConn<'a>(PoolConnection<Postgres>, PhantomData<&'a ()>);

impl std::fmt::Debug for MaintenanceConn<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MaintenanceConn")
    }
}

impl std::ops::Deref for MaintenanceConn<'_> {
    type Target = PgConnection;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for MaintenanceConn<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// A privileged connection and the bypass [`Viewer`] that may only be spent on
/// it, owned together so the pair cannot come apart.
///
/// # What this makes structural
///
/// Before this type the three maintenance constructors — `MaintenancePool::viewer`,
/// `AppState::maintenance_viewer`, `epigraph_mcp::maintenance::maintenance_viewer`
/// — each returned `(MaintenanceConn<'_>, Viewer)`, with the `Viewer` **owned**
/// and the [`MaintenanceLease`] it was minted from a local that dropped at
/// return. A caller that dropped the connection and kept the viewer still
/// compiled, and every call site binding both for the whole run was doing so by
/// review rather than by the borrow checker
/// (`D-PR17-maintenance-lease-coupling-is-a-convention`).
///
/// That is the silent-zero-rows shape, and only from plan §9.2 step 11d onward:
/// once RLS is FORCEd a bypass `Viewer` emits no SQL predicate but the database
/// policy still filters, so spending one on an ordinary `epigraph_app`
/// connection returns **zero** rows rather than all of them — a wrong answer
/// with no error.
///
/// [`Self::viewer`] hands the viewer out only by reference, so the borrow
/// checker now refuses a call site that keeps the viewer past the connection.
/// There is no accessor that moves the `Viewer` out, and adding one would undo
/// the whole point of the type.
///
/// # WHAT THIS MAKES STRUCTURAL, AND WHAT IT STILL DOES NOT
///
/// A previous revision of this section recorded a residual: [`Viewer`] was
/// `Clone`, so `session.viewer().clone()` yielded an OWNED bypass viewer that
/// outlived the session and compiled, and what this type removed was only the
/// ACCIDENTAL shape — the call site that binds the connection to `_conn`, lets
/// it drop, and goes on using a viewer it happens to still own.
///
/// **That residual is closed.** [`Viewer`] is no longer `Clone` (see its type
/// doc for why the derive was the whole family of the problem), so there is no
/// total function from `&Viewer` to `Viewer` and nothing can lift this
/// session's viewer out of it. `session.viewer().clone()` now resolves to
/// `<&Viewer as Clone>::clone` and yields a `&Viewer` — still borrowed from the
/// session, so the borrow checker still refuses to let it outlive one. Both
/// halves are pinned by the doctests below.
///
/// **What it does not make structural, stated rather than implied.** This type
/// governs the viewer IT owns. It is not the only way an unrestricted viewer
/// can be obtained in this crate's public API, and the sites that obtain one
/// another way are registered as `F-SBC-A1` in `docs/tenancy/progress.json`
/// with their locations and owner; the analysis is held outside this
/// repository. Nor does it govern the SPEND: which pool a viewer's statements
/// run on is a separate key, and that one is `no_hybrid_bypass_spend.rs`.
///
/// # Why [`Self::split`] exists rather than a `DerefMut` to the connection
///
/// The overwhelmingly common shape is `repo_fn(&mut *conn, &viewer, ..)`, which
/// needs a mutable borrow of the connection and an immutable borrow of the
/// viewer AT THE SAME TIME. Through a single `DerefMut` those are two borrows of
/// the same value and the call does not compile. `split` takes one `&mut self`
/// and returns disjoint field borrows, which is exactly what the call site
/// needs and what a `DerefMut` cannot express.
///
/// # The guarantee, as a test
///
/// Keeping the viewer past the connection is now a BORROW ERROR, and these two
/// doctests are the proof. The `compile_fail` one is pinned to `E0505` rather
/// than to "does not compile", because a `compile_fail` block that fails for a
/// typo proves nothing:
///
/// ```compile_fail,E0505
/// # async fn f(scoped: &epigraph_db::ScopedPool) -> Result<(), epigraph_db::DbError> {
/// use epigraph_db::visibility::SystemReason;
/// let session = scoped.maintenance_session(SystemReason::EmbeddingBackfill).await?;
/// let viewer = session.viewer();
/// drop(session);                 // the privileged connection goes back to the pool
/// let _ = viewer.bypass_bind();  // ... and the bypass is still usable. E0505.
/// # Ok(()) }
/// ```
///
/// The POSITIVE arm — the legitimate order still compiles, so the block above is
/// failing on the thing it claims to and not on the fixture:
///
/// ```
/// # async fn f(scoped: &epigraph_db::ScopedPool) -> Result<(), epigraph_db::DbError> {
/// use epigraph_db::visibility::SystemReason;
/// let session = scoped.maintenance_session(SystemReason::EmbeddingBackfill).await?;
/// let viewer = session.viewer();
/// let _ = viewer.bypass_bind();
/// drop(session);
/// # Ok(()) }
/// ```
///
/// # The DELIBERATE shape, as a test
///
/// The borrow error above is defeated by taking an owned copy instead of a
/// borrow, which is what `Clone` used to allow. Asking for one is now a TYPE
/// error, and the block is pinned to `E0308` rather than to "does not compile"
/// for the same reason the one above is pinned to `E0505`:
///
/// ```compile_fail,E0308
/// # async fn f(scoped: &epigraph_db::ScopedPool) -> Result<(), epigraph_db::DbError> {
/// use epigraph_db::visibility::{SystemReason, Viewer};
/// let session = scoped.maintenance_session(SystemReason::EmbeddingBackfill).await?;
/// let owned: Viewer = session.viewer().clone();  // `&Viewer`, not `Viewer`. E0308.
/// drop(session);
/// let _ = owned.bypass_bind();
/// # Ok(()) }
/// ```
///
/// Its POSITIVE arm, and the reason the pin matters: the SAME line without the
/// annotation compiles, because `&T: Clone` always holds and the expression is
/// a `&Viewer`. That is the "merely changes type" case, and it is benign here
/// only because the resulting reference is still borrowed from the session —
/// which the `E0505` block above is what proves.
///
/// ```
/// # async fn f(scoped: &epigraph_db::ScopedPool) -> Result<(), epigraph_db::DbError> {
/// use epigraph_db::visibility::SystemReason;
/// let session = scoped.maintenance_session(SystemReason::EmbeddingBackfill).await?;
/// let still_a_borrow = session.viewer().clone();
/// let _ = still_a_borrow.bypass_bind();
/// drop(session);
/// # Ok(()) }
/// ```
///
/// And the narrow duplication that DOES exist — [`Viewer::detach_scoped`] — is
/// not a way around any of this. THE BLOCK BELOW IS A COMPILE CHECK AND NOTHING
/// MORE, said plainly because this section's whole thesis is that a guarantee
/// about a shape is not proved by a block that runs: rustdoc wraps a doctest
/// body in `fn main()`, and nothing here calls `f`, so the `assert!` never
/// executes. What it establishes is the SIGNATURE — that `detach_scoped` is
/// callable on this session's `&Viewer` and yields an `Option`, so a caller
/// must handle the refusal arm.
///
/// ```
/// # async fn f(scoped: &epigraph_db::ScopedPool) -> Result<(), epigraph_db::DbError> {
/// use epigraph_db::visibility::SystemReason;
/// let session = scoped.maintenance_session(SystemReason::EmbeddingBackfill).await?;
/// assert!(session.viewer().detach_scoped().is_none());
/// # Ok(()) }
/// ```
///
/// That it actually returns `None` for an unrestricted viewer — so it cannot
/// hand back what this session owns — is a RUNTIME property and lives where
/// runtime properties can be mutation-proved:
/// `crates/epigraph-db/tests/detached_viewer_authority.rs::an_unrestricted_viewer_cannot_be_detached`.
pub struct MaintenanceSession<'a> {
    conn: MaintenanceConn<'a>,
    viewer: Viewer,
}

impl std::fmt::Debug for MaintenanceSession<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MaintenanceSession")
            .field("viewer", &self.viewer)
            .finish_non_exhaustive()
    }
}

impl<'a> MaintenanceSession<'a> {
    /// Crate-private, like [`MaintenanceLease::new`]: the only mint is
    /// [`ScopedPool::maintenance_session`], so there is no way to pair an
    /// arbitrary connection with a bypass viewer from outside this crate.
    pub(crate) fn new(conn: MaintenanceConn<'a>, viewer: Viewer) -> Self {
        Self { conn, viewer }
    }

    /// The bypass viewer, BY REFERENCE. It cannot outlive this session.
    #[must_use]
    pub fn viewer(&self) -> &Viewer {
        &self.viewer
    }

    /// The privileged connection, for a statement that needs no viewer.
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.conn
    }

    /// Both halves at once, as disjoint borrows — the shape almost every repo
    /// call needs. See the type doc for why this is not a `DerefMut`.
    pub fn split(&mut self) -> (&mut PgConnection, &Viewer) {
        (&mut self.conn.0, &self.viewer)
    }

    /// Refuse unless THIS session's connection can actually spend the bypass
    /// viewer it carries.
    ///
    /// A bypass viewer emits no SQL predicate, so what it sees is decided by the
    /// connection alone. [`ScopedPool::maintenance_session`] draws from the
    /// attached maintenance pool, or, with none attached, from the application
    /// pool. Under row-level security an unprivileged connection makes every
    /// corpus-wide statement return zero rows and update zero rows with no
    /// error. That is the privileged-viewer / ordinary-pool hybrid, and it would
    /// report success. This asks the leased connection itself, with the same two
    /// questions and the same rule as the boot probe
    /// ([`probe_maintenance_privilege_conn`], [`maintenance_verdict`]). Refused
    /// when row security is active and the connection does not satisfy
    /// `epigraph_bypass()`.
    ///
    /// A request-path caller (the MCP maintenance tools) runs this on every
    /// session, so a misconfigured maintenance DSN is reported by the call that
    /// would have been a silent no-op, not only in a boot log.
    ///
    /// # Errors
    /// `DbError::InvalidData` from [`maintenance_verdict`], or
    /// `DbError::QueryFailed` if the probe cannot run.
    pub async fn assert_privileged(&mut self) -> Result<MaintenancePrivilege, DbError> {
        let privilege = probe_maintenance_privilege_conn(&mut self.conn.0).await?;
        maintenance_verdict(privilege, MaintenanceDsnSource::Configured)?;
        Ok(privilege)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_create_pool_requires_valid_url() {
        let result = create_pool("invalid://url").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_create_pool_with_options() {
        let result = create_pool_with_options("invalid://url", 5, 3).await;
        assert!(result.is_err());
    }

    // ---- boot-probe verdict (plan §0.5) ------------------------------------
    //
    // The REFUSAL half of the probe is blocked measurement M5: there is no
    // pgbouncer-in-transaction-mode fixture in this repo. Splitting the verdict
    // out of the I/O lets the diagnosis and the remedy it names be covered
    // here, leaving only the pooler's behaviour unproven.

    #[test]
    fn probe_verdict_accepts_a_session_mode_observation() {
        let stamped = PROBE_SENTINEL.repeat(SESSION_GUC_COUNT);
        assert!(probe_verdict(&stamped, "").is_ok());
    }

    #[test]
    fn probe_verdict_refuses_when_gucs_do_not_persist() {
        // What a transaction-mode pooler produces: the stamp is discarded with
        // the implicit transaction, so the second statement reads five empties.
        let err = probe_verdict("", "").expect_err("a lost stamp must refuse");
        let msg = err.to_string();
        assert!(
            msg.contains("EPIGRAPH_SESSION_GUC_MODE=transaction"),
            "the refusal must name the remedy env var: {msg}"
        );
        assert!(
            msg.contains("transaction-mode pooler"),
            "the refusal must name the diagnosis: {msg}"
        );
    }

    #[test]
    fn probe_verdict_refuses_when_the_scrub_did_not_run() {
        let stamped = PROBE_SENTINEL.repeat(SESSION_GUC_COUNT);
        let err = probe_verdict(&stamped, &stamped).expect_err("a live scrub must refuse");
        let msg = err.to_string();
        assert!(
            msg.contains("after_release scrub is not running"),
            "the refusal must name the scrub: {msg}"
        );
    }

    // ---- the PR-15 maintenance verdict ------------------------------------
    //
    // The refusal branch cannot be reached through the database in this repo:
    // CI (`ci.yml` connects as `epigraph`) and every developer host connect as
    // a superuser, for whom `pg_has_role(session_user, 'epigraph_maintenance',
    // 'MEMBER')` is unconditionally true, so `bypass` is always `true`. An
    // integration test asserting "epigraph_bypass() is true at startup" would
    // therefore pass vacuously and prove nothing about the rule. Splitting the
    // verdict out of the probe is what makes all four combinations reachable.

    const CONFIGURED: MaintenanceDsnSource = MaintenanceDsnSource::Configured;
    const FALLBACK: MaintenanceDsnSource = MaintenanceDsnSource::FellBackToApplicationDsn;

    #[test]
    fn a_privileged_connection_is_accepted_whether_or_not_rls_is_active() {
        for rls_active in [false, true] {
            let v = maintenance_verdict(
                MaintenancePrivilege {
                    bypass: true,
                    rls_active,
                },
                CONFIGURED,
            )
            .expect("a bypass-capable connection is always acceptable");
            assert_eq!(v, MaintenanceVerdict::Privileged);
        }
    }

    /// The whole point of choosing the RLS-gated rule over the plan's
    /// unconditional assertion: today, on every environment that exists, an
    /// unprivileged maintenance connection must WARN and keep running.
    #[test]
    fn an_unprivileged_connection_warns_while_no_table_has_row_security() {
        let v = maintenance_verdict(
            MaintenancePrivilege {
                bypass: false,
                rls_active: false,
            },
            FALLBACK,
        )
        .expect("must not refuse before any policy arms");
        let MaintenanceVerdict::UnprivilegedButRlsIsNotActive(warning) = v else {
            panic!("expected the warning branch");
        };
        assert!(
            warning.contains("epigraph_bypass()"),
            "the warning must name what is missing: {warning}"
        );
        assert!(
            warning.contains("silent no-op"),
            "the warning must name the consequence, not just the state: {warning}"
        );
    }

    /// And the self-arming half: the same connection, once any table carries
    /// row security, is a silent-data-loss generator and must refuse.
    ///
    /// `rls_active` is deliberately true for a merely-ENABLEd table, not only a
    /// FORCEd one — see [`MaintenancePrivilege::rls_active`]. Keying on FORCE
    /// alone would leave this refusal disarmed through PR-17's own
    /// policies-before-FORCE migration window and after the documented `NO
    /// FORCE ROW LEVEL SECURITY` kill switch, the two moments it exists for.
    #[test]
    fn an_unprivileged_connection_refuses_once_a_table_has_row_security() {
        let err = maintenance_verdict(
            MaintenancePrivilege {
                bypass: false,
                rls_active: true,
            },
            FALLBACK,
        )
        .expect_err("row security plus no bypass must refuse");
        let msg = err.to_string();
        assert!(
            msg.contains("zero rows"),
            "the refusal must name the failure shape, which is not an error: {msg}"
        );
        assert!(
            msg.contains(MAINTENANCE_DATABASE_URL),
            "the refusal must name the remedy env var: {msg}"
        );
    }

    /// The DSN source reaches the operator either way — "which of my forty
    /// background writers is on the fallback" is the question this answers.
    #[test]
    fn the_verdict_reports_which_dsn_was_used() {
        let err = maintenance_verdict(
            MaintenancePrivilege {
                bypass: false,
                rls_active: true,
            },
            CONFIGURED,
        )
        .expect_err("must refuse");
        assert!(err.to_string().contains("maintenance_database_url"));

        let MaintenanceVerdict::UnprivilegedButRlsIsNotActive(w) = maintenance_verdict(
            MaintenancePrivilege {
                bypass: false,
                rls_active: false,
            },
            FALLBACK,
        )
        .expect("warn") else {
            panic!("expected the warning branch");
        };
        assert!(w.contains("database_url_fallback"));
    }

    /// The verdict tests above are pure, so they prove the RULE and nothing
    /// about the PROBE that feeds it. This one closes that gap against a real
    /// catalog.
    ///
    /// # PR-17 REWROTE THE INSTRUMENT, AND THE NEW ONE IS STRICTLY STRONGER
    ///
    /// Until migration 077 this test opened by asserting `!before.rls_active`
    /// on a database at head — "no relation in `public` carries row security" —
    /// and then created a scratch table, `ENABLE`d row security on it, and
    /// asserted the flag flipped. 077 ENABLEs row security on 35 relations, so
    /// that precondition is now false by construction.
    ///
    /// Flipping the precondition to `assert!(before.rls_active)` would have
    /// been the cheap edit and it would have DESTROYED the test: with row
    /// security already active the scratch-table half proves nothing, because
    /// the probe answers `true` whatever it looks at. The discrimination this
    /// test exists for — ENABLE arms the probe, not only FORCE — would have
    /// become unobservable while the test stayed green.
    ///
    /// So the scratch table is replaced by the state the discrimination is
    /// actually ABOUT: `ALTER TABLE … NO FORCE ROW LEVEL SECURITY` across the
    /// protected set, i.e. exactly what `docs/runbooks/079-undo.sql` does. That
    /// leaves `relforcerowsecurity` false everywhere and `relrowsecurity` true
    /// everywhere — the post-rollback state — and the probe must still report
    /// `rls_active`. A `relforcerowsecurity`-only predicate passes the first
    /// assertion below and FAILS the second, which is the same discrimination
    /// as before against a real, reachable, operationally important state
    /// rather than a synthetic one.
    ///
    /// `#[sqlx::test]` gives this test its own throwaway database, so the DDL
    /// cannot reach any shared table.
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_probe_observes_enable_row_level_security_not_only_force(pool: PgPool) {
        let armed = probe_maintenance_privilege(&pool)
            .await
            .expect("probe a database at head");
        assert!(
            armed.rls_active,
            "migration 077 ENABLEs row security on the protected set, so a database at head \
             must report rls_active; if this fails the fixture changed and everything below \
             proves nothing"
        );

        // Calibration: the FORCE half really is set at head, so dropping it
        // below is a real state change and not a no-op.
        let forced_before: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
              WHERE n.nspname = 'public' AND c.relkind IN ('r','p') AND c.relforcerowsecurity",
        )
        .fetch_one(&pool)
        .await
        .expect("count forced relations");
        assert!(
            forced_before > 0,
            "migration 079 must have FORCEd at least one relation, or the NO FORCE step below \
             changes nothing and this test is vacuous"
        );

        // The documented kill switch, applied the way docs/runbooks/079-undo.sql
        // applies it.
        sqlx::query(
            "DO $$ DECLARE t text; BEGIN \
               FOR t IN SELECT c.relname FROM pg_class c \
                          JOIN pg_namespace n ON n.oid = c.relnamespace \
                         WHERE n.nspname = 'public' AND c.relkind IN ('r','p') \
                           AND c.relforcerowsecurity LOOP \
                 EXECUTE format('ALTER TABLE public.%I NO FORCE ROW LEVEL SECURITY', t); \
               END LOOP; END $$",
        )
        .execute(&pool)
        .await
        .expect("pull the NO FORCE kill switch");

        let forced_after: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
              WHERE n.nspname = 'public' AND c.relkind IN ('r','p') AND c.relforcerowsecurity",
        )
        .fetch_one(&pool)
        .await
        .expect("recount forced relations");
        assert_eq!(
            forced_after, 0,
            "the kill switch must drop FORCE everywhere"
        );

        let after = probe_maintenance_privilege(&pool)
            .await
            .expect("probe after NO FORCE");
        assert!(
            after.rls_active,
            "ENABLE ROW LEVEL SECURITY alone must keep the probe armed. A policy filters every \
             role except the table owner and BYPASSRLS holders, so for every role a background \
             writer connects as, ENABLE is what truncates results — FORCE only additionally \
             subjects the owner. A relforcerowsecurity-only predicate reads FALSE here and \
             would disarm every maintenance refusal in exactly the state the documented \
             rollback leaves behind."
        );

        // And the arming is what the verdict keys on: an unprivileged
        // connection must still refuse after the kill switch, because the
        // policies are still filtering it.
        assert!(
            maintenance_verdict(
                MaintenancePrivilege {
                    bypass: false,
                    rls_active: after.rls_active,
                },
                FALLBACK,
            )
            .is_err(),
            "an unprivileged connection must refuse while any table has row security, \
             including after NO FORCE"
        );
    }

    // ---- maintenance DSN resolution ---------------------------------------

    const APP_DSN: &str = "postgres://epigraph_app:pw@localhost:5432/epigraph";

    #[test]
    fn an_unset_or_empty_maintenance_dsn_falls_back_rather_than_refusing() {
        for configured in [None, Some(""), Some("   ")] {
            let (url, source) =
                resolve_maintenance_url(APP_DSN, configured).expect("must not be fatal");
            assert_eq!(url, APP_DSN);
            assert_eq!(
                source,
                MaintenanceDsnSource::FellBackToApplicationDsn,
                "an exported-but-empty variable is a container default, not a decision"
            );
        }
    }

    #[test]
    fn a_maintenance_dsn_on_the_same_database_is_accepted() {
        const MAINT: &str = "postgres://epigraph_maint:pw@localhost:5432/epigraph";
        let (url, source) = resolve_maintenance_url(APP_DSN, Some(MAINT)).expect("same database");
        assert_eq!(url, MAINT);
        assert_eq!(source, MaintenanceDsnSource::Configured);
    }

    /// The residual the guard does NOT close, pinned so nobody reads the
    /// docstring as covering it. Every environment names its database
    /// `epigraph`, so the likeliest form of the copy-paste accident is a
    /// staging maintenance DSN beside a production application DSN — identical
    /// database name, different cluster. That WARNS and proceeds; refusing on
    /// host equality would boot-fail every deployment where `localhost`,
    /// `127.0.0.1` and a container DNS name denote the same server.
    #[test]
    fn a_maintenance_dsn_on_another_cluster_with_the_same_database_name_is_allowed() {
        const MAINT: &str = "postgres://epigraph_maint:pw@staging-db:5432/epigraph";
        let (url, source) =
            resolve_maintenance_url(APP_DSN, Some(MAINT)).expect("same database NAME, so allowed");
        assert_eq!(url, MAINT);
        assert_eq!(source, MaintenanceDsnSource::Configured);
    }

    /// The endpoint comparison itself: loopback spellings must fold together
    /// (or the warning fires on ordinary local configuration and gets ignored),
    /// and a genuinely different host or port must NOT.
    #[test]
    fn the_endpoint_comparison_folds_loopback_and_nothing_else() {
        let ep = |url: &str| normalized_endpoint(&PgConnectOptions::from_str(url).expect("dsn"));

        let local = ep(APP_DSN);
        for spelling in [
            "postgres://u:pw@localhost:5432/epigraph",
            "postgres://u:pw@127.0.0.1:5432/epigraph",
            "postgres://u:pw@[::1]:5432/epigraph",
        ] {
            assert_eq!(ep(spelling), local, "{spelling} is the same server");
        }

        assert_ne!(
            ep("postgres://u:pw@staging-db:5432/epigraph"),
            local,
            "a different host must be observed as a different endpoint"
        );
        assert_ne!(
            ep("postgres://u:pw@localhost:6432/epigraph"),
            local,
            "a different port must be observed as a different endpoint — 6432 is the pgbouncer \
             convention, and reaching the same cluster through a transaction-mode pooler is \
             exactly the configuration `probe_verdict` exists to catch"
        );
    }

    /// Two pathless DSNs differing only in role connect to two DIFFERENT
    /// databases, because libpq defaults the database name to the user name.
    /// Comparing the written path alone would read `None == None` and pass.
    #[test]
    fn a_pathless_maintenance_dsn_is_compared_on_its_effective_database() {
        let err = resolve_maintenance_url(
            "postgres://epigraph_app:pw@localhost:5432",
            Some("postgres://epigraph_maint:pw@localhost:5432"),
        )
        .expect_err("pathless DSNs differing in role name different databases");
        let msg = err.to_string();
        assert!(
            msg.contains("epigraph_maint") && msg.contains("epigraph_app"),
            "the refusal must name both effective databases: {msg}"
        );

        // ...and the same role on both is genuinely the same database.
        let (url, source) = resolve_maintenance_url(
            "postgres://epigraph_admin:pw@localhost:5432",
            Some("postgres://epigraph_admin:other@localhost:5432"),
        )
        .expect("same effective database");
        assert_eq!(url, "postgres://epigraph_admin:other@localhost:5432");
        assert_eq!(source, MaintenanceDsnSource::Configured);
    }

    /// The accident this guard exists for: one variable exported globally while
    /// `DATABASE_URL` varies per process. Every read succeeds and returns
    /// nothing; every write succeeds and lands nowhere; nothing errors.
    #[test]
    fn a_maintenance_dsn_on_a_different_database_refuses() {
        let err = resolve_maintenance_url(
            APP_DSN,
            Some("postgres://epigraph_maint:pw@localhost:5432/some_other_db"),
        )
        .expect_err("a database mismatch must refuse");
        let msg = err.to_string();
        assert!(
            msg.contains("some_other_db") && msg.contains("epigraph"),
            "the refusal must name both databases so the typo is visible: {msg}"
        );
    }

    /// The persistence check must be checked BEFORE the scrub check: behind a
    /// transaction-mode pooler both observations are empty, and reporting
    /// "the scrub is not running" would send an operator after the wrong thing.
    #[test]
    fn probe_verdict_diagnoses_a_pooler_before_a_missing_scrub() {
        let err = probe_verdict("", "").expect_err("must refuse");
        assert!(
            !err.to_string()
                .contains("after_release scrub is not running"),
            "an all-empty observation is a pooler, not a scrub failure"
        );
    }
}
