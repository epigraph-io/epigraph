//! Shared `Viewer` construction for integration tests.
//!
//! # THIS FILE IS THE ONLY COPY. Do not add a second one.
//!
//! Included, not linked. Inside `epigraph-db`, that is the plain form:
//!
//! ```ignore
//! #[path = "viewer_fixture.rs"]
//! mod fixture;
//! ```
//!
//! Four other crates' test trees held a hand-maintained copy of this file:
//! `epigraph-api` a byte-identical 544-line twin, and `epigraph-cli`,
//! `epigraph-engine` and `epigraph-mcp` a byte-identical 321-line variant of it
//! between them. Measured with `diff`, the 321-line variant CHANGED exactly two
//! lines of the twin — one doc line and `scoped_pool`'s body — and simply LACKED
//! the other 223 (`2` changed + `223` added = 544). So it was a strict
//! behavioural subset, not a tailored fork, and one canonical text serves all
//! five. Each of those four paths is now a three-line re-export shim
//! that `#[path]`-includes THIS file, so `mod viewer_fixture;` still resolves
//! crate-locally at all ~145 declaration sites and there is one text to change.
//!
//! Why that shape rather than the alternatives: a shared test-support crate is a
//! new workspace member, and the last one added to this workspace took
//! `~/.cargo-target` from 48G to 64G. A bare `include!` cannot carry this file's
//! `//!` docs or its `#![allow(dead_code)]`, because inner attributes may not
//! arrive by macro expansion. Rewriting all 145 declarations to `#[path]` the
//! canonical file directly would work but is 145 edits to remove 4 files.
//!
//! `epigraph-db` is the canonical home because it is the crate that defines
//! `Viewer`, `ScopedPool` and `SessionGucMode`, and every other crate here
//! depends on it — so the fixture cannot acquire a dependency the consumers
//! lack.
//!
//! `viewer_fixture_single_source.rs` is the ratchet: it fails if a second full
//! copy reappears anywhere in the workspace tree. Not `crates/*/tests/` — that
//! narrower root was rejected in the ratchet's own doc, because it misses
//! `tests/engine-integration`.
//!
//! # Why this file exists
//!
//! [`epigraph_db::Viewer::test_scoped`] is `#[cfg(test)]` **on its definition**
//! and deliberately not behind a cargo feature (a feature can be switched on
//! from a dependent crate's build graph, and then the constructor is reachable
//! in production). `crates/epigraph-db/tests/*` compiles against `epigraph-db`
//! as a dependency, so `cfg(test)` is off and `test_scoped` is invisible here.
//!
//! Every viewer in an integration test therefore has to be built the same way
//! production builds one — [`Viewer::resolve`] for a scoped viewer, or
//! `ScopedPool::unscoped_for_maintenance` + [`Viewer::system`] for a bypass.
//! That is more ceremony than a test wants to repeat, and before this file it
//! was copy-pasted (the `DATABASE_URL`-reassembly block in
//! `qual_guc_coherence.rs` and `agent_public_profile.rs`). PR-06 would have
//! duplicated it a further dozen times.
//!
//! # How the URL is recovered
//!
//! `#[sqlx::test]` provisions a randomly-named throwaway database and hands the
//! test a `PgPool` for it. `ScopedPool::connect` needs a URL, and the pool does
//! not expose one — so [`scoped_pool`] asks the database its own name
//! (`SELECT current_database()`) and splices it onto the ambient
//! `DATABASE_URL`'s authority. This works from a bare `pool: PgPool` signature,
//! unlike the `PgConnectOptions`-based derivation in `qual_guc_coherence.rs`,
//! which requires the two-argument `#[sqlx::test]` form.

#![allow(dead_code)]

use epigraph_db::visibility::{MaintenanceLease, SystemReason, Viewer};
use epigraph_db::{ScopedPool, ScopedPoolOptions, SessionGucMode};
use sqlx::{PgConnection, PgPool};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use uuid::Uuid;

/// Rebuild a connection URL for the database `pool` is connected to.
pub async fn database_url_for(pool: &PgPool) -> String {
    let db: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .expect("current_database()");

    let base = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set to run the database integration tests");

    // Strip the query string before touching the path, or `?sslmode=require`
    // would be mistaken for part of the database name.
    let (authority, query) = match base.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (base.as_str(), None),
    };
    let prefix = authority
        .trim_end_matches('/')
        .rsplit_once('/')
        .expect("DATABASE_URL must carry a database path")
        .0;

    match query {
        Some(q) => format!("{prefix}/{db}?{q}"),
        None => format!("{prefix}/{db}"),
    }
}

/// A [`ScopedPool`] over the same database as `pool`, in `Session` mode.
pub async fn scoped_pool(pool: &PgPool) -> ScopedPool {
    scoped_pool_with_mode(pool, SessionGucMode::Session).await
}

/// [`scoped_pool`] with the [`SessionGucMode`] chosen by the caller.
///
/// `scoped_pool` hardcodes `Session`, which is the arm that already worked
/// before `read_as` existed. A test that only exercises it proves the easy half:
/// in `Session` mode a `ScopedRead` is a bare connection, so "these N statements
/// run in one transaction" is simply false there, while the identical code in
/// `Transaction` mode is atomic. Anything claiming atomicity has to drive both,
/// which is why `qual_guc_coherence.rs` factors its filtered-session case over
/// the mode rather than duplicating it.
///
/// Opted in to the TEST-ONLY application-pool maintenance fallback
/// (`ScopedPool::with_application_pool_maintenance_for_tests`): the test DSN is
/// the superuser, so [`bypass_viewer`] and every maintenance helper may draw
/// from it. `has_maintenance_pool()` stays `false`. A production pool with no
/// maintenance pool attached refuses instead (backlog e27ad9b6).
pub async fn scoped_pool_with_mode(pool: &PgPool, mode: SessionGucMode) -> ScopedPool {
    ScopedPool::connect(&database_url_for(pool).await, mode)
        .await
        .expect("ScopedPool::connect")
        .with_application_pool_maintenance_for_tests()
}

/// A future dropped after its `left`th pending poll, as the server drops a
/// request whose client has gone. `None` when dropped.
pub struct DroppedAfter<F> {
    future: Pin<Box<F>>,
    left: u32,
}

impl<F: Future> DroppedAfter<F> {
    pub fn new(left: u32, future: F) -> Self {
        Self {
            future: Box::pin(future),
            left,
        }
    }
}

impl<F: Future> Future for DroppedAfter<F> {
    type Output = Option<F::Output>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Poll::Ready(v) = self.future.as_mut().poll(cx) {
            return Poll::Ready(Some(v));
        }
        self.left -= 1;
        if self.left == 0 {
            return Poll::Ready(None);
        }
        Poll::Pending
    }
}

/// An `epigraph_app` [`ScopedPool`] of ONE connection, so each checkout gets
/// the connection the last one released.
///
/// It connects through a relay task in this process. A server reply can only
/// arrive while the caller is suspended, so every round trip is a pending poll
/// [`DroppedAfter`] can stop at. Connected directly, a busy machine sometimes
/// has the reply ready at once.
pub async fn one_connection_pool(
    pool: &PgPool,
    mode: SessionGucMode,
    statement_timeout: Option<Duration>,
) -> ScopedPool {
    let server = pool.connect_options();
    let server = (server.get_host().to_string(), server.get_port());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the relay");
    let relay = listener.local_addr().expect("relay address");
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let server = server.clone();
            tokio::spawn(async move {
                let mut upstream = tokio::net::TcpStream::connect(server)
                    .await
                    .expect("relay to the database");
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    let url = database_url_for(pool).await;
    let (scheme, rest) = url.split_once("://").expect("DATABASE_URL has a scheme");
    let (authority, path) = rest.split_once('/').expect("DATABASE_URL has a path");
    let login = authority.rsplit_once('@').map_or("", |(login, _)| login);
    ScopedPool::connect_with_access_recorder_for_tests(
        &format!("{scheme}://{login}@{relay}/{path}"),
        mode,
        ScopedPoolOptions {
            max_connections: 1,
            statement_timeout,
            ..ScopedPoolOptions::default()
        },
        Some("epigraph_app"),
    )
    .await
    .expect("one-connection pool")
}

/// Wait until every connection of `scoped` is back in the pool: release runs
/// in a spawned task.
pub async fn all_released(scoped: &ScopedPool) {
    let wait = async {
        while scoped.inner().size() as usize != scoped.inner().num_idle() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait)
        .await
        .expect("a connection was not released");
}

/// Whether `conn` has a transaction open: a transaction-local setting outlives
/// its statement only inside one.
pub async fn in_transaction(conn: &mut PgConnection) -> bool {
    sqlx::query("SELECT set_config('test.open', 'yes', true)")
        .execute(&mut *conn)
        .await
        .expect("set");
    sqlx::query_scalar("SELECT coalesce(current_setting('test.open', true), '') = 'yes'")
        .fetch_one(conn)
        .await
        .expect("read back")
}

/// A plain [`PgPool`] over the same database as `pool` whose every connection
/// authenticates as the superuser and is then DOWNGRADED to `role`.
///
/// # Why this exists, and why it is not a second DSN
///
/// `#[sqlx::test]` connects as `epigraph`, which is superuser, `BYPASSRLS` and
/// the table owner, so on the pool it hands you **no RLS policy filters
/// anything**. Every "a stranger cannot read this" assertion written on that
/// pool observes the in-query `$V` predicate alone — never migration 077's
/// policies, and never the FORCE differential that makes an UNSTAMPED
/// connection lose rows to its own owner. A test that cannot see that
/// differential passes identically on the converted and the unconverted tree.
///
/// The routes NOT taken, so nobody re-derives them:
/// * `session_authorization` as a connect-option — MEASURED not to work:
///   `PGOPTIONS='-c session_authorization=…'` leaves `current_user` and
///   `session_user` both at `epigraph`.
/// * a new LOGIN role — `epigraph_app` is `NOLOGIN` (migration 060) and 077
///   states the LOGIN is issued out of band and *never in this repository — it
///   is public*. `CREATE ROLE` is also cluster-global and leaks on panic.
/// * `ScopedPoolOptions` — it exposes `max_connections` / `acquire_timeout` /
///   `statement_timeout` and no `after_connect`, so this trick does NOT
///   generalise to the scoped arm. That limitation is the follow-up's scope,
///   not a defect in this helper.
///
/// What is left is the move `qual_guc_coherence.rs::read_as_filtered_case`
/// already proves works — connect as the superuser, then
/// `SET SESSION AUTHORIZATION` on the connection — hoisted into
/// `PgPoolOptions::after_connect` so that EVERY checkout is filtered and the
/// pool can be handed to production code that acquires its own connections.
///
/// **Do not pair this with [`grant_app_privileges`].** Migration 077 issues the
/// app-role grants itself; re-granting here would paper over a missing grant,
/// and a `42501` from this pool is a finding about the migration, not a fixture
/// bug. (`grant_app_privileges` exists for the `tenancy_required.rs` fixtures,
/// which run before 077's grants are in play.)
///
/// Seeding must still run on the ORIGINAL superuser pool.
///
/// **`Viewer::resolve` on this pool is sound, and a test pins it.**
/// `Viewer::resolve` reads memberships through migration 077's SECURITY
/// DEFINER `epigraph_live_memberships(uuid)` (re-stated by 164), owned by
/// `epigraph_maintenance` and granted to `epigraph_app`, so a resolve on a
/// downgraded, unstamped session sees exactly what the superuser pool sees.
/// `downgraded_pool_viewer_resolve.rs` asserts that equality for both roles
/// this helper is used with (admin, writer, reader and revoked memberships),
/// and goes red if the resolve is ever routed through a policed read. This
/// helper is reachable from five crates' test trees, so that test is the
/// control for all of them.
///
/// **What IS blind on this pool is a DIRECT read of `group_memberships` or
/// `groups`.** Both tables are policed, and on an unstamped `epigraph_app`
/// session they return nothing (`author_stamped_write_loop.rs` measures both).
/// A test that derives a membership or a group id from such a read, rather
/// than from `Viewer::resolve` or the superuser pool, asserts against nothing.
pub async fn downgraded_pool(pool: &PgPool, role: &str) -> PgPool {
    use sqlx::Executor;
    let url = database_url_for(pool).await;
    // Role names here are test-local literals, never caller data.
    let role = role.to_string();
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .after_connect(move |conn, _meta| {
            let role = role.clone();
            Box::pin(async move {
                conn.execute(format!("SET SESSION AUTHORIZATION {role}").as_str())
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("downgraded pool")
}

/// A bypass viewer a test can hold: the [`MaintenanceLease`] that owns it.
///
/// [`Viewer::system`] only lends the viewer, so a helper that returns one has
/// to return the lease. Derefs to [`Viewer`], so `&viewer` is what a repo
/// function takes.
pub struct BypassViewer(MaintenanceLease);

impl std::ops::Deref for BypassViewer {
    type Target = Viewer;
    fn deref(&self) -> &Viewer {
        Viewer::system(&self.0)
    }
}

/// A bypass viewer under [`SystemReason::SchemaContractTest`].
///
/// The `MaintenanceConn` is dropped immediately, which is sound while no RLS
/// policy is ENABLEd (before PR-17). From PR-17 on a bypass viewer on a
/// non-maintenance connection reads **zero** rows, and this helper has to
/// return the connection alongside the viewer. `visibility.rs`'s module doc
/// records that coupling; this comment is the test-side reminder.
pub async fn bypass_viewer(scoped: &ScopedPool) -> BypassViewer {
    let (_conn, lease) = scoped
        .unscoped_for_maintenance(SystemReason::SchemaContractTest)
        .await
        .expect("maintenance lease");
    BypassViewer(lease)
}

/// [`scoped_pool`] + [`bypass_viewer`] in one call.
///
/// Hold the `ScopedPool`: dropping it closes the pool the viewer was minted
/// from.
pub async fn bypass(pool: &PgPool) -> (ScopedPool, BypassViewer) {
    let scoped = scoped_pool(pool).await;
    let viewer = bypass_viewer(&scoped).await;
    (scoped, viewer)
}

/// A `Scoped` viewer over the NIL principal: a real, resolvable viewer with an
/// empty group set, so it reads exactly the `visibility = 'public'` corpus.
///
/// This is the right default for the ~45 pre-existing integration tests PR-06
/// had to touch. Their fixtures write claims through `ClaimRepository::create`,
/// which takes migration 062's `visibility` DEFAULT of `'public'`, so a
/// public-only viewer returns exactly what those tests asserted before the
/// predicate existed — which is the "nothing changes" property the conversion
/// is supposed to have. A bypass viewer would also pass, and would prove less:
/// it emits no predicate at all, so it cannot distinguish "the filter is
/// correct" from "the filter is missing".
pub async fn public_viewer(pool: &PgPool) -> Viewer {
    Viewer::resolve(pool, Uuid::nil())
        .await
        .expect("resolve over the nil principal cannot fail on a live pool")
}

/// Insert an agent, its personal group, and a live `admin` membership; return
/// `(agent_id, group_id)`.
///
/// Mirrors what `AgentRepository::ensure_personal_group` does in production
/// (PR-02), so a viewer resolved for the returned agent has a non-empty group
/// set — which is the property `no_anonymous_viewer.rs` pins and the reason a
/// fixture that inserts straight into `agents` produces a viewer that can read
/// only public rows.
pub async fn seed_agent_with_group(pool: &PgPool, label: &str) -> (Uuid, Uuid) {
    let agent = Uuid::new_v4();
    let pk: Vec<u8> = agent.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(agent)
        .bind(&pk)
        .execute(pool)
        .await
        .expect("seed agent");

    // Same shape as `AgentRepository::ensure_personal_group` (PR-02): a
    // `personal` group carries an empty `public_key` (only `kind = 'team'` may
    // carry 32 bytes, per `groups_public_key_shape`) and an `admin` membership
    // at epoch 0.
    //
    // THE `did_key` MUST BE `did:epigraph:personal:<agent>`, NOT A TEST-LOCAL
    // SPELLING. `ensure_personal_group`'s idempotency comes entirely from that
    // deterministic key against `groups_did_key_key UNIQUE` — there is no
    // column on `agents` remembering which group is the personal one. This
    // fixture used `did:epigraph:test:<label>:<agent>`, so a later production
    // call to `ensure_personal_group` for the same agent MINTED A SECOND
    // `kind='personal'` group and returned that one instead.
    //
    // Measured: `ClaimRepository::consolidate`'s all-public fallback resolves
    // the actor's group through `ensure_personal_group`, and the merged row
    // landed on a group the test had never heard of. Every assertion comparing
    // "the group the fixture made" with "the group production resolves" was
    // therefore comparing two different rows — and the ones that passed did so
    // because they never crossed that boundary.
    let group: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'did:epigraph:personal:' || $2::text, ''::bytea, 'personal', $2) \
         ON CONFLICT (did_key) DO UPDATE SET updated_at = now() \
         RETURNING id",
    )
    .bind(format!("{label}:{agent}"))
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed group");

    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed membership");

    (agent, group)
}

/// Make `agent` a HUMAN OPERATOR (migration 122 section 1c): an ACTIVE
/// `human` OAuth client for it AND a live `human_operators` registry row. Both
/// are required; either alone is not a human. Written directly on the harness
/// (superuser) connection, standing in for the maintenance registration.
///
/// Since 122, an agent can be LINKED only to a human operator
/// (`operator_links_operator_is_human`), so every fixture that records a link
/// successfully makes its operator one of these first.
pub async fn make_human_operator(pool: &PgPool, agent: Uuid) {
    sqlx::query(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id) \
         VALUES ($1, 'fixture human operator', 'human', ARRAY['claims:write'], 'active', $2)",
    )
    .bind(format!("fixture-human-{agent}"))
    .bind(agent)
    .execute(pool)
    .await
    .expect("human operator's OAuth client");
    sqlx::query("INSERT INTO human_operators (agent_id, reason) VALUES ($1, 'test fixture')")
        .bind(agent)
        .execute(pool)
        .await
        .expect("human operator registry row");
}

/// Register `agent` as the workflow-ingest system agent (migration 148)
/// through the REAL path: `epigraph_register_system_agent` on a session
/// downgraded to `epigraph_maintenance`, so every guard, the key snapshot and
/// the audit trigger run exactly as the operator CLI's call does. Returns
/// `registered_now`. Panics on a refusal; a test that expects one calls the
/// definer itself.
pub async fn register_system_agent(pool: &PgPool, agent: Uuid) -> bool {
    as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let now: bool = sqlx::query_scalar(
            "SELECT registered_now FROM public.epigraph_register_system_agent($1, $2, $3)",
        )
        .bind(epigraph_db::SystemAgentRole::WorkflowIngest.as_str())
        .bind(agent)
        .bind("test fixture")
        .fetch_one(&mut *conn)
        .await
        .expect("the maintenance role registers the workflow-ingest system agent");
        (conn, now)
    })
    .await
}

/// Open migration 125's recorder gate, `epigraph_elevated_access_ready()`, on
/// a test database CUT BEFORE migration 132, standing in for 132.
///
/// 125 ships the gate answering `false`, so NO elevation session is live
/// (`epigraph_is_elevated()`, `epigraph_elevation_live`, the grant-mode
/// redemption) until migration 132 (the one migration that opens elevation)
/// replaces it; 127 to 131 leave it closed. A database migrated to head
/// therefore needs no call: only a test whose migrator stops before 132 and
/// is about what a LIVE session does calls this (before any pool is built, so
/// no cached plan holds the old body). `CREATE OR REPLACE` keeps the
/// function's owner and ACL, so the 125 register tests still hold.
/// Idempotent.
///
/// That is only the DATABASE key. The connection must also declare the
/// recorder (`epigraph_db::ACCESS_RECORDER_GUC`; review cp3: COR-1): build
/// the pool with `ScopedPool::connect_with_access_recorder_for_tests`, or
/// stamp the setting on a raw connection, standing in for a build that
/// records.
pub async fn open_elevated_access_gate(pool: &PgPool) {
    sqlx::query(
        "CREATE OR REPLACE FUNCTION public.epigraph_elevated_access_ready() \
         RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER \
         SET search_path = public, pg_temp AS $$ SELECT true $$",
    )
    .execute(pool)
    .await
    .expect("open the elevated-access gate (test stand-in for the recorder)");
}

/// How far a fixture back-dates a role grant whose grantee (or grantor) a
/// later statement relies on: far above any backward wall-clock step a build
/// host has been measured to make (2 s), well inside the one minute CUS02
/// admits (`epigraph_role_assignments_guard_insert`, "never back-dated").
/// A Postgres interval literal, bound as `$n::interval`.
pub const FIXTURE_GRANT_BACKDATE: &str = "30 seconds";

/// Make `agent` a live PLATFORM CUSTODIAN (migration 123): a registered human
/// ([`make_human_operator`], unless it already is one) holding an open
/// `role:platform-custodian` assignment. Returns the assignment id (the live
/// one it already holds, when it holds one).
///
/// Since 123 this is the ONLY way a fixture makes an instance administrator:
/// `instance_admins` is frozen for every role, and `epigraph_is_instance_admin`
/// answers from the role. Granted on the harness (superuser) connection
/// through `epigraph_grant_role`, so the table's own guards apply: the grant
/// names the first OTHER live custodian as its grantor (the grantor rule), or
/// none at bootstrap.
///
/// The grant is BACK-DATED [`FIXTURE_GRANT_BACKDATE`] on the database clock
/// (CUS02 admits up to a minute), never stamped with the definer's `now()`
/// default: liveness compares the stored `valid_from` with a LATER
/// transaction's clock with no tolerance (`epigraph_live_role_assignment`,
/// `ra.valid_from <= p_at`), so on a host whose wall clock steps backward a
/// grantee used milliseconds after a `now()` grant is "not yet live" (ELV02,
/// `no_live_assignment`, CUS03). `elevation_sessions.rs`
/// `make_custodian_survives_a_backward_clock_step` pins this.
pub async fn make_custodian(pool: &PgPool, agent: Uuid) -> Uuid {
    let human: bool = sqlx::query_scalar("SELECT public.epigraph_is_human_operator($1)")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("is_human_operator");
    if !human {
        let clients: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM oauth_clients \
              WHERE agent_id = $1 AND client_type = 'human' AND status = 'active'",
        )
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("human clients");
        if clients == 0 {
            make_human_operator(pool, agent).await;
        } else {
            sqlx::query(
                "INSERT INTO human_operators (agent_id, client_id, reason) \
                 SELECT $1, c.id, 'test fixture' FROM oauth_clients c \
                  WHERE c.agent_id = $1 AND c.client_type = 'human' AND c.status = 'active' \
                  ORDER BY c.created_at LIMIT 1",
            )
            .bind(agent)
            .execute(pool)
            .await
            .expect("register the agent's existing human client");
        }
    }
    let held: Option<Uuid> = sqlx::query_scalar(
        "SELECT public.epigraph_role_assignment_for($1, 'role:platform-custodian', now())",
    )
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("role_assignment_for");
    if let Some(id) = held {
        return id;
    }
    let grantor: Option<Uuid> = sqlx::query_scalar(
        "SELECT ra.holder_person_id FROM role_assignments ra \
          WHERE ra.role = 'role:platform-custodian' AND ra.revoked_at IS NULL \
            AND ra.valid_from <= now() AND (ra.valid_to IS NULL OR now() < ra.valid_to) \
            AND ra.holder_person_id <> $1 \
            AND public.epigraph_is_human_operator(ra.holder_person_id) \
          ORDER BY ra.valid_from, ra.id LIMIT 1",
    )
    .bind(agent)
    .fetch_optional(pool)
    .await
    .expect("grantor");
    // Since 130 a grantor that holds a live passkey grants only on a
    // confirmed `role.grant` act (ELV10 otherwise): stand one in. The 130
    // guard recomputes the act's args from the row, so the act states the
    // back-dated `valid_from` exactly: read ONCE, in the canonical text the
    // guard digests (microsecond precision, so the cast back is exact).
    let act = match grantor {
        Some(g) if at_130(pool).await && has_live_passkey(pool, g).await => {
            let from: String = sqlx::query_scalar(
                "SELECT public.epigraph_canonical_timestamp(now() - $1::interval)",
            )
            .bind(FIXTURE_GRANT_BACKDATE)
            .fetch_one(pool)
            .await
            .expect("the back-dated valid_from");
            let act = confirmed_act(
                pool,
                "role.grant",
                &format!(
                    "{{\"role\": \"role:platform-custodian\", \"holder\": \"{agent}\", \
                     \"valid_from\": \"{from}\", \"valid_to\": null, \
                     \"reason\": \"test fixture\"}}"
                ),
                g,
            )
            .await;
            Some((act, from))
        }
        _ => None,
    };
    // The six-parameter (123) form when no act is needed, so a database cut
    // before 130 (no `epigraph_canonical_timestamp`) still takes the fixture.
    match act {
        None => sqlx::query_scalar(
            "SELECT public.epigraph_grant_role('role:platform-custodian', $1, \
                                              now() - $3::interval, NULL, $2, 'test fixture')",
        )
        .bind(agent)
        .bind(grantor)
        .bind(FIXTURE_GRANT_BACKDATE),
        Some((act, from)) => sqlx::query_scalar(
            "SELECT public.epigraph_grant_role('role:platform-custodian', $1, \
                                              $4::timestamptz, NULL, $2, 'test fixture', $3)",
        )
        .bind(agent)
        .bind(grantor)
        .bind(act)
        .bind(from),
    }
    .fetch_one(pool)
    .await
    .expect("grant role:platform-custodian")
}

/// Is migration 130 (pending admin acts) applied? Before it no act is ever
/// required, so the act-standing-in helpers below answer `None` on a database
/// cut earlier.
pub async fn at_130(pool: &PgPool) -> bool {
    sqlx::query_scalar("SELECT to_regclass('public.pending_admin_acts') IS NOT NULL")
        .fetch_one(pool)
        .await
        .expect("catalog")
}

/// Does `person` hold a live passkey (migration 124)? Read on the harness
/// (superuser) connection; `false` on a database cut before 124.
pub async fn has_live_passkey(pool: &PgPool, person: Uuid) -> bool {
    let at_124: bool =
        sqlx::query_scalar("SELECT to_regclass('public.person_authenticators') IS NOT NULL")
            .fetch_one(pool)
            .await
            .expect("catalog");
    if !at_124 {
        return false;
    }
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM person_authenticators \
                         WHERE person_agent_id = $1 AND revoked_at IS NULL)",
    )
    .bind(person)
    .fetch_one(pool)
    .await
    .expect("live passkey")
}

/// Stand in for a CONFIRMED admin act (migration 130) of `kind` with args
/// `args_json`, proposed and confirmed by `proposer`, live 30 minutes; its
/// id.
///
/// A real act is proposed under a live elevation and confirmed by a passkey
/// ceremony (`pending_admin_acts.rs` drives that path). A fixture that only
/// needs a write the 130 guards ADMIT (a second custodian granted by a
/// passkey holder, an assignment ended while one holds a passkey) writes the
/// confirmed row directly, as the harness superuser with triggers off
/// (`session_replication_role = replica`: the act's own birth guard, which
/// demands a live elevation, and its audit do not run; its CHECKs do). Its
/// args are canonicalized and digested by the database's own functions, its
/// assignment is the proposer's live custodian assignment (the proposer must
/// hold one), and its confirming passkey is the proposer's earliest live one
/// (it must hold one). Its elevation id names no session. The WRITE that
/// consumes it then meets every 130 rule for real.
pub async fn confirmed_act(pool: &PgPool, kind: &str, args_json: &str, proposer: Uuid) -> Uuid {
    let mut conn = pool.acquire().await.expect("acquire");
    sqlx::query("SET session_replication_role = replica")
        .execute(&mut *conn)
        .await
        .expect("triggers off");
    let r = sqlx::query_scalar::<_, Uuid>(
        "WITH a AS (SELECT public.epigraph_admin_act_args($1, $2::jsonb) AS args) \
         INSERT INTO pending_admin_acts \
                (kind, args, args_digest, target_type, target_id, reason, proposed_by, \
                 elevation_id, assignment_id, expires_at, challenge_state, asserted_at, \
                 outcome, assertion_evidence, authenticator_id) \
         SELECT $1, a.args, public.epigraph_admin_act_digest(a.args), \
                CASE $1 WHEN 'role.end' THEN 'role_assignment' \
                        WHEN 'claim.custodial_supersede' THEN 'claim' ELSE 'agent' END, \
                (a.args->>CASE $1 WHEN 'role.grant' THEN 'holder' \
                                  WHEN 'role.end' THEN 'assignment' \
                                  WHEN 'claim.custodial_supersede' THEN 'claim' \
                                  ELSE 'person' END)::uuid, \
                'test fixture: a confirmed act', $3, gen_random_uuid(), \
                public.epigraph_live_role_assignment($3, 'role:platform-custodian', now()), \
                now() + interval '30 minutes', '{}'::jsonb, now(), 'confirmed', \
                '{\"fixture\": true}'::jsonb, \
                (SELECT k.id FROM person_authenticators k \
                  WHERE k.person_agent_id = $3 AND k.revoked_at IS NULL \
                  ORDER BY k.created_at, k.id LIMIT 1) \
           FROM a RETURNING id",
    )
    .bind(kind)
    .bind(args_json)
    .bind(proposer)
    .fetch_one(&mut *conn)
    .await;
    sqlx::query("SET session_replication_role = DEFAULT")
        .execute(&mut *conn)
        .await
        .expect("triggers on");
    r.unwrap_or_else(|e| panic!("a confirmed {kind} act by {proposer}: {e}"))
}

/// The act a passkey ENROLLMENT of `person` (with this reason and label)
/// needs since migration 130: `None` while the person holds no live passkey
/// (the first passkey is a maintenance enrollment), otherwise a confirmed
/// `passkey.register` act of the person's own ([`confirmed_act`]; the
/// person must be a live custodian). Pass it as the fourth argument of
/// `epigraph_create_passkey_enrollment`.
pub async fn passkey_register_act(
    pool: &PgPool,
    person: Uuid,
    reason: &str,
    label: &str,
) -> Option<Uuid> {
    if !at_130(pool).await || !has_live_passkey(pool, person).await {
        return None;
    }
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    Some(
        confirmed_act(
            pool,
            "passkey.register",
            &format!(
                "{{\"person\": \"{person}\", \"label\": \"{}\", \"reason\": \"{}\"}}",
                esc(label),
                esc(reason)
            ),
            person,
        )
        .await,
    )
}

/// The act an END of `assignment` with `reason` needs since migration 130:
/// `None` while no live custodian holds a live passkey (a maintenance end is
/// then admitted unconfirmed), otherwise a confirmed `role.end` act
/// ([`confirmed_act`]) proposed by the earliest such custodian. Pass it as
/// the third argument of `epigraph_end_role_assignment`.
pub async fn role_end_act(pool: &PgPool, assignment: Uuid, reason: &str) -> Option<Uuid> {
    if !at_130(pool).await {
        return None;
    }
    let proposer: Option<Uuid> = sqlx::query_scalar(
        "SELECT ra.holder_person_id FROM role_assignments ra \
          WHERE ra.role = 'role:platform-custodian' AND ra.revoked_at IS NULL \
            AND public.epigraph_live_role_assignment(ra.holder_person_id, \
                    'role:platform-custodian', now()) IS NOT NULL \
            AND EXISTS (SELECT 1 FROM person_authenticators k \
                         WHERE k.person_agent_id = ra.holder_person_id \
                           AND k.revoked_at IS NULL) \
          ORDER BY ra.valid_from, ra.id LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .expect("a custodian holding a passkey");
    match proposer {
        Some(p) => Some(
            confirmed_act(
                pool,
                "role.end",
                &format!(
                    "{{\"assignment\": \"{assignment}\", \"reason\": \"{}\"}}",
                    reason.replace('\\', "\\\\").replace('"', "\\\"")
                ),
                p,
            )
            .await,
        ),
        None => None,
    }
}

/// [`seed_agent_with_group`] for an agent that is a HUMAN OPERATOR
/// ([`make_human_operator`]); returns `(agent_id, personal_group_id)`.
pub async fn seed_human_operator(pool: &PgPool, label: &str) -> (Uuid, Uuid) {
    let (agent, group) = seed_agent_with_group(pool, label).await;
    make_human_operator(pool, agent).await;
    (agent, group)
}

/// A `visibility = 'public'` claim authored by `agent`.
pub async fn seed_public_claim(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    seed_claim(pool, agent, content, "public", world_group(pool).await).await
}

/// A `visibility = 'public'` claim owned by `group`, as production owns a
/// public claim: everyone may read it, `group`'s writers may write it.
/// [`seed_public_claim`]'s row is world-owned, which nobody may write.
pub async fn seed_owned_public_claim(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    content: &str,
) -> Uuid {
    seed_claim(pool, agent, content, "public", group).await
}

/// Make `agent` a live member of `group` with `role`.
pub async fn seed_membership(pool: &PgPool, agent: Uuid, group: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

/// A `visibility = 'group'` claim owned by `group`.
pub async fn seed_group_claim(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    seed_claim(pool, agent, content, "group", group).await
}

/// An applied seal plan of `group` over `claims`, made `age_hours` ago: until it
/// expires it may still seal them. Put in place as it is, past the guards on who
/// may plan what.
pub async fn seed_seal_plan(
    pool: &PgPool,
    actor: Uuid,
    group: Uuid,
    claims: &[Uuid],
    age_hours: i32,
) -> Uuid {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("past the plan guards");
    let plan: Uuid = sqlx::query_scalar(
        "INSERT INTO privatization_plans \
                (state, mode, target_group_id, selector, created_by, created_at) \
         VALUES ('applied', 'seal', $1, '{}'::jsonb, $2, now() - make_interval(hours => $3)) \
         RETURNING id",
    )
    .bind(group)
    .bind(actor)
    .bind(age_hours)
    .fetch_one(&mut *tx)
    .await
    .expect("seed a seal plan");
    sqlx::query(
        "INSERT INTO privatization_plan_items (plan_id, kind, entity_id, depth, \
                before_visibility, before_owner_group_id, before_had_embedding, state) \
         SELECT $1, 'claim', c, 0, 'group', $3, false, 'applied' FROM unnest($2::uuid[]) c",
    )
    .bind(plan)
    .bind(claims)
    .bind(group)
    .execute(&mut *tx)
    .await
    .expect("seed the plan's items");
    tx.commit().await.expect("commit");
    plan
}

/// The audit row that records `action` (`item.seal`, `item.unseal`,
/// `item.reseal_open`) on `claim` under `plan`.
pub async fn seed_plan_act(pool: &PgPool, plan: Uuid, actor: Uuid, claim: Uuid, action: &str) {
    sqlx::query(
        "INSERT INTO privatization_audit (plan_id, actor_agent_id, action, kind, entity_id) \
         VALUES ($1, $2, $3, 'claim', $4)",
    )
    .bind(plan)
    .bind(actor)
    .bind(action)
    .bind(claim)
    .execute(pool)
    .await
    .expect("seed a plan act");
}

/// Give a seeded claim an `embedding`, so vector-ranked and vector-aggregating
/// reads can see it. `vec` is pgvector literal text, e.g. `"[0,1,...]"`.
///
/// `seed_public_claim` / `seed_group_claim` write no embedding, and the reads
/// that AGGREGATE embeddings — `ClaimThemeRepository::set_centroid_from_claims`
/// is the one this was added for — are invisible without it: with no embedded
/// claim in the corpus the aggregate is empty for every viewer, so an isolation
/// assertion over it passes for the wrong reason.
///
/// This lived as a file-local copy in
/// `epigraph-api/tests/search_voids_methods_scoped_read.rs`, whose own comment
/// gave the reason: the fixture was duplicated by hand across crates and adding
/// a helper meant adding it twice. That is no longer true — this file is the
/// only copy — so the helper lives here and that file delegates to it.
///
/// Writes `claims.embedding`, the 1536-d column every read in this workspace
/// ranks on. `embedding_3072` is a separate column and is deliberately not
/// touched: a helper that wrote both would make a test pass on whichever one
/// the read did not use.
pub async fn set_claim_embedding(pool: &PgPool, claim: Uuid, vec: &str) {
    sqlx::query("UPDATE claims SET embedding = $2::vector WHERE id = $1")
        .bind(claim)
        .bind(vec)
        .execute(pool)
        .await
        .expect("set claim embedding");
}

/// A `reasoning_traces` row for `claim`, wired up as that claim's `trace_id`.
///
/// Both halves are needed. `ClaimRepository::claim_ids_by_methodology` joins
/// `claims c INNER JOIN reasoning_traces rt ON c.trace_id = rt.id`, so a trace
/// that merely names the claim in its own `claim_id` column (which is NOT NULL
/// and so cannot be omitted) matches nothing; the pointer has to go the other
/// way too.
///
/// `reasoning_type` must be one of the six values
/// `reasoning_type_valid` admits: deductive, inductive, abductive, analogical,
/// statistical, observational (migration 121). The list is
/// `ReasoningTraceRepository::REASONING_TYPES`.
///
/// # No tenancy columns are declared, deliberately
///
/// `reasoning_traces` is in migration 070's `inheritors` array, and arm (c) of
/// `epigraph_inherit_tenancy_stmt` is **unconditional** — it has no no-widening
/// gate, so it overwrites whatever a caller declares with the parent claim's
/// `(visibility, owner_group_id)`. Declaring them here would be a lie a reader
/// might then reason from: a derived row's tenancy TRACKS its claim's and
/// cannot be set apart from it.
pub async fn seed_reasoning_trace(pool: &PgPool, claim: Uuid, reasoning_type: &str) -> Uuid {
    let trace: Uuid = sqlx::query_scalar(
        "INSERT INTO reasoning_traces (claim_id, reasoning_type, confidence, explanation) \
         VALUES ($1, $2, 0.9, 'seeded by viewer_fixture') RETURNING id",
    )
    .bind(claim)
    .bind(reasoning_type)
    .fetch_one(pool)
    .await
    .expect("seed reasoning trace");

    sqlx::query("UPDATE claims SET trace_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(trace)
        .execute(pool)
        .await
        .expect("point the claim at its trace");

    trace
}

/// An `evidence` row of `evidence_type` attached to `claim`.
///
/// `evidence_type` must be one of the seven `evidence_type_valid` admits:
/// document, observation, testimony, computation, reference, figure,
/// conversational.
///
/// No tenancy columns here either, and for the same reason as
/// [`seed_reasoning_trace`] — `evidence` is in the same 070 `inheritors` array,
/// and 070's own comment records that omitting it once stamped the evidence of a
/// group-private claim as world/public.
pub async fn seed_evidence(pool: &PgPool, claim: Uuid, evidence_type: &str) -> Uuid {
    let hash: Vec<u8> = {
        let mut h = blake3_like(&format!("{claim}:{evidence_type}"));
        h.truncate(32);
        h
    };
    sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash) \
         VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(claim)
    .bind(evidence_type)
    .bind(&hash)
    .fetch_one(pool)
    .await
    .expect("seed evidence")
}

/// A binary frame (`h0`, `h1`), left with the instance-wide tenancy
/// (`('public', world)`) a frame has unless its writer declares another.
/// `name` must be unique in the database.
pub async fn seed_frame(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("seed frame")
}

/// `agent`'s mass function `{h0: 0.8, theta: 0.2}` on `(claim, frame)`.
///
/// No tenancy columns here or in the two seeders below, for the reason
/// [`seed_reasoning_trace`] gives: all three tables are in migration 070's
/// `inheritors` array, so a row takes its claim's `(visibility,
/// owner_group_id)` whatever the INSERT says.
pub async fn seed_mass_function(pool: &PgPool, claim: Uuid, frame: Uuid, agent: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
         VALUES ($1, $2, $3, '{\"0\": 0.8, \"0,1\": 0.2}'::jsonb) RETURNING id",
    )
    .bind(claim)
    .bind(frame)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed mass function")
}

/// A `ds_combined_beliefs` row of `(claim, frame)` in one scope: `scope_type`
/// is `global` (with `scope_id` `None`), `perspective` or `community`.
pub async fn seed_combined_belief(
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
    scope_type: &str,
    scope_id: Option<Uuid>,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO ds_combined_beliefs \
                (frame_id, claim_id, scope_type, scope_id, belief, plausibility) \
         VALUES ($1, $2, $3, $4, 0.8, 1.0) RETURNING id",
    )
    .bind(frame)
    .bind(claim)
    .bind(scope_type)
    .bind(scope_id)
    .fetch_one(pool)
    .await
    .expect("seed combined belief")
}

/// A `ds_bayesian_divergence` row of `(claim, frame)`, computed now, so it is
/// inside the age limit the divergence readers apply.
pub async fn seed_divergence(pool: &PgPool, claim: Uuid, frame: Uuid, kl: f64) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO ds_bayesian_divergence \
                (claim_id, frame_id, pignistic_prob, bayesian_posterior, kl_divergence) \
         VALUES ($1, $2, 0.9, 0.5, $3) RETURNING id",
    )
    .bind(claim)
    .bind(frame)
    .bind(kl)
    .fetch_one(pool)
    .await
    .expect("seed divergence")
}

/// The seeded world group (migration 060/062).
///
/// It **was** the `owner_group_id` DEFAULT every pre-existing row carried;
/// migration 074 (PR-16) dropped that default, so it is now a shape constant
/// only — the sentinel for *owned by nobody*, memberless by design, and legal
/// on a row only in the pair `('public', world)`. `('group', world)` is refused
/// by `<table>_group_needs_real_group`.
///
/// Fixtures that stamp it are declaring "this row has no owner", which is true
/// of the ownerless registry tables and of a public claim written before D2's
/// backfill. It is NOT what migration 074's seed escape hatch stamps — that is
/// [`seed_group`], and §8.2 A4 asserts no CLAIM is world-owned.
pub async fn world_group(pool: &PgPool) -> Uuid {
    sqlx::query_scalar("SELECT id FROM groups WHERE kind = 'world' LIMIT 1")
        .fetch_one(pool)
        .await
        .expect("the world group is seeded by migration 060")
}

/// A `supports` edge `source -> target`, left exactly as migration 070's
/// `edges_tenancy` trigger stamps it.
///
/// This is what `EdgeRepository::create` produces: the INSERT names no tenancy
/// columns, and the BEFORE-ROW trigger derives them from the two ENDPOINTS —
/// public/public gives `('public', world)`, otherwise the surviving private
/// endpoint's group. Use this when you want an edge that is visible to whoever
/// can see its endpoints, which is the ordinary case.
pub async fn seed_edge(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'supports')",
    )
    .bind(id)
    .bind(source)
    .bind(target)
    .execute(pool)
    .await
    .expect("seed edge");
    id
}

/// [`seed_edge`], then FORCE the edge's own tenancy columns to
/// `(visibility, owner_group_id)`.
///
/// # Why the UPDATE, and why declaring the columns on the INSERT is not enough
///
/// Migration 070's trigger is `BEFORE INSERT OR UPDATE **OF source_id,
/// target_id**`. So it rewrites the tenancy columns on every INSERT, and it does
/// not fire for an UPDATE that touches only `visibility` / `owner_group_id`.
/// Its INSERT arms honour exactly one declaration — a `('group', G)` edge
/// between two PUBLIC endpoints, which the meet would widen — and silently
/// overwrite every other, including a declared `('public', world)`.
///
/// That matters far beyond one test, which is why this is a named helper rather
/// than an inline `UPDATE`: roughly half of the remaining conversion shards walk
/// a graph, and a graph fixture that lets the trigger stamp the edge gets an
/// edge whose visibility TRACKS its endpoints'. A "the stranger's private
/// ancestor is absent" assertion built that way is satisfied by the EDGE
/// predicate alone and stays green with the claim predicate deleted — a
/// mutation proof that reports a false pass.
///
/// The corollary is that this must be applied ASYMMETRICALLY. Forcing an edge
/// public on the arm that tests OVER-suppression (the viewer's own private
/// ancestor, which must remain visible) destroys the calibration that direction
/// exists to provide.
///
/// # `co_owner_group_id` is cleared, and it has to be
///
/// The result is a SINGLE-OWNER edge. Migration 072's `edges_co_owner_shape`
/// is `co_owner_group_id IS NULL OR (visibility = 'group' AND co_owner_group_id
/// <> owner_group_id)`, and the trigger's cross-group arm sets a co-owner — so
/// an edge between two claims private to DIFFERENT groups arrives here co-owned,
/// and forcing it `('public', world)` while leaving the co-owner raises `23514`.
/// Clearing it is also the semantics a caller of this helper wants: it says
/// "these are the edge's tenancy columns", and the intersection semantics of a
/// surviving co-owner would silently add a second condition the caller did not
/// write.
pub async fn seed_edge_owned_by(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    visibility: &str,
    owner_group_id: Uuid,
) -> Uuid {
    let id = seed_edge(pool, source, target).await;
    sqlx::query(
        "UPDATE edges SET visibility = $2, owner_group_id = $3, co_owner_group_id = NULL \
         WHERE id = $1",
    )
    .bind(id)
    .bind(visibility)
    .bind(owner_group_id)
    .execute(pool)
    .await
    .expect("force edge tenancy");
    id
}

/// The seeded `epigraph_seed` group (migration 062), which migration 074's
/// arm 4 stamps on an undeclared insert by a member of the `epigraph_seed`
/// role.
pub async fn seed_group(pool: &PgPool) -> Uuid {
    sqlx::query_scalar("SELECT id FROM groups WHERE kind = 'seed' LIMIT 1")
        .fetch_one(pool)
        .await
        .expect("the seed group is seeded by migration 062")
}

/// Run `f` on a connection whose **`session_user`** is `role`, then restore.
///
/// # Why `SET SESSION AUTHORIZATION` and not `SET ROLE`
///
/// Migration 074's seed escape hatch is keyed on `session_user` (since
/// migration 216, `epigraph_session_is_seed()`: an explicit grant of
/// `epigraph_seed`; before it, `pg_has_role(session_user, 'epigraph_seed',
/// 'MEMBER')`), not on `current_user`, because inside a `SECURITY DEFINER`
/// frame `current_user` is the function owner. `SET ROLE` changes only
/// `current_user`, so **it does not reach the arm at all** — measured: an
/// undeclared `INSERT INTO claims` under `SET ROLE epigraph_app` still takes
/// arm 4 and succeeds, because the session is still the harness role the test
/// connected as.
///
/// `SET SESSION AUTHORIZATION` changes both, is available to a superuser, and
/// is the only way a test on this harness can produce the `23502` that
/// `tenancy_required.rs` exists to assert. Without it every such assertion is
/// vacuous.
///
/// `epigraph_app` and `epigraph_maintenance` are `NOLOGIN` (migration 060), so
/// there is no second connection to open instead.
///
/// The reset is `RESET SESSION AUTHORIZATION`, issued whether or not `f`
/// failed: a connection left as `epigraph_app` and returned to the pool would
/// make an unrelated later test fail somewhere else entirely.
pub async fn as_role<F, Fut, T>(pool: &PgPool, role: &str, f: F) -> T
where
    F: FnOnce(sqlx::pool::PoolConnection<sqlx::Postgres>) -> Fut,
    Fut: std::future::Future<Output = (sqlx::pool::PoolConnection<sqlx::Postgres>, T)>,
{
    use sqlx::Executor;
    let mut conn = pool.acquire().await.expect("acquire");
    // Role names are test-local literals, never caller data; there is no
    // identifier-quoting facility for SET SESSION AUTHORIZATION in a bind.
    conn.execute(format!("SET SESSION AUTHORIZATION {role}").as_str())
        .await
        .unwrap_or_else(|e| panic!("SET SESSION AUTHORIZATION {role}: {e}"));
    let (mut conn, out) = f(conn).await;
    conn.execute("RESET SESSION AUTHORIZATION")
        .await
        .expect("RESET SESSION AUTHORIZATION");
    out
}

/// Grant every table privilege on `public` to `role`.
///
/// `epigraph_app` is a bare `CREATE ROLE ... NOLOGIN` (migration 060 issues no
/// GRANT of its own), so an [`as_role`] block that does not do this first fails
/// with `42501 permission denied for table claims` — a plausible-looking error
/// that has nothing to do with tenancy and would mask the `23502` under test.
pub async fn grant_app_privileges(pool: &PgPool, role: &str) {
    use sqlx::Executor;
    for stmt in [
        format!("GRANT USAGE ON SCHEMA public TO {role}"),
        format!("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}"),
        format!("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}"),
    ] {
        pool.execute(stmt.as_str())
            .await
            .unwrap_or_else(|e| panic!("{stmt}: {e}"));
    }
}

async fn seed_claim(
    pool: &PgPool,
    agent: Uuid,
    content: &str,
    visibility: &str,
    owner_group_id: Uuid,
) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = {
        let mut h = blake3_like(content);
        h.truncate(32);
        h
    };
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                             is_current, visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.8, $4, true, $5, $6)",
    )
    .bind(id)
    .bind(content)
    .bind(&hash)
    .bind(agent)
    .bind(visibility)
    .bind(owner_group_id)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// A deterministic 32-byte stand-in for a content hash. The tests never verify
/// it; the column is just NOT NULL.
fn blake3_like(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    for (i, b) in s.as_bytes().iter().enumerate() {
        out[i % 32] ^= *b;
    }
    out
}

/// A database at migration 122 (the head before the custodian role), seeded by
/// `seed`, then migrated to the tree's head.
///
/// For state that only an OLDER schema can hold: 123 freezes
/// `instance_admins` for every role (the superuser included), so a legacy row
/// that a test needs to see migrated, skipped or ignored must be written
/// before 123 runs. Use with `#[sqlx::test(migrations = false)]` and the
/// caller's own `sqlx::migrate!` migrator (this file embeds none).
/// `session_replication_role = replica` is deliberately NOT the shortcut: it
/// would also silence the audit triggers under test.
pub async fn db_at_122_then_head<F, Fut>(pool: &PgPool, migrator: &sqlx::migrate::Migrator, seed: F)
where
    F: FnOnce(PgPool) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let before = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            migrator
                .migrations
                .iter()
                .filter(|m| m.version <= 122)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    // On ONE connection, reset afterwards: 001 is a pg_dump whose header
    // issues session-level SETs (`row_security = off`, an empty
    // `search_path`) that outlive its transaction, so a pooled connection the
    // migrator used would otherwise carry them into the seed and the test.
    let mut conn = pool.acquire().await.expect("acquire");
    before.run(&mut *conn).await.expect("migrate 001 -> 122");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);
    seed(pool.clone()).await;
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate 122 -> head");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// CALIBRATION for migration 118's `match_candidates` stale guard, which the
/// migrator applies: an `epigraph_app` session's flip of `candidate` into `stale` is refused with the guard's own
/// `MC01`, not with a permission error that shares its SQLSTATE (42501). The
/// refused statement changes nothing.
pub async fn assert_stale_guard_refuses_the_app_role(pool: &PgPool, candidate: Uuid) {
    let refused = as_role(pool, "epigraph_app", |mut conn| async move {
        let r = sqlx::query("UPDATE match_candidates SET status = 'stale' WHERE id = $1")
            .bind(candidate)
            .execute(&mut *conn)
            .await;
        (conn, r)
    })
    .await;
    let e = refused.expect_err("CALIBRATION: 118's guard refuses the app role's flip to stale");
    assert!(
        e.to_string().contains("MC01"),
        "CALIBRATION: the refusal must be the guard's MC01, not a permission error: {e}"
    );
}

// =====================================================================
// Role-derived and lapsed group membership (migrations 164, 165, 235).
//
// Every call below goes through the REAL maintenance verb on a session whose
// `session_user` is `epigraph_maintenance` ([`as_role`]), so the guards and
// audit triggers run exactly as the operator CLI's call does.
// =====================================================================

/// A keyless TEAM group made by migration 164's verb
/// (`epigraph_create_team_group`), administered by `admin`, which must be a
/// registered human ([`seed_human_operator`]). Its `did_key` is in the verbs'
/// `did:epigraph:group:` namespace, so its rows LAPSE when their human stops
/// being a live human operator ([`revoke_human_operator`]).
pub async fn verb_team_group(pool: &PgPool, name: &str, admin: Uuid) -> Uuid {
    let name = name.to_string();
    as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let g = sqlx::query_scalar("SELECT public.epigraph_create_team_group($1, $2, $3)")
            .bind(name)
            .bind(admin)
            .bind("fixture team group")
            .fetch_one(&mut *conn)
            .await;
        (conn, g)
    })
    .await
    .expect("the maintenance role creates the team group")
}

/// Add `agent` to a verb-made team group at `role` (164's
/// `epigraph_team_group_add_member`).
pub async fn verb_team_group_add(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    let role = role.to_string();
    let r: Result<Vec<sqlx::postgres::PgRow>, sqlx::Error> =
        as_role(pool, "epigraph_maintenance", |mut conn| async move {
            let r =
                sqlx::query("SELECT * FROM public.epigraph_team_group_add_member($1, $2, $3, $4)")
                    .bind(group)
                    .bind(agent)
                    .bind(role)
                    .bind("fixture team member")
                    .fetch_all(&mut *conn)
                    .await;
            (conn, r)
        })
        .await;
    r.expect("the maintenance role adds the team member");
}

/// Define a new non-elevating catalog role `key` and bind it to `group` at
/// `member_role` (165's `epigraph_define_group_role`). Returns the binding id.
pub async fn bind_new_role_to_group(
    pool: &PgPool,
    key: &str,
    group: Uuid,
    member_role: &str,
    include_agents: bool,
) -> Uuid {
    let (key, member_role) = (key.to_string(), member_role.to_string());
    as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let b =
            sqlx::query_scalar("SELECT public.epigraph_define_group_role($1, $2, $3, $4, $5, $6)")
                .bind(key)
                .bind("fixture team role")
                .bind(group)
                .bind(member_role)
                .bind(include_agents)
                .bind("fixture binding")
                .fetch_one(&mut *conn)
                .await;
        (conn, b)
    })
    .await
    .expect("the maintenance role defines and binds the role")
}

/// Grant `role` to the registered human `holder`, open-ended from now (123's
/// `epigraph_grant_role`; no custodian exists in a fixture, so no grantor is
/// named). Returns the assignment id, for [`end_role_assignment`].
pub async fn grant_role_now(pool: &PgPool, role: &str, holder: Uuid) -> Uuid {
    let role = role.to_string();
    as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let id = sqlx::query_scalar(
            "SELECT public.epigraph_grant_role($1, $2, now(), NULL, NULL, 'fixture grant')",
        )
        .bind(role)
        .bind(holder)
        .fetch_one(&mut *conn)
        .await;
        (conn, id)
    })
    .await
    .expect("the maintenance role grants the role")
}

/// End a role assignment now (123's `epigraph_end_role_assignment`): every
/// membership derived from it lapses at the next viewer resolve.
pub async fn end_role_assignment(pool: &PgPool, assignment: Uuid) {
    let ended: bool = as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = sqlx::query_scalar("SELECT public.epigraph_end_role_assignment($1, $2)")
            .bind(assignment)
            .bind("fixture end")
            .fetch_one(&mut *conn)
            .await;
        (conn, r)
    })
    .await
    .expect("the maintenance role ends the assignment");
    assert!(ended, "PREMISE: the assignment was live");
}

/// Revoke `human`'s registration (`epigraph_revoke_human_operator`). Its rows
/// in verb-made team groups LAPSE (164's conjunct in
/// `epigraph_live_memberships`) while the rows themselves stay unrevoked.
pub async fn revoke_human_operator(pool: &PgPool, human: Uuid) {
    let revoked: bool = as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = sqlx::query_scalar(
            "SELECT revoked_now FROM public.epigraph_revoke_human_operator($1, $2)",
        )
        .bind(human)
        .bind("fixture revoke")
        .fetch_one(&mut *conn)
        .await;
        (conn, r)
    })
    .await
    .expect("the maintenance role revokes the registration");
    assert!(revoked, "PREMISE: the registration was live");
}

/// Whether `agent` holds an UNREVOKED `group_memberships` row in `group`, read
/// on the harness superuser pool: the raw roster row a lapse leaves in place.
pub async fn has_unrevoked_row(pool: &PgPool, group: Uuid, agent: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM group_memberships \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL)",
    )
    .bind(group)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("read the raw roster row")
}

/// Give every `papers` row this test database inserts from now on a licence
/// that permits retention (`CC-BY-4.0`), unless the insert names one.
///
/// Since migration 365 a PUBLIC document ingest of a paper whose licence does
/// not permit retention is refused (`LIC05`): its level-2 paragraph claims
/// would republish the paragraph verbatim, and an unset licence permits
/// nothing. A test about something else that ingests a paper publicly calls
/// this first, standing in for the operator who records the licence
/// (`epigraph_set_paper_licence`) before a public ingest. A column default
/// applies to the walk's own INSERT, which may not name `licence` (255).
/// Superuser DDL on the test's throwaway database; a deployed database has no
/// such default. The rule itself is pinned by
/// `epigraph-mcp/tests/paragraph_claim_licence_guard.rs`.
pub async fn papers_default_to_an_open_licence(pool: &PgPool) {
    sqlx::query("ALTER TABLE public.papers ALTER COLUMN licence SET DEFAULT 'CC-BY-4.0'")
        .execute(pool)
        .await
        .expect("an open default licence for this test's papers");
}

/// Give an existing claim to a fresh agent's group and return that agent's
/// viewer: a caller that may EDIT the claim. For a test whose seed left the
/// claim world-owned, which no session writes.
pub async fn adopt_claim(pool: &PgPool, claim: Uuid) -> Viewer {
    let (agent, group) = seed_agent_with_group(pool, "claim-owner").await;
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(group)
        .execute(pool)
        .await
        .expect("own the claim");
    Viewer::resolve(pool, agent).await.expect("owner viewer")
}

/// A role-attached agent in its role's holder gap, on an armed database
/// (migration 166): what a write test needs to ask whether the role-holder
/// rule (`ROL01`) reaches a path. See [`role_gap`].
pub struct RoleGap {
    /// The human the agent is linked to.
    pub human: Uuid,
    /// The human's group, which the agent writes through its link.
    pub group: Uuid,
    /// The attached agent. Nobody holds its role until [`RoleGap::close`].
    pub agent: Uuid,
    role: String,
}

impl RoleGap {
    /// The positive control: the agent's human now holds the role.
    pub async fn close(&self, pool: &PgPool) {
        grant_role_now(pool, &self.role, self.human).await;
    }
}

/// Seed a [`RoleGap`]: a human operator, an agent linked to it and attached to
/// a fresh platform role nobody holds, and the operator binding armed. Seed
/// every claim the test needs AFTER this call or on the superuser pool; the
/// checks bind application sessions only.
pub async fn role_gap(pool: &PgPool, label: &str) -> RoleGap {
    let role = format!("role:{label}");
    let node = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, agent_type, role, labels) \
         VALUES ($1, uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()), $2, 'role', \
                 'custom', ARRAY['role'])",
    )
    .bind(node)
    .bind(&role)
    .execute(pool)
    .await
    .expect("role node");
    sqlx::query(
        "INSERT INTO platform_roles (key, elevates, reads_audit, role_node_id, description) \
         VALUES ($1, false, false, $2, 'test role')",
    )
    .bind(&role)
    .bind(node)
    .execute(pool)
    .await
    .expect("platform role");
    let (human, group) = seed_human_operator(pool, &format!("{label}-human")).await;
    let (agent, _) = seed_agent_with_group(pool, &format!("{label}-agent")).await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
            .await
            .expect("live operator link");
    }
    let key = role.clone();
    as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let _: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_attach_agent_to_role($1, $2, now() - interval '5 seconds', \
                                                         NULL, 'test attach')",
        )
        .bind(&key)
        .bind(agent)
        .fetch_one(&mut *conn)
        .await
        .expect("the maintenance role attaches");
        (conn, ())
    })
    .await;
    sqlx::query("INSERT INTO operator_binding_arming DEFAULT VALUES")
        .execute(pool)
        .await
        .expect("arm (the harness stands in for the maintenance role)");
    RoleGap {
        human,
        group,
        agent,
        role,
    }
}

/// Make row security admit EVERY application session's `UPDATE claims`,
/// stamped or not: the shape of a database that still carries a permissive
/// policy no migration of this tree creates.
///
/// On a clean migrate an unstamped `UPDATE claims` is refused by row security
/// (`42501`) before anything can say whether the role-holder rule saw the
/// writer. The hole a stamp closes is the one where row security ADMITS the
/// session, so a role-gap test installs this policy: without the stamp the
/// write LANDS, and with it the write is refused `ROL01`.
pub async fn admit_every_claims_update(pool: &PgPool) {
    sqlx::query(
        "CREATE POLICY test_admits_every_update ON claims FOR UPDATE TO epigraph_app \
         USING (true) WITH CHECK (true)",
    )
    .execute(pool)
    .await
    .expect("permissive UPDATE policy");
}

/// Seal `claim` (owned by `group`, with no version or evidence row) through
/// [`epigraph_db::repos::privatization::PrivatizationRepository::seal_claims_conn`],
/// in the caller's transaction. The ciphertext is a stand-in.
pub async fn seal_bare_claim(conn: &mut sqlx::PgConnection, group: Uuid, claim: Uuid) {
    use epigraph_db::repos::privatization::{PrivatizationRepository, SealCommitItem};
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(&mut *conn)
    .await
    .expect("seed the key epoch");
    let item = SealCommitItem {
        claim_id: claim,
        content_ct: vec![0x5a; 64],
        labels_ct: vec![0x5b; 64],
        properties_ct: vec![0x5c; 64],
        content_hash: claim.as_bytes().repeat(2),
        versions: Vec::new(),
        evidence: Vec::new(),
    };
    let sealed = PrivatizationRepository::seal_claims_conn(conn, group, 0, &[item], None)
        .await
        .expect("seal the claim");
    assert_eq!(sealed, [claim]);
}
