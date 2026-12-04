//! Migration 386: the belief recompute queue, its enqueue triggers on
//! `mass_functions` and `edges`, its privileges, and the repository the
//! maintenance drain runs on (`epigraph_db::repos::belief_recompute_queue`).
//!
//! The drain itself (the binary's `--from-queue`, its recompute and the
//! writer race the `DO UPDATE` enqueue closes) is tested end to end in
//! `crates/epigraph-cli/tests/belief_recompute_queue_drain.rs`.
//!
//! The application-role arms run on a connection that is `SET SESSION
//! AUTHORIZATION epigraph_app` and stamped as a writer, as the request path
//! stamps one; the repository arms run on a NOSUPERUSER `epigraph_maintenance`
//! pool, as the drain timer's login does. Fixtures are seeded on the superuser
//! pool.

#[path = "viewer_fixture.rs"]
mod fixture;

use chrono::{DateTime, Duration, Utc};
use epigraph_db::repos::belief_recompute_queue::{self as queue, ClaimLock};
use epigraph_db::visibility::Viewer;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

// ── fixtures ────────────────────────────────────────────────────────────────

async fn frame(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("q386-{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("seed frame")
}

/// One BBA of `claim` on `frame`, inserted on `conn`; returns its id.
async fn bba(conn: &mut PgConnection, claim: Uuid, frame: Uuid, source: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO mass_functions \
           (claim_id, frame_id, source_agent_id, masses, conflict_k, combination_method, \
            source_strength, evidence_type, locality_tag) \
         VALUES ($1, $2, $3, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, 0.0, 'auto_wire', 0.9, \
                 'empirical', 'unknown') \
         RETURNING id",
    )
    .bind(claim)
    .bind(frame)
    .bind(source)
    .fetch_one(&mut *conn)
    .await
    .expect("insert a BBA")
}

async fn edge(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed a {relationship} edge: {e}"))
}

/// `(claim_id, reason)` of every queued row, ordered by claim.
async fn queued(pool: &PgPool) -> Vec<(Uuid, String)> {
    sqlx::query_as("SELECT claim_id, reason FROM belief_recompute_queue ORDER BY claim_id")
        .fetch_all(pool)
        .await
        .expect("read the queue")
}

async fn is_queued(pool: &PgPool, claim: Uuid) -> bool {
    queued(pool).await.iter().any(|(id, _)| *id == claim)
}

async fn clear_queue(pool: &PgPool) {
    sqlx::query("DELETE FROM belief_recompute_queue")
        .execute(pool)
        .await
        .expect("clear the queue");
}

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// A connection acting as the application role, stamped as `agent` with its
/// resolved groups, as the request path stamps a caller.
async fn app_conn(pool: &PgPool, agent: Uuid) -> PgConnection {
    let viewer = Viewer::resolve(pool, agent)
        .await
        .expect("resolve the writer");
    let url = fixture::database_url_for(pool).await;
    let mut conn = PgConnection::connect(&url).await.expect("app connection");
    conn.execute("SET SESSION AUTHORIZATION epigraph_app")
        .await
        .expect("SET SESSION AUTHORIZATION epigraph_app");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(csv(viewer.group_bind().expect("a scoped viewer")))
    .bind(csv(viewer.writable_groups()))
    .bind(agent.to_string())
    .execute(&mut conn)
    .await
    .expect("stamp the writer");
    let bypass: bool = sqlx::query_scalar("SELECT public.epigraph_bypass()")
        .fetch_one(&mut conn)
        .await
        .expect("read bypass");
    assert!(!bypass, "the application connection must not be privileged");
    conn
}

/// The SQLSTATE of a database error; panics on `Ok`.
fn sqlstate<T: std::fmt::Debug>(r: Result<T, sqlx::Error>, what: &str) -> String {
    match r {
        Ok(v) => panic!("{what}: expected a database refusal, got Ok({v:?})"),
        Err(e) => e
            .as_database_error()
            .unwrap_or_else(|| panic!("{what}: not a database error: {e:?}"))
            .code()
            .map(|c| c.to_string())
            .unwrap_or_default(),
    }
}

/// A NOSUPERUSER maintenance connection, checked privileged and not superuser.
async fn maintenance_conn(pool: &PgPool) -> sqlx::pool::PoolConnection<sqlx::Postgres> {
    let m = fixture::downgraded_pool(pool, "epigraph_maintenance").await;
    let mut conn = m.acquire().await.expect("maintenance connection");
    let (superuser, privileged): (bool, bool) = sqlx::query_as(
        "SELECT r.rolsuper, public.epigraph_bypass() FROM pg_roles r WHERE r.rolname = current_user",
    )
    .fetch_one(&mut *conn)
    .await
    .expect("read the maintenance session's role");
    assert!(
        !superuser,
        "the maintenance session must not be a superuser"
    );
    assert!(privileged, "the maintenance session must be privileged");
    conn
}

async fn enqueue_at(pool: &PgPool, claim: Uuid, at: DateTime<Utc>) {
    sqlx::query(
        "INSERT INTO belief_recompute_queue (claim_id, reason, enqueued_at) \
         VALUES ($1, 'operator', $2)",
    )
    .bind(claim)
    .bind(at)
    .execute(pool)
    .await
    .expect("enqueue by hand");
}

// ── the application role ────────────────────────────────────────────────────

/// A BBA written on an application session queues its claim (the trigger
/// writes through its owner), and the same session can neither read nor write
/// the queue itself.
#[sqlx::test(migrations = "../../migrations")]
async fn an_application_bba_write_queues_its_claim_and_the_app_role_cannot_touch_the_queue(
    pool: PgPool,
) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "q386-app").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "q386 app claim").await;
    let f = frame(&pool).await;
    clear_queue(&pool).await;

    let mut app = app_conn(&pool, agent).await;
    bba(&mut app, claim, f, agent).await;
    assert_eq!(
        queued(&pool).await,
        vec![(claim, "mass_function".to_string())],
        "the application session's BBA queues exactly its claim"
    );

    let read = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM belief_recompute_queue")
        .fetch_one(&mut app)
        .await;
    assert_eq!(sqlstate(read, "app read of the queue"), "42501");
    let write = sqlx::query(
        "INSERT INTO belief_recompute_queue (claim_id, reason) VALUES ($1, 'operator')",
    )
    .bind(Uuid::new_v4())
    .execute(&mut app)
    .await;
    assert_eq!(sqlstate(write, "app insert into the queue"), "42501");

    // The application session deletes its own claim; the cascade into
    // `mass_functions` queues the deleted claim and the delete still commits
    // (no foreign key from the queue to `claims`).
    clear_queue(&pool).await;
    let n = sqlx::query("DELETE FROM claims WHERE id = $1")
        .bind(claim)
        .execute(&mut app)
        .await
        .expect("the writer deletes its own claim")
        .rows_affected();
    assert_eq!(n, 1);
    assert!(
        is_queued(&pool, claim).await,
        "the cascaded BBA delete queues the deleted claim"
    );
}

// ── the mass_functions trigger ──────────────────────────────────────────────

/// UPDATE queues the claim; an UPDATE that moves a BBA to another claim
/// queues BOTH claims; DELETE queues the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn bba_updates_and_deletes_queue_old_and_new_claims(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "q386-mf").await;
    let x = fixture::seed_public_claim(&pool, agent, "q386 x").await;
    let y = fixture::seed_public_claim(&pool, agent, "q386 y").await;
    let f = frame(&pool).await;
    let mut conn = pool.acquire().await.expect("conn");
    let b = bba(&mut conn, x, f, agent).await;

    clear_queue(&pool).await;
    sqlx::query("UPDATE mass_functions SET masses = '{\"0\": 0.3, \"0,1\": 0.7}' WHERE id = $1")
        .bind(b)
        .execute(&pool)
        .await
        .expect("update masses");
    assert_eq!(queued(&pool).await, vec![(x, "mass_function".to_string())]);

    clear_queue(&pool).await;
    sqlx::query("UPDATE mass_functions SET claim_id = $2 WHERE id = $1")
        .bind(b)
        .bind(y)
        .execute(&pool)
        .await
        .expect("move the BBA to another claim");
    let mut want = vec![x, y];
    want.sort();
    let got: Vec<Uuid> = queued(&pool).await.into_iter().map(|(id, _)| id).collect();
    assert_eq!(
        got, want,
        "a moved BBA queues the claim it left AND the claim it joined"
    );

    clear_queue(&pool).await;
    sqlx::query("DELETE FROM mass_functions WHERE id = $1")
        .bind(b)
        .execute(&pool)
        .await
        .expect("delete the BBA");
    assert_eq!(queued(&pool).await, vec![(y, "mass_function".to_string())]);
}

/// A second enqueue of a queued claim bumps `enqueued_at` (DO UPDATE, the
/// lock the drain's correctness rests on), never moves it back, and records
/// the latest reason.
#[sqlx::test(migrations = "../../migrations")]
async fn a_re_enqueue_bumps_enqueued_at_and_never_lowers_it(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "q386-bump").await;
    let x = fixture::seed_public_claim(&pool, agent, "q386 bump").await;
    let f = frame(&pool).await;
    clear_queue(&pool).await;

    let past = Utc::now() - Duration::hours(1);
    enqueue_at(&pool, x, past).await;
    let mut conn = pool.acquire().await.expect("conn");
    bba(&mut conn, x, f, agent).await;
    let (reason, at): (String, DateTime<Utc>) = sqlx::query_as(
        "SELECT reason, enqueued_at FROM belief_recompute_queue WHERE claim_id = $1",
    )
    .bind(x)
    .fetch_one(&pool)
    .await
    .expect("read the row");
    assert_eq!(reason, "mass_function");
    assert!(
        at > past,
        "the enqueue moved enqueued_at forward: {at} <= {past}"
    );

    // On the database clock, so the value read back compares exactly.
    let future: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE belief_recompute_queue SET enqueued_at = now() + interval '1 hour' \
          WHERE claim_id = $1 RETURNING enqueued_at",
    )
    .bind(x)
    .fetch_one(&pool)
    .await
    .expect("set a later enqueued_at");
    let (second, _) = fixture::seed_agent_with_group(&pool, "q386-bump-2").await;
    bba(&mut conn, x, f, second).await;
    let at: DateTime<Utc> =
        sqlx::query_scalar("SELECT enqueued_at FROM belief_recompute_queue WHERE claim_id = $1")
            .bind(x)
            .fetch_one(&pool)
            .await
            .expect("read the row");
    assert_eq!(at, future, "an enqueue never moves enqueued_at back");
}

// ── the edges trigger ───────────────────────────────────────────────────────

/// A belief-moving edge queues its claim target on INSERT, on a change the
/// fold can see and on DELETE; a structural edge and a change the fold cannot
/// see queue nothing; a re-pointed edge queues both targets.
#[sqlx::test(migrations = "../../migrations")]
async fn belief_moving_edges_queue_their_targets(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "q386-edge").await;
    let src = fixture::seed_public_claim(&pool, agent, "q386 edge source").await;
    let x = fixture::seed_public_claim(&pool, agent, "q386 edge x").await;
    let y = fixture::seed_public_claim(&pool, agent, "q386 edge y").await;
    clear_queue(&pool).await;

    // Structural: nothing queued.
    edge(&pool, src, x, "supersedes").await;
    assert_eq!(
        queued(&pool).await,
        vec![],
        "a structural edge queues nothing"
    );

    // Belief-moving, any case.
    let e = edge(&pool, src, x, "Supports").await;
    assert_eq!(queued(&pool).await, vec![(x, "edge".to_string())]);

    // A change the fold cannot see (properties) queues nothing.
    clear_queue(&pool).await;
    sqlx::query("UPDATE edges SET properties = properties || '{\"note\": 1}' WHERE id = $1")
        .bind(e)
        .execute(&pool)
        .await
        .expect("update properties");
    assert_eq!(
        queued(&pool).await,
        vec![],
        "a properties change queues nothing"
    );

    // valid_to set: queued.
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(e)
        .execute(&pool)
        .await
        .expect("set valid_to");
    assert_eq!(queued(&pool).await, vec![(x, "edge".to_string())]);

    // Re-pointed: the target it left and the target it reached.
    clear_queue(&pool).await;
    sqlx::query("UPDATE edges SET target_id = $2 WHERE id = $1")
        .bind(e)
        .bind(y)
        .execute(&pool)
        .await
        .expect("re-point the edge");
    let mut want = vec![x, y];
    want.sort();
    let got: Vec<Uuid> = queued(&pool).await.into_iter().map(|(id, _)| id).collect();
    assert_eq!(
        got, want,
        "a re-pointed edge queues the old and the new target"
    );

    // Deleted: queued.
    clear_queue(&pool).await;
    sqlx::query("DELETE FROM edges WHERE id = $1")
        .bind(e)
        .execute(&pool)
        .await
        .expect("delete the edge");
    assert_eq!(queued(&pool).await, vec![(y, "edge".to_string())]);
}

// ── the repository, on the maintenance role ─────────────────────────────────

/// `take_next` takes only rows queued at or before the run's start, oldest
/// first, skips a row another transaction holds and the run's own skip list;
/// `dequeue` deletes only a row still queued at or before the run's start.
/// Run as `epigraph_maintenance`, so the grants are what is proved.
#[sqlx::test(migrations = "../../migrations")]
async fn the_drain_repository_honours_the_run_start_locks_and_skips(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "q386-repo").await;
    let x = fixture::seed_public_claim(&pool, agent, "q386 repo x").await;
    let y = fixture::seed_public_claim(&pool, agent, "q386 repo y").await;
    clear_queue(&pool).await;
    let t0 = Utc::now() - Duration::minutes(10);
    enqueue_at(&pool, x, t0).await;
    enqueue_at(&pool, y, t0 + Duration::minutes(1)).await;

    let mut m = maintenance_conn(&pool).await;

    // A run that started before either was queued takes neither.
    let mut tx = m.begin().await.expect("begin");
    assert_eq!(
        queue::take_next(&mut tx, t0 - Duration::seconds(1), &[])
            .await
            .expect("take"),
        None,
        "a row queued after the run's start is not this run's"
    );
    // A run between them takes x only.
    assert_eq!(
        queue::take_next(&mut tx, t0 + Duration::seconds(30), &[])
            .await
            .expect("take"),
        Some(x)
    );
    // dequeue with a run start before x's enqueue leaves it.
    assert!(!queue::dequeue(&mut tx, x, t0 - Duration::seconds(1))
        .await
        .expect("dequeue"));
    tx.rollback().await.expect("rollback");

    // The skip list passes over x to y.
    let now = Utc::now();
    let mut tx = m.begin().await.expect("begin");
    assert_eq!(
        queue::take_next(&mut tx, now, &[x]).await.expect("take"),
        Some(y)
    );
    tx.rollback().await.expect("rollback");

    // Another transaction holding x's queue row: SKIP LOCKED passes to y.
    let mut holder = pool.begin().await.expect("holder");
    sqlx::query("SELECT 1 FROM belief_recompute_queue WHERE claim_id = $1 FOR UPDATE")
        .bind(x)
        .execute(&mut *holder)
        .await
        .expect("hold x's queue row");
    let mut tx = m.begin().await.expect("begin");
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(&mut *tx)
        .await
        .expect("bound the wait");
    assert_eq!(
        queue::take_next(&mut tx, now, &[]).await.expect("take"),
        Some(y),
        "a held row is skipped, not waited for"
    );
    tx.rollback().await.expect("rollback");
    holder.rollback().await.expect("release");

    // dequeue at the run start deletes the row.
    let mut tx = m.begin().await.expect("begin");
    assert!(queue::dequeue(&mut tx, x, now).await.expect("dequeue"));
    tx.commit().await.expect("commit");
    assert!(!is_queued(&pool, x).await);
    assert_eq!(
        queue::queued_at_or_before(&mut m, now)
            .await
            .expect("count"),
        1
    );
}

/// `lock_claim_nowait` answers `Busy` at once while another transaction holds
/// the key-share lock a BBA insert takes on the claim, `Missing` for a claim
/// that does not exist, and `Locked` otherwise.
#[sqlx::test(migrations = "../../migrations")]
async fn the_claim_lock_never_waits(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "q386-lock").await;
    let x = fixture::seed_public_claim(&pool, agent, "q386 lock x").await;
    let mut m = maintenance_conn(&pool).await;

    let mut holder = pool.begin().await.expect("holder");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR KEY SHARE")
        .bind(x)
        .execute(&mut *holder)
        .await
        .expect("hold a key-share lock on x");
    let mut tx = m.begin().await.expect("begin");
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *tx)
        .await
        .expect("bound the wait");
    let started = std::time::Instant::now();
    assert_eq!(
        queue::lock_claim_nowait(&mut tx, x).await.expect("lock"),
        ClaimLock::Busy
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "the lock waited instead of answering Busy"
    );
    tx.rollback().await.expect("rollback");
    holder.rollback().await.expect("release");

    let mut tx = m.begin().await.expect("begin");
    assert_eq!(
        queue::lock_claim_nowait(&mut tx, x).await.expect("lock"),
        ClaimLock::Locked
    );
    assert_eq!(
        queue::lock_claim_nowait(&mut tx, Uuid::new_v4())
            .await
            .expect("lock"),
        ClaimLock::Missing
    );
    tx.rollback().await.expect("rollback");
}
