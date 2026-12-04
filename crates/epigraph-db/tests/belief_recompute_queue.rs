//! Migration 386: the belief recompute queue, its enqueue triggers on
//! `mass_functions` and `edges`, its privileges, and the repository the
//! maintenance drain runs on (`epigraph_db::repos::belief_recompute_queue`).
//!
//! The drain itself (the binary's `--from-queue`, its recompute and the
//! open-writer races on both trigger arms) is tested end to end in
//! `crates/epigraph-cli/tests/belief_recompute_queue_drain.rs`. Here: the
//! append-only enqueue (migration 386, section 3), the REPEATABLE READ writer
//! it must never abort, and the delete-by-id that keeps a row committed after
//! the drain's take.
//!
//! The application-role arms run on a connection that is `SET SESSION
//! AUTHORIZATION epigraph_app` and stamped as a writer, as the request path
//! stamps one; the repository arms run on a NOSUPERUSER `epigraph_maintenance`
//! pool, as the drain timer's login does. Fixtures are seeded on the superuser
//! pool.

#[path = "viewer_fixture.rs"]
mod fixture;

use chrono::{DateTime, Duration, Utc};
use epigraph_db::repos::belief_recompute_queue::{self as queue, ClaimLock, Taken};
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

/// `(id, enqueued_at)` of every queue row of `claim`, oldest first.
async fn rows_of(pool: &PgPool, claim: Uuid) -> Vec<(i64, DateTime<Utc>)> {
    sqlx::query_as(
        "SELECT id, enqueued_at FROM belief_recompute_queue WHERE claim_id = $1 ORDER BY id",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("read the claim's queue rows")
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

/// Every enqueue is a row of its own (migration 386, section 3): a second
/// write of a queued claim adds a row and leaves the first exactly as it was
/// (no upsert, so no lock on it). The maintenance login can hand-enqueue (the
/// identity column needs no sequence grant).
#[sqlx::test(migrations = "../../migrations")]
async fn every_enqueue_is_a_row_of_its_own(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "q386-rows").await;
    let (second, _) = fixture::seed_agent_with_group(&pool, "q386-rows-2").await;
    let x = fixture::seed_public_claim(&pool, agent, "q386 rows").await;
    let f = frame(&pool).await;
    clear_queue(&pool).await;

    let past = Utc::now() - Duration::hours(1);
    enqueue_at(&pool, x, past).await;
    let before = rows_of(&pool, x).await;
    assert_eq!(before.len(), 1);
    let mut conn = pool.acquire().await.expect("conn");
    bba(&mut conn, x, f, agent).await;
    bba(&mut conn, x, f, second).await;
    let after = rows_of(&pool, x).await;
    assert_eq!(after.len(), 3, "each BBA write added a row: {after:?}");
    assert_eq!(
        after[0], before[0],
        "an enqueue touched the row already queued"
    );

    let mut m = maintenance_conn(&pool).await;
    sqlx::query("INSERT INTO belief_recompute_queue (claim_id, reason) VALUES ($1, 'operator')")
        .bind(x)
        .execute(&mut *m)
        .await
        .expect("the maintenance login enqueues by hand");
    assert_eq!(rows_of(&pool, x).await.len(), 4);
}

/// A REPEATABLE READ transaction with its snapshot taken.
async fn repeatable_read(pool: &PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut rr = pool.begin().await.expect("rr");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *rr)
        .await
        .expect("repeatable read");
    sqlx::query("SELECT 1")
        .execute(&mut *rr)
        .await
        .expect("take the snapshot");
    rr
}

async fn queue_rows(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM belief_recompute_queue WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("count the claim's queue rows")
}

/// A REPEATABLE READ writer of BBAs and edges is not aborted when another
/// transaction queued the same claim after its snapshot. With an upsert on one
/// row per claim it fails 40001 ("could not serialize access due to
/// concurrent update"); `k10_retro --apply` deletes BBAs that way beside live
/// request-path writers. The queue SQL here is schema-neutral, so the test
/// also runs against the upsert shape (where it fails).
#[sqlx::test(migrations = "../../migrations")]
async fn a_repeatable_read_writer_survives_a_concurrent_enqueue_of_its_claim(pool: PgPool) {
    let (a1, _) = fixture::seed_agent_with_group(&pool, "q386-rr-1").await;
    let (a2, _) = fixture::seed_agent_with_group(&pool, "q386-rr-2").await;
    let (a3, _) = fixture::seed_agent_with_group(&pool, "q386-rr-3").await;
    let src = fixture::seed_public_claim(&pool, a1, "q386 rr source").await;
    let x = fixture::seed_public_claim(&pool, a1, "q386 rr x").await;
    let f = frame(&pool).await;
    let e = edge(&pool, src, x, "supports").await;
    clear_queue(&pool).await;

    let mut rr = repeatable_read(&pool).await;
    let mut other = pool.acquire().await.expect("other");
    bba(&mut other, x, f, a2).await;
    let insert = sqlx::query(
        "INSERT INTO mass_functions \
           (claim_id, frame_id, source_agent_id, masses, conflict_k, combination_method, \
            source_strength, evidence_type, locality_tag) \
         VALUES ($1, $2, $3, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, 0.0, 'auto_wire', 0.9, \
                 'empirical', 'unknown')",
    )
    .bind(x)
    .bind(f)
    .bind(a3)
    .execute(&mut *rr)
    .await;
    assert!(
        insert.is_ok(),
        "the RR writer's BBA insert was refused: {insert:?}"
    );
    let update = sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(e)
        .execute(&mut *rr)
        .await;
    assert!(
        update.is_ok(),
        "the RR writer's edge update was refused: {update:?}"
    );
    rr.commit().await.expect("the RR writer commits");
    assert_eq!(
        queue_rows(&pool, x).await,
        3,
        "x is queued by the other writer and by both RR statements"
    );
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
/// first, skips a row another transaction holds and the run's own skip list,
/// and takes every row of the claim it picks; `dequeue` deletes exactly those.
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
    // A second row of x, queued after y: taken with x's first.
    enqueue_at(&pool, x, t0 + Duration::minutes(2)).await;
    let x_rows: Vec<i64> = rows_of(&pool, x).await.iter().map(|r| r.0).collect();
    assert_eq!(x_rows.len(), 2);

    let mut m = maintenance_conn(&pool).await;

    // A run that started before any was queued takes nothing.
    let mut tx = m.begin().await.expect("begin");
    assert_eq!(
        queue::take_next(&mut tx, t0 - Duration::seconds(1), &[])
            .await
            .expect("take"),
        None,
        "a row queued after the run's start is not this run's"
    );
    // A run between x's first row and y takes x, with BOTH of its rows.
    assert_eq!(
        queue::take_next(&mut tx, t0 + Duration::seconds(30), &[])
            .await
            .expect("take"),
        Some(Taken {
            claim_id: x,
            row_ids: x_rows.clone()
        })
    );
    tx.rollback().await.expect("rollback");

    // The skip list passes over x to y.
    let now = Utc::now();
    let mut tx = m.begin().await.expect("begin");
    assert_eq!(
        queue::take_next(&mut tx, now, &[x])
            .await
            .expect("take")
            .map(|t| t.claim_id),
        Some(y)
    );
    tx.rollback().await.expect("rollback");

    // Another transaction holding x's first row: SKIP LOCKED passes to y.
    let mut holder = pool.begin().await.expect("holder");
    sqlx::query("SELECT 1 FROM belief_recompute_queue WHERE id = $1 FOR UPDATE")
        .bind(x_rows[0])
        .execute(&mut *holder)
        .await
        .expect("hold x's first queue row");
    let mut tx = m.begin().await.expect("begin");
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(&mut *tx)
        .await
        .expect("bound the wait");
    assert_eq!(
        queue::take_next(&mut tx, now, &[])
            .await
            .expect("take")
            .map(|t| t.claim_id),
        Some(y),
        "a held row is skipped, not waited for"
    );
    tx.rollback().await.expect("rollback");
    holder.rollback().await.expect("release");

    // dequeue deletes exactly the rows taken.
    let mut tx = m.begin().await.expect("begin");
    let taken = queue::take_next(&mut tx, now, &[])
        .await
        .expect("take")
        .expect("x is queued");
    assert_eq!(taken.claim_id, x);
    assert_eq!(queue::dequeue(&mut tx, &taken).await.expect("dequeue"), 2);
    tx.commit().await.expect("commit");
    assert!(!is_queued(&pool, x).await);
    assert!(is_queued(&pool, y).await);
    assert_eq!(
        queue::queued_at_or_before(&mut m, now)
            .await
            .expect("count"),
        1
    );
}

/// THE DELETE-BY-ID INVARIANT (migration 386, section 3). A writer that
/// commits a BBA of a claim AFTER the drain took the claim's rows, with an
/// `enqueued_at` before the run's start, keeps its row: the drain's refold may
/// have read the claim before that commit. Deleting by claim (`WHERE claim_id
/// = x AND enqueued_at <= run start`) would drop it and the write would never
/// be folded.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_committed_after_the_take_survives_the_dequeue(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "q386-byid").await;
    let x = fixture::seed_public_claim(&pool, agent, "q386 by id x").await;
    let f = frame(&pool).await;
    clear_queue(&pool).await;
    enqueue_at(&pool, x, Utc::now() - Duration::minutes(5)).await;
    let run_start = Utc::now() + Duration::hours(1);

    let mut m = maintenance_conn(&pool).await;
    let mut drain = m.begin().await.expect("drain");
    let taken = queue::take_next(&mut drain, run_start, &[])
        .await
        .expect("take")
        .expect("x is queued");
    assert_eq!(taken.row_ids.len(), 1);

    // The writer commits while the drain is between its take and its delete.
    let mut writer = pool.acquire().await.expect("writer");
    bba(&mut writer, x, f, agent).await;
    let rows = rows_of(&pool, x).await;
    assert_eq!(rows.len(), 2, "the writer queued x: {rows:?}");
    let writers_row = rows[1];
    assert!(
        writers_row.1 <= run_start,
        "the writer's row is one this run could take"
    );

    assert_eq!(
        queue::dequeue(&mut drain, &taken).await.expect("dequeue"),
        1
    );
    drain.commit().await.expect("the drain commits");
    assert_eq!(
        rows_of(&pool, x).await,
        vec![writers_row],
        "the dequeue deleted a row it never took"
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
