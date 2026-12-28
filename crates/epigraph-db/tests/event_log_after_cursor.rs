//! Migration 499 (`events.written_xact`, backlog 5dbfa597): what it does to the
//! rows and the table that were there, and what
//! `EventRepository::list_after` reads from it. Exactly-once delivery beside
//! concurrent writers is pinned through the MCP tool, in
//! `epigraph-mcp/tests/list_events_cursor.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{EventAfter, EventPage, EventQuery, EventRepository, Viewer};
use sqlx::{Executor, PgPool};
use uuid::Uuid;

const UP: &str = include_str!("../../../migrations/499_events_written_xact.sql");
const UNDO: &str = include_str!("../../../docs/runbooks/499-undo.sql");
/// `list_after` reads its bounds from 538's definer, which reads the column:
/// 538 goes before 499's undo and comes back after 499.
const UP_538: &str = include_str!("../../../migrations/538_event_log_row_security.sql");
const UNDO_538: &str = include_str!("../../../docs/runbooks/538-undo.sql");

async fn apply_448(pool: &PgPool) {
    for (name, file) in [("499", UP), ("538", UP_538)] {
        let mut tx = pool.begin().await.expect("begin");
        sqlx::raw_sql(file).execute(&mut *tx).await.expect(name);
        tx.commit().await.expect("commit");
    }
}

async fn event(pool: &PgPool, actor: Uuid, n: i32) -> Uuid {
    EventRepository::insert(pool, "evlog.t", Some(actor), &serde_json::json!({ "n": n }))
        .await
        .expect("insert")
}

async fn page(pool: &PgPool, viewer: &Viewer, limit: i64, after: EventAfter) -> EventPage {
    let mut conn = pool.acquire().await.expect("acquire");
    EventRepository::list_after(
        &mut conn,
        viewer,
        &EventQuery {
            event_type: Some("evlog.t"),
            limit,
            ..EventQuery::default()
        },
        after,
    )
    .await
    .expect("list_after")
}

/// Every event from `start`, in pages of 2, once at least `n` are below the
/// cluster-wide horizon (a test beside this one can hold it back).
async fn log(pool: &PgPool, viewer: &Viewer, n: usize) -> Vec<Uuid> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let mut served = Vec::new();
        let mut after = EventAfter::Start;
        loop {
            let p = page(pool, viewer, 2, after).await;
            served.extend(p.events.iter().map(|e| e.id));
            after = EventAfter::Cursor(p.next_cursor);
            if p.caught_up {
                break;
            }
        }
        if served.len() >= n {
            return served;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{served:?}, wanted {n}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

async fn relfilenode(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT pg_relation_filenode('public.events')::bigint")
        .fetch_one(pool)
        .await
        .expect("relfilenode")
}

/// Rows written before 499 page in insertion order, ahead of later ones; the
/// table is not rewritten; the undo removes both objects, twice, and 499
/// applies again.
///
/// The table before 499 is made by the undo on a fully migrated database, not
/// by stopping the migrations at 447: `list_after` may read what a later
/// migration adds.
#[sqlx::test(migrations = "../../migrations")]
async fn the_rows_before_448_page_first_and_in_insertion_order(pool: PgPool) {
    pool.execute(UNDO_538).await.expect("538-undo");
    pool.execute(UNDO).await.expect("499-undo");
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "evlog-upgrade").await;
    // Ids fall as `graph_version` rises, so id order cannot pass for it.
    let mut expected = Vec::new();
    for n in 0..5u128 {
        let id = Uuid::from_u128(1000 - n);
        sqlx::query(
            "INSERT INTO events (id, event_type, actor_id, payload, graph_version) \
             VALUES ($1, 'evlog.t', $2, '{}', nextval('events_graph_version_seq'))",
        )
        .bind(id)
        .bind(agent)
        .execute(&pool)
        .await
        .expect("seed");
        expected.push(id);
    }
    let before = relfilenode(&pool).await;

    apply_448(&pool).await;
    assert_eq!(relfilenode(&pool).await, before, "499 rewrote the table");
    for n in 5..7 {
        expected.push(event(&pool, agent, n).await);
    }
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    assert_eq!(log(&pool, &viewer, 7).await, expected);

    pool.execute(UNDO_538).await.expect("538-undo");
    for _ in 0..2 {
        pool.execute(UNDO).await.expect("499-undo");
    }
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM pg_attribute \
                  WHERE attrelid = 'public.events'::regclass \
                    AND attname = 'written_xact' AND NOT attisdropped) \
              + (SELECT count(*) FROM pg_class WHERE relname = 'idx_events_written_xact')",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(left, 0, "the undo left the column or its index");

    // The logical-restore repair of 499-undo's header. One block, same order.
    apply_448(&pool).await;
    assert_eq!(log(&pool, &viewer, 7).await, expected);
}

/// An event published inside a savepoint carries the TOP-LEVEL transaction,
/// the one the horizon is compared with, and the application role may write
/// and read it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_event_carries_its_top_level_transaction(pool: PgPool) {
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "evlog-savepoint").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    let mut tx = pool.begin().await.expect("begin");
    tx.execute("SET LOCAL ROLE epigraph_app")
        .await
        .expect("role");
    let id = EventRepository::publish_or_log_conn(
        &mut tx,
        "evlog.t",
        Some(agent),
        &serde_json::json!({}),
    )
    .await
    .expect("published");
    let top_level: bool =
        sqlx::query_scalar("SELECT written_xact = pg_current_xact_id() FROM events WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .expect("read back");
    assert!(top_level);
    // Its own transaction is still open, so even it is not served the event.
    let own = EventRepository::list_after(
        &mut tx,
        &viewer,
        &EventQuery {
            limit: 10,
            ..EventQuery::default()
        },
        EventAfter::Start,
    )
    .await
    .expect("list_after as the application role");
    assert!(own.events.iter().all(|e| e.id != id));
    tx.commit().await.expect("commit");
    assert_eq!(log(&pool, &viewer, 1).await, vec![id]);
}

/// Retention can delete the newest events; the cursor of a consumer that was
/// past them must not move back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cursor_does_not_move_back_when_the_newest_events_are_deleted(pool: PgPool) {
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "evlog-prune").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    event(&pool, agent, 0).await;
    let newest = event(&pool, agent, 1).await;
    assert_eq!(log(&pool, &viewer, 2).await.len(), 2);
    let cursor = page(&pool, &viewer, 10, EventAfter::Start)
        .await
        .next_cursor;

    sqlx::query("DELETE FROM events WHERE id = $1")
        .bind(newest)
        .execute(&pool)
        .await
        .expect("delete");
    let after = page(&pool, &viewer, 10, EventAfter::Cursor(cursor)).await;
    assert!(after.events.is_empty());
    assert_eq!(after.next_cursor, cursor);
}

/// A page examines a bounded number of events and says so, and following its
/// cursor still serves each event once: across the budget's edge, through two
/// events that share a `graph_version` there, and through a page that matches
/// nothing. All in ONE transaction, the shape of every row older than 499.
#[sqlx::test(migrations = "../../migrations")]
async fn a_page_stops_at_the_scan_budget_and_its_cursor_skips_nothing(pool: PgPool) {
    const B: i64 = EventRepository::LOG_SCAN_BUDGET;
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "evlog-budget").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(
        before, 0,
        "CALIBRATION: positions below assume an empty log"
    );
    // Position `g` has id `g`. Position B + 1 repeats B's `graph_version`, so
    // the first page's range must end after both.
    sqlx::query(
        "INSERT INTO events (id, event_type, actor_id, payload, graph_version) \
         SELECT lpad(to_hex(g), 32, '0')::uuid, \
                CASE WHEN g = ANY($2::bigint[]) THEN 'evlog.t' ELSE 'evlog.other' END, \
                $1, '{}', CASE WHEN g = $3 + 1 THEN $3 ELSE g END \
         FROM generate_series(1::bigint, 3 * $3 + 5) g",
    )
    .bind(agent)
    .bind(vec![B, B + 1, B + 2, 3 * B + 5])
    .bind(B)
    .execute(&pool)
    .await
    .expect("seed");

    // The whole log is released at once; wait for it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let start = page(&pool, &viewer, 10, EventAfter::Now).await.next_cursor;
    let mut released = start;
    while released == epigraph_db::EventLogCursor::START {
        assert!(std::time::Instant::now() < deadline, "never released");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        released = page(&pool, &viewer, 10, EventAfter::Now).await.next_cursor;
    }

    let mut pages = Vec::new();
    let mut after = EventAfter::Start;
    let mut last = epigraph_db::EventLogCursor::START;
    loop {
        let p = page(&pool, &viewer, 10, after).await;
        assert!(p.next_cursor > last, "the cursor must advance");
        last = p.next_cursor;
        after = EventAfter::Cursor(last);
        let served: Vec<u128> = p.events.iter().map(|e| e.id.as_u128()).collect();
        pages.push((served, p.caught_up));
        assert!(pages.len() < 10, "{pages:?}");
        if p.caught_up {
            break;
        }
    }
    let at = |n: i64| u128::try_from(n).expect("positive");
    assert_eq!(
        pages,
        vec![
            (vec![at(B), at(B + 1)], false),
            (vec![at(B + 2)], false),
            (vec![], false),
            (vec![at(3 * B + 5)], true),
        ]
    );
    assert_eq!(last, released, "caught up is where `now` points");

    // A page that is full has not caught up, whatever is left.
    let full = page(&pool, &viewer, 2, EventAfter::Start).await;
    assert_eq!((full.events.len(), full.caught_up), (2, false));
}

/// A page that ends at the scan budget stays below a transaction that is still
/// open, however many later events have committed: the event it writes is served
/// when it commits, not passed over.
#[sqlx::test(migrations = "../../migrations")]
async fn the_scan_budget_does_not_pass_an_open_transaction(pool: PgPool) {
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "evlog-open").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    let mut open = pool.begin().await.expect("begin");
    let late = EventRepository::insert_on(
        &mut *open,
        "evlog.t",
        Some(agent),
        &serde_json::json!({ "late": true }),
    )
    .await
    .expect("insert");
    let mine: i64 = sqlx::query_scalar("SELECT pg_current_xact_id()::text::bigint")
        .fetch_one(&mut *open)
        .await
        .expect("xid");
    // Committed at once, in a later transaction, and more than one budget.
    sqlx::query(
        "INSERT INTO events (event_type, actor_id, payload, graph_version) \
         SELECT 'evlog.other', $1, '{}', nextval('events_graph_version_seq') \
           FROM generate_series(1, $2)",
    )
    .bind(agent)
    .bind(EventRepository::LOG_SCAN_BUDGET + 10)
    .execute(&pool)
    .await
    .expect("seed");

    let first = page(&pool, &viewer, 10, EventAfter::Start).await;
    let at_open: EventAfter = format!("e1.{mine}.0.{}", Uuid::nil().simple())
        .parse()
        .expect("token");
    let EventAfter::Cursor(at_open) = at_open else {
        panic!("a cursor token")
    };
    assert!(first.events.is_empty(), "{first:?}");
    assert!(
        first.next_cursor < at_open,
        "the cursor passed the open transaction {mine}: {first:?}"
    );

    open.commit().await.expect("commit");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut after = EventAfter::Cursor(first.next_cursor);
    loop {
        let p = page(&pool, &viewer, 10, after).await;
        if !p.events.is_empty() {
            assert_eq!(p.events.iter().map(|e| e.id).collect::<Vec<_>>(), [late]);
            break;
        }
        assert!(std::time::Instant::now() < deadline, "never served: {p:?}");
        after = EventAfter::Cursor(p.next_cursor);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// The refusal starts exactly AT the horizon: an event of the transaction
/// there may still commit, so a cursor in it could be overtaken.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cursor_at_the_horizon_is_refused_and_one_below_it_is_served(pool: PgPool) {
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "evlog-horizon").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    // While this transaction is open the horizon cannot pass it, and it gets
    // there once every older one in the cluster has ended.
    let mut open = pool.begin().await.expect("begin");
    let mine: i64 = sqlx::query_scalar("SELECT pg_current_xact_id()::text::bigint")
        .fetch_one(&mut *open)
        .await
        .expect("xid");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let horizon: i64 =
            sqlx::query_scalar("SELECT pg_snapshot_xmin(pg_current_snapshot())::text::bigint")
                .fetch_one(&pool)
                .await
                .expect("horizon");
        if horizon == mine {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{horizon} < {mine}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let ask = |xact: i64| {
        let (pool, viewer) = (&pool, &viewer);
        async move {
            let after: EventAfter = format!("e1.{xact}.1.{}", Uuid::nil().simple())
                .parse()
                .expect("token");
            let mut conn = pool.acquire().await.expect("acquire");
            let query = EventQuery {
                limit: 10,
                ..EventQuery::default()
            };
            EventRepository::list_after(&mut conn, viewer, &query, after).await
        }
    };
    let refused = ask(mine).await.expect_err("at the horizon");
    assert!(
        refused.to_string().contains("did not issue it"),
        "{refused}"
    );
    ask(mine - 1).await.expect("below the horizon");
}

/// The page's predicate and order are served by the index, as one range.
#[sqlx::test(migrations = "../../migrations")]
async fn the_index_serves_the_cursor_range_in_order(pool: PgPool) {
    let mut tx = pool.begin().await.expect("begin");
    // A near-empty table would always be read whole.
    tx.execute("SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = off")
        .await
        .expect("set");
    let plan: Vec<String> = sqlx::query_scalar(
        "EXPLAIN SELECT id FROM events e \
          WHERE (e.written_xact, e.graph_version, e.id) \
                > ('5'::text::xid8, 1::bigint, '00000000-0000-0000-0000-000000000000'::uuid) \
            AND (e.written_xact, e.graph_version, e.id) \
                <= ('9'::text::xid8, 7::bigint, 'ffffffff-ffff-ffff-ffff-ffffffffffff'::uuid) \
          ORDER BY e.written_xact ASC, e.graph_version ASC, e.id ASC LIMIT 5",
    )
    .fetch_all(&mut *tx)
    .await
    .expect("explain");
    let plan = plan.join("\n");
    assert!(
        plan.contains("idx_events_written_xact")
            && plan.contains("Index Cond: ((ROW(")
            && !plan.contains("Sort"),
        "{plan}"
    );
}
