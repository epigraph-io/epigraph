//! Migration 538: row security for `events` and `learning_events`, and the
//! column grants on `workflow_executions`, measured as the application role and
//! as the maintenance role (never as the harness superuser, whom row security
//! does not bind).
//!
//! * The policy and `EventRepository::list` answer the same rows for the same
//!   reader, over one matrix of payload shapes. A plain `SELECT` with no
//!   predicate is the reader here, so nothing but the policy narrows it.
//! * The two answers that are about the WHOLE log (the latest version, the
//!   `after` feed's bounds) do not depend on who asks.
//! * The writers and the other readers of both tables still work.
//! * `docs/runbooks/538-undo.sql` returns the catalog exactly to what it was.
//!
//! The elevated session is measured in `elevated_viewer.rs`, which has its
//! ceremony.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::EventRepository;
use epigraph_db::visibility::Viewer;
use epigraph_db::{EventAfter, EventQuery, LearningEventRepository, ScopedPool, SessionGucMode};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

fn sqlstate<T: std::fmt::Debug>(r: Result<T, sqlx::Error>) -> String {
    let e = r.expect_err("expected a database error");
    e.as_database_error()
        .and_then(|d| d.code().map(|c| c.to_string()))
        .unwrap_or_else(|| panic!("no SQLSTATE: {e}"))
}

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

/// Every id a session of `viewer` reads from `table` with no predicate at all.
async fn raw_ids(app: &ScopedPool, viewer: &Viewer, table: &str) -> BTreeSet<Uuid> {
    let mut read = app.read_as(viewer).await.expect("stamped read");
    let ids: Vec<Uuid> = sqlx::query_scalar(&format!("SELECT id FROM {table}"))
        .fetch_all(&mut *read)
        .await
        .expect("the application role holds SELECT");
    read.commit().await.expect("close the read");
    ids.into_iter().collect()
}

async fn event(
    pool: &PgPool,
    event_type: &str,
    actor: Option<Uuid>,
    payload: serde_json::Value,
) -> Uuid {
    EventRepository::insert(pool, event_type, actor, &payload)
        .await
        .expect("seed event")
}

async fn private_edge(pool: &PgPool, a: Uuid, b: Uuid, owner: Uuid, co: Option<Uuid>) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, co_owner_group_id) \
         VALUES ($1, 'agent', $2, 'agent', 'relates_to', 'group', $3, $4) RETURNING id",
    )
    .bind(a)
    .bind(b)
    .bind(owner)
    .bind(co)
    .fetch_one(pool)
    .await
    .expect("seed a private agent -> agent edge")
}

/// Two members of different groups, one member of both, and one row of `events`
/// for every payload shape the rules tell apart.
struct Matrix {
    owner: Viewer,
    other: Viewer,
    both: Viewer,
    rows: BTreeMap<&'static str, Uuid>,
}

async fn matrix(pool: &PgPool) -> Matrix {
    let (owner, g) = fixture::seed_agent_with_group(pool, "ev-owner").await;
    let (other, h) = fixture::seed_agent_with_group(pool, "ev-other").await;
    let (both, _) = fixture::seed_agent_with_group(pool, "ev-both").await;
    fixture::seed_membership(pool, both, g, "reader").await;
    fixture::seed_membership(pool, both, h, "reader").await;
    let public = fixture::seed_public_claim(pool, owner, "a public claim").await;
    let private = fixture::seed_group_claim(pool, owner, g, "a private claim").await;
    let theirs = fixture::seed_group_claim(pool, other, h, "another private claim").await;
    let edge = private_edge(pool, owner, other, g, None).await;
    let shared = private_edge(pool, owner, other, g, Some(h)).await;
    let gone = Uuid::new_v4();
    let upper = private.to_string().to_uppercase();

    let mut rows = BTreeMap::new();
    for (name, kind, actor, payload) in [
        ("no uuid", "note.kept", None, serde_json::json!({"n": 1})),
        ("null payload", "note.kept", None, serde_json::Value::Null),
        (
            "an agent",
            "agent.registered",
            Some(owner),
            serde_json::json!({"agent_id": owner, "display_name": "x"}),
        ),
        (
            "public claim",
            "claim.created",
            Some(owner),
            serde_json::json!({"claim_id": public}),
        ),
        (
            "private claim",
            "claim.created",
            Some(owner),
            serde_json::json!({"claim_id": private}),
        ),
        (
            "private claim, no actor",
            "claim.created",
            None,
            serde_json::json!({"claim_id": private}),
        ),
        (
            "private claim, upper case",
            "note.kept",
            None,
            serde_json::json!({"claim_id": upper}),
        ),
        (
            "private claim in an array",
            "note.kept",
            None,
            serde_json::json!({"x": [{"y": [public, private]}]}),
        ),
        (
            "private claim as a key",
            "note.kept",
            None,
            serde_json::json!({ (private.to_string()): 1 }),
        ),
        (
            "private claim in text",
            "note.kept",
            None,
            serde_json::json!({"goal": format!("settle {private} now")}),
        ),
        (
            "claims of both",
            "conflict.resolved",
            None,
            serde_json::json!({"claim_a_id": private, "claim_b_id": theirs}),
        ),
        (
            "a claim of no row",
            "claim.created",
            None,
            serde_json::json!({"claim_id": gone}),
        ),
        (
            "private edge",
            "edge.added",
            Some(owner),
            serde_json::json!({"edge_id": edge}),
        ),
        (
            "co-owned edge",
            "edge.added",
            Some(owner),
            serde_json::json!({"edge_id": shared}),
        ),
        (
            "private edge, other type",
            "note.kept",
            None,
            serde_json::json!({"about": edge}),
        ),
        (
            "edge gone",
            "edge.deleted",
            Some(owner),
            serde_json::json!({"edge_id": gone}),
        ),
        (
            "edge gone, spelled apart",
            " Edge.Deleted",
            None,
            serde_json::json!({"edge_id": gone}),
        ),
        (
            "edge id absent",
            "edge.added",
            None,
            serde_json::json!({"source": public}),
        ),
        (
            "edge id malformed",
            "edge.added",
            None,
            serde_json::json!({"edge_id": format!("{edge}x")}),
        ),
        (
            "edge id not text",
            "edge.added",
            None,
            serde_json::json!({"edge_id": [edge]}),
        ),
        (
            "edge id gone, other type",
            "note.kept",
            None,
            serde_json::json!({"edge_id": gone}),
        ),
        (
            "own call",
            "tool.invoked",
            Some(owner),
            serde_json::json!({"tool": "recall"}),
        ),
        (
            "own call on a private claim",
            "tool.invoked",
            Some(other),
            serde_json::json!({"claim_id": private}),
        ),
        (
            "call of nobody",
            "tool.invoked",
            None,
            serde_json::json!({"tool": "recall"}),
        ),
    ] {
        rows.insert(name, event(pool, kind, actor, payload).await);
    }
    let viewer = |id| async move { Viewer::resolve(pool, id).await.expect("viewer") };
    Matrix {
        owner: viewer(owner).await,
        other: viewer(other).await,
        both: viewer(both).await,
        rows,
    }
}

fn named(m: &Matrix, ids: &BTreeSet<Uuid>) -> BTreeSet<&'static str> {
    m.rows
        .iter()
        .filter(|(_, id)| ids.contains(id))
        .map(|(n, _)| *n)
        .collect()
}

/// The policy admits exactly the rows `EventRepository::list` returns, for each
/// kind of reader. The repository runs on the superuser pool, where no policy
/// binds, so each side is measured alone.
#[sqlx::test(migrations = "../../migrations")]
async fn a_session_reads_the_rows_the_event_list_returns(pool: PgPool) {
    let m = matrix(&pool).await;
    let app = app_scoped(&pool).await;
    let nobody = fixture::public_viewer(&pool).await;
    for (who, viewer) in [
        ("owner", &m.owner),
        ("other", &m.other),
        ("both", &m.both),
        ("no groups", &nobody),
    ] {
        let listed: BTreeSet<Uuid> = EventRepository::list(&pool, viewer, None, None, None, 1000)
            .await
            .expect("list")
            .into_iter()
            .map(|r| r.id)
            .collect();
        let raw = raw_ids(&app, viewer, "events").await;
        assert_eq!(named(&m, &raw), named(&m, &listed), "{who}");
        assert_eq!(raw, listed, "{who}: rows outside the matrix");
    }

    // Not two empty answers, and not the repository's own mistake.
    let own = named(&m, &raw_ids(&app, &m.owner, "events").await);
    let not_owner: BTreeSet<&str> = m
        .rows
        .keys()
        .copied()
        .filter(|n| !own.contains(n))
        .collect();
    assert_eq!(
        not_owner,
        BTreeSet::from([
            "call of nobody",
            "claims of both",
            "co-owned edge",
            "edge gone",
            "edge gone, spelled apart",
            "edge id absent",
            "edge id malformed",
            "edge id not text",
            "own call on a private claim",
        ])
    );
    let reads_both = named(&m, &raw_ids(&app, &m.both, "events").await);
    assert!(reads_both.contains("claims of both") && reads_both.contains("co-owned edge"));
}

/// A connection nobody stamped reads the rows that name nothing private, and the
/// maintenance role reads every row.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unstamped_session_reads_only_rows_about_nothing_private(pool: PgPool) {
    let m = matrix(&pool).await;
    let ids = |rows: Vec<Uuid>| rows.into_iter().collect::<BTreeSet<Uuid>>();
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let seen: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM events")
        .fetch_all(&app)
        .await
        .expect("unstamped read");
    assert_eq!(
        named(&m, &ids(seen)),
        BTreeSet::from([
            "a claim of no row",
            "an agent",
            "edge id gone, other type",
            "no uuid",
            "null payload",
            "public claim",
        ])
    );
    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let seen: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM events")
        .fetch_all(&maintenance)
        .await
        .expect("maintenance read");
    assert_eq!(ids(seen).len(), named_all(&pool).await);
}

async fn named_all(pool: &PgPool) -> usize {
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(pool)
        .await
        .expect("count");
    usize::try_from(n).expect("count")
}

/// The type the policy keeps to its actor is the repository's whole list.
#[sqlx::test(migrations = "../../migrations")]
async fn the_policy_names_every_actor_private_type(pool: PgPool) {
    let qual: String = sqlx::query_scalar(
        "SELECT pg_get_expr(polqual, polrelid) FROM pg_policy WHERE polname = 'events_session_kind'",
    )
    .fetch_one(&pool)
    .await
    .expect("events_session_kind");
    assert_eq!(EventRepository::ACTOR_PRIVATE_EVENT_TYPES, ["tool.invoked"]);
    assert_eq!(qual.matches("tool.invoked").count(), 1, "{qual}");
}

/// Every session still files an event; none of the application's changes or
/// removes one.
#[sqlx::test(migrations = "../../migrations")]
async fn every_session_still_files_an_event(pool: PgPool) {
    let (owner, g) = fixture::seed_agent_with_group(&pool, "ev-writer").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "ev-writer-2").await;
    let private = fixture::seed_group_claim(&pool, owner, g, "a private claim").await;
    let payload = serde_json::json!({ "claim_id": private });

    // On an unstamped connection, and stamped as an agent that cannot read the
    // row it files (the best-effort publishers run after other work).
    let plain = fixture::downgraded_pool(&pool, "epigraph_app").await;
    EventRepository::insert(&plain, "claim.created", Some(owner), &payload)
        .await
        .expect("unstamped insert");
    let app = app_scoped(&pool).await;
    let stranger = Viewer::resolve(&pool, stranger).await.expect("viewer");
    let mut tx = app.begin_as(&stranger).await.expect("begin_as");
    let filed =
        EventRepository::publish_or_log_conn(&mut tx, "claim.created", None, &payload).await;
    assert!(filed.is_some(), "a stamped publish is not refused");
    tx.commit().await.expect("commit");
    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    EventRepository::insert(&maintenance, "claim.created", None, &payload)
        .await
        .expect("maintenance insert");
    assert_eq!(
        EventRepository::list(&pool, &stranger, Some("claim.created"), None, None, 10)
            .await
            .expect("list")
            .len(),
        0
    );
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE event_type = 'claim.created'")
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(n, 3);
}

/// The latest version is the log's, whoever asks, and the snapshot route's
/// "no such version" depends on it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_latest_version_is_the_logs(pool: PgPool) {
    let plain = fixture::downgraded_pool(&pool, "epigraph_app").await;
    assert_eq!(
        EventRepository::get_latest_version(&plain)
            .await
            .expect("empty log"),
        0
    );
    let (owner, g) = fixture::seed_agent_with_group(&pool, "ev-version").await;
    let private = fixture::seed_group_claim(&pool, owner, g, "a private claim").await;
    event(&pool, "note.kept", None, serde_json::json!({})).await;
    event(
        &pool,
        "claim.created",
        None,
        serde_json::json!({ "claim_id": private }),
    )
    .await;
    let newest: i64 = sqlx::query_scalar("SELECT max(graph_version) FROM events")
        .fetch_one(&pool)
        .await
        .expect("max");
    let readable: i64 = sqlx::query_scalar("SELECT max(graph_version) FROM events")
        .fetch_one(&plain)
        .await
        .expect("max over readable rows");
    assert!(readable < newest, "CALIBRATION: the newest event is hidden");
    assert_eq!(
        EventRepository::get_latest_version(&plain)
            .await
            .expect("version"),
        newest
    );
}

/// A run of hidden events longer than the scan budget does not stop the `after`
/// feed, and each page examines no more than the budget.
#[sqlx::test(migrations = "../../migrations")]
async fn the_after_feed_crosses_hidden_events_a_budget_at_a_time(pool: PgPool) {
    let (owner, g) = fixture::seed_agent_with_group(&pool, "ev-feed").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "ev-feed-2").await;
    let private = fixture::seed_group_claim(&pool, owner, g, "a private claim").await;
    let clear: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(clear, 0, "CALIBRATION: the log starts empty");
    let hidden = EventRepository::LOG_SCAN_BUDGET + 10;
    sqlx::query(
        "INSERT INTO events (id, event_type, actor_id, payload, graph_version, created_at) \
         SELECT gen_random_uuid(), 'claim.created', NULL, jsonb_build_object('claim_id', $1::uuid), \
                nextval('events_graph_version_seq'), now() \
           FROM generate_series(1, $2)",
    )
    .bind(private)
    .bind(hidden)
    .execute(&pool)
    .await
    .expect("hidden events");
    let visible = event(&pool, "note.kept", None, serde_json::json!({})).await;
    // The horizon is cluster-wide: a test beside this one can hold it back.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM events \
                         WHERE written_xact >= pg_snapshot_xmin(pg_current_snapshot()))",
    )
    .fetch_one(&pool)
    .await
    .expect("horizon")
    {
        assert!(std::time::Instant::now() < deadline, "never released");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let app = app_scoped(&pool).await;
    let stranger = Viewer::resolve(&pool, stranger).await.expect("viewer");
    let query = EventQuery {
        limit: 100,
        ..EventQuery::default()
    };
    let mut read = app.read_as(&stranger).await.expect("read_as");
    let first = EventRepository::list_after(&mut read, &stranger, &query, EventAfter::Start)
        .await
        .expect("first page");
    assert!(first.events.is_empty() && !first.caught_up, "{first:?}");
    let second = EventRepository::list_after(
        &mut read,
        &stranger,
        &query,
        EventAfter::Cursor(first.next_cursor),
    )
    .await
    .expect("second page");
    let ids: Vec<Uuid> = second.events.iter().map(|e| e.id).collect();
    assert_eq!(ids, [visible]);
    assert!(second.caught_up);
    read.commit().await.expect("close");

    // The same positions as a reader of everything.
    let owner = Viewer::resolve(&pool, owner).await.expect("viewer");
    let mut read = app.read_as(&owner).await.expect("read_as");
    let now = EventRepository::list_after(&mut read, &owner, &query, EventAfter::Now)
        .await
        .expect("now");
    assert_eq!(now.next_cursor, second.next_cursor);
}

/// The policy does not stop an ordered page from using its index: a filter that
/// could not go into the index would judge the whole log before one page.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ordered_page_still_starts_inside_its_index(pool: PgPool) {
    sqlx::query(
        "INSERT INTO events (id, event_type, payload, graph_version, created_at) \
         SELECT gen_random_uuid(), 'note.kept', '{}', nextval('events_graph_version_seq'), \
                now() + n * interval '1 second' FROM generate_series(1, 5000) n",
    )
    .execute(&pool)
    .await
    .expect("rows");
    sqlx::raw_sql("ANALYZE events")
        .execute(&pool)
        .await
        .expect("analyze");
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    for (what, sql, index) in [
        (
            "after",
            "SELECT e.id FROM events e \
              WHERE (e.written_xact, e.graph_version, e.id) \
                    > ('9000000'::xid8, 5::bigint, gen_random_uuid()) \
              ORDER BY e.written_xact, e.graph_version, e.id LIMIT 10",
            "idx_events_written_xact",
        ),
        (
            "snapshot",
            "SELECT e.id FROM events e WHERE e.graph_version <= 4000 \
              ORDER BY e.graph_version DESC LIMIT 10",
            "idx_events_version",
        ),
    ] {
        let plan: Vec<String> = sqlx::query_scalar(&format!("EXPLAIN {sql}"))
            .fetch_all(&app)
            .await
            .expect("explain");
        let plan = plan.join("\n");
        assert!(
            plan.contains(index) && plan.contains("Index Cond"),
            "{what}: the position is not an index condition:\n{plan}"
        );
    }
}

/// An ingest reads an agent's registered name back on its own connection.
#[sqlx::test(migrations = "../../migrations")]
async fn a_registration_event_is_read_by_every_session(pool: PgPool) {
    let (owner, _) = fixture::seed_agent_with_group(&pool, "ev-registered").await;
    event(
        &pool,
        "agent.registered",
        Some(owner),
        serde_json::json!({"agent_id": owner, "display_name": "A Name", "public_key": "ab"}),
    )
    .await;
    let plain = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE event_type = 'agent.registered' AND actor_id = $1",
    )
    .bind(owner)
    .fetch_one(&plain)
    .await
    .expect("read");
    assert_eq!(n, 1);
}

/// An edge may name an event as an end; the endpoint check runs as the writer,
/// so the event has to be one the writer reads, as a claim has.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_names_only_an_event_its_writer_reads(pool: PgPool) {
    let (owner, g) = fixture::seed_agent_with_group(&pool, "ev-edge").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "ev-edge-2").await;
    let private = fixture::seed_group_claim(&pool, owner, g, "a private claim").await;
    let about = event(
        &pool,
        "claim.created",
        None,
        serde_json::json!({"claim_id": private}),
    )
    .await;
    let public = fixture::seed_public_claim(&pool, other, "a public claim").await;
    let app = app_scoped(&pool).await;
    for (who, admitted) in [(owner, true), (other, false)] {
        let viewer = Viewer::resolve(&pool, who).await.expect("viewer");
        let group = fixture_group(&pool, who).await;
        let mut tx = app.begin_as(&viewer).await.expect("begin_as");
        let linked = sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                owner_group_id, visibility) \
             VALUES ($1, 'claim', $2, 'event', 'RELATES_TO', $3, 'group')",
        )
        .bind(public)
        .bind(about)
        .bind(group)
        .execute(&mut *tx)
        .await;
        if admitted {
            linked.expect("a reader of the event links it");
        } else {
            assert_eq!(sqlstate(linked), "23503");
        }
    }
}

/// The writer of an edge may lose sight of the event at its end (the event names
/// a record that moved to another group). It still retires and patches its own
/// edge: an UPDATE that leaves the ends alone does not check them again
/// (migration 530). Pointing the edge at another hidden event is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_with_a_hidden_event_end_is_still_its_writers(pool: PgPool) {
    let (owner, g) = fixture::seed_agent_with_group(&pool, "ev-end").await;
    let (other, h) = fixture::seed_agent_with_group(&pool, "ev-end-2").await;
    let theirs = fixture::seed_group_claim(&pool, other, h, "a private claim").await;
    let hidden = serde_json::json!({ "claim_id": theirs });
    let about = event(&pool, "claim.created", None, hidden.clone()).await;
    let elsewhere = event(&pool, "claim.created", None, hidden).await;
    let mine = fixture::seed_group_claim(&pool, owner, g, "the writer's claim").await;
    let app = app_scoped(&pool).await;
    let viewer = Viewer::resolve(&pool, owner).await.expect("viewer");
    assert!(
        !raw_ids(&app, &viewer, "events").await.contains(&about),
        "CALIBRATION: the writer does not read the event"
    );
    for (source, source_type, target, target_type, end) in [
        (mine, "claim", about, "event", "target_id"),
        (about, "event", mine, "claim", "source_id"),
    ] {
        let edge: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                owner_group_id, visibility) \
             VALUES ($1, $2, $3, $4, 'RELATES_TO', $5, 'group') RETURNING id",
        )
        .bind(source)
        .bind(source_type)
        .bind(target)
        .bind(target_type)
        .bind(g)
        .fetch_one(&pool)
        .await
        .expect("an existing edge");
        for set in [
            "properties = COALESCE(properties, '{}'::jsonb) || '{\"a\": 1}'::jsonb",
            "valid_to = now()",
        ] {
            let mut tx = app.begin_as(&viewer).await.expect("begin_as");
            let n = sqlx::query(&format!("UPDATE edges SET {set} WHERE id = $1"))
                .bind(edge)
                .execute(&mut *tx)
                .await
                .unwrap_or_else(|e| panic!("{end}: SET {set}: {e}"))
                .rows_affected();
            assert_eq!(n, 1, "{end}: SET {set}");
            tx.commit().await.expect("commit");
        }
        let mut tx = app.begin_as(&viewer).await.expect("begin_as");
        let moved = sqlx::query(&format!("UPDATE edges SET {end} = $2 WHERE id = $1"))
            .bind(edge)
            .bind(elsewhere)
            .execute(&mut *tx)
            .await;
        assert_eq!(sqlstate(moved), "23503", "{end}");
    }
}

async fn fixture_group(pool: &PgPool, agent: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT group_id FROM group_memberships WHERE agent_id = $1 LIMIT 1")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("the agent's group")
}

async fn lesson(pool: &PgPool, on: Uuid, by: Uuid, a: Option<Uuid>, b: Option<Uuid>) -> Uuid {
    let challenge: Uuid = sqlx::query_scalar(
        "INSERT INTO challenges (claim_id, challenger_id, challenge_type, explanation, state) \
         VALUES ($1, $2, 'factual_error', 'a conflict', 'pending') RETURNING id",
    )
    .bind(on)
    .bind(by)
    .fetch_one(pool)
    .await
    .expect("seed challenge");
    LearningEventRepository::insert(pool, challenge, a, b, "kept a", "a lesson", None)
        .await
        .expect("seed learning event")
}

/// A lesson is read by a session that reads its challenge and every claim it
/// names, and the policy agrees with `LearningEventRepository::list`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lesson_is_read_with_the_records_it_names(pool: PgPool) {
    let (owner, g) = fixture::seed_agent_with_group(&pool, "le-owner").await;
    let (other, h) = fixture::seed_agent_with_group(&pool, "le-other").await;
    let public = fixture::seed_public_claim(&pool, owner, "a public claim").await;
    let mine = fixture::seed_group_claim(&pool, owner, g, "a private claim").await;
    let theirs = fixture::seed_group_claim(&pool, other, h, "another private claim").await;
    let open = lesson(&pool, public, owner, Some(public), None).await;
    let on_private = lesson(&pool, mine, owner, None, None).await;
    let names_private = lesson(&pool, public, owner, Some(public), Some(mine)).await;
    let of_both = lesson(&pool, public, owner, Some(theirs), Some(mine)).await;
    let all = BTreeSet::from([open, on_private, names_private, of_both]);

    let app = app_scoped(&pool).await;
    for (who, agent) in [("owner", owner), ("other", other)] {
        let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
        let listed: BTreeSet<Uuid> =
            LearningEventRepository::list(&pool, &viewer, None, None, None, 100)
                .await
                .expect("list")
                .into_iter()
                .map(|r| r.id)
                .collect();
        assert_eq!(
            raw_ids(&app, &viewer, "learning_events").await,
            listed,
            "{who}"
        );
        // The owner challenged the public claim, so its own challenge is read by
        // the owner's group; what `other` reads of it is `challenges`' answer.
        if who == "owner" {
            assert_eq!(listed, BTreeSet::from([open, on_private, names_private]));
        } else {
            assert!(!listed.contains(&on_private) && !listed.contains(&names_private));
            assert!(!listed.contains(&of_both));
        }
    }
    for (role, expected) in [("epigraph_app", None), ("epigraph_maintenance", Some(&all))] {
        let plain = fixture::downgraded_pool(&pool, role).await;
        let seen: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM learning_events")
            .fetch_all(&plain)
            .await
            .expect("read");
        let seen: BTreeSet<Uuid> = seen.into_iter().collect();
        match expected {
            Some(all) => assert_eq!(&seen, all, "{role}"),
            None => assert!(
                seen.is_subset(&BTreeSet::from([open])),
                "an unstamped session reads no lesson about a private claim: {seen:?}"
            ),
        }
    }

    // A resolver files its lesson on its stamped connection.
    let viewer = Viewer::resolve(&pool, owner).await.expect("viewer");
    let challenge: Uuid =
        sqlx::query_scalar("SELECT challenge_id FROM learning_events WHERE id = $1")
            .bind(on_private)
            .fetch_one(&pool)
            .await
            .expect("challenge");
    let mut tx = app.begin_as(&viewer).await.expect("begin_as");
    LearningEventRepository::insert(&mut *tx, challenge, Some(mine), None, "kept", "l", None)
        .await
        .expect("a stamped insert");
}

/// The application role updates what the repository updates and nothing that
/// identifies the row, whether or not a task refers to it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_execution_keeps_its_identity(pool: PgPool) {
    use epigraph_db::repos::workflow_execution::{
        WorkflowExecutionRepository, WorkflowExecutionRow,
    };
    let (agent, _) = fixture::seed_agent_with_group(&pool, "wx-agent").await;
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let now = chrono::Utc::now();
    let mut ids = Vec::new();
    for name in ["with a task", "with none"] {
        let row = WorkflowExecutionRepository::create(
            &app,
            WorkflowExecutionRow {
                id: Uuid::new_v4(),
                name: name.into(),
                description: "a run".into(),
                state: "created".into(),
                created_by: agent,
                task_count: 1,
                tasks_completed: 0,
                tasks_failed: 0,
                error_message: None,
                created_at: now,
                updated_at: now,
                started_at: None,
                completed_at: None,
            },
        )
        .await
        .expect("the application creates one");
        ids.push(row.id);
    }
    sqlx::query(
        "INSERT INTO tasks (description, task_type, workflow_id) VALUES ('t', 'check', $1)",
    )
    .bind(ids[0])
    .execute(&pool)
    .await
    .expect("a task of the first");

    for id in &ids {
        assert_eq!(
            sqlstate(
                sqlx::query("UPDATE workflow_executions SET id = gen_random_uuid() WHERE id = $1")
                    .bind(id)
                    .execute(&app)
                    .await
            ),
            "42501",
            "the same answer whether or not a task refers to the row"
        );
    }
    WorkflowExecutionRepository::update_state(&app, ids[0], "running")
        .await
        .expect("state");
    WorkflowExecutionRepository::update_progress(&app, ids[0], 1, 0)
        .await
        .expect("progress");
    let row = WorkflowExecutionRepository::get_by_id(&app, ids[0])
        .await
        .expect("get")
        .expect("the row");
    assert_eq!((row.state.as_str(), row.tasks_completed), ("running", 1));

    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT a.attname::text FROM pg_attribute a \
          WHERE a.attrelid = 'workflow_executions'::regclass AND a.attnum > 0 \
            AND NOT a.attisdropped \
            AND has_column_privilege('epigraph_app', a.attrelid, a.attnum, 'UPDATE') ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("column grants");
    assert_eq!(
        columns,
        ["state", "tasks_completed", "tasks_failed", "updated_at"]
    );
}

// =====================================================================
// The migration and its undo
// =====================================================================

fn migrator_through(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

async fn try_migrate(pool: &PgPool, version: i64) -> Result<(), sqlx::migrate::MigrateError> {
    let mut conn = pool.acquire().await.expect("acquire");
    let ran = migrator_through(version).run(&mut *conn).await;
    release_migration_lock(&mut conn).await;
    // 001's dump header leaves session-level SETs behind.
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    ran
}

/// Every relation's flags and grants (column grants too), every policy, and
/// every function with its owner, options, grants and body, in `public`.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relrowsecurity::text || ' ' \
                || c.relforcerowsecurity::text || ' ' || COALESCE(c.relacl::text, '-') \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col ' || c.relname || '.' || a.attname || ' ' || a.attacl::text \
           FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid \
          WHERE c.relnamespace = 'public'::regnamespace AND a.attacl IS NOT NULL \
         UNION ALL \
         SELECT 'pol ' || c.relname || '.' || p.polname || ' ' || p.polcmd::text || ' ' \
                || p.polpermissive::text || ' ' || p.polroles::text || ' ' \
                || COALESCE(pg_get_expr(p.polqual, p.polrelid), '-') || ' ' \
                || COALESCE(pg_get_expr(p.polwithcheck, p.polrelid), '-') \
           FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'fun ' || p.oid::regprocedure::text || ' ' || p.proowner::regrole::text || ' ' \
                || p.prosecdef::text || ' ' || p.provolatile::text || ' ' \
                || COALESCE(p.proconfig::text, '-') || ' ' || COALESCE(p.proacl::text, '-') \
                || ' ' || md5(p.prosrc) \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

fn repo_file(path: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path),
    )
    .unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[sqlx::test(migrations = false)]
async fn the_538_undo_returns_the_catalog_below_538(pool: PgPool) {
    try_migrate(&pool, 537).await.expect("migrate to 537");
    let kept = event(&pool, "note.kept", None, serde_json::json!({"n": 1})).await;
    let before = catalog(&pool).await;
    try_migrate(&pool, 538).await.expect("migrate to 538");
    let through = catalog(&pool).await;
    let changed: Vec<&String> = through.difference(&before).collect();
    let starts = |p: &str| changed.iter().filter(|c| c.starts_with(p)).count();
    assert_eq!(starts("pol events."), 5, "{changed:#?}");
    assert_eq!(starts("pol learning_events."), 6, "{changed:#?}");
    assert_eq!(starts("fun epigraph_event"), 4, "{changed:#?}");
    assert_eq!(starts("rel events true true "), 1, "{changed:#?}");
    assert_eq!(starts("rel learning_events true true "), 1, "{changed:#?}");
    assert_eq!(starts("rel workflow_executions "), 1, "{changed:#?}");
    assert_eq!(starts("col workflow_executions."), 4, "{changed:#?}");
    assert_eq!(changed.len(), 22, "538 changes nothing else: {changed:#?}");

    // Under a later classification neither direction overrides it.
    sqlx::query("CREATE POLICY events_later ON events FOR SELECT USING (false)")
        .execute(&pool)
        .await
        .expect("a later policy");
    let later = catalog(&pool).await;
    for (what, sql) in [
        ("undo", repo_file("docs/runbooks/538-undo.sql")),
        (
            "538 by hand",
            format!(
                "BEGIN; {} COMMIT;",
                repo_file("migrations/538_event_log_row_security.sql")
            ),
        ),
    ] {
        let mut conn = pool.acquire().await.expect("acquire");
        assert_eq!(
            sqlstate(sqlx::raw_sql(&sql).execute(&mut *conn).await),
            "55000",
            "{what}"
        );
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("leave the refused transaction");
        drop(conn);
        assert_eq!(catalog(&pool).await, later, "the refused {what}");
    }
    sqlx::query("DROP POLICY events_later ON events")
        .execute(&pool)
        .await
        .expect("drop the later policy");

    for run in ["first", "second"] {
        sqlx::raw_sql(&repo_file("docs/runbooks/538-undo.sql"))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(catalog(&pool).await, before, "after the {run} run");
    }
    try_migrate(&pool, 538).await.expect("migrate again");
    assert_eq!(catalog(&pool).await, before, "538 stays recorded");
    for run in ["first", "second"] {
        sqlx::raw_sql(&format!(
            "BEGIN; {} COMMIT;",
            repo_file("migrations/538_event_log_row_security.sql")
        ))
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("the {run} run of 538 by hand: {e}"));
        assert_eq!(catalog(&pool).await, through, "538 is back ({run})");
    }
    let rows: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM events")
        .fetch_all(&pool)
        .await
        .expect("rows");
    assert_eq!(rows, vec![kept], "the row survives both ways");
}

/// No older undo file takes away what 538 uses while 538 is applied.
///
/// A function body is text to PostgreSQL, so dropping a function 538's
/// functions call succeeds and breaks every later read. The files are found
/// from the catalog and the runbooks, not from a list: each function named by
/// 538's functions and policies (and 530's edge check, which its writers need),
/// and each column of the two tables. A new undo file that touches one of them
/// fails the first assertion until it refuses too.
#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_of_what_538_uses_is_refused_while_538_is_applied(pool: PgPool) {
    let used: Vec<String> = sqlx::query_scalar(
        "WITH own AS (SELECT oid, proname, prosrc FROM pg_proc \
                       WHERE pronamespace = 'public'::regnamespace \
                         AND proname IN ('epigraph_event_subjects_readable', \
                             'epigraph_event_edge_exists', 'epigraph_events_latest_version', \
                             'epigraph_event_log_bounds')), \
              texts AS (SELECT prosrc AS t FROM own \
                        UNION ALL \
                        SELECT concat_ws(' ', pg_get_expr(polqual, polrelid), \
                                              pg_get_expr(polwithcheck, polrelid)) \
                          FROM pg_policy \
                         WHERE polrelid IN ('events'::regclass, 'learning_events'::regclass)) \
         SELECT DISTINCT p.proname::text FROM pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace AND p.oid NOT IN (SELECT oid FROM own) \
            AND (p.proname = 'trigger_validate_edge_refs' \
                 OR EXISTS (SELECT 1 FROM texts WHERE t ~ ('\\m' || p.proname || '\\M'))) \
          ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("what 538 uses");
    for known in [
        "epigraph_bypass",
        "epigraph_claim_tenancy_by_ids",
        "epigraph_edge_tenancy_by_ids",
        "epigraph_event_type_norm",
        "epigraph_is_elevated",
        "epigraph_session_groups",
    ] {
        assert!(used.iter().any(|u| u == known), "CALIBRATION: {used:?}");
    }

    let runbooks = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks");
    let mut touching = BTreeSet::new();
    for entry in std::fs::read_dir(runbooks).expect("docs/runbooks") {
        let name = entry
            .expect("entry")
            .file_name()
            .into_string()
            .expect("name");
        if !name.ends_with("-undo.sql") || name == "538-undo.sql" {
            continue;
        }
        let sql: String = repo_file(&format!("docs/runbooks/{name}"))
            .lines()
            .map(|l| l.split("--").next().unwrap_or_default().to_string() + "\n")
            .collect();
        let touches: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM unnest($2::text[]) f WHERE $1 ~* \
                      ('(DROP|REPLACE)\\s+FUNCTION[^;(]*\\m' || f || '\\M')) \
                 OR $1 ~* ('ALTER\\s+TABLE\\s+[^;]*\\m(events|learning_events)\\M' \
                           || '[^;]*DROP\\s+COLUMN')",
        )
        .bind(&sql)
        .bind(&used)
        .fetch_one(&pool)
        .await
        .expect("scan");
        if touches {
            touching.insert(name);
        }
    }
    // 125 refuses while any policy reads the elevation test, and 250's DROP is
    // stopped by the policy's own catalog dependency.
    let refusals = [
        ("125-undo.sql", "P0001", "elevated read arms first"),
        ("250-undo.sql", "2BP01", "epigraph_event_type_norm"),
        ("450-undo.sql", "55000", "538-undo.sql first"),
        ("499-undo.sql", "55000", "538-undo.sql first"),
        ("530-undo.sql", "55000", "538-undo.sql first"),
    ];
    assert_eq!(
        touching.iter().map(String::as_str).collect::<Vec<_>>(),
        refusals.map(|(name, _, _)| name),
        "the undo files that drop or replace something 538 uses"
    );

    let before = catalog(&pool).await;
    for (name, state, words) in refusals {
        let mut conn = pool.acquire().await.expect("acquire");
        let e = sqlx::raw_sql(&repo_file(&format!("docs/runbooks/{name}")))
            .execute(&mut *conn)
            .await
            .expect_err(name);
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("leave the refused transaction");
        drop(conn);
        assert!(e.to_string().contains(words), "{name}: {e}");
        assert_eq!(sqlstate(Err::<(), _>(e)), state, "{name}");
        assert_eq!(catalog(&pool).await, before, "{name} changed something");
    }

    // In the stated order they run (450 then waits for 470 and later files:
    // `edge_declaration_recorded_450.rs`).
    for name in ["538-undo.sql", "530-undo.sql", "499-undo.sql"] {
        sqlx::raw_sql(&repo_file(&format!("docs/runbooks/{name}")))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

/// The API binary refuses a database where a table of this list is not FORCEd,
/// so the entries are what make that binary require 538.
#[test]
fn the_boot_check_protects_both_tables() {
    let state = repo_file("crates/epigraph-api/src/state.rs");
    let list = state
        .split_once("pub const FORCE_PROTECTED_SET: &[&str] = &[")
        .and_then(|(_, rest)| rest.split_once("];"))
        .expect("FORCE_PROTECTED_SET in state.rs")
        .0;
    for table in ["events", "learning_events"] {
        assert!(
            list.lines().any(|l| l.trim() == format!("\"{table}\",")),
            "state.rs FORCE_PROTECTED_SET lacks {table}"
        );
    }
}
