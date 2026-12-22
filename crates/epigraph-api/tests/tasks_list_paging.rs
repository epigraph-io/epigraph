#![cfg(feature = "db")]
//! `GET /api/v1/tasks` is paged (backlog 716288f9).
//!
//! A `workflow_id` listing first ignored `limit`, then honoured it but still
//! returned every task when it was absent. Every listing now serves at most
//! 50 tasks by default and says when more follow (`truncated`,
//! `next_cursor`). These tests drive the handler over HTTP.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::{Extension, Router};
use chrono::{Duration, Utc};
use epigraph_api::middleware::bearer::AuthContext;
use epigraph_api::routes::tasks;
use epigraph_api::state::{ApiConfig, AppState};
use tower::ServiceExt;
use uuid::Uuid;

fn reader() -> AuthContext {
    let principal = Uuid::new_v4();
    AuthContext {
        client_id: principal,
        agent_id: Some(principal),
        owner_id: Some(principal),
        client_type: epigraph_api::middleware::ClientType::Service,
        scopes: vec!["tasks:read".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

fn router(pool: sqlx::PgPool) -> Router {
    Router::new()
        .route("/tasks", get(tasks::list_tasks))
        .layer(Extension(reader()))
        .with_state(AppState::with_db(pool, ApiConfig::default()))
}

/// A workflow execution (and the agent that created it) for tasks to belong
/// to; `tasks.workflow_id` references `workflow_executions(id)`.
async fn workflow(pool: &sqlx::PgPool) -> Uuid {
    sqlx::query_scalar(
        r#"
        WITH a AS (
            INSERT INTO agents (public_key)
            VALUES (decode(md5(random()::text) || md5(random()::text), 'hex'))
            RETURNING id
        )
        INSERT INTO workflow_executions (name, created_by)
        SELECT 'test workflow', id FROM a
        RETURNING id
        "#,
    )
    .fetch_one(pool)
    .await
    .expect("seed a workflow execution")
}

/// Insert one task of `workflow_id` in `state`, `offset_secs` after a fixed
/// base time, and return its id.
async fn seed(pool: &sqlx::PgPool, workflow_id: Uuid, state: &str, offset_secs: i64) -> Uuid {
    let id = Uuid::new_v4();
    let at = Utc::now() - Duration::hours(1) + Duration::seconds(offset_secs);
    sqlx::query(
        "INSERT INTO tasks (id, description, task_type, state, workflow_id, created_at, updated_at) \
         VALUES ($1, 'seeded', 'test', $2, $3, $4, $4)",
    )
    .bind(id)
    .bind(state)
    .bind(workflow_id)
    .bind(at)
    .execute(pool)
    .await
    .expect("seed a task");
    id
}

async fn get_tasks(pool: &sqlx::PgPool, query: &str) -> (StatusCode, serde_json::Value) {
    let response = router(pool.clone())
        .oneshot(
            Request::builder()
                .uri(format!("/tasks?{query}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

/// One page: its task ids in response order, and its `next_cursor`.
/// `truncated` must say whether there is one.
async fn page(pool: &sqlx::PgPool, query: &str) -> (Vec<Uuid>, Option<String>) {
    let (status, body) = get_tasks(pool, query).await;
    assert_eq!(status, StatusCode::OK, "GET /tasks?{query}: {body}");
    let ids = body["items"]
        .as_array()
        .unwrap_or_else(|| panic!("no `items` in {body}"))
        .iter()
        .map(|r| r["id"].as_str().unwrap().parse().unwrap())
        .collect();
    let next = body["next_cursor"].as_str().map(str::to_owned);
    assert_eq!(body["truncated"], next.is_some(), "GET /tasks?{query}");
    (ids, next)
}

/// The task ids of a page, in response order.
async fn list(pool: &sqlx::PgPool, query: &str) -> Vec<Uuid> {
    page(pool, query).await.0
}

/// Every page of a listing, following `next_cursor` to the end.
async fn walk(pool: &sqlx::PgPool, query: &str) -> Vec<Vec<Uuid>> {
    let (ids, mut next) = page(pool, query).await;
    let mut pages = vec![ids];
    while let Some(cursor) = next {
        assert!(pages.len() < 20, "the walk does not end: {pages:?}");
        let (ids, following) = page(pool, &format!("{query}&after={cursor}")).await;
        pages.push(ids);
        next = following;
    }
    pages
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_listing_honours_limit(pool: sqlx::PgPool) {
    let wf = workflow(&pool).await;
    let mut ids = Vec::new();
    for i in 0..5 {
        ids.push(seed(&pool, wf, "created", i).await);
    }
    let other = workflow(&pool).await;
    seed(&pool, other, "created", -10).await;

    assert_eq!(
        list(&pool, &format!("workflow_id={wf}&limit=2")).await,
        ids[..2]
    );
    // Clamped like the other listings: 0 and negatives become 1.
    assert_eq!(
        list(&pool, &format!("workflow_id={wf}&limit=0")).await,
        ids[..1]
    );
    assert_eq!(
        list(&pool, &format!("workflow_id={wf}&limit=-3")).await,
        ids[..1]
    );
    assert_eq!(list(&pool, &format!("workflow_id={wf}")).await, ids);
}

/// With `state` and `limit` both given, the state filter runs before the
/// cap: the oldest tasks are `created`, so a cap applied first and filtered
/// afterwards would return no `completed` task.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_and_state_listing_caps_after_filtering(pool: sqlx::PgPool) {
    let wf = workflow(&pool).await;
    seed(&pool, wf, "created", 0).await;
    seed(&pool, wf, "created", 1).await;
    let c1 = seed(&pool, wf, "completed", 2).await;
    let c2 = seed(&pool, wf, "completed", 3).await;
    let c3 = seed(&pool, wf, "completed", 4).await;

    assert_eq!(
        list(&pool, &format!("workflow_id={wf}&state=completed&limit=2")).await,
        vec![c1, c2]
    );
    assert_eq!(
        list(&pool, &format!("workflow_id={wf}&state=completed")).await,
        vec![c1, c2, c3]
    );
}

/// Without `limit` a workflow listing serves the 50 oldest tasks, says it
/// was cut, and its cursors reach every other task once. The tasks share one
/// `created_at`, so only the id orders them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_listing_without_limit_is_paged_by_fifty(pool: sqlx::PgPool) {
    let wf = workflow(&pool).await;
    let mut ids: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO tasks (description, task_type, workflow_id) \
         SELECT 'seeded', 'test', $1 FROM generate_series(1, 120) RETURNING id",
    )
    .bind(wf)
    .fetch_all(&pool)
    .await
    .expect("seed many tasks");
    ids.sort();

    let pages = walk(&pool, &format!("workflow_id={wf}")).await;
    assert_eq!(
        pages.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![50, 50, 20]
    );
    assert_eq!(pages.concat(), ids);
    // A requested size above the maximum is clamped, and still says so.
    let pages = walk(&pool, &format!("workflow_id={wf}&limit=1000")).await;
    assert_eq!(
        pages.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![100, 20]
    );
}

/// A page that ends exactly at the last task is the last page; the state
/// filter holds on every page; and a later page starts strictly after the
/// cursor in `created_at` order, not id order.
#[sqlx::test(migrations = "../../migrations")]
async fn a_filtered_workflow_walk_ends_without_an_empty_page(pool: sqlx::PgPool) {
    let wf = workflow(&pool).await;
    let mut completed = Vec::new();
    for i in 0..6 {
        completed.push(seed(&pool, wf, "completed", 2 * i).await);
        seed(&pool, wf, "created", 2 * i + 1).await;
    }
    let pages = walk(&pool, &format!("workflow_id={wf}&state=completed&limit=3")).await;
    assert_eq!(
        pages,
        vec![completed[..3].to_vec(), completed[3..].to_vec()]
    );
}

/// The pending and state listings page in their own order: highest priority
/// first, then oldest, then id.
#[sqlx::test(migrations = "../../migrations")]
async fn the_priority_listings_page_across_priorities_and_ties(pool: sqlx::PgPool) {
    // (state, priority, age rank); the two pairs with equal priority and
    // time are ordered by id. The newest task has the highest priority and
    // the oldest the lowest, so neither column orders the list alone.
    let seeds = [
        ("created", 9, 5),
        ("queued", 5, 1),
        ("created", 5, 1),
        ("created", 5, 3),
        ("completed", 5, 2),
        ("queued", 0, 4),
        ("created", 0, 4),
        ("created", -2, 0),
        ("completed", 7, 6),
        ("completed", -1, 0),
    ];
    let base = Utc::now() - Duration::hours(1);
    let mut rows = Vec::new();
    for (state, priority, rank) in seeds {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO tasks (id, description, task_type, state, priority, created_at) \
             VALUES ($1, 'seeded', 'test', $2, $3, $4)",
        )
        .bind(id)
        .bind(state)
        .bind(priority)
        .bind(base + Duration::seconds(rank))
        .execute(&pool)
        .await
        .expect("seed a task");
        rows.push((state, -priority, rank, id));
    }
    let expected = |states: &[&str]| {
        let mut kept: Vec<_> = rows.iter().filter(|r| states.contains(&r.0)).collect();
        kept.sort_by_key(|r| (r.1, r.2, r.3));
        kept.into_iter().map(|r| r.3).collect::<Vec<_>>()
    };

    for limit in [1, 2, 3] {
        let pending = walk(&pool, &format!("limit={limit}")).await;
        assert_eq!(pending.concat(), expected(&["created", "queued"]));
        assert!(pending.iter().all(|p| !p.is_empty() && p.len() <= limit));
        let completed = walk(&pool, &format!("state=completed&limit={limit}")).await;
        assert_eq!(completed.concat(), expected(&["completed"]));
    }
}

/// A token the listing did not issue is a 400 naming `after`, never a silent
/// restart from the first page. The two orders do not take each other's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cursor_of_another_listing_is_refused(pool: sqlx::PgPool) {
    let wf = workflow(&pool).await;
    seed(&pool, wf, "created", 0).await;
    seed(&pool, wf, "created", 1).await;
    let by_workflow = page(&pool, &format!("workflow_id={wf}&limit=1")).await.1;
    let by_priority = page(&pool, "limit=1").await.1;
    let (by_workflow, by_priority) = (by_workflow.unwrap(), by_priority.unwrap());

    for query in [
        format!("workflow_id={wf}&after={by_priority}"),
        format!("workflow_id={wf}&after=nonsense"),
        format!("after={by_workflow}"),
        format!("state=created&after={by_workflow}"),
        "after=".to_string(),
    ] {
        let (status, body) = get_tasks(&pool, &query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert!(body.to_string().contains("after"), "{query}: {body}");
    }
}
