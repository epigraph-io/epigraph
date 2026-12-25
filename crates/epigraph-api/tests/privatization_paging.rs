//! Paging and filtering of the privatization read surface: `GET /plans` and
//! `GET /plans/:id/items`.
//!
//! The handlers are called directly on `fx::split_state`, as in
//! `privatization_routes.rs`. Which plans a principal may read is
//! `epigraph-db/tests/privatization_plan_policies.rs`'s subject.

#[path = "privatization_fixture.rs"]
mod fx;

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::privatization::{
    get_plan_items, list_plans, PlanItemQuery, PlanItemsResponse, PlanListQuery, PlanListResponse,
};
use epigraph_db::repos::claim::KeysetPosition;
use epigraph_db::visibility::Viewer;
use fx::viewer_fixture;
use sqlx::PgPool;
use uuid::Uuid;

async fn viewer(pool: &PgPool, world: &fx::World) -> ViewerExtractor {
    ViewerExtractor(Viewer::resolve(pool, world.actor).await.expect("resolve"))
}

/// The query struct as the wire fills it, so a renamed parameter fails here.
fn query<T: serde::de::DeserializeOwned>(raw: &str) -> Query<T> {
    let uri = format!("http://host/x?{raw}").parse().expect("a URI");
    Query::try_from_uri(&uri).unwrap_or_else(|e| panic!("`{raw}` must parse: {e}"))
}

/// The actor's token without the `instance:admin` scope.
fn auth_without_plan_authority(world: &fx::World) -> axum::Extension<epigraph_auth::AuthContext> {
    let mut auth = fx::auth_for(world.actor);
    auth.scopes.retain(|s| s != "instance:admin");
    axum::Extension(auth)
}

// ===========================================================================
// GET /plans
// ===========================================================================

async fn plans(
    pool: &PgPool,
    state: &epigraph_api::AppState,
    world: &fx::World,
    raw: &str,
) -> Result<PlanListResponse, ApiError> {
    list_plans(
        viewer(pool, world).await,
        State(state.clone()),
        Some(axum::Extension(fx::auth_for(world.actor))),
        query::<PlanListQuery>(raw),
    )
    .await
    .map(|Json(body)| body)
}

/// Follow `next_cursor` to the end; the ids of each page.
async fn walk_plans(
    pool: &PgPool,
    state: &epigraph_api::AppState,
    world: &fx::World,
    filters: &str,
) -> Vec<Vec<Uuid>> {
    let mut pages = Vec::new();
    let mut cursor = String::new();
    loop {
        assert!(pages.len() < 10, "the walk must terminate: {pages:?}");
        let page = plans(pool, state, world, &format!("{filters}{cursor}"))
            .await
            .expect("the page must be served");
        pages.push(page.plans.iter().map(|p| p.plan_id).collect());
        match page.next_cursor {
            Some(token) => cursor = format!("&cursor={token}"),
            None => return pages,
        }
    }
}

/// A plan of `world`'s over one claim, created at `created_at`.
async fn plan_at(
    pool: &PgPool,
    world: &fx::World,
    claim: Uuid,
    created_at: DateTime<Utc>,
) -> (DateTime<Utc>, Uuid) {
    let (id, _) = fx::create_plan(pool, world, &[claim]).await;
    sqlx::query("UPDATE privatization_plans SET created_at = $2 WHERE id = $1")
        .bind(id)
        .bind(created_at)
        .execute(pool)
        .await
        .expect("place the plan in time");
    (created_at, id)
}

fn newest_first(mut plans: Vec<(DateTime<Utc>, Uuid)>) -> Vec<Uuid> {
    plans.sort_unstable_by(|a, b| b.cmp(a));
    plans.into_iter().map(|(_, id)| id).collect()
}

/// Following the cursor serves every plan once, newest first, including plans
/// that share a `created_at`, and the last page says it is the last.
#[sqlx::test(migrations = "../../migrations")]
async fn walking_the_plan_list_serves_every_plan_once(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let claim =
        viewer_fixture::seed_group_claim(&pool, world.actor, world.target_group, "paged").await;
    let tied = DateTime::from_timestamp(1_700_000_000, 123_456_000).expect("a time");
    let mut made = Vec::new();
    for created_at in [
        tied,
        tied + Duration::microseconds(1),
        tied,
        tied - Duration::hours(1),
        tied,
        tied,
    ] {
        made.push(plan_at(&pool, &world, claim, created_at).await);
    }
    let expected = newest_first(made);
    let state = fx::split_state(&pool).await;

    for (limit, pages_expected) in [(1, 6), (2, 3), (4, 2), (6, 1), (100, 1)] {
        let pages = walk_plans(&pool, &state, &world, &format!("limit={limit}")).await;
        assert_eq!(
            pages.concat(),
            expected,
            "limit {limit}: every plan once, newest first"
        );
        assert_eq!(
            pages.len(),
            pages_expected,
            "limit {limit}: no empty page after the last plan"
        );
    }
}

/// The cursor pages within the filters: a plan outside them is never served
/// and never ends a walk early.
#[sqlx::test(migrations = "../../migrations")]
async fn the_plan_cursor_pages_within_the_filters(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let claim =
        viewer_fixture::seed_group_claim(&pool, world.actor, world.target_group, "paged").await;

    // A second mature group the same actor administers.
    let (_, group) = viewer_fixture::seed_agent_with_group(&pool, "paging-other").await;
    fx::add_admin(&pool, group, "paging-other-co").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(group)
    .bind(world.actor)
    .execute(&pool)
    .await
    .expect("the actor administers the second group");
    sqlx::query("UPDATE groups SET created_at = now() - interval '48 hours' WHERE id = $1")
        .bind(group)
        .execute(&pool)
        .await
        .expect("backdate the second group");
    let other = fx::World {
        actor: world.actor,
        target_group: group,
    };

    // Alternating in time: wanted, other group, other state, wanted, ...
    let start = DateTime::from_timestamp(1_700_000_000, 0).expect("a time");
    let mut wanted = Vec::new();
    for i in 0..3 {
        let at = |minute: i64| start + Duration::minutes(i64::from(i) * 10 + minute);
        wanted.push(plan_at(&pool, &world, claim, at(0)).await);
        plan_at(&pool, &other, claim, at(1)).await;
        let (_, failed) = plan_at(&pool, &world, claim, at(2)).await;
        sqlx::query("UPDATE privatization_plans SET state = 'failed' WHERE id = $1")
            .bind(failed)
            .execute(&pool)
            .await
            .expect("move the plan to another state");
    }
    let state = fx::split_state(&pool).await;

    let all = walk_plans(&pool, &state, &world, "limit=2").await;
    assert_eq!(
        all.concat().len(),
        9,
        "CALIBRATION: unfiltered, the actor sees every plan of both groups"
    );
    let filters = format!(
        "limit=1&state=previewed&target_group_id={}",
        world.target_group
    );
    let pages = walk_plans(&pool, &state, &world, &filters).await;
    assert_eq!(pages.concat(), newest_first(wanted));
    assert_eq!(pages.len(), 3);
}

/// Only a token this route issues is a cursor; anything else is a `400`, never
/// a silent restart from the first page.
#[sqlx::test(migrations = "../../migrations")]
async fn a_foreign_plan_cursor_is_refused(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    for bad in ["o:1", "k1.x", "1", ""] {
        let err = plans(&pool, &state, &world, &format!("cursor={bad}"))
            .await
            .expect_err("not a cursor");
        assert!(
            matches!(&err, ApiError::BadRequest { message } if message.contains("cursor")),
            "`{bad}`: expected the malformed-cursor refusal, got {err:?}"
        );
    }
    // CALIBRATION: a well-formed one is served.
    let good = KeysetPosition {
        created_at: Utc::now(),
        id: Uuid::new_v4(),
    }
    .encode();
    plans(&pool, &state, &world, &format!("cursor={good}"))
        .await
        .expect("a well-formed cursor is served");
}

/// The plan list refuses a caller without plan authority.
#[sqlx::test(migrations = "../../migrations")]
async fn a_caller_without_plan_authority_is_refused_the_plan_list(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let err = list_plans(
        viewer(&pool, &world).await,
        State(state.clone()),
        Some(auth_without_plan_authority(&world)),
        query::<PlanListQuery>(""),
    )
    .await
    .expect_err("no plan authority");
    assert!(matches!(err, ApiError::Forbidden { .. }), "got {err:?}");
    // CALIBRATION: with it, the same caller is served.
    plans(&pool, &state, &world, "").await.expect("served");
}

// ===========================================================================
// GET /plans/:id/items
// ===========================================================================

async fn page(
    pool: &PgPool,
    state: &epigraph_api::AppState,
    world: &fx::World,
    plan: Uuid,
    raw: &str,
) -> Result<PlanItemsResponse, ApiError> {
    get_plan_items(
        viewer(pool, world).await,
        State(state.clone()),
        Some(axum::Extension(fx::auth_for(world.actor))),
        Path(plan),
        query::<PlanItemQuery>(raw),
    )
    .await
    .map(|Json(body)| body)
}

async fn set_item(pool: &PgPool, plan: Uuid, claim: Uuid, state: &str, depth: i32) {
    let done = sqlx::query(
        "UPDATE privatization_plan_items SET state = $3, depth = $4 \
          WHERE plan_id = $1 AND entity_id = $2",
    )
    .bind(plan)
    .bind(claim)
    .bind(state)
    .bind(depth)
    .execute(pool)
    .await
    .expect("set the item");
    assert_eq!(done.rows_affected(), 1);
}

/// Each filter narrows on its own column, they combine with AND, and an item
/// the actor cannot read is counted within the filter and named by nothing:
/// not an item, not a cursor.
#[sqlx::test(migrations = "../../migrations")]
async fn the_item_filters_narrow_the_page_and_its_count(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let mut readable = Vec::new();
    for text in ["one", "two", "three"] {
        readable.push(
            viewer_fixture::seed_group_claim(&pool, world.actor, world.target_group, text).await,
        );
    }
    let (outsider, elsewhere) =
        viewer_fixture::seed_agent_with_group(&pool, "paging-elsewhere").await;
    let hidden = viewer_fixture::seed_group_claim(&pool, outsider, elsewhere, "not yours").await;
    let mut seeds = readable.clone();
    seeds.push(hidden);
    let (plan, _) = fx::create_plan(&pool, &world, &seeds).await;
    set_item(&pool, plan, readable[0], "pending", 0).await;
    set_item(&pool, plan, readable[1], "applied", 0).await;
    set_item(&pool, plan, readable[2], "applied", 1).await;
    set_item(&pool, plan, hidden, "applied", 1).await;
    // No selection produces an evidence item today; the column admits one.
    let evidence = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO privatization_plan_items (plan_id, kind, entity_id, depth, via, \
             before_visibility, before_owner_group_id, before_had_embedding) \
         VALUES ($1, 'evidence', $2, 2, 'seed', 'group', $3, false)",
    )
    .bind(plan)
    .bind(evidence)
    .bind(world.target_group)
    .execute(&pool)
    .await
    .expect("add an evidence item");
    let state = fx::split_state(&pool).await;

    // (filter, the readable items it serves, how many it only counts)
    let cases: [(&str, &[usize], i64); 10] = [
        ("", &[0, 1, 2], 2),
        ("state=pending", &[0], 1),
        ("state=applied", &[1, 2], 1),
        ("state=failed", &[], 0),
        ("kind=claim", &[0, 1, 2], 1),
        ("kind=evidence", &[], 1),
        ("depth=0", &[0, 1], 0),
        ("depth=1", &[2], 1),
        ("state=applied&depth=0", &[1], 0),
        ("state=pending&kind=claim&depth=0", &[0], 0),
    ];
    for (filter, serves, counts) in cases {
        let mut expected: Vec<Uuid> = serves.iter().map(|i| readable[*i]).collect();
        expected.sort_unstable();
        for limit in [1, 2, 100] {
            let mut named = Vec::new();
            let mut counted = 0;
            let mut cursor = String::new();
            for turn in 0.. {
                assert!(turn < 10, "`{filter}`: the walk must terminate");
                let raw = format!("limit={limit}&{filter}{cursor}");
                let body = page(&pool, &state, &world, plan, &raw)
                    .await
                    .unwrap_or_else(|e| panic!("`{raw}` must be served: {e:?}"));
                let text = serde_json::to_string(&body).expect("serializes");
                for id in [hidden, evidence] {
                    assert!(
                        !text.contains(&id.to_string()) && !text.contains(&id.simple().to_string()),
                        "`{raw}` names an item the actor cannot read: {text}"
                    );
                }
                named.extend(body.items.iter().map(|i| i.id));
                counted += body.not_visible_to_actor;
                match body.next_cursor {
                    Some(token) => cursor = format!("&cursor={token}"),
                    None => break,
                }
            }
            assert_eq!(named, expected, "`{filter}` at limit {limit}");
            assert_eq!(counted, counts, "`{filter}` at limit {limit}: the count");
        }
    }
}

/// An apply that moves items out of the filter between two pages makes the
/// walk skip none of the rest.
#[sqlx::test(migrations = "../../migrations")]
async fn a_state_filtered_walk_skips_nothing_while_items_change_state(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let mut claims = Vec::new();
    for text in ["one", "two", "three", "four"] {
        claims.push(
            viewer_fixture::seed_group_claim(&pool, world.actor, world.target_group, text).await,
        );
    }
    let (plan, _) = fx::create_plan(&pool, &world, &claims).await;
    claims.sort_unstable();
    let state = fx::split_state(&pool).await;

    let mut seen = Vec::new();
    let mut cursor = String::new();
    for turn in 0.. {
        assert!(turn < 10, "the walk must terminate");
        let raw = format!("state=pending&limit=1{cursor}");
        let body = page(&pool, &state, &world, plan, &raw)
            .await
            .expect("the page must be served");
        for item in &body.items {
            seen.push(item.id);
            set_item(&pool, plan, item.id, "applied", 0).await;
        }
        match body.next_cursor {
            Some(token) => cursor = format!("&cursor={token}"),
            None => break,
        }
    }
    assert_eq!(seen, claims, "every item pending at the start is served");
}

/// A filter value no item can have is refused, so that a misspelling does not
/// read as "no such items".
#[sqlx::test(migrations = "../../migrations")]
async fn an_impossible_item_filter_is_refused(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let claim =
        viewer_fixture::seed_group_claim(&pool, world.actor, world.target_group, "one").await;
    let (plan, _) = fx::create_plan(&pool, &world, &[claim]).await;
    let state = fx::split_state(&pool).await;
    for (raw, names) in [
        ("state=Pending", "state"),
        ("state=", "state"),
        ("kind=edge", "kind"),
        ("depth=-1", "depth"),
    ] {
        let err = page(&pool, &state, &world, plan, raw)
            .await
            .expect_err("no item can match");
        assert!(
            matches!(&err, ApiError::BadRequest { message } if message.contains(names)),
            "`{raw}`: expected a refusal naming `{names}`, got {err:?}"
        );
    }
    for item_state in ["pending", "applied", "skipped", "failed", "reverted"] {
        page(&pool, &state, &world, plan, &format!("state={item_state}"))
            .await
            .unwrap_or_else(|e| panic!("`{item_state}` is an item state: {e:?}"));
    }
}

/// A plan's items are refused to a caller without plan authority.
#[sqlx::test(migrations = "../../migrations")]
async fn a_caller_without_plan_authority_is_refused_the_items(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let claim =
        viewer_fixture::seed_group_claim(&pool, world.actor, world.target_group, "one").await;
    let (plan, _) = fx::create_plan(&pool, &world, &[claim]).await;
    let state = fx::split_state(&pool).await;
    let err = get_plan_items(
        viewer(&pool, &world).await,
        State(state.clone()),
        Some(auth_without_plan_authority(&world)),
        Path(plan),
        query::<PlanItemQuery>(""),
    )
    .await
    .expect_err("no plan authority");
    assert!(matches!(err, ApiError::Forbidden { .. }), "got {err:?}");
    // CALIBRATION: with it, the same caller is served.
    let served = page(&pool, &state, &world, plan, "").await.expect("served");
    assert_eq!(served.items.len(), 1);
}
