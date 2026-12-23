//! `GraphViewRepository::neighborhood_is_readable`: a neighbourhood is readable
//! when its run is the given one and the viewer can read one of its members.
//!
//! `#[sqlx::test]` hands out a superuser pool, which bypasses row security, so
//! the spliced predicate is the only control here. A membership row inherits
//! its claim's tenancy, so the two markers mask each other on ordinary data;
//! each arm forces one row's tenancy apart from the other's. The route, over
//! HTTP on the application role, is covered by
//! `epigraph-api/tests/graph_neighborhood_readable_http.rs`.

mod viewer_fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::GraphViewRepository;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{seed_agent_with_group, seed_group_claim, seed_public_claim, world_group};

async fn run(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO graph_cluster_runs (run_id, cluster_count) VALUES ($1, 0)")
        .bind(id)
        .execute(pool)
        .await
        .expect("seed run");
    id
}

async fn neighborhood(pool: &PgPool, run: Uuid, members: &[Uuid]) -> Uuid {
    let theme: Uuid =
        sqlx::query_scalar("INSERT INTO claim_themes (label) VALUES ('gnr theme') RETURNING id")
            .fetch_one(pool)
            .await
            .expect("seed theme");
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_neighborhoods (id, run_id, theme_id, label, size) \
         VALUES ($1, $2, $3, 'neighborhood-0', 7)",
    )
    .bind(id)
    .bind(run)
    .bind(theme)
    .execute(pool)
    .await
    .expect("seed neighborhood");
    for claim in members {
        sqlx::query(
            "INSERT INTO claim_neighborhood_membership (run_id, claim_id, neighborhood_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(run)
        .bind(claim)
        .bind(id)
        .execute(pool)
        .await
        .expect("seed membership");
    }
    id
}

/// Force the tenancy of `claim`'s membership row, and check that it stuck.
async fn force_membership(pool: &PgPool, claim: Uuid, visibility: &str, group: Uuid) {
    let stored: (String, Uuid) = sqlx::query_as(
        "UPDATE claim_neighborhood_membership SET visibility = $2, owner_group_id = $3 \
         WHERE claim_id = $1 RETURNING visibility::text, owner_group_id",
    )
    .bind(claim)
    .bind(visibility)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("force membership tenancy");
    assert_eq!(stored, (visibility.to_string(), group), "CALIBRATION");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_neighborhood_is_readable_through_one_readable_member_of_its_run(pool: PgPool) {
    let (reader, mine) = seed_agent_with_group(&pool, "gnr-mine").await;
    let (other, theirs) = seed_agent_with_group(&pool, "gnr-theirs").await;
    let world = world_group(&pool).await;
    let viewer = Viewer::resolve(&pool, reader).await.expect("resolve");
    let (r, earlier) = (run(&pool).await, run(&pool).await);
    let readable = |id: Uuid, run: Uuid| {
        let (pool, viewer) = (pool.clone(), &viewer);
        async move {
            GraphViewRepository::neighborhood_is_readable(&pool, viewer, id, run)
                .await
                .expect("neighborhood_is_readable")
        }
    };

    let hidden = seed_group_claim(&pool, other, theirs, "gnr hidden").await;
    let public = seed_public_claim(&pool, other, "gnr public").await;
    let own = seed_group_claim(&pool, reader, mine, "gnr own").await;

    let sealed = neighborhood(&pool, r, &[hidden]).await;
    assert!(!readable(sealed, r).await, "no member the viewer can read");
    let owned = neighborhood(&pool, r, &[own]).await;
    assert!(readable(owned, r).await, "the viewer's own private member");
    let mixed_hidden = seed_group_claim(&pool, other, theirs, "gnr hidden in mixed").await;
    let mixed = neighborhood(&pool, r, &[mixed_hidden, public]).await;
    assert!(readable(mixed, r).await, "one readable member is enough");

    assert!(!readable(mixed, earlier).await, "not in the given run");
    assert!(!readable(Uuid::new_v4(), r).await, "unknown id");
    let empty = neighborhood(&pool, r, &[]).await;
    assert!(!readable(empty, r).await, "no member at all");

    // The claims marker alone, then the membership marker alone.
    force_membership(&pool, hidden, "public", world).await;
    assert!(
        !readable(sealed, r).await,
        "a private claim, public membership"
    );
    let apart = seed_public_claim(&pool, other, "gnr public, private membership").await;
    let apart_only = neighborhood(&pool, r, &[apart]).await;
    assert!(readable(apart_only, r).await, "CALIBRATION");
    force_membership(&pool, apart, "group", theirs).await;
    assert!(
        !readable(apart_only, r).await,
        "a public claim, private membership"
    );
    force_membership(&pool, apart, "group", mine).await;
    assert!(
        readable(apart_only, r).await,
        "the viewer's own membership row"
    );
}
