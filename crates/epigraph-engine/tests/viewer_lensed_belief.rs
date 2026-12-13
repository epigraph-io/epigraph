//! The viewer lens of a claim's belief (backlog c08ba5fa):
//! `belief_query::viewer_lensed_belief_conn`.
//!
//! The shared cache (`claims.belief`, `ds_combined_beliefs`) folds only the
//! inputs EVERY reader of the claim may read, so a co-owned edge (readable
//! only from inside both of its groups) never reaches it, and a public claim
//! whose only input is such an edge caches the vacuous value. The lens folds
//! on read what one viewer may read, and writes nothing.
//!
//! One fixture, three readers of the same public claim:
//! * a viewer inside BOTH of the edge's groups folds the edge (non-vacuous);
//! * a viewer inside only the co-owner group folds nothing (the vacuous
//!   value the shared cache serves);
//! * neither read changes a byte of the shared cache.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::PgPool;
use epigraph_engine::belief_query::{viewer_lensed_belief_conn, BeliefInterval};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, ensure_binary_frame, recompute_atom_cache, CacheWriteCause,
    EdgeFactorOutcome, LegacyFold,
};
use uuid::Uuid;

struct Fixture {
    target: Uuid,
    /// Inside the edge's owner group AND its co-owner group.
    both: Viewer,
    /// Inside the co-owner group only.
    co_owner_only: Viewer,
    public: Viewer,
}

/// A public `target` whose only input is a `supports` edge from a public,
/// believed source, wired while public and then narrowed to
/// owner = `both`'s personal group, co-owner = a team both viewers are in.
/// The shared cache is then recomputed as an ordinary recompute would.
async fn co_owned_input(pool: &PgPool) -> Fixture {
    let public = fixture::public_viewer(pool).await;
    let (both, owner_group) = fixture::seed_human_operator(pool, "lens-both").await;
    let (co_only, _) = fixture::seed_human_operator(pool, "lens-co-only").await;
    let (author, _) = fixture::seed_agent_with_group(pool, "lens-author").await;
    let team = fixture::verb_team_group(pool, "Synthetic Lens Team", both).await;
    fixture::verb_team_group_add(pool, team, co_only, "reader").await;

    let mut conn = pool.acquire().await.expect("acquire");
    ensure_binary_frame(&mut conn, &public)
        .await
        .expect("binary_truth");

    let target = fixture::seed_public_claim(pool, author, "lens target").await;
    let source = fixture::seed_public_claim(pool, author, "lens source").await;
    sqlx::query("UPDATE claims SET belief = 0.8, plausibility = 0.9 WHERE id = $1")
        .bind(source)
        .execute(pool)
        .await
        .expect("believe the source");

    let edge = fixture::seed_edge(pool, source, target).await;
    let out = auto_wire_ds_for_edge(&mut conn, &public, edge, author, source, target, "supports")
        .await
        .expect("wire the edge factor");
    assert_eq!(out, EdgeFactorOutcome::Wired, "PREMISE: the edge wires");

    let n = sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = $3 \
          WHERE id = $1",
    )
    .bind(edge)
    .bind(owner_group)
    .bind(team)
    .execute(pool)
    .await
    .expect("co-own the edge")
    .rows_affected();
    assert_eq!(n, 1, "PREMISE: the edge is co-owned");

    recompute_atom_cache(
        &mut conn,
        &public,
        target,
        CacheWriteCause::Organic,
        LegacyFold::OwnerFrame,
    )
    .await
    .expect("recompute the shared cache");

    Fixture {
        target,
        both: Viewer::resolve(pool, both).await.expect("resolve both"),
        co_owner_only: Viewer::resolve(pool, co_only)
            .await
            .expect("resolve co-owner only"),
        public,
    }
}

/// Every byte of the claim's shared cache: the whole `claims` row and every
/// `ds_combined_beliefs` row of the claim, as text.
async fn shared_cache(pool: &PgPool, claim: Uuid) -> (String, String) {
    let row: String = sqlx::query_scalar("SELECT to_jsonb(c)::text FROM claims c WHERE c.id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the claims row");
    let combined: String = sqlx::query_scalar(
        "SELECT COALESCE(jsonb_agg(to_jsonb(d) ORDER BY d.id), '[]'::jsonb)::text \
           FROM ds_combined_beliefs d WHERE d.claim_id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the ds_combined_beliefs rows");
    (row, combined)
}

async fn lens(pool: &PgPool, viewer: &Viewer, claim: Uuid) -> Option<(Uuid, BeliefInterval)> {
    let mut conn = pool.acquire().await.expect("acquire");
    viewer_lensed_belief_conn(
        &mut conn,
        viewer,
        claim,
        epigraph_engine::atom_items::modes(),
    )
    .await
    .expect("the lens reads")
}

async fn shared_belief(pool: &PgPool, claim: Uuid) -> Option<f64> {
    sqlx::query_scalar("SELECT belief FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("claims.belief")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_viewer_inside_both_groups_folds_the_co_owned_input(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let shared = shared_belief(&pool, f.target).await;
    assert!(
        shared.unwrap_or(0.0) == 0.0,
        "PREMISE: the co-owned input never reaches the shared cache, got {shared:?}"
    );

    let (_, seen) = lens(&pool, &f.both, f.target)
        .await
        .expect("the claim has a cache-owner frame the viewer can see");
    assert_ne!(
        seen,
        BeliefInterval::empty_frame(2),
        "the co-owned input is folded for a viewer inside both of its groups"
    );
    assert!(
        seen.belief > 0.0,
        "a supporting input lifts the lensed belief, got {seen:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_viewer_inside_one_group_gets_the_vacuous_shared_value(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    for (who, viewer) in [("co-owner only", &f.co_owner_only), ("public", &f.public)] {
        let (_, seen) = lens(&pool, viewer, f.target)
            .await
            .unwrap_or_else(|| panic!("{who}: the claim has a visible cache-owner frame"));
        assert_eq!(
            seen,
            BeliefInterval::empty_frame(2),
            "{who}: a viewer outside the owner group folds nothing"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_lens_never_writes_the_shared_cache(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let before = shared_cache(&pool, f.target).await;
    for viewer in [&f.both, &f.co_owner_only, &f.public] {
        lens(&pool, viewer, f.target).await;
    }
    assert_eq!(
        shared_cache(&pool, f.target).await,
        before,
        "claims and ds_combined_beliefs are byte-identical after the lens reads"
    );
}
