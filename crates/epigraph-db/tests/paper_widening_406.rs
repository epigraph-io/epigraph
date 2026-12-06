//! Migration 406 (backlog 34864fb5, items 6 and 7 for papers).
//!
//! * THE NARROWING GUARD: a privileged re-tenant narrows a paper (public to a
//!   group, or one group's row to another's) only while no edge incident to
//!   it reaches a claim, evidence row, workflow or paper outside the new
//!   owner group, and no incident edge is owned or co-owned by another group.
//!
//! All names and keys are invented.

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::PgPool;
use uuid::Uuid;

/// A paper row written as the harness (superuser) with its declared tenancy.
async fn paper(pool: &PgPool, doi: &str, vis: &str, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, $1, $2, $3) RETURNING id",
    )
    .bind(doi)
    .bind(vis)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("paper")
}

/// A plain edge, its tenancy stamped by the insert trigger (the meet).
async fn edge(pool: &PgPool, src: (Uuid, &str), tgt: (Uuid, &str), relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(src.0)
    .bind(src.1)
    .bind(tgt.0)
    .bind(tgt.1)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("edge")
}

async fn tenancy(pool: &PgPool, paper: Uuid) -> (String, Uuid) {
    sqlx::query_as("SELECT visibility::text, owner_group_id FROM papers WHERE id = $1")
        .bind(paper)
        .fetch_one(pool)
        .await
        .expect("paper tenancy")
}

/// A privileged (harness) re-tenant of `paper` to `(vis, owner)`: `Err` with
/// the database's message when refused.
async fn re_tenant(pool: &PgPool, paper: Uuid, vis: &str, owner: Uuid) -> Result<(), String> {
    sqlx::query("UPDATE papers SET visibility = $2, owner_group_id = $3 WHERE id = $1")
        .bind(paper)
        .bind(vis)
        .bind(owner)
        .execute(pool)
        .await
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

// ===========================================================================
// 1. The narrowing guard (item 7)
// ===========================================================================

/// A public paper another group's claim cites is not privatized by a
/// maintenance re-tenant; a paper only its new owner's claims cite (and the
/// public author agents) is. Before 406 the first re-tenant went through and
/// B's claim lost the document it cites.
#[sqlx::test(migrations = "../../migrations")]
async fn a_re_tenant_cannot_privatize_a_paper_another_groups_claim_cites(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "narrow-a").await;
    let (b, gb) = fixture::seed_agent_with_group(&pool, "narrow-b").await;
    let cited = paper(&pool, "10.5555/narrow-cited", "public", ga).await;
    let b_claim = fixture::seed_group_claim(&pool, b, gb, "B's claim citing the paper").await;
    edge(&pool, (cited, "paper"), (b_claim, "claim"), "asserts").await;

    let err = re_tenant(&pool, cited, "group", ga)
        .await
        .expect_err("a paper B's claim cites must not become A's private row");
    assert!(
        err.contains("PTN01"),
        "refused by the narrowing guard: {err}"
    );
    assert_eq!(
        tenancy(&pool, cited).await,
        ("public".to_string(), ga),
        "the refused re-tenant changed nothing"
    );

    // A world-owned public claim is everyone's: it counts too.
    let world_cited = paper(&pool, "10.5555/narrow-world", "public", ga).await;
    let public_claim = fixture::seed_public_claim(&pool, b, "a public claim").await;
    edge(
        &pool,
        (world_cited, "paper"),
        (public_claim, "claim"),
        "asserts",
    )
    .await;
    let err = re_tenant(&pool, world_cited, "group", ga)
        .await
        .expect_err("a paper a public claim cites must not be privatized");
    assert!(err.contains("PTN01"), "{err}");

    // Control: cited only by A's own claim, authored by a (public) agent.
    let own = paper(&pool, "10.5555/narrow-own", "public", ga).await;
    let a_claim = fixture::seed_group_claim(&pool, a, ga, "A's own claim").await;
    edge(&pool, (own, "paper"), (a_claim, "claim"), "asserts").await;
    edge(&pool, (a, "agent"), (own, "paper"), "authored").await;
    re_tenant(&pool, own, "group", ga)
        .await
        .expect("a paper only its new owner's claims cite may be narrowed");
    assert_eq!(tenancy(&pool, own).await, ("group".to_string(), ga));
}

/// An edge on the paper that is itself another group's (here a declared
/// `('group', B)` authorship edge) blocks the narrowing, and so does moving a
/// group's row to another group while the first group's claim cites it.
#[sqlx::test(migrations = "../../migrations")]
async fn another_groups_edge_or_a_regroup_away_from_a_citing_group_is_refused(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "regroup-a").await;
    let (b, gb) = fixture::seed_agent_with_group(&pool, "regroup-b").await;
    let (_c, gc) = fixture::seed_agent_with_group(&pool, "regroup-c").await;

    let held = paper(&pool, "10.5555/narrow-edge", "public", ga).await;
    let e = edge(&pool, (b, "agent"), (held, "paper"), "authored").await;
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(e)
    .bind(gb)
    .execute(&pool)
    .await
    .expect("make the authorship edge B's");
    let err = re_tenant(&pool, held, "group", ga)
        .await
        .expect_err("B's edge on the paper blocks the narrowing");
    assert!(err.contains("PTN01"), "{err}");

    let a_row = paper(&pool, "10.5555/narrow-regroup", "group", ga).await;
    let a_claim = fixture::seed_group_claim(&pool, a, ga, "A's claim").await;
    edge(&pool, (a_row, "paper"), (a_claim, "claim"), "asserts").await;
    let err = re_tenant(&pool, a_row, "group", gc)
        .await
        .expect_err("A's row A's claim cites must not move to C");
    assert!(err.contains("PTN01"), "{err}");
    assert_eq!(tenancy(&pool, a_row).await, ("group".to_string(), ga));

    // Widening is not narrowing: the same row may go public.
    re_tenant(&pool, a_row, "public", ga)
        .await
        .expect("a widening is not checked by the narrowing guard");
}
