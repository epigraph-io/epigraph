//! The combine recompute writes the fold's open-world mass to
//! `claims.open_world_mass` (backlog 9ad84331).
//!
//! The column was never written, so every source read 0 there and edge
//! restriction treated its open-world (CDST complement) mass as closed-world
//! ignorance. The value is `epigraph_ds::measures::open_world_mass` of the
//! fold: every complement element, so a `~{FALSE}` input counts, which the
//! `mass_on_missing` column (`m(Ω, ~)` alone) leaves out.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{FrameRepository, MassFunctionRepository, PgPool};
use epigraph_engine::edge_factor::{
    preview_claim_belief_on_frame, recompute_claim_belief_on_frame,
};
use uuid::Uuid;

async fn new_agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key) VALUES (sha256(gen_random_uuid()::text::bytea)) \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn binary_truth(pool: &PgPool) -> Uuid {
    if let Some(id) =
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM frames WHERE name = 'binary_truth'")
            .fetch_optional(pool)
            .await
            .unwrap()
    {
        return id;
    }
    FrameRepository::create(
        pool,
        "binary_truth",
        None,
        &["TRUE".to_string(), "FALSE".to_string()],
    )
    .await
    .unwrap()
    .id
}

/// A claim on `frame` at index 0 holding ONE BBA, `masses`, from a writer
/// whose weight is 1.0 (no discount reshapes the masses), with
/// `open_world_mass` seeded to `stale`.
async fn claim_with(pool: &PgPool, frame: Uuid, masses: serde_json::Value, stale: f64) -> Uuid {
    let owner = new_agent(pool).await;
    let claim: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, open_world_mass) \
         VALUES ($1, sha256($1::bytea), 0.5, $2, $3) RETURNING id",
    )
    .bind(format!("9ad84331 open-world mass {}", Uuid::new_v4()))
    .bind(owner)
    .bind(stale)
    .fetch_one(pool)
    .await
    .unwrap();
    FrameRepository::assign_claim(pool, claim, frame, Some(0))
        .await
        .unwrap();
    MassFunctionRepository::store_with_perspective(
        pool,
        claim,
        frame,
        Some(new_agent(pool).await),
        None,
        &masses,
        None,
        None,
        None,
        Some("empirical"), // calibrated weight 1.0
        "unknown",         // locality factor 1.0
        None,
    )
    .await
    .unwrap();
    claim
}

async fn columns(pool: &PgPool, claim: Uuid) -> (f64, Option<f64>) {
    sqlx::query_as("SELECT open_world_mass, mass_on_missing FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A CDST BBA with complement mass writes a non-zero `open_world_mass`: all of
/// it (`~{FALSE}` .2 plus `m(Ω, ~)` .1), where `mass_on_missing` holds only .1.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cdst_fold_with_complement_mass_writes_its_open_world_mass(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let frame = binary_truth(&pool).await;
    let claim = claim_with(
        &pool,
        frame,
        serde_json::json!({"0": 0.5, "~1": 0.2, "~0,1": 0.1, "0,1": 0.2}),
        0.0,
    )
    .await;

    let mut conn = pool.acquire().await.unwrap();
    let preview = preview_claim_belief_on_frame(&mut conn, &viewer, claim, frame)
        .await
        .unwrap()
        .expect("one BBA on the frame");
    assert!(
        (preview.open_world_mass - 0.3).abs() < 1e-9,
        "the preview carries the fold's open-world mass, got {}",
        preview.open_world_mass
    );
    assert!(
        recompute_claim_belief_on_frame(&mut conn, &viewer, claim, frame)
            .await
            .unwrap(),
        "the recompute wrote the cache"
    );
    drop(conn);
    let (ow, missing) = columns(&pool, claim).await;
    assert!(
        (ow - 0.3).abs() < 1e-9,
        "claims.open_world_mass is every complement element's mass, got {ow}"
    );
    assert!(
        missing.is_some_and(|m| (m - 0.1).abs() < 1e-9),
        "CONTROL: mass_on_missing is m(Ω, ~) alone, got {missing:?}"
    );
}

/// A closed-world BBA writes 0, over an earlier non-zero value, as a positive
/// zero.
#[sqlx::test(migrations = "../../migrations")]
async fn a_closed_world_fold_writes_zero_over_an_earlier_value(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let frame = binary_truth(&pool).await;
    let claim = claim_with(&pool, frame, serde_json::json!({"0": 0.6, "0,1": 0.4}), 0.4).await;

    let mut conn = pool.acquire().await.unwrap();
    assert!(
        recompute_claim_belief_on_frame(&mut conn, &viewer, claim, frame)
            .await
            .unwrap()
    );
    drop(conn);
    let (ow, _) = columns(&pool, claim).await;
    assert_eq!(
        ow.to_bits(),
        0.0_f64.to_bits(),
        "a closed-world fold stores +0.0, got {ow:?}"
    );
}
