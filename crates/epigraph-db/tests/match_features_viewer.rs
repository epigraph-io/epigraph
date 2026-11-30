//! `MatchFeatureRepository::pair_features` reads as its viewer (backlog
//! c6a964f8).
//!
//! The pair scorer's five statements used to take a bare pool and read every
//! tenanted row they touched, which is right for the corpus-wide sweep and a
//! leak for any other caller. Now every tenanted table they read is spliced
//! with the caller's viewer. These tests pin both halves: a viewer who may see
//! both claims (a bypass, or a member of the private claim's group) gets every
//! feature, and the public-only viewer gets features built only from the public
//! claim, as if the private one did not exist.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::match_features::{MatchFeatureRepository, PairFeatureRow};
use epigraph_db::visibility::Viewer;
use sqlx::PgPool;
use uuid::Uuid;

/// A public claim `a` and a group-private claim `b` that agree on every
/// feature the scorer reads from tenanted rows: identical embeddings, one
/// shared triple, one shared `claim_clusters` cluster, a mass function each,
/// and one shared theme. Returns `(member, a, b)`.
async fn seed_pair(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
    let (member, group) = fixture::seed_agent_with_group(pool, "matcher").await;
    let a = fixture::seed_public_claim(pool, member, "public half").await;
    let b = fixture::seed_group_claim(pool, member, group, "private half").await;

    let vec = format!("[{}]", vec!["0.1"; 1536].join(","));
    let entity: Uuid = sqlx::query_scalar(
        "INSERT INTO entities (id, canonical_name, type_top) \
         VALUES (gen_random_uuid(), 'matcher-entity', 'Concept') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("entity");
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) \
         VALUES ('binary-matcher', ARRAY['supported', 'unsupported']) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("frame");
    let centroid = format!("[{}]", vec!["0.05"; 1536].join(","));
    let theme: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_themes (label, centroid) VALUES ('t', $1::vector) RETURNING id",
    )
    .bind(&centroid)
    .fetch_one(pool)
    .await
    .expect("theme");
    let run = Uuid::new_v4();

    for claim in [a, b] {
        fixture::set_claim_embedding(pool, claim, &vec).await;
        sqlx::query("UPDATE claims SET theme_id = $2 WHERE id = $1")
            .bind(claim)
            .bind(theme)
            .execute(pool)
            .await
            .expect("theme id");
        // triples, mass_functions and claim_clusters inherit the claim's
        // tenancy (migration 070), so `b`'s rows are group-private too.
        sqlx::query(
            "INSERT INTO triples (id, claim_id, subject_id, predicate, object_literal, \
                                  confidence, extractor) \
             VALUES (gen_random_uuid(), $1, $2, 'p', 'lit', 0.9, 'test')",
        )
        .bind(claim)
        .bind(entity)
        .execute(pool)
        .await
        .expect("triple");
        sqlx::query(
            "INSERT INTO mass_functions (claim_id, frame_id, masses) \
             VALUES ($1, $2, '{\"0\": 0.8, \"0,1\": 0.2}')",
        )
        .bind(claim)
        .bind(frame)
        .execute(pool)
        .await
        .expect("mass function");
        sqlx::query(
            "INSERT INTO claim_clusters (claim_id, cluster_id, cluster_run_id, \
                                         centroid_distance, second_centroid_dist, \
                                         boundary_ratio, silhouette_score) \
             VALUES ($1, 7, $2, 0.0, 0.0, 0.0, 0.0)",
        )
        .bind(claim)
        .bind(run)
        .execute(pool)
        .await
        .expect("claim_clusters");
    }

    let private_rows: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM triples WHERE claim_id = $1 AND visibility <> 'public') \
              + (SELECT count(*) FROM mass_functions WHERE claim_id = $1 AND visibility <> 'public') \
              + (SELECT count(*) FROM claim_clusters WHERE claim_id = $1 AND visibility <> 'public')",
    )
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("premise");
    assert_eq!(
        private_rows, 3,
        "PREMISE: b's derived rows inherit its private tenancy"
    );
    (member, a, b)
}

async fn features(pool: &PgPool, viewer: &Viewer, a: Uuid, b: Uuid) -> PairFeatureRow {
    let mut conn = pool.acquire().await.expect("acquire");
    MatchFeatureRepository::pair_features(&mut conn, viewer, a, b)
        .await
        .expect("pair_features")
}

/// Everything fires for a viewer who may see both claims.
fn assert_full(f: &PairFeatureRow, who: &str) {
    assert!(
        (f.embed_cosine - 1.0).abs() < 1e-4,
        "{who}: cosine {}",
        f.embed_cosine
    );
    assert_eq!(f.triple_overlap, Some(1.0), "{who}: triples");
    assert_eq!(f.entity_jaccard, Some(1.0), "{who}: entities");
    assert_eq!(f.nbhd_overlap, Some(1.0), "{who}: clusters");
    assert!(f.betp_a.is_some() && f.betp_b.is_some(), "{who}: {f:?}");
    assert_eq!(f.theme_proximity, Some(1.0), "{who}: theme");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_viewer_who_sees_both_claims_gets_every_feature(pool: PgPool) {
    let (member, a, b) = seed_pair(&pool).await;

    let (_scoped, bypass) = fixture::bypass(&pool).await;
    assert_full(&features(&pool, &bypass, a, b).await, "bypass");

    let member_viewer = Viewer::resolve(&pool, member).await.expect("resolve");
    assert_full(&features(&pool, &member_viewer, a, b).await, "member");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_public_viewer_scores_without_the_private_claim(pool: PgPool) {
    let (_member, a, b) = seed_pair(&pool).await;
    let public = fixture::public_viewer(&pool).await;
    let f = features(&pool, &public, a, b).await;

    // Statement 1: b's embedding is unseen, so the cosine is the 0.0 sentinel.
    assert_eq!(f.embed_cosine, 0.0, "{f:?}");
    // Statement 2: a's triple and cluster are seen and b's are not, so each
    // Jaccard is 0 / 1.
    assert_eq!(f.triple_overlap, Some(0.0), "{f:?}");
    assert_eq!(f.entity_jaccard, Some(0.0), "{f:?}");
    assert_eq!(f.nbhd_overlap, Some(0.0), "{f:?}");
    // Statement 4: b's mass function is unseen.
    assert!(f.betp_a.is_some(), "{f:?}");
    assert_eq!(f.betp_b, None, "{f:?}");
    // Statement 5: b's theme id is unseen, so the pair is unthemed.
    assert_eq!(f.theme_proximity, None, "{f:?}");
}
