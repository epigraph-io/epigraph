//! `EvidenceRepository::search_figure_claims_by_embedding` (backlog c5f3bf83)
//! on the HNSW index, its `is_current` exclusion, and its CLAIM-side viewer
//! predicate on a privileged pool.
//!
//! The other tenancy arms are pinned elsewhere: a hidden figure row on a
//! public claim by `hidden_evidence_read_probe.rs`, and a group-private
//! claim's figure on the app role (RLS live) by
//! `epigraph-api/tests/sketch_search_app_role.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{EvidenceRepository, Viewer};
use sqlx::PgPool;
use uuid::Uuid;

/// Non-figure rows nearer the query than the figure: twice pgvector's
/// default `hnsw.ef_search` of 40.
const NEARER: usize = 80;

/// A unit vector at `deg` degrees in the dim-0/dim-1 plane. Rows on one arc
/// give a well-connected HNSW graph (as in `claim_search_by_embedding_scope.rs`).
fn vec_angle(deg: f64) -> String {
    let (s, c) = deg.to_radians().sin_cos();
    let mut v: Vec<String> = vec!["0.0".to_string(); 1536];
    v[0] = format!("{c:.6}");
    v[1] = format!("{s:.6}");
    format!("[{}]", v.join(","))
}

/// An embedded evidence row of `evidence_type` on `claim`. No caption and no
/// image bytes: migration 349 refuses either on a figure without a paper
/// whose licence permits retention.
async fn seed_evidence(pool: &PgPool, claim: Uuid, evidence_type: &str, vector: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO evidence (id, claim_id, evidence_type, content_hash, properties, embedding) \
         VALUES ($1, $2, $3, $4, $5, $6::vector)",
    )
    .bind(id)
    .bind(claim)
    .bind(evidence_type)
    .bind(id.as_bytes().repeat(2))
    .bind(serde_json::json!({ "type": evidence_type, "figure_id": "Fig. 1" }))
    .bind(vector)
    .execute(pool)
    .await
    .expect("seed evidence");
    id
}

async fn force_index_plans(conn: &mut sqlx::PgConnection) {
    for s in [
        "SET enable_seqscan = off",
        "SET enable_bitmapscan = off",
        "SET enable_sort = off",
    ] {
        sqlx::query(s).execute(&mut *conn).await.expect(s);
    }
}

/// Index scans this session has made on `idx_evidence_embedding`, read inside
/// the caller's transaction.
async fn hnsw_scans(conn: &mut sqlx::PgConnection) -> i64 {
    sqlx::query_scalar(
        "SELECT COALESCE(pg_stat_get_xact_numscans('idx_evidence_embedding'::regclass), 0)::bigint",
    )
    .fetch_one(&mut *conn)
    .await
    .expect("pg_stat_get_xact_numscans")
}

/// The figure lies beyond the first `ef_search` window of an index scan: 80
/// non-figure rows are nearer the query. A plain HNSW scan yields 40 rows,
/// all of them filtered out by `evidence_type = 'figure'`, and the answer is
/// empty; the iterative scan (or the exact retry) must still find it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_figure_past_the_ef_search_window_is_still_found(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "figure-hnsw").await;
    let crowd = fixture::seed_public_claim(&pool, agent, "observations near the query").await;
    for i in 0..NEARER {
        seed_evidence(&pool, crowd, "observation", &vec_angle(0.25 * i as f64)).await;
    }
    let figured = fixture::seed_public_claim(&pool, agent, "a figure claim").await;
    let figure = seed_evidence(&pool, figured, "figure", &vec_angle(45.0)).await;
    let viewer = fixture::public_viewer(&pool).await;

    let mut conn = pool.acquire().await.expect("acquire");
    force_index_plans(&mut conn).await;

    // CALIBRATION: under these settings a plain kNN over evidence is served by
    // the HNSW index and stops at the default ef_search window.
    use sqlx::Connection;
    let mut outer = conn.begin().await.expect("BEGIN");
    let before = hnsw_scans(&mut outer).await;
    let plain: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM (SELECT e.id FROM evidence e WHERE e.embedding IS NOT NULL \
         ORDER BY e.embedding <=> '{}'::vector LIMIT 1000) s",
        vec_angle(0.0)
    ))
    .fetch_one(&mut *outer)
    .await
    .expect("plain kNN");
    assert!(
        hnsw_scans(&mut outer).await > before,
        "CALIBRATION: the plain kNN must use idx_evidence_embedding"
    );
    assert_eq!(
        plain, 40,
        "CALIBRATION: a plain index scan stops at hnsw.ef_search (40) rows"
    );

    let hits = EvidenceRepository::search_figure_claims_by_embedding(
        &mut outer,
        &viewer,
        &vec_angle(0.0),
        1,
    )
    .await
    .expect("figure search");
    let ef: String = sqlx::query_scalar("SHOW hnsw.ef_search")
        .fetch_one(&mut *outer)
        .await
        .expect("SHOW hnsw.ef_search");
    outer.rollback().await.expect("ROLLBACK");

    assert_eq!(
        hits.iter().map(|h| h.evidence_id).collect::<Vec<_>>(),
        vec![figure],
        "the figure beyond the first ef_search window must be found: {hits:?}"
    );
    assert_eq!(hits[0].claim_id, figured);
    assert_eq!(
        ef, "40",
        "the call's SET LOCAL settings must not leak into the caller's transaction"
    );
}

/// A figure on a claim that is no longer current is not an answer, even at
/// similarity 1.0.
#[sqlx::test(migrations = "../../migrations")]
async fn a_figure_of_a_retired_claim_is_not_returned(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "figure-retired").await;
    let retired = fixture::seed_public_claim(&pool, agent, "a retired figure claim").await;
    seed_evidence(&pool, retired, "figure", &vec_angle(0.0)).await;
    let live = fixture::seed_public_claim(&pool, agent, "a live figure claim").await;
    seed_evidence(&pool, live, "figure", &vec_angle(30.0)).await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire the claim");
    let viewer = fixture::public_viewer(&pool).await;

    let mut conn = pool.acquire().await.expect("acquire");
    let hits = EvidenceRepository::search_figure_claims_by_embedding(
        &mut conn,
        &viewer,
        &vec_angle(0.0),
        10,
    )
    .await
    .expect("figure search");
    let claims: Vec<Uuid> = hits.iter().map(|h| h.claim_id).collect();
    assert_eq!(
        claims,
        vec![live],
        "only the current claim answers (calibration: it is found at all)"
    );
}

/// A PUBLIC figure row on a group-private claim, read on the superuser pool
/// (RLS bypassed): only the in-query claim predicate keeps the claim's
/// content from a non-member. A new evidence row inherits its claim's tenancy
/// (migration 070) and a claim re-own propagates to its evidence, so the
/// fixture hides the claim, re-publishes the figure row on its own, and
/// asserts that state before the read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_figure_of_a_private_claim_is_withheld_from_a_stranger(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "figure-claim-owner").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "figure-claim-stranger").await;
    let claim = fixture::seed_public_claim(&pool, owner, "a private figure claim").await;
    let figure = seed_evidence(&pool, claim, "figure", &vec_angle(0.0)).await;
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(group)
        .execute(&pool)
        .await
        .expect("hide the claim");
    // The re-own propagates to the claim's evidence (`epigraph_propagate_tenancy`);
    // re-publish the figure row alone, so only the claim is private.
    sqlx::query("UPDATE evidence SET visibility = 'public', owner_group_id = $2 WHERE id = $1")
        .bind(figure)
        .bind(fixture::world_group(&pool).await)
        .execute(&pool)
        .await
        .expect("re-publish the figure row");
    let (claim_vis, evidence_vis): (String, String) = sqlx::query_as(
        "SELECT c.visibility::text, e.visibility::text \
           FROM evidence e JOIN claims c ON c.id = e.claim_id WHERE e.id = $1",
    )
    .bind(figure)
    .fetch_one(&pool)
    .await
    .expect("read the tenancy back");
    assert_eq!(
        (claim_vis.as_str(), evidence_vis.as_str()),
        ("group", "public"),
        "CALIBRATION: a public figure row on a group-private claim"
    );

    let mut conn = pool.acquire().await.expect("acquire");
    let owner_viewer = Viewer::resolve(&pool, owner).await.expect("resolve");
    let stranger_viewer = Viewer::resolve(&pool, stranger).await.expect("resolve");
    let mut found = Vec::new();
    for viewer in [&owner_viewer, &stranger_viewer] {
        let hits = EvidenceRepository::search_figure_claims_by_embedding(
            &mut conn,
            viewer,
            &vec_angle(0.0),
            10,
        )
        .await
        .expect("figure search");
        found.push(hits.iter().any(|h| h.claim_id == claim));
    }
    assert!(found[0], "CALIBRATION: the owner finds its claim's figure");
    assert!(
        !found[1],
        "a stranger must not read a private claim through its public figure"
    );
}
