//! Every edge read behind a cluster run counts edges in force only: a
//! retracted edge (`valid_to` closed) joins nothing, and one whose `valid_to`
//! is still ahead does. One arm per statement of `ClusterRunRepository`, so a
//! statement that loses its test names itself.

mod viewer_fixture;

use epigraph_db::repos::cluster_run::{ClusterRunRepository, NewGraphCluster};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

async fn seed_claim(pool: &PgPool, agent: Uuid, content: &str, level: Option<i32>) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, properties) \
         VALUES ($1, sha256($1::bytea), 0.5, $2, $3) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .bind(level.map_or_else(
        || serde_json::json!({}),
        |l| serde_json::json!({ "level": l }),
    ))
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

/// An edge whose `valid_to` is `ends` from now; `None` leaves it open.
async fn seed_edge(pool: &PgPool, s: Uuid, t: Uuid, rel: &str, ends: Option<&str>) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            valid_from, valid_to) \
         VALUES ($1, 'claim', $2, 'claim', $3, now() - interval '2 days', now() + $4::interval)",
    )
    .bind(s)
    .bind(t)
    .bind(rel)
    .bind(ends)
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {rel} edge: {e}"));
}

const RETRACTED: Option<&str> = Some("-1 day");
const ENDS_LATER: Option<&str> = Some("1 day");

#[sqlx::test(migrations = "../../migrations")]
async fn louvain_edges_are_the_ones_in_force(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "louvain-edges").await;
    let a = seed_claim(&pool, agent, "a", None).await;
    let b = seed_claim(&pool, agent, "b", None).await;
    let c = seed_claim(&pool, agent, "c", None).await;
    seed_edge(&pool, a, b, "SUPPORTS", None).await;
    seed_edge(&pool, b, c, "SUPPORTS", ENDS_LATER).await;
    seed_edge(&pool, a, c, "SUPPORTS", RETRACTED).await;

    let mut got = ClusterRunRepository::louvain_edges(&pool, &["SUPPORTS"])
        .await
        .expect("louvain_edges");
    got.sort_unstable();
    let mut want = vec![(a, b), (b, c)];
    want.sort_unstable();
    assert_eq!(got, want, "the retracted edge a -> c is not read");
}

#[sqlx::test(migrations = "../../migrations")]
async fn inter_cluster_weights_count_edges_in_force(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "cluster-edges").await;
    let a = seed_claim(&pool, agent, "a", None).await;
    let b = seed_claim(&pool, agent, "b", None).await;
    seed_edge(&pool, a, b, "SUPPORTS", ENDS_LATER).await;
    seed_edge(&pool, b, a, "CONTRADICTS", RETRACTED).await;

    let run_id = Uuid::new_v4();
    let clusters: Vec<NewGraphCluster> = ["one", "two"]
        .iter()
        .map(|label| NewGraphCluster {
            id: Uuid::new_v4(),
            label: (*label).to_string(),
            size: 1,
            mean_betp: None,
            dominant_frame_id: None,
        })
        .collect();
    ClusterRunRepository::write_louvain_clusters(
        &pool,
        run_id,
        &clusters,
        false,
        &[(a, clusters[0].id), (b, clusters[1].id)],
        Some(&["SUPPORTS", "CONTRADICTS"]),
    )
    .await
    .expect("write clusters");

    let weights: Vec<i32> =
        sqlx::query_scalar("SELECT weight FROM cluster_edges WHERE run_id = $1")
            .bind(run_id)
            .fetch_all(&pool)
            .await
            .expect("cluster_edges");
    assert_eq!(weights, vec![1], "only the edge in force is counted");
}

#[sqlx::test(migrations = "../../migrations")]
async fn bridges_and_their_paragraphs_need_edges_in_force(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "bridges").await;
    let p1 = seed_claim(&pool, agent, "p1", Some(2)).await;
    let p2 = seed_claim(&pool, agent, "p2", Some(2)).await;
    let p3 = seed_claim(&pool, agent, "p3", Some(2)).await;
    let atom = seed_claim(&pool, agent, "atom", Some(3)).await;
    seed_edge(&pool, p1, atom, "decomposes_to", None).await;
    seed_edge(&pool, p2, atom, "decomposes_to", ENDS_LATER).await;
    seed_edge(&pool, p3, atom, "decomposes_to", RETRACTED).await;

    let viewer = fixture::public_viewer(&pool).await;
    let mut conn = pool.acquire().await.expect("conn");
    let bridges = ClusterRunRepository::bridge_edges(&mut conn, &viewer, 1)
        .await
        .expect("bridge_edges");
    let (lo, hi) = if p1 < p2 { (p1, p2) } else { (p2, p1) };
    assert_eq!(
        bridges
            .iter()
            .map(|b| (b.para_a, b.para_b, b.weight))
            .collect::<Vec<_>>(),
        vec![(lo, hi, 1)],
        "p3 shares the atom only through a retracted edge"
    );

    let mut paragraphs = ClusterRunRepository::bridge_paragraphs(&mut conn, &viewer)
        .await
        .expect("bridge_paragraphs");
    paragraphs.sort_unstable();
    assert_eq!(
        paragraphs,
        vec![lo, hi],
        "a paragraph whose only atom edge is retracted is not a node"
    );
}
