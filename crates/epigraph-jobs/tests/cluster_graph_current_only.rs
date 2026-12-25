//! The nightly Louvain run (`cluster_graph::runner::run_clustering`) clusters
//! CURRENT claims only (backlog c6a964f8's review of its full-table scan).
//!
//! Its node read (`ClusterRunRepository::louvain_claim_nodes`) used to select
//! every claim. A superseded claim (`is_current = false`) therefore became a
//! node: it got a membership row, counted toward its cluster's stored `size`
//! and `mean_betp`, and its edges counted toward `cluster_edges`. Every reader
//! of a run already drops non-current members (`graph_view.rs` joins
//! `c.is_current`), so the stored aggregates disagreed with what any reader
//! shows. The writer now filters with the same spelling.

use epigraph_jobs::cluster_graph::runner::{run_clustering, RunConfig};
use sqlx::PgPool;
use uuid::Uuid;

async fn seed_agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'cluster-current-only', 'system', \
                 ARRAY['test']) \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent")
}

async fn seed_claim(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, pignistic_prob) \
         VALUES ($1, sha256($1::bytea), 0.5, $2, 0.5) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

async fn seed_edge(pool: &PgPool, s: Uuid, t: Uuid, rel: &str) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3)",
    )
    .bind(s)
    .bind(t)
    .bind(rel)
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {rel} edge: {e}"));
}

/// Two current cliques make a real (non-degraded) run. A superseded claim is
/// wired by SUPPORTS edges into clique A and by a CONTRADICTS edge into
/// clique B, and carries a pignistic probability far from the cliques' 0.5.
/// It must not be a member of the run, must not count toward clique A's
/// `size` or `mean_betp`, and its edge into clique B must not become an
/// inter-cluster edge.
#[sqlx::test(migrations = "../../migrations")]
async fn a_superseded_claim_is_not_a_node_of_the_louvain_run(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let mut a = Vec::new();
    let mut b = Vec::new();
    for i in 0..3 {
        a.push(seed_claim(&pool, agent, &format!("clique-a-{i}")).await);
        b.push(seed_claim(&pool, agent, &format!("clique-b-{i}")).await);
    }
    for (s, t) in [(a[0], a[1]), (a[0], a[2]), (a[1], a[2])] {
        seed_edge(&pool, s, t, "SUPPORTS").await;
    }
    for (s, t) in [(b[0], b[1]), (b[0], b[2]), (b[1], b[2])] {
        seed_edge(&pool, s, t, "SUPPORTS").await;
    }

    let retired = seed_claim(&pool, agent, "superseded-into-clique-a").await;
    sqlx::query("UPDATE claims SET is_current = false, pignistic_prob = 0.95 WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire the claim");
    for t in &a {
        seed_edge(&pool, retired, *t, "SUPPORTS").await;
    }
    seed_edge(&pool, retired, b[0], "CONTRADICTS").await;

    let summary = run_clustering(
        &pool,
        &RunConfig {
            resolution: 1.0,
            retain_runs: 3,
        },
    )
    .await
    .expect("run_clustering");
    assert!(!summary.degraded, "two cliques are real structure");
    assert_eq!(summary.cluster_count, 2, "one cluster per clique");

    let retired_memberships: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM claim_cluster_membership WHERE run_id = $1 AND claim_id = $2",
    )
    .bind(summary.run_id)
    .bind(retired)
    .fetch_one(&pool)
    .await
    .expect("membership of the retired claim");
    assert_eq!(
        retired_memberships, 0,
        "a superseded claim is not a member of the run"
    );

    let members: i64 =
        sqlx::query_scalar("SELECT count(*) FROM claim_cluster_membership WHERE run_id = $1")
            .bind(summary.run_id)
            .fetch_one(&pool)
            .await
            .expect("members");
    assert_eq!(members, 6, "exactly the six current claims are members");

    let (size, mean_betp): (i32, Option<f64>) = sqlx::query_as(
        "SELECT gc.size, gc.mean_betp FROM graph_clusters gc \
          WHERE gc.run_id = $1 AND gc.id = (SELECT cluster_id FROM claim_cluster_membership \
                                             WHERE run_id = $1 AND claim_id = $2)",
    )
    .bind(summary.run_id)
    .bind(a[0])
    .fetch_one(&pool)
    .await
    .expect("clique A's cluster");
    assert_eq!(
        size, 3,
        "clique A's stored size counts its current members only"
    );
    let mean = mean_betp.expect("clique A has pignistic probabilities");
    assert!(
        (mean - 0.5).abs() < 1e-9,
        "clique A's stored mean_betp is its current members' 0.5, not pulled up by the \
         superseded claim's 0.95: {mean}"
    );

    let bridges: i64 = sqlx::query_scalar("SELECT count(*) FROM cluster_edges WHERE run_id = $1")
        .bind(summary.run_id)
        .fetch_one(&pool)
        .await
        .expect("cluster_edges");
    assert_eq!(
        bridges, 0,
        "the only edge between the cliques leaves the superseded claim, so there is none"
    );
}

/// A sealed claim is not a node of the Louvain run (backlog 06cdffaa): the
/// seal takes it off the graph map and the next run does not put it back. An
/// unsealed claim beside it is placed; so is the claim itself once its
/// `claim_encryption` row is gone, as an unseal leaves it.
///
/// Verified to fail: without the node read's `claim_encryption` test, the
/// first run gives the sealed claim a membership row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claim_is_not_a_node_of_the_louvain_run(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let sealed = seed_claim(&pool, agent, "sealed").await;
    let open = seed_claim(&pool, agent, "open").await;
    let group: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (did_key, public_key, kind, display_name) \
         VALUES ('did:test:' || gen_random_uuid()::text, sha256(gen_random_uuid()::text::bytea), \
                 'team', 'louvain seal') \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("seed a group");
    for statement in [
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active')",
        "UPDATE claims SET owner_group_id = $1, visibility = 'group' WHERE content = 'sealed'",
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, encrypted_content) \
         SELECT id, $1, 0, 'fully_private', decode('0badc0de', 'hex') \
           FROM claims WHERE content = 'sealed'",
    ] {
        sqlx::query(statement)
            .bind(group)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("seal the claim: {e}"));
    }

    let members = || async {
        let run = run_clustering(
            &pool,
            &RunConfig {
                resolution: 1.0,
                retain_runs: 3,
            },
        )
        .await
        .expect("run_clustering");
        let mut ids: Vec<Uuid> =
            sqlx::query_scalar("SELECT claim_id FROM claim_cluster_membership WHERE run_id = $1")
                .bind(run.run_id)
                .fetch_all(&pool)
                .await
                .expect("the run's members");
        ids.sort();
        ids
    };
    assert_eq!(members().await, vec![open], "only the unsealed claim");

    sqlx::query("DELETE FROM claim_encryption WHERE claim_id = $1")
        .bind(sealed)
        .execute(&pool)
        .await
        .expect("unseal");
    let mut both = vec![open, sealed];
    both.sort();
    assert_eq!(members().await, both, "an unsealed claim is placed again");
}
