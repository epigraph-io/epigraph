//! The per-theme neighbourhood pass reads current claims and edges in force.
//! A superseded claim keeps its `theme_id`, and a retracted edge keeps its row
//! with `valid_to` closed, so each read has to say so itself.

use epigraph_jobs::cluster_graph::neighborhood::{run_theme_neighborhoods, Config};
use sqlx::PgPool;
use uuid::Uuid;

async fn seed_theme(pool: &PgPool) -> (Uuid, Uuid) {
    let agent = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'neighbourhood-in-force', 'system', \
                 ARRAY['test']) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent");
    let theme = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claim_themes (id, label, description, claim_count) \
         VALUES ($1, 'theme', 'neighbourhood in-force fixture', 0)",
    )
    .bind(theme)
    .execute(pool)
    .await
    .expect("seed theme");
    (agent, theme)
}

async fn seed_atom(pool: &PgPool, agent: Uuid, theme: Uuid, content: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, pignistic_prob, theme_id) \
         VALUES ($1, sha256($1::bytea), 0.5, $2, 0.5, $3) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .bind(theme)
    .fetch_one(pool)
    .await
    .expect("seed atom")
}

async fn seed_supports(pool: &PgPool, s: Uuid, t: Uuid, retracted: bool) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            valid_from, valid_to) \
         VALUES ($1, 'claim', $2, 'claim', 'SUPPORTS', now() - interval '2 days', \
                 CASE WHEN $3 THEN now() - interval '1 day' END)",
    )
    .bind(s)
    .bind(t)
    .bind(retracted)
    .execute(pool)
    .await
    .expect("seed edge");
}

/// Louvain on every theme, however small.
async fn run(pool: &PgPool, theme: Uuid) -> Uuid {
    let run_id = Uuid::new_v4();
    // `graph_neighborhoods.run_id` references it, and the pass logs a failing
    // theme instead of returning its error.
    sqlx::query(
        "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded) VALUES ($1, 0, false)",
    )
    .bind(run_id)
    .execute(pool)
    .await
    .expect("run row");
    run_theme_neighborhoods(
        pool,
        run_id,
        &Config {
            resolution: 1.0,
            skip_threshold_nodes: 0,
            skip_threshold_edges: 0,
        },
        Some(&[theme]),
    )
    .await
    .expect("neighbourhood pass");
    run_id
}

async fn neighborhood_of(pool: &PgPool, run_id: Uuid, claim: Uuid) -> Option<Uuid> {
    sqlx::query_scalar(
        "SELECT neighborhood_id FROM claim_neighborhood_membership \
         WHERE run_id = $1 AND claim_id = $2",
    )
    .bind(run_id)
    .bind(claim)
    .fetch_optional(pool)
    .await
    .expect("membership")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_superseded_claim_gets_no_neighbourhood(pool: PgPool) {
    let (agent, theme) = seed_theme(&pool).await;
    let live = seed_atom(&pool, agent, theme, "live").await;
    let retired = seed_atom(&pool, agent, theme, "retired").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire");

    let run_id = run(&pool, theme).await;
    assert!(
        neighborhood_of(&pool, run_id, live).await.is_some(),
        "the current claim is placed, so the pass ran"
    );
    assert_eq!(
        neighborhood_of(&pool, run_id, retired).await,
        None,
        "a superseded claim is not an atom of its theme"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_retracted_edge_does_not_join_two_claims(pool: PgPool) {
    let (agent, theme) = seed_theme(&pool).await;
    let a = seed_atom(&pool, agent, theme, "a").await;
    let b = seed_atom(&pool, agent, theme, "b").await;
    let c = seed_atom(&pool, agent, theme, "c").await;
    seed_supports(&pool, a, b, false).await;
    seed_supports(&pool, b, c, true).await;

    let run_id = run(&pool, theme).await;
    let of_a = neighborhood_of(&pool, run_id, a).await.expect("a placed");
    let of_b = neighborhood_of(&pool, run_id, b).await.expect("b placed");
    let of_c = neighborhood_of(&pool, run_id, c).await.expect("c placed");
    assert_eq!(of_a, of_b, "an edge in force joins its claims");
    assert_ne!(of_b, of_c, "c hangs on a retracted edge only");
}

/// The weight between two neighbourhoods, isolated from the read above: the
/// two cliques stay apart whether or not the retracted cross edge is read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retracted_edge_adds_no_weight_between_neighbourhoods(pool: PgPool) {
    let (agent, theme) = seed_theme(&pool).await;
    let mut m = Vec::new();
    for i in 0..6 {
        m.push(seed_atom(&pool, agent, theme, &format!("m{i}")).await);
    }
    for (s, t) in [(0, 1), (1, 2), (2, 0), (3, 4), (4, 5), (5, 3)] {
        seed_supports(&pool, m[s], m[t], false).await;
    }
    seed_supports(&pool, m[0], m[3], true).await;

    let run_id = run(&pool, theme).await;
    assert_ne!(
        neighborhood_of(&pool, run_id, m[0]).await,
        neighborhood_of(&pool, run_id, m[3]).await,
        "the cliques are two neighbourhoods"
    );
    let weights: i64 =
        sqlx::query_scalar("SELECT count(*) FROM neighborhood_edges WHERE run_id = $1")
            .bind(run_id)
            .fetch_one(&pool)
            .await
            .expect("neighborhood_edges");
    assert_eq!(weights, 0, "the only edge between them is retracted");
}
