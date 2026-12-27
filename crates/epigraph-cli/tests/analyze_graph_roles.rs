//! `analyze_graph`'s claim load is role-aware (backlog fe1cdcdf).
//!
//! The report prints a claim's cached `truth_value` as its belief and loads
//! claims belief-ordered. A compound's cache is a fold of its own BBAs, not a
//! belief, so it is loaded with no belief and after every non-compound, while
//! it stays in the claim set the reasoning engine reads for structure.
//!
//! The last two tests run the binary: it reasons over the edges in force, and
//! its counts are the graph's.

mod viewer_fixture;

use epigraph_cli::analyze_graph::{belief_label, load_claims};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

/// The report `analyze_graph` prints for the test's database.
async fn report(pool: &PgPool) -> String {
    let url = fixture::database_url_for(pool).await;
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_analyze_graph"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", &url)
        .env("MAINTENANCE_DATABASE_URL", &url)
        .current_dir(std::env::temp_dir())
        .output()
        .expect("run analyze_graph");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf-8 report")
}

async fn agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'analyze-graph', 'system') \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent")
}

/// A claim-to-claim edge; `valid_to` is an offset from now (`None`: open).
async fn edge(pool: &PgPool, from: Uuid, to: Uuid, relationship: &str, valid_to: Option<&str>) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            valid_to) \
         VALUES ($1, 'claim', $2, 'claim', $3, now() + $4::interval)",
    )
    .bind(from)
    .bind(to)
    .bind(relationship)
    .bind(valid_to)
    .execute(pool)
    .await
    .expect("seed edge");
}

async fn claim(pool: &PgPool, agent: Uuid, what: &str, truth: f64) -> Uuid {
    let content = format!("{what} {}", Uuid::new_v4());
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, visibility, \
                             owner_group_id) \
         VALUES ($1, sha256($1::bytea), $2, $3, 'public', $4) RETURNING id",
    )
    .bind(&content)
    .bind(truth)
    .bind(agent)
    .bind(fixture::world_group(pool).await)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_compound_is_loaded_with_no_belief_and_after_the_atoms(pool: PgPool) {
    let agent = agent(&pool).await;
    let compound = claim(&pool, agent, "compound", 0.95).await;
    let leaf = claim(&pool, agent, "leaf", 0.4).await;
    let atom = claim(&pool, agent, "atom", 0.6).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
    )
    .bind(compound)
    .bind(leaf)
    .execute(&pool)
    .await
    .expect("seed decomposes_to");

    let claims = load_claims(&pool).await.expect("load_claims");
    let mine: Vec<(Uuid, Option<f64>)> = claims
        .iter()
        .filter(|c| [compound, leaf, atom].contains(&c.id))
        .map(|c| (c.id, c.belief))
        .collect();
    assert_eq!(
        mine,
        vec![(atom, Some(0.6)), (leaf, Some(0.4)), (compound, None)],
        "non-compounds by truth DESC, then the compound with no belief"
    );
    assert_eq!(belief_label(None), "cmpd");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_report_reads_the_edges_in_force_and_counts_every_isolated_claim(pool: PgPool) {
    let agent = agent(&pool).await;
    let target = claim(&pool, agent, "target", 0.5).await;
    let supporter = claim(&pool, agent, "supporter", 0.6).await;
    let refuter = claim(&pool, agent, "refuter", 0.6).await;
    edge(&pool, supporter, target, "supports", None).await;
    edge(&pool, refuter, target, "refutes", Some("-1 hour")).await;

    let closed = report(&pool).await;
    assert!(closed.contains("Loaded 1 edges"), "{closed}");
    assert!(closed.contains("No contradictions detected."), "{closed}");
    // Everything but the supporter and its target has no edge in force.
    let claims: i64 = sqlx::query_scalar("SELECT count(*) FROM claims")
        .fetch_one(&pool)
        .await
        .expect("count claims");
    let isolated = |n: i64| format!("  + {n} isolated claim(s) (no edges)\n");
    assert!(closed.contains(&isolated(claims - 2)), "{closed}");

    // An end still ahead is in force: the same pair now contradicts.
    edge(&pool, refuter, target, "refutes", Some("1 hour")).await;
    claim(&pool, agent, "alone", 0.5).await;
    claim(&pool, agent, "alone too", 0.5).await;
    let open = report(&pool).await;
    assert!(open.contains("Loaded 2 edges"), "{open}");
    assert!(open.contains("Found 1 contradiction(s)"), "{open}");
    assert!(open.contains(&isolated(claims - 1)), "{open}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_report_of_a_graph_with_no_claims_prints_numbers(pool: PgPool) {
    let claims: i64 = sqlx::query_scalar("SELECT count(*) FROM claims")
        .fetch_one(&pool)
        .await
        .expect("count claims");
    assert_eq!(claims, 0, "a freshly migrated database holds no claim");
    let empty = report(&pool).await;
    assert!(
        empty.contains("Claims in contradictions:     0 (0.0%)"),
        "{empty}"
    );
}
