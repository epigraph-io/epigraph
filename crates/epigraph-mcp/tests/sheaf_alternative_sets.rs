//! The sheaf tools tell competition between alternatives from an obstruction.
//!
//! Two routes to one goal, joined by `alternative_of`, contradict each other.
//! Route A has evidence at Bel 0.9, a floor of 0.8 * 0.9 = 0.72, and its rival
//! holds it at Bel 0.1: a shortfall of 0.62. Beside them sits the same shape
//! WITHOUT the link, the control: an ordinary dispute, still reported.
//! The rule is `epigraph_engine::alternative_competition`'s, whose unit tests
//! cover its edges; this pins that the TOOLS load the sets and return the list.

mod common;
#[path = "viewer_fixture.rs"]
mod fixture;

use common::{build_test_server, seed_agent};
use epigraph_mcp::tools::sheaf::{check_sheaf_consistency, sheaf_cohomology};
use epigraph_mcp::types::{CheckSheafConsistencyParams, SheafCohomologyParams};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// A public, current claim with an explicit belief interval and
/// BetP = (bel + pl) / 2.
async fn claim(pool: &PgPool, bel: f64, pl: f64) -> Uuid {
    let agent = seed_agent(pool).await;
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, \
                             belief, plausibility, pignistic_prob, is_current, labels) \
         VALUES ($1, $2, $3, $4, 0.5, $5, $6, $7, true, ARRAY[]::text[])",
    )
    .bind(id)
    .bind(format!("sheaf alternative set probe {id}"))
    .bind(&hash)
    .bind(agent)
    .bind(bel)
    .bind(pl)
    .bind((bel + pl) / 2.0)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn edge(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, properties) \
         VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', $3, '{}'::jsonb)",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .execute(pool)
    .await
    .expect("insert edge");
}

/// Evidence, a route it supports, and the claim contradicting that route.
async fn dispute(pool: &PgPool) -> [Uuid; 3] {
    let evidence = claim(pool, 0.9, 0.9).await;
    let route = claim(pool, 0.1, 0.6).await;
    let rival = claim(pool, 0.4, 0.7).await;
    edge(pool, evidence, route, "supports").await;
    edge(pool, rival, route, "contradicts").await;
    [evidence, route, rival]
}

#[sqlx::test(migrations = "../../migrations")]
async fn cohomology_lists_rival_competition_apart_from_obstructions(pool: PgPool) {
    let [evidence, route, rival] = dispute(&pool).await;
    edge(&pool, rival, route, "alternative_of").await;
    let [other_evidence, disputed, _] = dispute(&pool).await;

    let out = sheaf_cohomology(
        &build_test_server(pool.clone()),
        &fixture::public_viewer(&pool).await,
        SheafCohomologyParams {
            threshold: Some(0.05),
        },
    )
    .await
    .expect("sheaf_cohomology");
    let body = common::first_text(&out);

    let obstructions = body["obstructions"].as_array().expect("obstructions");
    assert_eq!(obstructions.len(), 1, "{obstructions:?}");
    assert_eq!(obstructions[0]["source_id"], other_evidence.to_string());
    assert_eq!(obstructions[0]["target_id"], disputed.to_string());
    assert_eq!(body["obstruction_count"], 1);
    assert!((body["h1"].as_f64().expect("h1") - 0.62).abs() < 1e-9);
    assert_eq!(body["edge_count"], 4, "every edge is still counted");
    assert_eq!(body["alternative_competition_count"], 1);
    let listed = &body["alternative_competition"][0];
    assert_eq!(listed["source_id"], evidence.to_string());
    assert_eq!(listed["target_id"], route.to_string());
    assert_eq!(listed["relationship"], "supports");
    assert_eq!(listed["rival_ids"], json!([rival]));
    assert!((listed["shortfall"].as_f64().expect("shortfall") - 0.62).abs() < 1e-9);
}

#[sqlx::test(migrations = "../../migrations")]
async fn consistency_lists_rival_competition_apart_from_sections(pool: PgPool) {
    let [_, route, rival] = dispute(&pool).await;
    edge(&pool, rival, route, "alternative_of").await;
    let [_, disputed, _] = dispute(&pool).await;

    let params = json!({"min_radius": 0.1, "limit": 10});
    let params: CheckSheafConsistencyParams = serde_json::from_value(params).expect("params");
    let out = check_sheaf_consistency(
        &build_test_server(pool.clone()),
        &fixture::public_viewer(&pool).await,
        params,
    )
    .await
    .expect("check_sheaf_consistency");
    let body = common::first_text(&out);

    let sections = body["sections"].as_array().expect("sections");
    let flagged: Vec<&Value> = sections.iter().map(|s| &s["node_id"]).collect();
    assert_eq!(flagged, vec![&json!(disputed)]);
    assert_eq!(body["alternative_competition_count"], 1);
    let listed = &body["alternative_competition"][0];
    assert_eq!(listed["node_id"], route.to_string());
    assert_eq!(listed["rival_ids"], json!([rival]));
    assert!((listed["shortfall"].as_f64().expect("shortfall") - 0.62).abs() < 1e-9);
}
