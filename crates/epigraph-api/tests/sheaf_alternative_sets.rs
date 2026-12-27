//! The HTTP sheaf reads tell competition between alternatives from an obstruction.
//!
//! Two routes to one goal, joined by `alternative_of`, contradict each other.
//! Route A has evidence at Bel 0.9, a floor of 0.8 * 0.9 = 0.72, and its rival
//! holds it at Bel 0.1: a shortfall of 0.62. Beside them sits the same shape
//! WITHOUT the link, the control: an ordinary dispute, still reported.
//! The rule is `epigraph_engine::alternative_competition`'s, whose unit tests
//! cover its edges; this pins that the ROUTES load the sets and return the list.
//! The MCP twin is `crates/epigraph-mcp/tests/sheaf_alternative_sets.rs`.

#![cfg(feature = "db")]

mod viewer_fixture;

use axum::extract::{Query, State};
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::computation::{sheaf_cohomology, sheaf_consistency};
use epigraph_api::state::{ApiConfig, AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{downgraded_pool, public_viewer, scoped_pool};

async fn state(pool: &PgPool) -> AppState {
    let mut state = AppState::with_db(
        downgraded_pool(pool, "epigraph_app").await,
        ApiConfig::default(),
    );
    state.scoped = Some(scoped_pool(pool).await);
    state
}

async fn agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, created_at, updated_at) \
         VALUES ($1, sha256($1::text::bytea), NOW(), NOW())",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("agent");
    id
}

/// A public, current claim with belief interval [bel, pl] and BetP its midpoint.
async fn claim(pool: &PgPool, bel: f64, pl: f64) -> Uuid {
    let author = agent(pool).await;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, \
                             belief, plausibility, pignistic_prob, is_current) \
         VALUES ($1, $2, sha256($2::bytea), $3, 0.5, $4, $5, $6, true)",
    )
    .bind(id)
    .bind(format!("api sheaf alternative set probe {id}"))
    .bind(author)
    .bind(bel)
    .bind(pl)
    .bind((bel + pl) / 2.0)
    .execute(pool)
    .await
    .expect("claim");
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
    .expect("edge");
}

/// Evidence, a route it supports, and the claim contradicting that route.
async fn dispute(pool: &PgPool) -> [Uuid; 3] {
    dispute_over(pool, 0.1, 0.6).await
}

/// [`dispute`] over a route held at [bel, pl].
async fn dispute_over(pool: &PgPool, bel: f64, pl: f64) -> [Uuid; 3] {
    let evidence = claim(pool, 0.9, 0.9).await;
    let route = claim(pool, bel, pl).await;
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

    let query = serde_json::from_value(json!({"threshold": 0.05})).expect("query");
    let body = sheaf_cohomology(
        ViewerExtractor(public_viewer(&pool).await),
        State(state(&pool).await),
        Query(query),
    )
    .await
    .expect("sheaf_cohomology serves")
    .0;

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
    for (field, value) in [
        ("shortfall", 0.62),
        ("strongest_rival_disbelief", 0.36),
        ("claim_disbelief", 0.4),
    ] {
        let got = listed[field].as_f64().expect(field);
        assert!((got - value).abs() < 1e-9, "{field}: {got}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn consistency_lists_rival_competition_apart_from_sections(pool: PgPool) {
    let [_, route, rival] = dispute(&pool).await;
    edge(&pool, rival, route, "alternative_of").await;
    let [_, disputed, _] = dispute(&pool).await;
    // Two smaller competitions, one more under `min_radius`, and a dispute
    // whose `alternative_of` link has lapsed.
    let [_, second, second_rival] = dispute_over(&pool, 0.3, 0.6).await;
    edge(&pool, second_rival, second, "alternative_of").await;
    for (bel, pl) in [(0.4, 0.6), (0.65, 0.9)] {
        let [_, route, rival] = dispute_over(&pool, bel, pl).await;
        edge(&pool, rival, route, "alternative_of").await;
    }
    let [_, lapsed, lapsed_rival] = dispute_over(&pool, 0.2, 0.6).await;
    edge(&pool, lapsed_rival, lapsed, "alternative_of").await;
    sqlx::query(
        "UPDATE edges SET valid_to = now() - interval '1 day' \
          WHERE source_id = $1 AND relationship = 'alternative_of'",
    )
    .bind(lapsed_rival)
    .execute(&pool)
    .await
    .expect("lapse the link");

    let query = serde_json::from_value(json!({"min_radius": 0.1, "limit": 2})).expect("query");
    let body = sheaf_consistency(
        ViewerExtractor(public_viewer(&pool).await),
        State(state(&pool).await),
        Query(query),
    )
    .await
    .expect("sheaf_consistency serves")
    .0;

    let sections = body["sections"].as_array().expect("sections");
    let flagged: Vec<&Value> = sections.iter().map(|s| &s["node_id"]).collect();
    assert_eq!(flagged, vec![&json!(disputed), &json!(lapsed)]);
    assert_eq!(body["alternative_competition_count"], 3);
    let nodes: Vec<&Value> = body["alternative_competition"]
        .as_array()
        .expect("competition")
        .iter()
        .map(|c| &c["node_id"])
        .collect();
    assert_eq!(nodes, vec![&json!(route), &json!(second)]);
    let listed = &body["alternative_competition"][0];
    assert_eq!(listed["node_id"], route.to_string());
    assert_eq!(listed["rival_ids"], json!([rival]));
    for (field, value) in [
        ("shortfall", 0.62),
        ("strongest_rival_disbelief", 0.36),
        ("claim_disbelief", 0.4),
    ] {
        let got = listed[field].as_f64().expect(field);
        assert!((got - value).abs() < 1e-9, "{field}: {got}");
    }
}
