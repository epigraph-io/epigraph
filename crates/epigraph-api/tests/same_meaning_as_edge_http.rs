//! `POST /api/v1/edges` and the equivalence pair (backlog c64875db).
//!
//! `SAME_MEANING_AS` is the belief-neutral IDENTITY link: the two claims say
//! the same thing and both stay current. The lower-case `equivalent_to` is
//! EVIDENCE of equivalence, which the `edges_auto_factor` trigger turns into an
//! `evidential_support` BP factor. The legacy `EQUIVALENT_TO` spelling of the
//! identity link differed from the evidential one only by case, so new writes
//! of it are refused by name, with a pointer to both choices, and nothing is
//! written; existing rows are kept and the graph view still lists them as the
//! identity link, beside the new `SAME_MEANING_AS` rows.
//!
//! The HTTP twin of MCP
//! `link_epistemic_smoke.rs::same_meaning_as_edge_is_created_without_belief_or_bp_factor`
//! and `every_spelling_of_equivalent_to_is_refused_with_both_choices`. Every
//! zero is calibrated by a positive control on a parallel pair, as
//! `qualifies_edge_http.rs` does.

mod viewer_fixture;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{AuthContext, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::edges::{create_edge, CreateEdgeRequest, CreateEdgeResponse};
use epigraph_api::routes::graph::{expand as communities_expand, ExpandParams};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_core::edge::relationships::EQUIVALENT_TO_NOT_WRITTEN;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{database_url_for, seed_agent_with_group, seed_public_claim};

/// A session-stamped `ScopedPool`, so the post-commit DS recomputation lands
/// (`qualifies_edge_http.rs::state`).
async fn state(pool: &PgPool) -> AppState {
    let url = database_url_for(pool).await;
    let scoped = ScopedPool::connect(&url, SessionGucMode::Session)
        .await
        .expect("connect a scoped pool");
    let state = AppState::with_scoped_pool(scoped, ApiConfig::default());
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

fn auth(agent: Uuid) -> Option<Extension<AuthContext>> {
    Some(Extension(AuthContext {
        client_id: agent,
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Service,
        scopes: vec!["edges:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }))
}

fn claim_edge(source: Uuid, target: Uuid, relationship: &str) -> CreateEdgeRequest {
    CreateEdgeRequest {
        source_id: source,
        target_id: target,
        source_type: "claim".to_string(),
        target_type: "claim".to_string(),
        relationship: relationship.to_string(),
        properties: None,
        labels: None,
        valid_from: None,
        valid_to: None,
        if_not_exists: true,
    }
}

async fn try_post(
    pool: &PgPool,
    state: &AppState,
    agent: Uuid,
    req: CreateEdgeRequest,
) -> Result<(StatusCode, CreateEdgeResponse), ApiError> {
    let viewer = Viewer::resolve(pool, agent).await.expect("resolve viewer");
    create_edge(
        ViewerExtractor(viewer),
        State(state.clone()),
        auth(agent),
        Json(req),
    )
    .await
    .map(|(status, Json(body))| (status, body))
}

async fn post(
    pool: &PgPool,
    state: &AppState,
    agent: Uuid,
    req: CreateEdgeRequest,
) -> (StatusCode, CreateEdgeResponse) {
    let relationship = req.relationship.clone();
    try_post(pool, state, agent, req)
        .await
        .unwrap_or_else(|e| panic!("POST /api/v1/edges must accept '{relationship}', got {e:?}"))
}

async fn betp(pool: &PgPool, claim: Uuid) -> f64 {
    sqlx::query_scalar::<_, Option<f64>>("SELECT pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read pignistic_prob")
        .expect("pignistic_prob set")
}

async fn bbas_on(pool: &PgPool, edge: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("count edge BBAs")
}

/// Legacy BP factors of `factor_type` over the pair, whichever writer made
/// them (today only the `edges_auto_factor` trigger).
async fn factors_over(pool: &PgPool, a: Uuid, b: Uuid, factor_type: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM factors \
         WHERE variable_ids @> ARRAY[$1, $2]::uuid[] AND factor_type = $3",
    )
    .bind(a)
    .bind(b)
    .bind(factor_type)
    .fetch_one(pool)
    .await
    .expect("count factors over the pair")
}

async fn give_belief(pool: &PgPool, claims: &[Uuid]) {
    sqlx::query(
        "UPDATE claims SET belief = 0.9, plausibility = 0.9, pignistic_prob = 0.9 \
         WHERE id = ANY($1)",
    )
    .bind(claims.to_vec())
    .execute(pool)
    .await
    .expect("give the claims a belief interval");
}

/// Insert an edge row directly, as a writer did before the rename.
async fn seed_edge(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed a {relationship} row: {e}"))
}

#[sqlx::test(migrations = "../../migrations")]
async fn same_meaning_as_is_accepted_and_moves_no_belief(pool: PgPool) {
    let state = state(&pool).await;
    let (agent, _) = seed_agent_with_group(&pool, "same-meaning-http").await;
    let twin = seed_public_claim(&pool, agent, "the melting point is 1538 C").await;
    let hub = seed_public_claim(&pool, agent, "iron melts at 1538 degrees Celsius").await;
    let supporter = seed_public_claim(&pool, agent, "control: a supporting claim").await;
    let supported = seed_public_claim(&pool, agent, "control: the supported claim").await;
    give_belief(&pool, &[twin, hub, supporter, supported]).await;

    // Control: a `supports` edge on this fixture DOES leave a BP factor over
    // its pair, so the zero asserted below is a measured absence.
    let (control_status, _) = post(
        &pool,
        &state,
        agent,
        claim_edge(supporter, supported, "supports"),
    )
    .await;
    assert_eq!(control_status, StatusCode::CREATED);
    assert!(
        factors_over(&pool, supporter, supported, "directional_support").await >= 1,
        "control: a supports edge must leave a factor over its pair"
    );

    let (status, created) = post(
        &pool,
        &state,
        agent,
        claim_edge(twin, hub, "SAME_MEANING_AS"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        created.edge.relationship, "SAME_MEANING_AS",
        "stored in its one upper-case spelling"
    );
    let hub_betp = betp(&pool, hub).await;
    assert!(
        (hub_betp - 0.9).abs() < 1e-9,
        "an identity link must not move the target's belief, got {hub_betp}"
    );
    assert_eq!(bbas_on(&pool, created.edge.id).await, 0, "no BBA");
    let any_factor: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM factors WHERE variable_ids @> ARRAY[$1, $2]::uuid[]",
    )
    .bind(twin)
    .bind(hub)
    .fetch_one(&pool)
    .await
    .expect("count factors over the identity pair");
    assert_eq!(any_factor, 0, "no BP factor for a SAME_MEANING_AS edge");

    // Directional: the reverse creates its own edge.
    let (reverse_status, reverse) = post(
        &pool,
        &state,
        agent,
        claim_edge(hub, twin, "SAME_MEANING_AS"),
    )
    .await;
    assert_eq!(reverse_status, StatusCode::CREATED);
    assert_ne!(reverse.edge.id, created.edge.id);
}

/// The evidential `equivalent_to` (lower case) is written, and the trigger
/// gives it its `evidential_support` factor. Before, the route did not list it,
/// so the only spelling it accepted was the neutral `EQUIVALENT_TO`.
#[sqlx::test(migrations = "../../migrations")]
async fn equivalent_to_is_accepted_and_feeds_an_evidential_factor(pool: PgPool) {
    let state = state(&pool).await;
    let (agent, _) = seed_agent_with_group(&pool, "equivalent-to-http").await;
    let a = seed_public_claim(&pool, agent, "two assays agree on the titre").await;
    let b = seed_public_claim(&pool, agent, "the titre is 1:640").await;
    give_belief(&pool, &[a, b]).await;

    let (status, created) = post(&pool, &state, agent, claim_edge(a, b, "equivalent_to")).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created.edge.relationship, "equivalent_to");
    assert_eq!(
        factors_over(&pool, a, b, "evidential_support").await,
        1,
        "equivalent_to is evidence of equivalence: one evidential_support factor"
    );
}

/// The legacy spelling is refused by name, with both choices, and nothing is
/// written: no edge, no factor, no event but the `tool.invoked` that every
/// edge write call leaves before it is judged. That includes a pair that
/// already holds a legacy row, which is left exactly as it was.
#[sqlx::test(migrations = "../../migrations")]
async fn legacy_equivalent_to_is_refused_with_both_choices_and_writes_nothing(pool: PgPool) {
    let state = state(&pool).await;
    let (agent, _) = seed_agent_with_group(&pool, "legacy-equivalent-http").await;
    let a = seed_public_claim(&pool, agent, "restatement one").await;
    let b = seed_public_claim(&pool, agent, "restatement two").await;
    let la = seed_public_claim(&pool, agent, "legacy restatement one").await;
    let lb = seed_public_claim(&pool, agent, "legacy restatement two").await;
    give_belief(&pool, &[a, b, la, lb]).await;
    let legacy = seed_edge(&pool, la, lb, "EQUIVALENT_TO").await;
    let legacy_row = |pool: PgPool| async move {
        sqlx::query_as::<_, (String, Option<chrono::DateTime<chrono::Utc>>)>(
            "SELECT relationship, valid_to FROM edges WHERE id = $1",
        )
        .bind(legacy)
        .fetch_one(&pool)
        .await
        .expect("read the legacy row")
    };
    let legacy_before = legacy_row(pool.clone()).await;

    let totals = |pool: PgPool| async move {
        let count = |sql: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(sql)
                    .fetch_one(&pool)
                    .await
                    .unwrap_or_else(|e| panic!("{sql}: {e}"))
            }
        };
        (
            count("SELECT COUNT(*) FROM edges").await,
            count("SELECT COUNT(*) FROM factors").await,
            count("SELECT COUNT(*) FROM events WHERE event_type <> 'tool.invoked'").await,
            count("SELECT COUNT(*) FROM mass_functions").await,
        )
    };
    let calls = |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM events WHERE event_type = 'tool.invoked'",
        )
        .fetch_one(&pool)
        .await
        .expect("count the call events")
    };
    let before = totals(pool.clone()).await;
    let calls_before = calls(pool.clone()).await;

    for (source, target, relationship) in [
        (a, b, "EQUIVALENT_TO"),
        (a, b, "Equivalent_To"),
        (la, lb, "EQUIVALENT_TO"),
    ] {
        let err = try_post(
            &pool,
            &state,
            agent,
            claim_edge(source, target, relationship),
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("'{relationship}' must be refused"));
        match err {
            ApiError::ValidationError { field, reason } => {
                assert_eq!(field, "relationship");
                assert_eq!(reason, EQUIVALENT_TO_NOT_WRITTEN, "{relationship}");
                for choice in ["SAME_MEANING_AS", "equivalent_to", "evidential_support"] {
                    assert!(reason.contains(choice), "{relationship}: {reason}");
                }
            }
            other => panic!("'{relationship}': expected a 400 naming both choices, got {other:?}"),
        }
    }

    assert_eq!(
        totals(pool.clone()).await,
        before,
        "a refused EQUIVALENT_TO write must write nothing (edges, factors, events, BBAs)"
    );
    assert_eq!(
        calls(pool.clone()).await - calls_before,
        3,
        "each refused call is recorded once, as a call"
    );
    assert_eq!(
        legacy_row(pool.clone()).await,
        legacy_before,
        "the legacy EQUIVALENT_TO row is not modified"
    );
}

/// The graph view lists the identity link under both names: the legacy
/// `EQUIVALENT_TO` rows and the `SAME_MEANING_AS` rows written now. Driven
/// through `GET /api/v1/graph/communities/:id/expand` with its default
/// relationship filter; a `same_source` edge in the same cluster is the
/// control that the filter is applied at all.
#[sqlx::test(migrations = "../../migrations")]
async fn graph_view_lists_legacy_and_new_identity_links(pool: PgPool) {
    let state = state(&pool).await;
    let (agent, _) = seed_agent_with_group(&pool, "identity-graph-view").await;
    let a = seed_public_claim(&pool, agent, "graph view: claim a").await;
    let b = seed_public_claim(&pool, agent, "graph view: claim b").await;
    let c = seed_public_claim(&pool, agent, "graph view: claim c").await;
    // Seeded directly, so this test measures the reader alone (the writer is
    // `same_meaning_as_is_accepted_and_moves_no_belief`'s).
    seed_edge(&pool, a, b, "EQUIVALENT_TO").await;
    seed_edge(&pool, b, c, "SAME_MEANING_AS").await;
    seed_edge(&pool, a, c, "same_source").await;

    let run_id = Uuid::new_v4();
    let cluster_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded) VALUES ($1, 1, FALSE)",
    )
    .bind(run_id)
    .execute(&pool)
    .await
    .expect("seed run");
    sqlx::query(
        "INSERT INTO graph_clusters (id, run_id, label, size, mean_betp, dominant_type, degraded) \
         VALUES ($1, $2, 'cluster-0', 3, 0.5, 'claim', FALSE)",
    )
    .bind(cluster_id)
    .bind(run_id)
    .execute(&pool)
    .await
    .expect("seed cluster");
    for claim in [a, b, c] {
        sqlx::query(
            "INSERT INTO claim_cluster_membership (claim_id, cluster_id, run_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(claim)
        .bind(cluster_id)
        .bind(run_id)
        .execute(&pool)
        .await
        .expect("join the cluster");
    }

    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve viewer");
    let out = communities_expand(
        ViewerExtractor(viewer),
        State(state),
        Path(cluster_id),
        Query(ExpandParams {
            budget: 200,
            relationships: None,
        }),
    )
    .await
    .expect("the cluster expands")
    .0;
    let v = serde_json::to_value(&out).expect("serialize the expand response");
    let listed: Vec<(String, String, String)> = v["edges"]
        .as_array()
        .expect("edges")
        .iter()
        .map(|e| {
            (
                e["source"].as_str().expect("source").to_string(),
                e["target"].as_str().expect("target").to_string(),
                e["relationship"]
                    .as_str()
                    .expect("relationship")
                    .to_string(),
            )
        })
        .collect();
    for (s, t, rel) in [(a, b, "EQUIVALENT_TO"), (b, c, "SAME_MEANING_AS")] {
        assert!(
            listed.contains(&(s.to_string(), t.to_string(), rel.to_string())),
            "the graph view must list the {rel} identity link; got {listed:?}"
        );
    }
    assert_eq!(
        v["filtered_edge_count"], 1,
        "control: the same_source edge is filtered out by the default list; got {v}"
    );
}
