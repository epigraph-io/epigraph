#![cfg(feature = "db")]
//! `POST /api/v1/search/sketch` (backlog c5f3bf83): an image query, embedded
//! with the MULTIMODAL provider, ranked against figure evidence only, and
//! answered as the readable claims those figures support.
//!
//! Driven through the full router (bearer layer, route table, viewer) on the
//! PRODUCTION pool shape: the request pool logs in as `epigraph_app`, row
//! security FORCEd, so a predicate the read forgets is not papered over by a
//! superuser connection. Fixtures are written on the test's superuser pool;
//! evidence rows inherit their claim's tenancy (migration 070).
//!
//! Every vector is the [`MockMultimodalProvider`]'s `generate_from_image` of a
//! fixed string, so the figure whose image equals the query ranks at
//! similarity 1.0. A handler that embedded the query as TEXT (`generate`)
//! would produce a different vector and lose that top hit.

mod common;
mod viewer_fixture;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use epigraph_api::embedding_restore::EmbeddingProviderKind;
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_embeddings::{
    EmbeddingConfig, EmbeddingService, MockMultimodalProvider, MockProvider,
    MultimodalEmbeddingService,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, seed_agent_with_group, seed_group_claim, seed_public_claim,
};

const PATH: &str = "/api/v1/search/sketch";

/// Valid base64 (it decodes), distinct strings, distinct mock vectors.
const SKETCH: &str = "c2tldGNoLW9mLWEtc2luZS13YXZl";
const OTHER_IMAGE: &str = "YW4tdW5yZWxhdGVkLWJhci1jaGFydA==";
const THIRD_IMAGE: &str = "YS10aGlyZC1maWd1cmUtaW1hZ2U=";

/// `AppState` on the application role, with `service` as its embedder and no
/// declared provider (a test-only shape: `may_store_embeddings` holds).
async fn app(pool: &PgPool, service: Option<Arc<dyn EmbeddingService>>) -> Router {
    app_declared(pool, service, None).await
}

/// [`app`], with `provider` declared as the server's embedding provider, as
/// the server binary always declares it.
async fn app_declared(
    pool: &PgPool,
    service: Option<Arc<dyn EmbeddingService>>,
    provider: Option<EmbeddingProviderKind>,
) -> Router {
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("epigraph_app ScopedPool");
    let mut state =
        AppState::with_scoped_pool(scoped, ApiConfig::default()).with_dev_jwt_fallback();
    let (user, privileged): (String, bool) = sqlx::query_as(
        "SELECT current_user::text, rolsuper OR rolbypassrls \
           FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&state.db_pool)
    .await
    .expect("role of the request pool");
    assert_eq!(user, "epigraph_app", "CALIBRATION: db_pool is the app role");
    assert!(!privileged, "CALIBRATION: epigraph_app is subject to RLS");
    if let Some(s) = service {
        state = state.with_embedding_service(s);
    }
    if let Some(p) = provider {
        state = state.with_embedding_provider(p);
    }
    create_router(state)
}

fn multimodal() -> Arc<MockMultimodalProvider> {
    Arc::new(MockMultimodalProvider::new(EmbeddingConfig::openai(1536)))
}

async fn image_vec(image: &str) -> String {
    let v = MockMultimodalProvider::new(EmbeddingConfig::openai(1536))
        .generate_from_image(image)
        .await
        .expect("mock image embedding");
    epigraph_db::pgvector_literal(&v)
}

/// An evidence row of `evidence_type` on `claim`, embedded as `image`.
///
/// No image bytes and no caption on the row: both are publisher content, and
/// migration 349's licence guard refuses either under a DOI with no paper
/// whose licence permits retention. The vector is all the search reads.
async fn seed_embedded_evidence(
    pool: &PgPool,
    claim: Uuid,
    evidence_type: &str,
    image: &str,
    figure_id: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    let props = json!({
        "type": evidence_type,
        "doi": "10.0000/sketch-test",
        "figure_id": figure_id,
        "mime_type": "image/png",
    });
    sqlx::query(
        "INSERT INTO evidence (id, claim_id, evidence_type, content_hash, properties, embedding) \
         VALUES ($1, $2, $3, $4, $5, $6::vector)",
    )
    .bind(id)
    .bind(claim)
    .bind(evidence_type)
    .bind(id.as_bytes().repeat(2))
    .bind(props)
    .bind(image_vec(image).await)
    .execute(pool)
    .await
    .expect("seed embedded evidence");
    id
}

async fn post(app: &Router, body: &Value, agent: Option<Uuid>) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(PATH)
        .header("content-type", "application/json");
    if let Some(a) = agent {
        let token = common::mint_token_with_agent(&["claims:read"], a);
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()));
    (status, value)
}

fn claim_ids(body: &Value) -> Vec<String> {
    body["results"]
        .as_array()
        .unwrap_or_else(|| panic!("results array missing from {body}"))
        .iter()
        .map(|r| r["claim_id"].as_str().expect("claim_id").to_string())
        .collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_member_finds_its_private_figure_claim_and_a_stranger_does_not(pool: PgPool) {
    let (member, group) = seed_agent_with_group(&pool, "sketch-member").await;
    let (stranger, _) = seed_agent_with_group(&pool, "sketch-stranger").await;
    let private = seed_group_claim(&pool, member, group, "private figure claim").await;
    let fig = seed_embedded_evidence(&pool, private, "figure", SKETCH, "Fig. 1").await;
    // A public figure, so the stranger's answer is non-empty: an empty answer
    // would also follow from a broken search.
    let public = seed_public_claim(&pool, member, "public figure claim").await;
    seed_embedded_evidence(&pool, public, "figure", OTHER_IMAGE, "Fig. 2").await;

    let provider = multimodal();
    let app = app(&pool, Some(provider.clone())).await;
    let body = json!({ "image_base64": SKETCH });

    let (status, owner) = post(&app, &body, Some(member)).await;
    assert_eq!(status, StatusCode::OK, "member: {owner}");
    let top = &owner["results"][0];
    assert_eq!(top["claim_id"], private.to_string(), "member: {owner}");
    assert_eq!(top["evidence_id"], fig.to_string(), "member: {owner}");
    assert_eq!(top["content"], "private figure claim", "member: {owner}");
    assert_eq!(top["figure_id"], "Fig. 1", "member: {owner}");
    assert!(
        top["similarity"].as_f64().unwrap() > 0.999,
        "the identical image ranks at 1.0: {owner}"
    );
    assert!(
        top.get("raw_content").is_none(),
        "the figure's image bytes are not echoed: {owner}"
    );
    assert_eq!(
        provider.image_call_count(),
        1,
        "the query was embedded with generate_from_image"
    );

    let (status, other) = post(&app, &body, Some(stranger)).await;
    assert_eq!(status, StatusCode::OK, "stranger: {other}");
    let ids = claim_ids(&other);
    assert!(
        ids.contains(&public.to_string()),
        "CALIBRATION: the stranger's search works and sees the public figure: {other}"
    );
    assert!(
        !ids.contains(&private.to_string()),
        "a stranger must not see a group-private figure claim: {other}"
    );
    assert!(
        !other.to_string().contains(&fig.to_string()),
        "nor its evidence id: {other}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_figure_evidence_is_matched(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "sketch-types").await;
    // A non-figure row carrying the query's exact vector: closest of all, and
    // still not an answer.
    let observed = seed_public_claim(&pool, agent, "observation claim").await;
    seed_embedded_evidence(&pool, observed, "observation", SKETCH, "obs").await;
    let figured = seed_public_claim(&pool, agent, "figure claim").await;
    seed_embedded_evidence(&pool, figured, "figure", OTHER_IMAGE, "Fig. 3").await;

    let app = app(&pool, Some(multimodal())).await;
    let (status, body) = post(&app, &json!({ "image_base64": SKETCH }), Some(agent)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids = claim_ids(&body);
    assert!(ids.contains(&figured.to_string()), "{body}");
    assert!(
        !ids.contains(&observed.to_string()),
        "non-figure evidence must not answer a sketch query: {body}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn claims_rank_by_their_best_figure_once_each(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "sketch-rank").await;
    // `near` has two figures: the query's image and another one.
    let near = seed_public_claim(&pool, agent, "near claim").await;
    seed_embedded_evidence(&pool, near, "figure", OTHER_IMAGE, "Fig. 4b").await;
    let best = seed_embedded_evidence(&pool, near, "figure", SKETCH, "Fig. 4a").await;
    let far = seed_public_claim(&pool, agent, "far claim").await;
    seed_embedded_evidence(&pool, far, "figure", THIRD_IMAGE, "Fig. 5").await;

    let app = app(&pool, Some(multimodal())).await;
    let (status, body) = post(&app, &json!({ "image_base64": SKETCH }), Some(agent)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        claim_ids(&body),
        vec![near.to_string(), far.to_string()],
        "one row per claim, best figure first: {body}"
    );
    assert_eq!(
        body["results"][0]["evidence_id"],
        best.to_string(),
        "{body}"
    );
    let s0 = body["results"][0]["similarity"].as_f64().unwrap();
    let s1 = body["results"][1]["similarity"].as_f64().unwrap();
    assert!(s0 > s1, "ranked by similarity: {body}");
    assert_eq!(body["count"], 2, "{body}");

    let (status, one) = post(
        &app,
        &json!({ "image_base64": SKETCH, "limit": 1 }),
        Some(agent),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{one}");
    assert_eq!(claim_ids(&one), vec![near.to_string()], "limit: {one}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn no_multimodal_provider_is_a_clear_503(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "sketch-noprov").await;
    let body = json!({ "image_base64": SKETCH });

    let text_only: Arc<dyn EmbeddingService> =
        Arc::new(MockProvider::new(EmbeddingConfig::openai(1536)));
    for (label, service) in [("text-only", Some(text_only)), ("none", None)] {
        let app = app(&pool, service).await;
        let (status, resp) = post(&app, &body, Some(agent)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{label}: {resp}");
        assert!(
            resp.to_string().contains("multimodal"),
            "{label}: the refusal names the missing provider: {resp}"
        );
    }
}

/// A server whose DECLARED provider does not own the stored vector columns
/// (Jina: `may_store_embeddings` is false, so it stores no evidence vector)
/// holds only figure vectors another provider wrote, from captions. Its own
/// image vector is from a different space, though the dimensions agree: the
/// route refuses instead of ranking across spaces, and pays for no embed call.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_provider_that_does_not_own_the_figure_vectors_is_a_503(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "sketch-space").await;
    let claim = seed_public_claim(&pool, agent, "public figure claim").await;
    seed_embedded_evidence(&pool, claim, "figure", SKETCH, "Fig. 1").await;
    let provider = multimodal();
    let app = app_declared(
        &pool,
        Some(provider.clone()),
        Some(EmbeddingProviderKind::Jina),
    )
    .await;

    let (status, resp) = post(&app, &json!({ "image_base64": SKETCH }), Some(agent)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{resp}");
    assert!(
        resp.to_string().contains("vector space"),
        "the refusal names the space mismatch: {resp}"
    );
    assert_eq!(
        provider.image_call_count(),
        0,
        "a refused request costs no embed call"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn bad_input_is_refused_before_any_embed_call(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "sketch-bad").await;
    let provider = multimodal();
    let app = app(&pool, Some(provider.clone())).await;

    for body in [
        json!({ "image_base64": "" }),
        json!({ "image_base64": "   " }),
        json!({ "image_base64": "not base64 at all!" }),
        json!({ "image_base64": "data:image/png;base64," }),
        json!({ "image_base64": SKETCH, "limit": 0 }),
    ] {
        let (status, resp) = post(&app, &body, Some(agent)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {resp}");
    }
    assert_eq!(
        provider.image_call_count(),
        0,
        "a refused request costs no embed call"
    );

    // A data URI is accepted as the provider takes it.
    let (status, resp) = post(
        &app,
        &json!({ "image_base64": format!("data:image/png;base64,{SKETCH}") }),
        Some(agent),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "data URI: {resp}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_route_requires_a_bearer(pool: PgPool) {
    let provider = multimodal();
    let app = app(&pool, Some(provider.clone())).await;
    let (status, resp) = post(&app, &json!({ "image_base64": SKETCH }), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{resp}");
    assert_eq!(provider.image_call_count(), 0);
}

/// A figure's claim that waits for review or was rejected (migration 417) says
/// so; a committed one does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_figure_claim_that_is_not_committed_says_so(pool: PgPool) {
    let (member, group) = seed_agent_with_group(&pool, "sketch-review").await;
    let mut claims = Vec::new();
    for state in ["committed", "candidate", "rejected"] {
        let claim = seed_group_claim(&pool, member, group, &format!("{state} figure claim")).await;
        seed_embedded_evidence(&pool, claim, "figure", SKETCH, state).await;
        // Planted: a committed row does not become a candidate.
        sqlx::raw_sql(&format!(
            "SET session_replication_role = replica; \
             UPDATE claims SET candidate_state = '{state}', \
                    candidate_decided_by = CASE WHEN '{state}' = 'rejected' THEN agent_id END, \
                    candidate_decided_at = CASE WHEN '{state}' = 'rejected' THEN now() END, \
                    candidate_reason = CASE WHEN '{state}' = 'rejected' THEN 'no' END \
              WHERE id = '{claim}'; \
             RESET session_replication_role;"
        ))
        .execute(&pool)
        .await
        .expect("plant the state");
        claims.push((claim, state));
    }
    let app = app(&pool, Some(multimodal())).await;
    let (status, body) = post(&app, &json!({ "image_base64": SKETCH }), Some(member)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for (claim, state) in claims {
        let row = body["results"]
            .as_array()
            .expect("results")
            .iter()
            .find(|r| r["claim_id"] == json!(claim))
            .unwrap_or_else(|| panic!("no {state} claim in {body}"));
        let expected = match state {
            "committed" => Value::Null,
            state => json!(state),
        };
        assert_eq!(row["candidate_state"], expected, "{body}");
    }
}
