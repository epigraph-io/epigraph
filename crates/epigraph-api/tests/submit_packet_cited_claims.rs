//! A packet's reasoning trace may cite a stored claim the CALLER can read
//! (backlog 78cc4f88). One it cannot read gets the answer a missing one gets,
//! and nothing is written.
//!
//! On the APPLICATION ROLE, through `create_router`.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

async fn router(pool: &PgPool) -> axum::Router {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS: vacuous");
    let url = viewer_fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = viewer_fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    epigraph_api::routes::create_router(state)
}

/// Submit a packet by `agent` citing `cited`, with one evidence item.
async fn submit(
    router: &axum::Router,
    agent: Uuid,
    content: &str,
    key: Option<&str>,
    cited: &[Uuid],
) -> (StatusCode, serde_json::Value) {
    let raw = format!("evidence for {content}");
    let hash = epigraph_crypto::ContentHasher::to_hex(&epigraph_crypto::ContentHasher::hash(
        raw.as_bytes(),
    ));
    let mut inputs = vec![serde_json::json!({"type": "evidence", "index": 0})];
    inputs.extend(
        cited
            .iter()
            .map(|id| serde_json::json!({"type": "claim", "id": id})),
    );
    let body = serde_json::json!({
        "claim": {
            "content": content, "initial_truth": 0.6, "agent_id": agent, "idempotency_key": key
        },
        "evidence": [{
            "content_hash": hash,
            "evidence_type": {
                "type": "observation", "observed_at": chrono::Utc::now().to_rfc3339(),
                "method": "cited_claims_probe", "location": null
            },
            "raw_content": raw, "signature": null
        }],
        "reasoning_trace": {
            "methodology": "deductive", "explanation": "cites a stored claim",
            "confidence": 0.6, "inputs": inputs
        },
        "signature": ""
    });
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], agent);
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/submit/packet")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// The claim ids the stored trace of `claim` cites, in order.
async fn stored_citations(pool: &PgPool, claim: Uuid) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT i.elem->>'id' FROM reasoning_traces t, \
                jsonb_array_elements(t.properties->'inputs') WITH ORDINALITY AS i(elem, n) \
          WHERE t.claim_id = $1 AND i.elem->>'type' = 'claim' ORDER BY i.n",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("stored inputs")
}

fn claim_id(body: &serde_json::Value) -> Uuid {
    body["claim_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("a claim id: {body}"))
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_packet_cites_what_its_caller_reads_and_nothing_else(pool: PgPool) {
    let router = router(&pool).await;
    let (me, mine) = viewer_fixture::seed_human_operator(&pool, "cites-me").await;
    let (other, theirs) = viewer_fixture::seed_human_operator(&pool, "cites-other").await;
    let public = viewer_fixture::seed_public_claim(&pool, other, "a public premise").await;
    let own = viewer_fixture::seed_group_claim(&pool, me, mine, "my private premise").await;
    let hidden = viewer_fixture::seed_group_claim(&pool, other, theirs, "their premise").await;

    // Readable: a public claim and one of the caller's own group.
    let (status, body) = submit(&router, me, "cites two premises", None, &[public, own]).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        stored_citations(&pool, claim_id(&body)).await,
        vec![public.to_string(), own.to_string()],
        "the trace stores both citations"
    );

    // Hidden and missing: one answer, with only the id the caller sent
    // differing, and nothing written. A readable citation beside it does not
    // carry it through.
    let missing = Uuid::new_v4();
    let mut answers = Vec::new();
    for (id, content) in [
        (hidden, "cites a hidden premise"),
        (missing, "cites a missing premise"),
    ] {
        let (status, body) = submit(&router, me, content, None, &[public, id]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{content}: {body}");
        let text = body.to_string();
        assert!(text.contains(&id.to_string()), "{content}: {text}");
        answers.push(text.replace(&id.to_string(), "<id>"));
        let written: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE content = $1")
            .bind(content)
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(written, 0, "{content}: nothing written");
    }
    assert_eq!(answers[0], answers[1], "hidden and missing answer alike");

    // CONTROL: the hidden claim is citable by its own group, so the refusal
    // above is about the caller and not the claim.
    let (status, body) = submit(&router, other, "their own citation", None, &[hidden]).await;
    assert_eq!(status, StatusCode::CREATED, "CONTROL: {body}");
}

/// A retry of a stored submit is answered by its record, even when a claim it
/// cited is no longer readable.
#[sqlx::test(migrations = "../../migrations")]
async fn a_replay_is_answered_after_its_citation_is_hidden(pool: PgPool) {
    let router = router(&pool).await;
    let (me, _) = viewer_fixture::seed_human_operator(&pool, "replay-me").await;
    let (other, theirs) = viewer_fixture::seed_human_operator(&pool, "replay-other").await;
    let premise = viewer_fixture::seed_public_claim(&pool, other, "a premise").await;
    let send = |content: &'static str, key: &'static str| {
        let router = router.clone();
        async move { submit(&router, me, content, Some(key), &[premise]).await }
    };
    let (status, first) = send("a keyed citation", "k1").await;
    assert_eq!(status, StatusCode::CREATED, "{first}");

    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(premise)
        .bind(theirs)
        .execute(&pool)
        .await
        .expect("hide the premise");
    let (status, body) = send("a new citation", "k2").await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "PREMISE: hidden now: {body}"
    );

    let (status, replay) = send("a keyed citation", "k1").await;
    assert_eq!(status, StatusCode::CREATED, "{replay}");
    assert_eq!(claim_id(&replay), claim_id(&first));
    assert_eq!(replay["was_duplicate"], true);
}
