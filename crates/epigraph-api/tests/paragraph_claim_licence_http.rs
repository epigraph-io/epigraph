//! Migration 365 (backlog 8f7182ed) over REST: `POST /api/v1/claims/publicize`
//! of a level-2 paragraph claim that a paper with no permitting licence
//! created is refused 403 with the LIC05 text, and nothing changes; the
//! unauthenticated guest read (`GET /api/v1/guest/claims/:id`, the
//! public-only zero-membership reader) still answers it as absent. The same
//! claim of a CC-BY paper publicizes, and the guest then reads it.
//!
//! The state is the deployment's shape (`AppState::with_scoped_pool` over a
//! `ScopedPool` downgraded to `epigraph_app`, guest reads on). The claim, the
//! paper and the ingest record (`paper -ingested_claim-> claim`,
//! `created_claim: true`, as the document walk writes it) are seeded on the
//! superuser pool.
//!
//! # Verified to fail
//!
//! Without migration 365 (measured), `a_closed_paragraph_is_refused_403`
//! fails: the publicize answers 200 and the guest reads the paragraph. The
//! control `an_open_paragraph_publicizes` passes with or without it.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use epigraph_api::state::GuestReads;
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

async fn router(pool: &PgPool) -> Router {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("epigraph_app ScopedPool");
    let state = AppState::with_scoped_pool(scoped, ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_guest_reads(GuestReads::On);
    let privileged: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&state.db_pool)
    .await
    .expect("role of the production pool");
    assert!(
        !privileged,
        "CALIBRATION: the app role is subject to row security"
    );
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    create_router(state)
}

async fn call(
    router: &Router,
    method: Method,
    path: &str,
    agent: Option<Uuid>,
    body: Value,
) -> (StatusCode, String) {
    let mut req = Request::builder().method(method).uri(path);
    if let Some(agent) = agent {
        let token = common::mint_person_token(&["claims:read", "claims:write"], agent);
        req = req
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json");
    }
    let body = if agent.is_some() {
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    let resp = router
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into())
}

/// A public paper row under `licence`, a level-2 claim of `agent`'s group
/// `home`, and the walk's creating record between them. Returns the claim.
async fn paragraph_of_paper(
    pool: &PgPool,
    agent: Uuid,
    home: Uuid,
    doi: &str,
    licence: Option<&str>,
) -> Uuid {
    let paper: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, title, licence, visibility, owner_group_id) \
         VALUES ($1, 'A paper', $2, 'public', '00000000-0000-0000-0000-000000000000') \
         RETURNING id",
    )
    .bind(doi)
    .bind(licence)
    .fetch_one(pool)
    .await
    .expect("seed paper");
    let claim = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties) \
         VALUES ($1, $2, sha256(convert_to($2, 'UTF8')), 0.7, $3, true, 'group', $4, \
                 '{\"level\": 2}')",
    )
    .bind(claim)
    .bind(format!("The verbatim paragraph of {doi}."))
    .bind(agent)
    .bind(home)
    .execute(pool)
    .await
    .expect("seed claim");
    // Hand-written, as a record from before migration 399 would be: it admits
    // the record's keys only to the record writer's declaration.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
        .bind(epigraph_db::INGEST_RECORD_SETTING)
        .execute(&mut *tx)
        .await
        .expect("declare the ingest record's writer");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'paper', $2, 'claim', 'ingested_claim', $3)",
    )
    .bind(paper)
    .bind(claim)
    .bind(
        json!({"ingested_by": agent.to_string(), "created_claim": true,
                 "tool": "ingest_document"}),
    )
    .execute(&mut *tx)
    .await
    .expect("seed the creating record");
    tx.commit().await.expect("commit");
    claim
}

async fn visibility_of(pool: &PgPool, claim: Uuid) -> String {
    sqlx::query_scalar("SELECT visibility::text FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("visibility")
}

fn publicize_body(claim: Uuid) -> Value {
    json!({"claim_ids": [claim], "dry_run": false, "reason": "publish the reading"})
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_closed_paragraph_is_refused_403(pool: PgPool) {
    let router = router(&pool).await;
    let (alice, home) = fixture::seed_human_operator(&pool, "lic-http").await;
    let claim = paragraph_of_paper(&pool, alice, home, "10.9999/lic-http-closed", None).await;

    let (status, body) = call(
        &router,
        Method::POST,
        "/api/v1/claims/publicize",
        Some(alice),
        publicize_body(claim),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.contains("LIC05: "),
        "the coded refusal is the body's reason: {body}"
    );
    assert_eq!(
        visibility_of(&pool, claim).await,
        "group",
        "nothing changed"
    );
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'claim.publicized'",
    )
    .fetch_one(&pool)
    .await
    .expect("events");
    assert_eq!(events, 0, "no publicize was recorded");

    let (status, body) = call(
        &router,
        Method::GET,
        &format!("/api/v1/guest/claims/{claim}"),
        None,
        Value::Null,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the guest cannot read it: {body}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_open_paragraph_publicizes(pool: PgPool) {
    let router = router(&pool).await;
    let (alice, home) = fixture::seed_human_operator(&pool, "lic-http-open").await;
    let claim = paragraph_of_paper(
        &pool,
        alice,
        home,
        "10.9999/lic-http-open",
        Some("CC-BY-4.0"),
    )
    .await;
    let path = format!("/api/v1/guest/claims/{claim}");
    let (status, _) = call(&router, Method::GET, &path, None, Value::Null).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "PREMISE: a group claim is hidden"
    );

    let (status, body) = call(
        &router,
        Method::POST,
        "/api/v1/claims/publicize",
        Some(alice),
        publicize_body(claim),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(visibility_of(&pool, claim).await, "public");
    let (status, body) = call(&router, Method::GET, &path, None, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "the guest reads it now: {body}");
    assert!(
        body.contains("The verbatim paragraph of 10.9999/lic-http-open."),
        "{body}"
    );
}
