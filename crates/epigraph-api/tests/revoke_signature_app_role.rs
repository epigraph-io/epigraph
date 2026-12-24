#![cfg(feature = "db")]
//! `POST /api/v1/claims/:id/revoke-signature` on the APPLICATION ROLE
//! (backlog 02962931; migration 477).
//!
//! Both pools of the `AppState` are `epigraph_app`, so row security decides
//! every write: the revocation works only because migration 477's definer
//! makes it. The handler is mounted on a router, so the arms do not depend on
//! its Rust signature (before 477 they answer 500 or 404, nothing revoked).

mod viewer_fixture;

use axum::body::Body;
use axum::http::Request;
use axum::routing::post;
use axum::{Extension, Router};
use epigraph_api::middleware::bearer::AuthContext;
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::revoke_signature::revoke_claim_signature;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool, seed_agent_with_group};

const SCOPE: &str = "claims:revoke-signature";
const SIGNATURE: [u8; 64] = [0xab; 64];

async fn app_role_state(pool: &PgPool) -> AppState {
    let privileged: bool = sqlx::query_scalar(
        "SELECT rolbypassrls OR rolsuper FROM pg_roles WHERE rolname = 'epigraph_app'",
    )
    .fetch_one(pool)
    .await
    .expect("read epigraph_app");
    assert!(
        !privileged,
        "epigraph_app bypasses RLS: every arm is vacuous"
    );
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);
    state
}

struct Revoker {
    agent: Uuid,
    client: Uuid,
}

/// An agent with a client record that grants the revocation scope.
async fn revoker(pool: &PgPool) -> Revoker {
    let (agent, _) = seed_agent_with_group(pool, "revoker").await;
    let client = Uuid::new_v4();
    let scopes = vec!["claims:write".to_string(), SCOPE.to_string()];
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $2, 'revoker client', 'human', $3, $3, 'active', $4)",
    )
    .bind(client)
    .bind(format!("revoker-{client}"))
    .bind(&scopes)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed the client");
    Revoker { agent, client }
}

/// A SIGNED claim of `(author, group)`.
async fn signed_claim(pool: &PgPool, author: Uuid, group: Uuid, visibility: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, signature, signer_id) \
         VALUES ($1, 'a signed claim', $2, 0.5, $3, true, $4, $5, $6, $3)",
    )
    .bind(id)
    .bind(&hash)
    .bind(author)
    .bind(visibility)
    .bind(group)
    .bind(SIGNATURE.as_slice())
    .execute(pool)
    .await
    .expect("seed a signed claim");
    id
}

async fn revoke(
    state: &AppState,
    by: &Revoker,
    scopes: &[&str],
    claim: Uuid,
    body: Value,
) -> (u16, String) {
    let auth = AuthContext {
        client_id: by.client,
        agent_id: Some(by.agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };
    let app = Router::new()
        .route(
            "/api/v1/claims/:id/revoke-signature",
            post(revoke_claim_signature),
        )
        .with_state(state.clone())
        .layer(Extension(auth));
    let response = app
        .oneshot(
            Request::post(format!("/api/v1/claims/{claim}/revoke-signature"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.expect("body");
    (
        status,
        String::from_utf8(bytes.to_bytes().to_vec()).expect("utf-8"),
    )
}

/// The whole claim row but the three columns a revocation changes.
async fn rest_of(pool: &PgPool, claim: Uuid) -> Value {
    sqlx::query_scalar(
        "SELECT to_jsonb(c) - 'signature' - 'signer_id' - 'updated_at' FROM claims c WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the claim row")
}

async fn signature_of(pool: &PgPool, claim: Uuid) -> (Option<Vec<u8>>, Option<Uuid>) {
    sqlx::query_as("SELECT signature, signer_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the signature")
}

/// `(claim_signature_revocations, claims.revoke_signature events)` in all.
async fn records(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM claim_signature_revocations), \
                (SELECT count(*) FROM security_events \
                  WHERE event_type = 'claims.revoke_signature')",
    )
    .fetch_one(pool)
    .await
    .expect("records")
}

async fn assert_nothing_written(pool: &PgPool, claim: Uuid, signer: Uuid, arm: &str) {
    assert_eq!(
        signature_of(pool, claim).await,
        (Some(SIGNATURE.to_vec()), Some(signer)),
        "{arm}: still signed"
    );
    assert_eq!(records(pool).await, (0, 0), "{arm}: no record");
}

async fn assert_revoked(pool: &PgPool, by: &Revoker, claim: Uuid, signer: Uuid, before: &Value) {
    assert_eq!(signature_of(pool, claim).await, (None, None), "cleared");
    assert_eq!(&rest_of(pool, claim).await, before, "nothing else changed");
    let audit: Value = sqlx::query_scalar(
        "SELECT jsonb_build_object('by', r.revoked_by, 'signer', r.previous_signer_id, \
                'reason', r.reason, 'signature', encode(r.previous_signature, 'hex'), \
                'hash_kept', r.previous_content_hash = c.content_hash, \
                'tenancy_kept', (r.owner_group_id, r.visibility::text) \
                                = (c.owner_group_id, c.visibility::text)) \
           FROM claim_signature_revocations r JOIN claims c ON c.id = r.claim_id \
          WHERE r.claim_id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("exactly one audit row");
    assert_eq!(
        audit,
        json!({"by": by.agent, "signer": signer, "reason": "drifted",
               "signature": hex::encode(SIGNATURE), "hash_kept": true, "tenancy_kept": true})
    );
    let event: (Option<Uuid>, Value) = sqlx::query_as(
        "SELECT agent_id, details FROM security_events \
          WHERE event_type = 'claims.revoke_signature'",
    )
    .fetch_one(pool)
    .await
    .expect("exactly one event");
    assert_eq!(event.0, Some(by.agent));
    assert_eq!(event.1["claim_id"], json!(claim));
    assert_eq!(event.1["client_id"], json!(by.client));
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_public_claim_of_a_group_the_revoker_does_not_write_is_revoked(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let by = revoker(&pool).await;
    let (author, group) = seed_agent_with_group(&pool, "author").await;
    let claim = signed_claim(&pool, author, group, "public").await;
    let before = rest_of(&pool, claim).await;

    let (status, body) = revoke(
        &state,
        &by,
        &[SCOPE],
        claim,
        json!({"reason": "  drifted ", "expected_signature_prefix": "0xABAB"}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let body: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(body["claim_id"], json!(claim));
    assert_eq!(body["previous_signer_id"], json!(author));
    assert_revoked(&pool, &by, claim, author, &before).await;

    // A second revocation names the first and writes nothing.
    let (status, again) = revoke(&state, &by, &[SCOPE], claim, json!({"reason": "x"})).await;
    assert_eq!(status, 400, "{again}");
    let first = body["revocation_id"].as_str().expect("revocation id");
    assert!(again.contains(first), "names the prior revocation: {again}");
    assert_eq!(records(&pool).await, (1, 1));
}

/// The revoker is a READER of the team: the scope, not claim control, admits.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_claim_the_revoker_reads_is_revoked(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let by = revoker(&pool).await;
    let (author, team) = seed_agent_with_group(&pool, "team").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(team)
    .bind(by.agent)
    .execute(&pool)
    .await
    .expect("seed a reader");
    let claim = signed_claim(&pool, author, team, "group").await;
    let before = rest_of(&pool, claim).await;

    let (status, body) = revoke(&state, &by, &[SCOPE], claim, json!({"reason": "drifted"})).await;
    assert_eq!(status, 200, "{body}");
    assert_revoked(&pool, &by, claim, author, &before).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_caller_without_a_live_grant_is_refused_and_nothing_is_written(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let by = revoker(&pool).await;
    // The revoker OWNS the claim: only the scope is missing.
    let own: Uuid =
        sqlx::query_scalar("SELECT id FROM groups WHERE created_by_agent_id = $1 LIMIT 1")
            .bind(by.agent)
            .fetch_one(&pool)
            .await
            .expect("the revoker's group");
    let claim = signed_claim(&pool, by.agent, own, "public").await;
    let ask = json!({"reason": "drifted"});

    let (status, body) = revoke(
        &state,
        &by,
        &["claims:write", "claims:admin"],
        claim,
        ask.clone(),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_nothing_written(&pool, claim, by.agent, "no scope on the token").await;

    // The token still carries the scope; its client record no longer does.
    for (arm, change, restore) in [
        (
            "de-scoped",
            "granted_scopes = ARRAY['claims:write', 'claims:admin']".to_string(),
            format!("granted_scopes = ARRAY['claims:write', '{SCOPE}']"),
        ),
        (
            "suspended",
            "status = 'suspended'".to_string(),
            "status = 'active'".to_string(),
        ),
    ] {
        set_client(&pool, by.client, &change).await;
        let (status, body) = revoke(&state, &by, &[SCOPE], claim, ask.clone()).await;
        assert_eq!(status, 403, "{arm}: {body}");
        assert!(body.contains("client record"), "{arm}: {body}");
        assert_nothing_written(&pool, claim, by.agent, arm).await;
        set_client(&pool, by.client, &restore).await;
    }

    // Another agent's client record lends this principal nothing.
    let borrowed = Revoker {
        agent: by.agent,
        client: revoker(&pool).await.client,
    };
    let (status, body) = revoke(&state, &borrowed, &[SCOPE], claim, ask.clone()).await;
    assert_eq!(status, 403, "{body}");
    assert_nothing_written(&pool, claim, by.agent, "another agent's client").await;

    // CONTROL: with the record restored the same request revokes.
    let (status, body) = revoke(&state, &by, &[SCOPE], claim, ask).await;
    assert_eq!(status, 200, "{body}");
}

async fn set_client(pool: &PgPool, client: Uuid, set: &str) {
    sqlx::query(&format!("UPDATE oauth_clients SET {set} WHERE id = $1"))
        .bind(client)
        .execute(pool)
        .await
        .expect("change the client record");
}

/// A claim the revoker cannot read answers exactly as an id that names none,
/// as the target and as `superseded_by`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_claim_is_answered_as_a_missing_one(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let by = revoker(&pool).await;
    let (author, group) = seed_agent_with_group(&pool, "author").await;
    let hidden = signed_claim(&pool, author, group, "group").await;
    let public = signed_claim(&pool, author, group, "public").await;
    let missing = Uuid::new_v4();

    let mut answers = Vec::new();
    for id in [hidden, missing] {
        let target = revoke(&state, &by, &[SCOPE], id, json!({"reason": "drifted"})).await;
        assert_eq!(target.0, 404, "{}", target.1);
        let link = revoke(
            &state,
            &by,
            &[SCOPE],
            public,
            json!({"reason": "drifted", "superseded_by": id}),
        )
        .await;
        assert_eq!(link.0, 400, "{}", link.1);
        answers.push([target.1, link.1].map(|b| b.replace(&id.to_string(), "<id>")));
    }
    assert_eq!(answers[0], answers[1], "hidden and missing answer alike");

    let (status, body) = revoke(
        &state,
        &by,
        &[SCOPE],
        public,
        json!({"reason": "drifted", "expected_signature_prefix": "abac"}),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("prefix"), "{body}");
    for claim in [hidden, public] {
        assert_nothing_written(&pool, claim, author, "refused").await;
    }
}
