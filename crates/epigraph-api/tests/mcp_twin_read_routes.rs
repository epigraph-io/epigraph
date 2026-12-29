#![cfg(feature = "db")]
//! The HTTP twins of nine MCP read tools (backlog fff61b9e, 371a91aa, e4437f4d;
//! Explorer spec 2026-09-15 section 8.2) answer exactly what the tool
//! answers, for the same application-role viewer, and refuse what it refuses.
//!
//! | route | MCP tool |
//! |---|---|
//! | `POST /api/v1/ingest/structure-source` | `structure_source` |
//! | `GET /api/v1/ingest/already-ingested` | `check_already_ingested` |
//! | `GET /api/v1/claims/undecomposed` | `query_undecomposed_claims` |
//! | `GET /api/v1/claims/:id/verify` | `verify_claim` |
//! | `GET /api/v1/alternative-sets/suggestions` | `suggest_alternative_sets` |
//! | `GET /api/v1/claims/:id/compare-methods` | `compare_methods` |
//! | `GET /api/v1/claims/:id/bbas` | `list_claim_bbas` (backlog 5d0f3d49) |
//! | `POST /api/v1/recall` | `recall` (backlog 371a91aa) |
//! | `POST /api/v1/recall/context` | `recall_with_context` (backlog e4437f4d) |
//!
//! Both surfaces run on ONE `epigraph_app` `ScopedPool` (`SET SESSION
//! AUTHORIZATION epigraph_app`, so row security is live) against the same
//! fixture. The comparison is on the wire JSON of each surface: the tool's
//! text block parsed, against the route's body. Each tenancy-sensitive route
//! is driven as a member of the group that owns a private row AND as a
//! stranger, so "both surfaces return the same thing" cannot pass by both
//! returning the public corpus only (or both leaking).

mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use epigraph_api::embedding_restore::EmbeddingProviderKind;
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::tools;
use epigraph_mcp::EpiGraphMcpFull;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

/// The router and the MCP server, both over one app-role `ScopedPool`.
async fn surfaces(pool: &PgPool) -> (Router, EpiGraphMcpFull) {
    surfaces_with(pool, None, None).await
}

/// [`surfaces`], the router's state carrying `embedding` as its embedding
/// service and `provider` as the provider it declares (as `bin/server.rs`
/// declares the one `embedding_service_from_env` found).
async fn surfaces_with(
    pool: &PgPool,
    embedding: Option<epigraph_api::state::SharedEmbeddingService>,
    provider: Option<EmbeddingProviderKind>,
) -> (Router, EpiGraphMcpFull) {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw.clone(), ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped.clone());
    if let Some(service) = embedding {
        state = state.with_embedding_service(service);
    }
    if let Some(provider) = provider {
        state = state.with_embedding_provider(provider);
    }
    let router = create_router(state);

    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x5Bu8; 32]).expect("signer");
    let embedder =
        epigraph_mcp::embed::McpEmbedder::new(raw.clone(), None).with_scoped_pool(scoped.clone());
    let server = EpiGraphMcpFull::new(raw, signer, embedder, false).with_scoped_pool(scoped);
    (router, server)
}

/// A bearer for `agent` carrying `scopes`.
fn bearer(agent: Uuid, scopes: &[&str]) -> String {
    common::mint_token_with_agent(scopes, agent)
}

/// The viewer the MCP HTTP transport resolves for `agent`'s token: the same
/// claims `mint_token_with_agent` issues (an agent client, no owner).
async fn mcp_viewer(server: &EpiGraphMcpFull, agent: Uuid) -> Viewer {
    let auth = epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type: epigraph_auth::ClientType::Agent,
        scopes: vec!["claims:read".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };
    tools::viewer::request_viewer(server, Some(&auth))
        .await
        .expect("the MCP viewer")
}

async fn call(
    router: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    )
}

async fn get(router: &Router, path: &str, token: &str) -> (StatusCode, Value) {
    call(router, Method::GET, path, Some(token), None).await
}

/// A tool's JSON answer.
fn tool_json(out: &rmcp::model::CallToolResult) -> Value {
    let text = out
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("the tool answers with a text block");
    serde_json::from_str(&text).expect("the tool's text is JSON")
}

/// The caller-facing message of a 400 from the route, which must be the
/// tool's `invalid_params` message verbatim.
fn bad_request_message(status: StatusCode, body: &Value) -> String {
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "expected a 400, got {body}"
    );
    assert_eq!(body["error"], "BadRequest", "{body}");
    body["details"]["message"]
        .as_str()
        .unwrap_or_else(|| panic!("a 400 carries details.message: {body}"))
        .to_string()
}

// ── structure_source ───────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn structure_source_twin_answers_and_refuses_as_the_tool(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "structure").await;
    let token = bearer(agent, &["claims:read"]);
    let args = json!({
        "text": "# Intro\n\nAlpha para.\n\nBeta para.\n\n## Method\n\nGamma para.",
        "source": { "title": "Doc", "doi": "10.1/x" },
        "format": "markdown",
    });

    let tool =
        tools::ingestion::structure_source(&server, serde_json::from_value(args.clone()).unwrap())
            .await
            .expect("structure_source");
    let (status, body) = call(
        &router,
        Method::POST,
        "/api/v1/ingest/structure-source",
        Some(&token),
        Some(args.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, tool_json(&tool), "the route and the tool disagree");
    assert_eq!(body["sections"][1]["title"], "Method", "{body}");

    // An unknown format: the tool's invalid_params, the route's 400, one text.
    let mut bad = args;
    bad["format"] = json!("html");
    let refused =
        tools::ingestion::structure_source(&server, serde_json::from_value(bad.clone()).unwrap())
            .await
            .expect_err("the tool refuses an unknown format");
    let (status, body) = call(
        &router,
        Method::POST,
        "/api/v1/ingest/structure-source",
        Some(&token),
        Some(bad),
    )
    .await;
    assert_eq!(bad_request_message(status, &body), refused.message);
}

// ── query_undecomposed_claims ──────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn undecomposed_twin_returns_the_tool_page_for_member_and_stranger(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "undecomposed-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "undecomposed-stranger").await;
    let public = fixture::seed_public_claim(&pool, member, "a public claim, not yet split").await;
    let private =
        fixture::seed_group_claim(&pool, member, group, "a group-private claim, not yet split")
            .await;

    for (who, agent, sees_private) in [("member", member, true), ("stranger", stranger, false)] {
        let viewer = mcp_viewer(&server, agent).await;
        let tool = tools::claims::query_undecomposed_claims(
            &server,
            &viewer,
            serde_json::from_value(json!({ "limit": 1000 })).unwrap(),
        )
        .await
        .expect("query_undecomposed_claims");
        let (status, body) = get(
            &router,
            "/api/v1/claims/undecomposed?limit=1000",
            &bearer(agent, &["claims:read"]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{who}: {body}");
        assert_eq!(
            body,
            tool_json(&tool),
            "{who}: the route and the tool disagree"
        );

        let ids: Vec<&str> = body
            .as_array()
            .unwrap_or_else(|| panic!("{who}: a JSON array: {body}"))
            .iter()
            .map(|row| row["id"].as_str().expect("id"))
            .collect();
        assert!(ids.contains(&public.to_string().as_str()), "{who}: {body}");
        assert_eq!(
            ids.contains(&private.to_string().as_str()),
            sees_private,
            "{who}: the group-private claim is listed only for its group: {body}"
        );
    }
}

// ── verify_claim ───────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn verify_twin_reports_as_the_tool_and_hides_an_unreadable_claim(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "verify-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "verify-stranger").await;
    let private =
        fixture::seed_group_claim(&pool, member, group, "a private claim to verify").await;

    let viewer = mcp_viewer(&server, member).await;
    let tool = tools::claims::verify_claim(
        &server,
        &viewer,
        serde_json::from_value(json!({ "claim_id": private.to_string() })).unwrap(),
    )
    .await
    .expect("verify_claim");
    let (status, body) = get(
        &router,
        &format!("/api/v1/claims/{private}/verify"),
        &bearer(member, &["claims:read"]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, tool_json(&tool), "the route and the tool disagree");
    assert_eq!(body["claim_id"], private.to_string());

    // The stranger: the tool says "not found", the route 404s, and an id that
    // names no claim at all gets the identical answer on both.
    let viewer = mcp_viewer(&server, stranger).await;
    for id in [private, Uuid::new_v4()] {
        let refused = tools::claims::verify_claim(
            &server,
            &viewer,
            serde_json::from_value(json!({ "claim_id": id.to_string() })).unwrap(),
        )
        .await
        .expect_err("the tool does not report a claim the caller cannot read");
        assert_eq!(refused.message, format!("claim {id} not found"));
        let (status, body) = get(
            &router,
            &format!("/api/v1/claims/{id}/verify"),
            &bearer(stranger, &["claims:read"]),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(
            body["details"],
            json!({ "entity": "Claim", "id": id.to_string() })
        );
    }

    // A malformed id: the tool's invalid_params text is the route's 400.
    let refused = tools::claims::verify_claim(
        &server,
        &viewer,
        serde_json::from_value(json!({ "claim_id": "not-a-uuid" })).unwrap(),
    )
    .await
    .expect_err("a malformed id");
    let (status, body) = get(
        &router,
        "/api/v1/claims/not-a-uuid/verify",
        &bearer(stranger, &["claims:read"]),
    )
    .await;
    assert_eq!(bad_request_message(status, &body), refused.message);
}

// ── verify_claim on a sealed claim (backlog 0a6ce179) ──────────────────────

/// A keyed agent row whose `public_key` is `signer`'s (`key_kind` defaults to
/// `ed25519`, a signature verifier).
async fn keyed_agent(pool: &PgPool, signer: &epigraph_crypto::AgentSigner) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system') RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(signer.public_key().to_vec())
    .fetch_one(pool)
    .await
    .expect("seed a keyed agent")
}

/// Seal `claim` under `group` exactly as the privatization route does: the
/// real `seal_claims_conn` on a maintenance connection, re-signing the sealed
/// form with `server` (signer agent `server_id`).
async fn seal_claim(
    pool: &PgPool,
    claim: Uuid,
    group: Uuid,
    server: &epigraph_crypto::AgentSigner,
    server_id: Uuid,
) {
    use epigraph_db::repos::privatization::{PrivatizationRepository, SealCommitItem};
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("seed an active key epoch");
    let content_ct = format!("ciphertext of {claim}").into_bytes();
    let item = SealCommitItem {
        claim_id: claim,
        content_hash: blake3::hash(&content_ct).as_bytes().to_vec(),
        content_ct,
        labels_ct: b"labels ct".to_vec(),
        properties_ct: b"properties ct".to_vec(),
        versions: Vec::new(),
        evidence: Vec::new(),
    };
    let (scoped, _viewer) = fixture::bypass(pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::PrivatizationApply)
        .await
        .expect("maintenance connection");
    let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
    let sealed = PrivatizationRepository::seal_claims_conn(
        &mut tx,
        group,
        0,
        &[item],
        Some(epigraph_db::repos::EdgeSigningKey {
            signer: server,
            signer_id: server_id,
        }),
    )
    .await
    .expect("seal");
    tx.commit().await.expect("commit the seal");
    assert_eq!(sealed, vec![claim], "CALIBRATION: the claim was sealed");
}

/// The tool's and the route's report for `claim` as `agent`, asserted equal.
async fn verify_both(router: &Router, server: &EpiGraphMcpFull, agent: Uuid, claim: Uuid) -> Value {
    let viewer = mcp_viewer(server, agent).await;
    let tool = tools::claims::verify_claim(
        server,
        &viewer,
        serde_json::from_value(json!({ "claim_id": claim.to_string() })).unwrap(),
    )
    .await
    .expect("verify_claim");
    let (status, body) = get(
        router,
        &format!("/api/v1/claims/{claim}/verify"),
        &bearer(agent, &["claims:read"]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, tool_json(&tool), "the route and the tool disagree");
    body
}

/// A sealed claim is reported SEALED, with the server's signature valid over
/// the stored ciphertext digest and the ciphertext matching it, on both
/// transports. FAILS before the fix: the row was compared as a plain one
/// (BLAKE3 of the sentinel body against the ciphertext digest), so every
/// sealed claim reported `hash_check: "mismatch"`, the tampering signal, and
/// no `sealed` field existed.
///
/// Then the ciphertext is rewritten: the member is told `mismatch`, still
/// sealed. A sealed claim is not a pass for its ciphertext.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_reports_a_sealed_claim_as_sealed_on_both_transports(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "verify-seal-member").await;
    let claim = fixture::seed_group_claim(&pool, member, group, "a claim to seal").await;
    // The original carries a signature, so the seal stashes one.
    sqlx::query("UPDATE claims SET signature = $2, signer_id = $3 WHERE id = $1")
        .bind(claim)
        .bind(vec![0x11u8; 64])
        .bind(member)
        .execute(&pool)
        .await
        .expect("give the original a signature");
    let server_key = epigraph_crypto::AgentSigner::generate();
    let server_id = keyed_agent(&pool, &server_key).await;
    seal_claim(&pool, claim, group, &server_key, server_id).await;

    let body = verify_both(&router, &server, member, claim).await;
    assert_eq!(body["sealed"], true, "{body}");
    assert_eq!(body["signed"], true, "{body}");
    assert_eq!(
        body["signature_valid"], true,
        "the server's signature over the ciphertext digest: {body}"
    );
    assert_eq!(body["hash_check"], "match", "{body}");
    assert_eq!(body["hash_matches"], true, "{body}");
    assert_eq!(
        body["pre_seal_signature_present"], true,
        "a member of the sealing group is told a stash exists: {body}"
    );

    // The body is rewritten, the ciphertext and digest left alone: other
    // readers of the row would see the forged text, so it is no seal and is
    // compared as a plain row. FAILS before the review fix: only the
    // ciphertext was compared, and the member was told `match`.
    let sentinel = format!("[sealed:x{}]", claim.simple());
    set_content(&pool, claim, "a forged body under a sealed digest").await;
    let body = verify_both(&router, &server, member, claim).await;
    assert_eq!(body["sealed"], false, "{body}");
    assert_eq!(body["hash_check"], "mismatch", "{body}");
    set_content(&pool, claim, &sentinel).await;

    sqlx::query("UPDATE claim_encryption SET encrypted_content = $2 WHERE claim_id = $1")
        .bind(claim)
        .bind(b"rewritten ciphertext".to_vec())
        .execute(&pool)
        .await
        .expect("rewrite the ciphertext");
    let body = verify_both(&router, &server, member, claim).await;
    assert_eq!(body["sealed"], true, "{body}");
    assert_eq!(body["hash_check"], "mismatch", "{body}");
}

/// Rewrite claim `claim`'s body, leaving its digest and signature alone.
async fn set_content(pool: &PgPool, claim: Uuid, content: &str) {
    sqlx::query("UPDATE claims SET content = $2 WHERE id = $1")
        .bind(claim)
        .bind(content)
        .execute(pool)
        .await
        .expect("rewrite the body");
}

/// A PUBLIC claim whose body is rewritten to the seal's sentinel is reported
/// as tampered, not sealed, to every reader, on both transports: a public
/// claim cannot be sealed (trigger `claim_encryption_no_public_sealed`), so
/// the sentinel there can only be a rewritten body. FAILS before the review
/// fix: a stranger and the claim's own author (neither in the claim's owner
/// group) were told `sealed: true, hash_check: "not_applicable"`, so a signed
/// public claim whose body was wiped reported a valid signature and no
/// integrity verdict.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_reports_a_sentinel_body_on_a_public_claim_as_mismatch(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "verify-public-author").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "verify-public-stranger").await;
    let claim = fixture::seed_public_claim(&pool, author, "a public claim").await;
    sqlx::query("UPDATE claims SET content_hash = $2 WHERE id = $1")
        .bind(claim)
        .bind(blake3::hash(b"a public claim").as_bytes().to_vec())
        .execute(&pool)
        .await
        .expect("an honest digest");
    let body = verify_both(&router, &server, stranger, claim).await;
    assert_eq!(
        (body["sealed"].clone(), body["hash_check"].clone()),
        (json!(false), json!("match")),
        "CALIBRATION: the honest row verifies: {body}"
    );

    set_content(&pool, claim, &format!("[sealed:x{}]", claim.simple())).await;
    for reader in [stranger, author] {
        let body = verify_both(&router, &server, reader, claim).await;
        assert_eq!(body["sealed"], false, "{body}");
        assert_eq!(body["hash_check"], "mismatch", "{body}");
        assert_eq!(body["hash_matches"], false, "{body}");
        assert!(body.get("pre_seal_signature_present").is_none(), "{body}");
    }
}

/// A `fully_private` claim as `POST /api/v1/claims` writes it (`[private]`
/// body, the digest over that body, the client's ciphertext in
/// `claim_encryption`) is not a SEAL and stays an honest row, on both
/// transports: `sealed: false`, `match`. FAILS on the first cut of the fix,
/// which took any readable `claim_encryption` row for a seal and compared
/// the client ciphertext's digest with the body's, telling the member
/// `mismatch` on an untouched row.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_reports_a_fully_private_row_as_an_honest_plain_row(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "verify-private-member").await;
    let claim = fixture::seed_group_claim(&pool, member, group, "[private]").await;
    sqlx::query("UPDATE claims SET content_hash = $2 WHERE id = $1")
        .bind(claim)
        .bind(blake3::hash(b"[private]").as_bytes().to_vec())
        .execute(&pool)
        .await
        .expect("the route's digest: BLAKE3 of the stored body");
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(&pool)
    .await
    .expect("seed an active key epoch");
    sqlx::query(
        "INSERT INTO claim_encryption \
             (claim_id, group_id, epoch, privacy_tier, encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', $3)",
    )
    .bind(claim)
    .bind(group)
    .bind(b"client ciphertext".to_vec())
    .execute(&pool)
    .await
    .expect("the client's ciphertext row");

    let body = verify_both(&router, &server, member, claim).await;
    assert_eq!(body["sealed"], false, "{body}");
    assert_eq!(body["hash_check"], "match", "{body}");
    assert!(body.get("pre_seal_signature_present").is_none(), "{body}");
}

/// The tampering signal survives the seal check, on both transports: a
/// claim whose digest was altered without a seal is NOT sealed and reports
/// `mismatch`; and a body rewritten to the seal's sentinel, with no
/// `claim_encryption` row, is not taken for a seal by a member of the owner
/// group (which would have read the row) and still reports `mismatch`.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_still_reports_an_unsealed_digest_change_as_mismatch(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "verify-tamper-member").await;
    let claim = fixture::seed_group_claim(&pool, member, group, "a claim to tamper with").await;
    sqlx::query("UPDATE claims SET content_hash = $2 WHERE id = $1")
        .bind(claim)
        .bind(blake3::hash(b"the original body").as_bytes().to_vec())
        .execute(&pool)
        .await
        .expect("seed a digest that is not the body's");
    let body = verify_both(&router, &server, member, claim).await;
    assert_eq!(body["sealed"], false, "{body}");
    assert_eq!(body["hash_check"], "mismatch", "{body}");
    assert!(body.get("pre_seal_signature_present").is_none(), "{body}");

    sqlx::query("UPDATE claims SET content = $2 WHERE id = $1")
        .bind(claim)
        // The seal's sentinel (`seal_content_sentinel`), spelled out.
        .bind(format!("[sealed:x{}]", claim.simple()))
        .execute(&pool)
        .await
        .expect("rewrite the body to the sentinel");
    let body = verify_both(&router, &server, member, claim).await;
    assert_eq!(
        body["sealed"], false,
        "a sentinel alone is not a seal: {body}"
    );
    assert_eq!(body["hash_check"], "mismatch", "{body}");
}

// ── compare_methods ────────────────────────────────────────────────────────

/// `GET /api/v1/claims/:id/compare-methods` answers the tool's JSON for a
/// member of the group that owns a private claim, with and without a
/// perspective lens, and hides the claim from a stranger exactly as a claim
/// that does not exist: the tool's "not found", the route's 404 (backlog
/// 171acd37).
#[sqlx::test(migrations = "../../migrations")]
async fn compare_methods_twin_answers_as_the_tool_and_hides_an_unreadable_claim(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "compare-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "compare-stranger").await;
    let private =
        fixture::seed_group_claim(&pool, member, group, "a private claim to compare").await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("compare-twin-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    for (masses, etype) in [
        (json!({"0": 0.6, "1": 0.1, "0,1": 0.3}), "testimonial"),
        (json!({"0": 0.3, "1": 0.4, "0,1": 0.3}), "empirical"),
    ] {
        let (agent, _) = fixture::seed_agent_with_group(&pool, "compare-source").await;
        sqlx::query(
            "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, \
                                         source_strength, evidence_type) \
             VALUES ($1, $2, $3, $4, 1.0, $5)",
        )
        .bind(private)
        .bind(frame)
        .bind(agent)
        .bind(&masses)
        .bind(etype)
        .execute(&pool)
        .await
        .expect("seed BBA row");
    }
    let lens = epigraph_db::PerspectiveRepository::create(
        &pool,
        "compare twin lens",
        None,
        None,
        Some("analytical"),
        &[],
        None,
        None,
    )
    .await
    .expect("perspective");
    epigraph_db::PerspectiveRepository::set_source_reliability(
        &pool,
        lens.id,
        &std::collections::HashMap::from([("testimonial".to_string(), 0.1)]),
    )
    .await
    .expect("reliability map");

    let args = |claim: Uuid, perspective: Option<Uuid>| {
        let mut a = json!({
            "claim_id": claim.to_string(),
            "frame_id": frame.to_string(),
            "hypothesis_index": 0,
        });
        if let Some(p) = perspective {
            a["perspective_id"] = json!(p.to_string());
        }
        a
    };
    let path = |claim: Uuid, perspective: Option<Uuid>| match perspective {
        Some(p) => format!(
            "/api/v1/claims/{claim}/compare-methods?frame_id={frame}&hypothesis_index=0\
             &perspective_id={p}"
        ),
        None => {
            format!("/api/v1/claims/{claim}/compare-methods?frame_id={frame}&hypothesis_index=0")
        }
    };

    let viewer = mcp_viewer(&server, member).await;
    let member_token = bearer(member, &["claims:read"]);
    for perspective in [None, Some(lens.id)] {
        let tool = tools::ds::compare_methods(
            &server,
            &viewer,
            serde_json::from_value(args(private, perspective)).unwrap(),
        )
        .await
        .expect("compare_methods");
        let (status, body) = get(&router, &path(private, perspective), &member_token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, tool_json(&tool), "the route and the tool disagree");
        assert_eq!(body["claim_id"], private.to_string());
        assert_eq!(
            body["results"].as_array().map(Vec::len),
            Some(6),
            "every rule is compared: {body}"
        );
    }

    // The stranger: the tool says "not found", the route 404s, and an id that
    // names no claim at all gets the identical answer on both.
    let viewer = mcp_viewer(&server, stranger).await;
    let stranger_token = bearer(stranger, &["claims:read"]);
    for id in [private, Uuid::new_v4()] {
        let refused = tools::ds::compare_methods(
            &server,
            &viewer,
            serde_json::from_value(args(id, None)).unwrap(),
        )
        .await
        .expect_err("the tool does not compare a claim the caller cannot read");
        assert_eq!(refused.message, format!("claim {id} not found"));
        let (status, body) = get(&router, &path(id, None), &stranger_token).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(
            body["details"],
            json!({ "entity": "Claim", "id": id.to_string() })
        );
    }

    // A malformed id: the tool's invalid_params text is the route's 400.
    let refused = tools::ds::compare_methods(
        &server,
        &viewer,
        serde_json::from_value(json!({
            "claim_id": "not-a-uuid",
            "frame_id": frame.to_string(),
            "hypothesis_index": 0,
        }))
        .unwrap(),
    )
    .await
    .expect_err("a malformed id");
    let (status, body) = get(
        &router,
        &format!("/api/v1/claims/not-a-uuid/compare-methods?frame_id={frame}&hypothesis_index=0"),
        &stranger_token,
    )
    .await;
    assert_eq!(bad_request_message(status, &body), refused.message);
}

// ── list_claim_bbas ────────────────────────────────────────────────────────

/// One stored BBA, dated `minute` past a fixed hour, citing `evidence`.
struct SeedBba {
    minute: u32,
    agent: Option<Uuid>,
    perspective: Option<Uuid>,
    evidence: Option<Uuid>,
    method: &'static str,
}

async fn seed_bba(pool: &PgPool, claim: Uuid, frame: Uuid, bba: &SeedBba) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, perspective_id, \
                                     masses, combination_method, evidence_id, created_at) \
         VALUES ($1, $2, $3, $4, '{\"0\": 0.6, \"0,1\": 0.4}', $5, $6, \
                 timestamptz '2026-01-01 00:00:00+00' + make_interval(mins => $7)) \
         RETURNING id",
    )
    .bind(claim)
    .bind(frame)
    .bind(bba.agent)
    .bind(bba.perspective)
    .bind(bba.method)
    .bind(bba.evidence)
    .bind(i32::try_from(bba.minute).unwrap())
    .fetch_one(pool)
    .await
    .expect("seed BBA row")
}

/// The `list_claim_bbas` answer of both surfaces, which must be one JSON.
async fn both_bba_pages(
    (router, server): &(Router, EpiGraphMcpFull),
    agent: Uuid,
    claim: Uuid,
    frame: Uuid,
    limit: Option<i64>,
    after: Option<&str>,
) -> Value {
    let mut args = json!({ "claim_id": claim.to_string(), "frame_id": frame.to_string() });
    let mut path = format!("/api/v1/claims/{claim}/bbas?frame_id={frame}");
    if let Some(l) = limit {
        args["limit"] = json!(l);
        path.push_str(&format!("&limit={l}"));
    }
    if let Some(a) = after {
        args["after"] = json!(a);
        path.push_str(&format!("&after={a}"));
    }
    let viewer = mcp_viewer(server, agent).await;
    let tool = tools::ds::list_claim_bbas(server, &viewer, serde_json::from_value(args).unwrap())
        .await
        .expect("list_claim_bbas");
    let (status, body) = get(router, &path, &bearer(agent, &["claims:read"])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, tool_json(&tool), "the route and the tool disagree");
    body
}

fn bba_ids(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap_or_else(|| panic!("an items array: {page}"))
        .iter()
        .map(|r| r["mass_function_id"].as_str().expect("id").to_string())
        .collect()
}

/// `GET /api/v1/claims/:id/bbas` and MCP `list_claim_bbas` list the same BBAs
/// (backlog 5d0f3d49): the ones the caller may read, whose every source it can
/// read too, in `compare_methods`' `fold_order`, never a cached combination or
/// a retracted BBA. A page walk serves each exactly once, and no cursor names
/// a BBA the caller is not shown.
#[sqlx::test(migrations = "../../migrations")]
async fn claim_bbas_twin_lists_the_readable_bbas_and_pages_over_them(pool: PgPool) {
    let on = surfaces(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "bbas-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "bbas-stranger").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "bbas-author").await;
    let claim = fixture::seed_public_claim(&pool, author, "a public claim with BBAs").await;
    let frame = fixture::seed_frame(&pool, &format!("bbas-{}", Uuid::new_v4())).await;
    let lens = epigraph_db::PerspectiveRepository::create(
        &pool,
        "bbas twin lens",
        None,
        None,
        Some("analytical"),
        &[],
        None,
        None,
    )
    .await
    .expect("perspective")
    .id;
    let hidden = fixture::seed_evidence(&pool, claim, "document").await;
    sqlx::query("UPDATE evidence SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(hidden)
        .bind(group)
        .execute(&pool)
        .await
        .expect("narrow the evidence");

    let row = |minute, agent, perspective, evidence, method| SeedBba {
        minute,
        agent: Some(agent),
        perspective,
        evidence,
        method,
    };
    // Two BBAs share a created_at; the member's own, citing evidence only its
    // group reads, sits between the readable ones.
    let mut tied = [
        seed_bba(&pool, claim, frame, &row(1, author, None, None, "Dempster")).await,
        seed_bba(
            &pool,
            claim,
            frame,
            &row(1, author, Some(lens), None, "Dempster"),
        )
        .await,
    ];
    tied.sort();
    let private = seed_bba(
        &pool,
        claim,
        frame,
        &row(2, member, None, Some(hidden), "Dempster"),
    )
    .await;
    let last = seed_bba(
        &pool,
        claim,
        frame,
        &row(3, stranger, None, None, "Dempster"),
    )
    .await;
    // Not evidence: a cached combination and a retracted BBA.
    let cached = SeedBba {
        minute: 4,
        agent: None,
        perspective: None,
        evidence: None,
        method: "Dempster",
    };
    seed_bba(&pool, claim, frame, &cached).await;
    let retracted = seed_bba(
        &pool,
        claim,
        frame,
        &row(5, stranger, Some(lens), None, "Dempster"),
    )
    .await;
    sqlx::query(
        "UPDATE mass_functions SET retracted_at = now(), retracted_by = $2, \
                retract_reason = 'fixture' WHERE id = $1",
    )
    .bind(retracted)
    .bind(stranger)
    .execute(&pool)
    .await
    .expect("retract");

    let public = [tied[0], tied[1], last].map(|id| id.to_string()).to_vec();
    let mut members = public.clone();
    members.insert(2, private.to_string());
    for (who, agent, want) in [
        ("member", member, &members),
        ("stranger", stranger, &public),
    ] {
        let whole = both_bba_pages(&on, agent, claim, frame, None, None).await;
        assert_eq!(&bba_ids(&whole), want, "{who}: {whole}");
        assert_eq!(whole["next_cursor"], Value::Null, "{who}: {whole}");

        let (status, compared) = get(
            &on.0,
            &format!("/api/v1/claims/{claim}/compare-methods?frame_id={frame}&hypothesis_index=0"),
            &bearer(agent, &["claims:read"]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{compared}");
        assert_eq!(
            compared["fold_order"],
            json!(want),
            "{who}: the fold's rows"
        );

        let mut walked = Vec::new();
        let mut after: Option<String> = None;
        for _ in 0..=want.len() {
            let page = both_bba_pages(&on, agent, claim, frame, Some(1), after.as_deref()).await;
            if who == "stranger" {
                let text = page.to_string();
                for id in [private, hidden] {
                    assert!(!text.contains(&id.to_string()), "names {id}: {page}");
                    assert!(
                        !text.contains(&id.simple().to_string()),
                        "names {id}: {page}"
                    );
                }
            }
            walked.extend(bba_ids(&page));
            after = page["next_cursor"].as_str().map(str::to_string);
            if after.is_none() {
                break;
            }
        }
        assert_eq!(&walked, want, "{who}: a walk serves each BBA once");
    }

    // The keys are explicit: a BBA with no perspective says `null`.
    let page = both_bba_pages(&on, member, claim, frame, None, None).await;
    let of = |id: Uuid| {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["mass_function_id"] == json!(id))
            .unwrap_or_else(|| panic!("{id}: {page}"))
            .as_object()
            .unwrap()
            .clone()
    };
    let mine = of(private);
    assert_eq!(mine["source_agent_id"], json!(member));
    assert_eq!(mine["evidence_id"], json!(hidden));
    assert_eq!(mine["masses"], json!({"0": 0.6, "0,1": 0.4}));
    for key in ["perspective_id", "slot_kind", "slot_id"] {
        assert_eq!(mine.get(key), Some(&Value::Null), "{key}: {mine:?}");
    }
    assert!(
        tied.iter()
            .any(|id| of(*id)["perspective_id"] == json!(lens)),
        "{page}"
    );
}

/// What the listing refuses, one answer on both surfaces: a claim the caller
/// cannot read is the claim that does not exist; a malformed id or cursor and
/// an unknown frame are the tool's `invalid_params` text in a 400. A readable
/// claim with no BBA is an empty page.
#[sqlx::test(migrations = "../../migrations")]
async fn claim_bbas_twin_refuses_as_the_tool_and_hides_an_unreadable_claim(pool: PgPool) {
    let on = surfaces(&pool).await;
    let (router, server) = &on;
    let (member, group) = fixture::seed_agent_with_group(&pool, "bbas-owner").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "bbas-outsider").await;
    let private = fixture::seed_group_claim(&pool, member, group, "a private claim").await;
    let frame = fixture::seed_frame(&pool, &format!("bbas-{}", Uuid::new_v4())).await;

    let empty = both_bba_pages(&on, member, private, frame, None, None).await;
    assert_eq!(empty, json!({ "items": [], "next_cursor": null }));
    let id = fixture::seed_mass_function(&pool, private, frame, member).await;
    let page = both_bba_pages(&on, member, private, frame, None, None).await;
    assert_eq!(bba_ids(&page), [id.to_string()], "the group's own BBA");

    let viewer = mcp_viewer(server, stranger).await;
    let token = bearer(stranger, &["claims:read"]);
    for id in [private, Uuid::new_v4()] {
        let refused = tools::ds::list_claim_bbas(
            server,
            &viewer,
            serde_json::from_value(json!({ "claim_id": id, "frame_id": frame })).unwrap(),
        )
        .await
        .expect_err("a claim the caller cannot read");
        assert_eq!(refused.message, format!("claim {id} not found"));
        let (status, body) = get(
            router,
            &format!("/api/v1/claims/{id}/bbas?frame_id={frame}"),
            &token,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(
            body["details"],
            json!({ "entity": "Claim", "id": id.to_string() })
        );
    }

    let viewer = mcp_viewer(server, member).await;
    let token = bearer(member, &["claims:read"]);
    let (claim, frame, unknown) = (private.to_string(), frame.to_string(), Uuid::new_v4());
    for (claim, frame, after, text) in [
        ("not-a-uuid", frame.as_str(), None, "invalid UUID"),
        (claim.as_str(), "not-a-uuid", None, "invalid UUID"),
        (claim.as_str(), &unknown.to_string(), None, "not found"),
        (
            claim.as_str(),
            frame.as_str(),
            Some("k0.1.2"),
            "after is not",
        ),
    ] {
        let refused = tools::ds::list_claim_bbas(
            server,
            &viewer,
            serde_json::from_value(json!({ "claim_id": claim, "frame_id": frame, "after": after }))
                .unwrap(),
        )
        .await
        .expect_err("a refused request");
        assert!(refused.message.contains(text), "{}", refused.message);
        let after = after.map_or_else(String::new, |a| format!("&after={a}"));
        let (status, body) = get(
            router,
            &format!("/api/v1/claims/{claim}/bbas?frame_id={frame}{after}"),
            &token,
        )
        .await;
        assert_eq!(bad_request_message(status, &body), refused.message);
    }
}

/// A page holds 1 to 100 BBAs whatever `limit` says, and 100 when it says
/// nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn claim_bbas_twin_clamps_the_page_size(pool: PgPool) {
    let on = surfaces(&pool).await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "bbas-many").await;
    let claim = fixture::seed_public_claim(&pool, author, "a claim with many BBAs").await;
    let frame = fixture::seed_frame(&pool, &format!("bbas-{}", Uuid::new_v4())).await;
    sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, slot_kind, slot_id, \
                                     masses, combination_method) \
         SELECT $1, $2, $3, 'analysis', gen_random_uuid(), '{\"0\": 1.0}', 'error_derived' \
           FROM generate_series(1, 101)",
    )
    .bind(claim)
    .bind(frame)
    .bind(author)
    .execute(&pool)
    .await
    .expect("seed 101 BBAs");
    for (limit, served) in [
        (None, 100),
        (Some(101), 100),
        (Some(i64::MAX), 100),
        (Some(2), 2),
        (Some(0), 1),
        (Some(-7), 1),
    ] {
        let page = both_bba_pages(&on, author, claim, frame, limit, None).await;
        assert_eq!(bba_ids(&page).len(), served, "limit {limit:?}");
        assert!(page["next_cursor"].is_string(), "limit {limit:?}");
    }
}

/// A slotted BBA says what keys it. Its `slot_id` is the edge or the evidence
/// it was derived from; an analysis BBA has the kind only.
#[sqlx::test(migrations = "../../migrations")]
async fn claim_bbas_twin_shows_what_keys_a_slotted_bba(pool: PgPool) {
    let on = surfaces(&pool).await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "bbas-slots").await;
    let claim = fixture::seed_public_claim(&pool, author, "a claim with slotted BBAs").await;
    let source = fixture::seed_public_claim(&pool, author, "its supporter").await;
    let frame = fixture::seed_frame(&pool, &format!("bbas-{}", Uuid::new_v4())).await;
    let edge = fixture::seed_edge(&pool, source, claim).await;
    let evidence = fixture::seed_evidence(&pool, claim, "document").await;
    let rows = [
        ("edge", edge, "edge_factor", None, json!(edge)),
        (
            "evidence",
            evidence,
            "Dempster",
            Some(evidence),
            json!(evidence),
        ),
        (
            "analysis",
            Uuid::new_v4(),
            "error_derived",
            None,
            Value::Null,
        ),
    ];
    for (kind, slot, method, cites, _) in &rows {
        sqlx::query(
            "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, slot_kind, \
                                         slot_id, masses, combination_method, evidence_id) \
             VALUES ($1, $2, $3, $4, $5, '{\"0\": 0.6, \"0,1\": 0.4}', $6, $7)",
        )
        .bind(claim)
        .bind(frame)
        .bind(author)
        .bind(kind)
        .bind(slot)
        .bind(method)
        .bind(cites)
        .execute(&pool)
        .await
        .expect("seed a slotted BBA");
    }
    let page = both_bba_pages(&on, author, claim, frame, None, None).await;
    assert_eq!(bba_ids(&page).len(), rows.len(), "{page}");
    for (kind, _, _, _, shown) in &rows {
        let bba = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["slot_kind"] == *kind)
            .unwrap_or_else(|| panic!("{kind}: {page}"));
        assert_eq!(&bba["slot_id"], shown, "{kind}");
        assert_eq!(bba["perspective_id"], Value::Null, "{kind}");
    }
}

/// BBAs a dedup repair moved onto the canonical claim are listed the same way
/// for the team and, once the canonical is published, for everyone: a moved
/// submission on the key it was submitted on, which is still taken (a
/// submission there is refused), and an analysis BBA by its kind.
#[sqlx::test(migrations = "../../migrations")]
async fn claim_bbas_twin_lists_a_deduplicated_claims_bbas_alike_for_every_reader(pool: PgPool) {
    let on = surfaces(&pool).await;
    let (writer, group) = fixture::seed_human_operator(&pool, "bbas-dedup").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "bbas-reader").await;
    let canonical = fixture::seed_group_claim(&pool, writer, group, "the canonical").await;
    let duplicate = fixture::seed_group_claim(&pool, writer, group, "the duplicate").await;
    let frame = fixture::seed_frame(&pool, &format!("bbas-{}", Uuid::new_v4())).await;
    let holder = fixture::seed_mass_function(&pool, canonical, frame, writer).await;
    sqlx::query(
        "UPDATE mass_functions SET retracted_at = now(), retracted_by = $2, \
                retract_reason = 'fixture' WHERE id = $1",
    )
    .bind(holder)
    .bind(writer)
    .execute(&pool)
    .await
    .expect("retract");
    let moved = fixture::seed_mass_function(&pool, duplicate, frame, writer).await;
    let result = Uuid::new_v4();
    let analysis: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, slot_kind, slot_id, \
                                     masses, combination_method) \
         VALUES ($1, $2, $3, 'analysis', $4, '{\"0\": 1.0}', 'error_derived') RETURNING id",
    )
    .bind(duplicate)
    .bind(frame)
    .bind(writer)
    .bind(result)
    .fetch_one(&pool)
    .await
    .expect("seed an analysis BBA");
    let repair = epigraph_db::ClaimRepository::mark_duplicate_with_repair(
        &pool,
        epigraph_core::ClaimId::from_uuid(duplicate),
        epigraph_core::ClaimId::from_uuid(canonical),
    )
    .await
    .expect("dedup");
    assert_eq!(repair.rekeyed_bbas, [moved], "CALIBRATION: re-keyed");

    let check = |who: &str, page: &Value| {
        let mut ids = bba_ids(page);
        ids.sort();
        let mut want = [moved.to_string(), analysis.to_string()];
        want.sort();
        assert_eq!(ids, want, "{who}: {page}");
        for bba in page["items"].as_array().unwrap() {
            let kind = if bba["mass_function_id"] == json!(moved) {
                Value::Null
            } else {
                json!("analysis")
            };
            assert_eq!(bba["slot_kind"], kind, "{who}: {page}");
            assert_eq!(bba["slot_id"], Value::Null, "{who}: {page}");
            assert_eq!(bba["perspective_id"], Value::Null, "{who}: {page}");
            assert_eq!(bba["source_agent_id"], json!(writer), "{who}: {page}");
            assert_eq!(bba["claim_id"], json!(canonical), "{who}: {page}");
        }
        for id in [duplicate, result] {
            assert!(!page.to_string().contains(&id.to_string()), "{who}: {page}");
        }
    };
    let team = both_bba_pages(&on, writer, canonical, frame, None, None).await;
    check("the team", &team);

    let token =
        common::mint_person_token(&["claims:read", "claims:write", "evidence:write"], writer);
    let (status, body) = call(
        &on.0,
        Method::POST,
        "/api/v1/claims/publicize",
        Some(&token),
        Some(json!({ "claim_ids": [canonical], "dry_run": false, "reason": "publish" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for (who, agent) in [("the team, published", writer), ("a stranger", stranger)] {
        let page = both_bba_pages(&on, agent, canonical, frame, None, None).await;
        check(who, &page);
        assert_eq!(page["items"], team["items"], "{who}");
    }
    let (status, body) = get(
        &on.0,
        &format!("/api/v1/claims/{duplicate}"),
        &bearer(stranger, &["claims:read"]),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    let (status, body) = call(
        &on.0,
        Method::POST,
        &format!("/api/v1/frames/{frame}/evidence"),
        Some(&token),
        Some(json!({
            "claim_id": canonical, "reliability": 0.9, "masses": {"0": 0.3, "0,1": 0.7},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "the key is taken: {body}");
}

/// Simultaneous replacements of one BBA, over both surfaces, each return the
/// BBA they overwrote: the answers form one chain from the first stored BBA to
/// the last.
#[sqlx::test(migrations = "../../migrations")]
async fn simultaneous_replacements_each_return_the_bba_they_overwrote(pool: PgPool) {
    let (router, server) = &surfaces(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "bbas-chain").await;
    let claim = fixture::seed_public_claim(&pool, agent, "replaced at once").await;
    let frame = fixture::seed_frame(&pool, &format!("bbas-{}", Uuid::new_v4())).await;
    let token = bearer(agent, &["claims:read", "claims:write", "evidence:write"]);
    let path = format!("/api/v1/frames/{frame}/evidence");
    let auth = epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type: epigraph_auth::ClientType::Agent,
        scopes: vec!["claims:read".to_string(), "evidence:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };
    let viewer = mcp_viewer(server, agent).await;
    let masses = |percent: u32| {
        let m = f64::from(percent) / 100.0;
        json!({ "0": m, "0,1": 1.0 - m })
    };
    let rest = |percent: u32| {
        let body = json!({ "claim_id": claim, "reliability": 1.0, "masses": masses(percent) });
        let (path, token) = (&path, &token);
        async move {
            let (status, body) = call(router, Method::POST, path, Some(token), Some(body)).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            body
        }
    };
    let mcp = |percent: u32| {
        let args = json!({
            "claim_id": claim, "frame_id": frame, "hypothesis_index": 0,
            "masses": masses(percent),
        });
        let (viewer, auth) = (&viewer, &auth);
        async move {
            let params = serde_json::from_value(args).unwrap();
            let out = tools::ds::submit_ds_evidence(server, viewer, params, Some(auth)).await;
            tool_json(&out.expect("submit_ds_evidence"))
        }
    };
    let percent = |bba: &Value| (bba["masses"]["0"].as_f64().expect("m0") * 100.0).round() as u32;

    rest(10).await;
    let mut stored = 10;
    for round in 0..4 {
        let (x, y, z) = (20 + round * 3, 21 + round * 3, 22 + round * 3);
        let (a, b, c) = tokio::join!(rest(x), mcp(y), rest(z));
        let mut left = Vec::new();
        for (wrote, answer) in [(x, a), (y, b), (z, c)] {
            assert_eq!(answer["write_outcome"], "replaced", "{answer}");
            left.push((wrote, percent(&answer["replaced_bba"])));
        }
        while !left.is_empty() {
            let next = left
                .iter()
                .position(|(_, prior)| *prior == stored)
                .unwrap_or_else(|| panic!("no answer returned {stored}: {left:?}"));
            stored = left.remove(next).0;
        }
        let row: Value = sqlx::query_scalar(
            "SELECT jsonb_build_object('masses', masses) FROM mass_functions WHERE claim_id = $1",
        )
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("the one stored BBA");
        assert_eq!(percent(&row), stored, "the last writer's BBA is stored");
    }
}

// ── check_already_ingested ─────────────────────────────────────────────────

/// The route reads the `processed_by` stamps as the CALLER, as the tool does.
///
/// Today's stamp writer makes every stamp world-owned (paper to agent is a
/// structural edge; pinned by epigraph-mcp's `dedup_probes_app_role`), so a
/// fixture that lets the writer stamp the tenancy cannot tell a route that
/// reads as the caller from one that reads as the public. The chapter stamp
/// here is therefore FORCED group-private to the member's group
/// (`seed_edge_owned_by`'s UPDATE): the member must see the document as
/// ingested and the stranger must not, on both surfaces. A route that read as
/// `Viewer::public_only()`, or as any viewer but the caller's, fails the
/// member's arm.
#[sqlx::test(migrations = "../../migrations")]
async fn already_ingested_twin_answers_and_refuses_as_the_tool(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "ingest-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "ingest-stranger").await;
    let doi = "10.5555/twin-gate";
    let chapter = "hierarchical_extraction_v2:ch1";
    // A PUBLIC papers row (migration 246 gives `papers` row security and a
    // declared scope): both callers can read the row, so only the
    // group-private stamp below separates their answers.
    let paper = epigraph_db::PaperRepository::get_or_create(
        &mut pool.acquire().await.expect("acquire"),
        doi,
        Some("t"),
        None,
        epigraph_core::TenancyDecl::public(group),
    )
    .await
    .expect("paper");
    let mut conn = pool.acquire().await.expect("conn");
    epigraph_db::EdgeRepository::create_processed_by_stamp_if_absent_conn(
        &mut conn, paper, member, chapter, "test",
    )
    .await
    .expect("stamp");
    drop(conn);
    let forced = sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
         WHERE source_id = $1 AND relationship = 'processed_by'",
    )
    .bind(paper)
    .bind(group)
    .execute(&pool)
    .await
    .expect("force the stamp group-private");
    assert_eq!(forced.rows_affected(), 1, "exactly the one chapter stamp");

    for (who, agent, member_sees) in [("member", member, true), ("stranger", stranger, false)] {
        let viewer = mcp_viewer(&server, agent).await;
        let token = bearer(agent, &["claims:read"]);
        let cases = [
            // Default mode: the whole family, so the one chapter stamp counts.
            (json!({ "doi": doi }), format!("doi={doi}"), member_sees),
            // Exact mode, the chapter that landed.
            (
                json!({ "doi": doi, "pipeline_version": chapter }),
                format!("doi={doi}&pipeline_version={chapter}"),
                member_sees,
            ),
            // Exact mode: a chapter that did not land.
            (
                json!({ "doi": doi, "pipeline_version": "hierarchical_extraction_v2:ch2" }),
                format!("doi={doi}&pipeline_version=hierarchical_extraction_v2:ch2"),
                false,
            ),
            // A document nobody ingested.
            (
                json!({ "doi": "10.5555/never" }),
                "doi=10.5555/never".to_string(),
                false,
            ),
        ];
        for (args, query, expected) in cases {
            let tool = tools::ingestion::check_already_ingested(
                &server,
                &viewer,
                serde_json::from_value(args.clone()).unwrap(),
            )
            .await
            .expect("check_already_ingested");
            let (status, body) = get(
                &router,
                &format!("/api/v1/ingest/already-ingested?{query}"),
                &token,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{who} {args}: {body}");
            assert_eq!(
                body,
                tool_json(&tool),
                "{who} {args}: the route and the tool disagree"
            );
            assert_eq!(
                body["already_ingested"], expected,
                "{who} {args}: the group-private stamp counts for its group only: {body}"
            );
            if expected {
                assert_eq!(body["paper_id"], paper.to_string(), "{who} {args}: {body}");
                assert_eq!(
                    body["matched_pipeline_versions"],
                    json!([chapter]),
                    "{who} {args}: {body}"
                );
            }
        }
    }

    // A placeholder key is refused by both, with one text.
    let viewer = mcp_viewer(&server, member).await;
    let refused = tools::ingestion::check_already_ingested(
        &server,
        &viewer,
        serde_json::from_value(json!({ "doi": "unknown" })).unwrap(),
    )
    .await
    .expect_err("a placeholder");
    let (status, body) = get(
        &router,
        "/api/v1/ingest/already-ingested?doi=unknown",
        &bearer(member, &["claims:read"]),
    )
    .await;
    assert_eq!(bad_request_message(status, &body), refused.message);
}

// ── suggest_alternative_sets ───────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn alternative_sets_twin_returns_the_tool_candidates_for_member_and_stranger(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "alt-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "alt-stranger").await;
    let target = fixture::seed_public_claim(&pool, member, "the shared target").await;
    let a1 = fixture::seed_group_claim(&pool, member, group, "a private supporter").await;
    let a2 = fixture::seed_public_claim(&pool, member, "a public supporter").await;
    common::insert_edge(&pool, a1, target, "claim", "claim", "supports").await;
    common::insert_edge(&pool, a2, target, "claim", "claim", "supports").await;
    common::insert_edge(&pool, a1, a2, "claim", "claim", "contradicts").await;

    for (who, agent, expected) in [("member", member, 1), ("stranger", stranger, 0)] {
        let viewer = mcp_viewer(&server, agent).await;
        let tool = tools::alternative_sets::suggest_alternative_sets(
            &server,
            &viewer,
            serde_json::from_value(json!({
                "target_claim_id": target.to_string(),
                "min_pair_strength": 0.0,
            }))
            .unwrap(),
        )
        .await
        .expect("suggest_alternative_sets");
        let (status, body) = get(
            &router,
            &format!(
                "/api/v1/alternative-sets/suggestions?target_claim_id={target}&min_pair_strength=0"
            ),
            &bearer(agent, &["claims:read"]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{who}: {body}");
        assert_eq!(
            body,
            tool_json(&tool),
            "{who}: the route and the tool disagree"
        );
        assert_eq!(
            body["candidates"].as_array().map(Vec::len),
            Some(expected),
            "{who}: the pair holding a group-private claim is its group's only: {body}"
        );
    }

    // A malformed target id: one invalid_params text, a 400 over HTTP.
    let viewer = mcp_viewer(&server, member).await;
    let refused = tools::alternative_sets::suggest_alternative_sets(
        &server,
        &viewer,
        serde_json::from_value(json!({ "target_claim_id": "nope" })).unwrap(),
    )
    .await
    .expect_err("a malformed target id");
    let (status, body) = get(
        &router,
        "/api/v1/alternative-sets/suggestions?target_claim_id=nope",
        &bearer(member, &["claims:read"]),
    )
    .await;
    assert_eq!(bad_request_message(status, &body), refused.message);

    // A `min_pair_strength` outside [0.0, 1.0] (backlog 41cd11dd / f489f694):
    // the tool refuses it with invalid_params and the route answers 400 with
    // the same text. A query string carries NaN and inf, so both are driven.
    // It used to be clamped on both surfaces.
    for (v, query) in [
        (1.5, "1.5"),
        (-0.1, "-0.1"),
        (f64::NAN, "NaN"),
        (f64::INFINITY, "inf"),
    ] {
        let refused = tools::alternative_sets::suggest_alternative_sets(
            &server,
            &viewer,
            tools::alternative_sets::SuggestAlternativeSetsParams {
                target_claim_id: None,
                min_pair_strength: v,
                exclude_settled: true,
                surface_reconsiderations: false,
            },
        )
        .await
        .expect_err("an out-of-range min_pair_strength");
        let (status, body) = get(
            &router,
            &format!("/api/v1/alternative-sets/suggestions?min_pair_strength={query}"),
            &bearer(member, &["claims:read"]),
        )
        .await;
        assert_eq!(
            bad_request_message(status, &body),
            refused.message,
            "min_pair_strength={query}"
        );
        assert!(
            refused.message.contains("min_pair_strength"),
            "{}",
            refused.message
        );
    }
}

// ── the scope every twin requires ──────────────────────────────────────────

/// Each twin requires the scope its tool requires (`claims:read`, per
/// `epigraph_mcp::scope_map`): a token without it is refused 403 before
/// anything is read, and a request with no token is refused 401 by the bearer
/// layer.
#[sqlx::test(migrations = "../../migrations")]
async fn every_twin_refuses_a_token_without_the_tools_scope(pool: PgPool) {
    let (router, _server) = surfaces(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "scope").await;
    let claim = fixture::seed_public_claim(&pool, agent, "a public claim to verify").await;
    let wrong = bearer(agent, &["evidence:read"]);
    let structure = json!({
        "text": "# T\n\nP.",
        "source": { "title": "Doc" },
        "format": "markdown",
    });
    let routes: [(Method, String, Option<Value>); 9] = [
        (
            Method::GET,
            format!("/api/v1/claims/{claim}/bbas?frame_id={}", Uuid::new_v4()),
            None,
        ),
        (
            Method::POST,
            "/api/v1/recall".to_string(),
            Some(json!({ "query": "anything" })),
        ),
        (
            Method::POST,
            "/api/v1/recall/context".to_string(),
            Some(json!({ "query": "anything" })),
        ),
        (
            Method::POST,
            "/api/v1/ingest/structure-source".to_string(),
            Some(structure),
        ),
        (
            Method::GET,
            "/api/v1/ingest/already-ingested?doi=10.5555/x".to_string(),
            None,
        ),
        (Method::GET, "/api/v1/claims/undecomposed".to_string(), None),
        (Method::GET, format!("/api/v1/claims/{claim}/verify"), None),
        (
            Method::GET,
            "/api/v1/alternative-sets/suggestions".to_string(),
            None,
        ),
        (
            Method::GET,
            format!(
                "/api/v1/claims/{claim}/compare-methods?frame_id={}&hypothesis_index=0",
                Uuid::new_v4()
            ),
            None,
        ),
    ];
    for (method, path, body) in routes {
        let (status, resp) = call(&router, method.clone(), &path, Some(&wrong), body.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {resp}");
        assert_eq!(
            resp["details"]["reason"], "Missing required scope: claims:read",
            "{method} {path}: {resp}"
        );
        let (status, resp) = call(&router, method.clone(), &path, None, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}: {resp}");
    }
}

// ── recall ─────────────────────────────────────────────────────────────────

/// The `(claim_id, belief_score)` of each recall hit, in rank order.
fn recall_hits(who: &str, surface: &str, envelope: &Value) -> Vec<(String, Value)> {
    envelope["results"]
        .as_array()
        .unwrap_or_else(|| panic!("{who}/{surface}: a results array: {envelope}"))
        .iter()
        .map(|r| {
            (
                r["claim_id"].as_str().expect("claim_id").to_string(),
                r["belief_score"].clone(),
            )
        })
        .collect()
}

/// Backlog 371a91aa: `POST /api/v1/recall` answers what MCP `recall` answers,
/// for a member of the group that owns one private claim and a member of the
/// group that owns another. Neither surface has a usable query embedder here,
/// so both run the lexical leg; the comparison is the hit list (ids, rank
/// order, belief scores and every other per-hit field), not the envelope,
/// whose `recall_event_id` is fresh per call.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_twin_returns_the_tool_hits_and_hides_another_groups_claim(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (g_member, g) = fixture::seed_agent_with_group(&pool, "recall-g").await;
    let (h_member, h) = fixture::seed_agent_with_group(&pool, "recall-h").await;
    let public =
        fixture::seed_public_claim(&pool, g_member, "quorvalium lattice, the public note").await;
    let g_claim =
        fixture::seed_group_claim(&pool, g_member, g, "quorvalium lattice, group G's note").await;
    let h_claim =
        fixture::seed_group_claim(&pool, h_member, h, "quorvalium lattice, group H's note").await;
    let params = json!({ "query": "quorvalium lattice", "min_truth": 0.0, "limit": 10 });

    for (who, agent, sees_g, sees_h) in [
        ("G member", g_member, true, false),
        ("H member (not in G)", h_member, false, true),
    ] {
        let viewer = mcp_viewer(&server, agent).await;
        let tool = tools::memory::recall(
            &server,
            &viewer,
            serde_json::from_value(params.clone()).unwrap(),
        )
        .await
        .expect("recall");
        let tool = tool_json(&tool);
        let (status, body) = call(
            &router,
            Method::POST,
            "/api/v1/recall",
            Some(&bearer(agent, &["claims:read"])),
            Some(params.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{who}: {body}");

        let route_hits = recall_hits(who, "route", &body);
        assert_eq!(
            route_hits,
            recall_hits(who, "tool", &tool),
            "{who}: the route and the tool return different ids or belief scores"
        );
        assert_eq!(
            body["results"], tool["results"],
            "{who}: the route and the tool disagree on a hit"
        );

        let ids: Vec<&str> = route_hits.iter().map(|(id, _)| id.as_str()).collect();
        assert!(
            ids.contains(&public.to_string().as_str()),
            "{who}: the public claim is recalled: {body}"
        );
        assert_eq!(
            ids.contains(&g_claim.to_string().as_str()),
            sees_g,
            "{who}: G's private claim is recalled only for G: {body}"
        );
        assert_eq!(
            ids.contains(&h_claim.to_string().as_str()),
            sees_h,
            "{who}: H's private claim is recalled only for H: {body}"
        );
    }
}

/// The tool's `invalid_params` is the route's 400, with the same text.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_twin_answers_the_tools_invalid_params_as_a_400(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "recall-bad").await;
    let params = json!({ "query": "anything", "offset": 5, "include_workflows": true });

    let viewer = mcp_viewer(&server, agent).await;
    let err = tools::memory::recall(
        &server,
        &viewer,
        serde_json::from_value(params.clone()).unwrap(),
    )
    .await
    .expect_err("offset with include_workflows is refused");
    let (status, body) = call(
        &router,
        Method::POST,
        "/api/v1/recall",
        Some(&bearer(agent, &["claims:read"])),
        Some(params),
    )
    .await;
    assert_eq!(bad_request_message(status, &body), err.message);
}

/// Backlog e54da21d: the routes take the tools' `space`. Naming the default is
/// the answer without it; a space this process cannot embed into is the tool's
/// own 400, on both routes, never an answer from the default space.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_twins_refuse_a_space_they_cannot_embed_into(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "recall-space").await;
    let claim = fixture::seed_public_claim(&pool, agent, "feldspar crystal habit").await;
    sqlx::query(
        "INSERT INTO embedding_spaces (id, name, provider, model, dimension, weights_hash) \
         VALUES (gen_random_uuid(), 'local-8', 'local', 'test-model', 8, 'test-weights')",
    )
    .execute(&pool)
    .await
    .expect("register space");
    let token = bearer(agent, &["claims:read"]);
    let viewer = mcp_viewer(&server, agent).await;

    for name in ["local-8", "no-such-space"] {
        let params = json!({ "query": "feldspar crystal", "space": name });
        let recall = tools::memory::recall(
            &server,
            &viewer,
            serde_json::from_value(params.clone()).unwrap(),
        )
        .await
        .expect_err("the tool refuses");
        let context = tools::recall::recall_with_context(
            &server,
            &viewer,
            serde_json::from_value(params.clone()).unwrap(),
        )
        .await
        .expect_err("the tool refuses");
        for (path, tool_error) in [
            ("/api/v1/recall", recall),
            ("/api/v1/recall/context", context),
        ] {
            let (status, body) = call(
                &router,
                Method::POST,
                path,
                Some(&token),
                Some(params.clone()),
            )
            .await;
            assert_eq!(
                bad_request_message(status, &body),
                tool_error.message,
                "{path} {name}"
            );
        }
    }

    let mut answers = Vec::new();
    for space in [None, Some("openai-3-small-1536")] {
        let (status, body) = call(
            &router,
            Method::POST,
            "/api/v1/recall",
            Some(&token),
            Some(json!({ "query": "feldspar crystal", "min_truth": 0.0, "space": space })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.get("space").is_none(), "{body}");
        answers.push(recall_hits("agent", "route", &body));
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0][0].0, claim.to_string());
}

/// The route ranks its dense leg by a query vector only when the process's
/// embedding provider owns `claims.embedding` (OpenAI), as the tool's
/// OpenAI-only embedder does. `embedding_service_from_env` falls through to
/// Jina or a 1536-d mock, both of which pass the dimension check; their query
/// vectors would rank the dense leg by nothing the query means, where the
/// tool, unable to embed, serves the lexical leg alone.
///
/// One fixture, three providers. With OpenAI the route equals the tool handed
/// the same query vector (dense-leg parity), and the dense leg visibly adds a
/// claim with no lexical match; with the mock or Jina the route equals the
/// tool's lexical answer, which has no such claim. A G member and a
/// non-member are driven each time: G's private claim, reachable only through
/// the dense leg, is recalled only for G and only when the dense leg runs.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_twin_ranks_by_a_query_vector_only_from_the_provider_that_owns_the_claims_column(
    pool: PgPool,
) {
    let (g_member, g) = fixture::seed_agent_with_group(&pool, "recall-dense-g").await;
    let (h_member, _) = fixture::seed_agent_with_group(&pool, "recall-dense-h").await;
    let lexical =
        fixture::seed_public_claim(&pool, g_member, "quorvalium lattice, the public note").await;
    let dense_only =
        fixture::seed_public_claim(&pool, g_member, "an unrelated note on tidal mills").await;
    let g_dense =
        fixture::seed_group_claim(&pool, g_member, g, "group G's note on windmills").await;
    for (claim, axis, tilt) in [(dense_only, 2, 0.1), (g_dense, 3, 0.2)] {
        fixture::set_claim_embedding(
            &pool,
            claim,
            &epigraph_db::pgvector_literal(&tilted(axis, tilt)),
        )
        .await;
    }
    let query = epigraph_db::pgvector_literal(&tilted(1, 0.0));
    let params = json!({ "query": "quorvalium lattice", "min_truth": 0.0, "limit": 10 });

    for (provider, ranks) in [
        (EmbeddingProviderKind::OpenAi, true),
        (EmbeddingProviderKind::Mock, false),
        (EmbeddingProviderKind::Jina, false),
    ] {
        let (router, server) = surfaces_with(
            &pool,
            Some(std::sync::Arc::new(AxisZeroEmbedder)),
            Some(provider),
        )
        .await;
        for (who, agent, sees_g) in [
            ("G member", g_member, true),
            ("H member (not in G)", h_member, false),
        ] {
            let who = format!("{provider:?}/{who}");
            let viewer = mcp_viewer(&server, agent).await;
            let tool = tools::memory::__test_only::recall_with_pgvec(
                &server,
                &viewer,
                serde_json::from_value(params.clone()).unwrap(),
                ranks.then(|| query.clone()),
            )
            .await
            .expect("recall");
            let tool = tool_json(&tool);
            let (status, body) = call(
                &router,
                Method::POST,
                "/api/v1/recall",
                Some(&bearer(agent, &["claims:read"])),
                Some(params.clone()),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{who}: {body}");
            assert_eq!(
                body["results"], tool["results"],
                "{who}: the route and the tool disagree on a hit"
            );

            let hits = recall_hits(&who, "route", &body);
            let ids: Vec<&str> = hits.iter().map(|(id, _)| id.as_str()).collect();
            assert!(
                ids.contains(&lexical.to_string().as_str()),
                "{who}: the lexical match is recalled: {body}"
            );
            assert_eq!(
                ids.contains(&dense_only.to_string().as_str()),
                ranks,
                "{who}: the claim with no lexical match is recalled only by a dense leg \
                 the provider may rank: {body}"
            );
            assert_eq!(
                ids.contains(&g_dense.to_string().as_str()),
                ranks && sees_g,
                "{who}: G's private claim is recalled only for G, and only by the dense leg: {body}"
            );
        }
    }
}

// ── recall_with_context ────────────────────────────────────────────────────

const DIM: usize = 1536;

/// A 1536-d vector: 1.0 on axis 0, `tilt` on axis `axis`.
fn tilted(axis: usize, tilt: f32) -> Vec<f32> {
    let mut v = vec![0.0f32; DIM];
    v[0] = 1.0;
    v[axis] = tilt;
    v
}

/// The router's embedding service: every query embeds to axis 0, so the
/// route's query vector is a known literal the tool's test entry point can be
/// handed too.
struct AxisZeroEmbedder;

#[async_trait::async_trait]
impl epigraph_embeddings::EmbeddingService for AxisZeroEmbedder {
    async fn generate(&self, _text: &str) -> Result<Vec<f32>, epigraph_embeddings::EmbeddingError> {
        Ok(tilted(1, 0.0))
    }
    async fn batch_generate(
        &self,
        texts: &[&str],
    ) -> Result<Vec<Vec<f32>>, epigraph_embeddings::EmbeddingError> {
        Ok(texts.iter().map(|_| tilted(1, 0.0)).collect())
    }
    fn dimension(&self) -> usize {
        DIM
    }
    fn token_usage(&self) -> epigraph_embeddings::TokenUsage {
        epigraph_embeddings::TokenUsage::default()
    }
    fn reset_token_usage(&self) {}
    async fn health_check(&self) -> Result<(), epigraph_embeddings::EmbeddingError> {
        Ok(())
    }
}

/// A `recall_with_context` answer without its `recall_event_id`, which is
/// minted fresh per call.
fn without_event_id(mut v: Value) -> Value {
    if let Some(map) = v.as_object_mut() {
        map.remove("recall_event_id");
    }
    v
}

/// Backlog e4437f4d: `POST /api/v1/recall/context` answers what MCP
/// `recall_with_context` answers, for a member of the group that owns one
/// private claim and a member of the group that owns another. The route
/// embeds the query with its embedding service ([`AxisZeroEmbedder`]); the
/// tool is handed the same query vector through its test entry point, which
/// runs everything the tool runs after `embedder.generate`. The comparison is
/// the whole answer but its per-call `recall_event_id`: every hit and all its
/// context, and the caller's corpus scope.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_with_context_twin_returns_the_tool_answer_and_hides_another_groups_claim(
    pool: PgPool,
) {
    let (router, server) = surfaces_with(
        &pool,
        Some(std::sync::Arc::new(AxisZeroEmbedder)),
        Some(EmbeddingProviderKind::OpenAi),
    )
    .await;
    let (g_member, g) = fixture::seed_agent_with_group(&pool, "rwc-g").await;
    let (h_member, h) = fixture::seed_agent_with_group(&pool, "rwc-h").await;
    let public = fixture::seed_public_claim(&pool, g_member, "the public note").await;
    let g_claim = fixture::seed_group_claim(&pool, g_member, g, "group G's note").await;
    let h_claim = fixture::seed_group_claim(&pool, h_member, h, "group H's note").await;
    // Distinct distances from the query, so the rank order is fixed.
    for (claim, axis, tilt) in [(public, 1, 0.1), (g_claim, 2, 0.2), (h_claim, 3, 0.3)] {
        fixture::set_claim_embedding(
            &pool,
            claim,
            &epigraph_db::pgvector_literal(&tilted(axis, tilt)),
        )
        .await;
    }
    let query = epigraph_db::pgvector_literal(&tilted(1, 0.0));
    let params = json!({ "query": "which note", "min_truth": 0.0, "limit": 10 });

    for (who, agent, sees_g, sees_h) in [
        ("G member", g_member, true, false),
        ("H member (not in G)", h_member, false, true),
    ] {
        let viewer = mcp_viewer(&server, agent).await;
        let tool = tools::recall::__test_only::recall_with_context_with_pgvec(
            &server,
            &viewer,
            serde_json::from_value(params.clone()).unwrap(),
            1536,
            &query,
        )
        .await
        .expect("recall_with_context");
        let tool = tool_json(&tool);
        let (status, body) = call(
            &router,
            Method::POST,
            "/api/v1/recall/context",
            Some(&bearer(agent, &["claims:read"])),
            Some(params.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{who}: {body}");
        assert_eq!(
            without_event_id(body.clone()),
            without_event_id(tool),
            "{who}: the route and the tool answer differently"
        );

        let ids: Vec<&str> = body["results"]
            .as_array()
            .unwrap_or_else(|| panic!("{who}: a results array: {body}"))
            .iter()
            .map(|r| r["paragraph_id"].as_str().expect("paragraph_id"))
            .collect();
        assert!(
            ids.contains(&public.to_string().as_str()),
            "{who}: the public claim is recalled: {body}"
        );
        assert_eq!(
            ids.contains(&g_claim.to_string().as_str()),
            sees_g,
            "{who}: G's private claim is recalled only for G: {body}"
        );
        assert_eq!(
            ids.contains(&h_claim.to_string().as_str()),
            sees_h,
            "{who}: H's private claim is recalled only for H: {body}"
        );
    }
}

/// A claim that waits for review, or was rejected by one (migration 417), says
/// so in the answer of `POST /api/v1/recall/context` as in the tool's, and in
/// the workflow search that ranks by the query vector; a committed one carries
/// no `candidate_state`.
#[sqlx::test(migrations = "../../migrations")]
async fn context_recall_and_workflow_search_mark_what_is_not_committed(pool: PgPool) {
    let (router, server) = surfaces_with(
        &pool,
        Some(std::sync::Arc::new(AxisZeroEmbedder)),
        Some(EmbeddingProviderKind::OpenAi),
    )
    .await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "marks").await;
    let mut claims = Vec::new();
    for (text, axis) in [("committed", 1), ("waiting", 2), ("rejected", 3)] {
        let claim = fixture::seed_public_claim(&pool, agent, &format!("a {text} plan")).await;
        let vector = epigraph_db::pgvector_literal(&tilted(axis, 0.1));
        fixture::set_claim_embedding(&pool, claim, &vector).await;
        claims.push(claim);
    }
    sqlx::query(
        "UPDATE claims SET labels = ARRAY['workflow'], truth_value = 0.9 WHERE id = ANY($1)",
    )
    .bind(&claims)
    .execute(&pool)
    .await
    .expect("label the plans");
    sqlx::raw_sql(&format!(
        "SET session_replication_role = replica; \
         UPDATE claims SET candidate_state = 'candidate' WHERE id = '{}'; \
         UPDATE claims SET candidate_state = 'rejected', candidate_decided_by = agent_id, \
                candidate_decided_at = now(), candidate_reason = 'no' WHERE id = '{}'; \
         RESET session_replication_role;",
        claims[1], claims[2]
    ))
    .execute(&pool)
    .await
    .expect("plant the states");
    let expected = [Value::Null, json!("candidate"), json!("rejected")];
    let marks = |rows: &Value, key: &str| {
        claims
            .iter()
            .map(|claim| {
                let rows = rows.as_array().unwrap_or_else(|| panic!("no rows: {rows}"));
                let row = rows.iter().find(|r| r[key] == json!(claim));
                let row = row.unwrap_or_else(|| panic!("no {claim} in {rows:?}"));
                row["candidate_state"].clone()
            })
            .collect::<Vec<_>>()
    };

    let token = bearer(agent, &["claims:read"]);
    let params = json!({ "query": "which plan", "min_truth": 0.0, "limit": 10 });
    let viewer = mcp_viewer(&server, agent).await;
    let tool = tools::recall::__test_only::recall_with_context_with_pgvec(
        &server,
        &viewer,
        serde_json::from_value(params.clone()).unwrap(),
        1536,
        &epigraph_db::pgvector_literal(&tilted(1, 0.0)),
    )
    .await
    .expect("recall_with_context");
    assert_eq!(
        marks(&tool_json(&tool)["results"], "paragraph_id"),
        expected
    );
    let (status, body) = call(
        &router,
        Method::POST,
        "/api/v1/recall/context",
        Some(&token),
        Some(params),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(marks(&body["results"], "paragraph_id"), expected);

    let path = "/api/v1/workflows/search?goal=which&min_truth=0.0&limit=10";
    let (status, body) = get(&router, path, &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["workflows"][0]["similarity"].is_number(),
        "PREMISE: ranked by the query vector: {body}"
    );
    assert_eq!(marks(&body["workflows"], "workflow_id"), expected);
}

/// The tool's `invalid_params` is the route's 400, with the same text, and is
/// answered before the query is embedded (this router has no embedding
/// service, which would otherwise be a 500). With nothing to refuse, the
/// missing service is the tool's "could not embed the query" fault: a 500,
/// never a ranking by some stand-in vector.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_with_context_twin_refuses_as_the_tool_and_never_ranks_without_an_embedding(
    pool: PgPool,
) {
    let (router, server) = surfaces(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "rwc-bad").await;
    let token = bearer(agent, &["claims:read"]);
    let viewer = mcp_viewer(&server, agent).await;

    for params in [
        json!({ "query": "anything", "centroid_dim": 3072 }),
        json!({ "query": "anything", "diverse": true, "paper_doi_filter": "10.5555/x" }),
    ] {
        let err = tools::recall::recall_with_context(
            &server,
            &viewer,
            serde_json::from_value(params.clone()).unwrap(),
        )
        .await
        .expect_err("refused");
        let (status, body) = call(
            &router,
            Method::POST,
            "/api/v1/recall/context",
            Some(&token),
            Some(params),
        )
        .await;
        assert_eq!(bad_request_message(status, &body), err.message);
    }

    let (status, body) = call(
        &router,
        Method::POST,
        "/api/v1/recall/context",
        Some(&token),
        Some(json!({ "query": "anything" })),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
}

/// `POST /api/v1/recall/context` has no lexical leg to fall back to, so a
/// provider that does not own `claims.embedding` (the mock or Jina, both 1536-d
/// here) is the tool's "could not embed the query" fault: a 500, never a
/// ranking by that provider's vector. OpenAI's ranks, as the control. The
/// tool itself, with no OpenAI embedder, refuses the same request.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_with_context_twin_never_ranks_by_a_provider_that_does_not_own_the_claims_column(
    pool: PgPool,
) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "rwc-provider").await;
    let public = fixture::seed_public_claim(&pool, agent, "the public note").await;
    fixture::set_claim_embedding(
        &pool,
        public,
        &epigraph_db::pgvector_literal(&tilted(1, 0.1)),
    )
    .await;
    let params = json!({ "query": "which note", "min_truth": 0.0, "limit": 10 });

    for (provider, ranks) in [
        (EmbeddingProviderKind::OpenAi, true),
        (EmbeddingProviderKind::Mock, false),
        (EmbeddingProviderKind::Jina, false),
    ] {
        let (router, server) = surfaces_with(
            &pool,
            Some(std::sync::Arc::new(AxisZeroEmbedder)),
            Some(provider),
        )
        .await;
        let (status, body) = call(
            &router,
            Method::POST,
            "/api/v1/recall/context",
            Some(&bearer(agent, &["claims:read"])),
            Some(params.clone()),
        )
        .await;
        if ranks {
            assert_eq!(status, StatusCode::OK, "{provider:?}: {body}");
            assert!(
                body["results"].as_array().is_some_and(|r| r
                    .iter()
                    .any(|h| h["paragraph_id"] == json!(public.to_string()))),
                "{provider:?}: the embedded claim is ranked: {body}"
            );
        } else {
            assert_eq!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{provider:?}: ranked by a vector outside the claims space: {body}"
            );
            let viewer = mcp_viewer(&server, agent).await;
            tools::recall::recall_with_context(
                &server,
                &viewer,
                serde_json::from_value(params.clone()).unwrap(),
            )
            .await
            .expect_err("the tool cannot embed without OpenAI");
        }
    }
}

// ── the viewer lens ────────────────────────────────────────────────────────

/// A public claim whose only input is an edge co-owned by two groups, and
/// the agents inside both of them and inside one.
async fn co_owned_input(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
    use epigraph_engine::edge_factor::{
        auto_wire_ds_for_edge, ensure_binary_frame, recompute_atom_cache, CacheWriteCause,
        EdgeFactorOutcome, LegacyFold,
    };
    let public = fixture::public_viewer(pool).await;
    let (both, owner_group) = fixture::seed_human_operator(pool, "rest-lens-both").await;
    let (co_only, _) = fixture::seed_human_operator(pool, "rest-lens-co-only").await;
    let (author, _) = fixture::seed_agent_with_group(pool, "rest-lens-author").await;
    let team = fixture::verb_team_group(pool, "Synthetic REST Lens Team", both).await;
    fixture::verb_team_group_add(pool, team, co_only, "reader").await;

    let mut conn = pool.acquire().await.expect("acquire");
    ensure_binary_frame(&mut conn, &public)
        .await
        .expect("binary_truth");
    let target = fixture::seed_public_claim(pool, author, "quorvalium lens target").await;
    let source = fixture::seed_public_claim(pool, author, "quorvalium lens source").await;
    sqlx::query("UPDATE claims SET belief = 0.8, plausibility = 0.9 WHERE id = $1")
        .bind(source)
        .execute(pool)
        .await
        .expect("believe the source");
    let edge = fixture::seed_edge(pool, source, target).await;
    let out = auto_wire_ds_for_edge(&mut conn, &public, edge, author, source, target, "supports")
        .await
        .expect("wire the edge factor");
    assert_eq!(out, EdgeFactorOutcome::Wired, "PREMISE: the edge wires");
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = $3 \
          WHERE id = $1",
    )
    .bind(edge)
    .bind(owner_group)
    .bind(team)
    .execute(pool)
    .await
    .expect("co-own the edge");
    recompute_atom_cache(
        &mut conn,
        &public,
        target,
        CacheWriteCause::Organic,
        LegacyFold::OwnerFrame,
    )
    .await
    .expect("recompute the shared cache");
    (target, both, co_only)
}

/// Backlog c08ba5fa: `viewer_lens` on `POST /api/v1/recall`,
/// `POST /api/v1/recall/context` and `GET /api/v1/claims/:id/belief` serves
/// the caller's own fold, the one MCP `get_belief` serves it, and nothing
/// without the flag. The router embeds every query to axis 0, since
/// `/recall/context` ranks by embedding only.
#[sqlx::test(migrations = "../../migrations")]
async fn the_viewer_lens_twins_serve_the_callers_own_fold(pool: PgPool) {
    let (router, server) = surfaces_with(
        &pool,
        Some(std::sync::Arc::new(AxisZeroEmbedder)),
        Some(EmbeddingProviderKind::OpenAi),
    )
    .await;
    let (target, both, co_only) = co_owned_input(&pool).await;
    let near = epigraph_db::pgvector_literal(&tilted(1, 0.1));
    fixture::set_claim_embedding(&pool, target, &near).await;
    let id = target.to_string();

    for (who, agent) in [("both", both), ("co-owner only", co_only)] {
        let token = bearer(agent, &["claims:read"]);
        let viewer = mcp_viewer(&server, agent).await;
        let tool = tools::ds::get_belief(
            &server,
            &viewer,
            serde_json::from_value(json!({ "claim_id": id, "viewer_lens": true })).unwrap(),
        )
        .await
        .expect("get_belief");
        let expected = tool_json(&tool).get("lensed_belief").cloned();
        if who == "both" {
            let lens = expected.as_ref().expect("a lens inside both groups");
            assert_eq!(lens["kind"], "viewer", "{who}: {lens}");
            assert!(lens["belief"].as_f64().expect("belief") > 0.0, "{lens}");
        } else {
            assert_eq!(expected, None, "{who}: no input it may read, no lens");
        }

        for (flag, want) in [(true, expected.as_ref()), (false, None)] {
            let path = format!("/api/v1/claims/{id}/belief?viewer_lens={flag}");
            let (status, body) = call(&router, Method::GET, &path, Some(&token), None).await;
            assert_eq!(status, StatusCode::OK, "{who}: {body}");
            assert_eq!(body.get("lensed_belief"), want, "{who}, {flag}: {body}");

            let params = json!({ "query": "quorvalium lens target", "min_truth": 0.0,
                                 "limit": 10, "viewer_lens": flag });
            for (path, key) in [
                ("/api/v1/recall", "claim_id"),
                ("/api/v1/recall/context", "paragraph_id"),
            ] {
                let (status, body) = call(
                    &router,
                    Method::POST,
                    path,
                    Some(&token),
                    Some(params.clone()),
                )
                .await;
                let at = format!("{path}, {who}, {flag}");
                assert_eq!(status, StatusCode::OK, "{at}: {body}");
                let hit = body["results"]
                    .as_array()
                    .and_then(|r| r.iter().find(|h| h[key] == json!(id)))
                    .unwrap_or_else(|| panic!("{at}: PREMISE: the target is recalled: {body}"));
                assert_eq!(hit.get("lensed_belief"), want, "{at}: {hit}");
            }
        }
        let (_, plain) = call(
            &router,
            Method::GET,
            &format!("/api/v1/claims/{id}/belief"),
            Some(&token),
            None,
        )
        .await;
        assert!(plain.get("lensed_belief").is_none(), "{who}: {plain}");
    }
}

/// `viewer_lens` beside `frame_id` or `perspective_id` is a 400 on the
/// belief route, as it is `invalid_params` on the tool.
#[sqlx::test(migrations = "../../migrations")]
async fn the_belief_route_refuses_the_viewer_lens_beside_a_frame_or_a_perspective(pool: PgPool) {
    let (router, _) = surfaces(&pool).await;
    let (target, both, _) = co_owned_input(&pool).await;
    let token = bearer(both, &["claims:read"]);
    for beside in ["frame_id", "perspective_id"] {
        let path = format!(
            "/api/v1/claims/{target}/belief?viewer_lens=true&{beside}={}",
            Uuid::new_v4()
        );
        let (status, body) = call(&router, Method::GET, &path, Some(&token), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{beside}: {body}");
        assert!(body.to_string().contains(beside), "{beside}: {body}");
    }
}
