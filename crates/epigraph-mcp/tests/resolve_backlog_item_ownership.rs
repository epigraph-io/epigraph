//! Integration test for the owner-or-admin check in
//! [`resolve_backlog_item`] (deferred-review item #2 of the
//! backlog-retirement work; cross-agent unblock for backlog item
//! `a4cc08a6`).
//!
//! Background: previously `resolve_backlog_item` called
//! `ClaimRepository::update_labels` directly on the repo layer, bypassing
//! the HTTP `PATCH /api/v1/claims/:id/labels` route's
//! `require_owner_or_admin` middleware. A token with `claims:write`
//! could retire ANY agent's claim. The fix mirrors the HTTP check inside
//! the MCP handler.
//!
//! `AuthContext` is now propagated from the HTTP `Bearer` middleware
//! into rmcp's `RequestContext::extensions` by `server::call_tool`, and
//! `resolve_backlog_item` takes an `Option<&AuthContext>`. Two paths:
//!
//! - **With `auth = Some(_)`:** `claims:admin` OR principal-equality
//!   against the claim's `agent_id` (mirrors HTTP layer).
//! - **With `auth = None`:** legacy fallback — agent-equality vs the
//!   server's own signer agent. This preserves stdio transport's
//!   behavior (no per-request identity available there).
//!
//! This file tests both. The HTTP-path admin/principal combinations are
//! exercised by `cross_agent_admin_scope_*` tests; the stdio-path
//! foreign/own-signer tests use `auth = None`.
//!
//! - **stdio + foreign-agent claim → FORBIDDEN.** Seeds a claim authored
//!   by a freshly-inserted foreign agent UUID. `resolve_backlog_item`
//!   must refuse with INVALID_PARAMS.
//! - **stdio + own-signer claim → OK.** Submits a claim through the
//!   same MCP server (auto-registers the signer agent), then retires
//!   it. Must succeed.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::ClaimId;
use epigraph_db::ClaimRepository;
use epigraph_mcp::tools::claims::resolve_backlog_item;
use epigraph_mcp::types::{ResolveBacklogItemParams, SubmitClaimParams};
use rmcp::model::CallToolResult;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

mod common;
use common::build_scoped_test_server;

#[sqlx::test(migrations = "../../migrations")]
async fn resolve_backlog_item_refuses_foreign_agent_claim(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);

    // Bootstrap the server's signer agent so `resolve_backlog_item`'s
    // internal `agent_id().await` resolves to a real registered UUID.
    let _server_agent = bootstrap_server_agent(&server, &pool).await;

    // Seed a backlog claim authored by a DIFFERENT, foreign agent. The
    // MCP handler should refuse to retire it.
    let foreign_agent = seed_random_agent(&pool).await;
    let foreign_claim = seed_claim_with_agent(&pool, foreign_agent, &["backlog"]).await;

    let err = resolve_backlog_item(
        &server,
        &viewer,
        ResolveBacklogItemParams {
            original_id: foreign_claim.as_uuid().to_string(),
            resolution_content: "should be rejected".to_string(),
            methodology: None,
            basis_claim_ids: Vec::new(),
        },
        None,
    )
    .await
    .expect_err("resolve_backlog_item must refuse a foreign-agent claim");

    // The error should explicitly cite ownership / lack of permission.
    let msg = err.message.to_string();
    assert!(
        msg.contains("owned by") && msg.contains("cannot retire"),
        "error must explain the ownership refusal, got: {msg:?}"
    );

    // The foreign claim must NOT have been label-patched as a side effect.
    let labels = ClaimRepository::get_labels(&pool, &viewer, foreign_claim)
        .await
        .expect("get_labels foreign");
    assert!(
        !labels.contains(&"resolved".to_string()),
        "foreign claim must NOT have been labeled 'resolved' \
         (side-effect leak past the authz check): {labels:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn resolve_backlog_item_permits_own_signer_claim(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);

    // Submit a backlog claim THROUGH the server (so its agent_id is the
    // server's own signer). Then retire it: must succeed.
    let result = epigraph_mcp::tools::claims::submit_claim(
        &server,
        &viewer,
        SubmitClaimParams {
            content: "open backlog item authored by server signer".into(),
            methodology: "deductive_logic".into(),
            evidence_data: "ev".into(),
            evidence_type: "logical".into(),
            confidence: 0.5,
            source_url: None,
            reasoning: None,
            labels: vec!["backlog".into()],
            novelty_threshold: None,
            visibility: Some("public".to_string()),
            group_id: None,
            dataset: None,
        },
        None,
    )
    .await
    .expect("submit_claim");
    let body = parse_json(&result);
    let claim_id: Uuid = body["claim_id"]
        .as_str()
        .expect("claim_id is string")
        .parse()
        .expect("valid UUID");

    let result = resolve_backlog_item(
        &server,
        &viewer,
        ResolveBacklogItemParams {
            original_id: claim_id.to_string(),
            resolution_content: "retired by own signer".to_string(),
            methodology: None,
            basis_claim_ids: Vec::new(),
        },
        None,
    )
    .await
    .expect("resolve_backlog_item must permit retirement of own claim");

    let body = parse_json(&result);
    let labels: Vec<String> = body["original_labels"]
        .as_array()
        .expect("original_labels is array")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        labels.contains(&"resolved".to_string()),
        "own claim's label patch must succeed: {labels:?}"
    );
}

// ── HTTP-path tests: AuthContext present ────────────────────────────────────
//
// These exercise the path that was previously unreachable. With an
// `AuthContext` propagated from the HTTP bearer middleware, an admin
// token can retire a foreign-agent claim and a non-admin matching
// principal can retire its own.

/// `auth.has_scope("claims:admin")` should allow retirement of a
/// foreign-agent claim — the cross-agent unblock for backlog
/// `a4cc08a6`.
#[sqlx::test(migrations = "../../migrations")]
async fn resolve_backlog_item_admin_scope_overrides_foreign_agent(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);

    let foreign_agent = seed_random_agent(&pool).await;
    let foreign_claim = seed_claim_with_agent(&pool, foreign_agent, &["backlog"]).await;

    let (admin_auth, admin_viewer) = common::server_admin(&server).await;
    // A live claims:admin grant on the token's client record: the foreign
    // claim's group is not the admin's, so the write takes the audited admin
    // path (batch H-b, D2), which re-checks exactly this record.
    common::seed_admin_grant(&pool, &admin_auth).await;

    let result = resolve_backlog_item(
        &server,
        &admin_viewer,
        ResolveBacklogItemParams {
            original_id: foreign_claim.as_uuid().to_string(),
            resolution_content: "retired by admin token".to_string(),
            methodology: None,
            basis_claim_ids: Vec::new(),
        },
        Some(&admin_auth),
    )
    .await
    .expect("admin scope must override foreign-agent ownership check");

    let body = parse_json(&result);
    let labels: Vec<String> = body["original_labels"]
        .as_array()
        .expect("original_labels is array")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        labels.contains(&"resolved".to_string()),
        "admin retirement must patch the foreign claim's labels: {labels:?}"
    );
}

/// Non-admin token whose agent principal (`auth.agent_id`) equals the
/// claim's `agent_id` should pass: the author arm, the only token-derived
/// ownership arm (backlog 8d878778 removed the `owner_id`/`client_id` one).
#[sqlx::test(migrations = "../../migrations")]
async fn resolve_backlog_item_matching_principal_passes_without_admin(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);

    let agent = seed_random_agent(&pool).await;
    let claim = seed_claim_with_agent(&pool, agent, &["backlog"]).await;

    // Caller is `claims:write`-only and IS the claim's author (`auth.agent_id`
    // == claim.agent_id). The author writes the resolution into its own group.
    common::personal_group_of(&pool, agent).await;
    let auth = make_auth(&["claims:write"], agent);
    let author_viewer = epigraph_db::visibility::Viewer::resolve(&pool, agent)
        .await
        .expect("author viewer");

    let result = resolve_backlog_item(
        &server,
        &author_viewer,
        ResolveBacklogItemParams {
            original_id: claim.as_uuid().to_string(),
            resolution_content: "retired by owning principal".to_string(),
            methodology: None,
            basis_claim_ids: Vec::new(),
        },
        Some(&auth),
    )
    .await
    .expect("owning principal must succeed without admin scope");

    let body = parse_json(&result);
    let labels: Vec<String> = body["original_labels"]
        .as_array()
        .expect("original_labels is array")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        labels.contains(&"resolved".to_string()),
        "matching-principal retirement must patch labels: {labels:?}"
    );
}

/// Foreign-agent claim + non-matching principal + no admin scope must
/// be denied even when an `AuthContext` is present. This is the
/// negative test for the admin/principal gate.
#[sqlx::test(migrations = "../../migrations")]
async fn resolve_backlog_item_foreign_principal_without_admin_denied(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);

    let foreign_agent = seed_random_agent(&pool).await;
    let foreign_claim = seed_claim_with_agent(&pool, foreign_agent, &["backlog"]).await;

    // Caller is some other real agent — neither admin nor owner.
    let (_caller, auth, caller_viewer) = common::seed_caller(&pool, &["claims:write"]).await;

    let err = resolve_backlog_item(
        &server,
        &caller_viewer,
        ResolveBacklogItemParams {
            original_id: foreign_claim.as_uuid().to_string(),
            resolution_content: "should be rejected".to_string(),
            methodology: None,
            basis_claim_ids: Vec::new(),
        },
        Some(&auth),
    )
    .await
    .expect_err("non-admin foreign principal must be denied");

    let msg = err.message.to_string();
    assert!(
        msg.contains("claims:admin") || msg.contains("ownership"),
        "denial must cite the required permission, got: {msg:?}"
    );

    let labels = ClaimRepository::get_labels(&pool, &viewer, foreign_claim)
        .await
        .expect("get_labels foreign");
    assert!(
        !labels.contains(&"resolved".to_string()),
        "foreign claim must NOT have been labeled 'resolved' after deny: {labels:?}"
    );
}

/// A token for `agent` as `oauth/token.rs` mints one since PR-02: `agent_id` is
/// the `agents.id`. Batch H-b's D1 authors every write as `auth.agent_id` and
/// refuses a token without one, so a token with no agent (this helper's shape
/// before H-b) now has no write authority at all.
fn make_auth(scopes: &[&str], agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Service,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

fn parse_json(result: &CallToolResult) -> Value {
    let text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content block");
    serde_json::from_str(&text).expect("response is JSON")
}

/// Submit a throwaway claim through the server to force registration of
/// the server's signer agent. The agent UUID returned is unused by
/// callers that just want the side-effect (registration); the foreign-
/// agent test path discards it.
async fn bootstrap_server_agent(server: &epigraph_mcp::EpiGraphMcpFull, pool: &PgPool) -> Uuid {
    let viewer = fixture::public_viewer(pool).await;
    let result = epigraph_mcp::tools::claims::submit_claim(
        server,
        &viewer,
        SubmitClaimParams {
            content: "bootstrap claim for ownership test".into(),
            methodology: "deductive_logic".into(),
            evidence_data: "ev".into(),
            evidence_type: "logical".into(),
            confidence: 0.5,
            source_url: None,
            reasoning: None,
            labels: vec![],
            novelty_threshold: None,
            visibility: Some("public".to_string()),
            group_id: None,
            dataset: None,
        },
        None,
    )
    .await
    .expect("bootstrap submit_claim");
    let body = parse_json(&result);
    let claim_id: Uuid = body["claim_id"]
        .as_str()
        .expect("claim_id is string")
        .parse()
        .expect("valid UUID");
    let (agent_id,): (Uuid,) = sqlx::query_as("SELECT agent_id FROM claims WHERE id = $1")
        .bind(claim_id)
        .fetch_one(pool)
        .await
        .expect("fetch agent_id");
    agent_id
}

async fn seed_random_agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    // Use a unique-per-id public key so we don't collide with the
    // server-signer's deterministic public_key.
    let pk: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO agents (id, public_key) VALUES ($1, $2) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(&pk)
    .execute(pool)
    .await
    .expect("seed foreign agent");
    id
}

async fn seed_claim_with_agent(pool: &PgPool, agent_id: Uuid, labels: &[&str]) -> ClaimId {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id
        .as_bytes()
        .iter()
        .copied()
        .chain(std::iter::repeat_n(0, 16))
        .take(32)
        .collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                             labels, is_current, supersedes) \
         VALUES ($1, $2, $3, 0.5, $4, $5, true, NULL)",
    )
    .bind(id)
    .bind(format!("foreign claim {id}"))
    .bind(hash)
    .bind(agent_id)
    .bind(labels.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    .execute(pool)
    .await
    .expect("seed foreign claim");
    ClaimId::from_uuid(id)
}
