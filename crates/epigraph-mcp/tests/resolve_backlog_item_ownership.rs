//! The owner-group gate in [`resolve_backlog_item`] (deferred-review item #2
//! of the backlog-retirement work; cross-agent unblock for backlog item
//! `a4cc08a6`), on the APPLICATION ROLE.
//!
//! Background: `resolve_backlog_item` once called
//! `ClaimRepository::update_labels` directly, bypassing the HTTP
//! `PATCH /api/v1/claims/:id/labels` route's ownership middleware, so a
//! `claims:write` token could retire ANY claim. The MCP handler now gates the
//! retirement itself. Since ownership P1 (backlog 2e2c3ec3) the gate is
//! CONTROL OF THE CLAIM'S OWNER GROUP on both transports: a live writer of the
//! group that owns the item (a backlog `resolved` needs a WRITER), whoever
//! authored it, or `claims:admin` over HTTP on the audited admin path. Before
//! P1 it compared the caller with the claim's AUTHOR (and over stdio with the
//! server's signer).
//!
//! - stdio, an item in a group the server's agent does not write: REFUSED by
//!   the coded `not_claim_writer` refusal, nothing labelled;
//! - stdio, an item the server submitted itself: admitted;
//! - HTTP, `claims:admin` on a foreign group's item: admitted;
//! - HTTP, a writer of the owning group that did NOT author the item:
//!   admitted without `claims:admin`;
//! - HTTP, a caller outside the owning group without `claims:admin`: REFUSED.
//!
//! Both of the server's pools are downgraded to `epigraph_app`, so the gate
//! and row security both decide as in production (a `BYPASSRLS` session
//! bypasses row security, leaving the gate the only refusal).

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::errors::McpError;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::claims::resolve_backlog_item;
use epigraph_mcp::types::{ResolveBacklogItemParams, SubmitClaimParams};
use rmcp::model::CallToolResult;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

mod common;
use common::build_scoped_test_server;

async fn app_role_server(pool: &PgPool) -> (EpiGraphMcpFull, Uuid) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every refusal here is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let server = build_scoped_test_server(plain, scoped);
    let agent = server.server_agent_id().await.expect("server agent");
    (server, agent)
}

fn params(original: Uuid, content: &str) -> ResolveBacklogItemParams {
    ResolveBacklogItemParams {
        original_id: original.to_string(),
        resolution_content: content.to_string(),
        methodology: None,
        basis_claim_ids: Vec::new(),
    }
}

/// `err` is the gate's coded `not_claim_writer` refusal for `claim`.
fn assert_not_claim_writer(err: &McpError, claim: Uuid, who: &str) {
    let data = err
        .data
        .as_ref()
        .unwrap_or_else(|| panic!("{who}: a coded refusal carries data: {err:?}"));
    assert_eq!(data["error"], "not_owner", "{who}: {err:?}");
    assert_eq!(data["rule"], "not_claim_writer", "{who}: {err:?}");
    assert_eq!(data["claim_id"], claim.to_string(), "{who}: {err:?}");
}

/// The `resolved` label is on `claim` (read privileged).
async fn is_resolved(pool: &PgPool, claim: Uuid) -> bool {
    let labels: Vec<String> = sqlx::query_scalar("SELECT labels FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("labels");
    labels.contains(&"resolved".to_string())
}

/// A PUBLIC `backlog` claim authored by `author`, owned by `group`.
async fn backlog_item(pool: &PgPool, author: Uuid, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5, ARRAY['backlog'])",
    )
    .bind(id)
    .bind(format!("backlog item {id}"))
    .bind(&hash)
    .bind(author)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed backlog item");
    id
}

/// A backlog item authored by a stranger, in the stranger's personal group.
async fn foreign_item(pool: &PgPool) -> Uuid {
    let (stranger, group) = fixture::seed_agent_with_group(pool, "rbo-stranger").await;
    backlog_item(pool, stranger, group).await
}

#[sqlx::test(migrations = "../../migrations")]
async fn resolve_backlog_item_refuses_foreign_agent_claim(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let viewer = epigraph_db::visibility::Viewer::resolve(&pool, me)
        .await
        .expect("server viewer");
    let foreign = foreign_item(&pool).await;

    let err = resolve_backlog_item(
        &server,
        &viewer,
        params(foreign, "should be rejected"),
        None,
    )
    .await
    .expect_err("resolve_backlog_item must refuse an item outside the server's groups");
    assert_not_claim_writer(&err, foreign, "stdio");
    assert!(
        !is_resolved(&pool, foreign).await,
        "the refused item must NOT have been labelled 'resolved'"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn resolve_backlog_item_permits_own_signer_claim(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let viewer = epigraph_db::visibility::Viewer::resolve(&pool, me)
        .await
        .expect("server viewer");

    // Submit a backlog claim THROUGH the server, so it is owned by a group the
    // server's agent writes. Then retire it: must succeed.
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
    let claim_id: Uuid = parse_json(&result)["claim_id"]
        .as_str()
        .expect("claim_id is string")
        .parse()
        .expect("valid UUID");

    let result = resolve_backlog_item(
        &server,
        &viewer,
        params(claim_id, "retired by own signer"),
        None,
    )
    .await
    .expect("resolve_backlog_item must permit retirement of the server's own item");
    let labels: Vec<String> = parse_json(&result)["original_labels"]
        .as_array()
        .expect("original_labels is array")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(labels.contains(&"resolved".to_string()), "{labels:?}");
}

// ── HTTP path: AuthContext present ──────────────────────────────────────────

/// `claims:admin` retires an item in a group it does not write, on the audited
/// admin path: the cross-agent unblock for backlog `a4cc08a6`.
#[sqlx::test(migrations = "../../migrations")]
async fn resolve_backlog_item_admin_scope_overrides_foreign_agent(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let foreign = foreign_item(&pool).await;
    let (admin_auth, admin_viewer) = common::server_admin(&server).await;
    // A live claims:admin grant on the token's client record: the item's
    // group is not the admin's, so the write takes the audited admin path,
    // which re-checks exactly this record.
    common::seed_admin_grant(&pool, &admin_auth).await;

    resolve_backlog_item(
        &server,
        &admin_viewer,
        params(foreign, "retired by admin token"),
        Some(&admin_auth),
    )
    .await
    .expect("claims:admin must retire an item outside its groups");
    assert!(is_resolved(&pool, foreign).await);
}

/// A `claims:write`-only caller that WRITES the item's owning group, and did
/// not author the item, retires it (ownership P1: a backlog `resolved` needs
/// a WRITER). Before P1 this was
/// `resolve_backlog_item_matching_principal_passes_without_admin`, keyed on
/// the author.
#[sqlx::test(migrations = "../../migrations")]
async fn resolve_backlog_item_owner_group_writer_passes_without_admin(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (w, w_group) = fixture::seed_agent_with_group(&pool, "rbo-writer").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "rbo-author").await;
    let item = backlog_item(&pool, author, w_group).await;
    let auth = make_auth(&["claims:write"], w);
    let w_viewer = epigraph_db::visibility::Viewer::resolve(&pool, w)
        .await
        .expect("writer viewer");

    resolve_backlog_item(
        &server,
        &w_viewer,
        params(item, "retired by a writer"),
        Some(&auth),
    )
    .await
    .expect("a writer of the owning group retires the item without claims:admin");
    assert!(is_resolved(&pool, item).await);
}

/// A caller outside the item's owning group, without `claims:admin`, is
/// refused by the coded refusal even with an `AuthContext`.
#[sqlx::test(migrations = "../../migrations")]
async fn resolve_backlog_item_foreign_principal_without_admin_denied(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let foreign = foreign_item(&pool).await;
    let (caller, _) = fixture::seed_agent_with_group(&pool, "rbo-caller").await;
    let auth = make_auth(&["claims:write"], caller);
    let caller_viewer = epigraph_db::visibility::Viewer::resolve(&pool, caller)
        .await
        .expect("caller viewer");

    let err = resolve_backlog_item(
        &server,
        &caller_viewer,
        params(foreign, "should be rejected"),
        Some(&auth),
    )
    .await
    .expect_err("a caller outside the owning group must be denied");
    assert_not_claim_writer(&err, foreign, "HTTP");
    assert!(
        err.message.contains("claims:admin"),
        "the denial names the scope that would admit it: {}",
        err.message
    );
    assert!(!is_resolved(&pool, foreign).await);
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
