//! A sealed claim is not edited in place over MCP, on the APPLICATION ROLE:
//! `patch_claim`, `update_labels`, `resolve_backlog_item` and
//! `refresh_workflow_promotion` each refuse one with `INVALID_REQUEST`, kind
//! `conflict`, code `claim_sealed`, for a caller with a token, for the stdio
//! server's own agent, and on the audited admin path, with nothing written.
//! The same caller makes the same call on an open claim, so no refusal here is
//! about authority.
//!
//! # Verified to fail
//!
//! With `not_sealed_sql` answering `(true)` and `refuse_sealed_edit_conn`
//! answering `Ok(())` (`epigraph-db/src/repos/claim/sealed.rs`), every test
//! here fails on its first refusal.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::build_scoped_test_server;
use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::repos::privatization::{
    seal_content_sentinel, PrivatizationRepository, SealCommitItem,
};
use epigraph_db::Viewer;
use epigraph_mcp::errors::McpError;
use epigraph_mcp::types::{
    EvaluateWorkflowPromotionParams, PatchClaimParams, ResolveBacklogItemParams, UpdateLabelsParams,
};
use epigraph_mcp::{tools, EpiGraphMcpFull};
use rmcp::model::{CallToolResult, ErrorCode};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// A word only the edits carry.
const WORD: &str = "tribromide";

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped = epigraph_db::ScopedPool::connect_downgraded_for_tests(
        &url,
        epigraph_db::SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool");
    build_scoped_test_server(fixture::downgraded_pool(pool, "epigraph_app").await, scoped)
}

fn token(agent: Uuid, client: Uuid, scopes: &[&str]) -> AuthContext {
    AuthContext {
        client_id: client,
        agent_id: Some(agent),
        owner_id: None,
        client_type: ClientType::Human,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// Seal `claim` as a plan does.
async fn seal(pool: &PgPool, claim: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("key epoch");
    let item = SealCommitItem {
        claim_id: claim,
        content_ct: vec![0xAA; 48],
        labels_ct: vec![0xAB; 48],
        properties_ct: vec![0xAC; 48],
        content_hash: claim.as_bytes().repeat(2),
        versions: vec![],
        evidence: vec![],
    };
    let mut tx = pool.begin().await.expect("begin");
    let sealed = PrivatizationRepository::seal_claims_conn(&mut tx, group, 0, &[item], None)
        .await
        .expect("seal");
    assert_eq!(sealed, vec![claim]);
    tx.commit().await.expect("commit");
}

async fn row(pool: &PgPool, claim: Uuid) -> (String, Vec<String>, Value) {
    sqlx::query_as("SELECT content, labels, properties FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the claim")
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(WORD)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// Claims that carry an edit's word (a resolution claim, say).
const CLAIMS_WITH_WORD: &str =
    "SELECT count(*) FROM claims c WHERE to_jsonb(c)::text LIKE '%' || $1 || '%'";
const LEDGER_WITH_WORD: &str =
    "SELECT count(*) FROM provenance_log p WHERE to_jsonb(p)::text LIKE '%' || $1 || '%'";
/// `$1` is unused by the audit count and named so the bind has a place.
const ADMIN_AUDIT: &str = "SELECT count(*) FROM security_events \
     WHERE event_type = 'claims.admin_write' AND $1::text IS NOT NULL";

/// The coded refusal, the sealed row as the seal left it, and no trace of the
/// edit in another claim, the ledger or the admin audit.
async fn assert_refused(
    pool: &PgPool,
    claim: Uuid,
    out: Result<CallToolResult, McpError>,
    what: &str,
) {
    let err = out.expect_err(what);
    assert_eq!(err.code, ErrorCode::INVALID_REQUEST, "{what}: {err:?}");
    assert_eq!(
        err.data,
        Some(json!({ "kind": "conflict", "code": "claim_sealed" })),
        "{what}: {err:?}"
    );
    assert!(err.message.contains(&claim.to_string()), "{what}: {err:?}");
    assert_eq!(
        row(pool, claim).await,
        (seal_content_sentinel(claim), vec![], json!({})),
        "{what}: the sealed row changed"
    );
    for (sql, place) in [
        (CLAIMS_WITH_WORD, "a claim"),
        (LEDGER_WITH_WORD, "the ledger"),
        (ADMIN_AUDIT, "the admin audit"),
    ] {
        assert_eq!(count(pool, sql).await, 0, "{what}: {place} carries it");
    }
}

fn patch(claim: Uuid, labels: bool, properties: bool) -> PatchClaimParams {
    PatchClaimParams {
        claim_id: claim.to_string(),
        trace_id: None,
        properties: properties.then(|| json!({ "note": WORD })),
        add_labels: if labels { vec![WORD.into()] } else { vec![] },
        remove_labels: vec![],
    }
}

fn relabel(claim: Uuid) -> UpdateLabelsParams {
    UpdateLabelsParams {
        claim_id: claim.to_string(),
        add: vec![WORD.into()],
        remove: vec![],
    }
}

fn resolve(claim: Uuid) -> ResolveBacklogItemParams {
    ResolveBacklogItemParams {
        original_id: claim.to_string(),
        resolution_content: format!("resolved: {WORD}"),
        methodology: None,
        basis_claim_ids: Vec::new(),
    }
}

/// Every editing tool on `sealed`, then on `open`, as one caller.
async fn drive(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: Option<&AuthContext>,
    sealed: Uuid,
    open: Uuid,
    who: &str,
) {
    use tools::claims::{patch_claim, resolve_backlog_item, update_labels};
    for (labels, properties) in [(true, false), (false, true), (true, true)] {
        let out = patch_claim(server, viewer, patch(sealed, labels, properties), auth).await;
        let what = format!("{who}: patch_claim labels={labels} properties={properties}");
        assert_refused(pool, sealed, out, &what).await;
    }
    let out = update_labels(server, viewer, relabel(sealed), auth).await;
    assert_refused(pool, sealed, out, &format!("{who}: update_labels")).await;
    // The resolution of a group's item is owned by that group, so an admin
    // outside it resolves none, sealed or open.
    let resolves = who != "admin";
    if resolves {
        let out = resolve_backlog_item(server, viewer, resolve(sealed), auth).await;
        assert_refused(pool, sealed, out, &format!("{who}: resolve_backlog_item")).await;
    }

    patch_claim(server, viewer, patch(open, true, true), auth)
        .await
        .unwrap_or_else(|e| panic!("CONTROL {who}: patch_claim: {e:?}"));
    update_labels(server, viewer, relabel(open), auth)
        .await
        .unwrap_or_else(|e| panic!("CONTROL {who}: update_labels: {e:?}"));
    let mut last = WORD;
    if resolves {
        resolve_backlog_item(server, viewer, resolve(open), auth)
            .await
            .unwrap_or_else(|e| panic!("CONTROL {who}: resolve_backlog_item: {e:?}"));
        last = "resolved";
    }
    let (_, labels, properties) = row(pool, open).await;
    assert!(labels.iter().any(|l| l == last), "{who}: {labels:?}");
    assert_eq!(properties["note"], WORD, "{who}");
}

/// A sealed backlog item and an open one, both owned by `group`.
async fn items(pool: &PgPool, agent: Uuid, group: Uuid) -> (Uuid, Uuid) {
    let sealed = fixture::seed_group_claim(pool, agent, group, "to be sealed").await;
    let open = fixture::seed_group_claim(pool, agent, group, "an open item").await;
    sqlx::query("UPDATE claims SET labels = ARRAY['backlog'] WHERE id = ANY($1)")
        .bind(vec![sealed, open])
        .execute(pool)
        .await
        .expect("backlog items");
    seal(pool, sealed, group).await;
    (sealed, open)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_writers_edit_of_a_sealed_claim_is_claim_sealed(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "sealed-edit-writer").await;
    let (sealed, open) = items(&pool, agent, group).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let auth = token(agent, Uuid::new_v4(), &["claims:read", "claims:write"]);
    drive(&pool, &server, &viewer, Some(&auth), sealed, open, "token").await;
}

/// Stdio carries no token: the server's own agent is the caller.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stdio_edit_of_a_sealed_claim_is_claim_sealed(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let agent = server.server_agent_id().await.expect("server agent");
    let group: Uuid = sqlx::query_scalar(
        "SELECT m.group_id FROM group_memberships m JOIN groups g ON g.id = m.group_id \
          WHERE m.agent_id = $1 AND m.revoked_at IS NULL AND g.kind = 'personal'",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("the server agent's own group");
    let (sealed, open) = items(&pool, agent, group).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    drive(&pool, &server, &viewer, None, sealed, open, "stdio").await;
}

/// The audited admin path refuses alike, and its audit row goes with the
/// refused write; on an open claim it is admitted and audited.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admins_edit_of_a_sealed_claim_is_claim_sealed(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (author, group) = fixture::seed_agent_with_group(&pool, "sealed-edit-author").await;
    let (admin, _) = fixture::seed_agent_with_group(&pool, "sealed-edit-admin").await;
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $1::text, 'admin', 'human', ARRAY['claims:admin'], ARRAY['claims:admin'], \
                 'active', $2)",
    )
    .bind(client)
    .bind(admin)
    .execute(&pool)
    .await
    .expect("seed the admin's client");
    let (sealed, open) = items(&pool, author, group).await;
    // The admin reads the group and does not write it: a claim it cannot read is
    // answered as missing before any write.
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(group)
    .bind(admin)
    .execute(&pool)
    .await
    .expect("readable by the admin");
    let viewer = Viewer::resolve(&pool, admin).await.expect("viewer");
    let auth = token(
        admin,
        client,
        &["claims:read", "claims:write", "claims:admin"],
    );
    drive(&pool, &server, &viewer, Some(&auth), sealed, open, "admin").await;
    assert_eq!(
        count(&pool, ADMIN_AUDIT).await,
        2,
        "CONTROL: the admin's two edits of the open claim are audited"
    );
}

/// The promotion verdict is written into the variant's properties.
#[sqlx::test(migrations = "../../migrations")]
async fn a_promotion_verdict_is_not_written_on_a_sealed_variant(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "sealed-variant").await;
    let parent = fixture::seed_group_claim(&pool, agent, group, "the parent").await;
    let (sealed, open) = items(&pool, agent, group).await;
    for variant in [sealed, open] {
        sqlx::query(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
             VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'variant_of')",
        )
        .bind(variant)
        .bind(parent)
        .execute(&pool)
        .await
        .expect("variant_of");
    }
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let refresh = |workflow: Uuid| {
        tools::workflows::refresh_workflow_promotion(
            &server,
            &viewer,
            EvaluateWorkflowPromotionParams {
                workflow_id: workflow.to_string(),
                window: Some(50),
            },
        )
    };
    let out = refresh(sealed).await;
    assert_refused(&pool, sealed, out, "refresh_workflow_promotion").await;
    let out = refresh(open).await.expect("CONTROL: an open variant");
    assert_eq!(common::first_text(&out)["refreshed"], json!(true));
}
