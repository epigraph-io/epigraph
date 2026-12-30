//! A sealed claim is not edited in place over MCP, on the APPLICATION ROLE:
//! `patch_claim`, `update_labels`, `resolve_backlog_item` and
//! `refresh_workflow_promotion` each refuse one with `INVALID_REQUEST`, kind
//! `conflict`, code `claim_sealed`, for a caller with a token, for the stdio
//! server's own agent, and on the audited admin path, with nothing written.
//! The same caller makes the same call on an open claim, so no refusal here is
//! about authority.
//!
//! `mark_duplicate`, `retract_claim` and `consolidate_claims` in mode identity
//! stand on a sealed claim; the text of their reason is then kept in no table,
//! and the answer says so.
//!
//! The link tools write a link to a sealed claim, and patch one, without the
//! words of its properties, and the answer says so.
//!
//! `challenge_claim` files one on a sealed claim only for a member who can open
//! it.
//!
//! # Verified to fail
//!
//! With `not_sealed_sql` answering `(true)` and `refuse_sealed_edit_conn`
//! answering `Ok(())` (`epigraph-db/src/repos/claim/sealed.rs`), each
//! test of a refusal fails at its first refusal. With `either_sealed_conn`
//! answering `Ok(false)` the reason tests fail. With
//! `refuse_challenge_of_unopened_conn` answering `Ok(())` the challenge test
//! fails. With `withhold_link_words_conn` answering `Ok(false)` the link test
//! fails.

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
    ChallengeclaimParams, ConsolidateClaimsParams, EvaluateWorkflowPromotionParams,
    MarkDuplicateParams, PatchClaimParams, ResolveBacklogItemParams, RetractClaimParams,
    UpdateLabelsParams, UpdateWithEvidenceParams,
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
    let mut tx = pool.begin().await.expect("begin");
    seal_on(&mut tx, claim, group).await;
    tx.commit().await.expect("commit");
}

async fn seal_on(conn: &mut sqlx::PgConnection, claim: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(&mut *conn)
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
    let sealed = PrivatizationRepository::seal_claims_conn(conn, group, 0, &[item], None)
        .await
        .expect("seal");
    assert_eq!(sealed, vec![claim]);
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

/// The claim's own group adds no evidence TEXT to it while it is sealed, with labels
/// or without: it is refused with the evidence guard's code (`EVS01`) before the
/// label merge is reached. (Evidence without text:
/// `sealed_claim_evidence_without_text.rs`.)
#[sqlx::test(migrations = "../../migrations")]
async fn an_update_with_evidence_of_a_sealed_claim_is_evs01(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "sealed-evidence").await;
    let (sealed, open) = items(&pool, agent, group).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let auth = token(
        agent,
        Uuid::new_v4(),
        &["claims:read", "claims:write", "evidence:write"],
    );
    let params = |claim: Uuid, labels: &[&str]| -> UpdateWithEvidenceParams {
        serde_json::from_value(json!({
            "claim_id": claim.to_string(),
            "evidence_data": format!("a {WORD} was measured, labels {labels:?}"),
            "evidence_type": "empirical",
            "supports": true,
            "strength": 0.8,
            "labels": labels,
        }))
        .expect("params")
    };
    for labels in [&[][..], &[WORD][..]] {
        let err = tools::claims::update_with_evidence(
            &server,
            &viewer,
            params(sealed, labels),
            Some(&auth),
        )
        .await
        .expect_err("evidence of the claim's own group under a seal");
        let what = format!("labels {labels:?}: {err:?}");
        assert_eq!(err.code, ErrorCode::INVALID_REQUEST, "{what}");
        let data = err.data.as_ref().expect("coded");
        assert_eq!(data["kind"], "conflict", "{what}");
        assert_eq!(data["code"], "EVS01", "{what}");
        assert_eq!(
            row(&pool, sealed).await,
            (seal_content_sentinel(sealed), vec![], json!({})),
            "{what}"
        );
        assert_eq!(
            tables_with_word(&pool).await,
            Vec::<String>::new(),
            "{what}"
        );
    }
    for labels in [&[][..], &[WORD][..]] {
        tools::claims::update_with_evidence(&server, &viewer, params(open, labels), Some(&auth))
            .await
            .unwrap_or_else(|e| panic!("CONTROL labels {labels:?}: {e:?}"));
    }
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

/// Every table of the schema with a row that carries [`WORD`]: "nowhere in
/// plaintext" is asked of all of them, not of the places a writer is known to
/// use.
async fn tables_with_word(pool: &PgPool) -> Vec<String> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE n.nspname = 'public' AND c.relkind = 'r' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("list the tables");
    assert!(tables.len() > 50, "PREMISE: {tables:?}");
    let mut found = Vec::new();
    for table in tables {
        let hit: bool = sqlx::query_scalar(&format!(
            "SELECT EXISTS (SELECT 1 FROM public.\"{table}\" t \
                             WHERE to_jsonb(t)::text LIKE '%' || $1 || '%')"
        ))
        .bind(WORD)
        .fetch_one(pool)
        .await
        .expect("search a table");
        if hit {
            found.push(table);
        }
    }
    found
}

/// Each tool that records a reason beside a link between two claims, called as
/// `auth` (`None`: the stdio server's own agent), with the retired claim
/// sealed, then the other one, then neither.
async fn drive_reasons(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: Option<&AuthContext>,
    (agent, group): (Uuid, Uuid),
) {
    for sealed in [Some(0), Some(1), None] {
        for tool in ["mark_duplicate", "retract_claim", "consolidate_claims"] {
            let what = format!("{tool}, sealed {sealed:?}, token {}", auth.is_some());
            let a = fixture::seed_group_claim(pool, agent, group, &format!("{what} a")).await;
            let b = fixture::seed_group_claim(pool, agent, group, &format!("{what} b")).await;
            if let Some(which) = sealed {
                seal(pool, [a, b][which], group).await;
            }
            let (retired, into, reason) = (a.to_string(), b.to_string(), WORD.to_string());
            let out = match tool {
                "mark_duplicate" => {
                    let params = MarkDuplicateParams {
                        claim_id: retired,
                        canonical_id: into,
                        reason: Some(reason),
                    };
                    tools::supersede::mark_duplicate(server, viewer, params, auth).await
                }
                "retract_claim" => {
                    let params = RetractClaimParams {
                        claim_id: retired,
                        retracted_by: into,
                        reason,
                    };
                    tools::supersede::retract_claim(server, viewer, params, auth).await
                }
                _ => {
                    let params: ConsolidateClaimsParams = serde_json::from_value(json!({
                        "source_claim_ids": [retired, into],
                        "mode": "identity",
                        "survivor_claim_id": into,
                        "reason": reason,
                    }))
                    .expect("params");
                    tools::consolidate::consolidate_claims(server, viewer, params, auth).await
                }
            }
            .unwrap_or_else(|e| panic!("{what}: {e:?}"));
            let answer = common::first_text(&out);
            let said = if tool == "consolidate_claims" {
                &answer["marked"][0]
            } else {
                &answer
            };
            let current: bool = sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
                .bind(a)
                .fetch_one(pool)
                .await
                .expect("the claim");
            assert!(!current, "{what}: the act stands");
            let edge: Value = sqlx::query_scalar(
                "SELECT COALESCE(properties -> 'dedup', properties -> 'retraction') FROM edges \
                  WHERE source_id = $1 AND target_id = $2",
            )
            .bind(a)
            .bind(b)
            .fetch_one(pool)
            .await
            .expect("the act's edge");
            if sealed.is_some() {
                assert_eq!(
                    said["reason_withheld"],
                    epigraph_db::REASON_WITHHELD_NOTICE,
                    "{what}: {answer}"
                );
                assert!(!answer.to_string().contains(WORD), "{what}: {answer}");
                assert_eq!(edge["reason_withheld"], "claim_sealed", "{what}: {edge}");
                assert_eq!(tables_with_word(pool).await, Vec::<String>::new(), "{what}");
            } else {
                assert!(said.get("reason_withheld").is_none(), "CONTROL: {answer}");
                assert_eq!(edge["reason"], WORD, "CONTROL {what}: {edge}");
            }
        }
    }
    assert_eq!(
        tables_with_word(pool).await,
        vec!["edges".to_string()],
        "CONTROL: the search finds a kept reason"
    );
}

/// `agent` administers `group`: a retraction needs an admin of the owner.
async fn administer(pool: &PgPool, agent: Uuid, group: Uuid) {
    sqlx::query(
        "UPDATE group_memberships SET role = 'admin' WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("admin of the group");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_reason_about_a_sealed_claim_is_not_kept(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "sealed-reason").await;
    administer(&pool, agent, group).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let auth = token(agent, Uuid::new_v4(), &["claims:read", "claims:write"]);
    drive_reasons(&pool, &server, &viewer, Some(&auth), (agent, group)).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_stdio_reason_about_a_sealed_claim_is_not_kept(pool: PgPool) {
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
    administer(&pool, agent, group).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    drive_reasons(&pool, &server, &viewer, None, (agent, group)).await;
}

/// A team made by `founder`, whose admin row carries no share (the creator holds
/// the key), a writer whose row carries one, and a writer whose row does not.
async fn keyed_team(pool: &PgPool, founder: Uuid) -> (Uuid, Uuid, Uuid) {
    let team = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'keyed team', 'did:epigraph:test-team:' || $1::text, $2, 'team', $3)",
    )
    .bind(team)
    .bind(team.as_bytes().repeat(2))
    .bind(founder)
    .execute(pool)
    .await
    .expect("seed the team");
    let (holder, _) = fixture::seed_agent_with_group(pool, "keyed-team-holder").await;
    let (keyless, _) = fixture::seed_agent_with_group(pool, "keyed-team-keyless").await;
    for (agent, share, role) in [
        (founder, vec![], "admin"),
        (holder, vec![7_u8; 60], "writer"),
        (keyless, vec![], "writer"),
    ] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, $3, 0, $4)",
        )
        .bind(team)
        .bind(agent)
        .bind(share)
        .bind(role)
        .execute(pool)
        .await
        .expect("seed a member");
    }
    (team, holder, keyless)
}

/// `challenge_claim` as `who`, over a token.
async fn challenge(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    who: Uuid,
    claim: Uuid,
) -> Result<CallToolResult, McpError> {
    let viewer = Viewer::resolve(pool, who).await.expect("viewer");
    let auth = token(who, Uuid::new_v4(), &["claims:read", "claims:write"]);
    let params = ChallengeclaimParams {
        claim_id: claim.to_string(),
        challenge_type: "factual_error".into(),
        explanation: format!("wrong: {WORD}"),
    };
    tools::challenges::challenge_claim(server, &viewer, params, Some(&auth)).await
}

const CHALLENGES_WITH_WORD: &str =
    "SELECT count(*) FROM challenges c WHERE to_jsonb(c)::text LIKE '%' || $1 || '%'";

/// A sealed claim is challenged by a member who holds a key of its group, and by
/// the member who made that key; a writer without one is refused, whose
/// challenge of an open claim stands. Once the ciphertext is gone nobody can
/// open the claim, and nobody challenges it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claim_is_challenged_by_a_key_holder_only(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (founder, _) = fixture::seed_agent_with_group(&pool, "keyed-team-founder").await;
    let (team, holder, keyless) = keyed_team(&pool, founder).await;
    let sealed = fixture::seed_group_claim(&pool, founder, team, "to be sealed").await;
    let open = fixture::seed_group_claim(&pool, founder, team, "stays open").await;
    seal(&pool, sealed, team).await;

    let out = challenge(&pool, &server, keyless, sealed).await;
    assert_refused(&pool, sealed, out, "a writer without a key").await;
    assert_eq!(count(&pool, CHALLENGES_WITH_WORD).await, 0);
    challenge(&pool, &server, keyless, open)
        .await
        .expect("CONTROL: the same writer challenges an open claim");
    for who in [holder, founder] {
        challenge(&pool, &server, who, sealed)
            .await
            .expect("a holder of the key");
    }
    assert_eq!(count(&pool, CHALLENGES_WITH_WORD).await, 3);

    sqlx::query("DELETE FROM challenges")
        .execute(&pool)
        .await
        .expect("clear");
    sqlx::query("DELETE FROM claim_encryption WHERE claim_id = $1")
        .bind(sealed)
        .execute(&pool)
        .await
        .expect("a blanked body without ciphertext");
    for who in [holder, founder, keyless] {
        let out = challenge(&pool, &server, who, sealed).await;
        assert_refused(&pool, sealed, out, "nothing to open").await;
    }
    assert_eq!(count(&pool, CHALLENGES_WITH_WORD).await, 0);
}

/// A challenge that waited for a seal is refused once the seal commits: a
/// writer's on a claim of the team, and an outsider's on a public claim that the
/// seal's transaction also took into the team, which the outsider cannot read
/// any more.
#[sqlx::test(migrations = "../../migrations")]
async fn a_challenge_that_waited_for_a_seal_is_refused(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (founder, _) = fixture::seed_agent_with_group(&pool, "keyed-team-founder").await;
    let (team, _, keyless) = keyed_team(&pool, founder).await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "challenge-outsider").await;
    for (who, public) in [(keyless, false), (outsider, true)] {
        let claim = if public {
            fixture::seed_public_claim(&pool, founder, "raced in public").await
        } else {
            fixture::seed_group_claim(&pool, founder, team, "raced in the team").await
        };
        let mut sealing = pool.begin().await.expect("begin");
        sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
            .bind(claim)
            .bind(team)
            .execute(&mut *sealing)
            .await
            .expect("restrict");
        seal_on(&mut sealing, claim, team).await;
        let commit = async {
            for _ in 0..200 {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                      WHERE datname = current_database() AND wait_event_type = 'Lock')",
                )
                .fetch_one(&pool)
                .await
                .expect("activity");
                if waiting {
                    sealing.commit().await.expect("commit the seal");
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            panic!("PREMISE: the challenge never waited for the seal");
        };
        let (out, ()) = tokio::join!(challenge(&pool, &server, who, claim), commit);
        let err = out.expect_err("the claim is sealed by then");
        let said = if public {
            "changed while it was being challenged"
        } else {
            "claim_sealed"
        };
        assert!(err.message.contains(said), "{err:?}");
        assert_eq!(count(&pool, CHALLENGES_WITH_WORD).await, 0, "{public}");
    }
}

/// Each tool that writes a caller's properties on a link between two claims.
const LINK_TOOLS: [&str; 6] = [
    "link_epistemic",
    "batch_link_epistemic",
    "stage_candidate_edge",
    "link_hierarchical",
    "link_alternative",
    "patch_edge",
];

/// `tool` with a number and a word on a link `a -> b`; the part of its answer
/// that speaks of that link.
async fn link(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: &AuthContext,
    tool: &str,
    (a, b): (Uuid, Uuid),
) -> Value {
    let properties = json!({ "strength": 0.4, "note": WORD, WORD: 1 });
    let ends = |relationship: &str, properties: &Value| {
        json!({
            "source_claim_id": a, "target_claim_id": b,
            "relationship": relationship, "properties": properties,
        })
    };
    let auth = Some(auth);
    let epistemic =
        |properties: &Value| serde_json::from_value(ends("supports", properties)).expect("params");
    let out = match tool {
        "link_epistemic" => {
            tools::link_epistemic::link_epistemic(server, viewer, epistemic(&properties), auth)
                .await
        }
        "stage_candidate_edge" => {
            tools::candidates::stage_candidate_edge(server, viewer, epistemic(&properties), auth)
                .await
        }
        "batch_link_epistemic" => {
            let params = json!({ "edges": [ends("supports", &properties)] });
            let params = serde_json::from_value(params).expect("params");
            tools::batch_link_epistemic::batch_link_epistemic(server, viewer, params, auth).await
        }
        "link_hierarchical" => {
            let params = ends("section_follows", &properties);
            let params = serde_json::from_value(params).expect("params");
            tools::link_hierarchical::link_hierarchical(server, viewer, params, auth).await
        }
        "link_alternative" => {
            let params = json!({ "claim_a": a, "claim_b": b, "rationale": WORD });
            let params = serde_json::from_value(params).expect("params");
            tools::link_alternative::link_alternative(server, viewer, params, auth).await
        }
        _ => {
            let made =
                tools::link_epistemic::link_epistemic(server, viewer, epistemic(&json!({})), auth)
                    .await
                    .expect("the link to patch");
            let edge = &common::first_text(&made)["edge_id"];
            let params = json!({ "edge_id": edge, "properties": properties });
            let params = serde_json::from_value(params).expect("params");
            tools::edge_mutation::patch_edge(server, viewer, params, auth).await
        }
    }
    .unwrap_or_else(|e| panic!("{tool}: {e:?}"));
    let answer = common::first_text(&out);
    match tool {
        "batch_link_epistemic" => answer["results"][0].clone(),
        "patch_edge" => answer["properties"].clone(),
        _ => answer,
    }
}

/// A link to a sealed claim stands, from either end, with its number and
/// without its words, in the row, its event and its ledger entry alike. Between
/// open claims the same call keeps them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_to_a_sealed_claim_carries_no_word(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "sealed-link").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let auth = token(agent, Uuid::new_v4(), &["claims:read", "edges:write"]);
    // Open claims last: from then on the word is on record.
    for sealed in [Some(0), Some(1), None] {
        for tool in LINK_TOOLS {
            let what = format!("{tool}, sealed {sealed:?}");
            let a = fixture::seed_group_claim(&pool, agent, group, &format!("{what} a")).await;
            let b = fixture::seed_group_claim(&pool, agent, group, &format!("{what} b")).await;
            if let Some(which) = sealed {
                seal(&pool, [a, b][which], group).await;
            }
            let answer = link(&server, &viewer, &auth, tool, (a, b)).await;
            let stored: Value =
                sqlx::query_scalar("SELECT properties FROM edges WHERE source_id = $1")
                    .bind(a)
                    .fetch_one(&pool)
                    .await
                    .expect("the link");
            let numbered = tool != "link_alternative";
            if sealed.is_some() {
                let mut kept = json!({ "properties_withheld": "claim_sealed" });
                if numbered {
                    kept["strength"] = json!(0.4);
                }
                assert_eq!(stored, kept, "{what}");
                let said = &answer["properties_withheld"];
                if tool == "patch_edge" {
                    assert_eq!(answer, stored, "{what}");
                } else {
                    assert_eq!(*said, epigraph_db::PROPERTIES_WITHHELD_NOTICE, "{what}");
                }
                assert_eq!(
                    tables_with_word(&pool).await,
                    Vec::<String>::new(),
                    "{what}"
                );
            } else {
                let key = if numbered { "note" } else { "rationale" };
                assert_eq!(stored[key], WORD, "CONTROL {what}");
                assert!(
                    answer.get("properties_withheld").is_none(),
                    "CONTROL {what}"
                );
            }
        }
    }
}

/// `patch_edge` still blanks what a link said before the seal: a `null` for a key
/// the link has is stored, one for a key it does not have is dropped, and other
/// keys stay as they are.
#[sqlx::test(migrations = "../../migrations")]
async fn a_patch_blanks_old_words_of_a_link_to_a_sealed_claim(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "sealed-link").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let auth = token(agent, Uuid::new_v4(), &["claims:read", "edges:write"]);
    let a = fixture::seed_group_claim(&pool, agent, group, "to be sealed").await;
    let b = fixture::seed_group_claim(&pool, agent, group, "stays open").await;
    let made = link(&server, &viewer, &auth, "link_epistemic", (a, b)).await;
    seal(&pool, a, group).await;
    for (patch, stored) in [
        (
            json!({ "note": null }),
            json!({ "strength": 0.4, "note": null, WORD: 1 }),
        ),
        (
            json!({ WORD: null, "new": null }),
            json!({
                "strength": 0.4, "note": null, WORD: null,
                "properties_withheld": "claim_sealed",
            }),
        ),
        (
            json!({ "properties_withheld": null }),
            json!({
                "strength": 0.4, "note": null, WORD: null,
                "properties_withheld": "claim_sealed",
            }),
        ),
    ] {
        let params = json!({ "edge_id": made["edge_id"], "properties": patch });
        let params = serde_json::from_value(params).expect("params");
        let out = tools::edge_mutation::patch_edge(&server, &viewer, params, Some(&auth))
            .await
            .unwrap_or_else(|e| panic!("{patch}: {e:?}"));
        assert_eq!(common::first_text(&out)["properties"], stored, "{patch}");
        let row: Value = sqlx::query_scalar("SELECT properties FROM edges WHERE source_id = $1")
            .bind(a)
            .fetch_one(&pool)
            .await
            .expect("the link");
        assert_eq!(row, stored, "{patch}");
    }
}
