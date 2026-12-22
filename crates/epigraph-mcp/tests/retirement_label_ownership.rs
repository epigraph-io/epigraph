//! The label gate on `update_labels` / `patch_claim` (issue #374), on the
//! APPLICATION ROLE.
//!
//! `resolve_backlog_item`, `supersede_claim` and `mark_duplicate` all run the
//! ownership gate; `update_labels` and `patch_claim` once ran nothing, while
//! reaching the same observable end state: a claim carrying `resolved`
//! disappears from `query_claims_by_label(labels=["backlog"],
//! exclude_labels=["resolved"])` whether or not the caller controlled it, and
//! without the resolution claim the gated verb exists to create.
//!
//! Since ownership P1 (backlog 2e2c3ec3, "teams own, writers get credit") the
//! gate is CONTROL OF THE CLAIM'S OWNER GROUP for the whole mutation, every
//! label alike, on every transport: a live writer of the owning group (for a
//! label, also through migration 392's operator-team grant), or `claims:admin`
//! over HTTP on the audited admin path. What these tests pin:
//!
//! * over HTTP, adding OR removing `resolved`, any other label, and a patch
//!   that touches no label at all, on a claim whose owning group the caller
//!   does not write, are refused by the gate's coded `not_claim_writer`
//!   refusal, and nothing is written;
//! * `claims:admin` passes, and its write lands (on the application role, so
//!   the landing is not the superuser harness's);
//! * over stdio the same refusal holds for the server's own agent, with a
//!   declared or a generated signer and for free labels too: the stdio
//!   carve-outs of batch H-b (free labels ungated, an undeclared signer's
//!   undecidable ownership) and #503's operator arms are gone, because the
//!   owner group decides and a signer's provenance or an operator link to the
//!   author is no membership;
//! * CALIBRATION, the same server admits a claim whose owning group its agent
//!   writes, authored by another agent (a writer is not required to be the
//!   author).
//!
//! Both of the server's pools are downgraded to `epigraph_app`, so the gate
//! and row security both decide as in production (a `BYPASSRLS` session
//! bypasses row security, leaving the gate the only refusal). Seeding runs on
//! the superuser pool.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::errors::McpError;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::types::{PatchClaimParams, UpdateLabelsParams};
use sqlx::PgPool;
use uuid::Uuid;

mod common;
use common::{
    build_scoped_test_server, build_scoped_test_server_generated_signer, personal_group_of,
};

async fn app_role_pools(pool: &PgPool) -> (PgPool, ScopedPool) {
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
    (plain, scoped)
}

/// A declared-signer server on the application role, and its agent.
async fn app_role_server(pool: &PgPool) -> (EpiGraphMcpFull, Uuid) {
    let (plain, scoped) = app_role_pools(pool).await;
    let server = build_scoped_test_server(plain, scoped);
    let agent = server.server_agent_id().await.expect("server agent");
    (server, agent)
}

/// The same with a per-process GENERATED signer (no `--agent-key` /
/// `--agent-model`).
async fn app_role_server_generated(pool: &PgPool) -> (EpiGraphMcpFull, Uuid) {
    let (plain, scoped) = app_role_pools(pool).await;
    let server = build_scoped_test_server_generated_signer(plain, scoped);
    let agent = server.server_agent_id().await.expect("server agent");
    (server, agent)
}

/// An OAuth caller with its own personal group: `(agent, token, viewer)`.
async fn http_caller(pool: &PgPool, label: &str, scopes: &[&str]) -> (Uuid, AuthContext, Viewer) {
    let (agent, _) = fixture::seed_agent_with_group(pool, label).await;
    let auth = AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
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
    let viewer = Viewer::resolve(pool, agent).await.expect("caller viewer");
    (agent, auth, viewer)
}

/// A PUBLIC claim authored by `author`, owned by `group`, with `labels`:
/// public so every caller can read it and a refusal is the gate's, never the
/// not-found answer.
async fn claim_in(
    pool: &PgPool,
    author: Uuid,
    group: Uuid,
    content: &str,
    labels: &[&str],
) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5, $6)",
    )
    .bind(id)
    .bind(format!("{content} {id}"))
    .bind(&hash)
    .bind(author)
    .bind(group)
    .bind(labels.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// A public claim authored by a stranger and owned by the stranger's personal
/// group, which no caller here writes.
async fn foreign_claim(pool: &PgPool, content: &str, labels: &[&str]) -> Uuid {
    let (stranger, group) =
        fixture::seed_agent_with_group(pool, &format!("stranger-{}", Uuid::new_v4())).await;
    claim_in(pool, stranger, group, content, labels).await
}

async fn labels_of(pool: &PgPool, claim_id: Uuid) -> Vec<String> {
    let (labels,): (Vec<String>,) =
        sqlx::query_as("SELECT COALESCE(labels, ARRAY[]::text[]) FROM claims WHERE id = $1")
            .bind(claim_id)
            .fetch_one(pool)
            .await
            .expect("read labels");
    labels
}

async fn properties_of(pool: &PgPool, claim_id: Uuid) -> serde_json::Value {
    let (props,): (serde_json::Value,) =
        sqlx::query_as("SELECT COALESCE(properties, '{}'::jsonb) FROM claims WHERE id = $1")
            .bind(claim_id)
            .fetch_one(pool)
            .await
            .expect("read properties");
    props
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
    assert!(
        err.message.contains("claims:admin"),
        "{who}: the refusal names the scope that would admit it: {}",
        err.message
    );
}

async fn relabel(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    claim: Uuid,
    add: &[&str],
    remove: &[&str],
    auth: Option<&AuthContext>,
) -> Result<rmcp::model::CallToolResult, McpError> {
    epigraph_mcp::tools::claims::update_labels(
        server,
        viewer,
        UpdateLabelsParams {
            claim_id: claim.to_string(),
            add: add.iter().map(|s| (*s).to_string()).collect(),
            remove: remove.iter().map(|s| (*s).to_string()).collect(),
        },
        auth,
    )
    .await
}

// ─────────────────────────────────────────────────────────────────────────────
// HTTP
// ─────────────────────────────────────────────────────────────────────────────

/// The bypass the reporter actually exercised: an HTTP `claims:write` token
/// retiring a claim whose owning group it does not write.
#[sqlx::test(migrations = "../../migrations")]
async fn update_labels_adding_resolved_to_a_foreign_claim_is_refused(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let claim = foreign_claim(&pool, "someone else's backlog item", &["backlog"]).await;
    let (_, auth, viewer) = http_caller(&pool, "rlo-add", &["claims:write"]).await;

    let err = relabel(&server, &viewer, claim, &["resolved"], &[], Some(&auth))
        .await
        .expect_err("a caller outside the owning group must not retire the claim");
    assert_not_claim_writer(&err, claim, "HTTP add resolved");
    assert_eq!(labels_of(&pool, claim).await, vec!["backlog".to_string()]);
}

/// Removing `resolved` un-retires a claim, which is the same authority as
/// retiring it, so the gate covers both directions.
#[sqlx::test(migrations = "../../migrations")]
async fn update_labels_removing_resolved_from_a_foreign_claim_is_refused(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let claim = foreign_claim(
        &pool,
        "someone else's retired item",
        &["backlog", "resolved"],
    )
    .await;
    let (_, auth, viewer) = http_caller(&pool, "rlo-remove", &["claims:write"]).await;

    let err = relabel(&server, &viewer, claim, &[], &["resolved"], Some(&auth))
        .await
        .expect_err("un-retiring a foreign claim must be refused too");
    assert_not_claim_writer(&err, claim, "HTTP remove resolved");
    assert!(labels_of(&pool, claim)
        .await
        .contains(&"resolved".to_string()));
}

/// `patch_claim` accepts `add_labels` too, so an ungated twin would just move
/// the bypass one tool over. Also asserts the non-label half of the patch did
/// not land: a gate that refuses after writing `properties` is not a gate.
#[sqlx::test(migrations = "../../migrations")]
async fn patch_claim_adding_resolved_to_a_foreign_claim_is_refused(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let claim = foreign_claim(&pool, "patch_claim bypass subject", &["backlog"]).await;
    let (_, auth, viewer) = http_caller(&pool, "rlo-patch", &["claims:write"]).await;

    let err = epigraph_mcp::tools::claims::patch_claim(
        &server,
        &viewer,
        PatchClaimParams {
            claim_id: claim.to_string(),
            trace_id: None,
            properties: Some(serde_json::json!({"retired_by": "not-the-owner"})),
            add_labels: vec!["resolved".into()],
            remove_labels: vec![],
        },
        Some(&auth),
    )
    .await
    .expect_err("patch_claim must enforce the same gate as update_labels");
    assert_not_claim_writer(&err, claim, "HTTP patch resolved");
    assert_eq!(labels_of(&pool, claim).await, vec!["backlog".to_string()]);
    assert!(
        properties_of(&pool, claim)
            .await
            .get("retired_by")
            .is_none(),
        "the gate must run BEFORE the patch is written"
    );
}

/// `claims:admin` passes the gate on a claim whose group it does not write,
/// and the label LANDS: the write takes the audited admin path, which
/// re-checks the live grant on the token's client record. On the application
/// role, so the landing is the admin path's and not a `BYPASSRLS` session's.
#[sqlx::test(migrations = "../../migrations")]
async fn update_labels_admin_scope_passes_the_owner_group_gate(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let claim = foreign_claim(&pool, "admin-retired item", &["backlog"]).await;
    let (admin_auth, admin_viewer) = common::server_admin(&server).await;
    common::seed_admin_grant(&pool, &admin_auth).await;

    let out = relabel(
        &server,
        &admin_viewer,
        claim,
        &["resolved"],
        &[],
        Some(&admin_auth),
    )
    .await
    .expect("claims:admin passes the owner-group gate on a foreign claim");
    let text = out
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("a text block");
    let body: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(body["admin_path"], true, "{body}");
    assert!(labels_of(&pool, claim)
        .await
        .contains(&"resolved".to_string()));
}

/// Every label is gated over HTTP, not only `resolved` (batch H-b review): a
/// free label on a claim whose owning group the caller does not write.
#[sqlx::test(migrations = "../../migrations")]
async fn update_labels_gates_every_label_for_a_foreign_principal_over_http(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let claim = foreign_claim(&pool, "cross-group taxonomy maintenance", &["backlog"]).await;
    let (_, auth, viewer) = http_caller(&pool, "rlo-free", &["claims:write"]).await;

    let err = relabel(
        &server,
        &viewer,
        claim,
        &["wontfix"],
        &["backlog"],
        Some(&auth),
    )
    .await
    .expect_err("over HTTP a free label on a foreign claim needs owner-group control");
    assert_not_claim_writer(&err, claim, "HTTP free label");
    assert_eq!(labels_of(&pool, claim).await, vec!["backlog".to_string()]);
}

/// Batch H-a review (atomicity-authz): the WHOLE patch needs control, not
/// just its labels. A patch that touches no label at all is the
/// discriminating case. Calibration: `claims:admin` passes the same gate.
/// Over stdio the same patch from the server's own agent, which does not
/// write the group either, is refused too (ownership P1: before it the stdio
/// patch was ungated here).
#[sqlx::test(migrations = "../../migrations")]
async fn patch_claim_without_labels_on_a_foreign_claim_is_refused_on_both_transports(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let claim = foreign_claim(&pool, "patch_claim property subject", &["topic"]).await;
    let (admin_auth, admin_viewer) = common::server_admin(&server).await;
    common::seed_admin_grant(&pool, &admin_auth).await;
    let (_, auth, viewer) = http_caller(&pool, "rlo-props", &["claims:write"]).await;
    let patch = |value: &str| PatchClaimParams {
        claim_id: claim.to_string(),
        trace_id: None,
        properties: Some(serde_json::json!({ "patched_by": value })),
        add_labels: vec![],
        remove_labels: vec![],
    };

    let err = epigraph_mcp::tools::claims::patch_claim(
        &server,
        &viewer,
        patch("a-reader-not-the-owner"),
        Some(&auth),
    )
    .await
    .expect_err("a caller outside the owning group without claims:admin must not patch");
    assert_not_claim_writer(&err, claim, "HTTP properties patch");

    let me_viewer = Viewer::resolve(&pool, me).await.expect("server viewer");
    let err = epigraph_mcp::tools::claims::patch_claim(&server, &me_viewer, patch("stdio"), None)
        .await
        .expect_err("the server's agent does not write the group either");
    assert_not_claim_writer(&err, claim, "stdio properties patch");
    assert!(
        properties_of(&pool, claim)
            .await
            .get("patched_by")
            .is_none(),
        "the refused patches must not have written"
    );

    epigraph_mcp::tools::claims::patch_claim(
        &server,
        &admin_viewer,
        patch("admin"),
        Some(&admin_auth),
    )
    .await
    .expect("CALIBRATION: claims:admin may patch the foreign claim");
    assert_eq!(
        properties_of(&pool, claim).await.get("patched_by"),
        Some(&serde_json::json!("admin"))
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// stdio
// ─────────────────────────────────────────────────────────────────────────────

/// #374's stdio half, by the owner-group rule: a declared stdio signer adding
/// `resolved` to a claim whose owning group its agent does not write is
/// refused and writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn update_labels_refuses_resolved_on_a_foreign_claim_over_stdio(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let claim = foreign_claim(&pool, "someone else's stdio item", &["backlog"]).await;
    let viewer = Viewer::resolve(&pool, me).await.expect("server viewer");

    let err = relabel(&server, &viewer, claim, &["resolved"], &[], None)
        .await
        .expect_err("a declared stdio signer must not retire a foreign group's claim");
    assert_not_claim_writer(&err, claim, "stdio resolved");
    assert_eq!(labels_of(&pool, claim).await, vec!["backlog".to_string()]);
}

/// Ownership P1 closes batch H-b's stdio carve-out for free labels: a free
/// label on a foreign group's claim is refused over stdio too. Before P1 this
/// was `update_labels_leaves_non_retirement_labels_ungated_on_stdio`, which
/// pinned the opposite. CALIBRATION: the same relabel on a claim owned by the
/// server agent's group, authored by another agent, lands.
#[sqlx::test(migrations = "../../migrations")]
async fn update_labels_gates_free_labels_on_stdio_too(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, me).await.expect("server viewer");
    let claim = foreign_claim(&pool, "cross-group taxonomy maintenance", &["backlog"]).await;

    let err = relabel(&server, &viewer, claim, &["telemetry"], &["backlog"], None)
        .await
        .expect_err("a free label on a foreign group's claim is gated on stdio too");
    assert_not_claim_writer(&err, claim, "stdio free label");
    assert_eq!(labels_of(&pool, claim).await, vec!["backlog".to_string()]);

    let (other, _) = fixture::seed_agent_with_group(&pool, "rlo-other-author").await;
    let mine = claim_in(
        &pool,
        other,
        personal_group_of(&pool, me).await,
        "another agent's item in my group",
        &["backlog"],
    )
    .await;
    relabel(&server, &viewer, mine, &["telemetry"], &["backlog"], None)
        .await
        .expect("CALIBRATION: a writer of the owning group relabels it over stdio");
    assert_eq!(labels_of(&pool, mine).await, vec!["telemetry".to_string()]);
}

/// What the stdio gate admits and refuses, keyed on the owner group: the
/// server agent retires an item in its own group that ANOTHER agent authored
/// (a writer, not the author), and is refused an item its operator-linked
/// SIBLING wrote into the sibling's own group. Before P1 this was
/// `update_labels_admits_resolved_for_the_author_and_a_same_operator_sibling_over_stdio`:
/// #503's sibling arm admitted the second; an operator link to the author is
/// no membership of the group that owns the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn update_labels_resolved_over_stdio_follows_the_owner_group_not_the_author(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let my_group = personal_group_of(&pool, me).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "rlo-operator").await;
    let (sibling, sibling_group) = fixture::seed_agent_with_group(&pool, "rlo-sibling").await;
    for agent in [me, sibling] {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, agent, operator)
            .await
            .expect("link on the privileged harness connection");
    }
    let viewer = Viewer::resolve(&pool, me).await.expect("server viewer");

    let mine = claim_in(
        &pool,
        sibling,
        my_group,
        "a sibling's item in my group",
        &["backlog"],
    )
    .await;
    relabel(&server, &viewer, mine, &["resolved"], &[], None)
        .await
        .expect("a writer of the owning group retires an item it did not author");
    assert!(labels_of(&pool, mine)
        .await
        .contains(&"resolved".to_string()));

    let theirs = claim_in(
        &pool,
        sibling,
        sibling_group,
        "a sibling's item in its own group",
        &["backlog"],
    )
    .await;
    let err = relabel(&server, &viewer, theirs, &["resolved"], &[], None)
        .await
        .expect_err("an operator link to the author is no control of the author's group");
    assert_not_claim_writer(&err, theirs, "stdio sibling");
    assert_eq!(labels_of(&pool, theirs).await, vec!["backlog".to_string()]);
}

/// A GENERATED stdio signer (the per-process key of a server with no declared
/// signer) is refused `resolved` on a claim whose group its agent does not
/// write, by the same coded refusal: before P1 it was refused by a special
/// arm for undecidable ownership ("no declared signer"). CALIBRATION: an item
/// in its own group, authored by another agent, lands.
#[sqlx::test(migrations = "../../migrations")]
async fn a_generated_stdio_signer_is_refused_a_claim_outside_its_groups(pool: PgPool) {
    let (server, me) = app_role_server_generated(&pool).await;
    let viewer = Viewer::resolve(&pool, me).await.expect("server viewer");
    let claim = foreign_claim(&pool, "generated-signer item", &["backlog"]).await;

    let err = relabel(&server, &viewer, claim, &["resolved"], &[], None)
        .await
        .expect_err("a generated signer does not control a foreign group's claim");
    assert_not_claim_writer(&err, claim, "generated signer");
    assert_eq!(labels_of(&pool, claim).await, vec!["backlog".to_string()]);

    let (other, _) = fixture::seed_agent_with_group(&pool, "rlo-gen-other").await;
    let mine = claim_in(
        &pool,
        other,
        personal_group_of(&pool, me).await,
        "an item in the generated signer's group",
        &["backlog"],
    )
    .await;
    relabel(&server, &viewer, mine, &["resolved"], &[], None)
        .await
        .expect("CALIBRATION: the generated signer's agent writes its own group");
    assert!(labels_of(&pool, mine)
        .await
        .contains(&"resolved".to_string()));
}
