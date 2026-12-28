//! Batch HTTP-id: every HTTP write is authored by an agent that belongs to the
//! calling human, and a caller with no authenticated principal writes nothing.
//!
//! Measured first (`scripts/e2e/probe-httpid.sh` at the batch H-b tip): an OAuth
//! principal's writes were already its own; the `--allow-unauthenticated-http`
//! listener's writes were authored by the listener's signer, an agent no human
//! owns. These arms pin both halves at the tool-function layer, which is BELOW
//! the per-tool scope gate: `tests/http_auth_test.rs` pins that the gate refuses
//! the principal-less listener's write tools; here the tool functions are
//! driven directly, so what is exercised is the second layer in
//! `EpiGraphMcpFull::write_identity`. That layer covers the AUTHOR-STAMPED
//! writes only (the tools that resolve an author through it); write tools that
//! never do are refused by the scope gate alone.
//!
//! Superuser harness (BYPASSRLS): what is visible is WHO the rows name and
//! whether rows were written at all, not a `42501`. The RLS half is the probe's.
//!
//! Load-bearing, verified by reverting the `is_principal_less` refusal in
//! `write_identity`: `a_principal_less_caller_writes_nothing` fails (the claim
//! is written, authored by the signer).
//!
//! Backlog 1646c653 removed the write opt-in (a principal-less context that
//! carried `claims:write`, authored as the listener's signer and read with its
//! groups). The `*_with_a_write_scope_*` tests hand-build that context and pin
//! that neither the author resolver nor `request_viewer` admits it any more:
//! both FAILED on the pre-1646c653 code (the claim was written as the signer;
//! the viewer carried the signer's personal group).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::build_scoped_test_server;
use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::auth::unauthenticated_context;
use epigraph_mcp::tools;
use epigraph_mcp::types::{
    MemorizeParams, ResolveBacklogItemParams, SubmitClaimParams, UpdateLabelsParams,
    UpdateWithEvidenceParams,
};
use sqlx::PgPool;
use uuid::Uuid;

/// A HUMAN principal's token as the authorization-code / consent flow mints it:
/// `sub` is the human's own `oauth_clients` row, `agent_id` its agent.
fn human_token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type: ClientType::Human,
        scopes: vec!["claims:read".into(), "claims:write".into()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

fn submit(content: &str, labels: &[&str]) -> SubmitClaimParams {
    SubmitClaimParams {
        content: content.to_string(),
        methodology: "extraction".to_string(),
        evidence_data: format!("evidence for {content}"),
        evidence_type: "empirical".to_string(),
        confidence: 0.7,
        source_url: None,
        reasoning: None,
        labels: labels.iter().map(|l| (*l).to_string()).collect(),
        novelty_threshold: Some(0.0),
        visibility: Some("public".to_string()),
        group_id: None,
        dataset: None,
    }
}

fn memorize(content: &str) -> MemorizeParams {
    MemorizeParams {
        content: content.to_string(),
        confidence: None,
        tags: None,
        novelty_threshold: Some(0.0),
        visibility: Some("public".to_string()),
        group_id: None,
    }
}

fn evidence_for(claim: Uuid) -> UpdateWithEvidenceParams {
    UpdateWithEvidenceParams {
        submission_id: None,
        claim_id: claim.to_string(),
        canonical_name: None,
        step_index: None,
        evidence_data: "HTTP-id: supporting evidence".to_string(),
        evidence_type: "empirical".to_string(),
        supports: true,
        strength: 0.6,
        source_url: None,
        labels: vec![],
    }
}

fn resolve(item: Uuid, text: &str) -> ResolveBacklogItemParams {
    ResolveBacklogItemParams {
        original_id: item.to_string(),
        resolution_content: text.to_string(),
        methodology: None,
        basis_claim_ids: vec![],
    }
}

async fn row_of(pool: &PgPool, content: &str) -> Option<(Uuid, Uuid, Uuid)> {
    sqlx::query_as("SELECT id, agent_id, owner_group_id FROM claims WHERE content = $1")
        .bind(content)
        .fetch_optional(pool)
        .await
        .expect("read back")
}

async fn has_label(pool: &PgPool, claim: Uuid, label: &str) -> bool {
    sqlx::query_scalar("SELECT $2 = ANY(labels) FROM claims WHERE id = $1")
        .bind(claim)
        .bind(label)
        .fetch_one(pool)
        .await
        .expect("read labels")
}

async fn resolutions_of(pool: &PgPool, item: Uuid) -> Vec<(Uuid, Uuid)> {
    sqlx::query_as("SELECT agent_id, owner_group_id FROM claims WHERE content LIKE $1")
        .bind(format!("Resolves {item}:%"))
        .fetch_all(pool)
        .await
        .expect("read resolutions")
}

/// The human's own backlog item, written over HTTP as the human.
async fn humans_backlog_item(
    pool: &PgPool,
    server: &epigraph_mcp::EpiGraphMcpFull,
    human: Uuid,
    content: &str,
) -> Uuid {
    let viewer = Viewer::resolve(pool, human).await.expect("human viewer");
    tools::claims::submit_claim(
        server,
        &viewer,
        submit(content, &["backlog"]),
        Some(&human_token(human)),
    )
    .await
    .expect("the human files a backlog item");
    row_of(pool, content).await.expect("the item").0
}

/// An OAuth HUMAN principal's writes are authored by the human's own agent and
/// owned by the human's personal group; the evidence it adds is the human's
/// too. (Already true at the batch H-b tip, which is what the probe measured;
/// pinned here so it stays true.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_human_oauth_callers_writes_are_authored_and_owned_by_the_human(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let signer = server.server_agent_id().await.expect("signer");
    let (human, human_group) = fixture::seed_human_operator(&pool, "httpid-human").await;
    let viewer = Viewer::resolve(&pool, human).await.expect("viewer");
    let token = human_token(human);

    let c = "HTTP-id: a human's submit_claim over HTTP";
    tools::claims::submit_claim(&server, &viewer, submit(c, &[]), Some(&token))
        .await
        .expect("submit");
    let (claim, author, owner) = row_of(&pool, c).await.expect("written");
    assert_ne!(
        human, signer,
        "fixture: the caller is not the listener's signer"
    );
    assert_eq!((author, owner), (human, human_group));

    let m = "HTTP-id: a human's memorize over HTTP";
    tools::memory::memorize(&server, &viewer, memorize(m), Some(&token))
        .await
        .expect("memorize");
    let (_, author, owner) = row_of(&pool, m).await.expect("written");
    assert_eq!((author, owner), (human, human_group));

    tools::claims::update_with_evidence(&server, &viewer, evidence_for(claim), Some(&token))
        .await
        .expect("update_with_evidence");
    let owners: Vec<Uuid> =
        sqlx::query_scalar("SELECT owner_group_id FROM evidence WHERE claim_id = $1")
            .bind(claim)
            .fetch_all(&pool)
            .await
            .expect("evidence");
    assert_eq!(
        owners.len(),
        2,
        "the submission's evidence and the added one"
    );
    assert!(
        owners.iter().all(|g| *g == human_group),
        "every evidence row is owned by the human's group: {owners:?}"
    );
}

/// The human retires its OWN backlog item over HTTP: the item is labelled, and
/// the resolution claim is the human's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_human_retires_its_own_backlog_item_over_http(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let (human, human_group) = fixture::seed_human_operator(&pool, "httpid-retire").await;
    let item = humans_backlog_item(&pool, &server, human, "HTTP-id: the human's item").await;
    let viewer = Viewer::resolve(&pool, human).await.expect("viewer");

    tools::claims::resolve_backlog_item(
        &server,
        &viewer,
        resolve(item, "done by the human"),
        Some(&human_token(human)),
    )
    .await
    .expect("the human retires its own item");

    assert!(has_label(&pool, item, "resolved").await);
    assert_eq!(
        resolutions_of(&pool, item).await,
        vec![(human, human_group)]
    );
}

/// A principal-less caller (the `--allow-unauthenticated-http` context)
/// authors nothing: every write tool refuses, naming the cause, and no row is
/// written. Reached through the tool functions, so this is the
/// `write_identity` layer, not the scope gate.
#[sqlx::test(migrations = "../../migrations")]
async fn a_principal_less_caller_writes_nothing(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let signer = server.server_agent_id().await.expect("signer");
    let viewer = Viewer::resolve(&pool, signer).await.expect("viewer");
    let ctx = unauthenticated_context(Some(signer));

    let c = "HTTP-id: principal-less submit";
    let err = tools::claims::submit_claim(&server, &viewer, submit(c, &[]), Some(&ctx))
        .await
        .expect_err("a principal-less submit_claim has no author");
    assert!(
        err.message.contains("no authenticated principal"),
        "{}",
        err.message
    );
    assert!(row_of(&pool, c).await.is_none(), "nothing written");

    let m = "HTTP-id: principal-less memorize";
    let err = tools::memory::memorize(&server, &viewer, memorize(m), Some(&ctx))
        .await
        .expect_err("a principal-less memorize has no author");
    assert!(
        err.message.contains("no authenticated principal"),
        "{}",
        err.message
    );
    assert!(row_of(&pool, m).await.is_none(), "nothing written");
}

/// A principal-less caller gets NO human's authority over a human's items:
/// the human's backlog item stays open and no resolution is written, whether
/// the context is the listener's (reads only) or a hand-built one that
/// carries the write scopes the removed opt-in granted (backlog 1646c653).
///
/// A REGRESSION PIN, not a test of this batch's change: the refusal it
/// observes is the ownership / ADM02 path that already refused at the batch
/// H-b tip (disabling `write_identity`'s principal-less refusal leaves it
/// passing), and the victim is unrelated to the signer. The shape this batch
/// is about, a principal-less caller on a listener whose signer is linked
/// (retired) to the human, needs `call_tool`'s linked-signer gate in the path:
/// `operator_http_signer_runtime_guard.rs::*_on_a_retired_linked_signer_*`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_principal_less_caller_cannot_retire_a_humans_item(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let signer = server.server_agent_id().await.expect("signer");
    let (human, _) = fixture::seed_human_operator(&pool, "httpid-victim").await;
    let item = humans_backlog_item(&pool, &server, human, "HTTP-id: a human's open item").await;
    let viewer = Viewer::resolve(&pool, signer).await.expect("viewer");

    for (writes, ctx) in [
        ("read-only", unauthenticated_context(Some(signer))),
        ("write-scoped", principal_less_with_a_write_scope(signer)),
    ] {
        tools::claims::resolve_backlog_item(&server, &viewer, resolve(item, "no"), Some(&ctx))
            .await
            .expect_err("a principal-less caller must not retire a human's item");
        tools::claims::update_labels(
            &server,
            &viewer,
            UpdateLabelsParams {
                claim_id: item.to_string(),
                add: vec!["resolved".into()],
                remove: vec![],
            },
            Some(&ctx),
        )
        .await
        .expect_err("nor label it resolved");
        assert!(
            !has_label(&pool, item, "resolved").await,
            "{writes}: still open"
        );
        assert!(
            resolutions_of(&pool, item).await.is_empty(),
            "{writes}: no resolution"
        );
    }
}

/// The payoff of goal 2, under ownership P1: a FORMER shared signer's backlog
/// item becomes its human's to retire over HTTP once the item is owned by a
/// group the human writes, which is what `epigraph-operator reown-claims`
/// does after migration 116's attested link-retire. The link alone is no
/// control: P1 deleted the operator arm that used to admit the author's
/// operator, so between the link and the reown the human is still refused by
/// the gate's coded refusal, nothing written.
///
/// Application role (`epigraph_app`, row security on): on the superuser
/// harness the owner-group predicate answers every caller Admin.
#[sqlx::test(migrations = "../../migrations")]
async fn a_human_retires_a_former_signers_item_once_its_group_owns_it(pool: PgPool) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(&pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: the refusals are vacuous"
    );
    let scoped = ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(&pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool");
    let server = build_scoped_test_server(
        fixture::downgraded_pool(&pool, "epigraph_app").await,
        scoped,
    );
    let (human, human_group) = fixture::seed_human_operator(&pool, "httpid-operator").await;
    let (former_signer, signer_group) =
        fixture::seed_agent_with_group(&pool, "httpid-old-signer").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "httpid-other-principal").await;
    for principal in [human, other] {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'agent', $2, 'agent', 'OPERATED_BY')",
        )
        .bind(former_signer)
        .bind(principal)
        .execute(&pool)
        .await
        .expect("auth-lineage edge");
    }
    let item: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, labels, \
                             visibility, owner_group_id) \
         VALUES (gen_random_uuid(), 'HTTP-id: an item the old signer wrote', \
                 decode(md5(random()::text) || md5(random()::text), 'hex'), 0.6, $1, \
                 ARRAY['backlog'], 'public', $2) RETURNING id",
    )
    .bind(former_signer)
    .bind(signer_group)
    .fetch_one(&pool)
    .await
    .expect("the former signer's item, owned by its personal group");
    let token = human_token(human);
    let refused = |e: rmcp::ErrorData, when: &str| {
        let rule = e
            .data
            .as_ref()
            .and_then(|d| d["rule"].as_str().map(str::to_owned));
        assert_eq!(rule.as_deref(), Some("not_claim_writer"), "{when}: {e:?}");
    };

    let viewer = Viewer::resolve(&pool, human).await.expect("viewer");
    let err = tools::claims::resolve_backlog_item(
        &server,
        &viewer,
        resolve(item, "not yet"),
        Some(&token),
    )
    .await
    .expect_err("before the link the human holds nothing in the owner group");
    refused(err, "before the link");

    let linked: bool = sqlx::query_scalar(
        "SELECT link_retired FROM public.epigraph_link_retired_shared_signer($1, $2, $3)",
    )
    .bind(former_signer)
    .bind(human)
    .bind(vec![other])
    .fetch_one(&pool)
    .await
    .expect("the attested retire");
    assert!(linked);

    let viewer = Viewer::resolve(&pool, human).await.expect("viewer");
    let err = tools::claims::resolve_backlog_item(
        &server,
        &viewer,
        resolve(item, "operator now"),
        Some(&token),
    )
    .await
    .expect_err("the link is no control of the item's owner group");
    refused(err, "after the link, before the reown");
    assert!(!has_label(&pool, item, "resolved").await, "still open");
    assert!(
        resolutions_of(&pool, item).await.is_empty(),
        "no resolution"
    );

    // What `reown-claims` does: the item moves into the human's group.
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(item)
        .bind(human_group)
        .execute(&pool)
        .await
        .expect("reown the item");
    let viewer = Viewer::resolve(&pool, human).await.expect("viewer");
    tools::claims::resolve_backlog_item(&server, &viewer, resolve(item, "mine"), Some(&token))
        .await
        .expect("once its group owns the item the human retires it");
    assert!(has_label(&pool, item, "resolved").await);
    assert_eq!(
        resolutions_of(&pool, item).await,
        vec![(human, human_group)]
    );
}

/// A principal-less context that carries every scope in the map, write and
/// admin included, with the admin-scope switch unarmed: what the removed write
/// opt-in listener injected (backlog 1646c653). No listener builds one now,
/// and the layers below the scope gate must not admit one either, so a future
/// wiring that grants a principal-less caller a write scope still finds no
/// author and no group.
fn principal_less_with_a_write_scope(principal: Uuid) -> AuthContext {
    let mut ctx = unauthenticated_context(Some(principal));
    ctx.scopes = epigraph_mcp::scope_map::SCOPE_MAP
        .iter()
        .map(|(_, scope)| (*scope).to_string())
        .collect();
    ctx.scopes.sort();
    ctx.scopes.dedup();
    ctx.admin_scopes = epigraph_auth::AdminScopePosture::Unarmed;
    assert!(ctx.has_scope("claims:write") && ctx.has_scope("claims:admin"));
    assert!(epigraph_mcp::auth::is_principal_less(&ctx));
    ctx
}

/// Backlog 1646c653: the author resolver refuses EVERY principal-less context,
/// whatever scopes it carries. Before it a principal-less context with
/// `claims:write` was authored as the listener's signer (the opt-in's arm in
/// `Ctx::write_identity`).
#[sqlx::test(migrations = "../../migrations")]
async fn a_principal_less_context_with_a_write_scope_still_writes_nothing(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let signer = server.server_agent_id().await.expect("signer");
    let viewer = Viewer::resolve(&pool, signer).await.expect("viewer");
    let ctx = principal_less_with_a_write_scope(signer);

    for (c, write) in [
        ("1646c653: principal-less submit with a write scope", true),
        (
            "1646c653: principal-less memorize with a write scope",
            false,
        ),
    ] {
        let err = if write {
            tools::claims::submit_claim(&server, &viewer, submit(c, &[]), Some(&ctx))
                .await
                .expect_err("a principal-less submit_claim has no author, whatever its scopes")
        } else {
            tools::memory::memorize(&server, &viewer, memorize(c), Some(&ctx))
                .await
                .expect_err("a principal-less memorize has no author, whatever its scopes")
        };
        assert!(
            err.message.contains("no authenticated principal"),
            "{c}: {}",
            err.message
        );
        assert!(row_of(&pool, c).await.is_none(), "{c}: nothing written");
    }
}

/// Backlog 1646c653: `request_viewer` gives EVERY principal-less context a
/// zero-group viewer or nothing, whatever scopes it carries. Before it the
/// grouped-viewer refusal applied only to a context WITHOUT `claims:write`, so
/// the opt-in listener read with its signer's groups.
///
/// CALIBRATION: the same principal behind a real token reads with its personal
/// group, so the refusal is the principal-less check's, not an empty set.
#[sqlx::test(migrations = "../../migrations")]
async fn a_principal_less_context_with_a_write_scope_reads_with_no_group(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let signer = server.server_agent_id().await.expect("signer");

    let token = human_token(signer);
    let grouped = tools::viewer::request_viewer(&server, Some(&token))
        .await
        .expect("CALIBRATION: the signer behind a real token has a viewer");
    assert!(
        grouped.group_bind().is_some_and(|g| !g.is_empty()),
        "CALIBRATION: the signer reads with its personal group"
    );

    let ctx = principal_less_with_a_write_scope(signer);
    let err = tools::viewer::request_viewer(&server, Some(&ctx))
        .await
        .expect_err("a principal-less context must not read with the signer's groups");
    assert!(
        err.message.contains("reads public rows only"),
        "{}",
        err.message
    );
}
