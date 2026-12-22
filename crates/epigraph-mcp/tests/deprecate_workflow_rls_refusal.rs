//! `deprecate_workflow` answers a ROW-SECURITY refusal of its write as a
//! designed refusal, not an opaque internal error (backlog ab353d54).
//!
//! A caller the workflow authority gate ADMITS (a live admin of the plan row's
//! owner group) may still write no group of a CLAIM the plan executes: the row
//! and the claims are owned separately. A public claim passes row security's
//! read side, so the write is refused at the tenancy policy's WITH CHECK and
//! the transaction aborted, nothing written. (A delegate of the submitter, and
//! since ruling 99bf36ee a `claims:admin` token, are refused by the gate,
//! which the tests pin too.)
//!
//! Both arms run on the APPLICATION ROLE (`epigraph_app`, no BYPASSRLS), the
//! only place the refusal exists; seeding runs on the superuser harness.
//!
//! VERIFIED TO FAIL before the fix: both arms answered INTERNAL_ERROR with the
//! redacted "internal error; the detail is in the server log".

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "../../epigraph-db/tests/support/delegation_fixture.rs"]
mod delegation;

mod common;

use common::{build_scoped_test_server, seed_caller};
use epigraph_auth::{AuthContext, ClientType};
use epigraph_crypto::AgentSigner;
use epigraph_db::{RunTokens, ScopedPool, SessionGucMode};
use epigraph_ingest::common::schema::ThesisDerivation;
use epigraph_ingest::workflow::schema::{Phase, Step, WorkflowSource};
use epigraph_ingest::workflow::WorkflowExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::tools;
use epigraph_mcp::types::{DeprecateWorkflowParams, IngestWorkflowParams};
use epigraph_mcp::{EpiGraphMcpFull, SessionFactory};
use rmcp::model::ErrorCode;
use sqlx::PgPool;
use uuid::Uuid;

const REFUSAL: &str = "does not write the group that owns";
const NOTHING_WRITTEN: &str = "Nothing was written";

/// One HTTP session of an APPLICATION-ROLE listener with run tokens on.
async fn app_role_http_session(pool: &PgPool, seed: u8) -> EpiGraphMcpFull {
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
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = AgentSigner::from_bytes(&[seed; 32]).expect("signer");
    let embedder = McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    let template = EpiGraphMcpFull::new(plain, signer, embedder, false)
        .with_scoped_pool(scoped)
        .with_run_tokens(RunTokens::On);
    SessionFactory::new(template).session()
}

/// The delegated run token `d` issues: principal `d.principal`, acting for
/// its operator through a live link, `dlg = d.delegator`.
fn delegate_token(d: &delegation::Delegation) -> AuthContext {
    AuthContext {
        client_id: d.delegator_client,
        agent_id: Some(d.principal),
        owner_id: None,
        client_type: ClientType::Agent,
        scopes: vec!["claims:read".to_string(), "claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        delegated_by: Some(d.delegator),
        admin_scopes: epigraph_auth::AdminScopePosture::Armed,
    }
}

fn extraction(canonical: &str) -> WorkflowExtraction {
    WorkflowExtraction {
        source: WorkflowSource {
            canonical_name: canonical.to_string(),
            goal: format!("ab353d54 workflow {canonical}"),
            generation: 0,
            parent_canonical_name: None,
            authors: vec![],
            expected_outcome: None,
            tags: vec![],
            metadata: serde_json::json!({}),
        },
        thesis: None,
        thesis_derivation: ThesisDerivation::TopDown,
        phases: vec![Phase {
            title: "Body".to_string(),
            summary: format!("ab353d54 phase for {canonical}"),
            steps: vec![Step {
                compound: format!("the one step of {canonical}"),
                rationale: "because".to_string(),
                operations: vec![],
                generality: vec![],
                confidence: 0.7,
                evidence_type: None,
            }],
        }],
        relationships: vec![],
    }
}

/// A PUBLIC hierarchical workflow whose rows are owned by `writer`'s own
/// group, ingested by `writer` on the harness, and recorded as submitted by
/// `submitter`. Returns the workflow id and the claims it executes.
async fn public_plan(pool: &PgPool, canonical: &str, submitter: Uuid) -> (Uuid, Vec<Uuid>) {
    let harness = build_scoped_test_server(pool.clone(), fixture::scoped_pool(pool).await);
    let (_writer, writer_token, writer_viewer) = seed_caller(pool, &["claims:write"]).await;
    tools::workflow_ingest::ingest_workflow(
        &harness,
        &writer_viewer,
        IngestWorkflowParams {
            extraction: extraction(canonical),
            tenancy: Some(common::public_tenancy_for(&writer_viewer)),
            embed: None,
            force_new: None,
        },
        Some(&writer_token),
    )
    .await
    .expect("ingest");
    let wf: Uuid = sqlx::query_scalar("SELECT id FROM workflows WHERE canonical_name = $1")
        .bind(canonical)
        .fetch_one(pool)
        .await
        .expect("the workflow row");
    sqlx::query(
        "UPDATE workflows SET metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), \
                '{epigraph_submitted_by}', to_jsonb($2::text)) WHERE id = $1",
    )
    .bind(wf)
    .bind(submitter.to_string())
    .execute(pool)
    .await
    .expect("record the submitter");
    let claims: Vec<Uuid> = sqlx::query_scalar(
        "SELECT target_id FROM edges WHERE source_id = $1 AND relationship = 'executes'",
    )
    .bind(wf)
    .fetch_all(pool)
    .await
    .expect("the executed claims");
    assert!(!claims.is_empty(), "the plan executes claims");
    (wf, claims)
}

async fn retired(pool: &PgPool, wf: Uuid) -> bool {
    sqlx::query_scalar("SELECT retired_at IS NOT NULL FROM workflows WHERE id = $1")
        .bind(wf)
        .fetch_one(pool)
        .await
        .expect("retired_at")
}

async fn is_current(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT COALESCE(is_current, true) FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("is_current")
}

fn params(id: Uuid) -> DeprecateWorkflowParams {
    DeprecateWorkflowParams {
        workflow_id: id.to_string(),
        reason: "ab353d54".to_string(),
        cascade: Some(false),
    }
}

/// A caller the gate ADMITS but whose stamp does not write the group of the
/// plan's claims gets a designed refusal, never the redacted internal error,
/// and nothing is written: here an admin of the row's owner group, after the
/// row moved to that group while its claims stayed with their author. The
/// refusal is row security's: the gate's own text is absent.
///
/// A delegate of the submitter and a live `claims:admin` grant are refused BY
/// the gate: neither administers the owner group (ruling 99bf36ee removed the
/// admin arm from retirements; it used to be this test's admitted caller).
#[sqlx::test(migrations = "../../migrations")]
async fn a_gate_admitted_caller_without_group_write_gets_a_designed_refusal(pool: PgPool) {
    let d = delegation::live_delegation(&pool, "deprecate-rls").await;
    let (wf, claims) = public_plan(&pool, "ab353d54-delegate-plan", d.operator).await;
    let server = app_role_http_session(&pool, 0x71).await;
    let viewer = epigraph_db::Viewer::resolve(&pool, d.principal)
        .await
        .expect("the principal's viewer");

    let err = tools::workflows::deprecate_workflow(
        &server,
        &viewer,
        params(wf),
        Some(&delegate_token(&d)),
    )
    .await
    .expect_err("the gate refuses the delegate");
    let msg = err.message.to_string();
    assert!(
        msg.contains("of the workflow's owner group") && msg.contains(NOTHING_WRITTEN),
        "the delegate is refused by the owner-group gate: {msg}"
    );

    let (admin_token, admin_viewer) = common::granted_server_admin(&server, &pool).await;
    let err = tools::workflows::deprecate_workflow(
        &server,
        &admin_viewer,
        params(wf),
        Some(&admin_token),
    )
    .await
    .expect_err("the gate refuses a claims:admin token");
    let msg = err.message.to_string();
    assert!(
        msg.contains("is not a live admin of the workflow's owner group")
            && !msg.contains("claims:admin"),
        "claims:admin is no arm of a retirement: {msg}"
    );

    let (admin, admin_token, _) = seed_caller(&pool, &["claims:write"]).await;
    let group = common::personal_group_of(&pool, admin).await;
    sqlx::query("UPDATE workflows SET owner_group_id = $2 WHERE id = $1")
        .bind(wf)
        .bind(group)
        .execute(&pool)
        .await
        .expect("move the row to the admitted caller's group");
    let admin_viewer = epigraph_db::Viewer::resolve(&pool, admin)
        .await
        .expect("viewer");
    let err = tools::workflows::deprecate_workflow(
        &server,
        &admin_viewer,
        params(wf),
        Some(&admin_token),
    )
    .await
    .expect_err("row security refuses the retirement of claims in another group");
    let msg = err.message.to_string();
    assert_ne!(
        err.code,
        ErrorCode::INTERNAL_ERROR,
        "a row-security refusal is the caller's, not a server fault: {msg}"
    );
    assert!(
        msg.contains(REFUSAL) && msg.contains(NOTHING_WRITTEN),
        "names the missing group write: {msg}"
    );
    assert!(
        !msg.contains("of the workflow's owner group"),
        "the gate admitted the caller; the refusal is row security's: {msg}"
    );
    assert!(!retired(&pool, wf).await, "the workflow row is unchanged");
    for c in &claims {
        assert!(is_current(&pool, *c).await, "claim {c} is still current");
    }
}

/// The flat path: a caller that reads a public flat workflow claim but
/// administers no group owning it is refused by the flat path's ADMIN gate
/// (ownership P1) with the coded owner-group refusal, before any write, and
/// the claim stays current. Before P1 this path had no gate and the refusal
/// was row security's ([`REFUSAL`]), which therefore no longer appears.
#[sqlx::test(migrations = "../../migrations")]
async fn a_flat_deprecation_by_a_non_admin_is_the_gates_coded_refusal(pool: PgPool) {
    let (author, author_g) = fixture::seed_agent_with_group(&pool, "flat-author").await;
    let flat = Uuid::new_v4();
    let hash: Vec<u8> = flat.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, labels, \
                             is_current, visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.8, $4, ARRAY['workflow'], true, 'public', $5)",
    )
    .bind(flat)
    .bind(format!("a flat workflow {flat}"))
    .bind(hash)
    .bind(author)
    .bind(author_g)
    .execute(&pool)
    .await
    .expect("the flat workflow claim");

    let d = delegation::live_delegation(&pool, "deprecate-rls-flat").await;
    let server = app_role_http_session(&pool, 0x72).await;
    let viewer = epigraph_db::Viewer::resolve(&pool, d.principal)
        .await
        .expect("the principal's viewer");
    let err = tools::workflows::deprecate_workflow(
        &server,
        &viewer,
        params(flat),
        Some(&delegate_token(&d)),
    )
    .await
    .expect_err("the flat path's admin gate refuses the deprecation");
    let msg = err.message.to_string();
    assert_ne!(err.code, ErrorCode::INTERNAL_ERROR, "{msg}");
    let data = err
        .data
        .as_ref()
        .unwrap_or_else(|| panic!("a coded refusal: {msg}"));
    assert_eq!(data["error"], "not_owner", "{msg}");
    assert!(!msg.contains(REFUSAL), "the gate, not row security: {msg}");
    assert!(
        is_current(&pool, flat).await,
        "the flat claim is still current"
    );
}
