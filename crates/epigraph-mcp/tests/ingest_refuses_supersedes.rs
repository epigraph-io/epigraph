//! K12a (supersede SPEC section 11 phase 1 K12 (a), ruling R-132) on the
//! hierarchical ingest: no generic writer creates a `supersedes` edge, in any
//! spelling.
//!
//! An extraction's `relationships[]` names a caller-chosen relationship
//! between two of its own paths, and both plan builders copy it verbatim into
//! the plan the walks INSERT (`document::builder::build_ingest_plan`,
//! `workflow::builder::build_ingest_plan`). Before this, nothing refused
//! `supersedes`, so an ingest wrote a lineage edge that retires nothing. Each
//! entry point now refuses the whole ingest before any write, as the caller's
//! payload error naming the act: the two detached document handlers
//! (`ingest_document_inline`, the file-path `ingest_document`) before the
//! `papers` row and the `queued` answer, the document cores
//! (`do_ingest_document`, which the CLI binary also calls, and
//! `do_ingest_document_spine`), and `ingest_workflow`.
//!
//! The same entry points refuse, the same way, `CORROBORATED` and a relation the
//! registry enforces between other types than two claims.
//!
//! Each test has a CONTROL with `supports`, the same paths, that lands, so the
//! refusal is the relationship and nothing else. The HTTP workflow ingest is
//! pinned in `epigraph-api/tests/workflow_ingest_refuses_supersedes_http.rs`.
//!
//! Deliberately does NOT use `tests/common`'s claim helpers (it DROPs
//! `uq_claims_content_hash_agent`); only its server builder.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::build_scoped_test_server;
use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_ingest::workflow::WorkflowExtraction;
use epigraph_mcp::errors::McpError;
use epigraph_mcp::tools;
use epigraph_mcp::tools::ingestion::{
    do_ingest_document, do_ingest_document_spine, ingest_document, ingest_document_inline,
};
use epigraph_mcp::types::{IngestDocumentInlineParams, IngestDocumentParams, IngestWorkflowParams};
use epigraph_mcp::EpiGraphMcpFull;
use rmcp::model::ErrorCode;
use sqlx::PgPool;
use uuid::Uuid;

/// The shared refusal's words (`epigraph_core::edge::relationships::SUPERSEDES_ACT_ONLY`).
const ACT_ONLY: &str = "written only by the supersession act";

const SPELLINGS: [&str; 3] = ["supersedes", "SUPERSEDES", "Supersedes"];

async fn server(pool: &PgPool) -> EpiGraphMcpFull {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(pool).await;
    build_scoped_test_server(pool.clone(), fixture::scoped_pool(pool).await)
}

/// A two-paragraph document whose one relationship is `relationship`, from
/// the second paragraph to the first (the spine writes paragraph edges too).
fn document(tag: &str, relationship: &str) -> DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {
            "title": format!("k12a ingest {tag}"),
            "doi": doi(tag),
            "source_type": "Paper",
            "authors": [{"name": "Alice Author", "affiliations": [], "roles": ["author"]}]
        },
        "thesis": format!("k12a ingest {tag}: the thesis."),
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": format!("k12a ingest {tag} section"),
            "paragraphs": [{
                "text": format!("k12a ingest {tag}: the first paragraph."),
                "atoms": [format!("k12a ingest {tag}: the first atom.")],
                "generality": [1],
                "confidence": 0.9
            }, {
                "text": format!("k12a ingest {tag}: the second paragraph."),
                "atoms": [format!("k12a ingest {tag}: the second atom.")],
                "generality": [1],
                "confidence": 0.9
            }]
        }],
        "relationships": [{
            "source_path": "sections/0/paragraphs/1",
            "target_path": "sections/0/paragraphs/0",
            "relationship": relationship
        }]
    }))
    .expect("fixture parses")
}

fn doi(tag: &str) -> String {
    format!("10.9999/k12a-ingest-{tag}")
}

async fn papers_with_doi(pool: &PgPool, doi: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM papers WHERE doi = $1")
        .bind(doi)
        .fetch_one(pool)
        .await
        .expect("count papers")
}

/// Claims whose content carries `tag`'s marker.
async fn claims_tagged(pool: &PgPool, marker: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claims WHERE content LIKE $1")
        .bind(format!("{marker}%"))
        .fetch_one(pool)
        .await
        .expect("count claims")
}

/// Edges of `relationship` in any spelling, anywhere.
async fn edges_spelled(pool: &PgPool, relationship: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges WHERE lower(relationship) = lower($1)")
        .bind(relationship)
        .fetch_one(pool)
        .await
        .expect("count edges")
}

/// The refusal is the caller's payload error naming the act and the
/// offending relationship spelling.
fn assert_refused(err: &McpError, spelling: &str, what: &str) {
    assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{what}: {err:?}");
    assert!(
        err.message.contains(ACT_ONLY) && err.message.contains(spelling),
        "{what}: the refusal names the act and the spelling: {err:?}"
    );
}

/// The document refusal wrote nothing: no papers row, no claim, no lineage edge.
async fn assert_document_wrote_nothing(pool: &PgPool, tag: &str, what: &str) {
    assert_eq!(
        papers_with_doi(pool, &doi(tag)).await,
        0,
        "{what}: no papers row"
    );
    assert_eq!(
        claims_tagged(pool, &format!("k12a ingest {tag}")).await,
        0,
        "{what}: no claim"
    );
    assert_eq!(
        edges_spelled(pool, "supersedes").await,
        0,
        "{what}: no lineage edge"
    );
}

/// The inline handler answers `queued` and walks detached, so the refusal
/// must come from the handler, synchronously, before the `papers` row: a
/// refusal inside the walk would reach only the server log.
#[sqlx::test(migrations = "../../migrations")]
async fn an_inline_ingest_relationship_of_supersedes_is_refused_before_the_paper_node(
    pool: PgPool,
) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;

    let ok = ingest_document_inline(
        &server,
        &viewer,
        IngestDocumentInlineParams {
            extraction: document("inline-control", "supports"),
            wait: Some(false),
            visibility: Some("public".to_string()),
            group_id: None,
            workflow_id: None,
            refuse_other_scope_copy: None,
        },
        None,
    )
    .await
    .expect("CONTROL: a supports relationship is accepted");
    let ok_json = common::first_text(&ok);
    assert_eq!(ok_json["status"], "queued", "CONTROL: {ok_json}");
    // The row is written by the detached walk, on its own transaction
    // (backlog b995f117), so wait for the walk before counting it.
    assert!(
        server
            .background_tasks()
            .wait_idle(std::time::Duration::from_secs(60))
            .await,
        "CONTROL: the detached walk did not finish"
    );
    assert_eq!(
        papers_with_doi(&pool, &doi("inline-control")).await,
        1,
        "CONTROL: the walk wrote its papers row"
    );

    for (i, spelling) in SPELLINGS.iter().enumerate() {
        let tag = format!("inline-{i}");
        let err = ingest_document_inline(
            &server,
            &viewer,
            IngestDocumentInlineParams {
                extraction: document(&tag, spelling),
                wait: Some(false),
                visibility: Some("public".to_string()),
                group_id: None,
                workflow_id: None,
                refuse_other_scope_copy: None,
            },
            None,
        )
        .await
        .expect_err("a supersedes relationship is refused by the handler, not queued");
        assert_refused(&err, spelling, spelling);
        assert_document_wrote_nothing(&pool, &tag, spelling).await;
    }

    // Let the control's detached walk finish before teardown.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
}

/// A fixture file under the current directory (the file-path handler refuses
/// a path outside it), removed on drop.
struct CwdFixture(std::path::PathBuf);

impl CwdFixture {
    fn write(extraction: &DocumentExtraction) -> Self {
        let path = std::env::current_dir()
            .expect("current dir")
            .join(format!("k12a-ingest-fixture-{}.json", Uuid::new_v4()));
        std::fs::write(
            &path,
            serde_json::to_string(extraction).expect("serialize fixture"),
        )
        .expect("write fixture");
        Self(path)
    }

    fn params(&self) -> IngestDocumentParams {
        IngestDocumentParams {
            wait: Some(false),
            file_path: self.0.display().to_string(),
            visibility: Some("public".to_string()),
            group_id: None,
            workflow_id: None,
            refuse_other_scope_copy: None,
        }
    }
}

impl Drop for CwdFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The file-path handler is the second detached entry point, with its own
/// synchronous check.
#[sqlx::test(migrations = "../../migrations")]
async fn a_file_path_ingest_relationship_of_supersedes_is_refused_before_the_paper_node(
    pool: PgPool,
) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;

    let ok_file = CwdFixture::write(&document("file-control", "supports"));
    let ok = ingest_document(&server, &viewer, ok_file.params(), None)
        .await
        .expect("CONTROL: a supports relationship is accepted from a file");
    assert_eq!(common::first_text(&ok)["status"], "queued", "CONTROL");
    // The row is written by the detached walk, on its own transaction
    // (backlog b995f117), so wait for the walk before counting it.
    assert!(
        server
            .background_tasks()
            .wait_idle(std::time::Duration::from_secs(60))
            .await,
        "CONTROL: the detached walk did not finish"
    );
    assert_eq!(
        papers_with_doi(&pool, &doi("file-control")).await,
        1,
        "CONTROL: the walk wrote its papers row"
    );

    let bad_file = CwdFixture::write(&document("file-refused", "SUPERSEDES"));
    let err = ingest_document(&server, &viewer, bad_file.params(), None)
        .await
        .expect_err("a supersedes relationship is refused by the handler, not queued");
    assert_refused(&err, "SUPERSEDES", "file path");
    assert_document_wrote_nothing(&pool, "file-refused", "file path").await;

    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
}

/// The document core, which `wait: true` and the `ingest_document` CLI binary
/// run: it refuses on its own, before any write.
#[sqlx::test(migrations = "../../migrations")]
async fn the_document_core_refuses_a_supersedes_relationship_and_writes_nothing(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;

    for (i, spelling) in SPELLINGS.iter().enumerate() {
        let tag = format!("core-{i}");
        let err = do_ingest_document(
            &server,
            &viewer,
            &document(&tag, spelling),
            None,
            epigraph_core::VisibilityChoice::Public,
        )
        .await
        .expect_err("the core refuses a supersedes relationship");
        assert_refused(&err, spelling, spelling);
        assert_document_wrote_nothing(&pool, &tag, spelling).await;
    }

    do_ingest_document(
        &server,
        &viewer,
        &document("core-control", "supports"),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("CONTROL: the same document with supports ingests");
    assert!(
        edges_spelled(&pool, "supports").await >= 1,
        "CONTROL: the relationship edge was written"
    );
}

/// The spine core runs in the request and writes the plan's paragraph edges.
#[sqlx::test(migrations = "../../migrations")]
async fn the_spine_refuses_a_supersedes_relationship_and_writes_nothing(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;

    for (i, spelling) in SPELLINGS.iter().enumerate() {
        let tag = format!("spine-{i}");
        let err = do_ingest_document_spine(
            &server,
            &viewer,
            &document(&tag, spelling),
            None,
            epigraph_core::VisibilityChoice::Public,
        )
        .await
        .expect_err("the spine refuses a supersedes relationship");
        assert_refused(&err, spelling, spelling);
        assert_document_wrote_nothing(&pool, &tag, spelling).await;
    }

    do_ingest_document_spine(
        &server,
        &viewer,
        &document("spine-control", "supports"),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("CONTROL: the same spine with supports ingests");
    assert!(
        edges_spelled(&pool, "supports").await >= 1,
        "CONTROL: the relationship edge was written"
    );
}

fn token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type: ClientType::Human,
        scopes: vec!["claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// A one-phase, two-step workflow whose one relationship is `relationship`,
/// from the second step to the first.
fn workflow(canonical: &str, relationship: &str) -> WorkflowExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {
            "canonical_name": canonical,
            "goal": format!("k12a workflow {canonical}: the goal"),
            "generation": 0,
            "authors": []
        },
        "thesis": format!("k12a workflow {canonical}: the thesis"),
        "thesis_derivation": "TopDown",
        "phases": [{
            "title": "Body",
            "summary": format!("k12a workflow {canonical}: the phase"),
            "steps": [{
                "compound": format!("k12a workflow {canonical}: the first step"),
                "rationale": "because",
                "operations": [],
                "generality": [1],
                "confidence": 0.7
            }, {
                "compound": format!("k12a workflow {canonical}: the second step"),
                "rationale": "because",
                "operations": [],
                "generality": [1],
                "confidence": 0.7
            }]
        }],
        "relationships": [{
            "source_path": "phases/0/steps/1",
            "target_path": "phases/0/steps/0",
            "relationship": relationship
        }]
    }))
    .expect("workflow fixture parses")
}

async fn workflows_named(pool: &PgPool, canonical: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM workflows WHERE canonical_name = $1")
        .bind(canonical)
        .fetch_one(pool)
        .await
        .expect("count workflows")
}

/// MCP `ingest_workflow` refuses the whole ingest before its stamped
/// transaction: no workflows row, no claim, no lineage edge.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_workflow_relationship_of_supersedes_is_refused(pool: PgPool) {
    let server = server(&pool).await;
    let (h, _) = fixture::seed_human_operator(&pool, "k12a-wf").await;
    let auth = token(h);
    let viewer = tools::viewer::request_viewer(&server, Some(&auth))
        .await
        .expect("HTTP viewer");

    for (i, spelling) in SPELLINGS.iter().enumerate() {
        let canonical = format!("k12a-wf-{i}");
        let err = tools::workflow_ingest::ingest_workflow(
            &server,
            &viewer,
            IngestWorkflowParams {
                extraction: workflow(&canonical, spelling),
                tenancy: None,
                embed: Some(false),
                force_new: None,
            },
            Some(&auth),
        )
        .await
        .expect_err("a supersedes relationship is refused");
        assert_refused(&err, spelling, spelling);
        assert_eq!(
            workflows_named(&pool, &canonical).await,
            0,
            "{spelling}: no row"
        );
        assert_eq!(
            claims_tagged(&pool, &format!("k12a workflow {canonical}:")).await,
            0,
            "{spelling}: no claim"
        );
        assert_eq!(
            edges_spelled(&pool, "supersedes").await,
            0,
            "{spelling}: no lineage edge"
        );
    }

    tools::workflow_ingest::ingest_workflow(
        &server,
        &viewer,
        IngestWorkflowParams {
            extraction: workflow("k12a-wf-control", "supports"),
            tenancy: None,
            embed: Some(false),
            force_new: None,
        },
        Some(&auth),
    )
    .await
    .expect("CONTROL: the same workflow with supports ingests");
    assert_eq!(
        workflows_named(&pool, "k12a-wf-control").await,
        1,
        "CONTROL"
    );
    assert!(
        edges_spelled(&pool, "supports").await >= 1,
        "CONTROL: the relationship edge was written"
    );
}

// ── P4: CORROBORATED is the re-assertion acts' alone ────────────────────────

const CORROBORATED_SPELLINGS: [&str; 4] = [
    "CORROBORATED",
    "Corroborated",
    "corroborated",
    "cOrRoBoRaTeD",
];

/// The application-role server: both pools are `epigraph_app`, without row
/// security bypass, so a refusal proven here does not depend on the login.
async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    fixture::papers_default_to_an_open_licence(pool).await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let (role, bypass): (String, bool) = sqlx::query_as(
        "SELECT current_user::text, rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&plain)
    .await
    .expect("read the role");
    assert!(
        role == "epigraph_app" && !bypass,
        "PREMISE: the server runs on the application role without bypass ({role}, {bypass})"
    );
    build_scoped_test_server(plain, scoped)
}

/// The refusal is the caller's payload error with COR01 and the spelling.
fn assert_corroborated_refused(err: &McpError, spelling: &str, what: &str) {
    assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{what}: {err:?}");
    assert!(
        err.message.contains("COR01: ") && err.message.contains(spelling),
        "{what}: the refusal names the code and the spelling: {err:?}"
    );
}

async fn assert_no_corroborated_document(pool: &PgPool, tag: &str, what: &str) {
    assert_eq!(
        papers_with_doi(pool, &doi(tag)).await,
        0,
        "{what}: no papers row"
    );
    assert_eq!(
        claims_tagged(pool, &format!("k12a ingest {tag}")).await,
        0,
        "{what}: no claim"
    );
    assert_eq!(
        edges_spelled(pool, "CORROBORATED").await,
        0,
        "{what}: no CORROBORATED edge"
    );
}

/// Ownership spec P4: every document entry (the two detached handlers,
/// inline and file path, the core `wait: true` and the CLI run, and the
/// spine) refuses an extraction naming `CORROBORATED` in any spelling before
/// any write. CONTROL: the evidence relationship `corroborates` ingests
/// through the core.
async fn assert_every_document_entry_refuses_corroborated(pool: &PgPool, server: &EpiGraphMcpFull) {
    let pool = pool.clone();
    let viewer = fixture::public_viewer(&pool).await;

    for (i, spelling) in CORROBORATED_SPELLINGS.iter().enumerate() {
        let tag = format!("p4-inline-{i}");
        let err = ingest_document_inline(
            server,
            &viewer,
            IngestDocumentInlineParams {
                extraction: document(&tag, spelling),
                wait: Some(false),
                visibility: Some("public".to_string()),
                group_id: None,
                workflow_id: None,
                refuse_other_scope_copy: None,
            },
            None,
        )
        .await
        .expect_err("refused by the handler, not queued");
        assert_corroborated_refused(&err, spelling, "inline");
        assert_no_corroborated_document(&pool, &tag, "inline").await;

        let tag = format!("p4-file-{i}");
        let file = CwdFixture::write(&document(&tag, spelling));
        let err = ingest_document(server, &viewer, file.params(), None)
            .await
            .expect_err("refused by the file-path handler, not queued");
        assert_corroborated_refused(&err, spelling, "file path");
        assert_no_corroborated_document(&pool, &tag, "file path").await;

        let tag = format!("p4-core-{i}");
        let err = do_ingest_document(
            server,
            &viewer,
            &document(&tag, spelling),
            None,
            epigraph_core::VisibilityChoice::Public,
        )
        .await
        .expect_err("the core refuses it");
        assert_corroborated_refused(&err, spelling, "core");
        assert_no_corroborated_document(&pool, &tag, "core").await;

        let tag = format!("p4-spine-{i}");
        let err = do_ingest_document_spine(
            server,
            &viewer,
            &document(&tag, spelling),
            None,
            epigraph_core::VisibilityChoice::Public,
        )
        .await
        .expect_err("the spine refuses it");
        assert_corroborated_refused(&err, spelling, "spine");
        assert_no_corroborated_document(&pool, &tag, "spine").await;
    }

    do_ingest_document(
        server,
        &viewer,
        &document("p4-core-control", "corroborates"),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("CONTROL: the same document with corroborates ingests");
    assert!(
        edges_spelled(&pool, "corroborates").await >= 1,
        "CONTROL: the relationship edge was written"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_document_entry_refuses_a_corroborated_relationship(pool: PgPool) {
    let server = server(&pool).await;
    assert_every_document_entry_refuses_corroborated(&pool, &server).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_document_entry_refuses_a_corroborated_relationship_on_the_app_role(pool: PgPool) {
    let server = app_role_server(&pool).await;
    assert_every_document_entry_refuses_corroborated(&pool, &server).await;
}

/// Ownership spec P4: MCP `ingest_workflow` refuses an extraction naming
/// `CORROBORATED` in any spelling before its stamped transaction.
async fn assert_ingest_workflow_refuses_corroborated(pool: &PgPool, server: &EpiGraphMcpFull) {
    let pool = pool.clone();
    let (h, _) = fixture::seed_human_operator(&pool, "p4-wf").await;
    let auth = token(h);
    let viewer = tools::viewer::request_viewer(server, Some(&auth))
        .await
        .expect("HTTP viewer");

    for (i, spelling) in CORROBORATED_SPELLINGS.iter().enumerate() {
        let canonical = format!("p4-wf-{i}");
        let err = tools::workflow_ingest::ingest_workflow(
            server,
            &viewer,
            IngestWorkflowParams {
                extraction: workflow(&canonical, spelling),
                tenancy: None,
                embed: Some(false),
                force_new: None,
            },
            Some(&auth),
        )
        .await
        .expect_err("a CORROBORATED relationship is refused");
        assert_corroborated_refused(&err, spelling, spelling);
        assert_eq!(
            workflows_named(&pool, &canonical).await,
            0,
            "{spelling}: no row"
        );
        assert_eq!(
            edges_spelled(&pool, "CORROBORATED").await,
            0,
            "{spelling}: no CORROBORATED edge"
        );
    }

    tools::workflow_ingest::ingest_workflow(
        server,
        &viewer,
        IngestWorkflowParams {
            extraction: workflow("p4-wf-control", "corroborates"),
            tenancy: None,
            embed: Some(false),
            force_new: None,
        },
        Some(&auth),
    )
    .await
    .expect("CONTROL: the same workflow with corroborates ingests");
    assert_eq!(workflows_named(&pool, "p4-wf-control").await, 1, "CONTROL");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_workflow_relationship_of_corroborated_is_refused(pool: PgPool) {
    let server = server(&pool).await;
    assert_ingest_workflow_refuses_corroborated(&pool, &server).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_workflow_relationship_of_corroborated_is_refused_on_the_app_role(pool: PgPool) {
    let server = app_role_server(&pool).await;
    assert_ingest_workflow_refuses_corroborated(&pool, &server).await;
}

// ── Relations the registry enforces between other types than claim -> claim ──

/// Every one but `CORROBORATED`, which has its own refusal above.
const CLAIM_ENDS_REFUSED: [&str; 6] = [
    "used",
    "based_on",
    "tests_hypothesis",
    "associated_with",
    "OPERATED_BY",
    "MANUFACTURED_BY",
];

/// The refusal is the caller's payload error naming the entry and the types
/// the relation joins.
fn assert_wrong_typed_refused(err: &McpError, name: &str, what: &str) {
    assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{what}: {err:?}");
    assert!(
        err.message
            .contains(&format!("relationships[0].relationship {name:?}: "))
            && err.message.contains("of type"),
        "{what}: the refusal names the entry and the types: {err:?}"
    );
}

async fn assert_no_wrong_typed_document(pool: &PgPool, tag: &str, name: &str, what: &str) {
    assert_eq!(
        papers_with_doi(pool, &doi(tag)).await,
        0,
        "{what}: no papers row"
    );
    assert_eq!(
        claims_tagged(pool, &format!("k12a ingest {tag}")).await,
        0,
        "{what}: no claim"
    );
    assert_eq!(edges_spelled(pool, name).await, 0, "{what}: no {name} edge");
}

/// Every document entry (the two detached handlers with `wait: false`, inline
/// and file path, the core and the spine) refuses an extraction naming one of
/// these relations before any write. CONTROL: `generated`, typed but
/// report-only, ingests through the core.
async fn assert_every_document_entry_refuses_wrong_typed(pool: &PgPool, server: &EpiGraphMcpFull) {
    let pool = pool.clone();
    let viewer = fixture::public_viewer(&pool).await;

    for (i, name) in CLAIM_ENDS_REFUSED.iter().enumerate() {
        let tag = format!("rel-inline-{i}");
        let err = ingest_document_inline(
            server,
            &viewer,
            IngestDocumentInlineParams {
                extraction: document(&tag, name),
                wait: Some(false),
                visibility: Some("public".to_string()),
                group_id: None,
                workflow_id: None,
                refuse_other_scope_copy: None,
            },
            None,
        )
        .await
        .expect_err("refused by the handler, not queued");
        assert_wrong_typed_refused(&err, name, "inline");
        assert_no_wrong_typed_document(&pool, &tag, name, "inline").await;

        let tag = format!("rel-file-{i}");
        let file = CwdFixture::write(&document(&tag, name));
        let err = ingest_document(server, &viewer, file.params(), None)
            .await
            .expect_err("refused by the file-path handler, not queued");
        assert_wrong_typed_refused(&err, name, "file path");
        assert_no_wrong_typed_document(&pool, &tag, name, "file path").await;

        let tag = format!("rel-core-{i}");
        let err = do_ingest_document(
            server,
            &viewer,
            &document(&tag, name),
            None,
            epigraph_core::VisibilityChoice::Public,
        )
        .await
        .expect_err("the core refuses it");
        assert_wrong_typed_refused(&err, name, "core");
        assert_no_wrong_typed_document(&pool, &tag, name, "core").await;

        let tag = format!("rel-spine-{i}");
        let err = do_ingest_document_spine(
            server,
            &viewer,
            &document(&tag, name),
            None,
            epigraph_core::VisibilityChoice::Public,
        )
        .await
        .expect_err("the spine refuses it");
        assert_wrong_typed_refused(&err, name, "spine");
        assert_no_wrong_typed_document(&pool, &tag, name, "spine").await;
    }

    do_ingest_document(
        server,
        &viewer,
        &document("rel-core-control", "generated"),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("CONTROL: the same document with a report-only relation ingests");
    assert!(
        edges_spelled(&pool, "generated").await >= 1,
        "CONTROL: the relationship edge was written"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_document_entry_refuses_a_relation_of_other_types(pool: PgPool) {
    let server = server(&pool).await;
    assert_every_document_entry_refuses_wrong_typed(&pool, &server).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_document_entry_refuses_a_relation_of_other_types_on_the_app_role(pool: PgPool) {
    let server = app_role_server(&pool).await;
    assert_every_document_entry_refuses_wrong_typed(&pool, &server).await;
}

/// MCP `ingest_workflow` refuses an extraction naming one of these relations
/// before its stamped transaction.
async fn assert_ingest_workflow_refuses_wrong_typed(pool: &PgPool, server: &EpiGraphMcpFull) {
    let pool = pool.clone();
    let (h, _) = fixture::seed_human_operator(&pool, "rel-wf").await;
    let auth = token(h);
    let viewer = tools::viewer::request_viewer(server, Some(&auth))
        .await
        .expect("HTTP viewer");

    for (i, name) in CLAIM_ENDS_REFUSED.iter().enumerate() {
        let canonical = format!("rel-wf-{i}");
        let err = tools::workflow_ingest::ingest_workflow(
            server,
            &viewer,
            IngestWorkflowParams {
                extraction: workflow(&canonical, name),
                tenancy: None,
                embed: Some(false),
                force_new: None,
            },
            Some(&auth),
        )
        .await
        .expect_err("a relation of other types is refused");
        assert_wrong_typed_refused(&err, name, name);
        assert_eq!(
            workflows_named(&pool, &canonical).await,
            0,
            "{name}: no row"
        );
        assert_eq!(edges_spelled(&pool, name).await, 0, "{name}: no such edge");
    }

    tools::workflow_ingest::ingest_workflow(
        server,
        &viewer,
        IngestWorkflowParams {
            extraction: workflow("rel-wf-control", "generated"),
            tenancy: None,
            embed: Some(false),
            force_new: None,
        },
        Some(&auth),
    )
    .await
    .expect("CONTROL: the same workflow with a report-only relation ingests");
    assert_eq!(workflows_named(&pool, "rel-wf-control").await, 1, "CONTROL");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_workflow_relation_of_other_types_is_refused(pool: PgPool) {
    let server = server(&pool).await;
    assert_ingest_workflow_refuses_wrong_typed(&pool, &server).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_workflow_relation_of_other_types_is_refused_on_the_app_role(pool: PgPool) {
    let server = app_role_server(&pool).await;
    assert_ingest_workflow_refuses_wrong_typed(&pool, &server).await;
}
