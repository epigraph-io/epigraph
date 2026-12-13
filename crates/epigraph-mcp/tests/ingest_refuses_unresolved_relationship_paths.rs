//! Backlog cb063a98: an extraction relationship whose `source_path` or
//! `target_path` names no node of the extraction (a section index past the
//! last section, an atom index past the paragraph's last atom) refuses the
//! whole ingest with INVALID_PARAMS naming every such path, before anything
//! is written. Both plan builders skip such a relationship, so without the
//! refusal the edge was dropped and the response said nothing about it.
//!
//! Covered entry points: the document core (`do_ingest_document`, which the
//! `wait: true` handlers and the CLI run), the detached inline handler (which
//! must refuse before it answers `queued`), the spine core, and MCP
//! `ingest_workflow`. The HTTP workflow ingest is pinned in
//! `epigraph-api/tests/workflow_ingest_refuses_unresolved_paths_http.rs`.
//!
//! Every test has a CONTROL with resolvable paths that lands, so the refusal
//! is the path and nothing else.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::build_scoped_test_server;
use epigraph_auth::{AuthContext, ClientType};
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_ingest::workflow::WorkflowExtraction;
use epigraph_mcp::errors::McpError;
use epigraph_mcp::tools;
use epigraph_mcp::tools::ingestion::{
    do_ingest_document, do_ingest_document_spine, ingest_document_inline,
};
use epigraph_mcp::types::{IngestDocumentInlineParams, IngestWorkflowParams};
use epigraph_mcp::EpiGraphMcpFull;
use rmcp::model::ErrorCode;
use sqlx::PgPool;
use uuid::Uuid;

async fn server(pool: &PgPool) -> EpiGraphMcpFull {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(pool).await;
    build_scoped_test_server(pool.clone(), fixture::scoped_pool(pool).await)
}

fn doi(tag: &str) -> String {
    format!("10.9999/cb063a98-{tag}")
}

/// A one-section, one-paragraph, two-atom document carrying `relationships`.
fn document(tag: &str, relationships: serde_json::Value) -> DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {
            "title": format!("cb063a98 {tag}"),
            "doi": doi(tag),
            "source_type": "Paper",
            "authors": [{"name": "Alice Author", "affiliations": [], "roles": ["author"]}]
        },
        "thesis": format!("cb063a98 {tag}: the thesis."),
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": format!("cb063a98 {tag} section"),
            "paragraphs": [{
                "text": format!("cb063a98 {tag}: the paragraph."),
                "atoms": [
                    format!("cb063a98 {tag}: the first atom."),
                    format!("cb063a98 {tag}: the second atom.")
                ],
                "generality": [1, 1],
                "confidence": 0.9
            }]
        }],
        "relationships": relationships
    }))
    .expect("fixture parses")
}

/// One good relationship, then a section index past the last section (slash
/// form) and an atom index past the paragraph's last atom (bracket form).
fn bad_relationships() -> serde_json::Value {
    serde_json::json!([
        {
            "source_path": "sections/0/paragraphs/0/atoms/0",
            "target_path": "sections/0/paragraphs/0/atoms/1",
            "relationship": "supports"
        },
        {
            "source_path": "sections/12",
            "target_path": "sections/0",
            "relationship": "elaborates"
        },
        {
            "source_path": "sections[0].paragraphs[0].atoms[0]",
            "target_path": "sections[0].paragraphs[0].atoms[6]",
            "relationship": "supports"
        }
    ])
}

fn good_relationships() -> serde_json::Value {
    serde_json::json!([{
        "source_path": "sections/0/paragraphs/0/atoms/0",
        "target_path": "sections/0/paragraphs/0/atoms/1",
        "relationship": "supports"
    }])
}

/// The refusal is the caller's payload error naming each bad entry, side and
/// path as the caller wrote it, and not the good one.
fn assert_refused(err: &McpError, what: &str) {
    assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{what}: {err:?}");
    let m = &err.message;
    assert!(
        m.contains("relationships[1].source_path") && m.contains("\"sections/12\""),
        "{what}: names the bad section path: {m}"
    );
    assert!(
        m.contains("relationships[2].target_path")
            && m.contains("\"sections[0].paragraphs[0].atoms[6]\""),
        "{what}: names the bad atom path: {m}"
    );
    assert!(
        !m.contains("relationships[0]") && !m.contains("relationships[1].target_path"),
        "{what}: a resolvable path is not named: {m}"
    );
}

async fn count(pool: &PgPool, sql: &str, bind: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(bind)
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn assert_document_wrote_nothing(pool: &PgPool, tag: &str, what: &str) {
    assert_eq!(
        count(
            pool,
            "SELECT count(*) FROM papers WHERE doi = $1",
            &doi(tag)
        )
        .await,
        0,
        "{what}: no papers row"
    );
    assert_eq!(
        count(
            pool,
            "SELECT count(*) FROM claims WHERE content LIKE $1",
            &format!("cb063a98 {tag}%")
        )
        .await,
        0,
        "{what}: no claim"
    );
}

/// The document core, which `wait: true` and the CLI run, refuses on its own.
#[sqlx::test(migrations = "../../migrations")]
async fn the_document_core_refuses_unresolved_relationship_paths(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;

    let err = do_ingest_document(
        &server,
        &viewer,
        &document("core", bad_relationships()),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect_err("unresolved relationship paths are refused");
    assert_refused(&err, "core");
    assert_document_wrote_nothing(&pool, "core", "core").await;

    let ok = do_ingest_document(
        &server,
        &viewer,
        &document("core-control", good_relationships()),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("CONTROL: resolvable paths ingest");
    let ok = common::first_text(&ok);
    assert_eq!(ok["claims_ingested"], 5, "CONTROL: {ok}");
}

/// The detached inline handler must refuse before it answers `queued`: a
/// refusal inside the detached walk would reach only the server log.
#[sqlx::test(migrations = "../../migrations")]
async fn a_detached_inline_ingest_refuses_unresolved_paths_before_queueing(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;

    let err = ingest_document_inline(
        &server,
        &viewer,
        IngestDocumentInlineParams {
            extraction: document("inline", bad_relationships()),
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
    assert_refused(&err, "inline");
    assert!(
        server
            .background_tasks()
            .wait_idle(std::time::Duration::from_secs(60))
            .await,
        "no detached walk may be left running"
    );
    assert_document_wrote_nothing(&pool, "inline", "inline").await;
}

/// The spine writes no atoms, and a spine payload usually carries none, so
/// an atom path there is not an error. A bad section path still is.
#[sqlx::test(migrations = "../../migrations")]
async fn the_spine_refuses_a_bad_section_path_and_ignores_atom_paths(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;

    let err = do_ingest_document_spine(
        &server,
        &viewer,
        &document("spine", bad_relationships()),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect_err("a bad section path is refused on the spine");
    assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{err:?}");
    assert!(
        err.message.contains("relationships[1].source_path")
            && err.message.contains("\"sections/12\"")
            && !err.message.contains("atoms[6]"),
        "the spine names the section path only: {}",
        err.message
    );
    assert_document_wrote_nothing(&pool, "spine", "spine").await;

    // CONTROL: a spine payload with empty atoms whose relationship names an
    // atom path ingests (the spine never writes atom edges).
    let mut spine_only = document(
        "spine-control",
        serde_json::json!([{
            "source_path": "sections/0/paragraphs/0/atoms/0",
            "target_path": "sections/0/paragraphs/0/atoms/1",
            "relationship": "supports"
        }]),
    );
    spine_only.sections[0].paragraphs[0].atoms.clear();
    spine_only.sections[0].paragraphs[0].generality.clear();
    do_ingest_document_spine(
        &server,
        &viewer,
        &spine_only,
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("CONTROL: a spine with atom-path relationships and no atoms ingests");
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

/// A one-phase, two-step workflow whose one relationship runs from
/// `source` to the first step.
fn workflow(canonical: &str, source: &str) -> WorkflowExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {
            "canonical_name": canonical,
            "goal": format!("cb063a98 workflow {canonical}: the goal"),
            "generation": 0,
            "authors": []
        },
        "thesis": format!("cb063a98 workflow {canonical}: the thesis"),
        "thesis_derivation": "TopDown",
        "phases": [{
            "title": "Body",
            "summary": format!("cb063a98 workflow {canonical}: the phase"),
            "steps": [{
                "compound": format!("cb063a98 workflow {canonical}: the first step"),
                "rationale": "because",
                "operations": [],
                "generality": [1],
                "confidence": 0.7
            }, {
                "compound": format!("cb063a98 workflow {canonical}: the second step"),
                "rationale": "because",
                "operations": [],
                "generality": [1],
                "confidence": 0.7
            }]
        }],
        "relationships": [{
            "source_path": source,
            "target_path": "phases/0/steps/0",
            "relationship": "supports"
        }]
    }))
    .expect("workflow fixture parses")
}

/// MCP `ingest_workflow` refuses before its transaction: no workflows row.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_workflow_with_an_unresolved_path_is_refused(pool: PgPool) {
    let server = server(&pool).await;
    let (h, _) = fixture::seed_human_operator(&pool, "cb063a98-wf").await;
    let auth = token(h);
    let viewer = tools::viewer::request_viewer(&server, Some(&auth))
        .await
        .expect("HTTP viewer");

    let err = tools::workflow_ingest::ingest_workflow(
        &server,
        &viewer,
        IngestWorkflowParams {
            extraction: workflow("cb063a98-wf-bad", "phases/0/steps/5"),
            tenancy: None,
            embed: Some(false),
            force_new: None,
        },
        Some(&auth),
    )
    .await
    .expect_err("an unresolved workflow path is refused");
    assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{err:?}");
    assert!(
        err.message.contains("relationships[0].source_path")
            && err.message.contains("\"phases/0/steps/5\""),
        "names the bad path: {}",
        err.message
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM workflows WHERE canonical_name = $1",
            "cb063a98-wf-bad"
        )
        .await,
        0,
        "no workflows row"
    );

    tools::workflow_ingest::ingest_workflow(
        &server,
        &viewer,
        IngestWorkflowParams {
            extraction: workflow("cb063a98-wf-control", "phases/0/steps/1"),
            tenancy: None,
            embed: Some(false),
            force_new: None,
        },
        Some(&auth),
    )
    .await
    .expect("CONTROL: a resolvable workflow path ingests");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM workflows WHERE canonical_name = $1",
            "cb063a98-wf-control"
        )
        .await,
        1,
        "CONTROL: the workflows row"
    );
}
