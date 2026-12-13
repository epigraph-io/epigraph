//! An ingest into a new scope beside a readable row of the same document
//! (backlog 1b1e16a5), on the APPLICATION ROLE.
//!
//! Since migration 246 a `papers` row carries the tenancy of the ingest that
//! wrote it, so a private ingest of a document the caller can already read
//! publicly creates a SECOND row. Before this fix the ingest answered nothing
//! about the first, and `query_paper` showed one row only, so the caller
//! could not tell that its claims and the public ones sit on different rows.
//!
//! * The ingest answers `other_scope_copies` (`paper_id`, `visibility`) and a
//!   warning; a re-ingest into its own existing row still warns.
//! * `query_paper` lists every row the caller reads, each with its scope,
//!   and the listed row's `paper_id` and `visibility`.
//! * A row the caller cannot read is never reported, and no answer names an
//!   owning group.
//! * The opt-in `refuse_other_scope_copy` refuses, writing nothing, an ingest
//!   that would CREATE its scope's row beside one, on the in-request, the
//!   queued and the spine paths; it never refuses a re-ingest into the
//!   scope's existing row.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::VisibilityChoice;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use epigraph_mcp::types::{
    IngestDocumentInlineParams, IngestDocumentSpineParams, QueryPaperParams,
};
use rmcp::model::{CallToolResult, ContentBlock};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(pool).await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x47; 32]).expect("signer");
    let embedder = epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None)
        .with_scoped_pool(scoped.clone())
        .with_generator(std::sync::Arc::new(|_text: &str| Ok(vec![0.01_f32; 1536])));
    EpiGraphMcpFull::new(plain, signer, embedder, /* read_only */ false).with_scoped_pool(scoped)
}

/// An HTTP caller token naming `agent`, as `oauth/token.rs` mints one.
fn caller_token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Agent,
        scopes: vec!["claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

fn extraction(doi: &str, title: &str) -> DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {"title": title, "doi": doi, "source_type": "Paper", "authors": []},
        "thesis": format!("Copy scope thesis {title}"),
        "thesis_derivation": "TopDown",
        "sections": [{"title": "S", "paragraphs": [{
            "text": format!("Copy scope paragraph {title}"),
            "atoms": [format!("Copy scope atom {title}")],
            "generality": [3], "confidence": 0.8
        }]}],
        "relationships": []
    }))
    .expect("extraction")
}

fn json_of(result: &CallToolResult) -> serde_json::Value {
    match result.content.first().expect("content") {
        ContentBlock::Text(t) => serde_json::from_str(&t.text).expect("json"),
        other => panic!("expected text, got {other:?}"),
    }
}

/// No answer may name an owning group (the copy's id and scope only).
fn assert_no_group_id(body: &serde_json::Value) {
    let text = body.to_string();
    assert!(
        !text.contains("owner_group_id") && !text.contains("group_id"),
        "an answer must not name a copy's owning group: {body}"
    );
}

async fn queried(server: &EpiGraphMcpFull, viewer: &Viewer, doi: &str) -> serde_json::Value {
    json_of(
        &tools::paper_queries::query_paper(
            server,
            viewer,
            QueryPaperParams {
                doi: doi.to_string(),
                limit: None,
                offset: None,
                ingested_by: None,
            },
        )
        .await
        .map_err(|e| e.message.to_string())
        .expect("query_paper"),
    )
}

/// `ingest_document_inline` as `agent`, with its own token and viewer.
#[allow(clippy::too_many_arguments)]
async fn inline_as(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    doi: &str,
    title: &str,
    visibility: &str,
    wait: bool,
    strict: bool,
) -> Result<serde_json::Value, String> {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    tools::ingestion::ingest_document_inline(
        server,
        &viewer,
        IngestDocumentInlineParams {
            extraction: extraction(doi, title),
            wait: Some(wait),
            visibility: Some(visibility.to_string()),
            group_id: None,
            workflow_id: None,
            refuse_other_scope_copy: Some(strict),
        },
        Some(&caller_token(agent)),
    )
    .await
    .map(|r| json_of(&r))
    .map_err(|e| e.message.to_string())
}

/// A public ingest of `doi` by `agent` (the readable copy the others meet).
async fn public_copy(pool: &PgPool, server: &EpiGraphMcpFull, agent: Uuid, doi: &str) -> Uuid {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    do_ingest_document(
        server,
        &viewer,
        &extraction(doi, "Public Copy"),
        Some(&caller_token(agent)),
        VisibilityChoice::Public,
    )
    .await
    .map_err(|e| e.message.to_string())
    .expect("public ingest");
    epigraph_db::repos::paper::public_paper_id(doi)
}

async fn rows_of(pool: &PgPool, doi: &str) -> Vec<(Uuid, String)> {
    sqlx::query_as("SELECT id, visibility::text FROM papers WHERE doi = $1 ORDER BY visibility")
        .bind(doi)
        .fetch_all(pool)
        .await
        .expect("paper rows")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_ingest_beside_a_public_row_is_warned_and_query_paper_lists_both(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (member, _) = fixture::seed_agent_with_group(&pool, "copy-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "copy-stranger").await;
    let doi = "10.9999/other-scope-copy";
    let public = public_copy(&pool, &server, member, doi).await;

    // The control: a public re-ingest converges on the one public row and
    // has no other copy to report.
    let again = inline_as(
        &pool,
        &server,
        member,
        doi,
        "Public Copy",
        "public",
        true,
        false,
    )
    .await
    .expect("public re-ingest");
    assert!(
        again.get("other_scope_copies").is_none() && again.get("other_scope_warning").is_none(),
        "control: an ingest into the only row has nothing to warn about: {again}"
    );

    // The defect: a private ingest of the same document creates a second row.
    let private = inline_as(
        &pool,
        &server,
        member,
        doi,
        "Private Copy",
        "private",
        true,
        false,
    )
    .await
    .expect("private ingest");
    let private_id: Uuid = private["paper_id"].as_str().unwrap().parse().unwrap();
    assert_ne!(private_id, public, "the private ingest wrote its own row");
    assert_eq!(
        private["other_scope_copies"],
        serde_json::json!([{"paper_id": public.to_string(), "visibility": "public"}]),
        "the ingest must name the readable public row it did not write to: {private}"
    );
    let warning = private["other_scope_warning"].as_str().expect("warning");
    assert!(
        warning.contains(&public.to_string()) && warning.contains("public"),
        "the warning names the other copy and its scope: {warning}"
    );
    assert_no_group_id(&private);

    // A re-ingest into the private row it now has still warns, and the
    // strict flag does not refuse it (the row exists; nothing new is made).
    let reingest = inline_as(
        &pool,
        &server,
        member,
        doi,
        "Private Copy",
        "private",
        true,
        true,
    )
    .await
    .expect("a re-ingest into the scope's own row is never refused");
    assert_eq!(reingest["paper_id"], private["paper_id"]);
    assert_eq!(
        reingest["other_scope_copies"],
        serde_json::json!([{"paper_id": public.to_string(), "visibility": "public"}]),
        "the scope's own row is never reported as another copy: {reingest}"
    );

    // query_paper lists both rows the member reads, its group's first.
    let mv = Viewer::resolve(&pool, member).await.expect("viewer");
    let q = queried(&server, &mv, doi).await;
    assert_eq!(q["paper_id"], private_id.to_string(), "{q}");
    assert_eq!(q["visibility"], "group", "{q}");
    assert_eq!(
        q["copies"],
        serde_json::json!([
            {"paper_id": private_id.to_string(), "visibility": "group"},
            {"paper_id": public.to_string(), "visibility": "public"},
        ]),
        "query_paper must list every readable row with its scope: {q}"
    );
    assert_no_group_id(&q);

    // A stranger reads the public row only: the group's copy stays hidden.
    let sv = Viewer::resolve(&pool, stranger).await.expect("viewer");
    let q = queried(&server, &sv, doi).await;
    assert_eq!(
        q["copies"],
        serde_json::json!([{"paper_id": public.to_string(), "visibility": "public"}]),
        "a row the caller cannot read is never listed: {q}"
    );
    // Nor is a stranger's own ingest warned about the member's private copy.
    let theirs = inline_as(
        &pool,
        &server,
        stranger,
        doi,
        "Public Copy",
        "public",
        true,
        true,
    )
    .await
    .expect("the stranger's public ingest converges on the public row");
    assert!(
        theirs.get("other_scope_copies").is_none(),
        "an ingest must not report a copy its caller cannot read: {theirs}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn refuse_other_scope_copy_refuses_a_new_copy_and_writes_nothing(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (member, _) = fixture::seed_agent_with_group(&pool, "strict-member").await;
    let doi = "10.9999/other-scope-strict";
    let public = public_copy(&pool, &server, member, doi).await;
    let only_public = vec![(public, "public".to_string())];

    // In the request (the default `wait`).
    let err = inline_as(&pool, &server, member, doi, "Second", "private", true, true)
        .await
        .expect_err("strict must refuse a second copy");
    assert!(
        err.contains("refuse_other_scope_copy") && err.contains(&public.to_string()),
        "the refusal names the flag and the existing copy: {err}"
    );
    assert_eq!(
        rows_of(&pool, doi).await,
        only_public,
        "nothing was written"
    );

    // Queued: refused by the preflight, before anything is detached.
    let err = inline_as(
        &pool, &server, member, doi, "Second", "private", false, true,
    )
    .await
    .expect_err("strict must refuse before queuing");
    assert!(err.contains("refuse_other_scope_copy"), "{err}");
    assert!(
        server
            .background_tasks()
            .wait_idle(std::time::Duration::from_secs(60))
            .await
    );
    assert_eq!(rows_of(&pool, doi).await, only_public, "nothing was queued");

    // The spine, which has no preflight: refused by the walk itself.
    let viewer = Viewer::resolve(&pool, member).await.expect("viewer");
    let err = tools::ingestion::ingest_document_spine(
        &server,
        &viewer,
        IngestDocumentSpineParams {
            extraction: extraction(doi, "Second"),
            visibility: Some("private".to_string()),
            group_id: None,
            workflow_id: None,
            refuse_other_scope_copy: Some(true),
        },
        Some(&caller_token(member)),
    )
    .await
    .expect_err("strict must refuse the spine's second copy");
    assert!(err.message.contains("refuse_other_scope_copy"), "{err:?}");
    assert_eq!(
        rows_of(&pool, doi).await,
        only_public,
        "nothing was written"
    );

    // The queued answer of a non-strict private ingest carries the warning.
    let queued = inline_as(
        &pool, &server, member, doi, "Second", "private", false, false,
    )
    .await
    .expect("queued private ingest");
    assert_eq!(queued["status"], "queued");
    assert_eq!(
        queued["other_scope_copies"],
        serde_json::json!([{"paper_id": public.to_string(), "visibility": "public"}]),
        "the queued answer warns too: {queued}"
    );
    assert!(queued["other_scope_warning"].is_string(), "{queued}");
    assert_no_group_id(&queued);
}
