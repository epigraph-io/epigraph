//! The document walk runs on the service crate alone (backlog 15f37caf): a
//! host that is a [`Ctx`] and nothing else ingests a document through
//! `epigraph_service::ingest`, with no MCP server object anywhere.
//!
//! Before the move the walk was `epigraph_mcp::tools::ingestion`'s and took an
//! `EpiGraphMcpFull`, so a front end that was not the MCP server (the ingest
//! CLI) had to build one to ingest. This file does not compile against that
//! layout; against this one it writes a private ingest's paper and claims in
//! the ingesting agent's personal group.

use std::sync::Arc;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::VisibilityChoice;
use epigraph_crypto::AgentSigner;
use epigraph_db::visibility::Viewer;
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_service::claims::EmbeddingSource;
use epigraph_service::ingest::{do_ingest_document, IngestHost};
use epigraph_service::{Ctx, ServiceError, ServiceHost};
use sqlx::PgPool;
use uuid::Uuid;

/// The smallest ingest host: a [`Ctx`], embeddings off.
#[derive(Clone)]
struct Host {
    ctx: Ctx,
}

impl ServiceHost for Host {
    type Error = ServiceError;
    fn ctx(&self) -> &Ctx {
        &self.ctx
    }
    fn service_error(e: ServiceError) -> ServiceError {
        e
    }
}

impl EmbeddingSource for Host {
    async fn generate_embedding(&self, _text: &str) -> Result<Vec<f32>, String> {
        Err("embeddings are off in this host".to_string())
    }
}

impl IngestHost for Host {
    fn embeddings_disabled(&self) -> bool {
        true
    }
    async fn embed_and_store(&self, _claim_id: Uuid, _text: &str) -> bool {
        false
    }
}

/// A connection URL for the per-test database `pool` is on (the
/// `DATABASE_URL` the harness was given, with its database swapped).
async fn database_url_for(pool: &PgPool) -> String {
    let db: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .expect("current_database()");
    let base = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let (authority, query) = match base.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (base.as_str(), None),
    };
    let prefix = authority
        .trim_end_matches('/')
        .rsplit_once('/')
        .expect("DATABASE_URL carries a database path")
        .0;
    match query {
        Some(q) => format!("{prefix}/{db}?{q}"),
        None => format!("{prefix}/{db}"),
    }
}

/// An agent with its personal group (the `did_key` production derives) and a
/// live `admin` membership in it.
async fn seed_author(pool: &PgPool) -> (Uuid, Uuid) {
    let agent = Uuid::new_v4();
    let pk: Vec<u8> = agent.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(agent)
        .bind(&pk)
        .execute(pool)
        .await
        .expect("seed agent");
    let group: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'did:epigraph:personal:' || $2::text, ''::bytea, 'personal', $2) \
         RETURNING id",
    )
    .bind(format!("ingest-walk-without-mcp:{agent}"))
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed group");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed membership");
    (agent, group)
}

/// An HTTP caller token naming `agent`.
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

fn extraction(doi: &str) -> DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {"title": "Service Walk", "doi": doi, "source_type": "Paper", "authors": []},
        "thesis": "Service walk thesis",
        "thesis_derivation": "TopDown",
        "sections": [{"title": "S", "paragraphs": [{
            "text": "Service walk paragraph",
            "atoms": ["Service walk atom"],
            "generality": [3], "confidence": 0.8
        }]}],
        "relationships": []
    }))
    .expect("extraction")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_ctx_host_ingests_a_private_document_with_no_mcp_server(pool: PgPool) {
    let (author, group) = seed_author(&pool).await;
    let scoped = epigraph_db::ScopedPool::connect(
        &database_url_for(&pool).await,
        epigraph_db::SessionGucMode::Session,
    )
    .await
    .expect("ScopedPool::connect");
    let signer = Arc::new(AgentSigner::from_bytes(&[0x15u8; 32]).expect("signer"));
    let host = Host {
        ctx: Ctx::new(pool.clone(), signer, None).with_scoped_pool(scoped),
    };
    let viewer = Viewer::resolve(&pool, author).await.expect("viewer");
    let token = caller_token(author);
    let doi = "10.9999/service-walk-private";

    let out = do_ingest_document(
        &host,
        &viewer,
        &extraction(doi),
        Some(&token),
        VisibilityChoice::Private,
    )
    .await
    .unwrap_or_else(|e| panic!("the service ingest failed: {e}"));

    assert!(out.claims_ingested > 0, "the walk wrote claims: {out:?}");
    assert_eq!(out.claims_embedding_queued, 0, "embeddings are off");
    let paper: Uuid = out.paper_id.parse().expect("paper id");
    let row: (String, Option<Uuid>) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM papers WHERE id = $1")
            .bind(paper)
            .fetch_one(&pool)
            .await
            .expect("papers row");
    assert_eq!(
        row,
        ("group".to_string(), Some(group)),
        "a private ingest's paper is the author's personal group's"
    );
    let (asserted, foreign): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE c.owner_group_id IS DISTINCT FROM $2) \
           FROM claims c \
           JOIN edges e ON e.target_id = c.id AND e.relationship = 'asserts' \
          WHERE e.source_id = $1",
    )
    .bind(paper)
    .bind(group)
    .fetch_one(&pool)
    .await
    .expect("asserted claims");
    assert!(asserted > 0, "the paper asserts the claims the walk wrote");
    assert_eq!(foreign, 0, "every claim the paper asserts is the group's");
}
