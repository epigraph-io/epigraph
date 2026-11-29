//! Backlog e2c22c7c (ruling R-25), MCP half: a designed database refusal that
//! migration 176 coded arrives with its refusal CODE, not as the generic
//! "internal error; the detail is in the server log".
//!
//! PR #686's fail-closed `internal_error` sends a database message only when it
//! opens with a schema refusal code; these refusals named none, so they were
//! redacted.
//!
//! WHAT CROSSES A TRANSPORT, AND WHAT ONLY PINS THE MAPPER:
//!
//! * AGK01 (55000), migration 148's `agents` guard, through the real
//!   `ingest_document` tool: a document author whose derived key is registered
//!   for a system agent that has rotated off it. Of 176's codes it is the one
//!   a shipped MCP tool answered with the generic internal error before 176
//!   (`propose_admin_act` already relayed AAR01-AAR12's 22023 text).
//! * GRM05 (42501, migration 164's team-roster guard) and PRV01 (42501,
//!   migration 081's sealing guard) are raised for real by the database on an
//!   application-role write and passed to `internal_error` and
//!   `db_caller_error`. These pin the MAPPERS only: no MCP tool writes a team
//!   group's roster or a `claim_encryption` row, so no tool reaches either arm.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_crypto::AgentSigner;
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::errors::{db_caller_error, internal_error, INTERNAL_ERROR_MESSAGE};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use sqlx::PgPool;
use uuid::Uuid;

const AUTHOR: &str = "Refusal Code Registered Author";

async fn make_server(pool: PgPool) -> EpiGraphMcpFull {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(&pool).await;
    let scoped = fixture::scoped_pool(&pool).await;
    let signer = AgentSigner::generate();
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(pool, signer, embedder, false).with_scoped_pool(scoped)
}

fn extraction() -> DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {
            "title": "Refusal code paper",
            "doi": format!("10.1234/refusal-code-{}", Uuid::new_v4()),
            "source_type": "Paper",
            "authors": [{"name": AUTHOR, "affiliations": [], "roles": ["author"]}]
        },
        "thesis": format!("A registered key is never re-minted {}", Uuid::new_v4()),
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": "Intro",
            "paragraphs": [{
                "text": "Registered keys stay registered after a rotation",
                "atoms": ["Registered keys stay registered after a rotation"],
                "generality": [3],
                "confidence": 0.8
            }]
        }],
        "relationships": []
    }))
    .expect("extraction parses")
}

/// Assert an MCP error carries `code` and `fragment` and is not the redacted
/// reply.
fn assert_coded(e: &rmcp::model::ErrorData, code: &str, fragment: &str, what: &str) {
    assert_ne!(
        e.message, INTERNAL_ERROR_MESSAGE,
        "{what}: a designed refusal reached the caller as the generic internal error"
    );
    assert!(
        e.message.starts_with(&format!("{code}:")) && e.message.contains(fragment),
        "{what}: the caller reads the refusal code and its reason: {}",
        e.message
    );
}

/// TRANSPORT: the real `ingest_document` tool and the real database refusal.
#[sqlx::test(migrations = "../../migrations")]
async fn a_registered_author_key_reaches_ingest_document_as_agk01(pool: PgPool) {
    // The author's derived key K, held by a system agent that was registered
    // under it and then rotated off it: K stays registered.
    let (_did, key) = epigraph_crypto::did_key::did_key_for_author(None, AUTHOR);
    assert!(
        !epigraph_db::is_reserved_author_key(&key),
        "K must not be a legacy constant (that path is refused before any write)"
    );
    let system: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name) VALUES ($1, 'refusal-code system') \
         RETURNING id",
    )
    .bind(key.as_slice())
    .fetch_one(&pool)
    .await
    .expect("seed the system agent");
    assert!(fixture::register_system_agent(&pool, system).await);
    sqlx::query(
        "UPDATE agents SET public_key = decode(md5(random()::text) || md5(random()::text), 'hex') \
          WHERE id = $1",
    )
    .bind(system)
    .execute(&pool)
    .await
    .expect("rotate the system agent off K");

    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(pool.clone()).await;
    let e = do_ingest_document(
        &server,
        &viewer,
        &extraction(),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect_err("an author holding a registered system key is refused");
    assert_coded(
        &e,
        "AGK01",
        "registered for a system agent",
        "ingest_document",
    );
    assert!(
        !e.message.contains("workflow-ingest"),
        "the reply names no system identity: {}",
        e.message
    );
    let holders: i64 = sqlx::query_scalar("SELECT count(*) FROM agents WHERE public_key = $1")
        .bind(key.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(holders, 0, "nothing was written");
}

/// MAPPER pin (no MCP tool reaches GRM05; see the module doc).
#[sqlx::test(migrations = "../../migrations")]
async fn mcp_mappers_pass_grm05_with_its_code(pool: PgPool) {
    let (admin, _) = fixture::seed_agent_with_group(&pool, "refusal-code admin").await;
    let (member, _) = fixture::seed_agent_with_group(&pool, "refusal-code member").await;
    let team = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'refusal-code team', 'did:epigraph:group:' || $1::text, ''::bytea, 'team', $2)",
    )
    .bind(team)
    .bind(admin)
    .execute(&pool)
    .await
    .expect("seed a team group");

    let app_pool = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let write = || {
        epigraph_db::GroupMembershipRepository::add_member(
            &app_pool,
            team,
            member,
            &[],
            0,
            "writer",
        )
    };
    let e = write().await.expect_err("refused");
    assert_coded(
        &internal_error(e),
        "GRM05",
        "team-group verbs",
        "internal_error",
    );
    let e = write().await.expect_err("refused");
    assert_coded(
        &db_caller_error(e),
        "GRM05",
        "team-group verbs",
        "db_caller_error",
    );
}

/// MAPPER pin (no MCP tool reaches PRV01; see the module doc).
#[sqlx::test(migrations = "../../migrations")]
async fn mcp_mappers_pass_prv01_with_its_code(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "refusal-code author").await;
    let claim = fixture::seed_public_claim(&pool, author, "refusal-code public claim").await;

    let app_pool = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let seal = || async {
        let mut conn = app_pool.acquire().await.expect("app conn");
        epigraph_db::ClaimEncryptionRepository::insert_conn(
            &mut conn,
            claim,
            group,
            0,
            "fully_private",
            b"ciphertext",
            None,
        )
        .await
    };
    let e = seal().await.expect_err("refused");
    assert_coded(
        &internal_error(e),
        "PRV01",
        "Restrict first",
        "internal_error",
    );
    let e = seal().await.expect_err("refused");
    assert_coded(
        &db_caller_error(e),
        "PRV01",
        "Restrict first",
        "db_caller_error",
    );
}
