//! A Tier-1 document ingest records the BLAKE3 of its exact `source_text` on
//! the paper row (migration 377's set-once `papers.source_digest`; backlog
//! 49a93883, split 2/3 of 7c909c49), measured on the APPLICATION ROLE through
//! both document walkers (`do_ingest_document` and
//! `do_ingest_document_spine`).
//!
//! Both server pools are `epigraph_app` (row security and 255/377's column
//! privileges enforced); the harness superuser only seeds agents and reads
//! rows back.
//!
//! * A Tier-1 ingest stores the digest of exactly its text (not of a
//!   one-byte variant of it), on the full walk and on the spine walk.
//! * A Tier-2 ingest (no `source_text`) stores NULL.
//! * A re-ingest of the same document with different text completes, keeps
//!   the first digest and answers `source_digest_mismatch {stored,
//!   computed}`; a re-ingest of the same text answers no mismatch.
//! * A chunked ingest (`source.metadata.chapter_index`) records nothing, so
//!   its later chunks are not reported as a different source.
//!
//! # Verified to fail
//!
//! Measured, each mutation applied alone: without the walk's
//! `record_source_digest` call, the first-digest test and the re-ingest test
//! fail (the digest stays NULL and no mismatch is answered); without the
//! `chapter_index` skip, the chunked test fails (the first chunk's digest is
//! recorded).

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::VisibilityChoice;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::{
    do_ingest_document, do_ingest_document_spine, structure_source_extraction,
};
use epigraph_mcp::types::StructureSourceParams;
use rmcp::model::{CallToolResult, ContentBlock};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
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

/// A Tier-1 extraction of `text`, as `structure_source` answers it, with one
/// canned atom per paragraph (standing in for the atomizer).
fn tier1(doi: &str, text: &str, metadata: serde_json::Value) -> DocumentExtraction {
    let mut extraction = structure_source_extraction(StructureSourceParams {
        text: text.to_string(),
        source: serde_json::from_value(serde_json::json!({
            "title": "Digest Paper", "doi": doi, "source_type": "Paper", "authors": [],
            "metadata": metadata,
        }))
        .expect("source"),
        format: "markdown".to_string(),
        segmentation: None,
    })
    .expect("structure_source");
    for section in &mut extraction.sections {
        for p in &mut section.paragraphs {
            p.atoms = vec![format!("atom of {}", p.text.trim_end_matches('.'))];
            p.generality = vec![3];
        }
    }
    assert_eq!(
        extraction.source_text.as_deref(),
        Some(text),
        "CALIBRATION: a Tier-1 extraction carries its source text verbatim"
    );
    extraction
}

/// A Tier-2 extraction: the same shape with no `source_text`.
fn tier2(doi: &str) -> DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {"title": "Digest Tier Two", "doi": doi, "source_type": "Paper", "authors": []},
        "thesis": "Digest tier two thesis",
        "thesis_derivation": "TopDown",
        "sections": [{"title": "S", "paragraphs": [{
            "text": "Digest tier two paragraph",
            "atoms": ["Digest tier two atom"],
            "generality": [3], "confidence": 0.8
        }]}],
        "relationships": []
    }))
    .expect("extraction")
}

fn digest_of(text: &str) -> String {
    blake3::hash(text.as_bytes()).to_hex().to_string()
}

fn json_of(result: &CallToolResult) -> serde_json::Value {
    match result.content.first().expect("content") {
        ContentBlock::Text(t) => serde_json::from_str(&t.text).expect("json"),
        other => panic!("expected text, got {other:?}"),
    }
}

/// The full walk, in the request, as `agent`.
async fn ingest(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    extraction: &DocumentExtraction,
) -> serde_json::Value {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    json_of(
        &do_ingest_document(
            server,
            &viewer,
            extraction,
            Some(&caller_token(agent)),
            VisibilityChoice::Private,
        )
        .await
        .map_err(|e| e.message.to_string())
        .expect("ingest"),
    )
}

/// The spine walk, as `agent`.
async fn ingest_spine(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    extraction: &DocumentExtraction,
) -> serde_json::Value {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    json_of(
        &do_ingest_document_spine(
            server,
            &viewer,
            extraction,
            Some(&caller_token(agent)),
            VisibilityChoice::Private,
        )
        .await
        .map_err(|e| e.message.to_string())
        .expect("spine ingest"),
    )
}

async fn stored(pool: &PgPool, response: &serde_json::Value) -> Option<String> {
    let id: Uuid = response["paper_id"]
        .as_str()
        .expect("paper_id")
        .parse()
        .expect("uuid");
    sqlx::query_scalar("SELECT source_digest FROM papers WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("the paper row")
}

const TEXT_A: &str = "# Intro\n\nAlpha is a fact.\n\n## Body\n\nBeta follows alpha.";
const TEXT_B: &str = "# Intro\n\nAlpha is a fact.\n\n## Body\n\nGamma follows alpha.";

#[sqlx::test(migrations = "../../migrations")]
async fn a_tier1_ingest_records_the_blake3_of_exactly_its_source_text(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "digest-tier1").await;

    let r = ingest(
        &pool,
        &server,
        agent,
        &tier1("10.9999/digest-full", TEXT_A, serde_json::json!({})),
    )
    .await;
    let digest = stored(&pool, &r).await;
    assert_eq!(digest.as_deref(), Some(digest_of(TEXT_A).as_str()), "{r}");
    assert_ne!(
        digest.as_deref(),
        Some(digest_of(&format!("{TEXT_A}\n")).as_str()),
        "CALIBRATION: one byte more digests differently"
    );
    assert!(
        r.get("source_digest_mismatch").is_none(),
        "a first digest is no mismatch: {r}"
    );

    // The spine walk records it too.
    let r = ingest_spine(
        &pool,
        &server,
        agent,
        &tier1("10.9999/digest-spine", TEXT_B, serde_json::json!({})),
    )
    .await;
    assert_eq!(
        stored(&pool, &r).await.as_deref(),
        Some(digest_of(TEXT_B).as_str()),
        "{r}"
    );
    assert!(r.get("source_digest_mismatch").is_none(), "{r}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_tier2_ingest_records_no_digest(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "digest-tier2").await;
    let r = ingest(&pool, &server, agent, &tier2("10.9999/digest-tier2")).await;
    assert_eq!(stored(&pool, &r).await, None, "{r}");
    assert!(r.get("source_digest_mismatch").is_none(), "{r}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_reingest_of_other_text_keeps_the_first_digest_and_warns(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "digest-reingest").await;
    let doi = "10.9999/digest-reingest";

    let first = ingest(
        &pool,
        &server,
        agent,
        &tier1(doi, TEXT_A, serde_json::json!({})),
    )
    .await;
    let second = ingest(
        &pool,
        &server,
        agent,
        &tier1(doi, TEXT_B, serde_json::json!({})),
    )
    .await;
    assert_eq!(
        first["paper_id"], second["paper_id"],
        "CALIBRATION: both ingests land on one paper"
    );
    assert!(
        second["claims_ingested"].as_u64().unwrap_or(0) > 0,
        "the second ingest completed and wrote its new paragraph: {second}"
    );
    assert_eq!(
        second["source_digest_mismatch"],
        serde_json::json!({"stored": digest_of(TEXT_A), "computed": digest_of(TEXT_B)}),
        "{second}"
    );
    assert_eq!(
        stored(&pool, &second).await.as_deref(),
        Some(digest_of(TEXT_A).as_str()),
        "the first digest is kept"
    );

    // The same text again is no mismatch, on either walk.
    let again = ingest(
        &pool,
        &server,
        agent,
        &tier1(doi, TEXT_A, serde_json::json!({})),
    )
    .await;
    assert!(again.get("source_digest_mismatch").is_none(), "{again}");
    let spine = ingest_spine(
        &pool,
        &server,
        agent,
        &tier1(doi, TEXT_B, serde_json::json!({})),
    )
    .await;
    assert_eq!(
        spine["source_digest_mismatch"]["stored"],
        serde_json::json!(digest_of(TEXT_A)),
        "the spine walk answers the mismatch too: {spine}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_chunked_tier1_ingest_records_no_digest(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "digest-chunked").await;
    let doi = "10.9999/digest-chunked";

    let ch1 = ingest(
        &pool,
        &server,
        agent,
        &tier1(doi, TEXT_A, serde_json::json!({"chapter_index": 1})),
    )
    .await;
    assert_eq!(stored(&pool, &ch1).await, None, "{ch1}");
    let ch2 = ingest(
        &pool,
        &server,
        agent,
        &tier1(doi, TEXT_B, serde_json::json!({"chapter_index": 2})),
    )
    .await;
    assert_eq!(ch1["paper_id"], ch2["paper_id"], "CALIBRATION: one paper");
    assert!(
        ch2.get("source_digest_mismatch").is_none(),
        "a later chunk is not a different source: {ch2}"
    );
    assert_eq!(stored(&pool, &ch2).await, None);
}

async fn queried(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    doi: &str,
) -> serde_json::Value {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    json_of(
        &epigraph_mcp::tools::paper_queries::query_paper(
            server,
            &viewer,
            epigraph_mcp::types::QueryPaperParams {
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

/// `query_paper` serves the recorded digest (backlog b5a1bada, split 3/3 of
/// 7c909c49): the digest and `source_digest_alg: "blake3"` for a Tier-1
/// paper, both `null` (present, not omitted) for a Tier-2 paper and for an
/// unknown document. Fails before b5a1bada: neither field is in the answer.
#[sqlx::test(migrations = "../../migrations")]
async fn query_paper_serves_the_digest_of_a_tier1_paper_and_null_for_a_tier2_one(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "digest-query").await;
    let one = "10.9999/digest-query-tier1";
    let two = "10.9999/digest-query-tier2";
    ingest(
        &pool,
        &server,
        agent,
        &tier1(one, TEXT_A, serde_json::json!({})),
    )
    .await;
    ingest(&pool, &server, agent, &tier2(two)).await;

    let q = queried(&pool, &server, agent, one).await;
    assert_eq!(q["title"], "Digest Paper", "CALIBRATION: the paper is read");
    assert_eq!(
        q["source_digest"],
        serde_json::json!(digest_of(TEXT_A)),
        "{q}"
    );
    assert_eq!(q["source_digest_alg"], "blake3", "{q}");

    for doi in [two, "10.9999/digest-query-unknown"] {
        let q = queried(&pool, &server, agent, doi).await;
        for key in ["source_digest", "source_digest_alg"] {
            assert_eq!(
                q.get(key),
                Some(&serde_json::Value::Null),
                "{doi}: {key} is null, not omitted: {q}"
            );
        }
    }
}

/// The digest is per paper ROW, and a private row is per scope: two agents in
/// separate groups each privately ingest the same DOI with different text.
/// Each lands on its own row with its own digest, the second is answered NO
/// `source_digest_mismatch` (which would hand it the first group's digest),
/// and `query_paper` shows each agent only its own digest and an agent in
/// neither group `null`. Fails before 49a93883 (nothing is recorded, so the
/// second agent's digest is NULL); fails if a change ever shares a paper row
/// across scopes (the second ingest then answers the first group's digest
/// as `stored`).
#[sqlx::test(migrations = "../../migrations")]
async fn a_second_groups_private_ingest_neither_sees_nor_collides_with_the_first_digest(
    pool: PgPool,
) {
    let server = app_role_server(&pool).await;
    let (alice, _) = fixture::seed_agent_with_group(&pool, "digest-scope-a").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "digest-scope-b").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "digest-scope-c").await;
    let doi = "10.9999/digest-two-scopes";

    let a = ingest(
        &pool,
        &server,
        alice,
        &tier1(doi, TEXT_A, serde_json::json!({})),
    )
    .await;
    let b = ingest(
        &pool,
        &server,
        bob,
        &tier1(doi, TEXT_B, serde_json::json!({})),
    )
    .await;
    assert_ne!(
        a["paper_id"], b["paper_id"],
        "CALIBRATION: each group's private ingest has its own paper row"
    );
    assert!(
        b.get("source_digest_mismatch").is_none(),
        "the second group is not answered the first group's digest: {b}"
    );
    assert_eq!(
        stored(&pool, &a).await.as_deref(),
        Some(digest_of(TEXT_A).as_str())
    );
    assert_eq!(
        stored(&pool, &b).await.as_deref(),
        Some(digest_of(TEXT_B).as_str()),
        "the second group's row records its own text: {b}"
    );

    let qa = queried(&pool, &server, alice, doi).await;
    assert_eq!(
        qa["source_digest"],
        serde_json::json!(digest_of(TEXT_A)),
        "{qa}"
    );
    let qb = queried(&pool, &server, bob, doi).await;
    assert_eq!(
        qb["source_digest"],
        serde_json::json!(digest_of(TEXT_B)),
        "{qb}"
    );
    let qc = queried(&pool, &server, carol, doi).await;
    assert_eq!(
        qc.get("source_digest"),
        Some(&serde_json::Value::Null),
        "an agent in neither group sees no digest: {qc}"
    );
}
