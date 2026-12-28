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

/// A context that only attests (the HTTP API's) never authors as its signer:
/// with no token the write identity and the whole ingest are refused with
/// nothing written, and so is the borrowed-stamp door for an admin token. The
/// same context with the caller's token writes as the caller.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attesting_context_never_authors_as_its_signer(pool: PgPool) {
    let (author, _) = seed_author(&pool).await;
    let (signer_id, _) = seed_author(&pool).await;
    let scoped = epigraph_db::ScopedPool::connect(
        &database_url_for(&pool).await,
        epigraph_db::SessionGucMode::Session,
    )
    .await
    .expect("ScopedPool::connect");
    let signer = Arc::new(AgentSigner::from_bytes(&[0x16u8; 32]).expect("signer"));
    let host = Host {
        ctx: Ctx::for_attesting_signer(pool.clone(), scoped, signer, signer_id),
    };
    let refused = |what: &str, e: ServiceError| match e {
        ServiceError::Denied(m) => assert!(m.contains("authors none"), "{what}: {m}"),
        other => panic!("{what}: expected a denial, got {other:?}"),
    };

    // The signer's own viewer: the one under which a missing token would
    // otherwise be answered with the signer's full write authority.
    let own = Viewer::resolve(&pool, signer_id).await.expect("viewer");
    refused(
        "no token",
        host.ctx
            .write_identity(None, &own)
            .await
            .expect_err("no token: refused"),
    );
    let doi = "10.9999/service-walk-attesting";
    let ingest = extraction(doi);
    refused(
        "an ingest with no token",
        do_ingest_document(&host, &own, &ingest, None, VisibilityChoice::Private)
            .await
            .expect_err("no token: refused"),
    );
    let mut admin = caller_token(author);
    admin.scopes.push("claims:admin".to_string());
    let mut conn = pool.acquire().await.expect("a connection");
    refused(
        "the borrowed stamp",
        host.ctx
            .admin_borrowed_server_identity(&admin, &mut conn)
            .await
            .expect_err("no borrowed stamp: refused"),
    );
    drop(conn);
    let papers = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM papers WHERE doi = $1")
            .bind(doi)
            .fetch_one(&pool)
            .await
            .expect("papers")
    };
    assert_eq!(papers().await, 0, "nothing was written");

    let viewer = Viewer::resolve(&pool, author).await.expect("viewer");
    let token = caller_token(author);
    do_ingest_document(
        &host,
        &viewer,
        &ingest,
        Some(&token),
        VisibilityChoice::Private,
    )
    .await
    .unwrap_or_else(|e| panic!("the caller's own ingest failed: {e}"));
    assert_eq!(papers().await, 1);
    let rows: (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE agent_id = $2 AND signer_id = $3) \
           FROM claims WHERE $1 = ANY(labels)",
    )
    .bind(format!("doi:{doi}"))
    .bind(author)
    .bind(signer_id)
    .fetch_one(&pool)
    .await
    .expect("claims");
    assert!(rows.0 > 0, "claims were written");
    assert_eq!(
        rows.0, rows.1,
        "authored by the caller, signed by the signer"
    );
}

/// An ingest that meets its own waiting atom or link leaves it waiting, gives
/// it no belief and reports it; a rejected atom is written afresh beside the
/// rejected row (migration 417).
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_reports_what_is_waiting_and_writes_over_what_was_rejected(pool: PgPool) {
    // Migration 365: a public ingest needs a licence that permits retention.
    sqlx::query("ALTER TABLE public.papers ALTER COLUMN licence SET DEFAULT 'CC-BY-4.0'")
        .execute(&pool)
        .await
        .expect("an open default licence");
    let (author, group) = seed_author(&pool).await;
    let scoped = epigraph_db::ScopedPool::connect(
        &database_url_for(&pool).await,
        epigraph_db::SessionGucMode::Session,
    )
    .await
    .expect("ScopedPool::connect");
    let signer = Arc::new(AgentSigner::from_bytes(&[0x17u8; 32]).expect("signer"));
    let host = Host {
        ctx: Ctx::new(pool.clone(), signer, None).with_scoped_pool(scoped),
    };
    let viewer = Viewer::resolve(&pool, author).await.expect("viewer");
    let token = caller_token(author);
    let staged = |text: &'static str| {
        let pool = pool.clone();
        async move {
            let hash = epigraph_crypto::ContentHasher::hash(text.as_bytes());
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                                     visibility, owner_group_id, candidate_state) \
                 VALUES ($1, $2, 0.6, $3, true, 'group', $4, 'candidate') RETURNING id",
            )
            .bind(text)
            .bind(&hash[..])
            .bind(author)
            .bind(group)
            .fetch_one(&pool)
            .await
            .expect("stage an atom")
        }
    };
    let waiting = staged("Waiting atom").await;
    let rejected = staged("Rejected atom").await;
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
        .bind(author.to_string())
        .execute(&mut *tx)
        .await
        .expect("principal");
    sqlx::query(
        "UPDATE claims SET candidate_state = 'rejected', candidate_reason = 'no source' \
          WHERE id = $1",
    )
    .bind(rejected)
    .execute(&mut *tx)
    .await
    .expect("reject an atom");
    tx.commit().await.expect("commit");

    let document: DocumentExtraction = serde_json::from_value(serde_json::json!({
        "source": {"title": "Queue Walk", "doi": "10.9999/queue-walk", "source_type": "Paper",
                   "authors": []},
        "thesis": "Queue walk thesis",
        "thesis_derivation": "TopDown",
        "sections": [{"title": "S", "paragraphs": [{
            "text": "Queue walk paragraph",
            "atoms": ["Waiting atom", "Rejected atom"],
            "generality": [3, 3], "confidence": 0.8
        }]}],
        "relationships": [{
            "source_path": "sections/0/paragraphs/0/atoms/0",
            "target_path": "sections/0/paragraphs/0/atoms/1",
            "relationship": "supports", "rationale": "the first is why"
        }]
    }))
    .expect("extraction");
    // The waiting atom is the group's, in private: the private walk converges
    // on it, the public one writes a public copy. The link out of the waiting
    // atom gives no belief, and is not reported as lacking its factor.
    let own = vec![("claim", waiting.to_string())];
    for (visibility, expected) in [
        (VisibilityChoice::Private, own),
        (VisibilityChoice::Public, vec![]),
    ] {
        let out = do_ingest_document(&host, &viewer, &document, Some(&token), visibility)
            .await
            .unwrap_or_else(|e| panic!("the ingest failed: {e}"));
        let reported: Vec<(&str, String)> = out
            .waiting_candidates
            .iter()
            .map(|w| (w.kind, w.id.clone()))
            .collect();
        assert_eq!(reported, expected, "{visibility:?}");
        assert_eq!(out.edges_missing_factor, Some(0), "{visibility:?}");
    }
    let rows: Vec<(Uuid, String, i64)> = sqlx::query_as(
        "SELECT c.id, c.candidate_state::text, \
                (SELECT count(*) FROM mass_functions m WHERE m.claim_id = c.id) \
           FROM claims c WHERE c.content = ANY($1) \
          ORDER BY c.content, c.candidate_state, c.visibility::text",
    )
    .bind(vec!["Rejected atom", "Waiting atom"])
    .fetch_all(&pool)
    .await
    .expect("the atoms");
    // Each scope's walk writes its own copy of the rejected atom. Only the
    // public copy is supported by a live atom, which is its second mass.
    let states: Vec<(&str, i64)> = rows.iter().map(|r| (r.1.as_str(), r.2)).collect();
    let fresh = ("committed", 1);
    let supported = ("committed", 2);
    assert_eq!(
        states,
        [fresh, supported, ("rejected", 0), ("candidate", 0), fresh],
        "{rows:?}"
    );
    assert_eq!((rows[2].0, rows[3].0), (rejected, waiting));
}

/// A document atom that repeats a claim waiting for another group's review is
/// written as the ingest's own, whatever the scope, and the answer does not
/// mention that claim. Committing it afterwards names the live copy.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_does_not_converge_on_another_groups_candidate(pool: PgPool) {
    sqlx::query("ALTER TABLE public.papers ALTER COLUMN licence SET DEFAULT 'CC-BY-4.0'")
        .execute(&pool)
        .await
        .expect("an open default licence");
    let (author, group) = seed_author(&pool).await;
    let (stranger, stranger_group) = seed_author(&pool).await;
    let scoped = epigraph_db::ScopedPool::connect(
        &database_url_for(&pool).await,
        epigraph_db::SessionGucMode::Session,
    )
    .await
    .expect("ScopedPool::connect");
    let signer = Arc::new(AgentSigner::from_bytes(&[0x17u8; 32]).expect("signer"));
    let host = Host {
        ctx: Ctx::new(pool.clone(), signer, None).with_scoped_pool(scoped.clone()),
    };
    let text = "Service walk atom";
    let staged: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, candidate_state) \
         VALUES ($1, $2, 0.6, $3, true, 'public', $4, 'candidate') RETURNING id",
    )
    .bind(text)
    .bind(&epigraph_crypto::ContentHasher::hash(text.as_bytes())[..])
    .bind(author)
    .bind(stranger_group)
    .fetch_one(&pool)
    .await
    .expect("stage an atom");

    let viewer = Viewer::resolve(&pool, author).await.expect("viewer");
    let token = caller_token(author);
    let document = extraction("10.9999/beside-a-candidate");
    // Twice in public: the second converges on the first's committed copy.
    for visibility in [
        VisibilityChoice::Public,
        VisibilityChoice::Public,
        VisibilityChoice::Private,
    ] {
        let out = do_ingest_document(&host, &viewer, &document, Some(&token), visibility)
            .await
            .unwrap_or_else(|e| panic!("the ingest failed: {e}"));
        assert_eq!(out.waiting_candidates, []);
        let said = serde_json::to_string(&out).expect("json");
        assert!(!said.contains(&staged.to_string()), "{said}");
    }
    let live: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT id, owner_group_id, visibility::text FROM claims \
          WHERE content = $1 AND candidate_state = 'committed' ORDER BY visibility::text DESC",
    )
    .bind(text)
    .fetch_all(&pool)
    .await
    .expect("the live atoms");
    let scopes: Vec<_> = live.iter().map(|r| (r.1, r.2.as_str())).collect();
    assert_eq!(scopes, [(group, "public"), (group, "group")]);
    let asserted: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE target_id = $1")
        .bind(staged)
        .fetch_one(&pool)
        .await
        .expect("links to the candidate");
    assert_eq!(asserted, 0, "the document does not point at the candidate");

    let reviewer = Viewer::resolve(&pool, stranger).await.expect("viewer");
    let mut tx = scoped.begin_as(&reviewer).await.expect("begin");
    let report = epigraph_engine::candidate_review::ReviewRequest::new(
        epigraph_db::CandidateKind::Claim,
        "commit",
        &[staged],
        None,
    )
    .expect("a request")
    .apply(&mut tx, &reviewer)
    .await
    .expect("commit the candidate");
    tx.commit().await.expect("commit");
    assert_eq!(report.outcome.decided, [staged]);
    let twins: Vec<_> = report
        .live_twins
        .iter()
        .map(|t| (t.id, t.live_id))
        .collect();
    assert_eq!(twins, [(staged, live[0].0)]);
}
