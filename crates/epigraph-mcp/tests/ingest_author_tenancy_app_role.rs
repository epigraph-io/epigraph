//! A team or private document ingest's name-derived author nodes carry the
//! ingest's tenancy (migration 405, backlog 34864fb5;
//! docs/tenancy/papers-tenancy-followup.md section 7), measured on the
//! APPLICATION ROLE through the MCP surfaces.
//!
//! Before 405 every author node was a world-readable `agents` row keyed by
//! its name alone, so a private ingest of a document by a new author put that
//! name in front of every caller (`find_agent`, `get_agent`), and every
//! scope's ingest of one name shared one node.
//!
//! Both server pools are `epigraph_app` (row security enforced); the harness
//! superuser only seeds agents and reads rows back for the assertions.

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
use epigraph_mcp::types::{FindAgentParams, GetAgentParams, QueryPaperParams};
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

/// One paragraph with one atom, `atom`, by `authors`.
fn extraction(doi: &str, title: &str, authors: &[&str], atom: &str) -> DocumentExtraction {
    let authors: Vec<serde_json::Value> = authors
        .iter()
        .map(|n| serde_json::json!({"name": n}))
        .collect();
    serde_json::from_value(serde_json::json!({
        "source": {"title": title, "doi": doi, "source_type": "Paper", "authors": authors},
        "thesis": format!("Author tenancy thesis {title}"),
        "thesis_derivation": "TopDown",
        "sections": [{"title": "S", "paragraphs": [{
            "text": format!("Author tenancy paragraph {title}"),
            "atoms": [atom],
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

/// Ingest as `agent` (its own token and viewer), in the request; the author
/// node the walk resolved its first author to.
async fn ingest_as(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    extraction: &DocumentExtraction,
    choice: VisibilityChoice,
) -> Uuid {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    let token = caller_token(agent);
    let out = json_of(
        &do_ingest_document(server, &viewer, extraction, Some(&token), choice)
            .await
            .map_err(|e| e.message.to_string())
            .expect("ingest"),
    );
    out["authors"][0]["agent_id"]
        .as_str()
        .unwrap_or_else(|| panic!("an author node: {out}"))
        .parse()
        .expect("uuid")
}

/// The ids `find_agent(name)` answers `agent` with.
async fn found(pool: &PgPool, server: &EpiGraphMcpFull, agent: Uuid, name: &str) -> Vec<Uuid> {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    let r = json_of(
        &tools::agent_lookup::find_agent(
            server,
            &viewer,
            FindAgentParams {
                name: name.to_string(),
                kind: None,
                role: None,
                limit: Some(25),
            },
        )
        .await
        .map_err(|e| e.message.to_string())
        .expect("find_agent"),
    );
    r["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|c| c["id"].as_str().expect("id").parse().expect("uuid"))
        .collect()
}

/// `get_agent(id)` as `agent`: the card, or the error message.
async fn card(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    id: Uuid,
) -> Result<serde_json::Value, String> {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    tools::agent_lookup::get_agent(
        server,
        &viewer,
        GetAgentParams {
            agent_id: id.to_string(),
        },
    )
    .await
    .map(|r| json_of(&r))
    .map_err(|e| e.message.to_string())
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_ingests_author_is_invisible_to_a_stranger(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (member, _) = fixture::seed_agent_with_group(&pool, "author-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "author-stranger").await;

    // The control: a PUBLIC ingest's author is found by everyone, as before.
    let open_name = "Orlaith Openfield-Author";
    let open = ingest_as(
        &pool,
        &server,
        member,
        &extraction(
            "10.9999/author-tenancy-open",
            "Open Authored Paper",
            &[open_name],
            "Author tenancy open atom",
        ),
        VisibilityChoice::Public,
    )
    .await;
    assert!(
        found(&pool, &server, stranger, open_name)
            .await
            .contains(&open),
        "control: a public ingest's author is found by a stranger; if this fails the \
         fixture is broken"
    );
    assert!(card(&pool, &server, stranger, open).await.is_ok());

    // The defect: a PRIVATE ingest by a new author.
    let name = "Quillon Vantasse-Oberlin";
    let node = ingest_as(
        &pool,
        &server,
        member,
        &extraction(
            "10.9999/author-tenancy-private",
            "Confidential Authored Paper",
            &[name],
            "Author tenancy private atom",
        ),
        VisibilityChoice::Private,
    )
    .await;
    assert!(
        found(&pool, &server, member, name).await.contains(&node),
        "the member finds its own ingest's author"
    );
    let own = card(&pool, &server, member, node)
        .await
        .expect("member's card");
    assert_eq!(
        own["kind"], "ingest_author",
        "the member's card reads the group's node as an ingest author: {own}"
    );

    // The paper's author list, read by the member on its stamped connection,
    // names the group's node: no author reader runs unstamped.
    let viewer = Viewer::resolve(&pool, member).await.expect("viewer");
    let paper = json_of(
        &tools::paper_queries::query_paper(
            &server,
            &viewer,
            QueryPaperParams {
                doi: "10.9999/author-tenancy-private".to_string(),
                limit: None,
                offset: None,
                ingested_by: None,
            },
        )
        .await
        .map_err(|e| e.message.to_string())
        .expect("query_paper"),
    );
    assert!(
        paper["authors"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["agent_id"] == node.to_string())),
        "the member's query_paper lists the group's author node: {paper}"
    );

    let seen = found(&pool, &server, stranger, name).await;
    assert!(
        seen.is_empty(),
        "a stranger must not find a privately ingested author by name: {seen:?}"
    );
    let missing = card(&pool, &server, stranger, node).await;
    let ghost = Uuid::new_v4();
    let unknown = card(&pool, &server, stranger, ghost).await;
    assert!(
        missing.is_err(),
        "a stranger must not read a private author's card: {missing:?}"
    );
    assert_eq!(
        missing.unwrap_err().replace(&node.to_string(), "<id>"),
        unknown.unwrap_err().replace(&ghost.to_string(), "<id>"),
        "a private author answers exactly as an unknown id"
    );
    let announced: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'")
            .bind(name)
            .fetch_one(&pool)
            .await
            .expect("events");
    assert_eq!(
        announced, 0,
        "the event log (listed to every reader) must not carry a private author's name"
    );

    // The ingest report's same-name `candidates` (a read keyed by the name):
    // the stranger's own ingest naming the author must not list the member's
    // node there either.
    let viewer = Viewer::resolve(&pool, stranger).await.expect("viewer");
    let token = caller_token(stranger);
    let report = json_of(
        &do_ingest_document(
            &server,
            &viewer,
            &extraction(
                "10.9999/author-tenancy-stranger",
                "Stranger Authored Paper",
                &[name],
                "Author tenancy stranger atom",
            ),
            Some(&token),
            VisibilityChoice::Public,
        )
        .await
        .map_err(|e| e.message.to_string())
        .expect("the stranger's ingest"),
    );
    let author = &report["authors"][0];
    assert_ne!(author["agent_id"], node.to_string(), "{author}");
    assert!(
        !author.to_string().contains(&node.to_string()),
        "the stranger's ingest report must not name the member's private node: {author}"
    );
}

/// One name, four scopes: each group's private ingests share the group's own
/// node, neither group's node is the other's or the public one, and public
/// ingests share the one public node exactly as before.
#[sqlx::test(migrations = "../../migrations")]
async fn author_nodes_are_one_per_scope(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "author-scope-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "author-scope-b").await;
    let name = "Ysolde Marchbank-Tenaway";
    let doc = |n: u32| {
        extraction(
            &format!("10.9999/author-tenancy-scope-{n}"),
            &format!("Scoped Authored Paper {n}"),
            &[name],
            &format!("Author tenancy scope atom {n}"),
        )
    };

    let a1 = ingest_as(&pool, &server, a, &doc(1), VisibilityChoice::Private).await;
    let a2 = ingest_as(&pool, &server, a, &doc(2), VisibilityChoice::Private).await;
    assert_eq!(
        a1, a2,
        "a group's private ingests reuse its own author node"
    );
    let b1 = ingest_as(&pool, &server, b, &doc(3), VisibilityChoice::Private).await;
    assert_ne!(
        a1, b1,
        "a second group's private ingest of the name must get its own node"
    );
    let p1 = ingest_as(&pool, &server, a, &doc(4), VisibilityChoice::Public).await;
    let p2 = ingest_as(&pool, &server, b, &doc(5), VisibilityChoice::Public).await;
    assert_eq!(
        p1, p2,
        "public ingests share the one public node, as before"
    );
    assert!(
        p1 != a1 && p1 != b1,
        "a private ingest never writes onto the public node"
    );
    assert_eq!(
        p1,
        epigraph_db::AgentRepository::get_by_public_key(
            &pool,
            &epigraph_crypto::did_key::did_key_for_author(None, name).1
        )
        .await
        .expect("read")
        .map(|a| Uuid::from(a.id))
        .expect("the public node"),
        "the public node keeps its name-derived key"
    );

    let scopes: Vec<Option<Uuid>> =
        sqlx::query_scalar("SELECT scope_group_id FROM agents WHERE id = ANY($1)")
            .bind(vec![a1, b1, p1])
            .fetch_all(&pool)
            .await
            .expect("rows");
    assert_eq!(
        scopes.iter().filter(|s| s.is_some()).count(),
        2,
        "the two private nodes are scoped to their groups: {scopes:?}"
    );
}

/// A document a group ingested privately BEFORE migration 405 credits the
/// PUBLIC name node (the walk had no other). Re-ingesting it privately keeps
/// that credit and does not add the group's own node beside it at the same
/// position: the credit already exists (its edge onto the group's paper is
/// the group's since 246), so nothing new is disclosed, and the paper keeps
/// one author per entry.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pre_405_private_paper_keeps_its_public_author_on_reingest(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (member, _) = fixture::seed_agent_with_group(&pool, "author-legacy").await;
    let name = "Corvina Ashdown-Pell";
    let public = ingest_as(
        &pool,
        &server,
        member,
        &extraction(
            "10.9999/author-tenancy-legacy-open",
            "Open Legacy Paper",
            &[name],
            "Author tenancy legacy open atom",
        ),
        VisibilityChoice::Public,
    )
    .await;

    // The private ingest, then its author edges moved onto the public node:
    // the state a pre-405 private ingest left.
    let doc = extraction(
        "10.9999/author-tenancy-legacy-private",
        "Pre-405 Private Paper",
        &[name],
        "Author tenancy legacy private atom",
    );
    let scoped = ingest_as(&pool, &server, member, &doc, VisibilityChoice::Private).await;
    assert_ne!(
        scoped, public,
        "CALIBRATION: 405 writes the group's own node"
    );
    let paper: Uuid = sqlx::query_scalar(
        "SELECT target_id FROM edges \
          WHERE source_id = $1 AND relationship = 'authored' AND target_type = 'paper'",
    )
    .bind(scoped)
    .fetch_one(&pool)
    .await
    .expect("the private paper");
    sqlx::query("UPDATE edges SET source_id = $2 WHERE source_id = $1 AND source_type = 'agent'")
        .bind(scoped)
        .bind(public)
        .execute(&pool)
        .await
        .expect("re-point the author edges onto the public node");

    let again = ingest_as(&pool, &server, member, &doc, VisibilityChoice::Private).await;
    let authored: Vec<Uuid> = sqlx::query_scalar(
        "SELECT source_id FROM edges \
          WHERE target_id = $1 AND relationship = 'authored' AND source_type = 'agent'",
    )
    .bind(paper)
    .fetch_all(&pool)
    .await
    .expect("authored edges");
    assert_eq!(
        authored,
        vec![public],
        "the re-ingest keeps the one author the paper already credits, not a second node"
    );
    assert_eq!(again, public);
}

/// Reuse of a same-named author the document already credits (backlog
/// def105f5) stays inside the ingest's scope: a group's re-ingest of its own
/// document under another spelling keeps the group's node, while a public
/// ingest of the same DOI under that spelling is another copy and never
/// takes the group's node.
#[sqlx::test(migrations = "../../migrations")]
async fn a_respelled_author_is_reused_within_its_scope_only(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "author-reuse-scope").await;
    let doc = |name: &str| {
        extraction(
            "10.9999/author-tenancy-reuse",
            "Respelled Scoped Paper",
            &[name],
            "Author tenancy reuse atom",
        )
    };
    let (spelled, respelled) = ("Zoë Marchbank-Tenaway", "Zoe Marchbank Tenaway");
    let own = ingest_as(
        &pool,
        &server,
        member,
        &doc(spelled),
        VisibilityChoice::Private,
    )
    .await;
    let again = ingest_as(
        &pool,
        &server,
        member,
        &doc(respelled),
        VisibilityChoice::Private,
    )
    .await;
    assert_eq!(own, again, "the group's document keeps its one author node");
    let scoped: i64 = sqlx::query_scalar("SELECT count(*) FROM agents WHERE scope_group_id = $1")
        .bind(group)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(scoped, 1, "no second node in the group");

    let public = ingest_as(
        &pool,
        &server,
        member,
        &doc(respelled),
        VisibilityChoice::Public,
    )
    .await;
    assert_ne!(public, own, "a public ingest never credits a group's node");
    let scope: Option<Uuid> = sqlx::query_scalar("SELECT scope_group_id FROM agents WHERE id = $1")
        .bind(public)
        .fetch_one(&pool)
        .await
        .expect("row");
    assert_eq!(scope, None);
}
