//! `get_neighborhood` and `traverse` show a caller outside the group nothing
//! of a private ingest's paper or author (backlog 34864fb5), asked about the
//! private nodes themselves or about public nodes that are linked to them.
//!
//! The other reads of a private document are covered in
//! `paper_tenancy_app_role.rs` and `ingest_author_tenancy_app_role.rs`; these
//! two read `edges` alone, so they are asked here.
//!
//! Both server pools are `epigraph_app` (row security enforced); the harness
//! superuser seeds and reads rows back. Every start point has a member
//! control, so an empty answer cannot pass by accident.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::VisibilityChoice;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools;
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x49; 32]).expect("signer");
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

fn json_of(result: &CallToolResult) -> Value {
    match result.content.first().expect("content") {
        ContentBlock::Text(t) => serde_json::from_str(&t.text).expect("json"),
        other => panic!("expected text, got {other:?}"),
    }
}

/// `get_neighborhood` with retired edges returned (`retired`) or counted.
async fn near(server: &EpiGraphMcpFull, viewer: &Viewer, id: Uuid, retired: bool) -> Value {
    let params =
        serde_json::from_value(json!({"node_id": id, "include_retired": retired, "limit": 200}))
            .expect("params");
    json_of(
        &tools::graph::get_neighborhood(server, viewer, params)
            .await
            .expect("get_neighborhood"),
    )
}

async fn walk(server: &EpiGraphMcpFull, viewer: &Viewer, id: Uuid) -> Value {
    let params = serde_json::from_value(json!({"start_id": id, "max_depth": 4, "limit": 100}))
        .expect("params");
    json_of(
        &tools::graph::traverse(server, viewer, params)
            .await
            .expect("traverse"),
    )
}

async fn edge(pool: &PgPool, src: (Uuid, &str), tgt: (Uuid, &str), relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(src.0)
    .bind(src.1)
    .bind(tgt.0)
    .bind(tgt.1)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("edge")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_stranger_sees_nothing_of_a_private_paper_or_author(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (ingester, _) = fixture::seed_agent_with_group(&pool, "graph-read-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "graph-read-stranger").await;
    let (reviewer, _) = fixture::seed_agent_with_group(&pool, "graph-read-reviewer").await;
    let member = Viewer::resolve(&pool, ingester).await.expect("member");
    let stranger = Viewer::resolve(&pool, stranger).await.expect("stranger");

    let extraction = serde_json::from_value(json!({
        "source": {"title": "Confidential Graph Paper", "doi": "10.9999/graph-read-private",
                   "source_type": "Paper", "authors": [{"name": "Tamsin Holloway-Reyk"}]},
        "thesis": "Graph read thesis",
        "thesis_derivation": "TopDown",
        "sections": [{"title": "S", "paragraphs": [{
            "text": "Graph read paragraph", "atoms": ["Graph read atom"],
            "generality": [3], "confidence": 0.8
        }]}],
        "relationships": []
    }))
    .expect("extraction");
    let out = json_of(
        &tools::ingestion::do_ingest_document(
            &server,
            &member,
            &extraction,
            Some(&caller_token(ingester)),
            VisibilityChoice::Private,
        )
        .await
        .expect("private ingest"),
    );
    let author: Uuid = out["authors"][0]["agent_id"]
        .as_str()
        .unwrap_or_else(|| panic!("an author node: {out}"))
        .parse()
        .expect("uuid");
    let paper: Uuid =
        sqlx::query_scalar("SELECT id FROM papers WHERE doi = '10.9999/graph-read-private'")
            .fetch_one(&pool)
            .await
            .expect("the private paper");

    // Public nodes linked to the private ones, and to each other so that a
    // stranger's answer about them is not empty.
    let cited = fixture::seed_public_claim(&pool, reviewer, "a public finding").await;
    let next = fixture::seed_public_claim(&pool, reviewer, "a public consequence").await;
    let open_1 = fixture::seed_edge(&pool, cited, next).await;
    let open_2 = edge(&pool, (reviewer, "agent"), (cited, "claim"), "asserts").await;
    edge(&pool, (paper, "paper"), (cited, "claim"), "asserts").await;
    edge(&pool, (author, "agent"), (cited, "claim"), "asserts").await;
    edge(&pool, (reviewer, "agent"), (paper, "paper"), "reviewed").await;
    let retired = edge(&pool, (paper, "paper"), (cited, "claim"), "mentions").await;
    sqlx::query(
        "UPDATE edges SET valid_to = now() - interval '1 hour', \
                        valid_from = now() - interval '2 hours' WHERE id = $1",
    )
    .bind(retired)
    .execute(&pool)
    .await
    .expect("retire");

    // Everything a stranger must not be shown: both nodes and every edge that
    // names either.
    let mut secret: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = ANY ($1) OR target_id = ANY ($1)",
    )
    .bind(vec![paper, author])
    .fetch_all(&pool)
    .await
    .expect("the private nodes' edges");
    assert!(secret.len() > 4, "CALIBRATION: the walk wrote edges too");
    secret.extend([paper, author]);

    for (id, what) in [
        (paper, "the paper"),
        (author, "the author"),
        (cited, "a public claim both assert"),
        (reviewer, "a public agent linked to the paper"),
        (ingester, "the ingesting agent"),
    ] {
        let own = near(&server, &member, id, true).await.to_string();
        assert!(
            own.contains(&paper.to_string()) || own.contains(&author.to_string()),
            "control: a member asking about {what} sees a private node: {own}"
        );
        for answer in [
            near(&server, &stranger, id, true).await,
            near(&server, &stranger, id, false).await,
            walk(&server, &stranger, id).await,
        ] {
            // The id asked about comes back in the answer.
            let shown = answer.to_string().replace(&id.to_string(), "<asked>");
            for s in &secret {
                assert!(
                    !shown.contains(&s.to_string()),
                    "a stranger asking about {what} is shown {s}: {answer}"
                );
            }
        }
    }

    // The private nodes answer exactly as an id that names nothing.
    let ghost = Uuid::new_v4();
    for id in [paper, author] {
        let as_ghost = |v: Value| v.to_string().replace(&id.to_string(), &ghost.to_string());
        for retired in [true, false] {
            assert_eq!(
                as_ghost(near(&server, &stranger, id, retired).await),
                near(&server, &stranger, ghost, retired).await.to_string()
            );
        }
        assert_eq!(
            as_ghost(walk(&server, &stranger, id).await),
            walk(&server, &stranger, ghost).await.to_string()
        );
    }

    // A public node answers a stranger with its public edges only, and does
    // not count the retired private one.
    let seen = near(&server, &stranger, cited, false).await;
    let mut ids: Vec<&str> = seen["edges"]
        .as_array()
        .expect("edges")
        .iter()
        .filter_map(|e| e["edge_id"].as_str())
        .collect();
    ids.sort_unstable();
    let mut open = [open_1.to_string(), open_2.to_string()];
    open.sort_unstable();
    assert_eq!(ids, open, "{seen}");
    assert_eq!(seen["retired_omitted"], 0, "{seen}");
    assert_eq!(
        near(&server, &member, cited, false).await["retired_omitted"],
        1,
        "control: a member is told of the retired edge"
    );

    // `traverse` controls: a member's walk reaches the private nodes.
    let reaches = |v: &Value, id: Uuid| {
        v["nodes"]
            .as_array()
            .is_some_and(|n| n.iter().any(|x| x["id"] == json!(id)))
    };
    let from_author = walk(&server, &member, author).await;
    assert!(reaches(&from_author, paper), "{from_author}");
    let from_reviewer = walk(&server, &member, reviewer).await;
    assert!(reaches(&from_reviewer, paper), "{from_reviewer}");
    let seen = walk(&server, &stranger, reviewer).await;
    assert!(
        reaches(&seen, next) && !reaches(&seen, paper),
        "a stranger's walk follows the public edges only: {seen}"
    );
}
