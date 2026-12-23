//! A group plan's authors are its group's own nodes (backlog 34864fb5;
//! docs/tenancy/papers-tenancy-followup.md section 7), measured on the
//! APPLICATION ROLE through the MCP surfaces.
//!
//! `ingest_author_tenancy_app_role.rs` holds the rule for documents. The
//! workflow ingest resolves `source.authors` by name in its own walk, so it is
//! held to it here: a private plan's author is found by the group alone, one
//! name has one node per group whichever ingest wrote it, and a public plan's
//! author is the public node, as before.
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
use epigraph_ingest::workflow::{WorkflowExtraction, WorkflowTenancy};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use epigraph_mcp::types::{FindAgentParams, GetAgentParams, IngestWorkflowParams};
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

/// A one-step workflow by `authors`. Two generations with one `step` share
/// the step's claims.
fn workflow(canonical: &str, generation: u32, authors: &[&str], step: &str) -> WorkflowExtraction {
    let authors: Vec<serde_json::Value> = authors
        .iter()
        .map(|n| serde_json::json!({"name": n}))
        .collect();
    serde_json::from_value(serde_json::json!({
        "source": {
            "canonical_name": canonical,
            "goal": format!("Author tenancy workflow {canonical}"),
            "generation": generation,
            "authors": authors,
        },
        "thesis": format!("Author tenancy workflow thesis {canonical} {generation}"),
        "thesis_derivation": "TopDown",
        "phases": [{
            "title": "Body",
            "summary": format!("Author tenancy workflow phase {canonical}"),
            "steps": [{
                "compound": step,
                "rationale": "because",
                "operations": [format!("{step}, the operation")],
                "generality": [1],
                "confidence": 0.7
            }]
        }],
        "relationships": []
    }))
    .expect("workflow extraction")
}

fn tenancy(visibility: &str, group: Uuid) -> Option<WorkflowTenancy> {
    Some(
        serde_json::from_value(
            serde_json::json!({"visibility": visibility, "owner_group_id": group}),
        )
        .expect("tenancy"),
    )
}

/// Ingest `extraction` as `agent`; the agents that then assert the claims of
/// the plan it wrote, each once.
async fn ingest_workflow_as(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    extraction: WorkflowExtraction,
    tenancy: Option<WorkflowTenancy>,
) -> Vec<Uuid> {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    let token = caller_token(agent);
    let out = json_of(
        &tools::workflow_ingest::ingest_workflow(
            server,
            &viewer,
            IngestWorkflowParams {
                extraction,
                tenancy,
                embed: Some(false),
                force_new: None,
            },
            Some(&token),
        )
        .await
        .map_err(|e| e.message.to_string())
        .expect("ingest_workflow"),
    );
    let workflow: Uuid = out["workflow_id"]
        .as_str()
        .unwrap_or_else(|| panic!("a workflow id: {out}"))
        .parse()
        .expect("uuid");
    sqlx::query_scalar(
        "SELECT DISTINCT a.source_id FROM edges x JOIN edges a ON a.target_id = x.target_id \
          WHERE x.source_id = $1 AND x.relationship = 'executes' \
            AND a.relationship = 'asserts' AND a.source_type = 'agent' ORDER BY 1",
    )
    .bind(workflow)
    .fetch_all(pool)
    .await
    .expect("asserting agents")
}

/// The one author of a plan that names one.
fn only(authors: &[Uuid]) -> Uuid {
    let [one] = authors else {
        panic!("one author, not {authors:?}");
    };
    *one
}

async fn events_naming(pool: &PgPool, name: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'")
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("events")
}

async fn public_node(pool: &PgPool, name: &str) -> Option<Uuid> {
    epigraph_db::AgentRepository::get_by_public_key(
        pool,
        &epigraph_crypto::did_key::did_key_for_author(None, name).1,
    )
    .await
    .expect("read")
    .map(|a| Uuid::from(a.id))
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_workflows_author_is_invisible_to_a_stranger(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "wf-author-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "wf-author-stranger").await;

    // The control: a PUBLIC plan's author is the public node under the name's
    // key, announced, and asserted by public edges, as before.
    let open_name = "Orlaith Openfield-Planner";
    let open = only(
        &ingest_workflow_as(
            &pool,
            &server,
            member,
            workflow("wf-author-open", 0, &[open_name], "Open author step"),
            tenancy("public", group),
        )
        .await,
    );
    assert_eq!(Some(open), public_node(&pool, open_name).await);
    assert!(found(&pool, &server, stranger, open_name)
        .await
        .contains(&open));
    assert!(card(&pool, &server, stranger, open).await.is_ok());
    assert!(events_naming(&pool, open_name).await > 0);
    let shown: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT visibility::text FROM edges \
          WHERE source_id = $1 AND relationship = 'asserts'",
    )
    .bind(open)
    .fetch_all(&pool)
    .await
    .expect("edges");
    assert_eq!(shown, ["public"]);

    // A plan that names no tenancy is private to the caller, and one that
    // declares its group is that group's.
    for (canonical, name, declared) in [
        ("wf-author-undeclared", "Quillon Vantasse-Planner", None),
        (
            "wf-author-declared",
            "Isaura Penhallow-Planner",
            tenancy("group", group),
        ),
    ] {
        let node = only(
            &ingest_workflow_as(
                &pool,
                &server,
                member,
                workflow(canonical, 0, &[name], &format!("{canonical} step")),
                declared,
            )
            .await,
        );
        assert_eq!(
            found(&pool, &server, member, name).await,
            [node],
            "{canonical}: the member finds its own plan's author"
        );
        let own = card(&pool, &server, member, node).await.expect("own card");
        assert_eq!(own["kind"], "ingest_author", "{canonical}: {own}");

        let seen = found(&pool, &server, stranger, name).await;
        assert!(seen.is_empty(), "{canonical}: a stranger finds {seen:?}");
        let ghost = Uuid::new_v4();
        assert_eq!(
            card(&pool, &server, stranger, node)
                .await
                .expect_err("a stranger must not read the card")
                .replace(&node.to_string(), "<id>"),
            card(&pool, &server, stranger, ghost)
                .await
                .expect_err("an unknown id")
                .replace(&ghost.to_string(), "<id>"),
            "{canonical}: a private author answers exactly as an unknown id"
        );
        assert_eq!(
            events_naming(&pool, name).await,
            0,
            "{canonical}: the event log must not carry the name"
        );
        assert_eq!(public_node(&pool, name).await, None, "{canonical}");
    }

    // A name that derives a system identity's key is nobody's author in a
    // group plan either.
    let none = ingest_workflow_as(
        &pool,
        &server,
        member,
        workflow(
            "wf-author-system",
            0,
            &["Workflow-Ingest-System."],
            "System author step",
        ),
        None,
    )
    .await;
    assert!(none.is_empty(), "{none:?}");
}

/// One name, one node per group, whichever ingest wrote it: also for names
/// whose derived key is one key for several of them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_groups_workflows_and_documents_share_its_author_node(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (a, a_group) = fixture::seed_agent_with_group(&pool, "wf-author-scope-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "wf-author-scope-b").await;
    let names = [
        "Ysolde Marchbank-Planner",
        "Eva M\u{fc}ller",
        "Eva M\u{f6}ller",
    ];

    let mut in_a = Vec::new();
    for (n, name) in names.into_iter().enumerate() {
        let doc = extraction(
            &format!("10.9999/wf-author-shared-{n}"),
            &format!("Shared Author Paper {n}"),
            &[name],
            &format!("Shared author atom {n}"),
        );
        let plan = |who: &str| {
            workflow(
                &format!("wf-author-shared-{who}-{n}"),
                0,
                &[name],
                &format!("Shared author step {who} {n}"),
            )
        };
        // Either ingest first.
        let (from_doc, from_plan) = if n == 1 {
            let plan = only(&ingest_workflow_as(&pool, &server, a, plan("a"), None).await);
            let doc = ingest_as(&pool, &server, a, &doc, VisibilityChoice::Private).await;
            (doc, plan)
        } else {
            let doc = ingest_as(&pool, &server, a, &doc, VisibilityChoice::Private).await;
            let plan = only(&ingest_workflow_as(&pool, &server, a, plan("a"), None).await);
            (doc, plan)
        };
        assert_eq!(from_doc, from_plan, "{name}: one node in the group");
        let again = only(&ingest_workflow_as(&pool, &server, a, plan("a2"), None).await);
        assert_eq!(again, from_plan, "{name}: a second plan reuses it");
        let other = only(&ingest_workflow_as(&pool, &server, b, plan("b"), None).await);
        assert_ne!(other, from_plan, "{name}: another group has its own");
        in_a.push(from_plan);
    }
    in_a.sort_unstable();
    in_a.dedup();
    assert_eq!(in_a.len(), 3, "three names, three nodes");

    let key: Vec<u8> = sqlx::query_scalar(
        "SELECT scoped_name_key FROM agents WHERE scope_group_id = $1 AND display_name = $2",
    )
    .bind(a_group)
    .bind(names[1])
    .fetch_one(&pool)
    .await
    .expect("the stored key");
    assert_eq!(
        key.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "f945f0375d3982bc84c1de0226a69b3d774d11ed28f538efbba45a90bdf82915",
        "stored under the key such nodes have always had"
    );
}

/// A new generation that reuses the claims of a private workflow ingested
/// before group plans had nodes of their own keeps the public node they
/// credit, and gets no second author for the entry. Another name with the
/// same derived key is not that author.
#[sqlx::test(migrations = "../../migrations")]
async fn a_new_generation_keeps_the_public_author_its_claims_credit(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "wf-author-legacy").await;
    let name = "Eva M\u{fc}ller";
    let public = only(
        &ingest_workflow_as(
            &pool,
            &server,
            member,
            workflow("wf-author-legacy-open", 0, &[name], "Legacy open step"),
            tenancy("public", group),
        )
        .await,
    );

    // The state an earlier private ingest left: its claims' author is the
    // public node.
    let step = "Legacy private step";
    let private = |generation, name: &str| workflow("wf-author-legacy", generation, &[name], step);
    let scoped = only(&ingest_workflow_as(&pool, &server, member, private(0, name), None).await);
    assert_ne!(scoped, public, "CALIBRATION: the group's own node");
    sqlx::query("UPDATE edges SET source_id = $2 WHERE source_id = $1 AND source_type = 'agent'")
        .bind(scoped)
        .bind(public)
        .execute(&pool)
        .await
        .expect("re-point the author edges");
    sqlx::query("DELETE FROM agents WHERE id = $1")
        .bind(scoped)
        .execute(&pool)
        .await
        .expect("no node of the group's yet");

    let kept = ingest_workflow_as(&pool, &server, member, private(1, name), None).await;
    assert_eq!(
        kept,
        [public],
        "the author the claims credit, and no second"
    );

    let mut both =
        ingest_workflow_as(&pool, &server, member, private(2, "Eva M\u{f6}ller"), None).await;
    both.retain(|id| *id != public);
    let other = only(&both);
    let (scope, stored): (Option<Uuid>, String) =
        sqlx::query_as("SELECT scope_group_id, display_name FROM agents WHERE id = $1")
            .bind(other)
            .fetch_one(&pool)
            .await
            .expect("the other author");
    assert_eq!((scope, stored.as_str()), (Some(group), "Eva M\u{f6}ller"));

    // A retracted credit is still that author's: a later generation gets no
    // second node to restate it with.
    sqlx::query(
        "UPDATE edges SET valid_to = now() WHERE source_id = $1 AND relationship = 'asserts'",
    )
    .bind(public)
    .execute(&pool)
    .await
    .expect("retract");
    let after = ingest_workflow_as(&pool, &server, member, private(3, name), None).await;
    let mut expected = vec![public, other];
    expected.sort_unstable();
    assert_eq!(after, expected);
}

/// An operation is one claim for every plan that states it, so a new private
/// plan can reuse a claim a public one wrote. The public author of that claim
/// is not the private plan's author, though the name is the same.
#[sqlx::test(migrations = "../../migrations")]
async fn a_shared_public_operation_does_not_give_a_private_plan_its_author(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "wf-author-shared-op").await;
    let name = "Merewen Tolland-Planner";
    let step = "Shared public step";
    let public = only(
        &ingest_workflow_as(
            &pool,
            &server,
            member,
            workflow("wf-author-op-open", 0, &[name], step),
            tenancy("public", group),
        )
        .await,
    );
    let mut authors = ingest_workflow_as(
        &pool,
        &server,
        member,
        workflow("wf-author-op-private", 0, &[name], step),
        None,
    )
    .await;
    assert!(
        authors.contains(&public),
        "CALIBRATION: the private plan reuses the public operation: {authors:?}"
    );
    authors.retain(|id| *id != public);
    let own = only(&authors);
    let scope: Option<Uuid> = sqlx::query_scalar("SELECT scope_group_id FROM agents WHERE id = $1")
        .bind(own)
        .fetch_one(&pool)
        .await
        .expect("node");
    assert_eq!(scope, Some(group), "the private plan's author");
    let on_group_claims: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND visibility::text <> 'public'",
    )
    .bind(public)
    .fetch_one(&pool)
    .await
    .expect("edges");
    assert_eq!(
        on_group_claims, 0,
        "the public author has none of its claims"
    );
}
