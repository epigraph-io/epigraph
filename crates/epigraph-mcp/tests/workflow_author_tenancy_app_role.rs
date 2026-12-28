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
use epigraph_mcp::types::{
    FindAgentParams, GetAgentParams, GetNeighborhoodParams, IngestWorkflowParams,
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

/// `ingest_workflow(extraction)` as `agent`: the reply, or the error message.
async fn try_ingest_workflow_as(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    extraction: WorkflowExtraction,
    tenancy: Option<WorkflowTenancy>,
) -> Result<serde_json::Value, String> {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    let token = caller_token(agent);
    tools::workflow_ingest::ingest_workflow(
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
    .map(|r| json_of(&r))
    .map_err(|e| e.message.to_string())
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
    let out = try_ingest_workflow_as(pool, server, agent, extraction, tenancy)
        .await
        .expect("ingest_workflow");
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

/// [`workflow`] with the step's operations given.
fn workflow_with_operations(
    canonical: &str,
    generation: u32,
    authors: &[&str],
    step: &str,
    operations: &[&str],
) -> WorkflowExtraction {
    let mut plan =
        serde_json::to_value(workflow(canonical, generation, authors, step)).expect("json");
    let slot = &mut plan["phases"][0]["steps"][0];
    slot["operations"] = serde_json::json!(operations);
    slot["generality"] = serde_json::json!(vec![1; operations.len()]);
    serde_json::from_value(plan).expect("workflow extraction")
}

/// The state a private ingest left before group plans had nodes of their own:
/// `node`'s credits are `public`'s, and `node` does not exist.
async fn credit_the_public_node_instead(pool: &PgPool, node: Uuid, public: Uuid) {
    assert_ne!(node, public, "CALIBRATION: the group's own node");
    sqlx::query("UPDATE edges SET source_id = $2 WHERE source_id = $1 AND source_type = 'agent'")
        .bind(node)
        .bind(public)
        .execute(pool)
        .await
        .expect("re-point the author edges");
    sqlx::query("DELETE FROM agents WHERE id = $1")
        .bind(node)
        .execute(pool)
        .await
        .expect("no node of the group's yet");
}

/// What `agent` asserts, in force or retracted: each claim's text with its
/// edge's visibility and owner group.
async fn credits(pool: &PgPool, agent: Uuid) -> Vec<(String, String, Uuid)> {
    sqlx::query_as(
        "SELECT c.content, e.visibility::text, e.owner_group_id \
           FROM edges e JOIN claims c ON c.id = e.target_id \
          WHERE e.source_id = $1 AND e.source_type = 'agent' AND e.relationship = 'asserts' \
          ORDER BY 1, 2, 3",
    )
    .bind(agent)
    .fetch_all(pool)
    .await
    .expect("credits")
}

/// The texts [`credits`] lists.
async fn credited(pool: &PgPool, agent: Uuid) -> Vec<String> {
    let credits = credits(pool, agent).await;
    credits.into_iter().map(|(text, _, _)| text).collect()
}

/// `group`'s own node for `name`, if it has one.
async fn group_node(pool: &PgPool, group: Uuid, name: &str) -> Option<Uuid> {
    sqlx::query_scalar("SELECT id FROM agents WHERE scope_group_id = $1 AND display_name = $2")
        .bind(group)
        .bind(name)
        .fetch_optional(pool)
        .await
        .expect("group node")
}

/// Every edge `agent` reads at `node`, as text.
async fn neighborhood(pool: &PgPool, server: &EpiGraphMcpFull, agent: Uuid, node: Uuid) -> String {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    json_of(
        &tools::graph::get_neighborhood(
            server,
            &viewer,
            GetNeighborhoodParams {
                node_id: node.to_string(),
                relationship: Some("asserts".to_string()),
                direction: None,
                limit: Some(100),
                include_retired: None,
            },
        )
        .await
        .map_err(|e| e.message.to_string())
        .expect("get_neighborhood"),
    )
    .to_string()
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
    sqlx::query_scalar("SELECT id FROM agents WHERE scope_group_id IS NULL AND display_name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await
        .expect("public node")
}

/// Store `node` under the key derived from `name`, where a public workflow's
/// author was stored before the name had a key of its own.
async fn store_under_the_derived_key(pool: &PgPool, node: Uuid, name: &str) {
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(node)
        .bind(
            epigraph_crypto::did_key::did_key_for_author(None, name)
                .1
                .as_slice(),
        )
        .execute(pool)
        .await
        .expect("the older key");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_workflows_author_is_invisible_to_a_stranger(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "wf-author-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "wf-author-stranger").await;

    // The control: a PUBLIC plan's author is the public node of the name,
    // announced, and asserted by public edges, as before.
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
    // declares its group is that group's. The second name is not plain ASCII, so
    // its node is stored under the group's key for it, not the name's own.
    for (canonical, name, declared) in [
        ("wf-author-undeclared", "Quillon Vantasse-Planner", None),
        (
            "wf-author-declared",
            "Isaura Penh\u{e4}llow-Planner",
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

/// A claim of a private workflow ingested before group plans had nodes of
/// their own keeps the public author it credits, and gets no second one for
/// the entry. A claim that is new in a later generation has the group's node.
/// Another name with the same derived key is not that author.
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
    store_under_the_derived_key(&pool, public, name).await;
    let private = |generation, name: &str| {
        workflow(
            "wf-author-legacy",
            generation,
            &[name],
            "Legacy private step",
        )
    };
    let thesis =
        |generation: u32| format!("Author tenancy workflow thesis wf-author-legacy {generation}");
    let scoped = only(&ingest_workflow_as(&pool, &server, member, private(0, name), None).await);
    credit_the_public_node_instead(&pool, scoped, public).await;
    let before = credits(&pool, public).await;

    // Every claim is credited already: the group gets no node for the name.
    let mut same = private(1, name);
    same.thesis = private(0, name).thesis;
    assert_eq!(
        ingest_workflow_as(&pool, &server, member, same, None).await,
        [public]
    );
    assert_eq!(group_node(&pool, group, name).await, None);

    // One claim is new: the group's node has that one only.
    let authors = ingest_workflow_as(&pool, &server, member, private(2, name), None).await;
    let own = group_node(&pool, group, name).await.expect("a node");
    let mut expected = vec![public, own];
    expected.sort_unstable();
    assert_eq!(authors, expected);
    assert_eq!(credited(&pool, own).await, [thesis(2)]);

    // The other name is no author of the public node's claims: it has its own
    // node on all four.
    let other_name = "Eva M\u{f6}ller";
    ingest_workflow_as(&pool, &server, member, private(3, other_name), None).await;
    let other = group_node(&pool, group, other_name).await.expect("a node");
    assert_eq!(credits(&pool, other).await.len(), 4);

    // A retracted credit is still that author's: a later generation gets no
    // second node to restate it with.
    sqlx::query(
        "UPDATE edges SET valid_to = now() WHERE source_id = $1 AND relationship = 'asserts'",
    )
    .bind(public)
    .execute(&pool)
    .await
    .expect("retract");
    ingest_workflow_as(&pool, &server, member, private(4, name), None).await;
    assert_eq!(credited(&pool, own).await, [thesis(2), thesis(4)]);

    // A renamed node is known by the name it was registered under and by the
    // one it has.
    sqlx::query("UPDATE agents SET display_name = $2 WHERE id = $1")
        .bind(public)
        .bind("Eva M\u{e5}ller")
        .execute(&pool)
        .await
        .expect("rename");
    ingest_workflow_as(&pool, &server, member, private(5, name), None).await;
    assert_eq!(
        credited(&pool, own).await,
        [thesis(2), thesis(4), thesis(5)]
    );
    ingest_workflow_as(&pool, &server, member, private(6, "Eva M\u{e5}ller"), None).await;
    let renamed = group_node(&pool, group, "Eva M\u{e5}ller")
        .await
        .expect("a node");
    assert_eq!(credited(&pool, renamed).await, [thesis(6)]);

    assert_eq!(
        credits(&pool, public).await,
        before,
        "no generation gave the public node another credit"
    );
}

/// The public node a group plan keeps on one claim is kept on that claim
/// only. The plan's other claims have the group's node, a public operation
/// somebody else wrote too: neither a new workflow of the group nor the next
/// generation of the old one adds anything a stranger can read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_kept_public_author_gets_no_edge_from_a_private_plan(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "wf-author-kept").await;
    let (stranger, strangers) = fixture::seed_agent_with_group(&pool, "wf-author-kept-else").await;
    let name = "Tamsin Orrery-Planner";
    let public = only(
        &ingest_workflow_as(
            &pool,
            &server,
            member,
            workflow("wf-author-kept-open", 0, &[name], "Kept open step"),
            tenancy("public", group),
        )
        .await,
    );
    let (private_op, public_op) = ("Kept private operation", "Kept public operation");
    let old = workflow_with_operations(
        "wf-author-kept-old",
        0,
        &[name],
        "Kept old step",
        &[private_op],
    );
    let old = only(&ingest_workflow_as(&pool, &server, member, old, None).await);
    credit_the_public_node_instead(&pool, old, public).await;
    ingest_workflow_as(
        &pool,
        &server,
        stranger,
        workflow_with_operations(
            "wf-author-kept-else",
            0,
            &["Somebody Else-Planner"],
            "Kept other step",
            &[public_op],
        ),
        tenancy("public", strangers),
    )
    .await;

    let before = credits(&pool, public).await;
    let read_before = neighborhood(&pool, &server, stranger, public).await;
    for (canonical, generation) in [("wf-author-kept-new", 0), ("wf-author-kept-old", 1)] {
        let plan = workflow_with_operations(
            canonical,
            generation,
            &[name],
            &format!("{canonical} later step"),
            &[private_op, public_op],
        );
        ingest_workflow_as(&pool, &server, member, plan, None).await;
        assert_eq!(credits(&pool, public).await, before, "{canonical}");
        assert_eq!(
            neighborhood(&pool, &server, stranger, public).await,
            read_before,
            "{canonical}: what a stranger reads of the public author"
        );
        let own = group_node(&pool, group, name).await.expect("a node");
        let owned = credits(&pool, own).await;
        assert!(
            owned
                .iter()
                .all(|(_, visibility, owner)| visibility == "group" && *owner == group),
            "{canonical}: {owned:?}"
        );
        let texts: Vec<&str> = owned.iter().map(|(text, _, _)| text.as_str()).collect();
        assert!(texts.contains(&public_op), "{canonical}: {texts:?}");
        assert!(!texts.contains(&private_op), "{canonical}: {texts:?}");
    }
}

/// Only the plan's own group's credit keeps the public node: a writer of two
/// groups who reuses, in one, an operation the other credits to it gets the
/// first group's node there.
#[sqlx::test(migrations = "../../migrations")]
async fn another_groups_credit_does_not_keep_the_public_author(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (human, own) = fixture::seed_human_operator(&pool, "wf-author-two-groups").await;
    let team = fixture::verb_team_group(&pool, "wf-author-two-groups-team", human).await;
    let name = "Tamsin Orrery-Planner";
    let operation = "Two groups operation";
    let public = only(
        &ingest_workflow_as(
            &pool,
            &server,
            human,
            workflow("wf-author-two-open", 0, &[name], "Two groups open step"),
            tenancy("public", own),
        )
        .await,
    );
    let plan = |canonical: &str| {
        workflow_with_operations(
            canonical,
            0,
            &[name],
            &format!("{canonical} step"),
            &[operation],
        )
    };
    let node = only(
        &ingest_workflow_as(
            &pool,
            &server,
            human,
            plan("wf-author-two-team"),
            tenancy("group", team),
        )
        .await,
    );
    credit_the_public_node_instead(&pool, node, public).await;

    ingest_workflow_as(
        &pool,
        &server,
        human,
        plan("wf-author-two-own"),
        tenancy("group", own),
    )
    .await;
    let node = group_node(&pool, own, name).await.expect("a node");
    assert!(
        credited(&pool, node).await.contains(&operation.to_string()),
        "the operation has the plan's own author"
    );
}

/// Only an `asserts` edge is a credit, and only on a claim of the plan.
#[sqlx::test(migrations = "../../migrations")]
async fn another_edge_or_another_claim_does_not_keep_the_public_author(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "wf-author-other-edge").await;
    let name = "Tamsin Orrery-Planner";
    let public = only(
        &ingest_workflow_as(
            &pool,
            &server,
            member,
            workflow("wf-author-edge-open", 0, &[name], "Other edge open step"),
            tenancy("public", group),
        )
        .await,
    );
    // The group credits the public node with an unrelated workflow's claims.
    let elsewhere = only(
        &ingest_workflow_as(
            &pool,
            &server,
            member,
            workflow("wf-author-edge-old", 0, &[name], "Other edge old step"),
            None,
        )
        .await,
    );
    credit_the_public_node_instead(&pool, elsewhere, public).await;
    // It is related to an operation the plan reuses, but does not assert it.
    let operation = "Other edge operation";
    let plan = |canonical: &str, authors: &[&str]| {
        workflow_with_operations(
            canonical,
            0,
            authors,
            &format!("{canonical} step"),
            &[operation],
        )
    };
    ingest_workflow_as(
        &pool,
        &server,
        member,
        plan("wf-author-edge-operation", &[]),
        None,
    )
    .await;
    let owner: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT $1, 'agent', id, 'claim', 'reviewed' FROM claims WHERE content = $2 \
         RETURNING owner_group_id",
    )
    .bind(public)
    .bind(operation)
    .fetch_one(&pool)
    .await
    .expect("another edge");
    assert_eq!(owner, group, "CALIBRATION: the edge is the group's");

    let before = credits(&pool, public).await;
    let authors = ingest_workflow_as(
        &pool,
        &server,
        member,
        plan("wf-author-edge-new", &[name]),
        None,
    )
    .await;
    assert_eq!(
        authors,
        [group_node(&pool, group, name).await.expect("a node")]
    );
    assert_eq!(credits(&pool, public).await, before);
}

/// A member through a role alone, with no membership row of its own: a writer
/// credits, finds and keeps authors as any writer does, a reader reads them
/// and writes nothing, and both stop when the role ends.
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_by_role_has_the_groups_authors_while_the_role_lasts(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (admin, _) = fixture::seed_human_operator(&pool, "wf-author-role-admin").await;
    let (writer, _) = fixture::seed_human_operator(&pool, "wf-author-role-writer").await;
    let (reader, _) = fixture::seed_human_operator(&pool, "wf-author-role-reader").await;
    let (stranger, _) = fixture::seed_human_operator(&pool, "wf-author-role-stranger").await;
    let team = fixture::verb_team_group(&pool, "wf-author-role-team", admin).await;
    let mut assignments = Vec::new();
    for (role, member_role, holder) in [
        ("role:wf-author-writer", "writer", writer),
        ("role:wf-author-reader", "reader", reader),
    ] {
        fixture::bind_new_role_to_group(&pool, role, team, member_role, true).await;
        assignments.push(fixture::grant_role_now(&pool, role, holder).await);
        assert!(
            !fixture::has_unrevoked_row(&pool, team, holder).await,
            "CALIBRATION: {role} alone makes the member"
        );
    }

    let name = "Percival Thrupp-Planner";
    let plan = |generation| workflow("wf-author-role", generation, &[name], "Role step");
    let team_only = || tenancy("group", team);
    let node = only(&ingest_workflow_as(&pool, &server, writer, plan(0), team_only()).await);
    for member in [admin, writer, reader] {
        assert_eq!(found(&pool, &server, member, name).await, [node]);
        assert!(card(&pool, &server, member, node).await.is_ok());
    }
    assert!(found(&pool, &server, stranger, name).await.is_empty());
    assert!(card(&pool, &server, stranger, node).await.is_err());

    // The credit an earlier ingest left is the role holder's to keep, too.
    let public = only(
        &ingest_workflow_as(
            &pool,
            &server,
            admin,
            workflow("wf-author-role-open", 0, &[name], "Role open step"),
            tenancy("public", team),
        )
        .await,
    );
    credit_the_public_node_instead(&pool, node, public).await;
    ingest_workflow_as(&pool, &server, writer, plan(1), team_only()).await;
    let node = group_node(&pool, team, name).await.expect("a node");
    assert_eq!(
        credited(&pool, node).await,
        ["Author tenancy workflow thesis wf-author-role 1"]
    );
    assert!(found(&pool, &server, reader, name).await.contains(&node));

    let before = credits(&pool, node).await;
    try_ingest_workflow_as(&pool, &server, reader, plan(2), team_only())
        .await
        .expect_err("a reader writes no plan");
    assert_eq!(credits(&pool, node).await, before);

    for assignment in assignments {
        fixture::end_role_assignment(&pool, assignment).await;
    }
    for former in [writer, reader] {
        assert!(!found(&pool, &server, former, name).await.contains(&node));
        assert!(card(&pool, &server, former, node).await.is_err());
    }
}

/// Ingests that are about to create one author's node take turns: a workflow
/// and a document ingest wait for the holder of the author's lock, then look
/// again and use the node it created.
#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_ingests_of_a_new_author_agree_on_one_node(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "wf-author-race").await;
    let name = "Ottoline Brasher-Planner";
    let nodes = "SELECT id FROM agents WHERE scope_group_id = $1";
    let mut holder = pool.begin().await.expect("begin");
    epigraph_db::IngestAuthorRepository::lock_identities_conn(
        &mut holder,
        &[epigraph_db::IngestAuthorRepository::name_lock(
            Some(group),
            &epigraph_crypto::did_key::author_name_identity(name),
        )],
    )
    .await
    .expect("lock");
    let doc = extraction(
        "10.9999/wf-author-race",
        "Race Author Paper",
        &[name],
        "Race author atom",
    );
    let release = async {
        let mut waiting = 0_i64;
        for _ in 0..240 {
            waiting = sqlx::query_scalar(
                "SELECT count(*) FROM pg_locks \
                  WHERE locktype = 'advisory' AND NOT granted \
                    AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
            )
            .fetch_one(&mut *holder)
            .await
            .expect("locks");
            if waiting >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        let early: Vec<Uuid> = sqlx::query_scalar(nodes)
            .bind(group)
            .fetch_all(&mut *holder)
            .await
            .expect("nodes");
        let created = epigraph_db::IngestAuthorRepository::create_group_name_node_conn(
            &mut holder,
            group,
            name,
        )
        .await
        .expect("the holder's node");
        holder.commit().await.expect("release");
        (waiting, early, created)
    };
    let (from_plan, from_doc, (waiting, early, created)) = tokio::join!(
        ingest_workflow_as(
            &pool,
            &server,
            member,
            workflow("wf-author-race", 0, &[name], "Race author step"),
            None,
        ),
        ingest_as(&pool, &server, member, &doc, VisibilityChoice::Private),
        release,
    );
    assert_eq!(waiting, 2, "both wait for the lock");
    assert!(early.is_empty(), "neither creates a node before it");
    assert_eq!((only(&from_plan), from_doc), (created, created));
    let all: Vec<Uuid> = sqlx::query_scalar(nodes)
        .bind(group)
        .fetch_all(&pool)
        .await
        .expect("nodes");
    assert_eq!(all, [created]);
}

/// How many backends of this database wait for an advisory lock.
async fn waiting_for_advisory_locks(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks \
          WHERE locktype = 'advisory' AND NOT granted \
            AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    .fetch_one(pool)
    .await
    .expect("pg_locks")
}

async fn until_waiting(pool: &PgPool, wanted: i64) {
    for _ in 0..600 {
        if waiting_for_advisory_locks(pool).await >= wanted {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("{wanted} ingests never waited for an advisory lock");
}

/// The key of the dedup lock of `text`'s claim by `agent`, or for any agent
/// with `TEXT_LOCK_HOLDER`.
async fn pair_key(pool: &PgPool, text: &str, agent: Uuid) -> i32 {
    sqlx::query_scalar("SELECT hashtext(encode($1, 'hex') || $2::text)")
        .bind(epigraph_crypto::ContentHasher::hash(text.as_bytes()).as_slice())
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("key")
}

/// A workflow and a document ingest by one agent, both public or both private
/// to one group, that name one new author. The workflow starts first and stops at the dedup lock of a claim
/// of its own, which `holder` has; the document then runs until it waits too.
/// Released, both must finish.
///
/// A workflow that took its claims' locks before it created its authors would
/// hold, while it waits for the author the document is creating, what the
/// document waits for: private with `atoms` past the limit, the agent's lock;
/// else the lock of `shared`, a claim of both (public, its text's).
async fn a_workflow_and_a_document_meet(pool: PgPool, atoms: usize, public: bool) {
    let server = app_role_server(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "wf-doc-order").await;
    let name = "Philippa Crosswell-Planner";
    let shared = "Order: a claim of both ingests";
    let (visibility, choice, lock_holder) = if public {
        let any_agent = epigraph_db::TEXT_LOCK_HOLDER;
        ("public", VisibilityChoice::Public, any_agent)
    } else {
        ("group", VisibilityChoice::Private, member)
    };
    // The workflow locks its claims in key order: a claim of its own that comes
    // after `shared`, so it holds `shared` when it stops.
    let shared_key = pair_key(&pool, shared, lock_holder).await;
    let mut n = 0;
    let own = loop {
        let text = format!("Order: a claim of the workflow only, {n}");
        if pair_key(&pool, &text, lock_holder).await > shared_key {
            break text;
        }
        n += 1;
    };
    let plan = workflow_with_operations(
        "wf-doc-order",
        0,
        &[name],
        "Order step",
        &[shared, own.as_str()],
    );
    let mut texts: Vec<String> = (1..atoms).map(|i| format!("Order atom {i}")).collect();
    texts.push(shared.to_string());
    let mut doc = serde_json::to_value(extraction(
        "10.9999/wf-doc-order",
        "Order Paper",
        &[name],
        shared,
    ))
    .expect("json");
    let paragraph = &mut doc["sections"][0]["paragraphs"][0];
    paragraph["generality"] = serde_json::json!(vec![3; texts.len()]);
    paragraph["atoms"] = serde_json::json!(texts);
    let doc: DocumentExtraction = serde_json::from_value(doc).expect("extraction");

    let mut holder = pool.begin().await.expect("begin");
    epigraph_db::ClaimRepository::lock_content_hash_agent(
        &mut holder,
        &epigraph_crypto::ContentHasher::hash(own.as_bytes()),
        lock_holder,
    )
    .await
    .expect("hold the workflow's own claim");

    let (from_plan, from_doc, ()) = tokio::join!(
        try_ingest_workflow_as(&pool, &server, member, plan, tenancy(visibility, group)),
        async {
            until_waiting(&pool, 1).await;
            let viewer = Viewer::resolve(&pool, member).await.expect("viewer");
            let token = caller_token(member);
            do_ingest_document(&server, &viewer, &doc, Some(&token), choice)
                .await
                .map(|r| json_of(&r))
                .map_err(|e| e.message.to_string())
        },
        async {
            until_waiting(&pool, 2).await;
            holder.commit().await.expect("release");
        },
    );
    from_plan.expect("the workflow ingest succeeds");
    let from_doc = from_doc.expect("the document ingest succeeds");
    // The document may keep a node of its own: it credits only one that a
    // document ingest is known to have created.
    let author = if public {
        public_node(&pool, name).await
    } else {
        group_node(&pool, group, name).await
    };
    assert!(author.is_some());
    assert!(from_doc["authors"][0]["agent_id"].is_string(), "{from_doc}");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE content = $1")
        .bind(shared)
        .fetch_one(&pool)
        .await
        .expect("count");
    // A public atom resolves to the plan's row by its text; a private one is
    // the document's own, under an id derived from the document.
    let expected = if public { 1 } else { 2 };
    assert_eq!(rows, expected, "the rows of the shared claim");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_and_a_document_of_one_new_author_both_finish(pool: PgPool) {
    a_workflow_and_a_document_meet(pool, 3, true).await;
}

/// The same, private, when the document locks its agent instead of its claims.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_and_a_large_document_of_one_new_author_both_finish(pool: PgPool) {
    a_workflow_and_a_document_meet(
        pool,
        epigraph_db::ClaimRepository::MAX_PAIR_LOCKS_PER_AGENT + 1,
        false,
    )
    .await;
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

/// One public plan by `authors`, as `agent`; the agents that assert it.
async fn open_plan(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    (agent, group): (Uuid, Uuid),
    canonical: &str,
    authors: &[&str],
) -> Vec<Uuid> {
    ingest_workflow_as(
        pool,
        server,
        agent,
        workflow(canonical, 0, authors, &format!("{canonical} step")),
        tenancy("public", group),
    )
    .await
}

/// Public workflow authors whose names differ in any letter are different
/// nodes; one name is one node, across plans and within one.
#[sqlx::test(migrations = "../../migrations")]
async fn public_workflow_authors_of_different_names_are_different_nodes(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = fixture::seed_agent_with_group(&pool, "wf-open-names").await;
    let names = [
        "\u{738b}\u{5c0f}\u{660e}",
        "\u{5f20}\u{4f1f}",
        "Eva M\u{fc}ller",
        "Eva M\u{f6}ller",
        "Eva Mller",
    ];
    let mut nodes = Vec::new();
    for (n, name) in names.into_iter().enumerate() {
        let node = only(&open_plan(&pool, &server, who, &format!("wf-open-a{n}"), &[name]).await);
        let again = open_plan(&pool, &server, who, &format!("wf-open-b{n}"), &[name, name]).await;
        assert_eq!(again, [node], "{name}");
        assert_eq!(public_node(&pool, name).await, Some(node), "{name}");
        nodes.push(node);
    }
    nodes.sort_unstable();
    nodes.dedup();
    assert_eq!(nodes.len(), names.len());
    let together = open_plan(&pool, &server, who, "wf-open-all", &names).await;
    assert_eq!(together, nodes);
}

/// An agent somebody else made is not the author because it holds one of the
/// name's keys, whatever its name and kind say.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_workflow_credits_no_agent_it_did_not_make(pool: PgPool) {
    use epigraph_crypto::did_key::{did_key_for_author, group_author_key};
    let server = app_role_server(&pool).await;
    let who = fixture::seed_agent_with_group(&pool, "wf-open-held").await;
    for (n, (derived, own)) in [
        (Some("ed25519"), None),
        (Some("seed-derived"), None),
        (None, Some("ed25519")),
        (Some("ed25519"), Some("ed25519")),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("Held Name{n}");
        let mut held = Vec::new();
        for (key, kind) in [
            (did_key_for_author(None, &name).1, derived),
            (group_author_key(None, &name), own),
        ] {
            let Some(kind) = kind else { continue };
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO agents (public_key, display_name, key_kind) \
                 VALUES ($1, $2, $3) RETURNING id",
            )
            .bind(key.as_slice())
            .bind(&name)
            .bind(kind)
            .fetch_one(&pool)
            .await
            .expect("a holder");
            held.push(id);
        }
        let author = only(
            &open_plan(
                &pool,
                &server,
                who,
                &format!("wf-open-held-{n}"),
                &[&name, &name.to_uppercase()],
            )
            .await,
        );
        assert!(!held.contains(&author), "{name}");
        for id in held {
            assert_eq!(credited(&pool, id).await, [""; 0], "{name}");
        }
        let shown: (String, String) =
            sqlx::query_as("SELECT display_name, key_kind::text FROM agents WHERE id = $1")
                .bind(author)
                .fetch_one(&pool)
                .await
                .expect("the author");
        assert_eq!(shown, (name, "seed-derived".to_string()));
    }
}

/// One name is one public node, however many workflows name it and in turn or at
/// one time, also when agents somebody else made hold the name's keys.
#[sqlx::test(migrations = "../../migrations")]
async fn public_workflows_of_one_name_agree_on_one_node(pool: PgPool) {
    use epigraph_crypto::did_key::{did_key_for_author, group_author_key};
    let server = app_role_server(&pool).await;
    let who = fixture::seed_agent_with_group(&pool, "wf-open-one").await;
    for (n, (own, derived)) in [(false, false), (true, false), (true, true)]
        .into_iter()
        .enumerate()
    {
        let named = |what: &str| (what.to_string(), format!("Corin {what} Vale{n}"));
        let mut names = vec![named("Turn")];
        names.extend((0..5).map(|round| named(&format!("Once{round}"))));
        let mut held = Vec::new();
        for (_, name) in &names {
            for (key, taken) in [
                (group_author_key(None, name), own),
                (did_key_for_author(None, name).1, derived),
            ] {
                if !taken {
                    continue;
                }
                let id: Uuid = sqlx::query_scalar(
                    "INSERT INTO agents (public_key, display_name, key_kind) \
                     VALUES ($1, $2, 'ed25519') RETURNING id",
                )
                .bind(key.as_slice())
                .bind(name)
                .fetch_one(&pool)
                .await
                .expect("a holder");
                held.push(id);
            }
        }
        for (what, name) in &names {
            let plan = |k: usize| format!("wf-one-{n}-{what}-{k}");
            let mut nodes = Vec::new();
            if what == "Turn" {
                for k in 0..4 {
                    nodes.extend(open_plan(&pool, &server, who, &plan(k), &[name]).await);
                }
            } else {
                let plans = [plan(0), plan(1), plan(2)];
                let author = [name.as_str()];
                let (a, b, c) = tokio::join!(
                    open_plan(&pool, &server, who, &plans[0], &author),
                    open_plan(&pool, &server, who, &plans[1], &author),
                    open_plan(&pool, &server, who, &plans[2], &author),
                );
                nodes.extend([a, b, c].concat());
            }
            assert!(nodes.len() >= 3, "{name}: {nodes:?}");
            nodes.sort_unstable();
            nodes.dedup();
            let node = only(&nodes);
            assert!(!held.contains(&node), "{name}");
        }
    }
}

/// The public node an earlier workflow made under the derived key stays the
/// author, also after a rename. Each part of what shows that a workflow made it
/// is needed, and what is private counts for nobody, not even a member of its
/// group, as the caller is here.
#[sqlx::test(migrations = "../../migrations")]
async fn an_earlier_workflows_public_author_is_kept_by_its_marks(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = fixture::seed_agent_with_group(&pool, "wf-open-marks").await;
    let run = |sql: &'static str, node: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::raw_sql(&format!(
                "SET session_replication_role = replica; {}; RESET session_replication_role;",
                sql.replace("$1", &format!("'{node}'"))
                    .replace("$2", &who.1.to_string())
            ))
            .execute(&pool)
            .await
            .expect("change the marks");
        }
    };
    for (n, (what, sql, kept)) in [
        ("as it was made", "SELECT 1", true),
        (
            "renamed since",
            "UPDATE agents SET display_name = 'Quite Another' WHERE id = $1",
            true,
        ),
        (
            "of another name",
            "UPDATE agents SET display_name = 'Quite Another' WHERE id = $1; \
             UPDATE events SET payload = '{\"display_name\": \"Quite Another\"}' \
              WHERE actor_id = $1",
            false,
        ),
        (
            "registered at another time",
            "UPDATE events SET created_at = created_at + interval '1 microsecond' \
              WHERE actor_id = $1",
            false,
        ),
        (
            "never credited",
            "DELETE FROM edges WHERE source_id = $1 AND relationship = 'asserts'",
            false,
        ),
        (
            "credited by an edge no plan writes",
            "UPDATE edges SET properties = '{}' WHERE source_id = $1",
            false,
        ),
        (
            "credited in private only",
            "UPDATE edges SET visibility = 'group', owner_group_id = '$2' WHERE source_id = $1",
            false,
        ),
        (
            "of a workflow whose link to its claims is private",
            "UPDATE edges SET visibility = 'group', owner_group_id = '$2' \
              WHERE relationship = 'executes' AND target_id IN \
               (SELECT target_id FROM edges WHERE source_id = $1)",
            false,
        ),
        (
            "of a workflow that is private now",
            "UPDATE workflows SET visibility = 'group', owner_group_id = '$2' WHERE id IN \
               (SELECT x.source_id FROM edges x JOIN edges e ON e.target_id = x.target_id \
                 WHERE e.source_id = $1 AND x.relationship = 'executes')",
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("Marked Name{n}");
        let plan = |which: &str| format!("wf-open-marks-{which}-{n}");
        let node = only(&open_plan(&pool, &server, who, &plan("old"), &[&name]).await);
        store_under_the_derived_key(&pool, node, &name).await;
        run(sql, node).await;
        let next = only(&open_plan(&pool, &server, who, &plan("new"), &[&name]).await);
        assert_eq!(next == node, kept, "{what}");
        let later = only(&open_plan(&pool, &server, who, &plan("later"), &[&name]).await);
        assert_eq!(later, next, "{what}: one node from then on");
    }
}

/// A public document's author is the public workflow author of that name; a
/// private document's is not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_workflow_credits_a_public_documents_author(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = fixture::seed_agent_with_group(&pool, "wf-open-doc").await;
    for (n, (choice, shared)) in [
        (VisibilityChoice::Public, true),
        (VisibilityChoice::Private, false),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("Documented Name{n}");
        let doc = extraction(
            &format!("10.9999/wf-open-doc-{n}"),
            &format!("Open Author Paper {n}"),
            &[&name],
            &format!("Open author atom {n}"),
        );
        let author = ingest_as(&pool, &server, who.0, &doc, choice).await;
        let credited =
            only(&open_plan(&pool, &server, who, &format!("wf-open-doc-{n}"), &[&name]).await);
        assert_eq!(credited == author, shared, "{name}");
    }
}
