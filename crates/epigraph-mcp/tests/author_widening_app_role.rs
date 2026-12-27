//! A document's authors when its claims are published (migration 476, backlog
//! 34864fb5; docs/tenancy/papers-tenancy-followup.md part 10), measured on the
//! APPLICATION ROLE through the MCP tools: real ingests, `publicize_claims`,
//! `find_agent`, `get_agent`, `get_neighborhood`, `traverse`.
//!
//! Both server pools are `epigraph_app` (row security enforced). The harness
//! superuser seeds people and teams, reverts merges as the maintenance act
//! does, and reads rows back.
//!
//! The rules themselves (which node merges, what is kept and why, the exact
//! revert) are pinned in `epigraph-db/tests/author_widening_476.rs`.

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
use epigraph_mcp::types::{FindAgentParams, GetAgentParams, PublicizeClaimsParams};
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

const ORCID: &str = "0000-0002-1825-0097";

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS: nothing is shown");
    fixture::papers_default_to_an_open_licence(pool).await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x76; 32]).expect("signer");
    let embedder = epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None)
        .with_scoped_pool(scoped.clone())
        .with_generator(std::sync::Arc::new(|_text: &str| Ok(vec![0.01_f32; 1536])));
    EpiGraphMcpFull::new(plain, signer, embedder, /* read_only */ false).with_scoped_pool(scoped)
}

/// `person`'s own signed-in token.
fn token(person: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(person),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: vec!["claims:read".to_string(), "claims:write".to_string()],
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

/// A team with an admin, a plain member, somebody who is a member only by a
/// role they hold, and a stranger to it.
struct People {
    team: Uuid,
    admin: Uuid,
    member: Uuid,
    by_role: Uuid,
    stranger: Uuid,
}

async fn people(pool: &PgPool) -> People {
    let (admin, _) = fixture::seed_human_operator(pool, "awr-admin").await;
    let (member, _) = fixture::seed_human_operator(pool, "awr-member").await;
    let (by_role, _) = fixture::seed_human_operator(pool, "awr-role").await;
    let (stranger, _) = fixture::seed_human_operator(pool, "awr-stranger").await;
    let team = fixture::verb_team_group(pool, "author widening team", admin).await;
    fixture::verb_team_group_add(pool, team, member, "reader").await;
    let role = format!("role:awr-{}", Uuid::new_v4().simple());
    fixture::bind_new_role_to_group(pool, &role, team, "reader", false).await;
    fixture::grant_role_now(pool, &role, by_role).await;
    People {
        team,
        admin,
        member,
        by_role,
        stranger,
    }
}

async fn viewer(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("viewer")
}

/// A document `tag` with one atom, by `name` with `orcid`, ingested by
/// `person`; its first author's node.
async fn ingest(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    person: Uuid,
    tag: &str,
    (name, orcid): (&str, Option<&str>),
    choice: VisibilityChoice,
) -> Uuid {
    let mut author = serde_json::json!({ "name": name });
    if let Some(o) = orcid {
        author["orcid"] = o.into();
    }
    let extraction: DocumentExtraction = serde_json::from_value(serde_json::json!({
        "source": {"title": format!("Paper {tag}"), "doi": doi(tag), "source_type": "Paper",
                   "authors": [author]},
        "thesis": format!("Author widening thesis {tag}"),
        "thesis_derivation": "TopDown",
        "sections": [{"title": "S", "paragraphs": [{
            "text": format!("Author widening paragraph {tag}"),
            "atoms": [format!("Author widening atom {tag}")],
            "generality": [3], "confidence": 0.8
        }]}],
        "relationships": []
    }))
    .expect("extraction");
    let out = json_of(
        &do_ingest_document(
            server,
            &viewer(pool, person).await,
            &extraction,
            Some(&token(person)),
            choice,
        )
        .await
        .map_err(|e| e.message.to_string())
        .unwrap_or_else(|e| panic!("ingest {tag}: {e}")),
    );
    out["authors"][0]["agent_id"]
        .as_str()
        .unwrap_or_else(|| panic!("an author node: {out}"))
        .parse()
        .expect("uuid")
}

fn doi(tag: &str) -> String {
    format!("10.5555/author-widening-app-{tag}")
}

/// Every claim document `tag` asserts.
async fn claims_of(pool: &PgPool, tag: &str) -> Vec<Uuid> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT e.target_id FROM edges e JOIN papers p ON p.id = e.source_id \
          WHERE e.source_type = 'paper' AND e.target_type = 'claim' AND p.doi = $1",
    )
    .bind(doi(tag))
    .fetch_all(pool)
    .await
    .expect("claims");
    assert!(!ids.is_empty(), "CALIBRATION: {tag} asserts claims");
    ids
}

/// Every edge at `node`, in id order: its credits, which an act that
/// publishes them names.
async fn edges_at(pool: &PgPool, node: Uuid) -> Vec<Uuid> {
    let edges: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM edges WHERE $1 IN (source_id, target_id) ORDER BY id")
            .bind(node)
            .fetch_all(pool)
            .await
            .expect("the node's edges");
    assert!(!edges.is_empty(), "CALIBRATION: it is credited");
    edges
}

/// The agents in force as authors of document `tag`.
async fn authors_of(pool: &PgPool, tag: &str) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT e.source_id FROM edges e JOIN papers p ON p.id = e.target_id \
          WHERE e.source_type = 'agent' AND e.relationship = 'authored' \
            AND e.target_type = 'paper' AND e.valid_to IS NULL AND p.doi = $1",
    )
    .bind(doi(tag))
    .fetch_all(pool)
    .await
    .expect("authors")
}

async fn publicize(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    person: Uuid,
    tag: &str,
    dry_run: bool,
) -> Value {
    json_of(
        &tools::visibility::publicize_claims(
            server,
            &viewer(pool, person).await,
            PublicizeClaimsParams {
                claim_ids: claims_of(pool, tag)
                    .await
                    .iter()
                    .map(Uuid::to_string)
                    .collect(),
                reason: "ready to publish".to_string(),
                dry_run: Some(dry_run),
                ..Default::default()
            },
            Some(&token(person)),
        )
        .await
        .map_err(|e| e.message.to_string())
        .unwrap_or_else(|e| panic!("publicize {tag}: {e}")),
    )
}

/// `find_agent(name)` as `person`.
async fn find(pool: &PgPool, server: &EpiGraphMcpFull, person: Uuid, name: &str) -> Vec<Uuid> {
    let r = json_of(
        &tools::agent_lookup::find_agent(
            server,
            &viewer(pool, person).await,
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

/// `get_agent(id)` as `person`: the id the card is of, or the refusal with the
/// asked id masked.
async fn card(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    person: Uuid,
    id: Uuid,
) -> Result<Uuid, String> {
    tools::agent_lookup::get_agent(
        server,
        &viewer(pool, person).await,
        GetAgentParams {
            agent_id: id.to_string(),
        },
    )
    .await
    .map(|r| {
        json_of(&r)["id"]
            .as_str()
            .expect("id")
            .parse()
            .expect("uuid")
    })
    .map_err(|e| e.message.replace(&id.to_string(), "<id>"))
}

async fn revert_merge_of(pool: &PgPool, node: Uuid) {
    let _: Value = sqlx::query_scalar(
        "SELECT public.epigraph_revert_agent_merge(id, 'different_people') FROM agent_merges \
          WHERE merged_agent_id = $1 AND reverted_at IS NULL",
    )
    .bind(node)
    .fetch_one(pool)
    .await
    .expect("revert the merge");
}

/// Before the act the team finds the author, directly or by a role, and a
/// stranger is answered as for an unknown id. The dry run names the author
/// whose name would become public and changes nothing; the act reports the
/// same list; after it the stranger finds the author. Mutation: drop the
/// author step's call from `epigraph_widen_act_papers`, or return no authors
/// from the dry run.
#[sqlx::test(migrations = "../../migrations")]
async fn publishing_a_document_publishes_its_author(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let p = people(&pool).await;
    let name = "Quillon Vantasse-Oberlin";
    let team = VisibilityChoice::Team(Some(p.team));
    let node = ingest(&pool, &server, p.admin, "one", (name, None), team).await;

    let unknown = card(&pool, &server, p.stranger, Uuid::new_v4()).await;
    assert!(unknown.is_err());
    let hidden = |when: &'static str| {
        let (pool, server, unknown) = (&pool, &server, &unknown);
        async move {
            for person in [p.admin, p.member, p.by_role] {
                assert_eq!(find(pool, server, person, name).await, [node], "{when}");
                assert_eq!(card(pool, server, person, node).await, Ok(node), "{when}");
            }
            assert_eq!(
                find(pool, server, p.stranger, name).await,
                Vec::<Uuid>::new(),
                "{when}"
            );
            assert_eq!(
                &card(pool, server, p.stranger, node).await,
                unknown,
                "{when}: a hidden author answers as an unknown id"
            );
        }
    };
    hidden("before").await;

    let widened = serde_json::json!([
        {"agent_id": node, "outcome": "widened", "display_name": name,
         "edges_opened": edges_at(&pool, node).await}
    ]);
    let preview = publicize(&pool, &server, p.admin, "one", true).await;
    assert_eq!(preview["authors"], widened, "{preview}");
    assert_eq!(preview["changed"], false, "{preview}");
    hidden("after the dry run").await;

    let done = publicize(&pool, &server, p.admin, "one", false).await;
    assert_eq!(done["changed"], true, "{done}");
    assert_eq!(done["authors"], widened, "{done}");
    for person in [p.admin, p.member, p.by_role, p.stranger] {
        assert_eq!(find(&pool, &server, person, name).await, [node]);
        assert_eq!(card(&pool, &server, person, node).await, Ok(node));
    }
}

/// After a merge the old id answers with the author it was merged into, to
/// the team, and as an unknown id to a stranger, who could not read it before
/// either; nobody finds the merged record by name, and an ingest does not
/// offer it as a candidate. Mutations: drop `merged_into` from `get_agent`;
/// drop `NOT_MERGED_AWAY_SQL` from either query; answer the redirect without
/// the read check.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merged_author_answers_as_the_one_it_was_merged_into(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let p = people(&pool).await;
    let name = "Ysolde Marchbank-Tenaway";
    let who = (name, Some(ORCID));
    let team = VisibilityChoice::Team(Some(p.team));
    let public = ingest(
        &pool,
        &server,
        p.stranger,
        "open",
        who,
        VisibilityChoice::Public,
    )
    .await;
    let node = ingest(&pool, &server, p.admin, "private", who, team).await;
    assert_ne!(node, public, "CALIBRATION: the team has its own node");

    let edges = edges_at(&pool, node).await;
    let merged = serde_json::json!([
        {"agent_id": node, "outcome": "merged", "other_agent_id": public,
         "edges_opened": edges}
    ]);
    let preview = publicize(&pool, &server, p.admin, "private", true).await;
    assert_eq!(preview["authors"], merged, "{preview}");
    assert_eq!(card(&pool, &server, p.member, node).await, Ok(node));
    let done = publicize(&pool, &server, p.admin, "private", false).await;
    assert_eq!(done["authors"], merged, "{done}");
    assert_eq!(authors_of(&pool, "private").await, [public]);

    for person in [p.admin, p.member, p.by_role] {
        assert_eq!(card(&pool, &server, person, node).await, Ok(public));
        assert_eq!(find(&pool, &server, person, name).await, [public]);
    }
    assert_eq!(
        card(&pool, &server, p.stranger, node).await,
        card(&pool, &server, p.stranger, Uuid::new_v4()).await,
        "the old id tells a stranger nothing"
    );
    assert_eq!(find(&pool, &server, p.stranger, name).await, [public]);

    let mut conn = pool.acquire().await.expect("conn");
    let candidates = epigraph_db::AgentLookupRepository::exact_name_candidates(
        &mut conn,
        &[name.to_string()],
        &[Uuid::new_v4()],
        10,
    )
    .await
    .expect("candidates");
    assert_eq!(
        candidates[0]
            .0
            .iter()
            .map(|c| c.agent_id)
            .collect::<Vec<_>>(),
        [public],
        "a merged record is no candidate"
    );
    assert_eq!(candidates[0].1, 1, "nor counted");
}

/// `get_neighborhood` and `traverse` of `id`, as `person`.
async fn graph_of(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    person: Uuid,
    id: Uuid,
) -> (Value, Value) {
    let v = viewer(pool, person).await;
    let near = serde_json::from_value(serde_json::json!({"node_id": id, "limit": 200}));
    let walk = serde_json::from_value(serde_json::json!({"start_id": id, "limit": 100}));
    (
        json_of(
            &tools::graph::get_neighborhood(server, &v, near.expect("params"))
                .await
                .expect("get_neighborhood"),
        ),
        json_of(
            &tools::graph::traverse(server, &v, walk.expect("params"))
                .await
                .expect("traverse"),
        ),
    )
}

/// Both tools answer `person` about `id` as about an id that names nothing.
async fn assert_names_nothing(pool: &PgPool, server: &EpiGraphMcpFull, person: Uuid, id: Uuid) {
    let ghost = Uuid::new_v4();
    let (near, walk) = graph_of(pool, server, person, id).await;
    let as_ghost = |v: Value| v.to_string().replace(&id.to_string(), &ghost.to_string());
    let (near_ghost, walk_ghost) = graph_of(pool, server, person, ghost).await;
    assert_eq!(as_ghost(near), near_ghost.to_string());
    assert_eq!(as_ghost(walk), walk_ghost.to_string());
}

/// Both tools answer the old id of a merged author with the surviving record's
/// edges, naming the id asked for in `resolved_from`, to a caller who reads
/// both; to a stranger it names nothing; after the undo it answers for itself.
/// Mutation: drop `AgentRepository::merged_into` from either tool.
#[sqlx::test(migrations = "../../migrations")]
async fn the_graph_tools_follow_a_merged_authors_old_id(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let p = people(&pool).await;
    let who = ("Ysolde Marchbank-Tenaway", Some(ORCID));
    let team = VisibilityChoice::Team(Some(p.team));
    let open = VisibilityChoice::Public;
    let public = ingest(&pool, &server, p.stranger, "gopen", who, open).await;
    let node = ingest(&pool, &server, p.admin, "gown", who, team).await;
    let own = graph_of(&pool, &server, p.member, node).await;
    assert_eq!(own.0["node_id"], node.to_string());
    assert!(own.0.get("resolved_from").is_none(), "{}", own.0);
    publicize(&pool, &server, p.admin, "gown", false).await;

    for person in [p.admin, p.member, p.by_role] {
        let direct = graph_of(&pool, &server, person, public).await;
        let mut old = graph_of(&pool, &server, person, node).await;
        for (answer, asked) in [(&mut old.0, "node_id"), (&mut old.1, "start_id")] {
            let from = answer
                .as_object_mut()
                .expect("object")
                .remove("resolved_from");
            assert_eq!(from, Some(serde_json::json!(node)), "{answer}");
            assert_eq!(answer[asked], public.to_string());
        }
        assert_eq!(old, direct);
        assert!(direct.0["edge_count"].as_u64() > own.0["edge_count"].as_u64());
    }
    assert_names_nothing(&pool, &server, p.stranger, node).await;

    revert_merge_of(&pool, node).await;
    let again = graph_of(&pool, &server, p.member, node).await;
    assert_eq!(again.0["node_id"], node.to_string());
    assert!(again.0.get("resolved_from").is_none(), "{}", again.0);
    assert_eq!(again.0["edge_count"], own.0["edge_count"]);
}

/// A caller who reads the merged record but not the one it was merged into
/// learns of neither the merge nor the other record. Mutation: answer the
/// redirect without the read check.
#[sqlx::test(migrations = "../../migrations")]
async fn the_graph_tools_name_no_record_the_caller_cannot_read(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let p = people(&pool).await;
    let other = fixture::verb_team_group(&pool, "the other team", p.admin).await;
    let who = ("Ysolde Marchbank-Tenaway", None);
    let theirs = VisibilityChoice::Team(Some(other));
    let survivor = ingest(&pool, &server, p.admin, "gother", who, theirs).await;
    let bare: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind, scope_group_id, \
                             scoped_name_key) \
         VALUES (sha256('bare-row'), 'Y. Marchbank-Tenaway', 'seed-derived', $1, \
                 sha256('bare-key')) RETURNING id",
    )
    .bind(p.team)
    .fetch_one(&pool)
    .await
    .expect("the team's own record");
    sqlx::query("SELECT public.epigraph_merge_authors($1, $2, 'author_confirmed')")
        .bind(survivor)
        .bind(bare)
        .execute(&pool)
        .await
        .expect("merge");

    assert_names_nothing(&pool, &server, p.member, bare).await;
    assert_names_nothing(&pool, &server, p.stranger, bare).await;
    assert_eq!(card(&pool, &server, p.member, bare).await, Ok(bare));
    assert!(card(&pool, &server, p.member, survivor).await.is_err());
    let (near, _) = graph_of(&pool, &server, p.admin, bare).await;
    assert_eq!(
        near["node_id"],
        survivor.to_string(),
        "CONTROL: a reader of both"
    );
}

/// `find_agent` searches the ORCID on an agent's own record and not the one a
/// document gives for its author, and its descriptions say so. Mutation: the
/// earlier wording ("or by exact ORCID / ROR id").
#[sqlx::test(migrations = "../../migrations")]
async fn find_agent_says_which_orcid_it_searches(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let p = people(&pool).await;
    let name = "Ysolde Marchbank-Tenaway";
    let node = ingest(
        &pool,
        &server,
        p.stranger,
        "orcid",
        (name, Some(ORCID)),
        VisibilityChoice::Public,
    )
    .await;
    assert_eq!(find(&pool, &server, p.member, name).await, [node]);
    assert!(find(&pool, &server, p.member, ORCID).await.is_empty());
    sqlx::query("UPDATE agents SET orcid = $2 WHERE id = $1")
        .bind(node)
        .bind(ORCID)
        .execute(&pool)
        .await
        .expect("the record's own ORCID");
    assert_eq!(find(&pool, &server, p.member, ORCID).await, [node]);

    let tools = EpiGraphMcpFull::all_tools_json();
    let tool = tools
        .as_array()
        .expect("tools")
        .iter()
        .find(|t| t["name"] == "find_agent")
        .expect("find_agent");
    let described = tool["description"].as_str().expect("described");
    let param = tool["inputSchema"]["properties"]["name"]["description"]
        .as_str()
        .expect("name is described");
    assert!(
        described.contains("the ORCID a document gives for an author is not searched"),
        "{described}"
    );
    assert!(
        param.contains("on the agent's own record (not one a document gives for its author)"),
        "{param}"
    );
}

/// A merge that was reverted stays reverted through ordinary use: a new public
/// document goes to the public record, a new private one to the team's, the
/// document whose merge was reverted keeps its one author when ingested again,
/// and publishing another of the team's documents reports `kept_distinct`.
/// Mutations: drop the listed-ORCID rule from `ingest_author_nodes::find`
/// (the re-ingest then adds a second author); drop the kept-distinct check
/// from `epigraph_widen_act_authors`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reverted_merge_is_not_made_again(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let p = people(&pool).await;
    let who = ("Corvina Ashdown-Pell", Some(ORCID));
    let team = VisibilityChoice::Team(Some(p.team));
    let open = VisibilityChoice::Public;
    let public = ingest(&pool, &server, p.stranger, "r-open", who, open).await;
    let node = ingest(&pool, &server, p.admin, "r-one", who, team).await;
    publicize(&pool, &server, p.admin, "r-one", false).await;
    assert_eq!(authors_of(&pool, "r-one").await, [public]);
    revert_merge_of(&pool, node).await;
    assert_eq!(authors_of(&pool, "r-one").await, [node]);

    assert_eq!(
        ingest(&pool, &server, p.admin, "r-new-open", who, open).await,
        public,
        "a new public document goes to the public record"
    );
    assert_eq!(
        ingest(&pool, &server, p.admin, "r-two", who, team).await,
        node,
        "a new private one to the team's"
    );
    assert_eq!(
        ingest(&pool, &server, p.admin, "r-one", who, open).await,
        node,
        "the document that lists the team's record keeps it"
    );
    assert_eq!(authors_of(&pool, "r-one").await, [node], "one author still");

    let done = publicize(&pool, &server, p.admin, "r-two", false).await;
    assert_eq!(
        done["authors"],
        serde_json::json!([
            {"agent_id": node, "outcome": "kept", "why": "kept_distinct", "other_agent_id": public}
        ]),
        "{done}"
    );
    assert_eq!(authors_of(&pool, "r-two").await, [node]);
}

/// The organization a document's author is affiliated with, the group's own
/// node, is read by the team alone until the document is published, and by
/// everybody after. Mutation: leave organizations out of
/// `epigraph_author_widening_candidates`.
#[sqlx::test(migrations = "../../migrations")]
async fn publishing_a_document_publishes_its_authors_organization(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let p = people(&pool).await;
    let team = VisibilityChoice::Team(Some(p.team));
    let author = ingest(
        &pool,
        &server,
        p.admin,
        "org",
        ("Perrin Oakhollow", None),
        team,
    )
    .await;
    let org: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind, labels, scope_group_id, \
                             scoped_name_key) \
         VALUES (sha256('org-row'), 'org:wexcombe_institute', 'seed-derived', \
                 ARRAY['organization'], $1, sha256('org-key')) RETURNING id",
    )
    .bind(p.team)
    .fetch_one(&pool)
    .await
    .expect("the team's organization node");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'agent', 'AFFILIATED_WITH')",
    )
    .bind(author)
    .bind(org)
    .execute(&pool)
    .await
    .expect("affiliation");

    for person in [p.admin, p.member, p.by_role] {
        assert_eq!(card(&pool, &server, person, org).await, Ok(org));
    }
    assert!(card(&pool, &server, p.stranger, org).await.is_err());

    let done = publicize(&pool, &server, p.admin, "org", false).await;
    let outcomes: Vec<(&str, &str)> = done["authors"]
        .as_array()
        .expect("authors")
        .iter()
        .map(|a| {
            (
                a["agent_id"].as_str().expect("id"),
                a["outcome"].as_str().expect("outcome"),
            )
        })
        .collect();
    let (author, id) = (author.to_string(), org.to_string());
    assert_eq!(
        outcomes,
        [(author.as_str(), "widened"), (id.as_str(), "widened")]
    );
    for person in [p.admin, p.member, p.by_role, p.stranger] {
        assert_eq!(card(&pool, &server, person, org).await, Ok(org));
    }
}

/// An author record that changed while the act ran is a conflict that says to
/// retry; nothing moved, and the retry goes through.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_record_that_changed_meanwhile_answers_retry(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let p = people(&pool).await;
    let team = VisibilityChoice::Team(Some(p.team));
    let node = ingest(
        &pool,
        &server,
        p.admin,
        "retry",
        ("Ada Retried", None),
        team,
    )
    .await;
    // The unique violation a node of the same key raises when it was created
    // after the act had looked.
    sqlx::raw_sql(
        "CREATE FUNCTION public.test_taken() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'taken' USING ERRCODE = '23505', \
             CONSTRAINT = 'agents_scope_group_name_key'; END $$; \
         CREATE TRIGGER aaa_test_taken BEFORE UPDATE OF scope_group_id ON public.agents \
             FOR EACH ROW EXECUTE FUNCTION public.test_taken()",
    )
    .execute(&pool)
    .await
    .expect("the other node");
    let ids: Vec<String> = claims_of(&pool, "retry")
        .await
        .iter()
        .map(Uuid::to_string)
        .collect();
    let e = tools::visibility::publicize_claims(
        &server,
        &viewer(&pool, p.admin).await,
        PublicizeClaimsParams {
            claim_ids: ids,
            reason: "ready to publish".to_string(),
            dry_run: Some(false),
            ..Default::default()
        },
        Some(&token(p.admin)),
    )
    .await
    .expect_err("the act is refused");
    assert!(
        e.message.starts_with("AGM12: ") && e.message.contains("retry"),
        "{e:?}"
    );
    assert!(!e.message.contains(&node.to_string()), "{e:?}");
    let data = serde_json::to_value(&e.data).expect("data");
    assert_eq!(data["kind"], "conflict", "{e:?}");
    sqlx::query("DROP TRIGGER aaa_test_taken ON public.agents")
        .execute(&pool)
        .await
        .expect("drop");
    let done = publicize(&pool, &server, p.admin, "retry", false).await;
    assert_eq!(done["authors"][0]["outcome"], "widened", "{done}");
}

/// Migration 516: part of a document is published and taken back. The dry run
/// names the author that would be hidden and changes nothing; the act hides it
/// from a stranger; and the group's next document of that author is credited to
/// the same record, not to a second one. Taken back with a whole document, whose
/// record stays public, the author stays too. Mutation: drop the author step from
/// `epigraph_narrow_claims`, or the kept key from `epigraph_agent_scope_left`.
#[sqlx::test(migrations = "../../migrations")]
async fn taking_back_a_publication_hides_its_author(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let p = people(&pool).await;
    for (tag, name, orcid) in [
        ("back-n", "Quillon Vantasse-Oberlin", None),
        ("back-o", "Ysolde Marrentham", Some(ORCID)),
    ] {
        let team = VisibilityChoice::Team(Some(p.team));
        let node = ingest(&pool, &server, p.admin, tag, (name, orcid), team).await;
        let claim: Uuid = sqlx::query_scalar(
            "SELECT target_id FROM edges WHERE source_id = $1 AND target_type = 'claim' \
              ORDER BY target_id LIMIT 1",
        )
        .bind(node)
        .fetch_one(&pool)
        .await
        .expect("a claim credited to the author");
        let one = || vec![claim.to_string()];
        tools::visibility::publicize_claims(
            &server,
            &viewer(&pool, p.admin).await,
            PublicizeClaimsParams {
                claim_ids: one(),
                reason: "too early".to_string(),
                dry_run: Some(false),
                ..Default::default()
            },
            Some(&token(p.admin)),
        )
        .await
        .expect("publicize one claim");
        assert_eq!(find(&pool, &server, p.stranger, name).await, [node]);

        let hidden =
            serde_json::json!([{"agent_id": node, "outcome": "hidden", "display_name": name}]);
        let preview = narrow(&pool, &server, p.admin, one(), Some(true)).await;
        assert_eq!(preview["dry_run"], true, "{preview}");
        assert_eq!(preview["authors"], hidden, "{preview}");
        assert_eq!(find(&pool, &server, p.stranger, name).await, [node]);

        // As the act's own `undo` call says it: no `dry_run`.
        let done = narrow(&pool, &server, p.admin, one(), None).await;
        assert_eq!(done["dry_run"], false, "{done}");
        assert_eq!(done["authors"], hidden, "{done}");
        assert_eq!(
            find(&pool, &server, p.stranger, name).await,
            Vec::<Uuid>::new()
        );
        assert!(card(&pool, &server, p.stranger, node).await.is_err());
        assert_eq!(find(&pool, &server, p.member, name).await, [node]);

        let next = format!("{tag}-next");
        let team = VisibilityChoice::Team(Some(p.team));
        let again = ingest(&pool, &server, p.admin, &next, (name, orcid), team).await;
        assert_eq!(again, node, "the group's record of {name}");

        publicize(&pool, &server, p.admin, &next, false).await;
        let all: Vec<String> = claims_of(&pool, &next)
            .await
            .iter()
            .map(Uuid::to_string)
            .collect();
        let done = narrow(&pool, &server, p.admin, all, None).await;
        assert_eq!(
            done["authors"],
            serde_json::json!([{"agent_id": node, "outcome": "kept", "why": "still_named",
                                "display_name": name}]),
            "the document is still public: {done}"
        );
    }
}

/// `narrow_claims(to: group)` as `person`.
async fn narrow(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    person: Uuid,
    claim_ids: Vec<String>,
    dry_run: Option<bool>,
) -> Value {
    json_of(
        &tools::visibility::narrow_claims(
            server,
            &viewer(pool, person).await,
            epigraph_mcp::types::NarrowClaimsParams {
                claim_ids,
                workflow_ids: Vec::new(),
                to: "group".to_string(),
                reason: (dry_run != Some(true)).then(|| "not yet".to_string()),
                dry_run,
            },
            Some(&token(person)),
        )
        .await
        .map_err(|e| e.message.to_string())
        .unwrap_or_else(|e| panic!("narrow: {e}")),
    )
}

/// `narrow_claims`' parameters before `dry_run` existed, as every server of that
/// time reads them: a rehearsal, which leaves the reason out, is refused there. This
/// server refuses a rehearsal with a reason, an act without one, and a field it does
/// not know, and nothing changes.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rehearsal_leaves_the_reason_out(pool: PgPool) {
    #[derive(Debug, Default, serde::Deserialize)]
    #[allow(dead_code)]
    struct Before {
        claim_ids: Vec<String>,
        to: String,
        reason: String,
    }
    let (person, group) = fixture::seed_human_operator(&pool, "mcp-reh").await;
    let claim = fixture::seed_group_claim(&pool, person, group, "early").await;
    let args = serde_json::json!({"claim_ids": [claim], "to": "group", "dry_run": true});
    let e = serde_json::from_value::<Before>(args.clone()).expect_err("refused");
    assert!(e.to_string().contains("missing field `reason`"), "{e}");

    let server = app_role_server(&pool).await;
    let mut with_reason = args.clone();
    with_reason["reason"] = serde_json::json!("not yet");
    let mut neither = args.clone();
    neither["dry_run"] = serde_json::json!(false);
    for bad in [with_reason, neither] {
        let params: epigraph_mcp::types::NarrowClaimsParams =
            serde_json::from_value(bad).expect("known fields");
        let e = tools::visibility::narrow_claims(
            &server,
            &viewer(&pool, person).await,
            params,
            Some(&token(person)),
        )
        .await
        .expect_err("refused");
        assert!(e.message.contains("reason"), "{}", e.message);
    }
    let mut unknown = args;
    unknown["dryrun"] = serde_json::json!(true);
    let e = serde_json::from_value::<epigraph_mcp::types::NarrowClaimsParams>(unknown)
        .expect_err("unknown field");
    assert!(e.to_string().contains("dryrun"), "{e}");
}
