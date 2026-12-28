//! A document's authors are matched on ORCID, and never across spellings of a
//! name (backlog def105f5): measured on the APPLICATION ROLE through the MCP
//! ingest surfaces.
//!
//! The harness superuser only seeds agents, puts rows in the state an earlier
//! version left them in, and reads rows back.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::VisibilityChoice;
use epigraph_crypto::AgentSigner;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use epigraph_mcp::types::{
    GetAgentParams, GetNeighborhoodParams, IngestDocumentInlineParams, IngestDocumentSpineParams,
    IngestWorkflowParams, PatchEdgeParams, QueryPaperParams, TraverseParams,
};
use rmcp::model::CallToolResult;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// ORCID's own documentation samples (valid checksums, no real authorship).
const ORCID_A: &str = "0000-0002-1825-0097";
const ORCID_B: &str = "0000-0001-5109-3700";
const ORCID_X: &str = "0000-0002-1694-233X";

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    fixture::papers_default_to_an_open_licence(pool).await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let embedder = McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(plain, AgentSigner::generate(), embedder, false).with_scoped_pool(scoped)
}

/// The operator `ingest-document` CLI's server: a maintenance pool.
fn operator_server(pool: &PgPool) -> EpiGraphMcpFull {
    let embedder = McpEmbedder::new(pool.clone(), None).on_a_privileged_pool("test: operator CLI");
    EpiGraphMcpFull::new(pool.clone(), AgentSigner::generate(), embedder, false)
        .on_a_privileged_pool("test: operator CLI")
}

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

fn doc(doi: &str, authors: Value) -> DocumentExtraction {
    serde_json::from_value(json!({
        "source": {"title": format!("Author ORCID {doi}"), "doi": doi,
                   "source_type": "Paper", "authors": authors},
        "thesis": format!("Thesis of {doi}"),
        "thesis_derivation": "TopDown",
        "sections": [{"title": "S", "paragraphs": [{
            "text": format!("Paragraph of {doi}."),
            "atoms": [format!("Atom of {doi}.")],
            "generality": [3], "confidence": 0.8
        }]}],
        "relationships": []
    }))
    .expect("extraction parses")
}

fn text(r: &CallToolResult) -> Value {
    let t = &r.content.first().expect("content").as_text().expect("text");
    serde_json::from_str(&t.text).expect("JSON response")
}

/// Ingest as `agent` (its own token and viewer), in the request.
async fn try_ingest(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    extraction: &DocumentExtraction,
    choice: VisibilityChoice,
) -> Result<Value, String> {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    let token = caller_token(agent);
    do_ingest_document(server, &viewer, extraction, Some(&token), choice)
        .await
        .map(|r| text(&r))
        .map_err(|e| e.message.to_string())
}

/// The `authors` report of a public ingest that succeeds.
async fn ingest(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    doi: &str,
    authors: Value,
) -> Vec<Value> {
    let out = try_ingest(
        pool,
        server,
        agent,
        &doc(doi, authors),
        VisibilityChoice::Public,
    )
    .await
    .expect("ingest");
    out["authors"].as_array().expect("authors").clone()
}

fn node(report: &Value) -> Uuid {
    report["agent_id"]
        .as_str()
        .unwrap_or_else(|| panic!("an author node: {report}"))
        .parse()
        .expect("uuid")
}

async fn agent(pool: &PgPool, label: &str) -> Uuid {
    fixture::seed_agent_with_group(pool, label).await.0
}

async fn count(pool: &PgPool, sql: &str, doi: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(doi)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// `(authored in force, asserts in force)` of `agent` on the document.
async fn credit(pool: &PgPool, agent: Uuid, doi: &str) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM edges e JOIN papers p ON p.id = e.target_id \
                  WHERE e.source_id = $1 AND e.relationship = 'authored' AND p.doi = $2 \
                    AND (e.valid_to IS NULL OR e.valid_to > now())), \
                (SELECT count(DISTINCT a.target_id) FROM edges a \
                  WHERE a.source_id = $1 AND a.source_type = 'agent' \
                    AND a.relationship = 'asserts' \
                    AND (a.valid_to IS NULL OR a.valid_to > now()) \
                    AND EXISTS (SELECT 1 FROM edges pc JOIN papers p ON p.id = pc.source_id \
                                 WHERE p.doi = $2 AND pc.relationship = 'asserts' \
                                   AND pc.target_id = a.target_id))",
    )
    .bind(agent)
    .bind(doi)
    .fetch_one(pool)
    .await
    .expect("credit")
}

/// Every row an ingest can add: agents, edges, claims.
async fn rows(pool: &PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM agents), (SELECT count(*) FROM edges), \
                (SELECT count(*) FROM claims)",
    )
    .fetch_one(pool)
    .await
    .expect("rows")
}

/// Put the harness's edits of ingest-written rows past their guards.
async fn as_history(pool: &PgPool, sql: &str, id: Uuid) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("replica role");
    let n = sqlx::query(sql)
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect("history")
        .rows_affected();
    assert!(n > 0, "CALIBRATION: the history edit touched a row");
    tx.commit().await.expect("commit");
}

/// `node`'s authorship as an ingest from before the author records wrote it.
async fn without_record(pool: &PgPool, node: Uuid) {
    as_history(
        pool,
        "UPDATE edges SET properties = jsonb_set(properties, '{ingest_written}', \
                (properties -> 'ingest_written') \
                  - 'author_name' - 'author_orcid' - 'author_spelling') \
          WHERE source_id = $1 AND relationship = 'authored'",
        node,
    )
    .await;
    as_history(
        pool,
        "UPDATE agents SET key_kind = 'ed25519' WHERE id = $1",
        node,
    )
    .await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn one_orcid_is_one_author_whatever_the_spelling_and_the_ingester(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (one, two) = (agent(&pool, "orcid-a").await, agent(&pool, "orcid-b").await);
    let (doi1, doi2) = ("10.9999/orcid-one-1", "10.9999/orcid-one-2");

    let first = ingest(
        &pool,
        &server,
        one,
        doi1,
        json!([{"name": "Ada Quill", "orcid": format!("https://orcid.org/{ORCID_X}")}]),
    )
    .await;
    let report = &first[0];
    assert_eq!(report["action"], "created_orcid", "{report}");
    assert_eq!(report["status"], "created", "{report}");
    assert_eq!(report["attribution"], "orcid", "{report}");
    assert_eq!(report["orcid"], ORCID_X, "{report}");
    assert_eq!(report["asserts_claims"], true, "{report}");

    // Another ingester, another spelling, no dashes, a lower-case x.
    let second = ingest(
        &pool,
        &server,
        two,
        doi2,
        json!([{"name": "QUILL, A. B.", "orcid": "000000021694233x"}]),
    )
    .await;
    assert_eq!(node(&second[0]), node(report), "one ORCID, one author");
    assert_eq!(second[0]["action"], "reused_orcid", "{:?}", second[0]);
    for doi in [doi1, doi2] {
        let (authored, asserts) = credit(&pool, node(report), doi).await;
        assert_eq!(authored, 1, "{doi}");
        assert!(asserts > 0, "{doi}: the author asserts the claims");
    }

    // The node is an identifier: `seed-derived`, no ORCID stated on it, and
    // read as an ingest author.
    let (kind, stated): (String, Option<String>) =
        sqlx::query_as("SELECT key_kind, orcid FROM agents WHERE id = $1")
            .bind(node(report))
            .fetch_one(&pool)
            .await
            .expect("node");
    assert_eq!((kind.as_str(), stated), ("seed-derived", None));
    let viewer = fixture::public_viewer(&pool).await;
    let card = text(
        &tools::agent_lookup::get_agent(
            &server,
            &viewer,
            GetAgentParams {
                agent_id: node(report).to_string(),
            },
        )
        .await
        .expect("card"),
    );
    assert_eq!(card["kind"], "ingest_author", "{card}");

    // An identical re-run changes nothing.
    let before = rows(&pool).await;
    let again = ingest(
        &pool,
        &server,
        two,
        doi2,
        json!([{"name": "QUILL, A. B.", "orcid": "000000021694233x"}]),
    )
    .await;
    assert_eq!(node(&again[0]), node(report));
    assert_eq!(rows(&pool).await, before, "an identical re-run adds no row");
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_orcids_are_two_authors_whatever_the_names(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-two").await;
    let doi = "10.9999/orcid-two";
    let authors = json!([
        {"name": "Wei Zhang", "orcid": ORCID_A},
        {"name": "Wei Zhang", "orcid": ORCID_B},
        {"name": "Wei Zhang"},
    ]);
    let r = ingest(&pool, &server, who, doi, authors.clone()).await;
    let (a, b, by_name) = (node(&r[0]), node(&r[1]), node(&r[2]));
    assert_ne!(a, b, "two ORCIDs, two authors");
    assert!(
        by_name != a && by_name != b,
        "a name alone is not an author known by ORCID: {r:?}"
    );
    assert_eq!(r[2]["action"], "created_name_key", "{:?}", r[2]);
    for id in [a, b, by_name] {
        assert_eq!(credit(&pool, id, doi).await.0, 1);
    }

    let before = rows(&pool).await;
    let again = ingest(&pool, &server, who, doi, authors).await;
    assert_eq!(again.iter().map(node).collect::<Vec<_>>(), [a, b, by_name]);
    assert_eq!(rows(&pool).await, before, "an identical re-run adds no row");

    // The next document naming only the name is still nobody's ORCID.
    let next = ingest(
        &pool,
        &server,
        who,
        "10.9999/orcid-two-next",
        json!([{"name": "Wei Zhang"}]),
    )
    .await;
    assert_eq!(node(&next[0]), by_name, "{next:?}");
    assert_eq!(next[0]["action"], "reused_name_key", "{next:?}");
}

/// An entry that gives only a name keeps the author this ingester matched on
/// an ORCID while that is the one author, and the one entry, of the name. With
/// an author this ingester lists by name, or more entries than authors, it is
/// an author known by name, whatever the position.
#[sqlx::test(migrations = "../../migrations")]
async fn a_name_only_entry_keeps_an_orcid_author_only_when_no_other_has_the_name(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-keep").await;
    let a = json!({"name": "Wei Zhang", "orcid": ORCID_A});
    let b = json!({"name": "Wei Zhang", "orcid": ORCID_B});
    let by_name = json!({"name": "Wei Zhang"});
    let li = json!({"name": "Li Orme"});
    let seed = ingest(&pool, &server, who, "10.9999/orcid-keep-seed", json!([a])).await;
    let node_a = node(&seed[0]);
    let attached = json!({"name": "Wei Zhang", "agent_id": node_a.to_string()});

    for (n, first, then, entry, kept) in [
        // The name's one entry and one author, wherever it stands.
        (1, json!([a]), json!([by_name]), 0, true),
        (2, json!([a]), json!([li, by_name]), 1, true),
        // A name-only author of the name is listed.
        (3, json!([by_name, a]), json!([by_name, b]), 0, false),
        (4, json!([a, by_name]), json!([by_name]), 0, false),
        // A second entry of the name.
        (5, json!([a]), json!([by_name, b]), 0, false),
        (
            6,
            json!([a]),
            json!([by_name, {"name": "wei zhang"}]),
            0,
            false,
        ),
        // The ORCID's author, attached by its id.
        (7, json!([attached]), json!([by_name, b]), 0, false),
    ] {
        let doi = format!("10.9999/orcid-keep-{n}");
        let was = ingest(&pool, &server, who, &doi, first).await;
        let had = credit(&pool, node_a, &doi).await;
        let now = ingest(&pool, &server, who, &doi, then).await;
        let report = &now[entry];
        if kept {
            assert_eq!(node(report), node_a, "case {n}: {report}");
            assert_eq!(report["action"], "kept_orcid", "case {n}: {report}");
            continue;
        }
        assert_ne!(node(report), node_a, "case {n}: {report}");
        assert_eq!(report["attribution"], "name_derived", "case {n}: {report}");
        assert!(report.get("orcid").is_none(), "case {n}: {report}");
        assert_eq!(credit(&pool, node_a, &doi).await, had, "case {n}");
        assert!(
            report["also_at_position"]
                .as_array()
                .is_some_and(|l| l.contains(&json!(node_a.to_string()))),
            "case {n}: the other author is reported: {report}"
        );
        if n == 3 {
            assert_eq!(node(report), node(&was[0]), "the listed name-only author");
        }
    }
}

/// Every author the document lists, in id order.
async fn authors_of(pool: &PgPool, doi: &str) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT DISTINCT e.source_id FROM edges e JOIN papers p ON p.id = e.target_id \
          WHERE e.relationship = 'authored' AND p.doi = $1 \
            AND (e.valid_to IS NULL OR e.valid_to > now()) ORDER BY 1",
    )
    .bind(doi)
    .fetch_all(pool)
    .await
    .expect("authors")
}

/// Re-ingest `doi` with one more atom, so what the run credits shows.
async fn ingest_more(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    who: Uuid,
    doi: &str,
    authors: Value,
    atom: &str,
) -> Vec<Value> {
    let mut extraction = doc(doi, authors);
    extraction.sections[0].paragraphs[0]
        .atoms
        .push(format!("{atom} of {doi}."));
    extraction.sections[0].paragraphs[0].generality.push(3);
    let out = try_ingest(pool, server, who, &extraction, VisibilityChoice::Public)
        .await
        .expect("ingest");
    out["authors"].as_array().expect("authors").clone()
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

/// Case, spacing and ASCII punctuation do not make another name: the author
/// this ingester gave stays the only one, and the first document still ingests.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_given_earlier_is_kept_whatever_the_case_and_spacing(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-respelled").await;
    for (n, given, action) in [
        (
            1,
            json!({"name": "Lena Orr", "orcid": ORCID_A}),
            "kept_orcid",
        ),
        (
            2,
            json!({"name": "Lena Orr", "agent_id": who.to_string()}),
            "kept_attached",
        ),
    ] {
        let doi = format!("10.9999/orcid-respelled-{n}");
        let first = ingest(&pool, &server, who, &doi, json!([given])).await;
        let author = node(&first[0]);
        for (m, name) in ["lena  orr", "LENA ORR.", " Lena Orr"].iter().enumerate() {
            let had = credit(&pool, author, &doi).await;
            let again = ingest_more(
                &pool,
                &server,
                who,
                &doi,
                json!([{"name": name}]),
                &format!("New atom {m}"),
            )
            .await;
            assert_eq!(again[0]["action"], action, "{name:?}: {again:?}");
            assert_eq!(node(&again[0]), author, "{name:?}: {again:?}");
            let has = credit(&pool, author, &doi).await;
            assert_eq!(has.0, 1, "{name:?}");
            assert!(has.1 > had.1, "{name:?}: the new atom is credited");
            assert_eq!(authors_of(&pool, &doi).await, vec![author], "{name:?}");
        }
        let original = ingest(&pool, &server, who, &doi, json!([given])).await;
        assert_eq!(node(&original[0]), author, "{original:?}");
        assert_eq!(authors_of(&pool, &doi).await, vec![author]);
    }
}

/// Several authors were given for one name, one of them at least by
/// `agent_id`: a later entry that gives only the name says which of them it
/// means by no spelling, not even the exact one. The one at its position is
/// shown, nobody is credited, and the first document still ingests.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_given_for_a_name_others_share_is_not_told_by_the_spelling(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-two-spellings").await;
    let other = agent(&pool, "orcid-two-spellings-b").await;
    let li = json!({"name": "Li Orme"});
    let by_name = json!({"name": "Wei Zhang"});
    let lower = json!({"name": "wei zhang"});
    // The ingester's own entry: it is credited whenever it is the one meant.
    let x = json!({"name": "Wei Zhang", "agent_id": who.to_string()});
    let y = json!({"name": "Wei Zhang", "agent_id": other.to_string()});
    let y_lower = json!({"name": "wei zhang", "agent_id": other.to_string()});
    let b = json!({"name": "Wei Zhang", "orcid": ORCID_B});

    // The later list, and the entry of the first one each stands for.
    for (n, first, then, shown) in [
        (1, json!([x, b]), json!([li, by_name]), vec![(1, 1)]),
        (2, json!([x, b]), json!([by_name]), vec![(0, 0)]),
        (3, json!([x, y]), json!([by_name]), vec![(0, 0)]),
        (4, json!([y, x]), json!([by_name]), vec![(0, 0)]),
        (
            5,
            json!([x, y_lower]),
            json!([{"name": "WEI ZHANG"}]),
            vec![(0, 0)],
        ),
        (
            6,
            json!([x, y_lower]),
            json!([lower, by_name]),
            vec![(0, 0), (1, 1)],
        ),
    ] {
        let doi = format!("10.9999/orcid-two-spellings-{n}");
        let given = ingest(&pool, &server, who, &doi, first.clone()).await;
        let given = [node(&given[0]), node(&given[1])];
        let had = [
            credit(&pool, given[0], &doi).await,
            credit(&pool, given[1], &doi).await,
        ];
        for run in 0..2 {
            let now = ingest_more(&pool, &server, who, &doi, then.clone(), "New atom").await;
            for (entry, author) in &shown {
                let report = &now[*entry];
                assert_eq!(node(report), given[*author], "case {n} run {run}: {now:?}");
                assert_eq!(report["action"], "kept_ambiguous", "case {n}: {report}");
                assert_eq!(report["asserts_claims"], false, "case {n}: {report}");
                let how = match node(report) {
                    id if id == who => "caller",
                    id if id == other => "pending_countersign",
                    _ => "orcid",
                };
                assert_eq!(report["attribution"], how, "case {n}: {report}");
            }
            for i in 0..2 {
                let has = credit(&pool, given[i], &doi).await;
                assert_eq!(has, had[i], "case {n} run {run}: nothing new");
            }
        }
        let mut listed = authors_of(&pool, &doi).await;
        listed.retain(|id| !given.contains(id));
        let new = usize::from(then.as_array().expect("list").contains(&li));
        assert_eq!(listed.len(), new, "case {n}: no other author of the name");
        let again = ingest(&pool, &server, who, &doi, first).await;
        assert_eq!([node(&again[0]), node(&again[1])], given, "case {n}");
    }
}

/// Two ORCID authors share a name and a later run gives only the name: the
/// document keeps its two authors, neither is credited with what is new, and
/// the first document still ingests.
#[sqlx::test(migrations = "../../migrations")]
async fn a_name_two_orcid_authors_share_adds_no_author_and_credits_neither(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-shared-name").await;
    let a = json!({"name": "Wei Zhang", "orcid": ORCID_A});
    let b = json!({"name": "Wei Zhang", "orcid": ORCID_B});
    let li = json!({"name": "Li Orme"});
    let by_name = json!({"name": "Wei Zhang"});
    let seed = json!([a, b]);
    let seeded = ingest(&pool, &server, who, "10.9999/orcid-shared-seed", seed).await;
    let (node_a, node_b) = (node(&seeded[0]), node(&seeded[1]));
    let by_id = |id: Uuid| json!({"name": "Wei Zhang", "agent_id": id.to_string()});

    // The entries of the later run, and the author each stands for.
    for (n, first, then, shown) in [
        (1, json!([a, b]), json!([by_name]), vec![(0, node_a)]),
        (2, json!([a, b]), json!([li, by_name]), vec![(1, node_b)]),
        (
            3,
            json!([a, b]),
            json!([li, li, by_name]),
            vec![(2, node_a)],
        ),
        (
            4,
            json!([a, b]),
            json!([by_name, {"name": "wei  zhang"}]),
            vec![(0, node_a), (1, node_b)],
        ),
        // One of the two is given: the other entry is not that one, wherever
        // it stands.
        (5, json!([a, b]), json!([by_name, a]), vec![(0, node_b)]),
        (
            6,
            json!([by_id(node_a), by_id(node_b)]),
            json!([by_name, a]),
            vec![(0, node_b)],
        ),
        (
            7,
            json!([by_id(node_a), by_id(node_b)]),
            json!([by_name]),
            vec![(0, node_a)],
        ),
    ] {
        let doi = format!("10.9999/orcid-shared-{n}");
        ingest(&pool, &server, who, &doi, first.clone()).await;
        let had = authors_of(&pool, &doi).await;
        assert_eq!(had, sorted(vec![node_a, node_b]), "case {n}");
        let credits = [
            credit(&pool, node_a, &doi).await,
            credit(&pool, node_b, &doi).await,
        ];
        let lists_li = then.as_array().expect("list").contains(&li);
        for run in 0..2 {
            let now = ingest_more(&pool, &server, who, &doi, then.clone(), "New atom").await;
            for (entry, author) in &shown {
                let report = &now[*entry];
                assert_eq!(node(report), *author, "case {n} run {run}: {report}");
                assert_eq!(report["action"], "kept_ambiguous", "case {n}: {report}");
                assert_eq!(report["asserts_claims"], false, "case {n}: {report}");
                assert!(report.get("orcid").is_none(), "case {n}: {report}");
                let by_agent_id = first[0].get("agent_id").is_some();
                let (how, by) = if by_agent_id {
                    ("pending_countersign", json!(who.to_string()))
                } else {
                    ("orcid", Value::Null)
                };
                assert_eq!(report["attribution"], how, "case {n}: {report}");
                assert_eq!(report["pending_ingested_by"], by, "case {n}: {report}");
                let i = usize::from(*author == node_b);
                assert_eq!(
                    credit(&pool, *author, &doi).await,
                    credits[i],
                    "case {n}: nothing new"
                );
                let other = if i == 0 { node_b } else { node_a };
                assert!(
                    report["also_at_position"]
                        .as_array()
                        .is_some_and(|l| l.contains(&json!(other.to_string()))),
                    "case {n}: the other author is reported: {report}"
                );
            }
        }
        let mut now = authors_of(&pool, &doi).await;
        if lists_li {
            assert_eq!(now.len(), 3, "case {n}: the two and Li Orme");
            now.retain(|id| had.contains(id));
        }
        assert_eq!(now, had, "case {n}: no other author");
        let original = ingest(&pool, &server, who, &doi, first).await;
        assert_eq!(
            (node(&original[0]), node(&original[1])),
            (node_a, node_b),
            "case {n}"
        );
    }
}

/// An author another entry of the same list names, by ORCID and under another
/// spelling, is not one a name-only entry can be: the list ingests, and the
/// same list again gives the same authors.
#[sqlx::test(migrations = "../../migrations")]
async fn a_name_only_entry_is_never_the_author_another_entry_names(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-named-elsewhere").await;
    let a = json!({"name": "Wei Zhang", "orcid": ORCID_A});
    let b = json!({"name": "Wei Zhang", "orcid": ORCID_B});
    let a_respelled = json!({"name": "W. Zhang", "orcid": ORCID_A});
    let by_name = json!({"name": "Wei Zhang"});
    let doi = "10.9999/orcid-named-seed";
    let seeded = ingest(&pool, &server, who, doi, json!([a, b])).await;
    let given = [node(&seeded[0]), node(&seeded[1])];
    let a_by_id = json!({"name": "Wei Zhang", "agent_id": given[0].to_string()});

    for (n, first, then) in [
        // Two entries, and one of the two authors is named by the third.
        (1, json!([a, b]), json!([by_name, by_name, a_respelled])),
        // The one author of the name is named by the other entry.
        (
            2,
            json!([a_by_id]),
            json!([{"name": "wei  zhang"}, a_respelled]),
        ),
    ] {
        let doi = format!("10.9999/orcid-named-{n}");
        ingest(&pool, &server, who, &doi, first).await;
        let had = credit(&pool, given[1], &doi).await;
        let mut runs = Vec::new();
        for run in 0..2 {
            let now = ingest_more(&pool, &server, who, &doi, then.clone(), "New atom").await;
            let (named, others) = now.split_last().expect("entries");
            assert_eq!(node(named), given[0], "case {n} run {run}: {now:?}");
            for report in others {
                assert!(
                    !given.contains(&node(report)),
                    "case {n} run {run}: {now:?}"
                );
                assert_eq!(report["attribution"], "name_derived", "case {n}: {report}");
            }
            assert_eq!(credit(&pool, given[1], &doi).await, had, "case {n}");
            let nodes: Vec<Uuid> = now.iter().map(node).collect();
            runs.push((nodes, authors_of(&pool, &doi).await));
        }
        assert_eq!(
            runs[0], runs[1],
            "case {n}: a re-run gives the same authors"
        );
    }
}

/// Another ingester's name-only entry says nothing about this one's: the
/// ORCID author it gave stays its author, whoever ingested first.
#[sqlx::test(migrations = "../../migrations")]
async fn another_ingesters_name_only_entry_does_not_change_a_re_run(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-own-a").await;
    let other = agent(&pool, "orcid-own-b").await;
    let given = json!([{"name": "Ines Hoff", "orcid": ORCID_A}]);
    let by_name = json!([{"name": "Ines Hoff"}]);
    for (n, other_first) in [(1, false), (2, true)] {
        let doi = format!("10.9999/orcid-own-{n}");
        let (mine, theirs) = if other_first {
            let theirs = ingest(&pool, &server, other, &doi, by_name.clone()).await;
            let mine = ingest(&pool, &server, who, &doi, given.clone()).await;
            (node(&mine[0]), node(&theirs[0]))
        } else {
            let mine = ingest(&pool, &server, who, &doi, given.clone()).await;
            let theirs = ingest(&pool, &server, other, &doi, by_name.clone()).await;
            (node(&mine[0]), node(&theirs[0]))
        };
        assert_ne!(mine, theirs, "case {n}: a name is no proof");
        let had = (
            credit(&pool, mine, &doi).await,
            credit(&pool, theirs, &doi).await,
        );
        let again = ingest_more(&pool, &server, who, &doi, by_name.clone(), "New atom").await;
        assert_eq!(again[0]["action"], "kept_orcid", "case {n}: {again:?}");
        assert_eq!(node(&again[0]), mine, "case {n}: {again:?}");
        assert!(credit(&pool, mine, &doi).await.1 > had.0 .1, "case {n}");
        assert_eq!(credit(&pool, theirs, &doi).await, had.1, "case {n}");

        // The other ingester's re-run is still its own author.
        let own = ingest(&pool, &server, other, &doi, by_name.clone()).await;
        assert_eq!(node(&own[0]), theirs, "case {n}: {own:?}");
        let original = ingest(&pool, &server, who, &doi, given.clone()).await;
        assert_eq!(node(&original[0]), mine, "case {n}: {original:?}");
        assert_eq!(
            authors_of(&pool, &doi).await,
            sorted(vec![mine, theirs]),
            "case {n}"
        );
    }
}

/// A listed author whose row does not say who ingested it may be this
/// ingester's own, so it counts: beside it a name-only entry is not taken for
/// the ORCID author, who is credited again once the ORCID is given.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_of_an_unrecorded_ingester_counts_for_the_name(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-unrecorded-a").await;
    let other = agent(&pool, "orcid-unrecorded-b").await;
    let doi = "10.9999/orcid-unrecorded";
    let given = json!([{"name": "Ines Hoff", "orcid": ORCID_A}]);
    let by_name = json!([{"name": "Ines Hoff"}]);
    let theirs = node(&ingest(&pool, &server, other, doi, by_name.clone()).await[0]);
    let mine = node(&ingest(&pool, &server, who, doi, given.clone()).await[0]);
    assert_ne!(mine, theirs);
    as_history(
        &pool,
        "UPDATE edges SET properties = properties - 'ingest_written' \
          WHERE source_id = $1 AND relationship = 'authored'",
        theirs,
    )
    .await;
    let had = credit(&pool, mine, doi).await;
    for run in 0..2 {
        let now = ingest_more(&pool, &server, who, doi, by_name.clone(), "New atom").await;
        assert_eq!(now[0]["action"], "kept_unverified", "run {run}: {now:?}");
        assert_eq!(node(&now[0]), theirs, "run {run}: {now:?}");
        assert_eq!(credit(&pool, mine, doi).await, had, "run {run}");
        let listed = authors_of(&pool, doi).await;
        assert_eq!(listed, sorted(vec![mine, theirs]), "run {run}");
    }
    let again = ingest_more(&pool, &server, who, doi, given, "New atom").await;
    assert_eq!(node(&again[0]), mine, "{again:?}");
    let has = credit(&pool, mine, doi).await;
    assert_eq!((has.0, has.1), (1, had.1 + 1), "the ORCID credits the rest");
}

/// The ORCID alone decides who the author is. A node that carries another
/// name keeps it, the ingest says so, and each paper lists its own spelling.
#[sqlx::test(migrations = "../../migrations")]
async fn an_orcid_reused_under_another_name_is_reported_and_renames_nobody(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-names").await;
    let entry = |name: &str| json!([{"name": name, "orcid": ORCID_A}]);
    let (d1, d2, d3) = (
        "10.9999/orcid-names-1",
        "10.9999/orcid-names-2",
        "10.9999/orcid-names-3",
    );
    let first = ingest(&pool, &server, who, d1, entry("Ada Quill")).await;
    let id = node(&first[0]);
    assert_eq!(first[0].get("stored_name"), None, "{:?}", first[0]);

    // Reported on the first ingest of a paper and on a re-run of it.
    for _ in 0..2 {
        let other = ingest(&pool, &server, who, d2, entry("Eva M\u{fc}ller")).await;
        assert_eq!(node(&other[0]), id, "the ORCID decides");
        assert_eq!(other[0]["action"], "reused_orcid", "{:?}", other[0]);
        assert_eq!(other[0]["asserts_claims"], true, "{:?}", other[0]);
        assert_eq!(other[0]["name"], "Eva M\u{fc}ller", "{:?}", other[0]);
        assert_eq!(other[0]["stored_name"], "Ada Quill", "{:?}", other[0]);
    }
    // A name-only re-run keeps the author, and still says so.
    let kept = ingest(
        &pool,
        &server,
        who,
        d2,
        json!([{"name": "Eva M\u{fc}ller"}]),
    )
    .await;
    assert_eq!(kept[0]["action"], "kept_orcid", "{:?}", kept[0]);
    assert_eq!(kept[0]["stored_name"], "Ada Quill", "{:?}", kept[0]);
    // Case, spacing and ASCII punctuation are no difference.
    let same = ingest(&pool, &server, who, d3, entry("ada  QUILL.")).await;
    assert_eq!(node(&same[0]), id);
    assert_eq!(same[0].get("stored_name"), None, "{:?}", same[0]);

    let stored: String = sqlx::query_scalar("SELECT display_name FROM agents WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("node");
    assert_eq!(stored, "Ada Quill", "the node keeps its name");

    let viewer = fixture::public_viewer(&pool).await;
    for (doi, spelling) in [
        (d1, "Ada Quill"),
        (d2, "Eva M\u{fc}ller"),
        (d3, "ada  QUILL."),
    ] {
        let paper: Uuid = sqlx::query_scalar("SELECT id FROM papers WHERE doi = $1")
            .bind(doi)
            .fetch_one(&pool)
            .await
            .expect("paper");
        let listed = epigraph_db::PaperRepository::list_authors(&pool, &viewer, paper)
            .await
            .expect("list_authors");
        let names: Vec<_> = listed
            .iter()
            .map(|a| (a.agent_id, a.display_name.as_deref()))
            .collect();
        assert_eq!(names, [(id, Some(spelling))], "{doi}: its own spelling");
    }
}

/// Refused on every document entry point before anything is written, and
/// never dropped silently.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bad_orcid_refuses_the_document_and_writes_nothing(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let viewer = fixture::public_viewer(&pool).await;
    let real = agent(&pool, "orcid-refused").await;
    let cases = [
        (
            "checksum",
            json!([{"name": "A Person", "orcid": "0000-0002-1825-0098"}]),
            "source.authors[0].orcid",
        ),
        (
            "form",
            json!([{"name": "A Person"}, {"name": "B Person", "orcid": "Ada Quill"}]),
            "source.authors[1].orcid",
        ),
        (
            "twice",
            json!([{"name": "A Person", "orcid": ORCID_A},
                   {"name": "Another", "orcid": format!("https://orcid.org/{ORCID_A}")}]),
            "source.authors[1].orcid",
        ),
        (
            "placeholder",
            json!([{"name": "Unknown", "orcid": ORCID_A}]),
            "placeholder",
        ),
        (
            "with-agent-id",
            json!([{"name": "A Person", "orcid": ORCID_A, "agent_id": real.to_string()}]),
            "agent_id",
        ),
    ];
    let before = rows(&pool).await;
    for (tag, authors, needle) in cases {
        let doi = format!("10.9999/orcid-refused-{tag}");
        for wait in [Some(false), Some(true)] {
            let err = tools::ingestion::ingest_document_inline(
                &server,
                &viewer,
                IngestDocumentInlineParams {
                    extraction: doc(&doi, authors.clone()),
                    wait,
                    visibility: Some("public".to_string()),
                    group_id: None,
                    workflow_id: None,
                    refuse_other_scope_copy: None,
                },
                None,
            )
            .await
            .expect_err("refused");
            assert!(
                err.message.contains(needle),
                "{tag} {wait:?}: {}",
                err.message
            );
        }
        let err = tools::ingestion::ingest_document_spine(
            &server,
            &viewer,
            IngestDocumentSpineParams {
                extraction: doc(&doi, authors.clone()),
                visibility: Some("public".to_string()),
                group_id: None,
                workflow_id: None,
                refuse_other_scope_copy: None,
            },
            None,
        )
        .await
        .expect_err("spine refused");
        assert!(err.message.contains(needle), "{tag}: {}", err.message);
        let err = try_ingest(
            &pool,
            &server,
            real,
            &doc(&doi, authors),
            VisibilityChoice::Public,
        )
        .await
        .expect_err("core refused");
        assert!(err.contains(needle), "{tag}: {err}");
        let papers = count(&pool, "SELECT count(*) FROM papers WHERE doi = $1", &doi).await;
        assert_eq!(papers, 0, "{tag}: no papers row");
    }
    let after = rows(&pool).await;
    assert_eq!((after.1, after.2), (before.1, before.2), "nothing written");

    // CONTROL: the spine takes a valid one.
    let out = tools::ingestion::ingest_document_spine(
        &server,
        &viewer,
        IngestDocumentSpineParams {
            extraction: doc(
                "10.9999/orcid-spine",
                json!([{"name": "A Person", "orcid": ORCID_A}]),
            ),
            visibility: Some("public".to_string()),
            group_id: None,
            workflow_id: None,
            refuse_other_scope_copy: None,
        },
        None,
    )
    .await
    .expect("spine");
    assert_eq!(text(&out)["authors"][0]["action"], "created_orcid");
}

/// A workflow's authors are not matched on ORCID, so one is refused there.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_refuses_an_author_orcid(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-workflow").await;
    let auth = caller_token(who);
    let viewer = Viewer::resolve(&pool, who).await.expect("viewer");
    let extraction = serde_json::from_value(json!({
        "source": {"canonical_name": "orcid-workflow", "goal": "the goal", "generation": 0,
                   "authors": [{"name": "A Designer", "orcid": ORCID_A}]},
        "thesis": "the thesis", "thesis_derivation": "TopDown",
        "phases": [], "relationships": []
    }))
    .expect("workflow parses");
    let err = tools::workflow_ingest::ingest_workflow(
        &server,
        &viewer,
        IngestWorkflowParams {
            extraction,
            tenancy: None,
            embed: Some(false),
            force_new: None,
        },
        Some(&auth),
    )
    .await
    .expect_err("refused");
    assert!(
        err.message.contains("source.authors[0].orcid"),
        "{}",
        err.message
    );
    let n = count(
        &pool,
        "SELECT count(*) FROM workflows WHERE canonical_name = $1",
        "orcid-workflow",
    )
    .await;
    assert_eq!(n, 0);
}

/// What an agent's profile says about its own ORCID neither attracts a paper
/// nor shows in the ingest's answer, whoever may read the profile.
#[sqlx::test(migrations = "../../migrations")]
async fn an_orcid_on_a_profile_changes_nothing_and_is_not_reported(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-profile-ingester").await;
    let mut reports = Vec::new();
    for (orcid, visibility) in [
        (ORCID_A, Some("group")),
        (ORCID_B, Some("public")),
        (ORCID_X, None),
    ] {
        let doi = format!("10.9999/orcid-profile-{orcid}");
        let mut stated = None;
        if let Some(visibility) = visibility {
            let (person, _) = fixture::seed_human_operator(&pool, "orcid-profile").await;
            sqlx::query(
                "UPDATE agents SET orcid = $2, display_name = 'Lyra Brandt', \
                        profile_visibility = $3, \
                        profile_public_consented_at = \
                          CASE WHEN $3 = 'public' THEN now() END WHERE id = $1",
            )
            .bind(person)
            .bind(orcid)
            .bind(visibility)
            .execute(&pool)
            .await
            .expect("profile");
            stated = Some(person);
        }
        let mut r = ingest(
            &pool,
            &server,
            who,
            &doi,
            json!([{"name": "Lyra Brandt", "orcid": orcid}]),
        )
        .await;
        let id = node(&r[0]);
        assert_ne!(Some(id), stated, "the profile's agent is not the author");
        if let Some(person) = stated {
            assert_eq!(credit(&pool, person, &doi).await, (0, 0));
            assert!(!r[0].to_string().contains(&person.to_string()), "{r:?}");
        }
        let report = r[0].as_object_mut().expect("report");
        report.remove("agent_id");
        report.remove("orcid");
        reports.push(Value::Object(report.clone()));
    }
    assert_eq!(
        reports[0], reports[2],
        "a profile not disclosed leaves no trace"
    );
    assert_eq!(reports[1], reports[2], "nor does a public one");
}

/// Names that differ in any letter are different authors, in any script, for
/// a public ingest and inside a group; each is found again by its own name.
#[sqlx::test(migrations = "../../migrations")]
async fn a_name_is_only_ever_its_own_spelling(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-names").await;
    let names = [
        "Hoa Tran",
        "H\u{f2}a Tran",
        "Eva M\u{fc}ller",
        "Eva M\u{f6}ller",
        "Eva Moller",
        "\u{738b}\u{4f1f}",
        "\u{674e}\u{5a1c}",
        "\u{418}\u{432}\u{430}\u{43d} \u{41f}\u{435}\u{442}\u{440}\u{43e}\u{432}",
        "\u{41e}\u{43b}\u{435}\u{433} \u{41f}\u{435}\u{442}\u{440}\u{43e}\u{432}",
    ];
    let authors: Value = names.iter().map(|n| json!({"name": n})).collect();
    let mut seen = Vec::new();
    for (tag, choice) in [
        ("public", VisibilityChoice::Public),
        ("private", VisibilityChoice::Private),
    ] {
        let mut rounds = Vec::new();
        // Two documents, then the second again.
        for n in [1, 2, 2] {
            let out = try_ingest(
                &pool,
                &server,
                who,
                &doc(&format!("10.9999/orcid-names-{tag}-{n}"), authors.clone()),
                choice,
            )
            .await
            .expect("ingest");
            let ids: Vec<Uuid> = out["authors"]
                .as_array()
                .expect("authors")
                .iter()
                .map(node)
                .collect();
            rounds.push(ids);
        }
        let mut distinct = rounds[0].clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), names.len(), "{tag}: one node per name");
        assert_eq!(rounds[0], rounds[1], "{tag}: found again by name");
        assert_eq!(rounds[1], rounds[2], "{tag}: a re-run");
        seen.extend(distinct);
    }
    let all = seen.len();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), all, "a group's authors are its own nodes");
}

/// Give `node` the key an earlier ingest derived from `name`.
async fn keyed_by_name(pool: &PgPool, node: Uuid, name: &str) {
    let key = epigraph_crypto::did_key::did_key_for_author(None, name).1;
    let n = sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(node)
        .bind(key.as_slice())
        .execute(pool)
        .await
        .expect("key")
        .rows_affected();
    assert_eq!(n, 1);
}

/// An earlier ingest's node that was renamed since is an author of the name it
/// was registered under, and of no other; without that record, of none.
#[sqlx::test(migrations = "../../migrations")]
async fn a_renamed_node_is_no_author_of_a_third_name(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-renamed").await;
    let named = |n: &str| json!([{"name": n}]);
    let original = "\u{d6}zg\u{fc}r Kaya";
    let first = ingest(&pool, &server, who, "10.9999/renamed-1", named(original)).await;
    let id = node(&first[0]);
    keyed_by_name(&pool, id, original).await;
    without_record(&pool, id).await;
    sqlx::query("UPDATE agents SET display_name = 'Ozgur Kaya' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("rename");

    let third = ingest(&pool, &server, who, "10.9999/renamed-2", named("Zgr Kaya")).await;
    assert_ne!(node(&third[0]), id, "{third:?}");
    assert_eq!(credit(&pool, id, "10.9999/renamed-2").await, (0, 0));

    let same = ingest(&pool, &server, who, "10.9999/renamed-3", named(original)).await;
    assert_eq!(node(&same[0]), id, "{same:?}");

    without_record(&pool, id).await;
    as_history(&pool, "DELETE FROM events WHERE actor_id = $1", id).await;
    let unknown = ingest(&pool, &server, who, "10.9999/renamed-4", named(original)).await;
    assert_ne!(node(&unknown[0]), id, "{unknown:?}");
}

/// An admin's correction of a name (migration 556) changes neither who an
/// ingest finds nor what may be linked to a person. A document with the
/// corrected name and no ORCID gets a record of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_corrected_name_leaves_the_author_findable_as_before(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "name-correct").await;
    let (admin, _) = fixture::seed_human_operator(&pool, "Custodian").await;
    fixture::make_custodian(&pool, admin).await;
    let admin = Viewer::resolve(&pool, admin).await.expect("viewer");
    let correct = |id: Uuid, name: &'static str| {
        let (server, admin) = (&server, &admin);
        async move {
            let r = tools::agent_lookup::correct_author_name(
                server,
                admin,
                tools::agent_lookup::CorrectAuthorNameParams {
                    agent_id: id.to_string(),
                    name: name.to_string(),
                    reason: "misspelt".to_string(),
                },
            )
            .await
            .unwrap_or_else(|e| panic!("{name}: {}", e.message));
            text(&r)
        }
    };
    let (wrong, right) = ("\u{d6}zg\u{fc}r Kyaa", "\u{d6}zg\u{fc}r Kaya");
    let named = |n: &str| json!([{"name": n}]);
    let id = node(&ingest(&pool, &server, who, "10.9999/corrected-1", named(wrong)).await[0]);
    assert_eq!(
        correct(id, right).await,
        json!({"agent_id": id, "old_name": wrong, "new_name": right})
    );

    let again = ingest(&pool, &server, who, "10.9999/corrected-1", named(wrong)).await;
    assert_eq!(node(&again[0]), id, "{again:?}");
    let same = ingest(&pool, &server, who, "10.9999/corrected-2", named(wrong)).await;
    assert_eq!(node(&same[0]), id, "{same:?}");
    let own = ingest(&pool, &server, who, "10.9999/corrected-3", named(right)).await;
    assert_ne!(node(&own[0]), id, "{own:?}");

    let (person, _) = fixture::seed_human_operator(&pool, "Kaya").await;
    tools::agent_lookup::link_agent_identity(
        &server,
        &admin,
        tools::agent_lookup::LinkAgentIdentityParams {
            ingest_agent_id: id.to_string(),
            human_agent_id: person.to_string(),
            reason: "the same person".to_string(),
        },
    )
    .await
    .expect("a corrected record is still an author record");
    let listed = |doi: &'static str| {
        let (pool, admin) = (&pool, &admin);
        async move {
            let paper: Uuid = sqlx::query_scalar("SELECT id FROM papers WHERE doi = $1")
                .bind(doi)
                .fetch_one(pool)
                .await
                .expect("paper");
            epigraph_db::PaperRepository::list_authors(pool, admin, paper)
                .await
                .expect("list_authors")
                .into_iter()
                .map(|a| a.display_name.expect("a name"))
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(listed("10.9999/corrected-1").await, [right]);
    // And back, linked or not.
    assert_eq!(correct(id, wrong).await["new_name"], wrong);

    let entry = json!([{"name": "Ada Qiull", "orcid": ORCID_A}]);
    let by_orcid =
        node(&ingest(&pool, &server, who, "10.9999/corrected-4", entry.clone()).await[0]);
    correct(by_orcid, "Ada Quill").await;
    let later = ingest(&pool, &server, who, "10.9999/corrected-5", entry).await;
    assert_eq!(later[0]["action"], "reused_orcid", "{later:?}");
    assert_eq!(node(&later[0]), by_orcid);
    let stored: String = sqlx::query_scalar("SELECT display_name FROM agents WHERE id = $1")
        .bind(by_orcid)
        .fetch_one(&pool)
        .await
        .expect("name");
    assert_eq!(stored, "Ada Quill", "an ingest renames nobody");
    // An author with an ORCID is listed as each paper spells the name.
    assert_eq!(listed("10.9999/corrected-4").await, ["Ada Qiull"]);
}

/// Two names one derived key stands for are two authors, also when one of
/// them is given by `agent_id`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_id_beside_another_name_of_the_same_key_is_two_authors(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-one-key").await;
    let (wang, li) = ("\u{738b}\u{4f1f}", "\u{674e}\u{5a1c}");
    let first = ingest(
        &pool,
        &server,
        who,
        "10.9999/one-key-1",
        json!([{"name": wang}]),
    )
    .await;
    let id = node(&first[0]);
    keyed_by_name(&pool, id, li).await;
    let r = ingest(
        &pool,
        &server,
        who,
        "10.9999/one-key-2",
        json!([{"name": wang, "agent_id": id.to_string()}, {"name": li}]),
    )
    .await;
    assert_eq!(node(&r[0]), id, "{r:?}");
    assert_ne!(node(&r[1]), id, "{r:?}");
    assert_eq!(r[1]["asserts_claims"], true, "{r:?}");
}

/// One agent given by `agent_id` that another entry's ORCID or name also
/// comes to is refused, on the queued path and in the walk, before any write.
#[sqlx::test(migrations = "../../migrations")]
async fn two_entries_that_come_to_one_agent_are_refused(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-two-entries").await;
    let li = "\u{674e}\u{5a1c}";
    let known = json!([{"name": "Ada Quill", "orcid": ORCID_A}, {"name": li}]);
    let seed = ingest(
        &pool,
        &server,
        who,
        "10.9999/two-entries-seed",
        known.clone(),
    )
    .await;
    let doi = "10.9999/two-entries";
    let before = rows(&pool).await;
    for (i, entry) in known.as_array().expect("entries").iter().enumerate() {
        let id = node(&seed[i]).to_string();
        let given = json!({"name": "Someone Else", "agent_id": id});
        for authors in [json!([given, entry]), json!([entry, given])] {
            let extraction = doc(doi, authors);
            let walk = try_ingest(&pool, &server, who, &extraction, VisibilityChoice::Public)
                .await
                .expect_err("the walk refuses");
            let viewer = Viewer::resolve(&pool, who).await.expect("viewer");
            let queued = tools::ingestion::ingest_document_inline(
                &server,
                &viewer,
                IngestDocumentInlineParams {
                    extraction,
                    wait: Some(false),
                    visibility: Some("public".to_string()),
                    group_id: None,
                    workflow_id: None,
                    refuse_other_scope_copy: None,
                },
                Some(&caller_token(who)),
            )
            .await
            .expect_err("refused before it is queued")
            .message
            .to_string();
            for err in [walk, queued] {
                assert!(err.contains("source.authors[0]"), "{err}");
                assert!(err.contains("source.authors[1]"), "{err}");
                assert!(!err.contains(&id), "{err}");
            }
        }
    }
    assert_eq!(rows(&pool).await, before, "nothing written");
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_ingests_of_one_author_agree_on_the_node(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let mut ingesters = Vec::new();
    for i in 0..6 {
        ingesters.push(agent(&pool, &format!("orcid-concurrent-{i}")).await);
    }
    let runs = ingesters.iter().enumerate().map(|(i, who)| {
        let (pool, server) = (&pool, &server);
        // Half of them list the authors in the opposite order.
        let mut authors = vec![
            json!({"name": format!("Ada Quill {i}"), "orcid": ORCID_A}),
            json!({"name": "Bo Marsh", "orcid": ORCID_B}),
            json!({"name": "H\u{f2}a Tran"}),
            json!({"name": "Cy Dunmore"}),
        ];
        if i % 2 == 1 {
            authors.reverse();
        }
        async move {
            let mut r = ingest(
                pool,
                server,
                *who,
                &format!("10.9999/orcid-concurrent-{i}"),
                Value::Array(authors),
            )
            .await;
            if i % 2 == 1 {
                r.reverse();
            }
            r.iter().map(node).collect::<Vec<_>>()
        }
    });
    let nodes = futures::future::join_all(runs).await;
    for n in &nodes {
        assert_eq!(n, &nodes[0], "every ingest got the same four nodes");
    }
    let nodes_named: i64 = count(
        &pool,
        "SELECT count(*) FROM agents WHERE display_name LIKE $1",
        "Ada Quill%",
    )
    .await;
    assert_eq!(nodes_named, 1, "one node for the ORCID");
}

/// A public ingest that starts while a person joins the two public records of
/// its author waits, and credits the one that stays (migration 517). Mutation:
/// `hold_identities_conn` not called, or called after the look-up.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_waits_for_a_merge_of_its_author(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-merge").await;
    let authors = json!([{"name": "Ada Quill", "orcid": ORCID_A}]);
    let first = ingest(&pool, &server, who, "10.9999/merge-1", authors.clone()).await;
    let older = node(&first[0]);
    // A second public record of that ORCID, as a race of two ingests left it.
    let newer = agent(&pool, "orcid-merge-2").await;
    let newer: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind) \
         SELECT sha256(id::text::bytea), 'A. Quill', 'seed-derived' FROM agents WHERE id = $1 \
         RETURNING id",
    )
    .bind(newer)
    .fetch_one(&pool)
    .await
    .expect("record");
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SELECT set_config('epigraph.ingest_written_edge', 'on', true)")
        .execute(&mut *tx)
        .await
        .expect("declare the ingest");
    sqlx::query(
        "WITH p AS (INSERT INTO papers (doi, title, visibility, owner_group_id) \
                    SELECT '10.9999/merge-2', 'T', visibility, owner_group_id FROM papers \
                     WHERE doi = '10.9999/merge-1' RETURNING id) \
         INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         SELECT $1, 'agent', p.id, 'paper', 'authored', $2 FROM p",
    )
    .bind(newer)
    .bind(json!({"ingest_written": {"tool": "test", "by": who, "author_orcid": ORCID_A}}))
    .execute(&mut *tx)
    .await
    .expect("its credit");
    tx.commit().await.expect("commit");

    let mut person = pool.begin().await.expect("tx");
    sqlx::query("SELECT public.epigraph_merge_authors($1, $2, 'same_orcid')")
        .bind(newer)
        .bind(older)
        .execute(&mut *person)
        .await
        .expect("merge, not committed yet");
    let doi = "10.9999/merge-3";
    let run = ingest(&pool, &server, who, doi, authors);
    let release = async {
        let mut waited = false;
        for _ in 0..600 {
            waited = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_database d ON d.oid = l.database \
                                 WHERE d.datname = current_database() AND NOT l.granted \
                                   AND l.locktype = 'advisory')",
            )
            .fetch_one(&pool)
            .await
            .expect("locks");
            let written: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM papers WHERE doi = $1)")
                    .bind(doi)
                    .fetch_one(&pool)
                    .await
                    .expect("papers");
            if waited || written {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        person.commit().await.expect("commit");
        waited
    };
    let (report, waited) = tokio::join!(run, release);
    assert_eq!(node(&report[0]), newer, "{report:?}");
    assert_eq!(credit(&pool, newer, doi).await.0, 1);
    assert_eq!(credit(&pool, older, doi).await.0, 0);
    assert!(waited, "the ingest waited for the merge");
}

/// Another public record of `orcid`, credited on a public document of its own
/// beside `doi`'s, as a race of two ingests left it.
async fn second_record(pool: &PgPool, by: Uuid, orcid: &str, doi: &str) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'Same Person', 'seed-derived') \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("record");
    let mut tx = pool.begin().await.expect("tx");
    recorded_credit(&mut tx, id, by, orcid, &format!("{doi}-same"), doi).await;
    tx.commit().await.expect("commit");
    id
}

/// `author` credited by `by`'s ingest, by ORCID, on a new public document
/// `doi` of the group that has `like`.
async fn recorded_credit(
    tx: &mut sqlx::PgConnection,
    author: Uuid,
    by: Uuid,
    orcid: &str,
    doi: &str,
    like: &str,
) {
    sqlx::query("SELECT set_config('epigraph.ingest_written_edge', 'on', true)")
        .execute(&mut *tx)
        .await
        .expect("declare the ingest");
    sqlx::query(
        "WITH p AS (INSERT INTO papers (doi, title, visibility, owner_group_id) \
                    SELECT $3, 'T', 'public', owner_group_id FROM papers WHERE doi = $4 \
                    RETURNING id) \
         INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         SELECT $1, 'agent', p.id, 'paper', 'authored', $2 FROM p",
    )
    .bind(author)
    .bind(json!({"position": 0, "ingest_written": {
        "tool": "test", "by": by, "author_orcid": orcid, "author_spelling": "Lena Orr"}}))
    .bind(doi)
    .bind(like)
    .execute(&mut *tx)
    .await
    .expect("its credit");
}

/// `author`, a public record, credited by name on a private document of `by`'s,
/// as an ingest did before a group had author nodes of its own.
async fn privately_named(pool: &PgPool, server: &EpiGraphMcpFull, by: Uuid, author: Uuid) {
    let doi = "10.9999/privately-named";
    let private = doc(doi, json!([{"name": "Ada Quill"}]));
    try_ingest(pool, server, by, &private, VisibilityChoice::Private)
        .await
        .expect("ingest");
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SELECT set_config('epigraph.ingest_written_edge', 'on', true)")
        .execute(&mut *tx)
        .await
        .expect("declare the ingest");
    let visibility: String = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         SELECT $1, 'agent', id, 'paper', 'authored', $2 FROM papers WHERE doi = $3 \
         RETURNING visibility",
    )
    .bind(author)
    .bind(json!({"position": 1, "ingest_written": {
        "tool": "test", "by": by, "author_name": "lena_orr"}}))
    .bind(doi)
    .fetch_one(&mut *tx)
    .await
    .expect("its credit");
    tx.commit().await.expect("commit");
    assert_eq!(visibility, "group");
}

/// The gate an ingest of these tests stops at while [`shut`] holds it.
const GATE: i64 = 4242;

/// Where an ingest stops: once it has looked its authors up and before it
/// credits them (a read of `system_agents` after the paper row's write), or
/// right after that write.
enum Stop {
    BeforeTheCredits,
    AfterThePaperRow,
}

async fn stop_ingests(pool: &PgPool, at: Stop) {
    let reads_the_registry = "ALTER TABLE public.system_agents ENABLE ROW LEVEL SECURITY; \
        ALTER TABLE public.system_agents DISABLE TRIGGER system_agents_guard_insert; \
        INSERT INTO agents (public_key, display_name) VALUES (sha256('registry'), 'Registry'); \
        INSERT INTO public.system_agents (role, agent_id, registered_public_key, reason) \
          SELECT 'workflow-ingest', id, public_key, 'test' FROM agents \
           WHERE display_name = 'Registry'; \
        CREATE FUNCTION public.test_stop() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ \
        BEGIN \
          IF EXISTS (SELECT 1 FROM pg_locks WHERE pid = pg_backend_pid() AND granted \
                        AND relation = 'public.papers'::regclass \
                        AND mode = 'RowExclusiveLock') \
          THEN PERFORM pg_advisory_xact_lock_shared(4242); END IF; \
          RETURN true; \
        END $$; \
        CREATE POLICY test_stop ON public.system_agents FOR SELECT USING (public.test_stop())";
    let writes_the_row = "CREATE FUNCTION public.test_stop() RETURNS trigger \
        LANGUAGE plpgsql AS $$ \
        BEGIN \
          IF current_user = 'epigraph_app' THEN \
            PERFORM pg_advisory_xact_lock_shared(4242); \
          END IF; \
          RETURN NULL; \
        END $$; \
        CREATE TRIGGER test_stop AFTER INSERT OR UPDATE ON public.papers \
          FOR EACH ROW EXECUTE FUNCTION public.test_stop()";
    sqlx::raw_sql(match at {
        Stop::BeforeTheCredits => reads_the_registry,
        Stop::AfterThePaperRow => writes_the_row,
    })
    .execute(pool)
    .await
    .expect("the stop");
}

async fn shut(pool: &PgPool) -> sqlx::pool::PoolConnection<sqlx::Postgres> {
    let mut gate = pool.acquire().await.expect("conn");
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(GATE)
        .execute(&mut *gate)
        .await
        .expect("shut");
    gate
}

async fn open(mut gate: sqlx::pool::PoolConnection<sqlx::Postgres>) {
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(GATE)
        .execute(&mut *gate)
        .await
        .expect("open");
}

/// Waits until `n` sessions of this database wait for a lock, or `done`.
/// Whether they do.
async fn waiting(pool: &PgPool, n: i64, done: impl Fn() -> bool) -> bool {
    for _ in 0..1200 {
        if done() {
            return false;
        }
        let waits: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .expect("activity");
        if waits >= n {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("{n} sessions never waited");
}

fn merge(
    pool: &PgPool,
    canonical: Uuid,
    duplicate: Uuid,
) -> tokio::task::JoinHandle<Result<(), String>> {
    let pool = pool.clone();
    tokio::spawn(async move {
        sqlx::query("SELECT public.epigraph_merge_authors($1, $2, 'same_orcid')")
            .bind(canonical)
            .bind(duplicate)
            .execute(&pool)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
}

/// A merge of the record that an ingest is about to credit, after it looked
/// its authors up: the merge waits and moves the credit along. The author is
/// known by ORCID, and `case` is what the document says: that ORCID, a name
/// alone while the document lists the author by ORCID, an `agent_id`, that in a
/// group's ingest, the `agent_id` of a record merged into this one, a name
/// alone while another ingest is still listing the author, or a name alone that
/// only a private credit records, or only the record's key says. Mutation of
/// all: `hold_authors_and_paper_row` takes no lock.
async fn a_merge_waits(pool: PgPool, case: &str) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "names-who").await;
    stop_ingests(&pool, Stop::BeforeTheCredits).await;
    let doi = "10.9999/names";
    let known = json!([{"name": "Lena Orr", "orcid": ORCID_B}]);
    // The document itself has the author already, or another one does.
    let first = if case == "name" {
        doi
    } else {
        "10.9999/names-first"
    };
    let by_key = json!([{"name": "Lena Orr"}]);
    let says = if case == "key" { &by_key } else { &known };
    let given = node(&ingest(&pool, &server, who, first, says.clone()).await[0]);
    let mut older = given;
    let mut newest = first.to_string();
    match case {
        "merged agent_id" => {
            older = second_record(&pool, who, ORCID_B, first).await;
            newest = format!("{first}-same");
            merge(&pool, older, given)
                .await
                .expect("join")
                .expect("the first merge");
        }
        "private credit" => privately_named(&pool, &server, who, older).await,
        "key" => {
            // No credit records its name (from before the records), its ORCID was
            // recorded since, and its key is typed as an identifier, as it must
            // be for a merge.
            without_record(&pool, older).await;
            as_history(
                &pool,
                "UPDATE agents SET key_kind = 'seed-derived' WHERE id = $1",
                older,
            )
            .await;
            let mut tx = pool.begin().await.expect("tx");
            recorded_credit(&mut tx, older, who, ORCID_B, "10.9999/names-since", first).await;
            tx.commit().await.expect("commit");
        }
        _ => {}
    }
    let newer = second_record(&pool, who, ORCID_B, &newest).await;
    let by_id = json!([{"name": "Lena Orr", "agent_id": given}]);
    let (authors, choice) = match case {
        "orcid" => (known.clone(), VisibilityChoice::Public),
        "agent_id" | "merged agent_id" => (by_id, VisibilityChoice::Public),
        "group" => (by_id, VisibilityChoice::Private),
        _ => (json!([{"name": "Lena Orr"}]), VisibilityChoice::Public),
    };

    let gate = shut(&pool).await;
    // The other ingest has the paper's row before this one asks for it.
    let mut earlier = None;
    if case == "listed meanwhile" {
        let mut tx = pool.begin().await.expect("tx");
        recorded_credit(&mut tx, older, who, ORCID_B, doi, first).await;
        earlier = Some(tx);
    }
    let extraction = doc(doi, authors);
    let run = try_ingest(&pool, &server, who, &extraction, choice);
    let steer = async {
        if let Some(tx) = earlier {
            waiting(&pool, 1, || false).await;
            tx.commit().await.expect("commit");
        }
        at_the_gate(&pool).await;
        let person = merge(&pool, newer, older);
        let waited = waiting(&pool, 2, || person.is_finished()).await;
        open(gate).await;
        (waited, person)
    };
    let (out, (waited, person)) = tokio::join!(run, steer);
    let out = out.expect("ingest");
    person.await.expect("join").expect("merge");
    assert_eq!(node(&out["authors"][0]), older, "{out}");
    assert_eq!(credit(&pool, older, doi).await.0, 0, "no credit stays");
    assert_eq!(credit(&pool, newer, doi).await.0, 1);
    assert!(waited, "the merge waited for the ingest");
    let next = ingest(&pool, &server, who, "10.9999/names-next", known).await;
    assert_eq!(node(&next[0]), newer, "the one that stays");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_waits_for_an_ingest_that_gives_the_orcid(pool: PgPool) {
    a_merge_waits(pool, "orcid").await;
}

/// Mutation: the document's listed authors dropped from `MayCredit`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_waits_for_an_ingest_that_gives_the_name_alone(pool: PgPool) {
    a_merge_waits(pool, "name").await;
}

/// Mutation: the given agents dropped from `MayCredit`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_waits_for_an_ingest_that_gives_an_agent_id(pool: PgPool) {
    a_merge_waits(pool, "agent_id").await;
}

/// Mutation: a group's ingest takes no such lock.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_waits_for_a_groups_ingest_that_gives_an_agent_id(pool: PgPool) {
    a_merge_waits(pool, "group").await;
}

/// Mutation: `epigraph_agent_merged_into` dropped from the look-up.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_waits_for_an_ingest_that_gives_a_merged_agent_id(pool: PgPool) {
    a_merge_waits(pool, "merged agent_id").await;
}

/// Mutation: the records of the names dropped from the look-up.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_waits_for_an_ingest_of_a_name_a_private_credit_records(pool: PgPool) {
    a_merge_waits(pool, "private credit").await;
}

/// Mutation: the holders of the names' keys dropped from the look-up.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_waits_for_an_ingest_of_a_name_only_a_key_says(pool: PgPool) {
    a_merge_waits(pool, "key").await;
}

/// Mutation: the second look, under the paper row's lock, dropped.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_waits_for_an_ingest_whose_document_was_being_listed(pool: PgPool) {
    a_merge_waits(pool, "listed meanwhile").await;
}

/// An ingest that finds an author it holds no lock for gives the paper's row
/// back before it waits for that lock. Mutation: the savepoint of
/// `hold_authors_and_paper_row` committed there, not rolled back.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_waits_for_a_late_authors_lock_without_the_paper_row(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "late-lock").await;
    let (first, doi) = ("10.9999/late-lock-first", "10.9999/late-lock");
    let known = json!([{"name": "Lena Orr", "orcid": ORCID_B}]);
    let author = node(&ingest(&pool, &server, who, first, known).await[0]);
    // Another ingest is listing the author, and a person's merge holds its lock.
    let mut earlier = pool.begin().await.expect("tx");
    recorded_credit(&mut earlier, author, who, ORCID_B, doi, first).await;
    let mut person = pool.begin().await.expect("tx");
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended( \
             'epigraph:author-merge:public:orcid:' || $1, 0))",
    )
    .bind(ORCID_B)
    .execute(&mut *person)
    .await
    .expect("the merge's lock");

    let run = ingest(&pool, &server, who, doi, json!([{"name": "Lena Orr"}]));
    let steer = async {
        waiting(&pool, 1, || false).await;
        earlier.commit().await.expect("commit");
        let mut at_the_lock = false;
        for _ in 0..1200 {
            at_the_lock = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_database d \
                                    ON d.oid = l.database \
                                 WHERE d.datname = current_database() AND NOT l.granted \
                                   AND l.locktype = 'advisory')",
            )
            .fetch_one(&pool)
            .await
            .expect("locks");
            if at_the_lock {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let row = sqlx::query("SELECT 1 FROM papers WHERE doi = $1 FOR UPDATE NOWAIT")
            .bind(doi)
            .execute(&pool)
            .await
            .map(|r| r.rows_affected());
        person.commit().await.expect("commit");
        (at_the_lock, row)
    };
    let (report, (at_the_lock, row)) = tokio::join!(run, steer);
    assert!(at_the_lock, "CALIBRATION: the ingest waits for the merge");
    assert_eq!(row.expect("the row is free"), 1);
    assert_eq!(node(&report[0]), author, "{report:?}");
}

/// Waits until a session waits at the gate.
async fn at_the_gate(pool: &PgPool) {
    for _ in 0..1200 {
        let there: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_database d ON d.oid = l.database \
                             WHERE d.datname = current_database() AND NOT l.granted \
                               AND l.locktype = 'advisory' AND l.objid::bigint = $1)",
        )
        .bind(GATE)
        .fetch_one(pool)
        .await
        .expect("locks");
        if there {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("nobody came to the gate");
}

/// An `agent_id` that was merged into another record since it was looked up
/// names the one that stays, in a public ingest and in a group's; and an entry
/// for each of the two is one author given twice.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_id_that_was_merged_away_is_the_one_that_stays(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "merged-id-who").await;
    let first = "10.9999/merged-id-first";
    let known = json!([{"name": "Lena Orr", "orcid": ORCID_B}]);
    let older = node(&ingest(&pool, &server, who, first, known).await[0]);
    let newer = second_record(&pool, who, ORCID_B, first).await;
    merge(&pool, newer, older)
        .await
        .expect("join")
        .expect("merge");
    for choice in [VisibilityChoice::Public, VisibilityChoice::Private] {
        let doi = format!("10.9999/merged-id-{choice:?}");
        let given = json!({"name": "Lena Orr", "agent_id": older});
        let twice = json!([given, {"name": "L. Orr", "agent_id": newer}]);
        let e = try_ingest(&pool, &server, who, &doc(&doi, twice), choice)
            .await
            .expect_err("one author twice");
        assert!(
            e.contains("source.authors[0]") && e.contains("source.authors[1]"),
            "{e}"
        );
        let out = try_ingest(&pool, &server, who, &doc(&doi, json!([given])), choice)
            .await
            .expect("ingest");
        assert_eq!(node(&out["authors"][0]), newer, "{out}");
        assert_eq!(credit(&pool, older, &doi).await.0, 0);
        assert_eq!(credit(&pool, newer, &doi).await.0, 1);
    }
}

/// A publication of a private copy, a re-ingest of the public document and a
/// merge of its author meet, each holding what another needs next: all three
/// succeed. Mutation: the authors' locks taken after the paper row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publication_a_re_ingest_and_an_author_merge_all_succeed(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (a, ga) = fixture::seed_human_operator(&pool, "three-a").await;
    let doi = "10.9999/three";
    let known = json!([{"name": "Lena Orr", "orcid": ORCID_B}]);
    let older = node(&ingest(&pool, &server, a, doi, known.clone()).await[0]);
    let newer = second_record(&pool, a, ORCID_B, doi).await;
    // A's private copy with a finding of its own, credited to the same author.
    let claim = fixture::seed_group_claim(&pool, a, ga, "a finding nobody has yet").await;
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query(
        "SELECT set_config('epigraph.ingest_written_edge', 'on', true), \
                set_config('epigraph.ingest_record_edge', 'on', true), \
                set_config('epigraph.ingest_authorship_edge', 'on', true)",
    )
    .execute(&mut *tx)
    .await
    .expect("declare the ingest");
    sqlx::query(
        "WITH p AS (INSERT INTO papers (doi, title, visibility, owner_group_id) \
                    VALUES ($1, 'T', 'group', $2) RETURNING id) \
         INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         SELECT p.id, 'paper', $3::uuid, 'claim', 'asserts', $5::jsonb FROM p \
         UNION ALL SELECT $4::uuid, 'agent', $3, 'claim', 'asserts', $5",
    )
    .bind(doi)
    .bind(ga)
    .bind(claim)
    .bind(older)
    .bind(json!({"ingest_written": {"tool": "test", "by": a}}))
    .execute(&mut *tx)
    .await
    .expect("the copy");
    tx.commit().await.expect("commit");

    stop_ingests(&pool, Stop::AfterThePaperRow).await;
    let gate = shut(&pool).await;
    let run = ingest_more(&pool, &server, a, doi, known, "New atom");
    let steer = async {
        at_the_gate(&pool).await;
        let publication = tokio::spawn(publicize(pool.clone(), a, claim));
        assert!(
            waiting(&pool, 2, || publication.is_finished()).await,
            "CALIBRATION: the publication wants the row"
        );
        let person = merge(&pool, newer, older);
        assert!(
            waiting(&pool, 3, || person.is_finished()).await,
            "CALIBRATION: the merge waits"
        );
        open(gate).await;
        (
            publication.await.expect("join"),
            person.await.expect("join"),
        )
    };
    let (_, (publication, person)) = tokio::join!(run, steer);
    assert_eq!(publication, Ok("publicized".to_string()));
    assert_eq!(person, Ok(()));
    assert_eq!(credit(&pool, older, doi).await.0, 0);
    assert!(credit(&pool, newer, doi).await.0 > 0);
}

/// `agent` publicizes `claim` on the application role.
async fn publicize(pool: PgPool, agent: Uuid, claim: Uuid) -> Result<String, String> {
    let csv = |ids: &[Uuid]| {
        let ids: Vec<String> = ids.iter().map(Uuid::to_string).collect();
        ids.join(",")
    };
    let v = Viewer::resolve(&pool, agent).await.expect("viewer");
    let groups = csv(v.group_bind().expect("scoped viewer"));
    let writable = csv(v.writable_groups());
    fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.group_ids', $1, false), \
                    set_config('epigraph.writable_group_ids', $2, false), \
                    set_config('epigraph.principal_id', $3, false)",
        )
        .bind(&groups)
        .bind(&writable)
        .bind(agent.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp the session");
        let out = sqlx::query_scalar(
            "SELECT outcome FROM public.epigraph_publicize_claims(ARRAY[$1], 'as asked')",
        )
        .bind(claim)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| e.to_string());
        (conn, out)
    })
    .await
}

/// A queued ingest that the server ends to resolve a deadlock is run again and
/// lands; nobody is there to send it again. Mutation: `again_while_refused`
/// repeats a refusal only.
#[sqlx::test(migrations = "../../migrations")]
async fn a_queued_ingest_that_lost_a_deadlock_still_lands(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "queued-deadlock").await;
    let doi = "10.9999/queued-deadlock";
    ingest(&pool, &server, who, doi, json!([{"name": "Ada Quill"}])).await;
    stop_ingests(&pool, Stop::AfterThePaperRow).await;
    let gate = shut(&pool).await;
    let answer = tools::ingestion::ingest_document_inline(
        &server,
        &Viewer::resolve(&pool, who).await.expect("viewer"),
        IngestDocumentInlineParams {
            extraction: doc(doi, json!([{"name": "Ada Quill"}, {"name": "Lena Orr"}])),
            wait: Some(false),
            visibility: Some("public".to_string()),
            group_id: None,
            workflow_id: None,
            refuse_other_scope_copy: None,
        },
        Some(&caller_token(who)),
    )
    .await
    .expect("queued");
    assert_eq!(text(&answer)["status"], "queued");
    at_the_gate(&pool).await;
    // Another writer is creating the new author, and wants the paper's row. The
    // one that looks for a deadlock first ends, so it looks late.
    let mut writer = pool.begin().await.expect("tx");
    sqlx::query("SET LOCAL deadlock_timeout = '1min'")
        .execute(&mut *writer)
        .await
        .expect("the ingest gives way");
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended( \
             'epigraph:ingest-author:public:name:lena_orr', 0))",
    )
    .execute(&mut *writer)
    .await
    .expect("the author's lock");
    let wants_the_row = tokio::spawn(async move {
        sqlx::query("UPDATE papers SET title = title WHERE doi = $1")
            .bind(doi)
            .execute(&mut *writer)
            .await
            .expect("the ingest gave way");
        writer.commit().await.expect("commit");
    });
    waiting(&pool, 2, || false).await;
    open(gate).await;
    wants_the_row.await.expect("join");
    assert_eq!(authors_of(&pool, doi).await.len(), 1, "nothing written yet");
    for _ in 0..80 {
        if authors_of(&pool, doi).await.len() == 2 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("the queued ingest never landed");
}

/// Author nodes from before the records, whose key is still called `ed25519`:
/// the ingest finds the ones it made, for the same document and for the next,
/// whether or not it signed their edges.
#[sqlx::test(migrations = "../../migrations")]
async fn an_earlier_ingests_author_node_is_still_found(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-earlier").await;
    let other = agent(&pool, "orcid-earlier-other").await;
    for (n, name, signed) in [(1, "Tamsin Feldgrau", true), (2, "Wren Halvorsen", false)] {
        let doi = format!("10.9999/orcid-earlier-{n}");
        let authors = json!([{"name": name}]);
        let first = ingest(&pool, &server, who, &doi, authors.clone()).await;
        let id = node(&first[0]);
        without_record(&pool, id).await;
        if !signed {
            // As before edges were signed at INSERT: stamped by the default,
            // the transaction's start, as the paper row still is.
            as_history(
                &pool,
                "UPDATE edges e SET signature = NULL, signer_id = NULL, content_hash = NULL, \
                        created_at = p.created_at \
                   FROM papers p WHERE p.id = e.target_id AND e.source_id = $1",
                id,
            )
            .await;
            as_history(&pool, "DELETE FROM events WHERE actor_id = $1", id).await;
        }

        let before = rows(&pool).await;
        let again = ingest(&pool, &server, who, &doi, authors.clone()).await;
        assert_eq!(node(&again[0]), id, "{again:?}");
        assert_eq!(again[0]["action"], "reused_name_key", "{again:?}");
        assert_eq!(rows(&pool).await, before, "an identical re-run adds no row");

        let doi2 = format!("10.9999/orcid-earlier-{n}-next");
        let next = ingest(&pool, &server, other, &doi2, authors).await;
        assert_eq!(node(&next[0]), id, "{next:?}");
        assert_eq!(credit(&pool, id, &doi2).await.0, 1);
    }
}

/// A listed author whose node the ingest cannot show it made: the document
/// keeps it and a re-ingest adds no second author, but gives it nothing new;
/// another document's author of that name is the ingest's own node.
#[sqlx::test(migrations = "../../migrations")]
async fn a_listed_author_without_a_record_of_its_making_stays_as_it_is(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-unshown").await;
    let other = agent(&pool, "orcid-unshown-other").await;
    // The node was there an hour before the document.
    let earlier: &[&str] = &[
        "UPDATE agents SET created_at = created_at - interval '1 hour' WHERE id = $1",
        "UPDATE events SET created_at = created_at - interval '1 hour' WHERE actor_id = $1",
    ];
    // The paper, the node with its event, and the edge were each committed on
    // their own, as before the walk ran in one transaction.
    let one_by_one: &[&str] = &[
        "UPDATE agents a SET created_at = p.created_at + interval '10 ms' \
           FROM papers p JOIN edges e ON e.target_id = p.id \
          WHERE e.source_id = a.id AND e.relationship = 'authored' AND a.id = $1",
        "UPDATE events ev SET created_at = a.created_at + interval '1 ms' \
           FROM agents a WHERE ev.actor_id = a.id AND a.id = $1",
        "UPDATE edges e SET signature = NULL, signer_id = NULL, content_hash = NULL, \
                created_at = a.created_at + interval '10 ms' \
           FROM agents a WHERE e.source_id = a.id AND a.id = $1",
    ];
    for (n, name, history) in [
        (1, "Corvin Thale", earlier),
        (2, "Isolde Varga", one_by_one),
    ] {
        let doi = format!("10.9999/orcid-unshown-{n}");
        let authors = json!([{"name": name}]);
        let first = ingest(&pool, &server, who, &doi, authors.clone()).await;
        let id = node(&first[0]);
        without_record(&pool, id).await;
        for sql in history {
            as_history(&pool, sql, id).await;
        }
        let had = credit(&pool, id, &doi).await;

        let mut grown = doc(&doi, authors.clone());
        grown.sections[0].paragraphs[0]
            .atoms
            .push("A new atom.".to_string());
        grown.sections[0].paragraphs[0].generality.push(3);
        for run in [doc(&doi, authors.clone()), grown] {
            let out = try_ingest(&pool, &server, other, &run, VisibilityChoice::Public)
                .await
                .expect("ingest");
            let report = &out["authors"][0];
            assert_eq!(node(report), id, "{report}");
            assert_eq!(report["action"], "kept_unverified", "{report}");
            assert_eq!(report["asserts_claims"], false, "{report}");
            assert_eq!(credit(&pool, id, &doi).await, had, "nothing new for it");
            let authors_listed = count(
                &pool,
                "SELECT count(DISTINCT e.source_id) FROM edges e JOIN papers p \
                    ON p.id = e.target_id \
                  WHERE p.doi = $1 AND e.relationship = 'authored'",
                &doi,
            )
            .await;
            assert_eq!(authors_listed, 1, "no second author");
        }

        let next = format!("10.9999/orcid-unshown-{n}-next");
        let next = ingest(&pool, &server, who, &next, authors).await;
        assert_ne!(node(&next[0]), id, "{next:?}");
        assert_eq!(next[0]["action"], "created_name_key", "{next:?}");
        assert_eq!(next[0]["status"], "ambiguous", "{next:?}");
        assert_eq!(
            next[0]["candidates"][0]["agent_id"],
            id.to_string(),
            "{next:?}"
        );
    }
}

/// The ORCID of an author this ingester listed by name replaces that author.
/// A server session may not retract an authorship, so it refuses and names
/// the operator path; the operator's ingest does it, and a later name-only
/// re-run does not undo it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_later_orcid_replaces_a_name_only_author_through_the_operator(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-later").await;
    let doi = "10.9999/orcid-later";
    let first = ingest(&pool, &server, who, doi, json!([{"name": "Ysolde March"}])).await;
    let by_name = node(&first[0]);
    let had = credit(&pool, by_name, doi).await;
    assert!(had.0 == 1 && had.1 > 0, "CALIBRATION: {had:?}");

    let with_orcid = json!([{"name": "Ysolde March", "orcid": ORCID_A}]);
    let before = rows(&pool).await;
    let err = try_ingest(
        &pool,
        &server,
        who,
        &doc(doi, with_orcid.clone()),
        VisibilityChoice::Public,
    )
    .await
    .expect_err("refused");
    for needle in ["source.authors[0].orcid", "REPLACE", "ingest-document"] {
        assert!(err.contains(needle), "{needle}: {err}");
    }
    assert_eq!(rows(&pool).await, before, "nothing written");
    assert_eq!(credit(&pool, by_name, doi).await, had);

    let operator = operator_server(&pool);
    let (_maintenance, bypass) = fixture::bypass(&pool).await;
    let run = |authors: Value| {
        let (operator, bypass) = (&operator, &bypass);
        async move {
            let out = do_ingest_document(
                operator,
                bypass,
                &doc(doi, authors),
                None,
                VisibilityChoice::Public,
            )
            .await
            .expect("the operator ingests");
            text(&out)["authors"][0].clone()
        }
    };
    let report = run(with_orcid).await;
    assert_eq!(report["action"], "created_orcid", "{report}");
    assert_eq!(report["replaced"]["agent_id"], by_name.to_string());
    assert_eq!(credit(&pool, by_name, doi).await, (0, 0), "replaced here");
    let by_orcid = node(&report);
    assert_eq!(credit(&pool, by_orcid, doi).await, had);

    let report = run(json!([{"name": "Ysolde March"}])).await;
    assert_eq!(report["action"], "kept_orcid", "{report}");
    assert_eq!(report["orcid"], ORCID_A, "{report}");
    assert_eq!(node(&report), by_orcid);
    // The first ingester's own re-run does not bring the name back either.
    let again = ingest(&pool, &server, who, doi, json!([{"name": "Ysolde March"}])).await;
    assert_eq!(again[0]["action"], "retracted_name_key", "{again:?}");
    assert_eq!(credit(&pool, by_name, doi).await, (0, 0));
}

/// The operator replaces a name-only author by the node an ORCID names, and
/// that node already has an authorship of the paper that no ingest marked. The
/// ingest's own row beside it carries the author record, so the paper's
/// spelling is listed and a later run finds the ORCID.
#[sqlx::test(migrations = "../../migrations")]
async fn a_replacement_beside_an_unmarked_row_carries_the_author_record(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-beside").await;
    let known = json!([{"name": "Ysolde March", "orcid": ORCID_A}]);
    let by_orcid = node(&ingest(&pool, &server, who, "10.9999/beside-a", known).await[0]);
    let doi = "10.9999/beside-b";
    let by_name = node(&ingest(&pool, &server, who, doi, json!([{"name": "Y. March"}])).await[0]);
    assert_ne!(by_orcid, by_name);
    let paper: Uuid = sqlx::query_scalar("SELECT id FROM papers WHERE doi = $1")
        .bind(doi)
        .fetch_one(&pool)
        .await
        .expect("paper");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("replica role");
    let unmarked: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, visibility, owner_group_id) \
         SELECT $1, 'agent', target_id, 'paper', 'authored', '{}'::jsonb, \
                visibility, owner_group_id \
           FROM edges WHERE source_id = $2 AND target_id = $3 AND relationship = 'authored' \
         RETURNING id",
    )
    .bind(by_orcid)
    .bind(by_name)
    .bind(paper)
    .fetch_one(&mut *tx)
    .await
    .expect("unmarked row");
    tx.commit().await.expect("commit");

    let operator = operator_server(&pool);
    let (_maintenance, bypass) = fixture::bypass(&pool).await;
    let with_orcid = json!([{"name": "Y. March", "orcid": ORCID_A}]);
    for run in 0..2 {
        let out = do_ingest_document(
            &operator,
            &bypass,
            &doc(doi, with_orcid.clone()),
            None,
            VisibilityChoice::Public,
        )
        .await
        .expect("the operator ingests");
        let report = &text(&out)["authors"][0];
        assert_eq!(node(report), by_orcid, "run {run}: {report}");
        let own: Vec<Value> = sqlx::query_scalar(
            "SELECT properties FROM edges \
              WHERE source_id = $1 AND target_id = $2 AND relationship = 'authored' \
                AND id <> $3 AND (valid_to IS NULL OR valid_to > now())",
        )
        .bind(by_orcid)
        .bind(paper)
        .bind(unmarked)
        .fetch_all(&pool)
        .await
        .expect("own rows");
        assert_eq!(own.len(), 1, "run {run}: {own:?}");
        assert_eq!(own[0]["replaces_author"], by_name.to_string(), "{own:?}");
        let marker = &own[0]["ingest_written"];
        assert_eq!(marker["author_orcid"], ORCID_A, "{own:?}");
        assert_eq!(marker["author_spelling"], "Y. March", "{own:?}");
    }
    let listed = epigraph_db::PaperRepository::list_authors(&pool, &bypass, paper)
        .await
        .expect("list_authors");
    let listed: Vec<_> = listed
        .iter()
        .map(|a| (a.agent_id, a.display_name.as_deref()))
        .collect();
    assert_eq!(listed, vec![(by_orcid, Some("Y. March"))]);
}

/// Another ingester's authorship is that ingester's word: a later ORCID adds
/// its author beside it, says so, and leaves the earlier rows as they were.
#[sqlx::test(migrations = "../../migrations")]
async fn a_later_orcid_leaves_another_ingesters_author_beside_it(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-beside-a").await;
    let other = agent(&pool, "orcid-beside-b").await;
    let doi = "10.9999/orcid-beside";
    // At another position than the later entry's.
    let first = ingest(
        &pool,
        &server,
        who,
        doi,
        json!([{"name": "Unknown"}, {"name": "Ines Hoff"}]),
    )
    .await;
    let by_name = node(&first[0]);
    let rows_of = |id: Uuid| {
        let pool = &pool;
        async move {
            sqlx::query_scalar::<_, Value>(
                "SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM edges e WHERE e.source_id = $1",
            )
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("rows")
        }
    };
    let had = rows_of(by_name).await;

    let later = ingest(
        &pool,
        &server,
        other,
        doi,
        json!([{"name": "Ines Hoff", "orcid": ORCID_A}]),
    )
    .await;
    let by_orcid = node(&later[0]);
    assert_ne!(by_orcid, by_name);
    assert_eq!(later[0]["action"], "created_orcid", "{later:?}");
    assert_eq!(
        later[0]["also_at_position"],
        json!([by_name.to_string()]),
        "{later:?}"
    );
    assert!(later[0].get("replaced").is_none(), "{later:?}");
    assert_eq!(
        rows_of(by_name).await,
        had,
        "the earlier rows are as written"
    );
    assert_eq!(credit(&pool, by_orcid, doi).await.0, 1);

    // Each ingester's name-only re-run keeps the author it gave.
    let again = ingest(&pool, &server, other, doi, json!([{"name": "Ines Hoff"}])).await;
    assert_eq!(again[0]["action"], "kept_orcid", "{again:?}");
    assert_eq!(node(&again[0]), by_orcid);
    let own = ingest(&pool, &server, who, doi, json!([{"name": "Ines Hoff"}])).await;
    assert_eq!(node(&own[0]), by_name, "{own:?}");
}

/// An ORCID credits its author at once, also when that author is linked to a
/// registered person. Naming the person by `agent_id` still waits for their
/// countersignature.
#[sqlx::test(migrations = "../../migrations")]
async fn an_orcid_credits_a_registered_person_at_once_and_an_agent_id_waits(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let ingester = agent(&pool, "orcid-registered").await;
    let (person, _) = fixture::seed_human_operator(&pool, "Vera Lindqvist").await;
    sqlx::query(
        "UPDATE agents SET display_name = 'Vera Lindqvist', profile_visibility = 'public', \
                profile_public_consented_at = now() WHERE id = $1",
    )
    .bind(person)
    .execute(&pool)
    .await
    .expect("a public profile");
    let (custodian, _) = fixture::seed_human_operator(&pool, "Custodian").await;
    fixture::make_custodian(&pool, custodian).await;

    let entry = json!([{"name": "Vera Lindqvist", "orcid": ORCID_A}]);
    let first = ingest(
        &pool,
        &server,
        ingester,
        "10.9999/orcid-person-1",
        entry.clone(),
    )
    .await;
    let author = node(&first[0]);
    tools::agent_lookup::link_agent_identity(
        &server,
        &Viewer::resolve(&pool, custodian).await.expect("viewer"),
        tools::agent_lookup::LinkAgentIdentityParams {
            ingest_agent_id: author.to_string(),
            human_agent_id: person.to_string(),
            reason: "the same person".to_string(),
        },
    )
    .await
    .expect("link");
    let linked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent_identity_links \
          WHERE ingest_agent_id = $1 AND human_agent_id = $2)",
    )
    .bind(author)
    .bind(person)
    .fetch_one(&pool)
    .await
    .expect("link row");
    assert!(linked, "CALIBRATION: the author is linked to the person");

    let doi = "10.9999/orcid-person-2";
    let by_orcid = ingest(&pool, &server, ingester, doi, entry).await;
    assert_eq!(by_orcid[0]["action"], "reused_orcid", "{by_orcid:?}");
    assert_eq!(node(&by_orcid[0]), author);
    assert_eq!(by_orcid[0]["attribution"], "orcid", "{by_orcid:?}");
    assert_eq!(by_orcid[0]["asserts_claims"], true, "{by_orcid:?}");
    let (authored, asserted) = credit(&pool, author, doi).await;
    assert_eq!(authored, 1);
    assert!(asserted > 0, "credited with the paper's claims");

    let doi = "10.9999/orcid-person-3";
    let by_id = ingest(
        &pool,
        &server,
        ingester,
        doi,
        json!([{"name": "Vera Lindqvist", "agent_id": person}]),
    )
    .await;
    assert_eq!(node(&by_id[0]), person);
    assert_eq!(by_id[0]["attribution"], "pending_countersign", "{by_id:?}");
    assert_eq!(by_id[0]["asserts_claims"], false, "{by_id:?}");
    assert_eq!(credit(&pool, person, doi).await, (1, 0));
}

/// A group's ingest matches on ORCID inside the group: its own node, not the
/// public one and not another group's, and no outsider can read it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_ingests_orcid_author_is_the_groups_own(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let member = agent(&pool, "orcid-member").await;
    let outsider = agent(&pool, "orcid-outsider").await;
    let mut n = 0;
    let mut go = |who: Uuid, name: &'static str, choice: VisibilityChoice| {
        n += 1;
        let doi = format!("10.9999/orcid-group-{n}");
        let (pool, server) = (&pool, &server);
        async move {
            let out = try_ingest(
                pool,
                server,
                who,
                &doc(&doi, json!([{"name": name, "orcid": ORCID_A}])),
                choice,
            )
            .await
            .expect("ingest");
            out["authors"][0].clone()
        }
    };
    let own = go(member, "Quillon Vantasse", VisibilityChoice::Private).await;
    let again = go(member, "Q. Vantasse", VisibilityChoice::Private).await;
    assert_eq!(node(&own), node(&again), "one ORCID, one author");
    assert_eq!(again["action"], "reused_orcid", "{again}");

    let theirs = go(outsider, "Q. Vantasse", VisibilityChoice::Private).await;
    let public = go(outsider, "Q. Vantasse", VisibilityChoice::Public).await;
    for r in [&theirs, &public] {
        assert_eq!(r["action"], "created_orcid", "{r}");
        assert!(!r.to_string().contains(&node(&own).to_string()), "{r}");
    }
    assert_ne!(node(&theirs), node(&public));

    let viewer = Viewer::resolve(&pool, outsider).await.expect("viewer");
    let mut cards = Vec::new();
    for id in [node(&own), Uuid::new_v4()] {
        let err = tools::agent_lookup::get_agent(
            &server,
            &viewer,
            GetAgentParams {
                agent_id: id.to_string(),
            },
        )
        .await
        .expect_err("not found");
        cards.push(err.message.replace(&id.to_string(), "<id>"));
    }
    assert_eq!(cards[0], cards[1], "it answers as an unknown id");
}

/// An application session cannot write or add the ingest's author record.
#[sqlx::test(migrations = "../../migrations")]
async fn an_application_session_cannot_record_an_author(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let who = agent(&pool, "orcid-record").await;
    let doi = "10.9999/orcid-record";
    let r = ingest(&pool, &server, who, doi, json!([{"name": "Ada Quill"}])).await;
    let paper: Uuid = sqlx::query_scalar("SELECT id FROM papers WHERE doi = $1")
        .bind(doi)
        .fetch_one(&pool)
        .await
        .expect("paper");
    let url = fixture::database_url_for(&pool).await;
    let app =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app role");
    let viewer = Viewer::resolve(&pool, who).await.expect("viewer");
    let mut c = app.acquire_as(&viewer).await.expect("conn");
    let record = json!({"ingest_written": {"tool": "ingest_document", "by": who.to_string(),
                         "author_orcid": ORCID_A, "author_spelling": "Ada Quill"}});
    let insert = sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, visibility, owner_group_id) \
         VALUES ($1, 'agent', $2, 'paper', 'authored', $3, 'public', \
                 '00000000-0000-0000-0000-000000000000')",
    )
    .bind(who)
    .bind(paper)
    .bind(&record)
    .execute(&mut *c)
    .await;
    assert!(insert.is_err(), "INSERT: {insert:?}");
    let update = sqlx::query("UPDATE edges SET properties = properties || $2 WHERE source_id = $1")
        .bind(node(&r[0]))
        .bind(&record)
        .execute(&mut *c)
        .await;
    assert!(
        update.map_or(true, |d| d.rows_affected() == 0),
        "UPDATE changed a record"
    );
    let next = ingest(
        &pool,
        &server,
        who,
        "10.9999/orcid-record-2",
        json!([{"name": "Ada Quill", "orcid": ORCID_A}]),
    )
    .await;
    assert_eq!(next[0]["action"], "created_orcid", "{next:?}");
}

/// The record on an author's edge is shown to a privileged session only:
/// `patch_edge` answers its own ingester with the bare marker (on a private
/// paper: a public authorship edge is world-owned, and no application session
/// patches one), and the graph and paper reads carry neither the record's keys
/// nor the ORCID, for an author matched on ORCID and for a name-only one.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_record_is_shown_only_to_a_privileged_session(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let operator = operator_server(&pool).with_scoped_pool(
        ScopedPool::connect(
            &fixture::database_url_for(&pool).await,
            SessionGucMode::Session,
        )
        .await
        .expect("privileged ScopedPool"),
    );
    let who = agent(&pool, "ingester").await;
    let viewer = Viewer::resolve(&pool, who).await.expect("viewer");
    let token = caller_token(who);
    let authors = json!([{"name": "Marguerite Quill", "orcid": ORCID_A}, {"name": "Bo Namely"}]);
    let papers = [
        ("10.9999/orcid.record.public", VisibilityChoice::Public),
        ("10.9999/orcid.record.private", VisibilityChoice::Private),
    ];
    let mut reports = Vec::new();
    for (doi, choice) in papers {
        let extraction = doc(doi, authors.clone());
        let out = try_ingest(&pool, &server, who, &extraction, choice)
            .await
            .expect("ingest");
        for report in out["authors"].as_array().expect("authors") {
            reports.push((report.clone(), matches!(choice, VisibilityChoice::Private)));
        }
    }
    assert_eq!(reports.len(), 4);
    let withheld = |out: &Value, what: &str| {
        let out = out.to_string();
        for s in [ORCID_A, "author_orcid", "author_spelling", "author_name"] {
            assert!(!out.contains(s), "{what} carries {s}: {out}");
        }
    };
    for (report, private) in &reports {
        let author = node(report);
        let (edge, stored): (Uuid, Value) = sqlx::query_as(
            "SELECT id, properties -> 'ingest_written' FROM edges \
              WHERE source_id = $1 AND relationship = 'authored'",
        )
        .bind(author)
        .fetch_one(&pool)
        .await
        .expect("authored edge");
        let bare = json!({"tool": stored["tool"], "by": stored["by"]});
        assert_ne!(stored, bare, "CALIBRATION: the record is stored");

        let patch = || PatchEdgeParams {
            edge_id: edge.to_string(),
            valid_to: None,
            properties: Some(json!({"note": "checked"})),
        };
        let out =
            tools::edge_mutation::do_patch_edge(&server, &viewer, patch(), Some(&token)).await;
        assert_eq!(out.is_ok(), *private, "{out:?}");
        if let Ok(out) = out {
            let out = text(&out);
            assert_eq!(out["properties"]["ingest_written"], bare, "{out}");
            withheld(&out, "patch_edge");
        }

        let near: GetNeighborhoodParams =
            serde_json::from_value(json!({"node_id": author})).expect("params");
        let out = tools::graph::get_neighborhood(&server, &viewer, near)
            .await
            .expect("get_neighborhood");
        let out = text(&out);
        assert!(out.to_string().contains(&edge.to_string()), "{out}");
        withheld(&out, "get_neighborhood");
        let walk: TraverseParams =
            serde_json::from_value(json!({"start_id": author})).expect("params");
        let out = tools::graph::traverse(&server, &viewer, walk)
            .await
            .expect("traverse");
        withheld(&text(&out), "traverse");

        let out = tools::edge_mutation::do_patch_edge(&operator, &viewer, patch(), None)
            .await
            .expect("operator patch_edge");
        let out = text(&out);
        assert_eq!(out["properties"]["ingest_written"], stored, "{out}");

        // The record of which author this one replaced.
        if !*private {
            continue;
        }
        let replaced = agent(&pool, &format!("replaced-{author}")).await;
        let paper: Uuid = sqlx::query_scalar("SELECT target_id FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&pool)
            .await
            .expect("paper");
        let mut conn = pool.acquire().await.expect("conn");
        let replacement = epigraph_db::record_author_replacement_signed_conn(
            &mut conn,
            None,
            "ingest_document",
            who,
            paper,
            author,
            replaced,
            json!({}),
            None,
        )
        .await
        .expect("replacement record");
        drop(conn);
        let patch = || PatchEdgeParams {
            edge_id: replacement.to_string(),
            valid_to: None,
            properties: Some(json!({"note": "checked"})),
        };
        let out = tools::edge_mutation::do_patch_edge(&server, &viewer, patch(), Some(&token))
            .await
            .expect("patch_edge");
        let out = text(&out);
        assert_eq!(out["properties"]["note"], "checked", "{out}");
        assert!(!out.to_string().contains(&replaced.to_string()), "{out}");
        let out = tools::edge_mutation::do_patch_edge(&operator, &viewer, patch(), None)
            .await
            .expect("operator patch_edge");
        let out = text(&out);
        assert_eq!(
            out["properties"]["replaces_author"],
            replaced.to_string(),
            "{out}"
        );
    }
    for (doi, _) in papers {
        let paper: QueryPaperParams = serde_json::from_value(json!({"doi": doi})).expect("params");
        let out = tools::paper_queries::query_paper(&server, &viewer, paper)
            .await
            .expect("query_paper");
        let out = text(&out);
        assert!(out.to_string().contains("Marguerite Quill"), "{out}");
        withheld(&out, "query_paper");
    }
    let events: Vec<Value> = sqlx::query_scalar("SELECT payload FROM events")
        .fetch_all(&pool)
        .await
        .expect("events");
    withheld(&json!(events), "an event");
}
