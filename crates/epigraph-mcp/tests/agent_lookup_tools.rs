//! MCP `find_agent` and `get_agent` (backlog 94cc12db, 8b29593c).
//!
//! The repository's rules are pinned in `epigraph-db/tests/agent_lookup.rs`;
//! these tests pin what is the tools' own: that they read as the CALLER on an
//! application-role connection (the server's `ScopedPool` is downgraded to
//! `epigraph_app`, so no gate is satisfied by a privileged session), that
//! `get_agent` names the agent that filed a claim, that every reader sees an
//! agent's operator human through both tools, that a private claim changes
//! nothing an outsider receives, and that both tools are mapped to a scope.
//! All names are invented.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::{build_scoped_test_server, first_text};
use epigraph_db::{AgentRepository, ScopedPool, SessionGucMode};
use epigraph_mcp::tools;
use epigraph_mcp::types::{FindAgentParams, GetAgentParams};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

async fn app_server(pool: &PgPool) -> epigraph_mcp::EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    build_scoped_test_server(pool.clone(), scoped)
}

async fn named(pool: &PgPool, name: &str) -> (Uuid, Uuid) {
    let (a, g) = fixture::seed_agent_with_group(pool, name).await;
    sqlx::query("UPDATE agents SET display_name = $2 WHERE id = $1")
        .bind(a)
        .bind(name)
        .execute(pool)
        .await
        .expect("name");
    (a, g)
}

async fn viewer(pool: &PgPool, who: Uuid) -> epigraph_db::visibility::Viewer {
    epigraph_db::visibility::Viewer::resolve(pool, who)
        .await
        .expect("viewer")
}

async fn find(
    server: &epigraph_mcp::EpiGraphMcpFull,
    pool: &PgPool,
    who: Uuid,
    name: &str,
) -> Value {
    let v = viewer(pool, who).await;
    let r = tools::agent_lookup::find_agent(
        server,
        &v,
        FindAgentParams {
            name: name.to_string(),
            kind: None,
            role: None,
            limit: None,
        },
    )
    .await
    .expect("find_agent");
    first_text(&r)
}

async fn get(server: &epigraph_mcp::EpiGraphMcpFull, pool: &PgPool, who: Uuid, id: Uuid) -> Value {
    let v = viewer(pool, who).await;
    let r = tools::agent_lookup::get_agent(
        server,
        &v,
        GetAgentParams {
            agent_id: id.to_string(),
        },
    )
    .await
    .expect("get_agent");
    first_text(&r)
}

fn strip(mut v: Value) -> Value {
    let o = v.as_object_mut().expect("object");
    o.remove("id");
    o.remove("display_name");
    o.remove("created_at");
    v
}

#[sqlx::test(migrations = "../../migrations")]
async fn get_agent_names_the_agent_that_filed_a_claim(pool: PgPool) {
    let server = app_server(&pool).await;
    let (reader, _) = named(&pool, "reader").await;
    let (author, _) = named(&pool, "Ivo Pendlebury").await;
    let claim = fixture::seed_public_claim(&pool, author, "a public observation").await;
    let filed_by: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("claim author");

    let card = get(&server, &pool, reader, filed_by).await;
    assert_eq!(card["id"], author.to_string());
    assert_eq!(card["display_name"], "Ivo Pendlebury");
    assert_eq!(card["counts"]["asserted_claims"], 1);
    assert!(card["kind"].is_string());

    let missing = tools::agent_lookup::get_agent(
        &server,
        &viewer(&pool, reader).await,
        GetAgentParams {
            agent_id: Uuid::new_v4().to_string(),
        },
    )
    .await
    .expect_err("no such agent");
    assert!(missing.message.contains("not found"), "{missing:?}");
}

/// The `oauth:<client row id>` name an unnamed principal is shown under,
/// from the ONE client the fixture links to it (read from the link).
async fn placeholder(pool: &PgPool, agent: Uuid) -> String {
    let rows: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM oauth_clients WHERE agent_id = $1")
        .bind(agent)
        .fetch_all(pool)
        .await
        .expect("linked clients");
    assert_eq!(rows.len(), 1, "the fixture links one client");
    format!("oauth:{}", rows[0])
}

/// A nameless OAuth service principal exactly as a token mint provisions it
/// (`AgentRepository::ensure_for_client` for a `service` client).
async fn service_principal(pool: &PgPool) -> Uuid {
    let row: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, legal_entity_name, legal_contact_email) \
         VALUES ($1, 'fixture service', 'service', ARRAY['claims:write'], 'active', \
                 'Fixture Org', 'fixture@example.invalid') RETURNING id",
    )
    .bind(format!("epigraph_{}", Uuid::new_v4().simple()))
    .fetch_one(pool)
    .await
    .expect("client row");
    let mut tx = pool.begin().await.expect("begin");
    let agent = AgentRepository::ensure_for_client(&mut tx, row)
        .await
        .expect("ensure_for_client");
    tx.commit().await.expect("commit");
    agent.into()
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_reader_sees_the_operator_humans_id_and_its_name_by_the_rule(pool: PgPool) {
    // Was `every_reader_sees_the_operator_human_through_both_tools`, which
    // pinned the human's NAME to every reader. Since the human-identity rule
    // (migration 309) the id is still on every reader's card, and the name
    // only on the cards of readers the rule admits: here the human itself.
    let server = app_server(&pool).await;
    let (outsider, _) = named(&pool, "outsider").await;
    let (human, _) = named(&pool, "Talia Brennick").await;
    fixture::make_human_operator(&pool, human).await;
    // As provisioning writes a person since migration 311; the column
    // default 'public' would read as the person's opt-in.
    sqlx::query("UPDATE agents SET profile_visibility = 'group' WHERE id = $1")
        .bind(human)
        .execute(&pool)
        .await
        .expect("group profile");
    let (linked, _) = named(&pool, "helper-bot").await;
    let mut conn = pool.acquire().await.expect("acquire");
    assert!(
        AgentRepository::link_operator(&mut conn, linked, human)
            .await
            .expect("link")
            .link_live
    );
    drop(conn);

    // The bound agent (`linked`) gets Null here, while the DB-level twin
    // (`agent_lookup.rs::the_operator_humans_id_is_shown_to_every_reader_and_its_name_by_the_rule`)
    // names the human to its bound agent: consistent, because this fixture
    // gives the human NO team (a bound agent reads its operator's teams, 234,
    // and the DB twin adds one), so no arm names the human to its bot here
    // (review finding tests#9).
    // Unnamed: shown under the `oauth:<client row id>` placeholder a nameless
    // service principal carries (operator ruling C7), never the name.
    let hidden = serde_json::json!(placeholder(&pool, human).await);
    let real = serde_json::json!("Talia Brennick");
    for (who, name) in [
        (outsider, hidden.clone()),
        (linked, hidden.clone()),
        (human, real.clone()),
    ] {
        let card = get(&server, &pool, who, linked).await;
        assert_eq!(card["operator_human"]["id"], human.to_string(), "{card}");
        assert_eq!(
            card["operator_human"]["display_name"], name,
            "{who}: {card}"
        );
        assert_eq!(card["kind"], "llm_agent");
        let r = find(&server, &pool, who, "helper-bot").await;
        assert_eq!(
            r["results"][0]["operator_human"]["id"],
            human.to_string(),
            "{r}"
        );
        assert_eq!(r["results"][0]["operator_human"]["display_name"], name);
        // The human itself is found by name only by readers it is named to.
        let r = find(&server, &pool, who, "Talia Brennick").await;
        let found = r["results"]
            .as_array()
            .expect("results")
            .iter()
            .any(|h| h["id"] == human.to_string());
        assert_eq!(found, name == real, "{who}: {r}");
    }
}

/// Review finding tests#5 and operator ruling C7: through the TOOLS (not
/// only the shared card builder), an outsider's `get_agent` card of an
/// unnamed human equals its card of a production-shaped nameless OAuth
/// service principal N (minted by `ensure_for_client`, left as minted) modulo
/// id, timestamp and the client row id in the `oauth:` placeholder each is
/// shown under; `find_agent` by the person's name finds nothing, and by the
/// placeholder finds H as it finds N; the person itself sees and finds its
/// name (CALIBRATION).
#[sqlx::test(migrations = "../../migrations")]
async fn the_tools_show_an_unnamed_human_as_a_nameless_agent(pool: PgPool) {
    let server = app_server(&pool).await;
    let (outsider, _) = named(&pool, "tool outsider").await;
    let (h, _) = named(&pool, "Octavia Veilstone").await;
    fixture::make_human_operator(&pool, h).await;
    sqlx::query("UPDATE agents SET profile_visibility = 'group' WHERE id = $1")
        .bind(h)
        .execute(&pool)
        .await
        .expect("group profile");
    let n = service_principal(&pool).await;
    let (ph, pn) = (placeholder(&pool, h).await, placeholder(&pool, n).await);
    let shape = |mut v: Value, p: &str| {
        let o = v.as_object_mut().expect("object");
        o.insert("id".into(), serde_json::json!("<id>"));
        o.insert("created_at".into(), serde_json::json!("<t>"));
        if o.get("display_name") == Some(&serde_json::json!(p)) {
            o.insert("display_name".into(), serde_json::json!("oauth:<client>"));
        }
        v
    };
    let card_h = get(&server, &pool, outsider, h).await;
    let card_n = get(&server, &pool, outsider, n).await;
    assert_eq!(card_h["display_name"], ph.as_str(), "{card_h}");
    assert_eq!(card_n["display_name"], pn.as_str(), "CALIBRATION: {card_n}");
    assert_eq!(
        shape(card_h, &ph),
        shape(card_n, &pn),
        "get_agent: H reads as N"
    );
    for (who, p) in [(h, &ph), (n, &pn)] {
        let r = find(&server, &pool, outsider, p).await;
        assert!(
            r.to_string().contains(&who.to_string()),
            "find_agent by the placeholder finds {who}: {r}"
        );
    }
    let r = find(&server, &pool, outsider, "Octavia Veilstone").await;
    assert!(
        !r.to_string().contains(&h.to_string()) && !r.to_string().contains("Octavia"),
        "find_agent found an unnamed human by name: {r}"
    );
    let mine = get(&server, &pool, h, h).await;
    assert_eq!(mine["display_name"], "Octavia Veilstone", "CALIBRATION");
    let r = find(&server, &pool, h, "Octavia Veilstone").await;
    assert!(r.to_string().contains(&h.to_string()), "CALIBRATION: {r}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_outsider_cannot_tell_a_private_claim(pool: PgPool) {
    let server = app_server(&pool).await;
    let (outsider, _) = named(&pool, "outsider").await;
    let (with_note, group) = named(&pool, "helper-bot").await;
    let (without, _) = named(&pool, "helper-bot").await;
    // A claim private to the author's own group.
    fixture::seed_group_claim(&pool, with_note, group, "a private note").await;

    let r = find(&server, &pool, outsider, "helper-bot").await;
    let results = r["results"].as_array().expect("results");
    assert_eq!(results.len(), 2, "{r}");
    assert_eq!(
        strip(results[0].clone()),
        strip(results[1].clone()),
        "nothing an outsider receives tells the two apart"
    );
    let a = get(&server, &pool, outsider, with_note).await;
    let b = get(&server, &pool, outsider, without).await;
    assert_eq!(strip(a), strip(b), "get_agent: same");

    // The author reads its own private claim.
    let mine = get(&server, &pool, with_note, with_note).await;
    assert_eq!(mine["counts"]["asserted_claims"], 1, "{mine}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn find_agent_refuses_a_bad_query_as_invalid_params(pool: PgPool) {
    let server = app_server(&pool).await;
    let (caller, _) = named(&pool, "caller").await;
    let v = viewer(&pool, caller).await;
    for (name, kind) in [("x", None), ("ab", Some("wizard"))] {
        let e = tools::agent_lookup::find_agent(
            &server,
            &v,
            FindAgentParams {
                name: name.to_string(),
                kind: kind.map(str::to_string),
                role: None,
                limit: None,
            },
        )
        .await
        .expect_err("refused");
        assert_eq!(
            e.code,
            rmcp::model::ErrorCode::INVALID_PARAMS,
            "{name}: {e:?}"
        );
    }
}

#[test]
fn both_tools_are_mapped_to_claims_read() {
    assert_eq!(
        epigraph_mcp::scope_map::required_scope("find_agent"),
        Some("claims:read")
    );
    assert_eq!(
        epigraph_mcp::scope_map::required_scope("get_agent"),
        Some("claims:read")
    );
}

/// A document extraction naming one author, as the ingest tools take it.
fn one_author_extraction(
    doi: &str,
    author: &str,
    tag: &str,
) -> epigraph_ingest::document::schema::DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {
            "title": format!("Card Count Study {tag}"),
            "doi": doi,
            "source_type": "Paper",
            "authors": [{"name": author, "affiliations": [], "roles": ["author"]}]
        },
        "thesis": format!("Ingested authorship is counted on the author's card ({tag})."),
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": format!("Counting {tag}"),
            "paragraphs": [{
                "text": format!("Every claim the ingest attributes to an author is backed by its paper ({tag})."),
                "atoms": [format!("An ingest attribution is backed by the author's paper ({tag}).")],
                "generality": [1],
                "confidence": 0.9
            }]
        }],
        "relationships": []
    }))
    .expect("fixture parses")
}

/// A document extraction naming `authors`, as the ingest tools take it.
fn authors_extraction(
    doi: &str,
    authors: &[&str],
    tag: &str,
) -> epigraph_ingest::document::schema::DocumentExtraction {
    let mut x = one_author_extraction(doi, authors[0], tag);
    x.source.authors = authors
        .iter()
        .map(|a| {
            serde_json::from_value(serde_json::json!({
                "name": a, "affiliations": [], "roles": ["author"]
            }))
            .expect("author entry")
        })
        .collect();
    x
}

/// A server that ingests as a principal of its own (a generated signer).
async fn ingest_server(pool: &PgPool) -> epigraph_mcp::EpiGraphMcpFull {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(pool).await;
    common::build_scoped_test_server_generated_signer(
        pool.clone(),
        fixture::scoped_pool(pool).await,
    )
}

/// The name-derived author node the ingest made for `name`.
async fn node_named(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar("SELECT id FROM agents WHERE display_name = $1")
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("the name-derived author node")
}

/// Every claim an ingest attributed to `who`, in force. A name-derived node
/// files no claim of its own, so its card must count exactly these.
async fn attributed_to(pool: &PgPool, who: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(DISTINCT target_id) FROM edges \
          WHERE source_id = $1 AND relationship = 'asserts' AND target_type = 'claim' \
            AND (valid_to IS NULL OR valid_to > now())",
    )
    .bind(who)
    .fetch_one(pool)
    .await
    .expect("attributions")
}

/// `reader_id`'s `get_agent` counts of `who`.
async fn counts_of(
    reader: &epigraph_mcp::EpiGraphMcpFull,
    pool: &PgPool,
    reader_id: Uuid,
    who: Uuid,
) -> Value {
    get(reader, pool, reader_id, who).await["counts"].clone()
}

/// Every principal's REAL ingest of a document is read on its own edges.
/// The paper row is shared by DOI, so several principals can ingest the same
/// document; each ingest that NAMES an author credits that author with that
/// ingest's claims (by that ingest's word, as its marker records), and an
/// ingest that does not name the author credits it with nothing. Both walks.
///
/// Before each principal kept its own authorship edge, a second principal's
/// ingest naming an existing author deduplicated onto the first ingest's
/// authorship, so the author named by both was credited with the first
/// ingest's claims only, while a NEW name the second ingest added was
/// credited with all of the second ingest's.
#[sqlx::test(migrations = "../../migrations")]
async fn each_ingest_credits_the_authors_it_names_and_no_other(pool: PgPool) {
    let reader = app_server(&pool).await;
    let (outsider, _) = named(&pool, "outsider").await;
    let v = fixture::public_viewer(&pool).await;
    let doi = "10.9999/card-count.shared";
    let (first_author, added, unrelated) = ("Marisol Quenby", "Ivo Interloper", "Cosimo Vell");
    let first = ingest_server(&pool).await;
    let second = ingest_server(&pool).await;
    let third = ingest_server(&pool).await;

    tools::ingestion::do_ingest_document(
        &first,
        &v,
        &authors_extraction(doi, &[first_author], "first"),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("the first principal's ingest");
    let marisol = node_named(&pool, first_author).await;
    let firsts = attributed_to(&pool, marisol).await;
    assert!(
        firsts > 0,
        "CALIBRATION: the first ingest attributed claims"
    );
    assert_eq!(
        counts_of(&reader, &pool, outsider, marisol).await["asserted_claims"],
        firsts,
        "CALIBRATION"
    );

    // The second principal names the same author (document walk), then that
    // author and a new one (spine walk), each time with text of its own.
    tools::ingestion::do_ingest_document(
        &second,
        &v,
        &authors_extraction(doi, &[first_author], "second"),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("the second principal's document ingest");
    tools::ingestion::do_ingest_document_spine(
        &second,
        &v,
        &authors_extraction(doi, &[first_author, added], "second-spine"),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("the second principal's spine ingest");
    let ivo = node_named(&pool, added).await;
    let all = attributed_to(&pool, marisol).await;
    assert!(
        all > firsts,
        "CALIBRATION: the second principal's ingests attributed claims to the author"
    );
    for who in [outsider, marisol] {
        let k = get(&reader, &pool, who, marisol).await["counts"].clone();
        assert_eq!(k["authored_papers"], 1, "{who}: {k}");
        assert_eq!(
            k["asserted_claims"], all,
            "the claims of an ingest that named the author are not the author's, for {who}: {k}"
        );
    }
    let k = counts_of(&reader, &pool, outsider, ivo).await;
    assert_eq!(k["authored_papers"], 1, "{k}");
    assert_eq!(k["asserted_claims"], attributed_to(&pool, ivo).await, "{k}");
    assert!(
        attributed_to(&pool, ivo).await < all - firsts,
        "CALIBRATION: the added name was named only by the spine ingest"
    );

    // A third principal names only an unrelated author: the existing authors
    // gain nothing from it.
    tools::ingestion::do_ingest_document(
        &third,
        &v,
        &authors_extraction(doi, &[unrelated], "third"),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("the third principal's ingest");
    let cosimo = node_named(&pool, unrelated).await;
    assert_eq!(
        counts_of(&reader, &pool, outsider, marisol).await["asserted_claims"],
        all
    );
    assert_eq!(
        counts_of(&reader, &pool, outsider, ivo).await["asserted_claims"],
        attributed_to(&pool, ivo).await
    );
    let k = counts_of(&reader, &pool, outsider, cosimo).await;
    assert_eq!(k["authored_papers"], 1, "{k}");
    assert_eq!(
        k["asserted_claims"],
        attributed_to(&pool, cosimo).await,
        "{k}"
    );

    // (Asserted after the counts, so the previous head reads red on them.)
    let principals: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT properties -> $3 ->> 'by' FROM edges \
          WHERE source_id = $1 AND target_id = (SELECT id FROM papers WHERE doi = $2) \
            AND relationship = 'authored' ORDER BY created_at",
    )
    .bind(marisol)
    .bind(doi)
    .bind(epigraph_db::INGEST_WRITTEN_PROPERTY)
    .fetch_all(&pool)
    .await
    .expect("principals");
    assert_eq!(
        principals.len(),
        2,
        "CALIBRATION: one authorship per principal that named the author: {principals:?}"
    );
    assert_ne!(principals[0], principals[1], "{principals:?}");
}

/// The card's trusted-attribution rule against the REAL ingest walks (the
/// document walk and the spine walk), not a hand-built copy of what they
/// write: every in-force `asserts` edge the ingest gives a name-derived
/// author is backed by that author's paper, so `get_agent` counts all of
/// them, and the paper once.
#[sqlx::test(migrations = "../../migrations")]
async fn the_card_counts_every_attribution_the_real_ingest_writes(pool: PgPool) {
    let reader = app_server(&pool).await;
    let (outsider, _) = named(&pool, "outsider").await;
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(&pool).await;
    let ingester = common::build_scoped_test_server_generated_signer(
        pool.clone(),
        fixture::scoped_pool(&pool).await,
    );
    let v = fixture::public_viewer(&pool).await;

    // Each walk runs twice: a first document that creates its claims, then a
    // second document (another DOI, another author) with the same text, whose
    // atom CONVERGES on the first one's. Both write paths (a created claim and
    // a converged one) must leave counted, ingest-written edges.
    for (walk, doi, author) in [
        ("document", "10.9999/card-count.doc", "Thaddeus Wrenfield"),
        ("spine", "10.9999/card-count.spine", "Philippa Ashcombe"),
        ("document", "10.9999/card-count.doc.2", "Octavia Merrow"),
        ("spine", "10.9999/card-count.spine.2", "Benedikt Ostrander"),
    ] {
        let x = one_author_extraction(doi, author, walk);
        if walk == "document" {
            tools::ingestion::do_ingest_document(
                &ingester,
                &v,
                &x,
                None,
                epigraph_core::VisibilityChoice::Public,
            )
            .await
            .expect("document ingest");
        } else {
            tools::ingestion::do_ingest_document_spine(
                &ingester,
                &v,
                &x,
                None,
                epigraph_core::VisibilityChoice::Public,
            )
            .await
            .expect("spine ingest");
        }
        let node: Uuid = sqlx::query_scalar("SELECT id FROM agents WHERE display_name = $1")
            .bind(author)
            .fetch_one(&pool)
            .await
            .expect("the name-derived author node");
        let attributions: i64 = sqlx::query_scalar(
            "SELECT count(DISTINCT e.target_id) FROM edges e \
              WHERE e.source_id = $1 AND e.source_type = 'agent' \
                AND e.relationship = 'asserts' AND e.target_type = 'claim' \
                AND (e.valid_to IS NULL OR e.valid_to > now())",
        )
        .bind(node)
        .fetch_one(&pool)
        .await
        .expect("attribution edges");
        assert!(
            attributions > 0,
            "CALIBRATION ({walk}): the ingest attributed claims to its author"
        );
        // Every authorship, paper assertion and attribution this walk wrote
        // carries the ingest-written marker, naming the walk's tool and principal.
        let tool = if walk == "document" {
            "ingest_document"
        } else {
            "ingest_document_spine"
        };
        let marks: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT e.source_type::text, e.relationship::text, e.properties -> $2 ->> 'tool', \
                    e.properties -> $2 ->> 'by' \
               FROM edges e \
              WHERE (e.source_id = $1 \
                     OR e.source_id IN (SELECT a.target_id FROM edges a \
                                         WHERE a.source_id = $1 AND a.relationship = 'authored')) \
                AND e.relationship IN ('authored', 'asserts')",
        )
        .bind(node)
        .bind(epigraph_db::INGEST_WRITTEN_PROPERTY)
        .fetch_all(&pool)
        .await
        .expect("the walk's edges");
        assert!(
            marks.iter().any(|m| m.0 == "paper") && marks.iter().any(|m| m.1 == "authored"),
            "CALIBRATION ({walk}): authorship and paper assertions read: {marks:?}"
        );
        if doi.ends_with(".2") {
            let converged: Vec<Option<String>> = sqlx::query_scalar(
                "SELECT c.properties ->> 'level' FROM edges e \
                   JOIN claims c ON c.id = e.target_id \
                  WHERE e.source_id = $1 AND e.relationship = 'asserts' \
                    AND (SELECT count(DISTINCT p.source_id) FROM edges p \
                          WHERE p.target_id = e.target_id AND p.source_type = 'paper' \
                            AND p.relationship = 'asserts') = 2 \
                  ORDER BY 1",
            )
            .bind(node)
            .fetch_all(&pool)
            .await
            .expect("converged claims");
            // Thesis, section and paragraph ids hold the document key, so only
            // the atom is shared. The spine walk writes no atom.
            let shared: &[Option<String>] = if walk == "document" {
                &[Some("3".to_string())]
            } else {
                &[]
            };
            assert_eq!(
                converged, shared,
                "CALIBRATION ({walk}): the second document shares its atom and nothing else"
            );
        }
        for m in &marks {
            assert_eq!(
                m.2.as_deref(),
                Some(tool),
                "{walk} ({doi}): an edge the walk wrote is not marked: {marks:?}"
            );
            assert!(
                m.3.is_some() && m.3 == marks[0].3,
                "{walk} ({doi}): the walk's edges do not all name its principal: {marks:?}"
            );
        }

        let card = get(&reader, &pool, outsider, node).await;
        assert_eq!(card["counts"]["authored_papers"], 1, "{walk}: {card}");
        assert_eq!(
            card["counts"]["pending_authored_papers"], 0,
            "{walk}: {card}"
        );
        assert_eq!(
            card["counts"]["asserted_claims"], attributions,
            "{walk}: the card left out attributions the real ingest wrote: {card}"
        );
    }
}
