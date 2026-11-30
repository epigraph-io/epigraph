//! MCP `link_agent_identity` / `unlink_agent_identity` (backlog 9e24553e) and
//! the agent card they change (`get_agent`, `find_agent`; backlog 22e299fa).
//!
//! The definer's rules are pinned in `epigraph-db/tests/agent_identity_links.rs`;
//! these tests pin what is the tools' own: the `claims:admin` dispatch gate (a
//! `claims:write` token is refused), an admin's link then unlink round trip on
//! an application-role connection, the definer's AIL05 for two humans as
//! `invalid_params` (HTTP 400 on the twin), and the card and `find_agent` of
//! the linked pair before, during and after the link. All names are invented.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::{build_scoped_test_server, first_text};
use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::tools;
use epigraph_mcp::tools::agent_lookup::{LinkAgentIdentityParams, UnlinkAgentIdentityParams};
use epigraph_mcp::types::{FindAgentParams, GetAgentParams};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

async fn app_server(pool: &PgPool) -> epigraph_mcp::EpiGraphMcpFull {
    build_scoped_test_server(pool.clone(), app_scoped(pool).await)
}

async fn viewer(pool: &PgPool, who: Uuid) -> epigraph_db::visibility::Viewer {
    epigraph_db::visibility::Viewer::resolve(pool, who)
        .await
        .expect("viewer")
}

fn token(agent: Uuid, scopes: &[&str]) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type: ClientType::Human,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// A registered human named `name`, its profile opted in to `'public'` so it
/// is named to every reader.
async fn public_human(pool: &PgPool, name: &str) -> Uuid {
    let (a, _) = fixture::seed_human_operator(pool, name).await;
    sqlx::query(
        "UPDATE agents SET display_name = $2, profile_visibility = 'public', \
                profile_public_consented_at = now() WHERE id = $1",
    )
    .bind(a)
    .bind(name)
    .execute(pool)
    .await
    .expect("name and opt in");
    a
}

async fn admin(pool: &PgPool) -> Uuid {
    let a = public_human(pool, "Admin Custodian").await;
    fixture::make_custodian(pool, a).await;
    a
}

async fn ingest_edge(
    pool: &PgPool,
    writer: Uuid,
    src: (Uuid, &str),
    tgt: (Uuid, &str),
    rel: &str,
    props: Option<Value>,
) {
    let scoped = app_scoped(pool).await;
    let v = viewer(pool, writer).await;
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    let (_, created) = epigraph_db::create_ingest_written_edge_if_absent_conn(
        &mut tx,
        None,
        "ingest_document",
        writer,
        src.0,
        src.1,
        tgt.0,
        tgt.1,
        rel,
        props,
    )
    .await
    .unwrap_or_else(|e| panic!("ingest {rel} edge: {e}"));
    tx.commit().await.expect("commit");
    assert!(created, "CALIBRATION: a new {rel} edge");
}

/// The case's shape: an author record with a name-derived key, ONE paper, and
/// three claims the paper asserts and the record is attributed (two public,
/// one private to the ingester's group), plus a second paper whose authorship
/// is private to that group. Returns `(record, ingester)`.
async fn ingested_author(pool: &PgPool, name: &str) -> (Uuid, Uuid) {
    let record = Uuid::new_v4();
    let (_, key) = epigraph_crypto::did_key::did_key_for_author(None, name);
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, key_kind) \
         VALUES ($1, $2, $3, 'seed-derived')",
    )
    .bind(record)
    .bind(key.as_slice())
    .bind(name)
    .execute(pool)
    .await
    .expect("author record");
    let (ing, ing_group) = fixture::seed_agent_with_group(pool, "ingester").await;
    let paper = Uuid::new_v4();
    sqlx::query("INSERT INTO papers (id, doi, title) VALUES ($1, $2, 'A Fixture Paper')")
        .bind(paper)
        .bind(format!("10.9999/ail.mcp.{paper}"))
        .execute(pool)
        .await
        .expect("paper");
    ingest_edge(
        pool,
        ing,
        (record, "agent"),
        (paper, "paper"),
        "authored",
        Some(serde_json::json!({"position": 0, "role": "author"})),
    )
    .await;
    let claims = [
        fixture::seed_public_claim(pool, ing, "a first public finding").await,
        fixture::seed_public_claim(pool, ing, "a second public finding").await,
        fixture::seed_group_claim(pool, ing, ing_group, "a private finding").await,
    ];
    for c in claims {
        ingest_edge(pool, ing, (paper, "paper"), (c, "claim"), "asserts", None).await;
        ingest_edge(
            pool,
            ing,
            (record, "agent"),
            (c, "claim"),
            "asserts",
            Some(serde_json::json!({"role": "author", "source": "document_attribution"})),
        )
        .await;
    }
    // A second paper whose authorship is private to the ingester's group: a
    // viewer outside it counts one paper, not two.
    let hidden = Uuid::new_v4();
    sqlx::query("INSERT INTO papers (id, doi, title) VALUES ($1, $2, 'A Hidden Paper')")
        .bind(hidden)
        .bind(format!("10.9999/ail.mcp.hidden.{hidden}"))
        .execute(pool)
        .await
        .expect("hidden paper");
    ingest_edge(
        pool,
        ing,
        (record, "agent"),
        (hidden, "paper"),
        "authored",
        Some(serde_json::json!({"position": 0, "role": "author"})),
    )
    .await;
    // 070's trigger stamps an INSERT from its endpoints; force it private.
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $3, co_owner_group_id = NULL \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'authored'",
    )
    .bind(record)
    .bind(hidden)
    .bind(ing_group)
    .execute(pool)
    .await
    .expect("force the authorship private");
    (record, ing)
}

async fn link(
    server: &epigraph_mcp::EpiGraphMcpFull,
    pool: &PgPool,
    who: Uuid,
    record: Uuid,
    human: Uuid,
) -> Result<Value, epigraph_mcp::errors::McpError> {
    tools::agent_lookup::link_agent_identity(
        server,
        &viewer(pool, who).await,
        LinkAgentIdentityParams {
            ingest_agent_id: record.to_string(),
            human_agent_id: human.to_string(),
            reason: "the same person".to_string(),
        },
    )
    .await
    .map(|r| first_text(&r))
}

async fn unlink(
    server: &epigraph_mcp::EpiGraphMcpFull,
    pool: &PgPool,
    who: Uuid,
    link_id: &str,
) -> Result<Value, epigraph_mcp::errors::McpError> {
    tools::agent_lookup::unlink_agent_identity(
        server,
        &viewer(pool, who).await,
        UnlinkAgentIdentityParams {
            link_id: link_id.to_string(),
            reason: "linked in error".to_string(),
        },
    )
    .await
    .map(|r| first_text(&r))
}

async fn get(server: &epigraph_mcp::EpiGraphMcpFull, pool: &PgPool, who: Uuid, id: Uuid) -> Value {
    let r = tools::agent_lookup::get_agent(
        server,
        &viewer(pool, who).await,
        GetAgentParams {
            agent_id: id.to_string(),
        },
    )
    .await
    .expect("get_agent");
    first_text(&r)
}

async fn find(
    server: &epigraph_mcp::EpiGraphMcpFull,
    pool: &PgPool,
    who: Uuid,
    name: &str,
) -> Vec<Value> {
    let r = tools::agent_lookup::find_agent(
        server,
        &viewer(pool, who).await,
        FindAgentParams {
            name: name.to_string(),
            kind: None,
            role: None,
            limit: None,
        },
    )
    .await
    .expect("find_agent");
    first_text(&r)["results"]
        .as_array()
        .expect("results")
        .clone()
}

fn counts(card: &Value) -> (i64, i64) {
    (
        card["counts"]["authored_papers"].as_i64().expect("papers"),
        card["counts"]["asserted_claims"].as_i64().expect("claims"),
    )
}

/// Both tools are `claims:admin` at dispatch: a `claims:write` token is
/// refused (the twin answers it 403), a `claims:admin` one passes the gate.
#[test]
fn a_claims_write_token_is_refused_both_tools_at_dispatch() {
    let writer = token(Uuid::new_v4(), &["claims:read", "claims:write"]);
    let admin = token(
        Uuid::new_v4(),
        &[epigraph_mcp::scope_map::CLAIMS_ADMIN, "claims:write"],
    );
    for tool in ["link_agent_identity", "unlink_agent_identity"] {
        assert_eq!(
            epigraph_mcp::scope_map::required_scope(tool),
            Some(epigraph_mcp::scope_map::CLAIMS_ADMIN),
            "{tool}"
        );
        let refused = epigraph_mcp::EpiGraphMcpFull::enforce_tool_scope(Some(&writer), tool)
            .expect_err("a claims:write token is refused");
        assert_eq!(refused.code, rmcp::model::ErrorCode::INVALID_REQUEST);
        assert!(
            refused.message.contains("claims:admin"),
            "{}",
            refused.message
        );
        assert_eq!(
            epigraph_mcp::errors::http_class(&refused),
            epigraph_mcp::errors::HttpClass::Forbidden,
            "{tool}: a 403 on the HTTP twin"
        );
        epigraph_mcp::EpiGraphMcpFull::enforce_tool_scope(Some(&admin), tool)
            .expect("a claims:admin token passes the gate");
    }
}

/// An admin links then unlinks; linking two humans is the definer's AIL05 as
/// `invalid_params`; a second unlink is AIL08, a denial.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_link_and_unlink_round_trip_and_two_humans_are_refused(pool: PgPool) {
    let server = app_server(&pool).await;
    let adm = admin(&pool).await;
    let person = public_human(&pool, "Zola Fenn").await;
    let other = public_human(&pool, "Ansel Morrow").await;
    let (record, _) = ingested_author(&pool, "Zola Fenn").await;

    let linked = link(&server, &pool, adm, record, person)
        .await
        .expect("an admin links");
    assert_eq!(linked["ingest_agent_id"], record.to_string());
    assert_eq!(linked["human_agent_id"], person.to_string());
    let link_id = linked["link_id"].as_str().expect("link_id").to_string();

    let two = link(&server, &pool, adm, other, person)
        .await
        .expect_err("two humans are refused");
    assert_eq!(two.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    assert!(two.message.starts_with("AIL05"), "{}", two.message);
    assert_eq!(
        epigraph_mcp::errors::http_class(&two),
        epigraph_mcp::errors::HttpClass::BadRequest
    );

    let not_admin = link(&server, &pool, person, record, person)
        .await
        .expect_err("a non-admin is refused");
    assert_eq!(not_admin.code, rmcp::model::ErrorCode::INVALID_REQUEST);
    assert!(
        not_admin.message.starts_with("AIL01"),
        "{}",
        not_admin.message
    );

    let ended = unlink(&server, &pool, adm, &link_id)
        .await
        .expect("an admin unlinks");
    assert_eq!(ended["link_id"], link_id);
    let again = unlink(&server, &pool, adm, &link_id)
        .await
        .expect_err("a second unlink is refused");
    assert_eq!(again.code, rmcp::model::ErrorCode::INVALID_REQUEST);
    assert!(again.message.starts_with("AIL08"), "{}", again.message);
}

/// `get_agent` on the human lists the record and counts its rows under the
/// caller's viewer (the ingester three claims, an outsider two); `find_agent`
/// answers one card; the record is still its own card by id; unlink splits.
#[sqlx::test(migrations = "../../migrations")]
async fn the_card_and_find_agent_fold_a_linked_record(pool: PgPool) {
    let server = app_server(&pool).await;
    let adm = admin(&pool).await;
    let person = public_human(&pool, "Bryn Calloway").await;
    let (record, ing) = ingested_author(&pool, "Bryn Calloway").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "outsider").await;

    assert_eq!(counts(&get(&server, &pool, outsider, person).await), (0, 0));
    assert_eq!(
        find(&server, &pool, outsider, "Bryn Calloway").await.len(),
        2
    );

    let linked = link(&server, &pool, adm, record, person)
        .await
        .expect("link");

    let inside = get(&server, &pool, ing, person).await;
    assert_eq!(
        inside["linked_identities"][0]["agent_id"],
        record.to_string()
    );
    assert_eq!(inside["linked_identities"][0]["link_id"], linked["link_id"]);
    assert_eq!(
        counts(&inside),
        (2, 3),
        "the ingester reads both papers and all three claims"
    );
    let outside = get(&server, &pool, outsider, person).await;
    assert_eq!(
        counts(&outside),
        (1, 2),
        "an outsider counts only what it can read: not the hidden paper or claim"
    );

    let found = find(&server, &pool, outsider, "Bryn Calloway").await;
    assert_eq!(found.len(), 1, "one person: {found:?}");
    assert_eq!(found[0]["id"], person.to_string());
    assert_eq!(
        found[0]["linked_identities"][0]["agent_id"],
        record.to_string()
    );

    let rec = get(&server, &pool, outsider, record).await;
    assert_eq!(rec["id"], record.to_string(), "the record by id");
    assert_eq!(rec["linked_to"]["agent_id"], person.to_string());

    unlink(
        &server,
        &pool,
        adm,
        linked["link_id"].as_str().expect("link_id"),
    )
    .await
    .expect("unlink");
    let split = get(&server, &pool, ing, person).await;
    assert_eq!(counts(&split), (0, 0));
    assert_eq!(split["linked_identities"], serde_json::json!([]));
    assert_eq!(
        find(&server, &pool, outsider, "Bryn Calloway").await.len(),
        2
    );
}
