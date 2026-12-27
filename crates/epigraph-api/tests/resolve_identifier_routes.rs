//! The identifier resolution surfaces (backlog 16f30831, K9): MCP
//! `resolve_external_id` and `resolve_claim_id_prefix` (with `kind`), and their
//! REST twins `GET /api/v1/resolve/external` and `GET /api/v1/resolve/prefix`,
//! on the application role so row security decides as in production.
//!
//! For each: the route answers what the tool answers, and an id naming only
//! records the caller cannot read answers exactly like one naming nothing
//! (the same 200, the same body but for the echoed id), never a 403 or 404.

#![cfg(feature = "db")]

mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::tools;
use epigraph_mcp::EpiGraphMcpFull;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

async fn surfaces(pool: &PgPool) -> (Router, EpiGraphMcpFull) {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw.clone(), ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped.clone());
    let router = create_router(state);
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x6Cu8; 32]).expect("signer");
    let embedder =
        epigraph_mcp::embed::McpEmbedder::new(raw.clone(), None).with_scoped_pool(scoped.clone());
    let server = EpiGraphMcpFull::new(raw, signer, embedder, false).with_scoped_pool(scoped);
    (router, server)
}

async fn mcp_viewer(server: &EpiGraphMcpFull, agent: Uuid) -> Viewer {
    let auth = epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type: epigraph_auth::ClientType::Agent,
        scopes: vec!["claims:read".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };
    tools::viewer::request_viewer(server, Some(&auth))
        .await
        .expect("the MCP viewer")
}

async fn get(router: &Router, path: &str, agent: Uuid) -> (StatusCode, Value) {
    let token = common::mint_token_with_agent(&["claims:read"], agent);
    let req = Request::builder()
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn tool_json(out: &rmcp::model::CallToolResult) -> Value {
    let text = out
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("the tool answers with a text block");
    serde_json::from_str(&text).expect("the tool's text is JSON")
}

/// Declare `properties.external` on a row (superuser pool).
async fn declare(pool: &PgPool, table: &str, id: Uuid, scheme: &str, ext: &str) {
    sqlx::query(&format!(
        "UPDATE {table} SET properties = jsonb_set(COALESCE(properties, '{{}}'::jsonb), \
         '{{external}}', jsonb_build_array(jsonb_build_object('scheme', $2::text, 'id', $3::text))) \
         WHERE id = $1"
    ))
    .bind(id)
    .bind(scheme)
    .bind(ext)
    .execute(pool)
    .await
    .expect("declare");
}

/// The tool's and the route's answer for one external id, asserted equal.
async fn both_external(router: &Router, server: &EpiGraphMcpFull, agent: Uuid, id: &str) -> Value {
    let viewer = mcp_viewer(server, agent).await;
    let tool = tools::claim_ids::resolve_external_id(
        server,
        &viewer,
        serde_json::from_value(json!({"scheme": "doi", "id": id})).unwrap(),
    )
    .await
    .expect("resolve_external_id");
    let (status, body) = get(
        router,
        &format!("/api/v1/resolve/external?scheme=doi&id={id}"),
        agent,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, tool_json(&tool), "the route and the tool disagree");
    body
}

fn without_echo(mut v: Value, key: &str) -> Value {
    v.as_object_mut().expect("object").remove(key);
    v
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_external_id_resolves_for_a_reader_and_reads_as_unknown_to_anyone_else(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "k9route").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "k9route-stranger").await;
    let private = fixture::seed_group_claim(&pool, member, group, "a private record").await;
    let public = fixture::seed_public_claim(&pool, member, "a public record").await;
    let edge = fixture::seed_edge_owned_by(&pool, private, public, "group", group).await;
    declare(&pool, "claims", private, "doi", "k9-hidden-claim").await;
    declare(&pool, "edges", edge, "doi", "k9-hidden-edge").await;
    declare(&pool, "claims", public, "doi", "k9-open").await;

    let mine = both_external(&router, &server, member, "k9-hidden-claim").await;
    assert_eq!(
        mine["matches"],
        json!([{"kind": "claim", "id": private, "is_current": true}])
    );
    let mine = both_external(&router, &server, member, "k9-hidden-edge").await;
    assert_eq!(mine["matches"][0]["kind"], "edge", "{mine}");

    let unknown = without_echo(
        both_external(&router, &server, stranger, "k9-unknown").await,
        "id",
    );
    for hidden in ["k9-hidden-claim", "k9-hidden-edge"] {
        assert_eq!(
            without_echo(
                both_external(&router, &server, stranger, hidden).await,
                "id"
            ),
            unknown,
            "{hidden}: a record the caller cannot read answers like an unknown id"
        );
    }
    let open = both_external(&router, &server, stranger, "k9-open").await;
    assert_eq!(open["matches"][0]["id"], json!(public), "{open}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_id_prefix_resolves_every_kind_and_hides_the_unreadable(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "k9prefix").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "k9prefix-stranger").await;
    let private = fixture::seed_group_claim(&pool, member, group, "an endpoint").await;
    let public = fixture::seed_public_claim(&pool, member, "another endpoint").await;
    let edge = fixture::seed_edge_owned_by(&pool, private, public, "group", group).await;
    let paper: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ('10.5555/k9-prefix', 'A group paper', 'group', $1) RETURNING id",
    )
    .bind(group)
    .fetch_one(&pool)
    .await
    .expect("paper");

    let evidence = fixture::seed_evidence(&pool, private, "document").await;
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, 'cool, then scan') RETURNING id",
    )
    .bind(private)
    .bind(member)
    .fetch_one(&pool)
    .await
    .expect("run");
    let analysis: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, agent_id, owner_group_id, \
         visibility) VALUES ('statistical', 'a t-test', $1, $2, 'group') RETURNING id",
    )
    .bind(member)
    .bind(group)
    .fetch_one(&pool)
    .await
    .expect("analysis");

    for (kind, record) in [
        ("edge", edge),
        ("paper", paper),
        ("evidence", evidence),
        ("run", run),
        ("analysis", analysis),
    ] {
        let prefix = record.simple().to_string()[..12].to_string();
        let mut answers = Vec::new();
        for agent in [member, stranger] {
            let viewer = mcp_viewer(&server, agent).await;
            let tool = tools::claim_ids::resolve_claim_id_prefix(
                &server,
                &viewer,
                serde_json::from_value(json!({"prefix": prefix, "kind": kind})).unwrap(),
            )
            .await
            .expect("resolve_claim_id_prefix");
            let (status, body) = get(
                &router,
                &format!("/api/v1/resolve/prefix?prefix={prefix}&kind={kind}"),
                agent,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(
                body,
                tool_json(&tool),
                "{kind}: the route and the tool disagree"
            );
            answers.push(body);
        }
        assert_eq!(answers[0]["kind"], kind);
        assert_eq!(
            answers[0]["matches"][0]["id"],
            json!(record),
            "{}",
            answers[0]
        );
        assert_eq!(
            answers[1]["matches"],
            json!([]),
            "{kind}: hidden from the stranger"
        );
        // An unreadable prefix is the same answer as a prefix naming nothing.
        let (_, nothing) = get(
            &router,
            &format!("/api/v1/resolve/prefix?prefix=00000000dead&kind={kind}"),
            stranger,
        )
        .await;
        assert_eq!(
            without_echo(answers[1].clone(), "prefix"),
            without_echo(nothing, "prefix")
        );
    }

    // An unknown kind: the tool's invalid_params, the route's 400, one text.
    let viewer = mcp_viewer(&server, member).await;
    let refused = tools::claim_ids::resolve_claim_id_prefix(
        &server,
        &viewer,
        serde_json::from_value(json!({"prefix": "30d8b667", "kind": "question"})).unwrap(),
    )
    .await
    .expect_err("an unknown kind is refused");
    let (status, body) = get(
        &router,
        "/api/v1/resolve/prefix?prefix=30d8b667&kind=question",
        member,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "BadRequest", "{body}");
    assert_eq!(
        body["details"]["message"],
        refused.message.as_ref(),
        "{body}"
    );
    assert_eq!(
        refused.message,
        "kind must be claim, edge, paper, evidence, run or analysis"
    );
}

/// `ambiguous` counts current holders only: an identity with one current
/// holder and a retired record of its lineage is not ambiguous; two current
/// holders (in two owner groups) are.
#[sqlx::test(migrations = "../../migrations")]
async fn ambiguous_counts_current_holders_not_lineage(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "k9ambig").await;
    let retired = fixture::seed_public_claim(&pool, member, "the retired holder").await;
    declare(&pool, "claims", retired, "doi", "k9-lineage").await;
    sqlx::query(
        "UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL \
         WHERE id = $1",
    )
    .bind(retired)
    .execute(&pool)
    .await
    .expect("retire");
    let current = fixture::seed_public_claim(&pool, member, "the current holder").await;
    declare(&pool, "claims", current, "doi", "k9-lineage").await;

    let one = both_external(&router, &server, member, "k9-lineage").await;
    assert_eq!(
        one["matches"],
        json!([
            {"kind": "claim", "id": current, "is_current": true},
            {"kind": "claim", "id": retired, "is_current": false}
        ]),
        "{one}"
    );
    assert_eq!(
        one["ambiguous"], false,
        "a lineage row is not a second holder"
    );

    let elsewhere = fixture::seed_group_claim(&pool, member, group, "another group's holder").await;
    declare(&pool, "claims", elsewhere, "doi", "k9-lineage").await;
    let two = both_external(&router, &server, member, "k9-lineage").await;
    assert_eq!(two["ambiguous"], true, "two current holders: {two}");
}
