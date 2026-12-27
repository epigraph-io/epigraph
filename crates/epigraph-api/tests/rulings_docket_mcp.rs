//! The Rulings Docket MCP tools (backlog 3ed8be55) beside the HTTP docket
//! API, on ONE application-role (`epigraph_app`) `ScopedPool`: an item and
//! dossier an agent files with `docket_file_item_with_dossier` is the item
//! `GET /api/v1/rulings/docket` lists, with its dossier; a caller who does
//! not write the team files nothing; `docket_record_ruling` refuses every
//! caller that is not a human operator signed in as themselves, a team
//! writer agent and an operated agent alike, with nothing written, and
//! records the human operator's ruling.
//!
//! Each tool runs with an HTTP-shaped token naming the caller, so every write
//! is stamped from that caller. The raw `pool` is the harness superuser, used
//! only to seed and to read state back. Every text here is synthetic.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::{AgentRepository, ScopedPool, SessionGucMode};
use epigraph_mcp::tools::docket;
use epigraph_mcp::EpiGraphMcpFull;
use http_body_util::BodyExt;
use rmcp::model::ErrorCode;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

/// The router and the MCP server, both over one app-role `ScopedPool`.
async fn surfaces(pool: &PgPool) -> (Router, EpiGraphMcpFull) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw.clone(), ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped.clone());
    let router = create_router(state);

    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x3Du8; 32]).expect("signer");
    let embedder =
        epigraph_mcp::embed::McpEmbedder::new(raw.clone(), None).with_scoped_pool(scoped.clone());
    let server = EpiGraphMcpFull::new(raw, signer, embedder, false).with_scoped_pool(scoped);
    server.server_agent_id().await.expect("server agent");
    (router, server)
}

async fn team(pool: &PgPool, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(id)
    .bind(label)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

/// The token the MCP HTTP transport resolves for `agent`.
fn auth(agent: Uuid, client_type: ClientType) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type,
        scopes: vec!["claims:read".to_string(), "claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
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

fn id_of(v: &Value, field: &str) -> Uuid {
    v[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} in {v}"))
        .parse()
        .expect("uuid")
}

fn refusal<T: std::fmt::Debug>(r: Result<T, rmcp::model::ErrorData>) -> (ErrorCode, String) {
    let e = r.expect_err("a refusal");
    (e.code, e.message.to_string())
}

async fn file(
    server: &EpiGraphMcpFull,
    caller: &AuthContext,
    args: Value,
) -> Result<rmcp::model::CallToolResult, rmcp::model::ErrorData> {
    let viewer = epigraph_mcp::tools::viewer::request_viewer(server, Some(caller))
        .await
        .expect("the MCP viewer");
    let params = serde_json::from_value(args).expect("file params");
    docket::docket_file_item_with_dossier(server, &viewer, params, Some(caller)).await
}

/// `docket_record_ruling` as `caller`; `None` is the stdio server's own
/// agent.
async fn rule(
    server: &EpiGraphMcpFull,
    caller: Option<&AuthContext>,
    args: Value,
) -> Result<rmcp::model::CallToolResult, rmcp::model::ErrorData> {
    let viewer = epigraph_mcp::tools::viewer::request_viewer(server, caller)
        .await
        .expect("the MCP viewer");
    let params = serde_json::from_value(args).expect("ruling params");
    docket::docket_record_ruling(server, &viewer, params, caller).await
}

/// `docket_put_dossier` as `caller`.
async fn put_dossier(
    server: &EpiGraphMcpFull,
    caller: &AuthContext,
    args: Value,
) -> Result<rmcp::model::CallToolResult, rmcp::model::ErrorData> {
    let viewer = epigraph_mcp::tools::viewer::request_viewer(server, Some(caller))
        .await
        .expect("the MCP viewer");
    let params = serde_json::from_value(args).expect("dossier params");
    docket::docket_put_dossier(server, &viewer, params, Some(caller)).await
}

/// `docket_list` with `status: all` as `caller`.
async fn list_all(server: &EpiGraphMcpFull, caller: &AuthContext) -> Value {
    let viewer = epigraph_mcp::tools::viewer::request_viewer(server, Some(caller))
        .await
        .expect("the MCP viewer");
    tool_json(
        &docket::docket_list(
            server,
            &viewer,
            serde_json::from_value(json!({"status": "all"})).unwrap(),
        )
        .await
        .expect("docket_list"),
    )
}

/// Give `claim` exactly `labels`.
async fn set_labels(pool: &PgPool, claim: Uuid, labels: &[&str]) {
    sqlx::query("UPDATE claims SET labels = $2 WHERE id = $1")
        .bind(claim)
        .bind(labels.iter().map(|l| (*l).to_string()).collect::<Vec<_>>())
        .execute(pool)
        .await
        .expect("label the claim");
}

async fn labels_of(pool: &PgPool, claim: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT labels FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the claim's labels")
}

async fn get(router: &Router, path: &str, agent: Uuid) -> (StatusCode, Value) {
    let token = common::mint_token_with_agent(&["claims:read"], agent);
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    )
}

async fn count_labelled(pool: &PgPool, label: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claims WHERE $1 = ANY(labels)")
        .bind(label)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn count_edges(pool: &PgPool, source: Uuid, relationship: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges WHERE source_id = $1 AND relationship = $2")
        .bind(source)
        .bind(relationship)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A complete decision dossier citing `evidence`.
fn dossier(evidence: Uuid) -> Value {
    json!({
        "question": "Which synthetic path should the docket take?",
        "background": "A synthetic background.",
        "stakes": "Synthetic stakes: a wrong path costs a rework.",
        "options": [
            {"key": "path-a", "label": "Path A", "consequence": "A happens",
             "effort": "small", "follow_up": "watch A"},
            {"key": "path-b", "label": "Path B", "consequence": "B happens",
             "effort": "large", "follow_up": "watch B"}
        ],
        "recommendation": {"option_key": "path-a", "rationale": "A is cheaper."},
        "evidence": [evidence.to_string()],
        "context": [{"kind": "graph", "ref": "synthetic evidence claim",
                     "title": "Synthetic evidence", "claim_id": evidence.to_string()}]
    })
}

/// An agent that writes the team files a decision item and its dossier over
/// MCP; the HTTP docket lists that item, team-owned and agent-authored, with
/// the dossier (stakes and context as its fields, evidence in its
/// background); a caller who does not
/// write the team is refused and nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn an_mcp_filed_item_is_on_the_http_docket_and_a_non_writer_files_nothing(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let t = team(&pool, "dkt-team").await;
    let (alice, _) = fixture::seed_agent_with_group(&pool, "dkt-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "dkt-bob").await;
    let (dave, dave_group) = fixture::seed_agent_with_group(&pool, "dkt-dave").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    let evidence = fixture::seed_public_claim(&pool, alice, "dkt synthetic evidence").await;
    // Evidence private to a group the team writer is not in.
    let hidden = fixture::seed_group_claim(&pool, dave, dave_group, "dkt hidden evidence").await;

    // Refused: a reader and a non-member write nothing.
    for (who, label) in [(bob, "reader"), (dave, "non-member")] {
        let (code, msg) = refusal(
            file(
                &server,
                &auth(who, ClientType::Agent),
                json!({"group_id": t, "item": format!("dkt synthetic item by a {label}"),
                       "dossier": dossier(evidence)}),
            )
            .await,
        );
        assert_eq!(code, ErrorCode::INVALID_REQUEST, "{label}: {msg}");
        assert!(
            msg.contains(&format!("you are not a writer of team group {t}")),
            "{label}: {msg}"
        );
        assert!(msg.contains("nothing was written"), "{label}: {msg}");
    }
    // Refused: a team writer citing evidence it cannot read files nothing,
    // and the answer is the not-found of any unreadable id.
    let (code, msg) = refusal(
        file(
            &server,
            &auth(alice, ClientType::Agent),
            json!({"group_id": t, "item": "dkt synthetic item citing hidden evidence",
                   "dossier": dossier(hidden)}),
        )
        .await,
    );
    assert_eq!(
        code,
        ErrorCode::INVALID_PARAMS,
        "unreadable evidence: {msg}"
    );
    assert!(
        msg.contains(&format!("evidence claim {hidden} not found")),
        "unreadable evidence: {msg}"
    );
    assert_eq!(count_labelled(&pool, "decision").await, 0, "no item filed");
    assert_eq!(
        count_labelled(&pool, "ruling-dossier").await,
        0,
        "no dossier"
    );

    // Filed: the team writer's item and dossier, in one transaction.
    let out = file(
        &server,
        &auth(alice, ClientType::Agent),
        json!({"group_id": t, "item": "dkt synthetic decision item",
               "dossier": dossier(evidence)}),
    )
    .await
    .expect("a team writer files the item");
    let filed = tool_json(&out);
    assert_eq!(filed["item_was_created"], true, "{filed}");
    assert_eq!(filed["dossier_was_created"], true, "{filed}");
    let item = id_of(&filed, "item_id");
    let dossier_claim = id_of(&filed, "dossier_claim_id");

    let (labels, owner, author): (Vec<String>, Uuid, Uuid) =
        sqlx::query_as("SELECT labels, owner_group_id, agent_id FROM claims WHERE id = $1")
            .bind(item)
            .fetch_one(&pool)
            .await
            .expect("the item");
    assert!(labels.contains(&"backlog".to_string()), "{labels:?}");
    assert!(labels.contains(&"decision".to_string()), "{labels:?}");
    assert_eq!(owner, t, "the team owns the item");
    assert_eq!(author, alice, "the caller authors the item");
    assert_eq!(count_edges(&pool, item, "relates_to").await, 1);
    assert_eq!(
        count_edges(&pool, alice, "AUTHORED").await,
        2,
        "item + dossier"
    );

    // The HTTP docket lists it, with its dossier.
    let (status, page) = get(&router, "/api/v1/rulings/docket", alice).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let listed = page["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|i| i["item_id"] == item.to_string())
        .unwrap_or_else(|| panic!("the MCP-filed item is on the docket: {page}"));
    assert_eq!(listed["status"], "open", "{listed}");
    assert_eq!(listed["dossier_claim_id"], dossier_claim.to_string());
    let shown = &listed["dossier"];
    assert_eq!(
        shown["question"],
        "Which synthetic path should the docket take?"
    );
    let background = shown["background"].as_str().expect("background");
    assert!(background.contains(&evidence.to_string()), "{background}");
    assert!(!background.contains("Stakes:"), "{background}");
    assert_eq!(
        shown["stakes"],
        "Synthetic stakes: a wrong path costs a rework."
    );
    assert_eq!(shown["context"][0]["kind"], "graph");
    assert_eq!(shown["context"][0]["claim_id"], evidence.to_string());
    assert_eq!(shown["options"].as_array().map(Vec::len), Some(2));
    assert_eq!(shown["recommendation"]["option_key"], "path-a");

    // The MCP reads answer what the HTTP reads answer.
    let alice_token = auth(alice, ClientType::Agent);
    let viewer = epigraph_mcp::tools::viewer::request_viewer(&server, Some(&alice_token))
        .await
        .expect("the MCP viewer");
    let mcp_page = tool_json(
        &docket::docket_list(&server, &viewer, serde_json::from_value(json!({})).unwrap())
            .await
            .expect("docket_list"),
    );
    assert_eq!(mcp_page, page, "docket_list is the HTTP docket page");
    let (status, http_detail) =
        get(&router, &format!("/api/v1/rulings/docket/{item}"), alice).await;
    assert_eq!(status, StatusCode::OK, "{http_detail}");
    let mcp_detail = tool_json(
        &docket::docket_item(
            &server,
            &viewer,
            serde_json::from_value(json!({"item_id": item})).unwrap(),
        )
        .await
        .expect("docket_item"),
    );
    assert_eq!(mcp_detail, http_detail, "docket_item is the HTTP item");
    assert_eq!(
        mcp_detail["dossiers"][0]["claim_id"],
        dossier_claim.to_string()
    );
}

/// `docket_record_ruling` is the operator's: a team-writer agent over HTTP, an
/// agent client's token naming the human operator, a human client's token for
/// an agent that is not a registered operator, a stdio server agent operated
/// by a team-writer human, and a delegated token naming the human operator
/// are refused with nothing written; the
/// human operator, signed in as themselves, records the ruling and the HTTP
/// docket shows it as current.
#[sqlx::test(migrations = "../../migrations")]
async fn a_ruling_without_operator_authority_is_refused_and_the_operator_rules(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let t = team(&pool, "dkt-team").await;
    let (alice, _) = fixture::seed_agent_with_group(&pool, "dkt-alice").await;
    let (hana, _) = fixture::seed_human_operator(&pool, "dkt-hana").await;
    // Operated agents are stdio-only: the stdio server's own agent, operated
    // by the human.
    let operated = server.server_agent_id().await.expect("server agent");
    {
        let mut conn = pool.acquire().await.expect("acquire");
        AgentRepository::link_operator(&mut conn, operated, hana)
            .await
            .expect("link the agent to its human");
    }
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, hana, "writer").await;
    let evidence = fixture::seed_public_claim(&pool, alice, "dkt synthetic evidence").await;
    let filed = tool_json(
        &file(
            &server,
            &auth(alice, ClientType::Agent),
            json!({"group_id": t, "item": "dkt synthetic item to rule",
                   "dossier": dossier(evidence)}),
        )
        .await
        .expect("filed"),
    );
    let item = id_of(&filed, "item_id");
    let ruling = json!({"item_id": item, "group_id": t, "choice": "path-a",
                        "note": "synthetic note"});

    let alice_token = auth(alice, ClientType::Agent);
    // A token an AGENT client holds, naming the human's own principal: not the
    // human signed in as themselves.
    let hana_as_agent = auth(hana, ClientType::Agent);
    // A HUMAN client's own token whose agent is not a registered human
    // operator: the shape of every dynamically registered connector client.
    // Only the database predicate refuses it.
    let alice_as_human = auth(alice, ClientType::Human);
    for (caller, label) in [
        (Some(&alice_token), "team-writer agent"),
        (Some(&hana_as_agent), "agent client naming the human"),
        (
            Some(&alice_as_human),
            "human client, not a registered operator",
        ),
        (None, "operated stdio agent"),
    ] {
        let (code, msg) = refusal(rule(&server, caller, ruling.clone()).await);
        assert_eq!(code, ErrorCode::INVALID_REQUEST, "{label}: {msg}");
        assert!(msg.contains("human operator"), "{label}: {msg}");
        assert!(msg.contains("nothing was written"), "{label}: {msg}");
    }
    // A DELEGATED human-type token naming the registered operator: every other
    // check admits it (the viewer is the operator's own), so only the
    // tool's "undelegated" condition refuses it. The grant mints agent-type
    // tokens for operated agents, so this shape is the tool's own second
    // line; a minted run token is refused over the wire in
    // `run_token_grant.rs`.
    let hana_delegated = AuthContext {
        delegated_by: Some(alice),
        ..auth(hana, ClientType::Human)
    };
    let hana_viewer =
        epigraph_mcp::tools::viewer::request_viewer(&server, Some(&auth(hana, ClientType::Human)))
            .await
            .expect("the operator's viewer");
    let (code, msg) = refusal(
        docket::docket_record_ruling(
            &server,
            &hana_viewer,
            serde_json::from_value(ruling.clone()).expect("ruling params"),
            Some(&hana_delegated),
        )
        .await,
    );
    assert_eq!(code, ErrorCode::INVALID_REQUEST, "delegated: {msg}");
    assert!(msg.contains("human operator"), "delegated: {msg}");
    assert_eq!(
        count_labelled(&pool, "operator-ruling").await,
        0,
        "no ruling"
    );
    assert_eq!(count_edges(&pool, item, "RESOLVED_BY").await, 0, "no edge");

    // The operator may name the chosen option's label; it is stored beside
    // the ruling, not in its content.
    let mut labelled = ruling;
    labelled["option_label"] = json!("Path A, as the dossier names it");
    let out = rule(&server, Some(&auth(hana, ClientType::Human)), labelled)
        .await
        .expect("the human operator rules");
    let answer = tool_json(&out);
    assert_eq!(answer["was_created"], true, "{answer}");
    assert_eq!(answer["ruling"]["author_agent_id"], hana.to_string());
    assert_eq!(answer["ruling"]["owner_group_id"], t.to_string());
    assert_eq!(
        answer["ruling"]["option_label"], "Path A, as the dossier names it",
        "{answer}"
    );
    assert_eq!(count_labelled(&pool, "operator-ruling").await, 1);
    assert_eq!(count_edges(&pool, item, "RESOLVED_BY").await, 1);
    let ruling_id = id_of(&answer["ruling"], "claim_id");
    let content: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
        .bind(ruling_id)
        .fetch_one(&pool)
        .await
        .expect("the ruling claim");
    assert_eq!(content, format!("Ruling on {item}: path-a. synthetic note"));

    let (status, detail) = get(&router, &format!("/api/v1/rulings/docket/{item}"), alice).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["item"]["status"], "ruled", "{detail}");
    assert_eq!(detail["item"]["current_ruling"]["choice"], "path-a");
    assert_eq!(
        detail["item"]["current_ruling"]["option_label"],
        "Path A, as the dossier names it"
    );
}

/// Over MCP as over HTTP (operator ruling on backlog 5ac26a10, part c): a
/// `decision`-only claim another agent wrote is a record, so docket_list does
/// not show it and the operator's ruling on it is refused; docket_put_dossier
/// on it succeeds, adds no label to it, and puts it on the docket, where the
/// operator rules it. A `decision-record` claim still takes a dossier, but
/// stays off the docket and takes no ruling.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dossier_puts_a_decision_only_claim_on_the_mcp_docket(pool: PgPool) {
    let (router, server) = surfaces(&pool).await;
    let t = team(&pool, "dkt-team").await;
    let (alice, _) = fixture::seed_agent_with_group(&pool, "dkt-alice").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "dkt-carol").await;
    let (hana, _) = fixture::seed_human_operator(&pool, "dkt-hana").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, hana, "writer").await;
    let evidence = fixture::seed_public_claim(&pool, alice, "dkt synthetic evidence").await;
    let question = fixture::seed_public_claim(&pool, carol, "dkt synthetic decision-only").await;
    set_labels(&pool, question, &["decision"]).await;
    let record = fixture::seed_public_claim(&pool, carol, "dkt synthetic decision record").await;
    set_labels(&pool, record, &["decision-record", "decision", "backlog"]).await;
    let alice_token = auth(alice, ClientType::Agent);
    let hana_token = auth(hana, ClientType::Human);
    let listed = |page: &Value, id: Uuid| {
        page["items"]
            .as_array()
            .expect("items")
            .iter()
            .any(|i| i["item_id"] == id.to_string())
    };

    let page = list_all(&server, &alice_token).await;
    assert!(!listed(&page, question), "a decision-only record: {page}");
    assert!(!listed(&page, record), "a decision-record: {page}");
    for target in [question, record] {
        let (code, msg) = refusal(
            rule(
                &server,
                Some(&hana_token),
                json!({"item_id": target, "group_id": t, "choice": "path-a"}),
            )
            .await,
        );
        assert_eq!(code, ErrorCode::INVALID_PARAMS, "{target}: {msg}");
        assert!(msg.contains("not a docket item"), "{target}: {msg}");
    }
    assert_eq!(count_labelled(&pool, "operator-ruling").await, 0);

    // A decision-record takes a dossier, which never lists it or admits a
    // ruling.
    put_dossier(
        &server,
        &alice_token,
        json!({"item_id": record, "group_id": t, "dossier": dossier(evidence)}),
    )
    .await
    .expect("a dossier on a decision-record");
    assert!(
        !listed(&list_all(&server, &alice_token).await, record),
        "a dossier never lists a decision-record"
    );
    let (code, msg) = refusal(
        rule(
            &server,
            Some(&hana_token),
            json!({"item_id": record, "group_id": t, "choice": "path-a"}),
        )
        .await,
    );
    assert_eq!(code, ErrorCode::INVALID_PARAMS, "a decision-record: {msg}");
    assert!(msg.contains("not a docket item"), "{msg}");
    assert_eq!(count_labelled(&pool, "operator-ruling").await, 0);

    // The dossier: allowed on the decision-only claim, no label added.
    let filed = tool_json(
        &put_dossier(
            &server,
            &alice_token,
            json!({"item_id": question, "group_id": t, "dossier": dossier(evidence)}),
        )
        .await
        .expect("a dossier on a decision-only claim"),
    );
    assert_eq!(filed["was_created"], true, "{filed}");
    assert_eq!(
        labels_of(&pool, question).await,
        vec!["decision".to_string()],
        "docket_put_dossier adds no label to another agent's claim"
    );
    let page = list_all(&server, &alice_token).await;
    assert!(listed(&page, question), "the dossier put it on: {page}");
    let (status, http_page) = get(&router, "/api/v1/rulings/docket?status=all", alice).await;
    assert_eq!(status, StatusCode::OK, "{http_page}");
    assert_eq!(page, http_page, "docket_list is the HTTP docket page");

    // ... where the operator rules it.
    let answer = tool_json(
        &rule(
            &server,
            Some(&hana_token),
            json!({"item_id": question, "group_id": t, "choice": "path-a"}),
        )
        .await
        .expect("the operator rules the promoted item"),
    );
    assert_eq!(answer["was_created"], true, "{answer}");
    let (status, detail) = get(
        &router,
        &format!("/api/v1/rulings/docket/{question}"),
        alice,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["item"]["status"], "ruled", "{detail}");
}

/// Put `claim` in the review state `state` (migration 417), as a stage or a
/// decision leaves it.
async fn set_review_state(pool: &PgPool, claim: Uuid, state: &str) {
    sqlx::raw_sql(&format!(
        "SET session_replication_role = replica; \
         UPDATE claims SET candidate_state = '{state}', \
                candidate_decided_by = CASE WHEN '{state}' = 'rejected' THEN agent_id END, \
                candidate_decided_at = CASE WHEN '{state}' = 'rejected' THEN now() END, \
                candidate_reason = CASE WHEN '{state}' = 'rejected' THEN 'no' END \
          WHERE id = '{claim}'; \
         RESET session_replication_role;"
    ))
    .execute(pool)
    .await
    .expect("set the review state");
}

/// Over MCP: a ruling that waits for review, or was rejected, leaves its item
/// open, does not outrank a committed one, and is not reported as recorded
/// when it is sent again. An item that is not committed takes no dossier and
/// no ruling, and `docket_list` does not show it.
#[sqlx::test(migrations = "../../migrations")]
async fn only_committed_claims_count_on_the_mcp_docket(pool: PgPool) {
    let (_router, server) = surfaces(&pool).await;
    let t = team(&pool, "dkt-team").await;
    let (alice, _) = fixture::seed_agent_with_group(&pool, "dkt-alice").await;
    let (hana, _) = fixture::seed_human_operator(&pool, "dkt-hana").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, hana, "writer").await;
    let evidence = fixture::seed_public_claim(&pool, alice, "dkt synthetic evidence").await;
    let alice_token = auth(alice, ClientType::Agent);
    let hana_token = auth(hana, ClientType::Human);
    let status_of = |page: &Value, id: Uuid| {
        page["items"]
            .as_array()
            .expect("items")
            .iter()
            .find(|i| i["item_id"] == id.to_string())
            .map(|i| i["status"].clone())
    };
    for (state, arm) in [("candidate", "waiting"), ("rejected", "rejected")] {
        let item =
            fixture::seed_public_claim(&pool, alice, &format!("dkt synthetic item {arm}")).await;
        set_labels(&pool, item, &["decision", "backlog"]).await;
        let first = json!({"item_id": item, "group_id": t, "choice": "path-a"});
        let later = json!({"item_id": item, "group_id": t, "choice": "path-b"});
        let mut ids = Vec::new();
        for args in [&first, &later] {
            let answer = tool_json(
                &rule(&server, Some(&hana_token), args.clone())
                    .await
                    .expect("the operator rules"),
            );
            assert_eq!(answer["was_created"], true, "{arm}: {answer}");
            ids.push(id_of(&answer["ruling"], "claim_id"));
        }

        // The later ruling is not committed: the first is the current one, so
        // sending it again is a repeat. The later one is written again only
        // when it was rejected: a live write goes through beside a rejected
        // claim, and is refused by a waiting one.
        set_review_state(&pool, ids[1], state).await;
        let again = tool_json(
            &rule(&server, Some(&hana_token), first.clone())
                .await
                .expect("the first ruling is the current one"),
        );
        assert_eq!(again["was_created"], false, "{arm}: {again}");
        assert_eq!(again["ruling"]["is_current"], true, "{arm}: {again}");
        let sent = rule(&server, Some(&hana_token), later.clone()).await;
        if state == "candidate" {
            let (_, msg) = refusal(sent);
            assert!(msg.contains("not yet decided"), "{arm}: {msg}");
        } else {
            let answer = tool_json(&sent.expect("the operator rules again"));
            assert_eq!(answer["was_created"], true, "{arm}: {answer}");
            ids.push(id_of(&answer["ruling"], "claim_id"));
        }
        let page = list_all(&server, &alice_token).await;
        assert_eq!(
            status_of(&page, item),
            Some(json!("ruled")),
            "{arm}: {page}"
        );

        // None is: the item is open.
        for ruling in ids {
            set_review_state(&pool, ruling, state).await;
        }
        let page = list_all(&server, &alice_token).await;
        assert_eq!(status_of(&page, item), Some(json!("open")), "{arm}: {page}");

        // The item itself is not committed.
        set_review_state(&pool, item, state).await;
        let page = list_all(&server, &alice_token).await;
        assert_eq!(status_of(&page, item), None, "{arm}: {page}");
        let before = count_labelled(&pool, "ruling-dossier").await;
        let (code, msg) = refusal(
            put_dossier(
                &server,
                &alice_token,
                json!({"item_id": item, "group_id": t, "dossier": dossier(evidence)}),
            )
            .await,
        );
        assert_eq!(code, ErrorCode::INVALID_PARAMS, "{arm}: {msg}");
        assert!(msg.contains("takes no dossier"), "{arm}: {msg}");
        assert_eq!(
            count_labelled(&pool, "ruling-dossier").await,
            before,
            "{arm}"
        );
        let (code, msg) = refusal(
            rule(
                &server,
                Some(&hana_token),
                json!({"item_id": item, "group_id": t, "choice": "path-c"}),
            )
            .await,
        );
        assert_eq!(code, ErrorCode::INVALID_PARAMS, "{arm}: {msg}");
        assert!(msg.contains("not a docket item"), "{arm}: {msg}");
    }
}
