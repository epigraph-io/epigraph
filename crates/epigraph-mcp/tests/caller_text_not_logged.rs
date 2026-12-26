//! What the server log holds when a dependency fails on a caller's text: the
//! kind of failure, its code or status, and lengths. The caller's query and a
//! federated extension's own words are not in it. Its own binary because
//! `traced_test` installs a global subscriber.

#[path = "support/federation_stub.rs"]
mod stub;
#[path = "support/token_exchange_endpoint.rs"]
mod tx;
#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use std::sync::Arc;

use epigraph_mcp::errors::federated_call_error;
use epigraph_mcp::federation::config::parse_extensions;
use epigraph_mcp::federation::FederationRegistry;
use tracing_test::traced_test;

const SECRET: &[u8] = b"this-secret-is-at-least-32-bytes-long!!";

/// `text` is in no line of this server's. rmcp's lines are left out: the stub
/// extension runs in this process and logs through it, and the binary's filter
/// (`log_filter`) decides which of them are written.
fn not_in_this_servers_lines(lines: &[&str], text: &str) -> Result<(), String> {
    match lines
        .iter()
        .find(|l| l.contains(text) && !l.contains(" rmcp::"))
    {
        Some(line) => Err(format!("{text} is logged: {line}")),
        None => Ok(()),
    }
}

/// Call `tool` on a stub extension with `quokka` in the arguments, and return
/// the caller's answer to its failure.
async fn failed_call(tool: &str) -> rmcp::ErrorData {
    let (addr, _control) = stub::spawn_controlled_stub(&[tool]).await;
    let config = parse_extensions(Some(&format!("ext=tcp:{addr};scope=ext:tools"))).expect("entry");
    let registry = FederationRegistry::build(config, "discovery-tok")
        .await
        .expect("build")
        .with_token_exchange(tx::spawn_token_endpoint(SECRET, &["ext"]).await.exchange());
    let token = tx::kernel_token(SECRET, &["ext:tools"]);
    let arguments = serde_json::json!({ "query": "quokka" });
    let e = registry
        .invoke(tool, &token, arguments.as_object().cloned())
        .await
        .expect_err("the stub fails this tool");
    assert!(!format!("{e}").contains("quokka"), "{e}");
    federated_call_error("ext", tool, e)
}

#[traced_test]
#[tokio::test]
async fn an_extensions_internal_error_is_logged_by_code_and_length() {
    let answer = failed_call(stub::INTERNAL_FAIL_TOOL).await;
    let withheld = stub::internal_fail_error().message;
    assert!(answer.message.contains("the extension's log"), "{answer:?}");
    assert!(logs_contain("JSON-RPC error -32603"));
    assert!(logs_contain(&format!(
        "{} bytes of message",
        withheld.len()
    )));
    assert!(logs_contain(stub::INTERNAL_FAIL_TOOL));
    logs_assert(|lines| not_in_this_servers_lines(lines, "stub_private_table"));
}

#[traced_test]
#[tokio::test]
async fn an_extensions_http_error_is_logged_by_status_and_length() {
    let answer = failed_call(stub::HTTP_ECHO_TOOL).await;
    assert!(!answer.message.contains("quokka"), "{answer:?}");
    assert!(logs_contain("federated call failed"));
    assert!(logs_contain("unexpected HTTP 400 answer"));
    assert!(logs_contain("bytes not shown"));
    logs_assert(|lines| not_in_this_servers_lines(lines, "quokka"));
}

/// What a dial says when the extension answers `initialize` under an id of its
/// own, with `outcome` as the rest of the answer.
async fn failed_dial(outcome: serde_json::Value) -> String {
    let answer = move |axum::Json(_): axum::Json<serde_json::Value>| {
        let mut body = serde_json::json!({ "jsonrpc": "2.0", "id": "quokka\nsecond line" });
        body.as_object_mut()
            .unwrap()
            .extend(outcome.as_object().unwrap().clone());
        async move { axum::Json(body) }
    };
    let router = axum::Router::new().route("/mcp", axum::routing::post(answer));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    match epigraph_mcp::federation::client::discovery_session(&addr, "discovery-tok").await {
        Ok(_) => panic!("the answer is not to this request"),
        Err(e) => e.to_string(),
    }
}

#[tokio::test]
async fn an_answer_under_another_id_is_named_without_the_id() {
    let result = serde_json::json!({ "result": {
        "protocolVersion": "2025-03-26",
        "capabilities": {},
        "serverInfo": { "name": "stub", "version": "0" },
    }});
    let error = serde_json::json!({ "error": { "code": -32600, "message": "quokka" } });
    for outcome in [result, error] {
        let said = failed_dial(outcome).await;
        assert!(
            said.ends_with("the extension answered initialize under another request id"),
            "{said:?}"
        );
        assert!(!said.contains("quokka") && !said.contains('\n'), "{said:?}");
    }
}

/// What an exchange says when the token endpoint answers `status` with `body`.
async fn failed_exchange(status: u16, body: serde_json::Value) -> String {
    let status = axum::http::StatusCode::from_u16(status).unwrap();
    let answer = move || async move { (status, axum::Json(body)) };
    let router = axum::Router::new().route("/oauth/token", axum::routing::post(answer));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/oauth/token", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    epigraph_mcp::federation::client::TokenExchange::new(&url)
        .expect("loopback")
        .exchange("caller-token", "ext")
        .await
        .expect_err("no access token was issued")
        .to_string()
}

#[tokio::test]
async fn a_refused_exchange_shows_an_error_code_and_no_other_text() {
    let code = failed_exchange(400, serde_json::json!({ "error": "invalid_target" })).await;
    assert!(code.contains("400 Bad Request, invalid_target"), "{code}");
    let text = serde_json::json!({ "error": "quokka\nsecond line" });
    let text = failed_exchange(400, text).await;
    assert!(text.contains("400 Bad Request, unknown"), "{text}");
    let other = serde_json::json!({ "issued_token_type": "quokka\ntype", "access_token": "t" });
    let other = failed_exchange(200, other).await;
    assert!(other.contains("another token type"), "{other}");
}

#[sqlx::test(migrations = "../../migrations")]
#[traced_test]
async fn a_recall_whose_embedder_fails_logs_the_querys_length(pool: sqlx::PgPool) {
    let scoped = viewer_fixture::scoped_pool(&pool).await;
    let embedder = epigraph_mcp::embed::McpEmbedder::new(pool.clone(), None)
        .with_generator(Arc::new(|_| Err("HTTP 503".to_string())));
    let server = epigraph_mcp::EpiGraphMcpFull::new(
        pool.clone(),
        epigraph_crypto::AgentSigner::generate(),
        embedder,
        false,
    )
    .with_scoped_pool(scoped);
    let (principal, _) = viewer_fixture::seed_agent_with_group(&pool, "asker").await;
    let viewer = epigraph_db::Viewer::resolve(&pool, principal)
        .await
        .expect("viewer");
    let params = serde_json::from_value(serde_json::json!({ "query": "quokka query" }))
        .expect("recall params");
    epigraph_mcp::tools::memory::recall(&server, &viewer, params)
        .await
        .expect("recall degrades to the lexical leg");
    assert!(logs_contain("recall: embedder failed"));
    assert!(logs_contain("HTTP 503"));
    assert!(logs_contain("query_bytes=12"));
    assert!(!logs_contain("quokka"));
}
