//! A `--read-only` server refuses every tool whose `SCOPE_MAP` scope is not a
//! `:read` scope, at the dispatcher, before the tool runs (backlog 9ab1ffcb).
//!
//! Read-only mode used to be a hand-placed `self.reject_if_read_only()?` line
//! in each write tool's wrapper. A write tool that forgot the line was served
//! on a read-only server, and the line sat wherever its author put it:
//! 31 wrappers, `submit_claim` among them, resolved the caller's viewer (a
//! database round trip that may provision rows) before they refused. The
//! refusal is now derived from `SCOPE_MAP` in `call_tool`, so the map that
//! gates a bearer's scope also decides what read-only mode refuses, for every
//! tool, before argument parsing, the wrapper's viewer resolution or
//! dispatch. (The delegated-token, elevation and HTTP-signer gates earlier
//! in `call_tool` still run first.)
//!
//! No database: the stdio dispatch runs on a lazy pool that points at a port
//! nothing listens on. A tool that reached its body would answer with an
//! unavailable or invalid-params error, never the read-only refusal.

use std::sync::Arc;

use epigraph_mcp::scope_map::{tool_writes, SCOPE_MAP};
use epigraph_mcp::stdio_transport::stdio_server_transport;
use epigraph_mcp::EpiGraphMcpFull;
use rmcp::model::CallToolRequestParams;
use rmcp::ServiceExt;
use serde_json::json;

const REFUSAL: &str = "read-only mode";

fn server(read_only: bool) -> EpiGraphMcpFull {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(100))
        .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
        .expect("connect_lazy never errors");
    let signer = Arc::new(epigraph_crypto::AgentSigner::generate());
    let embedder = Arc::new(epigraph_mcp::embed::McpEmbedder::new(pool.clone(), None));
    EpiGraphMcpFull::new_shared(pool, signer, embedder, read_only)
}

/// Serve `server` over an in-memory stdio pair and hand back the client.
async fn connect(
    server: EpiGraphMcpFull,
) -> (
    rmcp::service::RunningService<rmcp::RoleClient, ()>,
    tokio::task::JoinHandle<()>,
) {
    let (server_end, client_end) = tokio::io::duplex(1 << 20);
    let served = tokio::spawn(async move {
        let (read, write) = tokio::io::split(server_end);
        let running = server
            .serve(stdio_server_transport(read, write))
            .await
            .expect("server side of the stdio handshake");
        let _ = running.waiting().await;
    });
    let client =
        ().serve(tokio::io::split(client_end))
            .await
            .expect("client side of the stdio handshake");
    (client, served)
}

/// What the server answered: a JSON-RPC error's message and `data.kind`, an
/// error result's text (rmcp answers an argument it cannot parse with an
/// `is_error` result, not a JSON-RPC error) with no kind, or `"ok"` for a
/// tool that answered (a read needing no database, e.g. `list_mcp_tools`).
async fn call(
    client: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
    params: CallToolRequestParams,
) -> (String, Option<serde_json::Value>) {
    let name = params.name.to_string();
    match client.peer().call_tool(params).await {
        Ok(res) if res.is_error == Some(true) => (format!("{:?}", res.content), None),
        Ok(_) => ("ok".to_string(), None),
        Err(rmcp::ServiceError::McpError(e)) => {
            let kind = e.data.as_ref().and_then(|d| d.get("kind")).cloned();
            (e.message.to_string(), kind)
        }
        Err(other) => panic!("{name}: expected an error, got {other:?}"),
    }
}

/// The predicate is "not a `:read` scope", not "not `claims:read`": a
/// `groups:read` tool is a read, and a tool with no scope fails closed.
#[test]
fn the_write_predicate_follows_the_scope_map() {
    assert!(!tool_writes("query_claims"), "claims:read");
    assert!(!tool_writes("list_my_groups"), "groups:read");
    assert!(tool_writes("submit_claim"), "claims:write");
    assert!(tool_writes("create_team_group"), "groups:write");
    assert!(tool_writes("delete_edge"), "claims:admin");
    assert!(tool_writes("no_such_tool_7f3a"), "unmapped fails closed");
}

/// Every `claims:write`, `groups:write` and `claims:admin` tool is refused on
/// a read-only server with the read-only refusal (kind `forbidden`), whatever
/// its arguments; no `:read` tool is.
///
/// Red on the old code: the per-tool line ran inside the tool, after rmcp
/// parsed the arguments, so an argument-less call to every write tool was
/// answered "invalid params" instead (and `decide_match_candidate` /
/// `retire_match_candidate`, which refuse inside `tools::matching`, the same).
#[tokio::test]
async fn every_write_tool_is_refused_on_a_read_only_server() {
    let (client, served) = connect(server(true)).await;

    let mut writes = 0usize;
    let mut wrong = Vec::new();
    for (name, scope) in SCOPE_MAP {
        let (message, kind) = call(&client, CallToolRequestParams::new(*name)).await;
        let refused = message.contains(REFUSAL);
        if tool_writes(name) {
            writes += 1;
            if !refused || kind != Some(json!("forbidden")) {
                wrong.push(format!(
                    "{name} ({scope}) was not refused: {message} {kind:?}"
                ));
            }
        } else if refused {
            wrong.push(format!(
                "{name} ({scope}) is a read but was refused: {message}"
            ));
        }
    }
    assert!(
        writes >= 55,
        "the sweep must see the write tools; saw {writes}"
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    client.cancel().await.expect("client shuts down cleanly");
    let _ = served.await;
}

/// A well-formed `submit_claim` is refused before anything reads the
/// database. Red on the old code: its wrapper resolved the caller's viewer
/// first, so on a read-only server it touched the database and answered with
/// that failure instead of the refusal.
#[tokio::test]
async fn a_valid_write_is_refused_before_the_viewer_is_resolved() {
    let (client, served) = connect(server(true)).await;

    let args = json!({
        "content": "read-only refusal probe",
        "methodology": "deductive",
        "evidence_data": "probe",
        "evidence_type": "logical",
        "confidence": 0.5,
    });
    let params = CallToolRequestParams::new("submit_claim")
        .with_arguments(args.as_object().expect("object").clone());
    let (message, kind) = call(&client, params).await;
    assert!(message.contains(REFUSAL), "{message}");
    assert_eq!(kind, Some(json!("forbidden")), "{message}");

    client.cancel().await.expect("client shuts down cleanly");
    let _ = served.await;
}

/// The same server, writable, does not refuse: the gate reads the server's
/// mode, not just the tool's scope.
#[tokio::test]
async fn a_writable_server_does_not_refuse() {
    let (client, served) = connect(server(false)).await;
    let (message, _) = call(&client, CallToolRequestParams::new("submit_claim")).await;
    assert!(!message.contains(REFUSAL), "{message}");
    client.cancel().await.expect("client shuts down cleanly");
    let _ = served.await;
}

/// Source lock: the refusal runs in `call_tool` after the HTTP scope gate (so
/// an unauthenticated caller learns nothing about which tools write) and
/// before the `tool.invoked` event, the lineage write and dispatch.
#[test]
fn the_refusal_runs_before_every_write_call_tool_makes() {
    let path: std::path::PathBuf = [env!("CARGO_MANIFEST_DIR"), "src", "server.rs"]
        .iter()
        .collect();
    let src = std::fs::read_to_string(&path).expect("read server.rs");
    let body = &src[src.find("async fn call_tool(").expect("call_tool")..];
    let at = |needle: &str| {
        body.find(needle)
            .unwrap_or_else(|| panic!("`call_tool` no longer contains `{needle}`"))
    };
    let scope_gate = at("Self::enforce_tool_scope(");
    let refusal = at("self.refuse_if_read_only(&request.name)");
    assert!(
        scope_gate < refusal,
        "the read-only refusal must follow the scope gate"
    );
    for later in [
        "self.emit_tool_invoked(\n            &request.name,",
        "self.record_auth_lineage(",
        "self.tool_router.call(",
    ] {
        assert!(
            refusal < at(later),
            "the read-only refusal must precede `{later}`"
        );
    }
}
