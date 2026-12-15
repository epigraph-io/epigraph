//! A tool call whose other parameters arrived INSIDE a string argument gets a
//! hint that says so (backlog 3883e9e7).
//!
//! Five `submit_claim` calls from one agent session failed with "failed to
//! deserialize parameters: missing field `methodology`": the request carried
//! only `content`, and the other parameters were serialized inside it
//! (`...", "evidence_type": "logical", "methodology": "meta_analysis", ...`).
//! The error was accurate, but the agent read it as a quoting problem. The
//! argument refusal now keeps rmcp's text and adds a hint naming the
//! parameters that appear embedded, and only those.
//!
//! No database: the arguments fail to deserialize before the tool runs, and
//! the stdio dispatch runs on a lazy pool that points at a port nothing
//! listens on.

use std::sync::Arc;

use epigraph_mcp::stdio_transport::stdio_server_transport;
use epigraph_mcp::EpiGraphMcpFull;
use rmcp::model::CallToolRequestParams;
use rmcp::ServiceExt;
use serde_json::json;

fn server() -> EpiGraphMcpFull {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(100))
        .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
        .expect("connect_lazy never errors");
    let signer = Arc::new(epigraph_crypto::AgentSigner::generate());
    let embedder = Arc::new(epigraph_mcp::embed::McpEmbedder::new(pool.clone(), None));
    EpiGraphMcpFull::new_shared(pool, signer, embedder, false)
}

/// The text of a refused call's tool result (rmcp answers an argument that
/// does not deserialize with an `is_error` result, not a JSON-RPC error).
async fn refusal_text(
    client: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
    tool: &'static str,
    args: serde_json::Value,
) -> String {
    let params = CallToolRequestParams::new(tool)
        .with_arguments(args.as_object().expect("an object").clone());
    let res = client
        .peer()
        .call_tool(params)
        .await
        .expect("an argument refusal is a tool result");
    assert_eq!(res.is_error, Some(true), "{res:?}");
    let text = res
        .content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        text.starts_with("failed to deserialize parameters:"),
        "CALIBRATION: an argument refusal: {text}"
    );
    text
}

const HINT: &str = "appear to be embedded inside";

/// Red on the old code: the refusal carried rmcp's text and no hint.
/// Mutation: drop the hint from `call_tool` -> the first case fails; match a
/// bare parameter name instead of its quoted JSON key -> the prose case
/// fails; count parameters the caller did send -> the last case fails.
#[tokio::test]
async fn parameters_embedded_inside_content_are_named_in_the_refusal() {
    let (server_end, client_end) = tokio::io::duplex(1 << 20);
    let served = tokio::spawn(async move {
        let (read, write) = tokio::io::split(server_end);
        let running = server()
            .serve(stdio_server_transport(read, write))
            .await
            .expect("server side of the stdio handshake");
        let _ = running.waiting().await;
    });
    let client =
        ().serve(tokio::io::split(client_end))
            .await
            .expect("client side of the stdio handshake");

    // The item's repro: only `content`, the rest serialized inside it.
    let text = refusal_text(
        &client,
        "submit_claim",
        json!({
            "content": "Doubling the batch size halves the step count.\", \
                        \"evidence_data\": \"measured on two runs\", \
                        \"evidence_type\": \"logical\", \"methodology\": \"meta_analysis\", \
                        \"confidence\" : 0.75, \"labels\": [\"perf\"]}"
        }),
    )
    .await;
    assert!(text.contains("missing field `methodology`"), "{text}");
    assert!(text.contains(HINT), "{text}");
    assert!(text.contains("`content`"), "{text}");
    for name in [
        "evidence_data",
        "evidence_type",
        "methodology",
        "confidence",
        "labels",
    ] {
        assert!(text.contains(&format!("`{name}`")), "{name}: {text}");
    }

    // An ordinary missing field: no hint.
    let text = refusal_text(
        &client,
        "submit_claim",
        json!({ "content": "Doubling the batch size halves the step count." }),
    )
    .await;
    assert!(!text.contains(HINT), "{text}");

    // Content that only MENTIONS a parameter's name, not as a JSON key.
    let text = refusal_text(
        &client,
        "submit_claim",
        json!({
            "content": "The methodology was a meta_analysis; the evidence_type \
                        was \"logical\" and the confidence high."
        }),
    )
    .await;
    assert!(!text.contains(HINT), "{text}");

    // A quoted key the caller ALSO sent at the top level is not embedded:
    // here `methodology` is sent, and `evidence_data` is missing but not in
    // the content.
    let text = refusal_text(
        &client,
        "submit_claim",
        json!({
            "content": "A quoted fragment: \"methodology\": \"survey\"",
            "methodology": "survey"
        }),
    )
    .await;
    assert!(text.contains("missing field `evidence_data`"), "{text}");
    assert!(!text.contains(HINT), "{text}");

    client.cancel().await.expect("client shuts down cleanly");
    let _ = served.await;
}
