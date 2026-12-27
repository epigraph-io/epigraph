//! `link_epistemic` and `batch_link_epistemic` through the server's REAL tool-call paths (backlog
//! c2dbcf27). Over HTTP a token with `claims:write` but not `edges:write` is
//! refused with the scope error and nothing is written; the same principal
//! with `edges:write` links the same pair. Over stdio there is no bearer and
//! no scope gate, before and after the move.
//!
//! The HTTP test fails with the `link_epistemic` row of `SCOPE_MAP` at
//! `claims:write`: the first call then writes the edge.

use epigraph_mcp::stdio_transport::stdio_server_transport;
use epigraph_mcp::EpiGraphMcpFull;
use rmcp::model::CallToolRequestParams;
use rmcp::ServiceExt;
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "support/routed_listener.rs"]
mod routed;

use routed::{call, listener, token};

async fn public_claim(pool: &PgPool, owner: Uuid, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("routed edge endpoint {id}"))
    .bind(&hash)
    .bind(owner)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a public claim");
    id
}

async fn edges(pool: &PgPool, source: Uuid, target: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges \
         WHERE source_id = $1 AND target_id = $2 AND relationship = 'supports'",
    )
    .bind(source)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("count edges")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_token_without_edges_write_cannot_link_over_http(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "routed-link-owner").await;
    let source = public_claim(&pool, owner, group).await;
    let target = public_claim(&pool, owner, group).await;
    let args = serde_json::json!({
        "source_claim_id": source, "target_claim_id": target, "relationship": "supports"
    });

    let url = listener(&pool).await;
    let refused = call(
        &url,
        &token(owner, &["claims:read", "claims:write"]),
        "link_epistemic",
        args.clone(),
    )
    .await;
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("tool 'link_epistemic' requires scope 'edges:write'"),
        "the scope gate's refusal: {refused}"
    );
    assert_eq!(edges(&pool, source, target).await, 0, "nothing written");
    let refused = call(
        &url,
        &token(owner, &["claims:read", "claims:write"]),
        "batch_link_epistemic",
        serde_json::json!({ "edges": [&args] }),
    )
    .await;
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("tool 'batch_link_epistemic' requires scope 'edges:write'"),
        "the scope gate's refusal: {refused}"
    );
    assert_eq!(edges(&pool, source, target).await, 0, "nothing written");

    let admitted = call(
        &url,
        &token(owner, &["claims:read", "edges:write"]),
        "link_epistemic",
        args,
    )
    .await;
    let text = admitted["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("CALIBRATION: an edges:write token is served: {admitted}"));
    let body: serde_json::Value = serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("CALIBRATION: the tool's JSON reply ({e}): {admitted}"));
    assert_eq!(body["was_created"], true, "CALIBRATION: {body}");
    assert_eq!(edges(&pool, source, target).await, 1);

    // The batch form serves the same token: the reverse pair, a new edge.
    let admitted = call(
        &url,
        &token(owner, &["claims:read", "edges:write"]),
        "batch_link_epistemic",
        serde_json::json!({ "edges": [{
            "source_claim_id": target, "target_claim_id": source, "relationship": "supports"
        }] }),
    )
    .await;
    assert_eq!(
        edges(&pool, target, source).await,
        1,
        "CALIBRATION: an edges:write token is served: {admitted}"
    );
}

/// Each moved tool, called over stdio with no arguments, gets past dispatch to
/// its own argument check: no scope is asked for. No database is needed.
#[tokio::test]
async fn stdio_asks_no_scope_of_the_moved_tools() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(100))
        .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
        .expect("connect_lazy never errors");
    let server = EpiGraphMcpFull::new_shared(
        pool.clone(),
        Arc::new(epigraph_crypto::AgentSigner::generate()),
        Arc::new(epigraph_mcp::embed::McpEmbedder::new(pool, None)),
        false,
    );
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
    for tool in [
        "batch_link_epistemic",
        "link_alternative",
        "link_epistemic",
        "link_hierarchical",
        "patch_edge",
        "retract_bba",
        "submit_ds_evidence",
        "unretract_bba",
        "update_with_evidence",
    ] {
        let answer = match client
            .peer()
            .call_tool(CallToolRequestParams::new(tool))
            .await
        {
            Ok(result) => format!("{:?}", result.content),
            Err(e) => e.to_string(),
        };
        assert!(
            answer.contains("missing field"),
            "{tool} must reach its own argument check over stdio: {answer}"
        );
    }
    client.cancel().await.expect("client shuts down cleanly");
    let _ = served.await;
}
