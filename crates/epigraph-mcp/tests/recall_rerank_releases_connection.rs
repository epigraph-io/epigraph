//! `recall_with_context` with `rerank: true` holds no database connection
//! while the reranker answers (backlog 99137fc5).
//!
//! It used to keep its one read checked out across the outside calls, so as
//! many slow reranks as the pool has connections stalled every other read.
//! Here the pool has ONE connection and the reranker does not answer until it
//! is told to.
//!
//! One test in its own binary: the reranker is configured through the process
//! environment.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::tools::recall::__test_only::recall_with_context_with_pgvec;
use epigraph_mcp::EpiGraphMcpFull;
use sqlx::PgPool;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

/// A unit vector at `deg` degrees from the query (`vec_angle(0.0)`).
fn vec_angle(deg: f64) -> String {
    let (s, c) = deg.to_radians().sin_cos();
    let mut v = vec!["0".to_string(); 1536];
    v[0] = format!("{c:.6}");
    v[1] = format!("{s:.6}");
    format!("[{}]", v.join(","))
}

/// A server whose one pool holds a single connection, on the application role,
/// so row security applies to every read.
async fn one_connection_server(pool: &PgPool) -> (EpiGraphMcpFull, ScopedPool) {
    let scoped = ScopedPool::connect_with_access_recorder_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        epigraph_db::ScopedPoolOptions {
            max_connections: 1,
            acquire_timeout: Duration::from_secs(3),
            statement_timeout: None,
        },
        Some("epigraph_app"),
    )
    .await
    .expect("a one-connection app-role ScopedPool");
    let plain = scoped.inner().clone();
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x58; 32]).expect("signer");
    let embedder = McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    let server =
        EpiGraphMcpFull::new(plain, signer, embedder, false).with_scoped_pool(scoped.clone());
    (server, scoped)
}

/// Read one whole HTTP request (headers and `content-length` body).
async fn read_request(socket: &mut tokio::net::TcpStream) {
    let mut request = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        let n = socket.read(&mut buf).await.expect("read the request");
        assert_ne!(n, 0, "the rerank request ended early");
        request.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&request);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let length: usize = head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse().ok())
            .expect("a content-length");
        if body.len() >= length {
            return;
        }
    }
}

/// While the reranker stalls, another read on the same one-connection pool is
/// served. Once it answers, the page is in ITS order and still holds the
/// caller's group-private claims, which row security shows only to a
/// connection stamped with the caller, so the second connection was stamped.
/// A claim hidden from the caller during the stall is not returned.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stalled_reranker_leaves_the_only_connection_to_other_reads(pool: PgPool) {
    fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "rerank-member").await;
    let (other, other_group) = fixture::seed_agent_with_group(&pool, "rerank-other").await;
    let near = fixture::seed_group_claim(&pool, member, group, "rerank near").await;
    let far = fixture::seed_group_claim(&pool, member, group, "rerank far").await;
    let hidden = fixture::seed_public_claim(&pool, other, "rerank hidden meanwhile").await;
    for (claim, deg) in [(near, 1.0), (far, 2.0), (hidden, 3.0)] {
        fixture::set_claim_embedding(&pool, claim, &vec_angle(deg)).await;
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the reranker");
    // The only test in this binary, so nothing else reads the environment.
    std::env::set_var(
        "RERANK_ENDPOINT",
        format!("http://{}/rerank", listener.local_addr().expect("addr")),
    );
    std::env::set_var("RERANK_API_KEY", "test");

    let (server, scoped) = one_connection_server(&pool).await;
    let viewer = Viewer::resolve(&pool, member).await.expect("the member");
    let params = serde_json::from_value(serde_json::json!({
        "query": "rerank probe", "limit": 3, "min_truth": 0.0, "rerank": true,
    }))
    .expect("params");
    let query = vec_angle(0.0);
    let recall = recall_with_context_with_pgvec(&server, &viewer, params, 1536, &query);

    let during_the_stall = async {
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(20), listener.accept())
            .await
            .expect("recall never called the reranker")
            .expect("accept");
        read_request(&mut socket).await;

        // The recall now waits on the reranker. The pool's acquire timeout is
        // 3 s, so a held connection fails this read.
        let other_read = async {
            let mut read = scoped.read_as(&viewer).await?;
            let one: i32 = sqlx::query_scalar("SELECT 1")
                .fetch_one(&mut *read)
                .await
                .expect("SELECT 1");
            read.commit().await?;
            Ok::<i32, epigraph_db::DbError>(one)
        }
        .await;
        sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
            .bind(hidden)
            .bind(other_group)
            .execute(&pool)
            .await
            .expect("hide a candidate from the member");

        // Candidates are sent in flat order: near, far, hidden.
        let body = r#"{"results":[{"index":1,"relevance_score":0.9},{"index":2,"relevance_score":0.8},{"index":0,"relevance_score":0.1}]}"#;
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .expect("answer the rerank");
        other_read
    };
    let (recalled, other_read) = tokio::join!(recall, during_the_stall);

    assert_eq!(
        other_read.expect("another read was refused while the reranker stalled"),
        1
    );
    let recalled = recalled.expect("the recall itself");
    let page: serde_json::Value =
        serde_json::from_str(&recalled.content[0].as_text().expect("a text result").text)
            .expect("JSON");
    let ids: Vec<Uuid> = page["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|h| serde_json::from_value(h["paragraph_id"].clone()).expect("paragraph_id"))
        .collect();
    assert_eq!(
        ids,
        vec![far, near],
        "want the reranker's order, without the claim hidden meanwhile: {page}"
    );
}
