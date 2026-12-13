//! Backlog 1646c653: on the APPLICATION role, the `--allow-unauthenticated-http`
//! listener reads PUBLIC rows only and writes nothing.
//!
//! The write opt-in that let that listener's callers write as its signer, and
//! read with the signer's groups, was removed; every unauthenticated listener
//! is the zero-membership reader. The sibling files pin that on the superuser
//! harness (`unauthenticated_listener_public_only.rs`, in process) and on the
//! compiled binary (`unauthenticated_listener_binary.rs`). A BYPASSRLS session
//! obeys only the in-query visibility predicate, so neither shows what row
//! security does with the reader's stamp. Here the server is built ONLY from a
//! `ScopedPool` downgraded to `epigraph_app` (`rolbypassrls = false`), its
//! plain pool is that `ScopedPool`'s inner pool, and the listener's principal
//! is resolved on that same pool, exactly as `main.rs` builds them. Seeding
//! runs on the superuser pool.
//!
//! Driven through the router `main` builds for that listener
//! (`unauthenticated_reader::listener_principal`,
//! `auth::inject_unauthenticated_context`, the real `call_tool`).
//!
//! CALIBRATION: the server agent's own viewer reads its group's claim on the
//! same application-role server, so the listener's "not found" is its
//! principal's, not a row the role cannot see at all.
//!
//! It passes on the pre-1646c653 code too (that code's DEFAULT listener was
//! already this one), so it is a regression pin, verified by mutation:
//! * the listener injecting the server agent
//!   (`UnauthenticatedPrincipal::lazily_from(server)`, the removed opt-in's
//!   principal) in place of `listener_principal`: the grouped principal-less
//!   viewer is refused, so the public claim is not served;
//! * `unauthenticated_context` carrying every scope (the removed opt-in's
//!   context): `submit_claim` passes the scope gate.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::first_text;
use epigraph_crypto::AgentSigner;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::types::GetClaimParams;
use epigraph_mcp::unauthenticated_reader::listener_principal;
use epigraph_mcp::{tools, EpiGraphMcpFull};
use sqlx::PgPool;
use uuid::Uuid;

const ACCEPT: &str = "application/json, text/event-stream";
const SESSION_HEADER: &str = "Mcp-Session-Id";
const SIGNER_SEED: u8 = 0x6a;

/// One `ScopedPool` on the application role and its inner pool, as `main.rs`
/// builds them. Refuses to run vacuously if the role can bypass row security.
async fn app_role_pools(pool: &PgPool) -> (PgPool, ScopedPool) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every assertion here would be vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    (scoped.inner().clone(), scoped)
}

fn server_on(plain: &PgPool, scoped: &ScopedPool, signer: &Arc<AgentSigner>) -> EpiGraphMcpFull {
    let embedder = Arc::new(
        epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone()),
    );
    EpiGraphMcpFull::new_shared(plain.clone(), signer.clone(), embedder, false)
        .with_scoped_pool(scoped.clone())
}

/// The router `main` builds for `--listen unix:… --allow-unauthenticated-http`
/// (TCP here only so the test can dial it; the middleware stack is the same),
/// every session on the application role.
async fn spawn(plain: PgPool, scoped: ScopedPool, signer: Arc<AgentSigner>) -> String {
    use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
    use rmcp::transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService,
    };
    let principal = listener_principal(plain.clone()).await;
    let service = StreamableHttpService::new(
        move || Ok(server_on(&plain, &scoped, &signer)),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    );
    let router = axum::Router::new().nest_service("/mcp", service).layer(
        axum::middleware::from_fn_with_state(
            principal,
            epigraph_mcp::auth::inject_unauthenticated_context,
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    format!("http://{addr}/mcp")
}

async fn read_sse_data(resp: &mut reqwest::Response) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut acc = String::new();
    loop {
        match tokio::time::timeout_at(deadline, resp.chunk()).await {
            Ok(Ok(Some(bytes))) => {
                acc.push_str(&String::from_utf8_lossy(&bytes));
                if acc
                    .lines()
                    .any(|l| l.starts_with("data:") && l.trim_end().len() > 5)
                {
                    return acc;
                }
            }
            _ => return acc,
        }
    }
}

async fn post(
    client: &reqwest::Client,
    url: &str,
    session: Option<&str>,
    body: serde_json::Value,
) -> reqwest::Response {
    // No Authorization header: this listener validates none.
    let mut req = client
        .post(url)
        .header("Accept", ACCEPT)
        .header("Content-Type", "application/json")
        .json(&body);
    if let Some(s) = session {
        req = req.header(SESSION_HEADER, s);
    }
    req.send().await.expect("POST")
}

async fn handshake(client: &reqwest::Client, url: &str) -> String {
    let mut resp = post(
        client,
        url,
        None,
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                       "clientInfo": {"name": "unauthenticated-app-role-test", "version": "0"}}
        }),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200, "initialize");
    let session = resp
        .headers()
        .get(SESSION_HEADER)
        .expect("session header")
        .to_str()
        .expect("ascii")
        .to_owned();
    let _ = read_sse_data(&mut resp).await;
    let notif = post(
        client,
        url,
        Some(&session),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await;
    assert_eq!(notif.status().as_u16(), 202, "notifications/initialized");
    session
}

async fn call(
    client: &reqwest::Client,
    url: &str,
    session: &str,
    id: u32,
    tool: &str,
    arguments: serde_json::Value,
) -> String {
    let mut resp = post(
        client,
        url,
        Some(session),
        serde_json::json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}
        }),
    )
    .await;
    read_sse_data(&mut resp).await
}

async fn claims_with_content(pool: &PgPool, content: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claims WHERE content = $1")
        .bind(content)
        .fetch_one(pool)
        .await
        .expect("claims by content")
}

#[sqlx::test(migrations = "../../migrations")]
async fn on_the_app_role_the_unauthenticated_listener_reads_public_rows_and_writes_nothing(
    pool: PgPool,
) {
    let (plain, scoped) = app_role_pools(&pool).await;

    // The listener's signer, registered (superuser) with its personal group,
    // so the group claim below is one the server agent reads.
    let signer = Arc::new(AgentSigner::from_bytes(&[SIGNER_SEED; 32]).expect("signer"));
    let server_agent = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(server_agent)
        .bind(signer.public_key().to_vec())
        .execute(&pool)
        .await
        .expect("register the signer agent");
    let group = {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::ensure_personal_group(&mut conn, server_agent)
            .await
            .expect("the signer's personal group")
    };
    let public = fixture::seed_public_claim(&pool, server_agent, "1646c653 public row").await;
    let private =
        fixture::seed_group_claim(&pool, server_agent, group, "1646c653 server-group row").await;

    // CALIBRATION: on the same application-role server, the server agent's own
    // viewer reads its group's claim.
    let server = server_on(&plain, &scoped, &signer);
    let member = Viewer::resolve(&pool, server_agent)
        .await
        .expect("the server agent's viewer");
    let shown = tools::claims::get_claim(
        &server,
        &member,
        GetClaimParams {
            claim_id: private.to_string(),
            frame_id: None,
            perspective_id: None,
            viewer_lens: None,
        },
    )
    .await
    .map(|r| first_text(&r).to_string())
    .expect("CALIBRATION: the server agent reads its group's claim on the application role");
    assert!(shown.contains("1646c653 server-group row"), "{shown}");

    let url = spawn(plain, scoped, signer).await;
    let client = reqwest::Client::new();
    let session = handshake(&client, &url).await;

    let served = call(
        &client,
        &url,
        &session,
        2,
        "get_claim",
        serde_json::json!({"claim_id": public.to_string()}),
    )
    .await;
    assert!(
        served.contains("1646c653 public row"),
        "CALIBRATION: the listener serves a public claim on the application role:\n{served}"
    );
    let hidden = call(
        &client,
        &url,
        &session,
        3,
        "get_claim",
        serde_json::json!({"claim_id": private.to_string()}),
    )
    .await;
    assert!(
        !hidden.contains("1646c653 server-group row")
            && hidden.contains(&format!("claim {private} not found")),
        "a claim in the server agent's group must read as NOT FOUND to an unauthenticated \
         caller on the application role:\n{hidden}"
    );

    for (i, (tool, content, args)) in [
        (
            "submit_claim",
            "1646c653 an unauthenticated submit",
            serde_json::json!({"content": "1646c653 an unauthenticated submit",
                "methodology": "extraction", "evidence_data": "x",
                "evidence_type": "empirical", "confidence": 0.5}),
        ),
        (
            "memorize",
            "1646c653 an unauthenticated memorize",
            serde_json::json!({"content": "1646c653 an unauthenticated memorize"}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let refused = call(&client, &url, &session, 4 + i as u32, tool, args).await;
        assert!(
            refused.contains("requires scope 'claims:write'")
                && refused.contains("no authenticated principal"),
            "{tool} must be refused at the scope gate on the unauthenticated listener:\n{refused}"
        );
        assert_eq!(
            claims_with_content(&pool, content).await,
            0,
            "{tool}: nothing written"
        );
    }
}
