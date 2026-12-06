#![cfg(feature = "db")]
//! REST routes that take a caller's number in `[0.0, 1.0]` refuse one outside
//! it with a 400 naming the field, instead of clamping it to the nearest end
//! (backlog f489f694: a caller's input error is a 400).
//!
//! Covered here, through the full router (bearer layer, scope check):
//!   * `GET /api/v1/agents/:id/claims?min_truth=` (a query string carries `NaN`
//!     and `inf` too, so those are driven as well);
//!   * `POST /api/v1/conventions` `confidence` (JSON cannot carry `NaN`).
//!
//! `GET /api/v1/policies/network`, `POST /api/v1/workflows` and
//! `POST /api/v1/workflows/ingest` are pinned by their routes' unit tests, and
//! the alternative-sets twin by `mcp_twin_read_routes.rs`.

mod common;
use sqlx::postgres::PgPoolOptions;

/// Dropping the `oneshot::Sender` shuts the server down.
type ShutdownGuard = tokio::sync::oneshot::Sender<()>;

async fn pool_and_app() -> (sqlx::PgPool, std::net::SocketAddr, ShutdownGuard) {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    let (addr, shutdown) = common::spawn_app(&url).await;
    (pool, addr, shutdown)
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_claims_refuses_min_truth_outside_the_unit_interval() {
    let (pool, addr, _shutdown) = pool_and_app().await;
    let agent = common::seed_system_agent(&pool).await;
    let (token, _) = common::test_bearer_token_with_seeded_client(&pool, &["claims:read"]).await;
    let client = reqwest::Client::new();
    let get = |v: &'static str| {
        client
            .get(format!(
                "http://{addr}/api/v1/agents/{agent}/claims?min_truth={v}"
            ))
            .bearer_auth(&token)
            .send()
    };
    for v in ["1.5", "-0.1", "NaN", "inf"] {
        let resp = get(v).await.unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        assert_eq!(status, 400, "min_truth={v} must be a 400; body={text}");
        assert!(
            text.contains("min_truth"),
            "the 400 names the field: {text}"
        );
    }
    for v in ["0.0", "1.0"] {
        let resp = get(v).await.unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        assert_eq!(status, 200, "min_truth={v} is in range; body={text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn learn_convention_refuses_a_confidence_outside_the_unit_interval() {
    let (pool, addr, _shutdown) = pool_and_app().await;
    // The caller authors the convention, so its token names a provisioned
    // agent (a seeded client), as in `admin_scope_promotions_test.rs`.
    let (token, _) = common::test_bearer_token_with_seeded_client(&pool, &["claims:admin"]).await;
    let client = reqwest::Client::new();
    for v in [1.5, -0.1, 0.0, 1.0] {
        let content = format!("unit interval convention {v} {}", uuid::Uuid::new_v4());
        let resp = client
            .post(format!("http://{addr}/api/v1/conventions"))
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "content": content,
                "evidence": "seeded for the unit-interval test",
                "confidence": v,
            }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM claims WHERE content = $1")
            .bind(&content)
            .fetch_one(&pool)
            .await
            .unwrap();
        if (0.0..=1.0).contains(&v) {
            assert_eq!(status, 201, "confidence {v} is in range; body={text}");
            assert_eq!(rows, 1, "{v}");
        } else {
            assert_eq!(status, 400, "confidence {v} must be a 400; body={text}");
            assert!(
                text.contains("confidence"),
                "the 400 names the field: {text}"
            );
            assert_eq!(rows, 0, "a refused convention writes no claim ({v})");
        }
    }
}
