//! The page sizes `GET /api/v1/claims` and `GET /api/v1/claims/by-labels`
//! serve, over real HTTP (backlog 503d8712).
//!
//! Both endpoints take their page size from `routes/pagination.rs`'s
//! `PageParams::limit(20, 100)`: 20 with no `limit`, at most 100, at least 1.
//! The numbers are written out here, not read from the constants, so a change
//! to the pagination convention's defaults that would silently resize these
//! endpoints fails this test. `GET /api/v1/claims` keeps its `u32` wire type,
//! so a negative `limit` is a 400 there; `by-labels` takes an `i64` and serves
//! it at 1.
//!
//! Each test seeds 101 public rows sharing a per-run marker (content) and
//! label, so it is unaffected by other rows in a shared test database.
#![cfg(feature = "db")]

use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

mod common;

const SEEDED: usize = 101;

/// Seeds `SEEDED` public rows under a fresh marker and returns
/// `(pool, marker, token)`.
async fn seeded(prefix: &str) -> (PgPool, String, String) {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    let marker = format!("{prefix}-{}", Uuid::new_v4().simple());
    let agent = seed_agent(&pool).await;
    for i in 0..SEEDED {
        seed_claim(&pool, agent, &format!("{marker} row {i}"), &marker).await;
    }
    let (token, _) = common::test_bearer_token_with_seeded_client(&pool, &["claims:read"]).await;
    (pool, marker, token)
}

#[tokio::test(flavor = "multi_thread")]
async fn claims_list_serves_20_by_default_within_1_to_100() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let (_pool, marker, token) = seeded("zzq-page-size-list").await;
    let (addr, _shutdown) = common::spawn_app(&url).await;
    let client = reqwest::Client::new();

    // Rows served and the `limit` echoed.
    let mut served: Vec<(String, u16, usize, Value)> = Vec::new();
    for query in ["", "&limit=0", "&limit=1", "&limit=100", "&limit=500"] {
        let resp = client
            .get(format!(
                "http://{addr}/api/v1/claims?content_contains={marker}{query}"
            ))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let body: Value = resp.json().await.unwrap();
        let rows = body["claims"].as_array().map_or(0, Vec::len);
        served.push((query.to_string(), status, rows, body["limit"].clone()));
    }
    let want: Vec<(String, u16, usize, Value)> = [
        ("", 20),
        ("&limit=0", 1),
        ("&limit=1", 1),
        ("&limit=100", 100),
        ("&limit=500", 100),
    ]
    .into_iter()
    .map(|(q, n)| (q.to_string(), 200, n, Value::from(n)))
    .collect();
    assert_eq!(
        served, want,
        "GET /api/v1/claims: (query, status, rows, echoed limit)"
    );
    let negative = client
        .get(format!(
            "http://{addr}/api/v1/claims?content_contains={marker}&limit=-5"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        negative.status().as_u16(),
        400,
        "GET /api/v1/claims keeps its u32 `limit`: a negative one is refused"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn by_labels_serves_20_by_default_within_1_to_100() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let (_pool, marker, token) = seeded("zzq-page-size-labels").await;
    let (addr, _shutdown) = common::spawn_app(&url).await;
    let client = reqwest::Client::new();

    // Rows served (the body is a bare JSON array).
    let mut served: Vec<(String, u16, usize)> = Vec::new();
    for query in ["", "&limit=0", "&limit=-5", "&limit=100", "&limit=500"] {
        let resp = client
            .get(format!(
                "http://{addr}/api/v1/claims/by-labels?labels={marker}{query}"
            ))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let body: Value = resp.json().await.unwrap();
        served.push((
            query.to_string(),
            status,
            body.as_array().map_or(0, Vec::len),
        ));
    }
    let want: Vec<(String, u16, usize)> = [
        ("", 20),
        ("&limit=0", 1),
        ("&limit=-5", 1),
        ("&limit=100", 100),
        ("&limit=500", 100),
    ]
    .into_iter()
    .map(|(q, n)| (q.to_string(), 200, n))
    .collect();
    assert_eq!(
        served, want,
        "GET /api/v1/claims/by-labels: (query, status, rows)"
    );
}

async fn seed_agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    // A public_key prefix (D7) distinct from the other claims test binaries'.
    let pk: Vec<u8> = std::iter::repeat_n(0xD7, 16)
        .chain(id.as_bytes().iter().copied())
        .take(32)
        .collect();
    sqlx::query("INSERT INTO agents (id, public_key) VALUES ($1, $2)")
        .bind(id)
        .bind(&pk)
        .execute(pool)
        .await
        .expect("seed agent");
    id
}

async fn seed_claim(pool: &PgPool, agent_id: Uuid, content: &str, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id
        .as_bytes()
        .iter()
        .copied()
        .chain(std::iter::repeat_n(0, 16))
        .take(32)
        .collect();
    // Public, so the token's viewer sees every row on both endpoints.
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                             labels, is_current, visibility) \
         VALUES ($1, $2, $3, 0.5, $4, $5, true, 'public')",
    )
    .bind(id)
    .bind(content)
    .bind(hash)
    .bind(agent_id)
    .bind(vec![label.to_string()])
    .execute(pool)
    .await
    .expect("seed claim");
    id
}
