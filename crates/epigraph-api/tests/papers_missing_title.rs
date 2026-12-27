#![cfg(feature = "db")]
//! `POST /api/v1/papers` without a title.
//!
//! Migration 001 lets `papers.title` be NULL, and a later registration fills
//! it. A `papers` table older than 001 can require a title. There the first
//! registration of a document without one is the caller's to fix: 400 naming
//! `title`, not a server error. A registered document needs no title on either
//! table.

use sqlx::PgPool;

mod common;
#[path = "viewer_fixture.rs"]
mod viewer_fixture;

async fn post(
    addr: std::net::SocketAddr,
    token: &str,
    body: serde_json::Value,
) -> (reqwest::StatusCode, serde_json::Value) {
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/papers"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .expect("send");
    let status = resp.status();
    (status, resp.json().await.unwrap_or_default())
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_new_paper_without_a_title_is_a_400_where_titles_are_required(pool: PgPool) {
    let url = viewer_fixture::database_url_for(&pool).await;
    let (addr, _shutdown) = common::spawn_app(&url).await;
    let (token, _) =
        common::test_bearer_token_with_seeded_client(&pool, &["claims:write", "claims:read"]).await;

    // 001's table: the title is not known yet.
    let (status, open) = post(addr, &token, serde_json::json!({"doi": "10.5555/title.a"})).await;
    assert_eq!(status, 200, "{open}");
    assert!(open["title"].is_null(), "{open}");
    // A later registration fills it.
    let titled = serde_json::json!({"doi": "10.5555/title.a", "title": "A Title"});
    let (status, filled) = post(addr, &token, titled).await;
    assert_eq!(status, 200, "{filled}");
    assert_eq!(filled["title"], "A Title", "{filled}");

    sqlx::query("ALTER TABLE papers ALTER COLUMN title SET NOT NULL")
        .execute(&pool)
        .await
        .expect("the older table");

    let (status, refused) = post(addr, &token, serde_json::json!({"doi": "10.5555/title.b"})).await;
    assert_eq!(status, 400, "{refused}");
    assert!(refused.to_string().contains("title"), "{refused}");
    let written: i64 = sqlx::query_scalar("SELECT count(*) FROM papers WHERE doi = $1")
        .bind("10.5555/title.b")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(written, 0, "a refused registration writes nothing");

    // Registered already: no title needed, and the stored one is returned.
    let (status, again) = post(addr, &token, serde_json::json!({"doi": "10.5555/title.a"})).await;
    assert_eq!(status, 200, "{again}");
    assert_eq!(again["id"], open["id"], "{again}");
    assert_eq!(again["title"], "A Title", "{again}");
}
