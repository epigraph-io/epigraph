#![cfg(feature = "db")]
//! `GET /api/v1/claims` as a timeline (backlog ea26d7aa): a `(created_at, id)`
//! keyset cursor (`after` / `next_cursor`) over the list, with `theme_id`.
//! The links among a page's claims (`include_links`) are pinned in
//! `claims_query_scoped_read.rs`.
//!
//! Every request goes through the full router with a real bearer, on an
//! `AppState` whose pools are both the APPLICATION ROLE, so a row the caller
//! may not read is filtered by the database as well as by the statement, and
//! "a stranger does not see it" can fail.
//!
//! What each test pins:
//!
//! * walking `next_cursor` visits every visible theme claim exactly once, in
//!   `(created_at, id)` order, in both directions, including claims that
//!   share one `created_at` (the id tiebreak); `total` is the same on every
//!   page (the cursor narrows the page, never the count);
//! * `after` with a non-zero `offset`, with `sort_by=truth_value`, or as a
//!   malformed token is a 400, never a silently different page.

mod common;
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::create_router;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool};

async fn app_role_state(pool: &PgPool) -> AppState {
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
}

async fn get(state: &AppState, caller: Uuid, query: &str) -> (StatusCode, Value) {
    let token = common::mint_token_with_agent(&["claims:read"], caller);
    let resp = create_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/claims?{query}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

async fn theme(pool: &PgPool, label: &str) -> Uuid {
    sqlx::query_scalar("INSERT INTO claim_themes (label) VALUES ($1) RETURNING id")
        .bind(label)
        .fetch_one(pool)
        .await
        .expect("insert theme")
}

/// Put `claim` in `theme` at `at`.
async fn place(pool: &PgPool, claim: Uuid, theme: Uuid, at: &str) {
    sqlx::query("UPDATE claims SET theme_id = $2, created_at = $3::timestamptz WHERE id = $1")
        .bind(claim)
        .bind(theme)
        .bind(at)
        .execute(pool)
        .await
        .expect("place claim");
}

fn ids(body: &Value) -> Vec<Uuid> {
    body["claims"]
        .as_array()
        .unwrap_or_else(|| panic!("no claims array: {body}"))
        .iter()
        .map(|c| c["id"].as_str().expect("id").parse().expect("uuid"))
        .collect()
}

/// Walk every page of `query` by `next_cursor`, asserting `total` never moves.
async fn walk(state: &AppState, caller: Uuid, query: &str) -> (Vec<Uuid>, usize, usize) {
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    let mut total: Option<u64> = None;
    let mut pages = 0;
    loop {
        let q = match &after {
            Some(a) => format!("{query}&after={a}"),
            None => query.to_string(),
        };
        let (status, body) = get(state, caller, &q).await;
        assert_eq!(status, StatusCode::OK, "{q}: {body}");
        let t = body["total"].as_u64().expect("total");
        match total {
            None => total = Some(t),
            Some(prev) => assert_eq!(
                prev, t,
                "the cursor narrows the page, never the total: {body}"
            ),
        }
        out.extend(ids(&body));
        pages += 1;
        assert!(pages < 20, "the walk does not end: {body}");
        match body["next_cursor"].as_str() {
            Some(c) => after = Some(c.to_string()),
            None => break,
        }
    }
    (out, usize::try_from(total.unwrap_or(0)).unwrap(), pages)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_themes_claims_walk_by_cursor_in_date_order_each_once(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (author, _) = viewer_fixture::seed_agent_with_group(&pool, "author").await;
    let (stranger, _) = viewer_fixture::seed_agent_with_group(&pool, "stranger").await;
    let (owner, owner_group) = viewer_fixture::seed_agent_with_group(&pool, "owner").await;
    let a = theme(&pool, "timeline-a").await;
    let b = theme(&pool, "timeline-b").await;

    // Five visible claims in theme A: three share one timestamp, so only the
    // id tiebreak orders them.
    let mut visible: Vec<(String, Uuid)> = Vec::new();
    for (i, at) in [
        "2026-03-01T00:00:00Z",
        "2026-03-02T00:00:00Z",
        "2026-03-02T00:00:00Z",
        "2026-03-02T00:00:00Z",
        "2026-03-04T00:00:00Z",
    ]
    .iter()
    .enumerate()
    {
        let c =
            viewer_fixture::seed_public_claim(&pool, author, &format!("timeline claim {i}")).await;
        place(&pool, c, a, at).await;
        visible.push((at.to_string(), c));
    }
    // In theme A but private to another group: not the stranger's.
    let hidden = viewer_fixture::seed_group_claim(&pool, owner, owner_group, "hidden").await;
    place(&pool, hidden, a, "2026-03-03T00:00:00Z").await;
    // Visible, but in theme B.
    let other = viewer_fixture::seed_public_claim(&pool, author, "other theme").await;
    place(&pool, other, b, "2026-03-03T00:00:00Z").await;

    visible.sort();
    let asc: Vec<Uuid> = visible.iter().map(|(_, c)| *c).collect();
    let desc: Vec<Uuid> = asc.iter().rev().copied().collect();

    // CALIBRATION: the unfiltered list sees the other theme's claim, so its
    // absence below is the theme filter's doing.
    let (status, all) = get(&state, stranger, "limit=100").await;
    assert_eq!(status, StatusCode::OK, "{all}");
    assert!(ids(&all).contains(&other), "{all}");
    assert!(!ids(&all).contains(&hidden), "{all}");

    let base = format!("theme_id={a}&sort_by=created_at&limit=2");
    let (got, total, pages) = walk(&state, stranger, &format!("{base}&sort_order=asc")).await;
    assert_eq!(got, asc, "every visible theme claim once, oldest first");
    assert_eq!(total, 5, "total is the theme's visible claims");
    assert_eq!(pages, 3);

    let (got, total, _) = walk(&state, stranger, &format!("{base}&sort_order=desc")).await;
    assert_eq!(got, desc, "every visible theme claim once, newest first");
    assert_eq!(total, 5);

    // The owner sees its own private theme claim in its place.
    let (got, total, _) = walk(&state, owner, &format!("{base}&sort_order=asc")).await;
    assert_eq!(total, 6);
    assert_eq!(got.len(), 6);
    assert_eq!(got[4], hidden, "{got:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cursor_that_cannot_mean_one_page_is_refused(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (author, _) = viewer_fixture::seed_agent_with_group(&pool, "author").await;
    for i in 0..3 {
        viewer_fixture::seed_public_claim(&pool, author, &format!("refusal claim {i}")).await;
    }
    let (status, body) = get(&state, author, "limit=2").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cursor = body["next_cursor"]
        .as_str()
        .unwrap_or_else(|| panic!("a full page carries a cursor: {body}"))
        .to_string();

    for bad in [
        format!("after={cursor}&offset=1"),
        format!("after={cursor}&sort_by=truth_value"),
        "after=not-a-cursor".to_string(),
    ] {
        let (status, body) = get(&state, author, &bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    let (status, body) = get(&state, author, &format!("after={cursor}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(ids(&body).len(), 1, "{body}");
    assert!(body["next_cursor"].is_null(), "a short page ends: {body}");
}

async fn supports(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    viewer_fixture::seed_edge(pool, source, target).await
}

/// The ids of a body's `links`, in the order served.
fn link_ids(body: &Value) -> Vec<Uuid> {
    body["links"]
        .as_array()
        .unwrap_or_else(|| panic!("no links array: {body}"))
        .iter()
        .map(|l| l["id"].as_str().expect("id").parse().expect("uuid"))
        .collect()
}

/// Every page of `query`: its claims and its links.
async fn pages(state: &AppState, caller: Uuid, query: &str) -> Vec<(Vec<Uuid>, Vec<Uuid>)> {
    let mut out = Vec::new();
    let mut after = String::new();
    loop {
        let (status, body) = get(state, caller, &format!("{query}&after={after}")).await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        assert_eq!(body["links_across_pages"], Value::Bool(true), "{body}");
        out.push((ids(&body), link_ids(&body)));
        assert!(out.len() < 10, "the walk does not end: {body}");
        match body["next_cursor"].as_str() {
            Some(c) => after = c.to_string(),
            None => return out,
        }
    }
}

/// With `links_across_pages=true` a link between two pages arrives once, on
/// the page that holds its later end, whichever way it points and whichever
/// way the walk runs. A link to a claim the walk does not hold (another
/// theme's, a superseded one, one before the walk's start, one the caller
/// cannot read) never arrives.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_across_pages_arrives_once_with_its_later_end(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (author, _) = viewer_fixture::seed_agent_with_group(&pool, "author").await;
    let (reader, _) = viewer_fixture::seed_agent_with_group(&pool, "reader").await;
    let (owner, owner_group) = viewer_fixture::seed_agent_with_group(&pool, "owner").await;
    let t = theme(&pool, "across").await;
    let elsewhere = theme(&pool, "elsewhere").await;
    let mut c = Vec::new();
    for day in 1..=4 {
        let id = viewer_fixture::seed_public_claim(&pool, author, &format!("claim {day}")).await;
        place(&pool, id, t, &format!("2026-03-0{day}T00:00:00Z")).await;
        c.push(id);
    }
    let other = viewer_fixture::seed_public_claim(&pool, author, "another theme").await;
    place(&pool, other, elsewhere, "2026-03-01T00:00:00Z").await;
    let retired = viewer_fixture::seed_public_claim(&pool, author, "retired").await;
    place(&pool, retired, t, "2026-03-01T06:00:00Z").await;
    let hidden = viewer_fixture::seed_group_claim(&pool, owner, owner_group, "hidden").await;
    place(&pool, hidden, t, "2026-03-01T12:00:00Z").await;

    let within = supports(&pool, c[0], c[1]).await;
    let back = supports(&pool, c[2], c[1]).await;
    let forth = supports(&pool, c[0], c[3]).await;
    for absent in [other, retired, hidden] {
        supports(&pool, c[2], absent).await;
        supports(&pool, absent, c[3]).await;
    }
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire");
    // A retracted link between two served claims.
    let retracted = supports(&pool, c[1], c[3]).await;
    let ended = sqlx::query("UPDATE edges SET valid_to = now() - interval '1 day' WHERE id = $1")
        .bind(retracted)
        .execute(&pool)
        .await
        .expect("retract")
        .rows_affected();
    assert_eq!(ended, 1);

    let base =
        format!("theme_id={t}&is_current=true&include_links=true&links_across_pages=true&limit=2");
    let asc = pages(&state, reader, &format!("{base}&sort_order=asc")).await;
    assert_eq!(asc[0], (vec![c[0], c[1]], vec![within]));
    assert_eq!(asc[1].0, vec![c[2], c[3]]);
    let mut second = asc[1].1.clone();
    second.sort_unstable();
    let mut want = vec![back, forth];
    want.sort_unstable();
    assert_eq!(second, want, "both crossing links, and no other");

    let desc = pages(&state, reader, &format!("{base}&sort_order=desc")).await;
    assert_eq!(desc[0], (vec![c[3], c[2]], vec![]));
    assert_eq!(desc[1].0, vec![c[1], c[0]]);
    assert_eq!(
        desc[1].1.first(),
        Some(&within),
        "the page's own link comes before the crossing ones"
    );
    assert_eq!(desc[1].1.len(), 3);

    // The walk's start bounds the earlier ends too.
    let late = pages(
        &state,
        reader,
        &format!("{base}&sort_order=asc&created_after=2026-03-02T00:00:00Z"),
    )
    .await;
    let all: Vec<Uuid> = late.iter().flat_map(|p| p.1.clone()).collect();
    assert_eq!(all, vec![back], "claim 1 is before the start: {late:?}");

    // Without the parameter the page keeps its own links only.
    let (_, plain) = get(
        &state,
        reader,
        &format!("theme_id={t}&include_links=true&is_current=true&sort_order=asc&limit=4"),
    )
    .await;
    assert!(plain.get("links_across_pages").is_none(), "{plain}");

    for bad in [
        format!("theme_id={t}&links_across_pages=true"),
        "include_links=true&links_across_pages=true".to_string(),
        format!("theme_id={t}&include_links=true&links_across_pages=true&sort_by=truth_value"),
    ] {
        let (status, body) = get(&state, reader, &bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
}
