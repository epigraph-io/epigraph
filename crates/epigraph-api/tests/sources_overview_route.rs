#![cfg(feature = "db")]
//! `GET /api/v1/sources/overview` (backlog da4a8bc1): the sources of the
//! claims the caller may read (papers, filing agents, web hosts), each with
//! the caller's own claim count, cursor-paged.
//!
//! Every request goes through the full router with a real bearer, on an
//! `AppState` whose pools are both the APPLICATION ROLE: on the superuser pool
//! `epigraph_bypass()` is true, every claim and edge would be readable, and
//! "a stranger's count leaves it out" could not fail.
//!
//! A paper's `asserts` edge is written with the document ingest's own
//! primitive (`epigraph_db::create_ingest_written_edge_if_absent_conn`): the
//! repo counts only ingest-written assertions, as
//! `PaperRepository::count_asserted_claims` does, and
//! [`a_hand_written_asserts_edge_attributes_nothing`] pins that.
//!
//! Entries are looked up by id, never by position in the whole list, so rows
//! a migration seeds cannot move an assertion.

mod common;
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::create_router;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool};

async fn app_role_state(pool: &PgPool) -> AppState {
    app_role_state_in(pool, SessionGucMode::Session).await
}

async fn app_role_state_in(pool: &PgPool, mode: SessionGucMode) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    let url = database_url_for(pool).await;
    let scoped = ScopedPool::connect_downgraded_for_tests(&url, mode, "epigraph_app")
        .await
        .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
}

/// An agent with its personal group and a display name: `(agent, group)`.
async fn agent(pool: &PgPool, name: &str) -> (Uuid, Uuid) {
    let (id, group) = viewer_fixture::seed_agent_with_group(pool, name).await;
    sqlx::query("UPDATE agents SET display_name = $2 WHERE id = $1")
        .bind(id)
        .bind(name)
        .execute(pool)
        .await
        .expect("name the agent");
    (id, group)
}

async fn paper(pool: &PgPool, doi: &str, title: &str) -> Uuid {
    sqlx::query_scalar("INSERT INTO papers (doi, title) VALUES ($1, $2) RETURNING id")
        .bind(doi)
        .bind(title)
        .fetch_one(pool)
        .await
        .expect("paper")
}

/// `paper -asserts-> claim`, as `by`'s document ingest writes it
/// (ingest-written). Returns the edge id.
async fn asserts(pool: &PgPool, paper: Uuid, claim: Uuid, by: Uuid) -> Uuid {
    let mut conn = pool.acquire().await.expect("conn");
    epigraph_db::create_ingest_written_edge_if_absent_conn(
        &mut conn,
        None,
        "ingest_document",
        by,
        paper,
        "paper",
        claim,
        "claim",
        "asserts",
        None,
    )
    .await
    .expect("asserts")
    .0
    .id
}

/// `author`'s authorship of `paper`, as `by`'s document ingest writes it.
async fn authored(pool: &PgPool, author: Uuid, paper: Uuid, by: Uuid, position: i64) {
    let mut conn = pool.acquire().await.expect("conn");
    epigraph_db::create_ingest_written_edge_if_absent_conn(
        &mut conn,
        None,
        "ingest_document",
        by,
        author,
        "agent",
        paper,
        "paper",
        "authored",
        Some(json!({"position": position, "role": "author", "affiliations": []})),
    )
    .await
    .expect("authored edge");
}

async fn theme(pool: &PgPool, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO claim_themes (id, label, description) VALUES ($1, $2, 'fixture')")
        .bind(id)
        .bind(label)
        .execute(pool)
        .await
        .expect("theme");
    id
}

async fn set_theme(pool: &PgPool, claim: Uuid, theme: Uuid) {
    sqlx::query("UPDATE claims SET theme_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(theme)
        .execute(pool)
        .await
        .expect("theme the claim");
}

/// An evidence row on `claim` whose `source_url` is `url`.
async fn linked_evidence(pool: &PgPool, claim: Uuid, url: &str) {
    let ev = viewer_fixture::seed_evidence(pool, claim, "document").await;
    sqlx::query("UPDATE evidence SET source_url = $2 WHERE id = $1")
        .bind(ev)
        .bind(url)
        .execute(pool)
        .await
        .expect("link the evidence");
}

/// `GET /api/v1/sources/overview?<query>` as `caller`.
async fn get(state: &AppState, caller: Uuid, query: &str) -> (StatusCode, Value) {
    let token = common::mint_token_with_agent(&["claims:read"], caller);
    let resp = create_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/sources/overview?{query}"))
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

/// The `sources` array of one 200 page.
async fn sources(state: &AppState, caller: Uuid, query: &str) -> Vec<Value> {
    let (status, body) = get(state, caller, query).await;
    assert_eq!(status, StatusCode::OK, "{query}: {body}");
    body["sources"].as_array().cloned().expect("sources array")
}

/// The entry of `kind` whose `field` is `value`, if listed.
fn entry(list: &[Value], kind: &str, field: &str, value: &Value) -> Option<Value> {
    list.iter()
        .find(|s| s["kind"] == json!(kind) && &s[field] == value)
        .cloned()
}

/// That entry's `claim_count`; `None` when the source is not listed.
fn count(list: &[Value], kind: &str, field: &str, value: &Value) -> Option<i64> {
    entry(list, kind, field, value).and_then(|s| s["claim_count"].as_i64())
}

/// A paper is listed with its DOI, title, authors and the number of claims
/// it asserts; an agent with its name and the claims it filed directly (a
/// claim a paper asserts is the paper's, not its filer's); a web host with
/// the claims whose evidence links to it. Papers come first, then agents,
/// then hosts.
#[sqlx::test(migrations = "../../migrations")]
async fn a_paper_an_agent_and_a_host_are_listed_with_their_counts(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (reader, _) = agent(&pool, "reader-fixture").await;
    let (ingester, _) = agent(&pool, "ingester-fixture").await;
    let (filer, _) = agent(&pool, "filer-fixture").await;
    let (author, _) = agent(&pool, "Author Fixture").await;

    let doc = paper(&pool, "10.0000/fixture.sources", "Sources Paper").await;
    let c1 = viewer_fixture::seed_public_claim(&pool, ingester, "paper claim one").await;
    let c2 = viewer_fixture::seed_public_claim(&pool, ingester, "paper claim two").await;
    asserts(&pool, doc, c1, ingester).await;
    asserts(&pool, doc, c2, ingester).await;
    authored(&pool, author, doc, ingester, 0).await;

    let d1 = viewer_fixture::seed_public_claim(&pool, filer, "direct claim one").await;
    // A retired claim is not counted.
    let old = viewer_fixture::seed_public_claim(&pool, filer, "direct claim, retired").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(old)
        .execute(&pool)
        .await
        .expect("retire");

    // Userinfo and port are dropped, the host is lowercased; free text in
    // the column is not a host.
    linked_evidence(&pool, c1, "https://user:secret@Example.ORG:8443/a?b#c").await;
    linked_evidence(&pool, d1, "http://example.org/other").await;
    linked_evidence(&pool, d1, "a witness, not a link").await;

    let list = sources(&state, reader, "limit=200").await;

    let p = entry(&list, "paper", "id", &json!(doc)).expect("the paper is listed");
    assert_eq!(p["doi"], json!("10.0000/fixture.sources"), "{p}");
    assert_eq!(p["title"], json!("Sources Paper"), "{p}");
    assert_eq!(p["claim_count"], json!(2), "{p}");
    assert_eq!(
        p["authors"],
        json!([{"id": author, "display_name": "Author Fixture", "pending_countersign": false}]),
        "{p}"
    );
    assert_eq!(p["authors_truncated"], json!(false), "{p}");

    let a = entry(&list, "agent", "id", &json!(filer)).expect("the filer is listed");
    assert_eq!(a["display_name"], json!("filer-fixture"), "{a}");
    assert_eq!(a["claim_count"], json!(1), "one current direct claim: {a}");
    assert_eq!(
        count(&list, "agent", "id", &json!(ingester)),
        None,
        "the ingester's claims are the paper's: {list:?}"
    );

    let w = entry(&list, "web", "domain", &json!("example.org")).expect("the host is listed");
    assert_eq!(w["claim_count"], json!(2), "{w}");
    assert!(
        !serde_json::to_string(&list)
            .expect("json")
            .contains("secret"),
        "userinfo is never served"
    );

    // Grouped by kind: every paper before every agent before every host.
    let rank = |s: &Value| match s["kind"].as_str() {
        Some("paper") => 0,
        Some("agent") => 1,
        Some("web") => 2,
        other => panic!("unknown kind {other:?}"),
    };
    let ranks: Vec<i32> = list.iter().map(rank).collect();
    let mut sorted = ranks.clone();
    sorted.sort_unstable();
    assert_eq!(ranks, sorted, "{list:?}");
}

/// A claim private to a group is counted for a member and not for a
/// stranger, under its paper, its filer and its evidence's host alike; a
/// source whose every claim is private is absent for the stranger. A public
/// claim whose asserting edge the stranger cannot read is counted under its
/// filer for the stranger and under the paper for the member.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_claim_is_counted_for_a_member_and_not_for_a_stranger(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (stranger, _) = agent(&pool, "stranger-fixture").await;
    let (member, group) = agent(&pool, "member-fixture").await;
    let (ingester, _) = agent(&pool, "ingester-fixture").await;
    let (filer, _) = agent(&pool, "filer-fixture").await;

    let doc = paper(&pool, "10.0000/fixture.mixed", "Mixed Paper").await;
    let c1 = viewer_fixture::seed_public_claim(&pool, ingester, "public paper claim").await;
    let g1 = viewer_fixture::seed_group_claim(&pool, ingester, group, "private paper claim").await;
    asserts(&pool, doc, c1, ingester).await;
    asserts(&pool, doc, g1, ingester).await;
    // A public claim the filer filed, asserted by the paper through an edge
    // private to the member's group (an administrative state).
    let h1 = viewer_fixture::seed_public_claim(&pool, filer, "public claim, hidden edge").await;
    let hidden = asserts(&pool, doc, h1, ingester).await;
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(hidden)
    .bind(group)
    .execute(&pool)
    .await
    .expect("make the asserts edge group-private");

    let closed = paper(&pool, "10.0000/fixture.closed", "Closed Paper").await;
    let q1 = viewer_fixture::seed_group_claim(&pool, ingester, group, "closed paper claim").await;
    asserts(&pool, closed, q1, ingester).await;

    let d1 = viewer_fixture::seed_public_claim(&pool, filer, "public direct claim").await;
    let g2 = viewer_fixture::seed_group_claim(&pool, filer, group, "private direct claim").await;
    linked_evidence(&pool, d1, "https://host.example/public").await;
    linked_evidence(&pool, g2, "https://host.example/private").await;
    linked_evidence(&pool, g2, "https://private-only.example/x").await;

    let theirs = sources(&state, stranger, "limit=200").await;
    assert_eq!(
        count(&theirs, "paper", "id", &json!(doc)),
        Some(1),
        "{theirs:?}"
    );
    assert_eq!(
        count(&theirs, "paper", "id", &json!(closed)),
        None,
        "a paper with no readable claim is absent: {theirs:?}"
    );
    assert_eq!(
        count(&theirs, "agent", "id", &json!(filer)),
        Some(2),
        "d1 and h1 (its paper edge is not readable): {theirs:?}"
    );
    assert_eq!(
        count(&theirs, "web", "domain", &json!("host.example")),
        Some(1),
        "{theirs:?}"
    );
    assert_eq!(
        count(&theirs, "web", "domain", &json!("private-only.example")),
        None,
        "{theirs:?}"
    );

    let mine = sources(&state, member, "limit=200").await;
    assert_eq!(
        count(&mine, "paper", "id", &json!(doc)),
        Some(3),
        "c1, g1 and h1: {mine:?}"
    );
    assert_eq!(
        count(&mine, "paper", "id", &json!(closed)),
        Some(1),
        "{mine:?}"
    );
    assert_eq!(
        count(&mine, "agent", "id", &json!(filer)),
        Some(2),
        "d1 and g2 (h1 is the paper's for a member): {mine:?}"
    );
    assert_eq!(
        count(&mine, "web", "domain", &json!("host.example")),
        Some(2),
        "{mine:?}"
    );
    assert_eq!(
        count(&mine, "web", "domain", &json!("private-only.example")),
        Some(1),
        "{mine:?}"
    );
}

/// An `asserts` edge the document ingest did not write (a plain `edges` row)
/// attributes nothing: the claim stays its filer's and the paper is absent.
#[sqlx::test(migrations = "../../migrations")]
async fn a_hand_written_asserts_edge_attributes_nothing(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (reader, _) = agent(&pool, "reader-fixture").await;
    let (filer, _) = agent(&pool, "filer-fixture").await;
    let doc = paper(&pool, "10.0000/fixture.unmarked", "Unmarked Paper").await;
    let claim = viewer_fixture::seed_public_claim(&pool, filer, "claim with a plain edge").await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'paper', $2, 'claim', 'asserts')",
    )
    .bind(doc)
    .bind(claim)
    .execute(&pool)
    .await
    .expect("plain asserts edge");

    let list = sources(&state, reader, "limit=200").await;
    assert_eq!(count(&list, "paper", "id", &json!(doc)), None, "{list:?}");
    assert_eq!(
        count(&list, "agent", "id", &json!(filer)),
        Some(1),
        "{list:?}"
    );
}

/// `theme_id` restricts every count to that theme's claims, `kind` to one
/// kind; an empty value is the parameter left out, and a bad one is a 400.
#[sqlx::test(migrations = "../../migrations")]
async fn theme_id_and_kind_filter(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (reader, _) = agent(&pool, "reader-fixture").await;
    let (ingester, _) = agent(&pool, "ingester-fixture").await;
    let (filer, _) = agent(&pool, "filer-fixture").await;
    let (other, _) = agent(&pool, "other-filer-fixture").await;

    let doc = paper(&pool, "10.0000/fixture.themed", "Themed Paper").await;
    let c1 = viewer_fixture::seed_public_claim(&pool, ingester, "themed paper claim").await;
    let c2 = viewer_fixture::seed_public_claim(&pool, ingester, "unthemed paper claim").await;
    asserts(&pool, doc, c1, ingester).await;
    asserts(&pool, doc, c2, ingester).await;
    let d1 = viewer_fixture::seed_public_claim(&pool, filer, "themed direct claim").await;
    let d2 = viewer_fixture::seed_public_claim(&pool, filer, "unthemed direct claim").await;
    viewer_fixture::seed_public_claim(&pool, other, "another filer's unthemed claim").await;
    linked_evidence(&pool, d1, "https://themed.example/a").await;
    linked_evidence(&pool, d2, "https://unthemed.example/a").await;

    let t = theme(&pool, "sources-fixture-theme").await;
    set_theme(&pool, c1, t).await;
    set_theme(&pool, d1, t).await;

    // The whole corpus first, so the theme arm below is a real restriction.
    let all = sources(&state, reader, "theme_id=&kind=&after=&limit=200").await;
    assert_eq!(count(&all, "paper", "id", &json!(doc)), Some(2), "{all:?}");
    assert_eq!(
        count(&all, "agent", "id", &json!(filer)),
        Some(2),
        "{all:?}"
    );
    assert_eq!(
        count(&all, "agent", "id", &json!(other)),
        Some(1),
        "{all:?}"
    );

    // The theme holds exactly the fixture's two claims, so its listing is
    // exactly these three sources.
    let themed = sources(&state, reader, &format!("theme_id={t}&limit=200")).await;
    assert_eq!(
        themed,
        vec![
            json!({"kind": "paper", "id": doc, "doi": "10.0000/fixture.themed",
                   "title": "Themed Paper", "authors": [], "authors_truncated": false,
                   "claim_count": 1}),
            json!({"kind": "agent", "id": filer, "display_name": "filer-fixture",
                   "claim_count": 1}),
            json!({"kind": "web", "domain": "themed.example", "claim_count": 1}),
        ]
    );

    for (kind, field, value) in [
        ("paper", "id", json!(doc)),
        ("agent", "id", json!(filer)),
        ("web", "domain", json!("themed.example")),
    ] {
        let only = sources(&state, reader, &format!("theme_id={t}&kind={kind}")).await;
        assert_eq!(only.len(), 1, "{kind}: {only:?}");
        assert_eq!(only[0]["kind"], json!(kind), "{only:?}");
        assert_eq!(only[0][field], value, "{only:?}");
    }

    // A theme with no claim lists nothing.
    let empty = theme(&pool, "sources-fixture-empty-theme").await;
    let (status, body) = get(&state, reader, &format!("theme_id={empty}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"sources": [], "next_cursor": null}));

    for bad in [
        "theme_id=not-a-uuid",
        "kind=book",
        "after=not-a-cursor",
        "limit=many",
    ] {
        let (status, body) = get(&state, reader, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
}

/// `limit=1` walks every source exactly once through `next_cursor`, in the
/// order of the unpaged listing, across the three kinds; a cursor of one
/// kind is refused on a page of another.
#[sqlx::test(migrations = "../../migrations")]
async fn paging_by_one_walks_every_source_exactly_once(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (reader, _) = agent(&pool, "reader-fixture").await;
    let (ingester, _) = agent(&pool, "ingester-fixture").await;
    let t = theme(&pool, "sources-fixture-paging").await;

    // Two papers (2 claims and 1), three filers (2, 1 and 1: a tie the key
    // breaks), two hosts.
    let big = paper(&pool, "10.0000/fixture.big", "Big Paper").await;
    let small = paper(&pool, "10.0000/fixture.small", "Small Paper").await;
    for (doc, text) in [(big, "big one"), (big, "big two"), (small, "small one")] {
        let c = viewer_fixture::seed_public_claim(&pool, ingester, text).await;
        asserts(&pool, doc, c, ingester).await;
        set_theme(&pool, c, t).await;
    }
    for (name, n) in [("filer-a", 2), ("filer-b", 1), ("filer-c", 1)] {
        let (filer, _) = agent(&pool, name).await;
        for i in 0..n {
            let c =
                viewer_fixture::seed_public_claim(&pool, filer, &format!("{name} claim {i}")).await;
            set_theme(&pool, c, t).await;
            linked_evidence(&pool, c, &format!("https://{name}.example/{i}")).await;
        }
    }

    let whole = sources(&state, reader, &format!("theme_id={t}&limit=200")).await;
    // 2 papers + 3 agents + 3 hosts.
    assert_eq!(whole.len(), 8, "{whole:?}");
    let counts: Vec<i64> = whole
        .iter()
        .map(|s| s["claim_count"].as_i64().expect("count"))
        .collect();
    assert_eq!(counts, vec![2, 1, 2, 1, 1, 2, 1, 1], "{whole:?}");

    let mut walked: Vec<Value> = Vec::new();
    let mut after: Option<String> = None;
    // Bounded, so a cursor that does not advance fails instead of looping.
    for _ in 0..20 {
        let query = match &after {
            None => format!("theme_id={t}&limit=1"),
            Some(c) => format!("theme_id={t}&limit=1&after={c}"),
        };
        let (status, body) = get(&state, reader, &query).await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        let page = body["sources"].as_array().cloned().expect("sources");
        assert!(page.len() <= 1, "limit=1: {body}");
        walked.extend(page);
        match body["next_cursor"].as_str() {
            Some(c) => after = Some(c.to_string()),
            None => {
                after = None;
                break;
            }
        }
    }
    assert_eq!(after, None, "the walk ended on a null next_cursor");
    assert_eq!(walked, whole, "every source once, in listing order");

    // A page of two straddles the paper/agent boundary without loss.
    let mut by_two: Vec<Value> = Vec::new();
    let mut after: Option<String> = None;
    for _ in 0..20 {
        let query = match &after {
            None => format!("theme_id={t}&limit=2"),
            Some(c) => format!("theme_id={t}&limit=2&after={c}"),
        };
        let (status, body) = get(&state, reader, &query).await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        by_two.extend(body["sources"].as_array().cloned().expect("sources"));
        match body["next_cursor"].as_str() {
            Some(c) => after = Some(c.to_string()),
            None => {
                after = None;
                break;
            }
        }
    }
    assert_eq!(after, None);
    assert_eq!(by_two, whole);

    // A cursor from the paper pages is not a position in the agent pages.
    let (_, first) = get(&state, reader, &format!("theme_id={t}&limit=1")).await;
    let cursor = first["next_cursor"].as_str().expect("a first cursor");
    let (status, body) = get(
        &state,
        reader,
        &format!("theme_id={t}&kind=agent&after={cursor}"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

async fn show_statement_timeout(conn: &mut sqlx::PgConnection) -> String {
    sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(conn)
        .await
        .expect("SHOW statement_timeout")
}

/// The unthemed overview aggregates every readable current claim per request,
/// so each page runs under its own `statement_timeout`. Pinned
/// deterministically by a lock wait (a `statement_timeout` covers time spent
/// waiting on a lock): while another session holds `claims` exclusively, the
/// page gives up at its bound with `57014` instead of waiting, the route maps
/// that to a 503, and the connection's own `statement_timeout` is put back
/// afterwards, on the error path.
#[sqlx::test(migrations = "../../migrations")]
async fn the_overview_gives_up_at_its_time_bound_and_restores_the_connection(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (filer, _) = agent(&pool, "bounded filer").await;
    let t = theme(&pool, "bounded theme").await;
    let c = viewer_fixture::seed_public_claim(&pool, filer, "a bounded claim").await;
    set_theme(&pool, c, t).await;
    // Resolved on the superuser pool (an unstamped downgraded session would
    // resolve an empty group set).
    let viewer = epigraph_db::Viewer::resolve(&pool, filer)
        .await
        .expect("resolve the filer");

    let mut read = state.read_as(&viewer).await.expect("stamped read");
    let before = show_statement_timeout(&mut read).await;

    let mut locker = pool.begin().await.expect("locker tx");
    sqlx::query("LOCK TABLE claims IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *locker)
        .await
        .expect("hold claims");

    let bounded = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        epigraph_db::SourceOverviewRepository::page_bounded(
            &mut read,
            &viewer,
            &epigraph_db::SourceQuery {
                scope: epigraph_db::SourceScope::Theme(t),
                kind: None,
                after: None,
                limit: 50,
                people: true,
            },
            std::time::Duration::from_millis(300),
        ),
    )
    .await
    .expect("the overview waited on the lock past its bound: no statement_timeout applied");
    let err = bounded.expect_err("the overview cannot read claims while they are locked");
    let code = match &err {
        epigraph_db::DbError::QueryFailed { source } => source
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(|c| c.to_string()),
        _ => None,
    };
    assert_eq!(code.as_deref(), Some("57014"), "{err:?}");
    assert!(
        matches!(
            epigraph_api::routes::sources::overview_read_failed(&err),
            epigraph_api::errors::ApiError::ServiceUnavailable { .. }
        ),
        "a timed-out overview answers 503"
    );
    assert_eq!(
        show_statement_timeout(&mut read).await,
        before,
        "the connection's own statement_timeout is restored after a timeout"
    );

    locker.rollback().await.expect("release claims");
    let page = epigraph_db::SourceOverviewRepository::page_bounded(
        &mut read,
        &viewer,
        &epigraph_db::SourceQuery {
            scope: epigraph_db::SourceScope::Theme(t),
            kind: None,
            after: None,
            limit: 50,
            people: true,
        },
        epigraph_db::SOURCES_OVERVIEW_STATEMENT_TIMEOUT,
    )
    .await
    .expect("unlocked, the same connection reads the overview");
    assert!(!page.sources.is_empty(), "the theme has a source");
    assert_eq!(show_statement_timeout(&mut read).await, before);
    read.commit().await.expect("finish the read");
}

/// Any other read failure stays an opaque 500.
#[test]
fn a_failed_overview_read_that_did_not_time_out_is_a_500() {
    let err = epigraph_db::DbError::QueryFailed {
        source: sqlx::Error::RowNotFound,
    };
    assert!(matches!(
        epigraph_api::routes::sources::overview_read_failed(&err),
        epigraph_api::errors::ApiError::InternalError { .. }
    ));
}

/// The overview and `GET /api/v1/papers` answer each caller with its own
/// counts, so neither may be stored by a shared cache, and a private cache
/// must key on the credential: `Cache-Control: private, no-store` and
/// `Vary: Authorization`, on a refusal as well as on a 200.
#[sqlx::test(migrations = "../../migrations")]
async fn the_viewer_scoped_reads_are_not_cacheable_across_callers(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (caller, _) = agent(&pool, "cache caller").await;
    let token = common::mint_token_with_agent(&["claims:read"], caller);
    for (uri, want) in [
        ("/api/v1/sources/overview", StatusCode::OK),
        ("/api/v1/papers", StatusCode::OK),
        (
            "/api/v1/sources/overview?kind=book",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let resp = create_router(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), want, "{uri}");
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store"),
            "{uri}"
        );
        assert_eq!(
            resp.headers()
                .get(header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Authorization"),
            "{uri}"
        );
    }
}

/// `include_people=true` names, on each agent entry of a theme, the human the
/// agent was bound to when it filed: the same person the claim's own
/// `authored_by.human` names. An agent bound to nobody when it filed, and a
/// registered human's own entry, list nobody. The parameter needs a theme, and
/// without it the entry has no `people` key.
#[sqlx::test(migrations = "../../migrations")]
async fn the_people_behind_an_agent_are_the_claims_own_humans(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (reader, _) = agent(&pool, "reader-fixture").await;
    let (operator, operator_group) = agent(&pool, "Operator Fixture").await;
    viewer_fixture::make_human_operator(&pool, operator).await;
    let (bot, _) = agent(&pool, "bot-fixture").await;
    let (early, _) = agent(&pool, "early-fixture").await;
    for a in [bot, early] {
        sqlx::query(
            "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(a)
        .bind(operator)
        .bind(operator_group)
        .execute(&pool)
        .await
        .expect("bind the agent");
    }
    let t = theme(&pool, "people-theme").await;
    let b1 = viewer_fixture::seed_public_claim(&pool, bot, "bot claim one").await;
    let b2 = viewer_fixture::seed_public_claim(&pool, bot, "bot claim two").await;
    let e1 = viewer_fixture::seed_public_claim(&pool, early, "filed before the binding").await;
    let o1 = viewer_fixture::seed_public_claim(&pool, operator, "the person's own claim").await;
    for c in [b1, b2, e1, o1] {
        set_theme(&pool, c, t).await;
    }
    sqlx::query("UPDATE claims SET created_at = now() - interval '30 days' WHERE id = $1")
        .bind(e1)
        .execute(&pool)
        .await
        .expect("backdate");

    let token = common::mint_token_with_agent(&["claims:read"], reader);
    let resp = create_router(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/claims/{b1}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let claim: Value = serde_json::from_slice(&bytes).expect("json");
    let human = claim["authored_by"]["human"].clone();
    assert_eq!(human["id"], json!(operator), "CALIBRATION: {claim}");

    let list = sources(&state, reader, &format!("theme_id={t}&include_people=true")).await;
    let of = |id: Uuid| entry(&list, "agent", "id", &json!(id)).expect("listed");
    assert_eq!(of(bot)["claim_count"], json!(2));
    assert_eq!(of(bot)["people"], json!([human]), "{list:?}");
    assert_eq!(of(bot)["people_truncated"], json!(false));
    assert_eq!(of(early)["people"], json!([]), "bound after it filed");
    assert_eq!(
        of(operator)["people"],
        json!([]),
        "a person is not behind themself"
    );

    let plain = sources(&state, reader, &format!("theme_id={t}")).await;
    assert!(plain.iter().all(|s| s.get("people").is_none()), "{plain:?}");
    for bad in [
        "include_people=true".to_string(),
        format!("theme_id={t}&include_people=1"),
    ] {
        let (status, body) = get(&state, reader, &bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
}

/// An agent's people are read from its newest `SOURCE_PEOPLE_CLAIMS_MAX`
/// claims: at that many the list is whole, and one claim more pushes the
/// oldest out of the look-up and says the list may be incomplete.
#[sqlx::test(migrations = "../../migrations")]
async fn the_people_behind_an_agent_come_from_its_newest_claims(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (reader, _) = agent(&pool, "reader-fixture").await;
    let (operator, operator_group) = agent(&pool, "Operator Fixture").await;
    viewer_fixture::make_human_operator(&pool, operator).await;
    let (bot, _) = agent(&pool, "bot-fixture").await;
    // A link recorded as already retired: the claims filed before it are the
    // operator's, the later ones are nobody's.
    sqlx::query(
        "INSERT INTO operator_links \
             (agent_id, operator_id, operator_group_id, created_at, retired) \
         VALUES ($1, $2, $3, now() - interval '10 days', true)",
    )
    .bind(bot)
    .bind(operator)
    .bind(operator_group)
    .execute(&pool)
    .await
    .expect("bind the agent");
    let t = theme(&pool, "capped-theme").await;
    let oldest = viewer_fixture::seed_public_claim(&pool, bot, "the bound claim").await;
    set_theme(&pool, oldest, t).await;
    sqlx::query("UPDATE claims SET created_at = now() - interval '30 days' WHERE id = $1")
        .bind(oldest)
        .execute(&pool)
        .await
        .expect("backdate");
    let file_newer = |tag: &'static str, n: i64| {
        let pool = pool.clone();
        async move {
            let filed = sqlx::query(
                "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                                     is_current, visibility, owner_group_id, theme_id) \
                 SELECT gen_random_uuid(), $2 || g, sha256(convert_to($2 || g, 'UTF8')), 0.8, \
                        agent_id, true, visibility, owner_group_id, theme_id \
                   FROM claims, generate_series(1, $3::bigint) g WHERE id = $1",
            )
            .bind(oldest)
            .bind(tag)
            .bind(n)
            .execute(&pool)
            .await
            .expect("newer claims")
            .rows_affected();
            assert_eq!(filed as i64, n);
        }
    };
    let query = format!("theme_id={t}&include_people=true");
    let of_bot = |list: &[Value]| entry(list, "agent", "id", &json!(bot)).expect("listed");

    file_newer("first ", epigraph_db::SOURCE_PEOPLE_CLAIMS_MAX - 1).await;
    let whole = of_bot(&sources(&state, reader, &query).await);
    assert_eq!(whole["people"][0]["id"], json!(operator), "{whole}");
    assert_eq!(whole["people_truncated"], json!(false), "{whole}");

    file_newer("second ", 1).await;
    let cut = of_bot(&sources(&state, reader, &query).await);
    assert_eq!(cut["people"], json!([]), "{cut}");
    assert_eq!(cut["people_truncated"], json!(true), "{cut}");
}

/// Bind `agent` to `operator` by a link created `days` ago and recorded as
/// already retired: the claims filed before the link are the operator's, the
/// later ones are nobody's.
async fn retired_link(pool: &PgPool, agent: Uuid, operator: (Uuid, Uuid), days: i32) {
    sqlx::query(
        "INSERT INTO operator_links \
             (agent_id, operator_id, operator_group_id, created_at, retired) \
         VALUES ($1, $2, $3, now() - make_interval(days => $4), true)",
    )
    .bind(agent)
    .bind(operator.0)
    .bind(operator.1)
    .bind(days)
    .execute(pool)
    .await
    .expect("record the link");
}

/// A public claim of `agent` in `theme`, filed `days` ago.
async fn filed(pool: &PgPool, agent: Uuid, theme: Uuid, content: &str, days: i32) -> Uuid {
    let c = viewer_fixture::seed_public_claim(pool, agent, content).await;
    sqlx::query(
        "UPDATE claims SET theme_id = $2, created_at = now() - make_interval(days => $3) \
         WHERE id = $1",
    )
    .bind(c)
    .bind(theme)
    .bind(days)
    .execute(pool)
    .await
    .expect("file the claim");
    c
}

/// `scope`'s first page with its people, as `caller`.
async fn page_with_people(
    state: &AppState,
    pool: &PgPool,
    caller: Uuid,
    scope: epigraph_db::SourceScope<'_>,
) -> epigraph_db::SourcePage {
    let viewer = epigraph_db::Viewer::resolve(pool, caller)
        .await
        .expect("resolve the caller");
    let mut read = state.read_as(&viewer).await.expect("stamped read");
    let page = epigraph_db::SourceOverviewRepository::page(
        &mut read,
        &viewer,
        &epigraph_db::SourceQuery {
            scope,
            kind: None,
            after: None,
            limit: 50,
            people: true,
        },
    )
    .await
    .expect("the page");
    read.commit().await.expect("finish the read");
    page
}

/// The people listed behind `agent` on `page`.
fn people_of(page: &epigraph_db::SourcePage, agent: Uuid) -> Vec<Uuid> {
    page.sources
        .iter()
        .find_map(|s| match &s.detail {
            epigraph_db::SourceDetail::Agent { id, people, .. } if *id == agent => {
                Some(people.as_ref().expect("looked up"))
            }
            _ => None,
        })
        .expect("the agent is listed")
        .people
        .iter()
        .map(|p| p.agent_id)
        .collect()
}

/// The entry of a person the caller is not shown by name carries the name the
/// claim's own `authored_by.human` carries, never the display name.
#[sqlx::test(migrations = "../../migrations")]
async fn a_person_the_caller_is_not_shown_by_name_keeps_the_placeholder(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (reader, _) = agent(&pool, "reader-fixture").await;
    let operator = agent(&pool, "Operator Fixture").await;
    viewer_fixture::make_human_operator(&pool, operator.0).await;
    let (bot, _) = agent(&pool, "bot-fixture").await;
    retired_link(&pool, bot, operator, 10).await;
    let t = theme(&pool, "placeholder-theme").await;
    let claim = filed(&pool, bot, t, "filed before the link", 30).await;

    let token = common::mint_token_with_agent(&["claims:read"], reader);
    let resp = create_router(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/claims/{claim}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    let human = body["authored_by"]["human"].clone();
    assert_eq!(human["id"], json!(operator.0), "CALIBRATION: {body}");

    let query = format!("theme_id={t}&include_people=true");
    let of_bot = |list: &[Value]| entry(list, "agent", "id", &json!(bot)).expect("listed");
    let shown = of_bot(&sources(&state, reader, &query).await);
    assert_eq!(shown["people"], json!([human]), "{shown}");
    assert!(!shown.to_string().contains("Operator Fixture"), "{shown}");
    // CALIBRATION: the person themself is shown the name.
    let own = of_bot(&sources(&state, operator.0, &query).await);
    assert_eq!(own["people"][0]["display_name"], json!("Operator Fixture"));
}

/// Only a claim the entry counts names a person. Each agent here filed one
/// counted claim that is nobody's and one that is the operator's but does not
/// count: superseded, in another theme, asserted by a paper, or outside the
/// given set of claims.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_is_not_counted_names_nobody(pool: PgPool) {
    use epigraph_db::SourceScope;
    let state = app_role_state(&pool).await;
    let (reader, _) = agent(&pool, "reader-fixture").await;
    let operator = agent(&pool, "Operator Fixture").await;
    viewer_fixture::make_human_operator(&pool, operator.0).await;
    let t = theme(&pool, "counted-theme").await;
    let elsewhere = theme(&pool, "other-theme").await;
    let mut agents = Vec::new();
    let mut counted = Vec::new();
    for name in ["superseded", "elsewhere", "asserted", "outside"] {
        let (a, _) = agent(&pool, name).await;
        retired_link(&pool, a, operator, 10).await;
        counted.push(filed(&pool, a, t, &format!("{name}: counted"), 0).await);
        let old = filed(&pool, a, t, &format!("{name}: the operator's"), 30).await;
        agents.push((a, old));
    }
    // CALIBRATION: while the second claim counts, it names the operator.
    let page = page_with_people(&state, &pool, reader, SourceScope::Theme(t)).await;
    for (a, _) in &agents {
        assert_eq!(people_of(&page, *a), vec![operator.0]);
    }

    let [superseded, other, asserted, outside] = agents[..] else {
        unreachable!()
    };
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(superseded.1)
        .execute(&pool)
        .await
        .expect("supersede");
    set_theme(&pool, other.1, elsewhere).await;
    let p = paper(&pool, "10.1234/people", "A paper").await;
    asserts(&pool, p, asserted.1, asserted.0).await;

    let page = page_with_people(&state, &pool, reader, SourceScope::Theme(t)).await;
    for (what, a) in [
        ("superseded", superseded.0),
        ("another theme", other.0),
        ("asserted by a paper", asserted.0),
    ] {
        assert_eq!(people_of(&page, a), Vec::<Uuid>::new(), "{what}");
    }
    assert_eq!(people_of(&page, outside.0), vec![operator.0]);
    let page = page_with_people(&state, &pool, reader, SourceScope::Claims(&counted)).await;
    assert_eq!(
        people_of(&page, outside.0),
        Vec::<Uuid>::new(),
        "outside the given claims"
    );
}

/// The people behind an agent come by how many of its claims are theirs. Two
/// agents with opposite counts, so no order by id serves both.
#[sqlx::test(migrations = "../../migrations")]
async fn the_people_with_more_claims_come_first(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (reader, _) = agent(&pool, "reader-fixture").await;
    let first = agent(&pool, "First Operator").await;
    let second = agent(&pool, "Second Operator").await;
    for p in [first, second] {
        viewer_fixture::make_human_operator(&pool, p.0).await;
    }
    let t = theme(&pool, "ordered-theme").await;
    let mut want = Vec::new();
    for (name, of_first, of_second) in [("mostly-first", 2, 1), ("mostly-second", 1, 2)] {
        let (a, _) = agent(&pool, name).await;
        // The first operator's until the second's allowance began 20 days ago.
        retired_link(&pool, a, first, 10).await;
        let client: Uuid = sqlx::query_scalar(
            "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                        status, agent_id, legal_entity_name, legal_contact_email) \
             VALUES ($1, 'fixture service', 'service', ARRAY['claims:write'], 'active', $2, \
                     'Fixture Org', 'fixture@example.invalid') RETURNING id",
        )
        .bind(format!("fixture-{a}"))
        .bind(a)
        .fetch_one(&pool)
        .await
        .expect("the agent's client");
        // Planted past the insert guard: a past window is not one it writes.
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .expect("replica");
        sqlx::query(
            "INSERT INTO author_binding_clients (client_id, agent_id, operator_id, reason, \
                                                 added_at, revoked_at, revoked_by, \
                                                 revoked_reason) \
             VALUES ($1, $2, $3, 'fixture', now() - interval '20 days', \
                     now() - interval '5 days', 'fixture', 'fixture')",
        )
        .bind(client)
        .bind(a)
        .bind(second.0)
        .execute(&mut *tx)
        .await
        .expect("a past allowance");
        tx.commit().await.expect("commit");
        for (n, days) in [(of_first, 30), (of_second, 15)] {
            for i in 0..n {
                filed(&pool, a, t, &format!("{name} {days} {i}"), days).await;
            }
        }
        want.push((
            a,
            if of_first > of_second {
                vec![first.0, second.0]
            } else {
                vec![second.0, first.0]
            },
        ));
    }
    let page = page_with_people(&state, &pool, reader, epigraph_db::SourceScope::Theme(t)).await;
    for (a, people) in want {
        assert_eq!(people_of(&page, a), people);
    }
}

/// The binding is looked up once per claim looked at. Counted, not timed, and
/// both before and after the planner has statistics.
#[sqlx::test(migrations = "../../migrations")]
async fn the_binding_is_looked_up_once_per_claim(pool: PgPool) {
    const CALLS: &str = "SELECT COALESCE(sum(calls), 0)::bigint \
                           FROM pg_stat_xact_user_functions \
                          WHERE funcname = 'epigraph_operator_bound_at'";
    let operator = agent(&pool, "Operator Fixture").await;
    viewer_fixture::make_human_operator(&pool, operator.0).await;
    let t = theme(&pool, "calls-theme").await;
    for k in 0..3 {
        let (bot, _) = agent(&pool, &format!("bot-{k}")).await;
        retired_link(&pool, bot, operator, 10).await;
        for i in 0..20 {
            filed(&pool, bot, t, &format!("claim {k} {i}"), 30).await;
        }
    }
    let viewer = viewer_fixture::public_viewer(&pool).await;
    for analyzed in [false, true] {
        if analyzed {
            sqlx::query("ANALYZE")
                .execute(&pool)
                .await
                .expect("ANALYZE");
        }
        // The superuser pool: `track_functions` is not the application's to set.
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SET LOCAL track_functions = 'all'")
            .execute(&mut *tx)
            .await
            .expect("count function calls");
        let before: i64 = sqlx::query_scalar(CALLS)
            .fetch_one(&mut *tx)
            .await
            .expect("calls before");
        let page = epigraph_db::SourceOverviewRepository::page(
            &mut tx,
            &viewer,
            &epigraph_db::SourceQuery {
                scope: epigraph_db::SourceScope::Theme(t),
                kind: None,
                after: None,
                limit: 50,
                people: true,
            },
        )
        .await
        .expect("the page");
        assert_eq!(page.sources.len(), 3);
        assert!(!page.people_unavailable);
        let after: i64 = sqlx::query_scalar(CALLS)
            .fetch_one(&mut *tx)
            .await
            .expect("calls after");
        assert_eq!(after - before, 60, "analyzed: {analyzed}");
    }
}

/// Put `body` in front of the binding look-up of `agent`.
async fn wrap_the_binding(pool: &PgPool, agent: Uuid, body: &str) {
    sqlx::query(&format!(
        "CREATE OR REPLACE FUNCTION public.epigraph_operator_bound_at(p_agent uuid, \
                                                                      p_at timestamptz) \
         RETURNS uuid LANGUAGE plpgsql STABLE SECURITY DEFINER \
         SET search_path = pg_catalog, pg_temp AS $$ \
         BEGIN \
             IF p_agent = '{agent}'::uuid THEN {body} END IF; \
             RETURN public.fixture_bound_at(p_agent, p_at); \
         END $$"
    ))
    .execute(pool)
    .await
    .expect("wrap the look-up");
    sqlx::query(
        "GRANT EXECUTE ON FUNCTION public.epigraph_operator_bound_at(uuid, timestamptz) \
         TO epigraph_app",
    )
    .execute(pool)
    .await
    .expect("grant");
}

/// People that cannot be looked up in time cost the page its people and
/// nothing else: the same sources and counts, a flag, and the connection as it
/// was. Any other failure of the look-up still fails the read. On a session
/// connection and inside a transaction, where a cancelled statement would
/// otherwise abort the rest of the read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_slow_look_up_of_people_costs_the_page_its_people_only(pool: PgPool) {
    let (reader, _) = agent(&pool, "reader-fixture").await;
    let operator = agent(&pool, "Operator Fixture").await;
    viewer_fixture::make_human_operator(&pool, operator.0).await;
    let (slow, _) = agent(&pool, "slow-fixture").await;
    let (quick, _) = agent(&pool, "quick-fixture").await;
    let t = theme(&pool, "slow-theme").await;
    for a in [slow, quick] {
        retired_link(&pool, a, operator, 10).await;
        let c = filed(&pool, a, t, &format!("claim of {a}"), 30).await;
        // A web source: read after the people, on the same connection.
        linked_evidence(&pool, c, "https://example.org/page").await;
    }
    sqlx::query(
        "ALTER FUNCTION public.epigraph_operator_bound_at(uuid, timestamptz) \
         RENAME TO fixture_bound_at",
    )
    .execute(&pool)
    .await
    .expect("set the look-up aside");
    wrap_the_binding(&pool, slow, "NULL;").await;
    let with_people = format!("theme_id={t}&include_people=true");
    let viewer = epigraph_db::Viewer::resolve(&pool, reader)
        .await
        .expect("resolve the reader");

    for mode in [SessionGucMode::Session, SessionGucMode::Transaction] {
        let state = app_role_state_in(&pool, mode).await;
        wrap_the_binding(&pool, slow, "NULL;").await;
        let (_, plain) = get(&state, reader, &format!("theme_id={t}")).await;
        assert_eq!(plain["sources"].as_array().expect("sources").len(), 3);
        let (status, whole) = get(&state, reader, &with_people).await;
        assert_eq!(status, StatusCode::OK, "{whole}");
        assert!(whole.get("people_unavailable").is_none(), "{whole}");
        assert_eq!(whole["sources"][0]["people"][0]["id"], json!(operator.0));

        wrap_the_binding(&pool, slow, "PERFORM pg_sleep(60);").await;
        let asked = std::time::Instant::now();
        let (status, late) = get(&state, reader, &with_people).await;
        let took = asked.elapsed();
        assert_eq!(status, StatusCode::OK, "{mode:?}: {late}");
        assert!(
            took < epigraph_db::SOURCES_OVERVIEW_STATEMENT_TIMEOUT * 7 / 10,
            "{mode:?}: the look-up has a bound of its own, well inside the page's: {took:?}"
        );
        assert_eq!(late["people_unavailable"], json!(true), "{mode:?}: {late}");
        assert_eq!(late["sources"], plain["sources"], "{mode:?}");

        let mut read = state.read_as(&viewer).await.expect("stamped read");
        let before = show_statement_timeout(&mut read).await;
        let page = epigraph_db::SourceOverviewRepository::page_bounded(
            &mut read,
            &viewer,
            &epigraph_db::SourceQuery {
                scope: epigraph_db::SourceScope::Theme(t),
                kind: None,
                after: None,
                limit: 50,
                people: true,
            },
            epigraph_db::SOURCES_OVERVIEW_STATEMENT_TIMEOUT,
        )
        .await
        .expect("the page without its people");
        assert!(page.people_unavailable);
        assert_eq!(show_statement_timeout(&mut read).await, before, "{mode:?}");
        read.commit().await.expect("finish the read");

        wrap_the_binding(&pool, slow, "RAISE EXCEPTION 'fixture';").await;
        let (status, body) = get(&state, reader, &with_people).await;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{mode:?}: {body}"
        );
    }
}
