//! `POST /api/v1/challenges/:id/withdraw`: the challenger's HTTP route to the
//! one change of a challenge's resolution columns migration 170's guard
//! leaves an application session (backlog bb645296). The MCP twin is
//! `withdraw_challenge` (`epigraph-mcp/tests/withdraw_challenge_tool.rs`).
//!
//! * the challenger withdraws its own `pending` or `under_review` challenge,
//!   an outsider's (the outsider owns the row) and an insider's (the claim's
//!   group owns it) alike; the three other resolution columns stay unchanged,
//!   and a second withdrawal changes nothing;
//! * a writer of the row's group who is not the challenger (the claim's own
//!   owner) is refused 403, in every state; a `claims:read` token is 403;
//! * a settled (`accepted` / `rejected`) challenge is refused 409, its verdict
//!   untouched;
//! * a challenger whose write membership of the row's group ended is refused
//!   403 (the UPDATE matches no row);
//! * a challenge on a claim the caller cannot read answers exactly as a
//!   random id (same 404 and body modulo the id).
//!
//! Both the raw `db_pool` and the stamped `ScopedPool` are `epigraph_app`, as
//! in production.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::net::SocketAddr;
use tokio::sync::oneshot;
use uuid::Uuid;

async fn spawn_app(pool: &PgPool) -> (SocketAddr, oneshot::Sender<()>) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    let app = epigraph_api::routes::create_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (addr, tx)
}

struct World {
    pool: PgPool,
    addr: SocketAddr,
    _shutdown: oneshot::Sender<()>,
    /// Admin of `group`, the claims' owner.
    owner: Uuid,
    /// A `writer` member of `group` (an insider challenger).
    writer: Uuid,
    /// A member of nothing the owner owns (an outsider challenger).
    outsider: Uuid,
    /// The owner's group.
    group: Uuid,
    /// `('public', group)`.
    public: Uuid,
    /// `('group', group)`.
    private: Uuid,
}

async fn world(pool_opts: PgPoolOptions, conn_opts: PgConnectOptions) -> World {
    let pool = pool_opts
        .connect_with(conn_opts)
        .await
        .expect("seeding pool");
    let (owner, group) = fixture::seed_agent_with_group(&pool, "chw-owner").await;
    let (writer, _) = fixture::seed_agent_with_group(&pool, "chw-writer").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(group)
    .bind(writer)
    .execute(&pool)
    .await
    .expect("seed the writer membership");
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "chw-outsider").await;
    let public = Uuid::new_v4();
    let hash: Vec<u8> = public.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(public)
    .bind(format!("challenge withdrawal public claim {public}"))
    .bind(hash)
    .bind(owner)
    .bind(group)
    .execute(&pool)
    .await
    .expect("seed public claim");
    let private = fixture::seed_group_claim(&pool, owner, group, "chw private claim").await;
    let (addr, shutdown) = spawn_app(&pool).await;
    World {
        pool,
        addr,
        _shutdown: shutdown,
        owner,
        writer,
        outsider,
        group,
        public,
        private,
    }
}

async fn post(w: &World, agent: Uuid, scopes: &[&str], path: &str, body: Value) -> (u16, String) {
    let token = common::mint_token_with_agent(scopes, agent);
    let resp = reqwest::Client::new()
        .post(format!("http://{}{path}", w.addr))
        .bearer_auth(&token)
        .json(&body)
        .send()
        .await
        .expect("request");
    let status = resp.status().as_u16();
    (status, resp.text().await.expect("body"))
}

/// `challenger` files a challenge on `claim` through the real route, each in
/// words of its own: an exact repeat of an open one is refused.
async fn file(w: &World, challenger: Uuid, claim: Uuid) -> Uuid {
    let (status, text) = post(
        w,
        challenger,
        &["claims:write"],
        &format!("/api/v1/claims/{claim}/challenge"),
        json!({
            "challenge_type": "factual_error",
            "explanation": format!("the cited figure contradicts its own source {}", Uuid::new_v4()),
        }),
    )
    .await;
    assert_eq!(status, 201, "the challenge lands: {text}");
    let v: Value = serde_json::from_str(&text).expect("json");
    v["id"].as_str().expect("id").parse().expect("uuid")
}

async fn withdraw(w: &World, agent: Uuid, scopes: &[&str], id: Uuid) -> (u16, String) {
    let token = common::mint_token_with_agent(scopes, agent);
    let resp = reqwest::Client::new()
        .post(format!("http://{}/api/v1/challenges/{id}/withdraw", w.addr))
        .bearer_auth(&token)
        .send()
        .await
        .expect("request");
    let status = resp.status().as_u16();
    (status, resp.text().await.expect("body"))
}

async fn resolve(w: &World, id: Uuid, state: &str) {
    let (s, b) = post(
        w,
        w.owner,
        &["claims:write"],
        &format!("/api/v1/challenges/{id}/resolve"),
        json!({"state": state, "resolution_details": {"reason": "checked"}}),
    )
    .await;
    assert_eq!(s, 200, "the claim's owner resolves {id} to {state}: {b}");
}

/// `(state, resolved_by, resolved_at IS NOT NULL, resolution_details)`.
async fn resolution(w: &World, id: Uuid) -> (String, Option<Uuid>, bool, Option<Value>) {
    sqlx::query_as(
        "SELECT state::text, resolved_by, resolved_at IS NOT NULL, resolution_details \
           FROM challenges WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&w.pool)
    .await
    .expect("read challenge")
}

fn pending() -> (String, Option<Uuid>, bool, Option<Value>) {
    ("pending".to_string(), None, false, None)
}

fn withdrawn() -> (String, Option<Uuid>, bool, Option<Value>) {
    ("withdrawn".to_string(), None, false, None)
}

/// The challenger withdraws its own pending challenge, as an insider (the row
/// is the claim group's) and as an outsider (the row is its own); a writer of
/// the row's group who is not the challenger, the claim's own owner, is
/// refused 403 before and after the withdrawal; a `claims:read` token is 403;
/// a second withdrawal changes nothing; an `under_review` challenge is
/// withdrawn too.
#[sqlx::test(migrations = "../../migrations")]
async fn the_challenger_withdraws_its_own_challenge_and_no_other_writer_does(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let insiders = file(&w, w.writer, w.private).await;
    let owner_of_row: Uuid =
        sqlx::query_scalar("SELECT owner_group_id FROM challenges WHERE id = $1")
            .bind(insiders)
            .fetch_one(&w.pool)
            .await
            .expect("read the row's owner");
    assert_eq!(
        owner_of_row, w.group,
        "CALIBRATION: the insider's row is the claim group's, so row security admits the \
         owner's UPDATE of it and only the challenger rule refuses"
    );

    // Refusals first: nothing they do may land.
    let (s, b) = withdraw(&w, w.owner, &["claims:write"], insiders).await;
    assert_eq!(s, 403, "a group writer that is not the challenger: {b}");
    assert!(b.contains("only the challenger"), "named refusal: {b}");
    let (s, b) = withdraw(&w, w.writer, &["claims:read"], insiders).await;
    assert_eq!(s, 403, "withdrawing needs claims:write: {b}");
    assert_eq!(resolution(&w, insiders).await, pending(), "nothing written");

    // The challenger.
    let (s, b) = withdraw(&w, w.writer, &["claims:write"], insiders).await;
    assert_eq!(s, 200, "the challenger withdraws its own challenge: {b}");
    let v: Value = serde_json::from_str(&b).expect("json");
    assert_eq!(v["challenge_id"], insiders.to_string(), "{v}");
    assert_eq!(v["claim_id"], w.private.to_string(), "{v}");
    assert_eq!(v["state"], "withdrawn", "{v}");
    assert_eq!(v["resolved_by"], Value::Null, "{v}");
    assert_eq!(
        resolution(&w, insiders).await,
        withdrawn(),
        "state withdrawn, the three other resolution columns unchanged"
    );

    // Again: nothing changes, and the owner is still refused.
    let (s, b) = withdraw(&w, w.writer, &["claims:write"], insiders).await;
    assert_eq!(s, 200, "a second withdrawal changes nothing: {b}");
    let (s, b) = withdraw(&w, w.owner, &["claims:write"], insiders).await;
    assert_eq!(
        s, 403,
        "a non-challenger is refused on a withdrawn challenge too: {b}"
    );
    assert_eq!(resolution(&w, insiders).await, withdrawn());

    // The outsider owns its row; it withdraws its own, from under_review too.
    let theirs = file(&w, w.outsider, w.public).await;
    let reviewed = file(&w, w.outsider, w.public).await;
    resolve(&w, reviewed, "under_review").await;
    for id in [theirs, reviewed] {
        let (s, b) = withdraw(&w, w.outsider, &["claims:write"], id).await;
        assert_eq!(s, 200, "the outsider withdraws its own challenge: {b}");
        assert_eq!(resolution(&w, id).await.0, "withdrawn");
    }
    assert_eq!(resolution(&w, theirs).await, withdrawn());
}

/// A settled challenge keeps its verdict: the challenger's withdrawal of an
/// `accepted` or a `rejected` challenge is 409, nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_settled_challenge_is_not_withdrawn(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    for verdict in ["accepted", "rejected"] {
        let id = file(&w, w.outsider, w.public).await;
        resolve(&w, id, verdict).await;
        let before = resolution(&w, id).await;
        assert_eq!(before.0, verdict, "CALIBRATION: settled through the route");
        let (s, b) = withdraw(&w, w.outsider, &["claims:write"], id).await;
        assert_eq!(s, 409, "{verdict}: a settled verdict stands: {b}");
        assert!(b.contains("settled"), "{verdict}: named refusal: {b}");
        assert_eq!(
            resolution(&w, id).await,
            before,
            "{verdict}: nothing written"
        );
    }
}

/// An insider challenger whose write membership of the claim's group ended
/// still reads its challenge (the claim is public) but no longer writes its
/// row: 403, nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_challenger_that_no_longer_writes_the_rows_group_is_refused(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let id = file(&w, w.writer, w.public).await;
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(w.group)
    .bind(w.writer)
    .execute(&w.pool)
    .await
    .expect("end the writer's membership");
    let (s, b) = withdraw(&w, w.writer, &["claims:write"], id).await;
    assert_eq!(s, 403, "{b}");
    assert!(b.contains("no longer writes"), "named refusal: {b}");
    assert_eq!(resolution(&w, id).await, pending(), "nothing written");
}

/// A challenge on a claim the caller cannot read answers EXACTLY like a random
/// id: same 404, same body with the id replaced; nothing written.
///
/// Calibration: the same caller withdrawing a challenge it CAN read but did
/// not file gets 403, so the route exists and a readable refusal is told apart
/// from an unreadable one; and the 404 body names the challenge, so it is the
/// handler's answer, not a missing route's.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_challenge_answers_exactly_as_a_nonexistent_one(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let readable = file(&w, w.owner, w.public).await;
    let (s, b) = withdraw(&w, w.outsider, &["claims:write"], readable).await;
    assert_eq!(
        s, 403,
        "CALIBRATION: a readable challenge the caller did not file is 403: {b}"
    );
    let hidden = file(&w, w.writer, w.private).await;
    let missing = Uuid::new_v4();
    let (s_hidden, b_hidden) = withdraw(&w, w.outsider, &["claims:write"], hidden).await;
    let (s_missing, b_missing) = withdraw(&w, w.outsider, &["claims:write"], missing).await;
    assert_eq!(
        s_missing, 404,
        "a nonexistent challenge is 404: {b_missing}"
    );
    assert!(
        b_missing.contains("Challenge") && b_missing.contains(&missing.to_string()),
        "the handler's 404, naming the challenge: {b_missing}"
    );
    assert_eq!(
        (s_hidden, b_hidden.replace(&hidden.to_string(), "<id>")),
        (s_missing, b_missing.replace(&missing.to_string(), "<id>")),
        "an unreadable challenge answers exactly as a nonexistent one"
    );
    assert_eq!(resolution(&w, hidden).await, pending(), "nothing written");
}
