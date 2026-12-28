//! The three claim writes the Explorer sends as the signed-in person
//! (challenge, labels, supersede; backlog d1b2a385, operator answer
//! 2026-12-22), on the APPLICATION ROLE.
//!
//! The Explorer decides nothing about ownership: it sends the person's own
//! step-up token, which holds `claims:write` ALONE, and relies on these
//! routes to refuse. This file pins that reliance with the exact bodies the
//! Explorer sends (`services/explorer/contract/claim_writes/v1/requests.json`,
//! asserted from the other side by its `tests/claim_write.rs`):
//!
//! * a writer of the owning team who did not author the claim may do all three;
//! * a stranger may challenge a PUBLIC claim, and nothing else;
//! * a claim the caller cannot read answers like a missing one;
//! * a reader of the team, a guest, and a read-only token may do none.
//!
//! Both pools are `epigraph_app`, as in production.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use reqwest::Method;
use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::net::SocketAddr;
use tokio::sync::oneshot;
use uuid::Uuid;

/// `(contract key, method, last path segment)`: the Explorer's whole list.
const ACTIONS: [(&str, Method, &str); 3] = [
    ("challenge", Method::POST, "challenge"),
    ("label", Method::PATCH, "labels"),
    ("supersede", Method::POST, "supersede"),
];

fn contract(key: &str) -> Value {
    let all: Value = serde_json::from_str(include_str!(
        "../../../services/explorer/contract/claim_writes/v1/requests.json"
    ))
    .expect("contract");
    all[key].clone()
}

async fn spawn_app(pool: &PgPool) -> (SocketAddr, oneshot::Sender<()>) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS: vacuous");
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
    team: Uuid,
    author: Uuid,
    writer: Uuid,
    reader: Uuid,
    stranger: Uuid,
    stranger_group: Uuid,
}

/// An agent, its personal group, and an OAuth client under the agent's own
/// id (provenance rows reference it).
async fn person(pool: &PgPool, label: &str) -> (Uuid, Uuid) {
    let (agent, group) = fixture::seed_agent_with_group(pool, label).await;
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id) \
         VALUES ($1, $2, 'explorer writes', 'human', ARRAY['claims:write'], 'active', $1)",
    )
    .bind(agent)
    .bind(format!("fixture-explorer-writes-{agent}"))
    .execute(pool)
    .await
    .expect("oauth client");
    (agent, group)
}

async fn world(pool_opts: PgPoolOptions, conn_opts: PgConnectOptions) -> World {
    let pool = pool_opts
        .connect_with(conn_opts)
        .await
        .expect("seeding pool");
    let team: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind) \
         VALUES ('explorer writes team', 'did:test:team:' || gen_random_uuid(), \
                 decode(repeat('ab', 32), 'hex'), 'team') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("team");
    let (author, _) = person(&pool, "ecw-author").await;
    let (writer, _) = person(&pool, "ecw-writer").await;
    let (reader, _) = person(&pool, "ecw-reader").await;
    let (stranger, stranger_group) = person(&pool, "ecw-stranger").await;
    for (agent, role) in [(author, "writer"), (writer, "writer"), (reader, "reader")] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, $3)",
        )
        .bind(team)
        .bind(agent)
        .bind(role)
        .execute(&pool)
        .await
        .expect("membership");
    }
    let (addr, shutdown) = spawn_app(&pool).await;
    World {
        pool,
        addr,
        _shutdown: shutdown,
        team,
        author,
        writer,
        reader,
        stranger,
        stranger_group,
    }
}

impl World {
    /// A claim of the team, by `author`, labelled `before`.
    async fn claim(&self, visibility: &str) -> Uuid {
        let id = Uuid::new_v4();
        let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                                 visibility, owner_group_id, labels) \
             VALUES ($1, $2, $3, 0.5, $4, true, $5, $6, ARRAY['before']::text[])",
        )
        .bind(id)
        .bind(format!("explorer writes claim {id}"))
        .bind(&hash)
        .bind(self.author)
        .bind(visibility)
        .bind(self.team)
        .execute(&self.pool)
        .await
        .expect("seed claim");
        id
    }

    async fn send(
        &self,
        who: Option<(Uuid, &[&str])>,
        claim: Uuid,
        (key, verb, segment): &(&str, Method, &str),
    ) -> (u16, String) {
        let url = format!("http://{}/api/v1/claims/{claim}/{segment}", self.addr);
        let mut req = reqwest::Client::new()
            .request(verb.clone(), url)
            .json(&contract(key));
        if let Some((agent, scopes)) = who {
            req = req.bearer_auth(common::mint_token_with_agent(scopes, agent));
        }
        let resp = req.send().await.expect("request");
        (resp.status().as_u16(), resp.text().await.expect("body"))
    }

    /// `(challenges, labels, still current, successors)` of `claim`.
    async fn state(&self, claim: Uuid) -> (i64, Vec<String>, bool, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM challenges WHERE claim_id = c.id), c.labels, \
                    c.is_current, (SELECT count(*) FROM claims s WHERE s.supersedes = c.id) \
               FROM claims c WHERE c.id = $1",
        )
        .bind(claim)
        .fetch_one(&self.pool)
        .await
        .expect("claim state")
    }

    async fn assert_untouched(&self, claim: Uuid, what: &str) {
        assert_eq!(
            self.state(claim).await,
            (0, vec!["before".to_string()], true, 0),
            "{what}: nothing may be written"
        );
    }
}

const WRITE: &[&str] = &["claims:write"];

/// A member who writes for the team, on a claim somebody else authored, with
/// a token holding `claims:write` alone.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_writer_may_do_all_three(pool_opts: PgPoolOptions, conn_opts: PgConnectOptions) {
    let w = world(pool_opts, conn_opts).await;
    let claim = w.claim("group").await;
    let who = Some((w.writer, WRITE));

    let (status, text) = w.send(who, claim, &ACTIONS[0]).await;
    assert_eq!(status, 201, "challenge: {text}");
    let (status, text) = w.send(who, claim, &ACTIONS[1]).await;
    assert_eq!(status, 200, "labels: {text}");
    let labels: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(labels["labels"], serde_json::json!(["reviewed"]));
    assert_eq!(
        w.state(claim).await,
        (1, vec!["reviewed".to_string()], true, 0)
    );

    let (status, text) = w.send(who, claim, &ACTIONS[2]).await;
    assert_eq!(status, 201, "supersede: {text}");
    let answer: Value = serde_json::from_str(&text).unwrap();
    let successor: Uuid = answer["new_claim_id"].as_str().unwrap().parse().unwrap();
    let row: (String, Uuid, String, Uuid) = sqlx::query_as(
        "SELECT content, owner_group_id, visibility::text, agent_id FROM claims WHERE id = $1",
    )
    .bind(successor)
    .fetch_one(&w.pool)
    .await
    .expect("successor");
    assert_eq!(
        row,
        (
            contract("supersede")["content"]
                .as_str()
                .unwrap()
                .to_string(),
            w.team,
            "group".to_string(),
            w.writer
        ),
        "the team keeps the claim, its tenancy holds, and the person is the author"
    );
    assert!(!w.state(claim).await.2, "the original is retired");
}

/// Anyone may challenge a public claim (the challenge is theirs); its labels
/// and its text belong to the owning team.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stranger_may_only_challenge_a_public_claim(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let claim = w.claim("public").await;
    let who = Some((w.stranger, WRITE));
    for action in &ACTIONS[1..] {
        let (status, text) = w.send(who, claim, action).await;
        assert_eq!(status, 403, "{}: {text}", action.0);
        let body: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(body["error"], "not_owner", "{text}");
        assert!(body["message"].is_string(), "shown to the person: {text}");
        w.assert_untouched(claim, action.0).await;
    }
    let (status, text) = w.send(who, claim, &ACTIONS[0]).await;
    assert_eq!(status, 201, "{text}");
    let owner: (Uuid, Uuid) =
        sqlx::query_as("SELECT owner_group_id, challenger_id FROM challenges WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(&w.pool)
            .await
            .expect("challenge");
    assert_eq!(owner, (w.stranger_group, w.stranger));
}

/// A claim the caller cannot read answers as a missing one on all three.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_claim_answers_like_a_missing_one(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let claim = w.claim("group").await;
    let missing = Uuid::new_v4();
    let who = Some((w.stranger, WRITE));
    for action in &ACTIONS {
        let (status, hidden) = w.send(who, claim, action).await;
        assert_eq!(status, 404, "{}: {hidden}", action.0);
        let (status, absent) = w.send(who, missing, action).await;
        assert_eq!(status, 404, "{}: {absent}", action.0);
        assert_eq!(
            hidden.replace(&claim.to_string(), "ID"),
            absent.replace(&missing.to_string(), "ID"),
            "{}",
            action.0
        );
    }
    w.assert_untouched(claim, "stranger").await;
}

/// Reading for the team is not writing for it, a guest is nobody, and a
/// browsing token writes nothing even in a writer's hands.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reader_a_guest_and_a_browsing_token_write_nothing(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let claim = w.claim("group").await;
    let browsing: &[&str] = &["claims:read", "groups:read"];
    for action in &ACTIONS {
        for (name, who, want) in [
            ("reader", Some((w.reader, WRITE)), 403),
            ("guest", None, 401),
            ("browsing token", Some((w.writer, browsing)), 403),
        ] {
            let (status, text) = w.send(who, claim, action).await;
            assert_eq!(status, want, "{name} {}: {text}", action.0);
            w.assert_untouched(claim, name).await;
        }
    }
}
