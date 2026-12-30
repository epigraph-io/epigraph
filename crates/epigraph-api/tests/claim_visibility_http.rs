//! The HTTP half of the claim visibility controls
//! (docs/tenancy/claim-visibility-controls.md, migration 206) on the
//! APPLICATION ROLE: `POST /api/v1/claims` (plain tier),
//! `POST /api/v1/claims/publicize`, `PUT /api/v1/agents/me/default-group` and
//! (migration 209) `PUT /api/v1/agents/:id/default-group`,
//! each on a transaction stamped from the caller as `epigraph_app`
//! (`connect_downgraded_for_tests`), (migration 215) the publicize refold
//! of the published claim's cached belief, and (migration 396)
//! `POST /api/v1/claims/narrow`. The raw `db_pool` is the harness
//! superuser, used only to seed and to read state back.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "../../epigraph-db/tests/support/deadlock_fixture.rs"]
mod deadlock;

#[path = "../../epigraph-db/tests/support/late_claim_fixture.rs"]
mod late_claim;

use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::net::SocketAddr;
use tokio::sync::oneshot;
use uuid::Uuid;

async fn spawn_app(pool: &PgPool) -> (SocketAddr, oneshot::Sender<()>) {
    spawn_app_with(pool, false).await
}

/// `server_shaped`: build the state as `bin/server.rs` does
/// (`AppState::with_scoped_pool`), so `state.db_pool` is the application-role
/// pool too, not the harness superuser. Any read a handler makes on the raw
/// pool then sees what the server's would: unstamped, so public rows only.
async fn spawn_app_with(pool: &PgPool, server_shaped: bool) -> (SocketAddr, oneshot::Sender<()>) {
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
    let state = if server_shaped {
        AppState::with_scoped_pool(scoped, ApiConfig::default()).with_dev_jwt_fallback()
    } else {
        let mut state =
            AppState::with_db(pool.clone(), ApiConfig::default()).with_dev_jwt_fallback();
        state.scoped = Some(scoped);
        state
    };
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

async fn team(pool: &PgPool, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(id)
    .bind(label)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

async fn send(
    addr: SocketAddr,
    method: reqwest::Method,
    path: &str,
    agent: Uuid,
    body: Value,
) -> (u16, Value) {
    let token = common::mint_person_token(&["claims:read", "claims:write"], agent);
    send_as(addr, method, path, &token, body).await
}

async fn send_as(
    addr: SocketAddr,
    method: reqwest::Method,
    path: &str,
    token: &str,
    body: Value,
) -> (u16, Value) {
    let resp = reqwest::Client::new()
        .request(method, format!("http://{addr}{path}"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .expect("request");
    let status = resp.status().as_u16();
    let text = resp.text().await.expect("body");
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

async fn tenancy(pool: &PgPool, id: Uuid) -> (String, Uuid) {
    sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("tenancy")
}

fn claim_body(agent: Uuid, content: &str, extra: Value) -> Value {
    let mut b = json!({"content": content, "agent_id": agent, "if_not_exists": true});
    if let (Some(o), Some(e)) = (b.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            o.insert(k.clone(), v.clone());
        }
    }
    b
}

/// `POST /api/v1/claims` with no visibility lands in the caller's team; a
/// reader of the team naming it is refused 403 with nothing written; a group
/// beside `public` is a 400; `private` is the home group.
#[sqlx::test(migrations = "../../migrations")]
async fn post_claims_defaults_to_the_team_and_refuses_a_reader(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let t = team(&pool, "http-team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "http-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "http-bob").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims",
        alice,
        claim_body(alice, "http team default", json!({})),
    )
    .await;
    assert!(status == 200 || status == 201, "{status} {body}");
    assert_eq!(body["visibility"], "team", "{body}");
    assert_eq!(body["owner_group_id"], t.to_string(), "{body}");
    let id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(tenancy(&pool, id).await, ("group".to_string(), t));

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims",
        bob,
        claim_body(bob, "http reader write", json!({"group_id": t})),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM claims WHERE content = 'http reader write'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 0, "nothing written");

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims",
        alice,
        claim_body(
            alice,
            "http contradiction",
            json!({"visibility": "public", "group_id": t}),
        ),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims",
        alice,
        claim_body(alice, "http private", json!({"visibility": "private"})),
    )
    .await;
    assert!(status == 200 || status == 201, "{status} {body}");
    let id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(tenancy(&pool, id).await, ("group".to_string(), home));
}

/// `POST /api/v1/claims/publicize`: a writer is refused 403, a non-member gets
/// 404, a team admin publishes (and the audit row names the admin).
/// `PUT /api/v1/agents/me/default-group` refuses a group the caller does not
/// write.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_over_http_is_for_team_admins(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let t = team(&pool, "http-team").await;
    let other = team(&pool, "http-other").await;
    let (alice, _) = fixture::seed_human_operator(&pool, "http-writer").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "http-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "http-stranger").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, eve, "admin").await;

    let (_, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims",
        alice,
        claim_body(alice, "http finding", json!({})),
    )
    .await;
    let c: Uuid = body["id"].as_str().expect("id").parse().unwrap();
    let req = json!({"claim_ids": [c], "dry_run": false, "reason": "publish"});

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims/publicize",
        alice,
        req.clone(),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims/publicize",
        carol,
        req.clone(),
    )
    .await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(tenancy(&pool, c).await, ("group".to_string(), t));

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims/publicize",
        eve,
        req,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["outcome"], "publicized", "{body}");
    assert_eq!(tenancy(&pool, c).await, ("public".to_string(), t));
    let who: Option<Uuid> = sqlx::query_scalar(
        "SELECT agent_id FROM security_events WHERE event_type = 'claim.publicized'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit row");
    assert_eq!(who, Some(eve));

    let (status, body) = send(
        addr,
        reqwest::Method::PUT,
        "/api/v1/agents/me/default-group",
        alice,
        json!({"group_id": other}),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let (status, body) = send(
        addr,
        reqwest::Method::PUT,
        "/api/v1/agents/me/default-group",
        alice,
        json!({"group_id": t}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["default_group_id"], t.to_string(), "{body}");
}

/// D-V4 over REST on a server-shaped state: resubmitting content the caller
/// already holds PRIVATE, with no visibility (so the default, its team),
/// returns the existing claim unchanged and SAYS so. The response reports the
/// stored tenancy (private, the home group) and the "NOT re-scoped" note. Both
/// come from reading the claim back, which only a read stamped with the caller
/// can do: on the raw application pool the private row is invisible, and the
/// response would echo the requested team with no note.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rest_resubmit_reports_the_stored_private_tenancy_and_the_note(pool: PgPool) {
    let (addr, _stop) = spawn_app_with(&pool, true).await;
    let t = team(&pool, "http-team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "http-resubmit").await;
    add_member(&pool, t, alice, "writer").await;

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims",
        alice,
        claim_body(alice, "http resubmit", json!({"visibility": "private"})),
    )
    .await;
    assert!(status == 200 || status == 201, "{status} {body}");
    let id: Uuid = body["id"].as_str().expect("id").parse().unwrap();
    assert_eq!(tenancy(&pool, id).await, ("group".to_string(), home));

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims",
        alice,
        claim_body(alice, "http resubmit", json!({})),
    )
    .await;
    assert!(status == 200 || status == 201, "{status} {body}");
    assert_eq!(body["id"], id.to_string(), "the existing claim: {body}");
    assert_eq!(body["visibility"], "private", "{body}");
    assert_eq!(body["owner_group_id"], home.to_string(), "{body}");
    assert!(
        body["visibility_note"]
            .as_str()
            .is_some_and(|n| n.contains("NOT re-scoped")),
        "{body}"
    );
    assert_eq!(tenancy(&pool, id).await, ("group".to_string(), home));
}

/// Migration 209 over REST. A human operator sets the agent it operates
/// PRIVATE through `PUT /api/v1/agents/:id/default-group`, and the agent's
/// write that names no visibility then resolves to the operator's personal
/// group although the operator's own default is the team. A human
/// operator that does not operate the agent gets 403 and changes nothing; a
/// group together with `private` is a 400; a `null` body clears; and
/// `PUT /api/v1/agents/me/default-group` takes `private` for the caller itself.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operator_sets_its_agents_default_private_over_rest(pool: PgPool) {
    let (addr, _stop) = spawn_app_with(&pool, true).await;
    let ndi = team(&pool, "http-ndi").await;
    let (human, human_home) = fixture::seed_human_operator(&pool, "http-def-human").await;
    let (stranger, _) = fixture::seed_human_operator(&pool, "http-def-stranger").await;
    let (crew, _) = fixture::seed_agent_with_group(&pool, "http-def-crew").await;
    add_member(&pool, ndi, human, "writer").await;
    add_member(&pool, ndi, stranger, "admin").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, crew, human)
            .await
            .expect("live link");
    }
    let default_of = |agent: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Option<Uuid>, bool)>(
                "SELECT default_group_id, default_private FROM agents WHERE id = $1",
            )
            .bind(agent)
            .fetch_one(&pool)
            .await
            .expect("default")
        }
    };
    let path = format!("/api/v1/agents/{crew}/default-group");

    let (status, body) = send(
        addr,
        reqwest::Method::PUT,
        "/api/v1/agents/me/default-group",
        human,
        json!({"group_id": ndi}),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let (status, body) = send(
        addr,
        reqwest::Method::PUT,
        &path,
        stranger,
        json!({"private": true}),
    )
    .await;
    assert_eq!(
        status, 403,
        "a human operator that does not operate it: {body}"
    );
    assert_eq!(default_of(crew).await, (None, false));

    let (status, body) = send(
        addr,
        reqwest::Method::PUT,
        &path,
        human,
        json!({"group_id": ndi, "private": true}),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    let (status, body) = send(
        addr,
        reqwest::Method::PUT,
        &path,
        human,
        json!({"private": true}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["agent_id"], crew.to_string(), "{body}");
    assert_eq!(body["set_by"], "operator", "{body}");
    assert_eq!(body["default_private"], true, "{body}");
    assert_eq!(default_of(crew).await, (None, true));

    // An operated agent writes over stdio only (its HTTP token is refused), so
    // the default the REST route set is checked where every surface's write
    // resolves it: `resolve_write_decl` with no visibility named. The MCP
    // app-role suite (Part D) writes the claim and checks who can read it.
    let resolved = {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::ClaimRepository::resolve_write_decl(
            &mut conn,
            crew,
            epigraph_core::VisibilityChoice::Default,
        )
        .await
        .expect("resolve")
    };
    assert_eq!(resolved.resolved, "private");
    assert_eq!(resolved.home_group, human_home);
    assert_eq!(
        resolved.decl,
        epigraph_core::TenancyDecl::group(human_home),
        "private to the operator's personal group, not the operator's default team"
    );

    let (status, body) = send(addr, reqwest::Method::PUT, &path, human, Value::Null).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(default_of(crew).await, (None, false), "a null body clears");

    let (status, body) = send(
        addr,
        reqwest::Method::PUT,
        "/api/v1/agents/me/default-group",
        human,
        json!({"private": true}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["set_by"], "self", "{body}");
    assert_eq!(default_of(human).await, (None, true));
}

/// A BBA on (`claim`, binary frame) by `agent`, citing `evidence`.
async fn bba(pool: &PgPool, claim: Uuid, frame: Uuid, agent: Uuid, evidence: Uuid, m: Value) {
    epigraph_db::MassFunctionRepository::store_for_evidence(
        pool,
        claim,
        frame,
        Some(agent),
        Some(evidence),
        &m,
        None,
        Some("auto_wire"),
        Some(1.0),
        None,
        "unknown",
        Some(evidence),
    )
    .await
    .expect("store a BBA");
}

async fn belief_cache(pool: &PgPool, claim: Uuid) -> (Option<f64>, Option<f64>, Option<f64>) {
    sqlx::query_as("SELECT pignistic_prob, belief, plausibility FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("cache")
}

/// Backlog 31285392 over REST: `POST /api/v1/claims/publicize` refolds the
/// published claim's cached belief for its new audience in the same
/// transaction. The team claim's cache folded a supporting BBA and a refuting
/// one citing evidence an operator pinned to the team; after the publicize
/// the claim serves exactly the fold of a public control claim that carries
/// only the supporting BBA. Against 206 as built the team's fold, refuting
/// BBA included, stays the public value.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_over_http_refolds_the_belief_for_the_public(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let t = team(&pool, "http-team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "http-admin").await;
    add_member(&pool, t, eve, "admin").await;
    let eve_viewer = epigraph_db::Viewer::resolve(&pool, eve)
        .await
        .expect("viewer");
    let mut conn = pool.acquire().await.expect("acquire");
    let binary = epigraph_engine::edge_factor::ensure_binary_frame(&mut conn, &eve_viewer)
        .await
        .expect("binary_truth");
    let support = json!({"0": 0.8, "0,1": 0.2});

    let c = fixture::seed_group_claim(&pool, eve, t, "http team finding").await;
    let ev = fixture::seed_evidence(&pool, c, "observation").await;
    let hidden = fixture::seed_evidence(&pool, c, "reference").await;
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'test: hidden')",
    )
    .bind(hidden)
    .bind(eve)
    .execute(&pool)
    .await
    .expect("pin");
    bba(&pool, c, binary, eve, ev, support.clone()).await;
    bba(&pool, c, binary, eve, hidden, json!({"1": 0.9, "0,1": 0.1})).await;

    let control = fixture::seed_public_claim(&pool, eve, "http public control").await;
    let cev = fixture::seed_evidence(&pool, control, "observation").await;
    bba(&pool, control, binary, eve, cev, support).await;

    for claim in [c, control] {
        epigraph_engine::edge_factor::recompute_claim_cached_belief(&mut conn, &eve_viewer, claim)
            .await
            .expect("fold");
    }
    drop(conn);
    let stale = belief_cache(&pool, c).await;
    let expected = belief_cache(&pool, control).await;
    let near = |a: Option<f64>, b: Option<f64>| match (a, b) {
        (Some(a), Some(b)) => (a - b).abs() < 1e-6,
        _ => false,
    };
    assert!(
        !near(stale.0, expected.0),
        "PREMISE: the team fold took in the pinned BBA ({stale:?} vs {expected:?})"
    );

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims/publicize",
        eve,
        json!({"claim_ids": [c], "dry_run": false, "reason": "publish"}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let served = belief_cache(&pool, c).await;
    assert_eq!(
        belief_cache(&pool, control).await,
        expected,
        "the control is untouched by the act"
    );
    assert!(
        near(served.0, expected.0) && near(served.1, expected.1) && near(served.2, expected.2),
        "the published claim serves the fold of its public sources ({served:?}), not the \
         team's ({stale:?}); control {expected:?}"
    );
}

/// A private claim of `agent` in its home group `home`, seeded.
async fn private_claim(pool: &PgPool, agent: Uuid, home: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                             is_current, visibility, owner_group_id) \
         VALUES ($1, $2, sha256(convert_to($2, 'UTF8')), 0.7, $3, true, 'group', $4)",
    )
    .bind(id)
    .bind(content)
    .bind(agent)
    .bind(home)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// `POST /api/v1/claims/share-with-team` by SELECTION (backlog 02d9e9a1): the
/// dry run returns the plan (R and its child A; the public claim P under A is
/// a boundary) and changes nothing; the act then moves exactly R and A, one
/// audit row names them, and P and the claim Q beyond it are untouched. A
/// stranger's selection on R is a 404 like a missing root; ids together with
/// a selection are a 400.
#[sqlx::test(migrations = "../../migrations")]
async fn share_a_selection_over_http_with_a_dry_run(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let t = team(&pool, "http-team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "http-alice").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "http-carol").await;
    add_member(&pool, t, alice, "writer").await;
    let r = private_claim(&pool, alice, home, "http root").await;
    let a = private_claim(&pool, alice, home, "http child").await;
    let q = private_claim(&pool, alice, home, "http beyond").await;
    let p = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                             is_current, visibility, owner_group_id) \
         VALUES ($1, 'http public step', sha256('http public step'::bytea), 0.7, $2, true, \
                 'public', $3)",
    )
    .bind(p)
    .bind(alice)
    .bind(home)
    .execute(&pool)
    .await
    .expect("public claim");
    for (s, o) in [(r, a), (a, p), (p, q)] {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
        )
        .bind(s)
        .bind(o)
        .execute(&pool)
        .await
        .expect("edge");
    }
    let path = "/api/v1/claims/share-with-team";
    let req = |dry_run: bool| json!({"selection": {"root": r}, "dry_run": dry_run, "group_id": t, "reason": "share"});
    let ids_of = |v: &Value| -> Vec<String> {
        let mut out: Vec<String> = v
            .as_array()
            .expect("list")
            .iter()
            .map(|c| c["claim_id"].as_str().unwrap().to_string())
            .collect();
        out.sort();
        out
    };
    let mut ra = vec![r.to_string(), a.to_string()];
    ra.sort();

    let (status, body) = send(addr, reqwest::Method::POST, path, alice, req(true)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["dry_run"], true, "{body}");
    assert_eq!(ids_of(&body["plan"]["claims"]), ra, "{body}");
    assert_eq!(ids_of(&body["plan"]["boundaries"]), vec![p.to_string()]);
    assert_eq!(
        body["plan"]["boundaries"][0]["reason"], "refused_not_private",
        "{body}"
    );
    for c in [r, a, q] {
        assert_eq!(tenancy(&pool, c).await, ("group".to_string(), home));
    }
    let audited = || async {
        sqlx::query_scalar::<_, Value>(
            "SELECT details FROM security_events WHERE event_type = 'claim.shared_with_team'",
        )
        .fetch_all(&pool)
        .await
        .expect("audit")
    };
    assert!(audited().await.is_empty(), "a dry run audits nothing");

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        path,
        carol,
        json!({"selection": {"root": r}, "group_id": t, "reason": "steal"}),
    )
    .await;
    assert_eq!(status, 404, "{body}");
    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        path,
        alice,
        json!({"claim_ids": [r], "selection": {"root": r}, "group_id": t, "reason": "both"}),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    let (status, body) = send(addr, reqwest::Method::POST, path, alice, req(false)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(ids_of(&body["results"]), ra, "{body}");
    for c in [r, a] {
        assert_eq!(tenancy(&pool, c).await, ("group".to_string(), t));
    }
    assert_eq!(tenancy(&pool, q).await, ("group".to_string(), home));
    assert_eq!(tenancy(&pool, p).await, ("public".to_string(), home));
    let rows = audited().await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let mut named: Vec<String> = rows[0]["claim_ids"]
        .as_array()
        .expect("claim_ids")
        .iter()
        .map(|i| i.as_str().unwrap().to_string())
        .collect();
    named.sort();
    assert_eq!(named, ra);
}

/// `POST /api/v1/claims/narrow` (migration 396): a person narrows their own
/// team claim to private when no reader loses it (200, `no_reader_loses`);
/// once a teammate reads the team, the same narrowing of another such claim is
/// 403 SHR11 with nothing changed; a `to` other than group / private is 400.
#[sqlx::test(migrations = "../../migrations")]
async fn narrow_over_http_admits_no_reader_losing_and_refuses_shr11(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let t = team(&pool, "http-narrow").await;
    let (h, home) = fixture::seed_human_operator(&pool, "http-narrow-person").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "http-narrow-bob").await;
    add_member(&pool, t, h, "admin").await;
    let post = |content: &'static str| {
        let body = claim_body(h, content, json!({"group_id": t}));
        async move {
            let (status, body) = send(addr, reqwest::Method::POST, "/api/v1/claims", h, body).await;
            assert!(status == 200 || status == 201, "{status} {body}");
            body["id"].as_str().expect("id").parse::<Uuid>().unwrap()
        }
    };

    let solo = post("http narrow solo").await;
    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims/narrow",
        h,
        json!({"claim_ids": [solo], "to": "private", "reason": "not ready"}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["outcome"], "narrowed", "{body}");
    assert_eq!(
        body["results"][0]["admitted_by"], "no_reader_loses",
        "{body}"
    );
    assert_eq!(tenancy(&pool, solo).await, ("group".to_string(), home));

    add_member(&pool, t, bob, "reader").await;
    let read_by_bob = post("http narrow with a reader").await;
    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims/narrow",
        h,
        json!({"claim_ids": [read_by_bob], "to": "private", "reason": "not ready"}),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert!(body.to_string().contains("SHR11"), "{body}");
    assert_eq!(tenancy(&pool, read_by_bob).await, ("group".to_string(), t));

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims/narrow",
        h,
        json!({"claim_ids": [read_by_bob], "to": "nowhere", "reason": "x"}),
    )
    .await;
    assert_eq!(status, 400, "{body}");
}

/// `dry_run: true` on `POST /api/v1/claims/narrow` answers what the narrowing would
/// do, the author names it would hide included (migration 516), and changes
/// nothing; without it the same body acts.
#[sqlx::test(migrations = "../../migrations")]
async fn a_narrow_dry_run_names_the_authors_and_changes_nothing(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let (h, home) = fixture::seed_human_operator(&pool, "http-narrow-dry").await;
    let claim = fixture::seed_group_claim(&pool, h, home, "published too early").await;
    let node: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind, scope_group_id, \
                             scoped_name_key) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'Ada Invented', 'seed-derived', $1, \
                 sha256('ada'::bytea)) RETURNING id",
    )
    .bind(home)
    .fetch_one(&pool)
    .await
    .expect("author record");
    // As the ingest credits an author: a publicize takes the author along by it.
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'claim', 'asserts')",
    )
    .bind(node)
    .bind(claim)
    .execute(&pool)
    .await
    .expect("credit");
    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims/publicize",
        h,
        json!({"claim_ids": [claim], "reason": "ready", "dry_run": false}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["authors"][0]["outcome"], "widened", "{body}");

    let hidden = json!([{"agent_id": node, "outcome": "hidden", "display_name": "Ada Invented"}]);
    let undo = json!({"claim_ids": [claim], "to": "group", "reason": "not ready"});
    let dry = json!({"claim_ids": [claim], "to": "group", "dry_run": true});
    // Neither half of the rule, nor a field nobody knows, reaches the act.
    let mut both = undo.clone();
    both["dry_run"] = json!(true);
    let neither = json!({"claim_ids": [claim], "to": "group"});
    let mut unknown = undo.clone();
    unknown["dryrun"] = json!(true);
    for (sent, want, says) in [
        (both, 400, "reason"),
        (neither, 400, "reason"),
        (unknown, 422, "dryrun"),
    ] {
        let (status, body) = send(
            addr,
            reqwest::Method::POST,
            "/api/v1/claims/narrow",
            h,
            sent,
        )
        .await;
        assert_eq!(status, want, "{body}");
        assert!(body.to_string().contains(says), "{body}");
        assert_eq!(
            tenancy(&pool, claim).await,
            ("public".to_string(), home),
            "nothing changed"
        );
    }
    for (sent, dry_run, tenancy_after) in [(dry, true, "public"), (undo, false, "group")] {
        let (status, body) = send(
            addr,
            reqwest::Method::POST,
            "/api/v1/claims/narrow",
            h,
            sent,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["dry_run"], dry_run, "{body}");
        assert_eq!(body["authors"], hidden, "{body}");
        assert_eq!(
            tenancy(&pool, claim).await,
            (tenancy_after.to_string(), home)
        );
        let scope: Option<Uuid> =
            sqlx::query_scalar("SELECT scope_group_id FROM agents WHERE id = $1")
                .bind(node)
                .fetch_one(&pool)
                .await
                .expect("scope");
        assert_eq!(scope, (!dry_run).then_some(home));
    }
}

/// The body of `POST /api/v1/claims/narrow` before `dry_run` existed, as every
/// server of that time reads it: a rehearsal, which leaves the reason out, is
/// refused there, and the same body with a reason would have been the act.
#[test]
fn a_server_without_dry_run_refuses_a_rehearsal() {
    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct NarrowClaimsRequest {
        claim_ids: Vec<Uuid>,
        to: String,
        reason: String,
    }
    let mut body = json!({"claim_ids": [Uuid::new_v4()], "to": "group", "dry_run": true});
    let e = serde_json::from_value::<NarrowClaimsRequest>(body.clone()).expect_err("refused");
    assert!(e.to_string().contains("missing field `reason`"), "{e}");
    body["reason"] = json!("not ready");
    serde_json::from_value::<NarrowClaimsRequest>(body).expect("CALIBRATION");
}

/// Both acts are a person's own (share-with-team ruling R1): an agent
/// client's token naming the registered person who may do both is refused
/// 403 with nothing moved, and so is a person who was never registered; the
/// registered person's own token then does both.
#[sqlx::test(migrations = "../../migrations")]
async fn only_a_registered_persons_own_token_shares_or_publicizes(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let t = team(&pool, "http-own-token").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "http-alice").await;
    let (bob, bobs_home) = fixture::seed_agent_with_group(&pool, "http-bob").await;
    add_member(&pool, t, alice, "admin").await;
    add_member(&pool, t, bob, "admin").await;
    let mine = fixture::seed_group_claim(&pool, alice, home, "alice's draft").await;
    let bobs = fixture::seed_group_claim(&pool, bob, bobs_home, "bob's draft").await;
    let scopes = ["claims:read", "claims:write"];
    let agents = common::mint_token_with_agent(&scopes, alice);
    let unregistered = common::mint_person_token(&scopes, bob);
    let own = common::mint_person_token(&scopes, alice);
    let share =
        |id: Uuid| json!({"claim_ids": [id], "group_id": t, "dry_run": false, "reason": "test"});
    let publish = |id: Uuid| json!({"claim_ids": [id], "dry_run": false, "reason": "test"});
    const SHARE: &str = "/api/v1/claims/share-with-team";
    const PUBLISH: &str = "/api/v1/claims/publicize";
    for (token, id, group) in [(&agents, mine, home), (&unregistered, bobs, bobs_home)] {
        for (path, body) in [(SHARE, share(id)), (PUBLISH, publish(id))] {
            let (status, body) = send_as(addr, reqwest::Method::POST, path, token, body).await;
            assert_eq!(status, 403, "{path}: {body}");
        }
        assert_eq!(tenancy(&pool, id).await, ("group".to_string(), group));
    }
    for (path, body) in [(SHARE, share(mine)), (PUBLISH, publish(mine))] {
        let (status, body) = send_as(addr, reqwest::Method::POST, path, &own, body).await;
        assert_eq!(status, 200, "{path}: {body}");
    }
    assert_eq!(tenancy(&pool, mine).await, ("public".to_string(), t));
}

/// Over HTTP: no `dry_run` previews; a share takes the saved revision along
/// and returns the undo; `hull: false` leaves it and says so; a revision in a
/// third group the caller reads is a 409.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_over_http_previews_by_default_and_takes_revisions_along(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let t = team(&pool, "http-revisions").await;
    let other = team(&pool, "http-third").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "http-alice").await;
    add_member(&pool, t, alice, "admin").await;
    add_member(&pool, other, alice, "writer").await;
    let mut pairs = Vec::new();
    for n in 0..3 {
        let v1 = fixture::seed_group_claim(&pool, alice, home, &format!("{n}, v1")).await;
        let v2 = fixture::seed_group_claim(&pool, alice, home, &format!("{n}, v2")).await;
        sqlx::query("UPDATE claims SET supersedes = $2 WHERE id = $1")
            .bind(v2)
            .bind(v1)
            .execute(&pool)
            .await
            .expect("v2 supersedes v1");
        pairs.push((v1, v2));
    }
    let path = "/api/v1/claims/share-with-team";
    let post = |body: Value| send(addr, reqwest::Method::POST, path, alice, body);

    let (v1, v2) = pairs[0];
    let (status, body) = post(json!({"claim_ids": [v2], "group_id": t, "reason": "r"})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        (&body["dry_run"], &body["changed"]),
        (&json!(true), &json!(false)),
        "{body}"
    );
    assert_eq!(tenancy(&pool, v2).await, ("group".to_string(), home));

    let (status, body) =
        post(json!({"claim_ids": [v2], "group_id": t, "dry_run": false, "reason": "r"})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["changed"], true, "{body}");
    assert_eq!(
        body["undo"]["claim_ids"].as_array().map(Vec::len),
        Some(2),
        "{body}"
    );
    assert_eq!(tenancy(&pool, v1).await, ("group".to_string(), t));

    let (v1, v2) = pairs[1];
    let (status, body) = post(json!({
        "claim_ids": [v2], "group_id": t, "dry_run": false, "hull": false, "reason": "r"
    }))
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["revisions_left_behind"], json!([v1]), "{body}");
    assert_eq!(tenancy(&pool, v1).await, ("group".to_string(), home));

    let (v1, v2) = pairs[2];
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(v1)
        .bind(other)
        .execute(&pool)
        .await
        .expect("v1 is with another team");
    let (status, body) =
        post(json!({"claim_ids": [v2], "group_id": t, "dry_run": false, "reason": "r"})).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(tenancy(&pool, v2).await, ("group".to_string(), home));
}

/// Taking back a share or a publicize needs the sign-in the act needs: on an
/// agent client's token naming the registered person who made both, 403 with
/// the way out and nothing moved, whether or not a reader would lose the
/// claim; 403 too on the person's own token once their sign-in is suspended,
/// and for a delegated run token naming them, which the bearer check stops
/// before the route. A claim no act shared still moves on the agent client's
/// token, and the person's own token takes both acts back.
#[sqlx::test(migrations = "../../migrations")]
async fn only_a_registered_persons_own_token_takes_back_an_act(pool: PgPool) {
    const NARROW: &str = "/api/v1/claims/narrow";
    let (addr, _stop) = spawn_app(&pool).await;
    let solo = team(&pool, "http-undo-solo").await;
    let read = team(&pool, "http-undo-read").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "http-undo-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "http-undo-bob").await;
    add_member(&pool, solo, alice, "admin").await;
    add_member(&pool, read, alice, "admin").await;
    add_member(&pool, read, bob, "reader").await;
    let shared = fixture::seed_group_claim(&pool, alice, home, "shared").await;
    let public = fixture::seed_group_claim(&pool, alice, read, "published").await;
    let written = fixture::seed_group_claim(&pool, alice, solo, "written into the team").await;
    let scopes = ["claims:read", "claims:write"];
    let own = common::mint_person_token(&scopes, alice);
    let agents = common::mint_token_with_agent(&scopes, alice);
    let delegated = common::mint_delegated_token(&scopes, alice, bob);
    for (path, body) in [
        (
            "/api/v1/claims/share-with-team",
            json!({"claim_ids": [shared], "group_id": solo, "dry_run": false, "reason": "test"}),
        ),
        (
            "/api/v1/claims/publicize",
            json!({"claim_ids": [public], "dry_run": false, "reason": "test"}),
        ),
    ] {
        let (status, body) = send_as(addr, reqwest::Method::POST, path, &own, body).await;
        assert_eq!(status, 200, "{path}: {body}");
    }
    let undo = |id: Uuid, to: &str| json!({"claim_ids": [id], "to": to, "reason": "test"});
    let suspend = |status: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query("UPDATE oauth_clients SET status = $1 WHERE agent_id = $2")
                .bind(status)
                .bind(alice)
                .execute(&pool)
                .await
                .expect("set the client's status");
        }
    };
    for (who, token, says) in [
        ("an agent client's token", &agents, "Sign in as yourself"),
        ("a suspended person", &own, "Sign in as yourself"),
        ("a delegated run token", &delegated, "delegation"),
    ] {
        if who == "a suspended person" {
            suspend("suspended").await;
        }
        for (id, to) in [(shared, "private"), (public, "group")] {
            let (status, body) =
                send_as(addr, reqwest::Method::POST, NARROW, token, undo(id, to)).await;
            assert_eq!(status, 403, "{who}, {to}: {body}");
            assert!(body.to_string().contains(says), "{who}, {to}: {body}");
        }
        suspend("active").await;
        assert_eq!(tenancy(&pool, shared).await, ("group".to_string(), solo));
        assert_eq!(tenancy(&pool, public).await, ("public".to_string(), read));
    }
    for (token, id, to, by) in [
        (&agents, written, "private", "no_reader_loses"),
        (&own, shared, "private", "undo_no_reader_loses"),
        (&own, public, "group", "undo_window"),
    ] {
        let (status, body) =
            send_as(addr, reqwest::Method::POST, NARROW, token, undo(id, to)).await;
        assert_eq!(status, 200, "{by}: {body}");
        assert_eq!(body["results"][0]["admitted_by"], by, "{body}");
    }
}

/// An act gives way to another change that takes its claims in the opposite
/// order, and one whose claim stays in use is a 409 that says to retry, not a
/// 500: nothing moved, and the retry goes through. Mutation: leave the sentence
/// out of `lock_conflict::is_answer`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_narrowing_of_a_claim_in_use_answers_409_retry(pool: PgPool) {
    deadlock::slow_check(&pool).await;
    let (addr, _stop) = spawn_app(&pool).await;
    let t = team(&pool, "http-deadlock").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "http-deadlock-alice").await;
    add_member(&pool, t, alice, "admin").await;
    let a = fixture::seed_group_claim(&pool, alice, t, "one").await;
    let b = fixture::seed_group_claim(&pool, alice, t, "the other").await;
    let narrow = || {
        send(
            addr,
            reqwest::Method::POST,
            "/api/v1/claims/narrow",
            alice,
            json!({"claim_ids": [a, b], "to": "private", "reason": "test"}),
        )
    };
    let mut other = pool.begin().await.expect("begin");
    sqlx::query("SELECT id FROM claims WHERE id = $1 FOR KEY SHARE")
        .bind(b)
        .execute(&mut *other)
        .await
        .expect("what a link to it holds");
    let (status, body) = narrow().await;
    assert_eq!(status, 409, "{body}");
    assert!(body.to_string().contains("retry"), "{body}");
    assert_eq!(body["details"]["code"], "lock_conflict", "{body}");
    assert_eq!(body["details"]["retryable"], true, "{body}");
    assert_eq!(tenancy(&pool, a).await, ("group".to_string(), t));
    other.rollback().await.expect("rollback");
    let (status, body) = deadlock::in_a_circle(&pool, [a, b], narrow()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(tenancy(&pool, a).await, ("group".to_string(), home));
    assert_eq!(tenancy(&pool, b).await, ("group".to_string(), home));
}

/// The REST twin of the MCP workflow share (migration 524): `workflow_id`
/// moves the row with its plan, with a dry run first, and
/// `/claims/narrow {workflow_ids}` takes both back.
#[sqlx::test(migrations = "../../migrations")]
async fn share_a_workflow_over_http_and_take_it_back(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let t = team(&pool, "http-wf-team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "http-wf-alice").await;
    add_member(&pool, t, alice, "writer").await;
    let step = private_claim(&pool, alice, home, "http plan step").await;
    let wf: Uuid = sqlx::query_scalar(
        "INSERT INTO workflows (id, canonical_name, generation, goal, owner_group_id, \
                                visibility, metadata) \
         VALUES (gen_random_uuid(), 'http-shared-plan', 0, 'goal', $1, 'group', \
                 jsonb_build_object('epigraph_submitted_by', $2::text)) RETURNING id",
    )
    .bind(home)
    .bind(alice)
    .fetch_one(&pool)
    .await
    .expect("workflow");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes')",
    )
    .bind(wf)
    .bind(step)
    .execute(&pool)
    .await
    .expect("executes edge");
    let owner = || async {
        sqlx::query_scalar::<_, Uuid>("SELECT owner_group_id FROM workflows WHERE id = $1")
            .bind(wf)
            .fetch_one(&pool)
            .await
            .expect("row")
    };
    let path = "/api/v1/claims/share-with-team";
    let req = |dry_run: bool| json!({"workflow_id": wf, "dry_run": dry_run, "group_id": t, "reason": "share"});

    let (status, body) = send(addr, reqwest::Method::POST, path, alice, req(true)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["plan"]["effects"]["workflows"][0]["outcome"], "shared",
        "{body}"
    );
    assert_eq!(owner().await, home, "a dry run moves nothing");

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        path,
        alice,
        json!({"workflow_id": wf, "claim_ids": [step], "group_id": t, "reason": "both"}),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    let (status, body) = send(addr, reqwest::Method::POST, path, alice, req(false)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["workflows"][0]["outcome"], "shared", "{body}");
    assert_eq!(body["unreadable_parts_left_out"], false, "{body}");
    assert_eq!(owner().await, t);
    assert_eq!(tenancy(&pool, step).await, ("group".to_string(), t));

    let (status, body) = send(
        addr,
        reqwest::Method::POST,
        "/api/v1/claims/narrow",
        alice,
        json!({"claim_ids": body["undo"]["claim_ids"], "workflow_ids": body["undo"]["workflow_ids"],
               "to": "private", "reason": "undo"}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["workflows"][0]["outcome"], "returned", "{body}");
    assert_eq!(body["unreadable_parts_left_out"], false, "{body}");
    assert_eq!(owner().await, home);
    assert_eq!(tenancy(&pool, step).await, ("group".to_string(), home));
}

/// The REST twin of the MCP workflow publish (migration 568): the claims alone
/// leave the row in its group; `workflow_ids` publishes it, and may come alone.
#[sqlx::test(migrations = "../../migrations")]
async fn publish_a_workflow_over_http_only_by_naming_it(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let (alice, home) = fixture::seed_human_operator(&pool, "http-pub-alice").await;
    let step = private_claim(&pool, alice, home, "http published step").await;
    let wf: Uuid = sqlx::query_scalar(
        "INSERT INTO workflows (id, canonical_name, generation, goal, owner_group_id, \
                                visibility, metadata) \
         VALUES (gen_random_uuid(), 'http-published-plan', 0, 'goal', $1, 'group', \
                 jsonb_build_object('epigraph_submitted_by', $2::text)) RETURNING id",
    )
    .bind(home)
    .bind(alice)
    .fetch_one(&pool)
    .await
    .expect("workflow");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes')",
    )
    .bind(wf)
    .bind(step)
    .execute(&pool)
    .await
    .expect("executes edge");
    let visibility = || async {
        sqlx::query_scalar::<_, String>("SELECT visibility::text FROM workflows WHERE id = $1")
            .bind(wf)
            .fetch_one(&pool)
            .await
            .expect("row")
    };
    let path = "/api/v1/claims/publicize";
    let post = |body: serde_json::Value| send(addr, reqwest::Method::POST, path, alice, body);

    let many: Vec<Uuid> = (0..501).map(|_| Uuid::new_v4()).collect();
    let (status, body) = post(json!({"workflow_ids": many, "reason": "too many"})).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.to_string().contains("at most 500 workflow ids"),
        "{body}"
    );

    let (status, body) =
        post(json!({"workflow_ids": [wf], "dry_run": false, "reason": "too early"})).await;
    assert_eq!(status, 409, "{body}");
    assert!(body.to_string().contains(&step.to_string()), "{body}");
    let (status, body) =
        post(json!({"claim_ids": [step], "dry_run": false, "reason": "the claims"})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["workflows"][0]["outcome"], "refused_not_named",
        "{body}"
    );
    assert_eq!(visibility().await, "group");

    let (status, body) = post(json!({"workflow_ids": [wf], "reason": "look first"})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["plan"]["effects"]["workflows"][0]["outcome"], "publicized",
        "{body}"
    );
    assert_eq!(visibility().await, "group", "a dry run moves nothing");
    let (status, body) =
        post(json!({"workflow_ids": [wf], "dry_run": false, "reason": "the workflow"})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["workflows"][0]["outcome"], "publicized", "{body}");
    assert_eq!(visibility().await, "public");
}

/// A share that met a claim joined to it while it ran, and held by another
/// change, is a 409 with the code and the words of a lost lock conflict, the
/// preview too; nothing moved, and the retry goes through.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_that_met_a_busy_late_claim_answers_409_retry(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let t = team(&pool, "http-late").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "http-late-alice").await;
    add_member(&pool, t, alice, "admin").await;
    // A share with its saved revisions previews itself first, and is refused
    // there; one without them (`hull` false) is refused by its own lock step.
    for (dry_run, hull) in [(true, true), (false, true), (false, false)] {
        let pair = late_claim::draft(&pool, alice, home).await;
        let late = fixture::seed_group_claim(&pool, alice, home, "late").await;
        let share = || {
            send(
                addr,
                reqwest::Method::POST,
                "/api/v1/claims/share-with-team",
                alice,
                json!({"claim_ids": [pair.1], "group_id": t, "hull": hull, "dry_run": dry_run,
                       "reason": "r"}),
            )
        };
        let (status, body) = late_claim::joined_meanwhile(&pool, pair, late, share()).await;
        assert_eq!(status, 409, "dry_run {dry_run}, hull {hull}: {body}");
        let reason = epigraph_core::lock_conflict::SHARE_LATE_CLAIM_RETRY;
        assert_eq!(
            body["details"],
            json!({"reason": reason, "code": "lock_conflict", "retryable": true}),
            "dry_run {dry_run}, hull {hull}"
        );
        assert_eq!(tenancy(&pool, pair.1).await, ("group".to_string(), home));
        let (status, body) = share().await;
        assert_eq!(status, 200, "dry_run {dry_run}, hull {hull}: {body}");
        assert_eq!(body["changed"], !dry_run, "{body}");
    }
}

/// An author record that changed while a publicize ran (migration 476) is a 409
/// that says to retry, not a 500; nothing moved, and the retry goes through.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publicize_whose_author_changed_meanwhile_answers_409_retry(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let t = team(&pool, "http-author").await;
    let (alice, _) = fixture::seed_human_operator(&pool, "http-author-alice").await;
    add_member(&pool, t, alice, "admin").await;
    let claim = fixture::seed_group_claim(&pool, alice, t, "one").await;
    sqlx::query(
        "WITH n AS (INSERT INTO agents (public_key, display_name, key_kind, scope_group_id, \
                                        scoped_name_key) \
                    VALUES (sha256('http-author'), 'Ada Invented', 'seed-derived', $1, \
                            sha256('ada')) RETURNING id) \
         INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT n.id, 'agent', $2, 'claim', 'asserts' FROM n",
    )
    .bind(t)
    .bind(claim)
    .execute(&pool)
    .await
    .expect("an author of the claim");
    // The unique violation a node of the same key raises when it was created
    // after the act had looked.
    sqlx::raw_sql(
        "CREATE FUNCTION public.test_taken() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'taken' USING ERRCODE = '23505', \
             CONSTRAINT = 'agents_scope_group_name_key'; END $$; \
         CREATE TRIGGER aaa_test_taken BEFORE UPDATE OF scope_group_id ON public.agents \
             FOR EACH ROW EXECUTE FUNCTION public.test_taken()",
    )
    .execute(&pool)
    .await
    .expect("the other node");
    let publicize = || {
        send(
            addr,
            reqwest::Method::POST,
            "/api/v1/claims/publicize",
            alice,
            json!({"claim_ids": [claim], "dry_run": false, "reason": "test"}),
        )
    };
    let (status, body) = publicize().await;
    assert_eq!(status, 409, "{body}");
    assert!(
        body.to_string().contains("AGM12") && body.to_string().contains("retry"),
        "{body}"
    );
    assert_eq!(tenancy(&pool, claim).await, ("group".to_string(), t));
    sqlx::query("DROP TRIGGER aaa_test_taken ON public.agents")
        .execute(&pool)
        .await
        .expect("drop");
    let (status, body) = publicize().await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(tenancy(&pool, claim).await.0, "public");
}
