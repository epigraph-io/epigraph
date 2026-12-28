//! Runs over HTTP on the APPLICATION ROLE (migration 494, backlog 4e639884).
//!
//! The app under test runs both its raw and its stamped pool as
//! `epigraph_app`, as on production, and signs with a registered key. Every
//! token names a seeded OAuth client, because a run's ledger row does. What was
//! written is read back through the superuser seeding pool.
//!
//! # Verified to fail
//!
//! See each test's `Mutation:` line: the change to `routes/runs.rs` or
//! `routes/experiment_loop.rs` that turns it red.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;
mod viewer_fixture;

use epigraph_api::edge_signer::{self, ApiEdgeSigner};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_crypto::AgentSigner;
use epigraph_db::{ScopedPool, SessionGucMode};
use reqwest::Method;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::oneshot;
use uuid::Uuid;

const RW: &[&str] = &["claims:read", "claims:write"];

struct World {
    addr: SocketAddr,
    _shutdown: oneshot::Sender<()>,
    signer: Uuid,
    group: Uuid,
    hypothesis: Uuid,
    /// Tokens of the group's admin, a reader of it and an agent outside it.
    writer: String,
    reader: String,
    stranger: String,
}

async fn token(pool: &PgPool, agent: Uuid, scopes: &[&str]) -> String {
    common::test_bearer_token_with_seeded_client_for_agent(pool, scopes, agent)
        .await
        .0
}

async fn world(pool: &PgPool) -> World {
    let (owner, group) = viewer_fixture::seed_agent_with_group(pool, "runs-writer").await;
    let (reader, _) = viewer_fixture::seed_agent_with_group(pool, "runs-reader").await;
    let (stranger, _) = viewer_fixture::seed_agent_with_group(pool, "runs-stranger").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, '\\x00'::bytea, 0, 'reader')",
    )
    .bind(group)
    .bind(reader)
    .execute(pool)
    .await
    .expect("add the reader");
    let hypothesis =
        viewer_fixture::seed_group_claim(pool, owner, group, "annealing lowers the count").await;

    let key = AgentSigner::generate();
    let signer = edge_signer::resolve_signer_agent(pool, &key)
        .await
        .expect("resolve the API signer agent");
    let url = viewer_fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = viewer_fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_edge_signer(Some(Arc::new(ApiEdgeSigner::new(key, signer))));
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
    World {
        addr,
        _shutdown: tx,
        signer,
        group,
        hypothesis,
        writer: token(pool, owner, RW).await,
        reader: token(pool, reader, RW).await,
        stranger: token(pool, stranger, RW).await,
    }
}

async fn send(
    w: &World,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut req = reqwest::Client::new()
        .request(method, format!("http://{}{path}", w.addr))
        .bearer_auth(token);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let res = req.send().await.expect("request");
    let status = res.status().as_u16();
    let text = res.text().await.unwrap_or_default();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

async fn post(w: &World, token: &str, path: &str, body: Value) -> (u16, Value) {
    send(w, token, Method::POST, path, Some(body)).await
}

async fn get(w: &World, token: &str, path: &str) -> (u16, Value) {
    send(w, token, Method::GET, path, None).await
}

fn id_of(body: &Value) -> Uuid {
    body["run"]["id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("run.id in {body}"))
}

/// A run of the writer's group without a hypothesis.
async fn lone_run(w: &World, more: Value) -> Uuid {
    let mut body = json!({ "owner_group_id": w.group });
    body.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    let (status, answer) = post(w, &w.writer, "/api/v1/runs", body).await;
    assert_eq!(status, 201, "{answer}");
    id_of(&answer)
}

async fn count(pool: &PgPool, sql: &str, id: Uuid) -> i64 {
    sqlx::query_scalar(sql)
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("count")
}

const RUNS_ON: &str = "SELECT count(*) FROM experiments WHERE hypothesis_id = $1";
const EDGES_ON: &str = "SELECT count(*) FROM edges WHERE target_id = $1 \
     AND source_type = 'experiment' AND relationship = 'tests_hypothesis' \
     AND signature IS NOT NULL";

/// A run on a hypothesis is created once per key with its signed edge, and
/// carries the claim's pair.
///
/// Mutation: the edge written for a replay too makes two edges; without the
/// `KeyTaken` arm the third request is not a 409.
#[sqlx::test(migrations = "../../migrations")]
async fn one_request_makes_one_run_and_one_signed_edge(pool: PgPool) {
    let w = world(&pool).await;
    let body = json!({
        "hypothesis_id": w.hypothesis,
        "kind": "measurement",
        "idempotency_key": "cooldown-7",
        "conditions": {"temperature": {"value": 4.2, "unit": "K"}},
    });
    let (status, first) = post(&w, &w.writer, "/api/v1/runs", body.clone()).await;
    assert_eq!(status, 201, "{first}");
    let run = &first["run"];
    assert_eq!(run["owner_group_id"], json!(w.group));
    assert_eq!(run["visibility"], "group");
    assert_eq!(run["revision"], 1);
    let (status, again) = post(&w, &w.writer, "/api/v1/runs", body.clone()).await;
    assert_eq!(status, 200, "{again}");
    assert_eq!(id_of(&again), id_of(&first));

    let mut other = body;
    other["conditions"]["temperature"]["value"] = json!(77);
    let (status, taken) = post(&w, &w.writer, "/api/v1/runs", other).await;
    assert_eq!(status, 409, "{taken}");
    assert_eq!(count(&pool, RUNS_ON, w.hypothesis).await, 1);
    assert_eq!(count(&pool, EDGES_ON, w.hypothesis).await, 1);
}

/// A run without a hypothesis names its owner or takes its parent's pair; a
/// named group without a visibility is `group`, never public.
///
/// Mutation: an omitted owner filled in from the caller's own group answers
/// 201 to the first request; a `public` default fails the second assertion.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_without_a_hypothesis_names_its_owner_or_takes_its_parent_s(pool: PgPool) {
    let w = world(&pool).await;
    let (status, body) = post(&w, &w.writer, "/api/v1/runs", json!({"kind": "campaign"})).await;
    assert_eq!(status, 400, "{body}");
    assert!(body.to_string().contains("owner_group_id"), "{body}");

    let parent = lone_run(&w, json!({"kind": "campaign"})).await;
    let (_, body) = get(&w, &w.writer, &format!("/api/v1/runs/{parent}")).await;
    assert_eq!(body["run"]["visibility"], "group", "{body}");

    let (status, child) = post(
        &w,
        &w.writer,
        "/api/v1/runs",
        json!({"parent_run_id": parent, "kind": "synthesis"}),
    )
    .await;
    assert_eq!(status, 201, "{child}");
    assert_eq!(child["run"]["owner_group_id"], json!(w.group));
    assert_eq!(child["run"]["parent_run_id"], json!(parent));

    let (status, listed) = get(
        &w,
        &w.writer,
        &format!("/api/v1/runs?parent_run_id={parent}"),
    )
    .await;
    assert_eq!(status, 200, "{listed}");
    assert_eq!(listed["runs"].as_array().map(Vec::len), Some(1), "{listed}");
    assert_eq!(listed["runs"][0]["id"], json!(id_of(&child)));

    // A pair next to a hypothesis would be ignored, so it is refused.
    let (status, body) = post(
        &w,
        &w.writer,
        "/api/v1/runs",
        json!({"hypothesis_id": w.hypothesis, "visibility": "public"}),
    )
    .await;
    assert_eq!(status, 400, "{body}");
}

/// To a caller outside the group a run is a missing one on every route; a
/// reader of the group reads it and writes nothing.
///
/// Mutation: `list_runs` without its parent check answers the stranger 200 with
/// no runs. The reader is refused by the handlers and by the row policy, with
/// the same 403, so either one alone keeps this test green.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stranger_meets_no_run_and_a_reader_changes_none(pool: PgPool) {
    let w = world(&pool).await;
    let run = lone_run(&w, json!({"outcome": "completed"})).await;
    let missing = Uuid::new_v4();
    let revision = json!({"expected_revision": 1, "reason": "wrong", "outcome": "failed"});

    for (method, path, body) in [
        (Method::GET, "/api/v1/runs/{}", None),
        (Method::GET, "/api/v1/runs/{}/revisions", None),
        (Method::GET, "/api/v1/runs?parent_run_id={}", None),
        (
            Method::POST,
            "/api/v1/runs/{}/revisions",
            Some(revision.clone()),
        ),
    ] {
        let mut answers = Vec::new();
        for id in [run, missing] {
            let path = path.replace("{}", &id.to_string());
            let (status, answer) = send(&w, &w.stranger, method.clone(), &path, body.clone()).await;
            assert_eq!(status, 404, "{method} {path}: {answer}");
            answers.push(answer.to_string().replace(&id.to_string(), "ID"));
        }
        assert_eq!(answers[0], answers[1], "{method} {path}");
    }
    let (status, body) = post(
        &w,
        &w.stranger,
        "/api/v1/runs",
        json!({"parent_run_id": run}),
    )
    .await;
    assert_eq!(status, 404, "{body}");

    let path = format!("/api/v1/runs/{run}");
    let (status, _) = get(&w, &w.reader, &path).await;
    assert_eq!(status, 200, "the group's reader reads it");
    let (status, body) = post(&w, &w.reader, &format!("{path}/revisions"), revision).await;
    assert_eq!(status, 403, "{body}");
    for more in [
        json!({"parent_run_id": run}),
        json!({"owner_group_id": w.group}),
    ] {
        let (status, body) = post(&w, &w.reader, "/api/v1/runs", more).await;
        assert_eq!(status, 403, "{body}");
    }
    let (_, body) = get(&w, &w.writer, &path).await;
    assert_eq!(body["run"]["revision"], 1);
    assert_eq!(body["run"]["outcome"], "completed");
}

/// A revision keeps what it does not name, clears what it nulls, says why, and
/// is answered signed and checked; a second writer on the same expected
/// revision is told.
///
/// Mutation: `ReviseRunRequest` without `present` reads `null` as absent and
/// keeps the outcome; the `Stale` arm answered as success fails the 409.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revision_is_recorded_signed_and_never_lands_on_a_stale_one(pool: PgPool) {
    let w = world(&pool).await;
    let run = lone_run(
        &w,
        json!({
            "outcome": "failed",
            "conditions": {"pressure": {"value": 1e-9, "unit": "mbar"}},
        }),
    )
    .await;
    let path = format!("/api/v1/runs/{run}/revisions");
    let change = json!({
        "expected_revision": 1,
        "reason": "the gauge was misread",
        "outcome": null,
        "outcome_details": {"gauge": "ion"},
    });
    let (status, body) = post(&w, &w.writer, &path, change.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["run"]["revision"], 2);
    assert_eq!(body["run"]["outcome"], Value::Null);
    assert_eq!(body["run"]["conditions"]["pressure"]["unit"], "mbar");

    let (status, body) = post(&w, &w.writer, &path, change).await;
    assert_eq!(status, 409, "{body}");

    let (status, body) = get(&w, &w.reader, &path).await;
    assert_eq!(status, 200, "{body}");
    let revisions = body["revisions"].as_array().expect("revisions");
    assert_eq!(revisions.len(), 2, "{body}");
    for r in revisions {
        assert_eq!(r["content_matches"], true, "{r}");
        assert_eq!(r["signature_valid"], true, "{r}");
        assert_eq!(r["signer_id"], json!(w.signer), "{r}");
    }
    assert_eq!(revisions[0]["record"]["fields"]["outcome"], "failed");
    assert_eq!(revisions[1]["record"]["reason"], "the gauge was misread");
    assert_eq!(
        revisions[1]["record"]["previous_hash"],
        revisions[0]["content_hash"]
    );
    assert_eq!(revisions[1]["matches_run"], true);
    assert_eq!(
        body["chain"],
        json!({"status": "unbroken", "revision": 2, "faults": [], "unseen": []})
    );

    // A broken chain is told, and the records are still answered.
    sqlx::raw_sql(
        "SET session_replication_role = replica; \
         UPDATE provenance_log SET content_hash = decode(repeat('ab', 32), 'hex') \
          WHERE record_type = 'experiment' AND patch_payload ->> 'revision' = '1'; \
         SET session_replication_role = origin;",
    )
    .execute(&pool)
    .await
    .expect("edit the ledger as its owner");
    let (status, body) = get(&w, &w.reader, &path).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["revisions"].as_array().map(Vec::len),
        Some(2),
        "{body}"
    );
    assert_eq!(
        body["chain"],
        json!({
            "status": "broken",
            "revision": 2,
            "faults": [{"revision": 2, "fault": "previous_hash_mismatch"}],
            "unseen": [],
        })
    );

    // A run that counts more revisions than there are records.
    sqlx::raw_sql(
        "SET session_replication_role = replica; \
         UPDATE experiments SET revision = 5 WHERE revision = 2; \
         SET session_replication_role = origin;",
    )
    .execute(&pool)
    .await
    .expect("edit the run as its owner");
    let (_, body) = get(&w, &w.reader, &path).await;
    assert_eq!(
        body["chain"]["unseen"],
        json!([{"from": 3, "to": 5}]),
        "{body}"
    );
}

/// A reader of a public run whose parent is private learns that there is a
/// parent, and not which: neither from the run nor from its revisions.
///
/// Mutation: `revision_json` called with `false` answers the parent's id in
/// `record` and in `record_text`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_parent_the_caller_does_not_read_is_withheld(pool: PgPool) {
    let w = world(&pool).await;
    let parent = lone_run(&w, json!({"kind": "campaign"})).await;
    let child = lone_run(&w, json!({"parent_run_id": parent, "visibility": "public"})).await;
    for path in [
        format!("/api/v1/runs/{child}"),
        format!("/api/v1/runs/{child}/revisions"),
    ] {
        let (status, body) = get(&w, &w.writer, &path).await;
        assert_eq!(status, 200, "{body}");
        assert!(
            body.to_string().contains(&parent.to_string()),
            "CALIBRATION: {body}"
        );
        let (status, body) = get(&w, &w.stranger, &path).await;
        assert_eq!(status, 200, "{body}");
        assert!(!body.to_string().contains(&parent.to_string()), "{body}");
        assert!(body.to_string().contains("withheld"), "{body}");
    }
}

/// The experiment loop serves a run without a hypothesis up to its results. No
/// analysis can conclude on it, and a stranger meets no experiment.
///
/// Mutation: `analyze_result` going on with a nil hypothesis instead of its 409
/// fails the last answer. The reader's start is refused by the route's gate and
/// by the row policy, with the same 403.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_without_a_hypothesis_is_started_and_measured_but_not_analyzed(pool: PgPool) {
    let w = world(&pool).await;
    let run = lone_run(&w, json!({"kind": "measurement"})).await;
    let start = format!("/api/v1/experiments/{run}/start");
    let (status, body) = post(&w, &w.stranger, &start, json!({})).await;
    assert_eq!(status, 404, "{body}");
    let (status, body) = post(&w, &w.reader, &start, json!({})).await;
    assert_eq!(status, 403, "{body}");
    let (status, body) = post(&w, &w.writer, &start, json!({})).await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = post(
        &w,
        &w.writer,
        &format!("/api/v1/experiments/{run}/results"),
        json!({
            "data_source": "instrument",
            "measurements": [{"value": 1.2, "random_error": 0.05, "systematic_error": 0.02}],
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let result = body["result_id"].as_str().expect("result_id").to_string();
    let (status, body) = post(
        &w,
        &w.writer,
        &format!("/api/v1/experiments/{run}/results/{result}/analyze"),
        json!({"direction": "supports", "scope_limitations": [], "expected_value": 0.0}),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    let analyses = count(
        &pool,
        "SELECT count(*) FROM edges WHERE target_id = $1 AND relationship = 'analyzes'",
        result.parse().unwrap(),
    )
    .await;
    assert_eq!(analyses, 0);
}

/// A write takes `claims:write`, whatever the run, and names real people.
///
/// Mutation: the handlers taking the token without `RequireScopeWrite` answer
/// 400 and 404;
/// `check_agents` skipped answers 201 for an operator that is no agent.
#[sqlx::test(migrations = "../../migrations")]
async fn a_write_takes_the_scope_and_names_agents_that_exist(pool: PgPool) {
    let w = world(&pool).await;
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "runs-read-scope").await;
    let read_only = token(&pool, agent, &["claims:read"]).await;
    for (path, body) in [
        ("/api/v1/runs".to_string(), json!({})),
        (
            format!("/api/v1/runs/{}/revisions", Uuid::new_v4()),
            json!({"expected_revision": 1, "reason": "r", "outcome": "x"}),
        ),
    ] {
        let (status, body) = post(&w, &read_only, &path, body).await;
        assert_eq!(status, 403, "{path}: {body}");
        assert!(body.to_string().contains("claims:write"), "{body}");
    }
    let nobody = Uuid::new_v4();
    let (status, body) = post(
        &w,
        &w.writer,
        "/api/v1/runs",
        json!({"owner_group_id": w.group, "operator_agent_ids": [agent, nobody]}),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.to_string().contains(&nobody.to_string()), "{body}");
}
