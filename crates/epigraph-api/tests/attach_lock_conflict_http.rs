//! A request that attaches a row to a claim and loses a lock conflict is told
//! to send it again.
//!
//! An attach takes the claim's lock, as a publish, a share and a narrowing do,
//! so PostgreSQL may end it to let the other act through (`40P01`), or end its
//! wait in a session that sets a `lock_timeout` (`55P03`). Every route of
//! `ATTACH_ROUTES` and `LINK_ROUTES` answers that as publish and share do: 409 with
//! `LOCK_CONFLICT_RETRY` and the code `lock_conflict`, and nothing written.
//!
//! The per-route table raises each SQLSTATE from a trigger on the attached
//! tables (and, for the two routes that decide candidates, on the decision),
//! then sends the same requests with the trigger gone and expects each
//! to succeed, so a request that never reaches its insert cannot pass. The
//! other tests lose a real conflict. The application runs as `epigraph_app`
//! on both of its pools.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "../../epigraph-db/tests/support/deadlock_fixture.rs"]
mod deadlock_fixture;

#[path = "../../epigraph-db/tests/support/attach_lock_fault.rs"]
mod attach_lock_fault;

#[path = "viewer_fixture.rs"]
mod fixture;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request};
use axum::Router;
use epigraph_api::edge_signer::{self, ApiEdgeSigner};
use epigraph_api::middleware::attach_conflict::{ATTACH_ROUTES, LINK_ROUTES};
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_crypto::AgentSigner;
use epigraph_db::{ScopedPool, SessionGucMode, DEADLOCK_RETRY, LOCK_CONFLICT_RETRY};
use epigraph_embeddings::{EmbeddingConfig, MockProvider};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

/// The two routes that already answered a deadlock as a retryable 409, in
/// their own words.
const OWN_DEADLOCK_ANSWER: [&str; 2] = [
    "/api/v1/challenges/:id/resolve",
    "/api/v1/conflicts/:a/:b/resolve",
];

const ATTACHED: [&str; 5] = [
    "evidence",
    "mass_functions",
    "claim_frames",
    "reasoning_traces",
    "challenges",
];

/// The router on the application role, with a signing key.
async fn app(pool: &PgPool) -> Router {
    app_with(pool, false).await
}

/// [`app`], with the administrative connection an un-mark commits on when `admin`.
async fn app_with(pool: &PgPool, admin: bool) -> Router {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: tests are vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let scoped = if admin {
        scoped.with_maintenance_pool(fixture::downgraded_pool(pool, "epigraph_maintenance").await)
    } else {
        scoped
    };
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;
    let key = AgentSigner::from_bytes(&[0x63u8; 32]).expect("API key");
    let (owner, _) = fixture::seed_agent_with_group(pool, "alc-api-signer").await;
    sqlx::query(
        "INSERT INTO agent_keys (agent_id, public_key, key_type, status, valid_from) \
         VALUES ($1, $2, 'signing', 'active', now() - interval '1 minute')",
    )
    .bind(owner)
    .bind(key.public_key().as_slice())
    .execute(pool)
    .await
    .expect("register the API key");
    let signer = edge_signer::resolve_signer_agent(pool, &key)
        .await
        .expect("the API signer agent");
    let mut state = AppState::with_db(raw, ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_edge_signer(Some(Arc::new(ApiEdgeSigner::new(key, signer))))
        .with_embedding_service(Arc::new(MockProvider::new(EmbeddingConfig::openai(1536))));
    state.scoped = Some(scoped);
    state.admin_cascade = admin;
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    create_router(state)
}

async fn send(
    app: &Router,
    agent: Uuid,
    method: &Method,
    path: &str,
    body: &Value,
) -> (u16, Value) {
    let token = common::mint_token_with_agent(
        &[
            "claims:read",
            "claims:write",
            "claims:admin",
            "evidence:write",
            "edges:write",
        ],
        agent,
    );
    let req = Request::builder()
        .method(method.clone())
        .uri(path)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .expect("request");
    let resp = app.clone().oneshot(req).await.expect("the router answers");
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

/// Every insert into an attached table ends as `sqlstate` / `message`.
async fn fault(pool: &PgPool, tables: &[&str], sqlstate: &str, message: &str) {
    sqlx::query(&format!(
        "CREATE OR REPLACE FUNCTION test_attach_fault() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION USING ERRCODE = '{sqlstate}', MESSAGE = '{message}'; END $$"
    ))
    .execute(pool)
    .await
    .expect("fault function");
    for table in tables {
        sqlx::query(&format!(
            "CREATE OR REPLACE TRIGGER zz_test_attach_fault BEFORE INSERT ON {table} \
             FOR EACH ROW EXECUTE FUNCTION test_attach_fault()"
        ))
        .execute(pool)
        .await
        .expect("fault trigger");
    }
}

async fn no_fault(pool: &PgPool) {
    sqlx::query("DROP FUNCTION test_attach_fault() CASCADE")
        .execute(pool)
        .await
        .expect("drop the fault");
}

/// Every decision on a candidate ends the same way (after [`fault`]).
async fn decision_fault(pool: &PgPool) {
    for table in ["claims", "edges"] {
        sqlx::query(&format!(
            "CREATE OR REPLACE TRIGGER zz_test_decision_fault \
             BEFORE UPDATE OF candidate_state ON {table} \
             FOR EACH ROW EXECUTE FUNCTION test_attach_fault()"
        ))
        .execute(pool)
        .await
        .expect("decision fault trigger");
    }
}

/// A claim and a link that wait for the review of `group`.
async fn candidates(pool: &PgPool, agent: Uuid, group: Uuid, link: (Uuid, Uuid)) -> (Uuid, Uuid) {
    let claim = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, candidate_state) \
         VALUES ('attach candidate', sha256('attach candidate'::bytea), 0.6, $1, true, \
                 'public', $2, 'candidate') RETURNING id",
    )
    .bind(agent)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed a waiting claim");
    let edge = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            owner_group_id, candidate_state) \
         VALUES ($1, 'claim', $2, 'claim', 'supports', $3, 'candidate') RETURNING id",
    )
    .bind(link.0)
    .bind(link.1)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed a waiting link");
    (claim, edge)
}

/// Rows of the attached tables and of `claims`.
async fn rows(pool: &PgPool) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    for table in ATTACHED.iter().chain(&["claims", "edges"]) {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(pool)
            .await
            .expect("count");
        out.push(((*table).to_string(), n));
    }
    out
}

async fn frame(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['true','false']::text[]) \
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("frame")
}

/// An experiment on `claim` with one result, not analysed.
async fn experiment(pool: &PgPool, agent: Uuid, claim: Uuid) -> (Uuid, Uuid) {
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, status) \
         VALUES ($1, $2, 'collecting') RETURNING id",
    )
    .bind(claim)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("experiment");
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results \
             (experiment_id, data_source, raw_measurements, measurement_count) \
         VALUES ($1, 'instrument', $2, 2) RETURNING id",
    )
    .bind(experiment)
    .bind(json!([
        {"value": 1.2, "random_error": 0.05, "systematic_error": 0.02},
        {"value": 1.1, "random_error": 0.05, "systematic_error": 0.02}
    ]))
    .fetch_one(pool)
    .await
    .expect("result");
    (experiment, result)
}

fn analysis() -> Value {
    json!({
        "direction": "supports",
        "scope_limitations": [{"type": "small_sample_size"}],
        "expected_value": 0.0,
    })
}

fn document(doi: &str) -> Value {
    json!({ "visibility": "private", "extraction": {
        "source": { "title": format!("Attach {doi}"), "doi": doi,
                    "source_type": "Paper", "authors": [] },
        "thesis": format!("Attach thesis {doi}"),
        "thesis_derivation": "TopDown",
        "sections": [{ "title": "S", "paragraphs": [{
            "text": format!("Attach paragraph {doi}"),
            "atoms": if doi.ends_with("inline") { json!([format!("Attach atom {doi}")]) }
                     else { json!([]) },
            "generality": if doi.ends_with("inline") { json!([3]) } else { json!([]) },
            "confidence": 0.8
        }]}],
        "relationships": []
    }})
}

fn packet(author: Uuid) -> Value {
    let evidence = "attach packet evidence";
    let hash = epigraph_crypto::ContentHasher::to_hex(&epigraph_crypto::ContentHasher::hash(
        evidence.as_bytes(),
    ));
    json!({
        "claim": { "content": "attach packet claim", "initial_truth": 0.7, "agent_id": author },
        "evidence": [{
            "content_hash": hash,
            "evidence_type": observation(),
            "raw_content": evidence,
            "signature": null
        }],
        "reasoning_trace": {
            "methodology": "deductive",
            "inputs": [{"type": "evidence", "index": 0}],
            "confidence": 0.7,
            "explanation": "attach packet trace",
            "signature": null
        },
        "signature": "0".repeat(128)
    })
}

fn observation() -> Value {
    json!({ "type": "observation", "observed_at": "2026-01-01T00:00:00Z",
            "method": "attach test", "location": null })
}

fn evidence_on(agent: Uuid, claim: Uuid) -> Value {
    json!({ "agent_id": agent, "claim_id": claim, "raw_content": "attach evidence",
            "evidence_type": observation() })
}

type Call = (Method, &'static str, String, Value);

/// One request per attach route, each on claims of its own, so that no request
/// needs another to have run.
async fn calls(pool: &PgPool, app: &Router, agent: Uuid, group: Uuid) -> Vec<Call> {
    let hyp = frame(pool, "hypothesis_assessment").await;
    frame(pool, "research_validity").await;
    let mut claims = Vec::new();
    for n in 0..15 {
        claims.push(
            fixture::seed_group_claim(pool, agent, group, &format!("attach target {n}")).await,
        );
    }
    let post = Method::POST;

    let (filed, body) = send(
        app,
        agent,
        &post,
        &format!("/api/v1/claims/{}/challenge", claims[0]),
        &json!({ "challenge_type": "factual_error", "explanation": "to be settled" }),
    )
    .await;
    assert!(filed < 300, "seed a challenge: {filed} {body}");
    let challenge: Uuid = sqlx::query_scalar("SELECT id FROM challenges WHERE claim_id = $1")
        .bind(claims[0])
        .fetch_one(pool)
        .await
        .expect("the challenge");

    let (eid, rid) = experiment(pool, agent, claims[8]).await;
    let (done, done_result) = experiment(pool, agent, claims[9]).await;
    let (analysed, body) = send(
        app,
        agent,
        &post,
        &format!("/api/v1/experiments/{done}/results/{done_result}/analyze"),
        &analysis(),
    )
    .await;
    assert!(analysed < 300, "seed an analysis: {analysed} {body}");
    sqlx::query("UPDATE experiments SET status = 'complete' WHERE id = $1")
        .bind(done)
        .execute(pool)
        .await
        .expect("complete the experiment");
    sqlx::query("UPDATE mass_functions SET source_strength = 1.0 WHERE claim_id = $1")
        .bind(claims[9])
        .execute(pool)
        .await
        .expect("full weight");

    let (waiting, waiting_link) = candidates(pool, agent, group, (claims[13], claims[14])).await;
    let decision = |id: Uuid| json!({ "ids": [id], "decision": "commit", "reason": "reviewed" });

    let c = &claims;
    vec![
        (
            post.clone(),
            "/api/v1/candidates/claims/decide",
            "/api/v1/candidates/claims/decide".to_string(),
            decision(waiting),
        ),
        (
            post.clone(),
            "/api/v1/candidates/edges/decide",
            "/api/v1/candidates/edges/decide".to_string(),
            decision(waiting_link),
        ),
        (
            post.clone(),
            "/api/v1/challenges/:id/resolve",
            format!("/api/v1/challenges/{challenge}/resolve"),
            json!({ "state": "rejected" }),
        ),
        (
            post.clone(),
            "/api/v1/claims/:id/assess",
            format!("/api/v1/claims/{}/assess", c[1]),
            json!({ "evidence_type": "empirical", "methodology": "statistical_analysis",
                    "confidence": 0.8, "supports": true }),
        ),
        (
            post.clone(),
            "/api/v1/claims/:id/challenge",
            format!("/api/v1/claims/{}/challenge", c[2]),
            json!({ "challenge_type": "factual_error", "explanation": "the figure is wrong" }),
        ),
        (
            post.clone(),
            "/api/v1/clusters",
            "/api/v1/clusters".to_string(),
            json!({ "claim_id": c[3], "cluster_label": "attach-cluster" }),
        ),
        (
            post.clone(),
            "/api/v1/conflicts/:a/:b/resolve",
            format!("/api/v1/conflicts/{}/{}/resolve", c[4], c[5]),
            json!({ "winner_id": c[4], "resolution": "measured directly",
                    "lesson": "prefer direct measurements" }),
        ),
        (
            post.clone(),
            "/api/v1/conventions",
            "/api/v1/conventions".to_string(),
            json!({ "content": "attach convention", "evidence": "seen twice",
                    "confidence": 0.7, "tags": ["attach-test"] }),
        ),
        (
            Method::DELETE,
            "/api/v1/conventions/:id",
            format!("/api/v1/conventions/{}", c[6]),
            json!({}),
        ),
        (
            post.clone(),
            "/api/v1/evidence",
            "/api/v1/evidence".to_string(),
            evidence_on(agent, c[7]),
        ),
        (
            post.clone(),
            "/api/v1/experiments/:eid/results/:rid/analyze",
            format!("/api/v1/experiments/{eid}/results/{rid}/analyze"),
            analysis(),
        ),
        (
            post.clone(),
            "/api/v1/frames/:id/assign-claim",
            format!("/api/v1/frames/{hyp}/assign-claim"),
            json!({ "claim_id": c[10], "hypothesis_index": 0 }),
        ),
        (
            post.clone(),
            "/api/v1/frames/:id/evidence",
            format!("/api/v1/frames/{hyp}/evidence"),
            json!({ "claim_id": c[11], "masses": { "0": 0.6, "0,1": 0.4 } }),
        ),
        (
            post.clone(),
            "/api/v1/hypothesis",
            "/api/v1/hypothesis".to_string(),
            json!({ "statement": "an attach hypothesis" }),
        ),
        (
            post.clone(),
            "/api/v1/hypothesis/:id/promote",
            format!("/api/v1/hypothesis/{}/promote", c[9]),
            json!({}),
        ),
        (
            post.clone(),
            "/api/v1/ingest/document",
            "/api/v1/ingest/document".to_string(),
            document("10.5555/attach-inline"),
        ),
        (
            post.clone(),
            "/api/v1/ingest/document/spine",
            "/api/v1/ingest/document/spine".to_string(),
            document("10.5555/attach-spine"),
        ),
        (
            post.clone(),
            "/api/v1/reasoning-traces",
            "/api/v1/reasoning-traces".to_string(),
            json!({ "claim_id": c[12], "methodology": "deductive", "confidence": 0.7,
                    "explanation": "attach trace" }),
        ),
        (
            post,
            "/api/v1/submit/packet",
            "/api/v1/submit/packet".to_string(),
            packet(agent),
        ),
    ]
}

/// The whole answer, as a client reads it.
fn is_retry(status: u16, body: &Value, reason: &str) -> bool {
    status == 409
        && *body
            == json!({
                "error": "Conflict",
                "message": format!("Conflict: {reason}"),
                "details": { "reason": reason, "code": "lock_conflict", "retryable": true },
            })
}

/// Every attach route answers a lost lock conflict with the retryable refusal
/// and writes nothing; any other fault of the same insert stays a server
/// fault that shows no cause; and with no fault each of these requests
/// succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn every_attach_route_answers_a_lost_lock_conflict_as_a_retry(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "alc-owner").await;
    let calls = calls(&pool, &app, agent, group).await;

    let sorted = |it: Vec<(String, &str)>| {
        let mut it = it;
        it.sort();
        it.into_iter()
            .map(|(m, r)| format!("{m} {r}"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        sorted(calls.iter().map(|c| (c.0.to_string(), c.1)).collect()),
        sorted(
            ATTACH_ROUTES
                .iter()
                .map(|(m, r)| (m.to_string(), *r))
                .collect()
        ),
        "one request per attach route"
    );

    let before = rows(&pool).await;
    let mut wrong = Vec::new();
    for (sqlstate, message) in [
        ("40P01", "deadlock detected"),
        ("55P03", "canceling statement due to lock timeout"),
        ("XX000", "attach fault marker"),
    ] {
        fault(&pool, &ATTACHED, sqlstate, message).await;
        decision_fault(&pool).await;
        for (method, route, path, body) in &calls {
            let (status, got) = send(&app, agent, method, path, body).await;
            let own = sqlstate == "40P01" && OWN_DEADLOCK_ANSWER.contains(route);
            let ok = match sqlstate {
                "XX000" => {
                    status == 500
                        && !got.to_string().contains(message)
                        && !got.to_string().contains("lock_conflict")
                }
                _ if own => is_retry(status, &got, DEADLOCK_RETRY),
                _ => is_retry(status, &got, LOCK_CONFLICT_RETRY),
            };
            if !ok {
                wrong.push(format!("{sqlstate} {method} {route}: {status} {got}"));
            }
        }
        no_fault(&pool).await;
        let after = rows(&pool).await;
        if after != before {
            wrong.push(format!("{sqlstate} wrote rows: {before:?} -> {after:?}"));
        }
    }
    for (method, route, path, body) in &calls {
        let (status, got) = send(&app, agent, method, path, body).await;
        if !(200..300).contains(&status) {
            wrong.push(format!("CALIBRATION {method} {route}: {status} {got}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The same answer when the attach loses at its lock step, before the row is
/// written; nothing is written, and with the lock step back each request
/// succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attach_route_that_loses_at_its_lock_step_is_told_to_retry(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "alc-lock-step").await;
    let calls = calls(&pool, &app, agent, group).await;
    let before = rows(&pool).await;
    let lock_step = attach_lock_fault::LockStep::read(&pool).await;
    let mut wrong = Vec::new();
    for (sqlstate, message) in [
        ("40P01", "deadlock detected"),
        ("55P03", "canceling statement due to lock timeout"),
    ] {
        lock_step.fail(&pool, sqlstate, message).await;
        // A decision locks its rows itself, not at the attach's lock step.
        let attaches = calls.iter().filter(|c| !c.1.ends_with("/decide"));
        for (method, route, path, body) in attaches {
            let (status, got) = send(&app, agent, method, path, body).await;
            let own = sqlstate == "40P01" && OWN_DEADLOCK_ANSWER.contains(route);
            let reason = if own {
                DEADLOCK_RETRY
            } else {
                LOCK_CONFLICT_RETRY
            };
            if !is_retry(status, &got, reason) {
                wrong.push(format!("{sqlstate} {method} {route}: {status} {got}"));
            }
        }
        let after = rows(&pool).await;
        if after != before {
            wrong.push(format!("{sqlstate} wrote rows: {before:?} -> {after:?}"));
        }
    }
    lock_step.restore(&pool).await;
    for (method, route, path, body) in &calls {
        let (status, got) = send(&app, agent, method, path, body).await;
        if !(200..300).contains(&status) {
            wrong.push(format!("CALIBRATION {method} {route}: {status} {got}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Every write of a link row ends as `sqlstate` / `message`.
async fn link_fault(pool: &PgPool, sqlstate: &str, message: &str) {
    fault(pool, &[], sqlstate, message).await;
    sqlx::query(
        "CREATE OR REPLACE TRIGGER zz_test_link_fault BEFORE INSERT OR UPDATE ON edges \
         FOR EACH ROW EXECUTE FUNCTION test_attach_fault()",
    )
    .execute(pool)
    .await
    .expect("link fault trigger");
}

/// Every route of `LINK_ROUTES` answers a lost lock conflict in the same way, and with
/// nothing written: a link, a mark, an un-mark and a supersession, the last three of a
/// claim that has a link to move.
#[sqlx::test(migrations = "../../migrations")]
async fn every_link_route_answers_a_lost_lock_conflict_as_a_retry(pool: PgPool) {
    let app = app_with(&pool, true).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "alc-links").await;
    let mut c = Vec::new();
    for n in 0..10 {
        c.push(fixture::seed_group_claim(&pool, agent, group, &format!("link end {n}")).await);
    }
    for (from, to) in [(c[0], c[7]), (c[2], c[7]), (c[8], c[7])] {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'supports')",
        )
        .bind(from)
        .bind(to)
        .execute(&pool)
        .await
        .expect("a link to move");
    }
    let post = Method::POST;
    let (status, got) = send(
        &app,
        agent,
        &post,
        &format!("/api/v1/claims/{}/dedup", c[8]),
        &json!({ "canonical_id": c[9], "reason": "the same claim" }),
    )
    .await;
    assert_eq!(status, 200, "a mark to undo: {got}");
    let calls: Vec<Call> = vec![
        (
            post.clone(),
            "/api/v1/claims/:id/dedup",
            format!("/api/v1/claims/{}/dedup", c[0]),
            json!({ "canonical_id": c[1], "reason": "the same claim" }),
        ),
        (
            post.clone(),
            "/api/v1/claims/:id/supersede",
            format!("/api/v1/claims/{}/supersede", c[2]),
            json!({ "content": "a better link end", "truth_value": 0.6, "reason": "wording" }),
        ),
        (
            post.clone(),
            "/api/v1/claims/:id/undedup",
            format!("/api/v1/claims/{}/undedup", c[8]),
            json!({}),
        ),
        (
            post.clone(),
            "/api/v1/edges",
            "/api/v1/edges".to_string(),
            json!({ "source_id": c[3], "source_type": "claim", "target_id": c[4],
                    "target_type": "claim", "relationship": "supports" }),
        ),
        (
            post,
            "/api/v1/edges/hierarchical",
            "/api/v1/edges/hierarchical".to_string(),
            json!({ "source_claim_id": c[5], "target_claim_id": c[6],
                    "relationship": "decomposes_to" }),
        ),
    ];
    assert_eq!(
        calls.iter().map(|c| (c.0.clone(), c.1)).collect::<Vec<_>>(),
        LINK_ROUTES,
        "one request per link route"
    );
    let before = rows(&pool).await;
    let mut wrong = Vec::new();
    for (sqlstate, message) in [
        ("40P01", "deadlock detected"),
        ("55P03", "canceling statement due to lock timeout"),
        ("XX000", "link fault marker"),
    ] {
        link_fault(&pool, sqlstate, message).await;
        for (method, route, path, body) in &calls {
            let (status, got) = send(&app, agent, method, path, body).await;
            let ok = if sqlstate == "XX000" {
                status == 500
                    && !got.to_string().contains(message)
                    && !got.to_string().contains("lock_conflict")
            } else {
                is_retry(status, &got, LOCK_CONFLICT_RETRY)
            };
            if !ok {
                wrong.push(format!("{sqlstate} {method} {route}: {status} {got}"));
            }
        }
        no_fault(&pool).await;
        let after = rows(&pool).await;
        if after != before {
            wrong.push(format!("{sqlstate} wrote rows: {before:?} -> {after:?}"));
        }
    }
    for (method, route, path, body) in &calls {
        let (status, got) = send(&app, agent, method, path, body).await;
        if !(200..300).contains(&status) {
            wrong.push(format!("CALIBRATION {method} {route}: {status} {got}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A promote or reject of a match candidate that loses a lock conflict is told to retry,
/// and the candidate still waits. The route is on neither list: it reads the candidate
/// again after its commit. Mutation: `decide_candidate` without `undecided`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_decision_on_a_match_that_loses_a_lock_conflict_is_told_to_retry(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "alc-match").await;
    let route = "/api/v1/match_candidates/:id/decide";
    assert!(!ATTACH_ROUTES
        .iter()
        .chain(LINK_ROUTES)
        .any(|r| r.1 == route));
    let mut wrong = Vec::new();
    for verdict in ["promote", "reject"] {
        let a = fixture::seed_group_claim(&pool, agent, group, &format!("a {verdict}")).await;
        let b = fixture::seed_group_claim(&pool, agent, group, &format!("b {verdict}")).await;
        let candidate: Uuid = sqlx::query_scalar(
            "INSERT INTO match_candidates (claim_a, claim_b, score, features, status, \
                                           verifier_verdict) \
             VALUES (LEAST($1, $2), GREATEST($1, $2), 0.9, '{}', 'pending', 'same') \
             RETURNING id",
        )
        .bind(a)
        .bind(b)
        .fetch_one(&pool)
        .await
        .expect("candidate");
        let status_of = || async {
            sqlx::query_scalar::<_, String>("SELECT status FROM match_candidates WHERE id = $1")
                .bind(candidate)
                .fetch_one(&pool)
                .await
                .expect("status")
        };
        let path = route.replace(":id", &candidate.to_string());
        let body = json!({ "verdict": verdict });
        // The promote loses at its link, after the row says `promoted`.
        let table = if verdict == "promote" {
            "edges"
        } else {
            "match_candidates"
        };
        for (sqlstate, message) in [
            ("40P01", "deadlock detected"),
            ("55P03", "canceling statement due to lock timeout"),
            ("XX000", "decision fault marker"),
        ] {
            fault(&pool, &[], sqlstate, message).await;
            sqlx::query(&format!(
                "CREATE TRIGGER zz_test_decision_fault BEFORE INSERT OR UPDATE ON {table} \
                 FOR EACH ROW EXECUTE FUNCTION test_attach_fault()"
            ))
            .execute(&pool)
            .await
            .expect("fault trigger");
            let (status, got) = send(&app, agent, &Method::POST, &path, &body).await;
            no_fault(&pool).await;
            let ok = if sqlstate == "XX000" {
                status == 500 && !got.to_string().contains("lock_conflict")
            } else {
                is_retry(status, &got, LOCK_CONFLICT_RETRY)
            };
            if !ok || status_of().await != "pending" {
                wrong.push(format!("{sqlstate} {verdict}: {status} {got}"));
            }
        }
        let (status, got) = send(&app, agent, &Method::POST, &path, &body).await;
        assert_eq!(status, 200, "CALIBRATION {verdict}: {got}");
        assert_ne!(status_of().await, "pending", "{verdict}");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A route on neither list keeps its answer: the same fault on the insert of a
/// frame is a server fault that shows no cause.
#[sqlx::test(migrations = "../../migrations")]
async fn another_routes_lock_conflict_keeps_its_answer(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "alc-frames").await;
    let body = json!({ "name": "alc-frame", "hypotheses": ["a", "b"] });
    fault(&pool, &["frames"], "40P01", "deadlock detected").await;
    let (status, got) = send(&app, agent, &Method::POST, "/api/v1/frames", &body).await;
    assert_eq!(status, 500, "{got}");
    assert!(!got.to_string().contains("deadlock"), "{got}");
    assert!(!got.to_string().contains("lock_conflict"), "{got}");
    no_fault(&pool).await;
    let (status, got) = send(&app, agent, &Method::POST, "/api/v1/frames", &body).await;
    assert!((200..300).contains(&status), "CALIBRATION: {status} {got}");
}

/// A 409 of an attach route for any other reason has no code: this challenge
/// was withdrawn.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attach_routes_other_conflict_carries_no_code(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "alc-other").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "settled target").await;
    let post = Method::POST;
    let (filed, body) = send(
        &app,
        agent,
        &post,
        &format!("/api/v1/claims/{claim}/challenge"),
        &json!({ "challenge_type": "factual_error", "explanation": "to be withdrawn" }),
    )
    .await;
    assert!(filed < 300, "{filed} {body}");
    let challenge: Uuid = sqlx::query_scalar("SELECT id FROM challenges WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("the challenge");
    let (withdrawn, body) = send(
        &app,
        agent,
        &post,
        &format!("/api/v1/challenges/{challenge}/withdraw"),
        &json!({}),
    )
    .await;
    assert!(withdrawn < 300, "{withdrawn} {body}");
    let (status, got) = send(
        &app,
        agent,
        &post,
        &format!("/api/v1/challenges/{challenge}/resolve"),
        &json!({ "state": "rejected" }),
    )
    .await;
    assert_eq!(status, 409, "{got}");
    assert_eq!(got["error"], "Conflict", "{got}");
    assert!(got["details"]["reason"].is_string(), "{got}");
    assert!(got["details"].get("code").is_none(), "{got}");
    assert!(got["details"].get("retryable").is_none(), "{got}");
}

async fn evidence_rows(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM evidence WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("evidence rows")
}

/// A real wait past a real `lock_timeout`: refused as a retry while the claim
/// is held, stored by the same call once it is free.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attach_that_waits_past_the_lock_timeout_is_told_to_retry(pool: PgPool) {
    sqlx::query(
        "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET lock_timeout = 700', \
                                    current_database()); END $$",
    )
    .execute(&pool)
    .await
    .expect("a lock timeout for later sessions");
    let app = app(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "alc-timeout").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "held claim").await;
    let body = evidence_on(agent, claim);

    let mut held = pool.begin().await.expect("begin");
    sqlx::query("SELECT id FROM claims WHERE id = $1 FOR UPDATE")
        .bind(claim)
        .execute(&mut *held)
        .await
        .expect("hold the claim");
    let (status, got) = send(&app, agent, &Method::POST, "/api/v1/evidence", &body).await;
    assert!(
        is_retry(status, &got, LOCK_CONFLICT_RETRY),
        "{status} {got}"
    );
    held.rollback().await.expect("release");
    assert_eq!(evidence_rows(&pool, claim).await, 0);

    let (status, got) = send(&app, agent, &Method::POST, "/api/v1/evidence", &body).await;
    assert!((200..300).contains(&status), "the retry: {status} {got}");
    assert_eq!(evidence_rows(&pool, claim).await, 1);
}

/// A real deadlock: the attach holds its claim and asks for a second one that
/// another transaction holds, and that transaction asks for the first.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attach_that_loses_a_deadlock_is_told_to_retry(pool: PgPool) {
    deadlock_fixture::slow_check(&pool).await;
    let app = app(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "alc-deadlock").await;
    let one = fixture::seed_group_claim(&pool, agent, group, "deadlock one").await;
    let two = fixture::seed_group_claim(&pool, agent, group, "deadlock two").await;
    let (low, high) = (one.min(two), one.max(two));
    // After the attach's own claim lock (triggers run in name order), take a
    // second claim's in the same statement.
    sqlx::query(&format!(
        "CREATE FUNCTION test_second_claim() RETURNS trigger LANGUAGE plpgsql \
         SECURITY DEFINER AS $$ BEGIN \
           PERFORM 1 FROM public.claims WHERE id = '{high}' FOR UPDATE; RETURN NEW; END $$"
    ))
    .execute(&pool)
    .await
    .expect("function");
    sqlx::query(
        "CREATE TRIGGER zz_test_second_claim BEFORE INSERT ON evidence \
         FOR EACH ROW EXECUTE FUNCTION test_second_claim()",
    )
    .execute(&pool)
    .await
    .expect("trigger");
    let body = evidence_on(agent, low);

    let (status, got) = deadlock_fixture::as_victim(
        &pool,
        [low, high],
        send(&app, agent, &Method::POST, "/api/v1/evidence", &body),
    )
    .await;
    assert!(
        is_retry(status, &got, LOCK_CONFLICT_RETRY),
        "{status} {got}"
    );
    assert_eq!(evidence_rows(&pool, low).await, 0);

    let (status, got) = send(&app, agent, &Method::POST, "/api/v1/evidence", &body).await;
    assert!((200..300).contains(&status), "the retry: {status} {got}");
    assert_eq!(evidence_rows(&pool, low).await, 1);
}

/// A decision that loses the conflict while its link is wired is told the same,
/// writes nothing, and succeeds when sent again; any other fault there stays a
/// server fault.
#[sqlx::test(migrations = "../../migrations")]
async fn a_decision_that_loses_while_wiring_is_told_to_retry(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "alc-wire").await;
    let a = fixture::seed_group_claim(&pool, agent, group, "wire source").await;
    let b = fixture::seed_group_claim(&pool, agent, group, "wire target").await;
    sqlx::query("UPDATE claims SET belief = 0.7, plausibility = 0.9 WHERE id = $1")
        .bind(a)
        .execute(&pool)
        .await
        .expect("the source's interval");
    let (_, link) = candidates(&pool, agent, group, (a, b)).await;
    let body = json!({ "ids": [link], "decision": "commit", "reason": "reviewed" });
    let path = "/api/v1/candidates/edges/decide";
    let post = Method::POST;
    for (sqlstate, message) in [
        ("40P01", "deadlock detected"),
        ("55P03", "canceling statement due to lock timeout"),
        ("XX000", "attach fault marker"),
    ] {
        fault(&pool, &["mass_functions"], sqlstate, message).await;
        let (status, got) = send(&app, agent, &post, path, &body).await;
        if sqlstate == "XX000" {
            assert_eq!(status, 500, "{got}");
            assert!(!got.to_string().contains(message), "{got}");
            // The caller learns which link to leave out.
            assert_eq!(got["details"]["link_id"], json!(link), "{got}");
            let said = got["message"].as_str().unwrap_or_default();
            assert!(said.contains(&link.to_string()), "{got}");
        } else {
            assert!(
                is_retry(status, &got, LOCK_CONFLICT_RETRY),
                "{status} {got}"
            );
        }
        no_fault(&pool).await;
        let state: String =
            sqlx::query_scalar("SELECT candidate_state::text FROM edges WHERE id = $1")
                .bind(link)
                .fetch_one(&pool)
                .await
                .expect("read the state");
        assert_eq!(state, "candidate", "{sqlstate}");
    }
    let (status, got) = send(&app, agent, &post, path, &body).await;
    assert_eq!(status, 200, "{got}");
    assert_eq!(got["wired_edges"], json!([link]), "{got}");
}
