#![cfg(feature = "db")]
//! `GET /api/v1/agents/author-naming` (backlog 95e46610): whether the bearer
//! may name an agent as a packet's author, asked before anything is written,
//! through the full router on the APPLICATION ROLE. The client that asks is
//! `ingest_git --pr-ingest`, whose own tests run the whole ingest against it.

mod common;
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::create_router;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_crypto::ContentHasher;
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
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
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);
    state
}

async fn ask(
    state: &AppState,
    caller: Option<(Uuid, &[&str])>,
    query: &str,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/agents/author-naming?{query}"));
    if let Some((agent, scopes)) = caller {
        let token = common::mint_token_with_agent(scopes, agent);
        req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let resp = create_router(state.clone())
        .oneshot(req.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

/// Submit an unsigned packet by `author`, naming no visibility.
async fn submit(
    state: &AppState,
    caller: Uuid,
    author: Uuid,
    key: Option<&str>,
) -> (StatusCode, Value) {
    let raw = format!("evidence {}", Uuid::new_v4());
    let hash = ContentHasher::to_hex(&ContentHasher::hash(raw.as_bytes()));
    let packet = json!({
        "claim": {"content": format!("claim {}", Uuid::new_v4()), "initial_truth": 0.6,
                  "agent_id": author, "idempotency_key": key},
        "evidence": [{"content_hash": hash, "raw_content": raw, "signature": null,
            "evidence_type": {"type": "observation", "observed_at": chrono::Utc::now().to_rfc3339(),
                              "method": "test", "location": null}}],
        "reasoning_trace": {"methodology": "deductive", "explanation": "test",
            "confidence": 0.6, "inputs": [{"type": "evidence", "index": 0}]},
        "signature": ""
    });
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], caller);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/submit/packet")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(packet.to_string()))
        .expect("request");
    let resp = create_router(state.clone())
        .oneshot(req)
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

const WRITE: &[&str] = &["claims:write"];

async fn verdict(state: &AppState, caller: Uuid, query: &str) -> Value {
    let (status, body) = ask(state, Some((caller, WRITE)), query).await;
    assert_eq!(status, StatusCode::OK, "{query}: {body}");
    body
}

async fn agent(pool: &PgPool, label: &str) -> Uuid {
    viewer_fixture::seed_agent_with_group(pool, label).await.0
}

async fn linked(pool: &PgPool, label: &str, human: Uuid) -> Uuid {
    let id = agent(pool, label).await;
    sqlx::query("SELECT * FROM epigraph_link_operator($1, $2)")
        .bind(id)
        .bind(human)
        .execute(pool)
        .await
        .expect("link");
    id
}

async fn arm(pool: &PgPool) {
    sqlx::query("SELECT * FROM epigraph_arm_operator_binding()")
        .execute(pool)
        .await
        .expect("arm");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_armed_server_answers_as_the_submit_would(pool: PgPool) {
    let (human, _) = viewer_fixture::seed_human_operator(&pool, "human").await;
    let (other, _) = viewer_fixture::seed_human_operator(&pool, "other").await;
    let ours = linked(&pool, "ours", human).await;
    let theirs = linked(&pool, "theirs", other).await;
    let loose = agent(&pool, "loose").await;
    arm(&pool).await;
    let state = app_role_state(&pool).await;

    for (author, expected) in [
        (human, "admitted"),
        (ours, "admitted"),
        (theirs, "other_human"),
        (loose, "unbound"),
    ] {
        assert_eq!(
            verdict(&state, human, &format!("agent_id={author}")).await,
            json!({"agent_id": author, "verdict": expected, "caller_bound": true, "stored": false, "commit_claims": {}})
        );
    }

    // By key: the same agent, and one nobody holds, which stays unregistered.
    let key: Vec<u8> = sqlx::query_scalar("SELECT public_key FROM agents WHERE id = $1")
        .bind(ours)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        verdict(&state, human, &format!("public_key={}", hex::encode(key))).await,
        json!({"agent_id": ours, "verdict": "admitted", "caller_bound": true, "stored": false, "commit_claims": {}})
    );
    let agents = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM agents")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let before = agents().await;
    assert_eq!(
        verdict(&state, human, &format!("public_key={}", "c7".repeat(32))).await,
        json!({"agent_id": null, "verdict": "unbound", "caller_bound": true, "stored": false, "commit_claims": {}})
    );
    assert_eq!(agents().await, before, "the check registers nobody");

    // An unbound caller names nobody, itself included.
    for author in [ours, loose] {
        assert_eq!(
            verdict(&state, loose, &format!("agent_id={author}")).await,
            json!({"agent_id": author, "verdict": "unbound", "caller_bound": false, "stored": false, "commit_claims": {}})
        );
    }
}

/// Rows the check could leave behind: agents, groups and memberships.
async fn provisioned(pool: &PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM agents), (SELECT count(*) FROM groups), \
                (SELECT count(*) FROM group_memberships)",
    )
    .fetch_one(pool)
    .await
    .expect("count")
}

/// The check admits exactly the authors whose packet the submit then accepts,
/// whether or not the binding is armed, and says why it admits no other. It
/// leaves nothing behind, also for an author whose own group the submit would
/// create.
#[sqlx::test(migrations = "../../migrations")]
async fn the_verdict_agrees_with_the_submit_that_follows(pool: PgPool) {
    let (human, _) = viewer_fixture::seed_human_operator(&pool, "human").await;
    let (other, _) = viewer_fixture::seed_human_operator(&pool, "other").await;
    let team = viewer_fixture::verb_team_group(&pool, "history", human).await;
    let service = agent(&pool, "service").await;
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id, legal_entity_name, legal_contact_email) \
         VALUES ('svc', 'svc', 'service', ARRAY['claims:write'], 'active', $1, \
                 'Fixture Org', 'fixture@example.invalid') RETURNING id",
    )
    .bind(service)
    .fetch_one(&pool)
    .await
    .expect("the service client");
    sqlx::query("SELECT * FROM epigraph_allow_author_binding_client($1, $2, 'test')")
        .bind(client)
        .bind(human)
        .execute(&pool)
        .await
        .expect("allow the service client");
    viewer_fixture::verb_team_group_add(&pool, team, service, "writer").await;

    let ours = linked(&pool, "ours", human).await;
    let theirs = linked(&pool, "theirs", other).await;
    let loose = agent(&pool, "loose").await;
    let groupless: Uuid = epigraph_db::AgentRepository::create(
        &pool,
        &epigraph_core::Agent::new([0x5c; 32], Some("groupless".to_string())),
    )
    .await
    .expect("register")
    .id
    .into();
    let private = linked(&pool, "private", human).await;
    sqlx::query("UPDATE agents SET default_private = true WHERE id = $1")
        .bind(private)
        .execute(&pool)
        .await
        .expect("a private default");
    let revoked = linked(&pool, "revoked", human).await;
    sqlx::query("UPDATE group_memberships SET revoked_at = now() WHERE agent_id = $1")
        .bind(revoked)
        .execute(&pool)
        .await
        .expect("revoke");
    let retired = linked(&pool, "retired", human).await;
    let their_retired = linked(&pool, "their retired", other).await;
    for a in [retired, their_retired] {
        sqlx::query("SELECT * FROM public.epigraph_retire_operator_link($1, 'test', true)")
            .bind(a)
            .execute(&pool)
            .await
            .expect("retire");
    }

    // (author, id, the service's verdict unarmed, armed)
    let cases = [
        ("the human", human, "admitted", "admitted"),
        ("the service", service, "admitted", "admitted"),
        ("linked", ours, "admitted", "admitted"),
        ("unlinked", loose, "not_writable", "unbound"),
        ("without a group", groupless, "not_writable", "unbound"),
        ("another human's", theirs, "not_writable", "other_human"),
        ("private default", private, "not_writable", "not_writable"),
        ("revoked", revoked, "author_revoked", "author_revoked"),
        ("retired", retired, "retired", "retired"),
        (
            "their retired",
            their_retired,
            "not_writable",
            "other_human",
        ),
        ("nobody", Uuid::new_v4(), "no_such_agent", "no_such_agent"),
    ];
    let state = app_role_state(&pool).await;
    for armed in [false, true] {
        if armed {
            arm(&pool).await;
        }
        for (name, author, open, bound) in cases {
            let before = provisioned(&pool).await;
            let by_human = verdict(&state, human, &format!("agent_id={author}")).await;
            let by_service = verdict(&state, service, &format!("agent_id={author}")).await;
            assert_eq!(provisioned(&pool).await, before, "{name}: the check writes");
            assert_eq!(
                by_service["verdict"],
                if armed { bound } else { open },
                "{name}, armed={armed}"
            );
            for (who, caller, answer) in
                [("human", human, by_human), ("service", service, by_service)]
            {
                let (status, body) = submit(&state, caller, author, None).await;
                assert_eq!(
                    answer["verdict"] == "admitted",
                    status == StatusCode::CREATED,
                    "{name} by the {who}, armed={armed}: {answer} but {status} {body}"
                );
            }
        }
    }
}

/// An unregistered key is answered as the agent it would become.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unarmed_server_does_not_admit_an_unregistered_author(pool: PgPool) {
    let caller = agent(&pool, "caller").await;
    let state = app_role_state(&pool).await;
    assert_eq!(
        verdict(&state, caller, &format!("public_key={}", "c7".repeat(32))).await,
        json!({"agent_id": null, "verdict": "not_writable", "caller_bound": false, "stored": false, "commit_claims": {}})
    );
}

/// A server whose login row security does not hold (the quickstart's
/// superuser) accepts a packet by any author while it is unarmed, so the check
/// admits them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_server_without_row_security_admits_an_unlinked_author(pool: PgPool) {
    let caller = agent(&pool, "caller").await;
    let loose = agent(&pool, "loose").await;
    let state = AppState::with_db(pool.clone(), ApiConfig::default());
    for query in [
        format!("agent_id={loose}"),
        format!("public_key={}", "c7".repeat(32)),
    ] {
        assert_eq!(verdict(&state, caller, &query).await["verdict"], "admitted");
    }
    let (status, body) = submit(&state, caller, loose, None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

/// `stored` is about the caller's own packets: another caller's key is not.
#[sqlx::test(migrations = "../../migrations")]
async fn the_check_says_whether_the_caller_stored_the_packet(pool: PgPool) {
    let caller = agent(&pool, "caller").await;
    let other = agent(&pool, "other").await;
    let state = app_role_state(&pool).await;
    let (status, body) = submit(&state, caller, caller, Some("git:abc")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    for (who, key, stored) in [
        (caller, "git:abc", true),
        (caller, "git:abd", false),
        (other, "git:abc", false),
    ] {
        let query = format!("agent_id={caller}&idempotency_key={key}");
        assert_eq!(
            verdict(&state, who, &query).await["stored"],
            stored,
            "{who} {key}"
        );
    }
}

/// `commit_claims` finds the ingester's claim of a commit whoever wrote it, and
/// only in a group the caller writes: neither a public claim nor one of a group
/// the caller only reads stands for a commit, and another kind of claim that
/// names the hash does not either. The oldest of two answers.
#[sqlx::test(migrations = "../../migrations")]
async fn the_check_says_which_commits_already_have_a_claim(pool: PgPool) {
    let (human, _) = viewer_fixture::seed_human_operator(&pool, "human").await;
    let team = viewer_fixture::verb_team_group(&pool, "history", human).await;
    let (caller, _) = viewer_fixture::seed_human_operator(&pool, "caller").await;
    viewer_fixture::verb_team_group_add(&pool, team, caller, "writer").await;
    let (reader, _) = viewer_fixture::seed_human_operator(&pool, "reader").await;
    viewer_fixture::verb_team_group_add(&pool, team, reader, "reader").await;
    let state = app_role_state(&pool).await;

    let hash = |digit: &str| digit.repeat(40);
    let stamp = |claim: Uuid, source: &'static str, hash: String, age: i32| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "UPDATE claims SET properties = jsonb_build_object('source', $2::text, \
                        'commit_hash', $3::text), created_at = now() - make_interval(days => $4) \
                  WHERE id = $1",
            )
            .bind(claim)
            .bind(source)
            .bind(hash)
            .bind(age)
            .execute(&pool)
            .await
            .expect("stamp the claim");
        }
    };
    let ours = viewer_fixture::seed_group_claim(&pool, human, team, "a commit").await;
    stamp(ours, "git-history", hash("a"), 2).await;
    let later = viewer_fixture::seed_group_claim(&pool, caller, team, "the same commit").await;
    stamp(later, "git-history", hash("a"), 1).await;
    let public = viewer_fixture::seed_public_claim(&pool, human, "planted").await;
    stamp(public, "git-history", hash("b"), 1).await;
    let other_kind = viewer_fixture::seed_group_claim(&pool, human, team, "a review").await;
    stamp(other_kind, "review", hash("c"), 1).await;

    let commits = |who: Uuid, list: String| {
        let state = &state;
        async move {
            let query = format!("agent_id={who}&commit_hashes={list}");
            verdict(state, who, &query).await["commit_claims"].clone()
        }
    };
    let all = ["a", "b", "c", "d"].map(hash).join(",");
    assert_eq!(
        commits(caller, all.clone()).await,
        json!({ hash("a"): ours })
    );
    assert_eq!(commits(caller, hash("A")).await, json!({ hash("a"): ours }));
    assert_eq!(commits(reader, all).await, json!({}), "a reader");

    let many = vec![hash("a"); 101].join(",");
    for list in ["", "abc", many.as_str()] {
        let query = format!("agent_id={caller}&commit_hashes={list}");
        let (status, body) = ask(&state, Some((caller, WRITE)), &query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{list}: {body}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_check_needs_the_submit_scope_and_one_author(pool: PgPool) {
    let caller = agent(&pool, "caller").await;
    let state = app_role_state(&pool).await;
    let one = format!("agent_id={caller}");

    let (status, _) = ask(&state, None, &one).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = ask(&state, Some((caller, &["claims:read"])), &one).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let both = format!("{one}&public_key={}", "c7".repeat(32));
    for query in ["", "public_key=c7", both.as_str()] {
        let (status, body) = ask(&state, Some((caller, WRITE)), query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
    }
    verdict(&state, caller, &one).await;
}
