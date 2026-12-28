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
use epigraph_db::{ClaimRepository, ScopedPool, SessionGucMode, SupersedeActor, SupersedeTool};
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
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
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
    submit_labelled(state, caller, author, key, &[]).await
}

async fn submit_labelled(
    state: &AppState,
    caller: Uuid,
    author: Uuid,
    key: Option<&str>,
    labels: &[&str],
) -> (StatusCode, Value) {
    let raw = format!("evidence {}", Uuid::new_v4());
    let hash = ContentHasher::to_hex(&ContentHasher::hash(raw.as_bytes()));
    let packet = json!({
        "claim": {"content": format!("claim {}", Uuid::new_v4()), "initial_truth": 0.6,
                  "agent_id": author, "idempotency_key": key, "labels": labels},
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

/// An agent whose only client is allowlisted for `human` (migration 149): bound
/// to them as a linked agent is, but with an HTTP token of its own.
async fn client_of(pool: &PgPool, label: &str, human: Uuid) -> Uuid {
    let id = agent(pool, label).await;
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_secret_hash, client_name, client_type, \
                                    allowed_scopes, granted_scopes, status, agent_id, \
                                    legal_entity_name, legal_contact_email) \
         VALUES ($1, $2, 'naming host', 'service', ARRAY['claims:write'], \
                 ARRAY['claims:write'], 'active', $3, 'Fixture Org', \
                 'fixture@example.invalid') RETURNING id",
    )
    .bind(format!("epigraph_naming_{id}"))
    .bind(blake3::hash(id.as_bytes()).as_bytes().as_slice())
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("the service client");
    viewer_fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query("SELECT * FROM public.epigraph_allow_author_binding_client($1, $2, 'test')")
            .bind(client)
            .bind(human)
            .execute(&mut *conn)
            .await
            .expect("allow the client");
        (conn, ())
    })
    .await;
    // Once the binding is armed it writes only where its human writes too.
    let mut conn = pool.acquire().await.expect("acquire");
    let home = epigraph_db::AgentRepository::ensure_personal_group(&mut conn, id)
        .await
        .expect("its own group");
    viewer_fixture::seed_membership(pool, human, home, "writer").await;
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
    let state = AppState::with_db(pool.clone(), ApiConfig::default()).with_dev_jwt_fallback();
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

/// `commit_claims` lists every claim that names a commit, with what tells
/// whether it is the packet's: author, content, currency. Only claims in a
/// group the caller writes are seen, and no other kind of claim. Being listed
/// proves nothing: a teammate sets both properties on another author's claim
/// by `PATCH` and by `PUT`, which change neither its author nor its content.
#[sqlx::test(migrations = "../../migrations")]
async fn the_check_lists_the_claims_that_name_a_commit(pool: PgPool) {
    let (human, _) = viewer_fixture::seed_human_operator(&pool, "human").await;
    let team = viewer_fixture::verb_team_group(&pool, "history", human).await;
    let (teammate, _) = viewer_fixture::seed_human_operator(&pool, "teammate").await;
    viewer_fixture::verb_team_group_add(&pool, team, teammate, "writer").await;
    let (reader, _) = viewer_fixture::seed_human_operator(&pool, "reader").await;
    viewer_fixture::verb_team_group_add(&pool, team, reader, "reader").await;
    let state = app_role_state(&pool).await;

    let hash = |digit: &str| digit.repeat(40);
    let edit = |who: Uuid, how: Method, claim: Uuid, source: &'static str, digit: &'static str| {
        let state = state.clone();
        async move {
            // `PATCH` records the token's client, so it is a stored one here.
            let secret = std::env::var("EPIGRAPH_JWT_SECRET")
                .unwrap_or_else(|_| "epigraph-dev-secret-change-in-production!!".to_string());
            let (token, _) = epigraph_api::oauth::JwtConfig::from_secret(secret.as_bytes())
                .issue_access_token(
                    who,
                    WRITE.iter().map(|s| (*s).to_string()).collect(),
                    "human",
                    None,
                    Some(who),
                    chrono::Duration::minutes(5),
                    epigraph_auth::AccessTokenBinding::NONE,
                )
                .expect("a token");
            let body = json!({"properties": {"source": source, "commit_hash": digit.repeat(40)}});
            let req = Request::builder()
                .method(how)
                .uri(format!("/api/v1/claims/{claim}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .expect("request");
            let resp = create_router(state).oneshot(req).await.expect("response");
            resp.status()
        }
    };
    for client in [human, teammate, reader] {
        common::seed_oauth_client(&pool, client).await;
    }
    let patched = viewer_fixture::seed_group_claim(&pool, human, team, "one").await;
    let put = viewer_fixture::seed_group_claim(&pool, human, team, "two").await;
    for (how, claim) in [(Method::PATCH, patched), (Method::PUT, put)] {
        let refused = edit(reader, how.clone(), claim, "git-history", "a").await;
        assert_eq!(refused, StatusCode::FORBIDDEN, "{how} by a reader");
        let done = edit(teammate, how.clone(), claim, "git-history", "a").await;
        assert_eq!(done, StatusCode::OK, "{how} by a teammate");
    }
    let other_kind = viewer_fixture::seed_group_claim(&pool, human, team, "three").await;
    let done = edit(human, Method::PATCH, other_kind, "review", "b").await;
    assert_eq!(done, StatusCode::OK);
    let public = viewer_fixture::seed_public_claim(&pool, human, "four").await;
    sqlx::query(
        "UPDATE claims SET properties = jsonb_build_object('source', 'git-history', \
                'commit_hash', repeat('c', 40)) WHERE id = $1",
    )
    .bind(public)
    .execute(&pool)
    .await
    .expect("stamp the public claim");
    sqlx::query("UPDATE claims SET is_current = false, created_at = now() WHERE id = $1")
        .bind(put)
        .execute(&pool)
        .await
        .expect("retire a claim");
    sqlx::query("UPDATE claims SET created_at = now() - interval '1 day' WHERE id = $1")
        .bind(patched)
        .execute(&pool)
        .await
        .expect("age a claim");

    let commits = |who: Uuid, list: String| {
        let state = &state;
        async move {
            let query = format!("agent_id={who}&commit_hashes={list}");
            verdict(state, who, &query).await["commit_claims"].clone()
        }
    };
    let entry = |claim: Uuid, content: &str, current: bool| {
        // The fixture's stand-in for a content hash: the text, padded.
        let mut hash = [0_u8; 32];
        hash[..content.len()].copy_from_slice(content.as_bytes());
        json!({"claim_id": claim, "agent_id": human, "is_current": current,
               "first_line": content, "replaced_by": null, "replaced": false,
               "content_hash": ContentHasher::to_hex(&hash)})
    };
    let all = ["a", "b", "c", "d"].map(hash).join(",");
    let listed = json!({ hash("a"): [entry(patched, "one", true), entry(put, "two", false)] });
    assert_eq!(commits(human, all.clone()).await, listed);
    assert_eq!(commits(human, hash("A")).await, listed);
    assert_eq!(commits(reader, all).await, json!({}), "a reader");

    let many = vec![hash("a"); 101].join(",");
    for list in ["", "abc", many.as_str()] {
        let query = format!("agent_id={human}&commit_hashes={list}");
        let (status, body) = ask(&state, Some((human, WRITE)), &query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{list}: {body}");
    }
}

/// A claim that names a commit and was replaced is listed with the claim that
/// stands in its place now, however many steps away, whether it was revised or
/// folded into another. A retraction has none, nor has a chain that ends in a
/// retracted claim or in a group the caller does not write.
#[sqlx::test(migrations = "../../migrations")]
async fn the_check_lists_what_replaced_a_claim_that_names_a_commit(pool: PgPool) {
    let (human, _) = viewer_fixture::seed_human_operator(&pool, "human").await;
    let team = viewer_fixture::verb_team_group(&pool, "history", human).await;
    let state = app_role_state(&pool).await;
    let sha = "a".repeat(40);
    let old = viewer_fixture::seed_group_claim(&pool, human, team, "old").await;
    sqlx::query(
        "UPDATE claims SET properties = jsonb_build_object('source', 'git-history', \
                'commit_hash', $2::text) WHERE id = $1",
    )
    .bind(old)
    .bind(&sha)
    .execute(&pool)
    .await
    .expect("name the commit");
    let replaced_by = || async {
        let query = format!("agent_id={human}&commit_hashes={sha}");
        let answer = verdict(&state, human, &query).await;
        let listed = &answer["commit_claims"][&sha];
        assert_eq!(listed.as_array().map(Vec::len), Some(1), "{answer}");
        assert_eq!(listed[0]["claim_id"], json!(old), "{answer}");
        // The answer never tells more of a claim the caller does not write.
        assert_eq!(listed[0].as_object().map(|c| c.len()), Some(7), "{answer}");
        (
            listed[0]["replaced_by"].clone(),
            listed[0]["replaced"] == json!(true),
        )
    };
    assert_eq!(replaced_by().await, (json!(null), false));

    let mut last = viewer_fixture::seed_group_claim(&pool, human, team, "kept").await;
    ClaimRepository::mark_duplicate(&pool, old.into(), last.into())
        .await
        .expect("fold it into another claim");
    assert_eq!(replaced_by().await.0["claim_id"], json!(last));
    for text in ["a middle text", "the new text\nand its second line"] {
        last = ClaimRepository::supersede(
            &pool,
            last.into(),
            text,
            epigraph_core::TruthValue::new(0.6).unwrap(),
            "a better text",
            SupersedeActor::new(human, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("replace the claim")
        .0;
    }
    let brief = json!({
        "claim_id": last, "agent_id": human, "first_line": "the new text",
        "content_hash": ContentHasher::to_hex(&ContentHasher::hash(
            b"the new text\nand its second line"
        )),
    });
    assert_eq!(replaced_by().await, (brief, true));

    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(last)
        .execute(&pool)
        .await
        .expect("retire the last claim");
    assert_eq!(replaced_by().await, (json!(null), true));

    // Into a public claim of a group the caller does not write: the caller may
    // read that claim, but could not have a commit of its own stand on it.
    let (stranger, theirs) = viewer_fixture::seed_human_operator(&pool, "stranger").await;
    let foreign = viewer_fixture::seed_owned_public_claim(&pool, stranger, theirs, "foreign").await;
    sqlx::query("UPDATE claims SET retired_into = $2 WHERE id = $1")
        .bind(old)
        .bind(foreign)
        .execute(&pool)
        .await
        .expect("point the record elsewhere");
    assert_eq!(replaced_by().await, (json!(null), true));
    let ours = viewer_fixture::seed_owned_public_claim(&pool, stranger, team, "ours").await;
    sqlx::query("UPDATE claims SET retired_kind = 'replaced', retired_into = $2 WHERE id = $1")
        .bind(old)
        .bind(ours)
        .execute(&pool)
        .await
        .expect("point the record at a claim of the team");
    assert_eq!(replaced_by().await.0["claim_id"], json!(ours));

    // A retraction names the claim that refutes this one, not a replacement.
    sqlx::query(
        "UPDATE claims SET retired_kind = 'retraction', retired_at = now(), retired_by = $2 \
          WHERE id = $1",
    )
    .bind(old)
    .bind(human)
    .execute(&pool)
    .await
    .expect("make it a retraction");
    assert_eq!(replaced_by().await, (json!(null), false));
}

/// A claim that names a commit is listed in every review state, and the state is
/// told when it is not committed, so that the client refuses the commit instead
/// of taking the claim for it. So is that of the claim that replaced it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_check_tells_the_review_state_of_a_claim_that_names_a_commit(pool: PgPool) {
    let (human, _) = viewer_fixture::seed_human_operator(&pool, "human").await;
    let team = viewer_fixture::verb_team_group(&pool, "history", human).await;
    let state = app_role_state(&pool).await;
    let sha = "a".repeat(40);
    let named = viewer_fixture::seed_group_claim(&pool, human, team, "named").await;
    let kept = viewer_fixture::seed_group_claim(&pool, human, team, "kept").await;
    let run = |sql: String| {
        let pool = pool.clone();
        async move {
            sqlx::raw_sql(&format!(
                "SET session_replication_role = replica; {sql}; RESET session_replication_role;"
            ))
            .execute(&pool)
            .await
            .expect("change the claims");
        }
    };
    let review = |id: Uuid, to: &str| {
        run(format!(
            "UPDATE claims SET candidate_state = '{to}', \
                    candidate_decided_by = CASE WHEN '{to}' = 'rejected' THEN agent_id END, \
                    candidate_decided_at = CASE WHEN '{to}' = 'rejected' THEN now() END, \
                    candidate_reason = CASE WHEN '{to}' = 'rejected' THEN 'no' END \
              WHERE id = '{id}'"
        ))
    };
    let listed = || async {
        let query = format!("agent_id={human}&commit_hashes={sha}");
        verdict(&state, human, &query).await["commit_claims"][&sha][0].clone()
    };
    run(format!(
        "UPDATE claims SET properties = jsonb_build_object('source', 'git-history', \
                'commit_hash', '{sha}') WHERE id = '{named}'"
    ))
    .await;
    let told = [
        ("candidate", json!("candidate")),
        ("rejected", json!("rejected")),
        ("committed", Value::Null),
    ];
    for (to, want) in &told {
        review(named, to).await;
        let entry = listed().await;
        assert_eq!(entry["claim_id"], json!(named), "{to}: {entry}");
        assert_eq!(entry["candidate_state"], *want, "{to}: {entry}");
    }
    run(format!(
        "UPDATE claims SET is_current = false, retired_kind = 'replaced', \
                retired_into = '{kept}' WHERE id = '{named}'"
    ))
    .await;
    for (to, want) in &told {
        review(kept, to).await;
        let entry = listed().await;
        assert_eq!(
            entry["replaced_by"]["claim_id"],
            json!(kept),
            "{to}: {entry}"
        );
        assert_eq!(
            entry["replaced_by"]["candidate_state"], *want,
            "{to}: {entry}"
        );
    }
}

/// Three claims that name one commit, each told apart by its own flags: one that
/// waits for review, one replaced by a claim the caller does not write, and one
/// retired without a replacement.
#[sqlx::test(migrations = "../../migrations")]
async fn the_check_tells_a_waiting_a_replaced_and_a_retired_claim_apart(pool: PgPool) {
    let (human, _) = viewer_fixture::seed_human_operator(&pool, "human").await;
    let team = viewer_fixture::verb_team_group(&pool, "history", human).await;
    let (stranger, theirs) = viewer_fixture::seed_human_operator(&pool, "stranger").await;
    let foreign = viewer_fixture::seed_owned_public_claim(&pool, stranger, theirs, "foreign").await;
    let state = app_role_state(&pool).await;
    let sha = "a".repeat(40);
    let mut claims = Vec::new();
    for text in ["waiting", "replaced", "retired"] {
        claims.push(viewer_fixture::seed_group_claim(&pool, human, team, text).await);
    }
    let [waiting, replaced, retired] = claims[..] else {
        unreachable!("three claims")
    };
    sqlx::raw_sql(&format!(
        "SET session_replication_role = replica; \
         UPDATE claims SET properties = jsonb_build_object('source', 'git-history', \
                'commit_hash', '{sha}') WHERE id IN ('{waiting}', '{replaced}', '{retired}'); \
         UPDATE claims SET candidate_state = 'candidate' WHERE id = '{waiting}'; \
         UPDATE claims SET is_current = false, retired_kind = 'replaced', \
                retired_into = '{foreign}' WHERE id = '{replaced}'; \
         UPDATE claims SET is_current = false WHERE id = '{retired}'; \
         RESET session_replication_role;"
    ))
    .execute(&pool)
    .await
    .expect("put the claims in their states");
    let query = format!("agent_id={human}&commit_hashes={sha}");
    let answer = verdict(&state, human, &query).await;
    let listed = answer["commit_claims"][&sha].as_array().expect("a list");
    assert_eq!(listed.len(), 3, "{answer}");
    for (claim, is_current, was_replaced, review) in [
        (waiting, true, false, json!("candidate")),
        (replaced, false, true, Value::Null),
        (retired, false, false, Value::Null),
    ] {
        let one = listed
            .iter()
            .find(|c| c["claim_id"] == json!(claim))
            .unwrap_or_else(|| panic!("{claim} is listed: {answer}"));
        assert_eq!(one["is_current"], json!(is_current), "{one}");
        assert_eq!(one["replaced"], json!(was_replaced), "{one}");
        assert_eq!(one["candidate_state"], review, "{one}");
        assert_eq!(one["replaced_by"], Value::Null, "{one}");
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

/// An agent attached to a role is admitted only while its human holds that
/// role. Only the writer's own check sees this: the agent writes the group and
/// belongs to the caller's human throughout.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_of_a_role_is_admitted_while_its_human_holds_the_role(pool: PgPool) {
    let (human, _) = viewer_fixture::seed_human_operator(&pool, "human").await;
    let x = client_of(&pool, "x", human).await;
    let role = "role:author-naming-test";
    let node = agent(&pool, role).await;
    sqlx::query("UPDATE agents SET agent_type = 'role' WHERE id = $1")
        .bind(node)
        .execute(&pool)
        .await
        .expect("role node");
    sqlx::query(
        "INSERT INTO platform_roles (key, elevates, reads_audit, role_node_id, description) \
         VALUES ($1, false, false, $2, 'test role')",
    )
    .bind(role)
    .bind(node)
    .execute(&pool)
    .await
    .expect("platform role");
    viewer_fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query(
            "SELECT public.epigraph_attach_agent_to_role($1, $2, now() - interval '5 seconds', \
                                                         NULL, 'test attach')",
        )
        .bind(role)
        .bind(x)
        .execute(&mut *conn)
        .await
        .expect("attach");
        (conn, ())
    })
    .await;
    arm(&pool).await;
    let state = app_role_state(&pool).await;
    let query = format!("agent_id={x}");

    assert_eq!(
        verdict(&state, x, &query).await["verdict"],
        "no_role_holder"
    );
    let (status, body) = submit(&state, x, x, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains("ROL01"), "{body}");

    viewer_fixture::grant_role_now(&pool, role, human).await;
    assert_eq!(verdict(&state, x, &query).await["verdict"], "admitted");
    let (status, body) = submit(&state, x, x, None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

/// With the agent scopes armed, an agent is admitted exactly when its declared
/// scopes admit every row the submit then writes, whether or not the operator
/// binding is armed too, and a scope in another group does not count. Labels
/// need their own scope, which only a packet with labels is asked for.
#[sqlx::test(migrations = "../../migrations")]
async fn the_verdict_agrees_with_the_submit_on_every_set_of_agent_scopes(pool: PgPool) {
    const NEEDED: [&str; 4] = ["claim_write", "evidence_write", "edge_write", "label_write"];
    let (human, elsewhere) = viewer_fixture::seed_human_operator(&pool, "human").await;
    let state = app_role_state(&pool).await;
    let mut writers = Vec::new();
    for set in 0..16_usize {
        let x = client_of(&pool, &format!("scoped {set}"), human).await;
        let (status, body) = submit(&state, x, x, None).await;
        assert_eq!(status, StatusCode::CREATED, "CALIBRATION, unarmed: {body}");
        let home: Uuid =
            sqlx::query_scalar("SELECT DISTINCT owner_group_id FROM claims WHERE agent_id = $1")
                .bind(x)
                .fetch_one(&pool)
                .await
                .expect("the group its claims go to");
        assert_ne!(home, elsewhere, "CALIBRATION");
        for (bit, class) in NEEDED.into_iter().enumerate() {
            let group = if set & (1 << bit) == 0 {
                elsewhere
            } else {
                home
            };
            viewer_fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
                sqlx::query(
                    "SELECT public.epigraph_agent_scope_grant($1, $2, $3, 'test', NULL, NULL, NULL)",
                )
                .bind(x)
                .bind(group)
                .bind(class)
                .execute(&mut *conn)
                .await
                .expect("declare the scope");
                (conn, ())
            })
            .await;
        }
        writers.push((set, x));
    }
    sqlx::query(
        "UPDATE public.agent_scope_arming \
            SET armed = true, changed_at = now(), changed_by = session_user, reason = 'test'",
    )
    .execute(&pool)
    .await
    .expect("arm the agent scopes");
    for bound in [false, true] {
        if bound {
            arm(&pool).await;
        }
        for (set, x) in &writers {
            for (query, labels, needed) in [
                ("", &[][..], 7),
                ("&labels=false", &[], 7),
                ("&labels=true", &["scope-test"], 15),
            ] {
                let case = format!("{set:04b}{query}, bound={bound}");
                let admitted = set & needed == needed;
                let answer = verdict(&state, *x, &format!("agent_id={x}{query}")).await;
                let expected = if admitted { "admitted" } else { "not_writable" };
                assert_eq!(answer["verdict"], expected, "{case}");
                let (status, body) = submit_labelled(&state, *x, *x, None, labels).await;
                assert_eq!(
                    status == StatusCode::CREATED,
                    admitted,
                    "{case}: {status} {body}"
                );
            }
        }
        // A person needs no declared scope.
        let answer = verdict(&state, human, &format!("agent_id={human}")).await;
        assert_eq!(answer["verdict"], "admitted", "bound={bound}");
        let (status, body) = submit(&state, human, human, None).await;
        assert_eq!(status, StatusCode::CREATED, "bound={bound}: {body}");
    }
}
