#![cfg(feature = "db")]
//! `index_outcome` on the two HTTP outcome routes (backlog c276b834), on the
//! APPLICATION ROLE: `POST /api/v1/workflows/:id/outcome` (a legacy flat
//! workflow claim; the twin of MCP `report_workflow_outcome`'s flat branch) and
//! `POST /api/v1/workflows/hierarchical/:id/outcome`, which takes the same
//! body. Each writes the caller's companion claim in the report's own
//! transaction and answers its id; without the flag neither writes one nor
//! answers the field.
//!
//! The REST twin resolves the companion's owner and visibility itself
//! (`write_outcome_companion_in`), so these arms pin what that resolution
//! produces: a `group` companion in the caller's default team (else its own
//! group), unreadable to an outsider, with no `workflow:<id>` label on a
//! private plan. (The 400 for a default team reached only through the
//! caller's operator is unreachable here: an operated agent is stdio-only and
//! is refused 403 first; the last arm pins that.)
//!
//! # Verified to fail
//!
//! With `write_outcome_companion_in` answering `Ok(None)` for every draft,
//! both routes' arms fail on their `outcome_claim_id`. With its
//! `VisibilityChoice::Default` changed to `VisibilityChoice::Public`, both
//! routes' arms fail on the stored visibility.

mod viewer_fixture;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use epigraph_api::middleware::bearer::AuthContext;
use epigraph_api::middleware::ClientType;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_core::ClaimId;
use epigraph_db::{ClaimRepository, ScopedPool, SessionGucMode, Viewer};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, seed_agent_with_group, seed_human_operator,
};

async fn app_role_state(pool: &PgPool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm is vacuous"
    );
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

fn token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Agent,
        scopes: vec!["claims:read".to_string(), "claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

async fn post(
    state: &AppState,
    hierarchical: bool,
    workflow_id: Uuid,
    agent: Uuid,
    payload: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let app = if hierarchical {
        axum::Router::new().route(
            "/api/v1/workflows/hierarchical/:id/outcome",
            axum::routing::post(epigraph_api::routes::workflows::report_hierarchical_outcome),
        )
    } else {
        axum::Router::new().route(
            "/api/v1/workflows/:id/outcome",
            axum::routing::post(epigraph_api::routes::workflows::report_outcome),
        )
    }
    .with_state(state.clone());
    let uri = if hierarchical {
        format!("/api/v1/workflows/hierarchical/{workflow_id}/outcome")
    } else {
        format!("/api/v1/workflows/{workflow_id}/outcome")
    };
    let req = Request::builder()
        .uri(uri)
        .method("POST")
        .header("content-type", "application/json")
        .extension(token(agent))
        .body(Body::from(payload.to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| serde_json::json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

fn payload(details: &str, key: Option<&str>, index_outcome: Option<bool>) -> serde_json::Value {
    let mut p = serde_json::json!({
        "success": false,
        "outcome_details": details,
        "quality": 0.4,
        "goal_text": "the plan's own goal text",
        "step_executions": [{
            "step_index": 0,
            "planned": "the plan's own step text",
            "actual": "the reporter's account",
            "deviated": false
        }],
    });
    if let Some(k) = key {
        p["idempotency_key"] = serde_json::json!(k);
    }
    if let Some(i) = index_outcome {
        p["index_outcome"] = serde_json::json!(i);
    }
    p
}

fn companion_of(body: &serde_json::Value) -> Uuid {
    body["outcome_claim_id"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .unwrap_or_else(|| panic!("an outcome_claim_id: {body}"))
}

/// `(content, labels, visibility, owner_group_id, agent_id)` of `id`, on the
/// harness.
async fn companion(pool: &PgPool, id: Uuid) -> (String, Vec<String>, String, Uuid, Uuid) {
    sqlx::query_as(
        "SELECT content, labels, visibility::text, owner_group_id, agent_id \
         FROM claims WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("the companion")
}

/// Whether `agent` reads `claim` through the application role, on a
/// connection stamped with its viewer.
async fn reads(state: &AppState, pool: &PgPool, agent: Uuid, claim: Uuid) -> bool {
    let v = Viewer::resolve(pool, agent).await.expect("resolve viewer");
    let scoped = state.scoped.as_ref().expect("app-role ScopedPool");
    let mut conn = scoped.acquire_as(&v).await.expect("stamped connection");
    ClaimRepository::get_by_id(&mut *conn, &v, ClaimId::from_uuid(claim))
        .await
        .expect("read")
        .is_some()
}

/// A keyed TEAM group with no members.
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

async fn set_default_team(pool: &PgPool, agent: Uuid, group: Uuid) {
    sqlx::query("UPDATE agents SET default_group_id = $1 WHERE id = $2")
        .bind(group)
        .bind(agent)
        .execute(pool)
        .await
        .expect("default team");
}

/// A hierarchical plan with one step, `visibility` over `group`: its
/// `workflows` row, a level-2 step claim, and the `executes` edge.
async fn plan(pool: &PgPool, submitter: Uuid, group: Uuid, public: bool) -> Uuid {
    let id = Uuid::new_v4();
    let vis = if public { "public" } else { "group" };
    sqlx::query(&format!(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id, metadata) \
         VALUES ($1, $2, $3, '{vis}', $4, \
                 jsonb_build_object('epigraph_submitted_by', $5::text))"
    ))
    .bind(id)
    .bind(format!("rest-companion-plan-{id}"))
    .bind("the plan's own goal text")
    .bind(group)
    .bind(submitter)
    .execute(pool)
    .await
    .expect("workflow row");
    let step = Uuid::new_v4();
    sqlx::query(&format!(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties) \
         VALUES ($1, $2, $3, 0.8, $4, true, '{vis}', $5, '{{\"level\": 2}}'::jsonb)"
    ))
    .bind(step)
    .bind("the plan's own step text")
    .bind(step.as_bytes().repeat(2))
    .bind(submitter)
    .bind(group)
    .execute(pool)
    .await
    .expect("step claim");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes', jsonb_build_object('plan_index', 0))",
    )
    .bind(id)
    .bind(step)
    .execute(pool)
    .await
    .expect("executes edge");
    id
}

async fn companions_by(pool: &PgPool, agent: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM claims WHERE agent_id = $1 AND 'workflow-outcome' = ANY(labels)",
    )
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("count")
}

/// A public flat workflow claim owned by `group` (the reporter's, so the
/// route's truth update is its own write).
async fn flat_workflow(pool: &PgPool, agent: Uuid, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5, ARRAY['workflow'])",
    )
    .bind(id)
    .bind(r#"{"goal": "the plan's own goal text", "steps": ["the plan's own step text"]}"#)
    .bind(id.as_bytes().repeat(2))
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("flat workflow claim");
    id
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_flat_route_writes_the_callers_companion_and_cites_the_claim(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (agent, home) = seed_agent_with_group(&pool, "rest-flat").await;
    let (outsider, _) = seed_agent_with_group(&pool, "rest-flat-outsider").await;
    let wf = flat_workflow(&pool, agent, home).await;

    let (status, body) = post(&state, false, wf, agent, payload("plain run", None, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("outcome_claim_id").is_none(), "{body}");
    assert_eq!(companions_by(&pool, agent).await, 0);

    let (status, body) = post(
        &state,
        false,
        wf,
        agent,
        payload("flat indexed run", None, Some(true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let c = companion_of(&body);
    let (content, labels, visibility, owner, author) = companion(&pool, c).await;
    assert!(
        content.starts_with("Workflow outcome (failure, ")
            && content.contains("flat indexed run")
            && content.contains("Step 0: the reporter's account"),
        "{content}"
    );
    assert!(!content.contains("the plan's own"), "{content}");
    assert!(labels.contains(&format!("workflow:{wf}")), "{labels:?}");
    assert_eq!(
        (visibility.as_str(), owner, author),
        ("group", home, agent),
        "a caller with no team: private to its own group, never public"
    );
    assert!(reads(&state, &pool, agent, c).await, "the caller reads it");
    assert!(
        !reads(&state, &pool, outsider, c).await,
        "an outsider does not"
    );
    let cites: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
           AND relationship = 'cites'",
    )
    .bind(c)
    .bind(wf)
    .fetch_one(&pool)
    .await
    .expect("cites");
    assert_eq!(cites, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_hierarchical_route_writes_one_companion_per_key(pool: PgPool) {
    let state = app_role_state(&pool).await;
    // A private plan of team `p`; its reporter `member` defaults to team `t`,
    // which `reader` reads and `outsider` does not.
    let p = team(&pool, "rest plan team").await;
    let t = team(&pool, "rest reporter team").await;
    let (member, _) = seed_agent_with_group(&pool, "rest-h-member").await;
    let (reader, _) = seed_agent_with_group(&pool, "rest-h-reader").await;
    let (outsider, _) = seed_agent_with_group(&pool, "rest-h-outsider").await;
    add_member(&pool, p, member, "writer").await;
    add_member(&pool, t, member, "writer").await;
    add_member(&pool, t, reader, "reader").await;
    set_default_team(&pool, member, t).await;
    let wf = plan(&pool, member, p, false).await;

    let (status, first) = post(
        &state,
        true,
        wf,
        member,
        payload("hierarchical indexed run", Some("run-7"), Some(true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let c = companion_of(&first);
    let (status, again) = post(
        &state,
        true,
        wf,
        member,
        payload("hierarchical indexed run", Some("run-7"), Some(true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["idempotent_replay"], true, "{again}");
    assert_eq!(companion_of(&again), c);
    assert_eq!(companions_by(&pool, member).await, 1);
    let (content, labels, visibility, owner, author) = companion(&pool, c).await;
    assert!(content.contains("hierarchical indexed run"), "{content}");
    assert!(!content.contains("the plan's own"), "{content}");
    assert!(!content.contains(&wf.to_string()), "{content}");
    assert_eq!(
        labels,
        vec!["status".to_string(), "workflow-outcome".to_string()],
        "no workflow:<id> label on a private plan's companion"
    );
    assert_eq!(
        (visibility.as_str(), owner, author),
        ("group", t, member),
        "the caller's default team, never public"
    );
    assert!(
        reads(&state, &pool, reader, c).await,
        "a reader of t reads it"
    );
    assert!(
        !reads(&state, &pool, outsider, c).await,
        "an outsider does not"
    );

    let (status, plain) = post(&state, true, wf, member, payload("plain", None, None)).await;
    assert_eq!(status, StatusCode::OK, "{plain}");
    assert!(plain.get("outcome_claim_id").is_none(), "{plain}");
    assert_eq!(companions_by(&pool, member).await, 1);
}

/// The companion's operator-grant refusal (a default team the caller writes
/// only through its operator) cannot be reached over HTTP: an operated agent
/// is stdio-only, so its report is refused 403 before the route reads or
/// writes anything, `index_outcome` or not. This pins that, so the MCP arm
/// (`report_outcome_companion_app_role`) stays the refusal's only proof.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_caller_is_refused_over_http_with_nothing_written(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let t = team(&pool, "rest human's team").await;
    let (human, _) = seed_human_operator(&pool, "rest-oc-human").await;
    let (crew, _) = seed_agent_with_group(&pool, "rest-oc-crew").await;
    add_member(&pool, t, human, "writer").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, crew, human)
            .await
            .expect("live link");
    }
    let (owner, group) = seed_agent_with_group(&pool, "rest-oc-owner").await;
    let wf = plan(&pool, owner, group, true).await;

    let (status, body) = post(
        &state,
        true,
        wf,
        crew,
        payload("via operator", None, Some(true)),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains("stdio-only"), "{body}");
    let use_count: Option<i64> =
        sqlx::query_scalar("SELECT (metadata->>'use_count')::bigint FROM workflows WHERE id = $1")
            .bind(wf)
            .fetch_one(&pool)
            .await
            .expect("use_count");
    assert_eq!(use_count, None, "nothing was written");
    let reports: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workflow_outcome_reports WHERE workflow_id = $1")
            .bind(wf)
            .fetch_one(&pool)
            .await
            .expect("report rows");
    assert_eq!(reports, 0, "no report row");
    assert_eq!(companions_by(&pool, crew).await, 0);
}

/// While a large ingest of the reporter holds its agent lock, start `report`,
/// wait until it waits on that lock, and answer whether the reported workflow's
/// row in `table` is free. Then let the ingest go, so the report can end.
async fn workflow_row_is_free_while_a_report_waits<T: Send + 'static>(
    pool: &PgPool,
    reporter: Uuid,
    (table, workflow): (&str, Uuid),
    report: impl std::future::Future<Output = T> + Send + 'static,
) -> (bool, T) {
    let claims: Vec<_> = (0..=ClaimRepository::MAX_PAIR_LOCKS_PER_AGENT)
        .map(|n| {
            let text = format!("ingest claim {n} {reporter}");
            let hash = epigraph_crypto::ContentHasher::hash(text.as_bytes());
            (None, hash.to_vec(), reporter)
        })
        .collect();
    let mut ingest = pool.begin().await.expect("begin");
    ClaimRepository::lock_new_claims(&mut ingest, &claims, epigraph_core::TenancyDecl::Inherited)
        .await
        .expect("the ingest's lock");
    let report = tokio::spawn(report);
    let mut waiting = false;
    for _ in 0..100 {
        waiting = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks \
              WHERE locktype = 'advisory' AND NOT granted AND objsubid = 2 \
                AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                AND classid::int8 = (hashtext('epigraph.claim_dedup_agent')::int8 & 4294967295))",
        )
        .fetch_one(pool)
        .await
        .expect("pg_locks");
        if waiting {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(waiting, "the report never waited on the reporter's lock");
    let free: Option<Uuid> = sqlx::query_scalar(&format!(
        "SELECT id FROM {table} WHERE id = $1 FOR UPDATE SKIP LOCKED"
    ))
    .bind(workflow)
    .fetch_optional(pool)
    .await
    .expect("probe the row");
    ingest.rollback().await.expect("release");
    (free.is_some(), report.await.expect("the report's task"))
}

/// The companion's lock comes before the report's row updates: a report that
/// has to wait for it holds no lock on the workflow, so a supersession or an
/// ingest that holds the lock and wants that row does not deadlock with it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_report_waits_for_its_companion_lock_before_it_locks_the_workflow(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (agent, home) = seed_agent_with_group(&pool, "rest-lock-order").await;
    let flat = flat_workflow(&pool, agent, home).await;
    let hierarchical = plan(&pool, agent, home, false).await;
    for (is_hierarchical, table, wf) in [(false, "claims", flat), (true, "workflows", hierarchical)]
    {
        let state = state.clone();
        let (free, (status, body)) =
            workflow_row_is_free_while_a_report_waits(&pool, agent, (table, wf), async move {
                let p = payload("waited for an ingest", None, Some(true));
                post(&state, is_hierarchical, wf, agent, p).await
            })
            .await;
        assert_eq!(status, StatusCode::OK, "{table}: {body}");
        companion_of(&body);
        assert!(free, "{table}: the waiting report holds the workflow's row");
    }
}
