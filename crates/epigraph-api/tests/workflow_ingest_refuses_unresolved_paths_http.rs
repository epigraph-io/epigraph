#![cfg(feature = "db")]
//! Backlog cb063a98 on `POST /api/v1/workflows/ingest`, the HTTP twin of
//! `epigraph-mcp/tests/ingest_refuses_unresolved_relationship_paths.rs`: an
//! extraction relationship whose path names no phase, step or operation
//! refuses the whole ingest with a 400 naming the path, before anything is
//! written. The plan builder skips such a relationship, so before this its
//! edge was dropped and the response said nothing.
//!
//! The handler runs on the production pool shape, as
//! `workflow_ingest_refuses_supersedes_http.rs` does.

mod viewer_fixture;

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, register_system_agent, seed_agent_with_group,
};

fn claims_writer(
    agent: Uuid,
) -> Option<axum::Extension<epigraph_api::middleware::bearer::AuthContext>> {
    Some(axum::Extension(
        epigraph_api::middleware::bearer::AuthContext {
            client_id: Uuid::new_v4(),
            agent_id: Some(agent),
            owner_id: Some(agent),
            client_type: epigraph_api::middleware::ClientType::Agent,
            scopes: vec!["claims:read".to_string(), "claims:write".to_string()],
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        },
    ))
}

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
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

async fn system_agent_registered(pool: &PgPool) {
    let s = {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_ingest_executor::get_or_create_system_agent(&mut conn)
            .await
            .expect("the system agent")
    };
    assert!(register_system_agent(pool, s).await);
}

/// A one-phase, two-step workflow whose one `supports` relationship runs
/// from `source` to the first step.
fn extraction(canonical: &str, source: &str) -> epigraph_ingest::workflow::WorkflowExtraction {
    serde_json::from_value(json!({
        "source": {
            "canonical_name": canonical,
            "goal": format!("cb063a98 rest workflow {canonical}: the goal"),
            "generation": 0,
            "authors": [],
            "tags": []
        },
        "thesis": format!("cb063a98 rest workflow {canonical}: the thesis"),
        "thesis_derivation": "TopDown",
        "phases": [{
            "title": "Phase One",
            "summary": format!("cb063a98 rest workflow {canonical}: the phase"),
            "steps": [{
                "compound": format!("cb063a98 rest workflow {canonical}: the first step"),
                "rationale": "",
                "operations": [],
                "generality": [],
                "confidence": 0.8
            }, {
                "compound": format!("cb063a98 rest workflow {canonical}: the second step"),
                "rationale": "",
                "operations": [],
                "generality": [],
                "confidence": 0.8
            }]
        }],
        "relationships": [{
            "source_path": source,
            "target_path": "phases/0/steps/0",
            "relationship": "supports"
        }]
    }))
    .expect("a well-formed extraction")
}

async fn ingest(
    pool: &PgPool,
    state: &AppState,
    caller: Uuid,
    canonical: &str,
    source: &str,
) -> Result<serde_json::Value, epigraph_api::errors::ApiError> {
    epigraph_api::routes::workflows::ingest_workflow(
        ViewerExtractor(Viewer::resolve(pool, caller).await.expect("viewer")),
        State(state.clone()),
        claims_writer(caller),
        Json(epigraph_api::routes::workflows::IngestWorkflowRequest {
            extraction: extraction(canonical, source),
            tenancy: None,
            embed: Some(false),
            force_new: None,
        }),
    )
    .await
    .map(|Json(body)| body)
}

/// The status and the rendered body text.
async fn rendered(e: epigraph_api::errors::ApiError) -> (u16, String) {
    let resp = e.into_response();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn count(pool: &PgPool, sql: &str, bind: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(bind)
        .fetch_one(pool)
        .await
        .expect("count")
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_http_workflow_ingest_with_an_unresolved_path_is_refused(pool: PgPool) {
    system_agent_registered(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "cb063a98-rest-wf-caller").await;
    let state = app_role_state(&pool).await;

    let e = ingest(
        &pool,
        &state,
        caller,
        "cb063a98-rest-wf-bad",
        "phases/0/steps/5",
    )
    .await
    .expect_err("an unresolved path is refused");
    let (status, text) = rendered(e).await;
    assert_eq!(status, 400, "{text}");
    assert!(
        text.contains("relationships[0].source_path") && text.contains("phases/0/steps/5"),
        "the refusal names the path: {text}"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM workflows WHERE canonical_name = $1",
            "cb063a98-rest-wf-bad"
        )
        .await,
        0,
        "no workflows row"
    );

    // CONTROL: a resolvable path ingests and writes its edge.
    ingest(
        &pool,
        &state,
        caller,
        "cb063a98-rest-wf-control",
        "phases/0/steps/1",
    )
    .await
    .unwrap_or_else(|e| panic!("CONTROL: a resolvable path ingests: {e:?}"));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM edges WHERE lower(relationship) = $1",
            "supports"
        )
        .await,
        1,
        "CONTROL: the relationship edge was written"
    );
}
