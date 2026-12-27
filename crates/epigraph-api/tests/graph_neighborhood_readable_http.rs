#![cfg(feature = "db")]
//! `GET /api/v1/graph/neighborhoods/:id/expand`: a neighbourhood the caller
//! cannot read answers 404, the same status, headers and body as an unknown
//! id, in every mode. Over HTTP through `create_router`, with every connection
//! on the application role.
//!
//! The two claim-keyed neighbourhood routes are held to the same rule: an
//! unreadable claim and an unknown one get one answer.

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use epigraph_api::routes::create_router;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{seed_agent_with_group, seed_group_claim, seed_public_claim};

async fn app_role_state(pool: &PgPool) -> AppState {
    let url = viewer_fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = viewer_fixture::downgraded_pool(pool, "epigraph_app").await;
    let (role, privileged): (String, bool) = sqlx::query_as(
        "SELECT rolname::text, rolsuper OR rolbypassrls FROM pg_roles \
         WHERE rolname = current_user",
    )
    .fetch_one(&raw)
    .await
    .expect("read the raw pool's role");
    assert_eq!(
        (role.as_str(), privileged),
        ("epigraph_app", false),
        "CALIBRATION: the application role, subject to row security"
    );
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
}

/// Status, headers and body of one GET as `agent`.
async fn get(state: &AppState, agent: Uuid, uri: &str) -> (StatusCode, HeaderMap, String) {
    let token = common::mint_token_with_agent(&["claims:read", "graph:read"], agent);
    let resp = create_router(state.clone())
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// A completed run, `age` hours old.
async fn seed_run(pool: &PgPool, age: i32) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded, completed_at) \
         VALUES ($1, 1, FALSE, now() - make_interval(hours => $2))",
    )
    .bind(id)
    .bind(age)
    .execute(pool)
    .await
    .expect("seed run");
    id
}

async fn seed_neighborhood(pool: &PgPool, run: Uuid, members: &[Uuid]) -> Uuid {
    let theme: Uuid =
        sqlx::query_scalar("INSERT INTO claim_themes (label) VALUES ('gnh theme') RETURNING id")
            .fetch_one(pool)
            .await
            .expect("seed theme");
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_neighborhoods (id, run_id, theme_id, label, size) \
         VALUES ($1, $2, $3, 'neighborhood-0', 7)",
    )
    .bind(id)
    .bind(run)
    .bind(theme)
    .execute(pool)
    .await
    .expect("seed neighborhood");
    for claim in members {
        sqlx::query(
            "INSERT INTO claim_neighborhood_membership (run_id, claim_id, neighborhood_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(run)
        .bind(claim)
        .bind(id)
        .execute(pool)
        .await
        .expect("seed membership");
    }
    id
}

const MODES: [&str; 3] = ["", "?mode=compound", "?mode=atomic"];

fn expand(id: Uuid, mode: &str) -> String {
    format!("/api/v1/graph/neighborhoods/{id}/expand{mode}")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_neighborhood_the_caller_cannot_read_answers_404(pool: PgPool) {
    let (outsider, mine) = seed_agent_with_group(&pool, "gnh-mine").await;
    let (owner, theirs) = seed_agent_with_group(&pool, "gnh-theirs").await;
    let hidden = seed_group_claim(&pool, owner, theirs, "gnh hidden").await;
    let hidden_too = seed_group_claim(&pool, owner, theirs, "gnh hidden in mixed").await;
    let public = seed_public_claim(&pool, owner, "gnh public").await;
    let own = seed_group_claim(&pool, outsider, mine, "gnh own").await;
    let past = seed_public_claim(&pool, owner, "gnh public of an earlier run").await;

    let state = app_role_state(&pool).await;
    // Before any run completes every id is unknown.
    let no_run = get(&state, outsider, &expand(Uuid::new_v4(), "")).await;

    let earlier = seed_run(&pool, 5).await;
    let latest = seed_run(&pool, 1).await;
    let stale = seed_neighborhood(&pool, earlier, &[past]).await;
    let sealed = seed_neighborhood(&pool, latest, &[hidden]).await;
    let mixed = seed_neighborhood(&pool, latest, &[hidden_too, public]).await;
    let owned = seed_neighborhood(&pool, latest, &[own]).await;

    for mode in MODES {
        let unknown = get(&state, outsider, &expand(Uuid::new_v4(), mode)).await;
        assert_eq!(unknown.0, StatusCode::NOT_FOUND, "{unknown:?}");
        assert_eq!(unknown, no_run);
        for (id, what) in [(sealed, "unreadable"), (stale, "of an earlier run")] {
            let answer = get(&state, outsider, &expand(id, mode)).await;
            assert_eq!(answer, unknown, "a neighbourhood {what}, mode {mode:?}");
        }

        // Readable through one member: served, with that member alone.
        for (agent, id, members) in [
            (outsider, mixed, vec![public]),
            (outsider, owned, vec![own]),
            (owner, sealed, vec![hidden]),
        ] {
            let (status, _, body) = get(&state, agent, &expand(id, mode)).await;
            assert_eq!(status, StatusCode::OK, "mode {mode:?}: {body}");
            let body: serde_json::Value = serde_json::from_str(&body).expect("json");
            let nodes: Vec<Uuid> = body["nodes"]
                .as_array()
                .expect("nodes")
                .iter()
                .map(|n| n["id"].as_str().expect("id").parse().expect("uuid"))
                .collect();
            assert_eq!(nodes, members, "mode {mode:?}");
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_claim_has_the_same_neighborhood_answers_as_an_unknown_one(pool: PgPool) {
    let (outsider, _) = seed_agent_with_group(&pool, "gnh-c-mine").await;
    let (owner, theirs) = seed_agent_with_group(&pool, "gnh-c-theirs").await;
    let hidden = seed_group_claim(&pool, owner, theirs, "gnh hidden centre").await;
    let neighbour = seed_public_claim(&pool, owner, "gnh public neighbour").await;
    viewer_fixture::seed_edge(&pool, hidden, neighbour).await;
    let state = app_role_state(&pool).await;

    for route in ["compound_neighborhood", "neighborhood"] {
        let unknown_id = Uuid::new_v4();
        let uri = |id: Uuid| format!("/api/v1/claims/{id}/{route}");
        let hidden_answer = get(&state, outsider, &uri(hidden)).await;
        let unknown = get(&state, outsider, &uri(unknown_id)).await;
        // The answer may echo the id the caller sent.
        let echo = |body: &str, id: Uuid| body.replace(&id.to_string(), "ID");
        assert_eq!(hidden_answer.0, unknown.0, "{route}");
        assert_eq!(
            echo(&hidden_answer.2, hidden),
            echo(&unknown.2, unknown_id),
            "{route}"
        );
        let (status, _, body) = get(&state, owner, &uri(hidden)).await;
        assert_eq!(status, StatusCode::OK, "{route}: {body}");
        assert!(
            body.contains(&neighbour.to_string()),
            "CALIBRATION: the owner sees the neighbour on {route}: {body}"
        );
    }
}
