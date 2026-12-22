#![cfg(feature = "db")]
//! `GET /api/v1/events?after=` (backlog 5dbfa597): the wire half of the
//! exactly-once cursor. Its delivery guarantee under concurrent writers is
//! pinned on the shared repository function through the MCP tool
//! (`epigraph-mcp/tests/list_events_cursor.rs`).

mod viewer_fixture;

use axum::extract::{Query, State};
use axum::response::IntoResponse;
use axum::Json;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::events::{list_events, EventFilter};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::EventRepository;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{scoped_pool, seed_agent_with_group};

/// The handler on a query string, parsed as the router parses it.
async fn get(state: &AppState, caller: Uuid, query: &str) -> (u16, Value) {
    let uri: axum::http::Uri = format!("/api/v1/events?{query}").parse().expect("uri");
    let viewer = Viewer::resolve(&state.db_pool, caller)
        .await
        .expect("resolve");
    let filter: Query<EventFilter> = Query::try_from_uri(&uri).expect("query");
    match list_events(State(state.clone()), ViewerExtractor(viewer), filter).await {
        Ok(Json(body)) => (200, serde_json::to_value(body).expect("body")),
        Err(e) => {
            let response = e.into_response();
            let status = response.status().as_u16();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .expect("body");
            (status, serde_json::from_slice(&bytes).expect("json"))
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn after_pages_the_log_once_and_refuses_the_other_positions(pool: PgPool) {
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(scoped_pool(&pool).await);
    let (agent, _g) = seed_agent_with_group(&pool, "evafter-rest").await;
    let mut expected = Vec::new();
    for n in 0..5 {
        expected.push(
            EventRepository::insert(&pool, "evafter.t", Some(agent), &json!({ "n": n }))
                .await
                .expect("insert"),
        );
    }

    // The horizon is cluster-wide: a test beside this one can hold it back.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut served: Vec<Uuid> = Vec::new();
    let mut after = "start".to_string();
    while served.len() < expected.len() {
        let (status, body) = get(
            &state,
            agent,
            &format!("event_type=evafter.t&limit=2&after={after}"),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let events = body["events"].as_array().expect("events");
        assert!(events.len() <= 2, "{body}");
        served.extend(
            events
                .iter()
                .map(|e| e["id"].as_str().expect("id").parse::<Uuid>().expect("uuid")),
        );
        after = body["next_cursor"]
            .as_str()
            .unwrap_or_else(|| panic!("next_cursor must be a string: {body}"))
            .to_string();
        assert!(std::time::Instant::now() < deadline, "served {served:?}");
    }
    assert_eq!(served, expected);

    // `since` keeps its object cursor, and no cursor keeps null.
    let (_, since) = get(&state, agent, "since=1970-01-01T00:00:00Z&limit=1").await;
    assert!(since["next_cursor"]["after_id"].is_string(), "{since}");
    let (_, newest) = get(&state, agent, "limit=1").await;
    assert!(newest["next_cursor"].is_null(), "{newest}");

    let ahead = format!("e1.{}.1.{}", u64::MAX, Uuid::nil().simple());
    for query in [
        "after=nonsense".to_string(),
        format!("after={ahead}"),
        "after=start&since=1970-01-01T00:00:00Z".to_string(),
        "after=start&offset=1".to_string(),
    ] {
        let (status, body) = get(&state, agent, &query).await;
        assert_eq!(status, 400, "{query}: {body}");
        assert!(body.to_string().contains("after"), "{query}: {body}");
    }
}
