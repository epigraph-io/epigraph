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
use viewer_fixture::{scoped_pool, seed_agent_with_group, seed_group_claim};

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
    assert!(since.get("caught_up").is_none(), "{since}");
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

/// `event_type` and `group_id` reach the log read, a hidden event is neither
/// served nor named, a stranger's group is a 403, and `caught_up` is the
/// repository's answer: `false` on the empty page that spent its scan budget.
#[sqlx::test(migrations = "../../migrations")]
async fn after_applies_the_filters_and_reports_caught_up(pool: PgPool) {
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(scoped_pool(&pool).await);
    let (me, g) = seed_agent_with_group(&pool, "evafter-me").await;
    let (other, h) = seed_agent_with_group(&pool, "evafter-other").await;
    let mine = seed_group_claim(&pool, me, g, "evafter claim of G").await;
    let theirs = seed_group_claim(&pool, other, h, "evafter claim of H").await;

    // One transaction, so all of it is released together.
    let mut tx = pool.begin().await.expect("begin");
    let mut seeded = Vec::new();
    for (event_type, payload) in [
        ("evafter.a", json!({ "claim_id": mine })),
        ("evafter.a", json!({ "claim_id": theirs })),
        ("evafter.a", json!({ "note": "names no claim" })),
        ("evafter.b", json!({ "claim_id": mine })),
    ] {
        seeded.push(
            EventRepository::insert_on(&mut *tx, event_type, Some(other), &payload)
                .await
                .expect("insert"),
        );
    }
    sqlx::query(
        "INSERT INTO events (event_type, actor_id, payload, graph_version) \
         SELECT 'evafter.noise', $1, '{}', nextval('events_graph_version_seq') \
         FROM generate_series(1, $2::bigint)",
    )
    .bind(other)
    .bind(EventRepository::LOG_SCAN_BUDGET)
    .execute(&mut *tx)
    .await
    .expect("noise");
    tx.commit().await.expect("commit");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let (status, body) = get(&state, me, "after=start&limit=1").await;
        assert_eq!(status, 200, "{body}");
        if body["events"].as_array().is_some_and(|e| !e.is_empty()) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "never released");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    for (filter, expected) in [
        (format!("group_id={g}"), vec![seeded[0], seeded[3]]),
        (
            "event_type=evafter.a".to_string(),
            vec![seeded[0], seeded[2]],
        ),
        ("event_type=evafter.b".to_string(), vec![seeded[3]]),
        (
            format!("event_type=evafter.a&group_id={g}"),
            vec![seeded[0]],
        ),
    ] {
        let (status, first) = get(&state, me, &format!("after=start&{filter}")).await;
        assert_eq!(status, 200, "{filter}: {first}");
        let served: Vec<Uuid> = first["events"]
            .as_array()
            .expect("events")
            .iter()
            .map(|e| e["id"].as_str().expect("id").parse().expect("uuid"))
            .collect();
        assert_eq!(served, expected, "{filter}");
        assert_eq!(first["caught_up"], false, "{filter}: {first}");
        assert!(
            !first.to_string().contains(&theirs.to_string()),
            "{filter}: {first}"
        );

        let next = first["next_cursor"].as_str().expect("cursor");
        let (status, rest) = get(&state, me, &format!("after={next}&{filter}")).await;
        assert_eq!(status, 200, "{filter}: {rest}");
        assert_eq!(rest["events"], json!([]), "{filter}");
        assert_eq!(rest["caught_up"], true, "{filter}: {rest}");
    }

    let (status, body) = get(&state, me, &format!("after=start&group_id={h}")).await;
    assert_eq!(status, 403, "{body}");
    assert!(!body.to_string().contains(&theirs.to_string()), "{body}");
}
