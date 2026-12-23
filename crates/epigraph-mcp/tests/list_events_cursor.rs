//! MCP `list_events`' cursor and group filter (backlog 5dbfa597).
//!
//! The item: "a bridge that polls it cannot resume after a restart without
//! missing or replaying events". These arms build the parameters from JSON, the
//! way a client sends them, so they measure the tool's wire behaviour: a build
//! whose `ListEventsParams` lacks a field silently drops it, and the arm fails
//! at run time instead of not compiling.
//!
//! What they pin:
//! * paging with `since` / `after_id` and the returned `next_cursor` serves
//!   every committed event once, in order, through a block of events that
//!   share one `created_at` and pages smaller than the total;
//! * the cursor's documented limit under concurrent writes: an event committed
//!   AFTER a later-started one is behind a cursor that moved past it, and the
//!   documented overlap re-read (`since - SINCE_OVERLAP_SECS`, deduped by id)
//!   delivers it once. This is the half of 5dbfa597 still open: a
//!   commit-ordered cursor needs a schema change;
//! * `group_id` narrows to the caller's group and refuses a stranger's.

mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use common::{build_test_server, first_text};
use epigraph_db::visibility::Viewer;
use epigraph_db::EventRepository;
use epigraph_mcp::types::ListEventsParams;
use epigraph_mcp::{tools, EpiGraphMcpFull};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::HashSet;
use uuid::Uuid;

fn params(v: Value) -> ListEventsParams {
    serde_json::from_value(v).expect("ListEventsParams from JSON")
}

async fn page(server: &EpiGraphMcpFull, viewer: &Viewer, v: Value) -> Value {
    let out = tools::events::list_events(server, viewer, params(v))
        .await
        .expect("list_events");
    first_text(&out)
}

fn ids(body: &Value) -> Vec<Uuid> {
    body["events"]
        .as_array()
        .expect("events array")
        .iter()
        .map(|e| e["id"].as_str().expect("id").parse().expect("uuid"))
        .collect()
}

/// Page from `cursor` until a page comes back shorter than `limit`; return
/// every id served (in order, duplicates kept) and the final cursor.
async fn drain(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    actor: Uuid,
    mut cursor: Value,
    limit: usize,
) -> (Vec<Uuid>, Value) {
    let mut served = Vec::new();
    for _ in 0..50 {
        let mut req = json!({ "actor_id": actor, "limit": limit, "since": cursor["since"] });
        if !cursor["after_id"].is_null() {
            req["after_id"] = cursor["after_id"].clone();
        }
        let body = page(server, viewer, req).await;
        let got = ids(&body);
        served.extend(&got);
        let next = body["next_cursor"].clone();
        assert!(
            next.is_object(),
            "a cursor request must return next_cursor {{since, after_id}}. Got {body}"
        );
        cursor = next;
        if got.len() < limit {
            return (served, cursor);
        }
    }
    panic!("the cursor never drained: it is not advancing. Served {served:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn paging_with_the_cursor_serves_every_event_once_in_order(pool: PgPool) {
    let server = build_test_server(pool.clone());
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "evcur-pager").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");

    // Three events in one transaction share one `created_at` (`NOW()`): a page
    // boundary falls inside that block with limit 2, which `since` alone cannot
    // page through.
    let mut expected = Vec::new();
    for n in 0..2 {
        expected.push(
            EventRepository::insert(&pool, "evcur.single", Some(agent), &json!({ "n": n }))
                .await
                .expect("insert"),
        );
    }
    let mut tx = pool.begin().await.expect("begin");
    let mut block = Vec::new();
    for n in 0..3 {
        block.push(
            EventRepository::insert_on(&mut *tx, "evcur.block", Some(agent), &json!({ "b": n }))
                .await
                .expect("insert in block"),
        );
    }
    tx.commit().await.expect("commit block");
    block.sort();
    expected.extend(block);
    for n in 2..4 {
        expected.push(
            EventRepository::insert(&pool, "evcur.single", Some(agent), &json!({ "n": n }))
                .await
                .expect("insert"),
        );
    }

    let start = json!({ "since": "1970-01-01T00:00:00Z", "after_id": null });
    let (served, end) = drain(&server, &viewer, agent, start, 2).await;
    assert_eq!(
        served, expected,
        "every event once, oldest first (the block in id order), across pages of 2"
    );

    // Resuming from the final cursor (a restart) replays nothing.
    let (again, _) = drain(&server, &viewer, agent, end.clone(), 2).await;
    assert!(again.is_empty(), "a resumed cursor replayed {again:?}");

    // One more event: the resumed cursor serves exactly it.
    let late = EventRepository::insert(&pool, "evcur.single", Some(agent), &json!({ "n": 9 }))
        .await
        .expect("insert");
    let (after_restart, _) = drain(&server, &viewer, agent, end, 2).await;
    assert_eq!(after_restart, vec![late]);

    // The codec's one refusal, on this transport too.
    let err = tools::events::list_events(
        &server,
        &viewer,
        params(json!({ "after_id": Uuid::new_v4() })),
    )
    .await
    .expect_err("after_id without since must be refused");
    assert!(
        err.message.contains("after_id is a tiebreaker for since"),
        "got {err:?}"
    );
}

/// The cursor is NOT commit-ordered, and this arm pins what that means and
/// the documented recovery, with a deterministic two-connection interleave.
#[sqlx::test(migrations = "../../migrations")]
async fn a_late_commit_is_recovered_by_the_documented_overlap_reread(pool: PgPool) {
    let server = build_test_server(pool.clone());
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "evcur-race").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");

    // A starts first (its `created_at` is its transaction start) and commits last.
    let mut a = pool.begin().await.expect("begin A");
    let early = EventRepository::insert_on(&mut *a, "evcur.race", Some(agent), &json!({"w": "A"}))
        .await
        .expect("insert A");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let later = EventRepository::insert(&pool, "evcur.race", Some(agent), &json!({"w": "B"}))
        .await
        .expect("insert B");

    let start = json!({ "since": "1970-01-01T00:00:00Z", "after_id": null });
    let (first, cursor) = drain(&server, &viewer, agent, start, 10).await;
    assert_eq!(first, vec![later], "only B is committed at the first poll");

    a.commit().await.expect("commit A");

    // The strict cursor has moved past A's `created_at`: A is behind it.
    let (strict, _) = drain(&server, &viewer, agent, cursor.clone(), 10).await;
    assert!(
        strict.is_empty(),
        "the strict cursor is not commit-ordered and does not see A (the open half of \
         5dbfa597); if this now serves A, the cursor became commit-ordered and this arm \
         and the docs should say so. Got {strict:?}"
    );

    // The documented recovery: re-read SINCE_OVERLAP_SECS behind the cursor
    // and dedupe by id. A is delivered once and B is not delivered twice.
    let since: chrono::DateTime<chrono::Utc> = cursor["since"]
        .as_str()
        .expect("since")
        .parse()
        .expect("rfc3339");
    let back = since
        - chrono::Duration::seconds(
            i64::try_from(epigraph_db::EventCursor::SINCE_OVERLAP_SECS).expect("fits"),
        );
    let (overlap, _) = drain(
        &server,
        &viewer,
        agent,
        json!({ "since": back.to_rfc3339(), "after_id": null }),
        10,
    )
    .await;
    let mut delivered: HashSet<Uuid> = first.into_iter().collect();
    let fresh: Vec<Uuid> = overlap
        .into_iter()
        .filter(|id| delivered.insert(*id))
        .collect();
    assert_eq!(fresh, vec![early], "the overlap re-read delivers A once");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_group_filter_narrows_to_the_callers_group_and_refuses_a_strangers(pool: PgPool) {
    let server = build_test_server(pool.clone());
    let (owner, g) = fixture::seed_agent_with_group(&pool, "evcur-owner").await;
    let (stranger, _sg) = fixture::seed_agent_with_group(&pool, "evcur-stranger").await;
    let in_g = fixture::seed_group_claim(&pool, owner, g, "evcur group claim").await;

    let names_g =
        EventRepository::insert(&pool, "evcur.g", Some(owner), &json!({"claim_id": in_g}))
            .await
            .expect("insert");
    let names_nothing =
        EventRepository::insert(&pool, "evcur.none", Some(owner), &json!({"note": "none"}))
            .await
            .expect("insert");

    let owner_viewer = Viewer::resolve(&pool, owner).await.expect("resolve owner");
    let all = ids(&page(&server, &owner_viewer, json!({ "limit": 100 })).await);
    assert!(
        all.contains(&names_g) && all.contains(&names_nothing),
        "CALIBRATION: unfiltered, the owner sees both. Got {all:?}"
    );
    let filtered = ids(&page(
        &server,
        &owner_viewer,
        json!({ "group_id": g, "limit": 100 }),
    )
    .await);
    assert_eq!(
        filtered,
        vec![names_g],
        "group_id = G keeps only the event naming G's claim"
    );

    let stranger_viewer = Viewer::resolve(&pool, stranger).await.expect("resolve");
    let err = tools::events::list_events(
        &server,
        &stranger_viewer,
        params(json!({ "group_id": g, "limit": 100 })),
    )
    .await
    .expect_err("a stranger's group filter must be refused");
    assert!(
        err.message.contains("is not one of your groups")
            && !err.message.contains(&in_g.to_string()),
        "the refusal must be the designed text and name no claim. Got {err:?}"
    );
}

/// Migration 450: an event about a private agent -> agent link, which names no
/// claim, is served to a member of the link's group and not to a stranger; the
/// group filter does not bring it back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_links_event_is_served_to_its_group_only(pool: PgPool) {
    let server = build_test_server(pool.clone());
    let (member, g) = fixture::seed_agent_with_group(&pool, "evedge-member").await;
    let (stranger, h) = fixture::seed_agent_with_group(&pool, "evedge-stranger").await;
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, 'agent', $2, 'agent', 'relates_to', 'group', $3) RETURNING id",
    )
    .bind(member)
    .bind(stranger)
    .bind(g)
    .fetch_one(&pool)
    .await
    .expect("seed the link");
    let mut expected = Vec::new();
    for event_type in ["edge.added", "edge.deleted"] {
        expected.push(
            EventRepository::insert(&pool, event_type, None, &json!({ "edge_id": edge }))
                .await
                .expect("insert"),
        );
    }
    let start = json!({ "since": "1970-01-01T00:00:00Z", "limit": 500 });
    let m = Viewer::resolve(&pool, member).await.expect("resolve");
    let s = Viewer::resolve(&pool, stranger).await.expect("resolve");
    let served = ids(&page(&server, &m, start.clone()).await);
    assert!(expected.iter().all(|e| served.contains(e)), "the member");
    let mut in_h = start.clone();
    in_h["group_id"] = json!(h);
    for request in [start, in_h] {
        let served = ids(&page(&server, &s, request).await);
        assert!(!expected.iter().any(|e| served.contains(e)), "a stranger");
    }
}
