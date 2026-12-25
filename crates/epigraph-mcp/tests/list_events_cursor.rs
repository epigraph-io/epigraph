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
//! * an event committed AFTER a later-started one is behind a `since` cursor
//!   that moved past it (the documented overlap re-read recovers it), and the
//!   `after` cursor (migration 499) serves it once with no re-read;
//! * `after` serves every committed event exactly once while writers of mixed
//!   length, some of which roll back, run beside the poller;
//! * an `after` page that ends on events the caller may not read moves past
//!   them and names none of them; a cursor the server did not issue is refused;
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

/// The two cursors under one deterministic two-connection interleave: `since`
/// is not commit-ordered and misses the late commit; `after` serves it once.
#[sqlx::test(migrations = "../../migrations")]
async fn a_late_commit_is_missed_by_since_and_served_once_by_after(pool: PgPool) {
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

    // `after` withholds B while the older A is open: serving it would move the
    // cursor past A.
    let mut follower = Follower::new(agent, 10);
    follower.poll(&server, &viewer).await;
    assert!(
        follower.served.is_empty(),
        "A is open, so B must wait. Got {:?}",
        follower.served
    );

    a.commit().await.expect("commit A");

    // `after`, with no re-read: A, then B, once each.
    follower.poll_until(&server, &viewer, 2).await;
    follower.poll(&server, &viewer).await;
    assert_eq!(
        follower.served,
        vec![early, later],
        "after must serve the late commit and the event it held back, once each"
    );

    // The strict `since` cursor has moved past A's `created_at`.
    let (strict, _) = drain(&server, &viewer, agent, cursor.clone(), 10).await;
    assert!(
        strict.is_empty(),
        "the since cursor is not commit-ordered and does not see A; if this now serves A, \
         its docs should say so. Got {strict:?}"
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

/// A consumer of the `after` cursor: it keeps only the last `next_cursor`.
struct Follower {
    actor: Uuid,
    limit: usize,
    cursor: Value,
    served: Vec<Uuid>,
}

impl Follower {
    fn new(actor: Uuid, limit: usize) -> Self {
        Self {
            actor,
            limit,
            cursor: json!("start"),
            served: Vec::new(),
        }
    }

    /// One page; how many events it held.
    async fn poll(&mut self, server: &EpiGraphMcpFull, viewer: &Viewer) -> usize {
        let body = page(
            server,
            viewer,
            json!({ "actor_id": self.actor, "limit": self.limit, "after": self.cursor }),
        )
        .await;
        let got = ids(&body);
        self.cursor = body["next_cursor"].clone();
        assert!(
            self.cursor.is_string(),
            "an after request must return an opaque string next_cursor. Got {body}"
        );
        self.served.extend(&got);
        got.len()
    }

    /// Poll until `n` events were served. The horizon is cluster-wide, so a
    /// write transaction of a test running beside this one in another database
    /// can hold the feed back: wait for it, bounded.
    async fn poll_until(&mut self, server: &EpiGraphMcpFull, viewer: &Viewer, n: usize) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while self.served.len() < n {
            if self.poll(server, viewer).await == 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "served {} of {n} events after 60 s: {:?}",
                    self.served.len(),
                    self.served
                );
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
    }
}

/// The item's acceptance line: "a consumer can page all events after a cursor
/// exactly once under concurrent writes".
#[sqlx::test(migrations = "../../migrations")]
async fn after_serves_every_event_exactly_once_under_concurrent_writes(pool: PgPool) {
    const WRITERS: u64 = 4;
    const TXS: u64 = 12;

    let server = build_test_server(pool.clone());
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "evcur-storm").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");

    let mut writers = tokio::task::JoinSet::new();
    for w in 0..WRITERS {
        let pool = pool.clone();
        writers.spawn(async move {
            let mut committed = Vec::new();
            for t in 0..TXS {
                let mut tx = pool.begin().await.expect("begin");
                let mut mine = Vec::new();
                for n in 0..=(w + t) % 3 {
                    mine.push(
                        EventRepository::insert_on(
                            &mut *tx,
                            "evcur.storm",
                            Some(agent),
                            &json!({ "w": w, "t": t, "n": n }),
                        )
                        .await
                        .expect("insert"),
                    );
                    // Writer 0 holds its transactions open longest, so the
                    // others start later and commit first.
                    let ms = if w == 0 { 25 } else { 1 + (w * 5 + t * 3) % 7 };
                    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                }
                if (w + t) % 5 == 4 {
                    tx.rollback().await.expect("rollback");
                } else {
                    tx.commit().await.expect("commit");
                    committed.extend(mine);
                }
            }
            committed
        });
    }

    let mut follower = Follower::new(agent, 3);
    let mut committed = HashSet::new();
    let mut polls_beside_writers = 0;
    while !writers.is_empty() {
        follower.poll(&server, &viewer).await;
        polls_beside_writers += 1;
        while let Some(done) = writers.try_join_next() {
            committed.extend(done.expect("writer"));
        }
    }
    let served_beside_writers = follower.served.len();
    follower.poll_until(&server, &viewer, committed.len()).await;
    // Anything extra would be a duplicate or a rolled-back event.
    follower.poll(&server, &viewer).await;

    assert!(
        polls_beside_writers > 5,
        "CALIBRATION: the poller must run beside the writers, polled {polls_beside_writers}"
    );
    let distinct: HashSet<Uuid> = follower.served.iter().copied().collect();
    assert_eq!(
        distinct.len(),
        follower.served.len(),
        "an event was served twice ({served_beside_writers} served beside the writers)"
    );
    assert_eq!(distinct, committed, "served must equal committed");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_after_page_moves_past_hidden_events_and_names_none_of_them(pool: PgPool) {
    let server = build_test_server(pool.clone());
    let (member, g) = fixture::seed_agent_with_group(&pool, "evcur-member").await;
    let (other, h) = fixture::seed_agent_with_group(&pool, "evcur-other").await;
    let in_g = fixture::seed_group_claim(&pool, member, g, "evcur after claim of G").await;
    let in_h = fixture::seed_group_claim(&pool, other, h, "evcur after claim of H").await;

    let mut seeded = Vec::new();
    for payload in [
        json!({ "claim_id": in_g }),
        json!({ "claim_id": in_g, "related": [in_h] }),
        json!({ "claim_id": in_h }),
    ] {
        seeded.push(
            EventRepository::insert(&pool, "evcur.after", Some(other), &payload)
                .await
                .expect("insert"),
        );
    }

    // Read once the horizon has passed all three: H's own member sees the last.
    let other_viewer = Viewer::resolve(&pool, other).await.expect("resolve other");
    Follower::new(other, 10)
        .poll_until(&server, &other_viewer, 1)
        .await;

    let member_viewer = Viewer::resolve(&pool, member).await.expect("resolve");
    for filter in [json!({}), json!({ "group_id": g })] {
        let ask = |after: Value| {
            let mut req = json!({ "event_type": "evcur.after", "limit": 10, "after": after });
            req.as_object_mut()
                .expect("object")
                .extend(filter.as_object().expect("object").clone());
            req
        };
        let body = page(&server, &member_viewer, ask(json!("start"))).await;
        assert_eq!(
            ids(&body),
            vec![seeded[0]],
            "{filter}: only the event naming G's claim alone"
        );
        let text = body.to_string();
        for hidden in [in_h, seeded[1], seeded[2]] {
            assert!(
                !text.contains(&hidden.to_string()) && !text.contains(&hidden.simple().to_string()),
                "{filter}: the page or its cursor names a hidden id {hidden}: {text}"
            );
        }
        assert_eq!(body["caught_up"], true, "{filter}: {body}");
        // The short page moved to the end of the log, where `now` also points,
        // so the hidden events are not scanned again.
        let now = page(&server, &member_viewer, ask(json!("now"))).await;
        assert!(ids(&now).is_empty(), "now serves nothing: {now}");
        assert_eq!(body["next_cursor"], now["next_cursor"], "{filter}");
        assert_eq!(now["caught_up"], true, "{filter}: {now}");
    }

    // What comes after `now` is served from it.
    let now = page(&server, &member_viewer, json!({ "after": "now" })).await;
    let next = EventRepository::insert(&pool, "evcur.after", Some(member), &json!({ "n": 4 }))
        .await
        .expect("insert");
    let mut follower = Follower::new(member, 10);
    follower.cursor = now["next_cursor"].clone();
    follower.poll_until(&server, &member_viewer, 1).await;
    assert_eq!(follower.served, vec![next]);
}

/// A page that spent its scan budget on events the filter drops is empty, says
/// it has not caught up, and its cursor leads to the event behind them.
#[sqlx::test(migrations = "../../migrations")]
async fn an_empty_after_page_that_is_not_caught_up_leads_to_the_next_event(pool: PgPool) {
    let server = build_test_server(pool.clone());
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "evcur-budget").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    // One transaction, so all of it is released together.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "INSERT INTO events (event_type, actor_id, payload, graph_version) \
         SELECT 'evcur.noise', $1, '{}', nextval('events_graph_version_seq') \
         FROM generate_series(1, $2::bigint)",
    )
    .bind(agent)
    .bind(EventRepository::LOG_SCAN_BUDGET)
    .execute(&mut *tx)
    .await
    .expect("noise");
    let wanted = EventRepository::insert_on(&mut *tx, "evcur.wanted", Some(agent), &json!({}))
        .await
        .expect("insert");
    tx.commit().await.expect("commit");
    Follower::new(agent, 1)
        .poll_until(&server, &viewer, 1)
        .await;

    let ask = |after: Value| json!({ "event_type": "evcur.wanted", "limit": 5, "after": after });
    let first = page(&server, &viewer, ask(json!("start"))).await;
    assert!(ids(&first).is_empty(), "{first}");
    assert_eq!(first["caught_up"], false, "{first}");
    let second = page(&server, &viewer, ask(first["next_cursor"].clone())).await;
    assert_eq!(ids(&second), vec![wanted], "{second}");
    assert_eq!(second["caught_up"], true, "{second}");

    // The other views have no such answer, and do not pretend to.
    for other in [json!({}), json!({ "since": "1970-01-01T00:00:00Z" })] {
        let body = page(&server, &viewer, other).await;
        assert!(body.get("caught_up").is_none(), "{body}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_after_cursor_the_server_did_not_issue_is_refused(pool: PgPool) {
    let server = build_test_server(pool.clone());
    let (agent, g) = fixture::seed_agent_with_group(&pool, "evcur-refuse").await;
    let (_, strangers) = fixture::seed_agent_with_group(&pool, "evcur-refuse-other").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    let ahead = format!("e1.{}.1.{}", u64::MAX, Uuid::nil().simple());

    for (request, says) in [
        (json!({ "after": "" }), "after must be"),
        (json!({ "after": "START" }), "after must be"),
        (json!({ "after": "e1.1.1" }), "after must be"),
        (
            json!({ "after": format!("e1.+1.1.{}", Uuid::nil().simple()) }),
            "after must be",
        ),
        (
            json!({ "after": format!("e2.1.1.{}", Uuid::nil().simple()) }),
            "after must be",
        ),
        (json!({ "after": ahead }), "did not issue it"),
        (
            json!({ "after": "start", "since": "1970-01-01T00:00:00Z" }),
            "cannot be combined",
        ),
        (
            json!({ "after": "start", "group_id": strangers }),
            "is not one of your groups",
        ),
        (
            json!({ "after": "now", "group_id": strangers }),
            "is not one of your groups",
        ),
    ] {
        let err = tools::events::list_events(&server, &viewer, params(request.clone()))
            .await
            .expect_err(&format!("{request} must be refused"));
        assert!(err.message.contains(says), "{request}: got {err:?}");
    }
    // CALIBRATION: the same shapes, valid, are served.
    page(&server, &viewer, json!({ "after": "start", "group_id": g })).await;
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
