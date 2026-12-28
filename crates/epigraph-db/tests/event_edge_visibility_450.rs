//! Migration 450, the event half: `EventRepository::list_query` returns an
//! event about an edge only to a viewer who may read that edge.
//!
//! The filter used to ask only about the CLAIMS a payload names, so an event
//! about a private link with no claim end (agent to agent) reached every
//! reader. Every hiding arm here is paired with the member who must still
//! receive the same event: a filter that returned nothing would pass the first
//! half alone.
//!
//! The event reads run as the production readers do, on an `epigraph_app`
//! connection stamped with the viewer (538 gives `events` row security); the
//! webhook half (`hidden_edge_ids`) runs on an unstamped one, where a filter
//! that read `edges` directly could not tell a hidden edge from a missing one.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{
    EdgeRepository, EventQuery, EventRepository, ScopedPool, SessionGucMode, Viewer,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::HashSet;
use uuid::Uuid;

/// An agent -> agent edge, private to `owner` (and `co`) when given.
async fn link(
    pool: &PgPool,
    (source, target): (Uuid, Uuid),
    owner: Option<Uuid>,
    co: Option<Uuid>,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, co_owner_group_id) \
         VALUES ($1, 'agent', $2, 'agent', 'relates_to', \
                 CASE WHEN $3::uuid IS NULL THEN 'public' ELSE 'group' END, \
                 COALESCE($3, '00000000-0000-0000-0000-000000000000'::uuid), $4) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(owner)
    .bind(co)
    .fetch_one(pool)
    .await
    .expect("seed an agent -> agent edge")
}

async fn event(pool: &PgPool, event_type: &str, payload: Value) -> Uuid {
    EventRepository::insert(pool, event_type, None, &payload)
        .await
        .expect("seed event")
}

/// The four edge events, with the payloads their emitters write.
async fn edge_events(pool: &PgPool, edge: Uuid, source: Uuid, target: Uuid) -> HashSet<Uuid> {
    let full = json!({
        "edge_id": edge, "source_id": source, "source_type": "agent",
        "target_id": target, "target_type": "agent", "relationship": "relates_to",
    });
    HashSet::from([
        event(pool, "edge.added", full.clone()).await,
        event(pool, "edge.updated", full).await,
        event(
            pool,
            "edge.retired",
            json!({ "edge_id": edge, "valid_to": "2026-01-01T00:00:00Z" }),
        )
        .await,
        event(pool, "edge.deleted", json!({ "edge_id": edge })).await,
    ])
}

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

async fn listed(app: &ScopedPool, viewer: &Viewer, group: Option<Uuid>) -> HashSet<Uuid> {
    let query = EventQuery {
        group_id: group,
        limit: 1000,
        ..EventQuery::default()
    };
    let mut read = app.read_as(viewer).await.expect("stamped read");
    let rows = EventRepository::list_query(&mut *read, viewer, &query)
        .await
        .expect("list_query");
    read.commit().await.expect("close the read");
    rows.into_iter().map(|r| r.id).collect()
}

async fn viewer(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("resolve viewer")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_edges_events_reach_its_readers_only(pool: PgPool) {
    let (member, g) = fixture::seed_agent_with_group(&pool, "member").await;
    let (stranger, h) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let private = link(&pool, (member, stranger), Some(g), None).await;
    let public = link(&pool, (stranger, member), None, None).await;
    let hidden = edge_events(&pool, private, member, stranger).await;
    let open = edge_events(&pool, public, stranger, member).await;
    // The rule is about what the payload NAMES, whatever the type.
    let quoted = event(
        &pool,
        "note.taken",
        json!({ "text": format!("see {private}") }),
    )
    .await;

    let app = app_scoped(&pool).await;
    let for_stranger = listed(&app, &viewer(&pool, stranger).await, None).await;
    assert!(
        for_stranger.is_disjoint(&hidden) && !for_stranger.contains(&quoted),
        "a stranger must receive no event of the private edge"
    );
    assert!(for_stranger.is_superset(&open), "a public edge's stay open");

    let for_member = listed(&app, &viewer(&pool, member).await, None).await;
    assert!(
        for_member.is_superset(&hidden),
        "the member receives all four"
    );
    assert!(for_member.contains(&quoted) && for_member.is_superset(&open));

    // `list` is the same query. On an unstamped connection the row policy
    // hides the private edge's events from its member too.
    let unstamped = fixture::downgraded_pool(&pool, "epigraph_app").await;
    for agent in [stranger, member] {
        let reader = viewer(&pool, agent).await;
        let ids: HashSet<Uuid> = EventRepository::list(&unstamped, &reader, None, None, None, 1000)
            .await
            .expect("list")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert!(ids.is_disjoint(&hidden) && ids.is_superset(&open));
    }

    // The webhook fan-out's half of the rule.
    let asked = [private, public, Uuid::new_v4()];
    for (agent, want) in [
        (stranger, HashSet::from([private])),
        (member, HashSet::new()),
    ] {
        let got = EdgeRepository::hidden_edge_ids(&unstamped, &viewer(&pool, agent).await, &asked)
            .await
            .expect("hidden_edge_ids");
        assert_eq!(got, want);
    }

    // The group filter narrows to the group's claims and never past the rule.
    let claim = fixture::seed_public_claim(&pool, stranger, "a claim").await;
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(h)
        .execute(&pool)
        .await
        .expect("H owns the public claim");
    let mixed = event(&pool, "note.taken", json!({ "c": claim, "e": private })).await;
    let plain = event(&pool, "note.taken", json!({ "c": claim })).await;
    let filtered = listed(&app, &viewer(&pool, stranger).await, Some(h)).await;
    assert!(filtered.contains(&plain), "calibration: the filter matches");
    assert!(!filtered.contains(&mixed), "and does not reveal the edge");
}

/// A co-owned edge is read by a member of BOTH groups, so its events are.
#[sqlx::test(migrations = "../../migrations")]
async fn a_co_owned_edges_events_need_both_groups(pool: PgPool) {
    let (a, g) = fixture::seed_agent_with_group(&pool, "agent-g").await;
    let (b, h) = fixture::seed_agent_with_group(&pool, "agent-h").await;
    let (both, _) = fixture::seed_agent_with_group(&pool, "agent-both").await;
    for group in [g, h] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'reader')",
        )
        .bind(group)
        .bind(both)
        .execute(&pool)
        .await
        .expect("seed membership");
    }
    let edge = link(&pool, (a, b), Some(g), Some(h)).await;
    let events = edge_events(&pool, edge, a, b).await;
    let app = app_scoped(&pool).await;
    for one in [a, b] {
        assert!(listed(&app, &viewer(&pool, one).await, None)
            .await
            .is_disjoint(&events));
    }
    assert!(listed(&app, &viewer(&pool, both).await, None)
        .await
        .is_superset(&events));
}

/// `delete_edge` retires the row, so its events stay with the edge's readers.
/// When the row itself is gone nothing says who could read it: hidden from
/// everyone but a maintenance reader, whatever the event type's spelling and
/// even when the edge used to be public.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_event_whose_edge_is_gone_is_hidden(pool: PgPool) {
    let (member, g) = fixture::seed_agent_with_group(&pool, "member").await;
    let (stranger, _h) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let edge = link(&pool, (member, stranger), Some(g), None).await;
    let open = link(&pool, (stranger, member), None, None).await;
    let mut events = edge_events(&pool, edge, member, stranger).await;
    for (spelling, payload) in [
        (" Edge.Deleted", json!({ "edge_id": edge })),
        // Every whitespace `epigraph_event_type_norm` trims, not the space alone.
        ("\tedge.deleted", json!({ "edge_id": edge })),
        ("\nedge.deleted", json!({ "edge_id": edge })),
        ("\u{a0}edge.deleted\r\n", json!({ "edge_id": edge })),
        (
            "EDGE.ADDED",
            json!({ "edge_id": edge, "source_id": member }),
        ),
    ] {
        events.insert(event(&pool, spelling, payload).await);
    }
    let public_events = edge_events(&pool, open, stranger, member).await;
    // Never an edge's: no usable `edge_id` at all.
    let shapeless: HashSet<Uuid> = HashSet::from([
        event(&pool, "edge.added", json!({ "source_id": member })).await,
        event(&pool, "edge.added", json!({ "edge_id": "not a uuid" })).await,
        event(&pool, "edge.added", json!(["edge_id"])).await,
        // Holds a live public edge's id and is not one: the whole value counts.
        event(
            &pool,
            "edge.added",
            json!({ "edge_id": format!("x{open}") }),
        )
        .await,
        event(
            &pool,
            "edge.added",
            json!({ "edge_id": format!("{open}x") }),
        )
        .await,
    ]);
    // And one that only starts like it is not held to the rule.
    let unrelated = event(&pool, "edgecase.found", json!({ "id": Uuid::new_v4() })).await;

    let app = app_scoped(&pool).await;
    let (m, s) = (viewer(&pool, member).await, viewer(&pool, stranger).await);

    // Retired, as the product's delete does: the readers keep the events.
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = ANY($1)")
        .bind(vec![edge, open])
        .execute(&pool)
        .await
        .expect("retire");
    assert!(listed(&app, &m, None).await.is_superset(&events));
    let for_stranger = listed(&app, &s, None).await;
    assert!(for_stranger.is_disjoint(&events));
    assert!(for_stranger.is_superset(&public_events));
    assert!(for_stranger.is_disjoint(&shapeless), "while the edge lives");

    sqlx::query("DELETE FROM edges WHERE id = ANY($1)")
        .bind(vec![edge, open])
        .execute(&pool)
        .await
        .expect("hard delete");
    for v in [&m, &s] {
        let got = listed(&app, v, None).await;
        assert!(got.is_disjoint(&events), "the private edge's are hidden");
        assert!(got.is_disjoint(&public_events), "and the public edge's");
        assert!(got.is_disjoint(&shapeless));
        assert!(got.contains(&unrelated));
    }
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let query = EventQuery {
        limit: 1000,
        ..EventQuery::default()
    };
    let all: HashSet<Uuid> = EventRepository::list_query(&pool, &bypass, &query)
        .await
        .expect("a maintenance reader's list")
        .into_iter()
        .map(|r| r.id)
        .collect();
    assert!(all.is_superset(&events) && all.is_superset(&shapeless));
}

/// A team's events about its own claim edges keep arriving, and keep out the
/// others: the edge between two claims of the group is the group's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_teams_claim_edge_events_still_arrive(pool: PgPool) {
    let (member, g) = fixture::seed_agent_with_group(&pool, "member").await;
    let (stranger, _h) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let c = fixture::seed_group_claim(&pool, member, g, "the team's claim").await;
    let p = fixture::seed_public_claim(&pool, member, "a public claim").await;
    let edge = fixture::seed_edge(&pool, c, p).await;
    let added = event(
        &pool,
        "edge.added",
        json!({ "edge_id": edge, "source_id": c, "target_id": p }),
    )
    .await;
    // Names no claim: only the edge says whose it is.
    let deleted = event(&pool, "edge.deleted", json!({ "edge_id": edge })).await;
    let app = app_scoped(&pool).await;
    let m = viewer(&pool, member).await;
    let got = listed(&app, &m, None).await;
    assert!(got.contains(&added) && got.contains(&deleted));
    assert!(listed(&app, &m, Some(g)).await.contains(&added));
    let got = listed(&app, &viewer(&pool, stranger).await, None).await;
    assert!(!got.contains(&added) && !got.contains(&deleted));
}
