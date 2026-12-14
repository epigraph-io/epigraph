//! `EventRepository::list_query`'s group filter (backlog 5dbfa597).
//!
//! The item's acceptance line for the filter: "filtering by group never
//! reveals an unreadable claim id". The filter is one more conjunct beside the
//! claim suppression, so these arms pin both halves of that:
//!
//! * it NARROWS: only events naming a readable claim the group owns come back;
//! * it does not WIDEN: an event naming one of the group's claims and also a
//!   claim the viewer cannot read stays absent, and a `tool.invoked` row stays
//!   its actor's alone;
//! * it is not a probe: a group the viewer is not a member of is refused
//!   before any SQL runs.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::errors::RefusalKind;
use epigraph_db::{DbError, EventQuery, EventRepository, Viewer};
use sqlx::PgPool;
use std::collections::HashSet;
use uuid::Uuid;

async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed membership");
}

async fn event(pool: &PgPool, event_type: &str, actor: Uuid, payload: serde_json::Value) -> Uuid {
    EventRepository::insert(pool, event_type, Some(actor), &payload)
        .await
        .expect("seed event")
}

async fn listed(pool: &PgPool, viewer: &Viewer, group: Option<Uuid>) -> HashSet<Uuid> {
    EventRepository::list_query(
        pool,
        viewer,
        &EventQuery {
            group_id: group,
            limit: 100,
            ..EventQuery::default()
        },
    )
    .await
    .expect("list_query")
    .into_iter()
    .map(|r| r.id)
    .collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_group_filter_narrows_and_never_reveals_an_unreadable_claim(pool: PgPool) {
    // `member` is in group G only; `other` owns group H, which `member` is not
    // in; `teammate` is a second member of G.
    let (member, g) = fixture::seed_agent_with_group(&pool, "evgrp-member").await;
    let (other, h) = fixture::seed_agent_with_group(&pool, "evgrp-other").await;
    let (teammate, _teammate_group) = fixture::seed_agent_with_group(&pool, "evgrp-mate").await;
    add_member(&pool, g, teammate).await;

    let in_g = fixture::seed_group_claim(&pool, member, g, "evgrp claim of G").await;
    let in_h = fixture::seed_group_claim(&pool, other, h, "evgrp claim of H").await;
    let public = fixture::seed_public_claim(&pool, other, "evgrp public claim").await;

    let names_g = event(
        &pool,
        "evgrp.g",
        member,
        serde_json::json!({ "claim_id": in_g }),
    )
    .await;
    let names_public = event(
        &pool,
        "evgrp.public",
        other,
        serde_json::json!({ "claim_id": public }),
    )
    .await;
    let names_nothing = event(
        &pool,
        "evgrp.none",
        member,
        serde_json::json!({ "note": "no id" }),
    )
    .await;
    let names_g_and_h = event(
        &pool,
        "evgrp.mixed",
        member,
        serde_json::json!({ "claim_id": in_g, "related": [in_h] }),
    )
    .await;
    let teammate_tool_call = event(
        &pool,
        "tool.invoked",
        teammate,
        serde_json::json!({ "tool": "get_claim", "claim_id": in_g }),
    )
    .await;

    let member_viewer = Viewer::resolve(&pool, member)
        .await
        .expect("resolve member");
    assert!(
        member_viewer
            .group_bind()
            .is_some_and(|gs| gs.contains(&g) && !gs.contains(&h)),
        "CALIBRATION: the member must carry G and not H, or the arms below are vacuous"
    );

    // CALIBRATION: unfiltered, the member sees G's event, the public one and the
    // claimless one, and the suppression already hides the mixed event.
    let unfiltered = listed(&pool, &member_viewer, None).await;
    assert!(
        unfiltered.contains(&names_g)
            && unfiltered.contains(&names_public)
            && unfiltered.contains(&names_nothing),
        "CALIBRATION: the unfiltered list must hold the readable events. Got {unfiltered:?}"
    );
    assert!(
        !unfiltered.contains(&names_g_and_h),
        "CALIBRATION: the event naming H's claim must already be suppressed unfiltered"
    );

    let filtered = listed(&pool, &member_viewer, Some(g)).await;
    assert_eq!(
        filtered,
        HashSet::from([names_g]),
        "group_id = G must return exactly the event naming G's readable claim: not the \
         public claim's (world-owned), not the claimless one, not the one that also names \
         H's unreadable claim {in_h}, and not a teammate's tool.invoked row"
    );
    assert!(!filtered.contains(&names_g_and_h));
    assert!(!filtered.contains(&teammate_tool_call));

    // The teammate sees its own tool.invoked row under the same filter: the
    // actor-private rule is unchanged, not replaced by the group filter.
    let teammate_viewer = Viewer::resolve(&pool, teammate)
        .await
        .expect("resolve teammate");
    let teammate_filtered = listed(&pool, &teammate_viewer, Some(g)).await;
    assert!(
        teammate_filtered.contains(&teammate_tool_call) && teammate_filtered.contains(&names_g),
        "a member sees G's events and its own tool.invoked row under group_id = G. \
         Got {teammate_filtered:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_group_the_viewer_is_not_in_is_refused(pool: PgPool) {
    let (owner, g) = fixture::seed_agent_with_group(&pool, "evgrp-owner").await;
    let (stranger, _own) = fixture::seed_agent_with_group(&pool, "evgrp-stranger").await;
    let in_g = fixture::seed_group_claim(&pool, owner, g, "evgrp private").await;
    event(
        &pool,
        "evgrp.g",
        owner,
        serde_json::json!({ "claim_id": in_g }),
    )
    .await;

    let stranger_viewer = Viewer::resolve(&pool, stranger).await.expect("resolve");
    assert!(!EventRepository::may_filter_by_group(&stranger_viewer, g));
    let err = EventRepository::list_query(
        &pool,
        &stranger_viewer,
        &EventQuery {
            group_id: Some(g),
            limit: 100,
            ..EventQuery::default()
        },
    )
    .await
    .expect_err("a stranger's group filter must be refused");
    assert!(
        matches!(
            err,
            DbError::Refused {
                kind: RefusalKind::Authority,
                ..
            }
        ),
        "expected an Authority refusal, got {err:?}"
    );

    // A group that does not exist is refused the same way, so the refusal does
    // not tell a stranger's group from no group.
    let err = EventRepository::list_query(
        &pool,
        &stranger_viewer,
        &EventQuery {
            group_id: Some(Uuid::new_v4()),
            limit: 100,
            ..EventQuery::default()
        },
    )
    .await
    .expect_err("an unknown group must be refused");
    assert!(matches!(
        err,
        DbError::Refused {
            kind: RefusalKind::Authority,
            ..
        }
    ));

    let owner_viewer = Viewer::resolve(&pool, owner).await.expect("resolve owner");
    assert!(EventRepository::may_filter_by_group(&owner_viewer, g));
}
