//! Migration 450 on the HTTP readers of the event log: an event about a
//! private agent -> agent link reaches a member of the link's group and no one
//! else, through `GET /api/v1/events`, `GET /api/v1/graph/snapshot/:version`
//! and the webhook fan-out.
#![cfg(feature = "db")]

mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_api::routes::webhooks::{deliver_event, WebhookDeliveryConfig};
use epigraph_api::state::{WebhookStore, WebhookSubscription};
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

async fn private_link(pool: &PgPool, source: Uuid, target: Uuid, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, 'agent', $2, 'agent', 'relates_to', 'group', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed a private agent -> agent edge")
}

#[tokio::test(flavor = "multi_thread")]
async fn the_event_list_and_the_snapshot_show_a_private_link_to_its_group_only() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let pool = PgPool::connect(&url).await.expect("connect");
    let (member, g) = fixture::seed_agent_with_group(&pool, "edge-ev-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "edge-ev-stranger").await;
    let edge = private_link(&pool, member, stranger, g).await;
    let added = epigraph_db::EventRepository::insert(
        &pool,
        "edge.added",
        Some(member),
        &serde_json::json!({
            "edge_id": edge, "source_id": member, "source_type": "agent",
            "target_id": stranger, "target_type": "agent", "relationship": "relates_to",
        }),
    )
    .await
    .expect("seed event");
    let version: i64 = sqlx::query_scalar("SELECT graph_version FROM events WHERE id = $1")
        .bind(added)
        .fetch_one(&pool)
        .await
        .expect("graph version");

    let (addr, shutdown) = common::spawn_app(&url).await;
    for path in [
        format!("/api/v1/events?event_type=edge.added&actor_id={member}"),
        format!("/api/v1/graph/snapshot/{version}"),
    ] {
        for (agent, sees) in [(member, true), (stranger, false)] {
            let token = common::mint_token_with_agent(&["claims:read", "graph:read"], agent);
            let resp = reqwest::Client::new()
                .get(format!("http://{addr}{path}"))
                .bearer_auth(&token)
                .send()
                .await
                .expect("GET");
            let status = resp.status();
            let body = resp.text().await.expect("body");
            assert!(status.is_success(), "{path}: {status} {body}");
            assert_eq!(
                body.contains(&edge.to_string()),
                sees,
                "{path}: member={}",
                agent == member
            );
        }
    }
    let _ = shutdown.send(());
}

/// No bus event is an edge event today. The fan-out scans every uuid of a
/// payload, so an edge id in any field is what a future one would look like.
#[tokio::test(flavor = "multi_thread")]
async fn a_webhook_naming_a_private_link_goes_to_its_group_only() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let pool = PgPool::connect(&url).await.expect("connect");
    let (member, g) = fixture::seed_agent_with_group(&pool, "edge-wh-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "edge-wh-stranger").await;
    let edge = private_link(&pool, member, stranger, g).await;

    let sub = |agent: Uuid| {
        let id = Uuid::new_v4();
        WebhookSubscription {
            id,
            url: "http://127.0.0.1:1/nonexistent".to_string(),
            event_types: vec![],
            created_at: chrono::Utc::now(),
            active: true,
            sealed_secret: epigraph_api::test_webhook_secret_key()
                .seal(id, "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s")
                .expect("seal the test secret"),
            agent_id: Some(agent),
        }
    };
    let (for_member, for_stranger) = (sub(member), sub(stranger));
    let owed = for_member.id;
    let store: WebhookStore = Arc::new(tokio::sync::RwLock::new(
        [for_member, for_stranger]
            .into_iter()
            .map(|s| (s.id, s))
            .collect(),
    ));
    // The target is refused before it is dialled, and a refused delivery still
    // yields an entry: an entry means "owed".
    let egress = epigraph_jobs::egress::EgressGuard::with_resolver(Arc::new(
        epigraph_jobs::egress::StubResolver::new(),
    ));
    let config = WebhookDeliveryConfig {
        timeout: std::time::Duration::from_millis(100),
        max_retries: 0,
        secret_key: Some(epigraph_api::test_webhook_secret_key()),
    };
    let deliver = |frame_id: Uuid| epigraph_events::EpiGraphEvent::ConflictDetected {
        frame_id,
        claim_id: Uuid::new_v4(),
        conflict_k: 0.5,
    };
    let results = deliver_event(&egress, &pool, &store, &deliver(edge), &config).await;
    let got: Vec<Uuid> = results.iter().map(|r| r.subscription_id).collect();
    assert_eq!(got, vec![owed], "the private link's event is its group's");

    let results = deliver_event(&egress, &pool, &store, &deliver(Uuid::new_v4()), &config).await;
    assert_eq!(results.len(), 2, "control: an id that names no edge");
}
