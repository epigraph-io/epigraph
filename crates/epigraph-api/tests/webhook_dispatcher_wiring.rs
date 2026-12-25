//! `D-PR-webhook-dispatcher-behavioural-test`: what the dispatcher DOES.
//!
//! The obligation records that `start_webhook_dispatcher` *"is type-checked in
//! both cfg arms and behaviour-checked in neither"*, and scopes the gap
//! precisely: `deliver_event` is already covered end-to-end by
//! `webhook_tenancy.rs`, so what nothing executed is **the subscribe-and-spawn
//! wiring** — an event published on the bus reaching `deliver_event` with the
//! right pool and the right store.
//!
//! Re-measured on `ce925885` and it reproduced: `start_webhook_dispatcher` HAD
//! exactly one caller, `bin/server.rs::main`, and no test caller at all before
//! this file existed. (Present tense would make the sentence assert this file's
//! own non-existence, which is why it is written in the past.)
//! `build_app_for_tests` builds a router and never starts a dispatcher, so
//! `spawn_app` cannot reach it. This file therefore calls it directly, over a
//! hand-built store, which is also the only way to point a subscription at a
//! reachable sink: `validate_webhook_url` refuses loopback targets at
//! REGISTRATION, so a wiremock receiver on 127.0.0.1 is unregisterable over
//! HTTP and a store built by hand is the supported route (the same one
//! `webhook_tenancy.rs::store_of` takes).
//!
//! # A hand-built store is no longer ENOUGH, and that is a security property
//!
//! Backlog `cf05eb0d` added a DELIVERY-time re-run of the same guard, precisely
//! because the store is a map other code paths insert into. Measured: with the
//! sink addressed as `http://127.0.0.1:<port>/sink-b` this file's positive
//! control failed, 0 POSTs against 1 expected — the guard refused the dial. The
//! bypass the guard closes is the one this fixture was using.
//!
//! So the sink is addressed by a NAME under RFC 2606 `.example`. Delivery now
//! RESOLVES that name (backlog c89b65b0) and dials only the vetted answer
//! (3289b067), so the test supplies the dispatcher's egress guard instead of a
//! client: a `StubResolver` points the name at wiremock's loopback address, and
//! `exempt_socket_for_tests` (the `test-support` feature, dev-only) exempts
//! exactly wiremock's socket. That is the only way to a loopback sink, and it
//! is narrow by construction: any other port, any IP-literal URL, and any other
//! internal answer are still refused. The seam used to take a finished
//! `reqwest::Client`; it no longer does, because a client carrying `.resolve()`
//! overrides is precisely the unpinned bypass the guard now closes.
//!
//! # Why the assertion is a received request and not a result vector
//!
//! `webhook_tenancy.rs` discriminates on `deliver_event`'s returned
//! `Vec<WebhookDeliveryResult>`, which it can because it calls that function
//! directly. The dispatcher returns a `SubscriptionId` and drops its results
//! into a detached `tokio::spawn`, so there is no value to inspect — the only
//! observable effect is whether the POST arrived. That is also the effect the
//! obligation asks for: *"a delivery happens / does not happen"*, not a status
//! code and not that it links.
//!
//! # The wait is bounded and the assertion is outside it
//!
//! The dispatcher's bus callback is synchronous and spawns, so nothing in the
//! publish path can be awaited to completion. The poll loop below terminates in
//! a plain `assert_eq!`, never in a `.expect()` or in wiremock's drop-time
//! `verify()`: a test that fails inside a helper's panic reports a timeout
//! rather than a claim about behaviour.
//!
//! # Both directions, in one fixture
//!
//! One publish, two subscribers, two distinct sink paths. The group-B member
//! must receive the event for the group-B claim and the group-A member must
//! not. Asserting only the second half would be satisfied by a dispatcher that
//! was never wired to the bus at all — which is exactly the state this file
//! exists to detect.
//!
//! # What the coverage claim is, and what it is not
//!
//! Both tests publish a `ClaimSubmitted`. The fan-out's tenancy predicate is
//! defined over the claim ids it finds in the payload, so these tests certify
//! its behaviour for event variants that carry one — not for the fan-out in
//! general. The variants that carry none are a separate, already-filed and
//! already-dispositioned matter: `F-PR10-claimless-variants-carry-non-claim-content`
//! in `docs/tenancy/progress.json`, owned there. Nothing about it is restated
//! here. The test names describe what each test does; this paragraph is the
//! boundary of what they establish, so that the first behavioural coverage this
//! surface has ever had is not read as more than it is.
#![cfg(feature = "db")]

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_api::routes::webhooks::{
    deliver_event, start_webhook_dispatcher_with_egress, WebhookDeliveryConfig,
};
use epigraph_api::state::{SharedEventBus, WebhookStore, WebhookSubscription};
use epigraph_jobs::egress::{EgressGuard, StubResolver};
use sqlx::postgres::PgPoolOptions;
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SECRET: &str = "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s"; // 32 chars

const SINK_A: &str = "/sink-a";
const SINK_B: &str = "/sink-b";

/// The name the subscriptions are addressed by.
///
/// RFC 2606 reserves `.example`, so it never resolves anywhere real; the stub
/// resolver below is the only thing that gives it an address.
const SINK_HOST: &str = "dispatcher-sink.example";

/// The dispatcher's egress guard, with [`SINK_HOST`] resolving to `sink` and
/// exactly `sink`'s socket exempted from the internal-address refusal.
///
/// The dispatcher still builds its own pinned client per delivery through
/// `dispatcher_client_builder` — no-redirect, no-proxy — so what is dialled is
/// what the server dials with.
fn egress_resolving_to(sink: &MockServer) -> EgressGuard {
    let addr = *sink.address();
    EgressGuard::with_resolver(Arc::new(StubResolver::new().with(SINK_HOST, [addr.ip()])))
        .exempt_socket_for_tests(addr)
}

/// `http://dispatcher-sink.example:<wiremock port><path>`.
fn sink_url(sink: &MockServer, path: &str) -> String {
    format!("http://{SINK_HOST}:{}{path}", sink.address().port())
}

async fn test_pool() -> sqlx::PgPool {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .expect("connect test pool")
}

fn sub_to(url: String, agent_id: Uuid) -> WebhookSubscription {
    let id = Uuid::new_v4();
    WebhookSubscription {
        id,
        url,
        event_types: vec![],
        created_at: chrono::Utc::now(),
        active: true,
        sealed_secret: epigraph_api::test_webhook_secret_key()
            .seal(id, SECRET)
            .expect("seal the test secret"),
        agent_id: Some(agent_id),
    }
}

fn store_of(subs: &[WebhookSubscription]) -> WebhookStore {
    let map: HashMap<Uuid, WebhookSubscription> = subs.iter().cloned().map(|s| (s.id, s)).collect();
    Arc::new(tokio::sync::RwLock::new(map))
}

fn fast_config() -> WebhookDeliveryConfig {
    WebhookDeliveryConfig {
        timeout: std::time::Duration::from_millis(500),
        max_retries: 0,
        secret_key: Some(epigraph_api::test_webhook_secret_key()),
    }
}

fn claim_submitted(claim_id: Uuid, agent_id: Uuid) -> epigraph_events::EpiGraphEvent {
    epigraph_events::EpiGraphEvent::ClaimSubmitted {
        claim_id: epigraph_core::ClaimId::from_uuid(claim_id),
        agent_id: epigraph_core::AgentId::from(agent_id),
        initial_truth: epigraph_core::TruthValue::new(0.5).unwrap(),
    }
}

/// How many POSTs the sink has seen on each of the two paths.
async fn hits(sink: &MockServer) -> (usize, usize) {
    let requests = sink
        .received_requests()
        .await
        .expect("wiremock records requests by default");
    let count = |p: &str| requests.iter().filter(|r| r.url.path() == p).count();
    (count(SINK_A), count(SINK_B))
}

/// Wait for the detached delivery, then let the rest of the fan-out settle.
///
/// Two phases on purpose. The first bounds how long a PASS may take. The second
/// is what makes the NEGATIVE half honest: the fan-out walks its retained
/// subscriptions in an unspecified order, so returning the instant the expected
/// delivery lands could report "the other one never arrived" before it had a
/// chance to. The settle period is unconditional.
async fn deliveries_after_settling(sink: &MockServer) -> (usize, usize) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if hits(sink).await.1 > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    hits(sink).await
}

/// The wiring, asserted by its only observable effect.
///
/// A `ClaimSubmitted` for a group-B-private claim is published on the bus the
/// dispatcher subscribed to. The group-B subscriber's sink must receive a POST;
/// the group-A subscriber's must not.
#[tokio::test(flavor = "multi_thread")]
async fn a_published_event_reaches_the_subscriber_who_may_read_its_claim_and_no_other() {
    let pool = test_pool().await;
    let (agent_a, _group_a) = fixture::seed_agent_with_group(&pool, "dispatch-a").await;
    let (agent_b, group_b) = fixture::seed_agent_with_group(&pool, "dispatch-b").await;
    let claim_b = fixture::seed_group_claim(
        &pool,
        agent_b,
        group_b,
        "dispatcher wiring: group-B private claim",
    )
    .await;

    let sink = MockServer::start().await;
    for p in [SINK_A, SINK_B] {
        Mock::given(method("POST"))
            .and(path(p))
            .respond_with(ResponseTemplate::new(200))
            .mount(&sink)
            .await;
    }

    let sub_a = sub_to(sink_url(&sink, SINK_A), agent_a);
    let sub_b = sub_to(sink_url(&sink, SINK_B), agent_b);
    let store = store_of(&[sub_a, sub_b]);

    let bus: SharedEventBus = Arc::new(epigraph_events::EventBus::new(64));

    // A NAMED binding, to record that the dispatcher subscription is meant to
    // stay live for the whole test. It is NOT an RAII guard and dropping it
    // would change nothing: `epigraph_events::SubscriptionId` is a `Copy`
    // newtype over a `Uuid` with no `Drop` impl, and the subscription lives in
    // the `EventBus` until someone passes that id to `EventBus::unsubscribe`.
    // `bin/server.rs::main` binds it the same way and for the same reason.
    let config = fast_config();
    let _dispatcher = start_webhook_dispatcher_with_egress(
        &bus,
        pool.clone(),
        store.clone(),
        config.clone(),
        egress_resolving_to(&sink),
    );

    bus.publish(claim_submitted(claim_b, agent_b))
        .await
        .expect("publish on the bus the dispatcher subscribed to");

    let (a_hits, b_hits) = deliveries_after_settling(&sink).await;

    // Positive control. If this fails, the dispatcher is not wired to the bus —
    // which no assertion about who did NOT receive the event can detect.
    assert_eq!(
        b_hits, 1,
        "the dispatcher did not deliver a published event to a subscriber \
         entitled to it: the subscribe-and-spawn wiring is not carrying events \
         from the bus to the fan-out"
    );
    assert_eq!(
        a_hits, 0,
        "a subscriber outside the claim's group received the delivery through \
         the dispatcher path"
    );
}

/// The per-subscription event-type filter survives the trip through the wiring.
///
/// Same principal, same claim, same publish, two subscriptions that differ only
/// in `event_types`. The one that lists every type receives the delivery; the
/// one that lists an unrelated type does not. The tenancy filter is held
/// constant here on purpose — the test above varies tenancy and holds the type
/// filter constant, so between them each discriminator is exercised alone.
#[tokio::test(flavor = "multi_thread")]
async fn the_event_type_filter_still_applies_through_the_dispatcher() {
    let pool = test_pool().await;
    let (agent, _group) = fixture::seed_agent_with_group(&pool, "dispatch-filter").await;
    let claim = fixture::seed_public_claim(&pool, agent, "dispatcher wiring: public claim").await;

    let sink = MockServer::start().await;
    for p in [SINK_A, SINK_B] {
        Mock::given(method("POST"))
            .and(path(p))
            .respond_with(ResponseTemplate::new(200))
            .mount(&sink)
            .await;
    }

    let mut narrowed = sub_to(sink_url(&sink, SINK_A), agent);
    narrowed.event_types = vec!["some.other.type".to_string()];
    let catch_all = sub_to(sink_url(&sink, SINK_B), agent);
    let store = store_of(&[narrowed, catch_all]);

    let bus: SharedEventBus = Arc::new(epigraph_events::EventBus::new(64));
    let config = fast_config();
    let _dispatcher = start_webhook_dispatcher_with_egress(
        &bus,
        pool.clone(),
        store.clone(),
        config.clone(),
        egress_resolving_to(&sink),
    );

    bus.publish(claim_submitted(claim, agent))
        .await
        .expect("publish on the bus the dispatcher subscribed to");

    let (a_hits, b_hits) = deliveries_after_settling(&sink).await;

    assert_eq!(
        b_hits, 1,
        "a subscription with no event-type filter did not receive a published \
         event through the dispatcher"
    );
    assert_eq!(
        a_hits, 0,
        "the dispatcher delivered an event whose type the subscription does not \
         list"
    );
}

// ===========================================================================
// Delivery limits, and the check before each send (backlog 03efba0b)
// ===========================================================================

/// Mount a sink on `p` that answers `status` after `delay`.
async fn mount(sink: &MockServer, p: &str, status: u16, delay: std::time::Duration) {
    Mock::given(method("POST"))
        .and(path(p))
        .respond_with(ResponseTemplate::new(status).set_delay(delay))
        .mount(sink)
        .await;
}

/// Poll [`hits`] until `done` holds or `within` has passed; the caller asserts.
async fn hits_until(
    sink: &MockServer,
    within: std::time::Duration,
    done: impl Fn((usize, usize)) -> bool,
) -> (usize, usize) {
    let deadline = std::time::Instant::now() + within;
    loop {
        let seen = hits(sink).await;
        if done(seen) || std::time::Instant::now() >= deadline {
            return seen;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

/// Neither of two slow subscribers waits for the other to answer.
///
/// BOTH sinks are slow, so the assertion does not depend on which is dialled
/// first: with one delivery at a time, whichever is second has not been dialled
/// before the first one's answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_subscriber_does_not_delay_a_second_one() {
    let pool = test_pool().await;
    let (agent_a, _) = fixture::seed_agent_with_group(&pool, "slow-a").await;
    let (agent_b, _) = fixture::seed_agent_with_group(&pool, "slow-b").await;
    let claim = fixture::seed_public_claim(&pool, agent_a, "slow subscriber").await;

    let answer_after = std::time::Duration::from_secs(20);
    let sink = MockServer::start().await;
    mount(&sink, SINK_A, 200, answer_after).await;
    mount(&sink, SINK_B, 200, answer_after).await;
    let store = store_of(&[
        sub_to(sink_url(&sink, SINK_A), agent_a),
        sub_to(sink_url(&sink, SINK_B), agent_b),
    ]);

    let bus: SharedEventBus = Arc::new(epigraph_events::EventBus::new(64));
    let mut config = fast_config();
    config.timeout = answer_after * 2;
    let _dispatcher = start_webhook_dispatcher_with_egress(
        &bus,
        pool.clone(),
        store,
        config,
        egress_resolving_to(&sink),
    );
    bus.publish(claim_submitted(claim, agent_a))
        .await
        .expect("publish");

    let seen = hits_until(&sink, answer_after / 2, |h| h == (1, 1)).await;
    assert_eq!(
        seen,
        (1, 1),
        "one subscriber was not sent to while the other had yet to answer"
    );
}

/// One principal with many slow endpoints holds only its own share of the
/// sends, across events, and another principal is still delivered to.
#[tokio::test(flavor = "multi_thread")]
async fn one_principals_slow_endpoints_leave_room_for_another() {
    let pool = test_pool().await;
    let (busy, _) = fixture::seed_agent_with_group(&pool, "busy").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "other").await;
    let claim = fixture::seed_public_claim(&pool, busy, "busy principal").await;

    let answer_after = std::time::Duration::from_secs(30);
    let sink = MockServer::start().await;
    mount(&sink, SINK_A, 200, answer_after).await;
    mount(&sink, SINK_B, 200, std::time::Duration::ZERO).await;
    // More than the 32 sends allowed in total.
    let mut subs: Vec<_> = (0..40)
        .map(|_| sub_to(sink_url(&sink, SINK_A), busy))
        .collect();
    subs.push(sub_to(sink_url(&sink, SINK_B), other));

    let bus: SharedEventBus = Arc::new(epigraph_events::EventBus::new(64));
    let mut config = fast_config();
    config.timeout = answer_after * 2;
    let _dispatcher = start_webhook_dispatcher_with_egress(
        &bus,
        pool.clone(),
        store_of(&subs),
        config,
        egress_resolving_to(&sink),
    );
    for _ in 0..2 {
        bus.publish(claim_submitted(claim, busy))
            .await
            .expect("publish");
    }

    let settled = hits_until(&sink, answer_after / 3, |(a, b)| a >= 4 && b == 2).await;
    assert_eq!(settled.1, 2, "the other principal missed a delivery");
    // Time for a fifth to be dialled, if anything allowed it.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert_eq!(
        hits(&sink).await.0,
        4,
        "one principal has more, or fewer, sends in flight than its share"
    );
}

/// A delivery waiting to be retried holds no send slot: a principal whose
/// failing endpoints would fill its share is still delivered to elsewhere.
///
/// The waits between attempts double from 100 ms, so the one after the seventh
/// attempt is 6.4 s. The other delivery is published in that wait and must
/// arrive in the first half of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_delivery_waiting_to_retry_holds_no_send_slot() {
    const LAST_WAIT: std::time::Duration = std::time::Duration::from_millis(6400);
    let pool = test_pool().await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "retry-wait").await;
    let claim = fixture::seed_public_claim(&pool, agent, "retry wait").await;

    let sink = MockServer::start().await;
    mount(&sink, SINK_A, 500, std::time::Duration::ZERO).await;
    mount(&sink, SINK_B, 200, std::time::Duration::ZERO).await;
    // Exactly the principal's share of the sends.
    let failing: Vec<_> = (0..4)
        .map(|_| sub_to(sink_url(&sink, SINK_A), agent))
        .collect();
    let store = store_of(&failing);

    let bus: SharedEventBus = Arc::new(epigraph_events::EventBus::new(64));
    let mut config = fast_config();
    config.timeout = std::time::Duration::from_secs(10);
    config.max_retries = 7;
    let _dispatcher = start_webhook_dispatcher_with_egress(
        &bus,
        pool.clone(),
        store.clone(),
        config,
        egress_resolving_to(&sink),
    );
    bus.publish(claim_submitted(claim, agent))
        .await
        .expect("publish");
    let waiting = hits_until(&sink, std::time::Duration::from_secs(60), |h| h.0 >= 28).await;
    assert_eq!(
        waiting.0, 28,
        "PREMISE: all four made their seventh attempt"
    );

    // The failing subscriptions stay registered, so they stay owed, but the
    // second event selects only the working one.
    {
        let mut store = store.write().await;
        for sub in &failing {
            store.get_mut(&sub.id).expect("registered").event_types = vec!["no.such.event".into()];
        }
        let working = sub_to(sink_url(&sink, SINK_B), agent);
        store.insert(working.id, working);
    }
    bus.publish(claim_submitted(claim, agent))
        .await
        .expect("publish");

    let seen = hits_until(&sink, LAST_WAIT / 2, |h| h.1 > 0).await;
    assert_eq!(
        seen,
        (28, 1),
        "the working endpoint had to wait for the failing ones"
    );
}

/// At most 256 events are prepared at once; more are dropped, not queued, and
/// the room comes back once they are through.
#[tokio::test(flavor = "multi_thread")]
async fn events_beyond_the_preparation_limit_are_dropped() {
    let pool = test_pool().await;
    let sink = MockServer::start().await;
    mount(&sink, SINK_A, 200, std::time::Duration::ZERO).await;
    // Four principals sharing the events, so that no principal is near its own
    // limit of 100 pending deliveries.
    let mut subs = Vec::new();
    let mut events = Vec::new();
    for i in 0..4 {
        let label = format!("preparing-{i}");
        let (agent, group) = fixture::seed_agent_with_group(&pool, &label).await;
        // Private to its group: each event is owed to one principal.
        let claim = fixture::seed_group_claim(&pool, agent, group, &label).await;
        subs.push(sub_to(sink_url(&sink, SINK_A), agent));
        events.push(claim_submitted(claim, agent));
    }
    let store = store_of(&subs);

    let bus: SharedEventBus = Arc::new(epigraph_events::EventBus::new(1024));
    let mut config = fast_config();
    config.timeout = std::time::Duration::from_secs(10);
    let _dispatcher = start_webhook_dispatcher_with_egress(
        &bus,
        pool.clone(),
        store.clone(),
        config,
        egress_resolving_to(&sink),
    );

    // Preparing an event starts by reading the store, so nothing published
    // while this is held gets any further.
    let stalled = store.write().await;
    for i in 0..300 {
        bus.publish(events[i % events.len()].clone())
            .await
            .expect("publish");
    }
    drop(stalled);

    let within = std::time::Duration::from_secs(60);
    hits_until(&sink, within, |h| h.0 >= 256).await;
    // Time for a 257th, if anything allowed it.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(hits(&sink).await.0, 256);

    bus.publish(events[0].clone()).await.expect("publish");
    let after = hits_until(&sink, within, |h| h.0 > 256).await;
    assert_eq!(after.0, 257, "the room did not come back");
}

/// An event gives its preparation place back before it is sent, so events that
/// wait on slow endpoints leave room for others.
#[tokio::test(flavor = "multi_thread")]
async fn events_being_sent_hold_no_preparation_place() {
    let pool = test_pool().await;
    let answer_after = std::time::Duration::from_secs(60);
    let sink = MockServer::start().await;
    mount(&sink, SINK_A, 200, answer_after).await;
    mount(&sink, SINK_B, 200, std::time::Duration::ZERO).await;
    // Four principals with slow endpoints share as many events as may be
    // prepared at once, each below its own limit of 100 pending deliveries.
    let mut subs = Vec::new();
    let mut slow = Vec::new();
    for i in 0..4 {
        let label = format!("slow-{i}");
        let (agent, group) = fixture::seed_agent_with_group(&pool, &label).await;
        let claim = fixture::seed_group_claim(&pool, agent, group, &label).await;
        subs.push(sub_to(sink_url(&sink, SINK_A), agent));
        slow.push(claim_submitted(claim, agent));
    }
    let (other, group) = fixture::seed_agent_with_group(&pool, "prompt").await;
    let claim = fixture::seed_group_claim(&pool, other, group, "prompt").await;
    subs.push(sub_to(sink_url(&sink, SINK_B), other));
    let prompt = claim_submitted(claim, other);

    let bus: SharedEventBus = Arc::new(epigraph_events::EventBus::new(1024));
    let mut config = fast_config();
    config.timeout = answer_after * 2;
    let _dispatcher = start_webhook_dispatcher_with_egress(
        &bus,
        pool.clone(),
        store_of(&subs),
        config,
        egress_resolving_to(&sink),
    );
    for i in 0..256 {
        bus.publish(slow[i % slow.len()].clone())
            .await
            .expect("publish");
    }

    // Published again until it arrives: while the others are still being
    // prepared it may be dropped. None of their sends is answered meanwhile.
    let deadline = std::time::Instant::now() + answer_after / 2;
    let mut arrived = 0;
    while arrived == 0 && std::time::Instant::now() < deadline {
        bus.publish(prompt.clone()).await.expect("publish");
        arrived = hits_until(&sink, std::time::Duration::from_secs(1), |h| h.1 > 0)
            .await
            .1;
    }
    assert!(arrived > 0, "events being sent left no room to prepare one");
}

/// Deliveries beyond a principal's pending limit are reported as dropped, not
/// queued.
#[tokio::test(flavor = "multi_thread")]
async fn deliveries_beyond_a_principals_pending_limit_are_dropped() {
    let pool = test_pool().await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "pending").await;
    let claim = fixture::seed_public_claim(&pool, agent, "pending limit").await;
    let sink = MockServer::start().await;
    mount(&sink, SINK_A, 200, std::time::Duration::ZERO).await;
    let subs: Vec<_> = (0..103)
        .map(|_| sub_to(sink_url(&sink, SINK_A), agent))
        .collect();

    let mut config = fast_config();
    config.timeout = std::time::Duration::from_secs(10);
    let results = deliver_event(
        &egress_resolving_to(&sink),
        &pool,
        &store_of(&subs),
        &claim_submitted(claim, agent),
        &config,
    )
    .await;

    let dropped = results
        .iter()
        .filter(|r| r.attempts == 0 && r.error.as_deref().is_some_and(|e| e.contains("dropped")))
        .count();
    let sent = results.iter().filter(|r| r.success).count();
    assert_eq!((sent, dropped), (100, 3), "{results:?}");
    assert_eq!(hits(&sink).await.0, 100);
}

/// What changes while a delivery waits to be retried.
#[derive(Debug, PartialEq)]
enum Meanwhile {
    Nothing,
    SubscriptionDeleted,
    AccessWithdrawn,
    /// The question cannot be answered: it must count as a no.
    DatabaseGone,
}

/// Deliver a group-private claim's event to a failing sink; apply `change`
/// while the first attempt is waiting for its answer. Returns the POSTs sent
/// and the results.
async fn retried_delivery(
    change: Meanwhile,
) -> (
    usize,
    Vec<epigraph_api::routes::webhooks::WebhookDeliveryResult>,
) {
    let pool = test_pool().await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "recheck").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "recheck before send").await;

    let sink = MockServer::start().await;
    mount(&sink, SINK_A, 500, std::time::Duration::from_secs(2)).await;
    let sub = sub_to(sink_url(&sink, SINK_A), agent);
    let store = store_of(std::slice::from_ref(&sub));

    // The delivery's own pool, so closing it leaves the test's usable.
    let delivery_pool = test_pool().await;
    let delivery = tokio::spawn({
        let (pool, store, egress) = (
            delivery_pool.clone(),
            store.clone(),
            egress_resolving_to(&sink),
        );
        let mut config = fast_config();
        config.timeout = std::time::Duration::from_secs(10);
        config.max_retries = 2;
        async move {
            deliver_event(
                &egress,
                &pool,
                &store,
                &claim_submitted(claim, agent),
                &config,
            )
            .await
        }
    });

    let first = hits_until(&sink, std::time::Duration::from_secs(10), |h| h.0 > 0).await;
    assert_eq!(first.0, 1, "PREMISE: the first attempt was sent");
    match change {
        Meanwhile::Nothing => {}
        Meanwhile::SubscriptionDeleted => {
            store.write().await.remove(&sub.id);
        }
        Meanwhile::AccessWithdrawn => {
            let withdrawn = sqlx::query(
                "UPDATE group_memberships SET revoked_at = now() \
                 WHERE group_id = $1 AND agent_id = $2",
            )
            .bind(group)
            .bind(agent)
            .execute(&pool)
            .await
            .expect("withdraw the membership");
            assert_eq!(withdrawn.rows_affected(), 1, "PREMISE: one membership");
        }
        Meanwhile::DatabaseGone => delivery_pool.close().await,
    }
    let results = delivery.await.expect("the delivery task");
    let sent = hits(&sink).await.0;
    (sent, results)
}

/// The control: with nothing changed, every attempt is made.
#[tokio::test(flavor = "multi_thread")]
async fn a_delivery_that_stays_owed_is_retried() {
    let (sent, results) = retried_delivery(Meanwhile::Nothing).await;
    assert_eq!(sent, 3);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].attempts, 3);
}

/// Who may see the event is asked again before every send, and an answer that
/// cannot be had is a no.
#[tokio::test(flavor = "multi_thread")]
async fn a_delivery_no_longer_owed_is_not_sent_again() {
    let mut seen = Vec::new();
    for change in [
        Meanwhile::SubscriptionDeleted,
        Meanwhile::AccessWithdrawn,
        Meanwhile::DatabaseGone,
    ] {
        let label = format!("{change:?}");
        let (sent, results) = retried_delivery(change).await;
        // The attempt that was made is reported, as a failure.
        let reported: Vec<_> = results.iter().map(|r| (r.success, r.attempts)).collect();
        seen.push((label, sent, reported));
    }
    let expected = ["SubscriptionDeleted", "AccessWithdrawn", "DatabaseGone"]
        .map(|label| (label.to_string(), 1, vec![(false, 1)]));
    assert_eq!(seen, expected);
}
