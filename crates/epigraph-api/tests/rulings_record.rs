//! The Rulings Docket write path (backlog f717ae8c, wave W03):
//! `POST /api/v1/rulings/docket/:item_id/ruling` and
//! `PUT /api/v1/rulings/docket/:item_id/dossier`, served over HTTP on the
//! APPLICATION ROLE (`epigraph_app`, `connect_downgraded_for_tests`) with the
//! API edge signer attached, as `bin/server.rs` builds it. The raw `pool` is
//! the harness superuser, used only to seed and to read state back.
//!
//! Every text here is synthetic.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use std::net::SocketAddr;
use std::sync::Arc;

use epigraph_api::edge_signer::{self, ApiEdgeSigner};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_crypto::AgentSigner;
use epigraph_db::{ScopedPool, SessionGucMode};
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::sync::oneshot;
use uuid::Uuid;

/// Serve the router on the app role with a fresh API signing key; returns the
/// address, the shutdown handle and the signer agent.
async fn spawn(pool: &PgPool) -> (SocketAddr, oneshot::Sender<()>, Uuid) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = AgentSigner::generate();
    let signer_id = edge_signer::resolve_signer_agent(pool, &signer)
        .await
        .expect("resolve the API signer agent");
    let mut state = AppState::with_db(raw, ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_edge_signer(Some(Arc::new(ApiEdgeSigner::new(signer, signer_id))));
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    let app = epigraph_api::routes::create_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (addr, tx, signer_id)
}

async fn team(pool: &PgPool, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(id)
    .bind(label)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

/// Give `item` labels and a properties object (so "unchanged" is measurable).
async fn label_item(pool: &PgPool, item: Uuid, labels: &[&str]) {
    sqlx::query(
        "UPDATE claims SET labels = $2, properties = '{\"synthetic\": {\"k\": 1}}'::jsonb \
         WHERE id = $1",
    )
    .bind(item)
    .bind(labels.iter().map(|l| (*l).to_string()).collect::<Vec<_>>())
    .execute(pool)
    .await
    .expect("label the item");
}

async fn item_state(pool: &PgPool, item: Uuid) -> (Vec<String>, Value, String, Uuid) {
    sqlx::query_as(
        "SELECT labels, properties, visibility::text, owner_group_id FROM claims WHERE id = $1",
    )
    .bind(item)
    .fetch_one(pool)
    .await
    .expect("item state")
}

async fn send(
    addr: SocketAddr,
    method: reqwest::Method,
    path: &str,
    agent: Uuid,
    body: Value,
) -> (u16, Value) {
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], agent);
    send_with(addr, method, path, &token, body).await
}

async fn send_with(
    addr: SocketAddr,
    method: reqwest::Method,
    path: &str,
    token: &str,
    body: Value,
) -> (u16, Value) {
    let resp = reqwest::Client::new()
        .request(method, format!("http://{addr}{path}"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .expect("request");
    let status = resp.status().as_u16();
    let text = resp.text().await.expect("body");
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

/// `agent`'s ruling on their OWN sign-in (a person's token), which the route
/// requires; [`rule_with`] sends any other token.
async fn rule(addr: SocketAddr, agent: Uuid, item: Uuid, body: Value) -> (u16, Value) {
    let token = common::mint_person_token(&["claims:read", "claims:write"], agent);
    rule_with(addr, &token, item, body).await
}

async fn rule_with(addr: SocketAddr, token: &str, item: Uuid, body: Value) -> (u16, Value) {
    send_with(
        addr,
        reqwest::Method::POST,
        &format!("/api/v1/rulings/docket/{item}/ruling"),
        token,
        body,
    )
    .await
}

async fn put_dossier(addr: SocketAddr, agent: Uuid, item: Uuid, body: Value) -> (u16, Value) {
    send(
        addr,
        reqwest::Method::PUT,
        &format!("/api/v1/rulings/docket/{item}/dossier"),
        agent,
        body,
    )
    .await
}

async fn count_labelled(pool: &PgPool, label: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claims WHERE $1 = ANY(labels)")
        .bind(label)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn count_edges(pool: &PgPool, source: Uuid, relationship: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges WHERE source_id = $1 AND relationship = $2")
        .bind(source)
        .bind(relationship)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn count_edges_into(pool: &PgPool, target: Uuid, relationship: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges WHERE target_id = $1 AND relationship = $2")
        .bind(target)
        .bind(relationship)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[derive(sqlx::FromRow, Debug)]
struct StoredClaim {
    content: String,
    agent_id: Uuid,
    visibility: String,
    owner_group_id: Uuid,
    labels: Vec<String>,
    properties: Value,
    signer_id: Option<Uuid>,
    signed: bool,
}

async fn stored(pool: &PgPool, id: Uuid) -> StoredClaim {
    sqlx::query_as(
        "SELECT content, agent_id, visibility::text AS visibility, owner_group_id, labels, \
                properties, signer_id, signature IS NOT NULL AS signed \
           FROM claims WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("stored claim")
}

/// `(owner_group_id, co_owner_group_id, signer_id, signed)` of the one
/// `source -relationship-> target` edge.
async fn edge(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    relationship: &str,
) -> (Uuid, Option<Uuid>, Option<Uuid>, bool) {
    sqlx::query_as(
        "SELECT owner_group_id, co_owner_group_id, signer_id, signature IS NOT NULL \
           FROM edges WHERE source_id = $1 AND target_id = $2 AND relationship = $3",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("edge {source} -{relationship}-> {target}: {e}"))
}

fn id_of(v: &Value) -> Uuid {
    v.as_str()
        .unwrap_or_else(|| panic!("not an id: {v}"))
        .parse()
        .unwrap()
}

/// The world: a TEAM `t` that `alice` writes and `bob` only reads, `carol`
/// (a foreign author, also a writer of `t`), and `dave` in no team. `alice`,
/// `bob` and `dave` are registered human operators, so a refusal of theirs is
/// the check under test and not the person check; `carol` is an agent.
struct World {
    t: Uuid,
    alice: Uuid,
    alice_home: Uuid,
    bob: Uuid,
    carol: Uuid,
    dave: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let t = team(pool, "rul-team").await;
    let (alice, alice_home) = fixture::seed_human_operator(pool, "rul-alice").await;
    let (bob, _) = fixture::seed_human_operator(pool, "rul-bob").await;
    let (carol, _) = fixture::seed_agent_with_group(pool, "rul-carol").await;
    let (dave, _) = fixture::seed_human_operator(pool, "rul-dave").await;
    add_member(pool, t, alice, "writer").await;
    add_member(pool, t, bob, "reader").await;
    add_member(pool, t, carol, "writer").await;
    World {
        t,
        alice,
        alice_home,
        bob,
        carol,
        dave,
    }
}

/// A ruling lands in the TEAM (owner, visibility, author = the caller), with
/// its label, properties and content shape, a signed `item -RESOLVED_BY->`
/// edge and an `AUTHORED` edge; the item, a PUBLIC claim another agent wrote
/// and the world group owns (a group the caller cannot write), is untouched.
#[sqlx::test(migrations = "../../migrations")]
async fn a_ruling_is_team_owned_operator_authored_and_leaves_the_item_untouched(pool: PgPool) {
    let (addr, _stop, signer) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic public item").await;
    label_item(&pool, item, &["backlog", "decision-needed"]).await;
    let before = item_state(&pool, item).await;
    let world_group = fixture::world_group(&pool).await;
    assert_eq!(before.3, world_group, "the item is world-owned");

    let (status, body) = rule(
        addr,
        w.alice,
        item,
        json!({"group_id": w.t, "choice": "option-a", "note": "synthetic note"}),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["was_created"], true, "{body}");
    let r = &body["ruling"];
    let id = id_of(&r["claim_id"]);
    assert_eq!(id_of(&r["item_id"]), item);
    assert_eq!(r["choice"], "option-a");
    assert_eq!(r["note"], "synthetic note");
    assert_eq!(id_of(&r["author_agent_id"]), w.alice);
    assert_eq!(id_of(&r["owner_group_id"]), w.t);
    assert_eq!(r["is_current"], true, "{body}");

    let c = stored(&pool, id).await;
    assert_eq!(
        c.content,
        format!("Ruling on {item}: option-a. synthetic note")
    );
    assert_eq!(c.agent_id, w.alice, "the operator is the author");
    assert_eq!(
        (c.visibility.as_str(), c.owner_group_id),
        ("group", w.t),
        "owned by the TEAM, never the caller's personal group {}",
        w.alice_home
    );
    assert_eq!(c.labels, vec!["operator-ruling".to_string()]);
    assert_eq!(c.properties["ruling"]["item_id"], item.to_string());
    assert_eq!(c.properties["ruling"]["choice"], "option-a");
    assert_eq!(c.properties["ruling"]["note"], "synthetic note");
    assert!(
        chrono::DateTime::parse_from_rfc3339(c.properties["ruling"]["ruled_at"].as_str().unwrap())
            .is_ok(),
        "{:?}",
        c.properties
    );
    assert_eq!(c.signer_id, Some(signer), "the API attests the claim");
    assert!(c.signed);

    let (owner, co, edge_signer, edge_signed) = edge(&pool, item, id, "RESOLVED_BY").await;
    assert_eq!(
        (owner, co),
        (w.t, None),
        "a public item's edge is the team's"
    );
    assert_eq!(edge_signer, Some(signer), "signed by the API edge signer");
    assert!(edge_signed);
    let (_, _, authored_signer, _) = edge(&pool, w.alice, id, "AUTHORED").await;
    assert_eq!(authored_signer, Some(signer));

    assert_eq!(
        item_state(&pool, item).await,
        before,
        "nothing written on the item"
    );
}

/// An item another agent wrote INTO the team (private to it) takes a ruling
/// from any writer of the team; its edge is the team's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_item_by_another_author_takes_a_ruling(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_group_claim(&pool, w.carol, w.t, "rul synthetic team item").await;
    label_item(&pool, item, &["graph_conflict"]).await;
    let before = item_state(&pool, item).await;

    let (status, body) = rule(
        addr,
        w.alice,
        item,
        json!({"group_id": w.t, "choice": "moot", "note": ""}),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let id = id_of(&body["ruling"]["claim_id"]);
    assert_eq!(
        stored(&pool, id).await.content,
        format!("Ruling on {item}: moot. ")
    );
    assert_eq!(edge(&pool, item, id, "RESOLVED_BY").await.0, w.t);
    assert_eq!(item_state(&pool, item).await, before);
}

/// `group_id` naming the caller's PERSONAL group is a 400 (ownership goes to
/// the team), a reader of the team and an outsider are 403, and none of them
/// writes anything. Both routes.
#[sqlx::test(migrations = "../../migrations")]
async fn personal_group_is_400_and_a_non_writer_is_403_with_nothing_written(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic gate item").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let ruling = |g: Uuid| json!({"group_id": g, "choice": "a", "note": "n"});
    let dossier = |g: Uuid| json!({"group_id": g, "dossier": {"question": "q?"}});

    let (status, body) = rule(addr, w.alice, item, ruling(w.alice_home)).await;
    assert_eq!(status, 400, "personal group: {body}");
    let (status, body) = put_dossier(addr, w.alice, item, dossier(w.alice_home)).await;
    assert_eq!(status, 400, "personal group (dossier): {body}");

    for (who, name) in [(w.bob, "reader"), (w.dave, "outsider")] {
        let (status, body) = rule(addr, who, item, ruling(w.t)).await;
        assert_eq!(status, 403, "{name}: {body}");
        assert!(
            body.to_string().contains("not a writer of team group"),
            "{name} is refused by the team check: {body}"
        );
        let (status, body) = put_dossier(addr, who, item, dossier(w.t)).await;
        assert_eq!(status, 403, "{name} (dossier): {body}");
    }

    assert_eq!(count_labelled(&pool, "operator-ruling").await, 0);
    assert_eq!(count_labelled(&pool, "ruling-dossier").await, 0);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE content LIKE 'Ruling on %'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0, "nothing written");
}

/// Only a registered human operator's own token records a ruling. Refused 403
/// with nothing written: an agent that writes the team, an agent client's
/// token naming the operator, a writer of the team whose human client nobody
/// registered, a delegated run token naming the operator, and the operator
/// once their client is suspended or their registration is revoked. The token
/// is judged before the body, and the person before the item, so a refused
/// caller learns nothing about either. The agent still files the dossier, and
/// the operator's own token then rules.
#[sqlx::test(migrations = "../../migrations")]
async fn only_a_registered_persons_own_token_records_a_ruling(pool: PgPool) {
    const PERSON: &str = "only a registered human operator signed in as themselves";
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic person item").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let scopes = ["claims:read", "claims:write"];
    let good = json!({"group_id": w.t, "choice": "a", "note": "n"});
    let bad = json!({"group_id": w.t, "choice": "x".repeat(201), "note": ""});
    let own = common::mint_person_token(&scopes, w.alice);
    let agent = common::mint_token_with_agent(&scopes, w.carol);
    let naming = common::mint_token_with_agent(&scopes, w.alice);
    let unregistered = common::mint_person_token(&scopes, w.carol);
    let delegated = common::mint_delegated_token(&scopes, w.alice, w.bob);

    for (who, token, says) in [
        ("an agent that writes the team", &agent, PERSON),
        (
            "an agent client's token naming the operator",
            &naming,
            PERSON,
        ),
        ("an unregistered human client", &unregistered, PERSON),
        ("a delegated run token", &delegated, "delegation"),
    ] {
        let (status, b) = rule_with(addr, token, item, good.clone()).await;
        assert_eq!(status, 403, "{who}: {b}");
        assert!(b.to_string().contains(says), "{who}: {b}");
        let (status, b) = rule_with(addr, token, Uuid::new_v4(), good.clone()).await;
        assert_eq!(status, 403, "{who}, on an item that does not exist: {b}");
    }
    for token in [&agent, &naming] {
        let (status, b) = rule_with(addr, token, item, bad.clone()).await;
        assert_eq!(status, 403, "the token is judged before the body: {b}");
    }

    // `dave` writes the team, and that registration is revoked (which is final);
    // `alice`'s client is suspended and then active again.
    add_member(&pool, w.t, w.dave, "writer").await;
    fixture::revoke_human_operator(&pool, w.dave).await;
    let revoked = common::mint_person_token(&scopes, w.dave);
    let set_client = |status: &'static str| {
        sqlx::query("UPDATE oauth_clients SET status = $1 WHERE agent_id = $2")
            .bind(status)
            .bind(w.alice)
            .execute(&pool)
    };
    set_client("suspended").await.expect("suspend");
    for (who, token) in [
        ("a revoked registration", &revoked),
        ("a suspended client", &own),
    ] {
        let (status, b) = rule_with(addr, token, item, good.clone()).await;
        assert_eq!(status, 403, "{who}: {b}");
        assert!(b.to_string().contains(PERSON), "{who}: {b}");
    }
    set_client("active").await.expect("reactivate");
    assert_eq!(count_labelled(&pool, "operator-ruling").await, 0);
    assert_eq!(count_edges(&pool, item, "RESOLVED_BY").await, 0);

    let dossier = json!({"group_id": w.t, "dossier": synthetic_dossier("person")});
    let (status, b) = put_dossier(addr, w.carol, item, dossier).await;
    assert_eq!(status, 201, "an agent still files the dossier: {b}");
    let (status, b) = rule_with(addr, &own, item, good).await;
    assert_eq!(status, 201, "the operator's own token rules: {b}");
    assert_eq!(id_of(&b["ruling"]["author_agent_id"]), w.alice);
}

/// The shared core refuses an agent by itself, whatever its front end checked:
/// in the read-only gate, and again on the write transaction (a registration
/// revoked in between). An agent that writes the team still passes the gate
/// for a dossier.
#[sqlx::test(migrations = "../../migrations")]
async fn the_core_asks_for_a_registered_person_in_its_gate_and_on_its_write(pool: PgPool) {
    use epigraph_service::rulings_docket::{record, DocketError};
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic core item").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let viewer = epigraph_db::Viewer::resolve(&pool, w.carol)
        .await
        .expect("the agent's viewer");
    let mut tx = pool.begin().await.expect("begin");
    for (write, refused) in [
        (record::DocketWrite::Ruling, true),
        (record::DocketWrite::Dossier, false),
    ] {
        let gate = record::gate(&mut tx, &viewer, w.carol, item, w.t, write).await;
        assert_eq!(
            matches!(gate, Err(DocketError::Forbidden(_))),
            refused,
            "{gate:?}"
        );
    }
    let request = record::RecordRulingRequest {
        group_id: w.t,
        choice: "a".into(),
        note: String::new(),
        ruled_at: None,
        option_label: None,
        legacy_claim_ids: vec![],
    };
    let at = "2026-01-01T00:00:00Z";
    let wrote = record::record_ruling_on(&mut tx, None, &viewer, w.carol, item, &request, at).await;
    assert!(matches!(wrote, Err(DocketError::Forbidden(_))), "{wrote:?}");
    drop(tx);
    assert_eq!(count_labelled(&pool, "operator-ruling").await, 0);
}

/// An unreadable item is a 404; a readable claim that is not a docket item
/// (no docket label, a ruling record that also carries one, or no longer
/// current) is a 400; claims:write is required.
#[sqlx::test(migrations = "../../migrations")]
async fn unreadable_is_404_non_docket_is_400_and_the_scope_is_required(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let other = team(&pool, "rul-other-team").await;
    add_member(&pool, other, w.dave, "writer").await;
    let hidden = fixture::seed_group_claim(&pool, w.dave, other, "rul synthetic hidden").await;
    label_item(&pool, hidden, &["decision", "backlog"]).await;
    let plain = fixture::seed_public_claim(&pool, w.carol, "rul synthetic plain").await;
    label_item(&pool, plain, &["backlog"]).await;
    let ruling_record =
        fixture::seed_public_claim(&pool, w.carol, "rul synthetic ruling record").await;
    label_item(&pool, ruling_record, &["decision", "operator-ruling"]).await;
    let retired = fixture::seed_public_claim(&pool, w.carol, "rul synthetic retired").await;
    label_item(&pool, retired, &["decision", "backlog"]).await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .unwrap();
    let body = json!({"group_id": w.t, "choice": "a", "note": "n"});

    let (status, b) = rule(addr, w.alice, hidden, body.clone()).await;
    assert_eq!(status, 404, "{b}");
    let (status, b) = rule(addr, w.alice, Uuid::new_v4(), body.clone()).await;
    assert_eq!(status, 404, "{b}");
    let (status, b) = rule(addr, w.alice, plain, body.clone()).await;
    assert_eq!(status, 400, "{b}");
    let (status, b) = rule(addr, w.alice, retired, body.clone()).await;
    assert_eq!(status, 400, "{b}");
    let (status, b) = rule(addr, w.alice, ruling_record, body.clone()).await;
    assert_eq!(status, 400, "a ruling record is not a docket item: {b}");
    // The dossier route shares the gate: 404 unreadable, 400 not a docket item.
    let dossier = json!({"group_id": w.t, "dossier": synthetic_dossier("gate")});
    let (status, b) = put_dossier(addr, w.alice, hidden, dossier.clone()).await;
    assert_eq!(status, 404, "dossier on an unreadable item: {b}");
    let (status, b) = put_dossier(addr, w.alice, plain, dossier.clone()).await;
    assert_eq!(status, 400, "dossier on a non-docket item: {b}");
    let (status, b) = put_dossier(addr, w.alice, ruling_record, dossier).await;
    assert_eq!(status, 400, "dossier on a ruling record: {b}");
    assert_eq!(count_labelled(&pool, "ruling-dossier").await, 0);

    let docket = fixture::seed_public_claim(&pool, w.carol, "rul synthetic scoped").await;
    label_item(&pool, docket, &["decision", "backlog"]).await;
    let read_only = common::mint_person_token(&["claims:read"], w.alice);
    let (status, b) = rule_with(addr, &read_only, docket, body.clone()).await;
    assert_eq!(status, 403, "claims:write is required: {b}");
    assert!(b.to_string().contains("claims:write"), "{b}");

    let (status, b) = rule(
        addr,
        w.alice,
        docket,
        json!({"group_id": w.t, "choice": "x".repeat(201), "note": ""}),
    )
    .await;
    assert_eq!(status, 400, "choice over 200 characters: {b}");
    let (status, b) = rule(
        addr,
        w.alice,
        docket,
        json!({"group_id": w.t, "choice": "a", "note": "n".repeat(20_001)}),
    )
    .await;
    assert_eq!(status, 400, "note over 20000 bytes: {b}");
    let (status, b) = rule(
        addr,
        w.alice,
        docket,
        json!({"group_id": w.t, "choice": "a", "ruled_at": "not a time"}),
    )
    .await;
    assert_eq!(status, 400, "ruled_at not RFC 3339: {b}");
    let (status, b) = rule(
        addr,
        w.alice,
        docket,
        json!({"group_id": w.t, "choice": "a", "ruled_at": "2999-01-01T00:00:00Z"}),
    )
    .await;
    assert_eq!(status, 400, "ruled_at in the future: {b}");
    assert_eq!(
        count_labelled(&pool, "operator-ruling").await,
        1,
        "nothing written: the one claim so labelled is the seeded ruling record"
    );
}

/// An identical re-submit by the same caller returns the same claim with
/// `was_created: false` (200) and writes no second claim or edge.
#[sqlx::test(migrations = "../../migrations")]
async fn an_identical_resubmit_is_idempotent(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic idem").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let body = json!({"group_id": w.t, "choice": "b", "note": "same"});

    let (s1, b1) = rule(addr, w.alice, item, body.clone()).await;
    assert_eq!(s1, 201, "{b1}");
    let (s2, b2) = rule(addr, w.alice, item, body).await;
    assert_eq!(s2, 200, "{b2}");
    assert_eq!(b2["was_created"], false, "{b2}");
    assert_eq!(b1["ruling"]["claim_id"], b2["ruling"]["claim_id"]);
    assert_eq!(b1["ruling"]["ruled_at"], b2["ruling"]["ruled_at"]);
    assert_eq!(count_labelled(&pool, "operator-ruling").await, 1);
    assert_eq!(count_edges(&pool, item, "RESOLVED_BY").await, 1);
}

/// A historical `ruled_at` is stored (normalized to UTC), and the CURRENT
/// ruling is the newest by `ruled_at`, not by write order.
#[sqlx::test(migrations = "../../migrations")]
async fn a_historical_ruled_at_is_stored_and_orders_currency(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic history").await;
    label_item(&pool, item, &["decision", "backlog"]).await;

    let (status, body) = rule(
        addr,
        w.alice,
        item,
        json!({"group_id": w.t, "choice": "first", "note": "", "ruled_at": "2025-03-04T06:06:07+01:00"}),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let first = id_of(&body["ruling"]["claim_id"]);
    assert_eq!(body["ruling"]["ruled_at"], "2025-03-04T05:06:07.000000Z");
    assert_eq!(
        stored(&pool, first).await.properties["ruling"]["ruled_at"],
        "2025-03-04T05:06:07.000000Z"
    );
    assert_eq!(body["ruling"]["is_current"], true);

    // Written later, ruled EARLIER: history, not current.
    let (status, body) = rule(
        addr,
        w.alice,
        item,
        json!({"group_id": w.t, "choice": "older", "note": "", "ruled_at": "2024-01-01T00:00:00Z"}),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["ruling"]["is_current"], false, "{body}");

    // Ruled now: current.
    let (status, body) = rule(
        addr,
        w.alice,
        item,
        json!({"group_id": w.t, "choice": "latest", "note": ""}),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["ruling"]["is_current"], true, "{body}");
    assert_eq!(count_edges(&pool, item, "RESOLVED_BY").await, 3);
}

/// A dossier PUT writes a team-owned `ruling-dossier` claim with the contract
/// content and an `item -relates_to->` edge; the same dossier again is 200
/// `was_created: false`; a CHANGED dossier is a newer claim, the first kept as
/// history; the item is untouched.
#[sqlx::test(migrations = "../../migrations")]
async fn a_changed_dossier_is_a_newer_claim(pool: PgPool) {
    let (addr, _stop, signer) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic dossier item").await;
    label_item(&pool, item, &["decision-needed"]).await;
    let before = item_state(&pool, item).await;
    let d1 = json!({
        "question": "Synthetic question?",
        "background": "Synthetic background.",
        "options": [{"key": "a", "label": "A", "consequence": "c", "effort": "s", "follow_up": "f"}],
        "recommendation": {"option_key": "a", "rationale": "r"},
        "cluster": null
    });

    let (status, b1) =
        put_dossier(addr, w.alice, item, json!({"group_id": w.t, "dossier": d1})).await;
    assert_eq!(status, 201, "{b1}");
    assert_eq!(b1["was_created"], true);
    let first = id_of(&b1["dossier_claim_id"]);
    let c = stored(&pool, first).await;
    assert_eq!((c.visibility.as_str(), c.owner_group_id), ("group", w.t));
    assert_eq!(c.agent_id, w.alice);
    assert_eq!(c.labels, vec!["ruling-dossier".to_string()]);
    assert_eq!(c.signer_id, Some(signer));
    let mut expected = d1.clone();
    expected["item_id"] = json!(item.to_string());
    assert_eq!(
        c.properties["dossier"], expected,
        "properties.dossier is the contract shape"
    );
    let digest = {
        let canonical = epigraph_crypto::to_canonical_json(&expected).unwrap();
        let mut h = hex::encode(epigraph_crypto::ContentHasher::hash(canonical.as_bytes()));
        h.truncate(16);
        h
    };
    assert_eq!(
        c.content,
        format!("Dossier for {item} ({digest}): Synthetic question?")
    );
    let (owner, _, edge_signer, _) = edge(&pool, item, first, "relates_to").await;
    assert_eq!(owner, w.t);
    assert_eq!(edge_signer, Some(signer));

    let (status, again) =
        put_dossier(addr, w.alice, item, json!({"group_id": w.t, "dossier": d1})).await;
    assert_eq!(status, 200, "{again}");
    assert_eq!(again["was_created"], false);
    assert_eq!(id_of(&again["dossier_claim_id"]), first);

    let mut d2 = d1.clone();
    d2["cluster"] = json!("synthetic-cluster");
    let (status, b2) =
        put_dossier(addr, w.alice, item, json!({"group_id": w.t, "dossier": d2})).await;
    assert_eq!(status, 201, "{b2}");
    let second = id_of(&b2["dossier_claim_id"]);
    assert_ne!(second, first, "a changed dossier is a new claim");
    let (t1, t2): (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) = sqlx::query_as(
        "SELECT (SELECT created_at FROM claims WHERE id = $1), \
                    (SELECT created_at FROM claims WHERE id = $2)",
    )
    .bind(first)
    .bind(second)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(t2 >= t1, "the changed dossier is the newer one");
    assert_eq!(
        count_labelled(&pool, "ruling-dossier").await,
        2,
        "history kept"
    );
    assert_eq!(count_edges(&pool, item, "relates_to").await, 2);

    let (status, b) = put_dossier(
        addr,
        w.alice,
        item,
        json!({"group_id": w.t, "dossier": {"item_id": Uuid::new_v4(), "question": "q"}}),
    )
    .await;
    assert_eq!(status, 400, "a dossier.item_id naming another item: {b}");
    assert_eq!(
        item_state(&pool, item).await,
        before,
        "nothing written on the item"
    );
}

/// The claim and its edge commit together or not at all. An item PRIVATE to
/// another group the caller only READS gives an edge owned by that group
/// (co-owned by the team), which the caller may not write: the edge insert is
/// refused AFTER the ruling claim was inserted, and the 403 leaves neither.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_refusal_rolls_the_ruling_back(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let foreign = team(&pool, "rul-foreign-team").await;
    add_member(&pool, foreign, w.dave, "writer").await;
    add_member(&pool, foreign, w.alice, "reader").await;
    let item = fixture::seed_group_claim(&pool, w.dave, foreign, "rul synthetic foreign").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let edges_before: i64 = sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(&pool)
        .await
        .unwrap();

    let (status, body) = rule(
        addr,
        w.alice,
        item,
        json!({"group_id": w.t, "choice": "a", "note": "rollback probe"}),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE content = $1")
        .bind(format!("Ruling on {item}: a. rollback probe"))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0, "the ruling claim rolled back with the refused edge");
    let edges_after: i64 = sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(edges_after, edges_before, "no edge written");
}

/// The first 16 hex of BLAKE3 over the canonical JSON of `dossier`.
fn digest16(dossier: &Value) -> String {
    let canonical = epigraph_crypto::to_canonical_json(dossier).unwrap();
    let mut h = hex::encode(epigraph_crypto::ContentHasher::hash(canonical.as_bytes()));
    h.truncate(16);
    h
}

/// A dossier PUT with `stakes` and `context` stores both and the docket
/// read returns them; a `context` entry's `claim_id` is stored as given,
/// even one the caller cannot read. A dossier without them is stored
/// WITHOUT the two keys (its digest is the one it had before they existed),
/// and re-sending it with a blank stakes and an empty context is the same
/// dossier (200, same claim).
#[sqlx::test(migrations = "../../migrations")]
async fn stakes_and_context_are_stored_and_read_and_their_absence_keeps_the_digest(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic context item").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let cited = Uuid::new_v4(); // no such claim: stored as given
    let with = json!({
        "question": "Synthetic question with context?",
        "background": "b".repeat(2_500),
        "options": [{"key": "a", "label": "A", "consequence": "c", "effort": "s", "follow_up": "f"}],
        "recommendation": {"option_key": "a", "rationale": "r"},
        "cluster": null,
        "stakes": "Synthetic stakes: a late answer blocks the build.",
        "context": [
            {"kind": "graph", "ref": "claim 0000", "title": "Synthetic claim",
             "excerpt": "Synthetic excerpt.", "why": "It shows the cost.",
             "claim_id": cited},
            {"kind": "arch_review", "ref": "docs/synthetic.md", "title": "Synthetic review",
             "excerpt": "", "why": ""}
        ]
    });
    let (status, b) = put_dossier(
        addr,
        w.alice,
        item,
        json!({"group_id": w.t, "dossier": with}),
    )
    .await;
    assert_eq!(status, 201, "{b}");
    let id = id_of(&b["dossier_claim_id"]);
    let mut expected = with.clone();
    expected["item_id"] = json!(item.to_string());
    let c = stored(&pool, id).await;
    assert_eq!(c.properties["dossier"], expected, "stored as sent");
    assert_eq!(
        c.content,
        format!(
            "Dossier for {item} ({}): Synthetic question with context?",
            digest16(&expected)
        )
    );

    let (status, read) = send(
        addr,
        reqwest::Method::GET,
        &format!("/api/v1/rulings/docket/{item}"),
        w.alice,
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{read}");
    assert_eq!(
        read["item"]["dossier"], expected,
        "the docket read returns them"
    );
    assert_eq!(read["dossiers"][0]["dossier"], expected);

    // Without stakes and context: no new keys, the pre-change digest.
    let plain_item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic plain item").await;
    label_item(&pool, plain_item, &["decision", "backlog"]).await;
    let plain = synthetic_dossier("plain");
    let (status, b) = put_dossier(
        addr,
        w.alice,
        plain_item,
        json!({"group_id": w.t, "dossier": plain}),
    )
    .await;
    assert_eq!(status, 201, "{b}");
    let plain_id = id_of(&b["dossier_claim_id"]);
    let c = stored(&pool, plain_id).await;
    let stored_dossier = c.properties["dossier"].as_object().unwrap();
    assert!(
        !stored_dossier.contains_key("stakes") && !stored_dossier.contains_key("context"),
        "{stored_dossier:?}"
    );
    let mut expected = plain.clone();
    expected["item_id"] = json!(plain_item.to_string());
    assert_eq!(c.properties["dossier"], expected);
    assert!(c.content.contains(&format!("({})", digest16(&expected))));

    let mut blank = plain.clone();
    blank["stakes"] = json!(" ");
    blank["context"] = json!([]);
    let (status, again) = put_dossier(
        addr,
        w.alice,
        plain_item,
        json!({"group_id": w.t, "dossier": blank}),
    )
    .await;
    assert_eq!(
        status, 200,
        "a blank stakes and empty context is the same dossier: {again}"
    );
    assert_eq!(id_of(&again["dossier_claim_id"]), plain_id);
}

/// An oversize stakes or context, or a context kind outside the five, is a
/// 400 naming the field, and nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn an_oversize_stakes_or_context_is_a_400_on_its_field(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic caps item").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let entry = |kind: &str| json!({"kind": kind, "ref": "r", "title": "t"});
    let cases = [
        ("stakes", json!("s".repeat(4_001)), "dossier.stakes"),
        (
            "context",
            Value::Array(vec![entry("doc"); 21]),
            "dossier.context",
        ),
        (
            "context",
            json!([entry("doc"), entry("issue")]),
            "dossier.context[1].kind",
        ),
        (
            "context",
            json!([{"kind": "pr", "ref": "r", "title": "t", "excerpt": "e".repeat(2_001)}]),
            "dossier.context[0].excerpt",
        ),
        (
            "context",
            json!([{"kind": "pr", "ref": "r".repeat(501), "title": "t"}]),
            "dossier.context[0].ref",
        ),
    ];
    for (key, value, field) in cases {
        let mut d = synthetic_dossier("caps");
        d[key] = value;
        let (status, b) =
            put_dossier(addr, w.alice, item, json!({"group_id": w.t, "dossier": d})).await;
        assert_eq!(status, 400, "{field}: {b}");
        assert_eq!(b["details"]["field"], field, "{b}");
    }
    assert_eq!(count_labelled(&pool, "ruling-dossier").await, 0);
}

/// A minimal synthetic dossier body (without `item_id`), varied by `q`.
fn synthetic_dossier(q: &str) -> Value {
    json!({
        "question": format!("Synthetic question {q}?"),
        "background": "Synthetic background.",
        "options": [{"key": "a", "label": "A", "consequence": "c", "effort": "s", "follow_up": "f"}],
        "recommendation": null,
        "cluster": null
    })
}

/// A re-submit that matches a RETIRED claim of the caller's is a 409 (the
/// read side skips retired claims, so a 200 would report a record nobody
/// sees), for a ruling and for a dossier, and writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_resubmit_matching_a_retired_record_is_409(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic retire").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let retire = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
        }
    };

    let ruling = json!({"group_id": w.t, "choice": "a", "note": "n"});
    let (status, b) = rule(addr, w.alice, item, ruling.clone()).await;
    assert_eq!(status, 201, "{b}");
    retire(id_of(&b["ruling"]["claim_id"])).await;
    let (status, b) = rule(addr, w.alice, item, ruling).await;
    assert_eq!(status, 409, "a retired ruling is not re-adopted: {b}");

    let dossier = json!({"group_id": w.t, "dossier": synthetic_dossier("retire")});
    let (status, b) = put_dossier(addr, w.alice, item, dossier.clone()).await;
    assert_eq!(status, 201, "{b}");
    retire(id_of(&b["dossier_claim_id"])).await;
    let (status, b) = put_dossier(addr, w.alice, item, dossier).await;
    assert_eq!(status, 409, "a retired dossier is not re-adopted: {b}");

    assert_eq!(count_labelled(&pool, "operator-ruling").await, 1);
    assert_eq!(count_labelled(&pool, "ruling-dossier").await, 1);
    assert_eq!(count_edges(&pool, item, "RESOLVED_BY").await, 1);
    assert_eq!(count_edges(&pool, item, "relates_to").await, 1);
}

/// A re-submit into ANOTHER team than the matched claim's owner is a 409, not
/// a 200 naming the first team's claim, and writes nothing in either team.
#[sqlx::test(migrations = "../../migrations")]
async fn a_resubmit_into_another_team_is_409(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let t2 = team(&pool, "rul-second-team").await;
    add_member(&pool, t2, w.alice, "writer").await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic two teams").await;
    label_item(&pool, item, &["graph_conflict"]).await;

    let (status, b) = rule(
        addr,
        w.alice,
        item,
        json!({"group_id": w.t, "choice": "a", "note": "n"}),
    )
    .await;
    assert_eq!(status, 201, "{b}");
    let (status, b) = rule(
        addr,
        w.alice,
        item,
        json!({"group_id": t2, "choice": "a", "note": "n"}),
    )
    .await;
    assert_eq!(status, 409, "the match is owned by the other team: {b}");

    let d = synthetic_dossier("two teams");
    let (status, b) =
        put_dossier(addr, w.alice, item, json!({"group_id": w.t, "dossier": d})).await;
    assert_eq!(status, 201, "{b}");
    let (status, b) = put_dossier(addr, w.alice, item, json!({"group_id": t2, "dossier": d})).await;
    assert_eq!(
        status, 409,
        "the dossier match is owned by the other team: {b}"
    );

    let in_t2: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE owner_group_id = $1")
        .bind(t2)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(in_t2, 0, "nothing written into the second team");
    assert_eq!(count_edges(&pool, item, "RESOLVED_BY").await, 1);
    assert_eq!(count_edges(&pool, item, "relates_to").await, 1);
}

/// Repeating an OLDER ruling (`moot`, `reopen`, `moot` again with the same
/// empty note) matches the first `moot` claim, which `reopen` supersedes: a
/// 409, not a 200 that leaves the item on `reopen`. Re-sending a ruling with
/// its OWN `ruled_at` (an import re-run) stays the idempotent 200 even when a
/// later ruling supersedes it; the same text with another time is the 409.
#[sqlx::test(migrations = "../../migrations")]
async fn repeating_a_superseded_ruling_is_409_but_its_exact_resend_is_200(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic repeat").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let rule_now = |choice: &'static str| {
        rule(
            addr,
            w.alice,
            item,
            json!({"group_id": w.t, "choice": choice, "note": ""}),
        )
    };

    let (status, b) = rule_now("moot").await;
    assert_eq!(status, 201, "{b}");
    let (status, b) = rule_now("reopen").await;
    assert_eq!(status, 201, "{b}");
    let reopen = id_of(&b["ruling"]["claim_id"]);
    let (status, b) = rule_now("moot").await;
    assert_eq!(
        status, 409,
        "a repeat of a superseded ruling is refused: {b}"
    );
    assert_eq!(count_labelled(&pool, "operator-ruling").await, 2);
    let (status, b) = rule_now("reopen").await;
    assert_eq!(
        status, 200,
        "a re-sent CURRENT ruling stays idempotent: {b}"
    );
    assert_eq!(id_of(&b["ruling"]["claim_id"]), reopen);
    assert_eq!(b["ruling"]["is_current"], true, "{b}");

    // History with explicit times, as an import writes it.
    let other = fixture::seed_public_claim(&pool, w.carol, "rul synthetic resend").await;
    label_item(&pool, other, &["decision", "backlog"]).await;
    let a_t1 =
        json!({"group_id": w.t, "choice": "a", "note": "", "ruled_at": "2025-01-01T00:00:00Z"});
    let (status, b) = rule(addr, w.alice, other, a_t1.clone()).await;
    assert_eq!(status, 201, "{b}");
    let a = id_of(&b["ruling"]["claim_id"]);
    let (status, b) = rule(
        addr,
        w.alice,
        other,
        json!({"group_id": w.t, "choice": "b", "note": "", "ruled_at": "2025-02-01T00:00:00Z"}),
    )
    .await;
    assert_eq!(status, 201, "{b}");
    let (status, b) = rule(addr, w.alice, other, a_t1).await;
    assert_eq!(status, 200, "an import re-run of a superseded ruling: {b}");
    assert_eq!(b["was_created"], false, "{b}");
    assert_eq!(b["ruling"]["is_current"], false, "{b}");
    assert_eq!(id_of(&b["ruling"]["claim_id"]), a);
    let (status, b) = rule(
        addr,
        w.alice,
        other,
        json!({"group_id": w.t, "choice": "a", "note": ""}),
    )
    .await;
    assert_eq!(status, 409, "the same text ruled again now: {b}");
    assert_eq!(count_edges(&pool, other, "RESOLVED_BY").await, 2);
}

/// The docket item detail as `agent` reads it.
async fn docket_item(addr: SocketAddr, agent: Uuid, item: Uuid) -> Value {
    let (status, body) = send(
        addr,
        reqwest::Method::GET,
        &format!("/api/v1/rulings/docket/{item}"),
        agent,
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    body
}

/// An `option_label` is stored in `properties.ruling` and read back on the
/// write answer and the docket read, but it is not part of the content; a
/// blank one is not stored; one over 200 characters is a 400 on its field.
#[sqlx::test(migrations = "../../migrations")]
async fn an_option_label_is_stored_beside_the_ruling_not_in_its_content(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic labelled").await;
    label_item(&pool, item, &["decision", "backlog"]).await;

    let (status, b) = rule(
        addr,
        w.alice,
        item,
        json!({"group_id": w.t, "choice": "a", "note": "n", "option_label": "x".repeat(201)}),
    )
    .await;
    assert_eq!(status, 400, "option_label over 200 characters: {b}");
    assert_eq!(b["details"]["field"], "option_label", "{b}");
    assert_eq!(count_labelled(&pool, "operator-ruling").await, 0);

    let label = "é".repeat(199) + "Z";
    let (status, b) = rule(
        addr,
        w.alice,
        item,
        json!({"group_id": w.t, "choice": "a", "note": "labelled", "option_label": label}),
    )
    .await;
    assert_eq!(status, 201, "{b}");
    assert_eq!(b["ruling"]["option_label"], label.as_str(), "{b}");
    let id = id_of(&b["ruling"]["claim_id"]);
    let c = stored(&pool, id).await;
    assert_eq!(c.content, format!("Ruling on {item}: a. labelled"));
    assert_eq!(c.properties["ruling"]["option_label"], label.as_str());
    assert_eq!(c.properties["ruling"]["choice"], "a");
    let detail = docket_item(addr, w.alice, item).await;
    assert_eq!(
        detail["rulings"][0]["option_label"],
        label.as_str(),
        "{detail}"
    );
    assert_eq!(
        detail["item"]["current_ruling"]["option_label"],
        label.as_str(),
        "{detail}"
    );

    let (status, b) = rule(
        addr,
        w.alice,
        item,
        json!({"group_id": w.t, "choice": "b", "note": "blank label", "option_label": "  "}),
    )
    .await;
    assert_eq!(status, 201, "{b}");
    assert!(b["ruling"].get("option_label").is_none(), "{b}");
    let c = stored(&pool, id_of(&b["ruling"]["claim_id"])).await;
    assert!(
        c.properties["ruling"].get("option_label").is_none(),
        "{:?}",
        c.properties
    );
}

/// A ruling re-submitted with an `option_label` is the SAME ruling (the label
/// is not in the content, so the dedup key is unchanged): 200, the same
/// claim, no second claim, and nothing rewritten on it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_ruling_resubmitted_with_an_option_label_is_the_same_ruling(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic relabel").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let first = json!({"group_id": w.t, "choice": "a", "note": "n",
                       "ruled_at": "2026-01-02T03:04:05Z"});
    let (s1, b1) = rule(addr, w.alice, item, first.clone()).await;
    assert_eq!(s1, 201, "{b1}");
    let id = id_of(&b1["ruling"]["claim_id"]);
    let before = stored(&pool, id).await;

    let mut again = first;
    again["option_label"] = json!("Option A, as the dossier named it");
    let (s2, b2) = rule(addr, w.alice, item, again).await;
    assert_eq!(s2, 200, "{b2}");
    assert_eq!(b2["was_created"], false, "{b2}");
    assert_eq!(id_of(&b2["ruling"]["claim_id"]), id);
    assert_eq!(count_labelled(&pool, "operator-ruling").await, 1);
    assert_eq!(count_edges(&pool, item, "RESOLVED_BY").await, 1);
    let after = stored(&pool, id).await;
    assert_eq!(after.content, before.content);
    assert_eq!(after.properties, before.properties, "nothing rewritten");
}

/// `legacy_claim_ids` link the ruling to each legacy claim it restates,
/// `legacy -derived_from-> ruling` (origin to descendant, the direction the
/// lineage and PROV-O readers take lowercase `derived_from` in), signed, in
/// the ruling's transaction; an identical re-submit writes no second edge.
#[sqlx::test(migrations = "../../migrations")]
async fn legacy_claim_ids_link_the_ruling_to_each_legacy_claim(pool: PgPool) {
    let (addr, _stop, signer) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic legacy item").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let old1 = fixture::seed_public_claim(&pool, w.carol, "rul synthetic legacy one").await;
    let old2 = fixture::seed_public_claim(&pool, w.carol, "rul synthetic legacy two").await;
    let body = json!({"group_id": w.t, "choice": "a", "note": "n",
                      "option_label": "Option A", "legacy_claim_ids": [old1, old2]});

    let (status, b) = rule(addr, w.alice, item, body.clone()).await;
    assert_eq!(status, 201, "{b}");
    let id = id_of(&b["ruling"]["claim_id"]);
    assert_eq!(
        stored(&pool, id).await.properties["ruling"]["option_label"],
        "Option A",
        "a ruling with both fields stores the label and links the legacy claims"
    );
    for old in [old1, old2] {
        let (owner, _, edge_signer, signed) = edge(&pool, old, id, "derived_from").await;
        assert_eq!(owner, w.t, "a public legacy claim's edge is the team's");
        assert_eq!(edge_signer, Some(signer));
        assert!(signed);
    }
    assert_eq!(count_edges_into(&pool, id, "derived_from").await, 2);
    assert_eq!(
        count_edges(&pool, id, "derived_from").await,
        0,
        "nothing runs from the ruling to a legacy claim"
    );

    let (status, b) = rule(addr, w.alice, item, body).await;
    assert_eq!(status, 200, "{b}");
    assert_eq!(id_of(&b["ruling"]["claim_id"]), id);
    assert_eq!(
        count_edges_into(&pool, id, "derived_from").await,
        2,
        "no second edge"
    );
}

/// A ruling recorded WITHOUT legacy ids gains the links when the same ruling
/// is re-submitted with them (the later linking pass is a re-run): 200, the
/// same claim, and the edges now exist.
#[sqlx::test(migrations = "../../migrations")]
async fn a_resubmit_with_legacy_claim_ids_links_an_existing_ruling(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic later link").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let old = fixture::seed_public_claim(&pool, w.carol, "rul synthetic later legacy").await;
    let first = json!({"group_id": w.t, "choice": "a", "note": "n",
                       "ruled_at": "2026-01-02T03:04:05Z"});
    let (s1, b1) = rule(addr, w.alice, item, first.clone()).await;
    assert_eq!(s1, 201, "{b1}");
    let id = id_of(&b1["ruling"]["claim_id"]);
    assert_eq!(count_edges_into(&pool, id, "derived_from").await, 0);

    let mut again = first;
    again["legacy_claim_ids"] = json!([old]);
    let (s2, b2) = rule(addr, w.alice, item, again).await;
    assert_eq!(s2, 200, "{b2}");
    assert_eq!(id_of(&b2["ruling"]["claim_id"]), id);
    assert_eq!(count_labelled(&pool, "operator-ruling").await, 1);
    edge(&pool, old, id, "derived_from").await;
}

/// A legacy id the caller cannot read (absent, or private to a group it is
/// not in) is a 400 on `legacy_claim_ids` with the same answer either way; so
/// are the item itself, a repeated id and more than the cap. Nothing is
/// written on any refusal. A legacy claim the caller only READS (private to a
/// group it does not write) cannot be linked: the edge runs FROM the legacy
/// claim, so the tenancy trigger gives it to that group (co-owned by the
/// team), which the caller may not write; the 403 leaves no ruling either.
#[sqlx::test(migrations = "../../migrations")]
async fn a_legacy_id_the_caller_cannot_use_is_refused_with_nothing_written(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let item = fixture::seed_public_claim(&pool, w.carol, "rul synthetic refused legacy").await;
    label_item(&pool, item, &["decision", "backlog"]).await;
    let other = team(&pool, "rul-legacy-other").await;
    add_member(&pool, other, w.dave, "writer").await;
    let hidden =
        fixture::seed_group_claim(&pool, w.dave, other, "rul synthetic hidden legacy").await;
    let foreign = team(&pool, "rul-legacy-foreign").await;
    add_member(&pool, foreign, w.dave, "writer").await;
    add_member(&pool, foreign, w.alice, "reader").await;
    let read_only =
        fixture::seed_group_claim(&pool, w.dave, foreign, "rul synthetic read-only legacy").await;
    let ok = fixture::seed_public_claim(&pool, w.carol, "rul synthetic fine legacy").await;
    let edges_before: i64 = sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(&pool)
        .await
        .unwrap();
    let with =
        |ids: Value| json!({"group_id": w.t, "choice": "a", "note": "n", "legacy_claim_ids": ids});

    let (s_hidden, b_hidden) = rule(addr, w.alice, item, with(json!([ok, hidden]))).await;
    assert_eq!(s_hidden, 400, "{b_hidden}");
    assert_eq!(
        b_hidden["details"]["field"], "legacy_claim_ids",
        "{b_hidden}"
    );
    let absent = Uuid::new_v4();
    let (s_absent, b_absent) = rule(addr, w.alice, item, with(json!([absent]))).await;
    assert_eq!(s_absent, 400, "{b_absent}");
    assert_eq!(
        b_hidden["details"]["reason"]
            .as_str()
            .unwrap()
            .replace(&hidden.to_string(), "<id>"),
        b_absent["details"]["reason"]
            .as_str()
            .unwrap()
            .replace(&absent.to_string(), "<id>"),
        "an invisible claim and an absent one get the same answer"
    );
    for (ids, why) in [
        (json!([item]), "the item itself"),
        (json!([ok, ok]), "a repeated id"),
        (
            Value::Array((0..21).map(|_| json!(Uuid::new_v4())).collect()),
            "more than 20",
        ),
    ] {
        let (status, b) = rule(addr, w.alice, item, with(ids)).await;
        assert_eq!(status, 400, "{why}: {b}");
        assert_eq!(b["details"]["field"], "legacy_claim_ids", "{why}: {b}");
    }

    assert_eq!(
        count_labelled(&pool, "operator-ruling").await,
        0,
        "no ruling"
    );
    let edges_after: i64 = sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(edges_after, edges_before, "no edge written");

    // The bounds are part of the body, checked before the item: a list over
    // the cap on an item the caller cannot read is a 400, not a 404.
    let over_cap = Value::Array((0..21).map(|_| json!(Uuid::new_v4())).collect());
    let (status, b) = rule(addr, w.alice, hidden, with(over_cap)).await;
    assert_eq!(status, 400, "{b}");
    assert_eq!(b["details"]["field"], "legacy_claim_ids", "{b}");

    let (status, b) = rule(addr, w.alice, item, with(json!([ok, read_only]))).await;
    assert_eq!(
        status, 403,
        "a legacy claim in a group the caller only reads: {b}"
    );
    assert_eq!(
        count_labelled(&pool, "operator-ruling").await,
        0,
        "the ruling rolled back with the refused edge"
    );
    let edges_after: i64 = sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(edges_after, edges_before, "no edge written");
}

/// The record gate runs the docket read's own predicate (operator ruling on
/// backlog 5ac26a10, part c). A `decision`-only claim is a RECORD of a
/// decision already taken: a ruling on it is a 400 until a dossier puts it on
/// the docket, and the dossier is allowed (dossier eligibility stays broad)
/// and writes no label on the item. Once ruled, the ruling alone keeps it an
/// item. `decision-record` refuses a ruling whatever else the claim carries,
/// even after a dossier (which it still takes, as before); `docket` alone
/// admits a ruling; a PUBLIC dossier look-alike promotes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_decision_record_takes_a_ruling_only_once_a_dossier_puts_it_on_the_docket(pool: PgPool) {
    let (addr, _stop, _) = spawn(&pool).await;
    let w = world(&pool).await;
    let record = fixture::seed_public_claim(&pool, w.carol, "rul synthetic decision record").await;
    label_item(&pool, record, &["decision"]).await;
    let explicit_record =
        fixture::seed_public_claim(&pool, w.carol, "rul synthetic explicit record").await;
    label_item(
        &pool,
        explicit_record,
        &["decision-record", "decision", "backlog"],
    )
    .await;
    let docket_only = fixture::seed_public_claim(&pool, w.carol, "rul synthetic docket").await;
    label_item(&pool, docket_only, &["docket"]).await;
    let forged_target =
        fixture::seed_public_claim(&pool, w.carol, "rul synthetic forged target").await;
    label_item(&pool, forged_target, &["decision"]).await;
    // dave (in no team) files a PUBLIC claim shaped like a dossier for it.
    let forged = fixture::seed_public_claim(&pool, w.dave, "rul synthetic forged dossier").await;
    sqlx::query("UPDATE claims SET labels = $2, properties = $3 WHERE id = $1")
        .bind(forged)
        .bind(vec!["ruling-dossier".to_string()])
        .bind(json!({"dossier": {"item_id": forged_target.to_string(),
                                 "question": "Synthetic forged?"}}))
        .execute(&pool)
        .await
        .expect("forge a public dossier");
    let body = |note: &str| json!({"group_id": w.t, "choice": "a", "note": note});
    let dossier = json!({"group_id": w.t, "dossier": synthetic_dossier("promote")});

    // A bare record and an explicit one take no ruling.
    let (status, b) = rule(addr, w.alice, record, body("n")).await;
    assert_eq!(
        status, 400,
        "a decision-only record is not a docket item: {b}"
    );
    assert!(
        b.to_string().contains("not a docket item"),
        "the non-docket 400: {b}"
    );
    let (status, b) = rule(addr, w.alice, explicit_record, body("n")).await;
    assert_eq!(status, 400, "a decision-record is never a docket item: {b}");
    let (status, b) = put_dossier(addr, w.alice, explicit_record, dossier.clone()).await;
    assert_eq!(status, 201, "a decision-record still takes a dossier: {b}");
    let (status, b) = rule(addr, w.alice, explicit_record, body("after")).await;
    assert_eq!(
        status, 400,
        "a dossier never makes a decision-record a docket item: {b}"
    );
    let (status, b) = rule(addr, w.alice, forged_target, body("n")).await;
    assert_eq!(
        status, 400,
        "a public dossier look-alike promotes nothing: {b}"
    );
    assert_eq!(count_labelled(&pool, "operator-ruling").await, 0);
    assert_eq!(count_edges(&pool, record, "relates_to").await, 0);

    // `docket` alone admits a ruling.
    let (status, b) = rule(addr, w.alice, docket_only, body("n")).await;
    assert_eq!(status, 201, "a docket-labelled claim is a docket item: {b}");

    // The dossier on the bare record is allowed and touches nothing on it.
    let before = item_state(&pool, record).await;
    let (status, b) = put_dossier(addr, w.alice, record, dossier).await;
    assert_eq!(
        status, 201,
        "a dossier may go on a decision-only claim: {b}"
    );
    let dossier_id = id_of(&b["dossier_claim_id"]);
    assert_eq!(
        item_state(&pool, record).await,
        before,
        "the dossier writes no label on the item"
    );
    let detail = docket_item(addr, w.alice, record).await;
    assert_eq!(detail["item"]["status"], json!("open"), "{detail}");
    assert_eq!(
        detail["item"]["dossier_claim_id"],
        json!(dossier_id.to_string())
    );

    // Now on the docket, it takes the operator's ruling.
    let (status, b) = rule(addr, w.alice, record, body("first")).await;
    assert_eq!(status, 201, "the dossier put it on the docket: {b}");

    // With its dossier retired, its ruling alone keeps it an item.
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(dossier_id)
        .execute(&pool)
        .await
        .expect("retire the dossier");
    let (status, b) = rule(addr, w.alice, record, body("second")).await;
    assert_eq!(status, 201, "a ruled item stays a docket item: {b}");
    let detail = docket_item(addr, w.alice, record).await;
    assert_eq!(detail["item"]["status"], json!("ruled"), "{detail}");
    assert_eq!(detail["item"]["dossier"], Value::Null, "{detail}");
    assert_eq!(detail["item"]["ruling_count"], json!(2), "{detail}");
    assert_eq!(item_state(&pool, record).await, before, "still untouched");
}
