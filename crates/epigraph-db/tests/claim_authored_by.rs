//! `AuthoredByRepository::for_claim`: a claim's `authored_by` block, decided
//! under the caller's viewer on the caller's stamped connection.
//!
//! * `human` is the human the agent was bound to when the claim was filed,
//!   from its binding RECORD (its operator link until retirement, else the
//!   client allowance in force then), shown to every reader of the claim. No
//!   `OPERATED_BY` edge decides it (anyone with edges:write can forge one, so
//!   a forged edge changes nothing), and no client or registration status
//!   moves it. A registered human's own claim names no human, exactly as an
//!   agent bound to no human.
//! * A document's authors are a claim's primary authors only when the
//!   ingest's creation record says that document's ingest created it; other
//!   recorded documents corroborate, every ingester is listed, and pending
//!   authors are listed apart.
//! * `prompt_snapshot` follows the audience setting: under
//!   `OperatorAndAdmins` only the agent's human and admins see it; under
//!   `ClaimReaders` every caller does.
//!
//! The scoped pool is the APPLICATION ROLE (no bypass), as in production; the
//! viewers are resolved and every fixture row is seeded on the superuser pool.

#[path = "viewer_fixture.rs"]
mod fixture;

use chrono::{Duration, Utc};
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    AgentRepository, AuthorRef, AuthoredBy, AuthoredByRepository, ClaimIngestRepository,
    EdgeRepository, PromptSnapshotAudience, ScopedPool, SessionGucMode,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let bypass: bool = sqlx::query_scalar("SELECT public.epigraph_bypass()")
        .fetch_one(scoped.inner())
        .await
        .expect("bypass probe");
    assert!(!bypass, "CALIBRATION: the scoped pool must not bypass");
    scoped
}

async fn named(pool: &PgPool, agent: Uuid, name: &str) {
    sqlx::query("UPDATE agents SET display_name = $2 WHERE id = $1")
        .bind(agent)
        .bind(name)
        .execute(pool)
        .await
        .expect("name the agent");
}

/// A registered human operator with its personal group, named `name`, opted
/// in to a public profile as the self-service setter records it (`'public'`
/// plus a consent stamp), so its name is shown to every reader. Before
/// migration 320 (operator ruling C11) the fixture's column default
/// `'public'` was read as that opt-in; it never was consent, and now names no
/// one. The tests of the disclosure rule on this block set `'group'` through
/// [`group_profile`].
async fn human(pool: &PgPool, name: &str) -> (Uuid, Uuid) {
    let (agent, group) = fixture::seed_agent_with_group(pool, name).await;
    fixture::make_human_operator(pool, agent).await;
    named(pool, agent, name).await;
    sqlx::query(
        "UPDATE agents SET profile_visibility = 'public', profile_public_consented_at = now() \
          WHERE id = $1",
    )
    .bind(agent)
    .execute(pool)
    .await
    .expect("opt in");
    (agent, group)
}

async fn link(pool: &PgPool, agent: Uuid, operator: Uuid) {
    let out = fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = AgentRepository::link_operator(&mut conn, agent, operator).await;
        (conn, r)
    })
    .await
    .expect("the maintenance role links the agent");
    assert!(out.link_live, "CALIBRATION: the manual link is live");
}

async fn authored_by(
    pool: &PgPool,
    scoped: &ScopedPool,
    caller: Uuid,
    agent: Uuid,
    audience: PromptSnapshotAudience,
) -> AuthoredBy {
    let viewer = Viewer::resolve(pool, caller).await.expect("resolve");
    let mut read = scoped.read_as(&viewer).await.expect("stamped read");
    // No claim row: no document asserts it, so the block is the agent's.
    let out = AuthoredByRepository::for_claim(
        &mut read,
        &viewer,
        Uuid::new_v4(),
        agent,
        Utc::now() + Duration::seconds(5),
        audience,
    )
    .await
    .expect("authored_by");
    read.commit().await.expect("finish");
    out
}

async fn human_seen(pool: &PgPool, scoped: &ScopedPool, caller: Uuid, agent: Uuid) -> Option<Uuid> {
    authored_by(
        pool,
        scoped,
        caller,
        agent,
        PromptSnapshotAudience::OperatorAndAdmins,
    )
    .await
    .filer()
    .human
    .as_ref()
    .map(|h| h.id)
}

/// `epigraph_human_of(agent, false)`, the binding itself (harness pool).
async fn binding(pool: &PgPool, agent: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT public.epigraph_human_of($1, false)")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("human_of")
}

/// A link row and no `OPERATED_BY` edge: a binding no edge records.
async fn edgeless_link(pool: &PgPool, agent: Uuid, operator: Uuid, operator_group: Uuid) {
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $2, $3)",
    )
    .bind(agent)
    .bind(operator)
    .bind(operator_group)
    .execute(pool)
    .await
    .expect("a link row with no edge");
    let edges: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND relationship = 'OPERATED_BY'",
    )
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("count");
    assert_eq!(edges, 0, "CALIBRATION: no edge records this link");
    assert_eq!(
        binding(pool, agent).await,
        Some(operator),
        "CALIBRATION: the link binds the agent"
    );
}

/// `caller` writes an `OPERATED_BY` edge `agent -> target` through the
/// application role, as REST `create_edge` would for any edges:write caller.
async fn forge(pool: &PgPool, scoped: &ScopedPool, caller: Uuid, agent: Uuid, target: Uuid) {
    let viewer = Viewer::resolve(pool, caller).await.expect("resolve");
    let mut tx = scoped.begin_as(&viewer).await.expect("stamped write");
    EdgeRepository::create(
        &mut *tx,
        agent,
        "agent",
        target,
        "agent",
        "OPERATED_BY",
        None,
        None,
        None,
    )
    .await
    .expect("CALIBRATION: the application role writes the forged edge");
    tx.commit().await.expect("commit the forged edge");
}

async fn block_json(pool: &PgPool, scoped: &ScopedPool, caller: Uuid, agent: Uuid) -> Value {
    serde_json::to_value(
        authored_by(
            pool,
            scoped,
            caller,
            agent,
            PromptSnapshotAudience::OperatorAndAdmins,
        )
        .await,
    )
    .expect("serialize")
}

/// The human is the agent's binding, shown to every reader: through a link
/// with its edge, and through a link no edge records, alike.
#[sqlx::test(migrations = "../../migrations")]
async fn the_human_is_the_binding_for_every_reader(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (operator, operator_group) = human(&pool, "Operator Fixture").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "agent").await;
    named(&pool, agent, "agent-fixture").await;
    link(&pool, agent, operator).await;
    let (edgeless, _) = fixture::seed_agent_with_group(&pool, "edgeless").await;
    edgeless_link(&pool, edgeless, operator, operator_group).await;

    let seen = authored_by(
        &pool,
        &scoped,
        stranger,
        agent,
        PromptSnapshotAudience::OperatorAndAdmins,
    )
    .await;
    assert!(matches!(seen, AuthoredBy::Agent(_)), "{seen:?}");
    let seen = seen.filer();
    assert_eq!(
        seen.agent,
        AuthorRef {
            id: agent,
            display_name: Some("agent-fixture".into())
        }
    );
    assert_eq!(
        seen.human,
        Some(AuthorRef {
            id: operator,
            display_name: Some("Operator Fixture".into())
        }),
        "a stranger sees a linked agent's human"
    );
    assert_eq!(
        human_seen(&pool, &scoped, stranger, edgeless).await,
        Some(operator),
        "a link no edge records is the same binding, and is shown the same way"
    );
    assert_eq!(
        human_seen(&pool, &scoped, operator, edgeless).await,
        Some(operator),
        "the human sees it too"
    );
}

/// An `OPERATED_BY` edge anyone can write decides nothing. A stranger who
/// forges edges from a bound agent, to a wrong guess and then to the right
/// human, leaves every reader's block byte for byte as it was; a forged edge
/// from an unbound agent shows no human; a forged edge from a bound agent to a
/// decoy never shows the decoy.
#[sqlx::test(migrations = "../../migrations")]
async fn a_forged_operated_by_edge_changes_nothing(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (operator, operator_group) = human(&pool, "Operator Fixture").await;
    let (decoy, _) = human(&pool, "Decoy Fixture").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (bystander, _) = fixture::seed_agent_with_group(&pool, "bystander").await;
    let (edgeless, _) = fixture::seed_agent_with_group(&pool, "edgeless").await;
    edgeless_link(&pool, edgeless, operator, operator_group).await;
    let (linked, _) = fixture::seed_agent_with_group(&pool, "linked").await;
    link(&pool, linked, operator).await;
    let (unbound, _) = fixture::seed_agent_with_group(&pool, "unbound").await;
    assert_eq!(binding(&pool, unbound).await, None, "CALIBRATION: unbound");

    let before_stranger = block_json(&pool, &scoped, stranger, edgeless).await;
    let before_bystander = block_json(&pool, &scoped, bystander, edgeless).await;
    assert_eq!(
        before_stranger["human"]["id"],
        json!(operator),
        "CALIBRATION: the binding is shown before any forgery"
    );

    forge(&pool, &scoped, stranger, edgeless, decoy).await;
    assert_eq!(
        block_json(&pool, &scoped, stranger, edgeless).await,
        before_stranger,
        "a wrong guess changes nothing"
    );
    forge(&pool, &scoped, stranger, edgeless, operator).await;
    assert_eq!(
        block_json(&pool, &scoped, stranger, edgeless).await,
        before_stranger,
        "a right guess changes nothing"
    );
    assert_eq!(
        block_json(&pool, &scoped, bystander, edgeless).await,
        before_bystander,
        "nor does it change a third reader's block"
    );

    let unbound_before = block_json(&pool, &scoped, bystander, unbound).await;
    forge(&pool, &scoped, stranger, unbound, operator).await;
    assert_eq!(
        human_seen(&pool, &scoped, bystander, unbound).await,
        None,
        "a forged edge from an unbound agent shows no human"
    );
    assert_eq!(
        block_json(&pool, &scoped, bystander, unbound).await,
        unbound_before
    );

    forge(&pool, &scoped, stranger, linked, decoy).await;
    assert_eq!(
        human_seen(&pool, &scoped, bystander, linked).await,
        Some(operator),
        "a bound agent shows its real human, never the forged decoy"
    );
}

/// A registered human filing its own claim is bound to itself. That is not
/// an operator: the block names no human, to the human and to a stranger
/// alike, byte for byte the block of an agent bound to no human, so it never
/// says who is a registered human operator.
#[sqlx::test(migrations = "../../migrations")]
async fn a_registered_humans_own_claim_names_no_human(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (operator, _) = human(&pool, "Operator Fixture").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (unbound, _) = fixture::seed_agent_with_group(&pool, "unbound").await;
    assert_eq!(
        binding(&pool, operator).await,
        Some(operator),
        "CALIBRATION: a registered human is its own binding"
    );

    let strip = |mut v: Value| {
        v["agent"] = json!(null);
        v
    };
    let none = strip(block_json(&pool, &scoped, stranger, unbound).await);
    for caller in [stranger, operator] {
        assert_eq!(
            strip(block_json(&pool, &scoped, caller, operator).await),
            none,
            "a human's own claim reads as no human"
        );
    }
}

/// A fresh agent bound to `operator` by a client allowance (a service
/// client on the maintenance-only registry): `(agent, client)`.
async fn allowance_bound(pool: &PgPool, operator: Uuid) -> (Uuid, Uuid) {
    let (agent, _) = fixture::seed_agent_with_group(pool, "allowance").await;
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id, legal_entity_name, legal_contact_email) \
         VALUES ($1, 'authored-by allowance fixture', 'service', ARRAY['claims:write'], \
                 'active', $2, 'Fixture Org', 'fixture@example.invalid') RETURNING id",
    )
    .bind(format!("authored-by-allowance-{}", Uuid::new_v4()))
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("service client");
    let allowed: bool = fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r: bool = sqlx::query_scalar(
            "SELECT allowed_now FROM public.epigraph_allow_author_binding_client($1, $2, $3)",
        )
        .bind(client)
        .bind(operator)
        .bind("authored-by test")
        .fetch_one(&mut *conn)
        .await
        .expect("allow the client for the operator");
        (conn, r)
    })
    .await;
    assert!(allowed, "CALIBRATION: the allowance is in force");
    (agent, client)
}

async fn human_client_of(pool: &PgPool, agent: Uuid) -> Uuid {
    sqlx::query_scalar(
        "SELECT id FROM oauth_clients WHERE agent_id = $1 AND client_type = 'human' \
          ORDER BY created_at LIMIT 1",
    )
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("the human's client")
}

async fn set_client_status(pool: &PgPool, client: Uuid, status: &str) {
    sqlx::query("UPDATE oauth_clients SET status = $2 WHERE id = $1")
        .bind(client)
        .bind(status)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("client status -> {status}: {e}"));
}

/// The human is read from the binding RECORD, so no client or registration
/// event moves it: a stranger's whole block for each agent is byte-identical
/// before and after every event, while each event is shown (CALIBRATION) to
/// move `epigraph_human_of`. A reader can never watch a suspension.
#[sqlx::test(migrations = "../../migrations")]
async fn the_human_does_not_move_with_client_or_registration_status(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (h1, _) = human(&pool, "Linked Operator").await;
    let (linked, _) = fixture::seed_agent_with_group(&pool, "linked").await;
    link(&pool, linked, h1).await;
    let (h2, _) = human(&pool, "Allowance Operator").await;
    let (allowed, allowed_client) = allowance_bound(&pool, h2).await;
    // A registered human that is also linked as an agent: link, then register.
    let (o3, _) = human(&pool, "Dual Operator").await;
    let (dual, _) = fixture::seed_agent_with_group(&pool, "dual").await;
    link(&pool, dual, o3).await;
    fixture::make_human_operator(&pool, dual).await;
    assert_eq!(binding(&pool, allowed).await, Some(h2), "CALIBRATION");

    let agents = [linked, allowed, dual];
    let blocks = || {
        let pool = pool.clone();
        let scoped = &scoped;
        async move {
            let mut out = Vec::new();
            for a in agents {
                out.push(block_json(&pool, scoped, stranger, a).await);
            }
            out
        }
    };
    let before = blocks().await;
    let shown: Vec<Value> = before.iter().map(|b| b["human"]["id"].clone()).collect();
    assert_eq!(
        shown,
        vec![json!(h1), json!(h2), json!(o3)],
        "each agent's operator, a dual principal's included"
    );

    // 1. The allowlisted agent's own client suspended.
    set_client_status(&pool, allowed_client, "suspended").await;
    assert_eq!(binding(&pool, allowed).await, None, "CALIBRATION 1");
    assert_eq!(blocks().await, before, "allowlisted client suspended");
    set_client_status(&pool, allowed_client, "active").await;

    // 2. The allowance operator's human client suspended.
    let h2_client = human_client_of(&pool, h2).await;
    set_client_status(&pool, h2_client, "suspended").await;
    assert_eq!(binding(&pool, allowed).await, None, "CALIBRATION 2");
    assert_eq!(blocks().await, before, "operator's human client suspended");
    set_client_status(&pool, h2_client, "active").await;

    // 3. The dual principal's own human client suspended.
    assert_eq!(binding(&pool, dual).await, Some(dual), "CALIBRATION 3a");
    let dual_client = human_client_of(&pool, dual).await;
    set_client_status(&pool, dual_client, "suspended").await;
    assert_eq!(binding(&pool, dual).await, Some(o3), "CALIBRATION 3b");
    assert_eq!(blocks().await, before, "dual principal's client suspended");
    set_client_status(&pool, dual_client, "active").await;

    // 4. The allowlisted client revoked (the allowance itself is not).
    set_client_status(&pool, allowed_client, "revoked").await;
    assert_eq!(blocks().await, before, "allowlisted client revoked");
}

/// A registered identity (no parent) through the attestor: its agent id.
async fn registered(pool: &PgPool) -> Uuid {
    let pubkey: Vec<u8> = [
        Uuid::new_v4().as_bytes().as_slice(),
        Uuid::new_v4().as_bytes().as_slice(),
    ]
    .concat();
    let hash = blake3::hash(&pubkey).to_hex().to_string();
    let signing: Vec<u8> = [
        Uuid::new_v4().as_bytes().as_slice(),
        Uuid::new_v4().as_bytes().as_slice(),
    ]
    .concat();
    let snap = json!({
        "identity_md": null, "global_claude_md": null, "group_claude_md": null,
        "learned_md": null,
        "in_prompt": {"identity_md": false, "global_claude_md": false,
                      "group_claude_md": false, "learned_md": false},
        "runner_version": "runner-test", "host_sha": null
    });
    fixture::as_role(pool, "epigraph_identity_attestor", |mut conn| async move {
        let r: Uuid = sqlx::query_scalar(
            "SELECT agent_id FROM public.epigraph_register_agent_identity( \
                 $1, NULL, 'model-fixture', $2, 'g-authored', $3, $4)",
        )
        .bind(&pubkey)
        .bind(&hash)
        .bind(&signing)
        .bind(&snap)
        .fetch_one(&mut *conn)
        .await
        .expect("the attestor registers");
        (conn, r)
    })
    .await
}

/// Gated: the agent's human and an admin see the snapshot, a stranger does
/// not. Open: the stranger sees the same snapshot.
#[sqlx::test(migrations = "../../migrations")]
async fn the_prompt_snapshot_follows_the_audience_setting(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (operator, _) = human(&pool, "Operator Fixture").await;
    let (custodian, _) = human(&pool, "Custodian Fixture").await;
    fixture::make_custodian(&pool, custodian).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let agent = registered(&pool).await;
    link(&pool, agent, operator).await;

    let gated = PromptSnapshotAudience::OperatorAndAdmins;
    let mine = authored_by(&pool, &scoped, operator, agent, gated)
        .await
        .filer()
        .prompt_snapshot
        .clone()
        .expect("the agent's human sees the snapshot");
    assert_eq!(mine.model, "model-fixture");
    assert_eq!(mine.prompt_hash.len(), 64);
    assert_eq!(
        authored_by(&pool, &scoped, custodian, agent, gated)
            .await
            .filer()
            .prompt_snapshot
            .as_ref(),
        Some(&mine),
        "an admin sees it"
    );
    assert_eq!(
        authored_by(&pool, &scoped, stranger, agent, gated)
            .await
            .filer()
            .prompt_snapshot,
        None,
        "gated: a stranger does not"
    );

    let open = PromptSnapshotAudience::ClaimReaders;
    assert_eq!(
        authored_by(&pool, &scoped, stranger, agent, open)
            .await
            .filer()
            .prompt_snapshot,
        Some(mine),
        "open: every reader sees it"
    );

    let before = AuthoredByRepository::for_claim(
        &mut scoped
            .read_as(&Viewer::resolve(&pool, operator).await.expect("resolve"))
            .await
            .expect("read"),
        &Viewer::resolve(&pool, operator).await.expect("resolve"),
        Uuid::new_v4(),
        agent,
        Utc::now() - Duration::days(1),
        gated,
    )
    .await
    .expect("authored_by");
    assert_eq!(
        before.filer().prompt_snapshot,
        None,
        "a claim filed before the first registration has no snapshot"
    );
}

// ── The human bound when the claim was filed ───────────────────────────────

/// The block of a claim filed by `agent` at `at`, as `caller` sees it.
async fn human_at(
    pool: &PgPool,
    scoped: &ScopedPool,
    caller: Uuid,
    agent: Uuid,
    at: chrono::DateTime<Utc>,
) -> Option<Uuid> {
    let viewer = Viewer::resolve(pool, caller).await.expect("resolve");
    let mut read = scoped.read_as(&viewer).await.expect("stamped read");
    let out = AuthoredByRepository::for_claim(
        &mut read,
        &viewer,
        Uuid::new_v4(),
        agent,
        at,
        PromptSnapshotAudience::OperatorAndAdmins,
    )
    .await
    .expect("authored_by");
    read.commit().await.expect("finish");
    out.filer().human.as_ref().map(|h| h.id)
}

async fn linked_at(pool: &PgPool, agent: Uuid) -> chrono::DateTime<Utc> {
    sqlx::query_scalar("SELECT created_at FROM operator_links WHERE agent_id = $1")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("link row")
}

/// `authored_by.human` names the human the agent was BOUND to when the claim
/// was filed, from the binding record (migration 199's
/// `epigraph_operator_bound_at`): a link names its operator from its creation
/// until it is retired, and nobody before or after; a link recorded already
/// retired (an identity tied to its operator after the fact, so that the
/// operator owns what it filed) names its operator only for what the agent
/// filed before the link was recorded; a client allowance names its operator
/// while it is in force. Every reader sees the same.
#[sqlx::test(migrations = "../../migrations")]
async fn the_human_is_the_one_bound_when_the_claim_was_filed(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let us = Duration::microseconds(1);

    // A live link, later retired.
    let (op, _) = human(&pool, "Linked Operator").await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "retiring").await;
    link(&pool, agent, op).await;
    let linked = linked_at(&pool, agent).await;
    for caller in [stranger, op] {
        assert_eq!(
            human_at(&pool, &scoped, caller, agent, linked - Duration::days(1)).await,
            None,
            "before a live link existed, with no allowance: bound to nobody then"
        );
        assert_eq!(
            human_at(
                &pool,
                &scoped,
                caller,
                agent,
                Utc::now() + Duration::days(1)
            )
            .await,
            Some(op),
            "a live link"
        );
    }
    let outcome: String = sqlx::query_scalar(
        "SELECT outcome FROM public.epigraph_retire_operator_link($1, 'bound-at test', true)",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("retire");
    assert_eq!(outcome, "retired", "CALIBRATION");
    let retired: chrono::DateTime<Utc> = sqlx::query_scalar(
        "SELECT created_at FROM security_events \
          WHERE agent_id = $1 AND event_type = 'operator.link_retired'",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("the retirement's audit row");
    for caller in [stranger, op] {
        assert_eq!(
            human_at(&pool, &scoped, caller, agent, retired - us).await,
            Some(op),
            "filed while the link was live"
        );
        assert_eq!(
            human_at(&pool, &scoped, caller, agent, retired).await,
            None,
            "filed at or after the retirement"
        );
        assert_eq!(
            human_at(&pool, &scoped, caller, agent, linked - Duration::days(1)).await,
            None,
            "a link retired later never reaches back before its creation"
        );
    }

    // A link recorded already retired (107 section 7).
    let (op2, _) = human(&pool, "Retired-link Operator").await;
    let (old, _) = fixture::seed_agent_with_group(&pool, "old-identity").await;
    let out = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r = AgentRepository::link_retired_agent(&mut conn, old, op2).await;
        (conn, r)
    })
    .await
    .expect("record a retired link");
    assert!(out.link_retired, "CALIBRATION: recorded retired");
    let recorded = linked_at(&pool, old).await;
    assert_eq!(
        human_at(&pool, &scoped, stranger, old, recorded - us).await,
        Some(op2),
        "the operator owns what the identity filed before the link was recorded"
    );
    assert_eq!(
        human_at(&pool, &scoped, stranger, old, recorded + us).await,
        None,
        "and nothing after"
    );

    // A client allowance, later revoked.
    let (op3, _) = human(&pool, "Allowance Operator").await;
    let (allowed, client) = allowance_bound(&pool, op3).await;
    let added: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT added_at FROM author_binding_clients WHERE client_id = $1")
            .bind(client)
            .fetch_one(&pool)
            .await
            .expect("added_at");
    assert_eq!(
        human_at(&pool, &scoped, stranger, allowed, added - us).await,
        None,
        "before the allowance"
    );
    assert_eq!(
        human_at(&pool, &scoped, stranger, allowed, added).await,
        Some(op3),
        "while the allowance is in force"
    );
    let revoked: bool = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r: bool = sqlx::query_scalar(
            "SELECT revoked_now FROM public.epigraph_revoke_author_binding_client($1, $2)",
        )
        .bind(client)
        .bind("bound-at test")
        .fetch_one(&mut *conn)
        .await
        .expect("revoke");
        (conn, r)
    })
    .await;
    assert!(revoked, "CALIBRATION");
    let revoked_at: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT revoked_at FROM author_binding_clients WHERE client_id = $1")
            .bind(client)
            .fetch_one(&pool)
            .await
            .expect("revoked_at");
    for caller in [stranger, op3] {
        assert_eq!(
            human_at(&pool, &scoped, caller, allowed, revoked_at - us).await,
            Some(op3),
            "filed while the allowance was in force"
        );
        assert_eq!(
            human_at(&pool, &scoped, caller, allowed, revoked_at).await,
            None,
            "filed at or after the revocation"
        );
    }
}

/// The block of claim `claim`, filed by `agent`, read with the claim row's
/// REAL `created_at` (not a reading instant), as `caller` sees it.
async fn claim_block_as_filed(
    pool: &PgPool,
    scoped: &ScopedPool,
    caller: Uuid,
    claim: Uuid,
    agent: Uuid,
) -> AuthoredBy {
    let created_at: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT created_at FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .expect("the claim's created_at");
    let viewer = Viewer::resolve(pool, caller).await.expect("resolve");
    let mut read = scoped.read_as(&viewer).await.expect("stamped read");
    let out = AuthoredByRepository::for_claim(
        &mut read,
        &viewer,
        claim,
        agent,
        created_at,
        PromptSnapshotAudience::OperatorAndAdmins,
    )
    .await
    .expect("authored_by");
    read.commit().await.expect("finish");
    out
}

/// Each ingester's human is the one its agent was bound to when IT ingested
/// (its record's time), not when the claim was filed and not now: an ingester
/// whose live link was retired between the claim's filing and its ingest
/// names nobody; one linked only after the claim was filed, and still linked
/// when it ingested, names its operator; and the reading changes neither.
#[sqlx::test(migrations = "../../migrations")]
async fn each_ingesters_human_is_the_one_bound_when_it_ingested(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (op, _) = human(&pool, "Retired-link Operator").await;
    let (op2, _) = human(&pool, "Later-link Operator").await;
    let (filer, _) = fixture::seed_agent_with_group(&pool, "filer").await;
    let (retiring, _) = fixture::seed_agent_with_group(&pool, "retiring-ingester").await;
    let (late, _) = fixture::seed_agent_with_group(&pool, "late-linked-ingester").await;
    link(&pool, retiring, op).await;

    let claim = fixture::seed_public_claim(&pool, filer, "filed before either ingest").await;
    let calibrate = claim_block_as_filed(&pool, &scoped, stranger, claim, filer).await;
    assert!(
        calibrate.corroboration().ingesters.is_empty(),
        "CALIBRATION"
    );

    let outcome: String = sqlx::query_scalar(
        "SELECT outcome FROM public.epigraph_retire_operator_link($1, 'ingester test', true)",
    )
    .bind(retiring)
    .fetch_one(&pool)
    .await
    .expect("retire");
    assert_eq!(outcome, "retired", "CALIBRATION");
    link(&pool, late, op2).await;
    let d1 = paper(
        &pool,
        "10.0000/fixture.ingested-after-retire",
        "After Retire",
    )
    .await;
    let d2 = paper(&pool, "10.0000/fixture.ingested-after-link", "After Link").await;
    ingested(&pool, d1, claim, retiring, false, &[]).await;
    ingested(&pool, d2, claim, late, false, &[]).await;

    for caller in [stranger, op, op2] {
        let block = claim_block_as_filed(&pool, &scoped, caller, claim, filer).await;
        let AuthoredBy::Agent(a) = &block else {
            panic!("converging ingests leave the filer the author: {block:?}");
        };
        assert_eq!(a.filer.human, None, "the filer was bound to nobody");
        assert_eq!(
            a.corroboration
                .ingesters
                .iter()
                .map(|i| (i.agent.id, i.human.as_ref().map(|h| h.id)))
                .collect::<Vec<_>>(),
            vec![(retiring, None), (late, Some(op2))],
            "each ingester's human at its own ingest"
        );
    }
}

/// `INSERT` one `security_events` row on `conn`: `(event_type, agent_id,
/// details {operator_id}, created_at or now())`.
async fn plant_event(
    conn: &mut sqlx::PgConnection,
    event_type: &str,
    agent: Uuid,
    operator: Uuid,
    created_at: Option<chrono::DateTime<Utc>>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO security_events (event_type, agent_id, success, details, created_at) \
         VALUES ($1, $2, true, jsonb_build_object('operator_id', $3::text), \
                 COALESCE($4, now()))",
    )
    .bind(event_type)
    .bind(agent)
    .bind(operator)
    .bind(created_at)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// The retirement instant is read from the `operator.link_retired` audit row,
/// and migration 191's restrictive policy makes that row the trigger's alone.
/// Both arms the permissive append policy admits are refused for it, with or
/// without a backdated `created_at`: a session stamped as the agent itself,
/// and an application session with no principal. CALIBRATION: the same
/// sessions append a benign event attributed the same way, so the refusal is
/// the restrictive policy's. No planted row cuts a live agent's claims off
/// its human.
#[sqlx::test(migrations = "../../migrations")]
async fn an_application_session_cannot_plant_or_backdate_a_retirement(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (op, _) = human(&pool, "Linked Operator").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "agent").await;
    link(&pool, agent, op).await;
    let plain = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let as_agent = Viewer::resolve(&pool, agent).await.expect("resolve");
    let backdated = Some(Utc::now() - Duration::days(30));

    for created_at in [None, backdated] {
        // No principal (the append policy's pre-authentication arm).
        let mut conn = plain.acquire().await.expect("conn");
        plant_event(&mut conn, "test.provenance_benign", agent, op, created_at)
            .await
            .expect("CALIBRATION: a principal-less session appends a benign event");
        assert!(
            plant_event(&mut conn, "operator.link_retired", agent, op, created_at)
                .await
                .is_err(),
            "no principal: refused (created_at {created_at:?})"
        );
        drop(conn);

        // Stamped as the agent itself (the append policy's attribution arm).
        let mut tx = scoped.begin_as(&as_agent).await.expect("stamped write");
        plant_event(&mut tx, "test.provenance_benign", agent, op, created_at)
            .await
            .expect("CALIBRATION: the agent appends a benign event about itself");
        tx.commit().await.expect("commit");
        let mut tx = scoped.begin_as(&as_agent).await.expect("stamped write");
        assert!(
            plant_event(&mut tx, "operator.link_retired", agent, op, created_at)
                .await
                .is_err(),
            "stamped as the agent: refused (created_at {created_at:?})"
        );
        drop(tx);
    }

    let planted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE agent_id = $1 AND event_type = 'operator.link_retired'",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(planted, 0, "no retirement row landed");
    assert_eq!(
        human_at(
            &pool,
            &scoped,
            stranger,
            agent,
            Utc::now() + Duration::days(1)
        )
        .await,
        Some(op)
    );
}

// ── Documents: the creating ingest's authors first, the filer apart ────────

/// An author node: a bare agent row named `name` (no group, no human).
async fn author_node(pool: &PgPool, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    let pk: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query("INSERT INTO agents (id, public_key, display_name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(&pk)
        .bind(name)
        .execute(pool)
        .await
        .expect("seed an author node");
    id
}

async fn paper(pool: &PgPool, doi: &str, title: &str) -> Uuid {
    sqlx::query_scalar("INSERT INTO papers (doi, title) VALUES ($1, $2) RETURNING id")
        .bind(doi)
        .bind(title)
        .fetch_one(pool)
        .await
        .expect("seed a paper")
}

/// An edge whose tenancy the endpoint trigger stamps (public endpoints give a
/// public edge).
async fn edge(
    pool: &PgPool,
    (source, source_type): (Uuid, &str),
    (target, target_type): (Uuid, &str),
    relationship: &str,
    properties: Value,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, properties) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(target_type)
    .bind(relationship)
    .bind(properties)
    .fetch_one(pool)
    .await
    .expect("seed an edge")
}

/// Force an edge private to `group`. Administrative only: no application
/// path makes a public claim's assertion private (the insert trigger takes
/// the endpoints' meet), so this state arises only from such an UPDATE.
async fn private_to(pool: &PgPool, edge: Uuid, group: Uuid) {
    let n = sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(edge)
    .bind(group)
    .execute(pool)
    .await
    .expect("make the edge group-private")
    .rows_affected();
    assert_eq!(n, 1);
}

/// The ingest's record that `by` ingested `paper`, (per `created`) whether
/// that ingest created the claim, and the authors it resolved (`authors`, on a
/// creation the claim's primary authors), written with the walk's own
/// primitive.
async fn record(
    pool: &PgPool,
    paper: Uuid,
    claim: Uuid,
    by: Uuid,
    created: bool,
    authors: &[Uuid],
) {
    let mut conn = pool.acquire().await.expect("conn");
    let wrote = ClaimIngestRepository::record_signed_conn(
        &mut conn,
        None,
        paper,
        claim,
        by,
        created,
        authors,
        "ingest_document",
        "test-pipeline",
    )
    .await
    .expect("record");
    assert!(wrote, "CALIBRATION: a new record");
}

/// An edge as `by`'s document ingest writes it: ingest-written (marked), with
/// the walk's own writer. Returns the edge.
async fn ingest_edge(
    pool: &PgPool,
    by: Uuid,
    (source, source_type): (Uuid, &str),
    (target, target_type): (Uuid, &str),
    relationship: &str,
    properties: Value,
) -> Uuid {
    let mut conn = pool.acquire().await.expect("conn");
    epigraph_db::create_ingest_written_edge_if_absent_conn(
        &mut conn,
        None,
        "ingest_document",
        by,
        source,
        source_type,
        target,
        target_type,
        relationship,
        Some(properties),
    )
    .await
    .expect("an ingest-written edge")
    .0
    .id
}

/// The document's `asserts` edge onto the claim, as `by`'s walk writes it,
/// AND the ingest's record of it. Returns the asserts edge.
async fn ingested(
    pool: &PgPool,
    paper: Uuid,
    claim: Uuid,
    by: Uuid,
    created: bool,
    authors: &[Uuid],
) -> Uuid {
    let e = ingest_edge(
        pool,
        by,
        (paper, "paper"),
        (claim, "claim"),
        "asserts",
        json!({}),
    )
    .await;
    record(pool, paper, claim, by, created, authors).await;
    e
}

/// `author`'s authorship of `paper`, as `by`'s document ingest writes it.
async fn authored(pool: &PgPool, author: Uuid, paper: Uuid, by: Uuid, properties: Value) -> Uuid {
    ingest_edge(
        pool,
        by,
        (author, "agent"),
        (paper, "paper"),
        "authored",
        properties,
    )
    .await
}

/// The block of the real claim `claim`, filed by `agent`, as `caller` sees it.
async fn claim_block(
    pool: &PgPool,
    scoped: &ScopedPool,
    caller: Uuid,
    claim: Uuid,
    agent: Uuid,
) -> AuthoredBy {
    let viewer = Viewer::resolve(pool, caller).await.expect("resolve");
    let mut read = scoped.read_as(&viewer).await.expect("stamped read");
    let out = AuthoredByRepository::for_claim(
        &mut read,
        &viewer,
        claim,
        agent,
        Utc::now() + Duration::seconds(5),
        PromptSnapshotAudience::OperatorAndAdmins,
    )
    .await
    .expect("authored_by");
    read.commit().await.expect("finish");
    out
}

fn literature(block: &AuthoredBy) -> &epigraph_db::LiteratureAuthorship {
    match block {
        AuthoredBy::Literature(l) => l,
        AuthoredBy::Agent(_) => panic!("expected a literature block: {block:?}"),
    }
}

fn ids(list: &[epigraph_db::PaperAuthor]) -> Vec<Uuid> {
    list.iter().map(|a| a.id).collect()
}

/// A claim a document's ingest CREATED names that document's authors first,
/// in position order with role and affiliations, keeps an ingester's
/// uncountersigned naming apart as pending (with who named them), shows the
/// filer apart as `ingested_by`, lists a converging document as
/// corroborating, and lists every ingester with its human. Agent-to-claim
/// `asserts` edges are not authors.
#[sqlx::test(migrations = "../../migrations")]
async fn a_created_claim_names_its_documents_authors_first_and_the_filer_apart(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (operator, _) = human(&pool, "Operator Fixture").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (ingester, _) = fixture::seed_agent_with_group(&pool, "ingester").await;
    named(&pool, ingester, "ingest-fixture").await;
    link(&pool, ingester, operator).await;
    let (second, _) = fixture::seed_agent_with_group(&pool, "second-ingester").await;
    let claim = fixture::seed_public_claim(&pool, ingester, "a literature fixture claim").await;
    let doc = paper(&pool, "10.0000/fixture.one", "Fixture Paper One").await;
    let other = paper(&pool, "10.0000/fixture.two", "Fixture Paper Two").await;
    let other_author = author_node(&pool, "Other Author").await;
    authored(&pool, other_author, other, second, json!({"position": 0})).await;

    let third = author_node(&pool, "Third Author").await;
    let first_a = author_node(&pool, "First Author").await;
    let first_b = author_node(&pool, "Also First").await;
    let second_author = author_node(&pool, "Second Author").await;
    let unplaced = author_node(&pool, "Unplaced Author").await;
    let named_person = author_node(&pool, "Named Person").await;
    // The creating ingest records the authors it resolved; the converging
    // document's ingest records its own.
    ingested(
        &pool,
        doc,
        claim,
        ingester,
        true,
        &[first_a, first_b, second_author, third, unplaced],
    )
    .await;
    ingested(&pool, other, claim, second, false, &[other_author]).await;
    authored(
        &pool,
        third,
        doc,
        ingester,
        json!({"position": 2, "role": "corresponding", "affiliations": ["Lab A", null, "Lab B"]}),
    )
    .await;
    authored(
        &pool,
        first_a,
        doc,
        ingester,
        json!({"position": 0, "role": "author"}),
    )
    .await;
    authored(&pool, first_b, doc, ingester, json!({"position": 0})).await;
    authored(
        &pool,
        second_author,
        doc,
        ingester,
        json!({"position": 1, "affiliations": "Lab C"}),
    )
    .await;
    authored(&pool, unplaced, doc, ingester, json!({"position": "x"})).await;
    authored(
        &pool,
        named_person,
        doc,
        second,
        json!({"position": 3, "pending_countersign": true, "ingested_by": second.to_string()}),
    )
    .await;
    // An authorship a LATER ingest of the same document added: listed apart,
    // never primary. That ingest converged on the claim, so it recorded it.
    let added_later = author_node(&pool, "Added Later").await;
    authored(&pool, added_later, doc, second, json!({"position": 1})).await;
    ingested(
        &pool,
        doc,
        claim,
        second,
        false,
        &[named_person, added_later],
    )
    .await;
    // A principal that ingested the same document key WITHOUT recording this
    // claim: none of its rows, plain or pending, is an author of the claim.
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "outsider-ingester").await;
    let outsider_name = author_node(&pool, "Outsider Name").await;
    authored(&pool, outsider_name, doc, outsider, json!({"position": 0})).await;
    authored(
        &pool,
        first_a,
        doc,
        outsider,
        json!({"position": 0, "pending_countersign": true, "ingested_by": outsider.to_string()}),
    )
    .await;
    // An authorship no ingest wrote (a row from before the ingest marked its
    // edges, or a hand-written one): never an author.
    let unmarked = author_node(&pool, "Unmarked Author").await;
    edge(
        &pool,
        (unmarked, "agent"),
        (doc, "paper"),
        "authored",
        json!({"position": 0}),
    )
    .await;
    let claim_asserter = author_node(&pool, "Claim Asserter").await;
    edge(
        &pool,
        (claim_asserter, "agent"),
        (claim, "claim"),
        "asserts",
        json!({}),
    )
    .await;

    let block = claim_block(&pool, &scoped, stranger, claim, ingester).await;
    let lit = literature(&block);
    let p = &lit.paper;
    assert_eq!(p.paper.id, doc);
    assert_eq!(p.paper.doi, "10.0000/fixture.one");
    assert_eq!(p.paper.title.as_deref(), Some("Fixture Paper One"));
    assert!(!p.authors_truncated);
    assert_eq!(
        ids(&p.authors),
        vec![first_a, first_b, second_author, third, unplaced],
        "by position (a shared one in recording order), a missing one last; never the \
         claim asserter, never the pending person, never an authorship no ingest wrote"
    );
    assert!(
        !ids(&p.authors)
            .iter()
            .chain(ids(&p.pending_authors).iter())
            .chain(ids(&p.added_authors).iter())
            .any(|a| *a == outsider_name),
        "a principal that never recorded the claim adds no author to it"
    );
    let by_id = |id: Uuid| p.authors.iter().find(|a| a.id == id).expect("listed");
    let t = by_id(third);
    assert_eq!(t.display_name.as_deref(), Some("Third Author"));
    assert_eq!(t.position, Some(2));
    assert_eq!(t.role, "corresponding");
    assert_eq!(
        t.affiliations,
        vec!["Lab A".to_string(), "Lab B".to_string()]
    );
    assert_eq!(by_id(first_b).role, "author", "a missing role reads author");
    assert!(
        by_id(second_author).affiliations.is_empty(),
        "a non-array is none"
    );
    assert_eq!(by_id(unplaced).position, None);
    assert!(p
        .authors
        .iter()
        .all(|a| !a.pending_countersign && a.named_by.is_none()));

    assert_eq!(ids(&p.pending_authors), vec![named_person], "pending apart");
    assert_eq!(
        ids(&p.added_authors),
        vec![added_later],
        "an author the creating ingest did not record is listed apart"
    );
    assert_eq!(
        p.added_authors[0].added_by.as_ref().map(|a| a.id),
        Some(second),
        "with the ingest that added it"
    );
    assert!(p.authors.iter().all(|a| a.added_by.is_none()));
    assert!(p.pending_authors[0].pending_countersign);
    assert_eq!(
        p.pending_authors[0].named_by.as_ref().map(|n| n.id),
        Some(second),
        "the ingester whose word it is"
    );

    assert_eq!(lit.ingested_by.agent.id, ingester);
    assert_eq!(
        lit.ingested_by.human.as_ref().map(|h| h.id),
        Some(operator),
        "the ingesting human is shown apart, to every reader"
    );
    let c = &lit.corroboration;
    assert_eq!(
        c.corroborated_by
            .iter()
            .map(|p| p.paper.id)
            .collect::<Vec<_>>(),
        vec![other],
        "the converging document corroborates"
    );
    assert_eq!(ids(&c.corroborated_by[0].authors), vec![other_author]);
    assert_eq!(
        c.ingesters
            .iter()
            .map(|i| (i.agent.id, i.paper_id, i.created_claim))
            .collect::<Vec<_>>(),
        vec![
            (ingester, doc, true),
            (second, other, false),
            (second, doc, false)
        ],
        "every ingester, oldest first"
    );
    assert_eq!(
        c.ingesters[0].human.as_ref().map(|h| h.id),
        Some(operator),
        "each ingester's human, bound when it ingested"
    );
    assert_eq!(c.ingesters[1].human, None, "an unbound ingester has none");

    let wire = serde_json::to_value(&block).expect("serialize");
    assert_eq!(wire["source"], json!("literature"));
    assert!(
        wire.get("agent").is_none(),
        "the filer is not primary: {wire}"
    );
    assert_eq!(
        wire["paper"]["pending_authors"][0]["pending_countersign"],
        json!(true)
    );
    assert_eq!(
        wire["ingesters"].as_array().map(Vec::len),
        Some(3),
        "{wire}"
    );
}

/// A recorded author is primary only on the CREATING ingest's own
/// authorship row. When the creator's record names an author but only
/// another ingest of the claim wrote that author's row (the creator's own
/// write was withheld, e.g. by an older row of the same fact), the other
/// ingest's row never makes the author primary: it is that ingest's word,
/// listed under `added_authors` with who wrote it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_author_is_primary_only_on_the_creating_ingests_own_row(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (creator, _) = fixture::seed_agent_with_group(&pool, "creator").await;
    let (later, _) = fixture::seed_agent_with_group(&pool, "later-ingester").await;
    let claim = fixture::seed_public_claim(&pool, creator, "an own-row claim").await;
    let doc = paper(&pool, "10.0000/fixture.ownrow", "Own Row Paper").await;
    let lead = author_node(&pool, "Own Row Lead").await;
    let borrowed = author_node(&pool, "Borrowed Row").await;
    authored(&pool, lead, doc, creator, json!({"position": 0})).await;
    authored(&pool, borrowed, doc, later, json!({"position": 1})).await;
    ingested(&pool, doc, claim, creator, true, &[lead, borrowed]).await;
    ingested(&pool, doc, claim, later, false, &[borrowed]).await;

    let block = claim_block(&pool, &scoped, stranger, claim, creator).await;
    let p = &literature(&block).paper;
    assert_eq!(
        ids(&p.authors),
        vec![lead],
        "only the creator's own row backs a primary author"
    );
    assert_eq!(ids(&p.added_authors), vec![borrowed], "{p:?}");
    assert_eq!(
        p.added_authors[0].added_by.as_ref().map(|a| a.id),
        Some(later),
        "the other ingest's word, with who wrote it"
    );
    assert!(p.pending_authors.is_empty(), "{p:?}");
}

/// Retract `author`'s `authored` edges into `paper` as the operator's
/// replacement does: the walk's own primitive on a bypass (maintenance)
/// viewer.
async fn retract_authorship(pool: &PgPool, paper: Uuid, author: Uuid) {
    let (_maintenance, viewer) = fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("conn");
    let (authored, _) =
        epigraph_db::PaperRepository::retract_author_conn(&mut conn, &viewer, paper, author)
            .await
            .expect("retract the authorship");
    assert!(authored >= 1, "CALIBRATION: an authorship was retracted");
}

/// The operator's author replacement shows the replacing author as PRIMARY
/// in the replaced recorded author's place, and leaves the creation record as
/// it was. Whom it replaced (`replaces`) is shown to a privileged session
/// only, as the edge key it comes from is. Only the replacement's own state
/// counts: a `replaces_author` naming a recorded author whose row is still in
/// force, naming an author the record never named, or written BEFORE the
/// recorded author's row was retracted (the replacement writes the key only
/// in the transaction that retracts it) makes nobody primary.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operator_replacement_puts_the_replacing_author_in_the_recorded_ones_place(
    pool: PgPool,
) {
    use epigraph_db::AUTHORED_REPLACES_KEY as REPLACES;
    let scoped = app_scoped(&pool).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (creator, _) = fixture::seed_agent_with_group(&pool, "creator").await;
    let claim = fixture::seed_public_claim(&pool, creator, "a replaced-author claim").await;
    let doc = paper(&pool, "10.0000/fixture.replaced", "Replaced Author Paper").await;
    let named = author_node(&pool, "Name Derived Lead").await;
    let second = author_node(&pool, "Kept Second").await;
    let unrecorded = author_node(&pool, "Never Recorded").await;
    authored(&pool, named, doc, creator, json!({"position": 0})).await;
    authored(&pool, second, doc, creator, json!({"position": 1})).await;
    authored(&pool, unrecorded, doc, creator, json!({"position": 2})).await;
    ingested(&pool, doc, claim, creator, true, &[named, second]).await;

    // A row naming a recorded author whose own row is still in force, and a
    // row naming an author the record never named (whose row IS retracted).
    let premature = author_node(&pool, "Premature Replacer").await;
    authored(
        &pool,
        premature,
        doc,
        creator,
        json!({"position": 0, REPLACES: named.to_string()}),
    )
    .await;
    retract_authorship(&pool, doc, unrecorded).await;
    let stray = author_node(&pool, "Stray Replacer").await;
    authored(
        &pool,
        stray,
        doc,
        creator,
        json!({"position": 2, REPLACES: unrecorded.to_string()}),
    )
    .await;
    let block = claim_block(&pool, &scoped, stranger, claim, creator).await;
    let p = &literature(&block).paper;
    assert_eq!(
        ids(&p.authors),
        vec![named, second],
        "no replacement while the named author's row is in force, and none of an author \
         the record never named"
    );
    assert_eq!(ids(&p.added_authors), vec![premature, stray], "{p:?}");
    assert!(
        p.authors
            .iter()
            .chain(p.added_authors.iter())
            .all(|a| a.replaces.is_none()),
        "{p:?}"
    );

    // The replacement: the recorded author's row is retracted, and the
    // replacing author's row names it.
    let records_before = ingest_records_json(&pool, claim).await;
    let replacing = author_node(&pool, "Replacing Person").await;
    retract_authorship(&pool, doc, named).await;
    authored(
        &pool,
        replacing,
        doc,
        creator,
        json!({"position": 0, REPLACES: named.to_string()}),
    )
    .await;
    let block = claim_block(&pool, &scoped, stranger, claim, creator).await;
    let p = &literature(&block).paper;
    assert_eq!(
        ids(&p.authors),
        vec![replacing, second],
        "the row written with the retraction stands in the replaced author's place; the one \
         written while that author's row was still in force does not"
    );
    assert_eq!(ids(&p.added_authors), vec![premature, stray], "{p:?}");
    assert!(
        p.authors.iter().all(|a| a.replaces.is_none()),
        "whom it replaced is the edge's identity key: never shown to an ordinary reader: {p:?}"
    );
    let wire = serde_json::to_value(&block).expect("serialize");
    assert!(
        wire["paper"]["authors"]
            .as_array()
            .expect("authors")
            .iter()
            .all(|a| a.get("replaces").is_none()),
        "absent, not null: {wire}"
    );
    assert_eq!(
        ingest_records_json(&pool, claim).await,
        records_before,
        "the creation record is unchanged"
    );

    // A privileged session (the harness's superuser pool bypasses, as a
    // maintenance session does) is shown whom each replacing author replaced.
    let privileged = fixture::scoped_pool(&pool).await;
    let block = claim_block(&pool, &privileged, stranger, claim, creator).await;
    let p = &literature(&block).paper;
    assert_eq!(ids(&p.authors), vec![replacing, second]);
    let by_id = |id: Uuid| p.authors.iter().find(|a| a.id == id).expect("listed");
    let replaces = by_id(replacing).replaces.as_ref().expect("names whom");
    assert_eq!(replaces.id, named);
    assert_eq!(replaces.display_name.as_deref(), Some("Name Derived Lead"));
    assert_eq!(by_id(second).replaces, None);
    let wire = serde_json::to_value(&block).expect("serialize");
    let authors = wire["paper"]["authors"].as_array().expect("authors");
    assert_eq!(authors[0]["replaces"]["id"], json!(named.to_string()));
    assert!(
        authors[1].get("replaces").is_none(),
        "absent, not null, on an author that replaced nobody: {wire}"
    );
}

/// A second, in-force copy of the ingest-written edge `edge` (same writer,
/// same marker). No application writer makes one (the ingest writer keeps one
/// row of a fact per principal, retracted or not); it stands for a state a
/// later change could make reachable.
async fn in_force_copy(pool: &PgPool, edge: Uuid) -> Uuid {
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
        .bind(epigraph_db::INGEST_WRITTEN_SETTING)
        .execute(&mut *tx)
        .await
        .expect("declare the ingest write");
    let id = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, properties) \
         SELECT source_id, source_type, target_id, target_type, relationship, properties \
           FROM edges WHERE id = $1 RETURNING id",
    )
    .bind(edge)
    .fetch_one(&mut *tx)
    .await
    .expect("copy the edge");
    tx.commit().await.expect("commit");
    id
}

/// A replacement counts only against the CREATING ingest's own rows of the
/// recorded author: while that ingest still has an in-force row of the author
/// beside its retracted one, the author stays primary and the replacing
/// author is only added; and another ingest's retracted row of a recorded
/// author is no retraction of the record (the creator never wrote one), so a
/// row naming that author replaces nobody.
#[sqlx::test(migrations = "../../migrations")]
async fn a_replacement_counts_only_against_the_creating_ingests_own_rows(pool: PgPool) {
    use epigraph_db::AUTHORED_REPLACES_KEY as REPLACES;
    let scoped = app_scoped(&pool).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (creator, _) = fixture::seed_agent_with_group(&pool, "creator").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "other-ingester").await;
    let claim = fixture::seed_public_claim(&pool, creator, "an own-rows claim").await;
    let doc = paper(&pool, "10.0000/fixture.ownrows", "Own Rows Paper").await;
    let restored = author_node(&pool, "Restored Lead").await;
    let foreign = author_node(&pool, "Foreign Row Author").await;
    let first = authored(&pool, restored, doc, creator, json!({"position": 0})).await;
    authored(&pool, foreign, doc, other, json!({"position": 1})).await;
    ingested(&pool, doc, claim, creator, true, &[restored, foreign]).await;

    // The creator's row of `restored` is retracted, yet an in-force row of it
    // by the creator remains; `foreign`'s only row (another ingest's) is
    // retracted.
    retract_authorship(&pool, doc, restored).await;
    in_force_copy(&pool, first).await;
    retract_authorship(&pool, doc, foreign).await;
    let over_restored = author_node(&pool, "Over Restored").await;
    let over_foreign = author_node(&pool, "Over Foreign").await;
    authored(
        &pool,
        over_restored,
        doc,
        creator,
        json!({"position": 0, REPLACES: restored.to_string()}),
    )
    .await;
    authored(
        &pool,
        over_foreign,
        doc,
        creator,
        json!({"position": 1, REPLACES: foreign.to_string()}),
    )
    .await;

    // An ordinary reader and a privileged session (the harness's superuser
    // pool bypasses, as a maintenance session does) read the same authors.
    let privileged = fixture::scoped_pool(&pool).await;
    for scoped in [&scoped, &privileged] {
        let block = claim_block(&pool, scoped, stranger, claim, creator).await;
        let p = &literature(&block).paper;
        assert_eq!(
            ids(&p.authors),
            vec![restored],
            "the creator's in-force row keeps its author primary and replaced by nobody; \
             another ingest's retracted row replaces nobody"
        );
        assert_eq!(
            ids(&p.added_authors),
            vec![over_restored, over_foreign],
            "{p:?}"
        );
        assert!(
            p.authors
                .iter()
                .chain(p.added_authors.iter())
                .all(|a| a.replaces.is_none()),
            "{p:?}"
        );
    }
}

/// The claim's ingest records (edge properties), in a stable order.
async fn ingest_records_json(pool: &PgPool, claim: Uuid) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT properties FROM edges \
          WHERE target_id = $1 AND relationship = 'ingested_claim' ORDER BY id",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("ingest records")
}

/// No number of authorships a later ingest adds to the creating document
/// can push a recorded (primary) author out of the bounded listing: the
/// recorded authors are listed first in the one bounded read, whatever their
/// position and however many others sort before them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_author_is_never_pushed_out_by_added_ones(pool: PgPool) {
    use epigraph_db::authored_by::MAX_PAPER_AUTHORS;
    let scoped = app_scoped(&pool).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (ingester, _) = fixture::seed_agent_with_group(&pool, "ingester").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "other-ingester").await;
    let claim = fixture::seed_public_claim(&pool, ingester, "a pushed-at claim").await;
    let doc = paper(&pool, "10.0000/fixture.pushout", "Crowded Paper").await;
    // Written FIRST, at the lowest position: every one sorts before the
    // recorded author in the listing's own order.
    for i in 0..(MAX_PAPER_AUTHORS + 5) {
        let a = author_node(&pool, &format!("Crowding Author {i}")).await;
        authored(&pool, a, doc, other, json!({"position": 0})).await;
    }
    let lead = author_node(&pool, "Recorded Lead").await;
    authored(&pool, lead, doc, ingester, json!({"position": 7})).await;
    ingested(&pool, doc, claim, ingester, true, &[lead]).await;
    // The crowding ingest converged on the claim (its rows are read only
    // for a claim it recorded).
    ingested(&pool, doc, claim, other, false, &[]).await;

    let block = claim_block(&pool, &scoped, stranger, claim, ingester).await;
    let p = &literature(&block).paper;
    assert_eq!(
        ids(&p.authors),
        vec![lead],
        "the recorded author stays listed"
    );
    assert_eq!(
        p.added_authors.len(),
        MAX_PAPER_AUTHORS - 1,
        "the rest of the window"
    );
    assert!(p.authors_truncated, "and the cut is reported");
    assert!(p
        .added_authors
        .iter()
        .all(|a| a.added_by.as_ref().map(|b| b.id) == Some(other)));
}

/// Only the CREATING ingest makes a document primary. A claim no record
/// says a document created (filed directly, then repeated by a document),
/// or whose creation record names someone other than its filer, is the
/// filer's: the document is corroborating. A bare `asserts` edge with no
/// record is not read at all.
#[sqlx::test(migrations = "../../migrations")]
async fn only_the_creating_ingest_makes_a_document_primary(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (filer, _) = fixture::seed_agent_with_group(&pool, "filer").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "other-ingester").await;
    let plain = fixture::seed_public_claim(&pool, filer, "no document recorded this").await;
    let none = serde_json::to_value(claim_block(&pool, &scoped, stranger, plain, filer).await)
        .expect("serialize");
    assert_eq!(none["source"], json!("agent"), "CALIBRATION: {none}");

    // A bare asserts edge: no record.
    let bare_claim = fixture::seed_public_claim(&pool, filer, "barely asserted").await;
    let bare = paper(&pool, "10.0000/fixture.bare", "Bare Paper").await;
    edge(
        &pool,
        (bare, "paper"),
        (bare_claim, "claim"),
        "asserts",
        json!({}),
    )
    .await;
    edge(
        &pool,
        (author_node(&pool, "Bare Author").await, "agent"),
        (bare, "paper"),
        "authored",
        json!({"position": 0}),
    )
    .await;
    assert_eq!(
        serde_json::to_value(claim_block(&pool, &scoped, stranger, bare_claim, filer).await)
            .expect("serialize"),
        none,
        "a bare asserts edge reads exactly as no document"
    );

    // Repeated by a document whose ingest did not create the claim.
    let repeated = fixture::seed_public_claim(&pool, filer, "stated, then repeated").await;
    let doc = paper(&pool, "10.0000/fixture.repeat", "Repeating Paper").await;
    ingested(&pool, doc, repeated, other, false, &[]).await;
    let block = claim_block(&pool, &scoped, stranger, repeated, filer).await;
    let AuthoredBy::Agent(a) = &block else {
        panic!("a repeated claim stays its filer's: {block:?}");
    };
    assert_eq!(a.filer.agent.id, filer);
    assert_eq!(
        a.corroboration
            .corroborated_by
            .iter()
            .map(|p| p.paper.id)
            .collect::<Vec<_>>(),
        vec![doc]
    );
    assert_eq!(
        a.corroboration
            .ingesters
            .iter()
            .map(|i| (i.agent.id, i.created_claim))
            .collect::<Vec<_>>(),
        vec![(other, false)]
    );

    // A record that says "created" but names someone other than the filer.
    let misnamed = fixture::seed_public_claim(&pool, filer, "creation misattributed").await;
    let doc2 = paper(&pool, "10.0000/fixture.misnamed", "Misnamed Paper").await;
    ingested(&pool, doc2, misnamed, other, true, &[]).await;
    assert!(
        matches!(
            claim_block(&pool, &scoped, stranger, misnamed, filer).await,
            AuthoredBy::Agent(_)
        ),
        "a creation record is the creator's only when it names the filer"
    );
}

/// A document whose assertion the caller cannot read, or whose assertion is
/// retracted, is no document: the caller gets the agent block, byte for byte
/// the block of a claim no document recorded. An `authored` edge the caller
/// cannot read is no author.
#[sqlx::test(migrations = "../../migrations")]
async fn a_document_edge_the_caller_cannot_read_is_no_document(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "member").await;
    let (ingester, _) = fixture::seed_agent_with_group(&pool, "ingester").await;
    let plain = fixture::seed_public_claim(&pool, ingester, "no document asserts this").await;

    let hidden_claim = fixture::seed_public_claim(&pool, ingester, "privately asserted").await;
    let hidden_doc = paper(&pool, "10.0000/fixture.hidden", "Hidden Paper").await;
    let e = ingested(&pool, hidden_doc, hidden_claim, ingester, true, &[]).await;
    private_to(&pool, e, group).await;
    authored(
        &pool,
        author_node(&pool, "Hidden Author").await,
        hidden_doc,
        ingester,
        json!({"position": 0}),
    )
    .await;

    assert_eq!(
        literature(&claim_block(&pool, &scoped, member, hidden_claim, ingester).await)
            .paper
            .paper
            .id,
        hidden_doc,
        "CONTROL: a member of the assertion's group sees the document"
    );
    let as_json = |b: AuthoredBy| serde_json::to_value(b).expect("serialize");
    let none = as_json(claim_block(&pool, &scoped, stranger, plain, ingester).await);
    assert_eq!(none["source"], json!("agent"), "CALIBRATION: {none}");
    assert_eq!(
        as_json(claim_block(&pool, &scoped, stranger, hidden_claim, ingester).await),
        none,
        "a hidden assertion reads exactly as no document"
    );

    // A retracted assertion.
    let retracted_claim = fixture::seed_public_claim(&pool, ingester, "once asserted").await;
    let old_doc = paper(&pool, "10.0000/fixture.retracted", "Retracted Paper").await;
    // Written by the ingest (marked), then retracted: only the in-force
    // condition keeps it out.
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SELECT set_config('epigraph.ingest_written_edge', 'on', true)")
        .execute(&mut *tx)
        .await
        .expect("declare the ingest's write");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, valid_from, valid_to) \
         VALUES ($1, 'paper', $2, 'claim', 'asserts', \
                 jsonb_build_object('ingest_written', \
                     jsonb_build_object('tool', 'ingest_document', 'by', $3::text)), \
                 now() - interval '2 hours', now() - interval '1 hour')",
    )
    .bind(old_doc)
    .bind(retracted_claim)
    .bind(ingester.to_string())
    .execute(&mut *tx)
    .await
    .expect("a retracted, ingest-written asserts edge");
    tx.commit().await.expect("commit");
    record(&pool, old_doc, retracted_claim, ingester, true, &[]).await;
    assert_eq!(
        as_json(claim_block(&pool, &scoped, member, retracted_claim, ingester).await),
        as_json(claim_block(&pool, &scoped, member, plain, ingester).await),
        "a retracted assertion is no document"
    );

    // A public document with one public and one group-private author edge.
    let open_claim = fixture::seed_public_claim(&pool, ingester, "openly asserted").await;
    let open_doc = paper(&pool, "10.0000/fixture.open", "Open Paper").await;
    let shown = author_node(&pool, "Shown Author").await;
    let kept = author_node(&pool, "Kept Author").await;
    ingested(&pool, open_doc, open_claim, ingester, true, &[kept, shown]).await;
    authored(&pool, shown, open_doc, ingester, json!({"position": 1})).await;
    let k = authored(&pool, kept, open_doc, ingester, json!({"position": 0})).await;
    private_to(&pool, k, group).await;
    let authors_of = |b: &AuthoredBy| ids(&literature(b).paper.authors);
    assert_eq!(
        authors_of(&claim_block(&pool, &scoped, member, open_claim, ingester).await),
        vec![kept, shown],
        "CONTROL: the member reads both author edges"
    );
    assert_eq!(
        authors_of(&claim_block(&pool, &scoped, stranger, open_claim, ingester).await),
        vec![shown],
        "a hidden authored edge is no author"
    );
}

/// Corroborating documents are listed in record order, at most
/// `MAX_PAPERS`, and each lists at most `MAX_PAPER_AUTHORS` authors; both
/// caps say when they cut. Every ingester is listed, past the paper cap.
#[sqlx::test(migrations = "../../migrations")]
async fn corroborating_documents_are_capped_and_every_ingester_is_listed(pool: PgPool) {
    use epigraph_db::authored_by::{MAX_PAPERS, MAX_PAPER_AUTHORS};
    let scoped = app_scoped(&pool).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (filer, _) = fixture::seed_agent_with_group(&pool, "filer").await;
    let claim = fixture::seed_public_claim(&pool, filer, "a converged claim").await;

    let mut docs = Vec::new();
    let mut first_ingester = None;
    for i in 0..=MAX_PAPERS {
        let d = paper(
            &pool,
            &format!("10.0000/fixture.many.{i}"),
            &format!("Paper {i}"),
        )
        .await;
        let (by, _) = fixture::seed_agent_with_group(&pool, "many-ingester").await;
        ingested(&pool, d, claim, by, false, &[]).await;
        first_ingester.get_or_insert(by);
        docs.push(d);
    }
    let first_ingester = first_ingester.expect("an ingester");
    for i in 0..=MAX_PAPER_AUTHORS {
        let a = author_node(&pool, &format!("Author {i}")).await;
        authored(&pool, a, docs[0], first_ingester, json!({"position": i})).await;
    }

    let block = claim_block(&pool, &scoped, stranger, claim, filer).await;
    let AuthoredBy::Agent(a) = &block else {
        panic!("{block:?}");
    };
    let c = &a.corroboration;
    assert!(
        c.corroborated_by_truncated,
        "one more document than the cap"
    );
    assert_eq!(
        c.corroborated_by
            .iter()
            .map(|p| p.paper.id)
            .collect::<Vec<_>>(),
        docs[..MAX_PAPERS].to_vec(),
        "in record order"
    );
    assert_eq!(c.corroborated_by[0].authors.len(), MAX_PAPER_AUTHORS);
    assert!(c.corroborated_by[0].authors_truncated);
    assert!(c.corroborated_by[1].authors.is_empty());
    assert_eq!(c.ingesters.len(), MAX_PAPERS + 1, "every ingester");
    assert!(!c.ingesters_truncated);
}

/// The same hidden edges, read on a SUPERUSER scoped connection, where row
/// security filters nothing: only the in-query viewer predicates decide. On
/// the application role the `edges` policy re-filters, so the test above
/// stays green without them; this one does not.
#[sqlx::test(migrations = "../../migrations")]
async fn the_document_and_author_edges_are_filtered_in_the_query_itself(pool: PgPool) {
    let superuser = fixture::scoped_pool(&pool).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "member").await;
    let (ingester, _) = fixture::seed_agent_with_group(&pool, "ingester").await;

    let hidden_claim = fixture::seed_public_claim(&pool, ingester, "privately asserted").await;
    let hidden_doc = paper(&pool, "10.0000/fixture.su.hidden", "Hidden Paper").await;
    let e = ingested(&pool, hidden_doc, hidden_claim, ingester, true, &[]).await;
    private_to(&pool, e, group).await;

    let open_claim = fixture::seed_public_claim(&pool, ingester, "openly asserted").await;
    let open_doc = paper(&pool, "10.0000/fixture.su.open", "Open Paper").await;
    let shown = author_node(&pool, "Shown Author").await;
    let kept = author_node(&pool, "Kept Author").await;
    ingested(&pool, open_doc, open_claim, ingester, true, &[kept, shown]).await;
    authored(&pool, shown, open_doc, ingester, json!({"position": 1})).await;
    let k = authored(&pool, kept, open_doc, ingester, json!({"position": 0})).await;
    private_to(&pool, k, group).await;

    assert!(
        matches!(
            claim_block(&pool, &superuser, member, hidden_claim, ingester).await,
            AuthoredBy::Literature(_)
        ),
        "CONTROL: the member's viewer admits the assertion"
    );
    assert!(
        matches!(
            claim_block(&pool, &superuser, stranger, hidden_claim, ingester).await,
            AuthoredBy::Agent(_)
        ),
        "the assertion predicate is in the query"
    );
    let block = claim_block(&pool, &superuser, stranger, open_claim, ingester).await;
    assert_eq!(
        ids(&literature(&block).paper.authors),
        vec![shown],
        "the authored-edge predicate is in the query"
    );
}

// ---------------------------------------------------------------------------
// The human-identity rule on the block (spec 2026-11-24, rows D1, T2)
// ---------------------------------------------------------------------------

async fn group_profile(pool: &PgPool, agent: Uuid) {
    sqlx::query(
        "UPDATE agents SET profile_visibility = 'group', profile_public_consented_at = NULL \
          WHERE id = $1",
    )
    .bind(agent)
    .execute(pool)
    .await
    .expect("group profile");
}

/// Row D1, after operator ruling C6: a human that INGESTED a claim it did not
/// file is listed among the ingesters, and its PUBLIC ingest record is a
/// public assertion of its own, so it is NAMED to an outsider (migration 332).
/// Before C6 the record named no one and the outsider got the C7 placeholder;
/// a marked public record the outsider can read now always names its
/// ingester, so that case no longer exists on this surface. CALIBRATION: with
/// the record made non-public (a privatized record, which the outsider cannot
/// read and so is not listed), the ingest no longer names the person, and the
/// outsider reads it unnamed (`oauth:<client row id>`) on its card. A teammate
/// sees the name throughout. The filer stays named.
#[sqlx::test(migrations = "../../migrations")]
async fn a_human_ingesters_public_record_names_it_to_every_reader(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "outsider").await;
    let (filer, _) = fixture::seed_agent_with_group(&pool, "filer").await;
    named(&pool, filer, "Filing Bot").await;
    let (ingesting_human, _) = human(&pool, "Gwendolyn Ingest").await;
    group_profile(&pool, ingesting_human).await;
    let (mate, _) = fixture::seed_agent_with_group(&pool, "teammate").await;
    let team = Uuid::new_v4();
    let pk: Vec<u8> = team.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, did_key, public_key, kind, display_name) \
         VALUES ($1, $2, $3, 'team', 'ingester team')",
    )
    .bind(team)
    .bind(format!("did:key:ingester-team-{team}"))
    .bind(&pk)
    .execute(&pool)
    .await
    .expect("team");
    for m in [ingesting_human, mate] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'writer')",
        )
        .bind(team)
        .bind(m)
        .execute(&pool)
        .await
        .expect("team membership");
    }
    let claim = fixture::seed_public_claim(&pool, filer, "a claim the human did not file").await;
    let d = paper(&pool, "10.0000/fixture.human-ingester", "Ingested").await;
    ingested(&pool, d, claim, ingesting_human, false, &[]).await;

    let ingester_name = |block: &AuthoredBy| {
        let AuthoredBy::Agent(a) = block else {
            panic!("the filer is the author: {block:?}");
        };
        assert_eq!(a.filer.agent.display_name.as_deref(), Some("Filing Bot"));
        let i = a
            .corroboration
            .ingesters
            .iter()
            .find(|i| i.agent.id == ingesting_human)
            .expect("the ingest is listed by id");
        i.agent.display_name.clone()
    };
    let out = claim_block_as_filed(&pool, &scoped, outsider, claim, filer).await;
    let client: Uuid = sqlx::query_scalar("SELECT id FROM oauth_clients WHERE agent_id = $1")
        .bind(ingesting_human)
        .fetch_one(&pool)
        .await
        .expect("the fixture's one client");
    assert_eq!(
        ingester_name(&out).as_deref(),
        Some("Gwendolyn Ingest"),
        "a public ingest record names its ingesting human to an outsider (C6)"
    );
    let mine = claim_block_as_filed(&pool, &scoped, mate, claim, filer).await;
    assert_eq!(
        ingester_name(&mine).as_deref(),
        Some("Gwendolyn Ingest"),
        "CALIBRATION: a teammate sees the name"
    );

    // CALIBRATION: without the public record, nothing names the person to the
    // outsider; it reads as the placeholder a nameless service principal
    // carries (C7).
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE relationship = 'ingested_claim' AND target_id = $1",
    )
    .bind(claim)
    .bind(team)
    .execute(&pool)
    .await
    .expect("make the record non-public");
    let names = {
        let v = epigraph_db::visibility::Viewer::resolve(&pool, outsider)
            .await
            .expect("viewer");
        let mut read = scoped.read_as(&v).await.expect("read_as");
        let n = epigraph_db::AgentDisclosureRepository::names(&mut read, &[ingesting_human])
            .await
            .expect("names");
        read.commit().await.expect("finish");
        n
    };
    assert_eq!(
        names.get(&ingesting_human).cloned().flatten(),
        Some(format!("oauth:{client}")),
        "with no public assertion the outsider gets the placeholder (C7)"
    );
}

/// T2 on the surface: a human whose ONLY public claim was filed by a bound
/// agent whose link is now RETIRED is named on that claim's block
/// (`human`) to an outsider: no anonymous claims.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_claim_by_a_retired_bound_agent_names_its_human_on_the_block(pool: PgPool) {
    let scoped = app_scoped(&pool).await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "outsider").await;
    let (op, _) = human(&pool, "Hartmut Accountable").await;
    group_profile(&pool, op).await;
    let (bot, _) = fixture::seed_agent_with_group(&pool, "accountable-bot").await;
    link(&pool, bot, op).await;
    let claim = fixture::seed_public_claim(&pool, bot, "the one public claim").await;
    let outcome: String = sqlx::query_scalar(
        "SELECT outcome FROM public.epigraph_retire_operator_link($1, 'accountability test', true)",
    )
    .bind(bot)
    .fetch_one(&pool)
    .await
    .expect("retire");
    assert_eq!(outcome, "retired", "CALIBRATION");
    let block = claim_block_as_filed(&pool, &scoped, outsider, claim, bot).await;
    let AuthoredBy::Agent(a) = &block else {
        panic!("{block:?}");
    };
    let h = a.filer.human.as_ref().expect("bound when it filed");
    assert_eq!(h.id, op);
    assert_eq!(h.display_name.as_deref(), Some("Hartmut Accountable"));
}
