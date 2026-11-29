#![cfg(feature = "db")]
//! PR-16 — the handler-level preconditions `create_claim`'s tenancy
//! declaration rests on.
//!
//! # Why this file exists
//!
//! Review raised this as a blocker: in `create_claim`, `create_or_get` can
//! return an EXISTING row (`was_created = false`) whose tenancy an earlier,
//! different request decided. While the `fully_private` create tier wrote
//! `claim_encryption` in the same handler, ungated on `was_created`, the two
//! together would have sealed a pre-existing `visibility = 'public'` row: a
//! state that cannot be repaired in place, because `claims_block_widening` is
//! `BEFORE UPDATE` and cannot see an INSERT that started out public.
//!
//! Backlog 900c2cb0 retired that tier: `privacy_tier = "fully_private"` is
//! refused with 400 before any database work, `if_not_exists` or not, and the
//! handler writes no `claim_encryption` row at all. This file pins the
//! refusal, so a change that brings a create-time seal back fails here.

use sqlx::postgres::PgPoolOptions;
mod common;

/// The retired tier's 400 names the field, the retirement and the seal flow,
/// and says the server holds the plaintext until the seal commits, so a
/// client that used to encrypt before sending is not misled into thinking
/// create-then-seal keeps the text from the server.
fn assert_names_the_seal_flow(text: &str) {
    assert!(
        text.contains("privacy_tier")
            && text.contains("fully_private create tier is retired")
            && text.contains("/api/v1/admin/privatization/plans")
            && text.contains("seal-commit")
            && text.contains("the server stores the plaintext"),
        "the 400 must name the field, the retirement, the seal flow and that the server \
         holds the plaintext until the seal: {text}"
    );
}

/// `privacy_tier = "fully_private"` with `if_not_exists = true` is refused by
/// the tier check, before the `if_not_exists` guard and before the
/// transaction, so no group needs to exist for this to be observable, and
/// nothing has been written by the time it refuses.
#[tokio::test(flavor = "multi_thread")]
async fn if_not_exists_on_the_retired_tier_is_refused_by_the_tier_check() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();

    let agent = common::seed_system_agent(&pool).await;
    let (addr, _shutdown) = common::spawn_app(&url).await;
    let (token, _) =
        common::test_bearer_token_with_seeded_client_for_agent(&pool, &["claims:write"], agent)
            .await;

    let body = serde_json::json!({
        "content": format!("pr16 boundary {}", uuid::Uuid::new_v4()),
        "agent_id": agent,
        "privacy_tier": "fully_private",
        // A syntactically valid group that does not exist: the refusal lands
        // before anything looks it up.
        "group_id": uuid::Uuid::new_v4(),
        "encrypted_content": "AAAA",
        "encryption_epoch": 0,
        "if_not_exists": true,
    });

    let r = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/claims"))
        .bearer_auth(&token)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = r.status();
    let text = r.text().await.unwrap_or_default();
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{text}");
    assert_names_the_seal_flow(&text);
}

/// Backlog 900c2cb0: `POST /api/v1/claims` refuses the retired
/// `fully_private` tier on a request the old tier ACCEPTED: the caller created
/// the group (a live admin of it), `encryption_epoch` is the group's current
/// epoch (0) and the ciphertext is valid base64. It answers 400 with the
/// seal-flow hint and writes nothing: no claim with the content, no
/// `[private]` placeholder claim, no `claim_encryption` row for the group.
#[tokio::test(flavor = "multi_thread")]
async fn a_well_formed_fully_private_create_is_refused_and_writes_nothing() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();

    let agent = common::seed_system_agent(&pool).await;
    epigraph_db::ClaimRepository::personal_group_of_pool(&pool, agent)
        .await
        .expect("provision the agent's personal group");
    let (addr, _shutdown) = common::spawn_app(&url).await;
    let (token, _) = common::test_bearer_token_with_seeded_client_for_agent(
        &pool,
        &["claims:write", "groups:write"],
        agent,
    )
    .await;
    let client = reqwest::Client::new();
    let tag = uuid::Uuid::new_v4();
    let group: serde_json::Value = client
        .post(format!("http://{addr}/api/v1/groups"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": format!("900c2cb0 group {tag}"),
            "group_public_key": hex::encode(blake3::hash(tag.as_bytes()).as_bytes())
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let group_id: uuid::Uuid = group["group_id"]
        .as_str()
        .expect("group created (epoch 0 active)")
        .parse()
        .unwrap();

    let count = |sql: &'static str, bind: String| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(sql)
                .bind(bind)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let content = format!("900c2cb0 sealed create {tag}");
    let placeholders = "SELECT COUNT(*) FROM claims WHERE agent_id::text = $1 \
                        AND content = '[private]'";
    let placeholders_before = count(placeholders, agent.to_string()).await;

    let r = client
        .post(format!("http://{addr}/api/v1/claims"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "content": content,
            "agent_id": agent,
            "privacy_tier": "fully_private",
            "group_id": group_id,
            "encrypted_content": "Y2lwaGVydGV4dA==",
            "encryption_epoch": 0,
        }))
        .send()
        .await
        .unwrap();
    let status = r.status();
    let text = r.text().await.unwrap_or_default();
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{text}");
    assert_names_the_seal_flow(&text);

    assert_eq!(
        count(
            "SELECT COUNT(*) FROM claim_encryption WHERE group_id::text = $1",
            group_id.to_string()
        )
        .await,
        0,
        "the refusal wrote a claim_encryption row"
    );
    assert_eq!(
        count("SELECT COUNT(*) FROM claims WHERE content = $1", content).await,
        0
    );
    assert_eq!(
        count(placeholders, agent.to_string()).await,
        placeholders_before,
        "the refusal wrote a [private] placeholder claim"
    );
}

/// A public claim's `owner_group_id` follows the AUTHENTICATED PRINCIPAL, not
/// the request body's `agent_id`.
///
/// # The request is deliberately DELEGATED, and that is the whole point
///
/// The body names a DIFFERENT agent than the token. A request where the two
/// agree cannot distinguish the two derivations — both produce the same group —
/// so it would pass equally on the code this test exists to pin and on the code
/// it replaced. `epigraph-cli/src/bin/decompose_claims.rs` issues exactly this
/// shape in production: it posts atoms with `agent_id` = the PARENT claim's
/// author, holding an opaque token from which it cannot learn its own agent id.
///
/// Three assertions, and the third is the security one:
///   1. `claims.agent_id` is still the BODY's agent — authorship is unchanged.
///   2. `claims.owner_group_id` is the PRINCIPAL's personal group — ownership
///      is not decided by an unauthenticated body field, and `owner_group_id`
///      is the column PR-17's RLS predicate keys on.
///   3. NO personal group was minted for the body's agent. Deriving from the
///      body called `personal_group_of`, which MINTS a `groups` row plus an
///      `admin` `group_memberships` row when none exists — so a third party
///      could be provisioned as a side effect of an unrelated claim write.
///
/// It also pins §8.2 A4 on the live write path: the row must NOT land on the
/// world group.
#[tokio::test(flavor = "multi_thread")]
async fn a_public_claims_owner_follows_the_principal_not_the_body_agent() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();

    // The token's principal.
    let principal = common::seed_system_agent(&pool).await;
    // A DIFFERENT agent, named only in the request body.
    let body_agent = common::seed_system_agent(&pool).await;
    assert_ne!(principal, body_agent);

    let (addr, _shutdown) = common::spawn_app(&url).await;
    let (token, _) =
        common::test_bearer_token_with_seeded_client_for_agent(&pool, &["claims:write"], principal)
            .await;

    let personal_group_of = |agent: uuid::Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, uuid::Uuid>(
                "SELECT id FROM groups WHERE did_key = 'did:epigraph:personal:' || $1::text",
            )
            .bind(agent)
            .fetch_optional(&pool)
            .await
            .expect("personal-group probe")
        }
    };

    let content = format!("pr16 owner probe {}", uuid::Uuid::new_v4());
    let r = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/claims"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "content": content, "agent_id": body_agent, "visibility": "public" }))
        .send()
        .await
        .unwrap();
    let status = r.status();
    let body: serde_json::Value = r.json().await.expect("json body");
    assert!(status.is_success(), "create failed: {status} {body}");
    let claim_id: uuid::Uuid = body["id"]
        .as_str()
        .expect("response carries an id")
        .parse()
        .expect("id is a uuid");

    let (visibility, owner, author): (String, uuid::Uuid, uuid::Uuid) =
        sqlx::query_as("SELECT visibility, owner_group_id, agent_id FROM claims WHERE id = $1")
            .bind(claim_id)
            .fetch_one(&pool)
            .await
            .expect("read the row back");

    assert_eq!(visibility, "public");
    assert_eq!(
        author, body_agent,
        "authorship is unchanged: claims.agent_id still records the body's agent"
    );
    assert_ne!(
        owner,
        uuid::Uuid::nil(),
        "§8.2 A4: no claim may be owned by the world group. Migration 074 \
         dropped the DEFAULT that used to put it there; a row landing here \
         again means a write path lost its declaration."
    );

    let principal_group = personal_group_of(principal)
        .await
        .expect("the authenticated principal has a personal group");
    assert_eq!(
        owner, principal_group,
        "owner_group_id must resolve the AUTHENTICATED principal's personal \
         group. If this is the BODY agent's group instead, an unauthenticated \
         request field is deciding the column PR-17's RLS predicate keys on, \
         and a caller can place rows into a group it is not a member of."
    );

    assert!(
        personal_group_of(body_agent).await.is_none(),
        "no personal group may be minted for an agent merely NAMED in a request \
         body. `personal_group_of` mints a groups row AND an admin membership \
         when none exists, so deriving the declaration from the body \
         provisions a third party as a side effect of an unrelated write."
    );
}
