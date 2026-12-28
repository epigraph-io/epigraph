#![cfg(feature = "db")]
//! PR-02 — group lifecycle end to end.
//!
//! The headline acceptance: create-group → add-member → get-member-role
//! round-trips. On `main` the second leg is impossible — `create_group` writes
//! no membership row at all, so `require_group_admin` 403s the creator on their
//! own brand-new group.
//!
//! Everything here drives the real router (`create_router`), so the extractor
//! ordering, the scope gates and `bearer_auth_middleware` are all in the path.
//! `get_member_role` has no HTTP route (there is no
//! `GET /groups/:id/members/:agent_id` and `GET /groups/:id` returns only
//! `member_count`), so the third leg of the round-trip is asserted at the
//! repository layer.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_db::GroupMembershipRepository;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

mod viewer_fixture;

// =============================================================================
// FIXTURES
// =============================================================================

/// Built from a `ScopedPool` over the test database: every group route runs
/// on the caller's stamped connection (backlog 323773fe), which
/// `AppState::with_db` cannot supply and the routes refuse to fall back from.
async fn app(pool: PgPool) -> axum::Router {
    create_router(
        AppState::with_scoped_pool(
            viewer_fixture::scoped_pool(&pool).await,
            ApiConfig::default(),
        )
        .with_dev_jwt_fallback(),
    )
}

/// Insert a real `agents` row. `group_memberships.agent_id` and
/// `groups.created_by_agent_id` both carry FKs to it, so a token whose
/// `agent_id` claim names no row cannot create a group.
async fn seed_agent(pool: &PgPool, name: &str) -> Uuid {
    let key: [u8; 32] = *blake3::hash(name.as_bytes()).as_bytes();
    let row: (Uuid,) = sqlx::query_as(
        "INSERT INTO agents (public_key, display_name) VALUES ($1, $2) RETURNING id",
    )
    .bind(key.as_slice())
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("seed agent");
    row.0
}

/// Mint a JWT carrying `agent_id` and `scopes`. Mirrors
/// `tests/common/mod.rs::mint_token_with_agent`; inlined so this file does not
/// pull in the whole shared fixture module for one function.
fn token(scopes: &[&str], agent_id: Uuid) -> String {
    let secret = std::env::var("EPIGRAPH_JWT_SECRET")
        .unwrap_or_else(|_| "epigraph-dev-secret-change-in-production!!".to_string());
    let cfg = epigraph_api::oauth::JwtConfig::from_secret(secret.as_bytes());
    let (t, _jti) = cfg
        .issue_access_token(
            Uuid::new_v4(),
            scopes.iter().map(|s| (*s).to_string()).collect(),
            "agent",
            None,
            Some(agent_id),
            chrono::Duration::minutes(60),
            epigraph_auth::AccessTokenBinding::NONE,
        )
        .expect("test JWT issued");
    t
}

async fn send(
    app: axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(t) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

/// A distinct 32-byte GROUP public key, hex-encoded. `did_key` is derived from
/// it and `groups.did_key` is UNIQUE, so two groups need two keys.
fn group_key(seed: &str) -> String {
    hex::encode(blake3::hash(seed.as_bytes()).as_bytes())
}

/// A structurally valid wrapped key share: 60 bytes, being a 12-byte nonce, a
/// 32-byte wrapped key and a 16-byte GCM tag. The contents are opaque to the
/// server (it never unwraps), but the SHAPE is now enforced at the boundary.
fn wrapped_share(seed: &str) -> String {
    let mut bytes = Vec::with_capacity(60);
    bytes.extend_from_slice(blake3::hash(seed.as_bytes()).as_bytes()); // 32
    bytes.extend_from_slice(&blake3::hash(seed.as_bytes()).as_bytes()[..28]); // 28
    assert_eq!(bytes.len(), 60);
    hex::encode(bytes)
}

async fn create_group(pool: &PgPool, tok: &str, name: &str, key_seed: &str) -> (StatusCode, Value) {
    send(
        app(pool.clone()).await,
        Method::POST,
        "/api/v1/groups",
        Some(tok),
        Some(json!({ "name": name, "group_public_key": group_key(key_seed) })),
    )
    .await
}

// =============================================================================
// 1. THE HEADLINE ACCEPTANCE
// =============================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn create_group_then_add_member_then_get_member_role_round_trips(pool: PgPool) {
    let creator = seed_agent(&pool, "creator").await;
    let newcomer = seed_agent(&pool, "newcomer").await;

    // --- leg 1: create ---------------------------------------------------
    let writer = token(&["groups:write"], creator);
    let (status, body) = create_group(&pool, &writer, "Test Group", "grp-a").await;
    assert_eq!(status, StatusCode::CREATED, "create_group: {body}");
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();
    assert_eq!(body["epoch"], 0);

    // The creator must be a LIVE admin of their own group. This row is what
    // PR-02 adds; without it leg 2 is unreachable.
    let role = GroupMembershipRepository::get_member_role(&pool, group_id, creator)
        .await
        .unwrap();
    assert_eq!(
        role.as_deref(),
        Some("admin"),
        "the creator must be stored as a live admin of their own group"
    );

    // Epoch 0 must exist in the same transaction, else add_member 409s.
    let epochs: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM group_key_epochs WHERE group_id = $1 AND status = 'active'",
    )
    .bind(group_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        epochs.0, 1,
        "create_group must write exactly one active epoch"
    );

    // The group is a team group carrying real key material.
    let kind: (String,) = sqlx::query_as("SELECT kind FROM groups WHERE id = $1")
        .bind(group_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(kind.0, "team");

    // --- leg 2: add member ------------------------------------------------
    // THIS is the assertion that fails on main: require_group_admin finds no
    // membership row for the creator and returns 403.
    let admin = token(&["groups:admin"], creator);
    let (status, body) = send(
        app(pool.clone()).await,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&admin),
        Some(json!({
            "agent_id": newcomer,
            "wrapped_key_share": wrapped_share("share-1"),
            "expected_epoch": 0,
            "role": "writer",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "add_member: {body}");
    assert_eq!(body["role"], "writer");
    assert_eq!(body["epoch"], 0);

    // --- leg 3: get_member_role -------------------------------------------
    let role = GroupMembershipRepository::get_member_role(&pool, group_id, newcomer)
        .await
        .unwrap();
    assert_eq!(role.as_deref(), Some("writer"));
}

// =============================================================================
// 2. did_key UNIQUENESS AND SHAPE
// =============================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn second_group_by_same_creator_succeeds(pool: PgPool) {
    let creator = seed_agent(&pool, "serial-creator").await;
    let tok = token(&["groups:write"], creator);

    let (s1, b1) = create_group(&pool, &tok, "First", "grp-1").await;
    assert_eq!(s1, StatusCode::CREATED, "{b1}");
    let (s2, b2) = create_group(&pool, &tok, "Second", "grp-2").await;
    assert_eq!(
        s2,
        StatusCode::CREATED,
        "a second group by the same creator must succeed: {b2}"
    );

    assert_ne!(
        b1["did_key"], b2["did_key"],
        "two groups with different public keys must get different dids"
    );
    for b in [&b1, &b2] {
        assert!(
            b["did_key"].as_str().unwrap().starts_with("did:key:z"),
            "did must be multibase, got {}",
            b["did_key"]
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn reusing_the_same_group_key_is_409_not_500(pool: PgPool) {
    let creator = seed_agent(&pool, "dupe-creator").await;
    let tok = token(&["groups:write"], creator);

    let (s1, _) = create_group(&pool, &tok, "First", "same-key").await;
    assert_eq!(s1, StatusCode::CREATED);

    // groups_did_key_key is UNIQUE. A repeat submission is a client error.
    let (s2, b2) = create_group(&pool, &tok, "Again", "same-key").await;
    assert_eq!(
        s2,
        StatusCode::CONFLICT,
        "a duplicate group public key must be a clean 409, not a 23505 -> 500: {b2}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn did_key_is_parseable_by_the_kernel_parser(pool: PgPool) {
    let creator = seed_agent(&pool, "did-creator").await;
    let tok = token(&["groups:write"], creator);
    let key_hex = group_key("grp-did");

    let (status, body) = send(
        app(pool.clone()).await,
        Method::POST,
        "/api/v1/groups",
        Some(&tok),
        Some(json!({ "name": "DID Group", "group_public_key": key_hex })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // The route used to emit `did:key:<hex>`, which DidKey::to_public_key
    // rejects outright — no did this route produced could be read back by the
    // code that consumes it.
    // DidKey's inner String is private, so round-trip through its transparent
    // Deserialize rather than constructing it.
    let did: epigraph_crypto::DidKey =
        serde_json::from_value(body["did_key"].clone()).expect("did_key is a string");
    let round_tripped = did
        .to_public_key()
        .expect("the kernel's own parser must accept the did this route emits");
    assert_eq!(hex::encode(round_tripped), key_hex);
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_group_accepts_the_legacy_creator_public_key_field_name(pool: PgPool) {
    // The field was renamed group_public_key (it is the GROUP's key, not the
    // creator's) with a serde alias, so existing clients keep working.
    let creator = seed_agent(&pool, "legacy-creator").await;
    let tok = token(&["groups:write"], creator);
    let (status, body) = send(
        app(pool.clone()).await,
        Method::POST,
        "/api/v1/groups",
        Some(&tok),
        Some(json!({ "name": "Legacy", "creator_public_key": group_key("legacy") })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

// =============================================================================
// 3. THE ROLE VOCABULARY
// =============================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn role_omitted_defaults_to_reader_and_does_not_500(pool: PgPool) {
    // NOTE: `reader`, not `writer`. PR-01 shipped `default_role() -> "reader"`
    // and migration 060 sets the column DEFAULT to 'reader', both with an
    // explicit least-privilege rationale. The plan text says `writer`; the code
    // is the authority.
    let creator = seed_agent(&pool, "role-creator").await;
    let newcomer = seed_agent(&pool, "role-newcomer").await;
    let (status, body) = create_group(
        &pool,
        &token(&["groups:write"], creator),
        "Role Group",
        "grp-role",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    let (status, body) = send(
        app(pool.clone()).await,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&token(&["groups:admin"], creator)),
        Some(json!({
            "agent_id": newcomer,
            "wrapped_key_share": wrapped_share("share-role"),
            "expected_epoch": 0,
            // role deliberately omitted
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["role"], "reader");
}

#[sqlx::test(migrations = "../../migrations")]
async fn role_member_is_rejected_with_400(pool: PgPool) {
    // "member" was the pre-PR-01 default. It VIOLATES
    // group_memberships_role_check, so it used to be a 23514 -> HTTP 500.
    let creator = seed_agent(&pool, "member-creator").await;
    let newcomer = seed_agent(&pool, "member-newcomer").await;
    let (_, body) = create_group(
        &pool,
        &token(&["groups:write"], creator),
        "Member Group",
        "grp-member",
    )
    .await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    let (status, _) = send(
        app(pool.clone()).await,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&token(&["groups:admin"], creator)),
        Some(json!({
            "agent_id": newcomer,
            "wrapped_key_share": wrapped_share("share-member"),
            "expected_epoch": 0,
            "role": "member",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_four_role_vocabularies_agree(pool: PgPool) {
    // 1. The CHECK constraint.
    let def: (String,) = sqlx::query_as(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
         WHERE conname = 'group_memberships_role_check'",
    )
    .fetch_one(&pool)
    .await
    .expect("group_memberships_role_check must exist");
    for role in ["admin", "writer", "reader"] {
        assert!(
            def.0.contains(role),
            "CHECK must admit {role}; got {}",
            def.0
        );
    }
    assert!(
        !def.0.contains("creator") && !def.0.contains("member"),
        "CHECK must NOT admit creator/member; got {}",
        def.0
    );

    // 2. The column DEFAULT — least privilege.
    let dflt: (Option<String>,) = sqlx::query_as(
        "SELECT column_default FROM information_schema.columns \
         WHERE table_name = 'group_memberships' AND column_name = 'role'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        dflt.0.as_deref().unwrap_or("").contains("'reader'"),
        "column DEFAULT must be 'reader'; got {:?}",
        dflt.0
    );

    // 3. routes/groups.rs::valid_roles and its serde default.
    //
    // Anchored on the WHOLE `default_role` body, not a bare `"reader".to_string()`
    // substring: that literal appears anywhere in the file and would keep this
    // leg green after someone changed the default itself.
    let routes =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes/groups.rs"))
            .unwrap();
    assert!(
        routes.contains(r#"let valid_roles = ["admin", "writer", "reader"];"#),
        "routes/groups.rs::valid_roles must be exactly admin|writer|reader"
    );
    assert!(
        routes.contains("fn default_role() -> String {\n    \"reader\".to_string()\n}"),
        "routes/groups.rs::default_role must be exactly `\"reader\".to_string()`"
    );

    // 4. middleware/group_authz.rs accepts exactly "admin". Source inspection,
    //    because the branch it used to carry — `role_str != "creator"` — was
    //    unreachable and could not be caught by any runtime test.
    //
    //    Comments are STRIPPED before the negative check. The file's own doc
    //    comment already says "The group creator is stored as role=admin"; the
    //    unquoted form passed by luck, and one reviewer writing the word in
    //    quotes in a comment would have failed a test about executable code.
    let authz_src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/middleware/group_authz.rs"
    ))
    .unwrap();
    let authz: String = authz_src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !authz.contains(r#""creator""#),
        "group_authz.rs code must not mention the unstorable role \"creator\""
    );
    assert!(
        !authz.contains(r#""writer""#) && !authz.contains(r#""reader""#),
        "group_authz.rs must gate on \"admin\" ALONE — a second accepted role here \
         would silently widen group administration"
    );
    assert!(
        authz.contains(r#"role_str != "admin""#),
        "group_authz.rs must gate on role == \"admin\""
    );
}

// =============================================================================
// 4. MEMBER REMOVAL
// =============================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn last_admin_cannot_be_removed(pool: PgPool) {
    let creator = seed_agent(&pool, "solo-admin").await;
    let (_, body) = create_group(
        &pool,
        &token(&["groups:write"], creator),
        "Solo",
        "grp-solo",
    )
    .await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    // The creator is the group's ONLY admin. Removing them would leave the
    // group permanently unadministrable — require_group_admin is the only way
    // in and there is no break-glass path.
    let (status, _) = send(
        app(pool.clone()).await,
        Method::DELETE,
        &format!("/api/v1/groups/{group_id}/members/{creator}"),
        Some(&token(&["groups:admin"], creator)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Still a live admin.
    assert_eq!(
        GroupMembershipRepository::get_member_role(&pool, group_id, creator)
            .await
            .unwrap()
            .as_deref(),
        Some("admin")
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_can_be_removed_once_a_second_admin_exists(pool: PgPool) {
    let creator = seed_agent(&pool, "first-admin").await;
    let second = seed_agent(&pool, "second-admin").await;
    let (_, body) = create_group(&pool, &token(&["groups:write"], creator), "Duo", "grp-duo").await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    let admin = token(&["groups:admin"], creator);
    let (status, body) = send(
        app(pool.clone()).await,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&admin),
        Some(json!({
            "agent_id": second,
            "wrapped_key_share": wrapped_share("share-duo"),
            "expected_epoch": 0,
            "role": "admin",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, _) = send(
        app(pool.clone()).await,
        Method::DELETE,
        &format!("/api/v1/groups/{group_id}/members/{creator}"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[sqlx::test(migrations = "../../migrations")]
async fn removing_a_non_member_is_404(pool: PgPool) {
    let creator = seed_agent(&pool, "nm-creator").await;
    let stranger = seed_agent(&pool, "nm-stranger").await;
    let (_, body) = create_group(&pool, &token(&["groups:write"], creator), "NM", "grp-nm").await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    // Previously a silent 204: remove_member discarded rows_affected().
    let (status, _) = send(
        app(pool.clone()).await,
        Method::DELETE,
        &format!("/api/v1/groups/{group_id}/members/{stranger}"),
        Some(&token(&["groups:admin"], creator)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// =============================================================================
// 5. READ AUTHORIZATION
// =============================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn get_group_is_401_anonymously_and_403_for_a_non_member(pool: PgPool) {
    let creator = seed_agent(&pool, "gg-creator").await;
    let stranger = seed_agent(&pool, "gg-stranger").await;
    let (_, body) = create_group(&pool, &token(&["groups:write"], creator), "GG", "grp-gg").await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();
    let uri = format!("/api/v1/groups/{group_id}");

    // Anonymous: the route left the public router in PR-02.
    let (status, _) = send(app(pool.clone()).await, Method::GET, &uri, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Authenticated non-member: membership is the tenancy boundary.
    let (status, _) = send(
        app(pool.clone()).await,
        Method::GET,
        &uri,
        Some(&token(&["groups:read"], stranger)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Authenticated member without groups:read.
    let (status, _) = send(
        app(pool.clone()).await,
        Method::GET,
        &uri,
        Some(&token(&["claims:read"], creator)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The member, correctly scoped.
    let (status, body) = send(
        app(pool.clone()).await,
        Method::GET,
        &uri,
        Some(&token(&["groups:read"], creator)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["member_count"], 1);
    assert_eq!(body["current_epoch"], 0);
}

// =============================================================================
// 6. SCOPE GATES AND INPUT VALIDATION
// =============================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn group_writes_require_their_scopes(pool: PgPool) {
    let creator = seed_agent(&pool, "scope-creator").await;

    // create_group without groups:write — 403, and (issue #128) NOT a 422 from
    // Json parsing, because the scope extractor runs first.
    let (status, _) = send(
        app(pool.clone()).await,
        Method::POST,
        "/api/v1/groups",
        Some(&token(&["claims:read"], creator)),
        Some(json!({ "name": "Nope", "group_public_key": group_key("nope") })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (_, body) = create_group(
        &pool,
        &token(&["groups:write"], creator),
        "Scoped",
        "grp-scope",
    )
    .await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    // add_member with groups:write but not groups:admin — scope AND membership.
    let other = seed_agent(&pool, "scope-other").await;
    let (status, _) = send(
        app(pool.clone()).await,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&token(&["groups:write"], creator)),
        Some(json!({
            "agent_id": other,
            "wrapped_key_share": wrapped_share("share-scope"),
            "expected_epoch": 0,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // groups:admin but NOT a member of this group — the membership half.
    let (status, _) = send(
        app(pool.clone()).await,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&token(&["groups:admin"], other)),
        Some(json!({
            "agent_id": other,
            "wrapped_key_share": wrapped_share("share-scope2"),
            "expected_epoch": 0,
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "groups:admin alone must not be enough — membership is also required"
    );
}

/// A token that carries every group scope but NO agent principal is refused
/// 401 by the group write routes, before the scope check and before the body
/// is read. Since backlog 323773fe these routes take the caller's
/// `ViewerExtractor` first (they run on the caller's stamped transaction), so
/// the "re-authenticate to obtain an agent" answer is the viewer's 401; it used
/// to be a 403 from the handlers' own agent checks. Pinned so the
/// status is a deliberate contract, the same one `rotate_key` and the claim
/// writers already give.
#[sqlx::test(migrations = "../../migrations")]
async fn group_writes_by_a_token_without_an_agent_are_401(pool: PgPool) {
    let secret = std::env::var("EPIGRAPH_JWT_SECRET")
        .unwrap_or_else(|_| "epigraph-dev-secret-change-in-production!!".to_string());
    let cfg = epigraph_api::oauth::JwtConfig::from_secret(secret.as_bytes());
    let (agentless, _jti) = cfg
        .issue_access_token(
            Uuid::new_v4(),
            vec!["groups:write".to_string(), "groups:admin".to_string()],
            "agent",
            None,
            None,
            chrono::Duration::minutes(60),
            epigraph_auth::AccessTokenBinding::NONE,
        )
        .expect("test JWT issued");

    let creator = seed_agent(&pool, "agentless-creator").await;
    let (_, body) = create_group(
        &pool,
        &token(&["groups:write"], creator),
        "Agentless",
        "grp-agentless",
    )
    .await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();
    let other = seed_agent(&pool, "agentless-other").await;

    for (method, uri, body) in [
        (
            Method::POST,
            "/api/v1/groups".to_string(),
            Some(json!({ "name": "Nope", "group_public_key": group_key("agentless-nope") })),
        ),
        (
            Method::POST,
            format!("/api/v1/groups/{group_id}/members"),
            Some(
                json!({ "agent_id": other, "expected_epoch": 0, "wrapped_key_share": wrapped_share("agentless") }),
            ),
        ),
        (
            Method::DELETE,
            format!("/api/v1/groups/{group_id}/members/{creator}"),
            None,
        ),
    ] {
        let (status, resp) = send(
            app(pool.clone()).await,
            method.clone(),
            &uri,
            Some(&agentless),
            body,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {uri} with an agent-less token: {resp}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn add_member_rejects_a_wrapped_share_that_is_not_60_bytes(pool: PgPool) {
    let creator = seed_agent(&pool, "ws-creator").await;
    let newcomer = seed_agent(&pool, "ws-newcomer").await;
    let (_, body) = create_group(&pool, &token(&["groups:write"], creator), "WS", "grp-ws").await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();
    let admin = token(&["groups:admin"], creator);
    let uri = format!("/api/v1/groups/{group_id}/members");

    // A wrapped group key is exactly 12 (nonce) + 32 (key) + 16 (GCM tag).
    // EncryptedPayload::from_bytes alone only enforces >= 28, so 40 bytes would
    // have been stored and then failed to unwrap on the MEMBER's machine.
    for (label, share) in [
        (
            "too short (40 bytes, but parses as a payload)",
            hex::encode([7u8; 40]),
        ),
        ("too long (72 bytes)", hex::encode([7u8; 72])),
        (
            "below the payload minimum (16 bytes)",
            hex::encode([7u8; 16]),
        ),
        ("empty", String::new()),
    ] {
        let (status, _) = send(
            app(pool.clone()).await,
            Method::POST,
            &uri,
            Some(&admin),
            Some(json!({ "agent_id": newcomer, "expected_epoch": 0, "wrapped_key_share": share })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "wrapped_key_share {label}");
    }

    // Non-hex is also a 400, not a 500.
    let (status, _) = send(
        app(pool.clone()).await,
        Method::POST,
        &uri,
        Some(&admin),
        Some(json!({ "agent_id": newcomer, "expected_epoch": 0, "wrapped_key_share": "zzzz" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// =============================================================================
// 6. add_member CLIENT ERRORS ARE NOT 500s
// =============================================================================

/// Adding an agent who is already a live member violates the partial unique
/// index `group_memberships_one_live` (23505). That is a client error.
///
/// This is the same defect class `add_member`'s own `valid_roles` comment exists
/// to prevent — "anything this list admits and the CHECK rejects becomes a 23514
/// -> HTTP 500 instead of a 400" — and which `create_group` and `remove_member`
/// already handled while this handler mapped every `DbError` to a 500.
#[sqlx::test(migrations = "../../migrations")]
async fn adding_an_existing_member_twice_is_409_not_500(pool: PgPool) {
    let creator = seed_agent(&pool, "dup-creator").await;
    let newcomer = seed_agent(&pool, "dup-newcomer").await;
    let (_, body) = create_group(&pool, &token(&["groups:write"], creator), "Dup", "grp-dup").await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    let admin = token(&["groups:admin"], creator);
    let payload = json!({
        "agent_id": newcomer,
        "wrapped_key_share": wrapped_share("share-dup"),
        "expected_epoch": 0,
        "role": "reader",
    });

    let (status, body) = send(
        app(pool.clone()).await,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&admin),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, body) = send(
        app(pool.clone()).await,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&admin),
        Some(payload),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

/// Naming an agent that does not exist violates
/// `group_memberships_agent_id_fkey` (23503) — a 404, not a 500.
#[sqlx::test(migrations = "../../migrations")]
async fn adding_an_unknown_agent_is_404_not_500(pool: PgPool) {
    let creator = seed_agent(&pool, "fk-creator").await;
    let (_, body) = create_group(&pool, &token(&["groups:write"], creator), "FK", "grp-fk").await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    let (status, body) = send(
        app(pool.clone()).await,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&token(&["groups:admin"], creator)),
        Some(json!({
            "agent_id": Uuid::new_v4(),
            "wrapped_key_share": wrapped_share("share-fk"),
            "expected_epoch": 0,
            "role": "reader",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

/// `groups.created_by_agent_id` FKs to `agents`, and the creator comes straight
/// from the token. A hand-minted token naming no agent row raised 23503 -> 500;
/// it is a 403, the same answer the `agent_id: None` guard already gives.
#[sqlx::test(migrations = "../../migrations")]
async fn creating_a_group_with_an_unknown_agent_principal_is_403_not_500(pool: PgPool) {
    let (status, body) = send(
        app(pool.clone()).await,
        Method::POST,
        "/api/v1/groups",
        Some(&token(&["groups:write"], Uuid::new_v4())),
        Some(json!({
            "name": "Ghost",
            "group_public_key": hex::encode(*blake3::hash(b"grp-ghost").as_bytes()),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

// =============================================================================
// 7. THE LAST-ADMIN GUARD IS ONE STATEMENT
// =============================================================================

/// Two concurrent removals of the group's only two admins must not both
/// succeed.
///
/// The guard used to be `get_member_role` -> `count_live_admins_excluding` ->
/// `remove_member`: three round-trips on the pool, no transaction. With admins A
/// and B, each request saw ONE other admin, both passed, and both revoked —
/// leaving zero admins and a permanently unadministrable group, which is exactly
/// what the guard exists to prevent. The in-code comment claimed the two
/// removals bounded each other; they do not, precisely because each sees the
/// other.
///
/// Folding the count into the writing `UPDATE` narrowed that window without
/// closing it: an `UPDATE` locks the row it writes, not the rows its `WHERE`
/// clause reads, and the two removals write different rows.
/// `revoke_member_unless_last_admin` now locks the group's whole live roster
/// first — every row the guard reads AND the row it writes — so the loser waits
/// for the winner to commit and then re-evaluates under READ COMMITTED and
/// finds no other live admin.
///
/// THIS TEST IS NON-DETERMINISTIC BY NATURE and passed on the defective tree.
/// It is kept because it is the acceptance shape and it did eventually catch
/// the defect in CI; the deterministic companion is
/// `the_guard_waits_for_the_admin_rows_its_decision_reads` below.
#[sqlx::test(migrations = "../../migrations")]
async fn two_concurrent_admin_removals_cannot_strand_a_group(pool: PgPool) {
    let a = seed_agent(&pool, "race-admin-a").await;
    let b = seed_agent(&pool, "race-admin-b").await;
    let (_, body) = create_group(&pool, &token(&["groups:write"], a), "Race", "grp-race").await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    let admin = token(&["groups:admin"], a);
    let (status, body) = send(
        app(pool.clone()).await,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&admin),
        Some(json!({
            "agent_id": b,
            "wrapped_key_share": wrapped_share("share-race"),
            "expected_epoch": 0,
            "role": "admin",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // A removes B while B removes A.
    let (ra, rb) = tokio::join!(
        epigraph_db::GroupMembershipRepository::revoke_member_unless_last_admin(&pool, group_id, b),
        epigraph_db::GroupMembershipRepository::revoke_member_unless_last_admin(&pool, group_id, a),
    );
    let ra = ra.expect("revoke a->b");
    let rb = rb.expect("revoke b->a");

    assert!(
        !(ra == epigraph_db::RevokeOutcome::Revoked && rb == epigraph_db::RevokeOutcome::Revoked),
        "both removals succeeded: the group now has zero admins ({ra:?} / {rb:?})"
    );

    let survivors = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM group_memberships \
         WHERE group_id = $1 AND role = 'admin' AND revoked_at IS NULL",
    )
    .bind(group_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(survivors, 1, "exactly one admin must survive");
}

/// A connection to THIS test's database that the `#[sqlx::test]` pool does not
/// own.
///
/// The probes below hold one row lock for the whole of a measurement, and that
/// lock lives exactly as long as the session holding it. The pool the macro
/// hands out is a poor place to keep it: it is capped at five connections,
/// closes idle ones after a second, and draws its permits from a budget shared
/// with every other test in the binary, so under a full-workspace run a lock
/// parked on one of its connections is hostage to pool behaviour that has
/// nothing to do with what is being measured. Opening our own connection makes
/// the lock's lifetime ours.
async fn a_connection_outside_the_test_pool(pool: &PgPool) -> sqlx::PgConnection {
    let db: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .expect("current_database()");
    let base = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let (authority, query) = match base.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (base.as_str(), None),
    };
    let prefix = authority
        .trim_end_matches('/')
        .rsplit_once('/')
        .expect("DATABASE_URL must carry a database path")
        .0;
    let url = match query {
        Some(q) => format!("{prefix}/{db}?{q}"),
        None => format!("{prefix}/{db}"),
    };
    <sqlx::PgConnection as sqlx::Connection>::connect(&url)
        .await
        .expect("open a connection outside the test pool")
}

/// Every session in this test's database, for a failure message.
async fn sessions(pool: &PgPool) -> Vec<(i32, Option<String>, Option<String>, Option<String>)> {
    sqlx::query_as(
        "SELECT pid, state, wait_event_type, left(query, 100) \
         FROM pg_stat_activity WHERE datname = current_database()",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default()
}

/// Wait until a backend in THIS test database is blocked on a lock, or until
/// `task` returns. `true` means the wait was observed.
///
/// The probes below are about a row lock, so they must MEASURE the row lock
/// rather than infer it from a stopwatch. An earlier revision slept a fixed
/// 750ms and asserted `!is_finished()`; on a loaded host that reports whatever
/// made the call return early — a refused connection, say — as if it were the
/// guard deciding early, and it says nothing at all on a host slow enough that
/// the call has not started. Every session in a `#[sqlx::test]` database is one
/// of this test's own, so a `Lock` wait here is unambiguous.
async fn a_backend_is_blocked_on_a_lock<T>(
    pool: &PgPool,
    task: &tokio::task::JoinHandle<T>,
) -> bool {
    for _ in 0..200 {
        if task.is_finished() {
            return false;
        }
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waiting > 0 {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

/// THE DETERMINISTIC COMPANION to the test above, and the one that actually
/// discriminates a fixed tree from a defective one.
///
/// The concurrent test is a coin flip: it was measured green 20 runs out of 20
/// against the defect, so "it passed ten times" is not evidence of anything.
/// This one asserts the property directly instead of hoping to observe its
/// absence. With admins A and B, B's membership row is held by a separate
/// transaction; the decision to remove A depends on that row, so the removal
/// must WAIT for it. On the defective tree the removal never touched B's row
/// and returned immediately.
#[sqlx::test(migrations = "../../migrations")]
async fn the_guard_waits_for_the_admin_rows_its_decision_reads(pool: PgPool) {
    let a = seed_agent(&pool, "wait-admin-a").await;
    let b = seed_agent(&pool, "wait-admin-b").await;
    let (_, body) = create_group(&pool, &token(&["groups:write"], a), "Wait", "grp-wait").await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    let admin = token(&["groups:admin"], a);
    let (status, body) = send(
        app(pool.clone()).await,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&admin),
        Some(json!({
            "agent_id": b,
            "wrapped_key_share": wrapped_share("share-wait"),
            "expected_epoch": 0,
            "role": "admin",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Hold B's row: the row on which "is A the last admin?" turns.
    let mut own = a_connection_outside_the_test_pool(&pool).await;
    let mut blocker = sqlx::Connection::begin(&mut own).await.expect("blocker tx");
    sqlx::query(
        "SELECT 1 FROM group_memberships \
         WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL FOR UPDATE",
    )
    .bind(group_id)
    .bind(b)
    .fetch_one(&mut *blocker)
    .await
    .expect("hold b's membership row");

    let removal = tokio::spawn({
        let pool = pool.clone();
        async move {
            epigraph_db::GroupMembershipRepository::revoke_member_unless_last_admin(
                &pool, group_id, a,
            )
            .await
        }
    });

    if !a_backend_is_blocked_on_a_lock(&pool, &removal).await {
        let sessions = sessions(&pool).await;
        let early = removal.await.expect("removal task panicked");
        panic!(
            "the removal decided whether A was the last admin without waiting \
             for B's row, which is the row that decision reads; it returned \
             {early:?}; sessions: {sessions:?}"
        );
    }

    blocker.rollback().await.expect("release b's row");

    let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), removal)
        .await
        .expect("the removal never unblocked after the lock was released")
        .expect("removal task panicked")
        .expect("revoke a");
    assert_eq!(
        outcome,
        epigraph_db::RevokeOutcome::Revoked,
        "A is not the last admin and must still be removable once the wait ends"
    );
}

/// THE LOCK SET IS THE WHOLE LIVE ROSTER, NOT JUST THE ADMIN ROWS, and that is
/// a deadlock-ordering property rather than a guard property.
///
/// `GroupKeyEpochRepository::rotate_conn` locks
/// `group_id = $1 AND revoked_at IS NULL ORDER BY agent_id FOR UPDATE`.
/// `revoke_member_unless_last_admin` must request the SAME rows in the SAME
/// order, which means every `group_memberships` row it touches — including the
/// target row its guard `UPDATE` writes — has to be acquired by that one
/// ordered opening statement. If the lock statement is narrowed to
/// `role = 'admin'`, a non-admin target falls outside it and is acquired later,
/// out of `agent_id` order, and the two functions no longer agree.
///
/// This test pins it from the outside: hold a plain READER's row, then remove
/// an admin who is NOT the last admin. Nothing about that removal's guard
/// depends on the reader, so it blocks only if the reader's row is in the lock
/// set. With the lock statement narrowed, the removal returns immediately and
/// the assertion below fails.
#[sqlx::test(migrations = "../../migrations")]
async fn the_lock_set_covers_every_live_member_not_only_the_admins(pool: PgPool) {
    let admin_a = seed_agent(&pool, "roster-admin-a").await;
    let admin_b = seed_agent(&pool, "roster-admin-b").await;
    let reader_c = seed_agent(&pool, "roster-reader-c").await;
    let (_, body) = create_group(
        &pool,
        &token(&["groups:write"], admin_a),
        "Roster",
        "grp-roster",
    )
    .await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    let admin = token(&["groups:admin"], admin_a);
    for (agent, role, seed) in [
        (admin_b, "admin", "s-roster-b"),
        (reader_c, "reader", "s-roster-c"),
    ] {
        let (status, body) = send(
            app(pool.clone()).await,
            Method::POST,
            &format!("/api/v1/groups/{group_id}/members"),
            Some(&admin),
            Some(json!({
                "agent_id": agent,
                "wrapped_key_share": wrapped_share(seed),
                "expected_epoch": 0,
                "role": role,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    // Hold the READER's row — a row the last-admin decision does not consult.
    let mut own = a_connection_outside_the_test_pool(&pool).await;
    let mut blocker = sqlx::Connection::begin(&mut own).await.expect("blocker tx");
    sqlx::query(
        "SELECT 1 FROM group_memberships \
         WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL FOR UPDATE",
    )
    .bind(group_id)
    .bind(reader_c)
    .fetch_one(&mut *blocker)
    .await
    .expect("hold the reader's membership row");

    let removal = tokio::spawn({
        let pool = pool.clone();
        async move {
            epigraph_db::GroupMembershipRepository::revoke_member_unless_last_admin(
                &pool, group_id, admin_a,
            )
            .await
        }
    });

    if !a_backend_is_blocked_on_a_lock(&pool, &removal).await {
        let sessions = sessions(&pool).await;
        let early = removal.await.expect("removal task panicked");
        panic!(
            "the removal did not ask for the reader's row, so its \
             group_memberships locks are not the single ordered set \
             rotate_conn takes; it returned {early:?}; sessions: {sessions:?}"
        );
    }

    blocker.rollback().await.expect("release the reader's row");

    let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), removal)
        .await
        .expect("the removal never unblocked after the lock was released")
        .expect("removal task panicked")
        .expect("revoke admin a");
    assert_eq!(
        outcome,
        epigraph_db::RevokeOutcome::Revoked,
        "admin A is not the last admin and must still be removable"
    );
}

/// Serialising the guard must not turn concurrent removals into a refusal.
///
/// Two readers of the same two-admin group are removed at once. Both
/// transactions ask for the same live roster, in the same `agent_id` order, so
/// they queue on it; both must still return `Revoked`, and the admins they
/// locked must be untouched. This is also the positive control for removing a
/// NON-admin member.
///
/// It is NOT evidence about lock ORDERING: two removals in one group request
/// an identical row set, so no interleaving of them can acquire anything out
/// of order. The ordering property is pinned by
/// `the_lock_set_covers_every_live_member_not_only_the_admins` below, which is
/// what fails if the lock statement is ever narrowed.
#[sqlx::test(migrations = "../../migrations")]
async fn two_concurrent_removals_of_different_members_both_succeed(pool: PgPool) {
    let admin_a = seed_agent(&pool, "pair-admin-a").await;
    let admin_b = seed_agent(&pool, "pair-admin-b").await;
    let reader_c = seed_agent(&pool, "pair-reader-c").await;
    let reader_d = seed_agent(&pool, "pair-reader-d").await;
    let (_, body) = create_group(
        &pool,
        &token(&["groups:write"], admin_a),
        "Pair",
        "grp-pair",
    )
    .await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    let admin = token(&["groups:admin"], admin_a);
    for (agent, role, seed) in [
        (admin_b, "admin", "s-pair-b"),
        (reader_c, "reader", "s-pair-c"),
        (reader_d, "reader", "s-pair-d"),
    ] {
        let (status, body) = send(
            app(pool.clone()).await,
            Method::POST,
            &format!("/api/v1/groups/{group_id}/members"),
            Some(&admin),
            Some(json!({
                "agent_id": agent,
                "wrapped_key_share": wrapped_share(seed),
                "expected_epoch": 0,
                "role": role,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    let (rc, rd) = tokio::join!(
        epigraph_db::GroupMembershipRepository::revoke_member_unless_last_admin(
            &pool, group_id, reader_c
        ),
        epigraph_db::GroupMembershipRepository::revoke_member_unless_last_admin(
            &pool, group_id, reader_d
        ),
    );
    assert_eq!(
        rc.expect("remove reader c"),
        epigraph_db::RevokeOutcome::Revoked
    );
    assert_eq!(
        rd.expect("remove reader d"),
        epigraph_db::RevokeOutcome::Revoked
    );

    let live_admins = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM group_memberships \
         WHERE group_id = $1 AND role = 'admin' AND revoked_at IS NULL",
    )
    .bind(group_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        live_admins, 2,
        "removing two readers must leave both admins live"
    );
}

/// `count_live_admins_excluding` is no longer used by the removal guard (a
/// second snapshot is what made the guard racy) but survives for PR-18's
/// privatization approver check, which needs "≥ 2 live admins other than the
/// plan author" as a read-only precondition. Pinned so the next reader does not
/// find it callerless and delete it.
#[sqlx::test(migrations = "../../migrations")]
async fn count_live_admins_excluding_ignores_the_excluded_and_the_revoked(pool: PgPool) {
    let a = seed_agent(&pool, "count-a").await;
    let b = seed_agent(&pool, "count-b").await;
    let c = seed_agent(&pool, "count-c").await;
    let (_, body) = create_group(&pool, &token(&["groups:write"], a), "Count", "grp-count").await;
    let group_id: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    let admin = token(&["groups:admin"], a);
    for (agent, role, seed) in [(b, "admin", "s-b"), (c, "reader", "s-c")] {
        let (status, body) = send(
            app(pool.clone()).await,
            Method::POST,
            &format!("/api/v1/groups/{group_id}/members"),
            Some(&admin),
            Some(json!({
                "agent_id": agent,
                "wrapped_key_share": wrapped_share(seed),
                "expected_epoch": 0,
                "role": role,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    // Excluding A leaves B (admin); C is a reader and does not count.
    assert_eq!(
        GroupMembershipRepository::count_live_admins_excluding(&pool, group_id, a)
            .await
            .unwrap(),
        1
    );

    // Revoking B leaves none.
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(group_id)
    .bind(b)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        GroupMembershipRepository::count_live_admins_excluding(&pool, group_id, a)
            .await
            .unwrap(),
        0
    );
}
