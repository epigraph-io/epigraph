#![cfg(feature = "db")]
//! The group management routes on the APPLICATION ROLE (backlog 323773fe).
//!
//! `group_lifecycle.rs` and `group_rotation.rs` drive these routes on the test
//! superuser, which bypasses row security, so they prove the handlers' own
//! checks and nothing about the database. Here both pools of the `AppState`
//! are `epigraph_app` (no BYPASSRLS, the group tables' `*_tenancy` policies
//! FORCEd), as in production. A route that still reads or writes on the raw,
//! unstamped pool sees no group row and no membership there, so:
//!
//! * `POST /api/v1/groups` is refused by `groups_tenancy`'s `WITH CHECK`
//!   (500), and
//! * `POST /api/v1/groups/:id/members`, `DELETE
//!   /api/v1/groups/:id/members/:agent_id` and `GET /api/v1/groups/:id` answer
//!   a real admin or member 403 "Not a member of this group".
//!
//! Every success arm below fails on that shape, and the refusals pin that the
//! stamped routes still refuse the callers they must. The success arms cover
//! callers who did NOT create the group (a second admin, a plain reader) as
//! well as the creator, because `groups_tenancy` has creator-only arms that a
//! creator-only test would pass through. A non-creator admin's removal marks
//! the re-key obligation through migration 181's narrow definer (ruling R-56 on
//! backlog 323773fe), and every refusal the database makes on that route is a
//! clean 403, not a 500.
//!
//! Fixtures are seeded and read back on the superuser `#[sqlx::test]` pool.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_db::{GroupRepository, ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

mod viewer_fixture;

async fn app_role_router(pool: &PgPool) -> axum::Router {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    // The table owner is not the application role, but row security is still
    // pinned ENABLED and FORCED on the three tables these routes touch, so an
    // arm cannot pass because a policy was switched off.
    for table in ["groups", "group_memberships", "group_key_epochs"] {
        let (enabled, forced): (bool, bool) = sqlx::query_as(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class \
              WHERE relnamespace = 'public'::regnamespace AND relname = $1",
        )
        .bind(table)
        .fetch_one(pool)
        .await
        .expect("read row security flags");
        assert!(
            enabled && forced,
            "{table}: row security enabled={enabled} forced={forced}; every arm here is vacuous"
        );
    }
    let url = viewer_fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = viewer_fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    create_router(state)
}

async fn seed_agent(pool: &PgPool, name: &str) -> Uuid {
    let key: [u8; 32] = *blake3::hash(name.as_bytes()).as_bytes();
    sqlx::query_scalar("INSERT INTO agents (public_key, display_name) VALUES ($1, $2) RETURNING id")
        .bind(key.as_slice())
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("seed agent")
}

fn token(agent_id: Uuid) -> String {
    token_with_scopes(agent_id, &["groups:write", "groups:admin", "groups:read"])
}

fn token_with_scopes(agent_id: Uuid, scopes: &[&str]) -> String {
    let secret = std::env::var("EPIGRAPH_JWT_SECRET")
        .unwrap_or_else(|_| "epigraph-dev-secret-change-in-production!!".to_string());
    let cfg = epigraph_api::oauth::JwtConfig::from_secret(secret.as_bytes());
    let (t, _jti) = cfg
        .issue_access_token(
            Uuid::new_v4(),
            scopes.iter().map(|s| s.to_string()).collect(),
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
    as_agent: Uuid,
    body: Option<Value>,
) -> (StatusCode, Value) {
    send_with_token(app, method, uri, &token(as_agent), body).await
}

async fn send_with_token(
    app: axum::Router,
    method: Method,
    uri: &str,
    bearer: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn group_key(seed: &str) -> String {
    hex::encode(blake3::hash(seed.as_bytes()).as_bytes())
}

/// A structurally valid 60-byte wrapped share (opaque to the server).
fn wrapped_share(seed: &str) -> String {
    let mut bytes = Vec::with_capacity(60);
    bytes.extend_from_slice(blake3::hash(seed.as_bytes()).as_bytes());
    bytes.extend_from_slice(&blake3::hash(seed.as_bytes()).as_bytes()[..28]);
    hex::encode(bytes)
}

/// A keyed team group created on the SUPERUSER pool, exactly as
/// `POST /api/v1/groups` would create it, so the member and read routes can be
/// measured independently of the create route.
async fn seeded_group(pool: &PgPool, admin: Uuid, seed: &str) -> Uuid {
    let id = Uuid::new_v4();
    let key = blake3::hash(seed.as_bytes());
    let did = epigraph_crypto::DidKey::from_public_key(key.as_bytes())
        .as_str()
        .to_string();
    GroupRepository::create_with_admin(pool, id, Some(seed), &did, key.as_bytes(), None, admin)
        .await
        .expect("seed group");
    id
}

/// Live `(agent_id, role, epoch)` rows of `group`, read on the superuser pool.
async fn live_roster(pool: &PgPool, group: Uuid) -> Vec<(Uuid, String, i32)> {
    let mut rows: Vec<(Uuid, String, i32)> = sqlx::query_as(
        "SELECT agent_id, role, epoch FROM group_memberships \
          WHERE group_id = $1 AND revoked_at IS NULL",
    )
    .bind(group)
    .fetch_all(pool)
    .await
    .expect("roster");
    rows.sort();
    rows
}

/// A live membership seeded on the SUPERUSER pool at epoch 0.
async fn seed_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    epigraph_db::GroupMembershipRepository::add_member(
        pool,
        group,
        agent,
        &hex::decode(wrapped_share(&format!("{group}-{agent}"))).unwrap(),
        0,
        role,
    )
    .await
    .expect("seed member");
}

fn member_body(agent: Uuid, role: &str, seed: &str) -> Value {
    json!({
        "agent_id": agent,
        "wrapped_key_share": wrapped_share(seed),
        "expected_epoch": 0,
        "role": role,
    })
}

/// The creator creates a group and adds a member, both on the application
/// role, and every row the two routes write is committed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_creator_creates_a_group_and_adds_a_member_on_the_application_role(pool: PgPool) {
    let creator = seed_agent(&pool, "323773fe-creator").await;
    let member = seed_agent(&pool, "323773fe-member").await;

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::POST,
        "/api/v1/groups",
        creator,
        Some(json!({ "name": "323773fe app role", "group_public_key": group_key("323773fe-a") })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "create_group on the app role: {body}"
    );
    let group: Uuid = body["group_id"].as_str().unwrap().parse().unwrap();

    let created_by: Uuid =
        sqlx::query_scalar("SELECT created_by_agent_id FROM groups WHERE id = $1")
            .bind(group)
            .fetch_one(&pool)
            .await
            .expect("the group row committed");
    assert_eq!(created_by, creator);
    let epochs: Vec<(i32, String)> =
        sqlx::query_as("SELECT epoch, status FROM group_key_epochs WHERE group_id = $1")
            .bind(group)
            .fetch_all(&pool)
            .await
            .expect("epochs");
    assert_eq!(epochs, vec![(0, "active".to_string())], "epoch 0 committed");
    assert_eq!(
        live_roster(&pool, group).await,
        vec![(creator, "admin".to_string(), 0)],
        "the creator's admin row committed"
    );

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::POST,
        &format!("/api/v1/groups/{group}/members"),
        creator,
        Some(member_body(member, "writer", "323773fe-a-share")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "add_member on the app role: {body}"
    );
    let mut want = vec![
        (creator, "admin".to_string(), 0),
        (member, "writer".to_string(), 0),
    ];
    want.sort();
    assert_eq!(live_roster(&pool, group).await, want);
}

/// The application role takes the same locks and makes the same comparison: a
/// share wrapped for an epoch the group has left is refused and not stored.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_for_a_retired_epoch_is_refused_on_the_application_role(pool: PgPool) {
    let admin = seed_agent(&pool, "add-epoch-admin").await;
    let member = seed_agent(&pool, "add-epoch-new").await;
    let group = seeded_group(&pool, admin, "add-epoch").await;
    for sql in [
        "UPDATE group_key_epochs SET status = 'retired', retired_at = now() WHERE group_id = $1",
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 1, 'active')",
    ] {
        sqlx::query(sql)
            .bind(group)
            .execute(&pool)
            .await
            .expect("advance the epoch");
    }
    let before = live_roster(&pool, group).await;

    let uri = format!("/api/v1/groups/{group}/members");
    let mut body = member_body(member, "reader", "add-epoch-share");
    let (status, answer) = send(
        app_role_router(&pool).await,
        Method::POST,
        &uri,
        admin,
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(live_roster(&pool, group).await, before, "no row written");

    body["expected_epoch"] = json!(1);
    let (status, answer) = send(
        app_role_router(&pool).await,
        Method::POST,
        &uri,
        admin,
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    assert!(live_roster(&pool, group)
        .await
        .contains(&(member, "reader".to_string(), 1)));
}

/// The member route on its own, for an admin whose group was created out of
/// band: the admin check must see the caller's membership.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_adds_a_member_on_the_application_role(pool: PgPool) {
    let admin = seed_agent(&pool, "323773fe-admin").await;
    let member = seed_agent(&pool, "323773fe-new").await;
    let group = seeded_group(&pool, admin, "323773fe-b").await;

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::POST,
        &format!("/api/v1/groups/{group}/members"),
        admin,
        Some(member_body(member, "reader", "323773fe-b-share")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "add_member on the app role: {body}"
    );
    assert!(
        live_roster(&pool, group)
            .await
            .contains(&(member, "reader".to_string(), 0)),
        "the new member's row committed"
    );
}

/// The stamped member route still refuses a non-admin member and a stranger,
/// and writes nothing for either.
#[sqlx::test(migrations = "../../migrations")]
async fn the_member_route_refuses_a_non_admin_and_a_stranger_on_the_application_role(pool: PgPool) {
    let admin = seed_agent(&pool, "323773fe-c-admin").await;
    let writer = seed_agent(&pool, "323773fe-c-writer").await;
    let stranger = seed_agent(&pool, "323773fe-c-stranger").await;
    let target = seed_agent(&pool, "323773fe-c-target").await;
    let group = seeded_group(&pool, admin, "323773fe-c").await;
    epigraph_db::GroupMembershipRepository::add_member(
        &pool,
        group,
        writer,
        &hex::decode(wrapped_share("323773fe-c-writer")).unwrap(),
        0,
        "writer",
    )
    .await
    .expect("seed writer");
    let before = live_roster(&pool, group).await;

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::POST,
        &format!("/api/v1/groups/{group}/members"),
        writer,
        Some(member_body(target, "reader", "323773fe-c-1")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a writer is not an admin: {body}"
    );
    assert!(
        body.to_string().contains("Admin role required"),
        "the writer is refused as a non-admin member, not as a non-member: {body}"
    );

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::POST,
        &format!("/api/v1/groups/{group}/members"),
        stranger,
        Some(member_body(target, "reader", "323773fe-c-2")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a stranger: {body}");
    assert!(
        body.to_string().contains("Not a member of this group"),
        "{body}"
    );

    assert_eq!(
        live_roster(&pool, group).await,
        before,
        "nothing was written"
    );
}

/// The member route for an admin who did NOT create the group, which is the
/// common case on a deployment whose groups were made out of band. Every
/// creator-only arm of `groups_tenancy` is out of reach for this caller, so the
/// admin check, the group read and the INSERT must all pass on the admin's own
/// membership.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_creator_admin_adds_a_member_on_the_application_role(pool: PgPool) {
    let creator = seed_agent(&pool, "323773fe-f-creator").await;
    let admin = seed_agent(&pool, "323773fe-f-admin").await;
    let member = seed_agent(&pool, "323773fe-f-new").await;
    let group = seeded_group(&pool, creator, "323773fe-f").await;
    seed_member(&pool, group, admin, "admin").await;

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::POST,
        &format!("/api/v1/groups/{group}/members"),
        admin,
        Some(member_body(member, "writer", "323773fe-f-share")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "add_member by a non-creator admin on the app role: {body}"
    );
    let mut want = vec![
        (creator, "admin".to_string(), 0),
        (admin, "admin".to_string(), 0),
        (member, "writer".to_string(), 0),
    ];
    want.sort();
    assert_eq!(
        live_roster(&pool, group).await,
        want,
        "the new member's row committed"
    );
}

/// `GET /api/v1/groups/:id` by a READER who neither created the group nor
/// administers it, on a four-member group. `member_count` must be the whole
/// live roster: the stamped read has to see every member's row through the
/// caller's group membership, not only the caller's own row (which a
/// one-member group could not tell apart).
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_creator_reader_sees_the_whole_roster_on_the_application_role(pool: PgPool) {
    let creator = seed_agent(&pool, "323773fe-g-creator").await;
    let admin = seed_agent(&pool, "323773fe-g-admin").await;
    let writer = seed_agent(&pool, "323773fe-g-writer").await;
    let reader = seed_agent(&pool, "323773fe-g-reader").await;
    let group = seeded_group(&pool, creator, "323773fe-g").await;
    seed_member(&pool, group, admin, "admin").await;
    seed_member(&pool, group, writer, "writer").await;
    seed_member(&pool, group, reader, "reader").await;
    let roster = live_roster(&pool, group).await;
    assert_eq!(roster.len(), 4, "fixture: four live members");

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::GET,
        &format!("/api/v1/groups/{group}"),
        reader,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "get_group by a non-creator reader on the app role: {body}"
    );
    assert_eq!(body["id"].as_str(), Some(group.to_string().as_str()));
    assert_eq!(
        body["member_count"],
        json!(roster.len()),
        "member_count is the whole live roster, not the caller's own row: {body}"
    );
    assert_eq!(body["current_epoch"], json!(0));
}

/// `GET /api/v1/groups/:id` answers a live member, and still refuses a
/// stranger, on the application role.
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_reads_the_group_on_the_application_role(pool: PgPool) {
    let admin = seed_agent(&pool, "323773fe-d-admin").await;
    let stranger = seed_agent(&pool, "323773fe-d-stranger").await;
    let group = seeded_group(&pool, admin, "323773fe-d").await;

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::GET,
        &format!("/api/v1/groups/{group}"),
        admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "get_group on the app role: {body}");
    assert_eq!(body["id"].as_str(), Some(group.to_string().as_str()));
    assert_eq!(body["member_count"], json!(1));
    assert_eq!(body["current_epoch"], json!(0));

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::GET,
        &format!("/api/v1/groups/{group}"),
        stranger,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a stranger: {body}");
}

/// `revoked_at IS NOT NULL` for `agent`'s row, `reseal_required_at IS NOT
/// NULL` on the group, and the current epoch's status, on the superuser pool.
async fn removal_state(pool: &PgPool, group: Uuid, agent: Uuid) -> (bool, bool, String) {
    let revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM group_memberships \
          WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(group)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("membership");
    let marked: bool =
        sqlx::query_scalar("SELECT reseal_required_at IS NOT NULL FROM groups WHERE id = $1")
            .bind(group)
            .fetch_one(pool)
            .await
            .expect("group");
    let status: String =
        sqlx::query_scalar("SELECT status FROM group_key_epochs WHERE group_id = $1 AND epoch = 0")
            .bind(group)
            .fetch_one(pool)
            .await
            .expect("epoch");
    (revoked, marked, status)
}

/// `DELETE /api/v1/groups/:id/members/:agent_id` on the application role, by
/// the group's creator. The removal revokes the row and marks the re-key
/// obligation in the same transaction, and the last-admin guard still refuses.
///
/// The creator is one admin among others here: the re-key mark goes through
/// migration 181's definer, which admits any live admin of the group, so the
/// creator-only `WITH CHECK` of `groups_tenancy` (migration 077) is not what
/// admits it. `a_non_creator_admin_removes_a_member_on_the_application_role`
/// is the case that arm could not reach.
#[sqlx::test(migrations = "../../migrations")]
async fn the_creator_removes_members_on_the_application_role(pool: PgPool) {
    let creator = seed_agent(&pool, "323773fe-e-creator").await;
    let second = seed_agent(&pool, "323773fe-e-second").await;
    let reader = seed_agent(&pool, "323773fe-e-reader").await;
    let group = seeded_group(&pool, creator, "323773fe-e").await;
    for (agent, role) in [(second, "admin"), (reader, "reader")] {
        epigraph_db::GroupMembershipRepository::add_member(
            &pool,
            group,
            agent,
            &hex::decode(wrapped_share(&format!("323773fe-e-{agent}"))).unwrap(),
            0,
            role,
        )
        .await
        .expect("seed member");
    }

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::DELETE,
        &format!("/api/v1/groups/{group}/members/{reader}"),
        creator,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "the creator removes a reader: {body}"
    );
    assert_eq!(
        removal_state(&pool, group, reader).await,
        (true, true, "rotating".to_string()),
        "revoked, and the re-key obligation marked in the same transaction"
    );

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::DELETE,
        &format!("/api/v1/groups/{group}/members/{second}"),
        creator,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "the creator removes an admin: {body}"
    );
    assert!(removal_state(&pool, group, second).await.0);

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::DELETE,
        &format!("/api/v1/groups/{group}/members/{creator}"),
        creator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "the last admin stays: {body}");
    assert!(!removal_state(&pool, group, creator).await.0);
}

/// `DELETE /api/v1/groups/:id/members/:agent_id` by an admin who did NOT
/// create the group, on the application role (ruling R-56, backlog 323773fe).
///
/// The revoke and the epoch's `rotating` mark pass row security on the admin's
/// own membership; the `groups.reseal_required_at` mark cannot, because
/// `groups_tenancy`'s `WITH CHECK` admits only the creator. Migration 181's
/// definer writes that one column for any live admin of the group, so the
/// removal now commits whole: revoked, obligation marked, epoch rotating.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_creator_admin_removes_a_member_on_the_application_role(pool: PgPool) {
    let creator = seed_agent(&pool, "323773fe-h-creator").await;
    let admin = seed_agent(&pool, "323773fe-h-admin").await;
    let reader = seed_agent(&pool, "323773fe-h-reader").await;
    let group = seeded_group(&pool, creator, "323773fe-h").await;
    seed_member(&pool, group, admin, "admin").await;
    seed_member(&pool, group, reader, "reader").await;
    assert_eq!(
        removal_state(&pool, group, reader).await,
        (false, false, "active".to_string()),
        "fixture: live reader, no re-key obligation, epoch 0 active"
    );

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::DELETE,
        &format!("/api/v1/groups/{group}/members/{reader}"),
        admin,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "a non-creator admin removes a reader: {body}"
    );
    assert_eq!(
        removal_state(&pool, group, reader).await,
        (true, true, "rotating".to_string()),
        "revoked, and the re-key obligation marked in the same transaction"
    );
    assert_eq!(
        live_roster(&pool, group).await,
        {
            let mut v = vec![
                (creator, "admin".to_string(), 0),
                (admin, "admin".to_string(), 0),
            ];
            v.sort();
            v
        },
        "only the reader left the roster"
    );
}

/// A non-creator admin removes ITSELF while another admin remains. The re-key
/// mark is decided on the caller's admin membership, so it must be taken
/// before the caller's own row is revoked in the same transaction; marked
/// after, the caller would no longer be an admin and the removal would be
/// refused whole.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_creator_admin_leaves_the_group_on_the_application_role(pool: PgPool) {
    let creator = seed_agent(&pool, "323773fe-i-creator").await;
    let admin = seed_agent(&pool, "323773fe-i-admin").await;
    let group = seeded_group(&pool, creator, "323773fe-i").await;
    seed_member(&pool, group, admin, "admin").await;

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::DELETE,
        &format!("/api/v1/groups/{group}/members/{admin}"),
        admin,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "an admin removes itself while the creator stays admin: {body}"
    );
    assert_eq!(
        removal_state(&pool, group, admin).await,
        (true, true, "rotating".to_string()),
        "revoked, and the re-key obligation marked"
    );
    assert_eq!(
        live_roster(&pool, group).await,
        vec![(creator, "admin".to_string(), 0)]
    );
}

/// The removal route refuses a member who is not an admin and a stranger, on
/// the application role, with a 403 and no change: no revoke, no re-key mark,
/// no epoch move. (A pin: the route's admin check refused both before
/// migration 181 as well.)
#[sqlx::test(migrations = "../../migrations")]
async fn the_removal_route_refuses_a_non_admin_and_a_stranger_on_the_application_role(
    pool: PgPool,
) {
    let creator = seed_agent(&pool, "323773fe-j-creator").await;
    let writer = seed_agent(&pool, "323773fe-j-writer").await;
    let reader = seed_agent(&pool, "323773fe-j-reader").await;
    let stranger = seed_agent(&pool, "323773fe-j-stranger").await;
    let group = seeded_group(&pool, creator, "323773fe-j").await;
    seed_member(&pool, group, writer, "writer").await;
    seed_member(&pool, group, reader, "reader").await;
    let roster_before = live_roster(&pool, group).await;
    let state_before = removal_state(&pool, group, reader).await;

    for (caller, who, needle) in [
        (writer, "a writer", "Admin role required"),
        (stranger, "a stranger", "Not a member of this group"),
    ] {
        let (status, body) = send(
            app_role_router(&pool).await,
            Method::DELETE,
            &format!("/api/v1/groups/{group}/members/{reader}"),
            caller,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}: {body}");
        assert!(body.to_string().contains(needle), "{who}: {body}");
    }
    assert_eq!(live_roster(&pool, group).await, roster_before);
    assert_eq!(
        removal_state(&pool, group, reader).await,
        state_before,
        "no revoke, no re-key mark and no epoch change committed"
    );
}

/// A keyless team group made by migration 164's verbs, seeded on the
/// SUPERUSER pool (a privileged session, which those verbs' triggers admit)
/// exactly as `epigraph_create_team_group` shapes it, with `creator` as its
/// admin and `member` as a reader.
///
/// `creator` is made a registered human first, as the verb requires of an
/// admin: a row in a verb-made group counts only while its human is a live
/// human operator (164's conjunct in `epigraph_live_memberships`), and since
/// backlog 93ed2ec3 the REST admin check reads that live answer, so a creator
/// that is not one is refused as a lapsed admin before the database is asked.
async fn seeded_verb_made_group(pool: &PgPool, creator: Uuid, member: Uuid) -> Uuid {
    viewer_fixture::make_human_operator(pool, creator).await;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, $2, 'did:epigraph:group:' || $1::text, ''::bytea, 'team', $3)",
    )
    .bind(id)
    .bind(format!("323773fe verb-made {id}"))
    .bind(creator)
    .execute(pool)
    .await
    .expect("seed a verb-made team group");
    for (agent, role) in [(creator, "admin"), (member, "reader")] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, $3)",
        )
        .bind(id)
        .bind(agent)
        .bind(role)
        .execute(pool)
        .await
        .expect("seed a verb-made roster row");
    }
    id
}

/// When the DATABASE refuses the removal (SQLSTATE 42501), the route answers a
/// clean 403 with `roster_db_error`'s reason and commits nothing. A verb-made
/// team group's roster and group row are written only by migration 164's
/// maintenance verbs, so its own admin's REST removal is refused by the
/// database itself; that refusal used to surface as a 500.
///
/// The second arm pins a documented API change: the re-key mark is now taken
/// before the guarded revoke, so removing a NON-member from a verb-made group
/// is refused at the mark (403) rather than answered `NotAMember` (404). The
/// caller is that group's admin, so the 403 discloses nothing a 404 did not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_refusal_of_the_removal_is_a_403_on_the_application_role(pool: PgPool) {
    let creator = seed_agent(&pool, "323773fe-k-creator").await;
    let reader = seed_agent(&pool, "323773fe-k-reader").await;
    let outsider = seed_agent(&pool, "323773fe-k-outsider").await;
    let group = seeded_verb_made_group(&pool, creator, reader).await;
    let roster_before = live_roster(&pool, group).await;

    for (target, who) in [(reader, "a member"), (outsider, "a non-member")] {
        let (status, body) = send(
            app_role_router(&pool).await,
            Method::DELETE,
            &format!("/api/v1/groups/{group}/members/{target}"),
            creator,
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{who}: a removal the database refuses is a 403, not a 500: {body}"
        );
        assert!(
            body.to_string()
                .contains("the database refused this membership change for the caller"),
            "{who}: the 403 is roster_db_error's, not another layer's: {body}"
        );
        assert_eq!(
            live_roster(&pool, group).await,
            roster_before,
            "{who}: the roster is unchanged"
        );
        assert_eq!(
            group_mark_and_epoch(&pool, group).await,
            (false, None),
            "{who}: no re-key mark committed (a keyless group has no epoch to move)"
        );
    }
}

/// `(reseal_required_at IS NOT NULL, epoch 0 status)` of `group`, read on the
/// superuser pool; usable when the target has no membership row at all. A
/// keyless (verb-made) group has no epoch row: `None`.
async fn group_mark_and_epoch(pool: &PgPool, group: Uuid) -> (bool, Option<String>) {
    let marked: bool =
        sqlx::query_scalar("SELECT reseal_required_at IS NOT NULL FROM groups WHERE id = $1")
            .bind(group)
            .fetch_one(pool)
            .await
            .expect("group");
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM group_key_epochs WHERE group_id = $1 AND epoch = 0")
            .bind(group)
            .fetch_optional(pool)
            .await
            .expect("epoch");
    (marked, status)
}

/// A removal that revokes nothing marks nothing, on the application role and
/// on a group with NO prior mark (the mark is COALESCEd and no rotation clears
/// it, so a stray one would be a permanent false re-key obligation).
///
/// The removal takes the re-key mark BEFORE the guarded revoke (so an admin
/// removing itself is still an admin when the mark is decided) and undoes it
/// with a rollback to a savepoint when the guard revokes nothing. The route
/// commits its transaction before it maps the outcome to 409 / 404, so that
/// rollback is the only thing keeping the mark out of the committed state:
/// here the sole admin removing itself is refused 409 (`LastAdmin`);
/// [`a_non_member_removal_marks_nothing_on_the_application_role`] is the 404
/// (`NotAMember`) half.
#[sqlx::test(migrations = "../../migrations")]
async fn a_last_admin_refusal_marks_nothing_on_the_application_role(pool: PgPool) {
    let creator = seed_agent(&pool, "323773fe-l-creator").await;
    let sole = seeded_group(&pool, creator, "323773fe-l-sole").await;
    assert_eq!(
        removal_state(&pool, sole, creator).await,
        (false, false, "active".to_string()),
        "fixture: a live sole admin, no re-key obligation, epoch 0 active"
    );
    let (status, body) = send(
        app_role_router(&pool).await,
        Method::DELETE,
        &format!("/api/v1/groups/{sole}/members/{creator}"),
        creator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "the last admin stays: {body}");
    assert_eq!(
        removal_state(&pool, sole, creator).await,
        (false, false, "active".to_string()),
        "LastAdmin: still live, no re-key mark, epoch still active"
    );
}

/// The `NotAMember` half of
/// [`a_last_admin_refusal_marks_nothing_on_the_application_role`]: an admin
/// removing an agent with no membership gets 404, and the rollback to the
/// savepoint keeps the mark the removal took out of the committed state.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_member_removal_marks_nothing_on_the_application_role(pool: PgPool) {
    let admin = seed_agent(&pool, "323773fe-l-admin").await;
    let stranger = seed_agent(&pool, "323773fe-l-stranger").await;
    let group = seeded_group(&pool, admin, "323773fe-l-other").await;
    let roster_before = live_roster(&pool, group).await;
    assert_eq!(
        group_mark_and_epoch(&pool, group).await,
        (false, Some("active".to_string())),
        "fixture: no re-key obligation, epoch 0 active"
    );
    let (status, body) = send(
        app_role_router(&pool).await,
        Method::DELETE,
        &format!("/api/v1/groups/{group}/members/{stranger}"),
        admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "not a member: {body}");
    assert_eq!(live_roster(&pool, group).await, roster_before);
    assert_eq!(
        group_mark_and_epoch(&pool, group).await,
        (false, Some("active".to_string())),
        "NotAMember: no re-key mark, epoch still active"
    );
}

// =====================================================================
// LIVE membership (backlogs 93ed2ec3, f712db53, 6e22596c).
//
// A row in a verb-made team group (migration 164) LAPSES, unrevoked, when its
// human stops being a live human operator; a member DERIVED from a role
// binding (migration 165) holds no row at all. The resolved viewer follows
// both; these arms pin that the REST group routes do too.
// =====================================================================

/// The words `require_group_admin_conn` and `get_group` answer a caller that
/// holds no live membership. Asserted, not just the 403, because on a
/// verb-made team group the DATABASE also refuses a roster write with 403
/// (migration 164), and a bare status would pass for that refusal too.
const NOT_A_MEMBER: &str = "Not a member of this group";

/// How many sessions of this test's database wait for a lock, and whether one
/// of them waits for another one of them.
async fn lock_waits(pool: &PgPool) -> (i64, bool) {
    sqlx::query_as(
        "SELECT count(*), COALESCE(bool_or(EXISTS ( \
                    SELECT 1 FROM unnest(pg_blocking_pids(w.pid)) b \
                      JOIN pg_stat_activity o ON o.pid = b \
                     WHERE o.wait_event_type = 'Lock')), false) \
           FROM pg_stat_activity w \
          WHERE w.datname = current_database() AND w.wait_event_type = 'Lock'",
    )
    .fetch_one(pool)
    .await
    .expect("pg_stat_activity")
}

/// Wait until `reached` holds of [`lock_waits`].
async fn until_waits(pool: &PgPool, step: &str, reached: impl Fn((i64, bool)) -> bool) {
    for _ in 0..400 {
        if reached(lock_waits(pool).await) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("{step}: the requests did not reach the expected lock waits");
}

async fn answer(request: tokio::task::JoinHandle<(StatusCode, Value)>) -> (StatusCode, Value) {
    tokio::time::timeout(std::time::Duration::from_secs(60), request)
        .await
        .expect("the request never unblocked")
        .expect("request task")
}

/// Make the group's epoch key recoverable, so a rotation passes that check.
async fn name_an_escrow(pool: &PgPool, group: Uuid) {
    sqlx::query(
        "UPDATE groups SET properties = COALESCE(properties, '{}'::jsonb) \
                || '{\"kms_key_ref\": \"test-escrow\"}'::jsonb WHERE id = $1",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("name an escrow");
}

fn rotation_body(members: &[Uuid], expected_epoch: i32) -> Value {
    json!({
        "expected_epoch": expected_epoch,
        "shares": members
            .iter()
            .map(|a| json!({
                "agent_id": a,
                "wrapped_key_share": wrapped_share(&format!("rotated-{a}")),
            }))
            .collect::<Vec<_>>(),
    })
}

/// An admin who is removed while their own request waits for the removal is no
/// longer an admin when the request goes on: every form of it is a 403 that
/// writes nothing, also one that would have been refused for its epoch or its
/// roster.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_removed_while_their_request_waits_is_refused_as_a_non_admin(pool: PgPool) {
    let stays = seed_agent(&pool, "removed-waiting-stays").await;
    let newcomer = seed_agent(&pool, "removed-waiting-new").await;
    for case in [
        "add",
        "add, stale epoch",
        "rotate",
        "rotate, own share included",
        "rotate, stale epoch",
    ] {
        let caller = seed_agent(&pool, &format!("removed-waiting {case}")).await;
        let group = seeded_group(&pool, stays, case).await;
        seed_member(&pool, group, caller, "admin").await;
        name_an_escrow(&pool, group).await;
        let (path, body) = match case {
            "add" => ("members", member_body(newcomer, "reader", case)),
            "add, stale epoch" => {
                let mut body = member_body(newcomer, "reader", case);
                body["expected_epoch"] = json!(7);
                ("members", body)
            }
            "rotate" => ("rotate", rotation_body(&[stays], 0)),
            "rotate, own share included" => ("rotate", rotation_body(&[stays, caller], 0)),
            _ => ("rotate", rotation_body(&[stays], 7)),
        };

        let mut removal = pool.begin().await.expect("begin");
        let outcome = epigraph_db::GroupMembershipRepository::revoke_member_unless_last_admin_conn(
            &mut removal,
            group,
            caller,
        )
        .await
        .expect("remove the caller");
        assert_eq!(outcome, epigraph_db::RevokeOutcome::Revoked, "{case}");

        let router = app_role_router(&pool).await;
        let uri = format!("/api/v1/groups/{group}/{path}");
        let request =
            tokio::spawn(async move { send(router, Method::POST, &uri, caller, Some(body)).await });
        until_waits(&pool, case, |(waiting, _)| waiting == 1).await;
        removal.commit().await.expect("commit the removal");

        let (status, body) = answer(request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{case}: {body}");
        assert_eq!(
            live_roster(&pool, group).await,
            vec![(stays, "admin".to_string(), 0)],
            "{case}: nothing written"
        );
        assert_eq!(
            group_mark_and_epoch(&pool, group).await,
            (true, Some("rotating".to_string())),
            "{case}: only the removal's own mark"
        );
    }
}

/// A member removed since the last key rotation cannot be added again before the
/// next one, and is no live member either: the 409 says what the state is and
/// what ends it. After the rotation the same member is added.
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_removed_since_the_last_rotation_is_told_to_wait_for_the_next(pool: PgPool) {
    let admin = seed_agent(&pool, "readd-admin").await;
    let member = seed_agent(&pool, "readd-member").await;
    let group = seeded_group(&pool, admin, "readd").await;
    seed_member(&pool, group, member, "reader").await;
    name_an_escrow(&pool, group).await;
    let router = app_role_router(&pool).await;
    let members = format!("/api/v1/groups/{group}/members");
    let mut body = member_body(member, "reader", "readd-share");

    let one = format!("{members}/{member}");
    let (status, answer) = send(router.clone(), Method::DELETE, &one, admin, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
    let (status, answer) = send(
        router.clone(),
        Method::POST,
        &members,
        admin,
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    let reason = answer["details"]["reason"].as_str().expect("a reason");
    assert!(
        reason.contains("was removed from it since its last key rotation")
            && reason.contains("once the group's key has been rotated"),
        "{reason}"
    );

    let (status, answer) = send(
        router.clone(),
        Method::POST,
        &format!("/api/v1/groups/{group}/rotate"),
        admin,
        Some(rotation_body(&[admin], 0)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    body["expected_epoch"] = json!(1);
    let (status, answer) = send(router, Method::POST, &members, admin, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
}

/// A live member whose row is at an earlier epoch is told only that it is one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_member_at_an_earlier_epoch_is_told_it_is_one(pool: PgPool) {
    let admin = seed_agent(&pool, "live-older-admin").await;
    let member = seed_agent(&pool, "live-older-member").await;
    let group = seeded_group(&pool, admin, "live-older").await;
    seed_member(&pool, group, member, "reader").await;
    sqlx::query("UPDATE group_key_epochs SET epoch = 1 WHERE group_id = $1")
        .bind(group)
        .execute(&pool)
        .await
        .expect("advance the epoch");
    let mut body = member_body(member, "reader", "live-older-share");
    body["expected_epoch"] = json!(1);
    let (status, answer) = send(
        app_role_router(&pool).await,
        Method::POST,
        &format!("/api/v1/groups/{group}/members"),
        admin,
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(
        answer["details"]["reason"],
        "Agent is already a live member of this group"
    );
}

/// What `docs/deploy.md` advises for a community whose last admin has to go:
/// that admin adds another one through the group route, and is then removable.
#[sqlx::test(migrations = "../../migrations")]
async fn a_communitys_last_admin_can_be_replaced_through_the_group_routes(pool: PgPool) {
    let last = seed_agent(&pool, "community-last-admin").await;
    let next = seed_agent(&pool, "community-next-admin").await;
    let router = app_role_router(&pool).await;
    let (status, answer) = send(
        router.clone(),
        Method::POST,
        "/api/v1/communities",
        last,
        Some(json!({
            "name": "replace the last admin",
            "governance_type": "open",
            "ownership_type": "public",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let id = answer["id"].as_str().expect("community id").to_string();
    let members = format!("/api/v1/groups/{id}/members");
    let one = format!("{members}/{last}");

    let (status, answer) = send(router.clone(), Method::DELETE, &one, last, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    let (status, answer) = send(
        router.clone(),
        Method::POST,
        &members,
        last,
        Some(member_body(next, "admin", "community-share")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let (status, answer) = send(router, Method::DELETE, &one, next, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
}

/// An agent with a chosen id: rows of a roster are locked in agent order.
async fn seed_agent_with_id(pool: &PgPool, id: u128) -> Uuid {
    let id = Uuid::from_u128(id);
    sqlx::query("INSERT INTO agents (id, public_key, display_name) VALUES ($1, $2, 'ordered')")
        .bind(id)
        .bind(blake3::hash(id.as_bytes()).as_bytes().as_slice())
        .execute(pool)
        .await
        .expect("seed agent");
    id
}

/// Hold `agent`'s row of `group`, as a change to it under way does.
async fn hold_row(
    pool: &PgPool,
    group: Uuid,
    agent: Uuid,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM group_memberships WHERE group_id = $1 AND agent_id = $2 FOR UPDATE")
        .bind(group)
        .bind(agent)
        .execute(&mut *tx)
        .await
        .expect("hold the row");
    tx
}

/// A removal and a second request that wait for each other: the removal holds
/// the members it saw when it began and wants one added since, the second
/// request holds that one and wants the others. Returns the answers of the
/// removal and of the second request.
///
/// PostgreSQL looks for a deadlock once per wait, `deadlock_timeout` (1 s)
/// after it began, so the request whose wait closes the circle is the one it
/// ends. `second_loses` picks which that is.
async fn deadlocked_with_a_removal(
    pool: &PgPool,
    second: &'static str,
    second_loses: bool,
) -> ((StatusCode, Value), (StatusCode, Value)) {
    let past_the_deadlock_check = std::time::Duration::from_millis(2500);
    let added = seed_agent_with_id(pool, 1).await;
    let also_added = seed_agent_with_id(pool, 2).await;
    let admin = seed_agent_with_id(pool, 3).await;
    let older = seed_agent_with_id(pool, 4).await;
    let newcomer = seed_agent_with_id(pool, 5).await;
    let group = seeded_group(pool, admin, second).await;
    seed_member(pool, group, older, "reader").await;
    name_an_escrow(pool, group).await;

    let held_older = hold_row(pool, group, older).await;
    let router = app_role_router(pool).await;
    let uri = format!("/api/v1/groups/{group}/members/{added}");
    let removal =
        tokio::spawn(async move { send(router, Method::DELETE, &uri, admin, None).await });
    until_waits(pool, "the removal", |(waiting, _)| waiting == 1).await;

    seed_member(pool, group, added, "reader").await;
    let mut roster = vec![added, admin, older];
    let mut held_added = None;
    if second_loses {
        seed_member(pool, group, also_added, "reader").await;
        roster.push(also_added);
        held_added = Some(hold_row(pool, group, also_added).await);
    }
    let body = match second {
        "members" => member_body(newcomer, "reader", second),
        _ => rotation_body(&roster, 0),
    };
    let router = app_role_router(pool).await;
    let uri = format!("/api/v1/groups/{group}/{second}");
    let request =
        tokio::spawn(async move { send(router, Method::POST, &uri, admin, Some(body)).await });
    until_waits(pool, "the second request", |(waiting, _)| waiting == 2).await;
    tokio::time::sleep(past_the_deadlock_check).await;

    held_older.commit().await.expect("release the older row");
    if let Some(held) = held_added {
        until_waits(pool, "the removal, again", |(_, chained)| chained).await;
        tokio::time::sleep(past_the_deadlock_check).await;
        held.commit().await.expect("release the added row");
    }
    (answer(removal).await, answer(request).await)
}

fn assert_told_to_retry((status, body): &(StatusCode, Value)) {
    assert_eq!(*status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["details"]["code"], "lock_conflict", "{body}");
    assert_eq!(body["details"]["retryable"], true, "{body}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_removal_that_loses_a_deadlock_with_an_addition_is_told_to_retry(pool: PgPool) {
    let (removal, addition) = deadlocked_with_a_removal(&pool, "members", false).await;
    assert_told_to_retry(&removal);
    assert_eq!(addition.0, StatusCode::CREATED, "{}", addition.1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_addition_that_loses_a_deadlock_with_a_removal_is_told_to_retry(pool: PgPool) {
    let (removal, addition) = deadlocked_with_a_removal(&pool, "members", true).await;
    assert_told_to_retry(&addition);
    assert_eq!(removal.0, StatusCode::NO_CONTENT, "{}", removal.1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_rotation_that_loses_a_deadlock_with_a_removal_is_told_to_retry(pool: PgPool) {
    let (removal, rotation) = deadlocked_with_a_removal(&pool, "rotate", true).await;
    assert_told_to_retry(&rotation);
    assert_eq!(removal.0, StatusCode::NO_CONTENT, "{}", removal.1);
}

/// A lapsed ADMIN of a verb-made team group (its human's registration revoked,
/// its admin row left unrevoked) is refused by every REST group admin route by
/// the admin check itself, reads no group info, and changes nothing; the
/// group's live admin still reads it, and the lapsed row is not counted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lapsed_admin_is_refused_by_every_group_admin_route(pool: PgPool) {
    let (owner, _) = viewer_fixture::seed_human_operator(&pool, "93ed2ec3-owner").await;
    let (lapsed, _) = viewer_fixture::seed_human_operator(&pool, "93ed2ec3-lapsed").await;
    let (member, _) = viewer_fixture::seed_human_operator(&pool, "93ed2ec3-member").await;
    let (newcomer, _) = viewer_fixture::seed_human_operator(&pool, "93ed2ec3-new").await;
    let group = viewer_fixture::verb_team_group(&pool, "Synthetic Lapse Team", owner).await;
    viewer_fixture::verb_team_group_add(&pool, group, lapsed, "admin").await;
    viewer_fixture::verb_team_group_add(&pool, group, member, "writer").await;

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::GET,
        &format!("/api/v1/groups/{group}"),
        lapsed,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "POSITIVE CONTROL: while live, the admin reads the group: {body}"
    );

    viewer_fixture::revoke_human_operator(&pool, lapsed).await;
    assert!(
        viewer_fixture::has_unrevoked_row(&pool, group, lapsed).await,
        "PREMISE: the lapsed admin's row is still unrevoked"
    );
    let roster_before = live_roster(&pool, group).await;

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::GET,
        &format!("/api/v1/groups/{group}"),
        lapsed,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "get_group: {body}");
    assert!(body.to_string().contains(NOT_A_MEMBER), "get_group: {body}");
    assert!(body.get("member_count").is_none(), "no group info: {body}");

    let admin_routes: [(Method, String, Option<Value>); 3] = [
        (
            Method::POST,
            format!("/api/v1/groups/{group}/members"),
            Some(member_body(newcomer, "reader", "93ed2ec3-add")),
        ),
        (
            Method::DELETE,
            format!("/api/v1/groups/{group}/members/{member}"),
            None,
        ),
        (
            Method::POST,
            format!("/api/v1/groups/{group}/rotate"),
            Some(json!({ "expected_epoch": 0, "shares": [
                { "agent_id": owner, "wrapped_key_share": wrapped_share("93ed2ec3-r1") },
                { "agent_id": lapsed, "wrapped_key_share": wrapped_share("93ed2ec3-r2") },
                { "agent_id": member, "wrapped_key_share": wrapped_share("93ed2ec3-r3") },
            ] })),
        ),
    ];
    for (method, uri, body_in) in admin_routes {
        let (status, body) = send(
            app_role_router(&pool).await,
            method.clone(),
            &uri,
            lapsed,
            body_in,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {body}");
        assert!(
            body.to_string().contains(NOT_A_MEMBER),
            "{method} {uri}: refused by the admin check, not later: {body}"
        );
    }
    assert_eq!(
        live_roster(&pool, group).await,
        roster_before,
        "nothing was added or revoked"
    );
    assert!(
        !group_mark_and_epoch(&pool, group).await.0,
        "no re-key obligation was marked"
    );

    let (status, body) = send(
        app_role_router(&pool).await,
        Method::GET,
        &format!("/api/v1/groups/{group}"),
        owner,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "POSITIVE CONTROL: the owner: {body}"
    );
    assert_eq!(
        body["member_count"],
        json!(2),
        "the owner and the writer; the lapsed row is not a member: {body}"
    );
}

/// A registered human that is a member of a team group ONLY through a live
/// assignment of a role bound to it (migration 165, no row) reads the group's
/// info and a group-private claim over HTTP, including through the
/// group-scoped `GET /api/v1/claims/:id?group_id=` gate; when the assignment
/// ends, every one of those reads is refused at the next request (design #17's
/// HTTP read-lapse, with a minted token on the application role).
#[sqlx::test(migrations = "../../migrations")]
async fn a_role_holder_reads_the_group_until_its_assignment_ends(pool: PgPool) {
    let (owner, _) = viewer_fixture::seed_human_operator(&pool, "f712db53-owner").await;
    let (holder, _) = viewer_fixture::seed_human_operator(&pool, "f712db53-holder").await;
    let group = viewer_fixture::verb_team_group(&pool, "Synthetic Role Team", owner).await;
    let role = "role:synthetic-rest-reader";
    viewer_fixture::bind_new_role_to_group(&pool, role, group, "reader", false).await;
    let assignment = viewer_fixture::grant_role_now(&pool, role, holder).await;
    let claim =
        viewer_fixture::seed_group_claim(&pool, owner, group, "f712db53 group-private claim").await;
    assert!(
        !viewer_fixture::has_unrevoked_row(&pool, group, holder).await,
        "PREMISE: the holder holds no row"
    );

    let reads = [
        format!("/api/v1/groups/{group}"),
        format!("/api/v1/claims/{claim}"),
        format!("/api/v1/claims/{claim}?group_id={group}"),
    ];
    for uri in &reads {
        let (status, body) =
            send(app_role_router(&pool).await, Method::GET, uri, holder, None).await;
        assert_eq!(status, StatusCode::OK, "live: GET {uri}: {body}");
    }
    let (_, body) = send(
        app_role_router(&pool).await,
        Method::GET,
        &format!("/api/v1/groups/{group}"),
        holder,
        None,
    )
    .await;
    assert_eq!(
        body["member_count"],
        json!(1),
        "member_count counts the explicit roster (the owner); a derived member holds no row: {body}"
    );

    viewer_fixture::end_role_assignment(&pool, assignment).await;
    for uri in &reads {
        let (status, body) =
            send(app_role_router(&pool).await, Method::GET, uri, holder, None).await;
        assert!(
            status == StatusCode::FORBIDDEN || status == StatusCode::NOT_FOUND,
            "lapsed: GET {uri} must be refused, got {status}: {body}"
        );
    }
    let (status, _) = send(
        app_role_router(&pool).await,
        Method::GET,
        &format!("/api/v1/claims/{claim}"),
        owner,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "POSITIVE CONTROL: the owner still reads"
    );
}

/// `POST /api/v1/claims` for a `fully_private` claim sealed into `group`, as
/// `agent`, with a `claims:write` token: a request the retired tier accepted
/// from a writer (the ciphertext is opaque to the server, so a placeholder is
/// well formed).
async fn submit_sealed_claim(
    app: axum::Router,
    agent: Uuid,
    group: Uuid,
    epoch: i32,
) -> (StatusCode, Value) {
    send_with_token(
        app,
        Method::POST,
        "/api/v1/claims",
        &token_with_scopes(agent, &["claims:write", "claims:read"]),
        Some(json!({
            "content": format!("sealed claim {}", Uuid::new_v4()),
            "agent_id": agent,
            "privacy_tier": "fully_private",
            "group_id": group,
            "encrypted_content": "AAAA",
            "encryption_epoch": epoch,
        })),
    )
    .await
}

/// Rows a sealed submit into `group` left behind: `(claims, claim_encryption)`,
/// read on the superuser pool.
async fn sealed_rows_in(pool: &PgPool, group: Uuid) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM claims WHERE owner_group_id = $1), \
                (SELECT count(*) FROM claim_encryption WHERE group_id = $1)",
    )
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("count sealed rows")
}

/// Backlog 900c2cb0: the retired `fully_private` create tier is refused by
/// the tier check, before any membership read, so a sealed submit gets ONE
/// answer from every caller: an explicit writer, an explicit reader, a reader
/// DERIVED from a role binding (migration 165, no roster row) and a stranger
/// all get the same 400 naming the retirement, and no `claims` or
/// `claim_encryption` row lands in the group. (Until the retirement this
/// pinned the encrypted submit's membership gate, backlog f712db53; that gate
/// went with the tier. The readers' gates on `get_claim` and `list_claims`
/// are unchanged.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_submit_gets_the_retired_tiers_400_from_every_caller(pool: PgPool) {
    const RETIRED: &str = "fully_private create tier is retired";
    let (admin, _) = viewer_fixture::seed_human_operator(&pool, "900c2cb0-sealed-admin").await;
    let (writer, _) = viewer_fixture::seed_human_operator(&pool, "900c2cb0-sealed-writer").await;
    let (explicit, _) = viewer_fixture::seed_human_operator(&pool, "900c2cb0-sealed-reader").await;
    let (holder, _) = viewer_fixture::seed_human_operator(&pool, "900c2cb0-sealed-holder").await;
    let (stranger, _) =
        viewer_fixture::seed_human_operator(&pool, "900c2cb0-sealed-stranger").await;
    let group = seeded_group(&pool, admin, "900c2cb0-sealed-group").await;
    seed_member(&pool, group, writer, "writer").await;
    seed_member(&pool, group, explicit, "reader").await;
    let role = "role:synthetic-sealed-reader";
    viewer_fixture::bind_new_role_to_group(&pool, role, group, "reader", false).await;
    viewer_fixture::grant_role_now(&pool, role, holder).await;
    let (_, epoch) = group_mark_and_epoch(&pool, group).await;
    assert_eq!(
        epoch.as_deref(),
        Some("active"),
        "PREMISE: the group's epoch 0 is active"
    );

    let before = sealed_rows_in(&pool, group).await;
    for (who, agent) in [
        ("explicit writer", writer),
        ("explicit reader", explicit),
        ("derived reader", holder),
        ("stranger", stranger),
    ] {
        let (status, body) =
            submit_sealed_claim(app_role_router(&pool).await, agent, group, 0).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{who}: {body}");
        assert!(
            body.to_string().contains(RETIRED),
            "{who}: refused by the tier check: {body}"
        );
    }
    assert_eq!(
        sealed_rows_in(&pool, group).await,
        before,
        "no caller's claims or claim_encryption row landed"
    );
}
