#![cfg(feature = "db")]
//! `GET /api/v1/groups/:id/members` (migration 427, backlog a73da110) on the
//! APPLICATION ROLE: a live member of a group reads its direct and
//! role-derived members with their roles; a non-member, a lapsed member and
//! an id that names no group get the SAME 403 body; the route needs
//! `groups:read`. Its handler also admits an agent live-linked to a live
//! direct member, but no token brings an operated agent to it today, which
//! the last test pins.
//!
//! Both pools of the `AppState` are `epigraph_app` (no BYPASSRLS), as in
//! production. Fixtures are seeded on the superuser `#[sqlx::test]` pool.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

mod viewer_fixture;

#[path = "../../epigraph-db/tests/support/delegation_fixture.rs"]
mod delegation;

const ROLE: &str = "role:group-members-route-test";

async fn app_role_state(pool: &PgPool) -> AppState {
    let url = viewer_fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = viewer_fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);
    state
}

async fn app_role_router(pool: &PgPool) -> axum::Router {
    create_router(app_role_state(pool).await)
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

async fn get_members(
    pool: &PgPool,
    group: &str,
    as_agent: Uuid,
    scopes: &[&str],
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/groups/{group}/members"))
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", token_with_scopes(as_agent, scopes)),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app_role_router(pool).await.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn members(v: &Value) -> Vec<(Uuid, String, String)> {
    let mut out: Vec<(Uuid, String, String)> = v["members"]
        .as_array()
        .unwrap_or_else(|| panic!("members in {v}"))
        .iter()
        .map(|m| {
            // The name may be null; the kind and the instant may not.
            assert!(m.get("display_name").is_some(), "display_name in {m}");
            assert!(m["kind"].is_string(), "kind in {m}");
            assert!(
                m["since"]
                    .as_str()
                    .is_some_and(|s| chrono::DateTime::parse_from_rfc3339(s).is_ok()),
                "since is a timestamp in {m}"
            );
            (
                m["agent_id"]
                    .as_str()
                    .expect("agent_id")
                    .parse()
                    .expect("uuid"),
                m["role"].as_str().expect("role").to_string(),
                m["source"].as_str().expect("source").to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

struct Team {
    group: Uuid,
    owner: Uuid,
    writer: Uuid,
    lapsed: Uuid,
    derived: Uuid,
}

/// A verb-made team: `owner` (admin), `writer`, `lapsed` (an unrevoked
/// writer row whose registration was revoked) and `derived` (no row; a
/// writer through a live assignment of a role bound to the group).
async fn team(pool: &PgPool) -> Team {
    let (owner, _) = viewer_fixture::seed_human_operator(pool, "gmr-owner").await;
    let (writer, _) = viewer_fixture::seed_human_operator(pool, "gmr-writer").await;
    let (lapsed, _) = viewer_fixture::seed_human_operator(pool, "gmr-lapsed").await;
    let (derived, _) = viewer_fixture::seed_human_operator(pool, "gmr-derived").await;
    let group = viewer_fixture::verb_team_group(pool, "Synthetic Members Team", owner).await;
    viewer_fixture::verb_team_group_add(pool, group, writer, "writer").await;
    viewer_fixture::verb_team_group_add(pool, group, lapsed, "writer").await;
    viewer_fixture::bind_new_role_to_group(pool, ROLE, group, "writer", false).await;
    viewer_fixture::grant_role_now(pool, ROLE, derived).await;
    viewer_fixture::revoke_human_operator(pool, lapsed).await;
    Team {
        group,
        owner,
        writer,
        lapsed,
        derived,
    }
}

/// The admin and the role-derived member each read the same list: the two
/// live direct rows and the derived writer, never the lapsed row. Red before
/// the route existed (the GET was unrouted: 405) and red without 427.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_member_reads_direct_and_role_derived_members(pool: PgPool) {
    let t = team(&pool).await;
    let mut want = vec![
        (t.owner, "admin".to_string(), "direct".to_string()),
        (t.writer, "writer".to_string(), "direct".to_string()),
        (t.derived, "writer".to_string(), "role-derived".to_string()),
    ];
    want.sort();
    for (who, caller) in [("the admin", t.owner), ("the derived member", t.derived)] {
        let (status, body) =
            get_members(&pool, &t.group.to_string(), caller, &["groups:read"]).await;
        assert_eq!(status, StatusCode::OK, "{who}: {body}");
        assert_eq!(body["group_id"], t.group.to_string(), "{who}");
        assert_eq!(members(&body), want, "{who}: the live roster");
    }
}

/// Each entry carries the name and kind the CALLER's own card read shows
/// (migration 309's rule, on the caller's stamped connection): the admin reads
/// its own name and `human` kind (self); a teammate's name is shown by 309's
/// team arm, but its human evidence is withheld (kind `unknown`), because the
/// caller is neither that human nor privileged. A card resolved on a
/// privileged or bypass connection would show the teammate as `human`.
#[sqlx::test(migrations = "../../migrations")]
async fn each_entry_shows_the_name_and_kind_the_callers_card_shows(pool: PgPool) {
    let t = team(&pool).await;
    // Profiles as provisioning writes them since 311 ('group', no consent),
    // so a name shows by the team arm, not by the person's opt-in.
    for (id, name) in [
        (t.owner, "Synthetic Owner Name"),
        (t.writer, "Synthetic Writer Name"),
    ] {
        sqlx::query(
            "UPDATE agents SET display_name = $2, profile_visibility = 'group', \
                    profile_public_consented_at = NULL WHERE id = $1",
        )
        .bind(id)
        .bind(name)
        .execute(&pool)
        .await
        .expect("name the fixture human");
    }

    let (status, body) = get_members(&pool, &t.group.to_string(), t.owner, &["groups:read"]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let entry = |id: Uuid| {
        body["members"]
            .as_array()
            .expect("members")
            .iter()
            .find(|m| m["agent_id"] == id.to_string())
            .unwrap_or_else(|| panic!("{id} listed in {body}"))
            .clone()
    };
    let own = entry(t.owner);
    assert_eq!(own["display_name"], "Synthetic Owner Name", "self: {own}");
    assert_eq!(
        own["kind"], "human",
        "self sees its own human evidence: {own}"
    );
    let writer = entry(t.writer);
    assert_eq!(
        writer["display_name"], "Synthetic Writer Name",
        "a teammate is named by 309's team arm: {writer}"
    );
    assert_eq!(
        writer["kind"], "unknown",
        "a teammate's human evidence is withheld from a non-privileged caller: {writer}"
    );
    for m in body["members"].as_array().expect("members") {
        let since = m["since"]
            .as_str()
            .unwrap_or_else(|| panic!("since in {m}"));
        assert!(
            chrono::DateTime::parse_from_rfc3339(since).is_ok(),
            "since is a timestamp: {m}"
        );
    }
}

/// A stranger, the lapsed member and an id that names no group get the same
/// 403 with the same body, so the route discloses neither membership nor
/// existence. A token without `groups:read` is refused before any read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_member_a_lapsed_member_and_an_unknown_id_get_the_same_403(pool: PgPool) {
    let t = team(&pool).await;
    let (stranger, _) = viewer_fixture::seed_human_operator(&pool, "gmr-stranger").await;
    let (status, _) = get_members(&pool, &t.group.to_string(), t.owner, &["groups:read"]).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "POSITIVE CONTROL: the admin reads it"
    );

    let mut bodies = Vec::new();
    for (who, caller, group) in [
        ("a stranger", stranger, t.group),
        ("the lapsed member", t.lapsed, t.group),
        ("an unknown id", t.owner, Uuid::new_v4()),
    ] {
        let (status, body) = get_members(&pool, &group.to_string(), caller, &["groups:read"]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}: {body}");
        bodies.push((who, body));
    }
    for (who, body) in &bodies[1..] {
        assert_eq!(
            body, &bodies[0].1,
            "{who} answers exactly as {}",
            bodies[0].0
        );
    }

    let (status, body) = get_members(&pool, &t.group.to_string(), t.owner, &["claims:read"]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no groups:read: {body}");
}

/// A personal group lists only the caller, though a linked agent holds an
/// acting row in it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_personal_group_lists_only_the_caller(pool: PgPool) {
    let (human, personal) = viewer_fixture::seed_human_operator(&pool, "gmr-personal").await;
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "gmr-personal-agent").await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("link the agent");
    drop(conn);
    assert!(
        viewer_fixture::has_unrevoked_row(&pool, personal, agent).await,
        "PREMISE: the agent holds an acting row in the personal group"
    );
    let (status, body) = get_members(&pool, &personal.to_string(), human, &["groups:read"]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let listed = members(&body);
    assert!(
        !listed.is_empty() && listed.iter().all(|m| m.0 == human),
        "only the caller: {listed:?}"
    );
}

/// The handler as `agent` with `viewer`: `(status, body)`. Called directly,
/// because the bearer layer lets no token of an operated agent through (the
/// test below); this proves the route's own decision, not the bearer layer's.
async fn handler_as(
    state: &AppState,
    viewer: epigraph_db::Viewer,
    agent: Uuid,
    group: Uuid,
) -> (StatusCode, Value) {
    use axum::response::IntoResponse;
    let auth = epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type: epigraph_auth::ClientType::Agent,
        scopes: vec!["groups:read".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };
    let resp = epigraph_api::routes::groups::list_members(
        epigraph_api::middleware::bearer::ViewerExtractor(viewer),
        axum::extract::State(state.clone()),
        axum::Extension(auth),
        axum::extract::Path(group),
    )
    .await
    .into_response();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// An agent live-linked to a live direct member reads its person's team, and
/// with the SAME viewer (the team still in its stamp) gets the 403 body an
/// unknown id gets once the link retires, the agent's acting row in the
/// person's personal group is revoked, or the person leaves. Red while only a
/// live member is admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn the_handler_admits_an_agent_acting_for_a_member_until_that_ends(pool: PgPool) {
    let t = team(&pool).await;
    let state = app_role_state(&pool).await;
    let retired = delegation::linked_principal(&pool, t.writer, "gmr-agent-a").await;
    let orphaned = delegation::linked_principal(&pool, t.writer, "gmr-agent-b").await;
    let lapsed = delegation::linked_principal(&pool, t.writer, "gmr-agent-c").await;
    // Every viewer is resolved while both links are live, so each later call
    // still stamps the team (a `Viewer` is not `Clone`: one per call).
    let mut calls = Vec::new();
    for agent in [
        retired, retired, retired, lapsed, lapsed, orphaned, orphaned,
    ] {
        let v = epigraph_db::Viewer::resolve(&pool, agent)
            .await
            .expect("resolve");
        assert!(
            v.group_bind().is_some_and(|g| g.contains(&t.group)),
            "PREMISE: the stamp holds the team"
        );
        calls.push(v);
    }
    let mut calls = calls.into_iter();
    let mut next = || calls.next().expect("a resolved viewer");
    let mut want = vec![
        (t.owner, "admin".to_string(), "direct".to_string()),
        (t.writer, "writer".to_string(), "direct".to_string()),
        (t.derived, "writer".to_string(), "role-derived".to_string()),
    ];
    want.sort();

    let (status, body) = handler_as(&state, next(), retired, t.group).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(members(&body), want, "the person's team, without the agent");
    let unknown = handler_as(&state, next(), retired, Uuid::new_v4()).await;
    assert_eq!(unknown.0, StatusCode::FORBIDDEN, "{unknown:?}");
    delegation::retire_link(&pool, retired).await;
    assert_eq!(
        handler_as(&state, next(), retired, t.group).await,
        unknown,
        "a retired link"
    );

    let (status, body) = handler_as(&state, next(), lapsed, t.group).await;
    assert_eq!(status, StatusCode::OK, "CALIBRATION: still acting: {body}");
    let personal: Uuid =
        sqlx::query_scalar("SELECT operator_group_id FROM operator_links WHERE agent_id = $1")
            .bind(lapsed)
            .fetch_one(&pool)
            .await
            .expect("the person's personal group");
    delegation::revoke_membership(&pool, lapsed, personal).await;
    assert_eq!(
        handler_as(&state, next(), lapsed, t.group).await,
        unknown,
        "the agent's acting row is revoked"
    );

    let (status, body) = handler_as(&state, next(), orphaned, t.group).await;
    assert_eq!(status, StatusCode::OK, "CALIBRATION: still linked: {body}");
    delegation::revoke_membership(&pool, t.writer, t.group).await;
    assert_eq!(
        handler_as(&state, next(), orphaned, t.group).await,
        unknown,
        "the person left the team"
    );
}

/// No token brings an operated agent to this route: its own token is refused
/// (operated agents are stdio-only), and a LIVE delegated run token that
/// carries `groups:read` is refused at admission, because the scope lies
/// outside the delegated ceiling. Red if the ceiling is widened, which must be
/// a decision of its own: it opens every `groups:read` surface, not this one.
#[sqlx::test(migrations = "../../migrations")]
async fn no_token_brings_an_operated_agent_to_the_route(pool: PgPool) {
    let d = delegation::live_delegation(&pool, "gmr-dlg").await;
    let group = viewer_fixture::verb_team_group(&pool, "Synthetic Dlg Team", d.operator).await;
    let state = app_role_state(&pool)
        .await
        .with_run_tokens(epigraph_db::RunTokens::On);
    let call = |scopes: Vec<String>, delegated_by: Option<Uuid>, path: String| {
        let state = state.clone();
        async move {
            let (token, _) = state
                .jwt_config
                .issue_access_token(
                    d.delegator_client,
                    scopes,
                    "agent",
                    None,
                    Some(d.principal),
                    chrono::Duration::minutes(15),
                    epigraph_auth::AccessTokenBinding {
                        delegated_by,
                        ..epigraph_auth::AccessTokenBinding::NONE
                    },
                )
                .expect("mint");
            let req = Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            let resp = create_router(state).oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&bytes).to_string())
        }
    };
    let route = format!("/api/v1/groups/{group}/members");
    let groups_read = vec!["groups:read".to_string()];
    let (status, body) = call(
        vec!["claims:read".to_string()],
        Some(d.delegator),
        "/api/v1/evidence".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "PREMISE: a live delegation: {body}");
    let (status, body) = call(groups_read.clone(), Some(d.delegator), route.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a delegated token: {body}");
    assert!(
        body.contains("delegated scope ceiling") && body.contains("also carries groups:read"),
        "refused for its scope, before the route's own decision: {body}"
    );
    let (status, body) = call(groups_read, None, route).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "its own token: {body}");
    assert!(body.contains("stdio-only"), "its own token: {body}");
}
