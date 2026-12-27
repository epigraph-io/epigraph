#![cfg(feature = "db")]
//! `GET /api/v1/groups/:id/authority/:agent_id` (migration 431) on the
//! APPLICATION ROLE: both pools of the `AppState` are `epigraph_app`, as in
//! production, so the database's own gate (a registered team-authority reader
//! or a live admin of the group) decides every answer.
//!
//! Pinned here:
//! * the route needs `groups:authority`; without it the answer is 403 and no
//!   audit row is written (the scope rejects before the database is asked);
//! * the body is EXACTLY the host resolver's `GroupAuthority`,
//!   `{"writer": bool, "admin": bool, "live_operator": uuid|null}`, for the
//!   registered resolver and for the group's admin, for a subject at every
//!   role the definer answers (`admin`, `writer`, `reader`, `none`, direct or
//!   role-derived);
//! * a refusal is 403 whose body names neither the group nor the agent, for a
//!   plain member and for a `claims:admin` holder, and the refusal is audited
//!   (the route commits it).
//!
//! Fixtures are seeded and read back on the superuser `#[sqlx::test]` pool.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

mod viewer_fixture;

const AUDIT_TYPE: &str = "team_authority.read";

/// The host resolver's `GroupAuthority`, made stricter: an unknown field is
/// refused here, so a body that grows a field fails this test before it can
/// surprise the host.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupAuthority {
    writer: bool,
    admin: bool,
    live_operator: Option<Uuid>,
}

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

fn token(agent_id: Uuid, client_type: &str, scopes: &[&str]) -> String {
    let secret = std::env::var("EPIGRAPH_JWT_SECRET")
        .unwrap_or_else(|_| "epigraph-dev-secret-change-in-production!!".to_string());
    let cfg = epigraph_api::oauth::JwtConfig::from_secret(secret.as_bytes());
    let (t, _jti) = cfg
        .issue_access_token(
            Uuid::new_v4(),
            scopes.iter().map(|s| s.to_string()).collect(),
            client_type,
            None,
            Some(agent_id),
            chrono::Duration::minutes(60),
            epigraph_auth::AccessTokenBinding::NONE,
        )
        .expect("test JWT issued");
    t
}

/// `(status, raw body text)`.
async fn get(app: axum::Router, uri: &str, bearer: &str) -> (StatusCode, String) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn uri(group: Uuid, agent: Uuid) -> String {
    format!("/api/v1/groups/{group}/authority/{agent}")
}

async fn audit_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
        .bind(AUDIT_TYPE)
        .fetch_one(pool)
        .await
        .expect("count audit rows")
}

struct Team {
    group: Uuid,
    owner: Uuid,
    writer: Uuid,
    reader: Uuid,
    derived: Uuid,
    reader_plus: Uuid,
    operated: Uuid,
    outsider: Uuid,
}

/// The team: `owner` (admin), `writer` (a `writer` row), `reader` (a `reader`
/// row), `derived` (no row; a `writer` only through a live role bound to the
/// group), `reader_plus` (a `reader` row AND that role-derived `writer`),
/// `operated` (an agent linked to `writer`, with its own `writer` row) and
/// `outsider` (a non-member). Every role string the definer can answer
/// (`admin`, `writer`, `reader`, `none`) is reached, so the route's mapping
/// of each onto the host's two booleans is pinned.
async fn team(pool: &PgPool) -> Team {
    let (owner, _) = viewer_fixture::seed_human_operator(pool, "route-owner").await;
    let (writer, writer_home) = viewer_fixture::seed_human_operator(pool, "route-writer").await;
    let (outsider, _) = viewer_fixture::seed_human_operator(pool, "route-outsider").await;
    let (reader, _) = viewer_fixture::seed_human_operator(pool, "route-reader").await;
    let (derived, _) = viewer_fixture::seed_human_operator(pool, "route-derived").await;
    let (reader_plus, _) = viewer_fixture::seed_human_operator(pool, "route-reader-plus").await;
    let (operated, _) = viewer_fixture::seed_agent_with_group(pool, "route-operated").await;
    let group = viewer_fixture::verb_team_group(pool, "Synthetic Route Team", owner).await;
    viewer_fixture::verb_team_group_add(pool, group, writer, "writer").await;
    viewer_fixture::verb_team_group_add(pool, group, reader, "reader").await;
    viewer_fixture::verb_team_group_add(pool, group, reader_plus, "reader").await;
    let role = "role:route-team-authority";
    viewer_fixture::bind_new_role_to_group(pool, role, group, "writer", false).await;
    viewer_fixture::grant_role_now(pool, role, derived).await;
    viewer_fixture::grant_role_now(pool, role, reader_plus).await;
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $2, $3)",
    )
    .bind(operated)
    .bind(writer)
    .bind(writer_home)
    .execute(pool)
    .await
    .expect("link the operated agent to the writer");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(group)
    .bind(operated)
    .execute(pool)
    .await
    .expect("the operated agent's writer row");
    Team {
        group,
        owner,
        writer,
        reader,
        derived,
        reader_plus,
        operated,
        outsider,
    }
}

/// An active `service` OAuth client whose agent is registered as a
/// team-authority reader by the maintenance role; returns the agent.
async fn registered_resolver(pool: &PgPool) -> Uuid {
    let (agent, _) = viewer_fixture::seed_agent_with_group(pool, "route-resolver").await;
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id, legal_entity_name, legal_contact_email) \
         VALUES ($1, 'route resolver fixture', 'service', ARRAY['groups:authority'], 'active', \
                 $2, 'Fixture Org', 'fixture@example.invalid') \
         RETURNING id",
    )
    .bind(format!("route-resolver-{}", Uuid::new_v4()))
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("resolver client");
    let registered: bool =
        viewer_fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
            let r = sqlx::query_scalar(
                "SELECT registered_now FROM public.epigraph_register_team_authority_reader($1, $2)",
            )
            .bind(client)
            .bind("route fixture resolver")
            .fetch_one(&mut *conn)
            .await
            .expect("register the resolver");
            (conn, r)
        })
        .await;
    assert!(registered, "PREMISE: the resolver registers");
    agent
}

fn parse(body: &str) -> GroupAuthority {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("not a GroupAuthority ({e}): {body}"))
}

/// The answer's keys, exactly.
fn keys(body: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(body).expect("json body");
    let mut k: Vec<String> = v.as_object().expect("an object").keys().cloned().collect();
    k.sort();
    k
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_route_requires_the_groups_authority_scope(pool: PgPool) {
    let t = team(&pool).await;
    let resolver = registered_resolver(&pool).await;
    let app = app_role_router(&pool).await;
    for (who, agent, client_type, scopes) in [
        (
            "the group's admin with every groups scope",
            t.owner,
            "human",
            &["groups:read", "groups:write", "groups:admin"][..],
        ),
        (
            "a claims:admin holder",
            t.outsider,
            "human",
            &["claims:admin", "claims:read"][..],
        ),
        (
            "the registered resolver without the scope",
            resolver,
            "service",
            &["groups:read"][..],
        ),
    ] {
        let before = audit_count(&pool).await;
        let (status, body) = get(
            app.clone(),
            &uri(t.group, t.writer),
            &token(agent, client_type, scopes),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}: {body}");
        assert!(
            body.contains("groups:authority"),
            "{who}: the refusal names the missing scope: {body}"
        );
        assert_eq!(
            audit_count(&pool).await,
            before,
            "{who}: the scope refuses before the database is asked"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_resolver_and_the_admin_get_exactly_the_hosts_group_authority(pool: PgPool) {
    let t = team(&pool).await;
    let resolver = registered_resolver(&pool).await;
    let app = app_role_router(&pool).await;
    let unknown_group = Uuid::new_v4();
    for (who, caller, client_type) in [
        ("the registered resolver", resolver, "service"),
        ("the group's admin", t.owner, "human"),
    ] {
        let bearer = token(caller, client_type, &["groups:authority"]);
        for (subject, group, want) in [
            (
                "the admin",
                t.group,
                GroupAuthority {
                    writer: true,
                    admin: true,
                    live_operator: None,
                },
            ),
            (
                "a human writer",
                t.group,
                GroupAuthority {
                    writer: true,
                    admin: false,
                    live_operator: None,
                },
            ),
            (
                "an operated writer",
                t.group,
                GroupAuthority {
                    writer: true,
                    admin: false,
                    live_operator: Some(t.writer),
                },
            ),
            (
                "a reader",
                t.group,
                GroupAuthority {
                    writer: false,
                    admin: false,
                    live_operator: None,
                },
            ),
            (
                "a role-derived writer",
                t.group,
                GroupAuthority {
                    writer: true,
                    admin: false,
                    live_operator: None,
                },
            ),
            (
                "a reader that is also a role-derived writer",
                t.group,
                GroupAuthority {
                    writer: true,
                    admin: false,
                    live_operator: None,
                },
            ),
            (
                "a non-member",
                t.group,
                GroupAuthority {
                    writer: false,
                    admin: false,
                    live_operator: None,
                },
            ),
        ] {
            let agent = match subject {
                "the admin" => t.owner,
                "a human writer" => t.writer,
                "an operated writer" => t.operated,
                "a reader" => t.reader,
                "a role-derived writer" => t.derived,
                "a reader that is also a role-derived writer" => t.reader_plus,
                "a non-member" => t.outsider,
                other => unreachable!("no subject {other}"),
            };
            let before = audit_count(&pool).await;
            let (status, body) = get(app.clone(), &uri(group, agent), &bearer).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "{who} asking about {subject}: {body}"
            );
            assert_eq!(
                keys(&body),
                ["admin", "live_operator", "writer"],
                "{who} asking about {subject}: exactly the host's three keys: {body}"
            );
            assert_eq!(parse(&body), want, "{who} asking about {subject}");
            assert_eq!(
                audit_count(&pool).await,
                before + 1,
                "{who} asking about {subject}: one committed audit row"
            );
        }
        if caller == resolver {
            // Existence is not checked first: an unknown group answers a
            // plain "not a member", not a 404.
            let (status, body) = get(app.clone(), &uri(unknown_group, t.writer), &bearer).await;
            assert_eq!(status, StatusCode::OK, "an unknown group: {body}");
            assert_eq!(
                parse(&body),
                GroupAuthority {
                    writer: false,
                    admin: false,
                    live_operator: None,
                },
                "an unknown group"
            );
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_refusal_names_neither_the_group_nor_the_agent(pool: PgPool) {
    let t = team(&pool).await;
    let app = app_role_router(&pool).await;
    for (who, caller, scopes) in [
        (
            "a plain writer of the group",
            t.writer,
            &["groups:authority"][..],
        ),
        (
            "a claims:admin holder outside the group",
            t.outsider,
            &["groups:authority", "claims:admin", "groups:admin"][..],
        ),
    ] {
        let before = audit_count(&pool).await;
        let (status, body) = get(
            app.clone(),
            &uri(t.group, t.operated),
            &token(caller, "human", scopes),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}: {body}");
        for (id, what) in [(t.group, "the group"), (t.operated, "the agent")] {
            assert!(
                !body.contains(&id.to_string()) && !body.contains(&id.simple().to_string()),
                "{who}: the refusal names {what}: {body}"
            );
        }
        assert!(
            !body.contains(&t.writer.to_string()),
            "{who}: the refusal names the operator: {body}"
        );
        assert_eq!(
            audit_count(&pool).await,
            before + 1,
            "{who}: the refusal's audit row is committed"
        );
        let (agent, success): (Option<Uuid>, Option<bool>) = sqlx::query_as(
            "SELECT agent_id, success FROM security_events WHERE event_type = $1 \
              ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .bind(AUDIT_TYPE)
        .fetch_one(&pool)
        .await
        .expect("the refusal's audit row");
        assert_eq!(agent, Some(caller), "{who}: the audit names the caller");
        assert_eq!(success, Some(false), "{who}: the audit records a refusal");
    }
}
