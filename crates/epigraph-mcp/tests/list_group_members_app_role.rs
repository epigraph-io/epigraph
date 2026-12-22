//! MCP `list_group_members` (migration 427, backlog a73da110) on the
//! APPLICATION ROLE: a live member of a group lists its direct and
//! role-derived members with their roles, and so does a stdio agent
//! live-linked to a live direct member; anyone else gets the refusal an id
//! that names no group gets.
//!
//! The server is built from ONE `ScopedPool` downgraded to `epigraph_app`
//! (NOSUPERUSER, NOBYPASSRLS), and each call runs with an HTTP-shaped token
//! naming the caller and that caller's resolved viewer. The raw pool is the
//! harness superuser, used only to seed.

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "../../epigraph-db/tests/support/delegation_fixture.rs"]
mod delegation;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::team_groups::list_group_members;
use epigraph_mcp::tools::viewer::request_viewer;
use epigraph_mcp::types::ListGroupMembersParams;
use rmcp::model::ErrorCode;
use sqlx::PgPool;
use uuid::Uuid;

const ROLE: &str = "role:list-group-members-mcp-test";

async fn app_server(pool: &PgPool) -> EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let server = build_scoped_test_server(plain, scoped);
    server.server_agent_id().await.expect("server agent");
    server
}

fn token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: vec!["groups:read".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

async fn call(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    who: Uuid,
    group: &str,
) -> Result<serde_json::Value, rmcp::model::ErrorData> {
    let viewer = Viewer::resolve(pool, who).await.expect("resolve");
    let auth = token(who);
    list_group_members(
        server,
        &viewer,
        ListGroupMembersParams {
            group_id: group.to_string(),
        },
        Some(&auth),
    )
    .await
    .map(|r| first_text(&r))
}

/// `(agent_id, role, source)` of each member entry, sorted.
fn members(v: &serde_json::Value) -> Vec<(Uuid, String, String)> {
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
    let (owner, _) = fixture::seed_human_operator(pool, "lgm-owner").await;
    let (writer, _) = fixture::seed_human_operator(pool, "lgm-writer").await;
    let (lapsed, _) = fixture::seed_human_operator(pool, "lgm-lapsed").await;
    let (derived, _) = fixture::seed_human_operator(pool, "lgm-derived").await;
    let group = fixture::verb_team_group(pool, "Synthetic Roster Team", owner).await;
    fixture::verb_team_group_add(pool, group, writer, "writer").await;
    fixture::verb_team_group_add(pool, group, lapsed, "writer").await;
    fixture::bind_new_role_to_group(pool, ROLE, group, "writer", false).await;
    fixture::grant_role_now(pool, ROLE, derived).await;
    fixture::revoke_human_operator(pool, lapsed).await;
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
/// the tool existed (no `list_group_members`), and red without migration 427.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_member_lists_direct_and_role_derived_members(pool: PgPool) {
    let t = team(&pool).await;
    let server = app_server(&pool).await;
    let mut want = vec![
        (t.owner, "admin".to_string(), "direct".to_string()),
        (t.writer, "writer".to_string(), "direct".to_string()),
        (t.derived, "writer".to_string(), "role-derived".to_string()),
    ];
    want.sort();
    for (who, caller) in [("the admin", t.owner), ("the derived member", t.derived)] {
        let v = call(&pool, &server, caller, &t.group.to_string())
            .await
            .unwrap_or_else(|e| panic!("{who}: {e:?}"));
        assert_eq!(v["group_id"], t.group.to_string(), "{who}");
        assert_eq!(members(&v), want, "{who}: the live roster");
    }
}

/// A stranger, the lapsed member and an id that names no group get the SAME
/// refusal: `INVALID_PARAMS` "group <id> not found". A malformed id is an
/// input error.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_member_a_lapsed_member_and_an_unknown_id_are_refused_alike(pool: PgPool) {
    let t = team(&pool).await;
    let (stranger, _) = fixture::seed_human_operator(&pool, "lgm-stranger").await;
    let server = app_server(&pool).await;
    assert!(
        call(&pool, &server, t.owner, &t.group.to_string())
            .await
            .is_ok(),
        "POSITIVE CONTROL: the admin lists the group"
    );
    let unknown = Uuid::new_v4();
    for (who, caller, group) in [
        ("a stranger", stranger, t.group),
        ("the lapsed member", t.lapsed, t.group),
        ("an unknown id", t.owner, unknown),
    ] {
        let e = call(&pool, &server, caller, &group.to_string())
            .await
            .expect_err(who);
        assert_eq!(
            (e.code, e.message.to_string()),
            (
                ErrorCode::INVALID_PARAMS,
                format!("group {group} not found")
            ),
            "{who}"
        );
    }
    let e = call(&pool, &server, t.owner, "not-a-uuid")
        .await
        .expect_err("a malformed id");
    assert_eq!(e.code, ErrorCode::INVALID_PARAMS, "malformed: {e:?}");
}

/// A personal group lists only the caller, though its linked agent holds an
/// acting row in it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_personal_group_lists_only_the_caller(pool: PgPool) {
    let (human, personal) = fixture::seed_human_operator(&pool, "lgm-personal").await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "lgm-personal-agent").await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("link the agent");
    drop(conn);
    assert!(
        fixture::has_unrevoked_row(&pool, personal, agent).await,
        "PREMISE: the agent holds an acting row in the personal group"
    );
    let server = app_server(&pool).await;
    let v = call(&pool, &server, human, &personal.to_string())
        .await
        .expect("the owner lists its personal group");
    let listed = members(&v);
    assert!(
        !listed.is_empty() && listed.iter().all(|m| m.0 == human),
        "only the caller: {listed:?}"
    );
}

/// The operated agent as it really calls: a stdio process (no token) whose
/// own signer is live-linked to a person, with the viewer the tool dispatch
/// resolves for it. It lists its person's team and is not on the list. With
/// that same viewer (the team still in its stamp) it is refused as an unknown
/// id once the link retires, once its acting row in the person's personal group
/// is revoked, and once the person leaves the team.
/// Red while only a live member is admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stdio_agent_acting_for_a_member_lists_the_team_until_that_ends(pool: PgPool) {
    let t = team(&pool).await;
    let server = app_server(&pool).await;
    let agent = server.server_agent_id().await.expect("the stdio signer");
    let mut conn = pool.acquire().await.expect("acquire");
    let out = epigraph_db::AgentRepository::link_operator(&mut conn, agent, t.writer)
        .await
        .expect("link the signer");
    drop(conn);
    assert!(
        out.link_live && out.membership_live,
        "PREMISE: an acting link: {out:?}"
    );
    let viewer = request_viewer(&server, None).await.expect("stdio viewer");
    assert_eq!(viewer.principal(), Some(agent), "PREMISE: the signer calls");

    let ask = |group: Uuid| {
        let (server, viewer) = (&server, &viewer);
        async move {
            let params = ListGroupMembersParams {
                group_id: group.to_string(),
            };
            list_group_members(server, viewer, params, None)
                .await
                .map(|r| members(&first_text(&r)))
                .map_err(|e| (e.code, e.message.to_string()))
        }
    };
    let refused = |group: Uuid| {
        Err((
            ErrorCode::INVALID_PARAMS,
            format!("group {group} not found"),
        ))
    };
    let mut want = vec![
        (t.owner, "admin".to_string(), "direct".to_string()),
        (t.writer, "writer".to_string(), "direct".to_string()),
        (t.derived, "writer".to_string(), "role-derived".to_string()),
    ];
    want.sort();
    assert_eq!(ask(t.group).await, Ok(want), "the person's team");
    let unknown = Uuid::new_v4();
    assert_eq!(ask(unknown).await, refused(unknown), "an unknown id");

    delegation::retire_link(&pool, agent).await;
    assert_eq!(ask(t.group).await, refused(t.group), "a retired link");

    sqlx::query("UPDATE operator_links SET retired = false WHERE agent_id = $1")
        .bind(agent)
        .execute(&pool)
        .await
        .expect("restore the link");
    assert!(ask(t.group).await.is_ok(), "CALIBRATION: the link is back");
    let personal = out.operator_group_id;
    delegation::revoke_membership(&pool, agent, personal).await;
    assert_eq!(
        ask(t.group).await,
        refused(t.group),
        "the agent's acting row is revoked"
    );
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = NULL WHERE agent_id = $1 AND group_id = $2",
    )
    .bind(agent)
    .bind(personal)
    .execute(&pool)
    .await
    .expect("restore the acting row");
    assert!(ask(t.group).await.is_ok(), "CALIBRATION: acting again");
    delegation::revoke_membership(&pool, t.writer, t.group).await;
    assert_eq!(
        ask(t.group).await,
        refused(t.group),
        "the person left the team"
    );
}
