//! MCP `list_group_members` (migration 427, backlog a73da110) on the
//! APPLICATION ROLE: a live member of a group lists its direct and
//! role-derived members with their roles; anyone else gets the refusal an id
//! that names no group gets.
//!
//! The server is built from ONE `ScopedPool` downgraded to `epigraph_app`
//! (NOSUPERUSER, NOBYPASSRLS), and each call runs with an HTTP-shaped token
//! naming the caller and that caller's resolved viewer. The raw pool is the
//! harness superuser, used only to seed.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::team_groups::list_group_members;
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
            for field in ["display_name", "kind", "since"] {
                assert!(m.get(field).is_some(), "{field} in {m}");
            }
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
