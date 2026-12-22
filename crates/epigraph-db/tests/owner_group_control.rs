//! Ownership P1 ("teams own, writers get credit"): the ONE membership answer
//! every claim-control gate asks, `GroupMembershipRepository::
//! owner_group_control_conn`, on the APPLICATION ROLE, with the operator
//! binding unarmed and armed.
//!
//! What is pinned, per principal, on its own stamped transaction:
//!
//! * a direct writer is a `Writer` for content and labels; a direct admin is
//!   an `Admin`;
//! * a role-derived (migration 165) writer is a `Writer`, never an `Admin`;
//! * an operated agent holding nothing but migration 392's operator-team
//!   grant is a `Writer` for LABELS and nothing for CONTENT (392 admits label
//!   writes there and refuses every other column `OPW01`);
//! * an ex-member is nothing, also on a transaction stamped BEFORE the revoke
//!   (the answer is the live membership, not the stamp);
//! * the world and seed groups are memberless: nothing, for every principal;
//! * `agent_admins_group_conn` answers the admin half alone.
//!
//! # Verified to fail
//!
//! Before the predicate existed this file did not compile. Each mutation of
//! the predicate, one at a time, fails it: the 392 term dropped (the operated
//! agent's label `Writer` is lost), the 392 term asked for content too (the
//! operated agent becomes a content `Writer`), the admin rule widened to the
//! writer role (the direct and role-derived writers become admins), the stamp
//! conjunct dropped (the member granted after its stamp gains control).

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{
    Control, ControlVerb, GroupMembershipRepository, ScopedPool, SessionGucMode, Viewer,
};
use sqlx::PgPool;
use uuid::Uuid;

const ROLE: &str = "role:owner-group-control-test";

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every answer here is vacuous"
    );
    ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool")
}

async fn viewer(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("resolve")
}

/// `(content, label)` control of `group` for `agent`, each on a fresh
/// transaction stamped from `v`.
async fn control(
    scoped: &ScopedPool,
    v: &Viewer,
    agent: Uuid,
    group: Uuid,
) -> (Option<Control>, Option<Control>) {
    let mut out = [None, None];
    for (i, verb) in [ControlVerb::Content, ControlVerb::Label]
        .into_iter()
        .enumerate()
    {
        let mut tx = scoped.begin_as(v).await.expect("begin_as");
        out[i] = GroupMembershipRepository::owner_group_control_conn(&mut tx, agent, group, verb)
            .await
            .expect("owner_group_control_conn");
    }
    (out[0], out[1])
}

async fn admins(scoped: &ScopedPool, v: &Viewer, agent: Uuid, group: Uuid) -> bool {
    let mut tx = scoped.begin_as(v).await.expect("begin_as");
    GroupMembershipRepository::agent_admins_group_conn(&mut tx, agent, group)
        .await
        .expect("agent_admins_group_conn")
}

/// `agent` live-linked to the registered human `human` (107/122), with the
/// link's writer row in the human's personal group.
async fn link(pool: &PgPool, agent: Uuid, human: Uuid, human_group: Uuid) {
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $2, $3)",
    )
    .bind(agent)
    .bind(human)
    .bind(human_group)
    .execute(pool)
    .await
    .expect("link the agent to its human");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(human_group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("the agent's writer row in its operator's personal group");
}

async fn revoke(pool: &PgPool, group: Uuid, agent: Uuid) {
    let n = sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("revoke")
    .rows_affected();
    assert_eq!(n, 1, "PREMISE: exactly one live membership revoked");
}

async fn arm_operator_binding(pool: &PgPool) {
    sqlx::query("INSERT INTO operator_binding_arming DEFAULT VALUES")
        .execute(pool)
        .await
        .expect("arm the operator binding");
}

struct World {
    team: Uuid,
    owner: Uuid,
    writer: Uuid,
    derived: Uuid,
    operated: Uuid,
    stranger: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let (owner, owner_personal) = fixture::seed_human_operator(pool, "ogc-owner").await;
    let (writer, _) = fixture::seed_human_operator(pool, "ogc-writer").await;
    let (derived, _) = fixture::seed_human_operator(pool, "ogc-derived").await;
    let (stranger, _) = fixture::seed_human_operator(pool, "ogc-stranger").await;
    let team = fixture::verb_team_group(pool, "Synthetic control team", owner).await;
    fixture::verb_team_group_add(pool, team, writer, "writer").await;
    fixture::bind_new_role_to_group(pool, ROLE, team, "writer", false).await;
    fixture::grant_role_now(pool, ROLE, derived).await;
    // An operated agent of the team's admin, with no membership of its own in
    // the team: 392's grant is all it holds there.
    let (operated, _) = fixture::seed_agent_with_group(pool, "ogc-operated").await;
    link(pool, operated, owner, owner_personal).await;
    assert!(
        !fixture::has_unrevoked_row(pool, team, operated).await,
        "PREMISE: the operated agent holds no team row"
    );
    World {
        team,
        owner,
        writer,
        derived,
        operated,
        stranger,
    }
}

async fn assert_matrix(pool: &PgPool, w: &World, posture: &str) {
    let scoped = app_scoped(pool).await;
    let world_group = fixture::world_group(pool).await;
    let seed_group = fixture::seed_group(pool).await;
    use Control::{Admin, Writer};
    for (who, agent, want) in [
        (
            "POSITIVE CONTROL: the direct admin",
            w.owner,
            (Some(Admin), Some(Admin)),
        ),
        ("a direct writer", w.writer, (Some(Writer), Some(Writer))),
        (
            "a role-derived writer, never an admin",
            w.derived,
            (Some(Writer), Some(Writer)),
        ),
        (
            "an operated agent through 392's grant",
            w.operated,
            (None, Some(Writer)),
        ),
        ("NEGATIVE CONTROL: a stranger", w.stranger, (None, None)),
    ] {
        let v = viewer(pool, agent).await;
        assert_eq!(
            control(&scoped, &v, agent, w.team).await,
            want,
            "{posture}: {who}"
        );
        assert_eq!(
            admins(&scoped, &v, agent, w.team).await,
            want.0 == Some(Admin),
            "{posture}: agent_admins_group_conn, {who}"
        );
        for (name, group) in [("world", world_group), ("seed", seed_group)] {
            assert_eq!(
                control(&scoped, &v, agent, group).await,
                (None, None),
                "{posture}: the {name} group is memberless, so {who} holds nothing there"
            );
        }
    }

    // Asked about ANOTHER agent on the owner's stamp, the answer is nothing
    // (236's principal binding; 392's term is asked for the principal only).
    let v = viewer(pool, w.owner).await;
    assert_eq!(
        control(&scoped, &v, w.operated, w.team).await,
        (None, None),
        "{posture}: the owner's stamp does not answer for its operated agent"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn control_is_the_live_owner_group_membership_unarmed_and_armed(pool: PgPool) {
    let w = world(&pool).await;
    assert_matrix(&pool, &w, "unarmed").await;
    arm_operator_binding(&pool).await;
    assert_matrix(&pool, &w, "armed").await;
}

/// An ex-member holds nothing: on a fresh stamp, and on a transaction stamped
/// from a viewer resolved BEFORE the revoke (the gate reads the live
/// membership on the act's transaction, so a stale stamp is not authority).
/// And a membership granted after the stamp is not counted either: the stamp
/// cannot write the group, so the database would refuse the write.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ex_member_holds_nothing_and_a_stamp_is_not_a_membership(pool: PgPool) {
    let w = world(&pool).await;
    let scoped = app_scoped(&pool).await;

    let stale = viewer(&pool, w.writer).await;
    assert_eq!(
        control(&scoped, &stale, w.writer, w.team).await,
        (Some(Control::Writer), Some(Control::Writer)),
        "PREMISE: the writer writes the team before the revoke"
    );
    revoke(&pool, w.team, w.writer).await;
    assert_eq!(
        control(&scoped, &stale, w.writer, w.team).await,
        (None, None),
        "an ex-member on a stamp that still carries the team holds nothing"
    );
    let fresh = viewer(&pool, w.writer).await;
    assert_eq!(
        control(&scoped, &fresh, w.writer, w.team).await,
        (None, None),
        "an ex-member on a fresh stamp holds nothing"
    );

    // Granted after the stamp: live, but the stamp does not write the team.
    let before = viewer(&pool, w.stranger).await;
    fixture::verb_team_group_add(&pool, w.team, w.stranger, "admin").await;
    assert_eq!(
        control(&scoped, &before, w.stranger, w.team).await,
        (None, None),
        "a membership the stamp does not carry is no control"
    );
    let after = viewer(&pool, w.stranger).await;
    assert_eq!(
        control(&scoped, &after, w.stranger, w.team).await,
        (Some(Control::Admin), Some(Control::Admin)),
        "POSITIVE CONTROL: the same admin on a stamp that carries it"
    );
}

/// 392's grant ends with the operator link: a retired link leaves the
/// operated agent nothing, labels included.
#[sqlx::test(migrations = "../../migrations")]
async fn the_operator_team_label_grant_ends_with_the_link(pool: PgPool) {
    let w = world(&pool).await;
    let scoped = app_scoped(&pool).await;
    let v = viewer(&pool, w.operated).await;
    assert_eq!(
        control(&scoped, &v, w.operated, w.team).await,
        (None, Some(Control::Writer)),
        "PREMISE: the operated agent writes the team's labels"
    );
    sqlx::query("UPDATE operator_links SET retired = true WHERE agent_id = $1")
        .bind(w.operated)
        .execute(&pool)
        .await
        .expect("retire the link");
    let v = viewer(&pool, w.operated).await;
    assert_eq!(
        control(&scoped, &v, w.operated, w.team).await,
        (None, None),
        "a retired link grants nothing"
    );
}
