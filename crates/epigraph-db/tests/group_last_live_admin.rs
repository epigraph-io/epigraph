//! `GroupMembershipRepository::revoke_member_unless_last_admin_conn` keeps a
//! group's last LIVE admin.
//!
//! An admin row can lapse without being revoked: a row in a verb-made team
//! group while its human is no longer a registered operator (migration 164),
//! and a personal-group row of an allowlisted agent once the allowance ends
//! (migration 235). Its holder administers nothing, so it does not count as
//! the "other admin" that lets an admin be removed.
//!
//! The liveness read (migration 273) answers only a maintenance session, a
//! superuser, or a session stamped with the group, so the removal is driven as
//! each of the three. The application role cannot write a verb-made roster
//! (164's guard), so its arms use a personal group.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{GroupMembershipRepository, RevokeOutcome, ScopedPool, SessionGucMode, Viewer};
use sqlx::PgPool;
use uuid::Uuid;

/// Remove `agent` on a `epigraph_maintenance` session, as the operator CLI
/// does, and commit.
async fn remove_as_maintenance(pool: &PgPool, group: Uuid, agent: Uuid) -> RevokeOutcome {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query("BEGIN")
            .execute(&mut *conn)
            .await
            .expect("begin");
        let outcome = GroupMembershipRepository::revoke_member_unless_last_admin_conn(
            &mut conn, group, agent,
        )
        .await;
        sqlx::query("COMMIT")
            .execute(&mut *conn)
            .await
            .expect("commit");
        (conn, outcome)
    })
    .await
    .expect("the removal runs on the maintenance role")
}

/// Remove `agent` as `caller` on the application role, on a transaction
/// stamped with the caller's viewer, as the route does, and commit.
async fn remove_as_app(pool: &PgPool, caller: Uuid, group: Uuid, agent: Uuid) -> RevokeOutcome {
    let scoped = ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool");
    let viewer = Viewer::resolve(pool, caller).await.expect("resolve");
    let mut tx = scoped.begin_as(&viewer).await.expect("begin_as");
    let outcome =
        GroupMembershipRepository::revoke_member_unless_last_admin_conn(&mut tx, group, agent)
            .await
            .expect("the removal runs on the application role");
    tx.commit().await.expect("commit");
    outcome
}

async fn owes_a_rekey(pool: &PgPool, group: Uuid) -> bool {
    sqlx::query_scalar("SELECT reseal_required_at IS NOT NULL FROM groups WHERE id = $1")
        .bind(group)
        .fetch_one(pool)
        .await
        .expect("read the group")
}

/// A verb-made team group with two admins, the second of which has LAPSED.
/// Returns `(group, live admin, lapsed admin)`.
async fn team_with_a_lapsed_admin(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
    let (live, _) = fixture::seed_human_operator(pool, "last-admin-live").await;
    let (lapsed, _) = fixture::seed_human_operator(pool, "last-admin-lapsed").await;
    let group = fixture::verb_team_group(pool, "Synthetic Two Admin Team", live).await;
    fixture::verb_team_group_add(pool, group, lapsed, "admin").await;
    fixture::revoke_human_operator(pool, lapsed).await;
    assert!(
        fixture::has_unrevoked_row(pool, group, lapsed).await,
        "PREMISE: the lapsed admin's row is unrevoked"
    );
    (group, live, lapsed)
}

/// `owner`'s personal group with a second admin row, of an allowlisted agent
/// whose allowance has ended: LAPSED. Returns `(group, owner, lapsed admin)`.
async fn personal_group_with_a_lapsed_admin(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
    let (owner, group) = fixture::seed_agent_with_group(pool, "last-admin-owner").await;
    let (lapsed, _) = fixture::seed_agent_with_group(pool, "last-admin-allowlisted").await;
    fixture::seed_membership(pool, lapsed, group, "admin").await;
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id, legal_entity_name, legal_contact_email) \
         VALUES ($1, 'fixture allowlisted service', 'service', ARRAY['claims:write'], \
                 'active', $2, 'Fixture Org', 'fixture@example.invalid') RETURNING id",
    )
    .bind(format!("fixture-allowlisted-{lapsed}"))
    .bind(lapsed)
    .fetch_one(pool)
    .await
    .expect("the allowlisted agent's client");
    // Planted past the allowlist's guard, as `group_live_roster.rs` does.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("replica");
    sqlx::query(
        "INSERT INTO author_binding_clients (client_id, agent_id, operator_id, reason, \
                                             revoked_at, revoked_by, revoked_reason) \
         VALUES ($1, $2, $3, 'planted', now(), 'planted', 'planted')",
    )
    .bind(client)
    .bind(lapsed)
    .bind(owner)
    .execute(&mut *tx)
    .await
    .expect("plant an ended allowance");
    tx.commit().await.expect("commit");
    assert!(
        fixture::has_unrevoked_row(pool, group, lapsed).await,
        "PREMISE: the lapsed admin's row is unrevoked"
    );
    (group, owner, lapsed)
}

/// The only live admin stays although an unrevoked admin row stands beside it,
/// and the refusal marks no re-key obligation.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lapsed_admin_does_not_let_the_last_live_admin_be_removed(pool: PgPool) {
    let (group, live, lapsed) = team_with_a_lapsed_admin(&pool).await;

    let on_harness = GroupMembershipRepository::revoke_member_unless_last_admin(&pool, group, live)
        .await
        .expect("the removal runs on the harness pool");
    assert_eq!(on_harness, RevokeOutcome::LastAdmin, "harness superuser");
    assert_eq!(
        remove_as_maintenance(&pool, group, live).await,
        RevokeOutcome::LastAdmin,
        "maintenance role"
    );
    assert!(fixture::has_unrevoked_row(&pool, group, live).await);
    assert!(!owes_a_rekey(&pool, group).await, "nothing was revoked");

    // The lapsed row itself is removable: a live admin remains.
    assert_eq!(
        remove_as_maintenance(&pool, group, lapsed).await,
        RevokeOutcome::Revoked
    );
    assert!(!fixture::has_unrevoked_row(&pool, group, lapsed).await);
}

/// With no live admin left at all, an admin row is kept: the refusal asks for
/// a live admin first, as migration 235's GRP02 does.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_row_is_kept_while_the_group_has_no_live_admin(pool: PgPool) {
    let (group, first, second) = team_with_a_lapsed_admin(&pool).await;
    fixture::revoke_human_operator(&pool, first).await;

    for admin in [first, second] {
        assert_eq!(
            remove_as_maintenance(&pool, group, admin).await,
            RevokeOutcome::LastAdmin
        );
        assert!(fixture::has_unrevoked_row(&pool, group, admin).await);
    }
}

/// POSITIVE CONTROL on the maintenance role: with two live admins either one
/// goes, and the one that is left stays.
#[sqlx::test(migrations = "../../migrations")]
async fn one_of_two_live_admins_can_be_removed(pool: PgPool) {
    let (first, _) = fixture::seed_human_operator(&pool, "last-admin-first").await;
    let (second, _) = fixture::seed_human_operator(&pool, "last-admin-second").await;
    let group = fixture::verb_team_group(&pool, "Synthetic Live Team", first).await;
    fixture::verb_team_group_add(&pool, group, second, "admin").await;

    assert_eq!(
        remove_as_maintenance(&pool, group, first).await,
        RevokeOutcome::Revoked
    );
    assert!(owes_a_rekey(&pool, group).await, "a removal owes a re-key");
    assert_eq!(
        remove_as_maintenance(&pool, group, second).await,
        RevokeOutcome::LastAdmin
    );
}

/// The same guard on the application role, on the caller's stamped
/// transaction: the last live admin cannot remove itself past a lapsed admin,
/// and can still remove that lapsed admin.
#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_keeps_the_last_live_admin_too(pool: PgPool) {
    let (group, owner, lapsed) = personal_group_with_a_lapsed_admin(&pool).await;

    assert_eq!(
        remove_as_app(&pool, owner, group, owner).await,
        RevokeOutcome::LastAdmin
    );
    assert!(fixture::has_unrevoked_row(&pool, group, owner).await);
    assert!(!owes_a_rekey(&pool, group).await, "nothing was revoked");

    assert_eq!(
        remove_as_app(&pool, owner, group, lapsed).await,
        RevokeOutcome::Revoked,
        "a live admin remains, so the lapsed row goes"
    );
    assert!(!fixture::has_unrevoked_row(&pool, group, lapsed).await);
}

/// POSITIVE CONTROL on the application role: a second LIVE admin lets an admin
/// remove itself, so the liveness read does see the roster there.
#[sqlx::test(migrations = "../../migrations")]
async fn an_app_role_admin_leaves_while_another_live_admin_remains(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "last-admin-leaving").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "last-admin-staying").await;
    fixture::seed_membership(&pool, other, group, "admin").await;

    assert_eq!(
        remove_as_app(&pool, owner, group, owner).await,
        RevokeOutcome::Revoked
    );
    assert!(fixture::has_unrevoked_row(&pool, group, other).await);
}
