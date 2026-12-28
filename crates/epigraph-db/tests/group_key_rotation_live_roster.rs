//! `GroupKeyEpochRepository::rotate_conn` hands the new epoch's key to LIVE
//! members only (backlog f712db53).
//!
//! A `group_memberships` row can lapse without being revoked: a row in a
//! verb-made team group while its human is no longer a registered operator
//! (migration 164), and a personal-group row of an allowlisted agent once the
//! allowance ends (migration 235). A rotation must neither demand nor accept a
//! share for such a row, and must still LOCK it, because the removal path
//! locks every unrevoked row in the same order.
//!
//! The groups that can lapse are created without a key epoch, so these
//! fixtures plant one, and the `kms_key_ref` the recoverability gate asks for.
//! The verb-made fixtures rotate on the harness superuser pool (164's guard
//! refuses the re-wrap on the application role); the others rotate on the
//! application role, on a transaction stamped with the admin's viewer, as the
//! route does.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{
    AddMemberOutcome, DbError, GroupKeyEpochRepository, GroupMembershipRepository, GroupRepository,
    RevokeOutcome, RotateOutcome, ScopedPool, SessionGucMode, Viewer,
};
use sqlx::{Connection, PgConnection, PgPool};
use std::time::Duration;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// A synthetic, non-elevating role key.
const ROLE: &str = "role:rotation-roster-test";

fn shares(agents: &[Uuid]) -> Vec<(Uuid, Vec<u8>)> {
    agents.iter().map(|a| (*a, new_share(*a))).collect()
}

fn new_share(agent: Uuid) -> Vec<u8> {
    [b"new-epoch-share:".as_slice(), agent.as_bytes()].concat()
}

/// Give `group` an external escrow reference and, if it has none, epoch 0.
async fn make_rotatable(pool: &PgPool, group: Uuid) {
    sqlx::query(
        "UPDATE groups SET properties = COALESCE(properties, '{}'::jsonb) \
             || '{\"kms_key_ref\": \"example:key/escrow\"}'::jsonb WHERE id = $1",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("plant kms_key_ref");
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, wrapped_key, status) \
         SELECT $1, 0, NULL, 'active' \
          WHERE NOT EXISTS (SELECT 1 FROM group_key_epochs WHERE group_id = $1)",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("plant epoch 0");
}

/// `(epoch, share)` of the agent's unrevoked row, on the superuser pool.
async fn held(pool: &PgPool, group: Uuid, agent: Uuid) -> (i32, Vec<u8>) {
    sqlx::query_as(
        "SELECT epoch, wrapped_key_share FROM group_memberships \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(group)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("the agent's unrevoked row")
}

async fn epochs(pool: &PgPool, group: Uuid) -> Vec<(i32, String)> {
    sqlx::query_as("SELECT epoch, status FROM group_key_epochs WHERE group_id = $1 ORDER BY epoch")
        .bind(group)
        .fetch_all(pool)
        .await
        .expect("epochs")
}

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool")
}

/// Rotate epoch 0 as `admin` on the application role; commits only a `Rotated`, as the
/// route does.
async fn rotate_as(
    pool: &PgPool,
    admin: Uuid,
    group: Uuid,
    shares: Vec<(Uuid, Vec<u8>)>,
) -> Result<RotateOutcome, DbError> {
    let scoped = app_scoped(pool).await;
    let viewer = Viewer::resolve(pool, admin).await.expect("resolve");
    let mut tx = scoped.begin_as(&viewer).await.expect("begin_as");
    let outcome = GroupKeyEpochRepository::rotate_conn(&mut tx, group, 0, &shares).await?;
    if matches!(outcome, RotateOutcome::Rotated { .. }) {
        tx.commit().await.expect("commit the rotation");
    }
    Ok(outcome)
}

/// Rotate epoch 0 on the harness superuser pool; commits only a `Rotated`.
async fn rotate_on_harness(
    pool: &PgPool,
    group: Uuid,
    shares: Vec<(Uuid, Vec<u8>)>,
) -> Result<RotateOutcome, DbError> {
    let mut tx = pool.begin().await.expect("begin");
    let outcome = GroupKeyEpochRepository::rotate_conn(&mut tx, group, 0, &shares).await?;
    if matches!(outcome, RotateOutcome::Rotated { .. }) {
        tx.commit().await.expect("commit the rotation");
    }
    Ok(outcome)
}

fn rotated(members_rewrapped: usize) -> RotateOutcome {
    RotateOutcome::Rotated {
        previous_epoch: 0,
        new_epoch: 1,
        members_rewrapped,
    }
}

fn not_live(agent: Uuid) -> RotateOutcome {
    RotateOutcome::RosterMismatch {
        missing: vec![],
        unknown: vec![agent],
    }
}

async fn own_connection(pool: &PgPool) -> PgConnection {
    PgConnection::connect(&fixture::database_url_for(pool).await)
        .await
        .expect("a connection outside the test pool")
}

async fn hold_row(conn: &mut PgConnection, group: Uuid, agent: Uuid) {
    sqlx::query(
        "SELECT 1 FROM group_memberships \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL FOR UPDATE",
    )
    .bind(group)
    .bind(agent)
    .fetch_one(conn)
    .await
    .expect("hold the membership row");
}

/// Wait until a session of this test's database waits on a lock; panics if
/// `task` finishes first or nothing ever waits.
async fn wait_until_blocked<T>(pool: &PgPool, task: &JoinHandle<T>) {
    wait_until_all_blocked(pool, &[task]).await;
}

/// [`wait_until_blocked`] for several tasks: one waiting session for each.
async fn wait_until_all_blocked<T>(pool: &PgPool, tasks: &[&JoinHandle<T>]) {
    for _ in 0..200 {
        assert!(
            tasks.iter().all(|task| !task.is_finished()),
            "the rotation returned without waiting for the held row"
        );
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .expect("pg_stat_activity");
        if waiting >= tasks.len() as i64 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the rotation never waited on a lock");
}

async fn finish(task: JoinHandle<Result<RotateOutcome, DbError>>) -> RotateOutcome {
    tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("the rotation never unblocked")
        .expect("rotation task")
        .expect("rotate_conn")
}

/// A personal group with its owner and an allowlisted agent whose allowance
/// was revoked: the agent's writer row is unrevoked and LAPSED (235). Returns
/// `(group, owner, lapsed)`.
async fn personal_group_with_a_lapsed_row(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
    let (owner, group) = fixture::seed_agent_with_group(pool, "rotation-owner").await;
    let (lapsed, _) = fixture::seed_agent_with_group(pool, "rotation-lapsed").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, 'old-share'::bytea, 0, 'writer')",
    )
    .bind(group)
    .bind(lapsed)
    .execute(pool)
    .await
    .expect("the allowlisted agent's row");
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
    .expect("plant a revoked allowance");
    tx.commit().await.expect("commit");
    make_rotatable(pool, group).await;
    assert!(
        fixture::has_unrevoked_row(pool, group, lapsed).await,
        "PREMISE: the lapsed row is unrevoked"
    );
    (group, owner, lapsed)
}

/// A keyed team group, as `POST /api/v1/groups` makes one, with `admin` and
/// one direct writer.
async fn keyed_team(pool: &PgPool, admin: Uuid, writer: Uuid) -> Uuid {
    let group = Uuid::new_v4();
    let key = blake3::hash(group.as_bytes());
    GroupRepository::create_with_admin(
        pool,
        group,
        Some("Synthetic Keyed Team"),
        &format!("did:key:rotation-{group}"),
        key.as_bytes(),
        None,
        admin,
    )
    .await
    .expect("keyed team");
    GroupMembershipRepository::add_member(pool, group, writer, b"old-share", 0, "writer")
        .await
        .expect("add the writer");
    make_rotatable(pool, group).await;
    group
}

/// A share for a lapsed member is refused; the rotation without it succeeds on
/// the application role and leaves the lapsed row at the retired epoch with
/// the share it had. The raw-row roster did the opposite on both counts.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lapsed_member_gets_no_share_of_the_new_epoch(pool: PgPool) {
    let (group, owner, lapsed) = personal_group_with_a_lapsed_row(&pool).await;

    let outcome = rotate_as(&pool, owner, group, shares(&[owner, lapsed]))
        .await
        .expect("rotate_conn");
    assert_eq!(outcome, not_live(lapsed), "a share for the lapsed member");
    assert_eq!(epochs(&pool, group).await, [(0, "active".to_string())]);

    let outcome = rotate_as(&pool, owner, group, shares(&[owner]))
        .await
        .expect("rotate_conn");
    assert_eq!(outcome, rotated(1), "the live roster is the owner alone");
    assert_eq!(held(&pool, group, owner).await, (1, new_share(owner)));
    assert_eq!(
        held(&pool, group, lapsed).await,
        (0, b"old-share".to_vec()),
        "the lapsed row is untouched"
    );
}

/// With every member lapsed, an empty submission equals the empty live roster;
/// it is refused instead of retiring the epoch for nobody.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rotation_for_nobody_is_refused(pool: PgPool) {
    let (owner, _) = fixture::seed_human_operator(&pool, "rotation-nobody").await;
    let group = fixture::verb_team_group(&pool, "Synthetic Empty Team", owner).await;
    make_rotatable(&pool, group).await;
    fixture::revoke_human_operator(&pool, owner).await;

    let err = rotate_on_harness(&pool, group, vec![])
        .await
        .expect_err("no live member and no share");
    assert!(
        matches!(&err, DbError::InvalidData { reason } if reason.contains("no live member")),
        "{err:?}"
    );
    assert_eq!(epochs(&pool, group).await, [(0, "active".to_string())]);
}

/// The lock set is every unrevoked row, lapsed ones included: the removal path
/// locks the same rows in the same order, and a narrower set here would let
/// the two deadlock. While it waits for the roster the rotation does not hold
/// the epoch row: the removal takes the roster first too. Pins the locking,
/// which this change keeps.
#[sqlx::test(migrations = "../../migrations")]
async fn the_rotation_still_locks_a_lapsed_row(pool: PgPool) {
    let (group, owner, lapsed) = personal_group_with_a_lapsed_row(&pool).await;
    let mut own = own_connection(&pool).await;
    let mut blocker = own.begin().await.expect("blocker");
    hold_row(&mut blocker, group, lapsed).await;

    let rotation = tokio::spawn({
        let pool = pool.clone();
        async move { rotate_as(&pool, owner, group, shares(&[owner])).await }
    });
    wait_until_blocked(&pool, &rotation).await;
    sqlx::query("SELECT 1 FROM group_key_epochs WHERE group_id = $1 FOR UPDATE NOWAIT")
        .bind(group)
        .fetch_one(&pool)
        .await
        .expect("LOCK ORDER: the epoch row is free while the rotation waits for the roster");
    blocker.rollback().await.expect("release");
    assert_eq!(finish(rotation).await, rotated(1));
}

/// Liveness is read AFTER the lock wait: a member who was live when the
/// rotation started, and lapsed while it waited, gets no share.
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_who_lapses_during_the_lock_wait_gets_no_share(pool: PgPool) {
    let (owner, _) = fixture::seed_human_operator(&pool, "rotation-wait-owner").await;
    let (member, _) = fixture::seed_human_operator(&pool, "rotation-wait-member").await;
    let group = fixture::verb_team_group(&pool, "Synthetic Waiting Team", owner).await;
    fixture::verb_team_group_add(&pool, group, member, "writer").await;
    make_rotatable(&pool, group).await;

    let mut own = own_connection(&pool).await;
    let mut blocker = own.begin().await.expect("blocker");
    hold_row(&mut blocker, group, owner).await;
    let rotation = tokio::spawn({
        let pool = pool.clone();
        async move { rotate_on_harness(&pool, group, shares(&[owner, member])).await }
    });
    wait_until_blocked(&pool, &rotation).await;
    fixture::revoke_human_operator(&pool, member).await;
    blocker.rollback().await.expect("release");

    assert_eq!(finish(rotation).await, not_live(member));
    assert_eq!(epochs(&pool, group).await, [(0, "active".to_string())]);
}

/// A member added while the rotation waits for its locks is on the live roster
/// by the time the rotation reads it: a submission without a share for them is
/// refused as incomplete, and one that covers them succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_added_during_the_lock_wait_is_required(pool: PgPool) {
    let (admin, _) = fixture::seed_agent_with_group(&pool, "rotation-add-admin").await;
    let (writer, _) = fixture::seed_agent_with_group(&pool, "rotation-add-writer").await;
    let (added, _) = fixture::seed_agent_with_group(&pool, "rotation-add-new").await;
    let group = keyed_team(&pool, admin, writer).await;

    let mut own = own_connection(&pool).await;
    let mut blocker = own.begin().await.expect("blocker");
    hold_row(&mut blocker, group, admin).await;
    let rotation = tokio::spawn({
        let pool = pool.clone();
        async move { rotate_as(&pool, admin, group, shares(&[admin, writer])).await }
    });
    wait_until_blocked(&pool, &rotation).await;
    GroupMembershipRepository::add_member(&pool, group, added, b"old-share", 0, "writer")
        .await
        .expect("add a member during the wait");
    blocker.rollback().await.expect("release");

    assert_eq!(
        finish(rotation).await,
        RotateOutcome::RosterMismatch {
            missing: vec![added],
            unknown: vec![],
        }
    );
    assert_eq!(epochs(&pool, group).await, [(0, "active".to_string())]);

    let outcome = rotate_as(&pool, admin, group, shares(&[admin, writer, added]))
        .await
        .expect("rotate_conn");
    assert_eq!(outcome, rotated(3));
    assert_eq!(held(&pool, group, added).await, (1, new_share(added)));
}

/// A rotation that starts while a removal is uncommitted waits for it, and
/// then refuses a share for the removed member. Holds on the old code too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_concurrent_revoke_is_waited_for_and_honoured(pool: PgPool) {
    let (admin, _) = fixture::seed_agent_with_group(&pool, "rotation-revoke-admin").await;
    let (removed, _) = fixture::seed_agent_with_group(&pool, "rotation-revoke-member").await;
    let group = keyed_team(&pool, admin, removed).await;

    let mut own = own_connection(&pool).await;
    let mut removal = own.begin().await.expect("removal");
    let outcome = GroupMembershipRepository::revoke_member_unless_last_admin_conn(
        &mut removal,
        group,
        removed,
    )
    .await
    .expect("revoke");
    assert_eq!(outcome, RevokeOutcome::Revoked);

    let rotation = tokio::spawn({
        let pool = pool.clone();
        async move { rotate_as(&pool, admin, group, shares(&[admin, removed])).await }
    });
    wait_until_blocked(&pool, &rotation).await;
    removal.commit().await.expect("commit the removal");
    assert_eq!(finish(rotation).await, not_live(removed));

    let outcome = rotate_as(&pool, admin, group, shares(&[admin]))
        .await
        .expect("rotate_conn");
    assert_eq!(outcome, rotated(1));
}

/// The other order of the same pair of locks: a rotation that starts while an
/// addition is uncommitted waits for it, and then finds the new member on the
/// live roster. The rotation is refused for its roster instead of leaving that
/// member at the epoch it retires.
#[sqlx::test(migrations = "../../migrations")]
async fn a_concurrent_addition_is_waited_for_and_on_the_roster(pool: PgPool) {
    let (admin, _) = fixture::seed_agent_with_group(&pool, "rotation-add-admin").await;
    let (writer, _) = fixture::seed_agent_with_group(&pool, "rotation-add-writer").await;
    let (added, _) = fixture::seed_agent_with_group(&pool, "rotation-add-new").await;
    let group = keyed_team(&pool, admin, writer).await;

    let mut own = own_connection(&pool).await;
    let mut addition = own.begin().await.expect("addition");
    let outcome = GroupMembershipRepository::add_member_conn(
        &mut addition,
        group,
        added,
        b"added-share",
        0,
        "reader",
    )
    .await
    .expect("add_member_conn");
    assert!(
        matches!(outcome, AddMemberOutcome::Added { .. }),
        "{outcome:?}"
    );

    let rotation = tokio::spawn({
        let pool = pool.clone();
        async move { rotate_as(&pool, admin, group, shares(&[admin, writer])).await }
    });
    wait_until_blocked(&pool, &rotation).await;
    addition.commit().await.expect("commit the addition");
    assert_eq!(
        finish(rotation).await,
        RotateOutcome::RosterMismatch {
            missing: vec![added],
            unknown: vec![],
        }
    );
    assert_eq!(epochs(&pool, group).await, [(0, "active".to_string())]);
    assert_eq!(
        held(&pool, group, added).await,
        (0, b"added-share".to_vec())
    );
}

/// An addition takes the roster before the epoch, as a removal does, so the two
/// queue. With the epoch alone, a removal would hold the row that an addition of
/// the same agent then waits for, while itself waiting for the epoch.
#[sqlx::test(migrations = "../../migrations")]
async fn an_addition_and_a_removal_queue_on_the_roster(pool: PgPool) {
    let (admin, _) = fixture::seed_agent_with_group(&pool, "add-remove-admin").await;
    let (writer, _) = fixture::seed_agent_with_group(&pool, "add-remove-writer").await;
    let (added, _) = fixture::seed_agent_with_group(&pool, "add-remove-new").await;
    let group = keyed_team(&pool, admin, writer).await;

    let mut own = own_connection(&pool).await;
    let mut addition = own.begin().await.expect("addition");
    GroupMembershipRepository::add_member_conn(
        &mut addition,
        group,
        added,
        b"added-share",
        0,
        "reader",
    )
    .await
    .expect("the first addition takes the roster and epoch locks");
    let removal = tokio::spawn({
        let pool = pool.clone();
        async move {
            GroupMembershipRepository::revoke_member_unless_last_admin(&pool, group, writer).await
        }
    });
    wait_until_blocked(&pool, &removal).await;
    // The removal waits holding nothing this INSERT needs, so it returns: the
    // live row is still there, and the insert is a duplicate.
    let duplicate = tokio::time::timeout(
        Duration::from_secs(20),
        GroupMembershipRepository::add_member_conn(
            &mut addition,
            group,
            writer,
            b"again",
            0,
            "reader",
        ),
    )
    .await
    .expect("the addition must not wait for the removal");
    assert!(
        matches!(duplicate, Err(DbError::DuplicateKey { .. })),
        "{duplicate:?}"
    );
    addition.rollback().await.expect("rollback");
    let removed = tokio::time::timeout(Duration::from_secs(20), removal)
        .await
        .expect("the removal never unblocked")
        .expect("removal task")
        .expect("revoke");
    assert_eq!(removed, RevokeOutcome::Revoked);
}

/// A member DERIVED from a role binding (165) holds no row to carry a share:
/// a rotation omits it, and refuses a share that names it. Pins today's
/// behaviour, which this change keeps; holds on the old code too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_role_derived_member_is_neither_required_nor_accepted(pool: PgPool) {
    let (admin, _) = fixture::seed_human_operator(&pool, "rotation-derived-admin").await;
    let (writer, _) = fixture::seed_human_operator(&pool, "rotation-derived-writer").await;
    let (derived, _) = fixture::seed_human_operator(&pool, "rotation-derived-holder").await;
    let group = keyed_team(&pool, admin, writer).await;
    fixture::bind_new_role_to_group(&pool, ROLE, group, "writer", false).await;
    fixture::grant_role_now(&pool, ROLE, derived).await;
    let is_member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM public.epigraph_live_memberships_unbound($1) \
          WHERE group_id = $2)",
    )
    .bind(derived)
    .bind(group)
    .fetch_one(&pool)
    .await
    .expect("live memberships");
    assert!(is_member, "PREMISE: the role holder is a live member");

    let outcome = rotate_as(&pool, admin, group, shares(&[admin, writer, derived]))
        .await
        .expect("rotate_conn");
    assert_eq!(outcome, not_live(derived), "a share for the derived member");
    let outcome = rotate_as(&pool, admin, group, shares(&[admin, writer]))
        .await
        .expect("rotate_conn");
    assert_eq!(outcome, rotated(2), "the direct members alone");
}

/// Two rotations prepared against the same epoch, both waiting for the roster:
/// one succeeds, and the other is refused because its shares were wrapped for
/// the epoch the first one has already created. The epoch advances once and
/// every member holds the winner's share.
#[sqlx::test(migrations = "../../migrations")]
async fn of_two_rotations_of_one_epoch_only_one_succeeds(pool: PgPool) {
    let (admin, _) = fixture::seed_agent_with_group(&pool, "rotation-twice-admin").await;
    let (writer, _) = fixture::seed_agent_with_group(&pool, "rotation-twice-writer").await;
    let group = keyed_team(&pool, admin, writer).await;
    let submission = |tag: &str| -> Vec<(Uuid, Vec<u8>)> {
        [admin, writer]
            .iter()
            .map(|a| (*a, [tag.as_bytes(), a.as_bytes()].concat()))
            .collect()
    };

    let mut own = own_connection(&pool).await;
    let mut blocker = own.begin().await.expect("blocker");
    hold_row(&mut blocker, group, admin).await;
    hold_row(&mut blocker, group, writer).await;
    let start = |shares| {
        let pool = pool.clone();
        tokio::spawn(async move { rotate_as(&pool, admin, group, shares).await })
    };
    let (first, second) = (start(submission("first:")), start(submission("second:")));
    wait_until_all_blocked(&pool, &[&first, &second]).await;
    blocker.rollback().await.expect("release");

    let refused = RotateOutcome::EpochMismatch {
        expected: 0,
        current: 1,
    };
    let winner = match (finish(first).await, finish(second).await) {
        (won, lost) if won == rotated(2) && lost == refused => "first:",
        (lost, won) if won == rotated(2) && lost == refused => "second:",
        other => panic!("one rotation succeeds and the other is refused: {other:?}"),
    };
    assert_eq!(
        epochs(&pool, group).await,
        [(0, "retired".to_string()), (1, "active".to_string())]
    );
    for (agent, share) in submission(winner) {
        assert_eq!(held(&pool, group, agent).await, (1, share));
    }
}

/// The epoch is compared before anything else about the submission: a stale
/// one is told so even when its roster is wrong and the retiring key is not
/// recoverable, because it has to be prepared again either way.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stale_epoch_is_reported_before_the_gate_and_the_roster(pool: PgPool) {
    let (admin, _) = fixture::seed_agent_with_group(&pool, "rotation-stale-admin").await;
    let (writer, _) = fixture::seed_agent_with_group(&pool, "rotation-stale-writer").await;
    let group = keyed_team(&pool, admin, writer).await;
    assert_eq!(
        rotate_as(&pool, admin, group, shares(&[admin, writer]))
            .await
            .expect("rotate_conn"),
        rotated(2)
    );
    sqlx::query("UPDATE groups SET properties = '{}'::jsonb WHERE id = $1")
        .bind(group)
        .execute(&pool)
        .await
        .expect("drop the escrow reference");

    assert_eq!(
        rotate_as(&pool, admin, group, shares(&[admin]))
            .await
            .expect("rotate_conn"),
        RotateOutcome::EpochMismatch {
            expected: 0,
            current: 1,
        }
    );
}
