//! Migration 166: an agent attached to a role writes only while a human holds
//! that role, and only while the agent's own linked human is that holder.
//!
//! # What is under test
//!
//! * `role_agents` records which agents belong to which role. It is
//!   append-only and maintenance-written (`epigraph_attach_agent_to_role` /
//!   `epigraph_detach_agent_from_role`, each audited); the application role
//!   reads no row and writes none.
//! * EVERY write an application session makes, stamped as an agent with a
//!   LIVE attachment, and every claim insert, re-open or re-attribution whose
//!   author is one, is refused `ROL01` unless, at the statement's clock, the
//!   role has a live human holder AND the agent's live-linked human is that
//!   holder. One check, reached by a statement trigger on every table the
//!   application role writes (a catalog ratchet pins the set) and the claims
//!   trigger's writer-scope and attribution checks.
//! * Since 434 no row arm checks a claim's author on an UPDATE or DELETE:
//!   in a holder gap, another principal (a writer of the claim's owner group)
//!   changes, retires or deletes a claim credited to an attached agent; the
//!   agent itself is still refused.
//! * "A run in progress finishes, but its writes after the end are refused":
//!   a write inside an OPEN transaction after the assignment's `valid_to`
//!   passes is refused, because the check reads `clock_timestamp()`, not the
//!   transaction's start.
//! * `epigraph_role_agent_may_run(agent)` answers the host and epigraph-mcp
//!   without exposing the roster. Both the application role and the identity
//!   attestor can EXECUTE it; since 248 the application role is answered only
//!   about its own stamped principal.
//! * Since 360 `epigraph_role_owner_may_run(role node, agent)` answers the
//!   host, for a schedule that names its owner role, `held`, `no_holder` or
//!   `not_attached`; the attestor and the owner may ask, the application role
//!   may not.
//! * Since 248 the attach verb refuses (`ROL03`) an identity the host has not
//!   registered yet, whose first registration the attachment would abort.
//! * A succession registered by the attestor copies the parent's live
//!   attachments to the child, once, over every gap the child's own rows
//!   leave; a SHARED successor (one that runs in more than one group) is
//!   copied too, and the audit flags it so the host alerts every group.
//! * POSITIVE CONTROL throughout: an agent with no attachment writes exactly as
//!   before, during the same gap that refuses an attached agent.
//!
//! # Why the writes run as `epigraph_app`
//!
//! `#[sqlx::test]` connects as a superuser, and a superuser session is a
//! PRIVILEGED session (`epigraph_bypass()`), which ROL01 exempts on purpose
//! (the custodial maintenance path). So every refusal here is measured on a
//! connection whose `session_user` is the application role, stamped with the
//! principal and groups `ScopedPool` would stamp. Fixture rows are seeded on
//! the superuser connection.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::AgentRepository;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

const ROL01: &str = "ROL01";
const INSUFFICIENT_PRIVILEGE: &str = "42501";
const ATTESTOR: &str = "epigraph_identity_attestor";
const ROLE: &str = "role:test-curator";
const OTHER_ROLE: &str = "role:test-steward";

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.to_string())
}

fn code_of<T: std::fmt::Debug>(r: &Result<T, sqlx::Error>) -> Option<String> {
    r.as_ref().err().and_then(sqlstate)
}

fn assert_rol01<T: std::fmt::Debug>(r: &Result<T, sqlx::Error>, what: &str) {
    assert_eq!(
        code_of(r).as_deref(),
        Some(ROL01),
        "{what}: expected ROL01, got {r:?}"
    );
}

/// A synthetic catalog role, with the role node 123 requires for every role.
async fn seed_role(pool: &PgPool, key: &str) {
    let node = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, agent_type, role, labels) \
         VALUES ($1, uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()), $2, 'role', \
                 'custom', ARRAY['role'])",
    )
    .bind(node)
    .bind(key)
    .execute(pool)
    .await
    .expect("role node");
    sqlx::query(
        "INSERT INTO platform_roles (key, elevates, reads_audit, role_node_id, description) \
         VALUES ($1, false, false, $2, 'test role')",
    )
    .bind(key)
    .bind(node)
    .execute(pool)
    .await
    .expect("platform role");
}

/// Arm the operator binding as the maintenance role would (the production
/// state every refusal below is measured in, unless a test says otherwise).
async fn arm(pool: &PgPool) {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query("SELECT armed_now FROM public.epigraph_arm_operator_binding()")
            .fetch_one(&mut *conn)
            .await
            .expect("the maintenance role arms");
        (conn, ())
    })
    .await;
}

/// A registered human with its personal group.
async fn human(pool: &PgPool, label: &str) -> (Uuid, Uuid) {
    fixture::seed_human_operator(pool, label).await
}

/// An agent live-linked to `operator`.
async fn agent_of(pool: &PgPool, operator: Uuid, label: &str) -> Uuid {
    let (agent, _) = fixture::seed_agent_with_group(pool, label).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let out = AgentRepository::link_operator(&mut conn, agent, operator)
        .await
        .expect("live link");
    assert!(out.link_live, "the fixture link must be live");
    agent
}

/// Grant `role` to `holder`, live from a few seconds ago (a host whose clock
/// steps backward must still see it live), until `valid_to_secs` from now.
async fn grant(pool: &PgPool, role: &str, holder: Uuid, valid_to_secs: Option<f64>) -> Uuid {
    sqlx::query_scalar(
        "SELECT public.epigraph_grant_role($1, $2, now() - interval '5 seconds', \
                CASE WHEN $3::float8 IS NULL THEN NULL \
                     ELSE now() + make_interval(secs => $3::float8) END, \
                NULL, 'test grant')",
    )
    .bind(role)
    .bind(holder)
    .bind(valid_to_secs)
    .fetch_one(pool)
    .await
    .expect("grant role")
}

async fn end_assignment(pool: &PgPool, assignment: Uuid) {
    let ended: bool = sqlx::query_scalar(
        "SELECT public.epigraph_end_role_assignment($1, 'test handover', NULL::uuid)",
    )
    .bind(assignment)
    .fetch_one(pool)
    .await
    .expect("end assignment");
    assert!(ended);
}

/// Attach `agent` to `role` through the maintenance definer, live from a few
/// seconds ago.
async fn attach(pool: &PgPool, role: &str, agent: Uuid) -> Uuid {
    let role = role.to_string();
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let id: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_attach_agent_to_role($1, $2, now() - interval '5 seconds', \
                                                         NULL, 'test attach')",
        )
        .bind(&role)
        .bind(agent)
        .fetch_one(&mut *conn)
        .await
        .expect("the maintenance role attaches");
        (conn, id)
    })
    .await
}

async fn detach(pool: &PgPool, role: &str, agent: Uuid) -> i32 {
    let role = role.to_string();
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let n: i32 = sqlx::query_scalar(
            "SELECT public.epigraph_detach_agent_from_role($1, $2, 'test detach')",
        )
        .bind(&role)
        .bind(agent)
        .fetch_one(&mut *conn)
        .await
        .expect("the maintenance role detaches");
        (conn, n)
    })
    .await
}

/// A `('public', group)` claim by `author`, on whatever connection `exec` is.
async fn insert_claim<'e, E>(exec: E, author: Uuid, group: Uuid) -> Result<Uuid, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let id = Uuid::new_v4();
    let hash = id.as_bytes().repeat(2);
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("role agent probe {id}"))
    .bind(hash)
    .bind(author)
    .bind(group)
    .execute(exec)
    .await?;
    Ok(id)
}

async fn stamp(conn: &mut sqlx::PgConnection, principal: Uuid, groups: &[Uuid]) {
    let set = groups
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, false), \
                set_config('epigraph.group_ids', $2, false), \
                set_config('epigraph.writable_group_ids', $2, false)",
    )
    .bind(principal.to_string())
    .bind(&set)
    .execute(&mut *conn)
    .await
    .expect("stamp");
}

async fn unstamp(conn: &mut sqlx::PgConnection) {
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', '', false), \
                set_config('epigraph.group_ids', '', false), \
                set_config('epigraph.writable_group_ids', '', false)",
    )
    .execute(&mut *conn)
    .await
    .expect("unstamp");
}

/// One claim by `author` into `group`, on an `epigraph_app` connection stamped
/// as `writer` with `group` readable and writable.
async fn write_as(
    pool: &PgPool,
    writer: Uuid,
    author: Uuid,
    group: Uuid,
) -> Result<Uuid, sqlx::Error> {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, writer, &[group]).await;
        let r = insert_claim(&mut *conn, author, group).await;
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct MayRun {
    may_run: bool,
    role: Option<String>,
    holder: Option<Uuid>,
    reason: String,
}

/// `epigraph_role_agent_may_run(agent)` on a `role` session stamped with
/// `agent` as its principal: the way an application session asks about
/// ITSELF (248 answers it about nobody else; the attestor is not bound).
async fn may_run_as(pool: &PgPool, role: &str, agent: Uuid) -> Result<MayRun, sqlx::Error> {
    may_run_stamped(pool, role, Some(agent), agent).await
}

/// `epigraph_role_agent_may_run(agent)` on a `role` session stamped with
/// `principal` (`None`: unstamped).
async fn may_run_stamped(
    pool: &PgPool,
    role: &str,
    principal: Option<Uuid>,
    agent: Uuid,
) -> Result<MayRun, sqlx::Error> {
    fixture::as_role(pool, role, |mut conn| async move {
        if let Some(p) = principal {
            stamp(&mut conn, p, &[]).await;
        }
        let r = sqlx::query_as::<_, MayRun>(
            "SELECT may_run, role, holder, reason FROM public.epigraph_role_agent_may_run($1)",
        )
        .bind(agent)
        .fetch_one(&mut *conn)
        .await;
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await
}

// ─────────────────────────────────────────────────────────────────────────────
// The write refusal
// ─────────────────────────────────────────────────────────────────────────────

/// The ruling's core: with no human holding the role, an attached agent's
/// claim is refused ROL01; once its linked human holds the role, the same
/// write lands. POSITIVE CONTROL in the same gap: an unattached agent of the
/// same human writes. A human naming its attached agent as the AUTHOR is
/// refused alike (the attribution arm), and writes as itself.
///
/// Verified to fail: the role check removed from `epigraph_require_writer_scope`
/// lets the gap write land.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attached_agent_writes_only_while_its_human_holds_the_role(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let unattached = agent_of(&pool, h, "plain").await;
    attach(&pool, ROLE, attached).await;
    arm(&pool).await;

    // The gap: nobody holds the role.
    let gap = write_as(&pool, attached, attached, h_group).await;
    assert_rol01(&gap, "an attached agent in a gap");
    let text = gap.expect_err("refused").to_string();
    assert!(
        text.contains(ROLE),
        "the refusal must name the role: {text}"
    );
    let named = write_as(&pool, h, attached, h_group).await;
    assert_rol01(
        &named,
        "a human naming its attached agent as author in a gap",
    );
    write_as(&pool, unattached, unattached, h_group)
        .await
        .expect("POSITIVE CONTROL: an unattached agent of the same human writes in the gap");
    write_as(&pool, h, h, h_group)
        .await
        .expect("POSITIVE CONTROL: the human writes as itself in the gap");

    // The linked human takes the role: the same writes land.
    grant(&pool, ROLE, h, None).await;
    write_as(&pool, attached, attached, h_group)
        .await
        .expect("the attached agent writes while its human holds the role");
    write_as(&pool, h, attached, h_group)
        .await
        .expect("the holder names its attached agent as author");
}

/// "A run in progress finishes, but every write it makes after the end is
/// refused." The assignment's `valid_to` passes while a transaction is OPEN:
/// its first write lands, its write after `valid_to` is refused, and so is a
/// fresh transaction's.
///
/// Verified to fail: `clock_timestamp()` replaced by `now()` in the write
/// check (the open transaction's second write lands, because `now()` is the
/// transaction's start).
#[sqlx::test(migrations = "../../migrations")]
async fn a_write_after_the_assignment_ends_is_refused_mid_run(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    attach(&pool, ROLE, attached).await;
    // A window long enough for the setup and the first write on a slow
    // runner; the sleep below is measured on the DATABASE's clock (a test
    // host's clock may step backward), with margin.
    let assignment = grant(&pool, ROLE, h, Some(8.0)).await;
    arm(&pool).await;

    let other = pool.clone();
    let (first, after) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, attached, &[h_group]).await;
        sqlx::query("BEGIN")
            .execute(&mut *conn)
            .await
            .expect("begin");
        let first = insert_claim(&mut *conn, attached, h_group).await;
        let left = seconds_left(&other, "role_assignments", assignment).await;
        tokio::time::sleep(std::time::Duration::from_secs_f64(left + 1.5)).await;
        let after = insert_claim(&mut *conn, attached, h_group).await;
        sqlx::query("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("rollback");
        unstamp(&mut conn).await;
        (conn, (first, after))
    })
    .await;
    assert!(
        first.is_ok(),
        "the write inside the window lands: {first:?}"
    );
    assert_rol01(
        &after,
        "a write in the same open transaction after valid_to",
    );
    let fresh = write_as(&pool, attached, attached, h_group).await;
    assert_rol01(&fresh, "a fresh transaction after valid_to");
}

/// After a handover (H1's assignment ended, H2 granted), an agent still linked
/// to H1 is refused: the role HAS a holder, but not the agent's human. CONTROL:
/// an agent linked to H2 and attached to the same role writes.
///
/// Verified to fail: the "linked human is the holder" test weakened to "the
/// role has some live holder" lets the H1 agent write after the handover.
#[sqlx::test(migrations = "../../migrations")]
async fn after_a_handover_an_agent_of_the_previous_holder_is_refused(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h1, h1_group) = human(&pool, "holder-1").await;
    let (h2, h2_group) = human(&pool, "holder-2").await;
    let old = agent_of(&pool, h1, "curator-old").await;
    let new = agent_of(&pool, h2, "curator-new").await;
    attach(&pool, ROLE, old).await;
    attach(&pool, ROLE, new).await;
    let a1 = grant(&pool, ROLE, h1, None).await;
    arm(&pool).await;

    write_as(&pool, old, old, h1_group)
        .await
        .expect("before the handover H1's agent writes");
    assert_rol01(
        &write_as(&pool, new, new, h2_group).await,
        "H2's agent before H2 holds the role",
    );

    end_assignment(&pool, a1).await;
    grant(&pool, ROLE, h2, None).await;

    assert_rol01(
        &write_as(&pool, old, old, h1_group).await,
        "an agent linked to the previous holder after the handover",
    );
    write_as(&pool, new, new, h2_group)
        .await
        .expect("CONTROL: an agent linked to the new holder writes");
}

/// POSITIVE CONTROL for the whole rule: agents with no live attachment are
/// unaffected, including an agent whose attachment was DETACHED, an agent
/// whose attachment has not started, and an agent of a human holding no role
/// at all; an attachment to another role does not leak.
#[sqlx::test(migrations = "../../migrations")]
async fn agents_without_a_live_attachment_are_unaffected(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    seed_role(&pool, OTHER_ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let detached = agent_of(&pool, h, "detached").await;
    let future = agent_of(&pool, h, "future").await;
    let other = agent_of(&pool, h, "other-role").await;
    let plain = agent_of(&pool, h, "plain").await;
    attach(&pool, ROLE, detached).await;
    assert_eq!(detach(&pool, ROLE, detached).await, 1, "one row detached");
    fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query(
            "SELECT public.epigraph_attach_agent_to_role($1, $2, now() + interval '1 hour', \
                                                         NULL, 'starts later')",
        )
        .bind(ROLE)
        .bind(future)
        .fetch_one(&mut *conn)
        .await
        .expect("a future attachment");
        (conn, ())
    })
    .await;
    attach(&pool, OTHER_ROLE, other).await;
    grant(&pool, OTHER_ROLE, h, None).await;
    arm(&pool).await;

    for (agent, what) in [
        (detached, "a detached agent"),
        (future, "an agent whose attachment has not started"),
        (other, "an agent of another role its human holds"),
        (plain, "an agent never attached"),
    ] {
        write_as(&pool, agent, agent, h_group)
            .await
            .unwrap_or_else(|e| panic!("{what} must write: {e}"));
    }
}

/// ROL01 is keyed on the operator binding's ARMING, like OPL02 (the claims
/// trigger checks nothing on an unarmed database), and the valve does not
/// relieve it: the valve relieves OPL01 only. A PRIVILEGED session (the
/// maintenance role, the custodial path) is exempt, as it is from OPL02.
#[sqlx::test(migrations = "../../migrations")]
async fn rol01_is_keyed_on_arming_survives_the_valve_and_spares_a_privileged_session(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    attach(&pool, ROLE, attached).await;

    write_as(&pool, attached, attached, h_group)
        .await
        .expect("an unarmed database enforces nothing in the binding path");
    arm(&pool).await;
    assert_rol01(&write_as(&pool, attached, attached, h_group).await, "armed");
    let valve = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, attached, &[h_group]).await;
        sqlx::query("SELECT set_config('epigraph.operator_link_enforcement', 'off', false)")
            .execute(&mut *conn)
            .await
            .expect("valve");
        let r = insert_claim(&mut *conn, attached, h_group).await;
        sqlx::query("SELECT set_config('epigraph.operator_link_enforcement', '', false)")
            .execute(&mut *conn)
            .await
            .expect("valve reset");
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await;
    assert_rol01(&valve, "with the valve off");

    let privileged = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r = insert_claim(&mut *conn, attached, h_group).await;
        (conn, r)
    })
    .await;
    assert!(
        privileged.is_ok(),
        "a privileged session is exempt: {privileged:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// The record: who writes it, and what it audits
// ─────────────────────────────────────────────────────────────────────────────

/// The application role cannot write `role_agents` (INSERT, UPDATE, DELETE are
/// permission denials), cannot call the attach / detach definers, and reads no
/// row of it even when rows exist. CALIBRATION: the maintenance role attaches,
/// and each attach and detach writes one `platform.` audit row.
#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_cannot_write_role_agents_directly(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let other = agent_of(&pool, h, "other").await;
    let row = attach(&pool, ROLE, attached).await;

    let (insert, update, delete, attach_fn, detach_fn, visible) =
        fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            stamp(&mut conn, h, &[]).await;
            let insert = sqlx::query(
                "INSERT INTO role_agents (role, agent_id, reason) VALUES ($1, $2, 'forged')",
            )
            .bind(ROLE)
            .bind(other)
            .execute(&mut *conn)
            .await;
            let update = sqlx::query(
                "UPDATE role_agents SET detached_at = now(), detached_by = session_user, \
                        detach_reason = 'forged' WHERE id = $1",
            )
            .bind(row)
            .execute(&mut *conn)
            .await;
            let delete = sqlx::query("DELETE FROM role_agents WHERE id = $1")
                .bind(row)
                .execute(&mut *conn)
                .await;
            let attach_fn = sqlx::query(
                "SELECT public.epigraph_attach_agent_to_role($1, $2, NULL, NULL, 'forged')",
            )
            .bind(ROLE)
            .bind(other)
            .execute(&mut *conn)
            .await;
            let detach_fn =
                sqlx::query("SELECT public.epigraph_detach_agent_from_role($1, $2, 'forged')")
                    .bind(ROLE)
                    .bind(attached)
                    .execute(&mut *conn)
                    .await;
            let visible: Result<i64, _> = sqlx::query_scalar("SELECT count(*) FROM role_agents")
                .fetch_one(&mut *conn)
                .await;
            unstamp(&mut conn).await;
            (
                conn,
                (insert, update, delete, attach_fn, detach_fn, visible),
            )
        })
        .await;
    for (what, code) in [
        ("INSERT", code_of(&insert)),
        ("UPDATE", code_of(&update)),
        ("DELETE", code_of(&delete)),
        ("attach definer", code_of(&attach_fn)),
        ("detach definer", code_of(&detach_fn)),
    ] {
        assert_eq!(
            code.as_deref(),
            Some(INSUFFICIENT_PRIVILEGE),
            "the app role's {what} on role_agents must be a permission denial"
        );
    }
    assert_eq!(
        visible.expect("the app role may SELECT the table"),
        0,
        "the app role reads no attachment row"
    );

    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM role_agents WHERE id = $1 AND detached_at IS NULL",
    )
    .bind(row)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(live, 1, "the refused writes changed nothing");

    assert_eq!(detach(&pool, ROLE, attached).await, 1);
    let audit: Vec<String> = sqlx::query_scalar(
        "SELECT event_type FROM security_events \
          WHERE event_type LIKE 'platform.role_agent_%' AND agent_id = $1 ORDER BY event_type",
    )
    .bind(attached)
    .fetch_all(&pool)
    .await
    .expect("audit");
    assert_eq!(
        audit,
        vec![
            "platform.role_agent_attached".to_string(),
            "platform.role_agent_detached".to_string()
        ]
    );
}

/// `role_agents` is append-only on every role, the maintenance role and the
/// superuser included: the one change a row takes is its detach (stamped
/// `now()` by the detaching login, with a reason), a detached row is final,
/// and no row is deleted. A human, or a role node, is never attached:
/// agents only.
#[sqlx::test(migrations = "../../migrations")]
async fn role_agents_is_append_only_and_attaches_agents_only(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let row = attach(&pool, ROLE, attached).await;

    let rewrite =
        sqlx::query("UPDATE role_agents SET valid_to = now() + interval '1 day' WHERE id = $1")
            .bind(row)
            .execute(&pool)
            .await;
    assert!(rewrite.is_err(), "a window is never rewritten: {rewrite:?}");
    let delete = sqlx::query("DELETE FROM role_agents WHERE id = $1")
        .bind(row)
        .execute(&pool)
        .await;
    assert!(delete.is_err(), "a row is never deleted: {delete:?}");
    let backdated = sqlx::query(
        "INSERT INTO role_agents (role, agent_id, valid_from, reason) \
         VALUES ($1, $2, now() - interval '1 day', 'backdated')",
    )
    .bind(ROLE)
    .bind(agent_of(&pool, h, "backdated").await)
    .execute(&pool)
    .await;
    assert!(backdated.is_err(), "an attachment is never back-dated");
    let overlap =
        sqlx::query("INSERT INTO role_agents (role, agent_id, reason) VALUES ($1, $2, 'twice')")
            .bind(ROLE)
            .bind(attached)
            .execute(&pool)
            .await;
    assert!(overlap.is_err(), "one live attachment per (role, agent)");
    let human_row =
        sqlx::query("INSERT INTO role_agents (role, agent_id, reason) VALUES ($1, $2, 'a human')")
            .bind(ROLE)
            .bind(h)
            .execute(&pool)
            .await;
    assert!(human_row.is_err(), "a human is never attached as an agent");

    assert_eq!(detach(&pool, ROLE, attached).await, 1);
    let reopen = sqlx::query(
        "UPDATE role_agents SET detached_at = NULL, detached_by = NULL, detach_reason = NULL \
          WHERE id = $1",
    )
    .bind(row)
    .execute(&pool)
    .await;
    assert!(reopen.is_err(), "a detached row is final: {reopen:?}");
    assert_eq!(
        detach(&pool, ROLE, attached).await,
        0,
        "a second detach ends nothing"
    );
    // CALIBRATION: after the detach the agent can be attached again.
    attach(&pool, ROLE, attached).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// The question the host and epigraph-mcp ask
// ─────────────────────────────────────────────────────────────────────────────

/// `epigraph_role_agent_may_run` answers the application role and the
/// identity attestor (the host), and its answers track the write rule:
/// unattached -> may run; a gap -> no holder; the holder's agent -> may run,
/// naming its own human; an agent of a previous holder -> not the holder, and
/// the current holder is NOT disclosed to it.
#[sqlx::test(migrations = "../../migrations")]
async fn may_run_answers_the_app_role_and_the_attestor(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h1, _) = human(&pool, "holder-1").await;
    let (h2, _) = human(&pool, "holder-2").await;
    let plain = agent_of(&pool, h1, "plain").await;
    let a1 = agent_of(&pool, h1, "curator-1").await;
    attach(&pool, ROLE, a1).await;

    for caller in ["epigraph_app", ATTESTOR] {
        assert_eq!(
            may_run_as(&pool, caller, plain).await.expect(caller),
            MayRun {
                may_run: true,
                role: None,
                holder: None,
                reason: "unattached".into()
            },
            "{caller}: an unattached agent"
        );
        assert_eq!(
            may_run_as(&pool, caller, a1).await.expect(caller),
            MayRun {
                may_run: false,
                role: Some(ROLE.into()),
                holder: None,
                reason: "no_holder".into()
            },
            "{caller}: a gap"
        );
    }
    let g1 = grant(&pool, ROLE, h1, None).await;
    for caller in ["epigraph_app", ATTESTOR] {
        assert_eq!(
            may_run_as(&pool, caller, a1).await.expect(caller),
            MayRun {
                may_run: true,
                role: Some(ROLE.into()),
                holder: Some(h1),
                reason: "held".into()
            },
            "{caller}: the holder's agent"
        );
    }
    end_assignment(&pool, g1).await;
    grant(&pool, ROLE, h2, None).await;
    for caller in ["epigraph_app", ATTESTOR] {
        assert_eq!(
            may_run_as(&pool, caller, a1).await.expect(caller),
            MayRun {
                may_run: false,
                role: Some(ROLE.into()),
                holder: None,
                reason: "not_holder".into()
            },
            "{caller}: an agent of the previous holder"
        );
    }
}

/// Backlog 1afdc93d (migration 248). `agents` is world-readable, so under
/// 166 an application session could ask `epigraph_role_agent_may_run` about
/// every agent id and rebuild the role roster (which agents are attached to
/// which role, and whether each role has a holder). 248 answers an
/// application session only about its OWN stamped principal: about any other
/// agent, or unstamped, it is refused `42501` and returns no row. The identity
/// attestor (the host, which asks before starting any container) and a
/// maintenance session still get the full answer about any agent.
///
/// Verified to fail: on 166's body (248 reverted) the unstamped and the
/// other-principal app sessions both get the full answer, role included.
#[sqlx::test(migrations = "../../migrations")]
async fn may_run_answers_an_app_session_only_about_its_own_principal(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let other = agent_of(&pool, h, "other").await;
    attach(&pool, ROLE, attached).await;
    let gap = MayRun {
        may_run: false,
        role: Some(ROLE.into()),
        holder: None,
        reason: "no_holder".into(),
    };

    for (what, principal) in [
        ("unstamped", None),
        ("stamped as another agent", Some(other)),
    ] {
        let r = may_run_stamped(&pool, "epigraph_app", principal, attached).await;
        assert_eq!(
            code_of(&r).as_deref(),
            Some(INSUFFICIENT_PRIVILEGE),
            "an app session {what} asks about another agent: {r:?}"
        );
    }
    assert_eq!(
        may_run_stamped(&pool, "epigraph_app", Some(attached), attached)
            .await
            .expect("an app session asks about its own principal"),
        gap,
        "its own answer, in full"
    );
    for privileged in [ATTESTOR, "epigraph_maintenance"] {
        assert_eq!(
            may_run_stamped(&pool, privileged, None, attached)
                .await
                .unwrap_or_else(|e| panic!("{privileged} asks about any agent: {e}")),
            gap,
            "{privileged}: the full answer, unstamped"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Succession
// ─────────────────────────────────────────────────────────────────────────────

fn random32() -> Vec<u8> {
    [
        Uuid::new_v4().as_bytes().as_slice(),
        Uuid::new_v4().as_bytes().as_slice(),
    ]
    .concat()
}

/// Register an identity on the attestor role; returns the agent id.
async fn register(pool: &PgPool, pubkey: &[u8], parent: Option<Uuid>, group: &str) -> Uuid {
    let pubkey = pubkey.to_vec();
    let hash = blake3::hash(&pubkey).to_hex().to_string();
    let group = group.to_string();
    fixture::as_role(pool, ATTESTOR, |mut conn| async move {
        let id: Uuid = sqlx::query_scalar(
            "SELECT agent_id FROM public.epigraph_register_agent_identity( \
                 $1, $2, 'test-model-166', $3, $4, NULL, $5)",
        )
        .bind(&pubkey)
        .bind(parent)
        .bind(&hash)
        .bind(&group)
        .bind(json!({"in_prompt": {}}))
        .fetch_one(&mut *conn)
        .await
        .expect("the attestor registers the identity");
        (conn, id)
    })
    .await
}

async fn live_attachments(pool: &PgPool, agent: Uuid) -> Vec<(String, Option<Uuid>)> {
    sqlx::query_as(
        "SELECT role, inherited_from FROM role_agents \
          WHERE agent_id = $1 AND detached_at IS NULL ORDER BY role",
    )
    .bind(agent)
    .fetch_all(pool)
    .await
    .expect("attachments")
}

/// A succession the attestor registers copies the parent's live attachments
/// to the child (so a LEARNED.md edit does not detach an agent from its
/// role), records which row it came from, and does it once: the same
/// registration again copies nothing and still succeeds. A DETACHED parent
/// attachment is not copied. The child is then held to the rule: refused in
/// the gap.
///
/// Verified to fail: the copy block removed from the registration.
#[sqlx::test(migrations = "../../migrations")]
async fn a_succession_copies_the_parents_live_attachments_once(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    seed_role(&pool, OTHER_ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let parent_key = random32();
    let parent = register(&pool, &parent_key, None, "g-166").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        AgentRepository::link_operator(&mut conn, parent, h)
            .await
            .expect("link the parent");
    }
    let kept = attach(&pool, ROLE, parent).await;
    attach(&pool, OTHER_ROLE, parent).await;
    assert_eq!(detach(&pool, OTHER_ROLE, parent).await, 1);

    let child_key = random32();
    let child = register(&pool, &child_key, Some(parent), "g-166").await;
    assert_eq!(
        live_attachments(&pool, child).await,
        vec![(ROLE.to_string(), Some(kept))],
        "the child carries the parent's live attachment, and only that one"
    );
    let again = register(&pool, &child_key, Some(parent), "g-166").await;
    assert_eq!(again, child);
    assert_eq!(
        live_attachments(&pool, child).await.len(),
        1,
        "a repeat registration copies nothing"
    );

    arm(&pool).await;
    assert_rol01(
        &write_as(&pool, child, child, h_group).await,
        "the successor in a gap",
    );
    grant(&pool, ROLE, h, None).await;
    write_as(&pool, child, child, h_group)
        .await
        .expect("the successor writes while its human holds the role");
}

// ─────────────────────────────────────────────────────────────────────────────
// The Rust surface
// ─────────────────────────────────────────────────────────────────────────────

/// ROL01 reaches callers as the named `DbError::RoleHolderRequired`, in the
/// write-authority refusal set every write surface maps to a denial, and
/// `AgentRepository::role_agent_may_run` answers on an application-role pool
/// exactly as the SQL does.
#[sqlx::test(migrations = "../../migrations")]
async fn rol01_is_named_and_the_repository_asks_may_run(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let plain = agent_of(&pool, h, "plain").await;
    attach(&pool, ROLE, attached).await;
    arm(&pool).await;

    let named = epigraph_db::DbError::from(
        write_as(&pool, attached, attached, h_group)
            .await
            .expect_err("a gap write is refused"),
    );
    assert!(
        matches!(named, epigraph_db::DbError::RoleHolderRequired { .. })
            && named.is_write_authority_refusal(),
        "ROL01 must map to RoleHolderRequired: {named:?}"
    );

    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let gap = AgentRepository::role_agent_may_run(&app, attached)
        .await
        .expect("the app role asks");
    assert!(!gap.may_run && gap.reason == "no_holder" && gap.role.as_deref() == Some(ROLE));
    let free = AgentRepository::role_agent_may_run(&app, plain)
        .await
        .expect("the app role asks");
    assert!(free.may_run && free.reason == "unattached" && free.role.is_none());
    grant(&pool, ROLE, h, None).await;
    let held = AgentRepository::role_agent_may_run(&app, attached)
        .await
        .expect("the app role asks");
    assert!(held.may_run && held.holder == Some(h) && held.reason == "held");
}

// ─────────────────────────────────────────────────────────────────────────────
// Review round: snapshots, lineage and ownership
// ─────────────────────────────────────────────────────────────────────────────

/// What another connection does, and commits, after a transaction's snapshot
/// is taken and before its write.
#[derive(Clone, Copy)]
enum Between {
    Nothing,
    /// End this assignment.
    End(Uuid),
    /// Attach this agent to [`ROLE`].
    Attach(Uuid),
}

/// One claim by `agent` on an `epigraph_app` connection stamped as `agent`,
/// inside a transaction at `isolation`. After the transaction's snapshot is
/// taken, `between` runs on ANOTHER connection and commits. Always rolled
/// back.
async fn write_in_txn(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    isolation: &'static str,
    between: Between,
) -> Result<Uuid, sqlx::Error> {
    let other = pool.clone();
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, agent, &[group]).await;
        sqlx::query(&format!("BEGIN ISOLATION LEVEL {isolation}"))
            .execute(&mut *conn)
            .await
            .expect("begin");
        sqlx::query("SELECT 1")
            .execute(&mut *conn)
            .await
            .expect("the transaction's snapshot");
        match between {
            Between::Nothing => {}
            Between::End(assignment) => end_assignment(&other, assignment).await,
            Between::Attach(who) => {
                attach(&other, ROLE, who).await;
            }
        }
        let r = insert_claim(&mut *conn, agent, group).await;
        sqlx::query("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("rollback");
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await
}

/// A transaction that is not READ COMMITTED judges every statement against
/// its FIRST snapshot, so an assignment ended (revoked) by a handover after
/// that snapshot would still read as live for as long as the transaction
/// stays open: the "run in progress" would keep writing after the end. So an
/// agent that COULD be attached (any agent: not a human, not a role node)
/// writes only under READ COMMITTED, attached or not (as 123's CUS06 refuses
/// a grant under REPEATABLE READ). POSITIVE CONTROLS: the attached agent
/// and a human write under READ COMMITTED; under REPEATABLE READ and
/// SERIALIZABLE a human (never attached) passes ROL01 and is refused only by
/// the writer scope's own READ COMMITTED rule for its direct membership
/// (OPL02, migration 361), so ROL01's test stays on attachability.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attached_agent_writes_only_on_a_fresh_snapshot(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let plain = agent_of(&pool, h, "plain").await;
    attach(&pool, ROLE, attached).await;
    let assignment = grant(&pool, ROLE, h, None).await;
    arm(&pool).await;

    write_in_txn(&pool, attached, h_group, "READ COMMITTED", Between::Nothing)
        .await
        .expect("CONTROL: the holder's agent writes under READ COMMITTED");
    write_in_txn(&pool, h, h_group, "READ COMMITTED", Between::Nothing)
        .await
        .expect("CONTROL: the human writes under READ COMMITTED");
    for level in ["REPEATABLE READ", "SERIALIZABLE"] {
        let r = write_in_txn(&pool, h, h_group, level, Between::Nothing).await;
        assert_eq!(
            code_of(&r).as_deref(),
            Some("OPL02"),
            "CONTROL: a human under {level} is not refused ROL01: {r:?}"
        );
        assert!(
            format!("{r:?}").contains("a write through a direct membership is admitted only"),
            "CONTROL: a human under {level} is refused by 361's direct-arm rule: {r:?}"
        );
        assert_rol01(
            &write_in_txn(&pool, attached, h_group, level, Between::Nothing).await,
            &format!("an attached agent under {level}"),
        );
        assert_rol01(
            &write_in_txn(&pool, plain, h_group, level, Between::Nothing).await,
            &format!("an unattached agent under {level} (it may be attached after its snapshot)"),
        );
    }
    // The case the rule exists for: the assignment ends after the snapshot.
    assert_rol01(
        &write_in_txn(
            &pool,
            attached,
            h_group,
            "REPEATABLE READ",
            Between::End(assignment),
        )
        .await,
        "a REPEATABLE READ run whose holder's assignment ended after its snapshot",
    );
}

/// The other half of the snapshot rule: an agent ATTACHED after a
/// transaction's snapshot was taken. Under REPEATABLE READ or SERIALIZABLE the
/// gate reads `role_agents` through that snapshot, sees no attachment, and
/// would answer `unattached`; SERIALIZABLE detects nothing either (the attach
/// reads no row the write writes). So the agent's next write in that
/// transaction, with nobody holding the role, is refused ROL01.
/// CONTROL: under READ COMMITTED the same sequence is refused because the
/// committed attachment is visible; and with no attach in between, the same
/// unattached agent's READ COMMITTED write lands.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attachment_committed_after_a_snapshot_still_refuses_the_write(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let late_rc = agent_of(&pool, h, "attached-late-rc").await;
    let plain = agent_of(&pool, h, "plain").await;
    arm(&pool).await;

    for level in ["REPEATABLE READ", "SERIALIZABLE"] {
        let who = agent_of(&pool, h, &format!("attached-late {level}")).await;
        assert_rol01(
            &write_in_txn(&pool, who, h_group, level, Between::Attach(who)).await,
            &format!("an agent attached after its {level} snapshot, in a gap"),
        );
    }
    assert_rol01(
        &write_in_txn(
            &pool,
            late_rc,
            h_group,
            "READ COMMITTED",
            Between::Attach(late_rc),
        )
        .await,
        "CONTROL: under READ COMMITTED the committed attachment is seen",
    );
    write_in_txn(&pool, plain, h_group, "READ COMMITTED", Between::Nothing)
        .await
        .expect("CONTROL: an unattached agent writes under READ COMMITTED");
}

/// A detach is final, and a repeat registration naming the same parent does
/// not undo it: the succession copy skips a parent row the child already
/// inherited, detached or not. CONTROL: a NEW child of the same parent is
/// still copied.
#[sqlx::test(migrations = "../../migrations")]
async fn a_repeat_registration_does_not_reattach_a_detached_child(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let parent = register(&pool, &random32(), None, "g-166-detach").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        AgentRepository::link_operator(&mut conn, parent, h)
            .await
            .expect("link the parent");
    }
    let row = attach(&pool, ROLE, parent).await;
    let child_key = random32();
    let child = register(&pool, &child_key, Some(parent), "g-166-detach").await;
    assert_eq!(
        live_attachments(&pool, child).await,
        vec![(ROLE.to_string(), Some(row))]
    );
    assert_eq!(detach(&pool, ROLE, child).await, 1, "the child is detached");

    let again = register(&pool, &child_key, Some(parent), "g-166-detach").await;
    assert_eq!(again, child);
    assert_eq!(
        live_attachments(&pool, child).await,
        Vec::<(String, Option<Uuid>)>::new(),
        "a repeat registration re-attached a child an operator detached"
    );

    let second = register(&pool, &random32(), Some(parent), "g-166-detach").await;
    assert_eq!(
        live_attachments(&pool, second).await,
        vec![(ROLE.to_string(), Some(row))],
        "CONTROL: a new child of the attached parent is copied"
    );
}

/// An identity changes whenever its prompt files or model do, so the identity
/// an operator attaches may already have registered successors (the one that
/// runs now). Attaching it attaches every registered successor down its
/// lineage too, each naming the row it came from; otherwise the running
/// identity would write in a gap unrefused. CONTROL: an agent outside the
/// lineage is untouched, and the newest identity writes once its human holds
/// the role.
#[sqlx::test(migrations = "../../migrations")]
async fn attaching_an_identity_attaches_its_registered_successors(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let parent = register(&pool, &random32(), None, "g-166-lineage").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        AgentRepository::link_operator(&mut conn, parent, h)
            .await
            .expect("link the parent");
    }
    let child = register(&pool, &random32(), Some(parent), "g-166-lineage").await;
    let newest = register(&pool, &random32(), Some(child), "g-166-lineage").await;
    let outside = agent_of(&pool, h, "outside").await;

    let row = attach(&pool, ROLE, parent).await;
    assert_eq!(
        live_attachments(&pool, child).await,
        vec![(ROLE.to_string(), Some(row))],
        "the registered successor is attached with the ancestor"
    );
    let newest_rows = live_attachments(&pool, newest).await;
    assert_eq!(
        newest_rows.len(),
        1,
        "the newest identity in the lineage is attached: {newest_rows:?}"
    );
    assert!(live_attachments(&pool, outside).await.is_empty());

    arm(&pool).await;
    assert_rol01(
        &write_as(&pool, newest, newest, h_group).await,
        "the newest identity of an attached lineage, in a gap",
    );
    write_as(&pool, outside, outside, h_group)
        .await
        .expect("CONTROL: an agent outside the lineage writes in the gap");
    grant(&pool, ROLE, h, None).await;
    write_as(&pool, newest, newest, h_group)
        .await
        .expect("the newest identity writes while its human holds the role");
}

/// The gate reads `role_agents` (FORCEd: a maintenance session or a
/// maintenance-owned definer frame only). Under any other owner it would see
/// no attachment and read every agent as unattached: ROL01 would never fire
/// and epigraph-mcp would boot in a gap. It fails CLOSED instead: every write
/// in the binding path and every may-run question is refused until the owner
/// is restored. CONTROL: restoring the owner restores both answers.
#[sqlx::test(migrations = "../../migrations")]
async fn a_misowned_gate_fails_closed(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let plain = agent_of(&pool, h, "plain").await;
    attach(&pool, ROLE, attached).await;
    arm(&pool).await;

    for stmt in [
        "ALTER FUNCTION public.epigraph_role_agent_gate(uuid, timestamptz) OWNER TO epigraph_app",
        // So the refusal measured is the gate's own, not a missing grant: the
        // owner change rewrites the gate's ACL (the maintenance-owned callers
        // lose EXECUTE), and the new owner must be able to run what it calls.
        "GRANT EXECUTE ON FUNCTION public.epigraph_role_agent_gate(uuid, timestamptz) \
         TO epigraph_maintenance",
        "GRANT EXECUTE ON FUNCTION public.epigraph_human_of(uuid, boolean), \
                public.epigraph_live_role_assignment(uuid, text, timestamptz) TO epigraph_app",
    ] {
        sqlx::query(stmt).execute(&pool).await.expect(stmt);
    }
    assert_rol01(
        &write_as(&pool, attached, attached, h_group).await,
        "an attached agent under a misowned gate",
    );
    assert_rol01(
        &write_as(&pool, plain, plain, h_group).await,
        "any agent under a misowned gate (the gate cannot tell)",
    );
    assert!(
        may_run_as(&pool, "epigraph_app", plain).await.is_err(),
        "the may-run question is refused under a misowned gate"
    );

    sqlx::query(
        "ALTER FUNCTION public.epigraph_role_agent_gate(uuid, timestamptz) \
         OWNER TO epigraph_maintenance",
    )
    .execute(&pool)
    .await
    .expect("restore the owner");
    write_as(&pool, plain, plain, h_group)
        .await
        .expect("CONTROL: with the owner restored an unattached agent writes");
    assert_rol01(
        &write_as(&pool, attached, attached, h_group).await,
        "CONTROL: with the owner restored the attached agent is refused in the gap",
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Review round: pins on arms that already hold
// ─────────────────────────────────────────────────────────────────────────────

/// A claim by `author` superseding `supersedes`, on whatever connection `exec` is.
async fn insert_successor<'e, E>(
    exec: E,
    author: Uuid,
    group: Uuid,
    supersedes: Uuid,
) -> Result<Uuid, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let id = Uuid::new_v4();
    let hash = id.as_bytes().repeat(2);
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, supersedes) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5, $6)",
    )
    .bind(id)
    .bind(format!("role agent restatement {id}"))
    .bind(hash)
    .bind(author)
    .bind(group)
    .bind(supersedes)
    .execute(exec)
    .await?;
    Ok(id)
}

/// The WRITER arm. An attached agent in a gap that stamps itself as the
/// writer but names another author of the same human (an unattached sibling,
/// or the human itself) is refused: the check on the writer, not only on the
/// author, is what stops it laundering its writes through an unattached
/// identity. CONTROLS in the same gap: the sibling writes as itself and the
/// human names the sibling; after the grant both of the attached writer's
/// claims land.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attached_writer_cannot_launder_through_another_author(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let sibling = agent_of(&pool, h, "sibling").await;
    attach(&pool, ROLE, attached).await;
    arm(&pool).await;

    write_as(&pool, sibling, sibling, h_group)
        .await
        .expect("CONTROL: the unattached sibling writes as itself in the gap");
    write_as(&pool, h, sibling, h_group)
        .await
        .expect("CONTROL: the human names its unattached agent in the gap");
    assert_rol01(
        &write_as(&pool, attached, sibling, h_group).await,
        "an attached writer naming an unattached sibling",
    );
    assert_rol01(
        &write_as(&pool, attached, h, h_group).await,
        "an attached writer naming its human",
    );

    grant(&pool, ROLE, h, None).await;
    write_as(&pool, attached, sibling, h_group)
        .await
        .expect("the holder's agent names its sibling");
    write_as(&pool, attached, h, h_group)
        .await
        .expect("the holder's agent names its human");
}

/// Workflow ingest writes every row as the shared system identity, so the
/// claims trigger never sees the real caller: ROL01 on the caller is reached
/// only through the Rust preflight `AgentRepository::require_writer_authority`.
/// In a gap it refuses an attached caller as `DbError::RoleHolderRequired`.
/// CONTROLS: an unattached caller passes in the same gap, and the attached
/// caller passes once its human holds the role.
///
/// Verified to fail: `epigraph_require_writer_scope` dropped from the
/// preflight's statement.
#[sqlx::test(migrations = "../../migrations")]
async fn the_workflow_caller_preflight_refuses_a_role_agent_in_a_gap(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let system = agent_of(&pool, h, "shared-system").await;
    let attached = agent_of(&pool, h, "curator").await;
    let plain = agent_of(&pool, h, "plain").await;
    attach(&pool, ROLE, attached).await;
    arm(&pool).await;

    let check = |caller: Uuid| {
        let pool = pool.clone();
        async move {
            fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
                stamp(&mut conn, system, &[h_group]).await;
                let r = AgentRepository::require_writer_authority(
                    &mut conn,
                    system,
                    Some(caller),
                    h_group,
                )
                .await;
                unstamp(&mut conn).await;
                (conn, r)
            })
            .await
        }
    };
    let gap = check(attached).await;
    assert!(
        matches!(gap, Err(epigraph_db::DbError::RoleHolderRequired { .. })),
        "an attached workflow caller in a gap: expected RoleHolderRequired, got {gap:?}"
    );
    check(plain)
        .await
        .expect("CONTROL: an unattached caller passes in the gap");
    grant(&pool, ROLE, h, None).await;
    check(attached)
        .await
        .expect("the attached caller passes while its human holds the role");
}

/// EVERY live attachment must be held, not any one: an agent attached to two
/// roles, only one of which its human holds, is refused and the answer names
/// the unheld role. Once its human holds both, it writes.
///
/// Verified to fail: the gate admitting the agent at its first HELD
/// attachment.
#[sqlx::test(migrations = "../../migrations")]
async fn every_live_attachment_must_be_held(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    seed_role(&pool, OTHER_ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let agent = agent_of(&pool, h, "two-roles").await;
    attach(&pool, ROLE, agent).await;
    attach(&pool, OTHER_ROLE, agent).await;
    grant(&pool, ROLE, h, None).await;
    arm(&pool).await;

    let refused = write_as(&pool, agent, agent, h_group).await;
    assert_rol01(&refused, "an agent whose second role has no holder");
    let text = refused.expect_err("refused").to_string();
    assert!(text.contains(OTHER_ROLE), "names the unheld role: {text}");
    assert_eq!(
        may_run_as(&pool, "epigraph_app", agent).await.expect("ask"),
        MayRun {
            may_run: false,
            role: Some(OTHER_ROLE.into()),
            holder: None,
            reason: "no_holder".into()
        }
    );

    grant(&pool, OTHER_ROLE, h, None).await;
    write_as(&pool, agent, agent, h_group)
        .await
        .expect("both roles held: the agent writes");
    assert_eq!(
        may_run_as(&pool, "epigraph_app", agent).await.expect("ask"),
        MayRun {
            may_run: true,
            role: Some(ROLE.into()),
            holder: Some(h),
            reason: "held".into()
        }
    );
}

/// The realistic handover: an operator ends the assignment from ANOTHER
/// connection while the run's (READ COMMITTED) transaction is open. The run's
/// next write in that same transaction is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn an_assignment_ended_elsewhere_refuses_the_open_runs_next_write(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    attach(&pool, ROLE, attached).await;
    let assignment = grant(&pool, ROLE, h, None).await;
    arm(&pool).await;

    let other = pool.clone();
    let (first, after) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, attached, &[h_group]).await;
        sqlx::query("BEGIN")
            .execute(&mut *conn)
            .await
            .expect("begin");
        let first = insert_claim(&mut *conn, attached, h_group).await;
        end_assignment(&other, assignment).await;
        let after = insert_claim(&mut *conn, attached, h_group).await;
        sqlx::query("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("rollback");
        unstamp(&mut conn).await;
        (conn, (first, after))
    })
    .await;
    assert!(first.is_ok(), "the write before the end lands: {first:?}");
    assert_rol01(
        &after,
        "the open run's write after the assignment was ended elsewhere",
    );
}

/// One restatement of `retired` (author `author`) by an `epigraph_app` session
/// stamped as `writer`.
async fn restate_as(
    pool: &PgPool,
    writer: Uuid,
    author: Uuid,
    group: Uuid,
    retired: Uuid,
) -> Result<Uuid, sqlx::Error> {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, writer, &[group]).await;
        let r = insert_successor(&mut *conn, author, group, retired).await;
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await
}

/// A restatement of a RETIRED claim inherits its author, and the attribution
/// check is relieved of ROL01 on that inherited author ONLY when the author
/// identity is itself retired (a retired operator link and no live one: it
/// can never run again, so naming it is its human's act) or the session is
/// privileged. Otherwise the inherited author is an attached agent that may
/// run again, and naming it after its role lapsed is a write presented as
/// that agent's in the gap: refused, whoever writes it. So, after the lapse:
/// * the attached agent restating its own retired claim is refused (the
///   writer arm);
/// * an UNATTACHED sibling of the same human restating it, author = the
///   attached agent, is refused (the inherited author arm);
/// * the human restating it is refused alike;
/// * CONTROL: the sibling restating a retired claim whose author is a
///   genuinely RETIRED identity attached to the same role lands;
/// * CONTROL: a privileged session restating the attached agent's claim lands;
/// * CONTROL: the human naming the agent on a FRESH claim is refused.
/// * CONTROL WHILE HELD: the sibling's and the human's restatements of the
///   attached agent's retired claims land (the refusals above are the gap,
///   not a rule against inherited authors).
///
/// Verified to fail: the author check in `epigraph_require_attributable`
/// skipped whenever `p_inherited` is true (the sibling's and the human's
/// restatements land).
#[sqlx::test(migrations = "../../migrations")]
async fn a_restatement_names_an_attached_author_only_while_held_unless_it_is_retired(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let sibling = agent_of(&pool, h, "sibling").await;
    let (gone, _) = fixture::seed_agent_with_group(&pool, "retired-curator").await;
    fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r = AgentRepository::link_retired_agent(&mut conn, gone, h).await;
        (conn, r)
    })
    .await
    .expect("a retired link");
    attach(&pool, ROLE, attached).await;
    attach(&pool, ROLE, gone).await;
    // The retired identity's claim, written before arming (once armed, its
    // retired link binds it to no human, so even the privileged pool's fresh
    // claim is refused OPL01).
    let gone_claim = insert_claim(&pool, gone, h_group)
        .await
        .expect("the retired identity's claim (unarmed setup)");
    let assignment = grant(&pool, ROLE, h, None).await;
    arm(&pool).await;

    let mut retired = Vec::new();
    for _ in 0..6 {
        retired.push(
            write_as(&pool, attached, attached, h_group)
                .await
                .expect("written while held"),
        );
    }
    for id in retired.iter().chain(std::iter::once(&gone_claim)) {
        sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("retire the predecessor (privileged setup)");
    }
    restate_as(&pool, sibling, attached, h_group, retired[4])
        .await
        .expect("CONTROL while held: the sibling restates the attached agent's claim");
    restate_as(&pool, h, attached, h_group, retired[5])
        .await
        .expect("CONTROL while held: the human restates the attached agent's claim");
    end_assignment(&pool, assignment).await;

    assert_rol01(
        &restate_as(&pool, attached, attached, h_group, retired[0]).await,
        "the attached agent restating its retired claim after the lapse",
    );
    assert_rol01(
        &restate_as(&pool, sibling, attached, h_group, retired[1]).await,
        "an unattached sibling restating the attached agent's claim after the lapse",
    );
    assert_rol01(
        &restate_as(&pool, h, attached, h_group, retired[2]).await,
        "the human restating the attached agent's claim after the lapse",
    );
    restate_as(&pool, sibling, gone, h_group, gone_claim)
        .await
        .expect("CONTROL: a retired identity's claim is restated in the gap");
    insert_successor(&pool, attached, h_group, retired[3])
        .await
        .expect("CONTROL: a privileged session restates the attached agent's claim");
    assert_rol01(
        &write_as(&pool, h, attached, h_group).await,
        "CONTROL: the human naming the agent on a fresh claim in the gap",
    );
}

/// An attached agent whose link is not LIVE has no human to hold the role,
/// so it may not run, even while the human it was once linked to holds the
/// role. CONTROL: a live-linked agent attached to the same role may run.
#[sqlx::test(migrations = "../../migrations")]
async fn a_role_agent_without_a_live_link_may_not_run(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let (retired, _) = fixture::seed_agent_with_group(&pool, "retired-curator").await;
    fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r = AgentRepository::link_retired_agent(&mut conn, retired, h).await;
        (conn, r)
    })
    .await
    .expect("a retired link");
    let live = agent_of(&pool, h, "live-curator").await;
    attach(&pool, ROLE, retired).await;
    attach(&pool, ROLE, live).await;
    grant(&pool, ROLE, h, None).await;

    for caller in ["epigraph_app", ATTESTOR] {
        let answer = may_run_as(&pool, caller, retired).await.expect(caller);
        assert!(
            !answer.may_run && answer.holder.is_none() && answer.role.as_deref() == Some(ROLE),
            "{caller}: a retired-linked attached agent: {answer:?}"
        );
        assert_eq!(
            may_run_as(&pool, caller, live).await.expect(caller),
            MayRun {
                may_run: true,
                role: Some(ROLE.into()),
                holder: Some(h),
                reason: "held".into()
            },
            "{caller}: CONTROL, the live-linked agent"
        );
    }
}

/// Seconds until `valid_to` of `table` row `id` by the DATABASE's clock (a
/// test host's clock may step backward).
async fn seconds_left(pool: &PgPool, table: &str, id: Uuid) -> f64 {
    sqlx::query_scalar(&format!(
        "SELECT GREATEST(extract(epoch FROM valid_to - clock_timestamp()), 0)::float8 \
           FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("seconds left")
}

/// A BOUNDED attachment refuses only inside its window: in a gap the agent is
/// refused while the attachment is live, and writes (and may run, as
/// unattached) once its `valid_to` has passed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bounded_attachment_frees_the_agent_when_it_ends(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let row = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let id: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_attach_agent_to_role($1, $2, now() - interval '5 seconds', \
                    now() + interval '6 seconds', 'bounded')",
        )
        .bind(ROLE)
        .bind(attached)
        .fetch_one(&mut *conn)
        .await
        .expect("a bounded attachment");
        (conn, id)
    })
    .await;
    arm(&pool).await;

    assert_rol01(
        &write_as(&pool, attached, attached, h_group).await,
        "inside a bounded attachment's window, in a gap",
    );
    let left = seconds_left(&pool, "role_agents", row).await;
    tokio::time::sleep(std::time::Duration::from_secs_f64(left + 1.5)).await;
    write_as(&pool, attached, attached, h_group)
        .await
        .expect("after the attachment ends the agent is unattached and writes");
    assert_eq!(
        may_run_as(&pool, "epigraph_app", attached)
            .await
            .expect("ask")
            .reason,
        "unattached"
    );
}

/// The succession copy keeps the parent's window: a bounded parent row's
/// `valid_to`, and a not-yet-started parent row's own `valid_from` (a live
/// row starts at the registration instead).
#[sqlx::test(migrations = "../../migrations")]
async fn a_succession_copy_keeps_the_parents_window(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    seed_role(&pool, OTHER_ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let parent = register(&pool, &random32(), None, "g-166-window").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        AgentRepository::link_operator(&mut conn, parent, h)
            .await
            .expect("link the parent");
    }
    fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        for (role, from, to) in [
            (
                ROLE,
                "now() - interval '5 seconds'",
                "now() + interval '1 hour'",
            ),
            (
                OTHER_ROLE,
                "now() + interval '1 hour'",
                "now() + interval '2 hours'",
            ),
        ] {
            sqlx::query(&format!(
                "SELECT public.epigraph_attach_agent_to_role($1, $2, {from}, {to}, 'window')"
            ))
            .bind(role)
            .bind(parent)
            .fetch_one(&mut *conn)
            .await
            .expect("attach with a window");
        }
        (conn, ())
    })
    .await;
    let child = register(&pool, &random32(), Some(parent), "g-166-window").await;

    // (role, same valid_to, same valid_from, starts no earlier than the parent)
    let rows: Vec<(String, bool, bool, bool)> = sqlx::query_as(
        "SELECT c.role, c.valid_to IS NOT DISTINCT FROM p.valid_to, \
                c.valid_from = p.valid_from, c.valid_from >= p.valid_from \
           FROM role_agents c JOIN role_agents p ON p.id = c.inherited_from \
          WHERE c.agent_id = $1 ORDER BY c.role",
    )
    .bind(child)
    .fetch_all(&pool)
    .await
    .expect("copies");
    assert_eq!(
        rows,
        vec![
            (ROLE.to_string(), true, false, true),
            (OTHER_ROLE.to_string(), true, true, true),
        ],
        "a live row is copied from the registration to the parent's end; a future \
         row keeps its own start and end"
    );
}

/// Attach `agent` to `role` from `from` to `to` (SQL expressions), through the
/// maintenance definer.
async fn attach_window(pool: &PgPool, role: &str, agent: Uuid, from: &str, to: &str) -> Uuid {
    let role = role.to_string();
    let sql =
        format!("SELECT public.epigraph_attach_agent_to_role($1, $2, {from}, {to}, 'test window')");
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let id: Uuid = sqlx::query_scalar(&sql)
            .bind(&role)
            .bind(agent)
            .fetch_one(&mut *conn)
            .await
            .expect("the maintenance role attaches with a window");
        (conn, id)
    })
    .await
}

/// What of `parent_row`'s window, from now on, `agent`'s un-detached
/// attachments to the same role leave UNCOVERED (`{}` when none), and how many
/// of those attachments name `parent_row` in `inherited_from`.
async fn uncovered_by(pool: &PgPool, parent_row: Uuid, agent: Uuid) -> (String, i64) {
    sqlx::query_as(
        "SELECT (tstzmultirange(tstzrange(GREATEST(now(), p.valid_from), p.valid_to)) \
                 - COALESCE((SELECT range_agg(tstzrange(c.valid_from, c.valid_to)) \
                               FROM role_agents c \
                              WHERE c.agent_id = $2 AND c.role = p.role \
                                AND c.detached_at IS NULL), \
                            '{}'::tstzmultirange))::text, \
                (SELECT count(*) FROM role_agents c \
                  WHERE c.agent_id = $2 AND c.inherited_from = p.id) \
           FROM role_agents p WHERE p.id = $1",
    )
    .bind(parent_row)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("coverage")
}

/// The succession copy covers the parent's WHOLE window: a child that already
/// holds its own attachment to the role for a short stretch INSIDE the
/// parent's window inherits every part of the parent's window that stretch
/// leaves uncovered (one row per gap: here before and after it), so its own
/// short row never ends its coverage early. CONTROL: a repeat registration
/// copies nothing more.
///
/// Verified to fail: the copy skipping a parent row whenever the child has
/// ANY overlapping row (the child keeps only its own hour, and is
/// unattached, so unconstrained, for the rest of the parent's window).
#[sqlx::test(migrations = "../../migrations")]
async fn a_succession_copy_fills_every_gap_in_the_childs_own_window(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let parent = register(&pool, &random32(), None, "g-166-gaps").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        AgentRepository::link_operator(&mut conn, parent, h)
            .await
            .expect("link the parent");
    }
    let child_key = random32();
    let child = register(&pool, &child_key, None, "g-166-gaps").await;
    let parent_row = attach(&pool, ROLE, parent).await;
    attach_window(
        &pool,
        ROLE,
        child,
        "now() + interval '1 hour'",
        "now() + interval '2 hours'",
    )
    .await;

    assert_eq!(
        register(&pool, &child_key, Some(parent), "g-166-gaps").await,
        child
    );
    assert_eq!(
        uncovered_by(&pool, parent_row, child).await,
        ("{}".to_string(), 2),
        "the child's own hour leaves two gaps in the parent's window; both are copied"
    );
    register(&pool, &child_key, Some(parent), "g-166-gaps").await;
    assert_eq!(
        uncovered_by(&pool, parent_row, child).await.1,
        2,
        "CONTROL: a repeat registration copies nothing more"
    );
}

/// Attaching an identity attaches its registered successors over the WHOLE
/// attached window, under the same rule as the succession copy: a successor
/// that already holds its own short attachment to the role inside that window
/// is attached for every part of the window its row leaves uncovered.
///
/// Verified to fail: the lineage copy skipping a successor whenever it has
/// ANY overlapping row.
#[sqlx::test(migrations = "../../migrations")]
async fn attaching_an_identity_fills_every_gap_in_a_successors_own_window(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let parent = register(&pool, &random32(), None, "g-166-lineage-gaps").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        AgentRepository::link_operator(&mut conn, parent, h)
            .await
            .expect("link the parent");
    }
    let child = register(&pool, &random32(), Some(parent), "g-166-lineage-gaps").await;
    attach_window(
        &pool,
        ROLE,
        child,
        "now() + interval '1 hour'",
        "now() + interval '2 hours'",
    )
    .await;

    let parent_row = attach(&pool, ROLE, parent).await;
    assert_eq!(
        uncovered_by(&pool, parent_row, child).await,
        ("{}".to_string(), 2),
        "the successor's own hour leaves two gaps in the attached window; both are attached"
    );
}

/// The registration audit row of `agent` that names `parent`:
/// (`role_attachments_copied`, `role_attachments_shared`). Selected by the
/// parent it names, never by `created_at` (a host whose clock steps backward
/// can stamp the later of two registrations earlier).
async fn registration_audit(
    pool: &PgPool,
    agent: Uuid,
    parent: Uuid,
) -> (Option<i64>, Option<String>) {
    sqlx::query_as(
        "SELECT (details ->> 'role_attachments_copied')::bigint, \
                details ->> 'role_attachments_shared' \
           FROM security_events \
          WHERE event_type = 'agent.identity_registered' AND agent_id = $1 \
            AND details ->> 'parent_agent_id' = $2::text",
    )
    .bind(agent)
    .bind(parent)
    .fetch_one(pool)
    .await
    .expect("one registration audit row naming the parent")
}

/// Link `agent` to `operator` on the privileged pool (a test fixture step).
async fn link(pool: &PgPool, agent: Uuid, operator: Uuid) {
    let mut conn = pool.acquire().await.expect("acquire");
    AgentRepository::link_operator(&mut conn, agent, operator)
        .await
        .expect("link");
}

/// A SHARED successor (an identity that already runs in another group
/// folder) inherits its parent's role attachment like any other successor:
/// an attachment only ever refuses, so skipping it would leave a linked,
/// write-capable identity outside the role's restriction (the succession
/// escape the copy exists to close). The cost, accepted, is that the shared
/// identity is dormant in EVERY group it runs in while the role has no
/// holder; the registration's audit row FLAGS it
/// (`role_attachments_shared = shared_identity`) so the host alerts every
/// affected group.
/// * The shared successor is attached, refused ROL01 in the gap, and writes
///   once its human holds the role.
/// * A repeat registration copies nothing and writes no second flag.
/// * CONTROL: an unshared successor of the same parent is copied and carries
///   no flag.
#[sqlx::test(migrations = "../../migrations")]
async fn a_shared_successor_inherits_the_attachment_and_the_audit_flags_it(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let parent = register(&pool, &random32(), None, "g-166-own").await;
    link(&pool, parent, h).await;
    let parent_row = attach(&pool, ROLE, parent).await;

    let shared_key = random32();
    let shared = register(&pool, &shared_key, None, "g-166-elsewhere").await;
    link(&pool, shared, h).await;
    assert_eq!(
        register(&pool, &shared_key, Some(parent), "g-166-own").await,
        shared
    );
    assert_eq!(
        live_attachments(&pool, shared).await,
        vec![(ROLE.to_string(), Some(parent_row))],
        "a shared successor inherits the parent's attachment"
    );
    assert_eq!(
        registration_audit(&pool, shared, parent).await,
        (Some(1), Some("shared_identity".to_string())),
        "the registration flags the shared identity it attached"
    );
    let flags = |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM security_events WHERE agent_id = $1 \
                AND details ->> 'role_attachments_shared' = 'shared_identity'",
        )
        .bind(shared)
        .fetch_one(&pool)
        .await
        .expect("count")
    };
    let before = flags(pool.clone()).await;
    register(&pool, &shared_key, Some(parent), "g-166-own").await;
    assert_eq!(
        (
            before,
            flags(pool.clone()).await,
            live_attachments(&pool, shared).await.len()
        ),
        (1, 1, 1),
        "a repeat registration copies nothing and flags nothing new"
    );

    arm(&pool).await;
    assert_rol01(
        &write_as(&pool, shared, shared, h_group).await,
        "the shared successor in a gap",
    );
    grant(&pool, ROLE, h, None).await;
    write_as(&pool, shared, shared, h_group)
        .await
        .expect("the shared successor writes while its human holds the role");

    let own = register(&pool, &random32(), Some(parent), "g-166-own").await;
    assert_eq!(
        live_attachments(&pool, own).await,
        vec![(ROLE.to_string(), Some(parent_row))],
        "CONTROL: an unshared successor is copied"
    );
    assert_eq!(
        registration_audit(&pool, own, parent).await,
        (Some(1), None),
        "CONTROL: an unshared successor carries no flag"
    );
}

/// The `platform.role_agent_copied_shared` events naming `agent`:
/// (role, reason, attachment the copy came from).
async fn shared_copy_events(pool: &PgPool, agent: Uuid) -> Vec<(String, String, Uuid)> {
    sqlx::query_as(
        "SELECT details ->> 'role', details ->> 'reason', \
                (details ->> 'attachment_id')::uuid \
           FROM security_events \
          WHERE event_type = 'platform.role_agent_copied_shared' AND agent_id = $1 \
          ORDER BY created_at, id",
    )
    .bind(agent)
    .fetch_all(pool)
    .await
    .expect("shared-copy events")
}

/// The lineage follow obeys the same rule: attaching an identity attaches
/// EVERY registered successor down its lineage, a shared one included, and
/// flags each shared one with exactly ONE `platform.role_agent_copied_shared`
/// event naming the role, the attachment and `shared_identity`, however deep
/// it sits (the copies' own firings write no second event).
/// * A shared direct successor, and a shared GRANDCHILD under an unshared
///   successor, are attached, each flagged once; the shared one is refused
///   ROL01 in the gap and writes once its human holds the role.
/// * The grandchild's copy names its parent's copy, not the attached row
///   (195: the follow chains its copies); its flag still names the attach.
/// * CONTROL: the unshared successor is attached and carries no flag.
#[sqlx::test(migrations = "../../migrations")]
async fn attaching_an_identity_attaches_a_shared_successor_and_flags_it_once(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let parent = register(&pool, &random32(), None, "g-166-ln-own").await;
    link(&pool, parent, h).await;
    let shared_key = random32();
    let shared = register(&pool, &shared_key, Some(parent), "g-166-ln-own").await;
    assert_eq!(
        register(&pool, &shared_key, None, "g-166-ln-elsewhere").await,
        shared
    );
    let own = register(&pool, &random32(), Some(parent), "g-166-ln-own").await;
    let grand_key = random32();
    let grand = register(&pool, &grand_key, Some(own), "g-166-ln-own").await;
    assert_eq!(
        register(&pool, &grand_key, None, "g-166-ln-elsewhere-2").await,
        grand
    );

    let row = attach(&pool, ROLE, parent).await;
    for (who, what) in [
        (shared, "the shared successor"),
        (own, "the unshared successor"),
    ] {
        assert_eq!(
            live_attachments(&pool, who).await,
            vec![(ROLE.to_string(), Some(row))],
            "{what} is attached with its ancestor"
        );
    }
    // 195: the follow CHAINS its copies, so the grandchild's copy names the
    // copy of the identity it succeeded, not the ancestor's row past it.
    let own_copy: Uuid = sqlx::query_scalar(
        "SELECT id FROM role_agents WHERE agent_id = $1 AND role = $2 AND detached_at IS NULL",
    )
    .bind(own)
    .bind(ROLE)
    .fetch_one(&pool)
    .await
    .expect("own's copy");
    assert_eq!(
        live_attachments(&pool, grand).await,
        vec![(ROLE.to_string(), Some(own_copy))],
        "the shared grandchild is attached through its parent's copy"
    );
    let flagged = vec![(ROLE.to_string(), "shared_identity".to_string(), row)];
    assert_eq!(
        shared_copy_events(&pool, shared).await,
        flagged,
        "one event flags the shared successor"
    );
    assert_eq!(
        shared_copy_events(&pool, grand).await,
        flagged,
        "one event flags the shared grandchild, not one per ancestor row"
    );
    assert!(
        shared_copy_events(&pool, own).await.is_empty(),
        "CONTROL: the unshared successor carries no flag"
    );

    arm(&pool).await;
    assert_rol01(
        &write_as(&pool, shared, shared, h_group).await,
        "the shared successor in a gap",
    );
    grant(&pool, ROLE, h, None).await;
    write_as(&pool, shared, shared, h_group)
        .await
        .expect("the shared successor writes while its human holds the role");
}

/// The identity attestor runs the registration (whose succession copy writes
/// `role_agents` in a maintenance-owned definer frame) but cannot write the
/// table itself, nor call the attach / detach verbs.
#[sqlx::test(migrations = "../../migrations")]
async fn the_attestor_cannot_write_role_agents_directly(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let other = agent_of(&pool, h, "other").await;
    let row = attach(&pool, ROLE, attached).await;

    let (insert, update, delete, attach_fn, detach_fn) =
        fixture::as_role(&pool, ATTESTOR, |mut conn| async move {
            let insert = sqlx::query(
                "INSERT INTO role_agents (role, agent_id, reason) VALUES ($1, $2, 'forged')",
            )
            .bind(ROLE)
            .bind(other)
            .execute(&mut *conn)
            .await;
            let update = sqlx::query(
                "UPDATE role_agents SET detached_at = now(), detached_by = session_user, \
                        detach_reason = 'forged' WHERE id = $1",
            )
            .bind(row)
            .execute(&mut *conn)
            .await;
            let delete = sqlx::query("DELETE FROM role_agents WHERE id = $1")
                .bind(row)
                .execute(&mut *conn)
                .await;
            let attach_fn = sqlx::query(
                "SELECT public.epigraph_attach_agent_to_role($1, $2, NULL, NULL, 'forged')",
            )
            .bind(ROLE)
            .bind(other)
            .execute(&mut *conn)
            .await;
            let detach_fn =
                sqlx::query("SELECT public.epigraph_detach_agent_from_role($1, $2, 'forged')")
                    .bind(ROLE)
                    .bind(attached)
                    .execute(&mut *conn)
                    .await;
            (conn, (insert, update, delete, attach_fn, detach_fn))
        })
        .await;
    for (what, code) in [
        ("INSERT", code_of(&insert)),
        ("UPDATE", code_of(&update)),
        ("DELETE", code_of(&delete)),
        ("attach definer", code_of(&attach_fn)),
        ("detach definer", code_of(&detach_fn)),
    ] {
        assert_eq!(
            code.as_deref(),
            Some(INSUFFICIENT_PRIVILEGE),
            "the attestor's {what} on role_agents must be a permission denial"
        );
    }
    assert_eq!(
        live_attachments(&pool, attached).await,
        vec![(ROLE.to_string(), None)],
        "the refused writes changed nothing"
    );
    assert!(live_attachments(&pool, other).await.is_empty());
}

/// With NO principal stamped and the valve off (OPL01 relieved), the claims
/// trigger checks the author alone, and ROL01 still applies to it. CONTROL:
/// an unattached author on the same session writes.
#[sqlx::test(migrations = "../../migrations")]
async fn with_no_principal_and_the_valve_off_the_author_is_still_checked(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let plain = agent_of(&pool, h, "plain").await;
    attach(&pool, ROLE, attached).await;
    arm(&pool).await;

    let write = |author: Uuid| {
        let pool = pool.clone();
        async move {
            fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
                sqlx::query(
                    "SELECT set_config('epigraph.principal_id', '', false), \
                            set_config('epigraph.group_ids', $1, false), \
                            set_config('epigraph.writable_group_ids', $1, false), \
                            set_config('epigraph.operator_link_enforcement', 'off', false)",
                )
                .bind(h_group.to_string())
                .execute(&mut *conn)
                .await
                .expect("no principal, valve off");
                let r = insert_claim(&mut *conn, author, h_group).await;
                sqlx::query("SELECT set_config('epigraph.operator_link_enforcement', '', false)")
                    .execute(&mut *conn)
                    .await
                    .expect("valve reset");
                unstamp(&mut conn).await;
                (conn, r)
            })
            .await
        }
    };
    assert_rol01(
        &write(attached).await,
        "an attached author with no principal and the valve off",
    );
    write(plain)
        .await
        .expect("CONTROL: an unattached author on the same session writes");
}

// ─────────────────────────────────────────────────────────────────────────────
// Every write a run makes, not only a claim insert
// ─────────────────────────────────────────────────────────────────────────────

/// What a write class writes against.
#[derive(Clone, Copy, Debug)]
enum Target {
    /// A claim authored by the writer.
    Claim,
    /// An evidence row on a claim authored by the writer.
    Evidence,
    /// An edge between two claims authored by the writer, owned by its group.
    Edge,
    /// A mass function on a claim authored by the writer.
    MassFunction,
    /// The writer's own agent row.
    Agent,
}

/// One class of write: `$1` is the target row, `$2` the writing agent. Every
/// statement touches exactly one row when it is admitted.
struct WriteClass {
    what: &'static str,
    target: Target,
    sql: &'static str,
}

const PROBE_FRAME: &str = "rol01-probe-frame";

const WRITE_CLASSES: &[WriteClass] = &[
    WriteClass {
        what: "claim content UPDATE",
        target: Target::Claim,
        sql: "UPDATE claims SET content = content || ' (edited)' \
               WHERE id = $1 AND $2::uuid IS NOT NULL",
    },
    WriteClass {
        what: "claim truth_value UPDATE",
        target: Target::Claim,
        sql: "UPDATE claims SET truth_value = 0.9 WHERE id = $1 AND $2::uuid IS NOT NULL",
    },
    WriteClass {
        what: "claim labels UPDATE",
        target: Target::Claim,
        sql: "UPDATE claims SET labels = array_append(COALESCE(labels, '{}'), 'after-the-end') \
               WHERE id = $1 AND $2::uuid IS NOT NULL",
    },
    WriteClass {
        what: "claim properties UPDATE",
        target: Target::Claim,
        sql:
            "UPDATE claims SET properties = COALESCE(properties, '{}'::jsonb) || '{\"probe\": 1}' \
               WHERE id = $1 AND $2::uuid IS NOT NULL",
    },
    WriteClass {
        what: "same-author claim retire (is_current = false)",
        target: Target::Claim,
        sql: "UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL \
               WHERE id = $1 AND $2::uuid IS NOT NULL",
    },
    WriteClass {
        what: "claim DELETE",
        target: Target::Claim,
        sql: "DELETE FROM claims WHERE id = $1 AND $2::uuid IS NOT NULL",
    },
    WriteClass {
        what: "evidence INSERT",
        target: Target::Claim,
        sql:
            "INSERT INTO evidence (claim_id, evidence_type, content_hash) \
              SELECT $1, 'observation', \
                     decode(md5($2::text || clock_timestamp()::text) || md5(random()::text), 'hex')",
    },
    WriteClass {
        what: "evidence UPDATE",
        target: Target::Evidence,
        sql: "UPDATE evidence SET raw_content = 'edited' WHERE id = $1 AND $2::uuid IS NOT NULL",
    },
    WriteClass {
        what: "edge INSERT",
        target: Target::Claim,
        sql: "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
              SELECT $1, 'claim', c.id, 'claim', 'supports' FROM claims c \
               WHERE c.agent_id = $2 AND c.id <> $1 ORDER BY c.id LIMIT 1",
    },
    WriteClass {
        what: "edge UPDATE",
        target: Target::Edge,
        sql: "UPDATE edges SET properties = properties || '{\"probe\": 1}' \
               WHERE id = $1 AND $2::uuid IS NOT NULL",
    },
    WriteClass {
        what: "edge DELETE",
        target: Target::Edge,
        sql: "DELETE FROM edges WHERE id = $1 AND $2::uuid IS NOT NULL",
    },
    WriteClass {
        what: "mass function INSERT",
        target: Target::Claim,
        sql: "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
              SELECT $1, f.id, $2, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb FROM frames f \
               WHERE f.name = 'rol01-probe-frame'",
    },
    WriteClass {
        what: "mass function UPDATE",
        target: Target::MassFunction,
        sql: "UPDATE mass_functions SET masses = '{\"0\": 0.7, \"0,1\": 0.3}'::jsonb \
               WHERE id = $1 AND $2::uuid IS NOT NULL",
    },
    WriteClass {
        what: "agent profile UPDATE",
        target: Target::Agent,
        sql: "UPDATE agents SET display_name = 'renamed after the end' \
               WHERE id = $1 AND $2::uuid IS NOT NULL",
    },
];

/// The probe frame the mass-function classes name (privileged setup).
async fn seed_probe_frame(pool: &PgPool) {
    sqlx::query(
        "INSERT INTO frames (name, hypotheses, visibility, owner_group_id) \
         VALUES ($1, ARRAY['h0', 'h1'], 'public', $2)",
    )
    .bind(PROBE_FRAME)
    .bind(fixture::world_group(pool).await)
    .execute(pool)
    .await
    .expect("probe frame");
}

/// A fresh target of `target`'s kind owned by `author`, written on the
/// privileged pool (so the target exists whatever the rule says).
async fn prepare_target(pool: &PgPool, target: Target, author: Uuid, group: Uuid) -> Uuid {
    let claim = || async {
        insert_claim(pool, author, group)
            .await
            .expect("target claim")
    };
    match target {
        Target::Claim => claim().await,
        Target::Evidence => fixture::seed_evidence(pool, claim().await, "document").await,
        // Owned by the writer's group, as the application role writes it (an
        // edge written on the privileged pool is world-owned, administrative).
        Target::Edge => {
            fixture::seed_edge_owned_by(pool, claim().await, claim().await, "public", group).await
        }
        Target::MassFunction => sqlx::query_scalar(
            "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
             SELECT $1, f.id, $2, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb FROM frames f \
              WHERE f.name = 'rol01-probe-frame' RETURNING id",
        )
        .bind(claim().await)
        .bind(author)
        .fetch_one(pool)
        .await
        .expect("target mass function"),
        Target::Agent => author,
    }
}

/// `class` against `target`, on an `epigraph_app` connection stamped as `who`.
async fn write_class(
    pool: &PgPool,
    who: Uuid,
    group: Uuid,
    class: &WriteClass,
    target: Uuid,
) -> Result<u64, sqlx::Error> {
    let sql = class.sql;
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, who, &[group]).await;
        let r = sqlx::query(sql)
            .bind(target)
            .bind(who)
            .execute(&mut *conn)
            .await
            .map(|r| r.rows_affected());
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await
}

/// THE RULING, WHOLE: "a run in progress finishes, but every write it makes
/// after the assignment ends is refused". Every class of write an attached
/// agent's session makes (claim UPDATEs of any column, a same-author retire,
/// a claim DELETE, evidence, edges, mass functions, and its own agent row) is
/// refused ROL01 once its holder's assignment has ended.
/// * POSITIVE CONTROL, each class: the same agent's write before the end
///   lands (one row), so the refusal is the rule, not row security or a
///   missing grant.
/// * UNATTACHED CONTROL, each class: an unattached agent of the same human
///   makes the same write on its own row after the end, and it lands.
///
/// Verified to fail: without the shared write check, after the end all
/// fourteen classes are admitted (the claims trigger checks only an insert, a
/// re-open and a re-attribution).
#[sqlx::test(migrations = "../../migrations")]
async fn every_write_class_is_refused_after_the_end_and_allowed_before_it(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    seed_probe_frame(&pool).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let plain = agent_of(&pool, h, "plain").await;
    attach(&pool, ROLE, attached).await;
    let assignment = grant(&pool, ROLE, h, None).await;
    arm(&pool).await;

    let mut targets = Vec::new();
    for class in WRITE_CLASSES {
        targets.push((
            prepare_target(&pool, class.target, attached, h_group).await,
            prepare_target(&pool, class.target, attached, h_group).await,
            prepare_target(&pool, class.target, plain, h_group).await,
        ));
    }

    for (class, (before, _, _)) in WRITE_CLASSES.iter().zip(&targets) {
        let r = write_class(&pool, attached, h_group, class, *before).await;
        assert_eq!(
            r.as_ref().ok(),
            Some(&1),
            "POSITIVE CONTROL: the held agent's {} before the end lands: {r:?}",
            class.what
        );
    }
    end_assignment(&pool, assignment).await;

    for (class, (_, _, own)) in WRITE_CLASSES.iter().zip(&targets) {
        let r = write_class(&pool, plain, h_group, class, *own).await;
        assert_eq!(
            r.as_ref().ok(),
            Some(&1),
            "UNATTACHED CONTROL: an unattached agent's {} after the end lands: {r:?}",
            class.what
        );
    }
    let mut admitted = Vec::new();
    for (class, (_, after, _)) in WRITE_CLASSES.iter().zip(&targets) {
        let r = write_class(&pool, attached, h_group, class, *after).await;
        if code_of(&r).as_deref() != Some(ROL01) {
            admitted.push(format!("{}: {r:?}", class.what));
        }
    }
    assert!(
        admitted.is_empty(),
        "after the end every write class must be refused ROL01; not refused: {admitted:#?}"
    );
}

const TRUTH_UPDATE: &str = "UPDATE claims SET truth_value = 0.9 WHERE id = $1";

/// [`TRUTH_UPDATE`] of `claim` on an `epigraph_app` connection stamped as
/// `who`, or, with `who = None`, carrying NO principal with the valve off
/// (so the unbound-writer refusal is relieved and only ROL01 can refuse).
async fn update_truth_as(
    pool: &PgPool,
    who: Option<Uuid>,
    group: Uuid,
    claim: Uuid,
) -> Result<u64, sqlx::Error> {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        match who {
            Some(w) => stamp(&mut conn, w, &[group]).await,
            None => {
                sqlx::query(
                    "SELECT set_config('epigraph.principal_id', '', false), \
                            set_config('epigraph.group_ids', $1, false), \
                            set_config('epigraph.writable_group_ids', $1, false), \
                            set_config('epigraph.operator_link_enforcement', 'off', false)",
                )
                .bind(group.to_string())
                .execute(&mut *conn)
                .await
                .expect("no principal, valve off");
            }
        }
        let r = sqlx::query(TRUTH_UPDATE)
            .bind(claim)
            .execute(&mut *conn)
            .await
            .map(|r| r.rows_affected());
        sqlx::query("SELECT set_config('epigraph.operator_link_enforcement', '', false)")
            .execute(&mut *conn)
            .await
            .expect("valve reset");
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await
}

/// NO AUTHOR ARM (434). After an attached agent's holder's assignment ends,
/// another principal's truth UPDATE of the agent's claim lands: its human,
/// and a session with no principal at all (valve off). The role-holder rule
/// stays on the acting agent: the agent's own UPDATE of its claim is refused
/// ROL01 (the statement arm).
/// * POSITIVE CONTROL: the human's same UPDATE before the end lands.
///
/// Verified to fail before 434: the row arm `claims_role_agent_author`
/// refused the human's and the no-principal session's rewrites ROL01.
#[sqlx::test(migrations = "../../migrations")]
async fn others_rewrite_an_attached_agents_claim_after_the_end(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    attach(&pool, ROLE, attached).await;
    let assignment = grant(&pool, ROLE, h, None).await;
    arm(&pool).await;
    let mut claims = Vec::new();
    for _ in 0..4 {
        claims.push(insert_claim(&pool, attached, h_group).await.expect("claim"));
    }

    assert_eq!(
        update_truth_as(&pool, Some(h), h_group, claims[0])
            .await
            .ok(),
        Some(1),
        "POSITIVE CONTROL: the human updates its attached agent's claim before the end"
    );
    end_assignment(&pool, assignment).await;

    for (who, claim, what) in [
        (Some(h), claims[1], "the human"),
        (None, claims[2], "a no-principal session"),
    ] {
        let r = update_truth_as(&pool, who, h_group, claim).await;
        assert_eq!(
            r.as_ref().ok(),
            Some(&1),
            "{what} rewrites the attached agent's claim after the end: {r:?}"
        );
    }
    assert_rol01(
        &update_truth_as(&pool, Some(attached), h_group, claims[3]).await,
        "the attached agent rewriting its own claim after the end",
    );
}

/// The DS belief cache on `claim` written by `epigraph_db`'s own
/// `MassFunctionRepository::update_claim_belief` (the write every evidence
/// submission makes on its claim), on an `epigraph_app` connection stamped as
/// `who`.
async fn refresh_belief_cache_as(
    pool: &PgPool,
    who: Uuid,
    group: Uuid,
    claim: Uuid,
) -> Result<bool, epigraph_db::DbError> {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, who, &[group]).await;
        let r = epigraph_db::MassFunctionRepository::update_claim_belief(
            &mut *conn,
            claim,
            epigraph_db::CachedBelief {
                belief: 0.4,
                plausibility: 0.8,
                mass_on_empty: 0.0,
                pignistic_prob: Some(0.6),
                mass_on_missing: 0.0,
                open_world_mass: 0.0,
                belief_frame_id: None,
            },
        )
        .await;
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await
}

/// DERIVED CACHES IN A GAP. In a role's gap another principal refreshes the
/// derived caches on an attached agent's claim (the DS belief cache every
/// evidence submission writes in its transaction), and, with no author arm
/// since 434, also changes what the claim says in the same statement; the
/// attached agent's OWN refresh is refused ROL01 (it is the principal).
/// * After the end, the human's belief-cache refresh of the attached agent's
///   claim (the real repository write) lands.
/// * The attached agent's own refresh is refused.
/// * A human statement that changes the cache AND an authored column lands.
///
/// Verified to fail before 434: the row arm refused the human's mixed
/// statement ROL01.
#[sqlx::test(migrations = "../../migrations")]
async fn others_refresh_an_attached_agents_derived_caches_in_its_gap(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    attach(&pool, ROLE, attached).await;
    let assignment = grant(&pool, ROLE, h, None).await;
    arm(&pool).await;
    let claim = insert_claim(&pool, attached, h_group).await.expect("claim");
    end_assignment(&pool, assignment).await;

    let by_human = refresh_belief_cache_as(&pool, h, h_group, claim).await;
    assert!(
        matches!(by_human, Ok(true)),
        "the human's belief-cache refresh of the attached agent's claim lands: {by_human:?}"
    );
    let by_agent = refresh_belief_cache_as(&pool, attached, h_group, claim).await;
    assert!(
        matches!(
            by_agent,
            Err(epigraph_db::DbError::RoleHolderRequired { .. })
        ),
        "the attached agent's own refresh after the end: {by_agent:?}"
    );
    let mixed = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, h, &[h_group]).await;
        let r = sqlx::query(
            "UPDATE claims SET belief = 0.3, content = content || ' (edited)' WHERE id = $1",
        )
        .bind(claim)
        .execute(&mut *conn)
        .await
        .map(|r| r.rows_affected());
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await;
    assert_eq!(
        mixed.as_ref().ok(),
        Some(&1),
        "the human changes the cache and the content of the attached agent's claim: {mixed:?}"
    );
}

/// The write check is keyed on ARMING, like OPL02 and the claims path's
/// ROL01, and spares a PRIVILEGED session (the maintenance role: the custodial
/// path), whatever principal it stamps. In a gap, an attached agent:
/// * CONTROL, unarmed: updates its claim and writes evidence;
/// * armed: is refused ROL01 on both;
/// * CONTROL, a maintenance session stamped as the same agent: updates it.
///
/// Verified to fail: without the write check the armed UPDATE lands.
#[sqlx::test(migrations = "../../migrations")]
async fn the_write_check_is_keyed_on_arming_and_spares_a_privileged_session(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    attach(&pool, ROLE, attached).await;
    let evidence_insert = WRITE_CLASSES
        .iter()
        .find(|c| c.what == "evidence INSERT")
        .expect("the evidence class");
    let mut claims = Vec::new();
    for _ in 0..4 {
        claims.push(insert_claim(&pool, attached, h_group).await.expect("claim"));
    }

    assert_eq!(
        update_truth_as(&pool, Some(attached), h_group, claims[0])
            .await
            .ok(),
        Some(1),
        "CONTROL: an unarmed database refuses no update in a gap"
    );
    assert_eq!(
        write_class(&pool, attached, h_group, evidence_insert, claims[0])
            .await
            .ok(),
        Some(1),
        "CONTROL: an unarmed database refuses no evidence in a gap"
    );
    arm(&pool).await;
    assert_rol01(
        &update_truth_as(&pool, Some(attached), h_group, claims[1]).await,
        "armed: the attached agent's update in a gap",
    );
    assert_rol01(
        &write_class(&pool, attached, h_group, evidence_insert, claims[2]).await,
        "armed: the attached agent's evidence in a gap",
    );
    let privileged = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        stamp(&mut conn, attached, &[h_group]).await;
        let r = sqlx::query(TRUTH_UPDATE)
            .bind(claims[3])
            .execute(&mut *conn)
            .await
            .map(|r| r.rows_affected());
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await;
    assert_eq!(
        privileged.ok(),
        Some(1),
        "CONTROL: a maintenance session stamped as the agent updates in a gap"
    );
}

/// The (table, operation) pairs the application role can write that carry NO
/// role-holder write check, each with the concrete harm the check would do
/// there. Exact: an entry must name an app-writable table whose trigger does
/// not cover that operation.
const WRITE_CHECK_EXEMPT: &[(&str, &str, &str)] = &[(
    "security_events",
    "INSERT",
    "an actor never suppresses its own audit record (077; 123 section 4): an attached agent's \
     own audit row in its gap must land. The rows are immutable (082) and the `platform.` \
     prefix is reserved (123), so the INSERT opens no other write; UPDATE, DELETE and \
     TRUNCATE stay checked",
)];

/// tgtype bit of a trigger operation.
fn op_bit(op: &str) -> i32 {
    match op {
        "INSERT" => 4,
        "DELETE" => 8,
        "UPDATE" => 16,
        "TRUNCATE" => 32,
        other => panic!("unknown trigger operation {other}"),
    }
}

/// THE COVERAGE RATCHET. Every public table the application role can INSERT,
/// UPDATE or DELETE (at table or column level) carries the shared role-holder
/// write check as a BEFORE ... FOR EACH STATEMENT trigger on INSERT, UPDATE,
/// DELETE and TRUNCATE, except an operation [`WRITE_CHECK_EXEMPT`] names with
/// its reason; and NO table carries it as a ROW trigger (434 dropped the
/// claims author arm: the check is on the acting principal, never on a row's
/// author). So a table a later migration hands the application role is
/// refused here until it is covered or its exemption is argued, and a row arm
/// re-added without a ruling is refused too.
///
/// Verified to fail: without the triggers every app-writable table but the
/// exempt one is reported uncovered.
#[sqlx::test(migrations = "../../migrations")]
async fn every_table_the_app_role_writes_carries_the_role_holder_write_check(pool: PgPool) {
    let writable: std::collections::BTreeSet<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') \
            AND (has_table_privilege('epigraph_app', c.oid, 'INSERT') \
                 OR has_table_privilege('epigraph_app', c.oid, 'UPDATE') \
                 OR has_table_privilege('epigraph_app', c.oid, 'DELETE') \
                 OR EXISTS (SELECT 1 FROM pg_attribute a \
                             WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped \
                               AND (has_column_privilege('epigraph_app', c.oid, a.attnum, \
                                                         'INSERT') \
                                    OR has_column_privilege('epigraph_app', c.oid, a.attnum, \
                                                            'UPDATE'))))",
    )
    .fetch_all(&pool)
    .await
    .expect("app-writable tables")
    .into_iter()
    .collect();
    // tgtype bits: ROW 1, BEFORE 2, INSERT 4, DELETE 8, UPDATE 16,
    // TRUNCATE 32. The operations each table's BEFORE ... FOR EACH STATEMENT
    // write-check triggers cover, OR-ed.
    let covered: std::collections::BTreeMap<String, i32> = sqlx::query_as::<_, (String, i32)>(
        "SELECT t.tgrelid::regclass::text, bit_or(t.tgtype::int & 60) FROM pg_trigger t \
          WHERE NOT t.tgisinternal AND t.tgenabled <> 'D' \
            AND t.tgfoid = 'public.epigraph_role_agent_write_check()'::regprocedure \
            AND (t.tgtype & 1) = 0 AND (t.tgtype & 2) = 2 \
          GROUP BY 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|(t, bits)| (t.trim_start_matches("public.").to_string(), bits))
    .collect();
    let exempt_bits = |table: &str| -> i32 {
        WRITE_CHECK_EXEMPT
            .iter()
            .filter(|(t, _, _)| *t == table)
            .map(|(_, op, _)| op_bit(op))
            .sum()
    };

    let uncovered: Vec<String> = writable
        .iter()
        .filter_map(|t| {
            let required = 60 & !exempt_bits(t);
            let bits = covered.get(t).copied().unwrap_or(0);
            (bits & required != required).then(|| format!("{t} (covers {bits}, needs {required})"))
        })
        .collect();
    assert!(
        uncovered.is_empty(),
        "app-writable tables whose role-holder write check misses an operation (INSERT 4, \
         DELETE 8, UPDATE 16, TRUNCATE 32) with no exemption: {uncovered:?}"
    );
    let stale: Vec<String> = WRITE_CHECK_EXEMPT
        .iter()
        .filter(|(t, op, _)| {
            !writable.contains(*t) || covered.get(*t).copied().unwrap_or(0) & op_bit(op) != 0
        })
        .map(|(t, op, _)| format!("{t} {op}"))
        .collect();
    assert!(
        stale.is_empty(),
        "exemptions that no longer apply (not app-writable, or checked after all): {stale:?}"
    );
    let row_arms: Vec<String> = sqlx::query_scalar(
        "SELECT t.tgrelid::regclass::text || '.' || t.tgname FROM pg_trigger t \
          WHERE NOT t.tgisinternal \
            AND t.tgfoid = to_regprocedure('public.epigraph_role_agent_write_check()') \
            AND (t.tgtype & 1) = 1 \
          ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("row arms");
    assert!(
        row_arms.is_empty(),
        "the role-holder write check runs on the acting principal only; no ROW trigger may \
         execute it (434): {row_arms:?}"
    );
}

/// Attach `agent` to `role` through the maintenance definer, returning the
/// result instead of expecting success.
async fn try_attach(pool: &PgPool, role: &str, agent: Uuid) -> Result<Uuid, sqlx::Error> {
    let role = role.to_string();
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = sqlx::query_scalar(
            "SELECT public.epigraph_attach_agent_to_role($1, $2, now() - interval '5 seconds', \
                                                         NULL, 'test attach')",
        )
        .bind(&role)
        .bind(agent)
        .fetch_one(&mut *conn)
        .await;
        (conn, r)
    })
    .await
}

/// The host's first registration of an EXISTING agent row (adoption by its
/// own public key), on the attestor's session.
async fn try_adopt(pool: &PgPool, agent: Uuid) -> Result<Uuid, sqlx::Error> {
    let key: Vec<u8> = sqlx::query_scalar("SELECT public_key FROM agents WHERE id = $1")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("key");
    let hash = blake3::hash(&key).to_hex().to_string();
    fixture::as_role(pool, ATTESTOR, |mut conn| async move {
        let r = sqlx::query_scalar(
            "SELECT agent_id FROM public.epigraph_register_agent_identity( \
                 $1, NULL, 'test-model-166', $2, 'g-166-early', NULL, $3)",
        )
        .bind(&key)
        .bind(&hash)
        .bind(json!({"in_prompt": {}}))
        .fetch_one(&mut *conn)
        .await;
        (conn, r)
    })
    .await
}

/// Backlog 30ec8d72 (migration 248). 161's registration adopts a
/// never-registered identity only while it is FRESH, and an attachment is a
/// reference into `agents`. Under 166 alone, attaching such an identity
/// before the host first registered it made that registration abort `AID09`
/// for good. 248's attach refuses it instead, `ROL03`, naming the
/// register-first order, and writes nothing; the identity is then still
/// fresh, the host's registration adopts it, and the same attach lands.
///
/// CONTROLS (no over-refusal): an identity the registration would refuse
/// anyway is attached as before, because the attachment is not what refuses
/// it: one already bound by an operator link (`AID09` on the link), and one
/// that authored claims without ever registering (`AID05`).
///
/// Verified to fail: on 166's attach (248 reverted) the early attach lands
/// (no `ROL03`) and the registration then aborts `AID09`.
#[sqlx::test(migrations = "../../migrations")]
async fn attaching_an_identity_the_host_has_not_registered_is_refused(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (early, _) = fixture::seed_agent_with_group(&pool, "attached-early").await;

    let refused = try_attach(&pool, ROLE, early).await;
    assert_eq!(code_of(&refused).as_deref(), Some("ROL03"), "{refused:?}");
    let text = refused.expect_err("refused").to_string();
    assert!(
        text.contains("register it first") && text.contains("AID09"),
        "the refusal names the register-first order and the trap it avoids: {text}"
    );
    assert!(
        live_attachments(&pool, early).await.is_empty(),
        "a refused attach writes nothing"
    );

    assert_eq!(
        try_adopt(&pool, early)
            .await
            .expect("the identity is still fresh: the host's registration adopts it"),
        early
    );
    try_attach(&pool, ROLE, early)
        .await
        .expect("once registered, the same attach lands");
    assert_eq!(
        live_attachments(&pool, early).await,
        vec![(ROLE.to_string(), None)]
    );

    // CONTROL: bound by an operator link, never registered.
    let (h, _) = human(&pool, "holder").await;
    let linked = agent_of(&pool, h, "linked").await;
    try_attach(&pool, ROLE, linked)
        .await
        .expect("CONTROL: an identity an operator link already binds is attached as before");

    // CONTROL: an author that never registered (161's AID05 shape).
    let (author, a_group) = fixture::seed_agent_with_group(&pool, "author").await;
    insert_claim(&pool, author, a_group)
        .await
        .expect("seed the author's claim");
    try_attach(&pool, ROLE, author)
        .await
        .expect("CONTROL: an identity that authored claims unregistered is attached as before");
}

/// `docs/runbooks/248-undo.sql` puts back exactly 166's two bodies (the md5s
/// 248's precondition names), owner and grants kept, and with them 166's
/// behaviour: the early attach lands again and an unstamped application
/// session is answered again. CONTROL first: at head both are refused.
#[sqlx::test(migrations = "../../migrations")]
async fn the_248_undo_restores_166s_bodies(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (early, _) = fixture::seed_agent_with_group(&pool, "undo-early").await;
    assert_eq!(
        code_of(&try_attach(&pool, ROLE, early).await).as_deref(),
        Some("ROL03"),
        "CONTROL: 248 is applied"
    );
    let undo = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/runbooks/248-undo.sql"
    ))
    .expect("read the undo");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("apply the undo");
    for (signature, md5) in [
        (
            "public.epigraph_attach_agent_to_role(text, uuid, timestamptz, timestamptz, text)",
            "434b06ab5e01ac9d13953ed1c4a4b647",
        ),
        (
            "public.epigraph_role_agent_may_run(uuid)",
            "eac9e167f74f426e664fd2c5e7f1f428",
        ),
    ] {
        let found: Option<String> = sqlx::query_scalar(
            "SELECT md5(prosrc) FROM pg_catalog.pg_proc WHERE oid = to_regprocedure($1)",
        )
        .bind(signature)
        .fetch_one(&pool)
        .await
        .expect("read the body");
        assert_eq!(
            found.as_deref(),
            Some(md5),
            "{signature} is 166's body again"
        );
    }
    try_attach(&pool, ROLE, early)
        .await
        .expect("166's attach admits the unregistered identity again");
    let (h, _) = human(&pool, "undo-holder").await;
    let other = agent_of(&pool, h, "undo-other").await;
    may_run_stamped(&pool, "epigraph_app", None, other)
        .await
        .expect("166's may_run answers an unstamped application session again");
}

// ─────────────────────────────────────────────────────────────────────────────
// Completion round: the audit trail, the attach/registration race, the undo
// ─────────────────────────────────────────────────────────────────────────────

/// An actor never suppresses its own audit record (077; 123 section 4 keeps
/// the application role's INSERT on `security_events` for that reason). So an
/// attached agent in its gap, whose claim write is refused ROL01, still
/// records its own audit row on the same stamped session. The `platform.`
/// prefix stays reserved (123), and `security_events` rows stay immutable
/// (082), so the exemption is INSERT of an ordinary audit row only.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attached_agents_own_audit_row_lands_in_its_gap(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    attach(&pool, ROLE, attached).await;
    arm(&pool).await;

    let (audit, claim) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, attached, &[h_group]).await;
        let claim = insert_claim(&mut *conn, attached, h_group).await;
        let audit = sqlx::query(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ('auth.write_refused', $1, false, '{\"probe\": \"166\"}'::jsonb)",
        )
        .bind(attached)
        .execute(&mut *conn)
        .await
        .map(|r| r.rows_affected());
        unstamp(&mut conn).await;
        (conn, (audit, claim))
    })
    .await;
    assert_rol01(&claim, "the attached agent's claim in its gap");
    assert_eq!(
        audit.as_ref().ok(),
        Some(&1),
        "the attached agent's own audit row lands in its gap: {audit:?}"
    );
}

/// An attach and a registration of a successor of the attached identity can
/// run at the same time. Each must see the other: the attach's lineage walk
/// reads `agent_succession`, and the registration's copy reads `role_agents`.
/// If neither waits for the other, each reads before the other commits and
/// the child ends up unattached (fail open). Here the registration is held
/// open while the attach is issued on another connection; once both commit,
/// the child is attached to the parent's row.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attach_racing_a_registration_still_attaches_the_child(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let parent = register(&pool, &random32(), None, "g-166-race").await;
    link(&pool, parent, h).await;
    let child_key = random32();
    let hash = blake3::hash(&child_key).to_hex().to_string();

    let other = pool.clone();
    let (child, row) = fixture::as_role(&pool, ATTESTOR, |mut conn| async move {
        sqlx::query("BEGIN")
            .execute(&mut *conn)
            .await
            .expect("begin");
        let child: Uuid = sqlx::query_scalar(
            "SELECT agent_id FROM public.epigraph_register_agent_identity( \
                 $1, $2, 'test-model-166', $3, 'g-166-race', NULL, $4)",
        )
        .bind(&child_key)
        .bind(parent)
        .bind(&hash)
        .bind(json!({"in_prompt": {}}))
        .fetch_one(&mut *conn)
        .await
        .expect("the registration, held open");
        let attaching = tokio::spawn({
            let other = other.clone();
            async move { attach(&other, ROLE, parent).await }
        });
        // Until the attach has finished, or waits on a lock (bounded).
        for _ in 0..200 {
            if attaching.is_finished() {
                break;
            }
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                                 WHERE datname = current_database() \
                                   AND wait_event_type = 'Lock' AND pid <> pg_backend_pid())",
            )
            .fetch_one(&other)
            .await
            .expect("lock waits");
            if waiting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        sqlx::query("COMMIT")
            .execute(&mut *conn)
            .await
            .expect("commit");
        let row = attaching.await.expect("the attach task");
        (conn, (child, row))
    })
    .await;
    assert_eq!(
        live_attachments(&pool, child).await,
        vec![(ROLE.to_string(), Some(row))],
        "the child registered while its parent was being attached is attached"
    );
}

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Every migration below `version`.
fn up_to_below(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version < version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// The parts of the catalog a migration of this kind changes: every function
/// in `public` (definition, owner, ACL), every user trigger, every relation
/// in `public` (kind and ACL), every index and every row-security policy.
async fn catalog(pool: &PgPool) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for sql in [
        "SELECT 'function ' || p.oid::regprocedure::text || ' owner ' \
                || p.proowner::regrole::text || ' acl ' || COALESCE(p.proacl::text, '-') \
                || E'\\n' || pg_get_functiondef(p.oid) \
           FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
          WHERE n.nspname = 'public' AND p.prokind IN ('f', 'p')",
        "SELECT 'trigger ' || pg_get_triggerdef(t.oid) || ' enabled ' || t.tgenabled::text \
           FROM pg_trigger t WHERE NOT t.tgisinternal",
        "SELECT 'relation ' || c.relname || ' kind ' || c.relkind::text || ' acl ' \
                || COALESCE(c.relacl::text, '-') \
           FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S')",
        "SELECT 'index ' || indexdef FROM pg_indexes WHERE schemaname = 'public'",
        "SELECT 'policy ' || tablename || '.' || policyname || ' ' || cmd || ' ' \
                || roles::text || ' ' || COALESCE(qual, '-') || ' ' || COALESCE(with_check, '-') \
           FROM pg_policies WHERE schemaname = 'public'",
    ] {
        let rows: Vec<String> = sqlx::query_scalar(sql)
            .fetch_all(pool)
            .await
            .unwrap_or_else(|e| panic!("catalog read failed: {e}\n{sql}"));
        out.extend(rows);
    }
    out
}

/// `docs/runbooks/166-undo.sql`, applied twice to a database migrated through
/// 166, returns the catalog to exactly what it was below 166: every function
/// body, owner and ACL (165's writer scope, 123's attribution check and 161's
/// registration restored byte for byte), no trigger, table, index or policy
/// of 166's left (no `role_agent_write_check` on any table, whose function is
/// gone), and nothing else touched. Measured over the whole `public` catalog, so a
/// helper a later revision of 166 adds without undoing it fails here.
/// After the undo, an armed application write by an agent that WAS attached
/// lands (no leftover trigger refuses it, or calls a dropped function).
#[sqlx::test(migrations = false)]
async fn the_166_undo_restores_the_catalog_below_166(pool: PgPool) {
    migrate(&pool, &up_to_below(166)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to_below(167)).await;
    let at_166 = catalog(&pool).await;
    assert_ne!(at_166, before, "CALIBRATION: 166 changed the catalog");

    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    attach(&pool, ROLE, attached).await;
    arm(&pool).await;
    assert_rol01(
        &write_as(&pool, attached, attached, h_group).await,
        "CALIBRATION: at 166 the attached agent is refused in its gap",
    );

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/166-undo.sql"),
    )
    .expect("166-undo.sql");
    for run in 1..=2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the undo script applies (run {run}): {e}"));
    }
    let after = catalog(&pool).await;
    let left: Vec<&String> = after.difference(&before).collect();
    let lost: Vec<&String> = before.difference(&after).collect();
    assert!(
        left.is_empty() && lost.is_empty(),
        "the undo does not restore the catalog below 166.\nleft behind or changed: {left:#?}\n\
         missing or changed: {lost:#?}"
    );
    write_as(&pool, attached, attached, h_group)
        .await
        .expect("after the undo the formerly attached agent's armed write lands");
}

/// The source (`prosrc`) of `public.epigraph_require_writer_scope(uuid, uuid)`.
async fn writer_scope_src(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT p.prosrc FROM pg_proc p \
          WHERE p.oid = to_regprocedure('public.epigraph_require_writer_scope(uuid, uuid)')",
    )
    .fetch_one(pool)
    .await
    .expect("the writer scope exists")
}

/// Re-body the writer scope with `src` (signature, language, volatility,
/// security and search path as every migration states them).
async fn set_writer_scope_src(pool: &PgPool, src: &str) {
    assert!(
        !src.contains("$body$"),
        "the source must not close the quote"
    );
    sqlx::raw_sql(&format!(
        "CREATE OR REPLACE FUNCTION public.epigraph_require_writer_scope(p_agent uuid, p_group uuid) \
         RETURNS void LANGUAGE plpgsql STABLE SECURITY DEFINER \
         SET search_path = public, pg_temp AS $body${src}$body$"
    ))
    .execute(pool)
    .await
    .expect("re-body the writer scope");
}

/// 166 re-states three functions whole (165's writer scope, 123's attribution
/// check, 161's registration), so it first checks that each still carries the
/// body it was written from. With ANY other writer-scope body in place (here
/// 165's plus one comment line, standing in for a re-statement applied out of
/// order), 166 refuses with 55000, names the function and changes nothing (no
/// `role_agents`, no 166 row in `_sqlx_migrations`). POSITIVE CONTROL: with
/// 165's exact body restored, the same migration applies.
#[sqlx::test(migrations = false)]
async fn migration_166_refuses_to_restate_a_body_it_was_not_written_from(pool: PgPool) {
    migrate(&pool, &up_to_below(166)).await;
    let original = writer_scope_src(&pool).await;
    assert!(
        original.contains("epigraph_role_derived_memberships(p_agent, clock_timestamp())"),
        "CALIBRATION: below 166 the writer scope is 165's, with the derived arm"
    );
    set_writer_scope_src(
        &pool,
        &format!("{original}-- an out-of-order re-statement\n"),
    )
    .await;

    let mut conn = pool.acquire().await.expect("acquire");
    let err = up_to_below(167)
        .run(&mut *conn)
        .await
        .expect_err("166 must refuse over a writer scope it was not written from");
    drop(conn);
    let db = match &err {
        sqlx::migrate::MigrateError::ExecuteMigration(e, 166) => e,
        other => panic!("expected the migration to fail in the database, got {other}"),
    };
    assert_eq!(sqlstate(db).as_deref(), Some("55000"), "{db}");
    assert!(
        db.to_string()
            .contains("public.epigraph_require_writer_scope(uuid, uuid) is not the body 166"),
        "the refusal names the function: {db}"
    );
    let applied: bool = sqlx::query_scalar(
        "SELECT to_regclass('public.role_agents') IS NOT NULL \
             OR EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 166)",
    )
    .fetch_one(&pool)
    .await
    .expect("probe");
    assert!(!applied, "a refused 166 changed nothing");

    // Restore 165's exact source.
    set_writer_scope_src(&pool, &original).await;
    migrate(&pool, &up_to_below(167)).await;
    let applied: bool = sqlx::query_scalar("SELECT to_regclass('public.role_agents') IS NOT NULL")
        .fetch_one(&pool)
        .await
        .expect("probe");
    assert!(applied, "POSITIVE CONTROL: over 165's body, 166 applies");
}

// ─────────────────────────────────────────────────────────────────────────────
// Completion round: other principals on an attached agent's claim
// ─────────────────────────────────────────────────────────────────────────────

/// `sql` (`$1` the target, `$2` a second agent id) on an `epigraph_app`
/// connection stamped as `who`, or, with `who = None`, carrying NO principal
/// with the valve off (so OPL01 is relieved and only ROL01 can refuse).
async fn run_as(
    pool: &PgPool,
    who: Option<Uuid>,
    group: Uuid,
    sql: &'static str,
    target: Uuid,
    other: Uuid,
) -> Result<u64, sqlx::Error> {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        match who {
            Some(w) => stamp(&mut conn, w, &[group]).await,
            None => {
                sqlx::query(
                    "SELECT set_config('epigraph.principal_id', '', false), \
                            set_config('epigraph.group_ids', $1, false), \
                            set_config('epigraph.writable_group_ids', $1, false), \
                            set_config('epigraph.operator_link_enforcement', 'off', false)",
                )
                .bind(group.to_string())
                .execute(&mut *conn)
                .await
                .expect("no principal, valve off");
            }
        }
        let r = sqlx::query(sql)
            .bind(target)
            .bind(other)
            .execute(&mut *conn)
            .await
            .map(|r| r.rows_affected());
        sqlx::query("SELECT set_config('epigraph.operator_link_enforcement', '', false)")
            .execute(&mut *conn)
            .await
            .expect("valve reset");
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await
}

/// The classes of change to what a claim says (content, labels, properties,
/// retirement, deletion). Since 434 another principal may make each of them to
/// an attached agent's claim in its gap. `$1` is the claim, `$2` unused but
/// bound.
const AUTHOR_CLASSES: &[(&str, &str)] = &[
    (
        "content UPDATE",
        "UPDATE claims SET content = content || ' (edited)' WHERE id = $1 AND $2::uuid IS NOT NULL",
    ),
    (
        "labels UPDATE",
        "UPDATE claims SET labels = array_append(COALESCE(labels, '{}'), 'relabelled') \
          WHERE id = $1 AND $2::uuid IS NOT NULL",
    ),
    (
        "properties UPDATE",
        "UPDATE claims SET properties = COALESCE(properties, '{}'::jsonb) || '{\"probe\": 1}' \
          WHERE id = $1 AND $2::uuid IS NOT NULL",
    ),
    (
        "retire (is_current = false)",
        "UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL \
          WHERE id = $1 AND $2::uuid IS NOT NULL",
    ),
    (
        "DELETE",
        "DELETE FROM claims WHERE id = $1 AND $2::uuid IS NOT NULL",
    ),
];

/// NO AUTHOR ARM, EVERY CLASS (434). After an attached agent's holder's
/// assignment ends, its human and a session with no principal (valve off)
/// each change what the agent's claim says, relabel it, edit its properties,
/// retire it and delete it, exactly as they do an unattached agent's claim.
/// (Re-attributing a claim is not in the table: 153 refuses every
/// application re-attribution OPL02, attached or not.)
/// * CONTROL, each class and each principal: the same statement on an
///   UNATTACHED agent's claim lands (one row).
///
/// Verified to fail before 434: every class on the attached agent's claim was
/// refused ROL01 by the row arm.
#[sqlx::test(migrations = "../../migrations")]
async fn other_principals_rewrite_an_attached_agents_claim_after_the_end(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let plain = agent_of(&pool, h, "plain").await;
    attach(&pool, ROLE, attached).await;
    let assignment = grant(&pool, ROLE, h, None).await;
    arm(&pool).await;
    end_assignment(&pool, assignment).await;

    let mut refused = Vec::new();
    for (who, label) in [(Some(h), "the human"), (None, "a no-principal session")] {
        for (what, sql) in AUTHOR_CLASSES {
            let own = insert_claim(&pool, plain, h_group).await.expect("claim");
            let r = run_as(&pool, who, h_group, sql, own, plain).await;
            assert_eq!(
                r.as_ref().ok(),
                Some(&1),
                "CONTROL: {label}'s {what} of an unattached agent's claim lands: {r:?}"
            );
            let target = insert_claim(&pool, attached, h_group).await.expect("claim");
            let r = run_as(&pool, who, h_group, sql, target, plain).await;
            if r.as_ref().ok() != Some(&1) {
                refused.push(format!("{label}: {what}: {r:?}"));
            }
        }
    }
    assert!(
        refused.is_empty(),
        "after the end every class must land on the attached agent's claim; not admitted: \
         {refused:#?}"
    );
}

/// The real supersede path (`ClaimRepository::supersede_act_conn`) retires the
/// predecessor and inserts its successor in one transaction. A human's
/// supersede of its attached agent's CURRENT claim, after the end, lands: the
/// retire is admitted since 434 (the claim follows its owner group), and since
/// ownership P3 the successor is credited to the human that wrote it, so
/// nothing names the attached agent in its gap. CONTROL: the same human
/// supersedes its unattached agent's claim. NEGATIVE CONTROL: a successor that
/// does name the attached agent as its author is still refused ROL01.
#[sqlx::test(migrations = "../../migrations")]
async fn a_humans_supersede_of_an_attached_agents_claim_is_the_humans_after_the_end(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let plain = agent_of(&pool, h, "plain").await;
    attach(&pool, ROLE, attached).await;
    let assignment = grant(&pool, ROLE, h, None).await;
    arm(&pool).await;
    let theirs = insert_claim(&pool, attached, h_group).await.expect("claim");
    let own = insert_claim(&pool, plain, h_group).await.expect("claim");
    end_assignment(&pool, assignment).await;

    let supersede = |claim: Uuid| {
        let pool = pool.clone();
        async move {
            fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
                stamp(&mut conn, h, &[h_group]).await;
                sqlx::query("BEGIN")
                    .execute(&mut *conn)
                    .await
                    .expect("begin");
                let r = epigraph_db::ClaimRepository::supersede_act_conn(
                    &mut conn,
                    None,
                    epigraph_core::ClaimId::from(claim),
                    "a restatement after the end",
                    epigraph_core::TruthValue::new(0.6).expect("truth"),
                    "completion-round pin",
                    epigraph_db::SupersedeActor::new(h, epigraph_db::SupersedeTool::SupersedeClaim),
                )
                .await;
                let author: Option<Uuid> = match &r {
                    Ok((successor, _)) => Some(
                        sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
                            .bind(successor)
                            .fetch_one(&mut *conn)
                            .await
                            .expect("the successor's author"),
                    ),
                    Err(_) => None,
                };
                sqlx::query("ROLLBACK")
                    .execute(&mut *conn)
                    .await
                    .expect("rollback");
                unstamp(&mut conn).await;
                (conn, r.map(|_| author))
            })
            .await
        }
    };
    for (claim, what) in [
        (own, "CONTROL: the unattached agent's claim"),
        (theirs, "the attached agent's claim, after the end"),
    ] {
        assert_eq!(
            supersede(claim)
                .await
                .unwrap_or_else(|e| panic!("the human supersedes {what}: {e:?}")),
            Some(h),
            "{what}: the successor is credited to the human that wrote it"
        );
    }

    const NAME_THEM: &str = "INSERT INTO claims (id, content, content_hash, truth_value, \
                                     agent_id, is_current, visibility, owner_group_id) \
         SELECT gen_random_uuid(), 'a claim naming the attached agent', \
                sha256('a claim naming the attached agent'::bytea), 0.5, $2::uuid, true, \
                'public', c.owner_group_id FROM claims c WHERE c.id = $1";
    let named = run_as(&pool, Some(h), h_group, NAME_THEM, theirs, attached).await;
    assert_eq!(
        code_of(&named).as_deref(),
        Some(ROL01),
        "NEGATIVE CONTROL: a new claim naming the attached agent in its gap: {named:?}"
    );
    run_as(&pool, Some(h), h_group, NAME_THEM, theirs, plain)
        .await
        .expect("CONTROL: the same insert naming the unattached agent lands");
}

/// A multi-row truth UPDATE in the shape `ClaimRepository::
/// batch_update_truth_values` issues, by the human, lands on every claim
/// when one of them is an attached agent's in that agent's gap: with no
/// author arm (434) one attached author no longer fails another principal's
/// whole batch. CONTROL: the same batch over two unattached claims lands both.
///
/// Verified to fail before 434: the batch failed whole ROL01.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_truth_update_over_an_attached_agents_claim_lands_whole(pool: PgPool) {
    const BATCH: &str = "UPDATE claims SET truth_value = CASE id WHEN $1 THEN 0.81 \
                                                                 WHEN $2 THEN 0.82 END, \
                                updated_at = NOW() \
                          WHERE id IN ($1, $2)";
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let plain = agent_of(&pool, h, "plain").await;
    attach(&pool, ROLE, attached).await;
    let assignment = grant(&pool, ROLE, h, None).await;
    arm(&pool).await;
    let theirs = insert_claim(&pool, attached, h_group).await.expect("claim");
    let own = insert_claim(&pool, plain, h_group).await.expect("claim");
    let own2 = insert_claim(&pool, plain, h_group).await.expect("claim");
    end_assignment(&pool, assignment).await;

    assert_eq!(
        run_as(&pool, Some(h), h_group, BATCH, own, own2).await.ok(),
        Some(2),
        "CONTROL: the batch over two unattached claims lands both"
    );
    let own3 = insert_claim(&pool, plain, h_group).await.expect("claim");
    let r = run_as(&pool, Some(h), h_group, BATCH, own3, theirs).await;
    assert_eq!(
        r.as_ref().ok(),
        Some(&2),
        "a batch that includes the attached agent's claim, after the end: {r:?}"
    );
    let theirs_truth: f64 = sqlx::query_scalar("SELECT truth_value FROM claims WHERE id = $1")
        .bind(theirs)
        .fetch_one(&pool)
        .await
        .expect("truth");
    assert!(
        (theirs_truth - 0.82).abs() < 1e-9,
        "the batch wrote the attached agent's claim: {theirs_truth}"
    );
}

/// `sql` (`$1` the claim) on an `epigraph_app` connection stamped as `who`,
/// inside one transaction at `isolation`, rolled back.
async fn update_in_txn(
    pool: &PgPool,
    who: Uuid,
    group: Uuid,
    isolation: &'static str,
    sql: &'static str,
    claim: Uuid,
) -> Result<u64, sqlx::Error> {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, who, &[group]).await;
        sqlx::query(&format!("BEGIN ISOLATION LEVEL {isolation}"))
            .execute(&mut *conn)
            .await
            .expect("begin");
        let r = sqlx::query(sql)
            .bind(claim)
            .execute(&mut *conn)
            .await
            .map(|r| r.rows_affected());
        sqlx::query("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("rollback");
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await
}

/// No author check under a stale snapshot either (434). Under REPEATABLE READ
/// a human's change to what an attachable agent's claim says lands, as do
/// its own claim's content, the agent's claim's derived belief cache alone,
/// and the same content change under READ COMMITTED: another principal's
/// UPDATE never asks about the claim's author.
///
/// Verified to fail before 434: the row arm refused the REPEATABLE READ
/// content change to the agent's claim ROL01 (it checked any attachable
/// author off a fresh snapshot).
#[sqlx::test(migrations = "../../migrations")]
async fn under_repeatable_read_another_principal_edits_an_attachable_agents_claim(pool: PgPool) {
    const CONTENT: &str = "UPDATE claims SET content = content || ' (edited)' WHERE id = $1";
    const CACHE: &str = "UPDATE claims SET belief = 0.3 WHERE id = $1";
    let (h, h_group) = human(&pool, "holder").await;
    let plain = agent_of(&pool, h, "plain").await;
    arm(&pool).await;
    let theirs = insert_claim(&pool, plain, h_group).await.expect("claim");
    let own = insert_claim(&pool, h, h_group).await.expect("claim");

    for (what, level, sql, claim) in [
        (
            "an attachable agent's claim's content",
            "REPEATABLE READ",
            CONTENT,
            theirs,
        ),
        ("its own claim's content", "REPEATABLE READ", CONTENT, own),
        (
            "the agent's derived cache",
            "REPEATABLE READ",
            CACHE,
            theirs,
        ),
        (
            "the agent's claim's content",
            "READ COMMITTED",
            CONTENT,
            theirs,
        ),
    ] {
        let r = update_in_txn(&pool, h, h_group, level, sql, claim).await;
        assert_eq!(
            r.as_ref().ok(),
            Some(&1),
            "the human changes {what} under {level}: {r:?}"
        );
    }
}

/// The install covers what THIS database's catalog says the application role
/// can write when 166 runs, not only the list measured on a clean migrate: a
/// table granted to `epigraph_app` beforehand, at table level (INSERT) or at
/// column level only (UPDATE of one column), carries the write check on every
/// operation once 166 has run.
#[sqlx::test(migrations = false)]
async fn a_table_granted_to_the_app_role_before_166_runs_is_covered(pool: PgPool) {
    migrate(&pool, &up_to_below(166)).await;
    for stmt in [
        // 077's default privileges hand a new table full DML; take them
        // back so each table carries exactly the grant it names.
        "CREATE TABLE public.rol_probe_table_grant (id integer)",
        "REVOKE ALL ON public.rol_probe_table_grant FROM epigraph_app",
        "GRANT INSERT ON public.rol_probe_table_grant TO epigraph_app",
        "CREATE TABLE public.rol_probe_column_grant (id integer, note text)",
        "REVOKE ALL ON public.rol_probe_column_grant FROM epigraph_app",
        "GRANT UPDATE (note) ON public.rol_probe_column_grant TO epigraph_app",
    ] {
        sqlx::query(stmt).execute(&pool).await.expect(stmt);
    }
    migrate(&pool, &up_to_below(167)).await;
    let covered: Vec<(String, i32)> = sqlx::query_as(
        "SELECT t.tgrelid::regclass::text, bit_or(t.tgtype::int & 60) FROM pg_trigger t \
          WHERE t.tgfoid = 'public.epigraph_role_agent_write_check()'::regprocedure \
            AND (t.tgtype & 3) = 2 \
            AND t.tgrelid IN ('public.rol_probe_table_grant'::regclass, \
                              'public.rol_probe_column_grant'::regclass) \
          GROUP BY 1 ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("triggers");
    assert_eq!(
        covered,
        vec![
            ("rol_probe_column_grant".to_string(), 60),
            ("rol_probe_table_grant".to_string(), 60)
        ],
        "both tables the catalog hands the application role carry the check on every operation"
    );
}

/// The shared successor the copy rule is really about: one whose first
/// registration had no parent, so 161's step 5 links it to NOBODY when a
/// linked parent later names it (`shared_identity`). Step 5b attaches it
/// anyway and flags it. An attached agent with no live link has no human to
/// hold its role, so it is refused even WHILE the role is held, in every
/// group, until an operator links it by hand (the flag is the host's prompt
/// to say so); once linked to the holder, it writes.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unlinked_shared_successor_stays_refused_until_it_is_linked(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, h_group) = human(&pool, "holder").await;
    let parent = register(&pool, &random32(), None, "g-166-unlinked-own").await;
    link(&pool, parent, h).await;
    let parent_row = attach(&pool, ROLE, parent).await;
    let shared_key = random32();
    let shared = register(&pool, &shared_key, None, "g-166-unlinked-elsewhere").await;
    assert_eq!(
        register(&pool, &shared_key, Some(parent), "g-166-unlinked-own").await,
        shared
    );
    assert_eq!(
        live_attachments(&pool, shared).await,
        vec![(ROLE.to_string(), Some(parent_row))],
        "the unlinked shared successor is attached"
    );
    assert_eq!(
        registration_audit(&pool, shared, parent).await,
        (Some(1), Some("shared_identity".to_string())),
        "and flagged"
    );
    grant(&pool, ROLE, h, None).await;
    arm(&pool).await;
    let held = may_run_as(&pool, "epigraph_app", shared)
        .await
        .expect("ask");
    assert!(
        !held.may_run && held.holder.is_none() && held.role.as_deref() == Some(ROLE),
        "unlinked, it may not run even while the role is held: {held:?}"
    );
    link(&pool, shared, h).await;
    write_as(&pool, shared, shared, h_group)
        .await
        .expect("linked to the holder by hand, it writes");
}

// ─────────────────────────────────────────────────────────────────────────────
// Migration 360: the host's owner-role question for a role's schedule
// ─────────────────────────────────────────────────────────────────────────────

/// The migration that adds `epigraph_role_owner_may_run` (renumber here, in
/// the file name, the README row and the undo runbook together).
const OWNER_MAY_RUN_MIGRATION: i64 = 360;
const OWNER_MAY_RUN: &str = "public.epigraph_role_owner_may_run(uuid, uuid)";
const INVALID_PARAMETER: &str = "22023";
const UNDEFINED_FUNCTION: &str = "42883";

/// The role's node: the uuid a schedule names as its owner role.
async fn role_node(pool: &PgPool, key: &str) -> Uuid {
    sqlx::query_scalar("SELECT role_node_id FROM platform_roles WHERE key = $1")
        .bind(key)
        .fetch_one(pool)
        .await
        .expect("role node")
}

/// `epigraph_role_owner_may_run(role_node, agent)` on a `role` session, inside
/// a READ ONLY transaction (so an answer that tried to write would fail
/// `25006` instead of passing), unstamped unless `principal` is given.
async fn owner_may_run_on(
    pool: &PgPool,
    role: &str,
    principal: Option<Uuid>,
    role_id: Option<Uuid>,
    agent: Option<Uuid>,
) -> Result<String, sqlx::Error> {
    fixture::as_role(pool, role, |mut conn| async move {
        use sqlx::Executor;
        if let Some(p) = principal {
            stamp(&mut conn, p, &[]).await;
        }
        conn.execute("BEGIN READ ONLY")
            .await
            .expect("begin read only");
        let r =
            sqlx::query_scalar::<_, String>("SELECT public.epigraph_role_owner_may_run($1, $2)")
                .bind(role_id)
                .bind(agent)
                .fetch_one(&mut *conn)
                .await;
        conn.execute("ROLLBACK").await.expect("rollback");
        unstamp(&mut conn).await;
        (conn, r)
    })
    .await
}

/// The host's question, on the attestor's login.
async fn owner_may_run(pool: &PgPool, role_key: &str, agent: Uuid) -> String {
    let node = role_node(pool, role_key).await;
    owner_may_run_on(pool, ATTESTOR, None, Some(node), Some(agent))
        .await
        .unwrap_or_else(|e| panic!("the attestor asks about {agent} in {role_key}: {e}"))
}

/// Backlog 6e633456 (migration 360). A schedule that belongs to a role is
/// run by an identity the host resolves at fire time; 166's
/// `epigraph_role_agent_may_run` answers `unattached -> may run` for an
/// identity that was never attached, so the role's ruling never reached such
/// a schedule. 360's question names the role and the identity and answers
/// exactly one of `held`, `no_holder` or `not_attached`:
///
/// * an attached identity: `no_holder` while nobody holds the role, `held`
///   while someone does, `no_holder` again once the assignment ends;
/// * an identity NOT attached to the role reads `not_attached` WHILE THE
///   ROLE IS HELD (the tripwire: 166's gate would let it run) and while it
///   is not (`not_attached` is decided first, so the role's holder state is
///   not disclosed about an outsider);
/// * an identity attached only to ANOTHER role, and one whose attachment
///   was detached, read `not_attached`; a bounded attachment that has not
///   opened yet reads `not_attached`, and one that has ended does too.
///
/// Every answer is on the attestor's login (the host's), in a READ ONLY
/// transaction. The maintenance role (the owner) gets the same answers.
///
/// Verified to fail: without 360 every call is `42883`; with the attachment
/// check removed the held-but-unattached identity reads `held`.
#[sqlx::test(migrations = "../../migrations")]
async fn owner_may_run_answers_held_no_holder_and_not_attached(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    seed_role(&pool, OTHER_ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    let outsider = agent_of(&pool, h, "outsider").await;
    let elsewhere = agent_of(&pool, h, "elsewhere").await;
    let later = agent_of(&pool, h, "later").await;
    let ended = agent_of(&pool, h, "ended").await;
    attach(&pool, ROLE, attached).await;
    attach(&pool, OTHER_ROLE, elsewhere).await;
    attach_window(&pool, ROLE, later, "now() + interval '1 hour'", "NULL").await;
    attach_window(
        &pool,
        ROLE,
        ended,
        "now() - interval '5 seconds'",
        "now() - interval '5 seconds' + interval '1 millisecond'",
    )
    .await;

    for (agent, want, what) in [
        (
            attached,
            "no_holder",
            "an attached identity, nobody holds the role",
        ),
        (
            outsider,
            "not_attached",
            "an outsider, nobody holds the role",
        ),
        (elsewhere, "not_attached", "attached to another role only"),
        (later, "not_attached", "an attachment that opens later"),
        (ended, "not_attached", "an attachment that has ended"),
    ] {
        assert_eq!(owner_may_run(&pool, ROLE, agent).await, want, "{what}");
    }

    let assignment = grant(&pool, ROLE, h, None).await;
    for (agent, want, what) in [
        (
            attached,
            "held",
            "an attached identity while its role is held",
        ),
        (
            outsider,
            "not_attached",
            "THE TRIPWIRE: an identity never attached, while the role is held",
        ),
        (
            elsewhere,
            "not_attached",
            "attached to another role only, role held",
        ),
        (
            later,
            "not_attached",
            "an attachment that opens later, role held",
        ),
        (
            ended,
            "not_attached",
            "an attachment that has ended, role held",
        ),
    ] {
        assert_eq!(owner_may_run(&pool, ROLE, agent).await, want, "{what}");
        let node = role_node(&pool, ROLE).await;
        assert_eq!(
            owner_may_run_on(&pool, "epigraph_maintenance", None, Some(node), Some(agent))
                .await
                .unwrap_or_else(|e| panic!("the owner asks: {e}")),
            want,
            "the maintenance role: {what}"
        );
    }

    end_assignment(&pool, assignment).await;
    assert_eq!(
        owner_may_run(&pool, ROLE, attached).await,
        "no_holder",
        "the assignment ended: no holder again"
    );

    grant(&pool, ROLE, h, None).await;
    assert_eq!(owner_may_run(&pool, ROLE, attached).await, "held");
    assert_eq!(detach(&pool, ROLE, attached).await, 1);
    assert_eq!(
        owner_may_run(&pool, ROLE, attached).await,
        "not_attached",
        "a detached identity is not attached, though the role is held"
    );
}

/// The lineage: an identity attached through a SUCCESSION COPY (166's
/// registration copy, and the attach-time follow 195 chains) is attached for
/// this question exactly as for 166's gate: `no_holder` in a gap, `held` once
/// its human holds the role. Never `not_attached`, which would make the host
/// refuse the job's next identity after every prompt edit.
///
/// Verified to fail: with the attached read restricted to rows made by name
/// (`inherited_from IS NULL`) both successors read `not_attached`.
#[sqlx::test(migrations = "../../migrations")]
async fn owner_may_run_counts_a_succession_copy_as_attached(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let parent = register(&pool, &random32(), None, "g-360-lineage").await;
    link(&pool, parent, h).await;
    // Registered BEFORE the attach: the attach-time lineage follow copies it.
    let followed = register(&pool, &random32(), Some(parent), "g-360-lineage").await;
    let row = attach(&pool, ROLE, parent).await;
    // Registered AFTER the attach: the registration copies the parent's row.
    let copied = register(&pool, &random32(), Some(parent), "g-360-lineage").await;
    for (agent, what) in [
        (followed, "the follow's copy"),
        (copied, "the registration's copy"),
    ] {
        let rows = live_attachments(&pool, agent).await;
        assert_eq!(
            rows,
            vec![(ROLE.to_string(), Some(row))],
            "CALIBRATION: {what} is a succession copy, not a row made by name"
        );
        assert_eq!(
            owner_may_run(&pool, ROLE, agent).await,
            "no_holder",
            "{what}: attached, in a gap"
        );
    }
    grant(&pool, ROLE, h, None).await;
    for (agent, what) in [
        (followed, "the follow's copy"),
        (copied, "the registration's copy"),
    ] {
        assert_eq!(
            owner_may_run(&pool, ROLE, agent).await,
            "held",
            "{what}: attached, role held"
        );
    }
}

/// A NULL argument, a uuid that is no role's node, and the arguments swapped
/// (agent first, then the role node) are refused `22023` with no answer:
/// never read as `not_attached` / `no_holder`, and never `42883`, which the
/// host reads as "this database predates the question" and then runs the
/// schedule unchecked.
///
/// Verified to fail: without the role lookup's refusal the unknown and the
/// swapped calls answer `not_attached`.
#[sqlx::test(migrations = "../../migrations")]
async fn owner_may_run_refuses_an_unknown_role_or_a_swapped_call(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    attach(&pool, ROLE, attached).await;
    let node = role_node(&pool, ROLE).await;
    assert_eq!(
        owner_may_run(&pool, ROLE, attached).await,
        "no_holder",
        "CONTROL: the well-formed call answers"
    );

    for (role_id, agent, what) in [
        (
            Some(Uuid::new_v4()),
            Some(attached),
            "a uuid that is no role's node",
        ),
        (Some(attached), Some(node), "the arguments swapped"),
        (Some(h), Some(attached), "a human's id as the role"),
        (None, Some(attached), "no role"),
        (Some(node), None, "no agent"),
    ] {
        let r = owner_may_run_on(&pool, ATTESTOR, None, role_id, agent).await;
        let code = code_of(&r);
        assert_eq!(
            code.as_deref(),
            Some(INVALID_PARAMETER),
            "{what}: refused 22023, got {r:?}"
        );
        assert_ne!(code.as_deref(), Some(UNDEFINED_FUNCTION), "{what}");
    }
}

/// EXECUTE is the attestor's (the host) and the owner's alone: PUBLIC and the
/// application role hold none, so an application session, stamped as the
/// very agent it asks about, is refused `42501` (the roster oracle 248
/// narrowed stays closed). The function is a maintenance-owned SECURITY
/// DEFINER on 172's `pg_catalog, pg_temp` path.
///
/// Verified to fail: with 360's `REVOKE ... FROM PUBLIC` removed the
/// application role can EXECUTE it and gets an answer.
#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_cannot_execute_owner_may_run(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    attach(&pool, ROLE, attached).await;
    let node = role_node(&pool, ROLE).await;

    for (grantee, want) in [
        ("public", false),
        ("epigraph_app", false),
        (ATTESTOR, true),
        ("epigraph_maintenance", true),
    ] {
        let can: bool = sqlx::query_scalar("SELECT has_function_privilege($1, $2, 'EXECUTE')")
            .bind(grantee)
            .bind(OWNER_MAY_RUN)
            .fetch_one(&pool)
            .await
            .expect("privilege");
        assert_eq!(can, want, "{grantee} EXECUTE on {OWNER_MAY_RUN}");
    }

    for principal in [None, Some(attached)] {
        let r =
            owner_may_run_on(&pool, "epigraph_app", principal, Some(node), Some(attached)).await;
        assert_eq!(
            code_of(&r).as_deref(),
            Some(INSUFFICIENT_PRIVILEGE),
            "an application session (stamped: {principal:?}) may not ask: {r:?}"
        );
    }
    assert_eq!(
        owner_may_run(&pool, ROLE, attached).await,
        "no_holder",
        "CONTROL: the attestor asks"
    );

    let (secdef, volatile, owner, config): (bool, String, String, Option<Vec<String>>) =
        sqlx::query_as(
            "SELECT p.prosecdef, p.provolatile::text, pg_get_userbyid(p.proowner)::text, \
                    p.proconfig \
               FROM pg_proc p WHERE p.oid = $1::text::regprocedure",
        )
        .bind(OWNER_MAY_RUN)
        .fetch_one(&pool)
        .await
        .expect("catalog row");
    assert!(secdef, "SECURITY DEFINER");
    assert_eq!(volatile, "v", "VOLATILE: it reads the statement's clock");
    assert_eq!(owner, "epigraph_maintenance");
    assert_eq!(
        config.unwrap_or_default(),
        vec!["search_path=pg_catalog, pg_temp".to_string()],
        "172's path"
    );
}

/// Review round (360). `role_agents` and `role_assignments` admit only a
/// maintenance-owned definer frame, so under any other owner the question
/// would see no attachment and answer `not_attached` for an identity that IS
/// attached, on a held role: the run is still refused, but the reason sends
/// the operator to attach what is attached. It fails LOUD instead, with
/// 166's `ROL01`, which is neither an answer nor the host's `42883`.
/// CONTROL: restoring the owner restores the answer.
///
/// Verified to fail: without the inline owner check the attestor's call on
/// the misowned function answers `not_attached`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_misowned_owner_may_run_refuses_rather_than_answer_not_attached(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let attached = agent_of(&pool, h, "curator").await;
    attach(&pool, ROLE, attached).await;
    grant(&pool, ROLE, h, None).await;
    assert_eq!(
        owner_may_run(&pool, ROLE, attached).await,
        "held",
        "CALIBRATION: maintenance-owned, an attached identity on a held role"
    );

    sqlx::query(&format!(
        "ALTER FUNCTION {OWNER_MAY_RUN} OWNER TO epigraph_app"
    ))
    .execute(&pool)
    .await
    .expect("misown the function");
    let can: bool = sqlx::query_scalar("SELECT has_function_privilege($1, $2, 'EXECUTE')")
        .bind(ATTESTOR)
        .bind(OWNER_MAY_RUN)
        .fetch_one(&pool)
        .await
        .expect("privilege");
    assert!(
        can,
        "CALIBRATION: the attestor keeps EXECUTE, so the refusal measured is the body's"
    );
    let node = role_node(&pool, ROLE).await;
    let r = owner_may_run_on(&pool, ATTESTOR, None, Some(node), Some(attached)).await;
    assert_rol01(&r, "the attestor asks a misowned owner-role question");
    assert_ne!(
        code_of(&r).as_deref(),
        Some(UNDEFINED_FUNCTION),
        "never the host's not-deployed code"
    );

    sqlx::query(&format!(
        "ALTER FUNCTION {OWNER_MAY_RUN} OWNER TO epigraph_maintenance"
    ))
    .execute(&pool)
    .await
    .expect("restore the owner");
    assert_eq!(
        owner_may_run(&pool, ROLE, attached).await,
        "held",
        "CONTROL: with the owner restored the question answers again"
    );
}

/// `docs/runbooks/360-undo.sql`, applied twice to a database migrated through
/// 360, returns the catalog to exactly what it was below 360 (the function
/// and its grants gone, nothing else touched), and the host's question then
/// fails `42883`, the code the host reads as "not deployed".
#[sqlx::test(migrations = false)]
async fn the_360_undo_restores_the_catalog_below_360(pool: PgPool) {
    migrate(&pool, &up_to_below(OWNER_MAY_RUN_MIGRATION)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to_below(OWNER_MAY_RUN_MIGRATION + 1)).await;
    assert_ne!(
        catalog(&pool).await,
        before,
        "CALIBRATION: 360 changed the catalog"
    );

    let undo = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
        format!("../../docs/runbooks/{OWNER_MAY_RUN_MIGRATION}-undo.sql"),
    ))
    .expect("the 360 undo runbook");
    for run in 1..=2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the undo script applies (run {run}): {e}"));
    }
    assert_eq!(catalog(&pool).await, before, "the catalog below 360");

    seed_role(&pool, ROLE).await;
    let node = role_node(&pool, ROLE).await;
    let r = owner_may_run_on(&pool, ATTESTOR, None, Some(node), Some(Uuid::new_v4())).await;
    assert_eq!(code_of(&r).as_deref(), Some(UNDEFINED_FUNCTION), "{r:?}");
}

// ─────────────────────────────────────────────────────────────────────────────
// 434: the claims row arm is dropped; the freeze is the acting agent's only
// ─────────────────────────────────────────────────────────────────────────────

/// The migration that drops 166's claims row arm (`claims_role_agent_author`).
const ROW_ARM_DROP_MIGRATION: i64 = 434;

/// A team group administered by the holder `h`, with the attached agent and a
/// second human `w` as writers: the attached agent's claims are owned by the
/// team, and `w` is another live writer of that owner group. Returns `team`.
async fn team_with_writers(pool: &PgPool, h: Uuid, attached: Uuid, w: Uuid) -> Uuid {
    let team =
        fixture::verb_team_group(pool, &format!("role-agent-team-{}", Uuid::new_v4()), h).await;
    fixture::verb_team_group_add(pool, team, attached, "writer").await;
    fixture::verb_team_group_add(pool, team, w, "writer").await;
    team
}

/// CONTROL OVER A CLAIM FOLLOWS ITS OWNER GROUP (434). In a role's gap (no
/// live holder), another live writer of the owner group of a claim credited
/// to a role-attached agent changes what the claim says, relabels it, edits
/// its properties, retires it and deletes it: each lands, one row, and the
/// content change is really stored. The role-holder freeze is the ACTING
/// agent's only (the statement arm): it does not follow the claim's author
/// onto another principal's write.
/// * CALIBRATION, same gap: the attached agent's own claim write is refused
///   ROL01, so the fixture really is a live attachment in a gap.
/// * NEGATIVE CONTROL, same gap: a human outside the team, stamped with only
///   its own group, changes nothing (row security refuses its content UPDATE
///   and DELETE: no row, or 42501; the content is unchanged), so the drop did
///   not open the claim to anyone. The database admits by the session's
///   writable-group stamp; membership of the owner group is resolved where
///   the stamp is made.
///
/// Verified to fail before 434: every class is refused ROL01, because the
/// row arm `claims_role_agent_author` checked the claim's AUTHOR whoever was
/// stamped. The negative control is verified by mutation: stamping the
/// outsider with the team makes its edit land.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_writer_patches_a_claim_credited_to_a_gap_role_agent(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let (w, _) = human(&pool, "team-writer").await;
    let (outsider, outsider_group) = human(&pool, "outsider").await;
    let attached = agent_of(&pool, h, "curator").await;
    let team = team_with_writers(&pool, h, attached, w).await;
    attach(&pool, ROLE, attached).await;
    let assignment = grant(&pool, ROLE, h, None).await;
    arm(&pool).await;
    end_assignment(&pool, assignment).await;

    assert_rol01(
        &write_as(&pool, attached, attached, team).await,
        "CALIBRATION: the attached agent's own write in its gap",
    );

    let mut refused = Vec::new();
    for (what, sql) in AUTHOR_CLASSES {
        let target = insert_claim(&pool, attached, team).await.expect("claim");
        let r = run_as(&pool, Some(w), team, sql, target, w).await;
        if r.as_ref().ok() != Some(&1) {
            refused.push(format!("{what}: {r:?}"));
        }
    }
    assert!(
        refused.is_empty(),
        "in the gap, the owner group's writer must change the attached agent's claim; \
         not admitted: {refused:#?}"
    );

    let target = insert_claim(&pool, attached, team).await.expect("claim");
    let r = run_as(&pool, Some(w), team, AUTHOR_CLASSES[0].1, target, w).await;
    assert_eq!(r.as_ref().ok(), Some(&1), "the content edit: {r:?}");
    let content: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
        .bind(target)
        .fetch_one(&pool)
        .await
        .expect("content");
    assert!(
        content.ends_with(" (edited)"),
        "the group writer's edit is stored: {content}"
    );

    let target = insert_claim(&pool, attached, team).await.expect("claim");
    for (what, sql) in [
        ("content UPDATE", AUTHOR_CLASSES[0].1),
        ("DELETE", AUTHOR_CLASSES[4].1),
    ] {
        let r = run_as(&pool, Some(outsider), outsider_group, sql, target, outsider).await;
        assert!(
            r.as_ref().ok() == Some(&0) || code_of(&r).as_deref() == Some("42501"),
            "NEGATIVE CONTROL: row security refuses an outsider's {what} of the team's claim \
             (no row, or 42501): {r:?}"
        );
    }
    let content: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
        .bind(target)
        .fetch_one(&pool)
        .await
        .expect("the claim is still there");
    assert!(
        !content.ends_with(" (edited)"),
        "the outsider's edit is not stored: {content}"
    );
}

/// THE STATEMENT ARM IS KEPT (434 drops only the row arm). In its gap, the
/// attached agent itself, stamped as the principal, is refused ROL01 on an
/// UPDATE of what its own claim says, on an UPDATE of the claim's derived
/// belief cache alone, and on a DELETE; the claim is unchanged.
/// * POSITIVE CONTROL: while its human holds the role, the agent's same
///   content UPDATE lands.
///
/// Verified by mutation: with 434 also dropping `role_agent_write_check` on
/// `claims`, the agent's own writes in the gap land.
#[sqlx::test(migrations = "../../migrations")]
async fn the_attached_agent_itself_is_still_refused_rol01_in_its_gap(pool: PgPool) {
    const CACHE: &str = "UPDATE claims SET belief = 0.3 WHERE id = $1 AND $2::uuid IS NOT NULL";
    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let (w, _) = human(&pool, "team-writer").await;
    let attached = agent_of(&pool, h, "curator").await;
    let team = team_with_writers(&pool, h, attached, w).await;
    attach(&pool, ROLE, attached).await;
    let assignment = grant(&pool, ROLE, h, None).await;
    arm(&pool).await;
    let claim = insert_claim(&pool, attached, team).await.expect("claim");

    let held = run_as(&pool, Some(attached), team, AUTHOR_CLASSES[0].1, claim, w).await;
    assert_eq!(
        held.as_ref().ok(),
        Some(&1),
        "POSITIVE CONTROL: the agent edits its claim while its human holds the role: {held:?}"
    );
    end_assignment(&pool, assignment).await;
    let before: (String, Option<f64>) =
        sqlx::query_as("SELECT content, belief FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("row");

    for (what, sql) in [
        ("content UPDATE", AUTHOR_CLASSES[0].1),
        ("belief-cache-only UPDATE", CACHE),
        ("DELETE", AUTHOR_CLASSES[4].1),
    ] {
        assert_rol01(
            &run_as(&pool, Some(attached), team, sql, claim, w).await,
            &format!("the attached agent's own {what} of its claim in its gap"),
        );
    }
    let after: (String, Option<f64>) =
        sqlx::query_as("SELECT content, belief FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("the claim is still there");
    assert_eq!(after, before, "the refused writes changed nothing");
}

/// `docs/runbooks/434-undo.sql`, applied twice to a database migrated through
/// 434, returns the catalog to exactly what it was below 434 (166's
/// `claims_role_agent_author` row trigger back, nothing else touched), and
/// the row arm refuses again: the owner group's writer's edit of a gap role
/// agent's claim is ROL01 after the undo.
#[sqlx::test(migrations = false)]
async fn the_434_undo_restores_the_claims_row_arm(pool: PgPool) {
    migrate(&pool, &up_to_below(ROW_ARM_DROP_MIGRATION)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to_below(ROW_ARM_DROP_MIGRATION + 1)).await;
    assert_ne!(
        catalog(&pool).await,
        before,
        "CALIBRATION: 434 changed the catalog"
    );

    let undo = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
        format!("../../docs/runbooks/{ROW_ARM_DROP_MIGRATION}-undo.sql"),
    ))
    .expect("the 434 undo runbook");
    for run in 1..=2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the undo script applies (run {run}): {e}"));
    }
    let after = catalog(&pool).await;
    let left: Vec<&String> = after.difference(&before).collect();
    let lost: Vec<&String> = before.difference(&after).collect();
    assert!(
        left.is_empty() && lost.is_empty(),
        "the undo does not restore the catalog below 434.\nleft behind or changed: {left:#?}\n\
         missing or changed: {lost:#?}"
    );

    seed_role(&pool, ROLE).await;
    let (h, _) = human(&pool, "holder").await;
    let (w, _) = human(&pool, "team-writer").await;
    let attached = agent_of(&pool, h, "curator").await;
    let team = team_with_writers(&pool, h, attached, w).await;
    attach(&pool, ROLE, attached).await;
    let assignment = grant(&pool, ROLE, h, None).await;
    arm(&pool).await;
    end_assignment(&pool, assignment).await;
    let target = insert_claim(&pool, attached, team).await.expect("claim");
    assert_rol01(
        &run_as(&pool, Some(w), team, AUTHOR_CLASSES[0].1, target, w).await,
        "after the undo the row arm refuses the group writer's edit in the gap again",
    );
}

/// The supersede act, as a privileged (maintenance) session runs it, with
/// `actor` as the agent that wrote the successor. Returns the successor.
async fn supersede_as(pool: &PgPool, claim: Uuid, actor: Uuid) -> Uuid {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        let (new, _) = epigraph_db::ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            epigraph_core::ClaimId::from_uuid(claim),
            "a restatement by an agent that only supersedes",
            epigraph_core::TruthValue::new(0.6).expect("truth"),
            "writer-is-author pin",
            epigraph_db::SupersedeActor::new(actor, epigraph_db::SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("the act");
        tx.commit().await.expect("commit");
        (conn, new)
    })
    .await
}

/// Ownership P3 pins (backlog 3d02368f) on 161's AID05 and 248's
/// register-first rule: an identity whose ONLY writes are supersedes is, once
/// successors are credited to their writer, an identity that has AUTHORED
/// claims. So the host's registration refuses to adopt it `AID05` (it is not
/// an EpiClaw identity to adopt), and 248's attach no longer refuses it
/// `ROL03` (the attachment is not what refuses it; AID05 does).
///
/// Red at the pre-P3 contract: the successor was credited to the predecessor's
/// author, the writer authored nothing, so the attach was refused `ROL03` and
/// the registration adopted it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_identity_whose_only_writes_are_supersedes_is_an_author_to_aid05_and_248(pool: PgPool) {
    seed_role(&pool, ROLE).await;
    let (author, a_group) = fixture::seed_agent_with_group(&pool, "p3-pin-author").await;
    let (writer, _) = fixture::seed_agent_with_group(&pool, "p3-pin-supersede-only").await;
    let c = insert_claim(&pool, author, a_group)
        .await
        .expect("seed the author's claim");
    let new = supersede_as(&pool, c, writer).await;
    let credited: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(new)
        .fetch_one(&pool)
        .await
        .expect("the successor");
    assert_eq!(credited, writer, "the successor is credited to its writer");

    let adopted = try_adopt(&pool, writer).await;
    assert_eq!(
        code_of(&adopted).as_deref(),
        Some("AID05"),
        "the registration refuses an unregistered identity credited with a successor: {adopted:?}"
    );
    try_attach(&pool, ROLE, writer)
        .await
        .expect("248: an identity that authored claims unregistered is attached as before");
}
