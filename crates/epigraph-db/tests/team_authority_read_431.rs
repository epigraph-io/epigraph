//! Migration 431: the team-scoped authority read
//! (`epigraph_team_authority(group, agent)`) and its reader registry
//! (`team_authority_readers`).
//!
//! One question, one pair per call: is `agent` a live member of `group`, at
//! which role, and who is its live operator? Answered only to a principal on
//! the live reader registry or to a live admin of `group`; every call,
//! refusals included, leaves exactly one `team_authority.read` audit row.
//!
//! Every gate arm is driven on the APPLICATION ROLE through the production
//! stamp (`Viewer::resolve`, then `ScopedPool::read_as` on a downgraded
//! `epigraph_app` pool). The harness superuser would pass a `rolsuper` arm
//! the definer does not have, but a gate test on that pool would still prove
//! nothing about the application role.
//!
//! The team every test uses (`team`) is a verb-made team group (164) with:
//!
//! * `owner`, its admin, a registered human that ALSO holds the role-derived
//!   `writer` binding below (two live roles: it must be answered `admin`);
//! * `writer`, a registered human with a `writer` row;
//! * `reader`, a registered human with a `reader` row;
//! * `derived`, a registered human with NO row, a `writer` only through a live
//!   assignment of a role bound to the group (165, read through 249's
//!   time-aware derivation);
//! * `reader_plus`, a registered human with a direct `reader` row AND the
//!   role-derived `writer` binding (two live roles: it must be answered
//!   `writer`). 236's `epigraph_live_memberships_unbound` is a `UNION` of the
//!   direct rows and the derived ones, so each of these two members has two
//!   live rows in the group and only the read's highest-role ranking picks
//!   the answer. 165 never binds a role at `admin` ("role never confers
//!   admin"), so a derived admin cannot be built;
//! * `operated`, an agent live-linked to `writer` that holds its own `writer`
//!   row (its live operator is `writer`);
//! * `outsider_operated`, an agent live-linked to `owner` that is NOT a member
//!   (its live operator must not be disclosed);
//! * `outsider`, a registered human that is not a member.
//!
//! The resolver is the agent of an active `service` OAuth client registered
//! in `team_authority_readers` by the maintenance role.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{ScopedPool, SessionGucMode, Viewer};
use sqlx::PgPool;
use uuid::Uuid;

const READ_SQL: &str = "SELECT role, live_operator FROM public.epigraph_team_authority($1, $2)";
const AUDIT_TYPE: &str = "team_authority.read";

struct Team {
    group: Uuid,
    owner: Uuid,
    writer: Uuid,
    reader: Uuid,
    derived: Uuid,
    reader_plus: Uuid,
    operated: Uuid,
    outsider_operated: Uuid,
    outsider: Uuid,
}

/// Plant an `operator_links` row past every user trigger (replica mode skips
/// them, 122's `operator_links_operator_is_human` included), so a test can
/// reach a registry or read arm that the link guard keeps unreachable through
/// the front door: an operator that is not a registered human.
async fn plant_link_past_guards(pool: &PgPool, agent: Uuid, operator: Uuid, operator_group: Uuid) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("replica");
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $2, $3)",
    )
    .bind(agent)
    .bind(operator)
    .bind(operator_group)
    .execute(&mut *tx)
    .await
    .expect("plant the link past the guards");
    tx.commit().await.expect("commit");
}

async fn plant_link(pool: &PgPool, agent: Uuid, operator: Uuid, operator_group: Uuid) {
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $2, $3)",
    )
    .bind(agent)
    .bind(operator)
    .bind(operator_group)
    .execute(pool)
    .await
    .expect("link the agent to its human");
}

async fn add_row(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("membership row");
}

async fn team(pool: &PgPool, name: &str) -> Team {
    let (owner, owner_home) = fixture::seed_human_operator(pool, &format!("{name}-owner")).await;
    let (writer, writer_home) = fixture::seed_human_operator(pool, &format!("{name}-writer")).await;
    let (reader, _) = fixture::seed_human_operator(pool, &format!("{name}-reader")).await;
    let (derived, _) = fixture::seed_human_operator(pool, &format!("{name}-derived")).await;
    let (reader_plus, _) = fixture::seed_human_operator(pool, &format!("{name}-reader-plus")).await;
    let (outsider, _) = fixture::seed_human_operator(pool, &format!("{name}-outsider")).await;
    let (operated, _) = fixture::seed_agent_with_group(pool, &format!("{name}-operated")).await;
    let (outsider_operated, _) =
        fixture::seed_agent_with_group(pool, &format!("{name}-outsider-operated")).await;
    let group = fixture::verb_team_group(pool, &format!("Synthetic {name} Team"), owner).await;
    fixture::verb_team_group_add(pool, group, writer, "writer").await;
    fixture::verb_team_group_add(pool, group, reader, "reader").await;
    fixture::verb_team_group_add(pool, group, reader_plus, "reader").await;
    let role = format!("role:team-authority-{name}");
    fixture::bind_new_role_to_group(pool, &role, group, "writer", false).await;
    fixture::grant_role_now(pool, &role, derived).await;
    fixture::grant_role_now(pool, &role, reader_plus).await;
    fixture::grant_role_now(pool, &role, owner).await;
    plant_link(pool, operated, writer, writer_home).await;
    add_row(pool, group, operated, "writer").await;
    plant_link(pool, outsider_operated, owner, owner_home).await;
    assert!(
        !fixture::has_unrevoked_row(pool, group, derived).await,
        "PREMISE: the derived member holds no row"
    );
    for (who, member) in [("owner", owner), ("reader_plus", reader_plus)] {
        let live: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM public.epigraph_live_memberships_unbound($1) WHERE group_id = $2",
        )
        .bind(member)
        .bind(group)
        .fetch_one(pool)
        .await
        .expect("count live rows");
        assert_eq!(live, 2, "PREMISE: {who} holds two live roles in the group");
    }
    Team {
        group,
        owner,
        writer,
        reader,
        derived,
        reader_plus,
        operated,
        outsider_operated,
        outsider,
    }
}

/// An active `service` OAuth client with its agent pinned; returns
/// `(client row id, agent id)`.
async fn service_client(pool: &PgPool, label: &str) -> (Uuid, Uuid) {
    let (agent, _) = fixture::seed_agent_with_group(pool, label).await;
    let client = client_for(pool, agent, "service", "active").await;
    (client, agent)
}

async fn client_for(pool: &PgPool, agent: Uuid, client_type: &str, status: &str) -> Uuid {
    new_client(pool, Some(agent), client_type, status).await
}

/// An OAuth client row past the table's CHECKs: a service client carries a
/// legal entity, an agent client an owner (another client's row id, here a
/// fresh service client's).
async fn new_client(pool: &PgPool, agent: Option<Uuid>, client_type: &str, status: &str) -> Uuid {
    let owner: Option<Uuid> = if client_type == "agent" {
        Some(Box::pin(new_client(pool, None, "service", "active")).await)
    } else {
        None
    };
    sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id, owner_id, legal_entity_name, \
                                    legal_contact_email) \
         VALUES ($1, 'team authority fixture client', $2, ARRAY['groups:authority'], $3, $4, \
                 $5, 'Fixture Org', 'fixture@example.invalid') \
         RETURNING id",
    )
    .bind(format!("team-authority-{}", Uuid::new_v4()))
    .bind(client_type)
    .bind(status)
    .bind(agent)
    .bind(owner)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("{client_type} client: {e}"))
}

/// Register `client` as a team-authority reader on the maintenance role.
async fn register(pool: &PgPool, client: Uuid, reason: &str) -> Result<bool, sqlx::Error> {
    let reason = reason.to_string();
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = sqlx::query_scalar(
            "SELECT registered_now FROM public.epigraph_register_team_authority_reader($1, $2)",
        )
        .bind(client)
        .bind(reason)
        .fetch_one(&mut *conn)
        .await;
        (conn, r)
    })
    .await
}

async fn revoke(pool: &PgPool, client: Uuid) -> bool {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = sqlx::query_scalar(
            "SELECT revoked_now FROM public.epigraph_revoke_team_authority_reader($1, $2)",
        )
        .bind(client)
        .bind("fixture revoke")
        .fetch_one(&mut *conn)
        .await;
        (conn, r)
    })
    .await
    .expect("the maintenance role revokes the reader")
}

async fn registered_resolver(pool: &PgPool, label: &str) -> (Uuid, Uuid) {
    let (client, agent) = service_client(pool, label).await;
    assert!(
        register(pool, client, "fixture resolver")
            .await
            .expect("register"),
        "PREMISE: the resolver registers"
    );
    (client, agent)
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

/// `epigraph_team_authority(group, agent)` as `as_agent` calls it on the
/// application role, stamped from `as_agent`'s resolved viewer.
async fn ask(
    pool: &PgPool,
    scoped: &ScopedPool,
    as_agent: Uuid,
    group: Uuid,
    agent: Uuid,
) -> (String, Option<Uuid>) {
    let viewer = Viewer::resolve(pool, as_agent).await.expect("resolve");
    let mut read = scoped.read_as(&viewer).await.expect("read_as");
    let rows: Vec<(String, Option<Uuid>)> = sqlx::query_as(READ_SQL)
        .bind(group)
        .bind(agent)
        .fetch_all(&mut *read)
        .await
        .expect("the read answers without raising");
    assert_eq!(rows.len(), 1, "exactly one row per call: {rows:?}");
    rows.into_iter().next().unwrap()
}

async fn audit_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
        .bind(AUDIT_TYPE)
        .fetch_one(pool)
        .await
        .expect("audit count")
}

fn answered(role: &str, op: Option<Uuid>) -> (String, Option<Uuid>) {
    (role.to_string(), op)
}

fn refused() -> (String, Option<Uuid>) {
    ("refused".to_string(), None)
}

/// One answer row: `(role, live_operator)`.
type Answer = (String, Option<Uuid>);

/// Every member's answer, as the expected rows: the highest live role
/// (direct or role-derived) and, for a member only, its live operator.
fn expected_answers(t: &Team) -> Vec<(&'static str, Uuid, Answer)> {
    vec![
        (
            "the admin (also a role-derived writer)",
            t.owner,
            answered("admin", None),
        ),
        ("a writer", t.writer, answered("writer", None)),
        ("a reader", t.reader, answered("reader", None)),
        ("a role-derived writer", t.derived, answered("writer", None)),
        (
            "a direct reader that is also a role-derived writer",
            t.reader_plus,
            answered("writer", None),
        ),
        (
            "an operated writer",
            t.operated,
            answered("writer", Some(t.writer)),
        ),
        (
            "an operated non-member",
            t.outsider_operated,
            answered("none", None),
        ),
        ("a non-member human", t.outsider, answered("none", None)),
        ("an unknown agent", Uuid::new_v4(), answered("none", None)),
    ]
}

/// A registered resolver gets every member's role and live operator; a
/// non-member, operated or not, and an unknown id get `none` with no
/// operator (the read is not an operator oracle for non-members).
#[sqlx::test(migrations = "../../migrations")]
async fn a_registered_reader_gets_each_members_role_and_live_operator(pool: PgPool) {
    let t = team(&pool, "reader").await;
    let (_, resolver) = registered_resolver(&pool, "resolver").await;
    let scoped = app_scoped(&pool).await;
    for (who, agent, want) in expected_answers(&t) {
        let got = ask(&pool, &scoped, resolver, t.group, agent).await;
        assert_eq!(got, want, "{who}: the resolver's answer");
    }
}

/// A live admin of the group gets the same answers; an admin of ANOTHER
/// group does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_admin_of_the_group_gets_the_same_answers(pool: PgPool) {
    let t = team(&pool, "admin").await;
    let other = team(&pool, "other").await;
    let scoped = app_scoped(&pool).await;
    for (who, agent, want) in expected_answers(&t) {
        let got = ask(&pool, &scoped, t.owner, t.group, agent).await;
        assert_eq!(got, want, "{who}: the group admin's answer");
    }
    let got = ask(&pool, &scoped, other.owner, t.group, t.writer).await;
    assert_eq!(got, refused(), "another group's admin is refused");
}

/// A plain writer, a reader, a role-derived writer, an operated writer, a
/// non-member, an instance custodian, an unregistered service client and an
/// unstamped session are all refused, with nothing about the pair disclosed.
#[sqlx::test(migrations = "../../migrations")]
async fn every_other_principal_is_refused(pool: PgPool) {
    let t = team(&pool, "refuse").await;
    let (_, unregistered) = service_client(&pool, "unregistered").await;
    let (custodian, _) = fixture::seed_human_operator(&pool, "custodian").await;
    fixture::make_custodian(&pool, custodian).await;
    let scoped = app_scoped(&pool).await;
    for (who, caller) in [
        ("a plain writer", t.writer),
        ("a reader", t.reader),
        ("a role-derived writer", t.derived),
        ("an operated writer", t.operated),
        ("a non-member", t.outsider),
        ("an instance custodian", custodian),
        ("an unregistered service client", unregistered),
    ] {
        for subject in [t.owner, t.writer, t.outsider] {
            let got = ask(&pool, &scoped, caller, t.group, subject).await;
            assert_eq!(got, refused(), "{who} asking about {subject}");
        }
    }

    // An unstamped application session names no principal.
    let raw = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let rows: Vec<(String, Option<Uuid>)> = sqlx::query_as(READ_SQL)
        .bind(t.group)
        .bind(t.writer)
        .fetch_all(&raw)
        .await
        .expect("the unstamped read answers without raising");
    assert_eq!(rows, vec![refused()], "an unstamped session is refused");
}

/// The registry is re-checked at every read: a revoked row, a suspended
/// client, a second live client of the agent and a later operator link each
/// end the reader's answer.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reader_that_stops_qualifying_is_refused(pool: PgPool) {
    let t = team(&pool, "lapse").await;
    let scoped = app_scoped(&pool).await;

    let (revoked_client, revoked) = registered_resolver(&pool, "revoked").await;
    assert_eq!(
        ask(&pool, &scoped, revoked, t.group, t.writer).await,
        answered("writer", None),
        "PREMISE: the reader answers before its revoke"
    );
    assert!(revoke(&pool, revoked_client).await, "PREMISE: revoked now");
    assert_eq!(
        ask(&pool, &scoped, revoked, t.group, t.writer).await,
        refused(),
        "a revoked reader"
    );

    let (suspended_client, suspended) = registered_resolver(&pool, "suspended").await;
    sqlx::query("UPDATE oauth_clients SET status = 'suspended' WHERE id = $1")
        .bind(suspended_client)
        .execute(&pool)
        .await
        .expect("suspend the client");
    assert_eq!(
        ask(&pool, &scoped, suspended, t.group, t.writer).await,
        refused(),
        "a reader whose client is suspended"
    );

    let (_, doubled) = registered_resolver(&pool, "doubled").await;
    client_for(&pool, doubled, "service", "active").await;
    assert_eq!(
        ask(&pool, &scoped, doubled, t.group, t.writer).await,
        refused(),
        "a reader whose agent gained a second live client"
    );

    let (_, linked) = registered_resolver(&pool, "linked-later").await;
    let (human, home) = fixture::seed_human_operator(&pool, "later-operator").await;
    plant_link(&pool, linked, human, home).await;
    assert_eq!(
        ask(&pool, &scoped, linked, t.group, t.writer).await,
        refused(),
        "a reader that was linked to an operator after registering"
    );

    // 352's registration guard refuses a system agent that is the principal
    // of a non-revoked OAuth client, so a live reader cannot become one
    // through the registry's front door. Plant the row past that guard
    // (replica mode skips user triggers) to prove the read re-checks it.
    let (_, made_system) = registered_resolver(&pool, "system-later").await;
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("replica");
    sqlx::query(
        "INSERT INTO public.system_agents (role, agent_id, registered_public_key, reason) \
         VALUES ('workflow-ingest', $1, decode(md5($1::text), 'hex'), 'planted past the 352 guard')",
    )
    .bind(made_system)
    .execute(&mut *tx)
    .await
    .expect("plant a system-agent row");
    tx.commit().await.expect("commit");
    assert_eq!(
        ask(&pool, &scoped, made_system, t.group, t.writer).await,
        refused(),
        "a reader whose agent became a system agent"
    );
}

/// The read re-checks the reader's CLIENT, not only its registry row: a
/// registered reader whose client is later changed to an `agent` client, or
/// re-pointed at another agent, is refused; so is a reader that later
/// OPERATES another agent (the `operator_id` side of the link re-check). Each
/// case first answers, so the refusal is the change's doing.
///
/// The read's `NOT epigraph_is_human_operator(caller)` re-check is defence in
/// depth that no state reaches alone: 122 counts an agent as a human operator
/// only while it holds an ACTIVE `human` client, which is always a second
/// live client of the agent, and the second-client re-check refuses that
/// first. It is therefore not driven here.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reader_whose_client_changes_or_that_operates_an_agent_is_refused(pool: PgPool) {
    let t = team(&pool, "reshape").await;
    let scoped = app_scoped(&pool).await;

    // client_type: service -> agent (an agent client carries an owner).
    let (retyped_client, retyped) = registered_resolver(&pool, "retyped").await;
    assert_eq!(
        ask(&pool, &scoped, retyped, t.group, t.writer).await,
        answered("writer", None),
        "PREMISE: the reader answers before its client is retyped"
    );
    let owner_client = new_client(&pool, None, "service", "active").await;
    sqlx::query("UPDATE oauth_clients SET client_type = 'agent', owner_id = $2 WHERE id = $1")
        .bind(retyped_client)
        .bind(owner_client)
        .execute(&pool)
        .await
        .expect("retype the client as an agent client");
    assert_eq!(
        ask(&pool, &scoped, retyped, t.group, t.writer).await,
        refused(),
        "a reader whose client is no longer a service client"
    );

    // agent_id re-pointed at a fresh agent: the registry row still names the
    // old agent, whose client no longer carries it.
    let (repointed_client, repointed) = registered_resolver(&pool, "repointed").await;
    assert_eq!(
        ask(&pool, &scoped, repointed, t.group, t.writer).await,
        answered("writer", None),
        "PREMISE: the reader answers before its client is re-pointed"
    );
    let (elsewhere, _) = fixture::seed_agent_with_group(&pool, "repointed-to").await;
    sqlx::query("UPDATE oauth_clients SET agent_id = $2 WHERE id = $1")
        .bind(repointed_client)
        .bind(elsewhere)
        .execute(&pool)
        .await
        .expect("re-point the client at another agent");
    assert_eq!(
        ask(&pool, &scoped, repointed, t.group, t.writer).await,
        refused(),
        "a reader whose client now carries another agent"
    );

    // The reader becomes the OPERATOR of another agent (planted past 122's
    // link guard, which admits only a registered human as an operator).
    let (_, operating) = registered_resolver(&pool, "operating-later").await;
    let operating_home: Uuid = sqlx::query_scalar(
        "SELECT id FROM groups WHERE did_key = 'did:epigraph:personal:' || $1::text",
    )
    .bind(operating)
    .fetch_one(&pool)
    .await
    .expect("the reader's home group");
    assert_eq!(
        ask(&pool, &scoped, operating, t.group, t.writer).await,
        answered("writer", None),
        "PREMISE: the reader answers before it operates an agent"
    );
    let (operated, _) = fixture::seed_agent_with_group(&pool, "operated-later").await;
    plant_link_past_guards(&pool, operated, operating, operating_home).await;
    assert_eq!(
        ask(&pool, &scoped, operating, t.group, t.writer).await,
        refused(),
        "a reader that now operates another agent"
    );
}

/// Every call writes exactly one `team_authority.read` row, refusals
/// included, naming the CALLER as `agent_id` (never the subject) and the
/// asked pair in `details`.
#[sqlx::test(migrations = "../../migrations")]
async fn every_call_writes_exactly_one_audit_row(pool: PgPool) {
    let t = team(&pool, "audit").await;
    let (_, resolver) = registered_resolver(&pool, "audit-resolver").await;
    let scoped = app_scoped(&pool).await;
    for (who, caller, want_success) in [
        ("the resolver", resolver, true),
        ("the admin", t.owner, true),
        ("a plain writer (refused)", t.writer, false),
        ("a non-member (refused)", t.outsider, false),
    ] {
        let before = audit_count(&pool).await;
        ask(&pool, &scoped, caller, t.group, t.derived).await;
        assert_eq!(audit_count(&pool).await, before + 1, "{who}: one audit row");
        let (agent, success, group, subject): (Option<Uuid>, Option<bool>, String, String) =
            sqlx::query_as(
                "SELECT agent_id, success, details->>'group_id', details->>'agent_id' \
                   FROM security_events WHERE event_type = $1 \
                  ORDER BY created_at DESC, id DESC LIMIT 1",
            )
            .bind(AUDIT_TYPE)
            .fetch_one(&pool)
            .await
            .expect("the audit row");
        assert_eq!(agent, Some(caller), "{who}: agent_id is the caller");
        assert_eq!(success, Some(want_success), "{who}: success");
        assert_eq!(group, t.group.to_string(), "{who}: details.group_id");
        assert_eq!(subject, t.derived.to_string(), "{who}: details.agent_id");
    }

    let raw = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let before = audit_count(&pool).await;
    let _: Vec<(String, Option<Uuid>)> = sqlx::query_as(READ_SQL)
        .bind(t.group)
        .bind(t.writer)
        .fetch_all(&raw)
        .await
        .expect("unstamped read");
    assert_eq!(
        audit_count(&pool).await,
        before + 1,
        "an unstamped refusal is audited too"
    );
}

/// No application session can forge a `team_authority.` audit row, in any
/// spelling of the prefix, even under its own principal.
#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_cannot_forge_a_team_authority_audit_row(pool: PgPool) {
    let t = team(&pool, "forge").await;
    let scoped = app_scoped(&pool).await;
    let viewer = Viewer::resolve(&pool, t.owner).await.expect("resolve");
    for spelling in ["team_authority.read", " Team_Authority.read"] {
        let mut read = scoped.read_as(&viewer).await.expect("read_as");
        let err = sqlx::query(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ($1, $2, true, '{}'::jsonb)",
        )
        .bind(spelling)
        .bind(t.owner)
        .execute(&mut *read)
        .await
        .expect_err("the forged row is refused");
        let code = err
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.to_string());
        assert_eq!(code.as_deref(), Some("42501"), "{spelling:?}: {err}");
    }
    // Calibration: another type under the caller's own principal is admitted.
    let mut read = scoped.read_as(&viewer).await.expect("read_as");
    sqlx::query(
        "INSERT INTO security_events (event_type, agent_id, success, details) \
         VALUES ('fixture.calibration', $1, true, '{}'::jsonb)",
    )
    .bind(t.owner)
    .execute(&mut *read)
    .await
    .expect("CALIBRATION: an ordinary own-principal row is admitted");
}

/// The posture: the read is a maintenance-owned definer on the pinned path,
/// executable by the application role and not by PUBLIC; the registry and
/// its two definers are maintenance-only; the unbound membership read stays
/// ungranted to the application role.
#[sqlx::test(migrations = "../../migrations")]
async fn the_read_and_the_registry_keep_their_posture(pool: PgPool) {
    let (owner, secdef, config, volatile): (String, bool, Option<Vec<String>>, String) =
        sqlx::query_as(
            "SELECT pg_get_userbyid(p.proowner)::text, p.prosecdef, p.proconfig, \
                    p.provolatile::text \
               FROM pg_proc p WHERE p.oid = 'public.epigraph_team_authority(uuid, uuid)'::regprocedure",
        )
        .fetch_one(&pool)
        .await
        .expect("the read exists");
    assert_eq!(owner, "epigraph_maintenance");
    assert!(secdef, "the read is SECURITY DEFINER");
    assert_eq!(
        config,
        Some(vec!["search_path=pg_catalog, pg_temp".to_string()])
    );
    assert_eq!(volatile, "v", "the read writes its audit row: VOLATILE");

    for (role, signature, expected) in [
        (
            "epigraph_app",
            "public.epigraph_team_authority(uuid, uuid)",
            true,
        ),
        (
            "public",
            "public.epigraph_team_authority(uuid, uuid)",
            false,
        ),
        (
            "epigraph_app",
            "public.epigraph_live_memberships_unbound(uuid)",
            false,
        ),
        (
            "epigraph_app",
            "public.epigraph_register_team_authority_reader(uuid, text)",
            false,
        ),
        (
            "epigraph_app",
            "public.epigraph_revoke_team_authority_reader(uuid, text)",
            false,
        ),
        (
            "epigraph_maintenance",
            "public.epigraph_register_team_authority_reader(uuid, text)",
            true,
        ),
        (
            "epigraph_maintenance",
            "public.epigraph_revoke_team_authority_reader(uuid, text)",
            true,
        ),
    ] {
        let can: bool = if role == "public" {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_proc p, aclexplode(COALESCE(p.proacl, \
                        acldefault('f', p.proowner))) a \
                  WHERE p.oid = $1::regprocedure AND a.grantee = 0 \
                    AND a.privilege_type = 'EXECUTE')",
            )
            .bind(signature)
            .fetch_one(&pool)
            .await
            .expect("PUBLIC acl")
        } else {
            sqlx::query_scalar("SELECT has_function_privilege($1, $2, 'EXECUTE')")
                .bind(role)
                .bind(signature)
                .fetch_one(&pool)
                .await
                .expect("privilege")
        };
        assert_eq!(can, expected, "{role} EXECUTE on {signature}");
    }

    for privilege in ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"] {
        let can: bool = sqlx::query_scalar("SELECT has_table_privilege($1, $2, $3)")
            .bind("epigraph_app")
            .bind("public.team_authority_readers")
            .bind(privilege)
            .fetch_one(&pool)
            .await
            .expect("table privilege");
        assert!(!can, "epigraph_app {privilege} on team_authority_readers");
    }

    for trigger in [
        "team_authority_readers_guard_insert",
        "team_authority_readers_guard_update",
        "team_authority_readers_refuse_delete",
        "team_authority_readers_audit",
    ] {
        let enabled: Option<String> = sqlx::query_scalar(
            "SELECT t.tgenabled::text FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
              WHERE c.relname = 'team_authority_readers' AND t.tgname = $1 \
                AND NOT t.tgisinternal",
        )
        .bind(trigger)
        .fetch_optional(&pool)
        .await
        .expect("trigger lookup");
        assert_eq!(enabled.as_deref(), Some("O"), "{trigger} exists and fires");
    }
}

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.to_string())
}

/// The registry admits only an active service client's own agent, and
/// refuses a human client, a human operator's agent, a linked agent, an
/// operating agent, a system agent, a client with no agent, a suspended
/// client, an agent with a second live client and a missing reason; an
/// application session cannot write it at all. Each admitted change is
/// audited.
///
/// Every arm raises 55000, so each case also asserts the arm's own message:
/// the arm that refused is the one named, and deleting an arm moves its case
/// onto a later arm's message (or onto an admission). A human operator's
/// service client cannot be built with only one disqualifier: 122 makes an
/// agent a human operator only while it holds an ACTIVE `human` client, which
/// is always also a second live client. The message pins the human-operator
/// arm, which the guard checks first. The operating-agent case plants its
/// link past 122's link guard, because that guard admits only a registered
/// human as an operator, which the human-operator arm would refuse first.
#[sqlx::test(migrations = "../../migrations")]
async fn the_registry_refuses_ineligible_clients(pool: PgPool) {
    // A human client of a registered human.
    let (human, home) = fixture::seed_human_operator(&pool, "reg-human").await;
    let human_client: Uuid = sqlx::query_scalar("SELECT id FROM oauth_clients WHERE agent_id = $1")
        .bind(human)
        .fetch_one(&pool)
        .await
        .expect("the human's client");
    // A service client whose agent is a registered human operator.
    let human_service = client_for(&pool, human, "service", "active").await;
    // A service client whose agent is linked to a human.
    let (linked_client, linked) = service_client(&pool, "reg-linked").await;
    plant_link(&pool, linked, human, home).await;
    // A service client whose agent is a registered system agent.
    let (system, _) = fixture::seed_agent_with_group(&pool, "reg-system").await;
    assert!(fixture::register_system_agent(&pool, system).await);
    let system_client = client_for(&pool, system, "service", "active").await;
    // A service client that has not minted (no agent).
    let agentless = new_client(&pool, None, "service", "active").await;
    // A suspended service client.
    let (suspended, _) = {
        let (agent, _) = fixture::seed_agent_with_group(&pool, "reg-suspended").await;
        (
            client_for(&pool, agent, "service", "suspended").await,
            agent,
        )
    };
    // An agent with two live service clients.
    let (doubled, doubled_agent) = service_client(&pool, "reg-doubled").await;
    client_for(&pool, doubled_agent, "service", "active").await;
    // An agent client (not a service client).
    let (agent_client_agent, _) = fixture::seed_agent_with_group(&pool, "reg-agent-type").await;
    let agent_client = client_for(&pool, agent_client_agent, "agent", "active").await;
    // A service client whose agent OPERATES another agent: its only
    // disqualifier is the `operator_id` side of the link arm.
    let (operating, operating_home) = fixture::seed_agent_with_group(&pool, "reg-operating").await;
    let operating_client = client_for(&pool, operating, "service", "active").await;
    let (operated, _) = fixture::seed_agent_with_group(&pool, "reg-operated").await;
    plant_link_past_guards(&pool, operated, operating, operating_home).await;

    for (who, client, arm) in [
        ("a human client", human_client, "only a service client"),
        (
            "a human operator's service client",
            human_service,
            "is a registered human operator",
        ),
        (
            "a linked agent's client",
            linked_client,
            "holds or operates an operator link",
        ),
        (
            "an operating agent's client",
            operating_client,
            "holds or operates an operator link",
        ),
        (
            "a system agent's client",
            system_client,
            "is a registered system agent",
        ),
        ("a client with no agent", agentless, "has no agent yet"),
        ("a suspended client", suspended, "not active"),
        (
            "an agent with a second live client",
            doubled,
            "another OAuth client that is not revoked",
        ),
        (
            "an agent-type client",
            agent_client,
            "only a service client",
        ),
    ] {
        let err = register(&pool, client, "fixture")
            .await
            .expect_err(&format!("{who} is refused"));
        assert_eq!(sqlstate(&err).as_deref(), Some("55000"), "{who}: {err}");
        assert!(
            err.to_string().contains(arm),
            "{who}: refused by the arm saying {arm:?}: {err}"
        );
    }

    let (ok_client, ok_agent) = service_client(&pool, "reg-ok").await;
    let err = register(&pool, ok_client, "  ")
        .await
        .expect_err("no reason");
    assert_eq!(sqlstate(&err).as_deref(), Some("22004"), "{err}");

    // The application role cannot write the registry directly.
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let err =
        sqlx::query("INSERT INTO team_authority_readers (client_id, reason) VALUES ($1, 'x')")
            .bind(ok_client)
            .execute(&app)
            .await
            .expect_err("the app role cannot insert");
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // Admitted: one platform audit row, idempotent on a re-run.
    let audits = |t: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM security_events WHERE event_type = $1 AND agent_id = $2",
            )
            .bind(t)
            .bind(ok_agent)
            .fetch_one(&pool)
            .await
            .expect("count")
        }
    };
    assert!(register(&pool, ok_client, "the resolver")
        .await
        .expect("ok"));
    assert!(
        !register(&pool, ok_client, "the resolver")
            .await
            .expect("re-run"),
        "a re-run registers nothing new"
    );
    assert_eq!(audits("platform.team_authority_reader_registered").await, 1);

    // Revoke is final: no revive, no edit, no delete.
    assert!(revoke(&pool, ok_client).await);
    assert!(
        !revoke(&pool, ok_client).await,
        "a second revoke is a no-op"
    );
    assert_eq!(audits("platform.team_authority_reader_revoked").await, 1);
    let err = register(&pool, ok_client, "again")
        .await
        .expect_err("no revive");
    assert_eq!(sqlstate(&err).as_deref(), Some("55000"), "{err}");
    let maint = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let err = sqlx::query("DELETE FROM team_authority_readers WHERE client_id = $1")
        .bind(ok_client)
        .execute(&maint)
        .await
        .expect_err("no delete");
    assert!(
        matches!(sqlstate(&err).as_deref(), Some("55000") | Some("42501")),
        "{err}"
    );
    let err = sqlx::query("DELETE FROM team_authority_readers WHERE client_id = $1")
        .bind(ok_client)
        .execute(&pool)
        .await
        .expect_err("no delete on any session");
    assert_eq!(sqlstate(&err).as_deref(), Some("55000"), "{err}");
}

/// `docs/runbooks/431-undo.sql` takes every 431 object back out, records one
/// `platform.team_authority_readers_dropped` row naming the live readers it
/// ends, keeps the history rows, and is idempotent (a second run records and
/// drops nothing).
#[sqlx::test(migrations = "../../migrations")]
async fn the_431_undo_drops_every_object_and_is_idempotent(pool: PgPool) {
    let t = team(&pool, "undo").await;
    let (_, resolver) = registered_resolver(&pool, "undo-resolver").await;
    let scoped = app_scoped(&pool).await;
    assert_eq!(
        ask(&pool, &scoped, resolver, t.group, t.writer).await,
        answered("writer", None),
        "PREMISE: the read answers before the undo"
    );
    let undo = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/runbooks/431-undo.sql"
    ))
    .expect("read the undo runbook");
    let objects = |pool: PgPool| async move {
        let n: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM pg_proc WHERE pronamespace = 'public'::regnamespace \
                       AND proname LIKE '%team\\_authority%') \
                  + (SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace \
                       AND relname = 'team_authority_readers') \
                  + (SELECT count(*) FROM pg_policy \
                      WHERE polname = 'security_events_team_authority_privileged')",
        )
        .fetch_one(&pool)
        .await
        .expect("count 431 objects");
        n
    };
    assert_eq!(
        objects(pool.clone()).await,
        9,
        "PREMISE: seven functions, the table, the policy"
    );
    let history = |pool: PgPool| async move {
        let n: (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE event_type = 'team_authority.read'), \
                    count(*) FILTER (WHERE event_type = 'platform.team_authority_readers_dropped' \
                                       AND (details->>'live_readers')::int = 1) \
               FROM security_events",
        )
        .fetch_one(&pool)
        .await
        .expect("count history rows");
        n
    };
    let (reads, _) = history(pool.clone()).await;
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(
            objects(pool.clone()).await,
            0,
            "{run} run: every 431 object is gone"
        );
        assert_eq!(
            history(pool.clone()).await,
            (reads, 1),
            "{run} run: the read history stays and ONE dropped row is recorded"
        );
    }
}
