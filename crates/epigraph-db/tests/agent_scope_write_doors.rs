//! Migration 370 (backlog 30ef13a8 and f363aea6): the declared agent scopes
//! (356's `agent_scopes`) are enforced at the write doors once
//! `agent_scope_arming` is armed, and nothing changes while it is not.
//!
//! The doors and their classes:
//!
//! * `claim_write`: `epigraph_require_writer_scope`, the claims path's
//!   writer scope (called by the claims trigger while the operator binding
//!   is armed), and the claim row doors (a claim INSERT, and a re-open of a
//!   retired claim) on the scope switch alone;
//! * `evidence_write`: an INSERT, UPDATE or DELETE of an `evidence` row;
//! * `edge_write`: an INSERT, UPDATE or DELETE of an `edges` row (a
//!   `('public', world)` edge is charged to the writer's own group);
//! * `label_write`: an UPDATE that changes a claim's `labels`;
//! * `share_publicize`: `epigraph_publicize_claims` (each owner group it
//!   widens) and `epigraph_share_claims_with_team` (the home group).
//!
//! What is pinned, every write on a session whose `session_user` is the
//! deployed application role (`SET SESSION AUTHORIZATION`), stamped as the
//! principal under test, with the target group in the stamped read and write
//! sets (the GUCs are application-settable, so row security admits the write
//! and the door under test is what decides):
//!
//! * `armed_each_class_refuses_an_agent_without_its_row_and_admits_it_with`:
//!   per class, an armed agent holding EVERY other class's row in the group
//!   but not this one is refused `AGS01` (SQLSTATE 42501); with the row it
//!   writes, first with the operator binding disarmed, then armed. The
//!   `claim_write` agent is operated: its operator writes the group, so the
//!   writer scope's own check admits it.
//! * `armed_an_agent_of_the_default_type_is_charged_and_can_be_granted`: an
//!   agent created with 001's default `agent_type` ('human') that is not a
//!   registered human operator is refused with no row, is granted one, and
//!   then writes; a catalogued role node is still refused a grant.
//! * `armed_a_world_edge_is_charged_to_the_writers_group`: an edge written
//!   `('public', world)` needs `edge_write` in the writer's own group.
//! * `armed_a_cascade_delete_is_not_charged`: deleting an evidence row also
//!   deletes its edges in 115's maintenance-owned cascade, which needs no
//!   `edge_write`; deleting the edge itself does.
//! * `armed_a_revoked_or_expired_scope_and_another_level_admit_nothing`: a
//!   revoked row, a row whose window has ended, a row in another group and
//!   a REPEATABLE READ transaction are each refused.
//! * `disarmed_every_door_writes_as_before`: disarmed, the same agents with
//!   no row at all write through every door.
//! * `disarmed_the_restated_bodies_are_their_predecessors`: each restated
//!   body minus its one inserted statement (the guard: with its one re-keyed
//!   test put back) is its predecessor's text (md5).
//! * `armed_a_human_and_an_admin_session_are_unaffected`: armed, a human
//!   operator with no row writes through every door, and a maintenance
//!   session writes for an agent with no row.
//! * `the_application_role_cannot_ask_about_another_agent`: the check
//!   itself is not executable by the application role, and the refusal
//!   names no operator.
//! * `the_370_undo_restores_the_bodies_and_drops_the_doors`: the undo
//!   restores 361's, 354's and 356's bodies byte for byte (owner and ACL
//!   kept), drops the five triggers and three functions, and a second run
//!   changes nothing.
//!
//! # Verified to fail
//!
//! * Without migration 370 (the file moved out of `migrations/`): every
//!   test fails (no refusal is raised armed; the functions and runbook are
//!   absent).
//! * Each inserted statement removed alone from 370 (the writer scope's
//!   `PERFORM`, publicize's, share's) and each of the five `CREATE
//!   TRIGGER`s removed alone: the matching class in
//!   `armed_each_class_refuses_an_agent_without_its_row_and_admits_it_with`
//!   writes where it must be refused (the claim row doors: in the
//!   binding-disarmed pass).
//! * The check's human test keyed on `agent_type` again: the default-typed
//!   agent writes with no row in
//!   `armed_an_agent_of_the_default_type_is_charged_and_can_be_granted`;
//!   the guard keyed on it again: its grant is refused AGS02 there.
//! * The UPDATE event, or the DELETE event, dropped from the evidence or the
//!   edge trigger: the matching `EdgeUpdate` / `EvidenceDelete` /
//!   `EdgeDelete` arm of the same test writes where it must be refused.
//! * The world-group fallback removed from the wrapper: fails
//!   `armed_a_world_edge_is_charged_to_the_writers_group`.
//! * The READ COMMITTED condition removed from the check: fails the
//!   REPEATABLE READ arm of
//!   `armed_a_revoked_or_expired_scope_and_another_level_admit_nothing`.

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::{Executor, PgPool};
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// The migrations up to and including `max`: the body checks run on a
/// database migrated through 370, since a later migration (406) re-states
/// publicize and share on top of 370's bodies.
fn up_to(max: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    conn.execute("RESET ALL").await.expect("RESET ALL");
}

const AGS01: &str = "AGS01";
const CLASSES: [&str; 5] = [
    "claim_write",
    "evidence_write",
    "edge_write",
    "label_write",
    "share_publicize",
];

/// The statements 370 inserted into each restated body, byte for byte.
const FRAGMENT_WRITER_SCOPE: &str = "    -- 370: once armed, an agent writes a claim into a group only under a\n    -- live declared claim_write scope there (a no-op disarmed).\n    PERFORM public.epigraph_require_agent_scope(p_agent, p_group, 'claim_write');\n";
const FRAGMENT_PUBLICIZE: &str = "    -- 370: once armed, an agent widens only a group it holds a live declared\n    -- share_publicize scope in (a no-op disarmed).\n    PERFORM public.epigraph_require_agent_scope(v_principal, o.g, 'share_publicize')\n       FROM unnest(v_owners) AS o(g) ORDER BY o.g;\n\n";
const FRAGMENT_SHARE: &str = "    -- 370: once armed, an agent shares only out of a group it holds a live\n    -- declared share_publicize scope in (a no-op disarmed).\n    PERFORM public.epigraph_require_agent_scope(v_principal, v_home, 'share_publicize');\n\n";

/// 356's grant guard: the one human test 370 re-keys, before and after.
const GUARD_356_HUMAN: &str = "        IF public.epigraph_is_human_operator(NEW.agent_id)\n           OR EXISTS (SELECT 1 FROM public.agents a\n                       WHERE a.id = NEW.agent_id AND a.agent_type IN ('human', 'role')) THEN\n";
const GUARD_370_HUMAN: &str = "        -- 370: a human is a registered operator, a role node a catalogued\n        -- one, never `agent_type` (001 defaults it to 'human'), the key 370's\n        -- check exempts on.\n        IF public.epigraph_is_human_operator(NEW.agent_id)\n           OR EXISTS (SELECT 1 FROM public.platform_roles r\n                       WHERE r.role_node_id = NEW.agent_id) THEN\n";

/// (signature, predecessor's md5 of `prosrc`, 370's text, the predecessor's
/// text it replaces: empty for an inserted statement).
const RESTATED: [(&str, &str, &str, &str); 4] = [
    (
        "public.epigraph_require_writer_scope(uuid, uuid)",
        "11dae73d40e89ed63d540f18c7b1e46d",
        FRAGMENT_WRITER_SCOPE,
        "",
    ),
    (
        "public.epigraph_publicize_claims(uuid[], text)",
        "6be48ddb5a73273f97868cac91d1dfc1",
        FRAGMENT_PUBLICIZE,
        "",
    ),
    (
        "public.epigraph_share_claims_with_team(uuid[], uuid, text)",
        "442935f9779c1ab905d1e5618384fabc",
        FRAGMENT_SHARE,
        "",
    ),
    (
        "public.epigraph_agent_scopes_guard()",
        "9834cc47a014c44e17e3f8acd4903ee4",
        GUARD_370_HUMAN,
        GUARD_356_HUMAN,
    ),
];

const NEW_FUNCTIONS: [&str; 3] = [
    "public.epigraph_require_agent_scope(uuid, uuid, text)",
    "public.epigraph_require_session_agent_scope(uuid, text)",
    "public.epigraph_agent_scope_row_door()",
];

const NEW_TRIGGERS: [(&str, &str); 5] = [
    ("evidence", "evidence_agent_scope_door"),
    ("edges", "edges_agent_scope_door"),
    ("claims", "claims_agent_scope_label_door"),
    ("claims", "claims_agent_scope_claim_door"),
    ("claims", "claims_agent_scope_reopen_door"),
];

// ===========================================================================
// Fixtures
// ===========================================================================

fn code_of<T>(r: &Result<T, sqlx::Error>) -> Option<String> {
    r.as_ref().err().and_then(|e| {
        e.as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(|c| c.to_string())
    })
}

fn message_of<T>(r: &Result<T, sqlx::Error>) -> String {
    r.as_ref()
        .err()
        .map(|e| {
            e.as_database_error()
                .map_or_else(|| e.to_string(), |d| d.message().to_string())
        })
        .unwrap_or_default()
}

/// Refused AGS01 (SQLSTATE 42501), the message naming the class.
fn assert_ags01<T: std::fmt::Debug>(r: &Result<T, sqlx::Error>, class: &str, what: &str) {
    assert_eq!(code_of(r).as_deref(), Some("42501"), "{what}: {r:?}");
    let msg = message_of(r);
    assert!(
        msg.starts_with(&format!("{AGS01}: ")) && msg.contains(class),
        "{what}: expected an AGS01 refusal naming {class}, got {msg:?}"
    );
}

fn assert_written<T: std::fmt::Debug>(r: &Result<T, sqlx::Error>, what: &str) {
    assert!(r.is_ok(), "{what}: expected the write to land, got {r:?}");
}

fn csv(groups: &[Uuid]) -> String {
    groups
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// A connection whose `session_user` is `role`.
async fn session(pool: &PgPool, role: &str) -> sqlx::pool::PoolConnection<sqlx::Postgres> {
    let mut conn = pool.acquire().await.expect("acquire");
    // Role names are test-local literals.
    conn.execute(format!("SET SESSION AUTHORIZATION {role}").as_str())
        .await
        .expect("set session authorization");
    conn
}

async fn release(mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>) {
    conn.execute(
        "SELECT set_config('epigraph.principal_id', '', false), \
                set_config('epigraph.group_ids', '', false), \
                set_config('epigraph.writable_group_ids', '', false)",
    )
    .await
    .expect("unstamp");
    conn.execute("RESET SESSION AUTHORIZATION")
        .await
        .expect("reset session authorization");
}

async fn stamp(conn: &mut sqlx::PgConnection, principal: Uuid, groups: &[Uuid]) {
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, false), \
                set_config('epigraph.group_ids', $2, false), \
                set_config('epigraph.writable_group_ids', $2, false)",
    )
    .bind(principal.to_string())
    .bind(csv(groups))
    .execute(conn)
    .await
    .expect("stamp");
}

async fn set_armed(pool: &PgPool, armed: bool) {
    sqlx::query(
        "UPDATE public.agent_scope_arming \
            SET armed = $1, changed_at = now(), changed_by = session_user, \
                reason = 'agent scope write doors test'",
    )
    .bind(armed)
    .execute(pool)
    .await
    .expect("the superuser moves the switch");
}

async fn arm_binding(pool: &PgPool) {
    let mut c = session(pool, "epigraph_maintenance").await;
    sqlx::query("SELECT armed_now FROM public.epigraph_arm_operator_binding()")
        .fetch_one(&mut *c)
        .await
        .expect("the maintenance role arms the operator binding");
    release(c).await;
}

/// A declared scope, granted by the maintenance verb.
async fn grant(pool: &PgPool, agent: Uuid, group: Uuid, class: &str) -> Uuid {
    let mut c = session(pool, "epigraph_maintenance").await;
    let id: Uuid = sqlx::query_scalar(
        "SELECT public.epigraph_agent_scope_grant($1, $2, $3, 'test', NULL, NULL, NULL)",
    )
    .bind(agent)
    .bind(group)
    .bind(class)
    .fetch_one(&mut *c)
    .await
    .expect("grant a scope");
    release(c).await;
    id
}

async fn revoke(pool: &PgPool, scope: Uuid) {
    let mut c = session(pool, "epigraph_maintenance").await;
    let revoked: bool =
        sqlx::query_scalar("SELECT public.epigraph_agent_scope_revoke($1, 'test revoke')")
            .bind(scope)
            .fetch_one(&mut *c)
            .await
            .expect("revoke a scope");
    release(c).await;
    assert!(revoked, "PREMISE: the scope was live and is revoked now");
}

/// A keyed team group with `agent` as a writer (a membership that counts
/// for an agent with no human).
async fn team_with_writer(pool: &PgPool, agent: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'scope test team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(id)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(id)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed team membership");
    id
}

/// The actors and rows every test writes against.
struct World {
    /// A registered human operator and its personal group `g`.
    human: Uuid,
    g: Uuid,
    /// An agent live-linked to `human` (its operator writes `g`).
    operated: Uuid,
    /// Two claims in `g` and an edge between them, and an evidence row on
    /// `claim` with its stored `evidence -> claim` edge (seeded, not under
    /// test).
    claim: Uuid,
    claim2: Uuid,
    edge: Uuid,
    evidence: Uuid,
    evidence_edge: Uuid,
    /// A public claim, for the world-edge case.
    public_claim: Uuid,
    /// An agent with no human, admin of its personal group `ug`, writer of
    /// the team `team`, and a private claim of its own in `ug`.
    unbound: Uuid,
    ug: Uuid,
    team: Uuid,
    unbound_claim: Uuid,
    /// A retired claim of the operated agent's in `g`, for the re-open door.
    retired_claim: Uuid,
    /// The human's own private draft in `g` and a team it writes, for the
    /// share and publicize acts on the human's behalf.
    human_draft: Uuid,
    human_team: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let (human, g) = fixture::seed_human_operator(pool, "scope-human").await;
    let (operated, _) = fixture::seed_agent_with_group(pool, "scope-operated").await;
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $2, $3)",
    )
    .bind(operated)
    .bind(human)
    .bind(g)
    .execute(pool)
    .await
    .expect("link the operated agent to its human");
    // `epigraph-operator link` gives the agent a writer row in its operator's
    // personal group; 107's `epigraph_operator_actor` requires it.
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(g)
    .bind(operated)
    .execute(pool)
    .await
    .expect("the operated agent's writer row in its operator's group");
    let claim = fixture::seed_group_claim(pool, human, g, "scope door claim one").await;
    let claim2 = fixture::seed_group_claim(pool, human, g, "scope door claim two").await;
    let edge = fixture::seed_edge(pool, claim, claim2).await;
    let evidence = fixture::seed_evidence(pool, claim, "document").await;
    let evidence_edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'evidence', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(evidence)
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the evidence's stored edge");
    let public_claim = fixture::seed_public_claim(pool, human, "scope door public claim").await;
    let (unbound, ug) = fixture::seed_agent_with_group(pool, "scope-unbound").await;
    let team = team_with_writer(pool, unbound).await;
    let unbound_claim =
        fixture::seed_group_claim(pool, unbound, ug, "scope door unbound draft").await;
    let edge_owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("edge owner");
    assert_eq!(edge_owner, g, "PREMISE: the seeded edge is owned by g");
    let retired_claim = fixture::seed_group_claim(pool, operated, g, "scope door retired").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired_claim)
        .execute(pool)
        .await
        .expect("retire the re-open door's claim");
    let human_draft = fixture::seed_group_claim(pool, human, g, "scope door human draft").await;
    let human_team = team_with_writer(pool, human).await;
    World {
        human,
        g,
        operated,
        claim,
        claim2,
        edge,
        evidence,
        evidence_edge,
        public_claim,
        unbound,
        ug,
        team,
        unbound_claim,
        retired_claim,
        human_draft,
        human_team,
    }
}

/// One write through one door.
#[derive(Clone, Copy, Debug)]
enum Door {
    /// INSERT a `('group', g)` claim authored by the principal.
    Claim,
    /// UPDATE the operated agent's retired claim back to current.
    Reopen,
    /// INSERT an evidence row on `claim`.
    Evidence,
    /// INSERT an edge `claim -> claim2`.
    EdgeInsert,
    /// UPDATE the seeded edge's properties.
    EdgeUpdate,
    /// DELETE the seeded edge.
    EdgeDelete,
    /// DELETE the seeded evidence row (and, in 115's cascade, its edge).
    EvidenceDelete,
    /// INSERT an edge `principal (agent) -> public_claim`: `('public', world)`.
    WorldEdge,
    /// UPDATE `claim`'s labels.
    Label,
    /// Publicize the human's draft.
    Publicize,
    /// Share the human's draft with their team.
    Share,
}

impl Door {
    const fn class(self) -> &'static str {
        match self {
            Self::Claim | Self::Reopen => "claim_write",
            Self::Evidence | Self::EvidenceDelete => "evidence_write",
            Self::EdgeInsert | Self::EdgeUpdate | Self::EdgeDelete | Self::WorldEdge => {
                "edge_write"
            }
            Self::Label => "label_write",
            Self::Publicize | Self::Share => "share_publicize",
        }
    }
}

/// Run `door` as `principal` on a `role` session stamped with `groups`, in
/// one transaction at `isolation`, rolled back. `Ok(())` when it wrote.
async fn write(
    pool: &PgPool,
    w: &World,
    role: &str,
    principal: Uuid,
    groups: &[Uuid],
    isolation: &str,
    door: Door,
) -> Result<(), sqlx::Error> {
    let mut conn = session(pool, role).await;
    stamp(&mut conn, principal, groups).await;
    // The level is a test-local literal.
    conn.execute(format!("BEGIN ISOLATION LEVEL {isolation}").as_str())
        .await
        .expect("begin");
    let r = run(&mut conn, w, principal, door).await;
    conn.execute("ROLLBACK").await.expect("rollback");
    release(conn).await;
    r
}

async fn run(
    conn: &mut sqlx::PgConnection,
    w: &World,
    principal: Uuid,
    door: Door,
) -> Result<(), sqlx::Error> {
    let id = Uuid::new_v4();
    let rows = match door {
        Door::Claim => sqlx::query(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                                     is_current, visibility, owner_group_id) \
                 VALUES ($1, $2, $3, 0.5, $4, true, 'group', $5)",
        )
        .bind(id)
        .bind(format!("scope door probe {id}"))
        .bind(id.as_bytes().repeat(2))
        .bind(principal)
        .bind(w.g)
        .execute(&mut *conn)
        .await?
        .rows_affected(),
        Door::Reopen => sqlx::query("UPDATE claims SET is_current = true WHERE id = $1")
            .bind(w.retired_claim)
            .execute(&mut *conn)
            .await?
            .rows_affected(),
        Door::Evidence => sqlx::query(
            "INSERT INTO evidence (claim_id, evidence_type, content_hash) \
                 VALUES ($1, 'document', $2)",
        )
        .bind(w.claim)
        .bind(id.as_bytes().repeat(2))
        .execute(&mut *conn)
        .await?
        .rows_affected(),
        Door::EdgeInsert => sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
                 VALUES ($1, 'claim', $2, 'claim', 'refutes')",
        )
        .bind(w.claim)
        .bind(w.claim2)
        .execute(&mut *conn)
        .await?
        .rows_affected(),
        Door::EdgeUpdate => sqlx::query(
            "UPDATE edges SET properties = properties || '{\"scope_probe\": true}'::jsonb \
                  WHERE id = $1",
        )
        .bind(w.edge)
        .execute(&mut *conn)
        .await?
        .rows_affected(),
        Door::EdgeDelete => sqlx::query("DELETE FROM edges WHERE id = $1")
            .bind(w.edge)
            .execute(&mut *conn)
            .await?
            .rows_affected(),
        Door::EvidenceDelete => sqlx::query("DELETE FROM evidence WHERE id = $1")
            .bind(w.evidence)
            .execute(&mut *conn)
            .await?
            .rows_affected(),
        Door::WorldEdge => sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
                 VALUES ($1, 'agent', $2, 'claim', 'AUTHORED')",
        )
        .bind(principal)
        .bind(w.public_claim)
        .execute(&mut *conn)
        .await?
        .rows_affected(),
        Door::Label => sqlx::query(
            "UPDATE claims SET labels = array_append(labels, 'scope-probe') WHERE id = $1",
        )
        .bind(w.claim)
        .execute(&mut *conn)
        .await?
        .rows_affected(),
        Door::Publicize => {
            let draft = draft_of(w, principal);
            let out: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT claim_id, outcome FROM public.epigraph_publicize_claims($1, 'scope test')",
            )
            .bind(vec![draft])
            .fetch_all(&mut *conn)
            .await?;
            assert_eq!(
                out,
                vec![(draft, "publicized".to_string())],
                "a publicize that returned is the act's own outcome"
            );
            1
        }
        Door::Share => {
            let (draft, team) = (draft_of(w, principal), team_of(w, principal));
            let out: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT claim_id, outcome \
                   FROM public.epigraph_share_claims_with_team($1, $2, 'scope test')",
            )
            .bind(vec![draft])
            .bind(team)
            .fetch_all(&mut *conn)
            .await?;
            assert_eq!(
                out,
                vec![(draft, "shared".to_string())],
                "a share that returned is the act's own outcome"
            );
            1
        }
    };
    assert_eq!(rows, 1, "PREMISE: {door:?} reached exactly one row");
    Ok(())
}

/// The private draft the share and publicize acts move for `principal`.
fn draft_of(w: &World, principal: Uuid) -> Uuid {
    if principal == w.human {
        w.human_draft
    } else {
        w.unbound_claim
    }
}

/// The team the share act shares into for `principal`.
fn team_of(w: &World, principal: Uuid) -> Uuid {
    if principal == w.human {
        w.human_team
    } else {
        w.team
    }
}

/// The agent each door is measured with, its stamped groups, and the group
/// its declared rows are granted in.
fn subject(w: &World, door: Door) -> (Uuid, Vec<Uuid>, Uuid) {
    match door {
        // 455: only a registered person passes these two acts, whom the
        // scopes never refuse.
        Door::Publicize | Door::Share => (w.human, vec![w.g, w.human_team], w.g),
        _ => (w.operated, vec![w.g], w.g),
    }
}

const ALL_DOORS: [Door; 11] = [
    Door::Claim,
    Door::Reopen,
    Door::Evidence,
    Door::EvidenceDelete,
    Door::EdgeInsert,
    Door::EdgeUpdate,
    Door::EdgeDelete,
    Door::WorldEdge,
    Door::Label,
    Door::Publicize,
    Door::Share,
];

const RC: &str = "READ COMMITTED";

// ===========================================================================
// Armed
// ===========================================================================

/// THE DEFECT, per class. Armed, an agent that holds every OTHER class's row
/// in the door's group, but not this door's class, is refused AGS01; once
/// granted the class it writes. Before 370 each of these writes lands with
/// no row at all. Measured first with the scope switch ALONE armed (the
/// operator binding disarmed: the claims trigger then never reaches the
/// writer scope, so `claim_write` rests on the claim row doors), then with
/// both switches armed.
#[sqlx::test(migrations = "../../migrations")]
async fn armed_each_class_refuses_an_agent_without_its_row_and_admits_it_with(pool: PgPool) {
    let w = world(&pool).await;
    set_armed(&pool, true).await;
    for binding in ["disarmed", "armed"] {
        if binding == "armed" {
            arm_binding(&pool).await;
        }
        for door in [
            Door::Claim,
            Door::Reopen,
            Door::Evidence,
            Door::EvidenceDelete,
            Door::EdgeInsert,
            Door::EdgeUpdate,
            Door::EdgeDelete,
            Door::Label,
        ] {
            // A fresh pair of agents per door would hide a leak between
            // doors; instead each door's agent starts with exactly the
            // other classes.
            let (agent, groups, scope_group) = subject(&w, door);
            let mut granted = Vec::new();
            for class in CLASSES.iter().filter(|c| **c != door.class()) {
                granted.push(grant(&pool, agent, scope_group, class).await);
            }
            let refused = write(&pool, &w, "epigraph_app", agent, &groups, RC, door).await;
            assert_ags01(
                &refused,
                door.class(),
                &format!("binding {binding}, {door:?} without its class"),
            );
            let own = grant(&pool, agent, scope_group, door.class()).await;
            let admitted = write(&pool, &w, "epigraph_app", agent, &groups, RC, door).await;
            assert_written(
                &admitted,
                &format!("binding {binding}, {door:?} with its class"),
            );
            for scope in granted.into_iter().chain(std::iter::once(own)) {
                revoke(&pool, scope).await;
            }
        }
    }
}

/// 455 (spec R1): a declared `share_publicize` scope admits no agent to
/// either act. Disarmed, armed without the row and armed with it, the agent
/// is answered `refused_not_human` and nothing moves.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_publicize_scope_admits_no_agent_to_either_act(pool: PgPool) {
    let w = world(&pool).await;
    for step in ["disarmed", "armed", "armed and granted"] {
        match step {
            "armed" => set_armed(&pool, true).await,
            "armed and granted" => {
                grant(&pool, w.unbound, w.ug, "share_publicize").await;
            }
            _ => {}
        }
        for share in [false, true] {
            let mut conn = session(&pool, "epigraph_app").await;
            stamp(&mut conn, w.unbound, &[w.ug, w.team]).await;
            let out: String = if share {
                sqlx::query_scalar(
                    "SELECT outcome FROM public.epigraph_share_claims_with_team($1, $2, 't')",
                )
                .bind(vec![w.unbound_claim])
                .bind(w.team)
                .fetch_one(&mut *conn)
                .await
            } else {
                sqlx::query_scalar("SELECT outcome FROM public.epigraph_publicize_claims($1, 't')")
                    .bind(vec![w.unbound_claim])
                    .fetch_one(&mut *conn)
                    .await
            }
            .expect("the act answers");
            assert_eq!(out, "refused_not_human", "{step}, share: {share}");
            release(conn).await;
        }
    }
    let owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE id = $1")
        .bind(w.unbound_claim)
        .fetch_one(&pool)
        .await
        .expect("owner");
    assert_eq!(owner, w.ug, "nothing moved");
}

/// An agent created WITHOUT an `agent_type` (001's default, 'human': what
/// `AgentRepository::create` writes) that is not a registered human
/// operator is an agent: armed, it is refused AGS01 with no row, it can be
/// granted a scope (356's guard on 370's key), and with the row it writes.
/// Before the re-keying it wrote with no row, and the grant was refused
/// AGS02. A catalogued role node is still refused a grant.
#[sqlx::test(migrations = "../../migrations")]
async fn armed_an_agent_of_the_default_type_is_charged_and_can_be_granted(pool: PgPool) {
    let w = world(&pool).await;
    let legacy = Uuid::new_v4();
    let pk: Vec<u8> = legacy.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query("INSERT INTO agents (id, public_key) VALUES ($1, $2)")
        .bind(legacy)
        .bind(&pk)
        .execute(&pool)
        .await
        .expect("seed an agent with the default type");
    let (agent_type, human): (String, bool) = sqlx::query_as(
        "SELECT a.agent_type::text, public.epigraph_is_human_operator(a.id) \
           FROM agents a WHERE a.id = $1",
    )
    .bind(legacy)
    .fetch_one(&pool)
    .await
    .expect("read the seeded agent");
    assert_eq!(
        (agent_type.as_str(), human),
        ("human", false),
        "PREMISE: typed 'human' by default, and not a registered human operator"
    );
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $2, $3)",
    )
    .bind(legacy)
    .bind(w.human)
    .bind(w.g)
    .execute(&pool)
    .await
    .expect("link the default-typed agent to the human");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(w.g)
    .bind(legacy)
    .execute(&pool)
    .await
    .expect("the default-typed agent's writer row in its operator's group");
    set_armed(&pool, true).await;
    for binding in ["disarmed", "armed"] {
        if binding == "armed" {
            arm_binding(&pool).await;
        }
        for door in [Door::Claim, Door::Evidence] {
            let r = write(&pool, &w, "epigraph_app", legacy, &[w.g], RC, door).await;
            assert_ags01(
                &r,
                door.class(),
                &format!("binding {binding}, default-typed agent, {door:?}, no row"),
            );
        }
    }
    let scopes = [
        grant(&pool, legacy, w.g, "claim_write").await,
        grant(&pool, legacy, w.g, "evidence_write").await,
    ];
    for door in [Door::Claim, Door::Evidence] {
        let r = write(&pool, &w, "epigraph_app", legacy, &[w.g], RC, door).await;
        assert_written(&r, &format!("default-typed agent, {door:?}, with its row"));
    }
    for scope in scopes {
        revoke(&pool, scope).await;
    }
    // A catalogued role node (123's seeded `role:auditor`) is still refused
    // a scope by the guard.
    let mut c = session(&pool, "epigraph_maintenance").await;
    let r = sqlx::query_scalar::<_, Uuid>(
        "SELECT public.epigraph_agent_scope_grant(r.role_node_id, $1, 'claim_write', 'r', \
                NULL, NULL, NULL) FROM platform_roles r WHERE r.key = 'role:auditor'",
    )
    .bind(w.g)
    .fetch_one(&mut *c)
    .await;
    release(c).await;
    assert!(
        message_of(&r).starts_with("AGS02: ") && message_of(&r).contains("a role node"),
        "a catalogued role node is refused a scope: {r:?}"
    );
}

/// A `('public', world)` edge (an agent endpoint, 120's administrative arm)
/// names no group; it is charged to the writer's own write group, which for
/// an operated agent is its operator's personal group.
#[sqlx::test(migrations = "../../migrations")]
async fn armed_a_world_edge_is_charged_to_the_writers_group(pool: PgPool) {
    let w = world(&pool).await;
    set_armed(&pool, true).await;
    let refused = write(
        &pool,
        &w,
        "epigraph_app",
        w.operated,
        &[w.g],
        RC,
        Door::WorldEdge,
    )
    .await;
    assert_ags01(&refused, "edge_write", "world edge with no row");
    assert!(
        message_of(&refused).contains(&w.g.to_string()),
        "the refusal names the writer's group: {}",
        message_of(&refused)
    );
    // A row in another group does not admit it.
    let other = grant(&pool, w.operated, w.ug, "edge_write").await;
    let still = write(
        &pool,
        &w,
        "epigraph_app",
        w.operated,
        &[w.g],
        RC,
        Door::WorldEdge,
    )
    .await;
    assert_ags01(
        &still,
        "edge_write",
        "world edge with a row in another group",
    );
    revoke(&pool, other).await;
    grant(&pool, w.operated, w.g, "edge_write").await;
    let admitted = write(
        &pool,
        &w,
        "epigraph_app",
        w.operated,
        &[w.g],
        RC,
        Door::WorldEdge,
    )
    .await;
    assert_written(
        &admitted,
        "world edge with edge_write in the writer's group",
    );
}

/// Deleting an evidence row deletes its stored edge in 115's cascade
/// (`epigraph_cascade_delete_node_edges`, a maintenance-owned definer), so
/// an agent with `evidence_write` and no `edge_write` deletes it; the edge
/// itself, deleted directly, needs `edge_write`.
#[sqlx::test(migrations = "../../migrations")]
async fn armed_a_cascade_delete_is_not_charged(pool: PgPool) {
    let w = world(&pool).await;
    let (owner, definer): (String, bool) = sqlx::query_as(
        "SELECT pg_get_userbyid(p.proowner)::text, p.prosecdef FROM pg_proc p \
          WHERE p.oid = 'public.epigraph_cascade_delete_node_edges()'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("the cascade's catalog row");
    assert_eq!(
        (owner.as_str(), definer),
        ("epigraph_maintenance", true),
        "PREMISE: the cascade runs as a maintenance-owned definer"
    );
    set_armed(&pool, true).await;
    grant(&pool, w.operated, w.g, "evidence_write").await;
    let mut c = session(&pool, "epigraph_app").await;
    stamp(&mut c, w.operated, &[w.g]).await;
    c.execute("BEGIN").await.expect("begin");
    let deleted = sqlx::query("DELETE FROM evidence WHERE id = $1")
        .bind(w.evidence)
        .execute(&mut *c)
        .await
        .map(|d| d.rows_affected());
    let edge_left: Option<i64> = sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = $1")
        .bind(w.evidence_edge)
        .fetch_one(&mut *c)
        .await
        .ok();
    c.execute("ROLLBACK").await.expect("rollback");
    release(c).await;
    assert_eq!(
        deleted.as_ref().ok(),
        Some(&1),
        "evidence delete: {deleted:?}"
    );
    assert_eq!(edge_left, Some(0), "PREMISE: the cascade deleted its edge");
    let direct = write(
        &pool,
        &w,
        "epigraph_app",
        w.operated,
        &[w.g],
        RC,
        Door::EdgeDelete,
    )
    .await;
    assert_ags01(&direct, "edge_write", "the edge deleted directly");
}

/// Only a LIVE row at the statement's clock, under READ COMMITTED, admits.
#[sqlx::test(migrations = "../../migrations")]
async fn armed_a_revoked_or_expired_scope_and_another_level_admit_nothing(pool: PgPool) {
    let w = world(&pool).await;
    set_armed(&pool, true).await;
    let agent = w.operated;
    let ev = |iso: &'static str| {
        let (p, w) = (&pool, &w);
        async move { write(p, w, "epigraph_app", agent, &[w.g], iso, Door::Evidence).await }
    };
    // A row in another group only.
    let elsewhere = grant(&pool, agent, w.ug, "evidence_write").await;
    assert_ags01(&ev(RC).await, "evidence_write", "a row in another group");
    revoke(&pool, elsewhere).await;
    // Live: admitted under READ COMMITTED, refused under the other levels.
    let live = grant(&pool, agent, w.g, "evidence_write").await;
    assert_written(&ev(RC).await, "a live row under READ COMMITTED");
    for iso in ["REPEATABLE READ", "SERIALIZABLE"] {
        let r = ev(iso).await;
        assert_ags01(&r, "evidence_write", &format!("a live row under {iso}"));
        assert!(
            message_of(&r).contains("only under READ COMMITTED"),
            "{iso}: the level refusal says why: {}",
            message_of(&r)
        );
    }
    // Revoked.
    revoke(&pool, live).await;
    assert_ags01(&ev(RC).await, "evidence_write", "a revoked row");
    // A window that has ended (granted bounded, then the clock passes it).
    let mut c = session(&pool, "epigraph_maintenance").await;
    let _bounded: Uuid = sqlx::query_scalar(
        "SELECT public.epigraph_agent_scope_grant($1, $2, 'evidence_write', 'bounded', NULL, \
                now() + interval '1 second', NULL)",
    )
    .bind(agent)
    .bind(w.g)
    .fetch_one(&mut *c)
    .await
    .expect("grant a bounded scope");
    release(c).await;
    assert_written(&ev(RC).await, "inside the window");
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert_ags01(&ev(RC).await, "evidence_write", "after the window");
}

/// Armed, a human operator with no declared row writes through every door it
/// reaches (humans are out of the model), and a maintenance session writes
/// for an agent with no row (the admin path).
#[sqlx::test(migrations = "../../migrations")]
async fn armed_a_human_and_an_admin_session_are_unaffected(pool: PgPool) {
    let w = world(&pool).await;
    arm_binding(&pool).await;
    set_armed(&pool, true).await;
    // The two acts first: each calls the check itself, so a regression in
    // the human arm reports there before the row doors.
    for door in [
        Door::Publicize,
        Door::Share,
        Door::Claim,
        Door::Evidence,
        Door::EvidenceDelete,
        Door::EdgeInsert,
        Door::EdgeUpdate,
        Door::EdgeDelete,
        Door::WorldEdge,
        Door::Label,
    ] {
        let r = write(
            &pool,
            &w,
            "epigraph_app",
            w.human,
            &[w.g, w.human_team],
            RC,
            door,
        )
        .await;
        assert_written(&r, &format!("human, {door:?}"));
    }
    let member: bool =
        sqlx::query_scalar("SELECT pg_has_role('epigraph_maintenance', 'epigraph_app', 'USAGE')")
            .fetch_one(&pool)
            .await
            .expect("role membership");
    assert!(
        !member,
        "PREMISE: the maintenance role is not an application role member"
    );
    // (No DELETE here: the maintenance role holds no DELETE on either table.)
    for door in [
        Door::Claim,
        Door::Evidence,
        Door::EdgeInsert,
        Door::EdgeUpdate,
        Door::Label,
    ] {
        let r = write(
            &pool,
            &w,
            "epigraph_maintenance",
            w.operated,
            &[w.g],
            RC,
            door,
        )
        .await;
        assert_written(&r, &format!("maintenance session for an agent, {door:?}"));
    }
    // The check's own privileged-session arm, asked directly.
    let mut c = session(&pool, "epigraph_maintenance").await;
    let r = sqlx::query("SELECT public.epigraph_require_agent_scope($1, $2, 'claim_write')")
        .bind(w.operated)
        .bind(w.g)
        .execute(&mut *c)
        .await;
    release(c).await;
    assert_written(&r, "the check answers a maintenance session");
    // CALIBRATION: the same agent on the application role is refused.
    let r = write(
        &pool,
        &w,
        "epigraph_app",
        w.operated,
        &[w.g],
        RC,
        Door::Evidence,
    )
    .await;
    assert_ags01(
        &r,
        "evidence_write",
        "CALIBRATION: the agent on the app role",
    );
}

// ===========================================================================
// Disarmed
// ===========================================================================

/// Disarmed (356's installed state), every door admits the same agents with
/// no declared row at all, with the operator binding armed and not.
#[sqlx::test(migrations = "../../migrations")]
async fn disarmed_every_door_writes_as_before(pool: PgPool) {
    let w = world(&pool).await;
    let armed: bool = sqlx::query_scalar("SELECT armed FROM public.agent_scope_arming")
        .fetch_one(&pool)
        .await
        .expect("read the switch");
    assert!(!armed, "PREMISE: 370 leaves the switch as 356 installed it");
    // A REPEATABLE READ write is not refused by the scope check (measured
    // before the binding is armed: armed, 166 refuses an agent's write under
    // that level ROL01 on its own).
    let r = write(
        &pool,
        &w,
        "epigraph_app",
        w.operated,
        &[w.g],
        "REPEATABLE READ",
        Door::Evidence,
    )
    .await;
    assert_written(&r, "disarmed, REPEATABLE READ");
    for binding in ["unarmed", "armed"] {
        if binding == "armed" {
            arm_binding(&pool).await;
        }
        for door in ALL_DOORS {
            let (agent, groups, _) = subject(&w, door);
            let r = write(&pool, &w, "epigraph_app", agent, &groups, RC, door).await;
            assert_written(&r, &format!("disarmed, binding {binding}, {door:?}"));
        }
    }
    // CALIBRATION: armed, the same write is refused.
    set_armed(&pool, true).await;
    let r = write(
        &pool,
        &w,
        "epigraph_app",
        w.operated,
        &[w.g],
        RC,
        Door::Evidence,
    )
    .await;
    assert_ags01(&r, "evidence_write", "CALIBRATION: armed");
}

/// Each restated body is its predecessor's text plus the one inserted
/// statement: removing it gives the predecessor's md5 exactly, so disarmed
/// (where the statement returns at its first line) the body does what its
/// predecessor did.
///
/// On a database migrated through 370: 406 re-states publicize and share
/// again (its own test strips its statement the same way).
#[sqlx::test(migrations = false)]
async fn disarmed_the_restated_bodies_are_their_predecessors(pool: PgPool) {
    migrate(&pool, &up_to(370)).await;
    for (signature, predecessor, fragment, replaced) in RESTATED {
        let (count, stripped): (i32, String) = sqlx::query_as(
            "SELECT (length(p.prosrc) - length(replace(p.prosrc, $2, ''))) / length($2), \
                    md5(replace(p.prosrc, $2, $3)) \
               FROM pg_proc p WHERE p.oid = to_regprocedure($1)",
        )
        .bind(signature)
        .bind(fragment)
        .bind(replaced)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("{signature}: {e}"));
        assert_eq!(
            count, 1,
            "{signature}: 370's statement appears exactly once"
        );
        assert_eq!(
            stripped, predecessor,
            "{signature}: without 370's statement the body is its predecessor's"
        );
    }
}

// ===========================================================================
// Grants and disclosure
// ===========================================================================

/// The check is EXECUTE for its owner only, so an application session can
/// not ask it about another agent; the wrapper it can call is bound to its
/// own stamp. A refusal names the agent, the class and the group, and no
/// operator.
#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_cannot_ask_about_another_agent(pool: PgPool) {
    let w = world(&pool).await;
    set_armed(&pool, true).await;
    let (check, wrapper, door): (bool, bool, bool) = sqlx::query_as(
        "SELECT has_function_privilege('epigraph_app', \
                    'public.epigraph_require_agent_scope(uuid, uuid, text)', 'EXECUTE'), \
                has_function_privilege('epigraph_app', \
                    'public.epigraph_require_session_agent_scope(uuid, text)', 'EXECUTE'), \
                has_function_privilege('epigraph_app', \
                    'public.epigraph_agent_scope_row_door()', 'EXECUTE')",
    )
    .fetch_one(&pool)
    .await
    .expect("privileges");
    assert!(!check, "the app role cannot call the check");
    assert!(wrapper, "the app role calls the principal-bound wrapper");
    assert!(!door, "the trigger body is not callable");
    let mut c = session(&pool, "epigraph_app").await;
    stamp(&mut c, w.unbound, &[w.ug]).await;
    let r = sqlx::query("SELECT public.epigraph_require_agent_scope($1, $2, 'claim_write')")
        .bind(w.operated)
        .bind(w.g)
        .execute(&mut *c)
        .await;
    // The wrapper asks about the stamp (`unbound`), never the operated agent.
    let own = sqlx::query("SELECT public.epigraph_require_session_agent_scope($1, 'claim_write')")
        .bind(w.ug)
        .execute(&mut *c)
        .await;
    release(c).await;
    assert_eq!(code_of(&r).as_deref(), Some("42501"), "{r:?}");
    assert!(
        message_of(&r).contains("permission denied"),
        "a privilege refusal, not an answer: {}",
        message_of(&r)
    );
    assert_ags01(&own, "claim_write", "the wrapper on the caller's own stamp");
    assert!(message_of(&own).contains(&w.unbound.to_string()));
    let refused = write(
        &pool,
        &w,
        "epigraph_app",
        w.operated,
        &[w.g],
        RC,
        Door::Evidence,
    )
    .await;
    assert_ags01(&refused, "evidence_write", "an operated agent's refusal");
    let msg = message_of(&refused);
    assert!(
        msg.contains(&w.operated.to_string()) && msg.contains(&w.g.to_string()),
        "the refusal names the agent and the group: {msg}"
    );
    assert!(
        !msg.contains(&w.human.to_string()),
        "the refusal never names the operator: {msg}"
    );
}

// ===========================================================================
// Undo
// ===========================================================================

fn repo_text(rel: &str) -> String {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// (md5 of prosrc, owner, ACL) of a function, `None` when absent.
async fn catalog(pool: &PgPool, signature: &str) -> Option<(String, String, Option<String>)> {
    sqlx::query_as(
        "SELECT md5(p.prosrc), pg_get_userbyid(p.proowner)::text, p.proacl::text \
           FROM pg_proc p WHERE p.oid = to_regprocedure($1)",
    )
    .bind(signature)
    .fetch_optional(pool)
    .await
    .expect("catalog")
}

async fn trigger_exists(pool: &PgPool, table: &str, name: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
                         WHERE c.relname = $1 AND t.tgname = $2 AND NOT t.tgisinternal)",
    )
    .bind(table)
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("trigger lookup")
}

/// `docs/runbooks/370-undo.sql` restores 361's writer scope, 354's two acts
/// and 356's grant guard byte for byte (owner and ACL kept), drops the five
/// triggers and the three functions, and a second run changes nothing. Afterwards an armed
/// switch is read by no door.
///
/// On a database migrated through 370: the runbook refuses a body a later
/// migration (406) re-stated, as it must.
#[sqlx::test(migrations = false)]
async fn the_370_undo_restores_the_bodies_and_drops_the_doors(pool: PgPool) {
    migrate(&pool, &up_to(370)).await;
    let w = world(&pool).await;
    let mut before = Vec::new();
    for (signature, predecessor, _, _) in RESTATED {
        let at_370 = catalog(&pool, signature).await.expect("present at 370");
        assert_ne!(
            at_370.0, predecessor,
            "CALIBRATION: 370 re-bodied {signature}"
        );
        before.push(at_370);
    }
    for f in NEW_FUNCTIONS {
        assert!(catalog(&pool, f).await.is_some(), "CALIBRATION: {f} exists");
    }
    for (t, n) in NEW_TRIGGERS {
        assert!(trigger_exists(&pool, t, n).await, "CALIBRATION: {n} exists");
    }
    let undo = repo_text("docs/runbooks/370-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("370-undo ({run} run): {e}"));
        for ((signature, predecessor, _, _), at_370) in RESTATED.iter().zip(&before) {
            let now = catalog(&pool, signature).await.expect("still present");
            assert_eq!(
                &now.0, predecessor,
                "{run}: {signature} is its predecessor's body"
            );
            assert_eq!(
                (&now.1, &now.2),
                (&at_370.1, &at_370.2),
                "{run}: {signature} keeps its owner and ACL"
            );
        }
        for f in NEW_FUNCTIONS {
            assert!(catalog(&pool, f).await.is_none(), "{run}: {f} is dropped");
        }
        for (t, n) in NEW_TRIGGERS {
            assert!(!trigger_exists(&pool, t, n).await, "{run}: {n} is dropped");
        }
    }
    set_armed(&pool, true).await;
    let r = write(
        &pool,
        &w,
        "epigraph_app",
        w.operated,
        &[w.g],
        RC,
        Door::Evidence,
    )
    .await;
    assert_written(&r, "after the undo no door reads the switch");
    // The chain continues: 361's undo applies over the restored body.
    sqlx::raw_sql(&repo_text("docs/runbooks/361-undo.sql"))
        .execute(&pool)
        .await
        .expect("361's undo applies after 370's");
}
