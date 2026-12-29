//! Migration 392 (backlog bc68d4f8): an operated agent inherits its live
//! human operator's writer grant in a team for evidence, label and edge
//! writes (and the belief rows evidence drives) on claims the team already
//! owns, decided by the database at the statement's own state.
//!
//! Every write here runs on a session whose `session_user` is the deployed
//! application role (`SET SESSION AUTHORIZATION epigraph_app`), stamped the
//! way `Viewer::resolve` stamps an operated agent: the team in the READ set
//! (migration 234) and NOT in the writable set (the agent holds no membership
//! of its own there). So 077's row security refuses each write unless 392's
//! operator arm admits it.
//!
//! What is pinned:
//!
//! * `admitted_with_no_membership_of_its_own`: evidence, an edge between two
//!   team claims, a label change, a BBA, an edge BBA, a frame row, the
//!   claim author's truth-value seed, an edge's factor under its source
//!   claim's author and the belief columns, each on a team
//!   claim; the committed BBA recorded as the acting agent (the stamped
//!   principal), never its operator;
//! * `a_rotated_identity_inherits_through_its_own_live_link`: a second agent
//!   linked to the same human (the identity after a rotation) is admitted
//!   with no row of its own;
//! * `the_arm_is_narrow`: on the same claim, a content or properties change
//!   is refused `OPW01`; a claim INSERT into the team, an edge UPDATE and a
//!   DELETE of a claim, evidence row or edge reach nothing;
//! * `refused_when_the_operator_grant_is_gone`: the operator demoted to a
//!   reader, its membership revoked, the link retired, the human's
//!   registration revoked, the group suspended, and an agent with no link;
//! * `a_revoke_committed_mid_transaction_refuses_the_next_statement`: READ
//!   COMMITTED, the arm reads the state at each statement;
//! * `refused_under_repeatable_read`: an older snapshot never admits;
//! * `armed_scopes_still_narrow_the_arm`: with 370's switch armed, EVERY
//!   arm-admitted write is refused without a declared scope (370's `AGS01` on
//!   evidence, edges and labels; row security on the DS rows; `OPW02` on the
//!   belief columns); `evidence_write` admits the evidence half only,
//!   `edge_write` the edge half only, and a scope in another group nothing;
//! * `a_bba_is_filed_as_the_acting_agent_or_the_authors_seed`: a plain BBA
//!   under the operator's id, a seed under a non-author, a seed carrying an
//!   evidence row, an edge factor under a non-author and one off the edge's
//!   target are refused;
//! * `the_agent_refiles_its_own_bba_and_no_one_elses`: a changed re-file at
//!   its own key lands; editing the operator's BBA is refused by row
//!   security, taking it over under the agent's id `OPW03`, and
//!   re-attributing the agent's own BBA by row security; the operator's BBA
//!   is unchanged;
//! * `share_and_publicize_stay_refused`: migration 242's
//!   `refused_not_human`, the grant notwithstanding;
//! * `the_definer_is_principal_bound_and_maintenance_owned`: no agent
//!   argument (only a class list), owner `epigraph_maintenance`, pinned
//!   search path, EXECUTE for the application role only;
//! * `on_a_public_team_claim_the_attached_rows_are_the_teams` (migration 469):
//!   with the two claims public, the evidence and each BBA shape above inherit
//!   the team; a BBA under another id, a reasoning trace, an operator who only
//!   reads the team, a retired link, an older snapshot, and an armed agent with
//!   no declared scope of the row's class all keep 114's writer-owned row;
//! * `an_attach_follows_a_claim_change_committed_while_it_ran` (469): with the
//!   claim narrowed or moved to another team by a second session, the attach
//!   waits and stores a row with the tenancy the committed claim calls for;
//! * `a_bba_shape_392_does_not_admit_is_the_writers_own_row` (469): a seed or
//!   an edge factor off 392's two shapes is stored writer-owned;
//! * `the_469_undo_restores_the_writer_owned_row`: the undo restores 114's
//!   body exactly, twice, and refuses over a body it does not know;
//! * `the_392_undo_removes_the_arm`: the undo drops every policy, the guard
//!   and the definer, the write is refused again, and a second run changes
//!   nothing.
//!
//! # Verified to fail
//!
//! * Without migration 392 (the file moved out of `migrations/`): every
//!   "admitted" arm is refused by row security (the admitted, rotated,
//!   mid-transaction and armed-scope tests fail), `the_arm_is_narrow` gets
//!   the row-security refusal instead of `OPW01`, and the catalog and undo
//!   tests find nothing. The refusal, isolation and share/publicize tests
//!   pass either way: they pin what 392 must not widen.
//! * The claims column guard trigger removed: `the_arm_is_narrow` writes the
//!   content and properties changes.
//! * The READ COMMITTED conjunct removed from the definer:
//!   `refused_under_repeatable_read` writes.
//! * The `epigraph_is_human_operator(operator)` conjunct removed: the
//!   revoked-registration arm writes.
//! * The `NOT l.retired` conjunct removed: the retired-link arm writes.
//! * The definer's armed-scope conjunct removed:
//!   `armed_scopes_still_narrow_the_arm` writes the DS rows undeclared (the
//!   review's probe: a BBA and the belief columns landed with nothing
//!   declared).
//! * The guard's `OPW02` branch removed: the same test writes the belief
//!   columns undeclared.
//! * The `source_agent_id = principal` conjunct removed from the BBA arms:
//!   the plain BBA under the operator's id lands, and the re-attribution
//!   lands.
//! * The `mass_functions` UPDATE arm removed: `the_agent_refiles_...` fails
//!   (row security answers where `OPW03` and the changed re-file are
//!   expected).
//! * The BBA source guard trigger removed: the takeover of the operator's BBA
//!   lands.
//! * The edge-factor attribution arm removed:
//!   `a_bba_is_filed_as_the_acting_agent_or_the_authors_seed` is refused the
//!   edge's factor under its source claim's author.
//! * Migration 469's arm (g) removed (114's body restored): the public-claim
//!   test finds every row writer-owned.
//! * 469's arm (g) admitting every `truth_value_seed` and `edge_factor` row:
//!   the shape test's off-shape rows are refused by row security.

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::{Executor, PgPool};
use uuid::Uuid;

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

/// Refused by row security (the uncoded `42501` 077's `WITH CHECK` raises).
fn assert_rls_refused<T: std::fmt::Debug>(r: &Result<T, sqlx::Error>, what: &str) {
    assert_eq!(code_of(r).as_deref(), Some("42501"), "{what}: {r:?}");
    assert!(
        message_of(r).starts_with("new row violates row-level security policy"),
        "{what}: expected the row-security refusal, got {r:?}"
    );
}

fn assert_written(r: &Result<u64, sqlx::Error>, what: &str) {
    match r {
        Ok(n) => assert_eq!(*n, 1, "{what}: expected exactly one row written"),
        Err(e) => panic!("{what}: expected the write to land, got {e:?}"),
    }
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

/// Stamp as `Viewer::resolve` does for an operated agent: `read` (its own
/// groups plus the operator's teams, 234) and `writable` (its own writer and
/// admin memberships only).
async fn stamp(conn: &mut sqlx::PgConnection, principal: Uuid, read: &[Uuid], writable: &[Uuid]) {
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, false), \
                set_config('epigraph.group_ids', $2, false), \
                set_config('epigraph.writable_group_ids', $3, false)",
    )
    .bind(principal.to_string())
    .bind(csv(read))
    .bind(csv(writable))
    .execute(conn)
    .await
    .expect("stamp");
}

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

/// The actors and rows every test writes against.
struct World {
    /// A registered human operator, admin of `team`.
    human: Uuid,
    /// The agent live-linked to `human`, with its personal group `ag` and
    /// the human's personal group `hg` (the link's writer row).
    agent: Uuid,
    ag: Uuid,
    hg: Uuid,
    team: Uuid,
    /// Two team claims authored by the human, an edge between them, an
    /// evidence row on `claim` (seeded, not under test).
    claim: Uuid,
    claim2: Uuid,
    edge: Uuid,
    evidence: Uuid,
    /// The agent's own private claim, for share and publicize.
    own_claim: Uuid,
    /// A frame for the BBA write.
    frame: Uuid,
}

async fn keyed_team(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'bc68d4f8 team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(id)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

async fn world(pool: &PgPool) -> World {
    let (human, hg) = fixture::seed_human_operator(pool, "bc68d4f8-human").await;
    let (agent, ag) = fixture::seed_agent_with_group(pool, "bc68d4f8-agent").await;
    link(pool, agent, human, hg).await;
    let team = keyed_team(pool).await;
    add_member(pool, team, human, "admin").await;
    let claim = fixture::seed_group_claim(pool, human, team, "bc68d4f8 team claim one").await;
    let claim2 = fixture::seed_group_claim(pool, human, team, "bc68d4f8 team claim two").await;
    let edge = fixture::seed_edge(pool, claim, claim2).await;
    let evidence = fixture::seed_evidence(pool, claim, "document").await;
    let own_claim = fixture::seed_group_claim(pool, agent, ag, "bc68d4f8 own draft").await;
    for (table, id) in [("edges", edge), ("evidence", evidence)] {
        let owner: Uuid =
            sqlx::query_scalar(&format!("SELECT owner_group_id FROM {table} WHERE id = $1"))
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("owner");
        assert_eq!(owner, team, "PREMISE: the seeded {table} row is the team's");
    }
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("bc68d4f8-{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("seed frame");
    World {
        human,
        agent,
        ag,
        hg,
        team,
        claim,
        claim2,
        edge,
        evidence,
        own_claim,
        frame,
    }
}

/// One write onto the team's rows.
#[derive(Clone, Copy, Debug)]
enum Write {
    /// INSERT an evidence row on `claim`.
    Evidence,
    /// INSERT an edge `claim -> claim2`.
    Edge,
    /// UPDATE `claim`'s labels.
    Label,
    /// INSERT a BBA on `claim`, filed by the principal.
    Bba,
    /// INSERT an edge-slot BBA (the seeded edge) on `claim2`, filed by the
    /// principal.
    EdgeBba,
    /// INSERT a `claim_frames` row for `claim` (a derived DS row).
    Frame,
    /// UPDATE `claim`'s truth and belief columns.
    Belief,
    /// INSERT a plain BBA on `claim` filed under the operator's id.
    BbaAsOperator,
    /// INSERT the claim author's truth-value seed on `claim` (the author is
    /// the operator here), the shape `ds_auto` files.
    AuthorSeed,
    /// INSERT the seeded edge's factor BBA on its target `claim2`, filed
    /// under the edge's source claim's author (the operator here), the shape
    /// `link_epistemic` files.
    EdgeFactor,
    /// UPDATE `claim`'s content.
    Content,
    /// UPDATE `claim`'s properties.
    Properties,
    /// INSERT a new claim owned by the team.
    ClaimInsert,
    /// UPDATE the seeded edge's properties.
    EdgeUpdate,
    /// DELETE the seeded edge, evidence row, claim.
    EdgeDelete,
    EvidenceDelete,
    ClaimDelete,
}

const ADMITTED: [Write; 9] = [
    Write::Evidence,
    Write::Edge,
    Write::Label,
    Write::Bba,
    Write::EdgeBba,
    Write::Frame,
    Write::Belief,
    Write::AuthorSeed,
    Write::EdgeFactor,
];

async fn run(
    conn: &mut sqlx::PgConnection,
    w: &World,
    principal: Uuid,
    write: Write,
) -> Result<u64, sqlx::Error> {
    let id = Uuid::new_v4();
    let q = match write {
        Write::Evidence => sqlx::query(
            "INSERT INTO evidence (id, claim_id, evidence_type, content_hash) \
             VALUES ($1, $2, 'document', $3)",
        )
        .bind(id)
        .bind(w.claim)
        .bind(id.as_bytes().repeat(2)),
        Write::Edge => sqlx::query(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, \
                                relationship) \
             VALUES ($1, $2, 'claim', $3, 'claim', 'refutes')",
        )
        .bind(id)
        .bind(w.claim)
        .bind(w.claim2),
        Write::Label => {
            sqlx::query("UPDATE claims SET labels = array_append(labels, 'bc68d4f8') WHERE id = $1")
                .bind(w.claim)
        }
        Write::Bba => sqlx::query(
            "INSERT INTO mass_functions (id, claim_id, frame_id, source_agent_id, masses) \
             VALUES ($1, $2, $3, $4, '{\"0\": 0.7, \"0,1\": 0.3}'::jsonb)",
        )
        .bind(id)
        .bind(w.claim)
        .bind(w.frame)
        .bind(principal),
        Write::EdgeBba => sqlx::query(
            "INSERT INTO mass_functions (id, claim_id, frame_id, source_agent_id, slot_kind, \
                                         slot_id, masses) \
             VALUES ($1, $2, $3, $4, 'edge', $5, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb)",
        )
        .bind(id)
        .bind(w.claim2)
        .bind(w.frame)
        .bind(principal)
        .bind(w.edge),
        Write::Frame => sqlx::query(
            "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0)",
        )
        .bind(w.claim)
        .bind(w.frame),
        Write::BbaAsOperator => sqlx::query(
            "INSERT INTO mass_functions (id, claim_id, frame_id, source_agent_id, masses) \
             VALUES ($1, $2, $3, $4, '{\"0\": 0.9, \"0,1\": 0.1}'::jsonb)",
        )
        .bind(id)
        .bind(w.claim)
        .bind(w.frame)
        .bind(w.human),
        Write::AuthorSeed => sqlx::query(
            "INSERT INTO mass_functions (id, claim_id, frame_id, source_agent_id, masses, \
                                         combination_method, source_strength) \
             VALUES ($1, $2, $3, $4, '{\"0\": 0.5, \"0,1\": 0.5}'::jsonb, \
                     'truth_value_seed', 1.0)",
        )
        .bind(id)
        .bind(w.claim)
        .bind(w.frame)
        .bind(w.human),
        Write::EdgeFactor => sqlx::query(
            "INSERT INTO mass_functions (id, claim_id, frame_id, source_agent_id, slot_kind, \
                                         slot_id, masses, combination_method) \
             VALUES ($1, $2, $3, $4, 'edge', $5, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, \
                     'edge_factor')",
        )
        .bind(id)
        .bind(w.claim2)
        .bind(w.frame)
        .bind(w.human)
        .bind(w.edge),
        Write::Belief => sqlx::query(
            "UPDATE claims SET truth_value = 0.7, belief = 0.6, plausibility = 0.9, \
                               pignistic_prob = 0.75 \
              WHERE id = $1",
        )
        .bind(w.claim),
        Write::Content => {
            sqlx::query("UPDATE claims SET content = content || ' (edited)' WHERE id = $1")
                .bind(w.claim)
        }
        Write::Properties => sqlx::query(
            "UPDATE claims SET properties = COALESCE(properties, '{}') || '{\"x\": 1}' \
              WHERE id = $1",
        )
        .bind(w.claim),
        Write::ClaimInsert => sqlx::query(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                                 visibility, owner_group_id) \
             VALUES ($1, $2, $3, 0.5, $4, true, 'group', $5)",
        )
        .bind(id)
        .bind(format!("bc68d4f8 probe {id}"))
        .bind(id.as_bytes().repeat(2))
        .bind(principal)
        .bind(w.team),
        Write::EdgeUpdate => sqlx::query(
            "UPDATE edges SET properties = properties || '{\"bc68d4f8\": true}'::jsonb \
              WHERE id = $1",
        )
        .bind(w.edge),
        Write::EdgeDelete => sqlx::query("DELETE FROM edges WHERE id = $1").bind(w.edge),
        Write::EvidenceDelete => sqlx::query("DELETE FROM evidence WHERE id = $1").bind(w.evidence),
        Write::ClaimDelete => sqlx::query("DELETE FROM claims WHERE id = $1").bind(w.claim2),
    };
    Ok(q.execute(&mut *conn).await?.rows_affected())
}

/// Run `write` as `principal` on an application-role session stamped as an
/// operated agent, in one transaction at `isolation`, rolled back.
async fn write_as(
    pool: &PgPool,
    w: &World,
    principal: Uuid,
    writable: &[Uuid],
    isolation: &str,
    write: Write,
) -> Result<u64, sqlx::Error> {
    let mut conn = session(pool, "epigraph_app").await;
    let mut read = writable.to_vec();
    read.push(w.team);
    stamp(&mut conn, principal, &read, writable).await;
    // The level is a test-local literal.
    conn.execute(format!("BEGIN ISOLATION LEVEL {isolation}").as_str())
        .await
        .expect("begin");
    let r = run(&mut conn, w, principal, write).await;
    conn.execute("ROLLBACK").await.expect("rollback");
    release(conn).await;
    r
}

async fn agent_write(pool: &PgPool, w: &World, write: Write) -> Result<u64, sqlx::Error> {
    write_as(pool, w, w.agent, &[w.ag, w.hg], "READ COMMITTED", write).await
}

/// Every admitted write refused by row security (the claims ones: by 077's
/// UPDATE `WITH CHECK`, or reaching no row when the claim is unreadable).
async fn assert_all_refused(
    pool: &PgPool,
    w: &World,
    principal: Uuid,
    writable: &[Uuid],
    why: &str,
) {
    for write in ADMITTED {
        let r = write_as(pool, w, principal, writable, "READ COMMITTED", write).await;
        assert_rls_refused(&r, &format!("{why}: {write:?}"));
    }
}

// ===========================================================================
// Admitted
// ===========================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn admitted_with_no_membership_of_its_own(pool: PgPool) {
    let w = world(&pool).await;
    for write in ADMITTED {
        let r = agent_write(&pool, &w, write).await;
        assert_written(&r, &format!("{write:?}"));
    }

    // Recorded as the acting agent: one committed write of each kind, read
    // back on the superuser pool.
    let mut conn = session(&pool, "epigraph_app").await;
    stamp(&mut conn, w.agent, &[w.ag, w.hg, w.team], &[w.ag, w.hg]).await;
    for write in [Write::Evidence, Write::Edge, Write::Bba] {
        assert_written(&run(&mut conn, &w, w.agent, write).await, "committed");
    }
    release(conn).await;
    let ev_owner: Uuid =
        sqlx::query_scalar("SELECT owner_group_id FROM evidence WHERE claim_id = $1 AND id <> $2")
            .bind(w.claim)
            .bind(w.evidence)
            .fetch_one(&pool)
            .await
            .expect("the agent's evidence");
    let bba: Uuid =
        sqlx::query_scalar("SELECT source_agent_id FROM mass_functions WHERE claim_id = $1")
            .bind(w.claim)
            .fetch_one(&pool)
            .await
            .expect("the agent's BBA");
    let edge_owner: Uuid = sqlx::query_scalar(
        "SELECT owner_group_id FROM edges WHERE source_id = $1 AND relationship = 'refutes'",
    )
    .bind(w.claim)
    .fetch_one(&pool)
    .await
    .expect("the agent's edge");
    assert_eq!(
        bba, w.agent,
        "the BBA is the acting agent's, never its operator's"
    );
    assert_eq!(
        (ev_owner, edge_owner),
        (w.team, w.team),
        "the rows are the team's"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_rotated_identity_inherits_through_its_own_live_link(pool: PgPool) {
    let w = world(&pool).await;
    let (next, ng) = fixture::seed_agent_with_group(&pool, "bc68d4f8-rotated").await;
    link(&pool, next, w.human, w.hg).await;
    for write in ADMITTED {
        let r = write_as(&pool, &w, next, &[ng, w.hg], "READ COMMITTED", write).await;
        assert_written(&r, &format!("rotated identity: {write:?}"));
    }
}

// ===========================================================================
// Narrow
// ===========================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn the_arm_is_narrow(pool: PgPool) {
    let w = world(&pool).await;
    for write in [Write::Content, Write::Properties] {
        let r = agent_write(&pool, &w, write).await;
        assert_eq!(code_of(&r).as_deref(), Some("42501"), "{write:?}: {r:?}");
        let msg = message_of(&r);
        assert!(
            msg.starts_with("OPW01: ") && msg.contains(&w.claim.to_string()),
            "{write:?}: expected OPW01 naming the claim, got {msg:?}"
        );
        assert!(
            !msg.contains(&w.human.to_string()) && !msg.contains(&w.team.to_string()),
            "{write:?}: the refusal names neither the operator nor the group: {msg:?}"
        );
    }
    let r = agent_write(&pool, &w, Write::ClaimInsert).await;
    assert_rls_refused(
        &r,
        "a new claim in the team (the create path is 206's grant)",
    );
    for write in [
        Write::EdgeUpdate,
        Write::EdgeDelete,
        Write::EvidenceDelete,
        Write::ClaimDelete,
    ] {
        let r = agent_write(&pool, &w, write).await;
        assert_eq!(r.ok(), Some(0), "{write:?} reaches no row");
    }
}

// ===========================================================================
// Refused when the grant is gone
// ===========================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn refused_when_the_operator_grant_is_gone(pool: PgPool) {
    // Demoted to a reader.
    let w = world(&pool).await;
    sqlx::query(
        "UPDATE group_memberships SET role = 'reader' WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(w.team)
    .bind(w.human)
    .execute(&pool)
    .await
    .expect("demote");
    assert_all_refused(&pool, &w, w.agent, &[w.ag, w.hg], "operator is a reader").await;

    // Membership revoked.
    let w = world(&pool).await;
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(w.team)
    .bind(w.human)
    .execute(&pool)
    .await
    .expect("revoke");
    assert_all_refused(
        &pool,
        &w,
        w.agent,
        &[w.ag, w.hg],
        "operator membership revoked",
    )
    .await;

    // Link retired.
    let w = world(&pool).await;
    sqlx::query("UPDATE operator_links SET retired = true WHERE agent_id = $1")
        .bind(w.agent)
        .execute(&pool)
        .await
        .expect("retire");
    assert_all_refused(&pool, &w, w.agent, &[w.ag, w.hg], "link retired").await;

    // The human's registration revoked.
    let w = world(&pool).await;
    let mut m = session(&pool, "epigraph_maintenance").await;
    sqlx::query("SELECT * FROM public.epigraph_revoke_human_operator($1, 'bc68d4f8 test')")
        .bind(w.human)
        .execute(&mut *m)
        .await
        .expect("revoke the registration");
    release(m).await;
    assert_all_refused(&pool, &w, w.agent, &[w.ag, w.hg], "registration revoked").await;

    // The team suspended.
    let w = world(&pool).await;
    sqlx::query("UPDATE groups SET status = 'suspended' WHERE id = $1")
        .bind(w.team)
        .execute(&pool)
        .await
        .expect("suspend");
    assert_all_refused(&pool, &w, w.agent, &[w.ag, w.hg], "team suspended").await;

    // An agent with no link at all.
    let w = world(&pool).await;
    let (stray, sg) = fixture::seed_agent_with_group(&pool, "bc68d4f8-stray").await;
    assert_all_refused(&pool, &w, stray, &[sg], "unlinked agent").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_revoke_committed_mid_transaction_refuses_the_next_statement(pool: PgPool) {
    let w = world(&pool).await;
    let mut conn = session(&pool, "epigraph_app").await;
    stamp(&mut conn, w.agent, &[w.ag, w.hg, w.team], &[w.ag, w.hg]).await;
    conn.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .expect("begin");
    let first = run(&mut conn, &w, w.agent, Write::Evidence).await;
    assert_written(&first, "before the revoke");
    // Committed on another connection while the agent's transaction is open.
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(w.team)
    .bind(w.human)
    .execute(&pool)
    .await
    .expect("revoke");
    let next = run(&mut conn, &w, w.agent, Write::Edge).await;
    assert_rls_refused(&next, "the statement after the revoke");
    conn.execute("ROLLBACK").await.expect("rollback");
    release(conn).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn refused_under_repeatable_read(pool: PgPool) {
    let w = world(&pool).await;
    for isolation in ["REPEATABLE READ", "SERIALIZABLE"] {
        for write in ADMITTED {
            let r = write_as(&pool, &w, w.agent, &[w.ag, w.hg], isolation, write).await;
            assert_rls_refused(&r, &format!("{isolation}: {write:?}"));
        }
    }
}

// ===========================================================================
// 370's declared scopes still narrow the arm
// ===========================================================================

async fn arm_scopes(pool: &PgPool) {
    sqlx::query(
        "UPDATE public.agent_scope_arming \
            SET armed = true, changed_at = now(), changed_by = session_user, \
                reason = 'bc68d4f8 test'",
    )
    .execute(pool)
    .await
    .expect("arm the scopes");
}

async fn declare_scope(pool: &PgPool, agent: Uuid, group: Uuid, class: &str) {
    let mut m = session(pool, "epigraph_maintenance").await;
    sqlx::query("SELECT public.epigraph_agent_scope_grant($1, $2, $3, 'test', NULL, NULL, NULL)")
        .bind(agent)
        .bind(group)
        .bind(class)
        .execute(&mut *m)
        .await
        .expect("declare the scope");
    release(m).await;
}

/// Refused, and by which check: 370's door (`AGS01` naming `class`), 392's
/// belief guard (`OPW02`), or row security (the DS rows, which 370 does not
/// door: 392's definer drops the team from their arm).
fn assert_armed_refusal(r: &Result<u64, sqlx::Error>, write: Write, what: &str) {
    match write {
        Write::Evidence | Write::Edge | Write::Label => {
            let class = match write {
                Write::Evidence => "evidence_write",
                Write::Edge => "edge_write",
                _ => "label_write",
            };
            assert_eq!(code_of(r).as_deref(), Some("42501"), "{what}: {r:?}");
            let msg = message_of(r);
            assert!(
                msg.starts_with("AGS01: ") && msg.contains(class),
                "{what}: expected 370's AGS01 for {class}, got {msg:?}"
            );
        }
        Write::Belief => {
            assert_eq!(code_of(r).as_deref(), Some("42501"), "{what}: {r:?}");
            let msg = message_of(r);
            assert!(
                msg.starts_with("OPW02: "),
                "{what}: expected 392's OPW02, got {msg:?}"
            );
        }
        _ => assert_rls_refused(r, what),
    }
}

/// With 370's switch armed, EVERY write the arm admits (not only the rows 370
/// doors) needs a live declared scope of its class in the team: evidence, a
/// non-edge BBA and the author's seed `evidence_write`; an edge and an edge
/// BBA `edge_write`; a label `label_write`; the derived DS rows and the
/// claim's belief columns either `evidence_write` or `edge_write`.
#[sqlx::test(migrations = "../../migrations")]
async fn armed_scopes_still_narrow_the_arm(pool: PgPool) {
    arm_scopes(&pool).await;

    // Nothing declared: every arm refused.
    let w = world(&pool).await;
    for write in ADMITTED {
        let r = agent_write(&pool, &w, write).await;
        assert_armed_refusal(&r, write, &format!("armed, undeclared: {write:?}"));
    }

    // evidence_write declared: the evidence half lands, the edge and label
    // halves stay refused.
    declare_scope(&pool, w.agent, w.team, "evidence_write").await;
    for write in [
        Write::Evidence,
        Write::Bba,
        Write::AuthorSeed,
        Write::Frame,
        Write::Belief,
    ] {
        assert_written(
            &agent_write(&pool, &w, write).await,
            &format!("armed, evidence_write: {write:?}"),
        );
    }
    for write in [Write::Edge, Write::EdgeBba, Write::EdgeFactor, Write::Label] {
        let r = agent_write(&pool, &w, write).await;
        assert_armed_refusal(&r, write, &format!("armed, evidence_write only: {write:?}"));
    }

    // edge_write declared (a fresh agent): the edge half lands, the evidence
    // half stays refused.
    let w = world(&pool).await;
    declare_scope(&pool, w.agent, w.team, "edge_write").await;
    for write in [
        Write::Edge,
        Write::EdgeBba,
        Write::EdgeFactor,
        Write::Frame,
        Write::Belief,
    ] {
        assert_written(
            &agent_write(&pool, &w, write).await,
            &format!("armed, edge_write: {write:?}"),
        );
    }
    for write in [Write::Evidence, Write::Bba, Write::AuthorSeed, Write::Label] {
        let r = agent_write(&pool, &w, write).await;
        assert_armed_refusal(&r, write, &format!("armed, edge_write only: {write:?}"));
    }

    // A scope declared in ANOTHER group admits nothing in the team.
    let w = world(&pool).await;
    for class in ["evidence_write", "edge_write", "label_write"] {
        declare_scope(&pool, w.agent, w.ag, class).await;
    }
    for write in ADMITTED {
        let r = agent_write(&pool, &w, write).await;
        assert_armed_refusal(&r, write, &format!("armed, scoped elsewhere: {write:?}"));
    }
}

// ===========================================================================
// Attribution: a BBA through the arm is the acting agent's own
// ===========================================================================

/// The arm files a BBA only as the acting agent, as the claim author's
/// truth-value seed (`ds_auto`'s convention for every writer) or as an edge's
/// factor under its source claim's author (`link_epistemic`'s); never a plain
/// BBA under the operator's id, and never either convention's shape under
/// anyone else.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bba_is_filed_as_the_acting_agent_or_the_authors_seed(pool: PgPool) {
    let w = world(&pool).await;
    assert_written(&agent_write(&pool, &w, Write::Bba).await, "its own BBA");
    assert_written(
        &agent_write(&pool, &w, Write::AuthorSeed).await,
        "the claim author's truth-value seed",
    );
    assert_written(
        &agent_write(&pool, &w, Write::EdgeFactor).await,
        "the edge's factor BBA under its source claim's author",
    );
    assert_rls_refused(
        &agent_write(&pool, &w, Write::BbaAsOperator).await,
        "a plain BBA under the operator's id",
    );

    // A seed under someone who is not the claim's author, and a seed-shaped
    // row that carries an evidence row, are not the seed.
    let (stray, _) = fixture::seed_agent_with_group(&pool, "bc68d4f8-stray").await;
    for (who, evidence, what) in [
        (stray, None, "a seed under a non-author"),
        (w.human, Some(w.evidence), "a seed carrying an evidence row"),
    ] {
        let mut conn = session(&pool, "epigraph_app").await;
        stamp(&mut conn, w.agent, &[w.ag, w.hg, w.team], &[w.ag, w.hg]).await;
        let r = sqlx::query(
            "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, \
                                         combination_method, source_strength, evidence_id) \
             VALUES ($1, $2, $3, '{\"0\": 0.5, \"0,1\": 0.5}'::jsonb, 'truth_value_seed', \
                     1.0, $4)",
        )
        .bind(w.claim)
        .bind(w.frame)
        .bind(who)
        .bind(evidence)
        .execute(&mut *conn)
        .await
        .map(|d| d.rows_affected());
        release(conn).await;
        assert_rls_refused(&r, what);
    }

    // An edge factor under a non-author, or on a claim that is not the edge's
    // target, is not the convention.
    for (who, on, what) in [
        (stray, w.claim2, "an edge factor under a non-author"),
        (w.human, w.claim, "an edge factor off the edge's target"),
    ] {
        let mut conn = session(&pool, "epigraph_app").await;
        stamp(&mut conn, w.agent, &[w.ag, w.hg, w.team], &[w.ag, w.hg]).await;
        let r = sqlx::query(
            "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, slot_kind, slot_id, \
                                         masses, combination_method) \
             VALUES ($1, $2, $3, 'edge', $4, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, \
                     'edge_factor')",
        )
        .bind(on)
        .bind(w.frame)
        .bind(who)
        .bind(w.edge)
        .execute(&mut *conn)
        .await
        .map(|d| d.rows_affected());
        release(conn).await;
        assert_rls_refused(&r, what);
    }
}

/// A re-file at the agent's own key (the DS path's upsert, a changed BBA)
/// lands, as it does for a team writer; the operator's BBA is out of reach,
/// and the agent's own BBA cannot be re-attributed.
#[sqlx::test(migrations = "../../migrations")]
async fn the_agent_refiles_its_own_bba_and_no_one_elses(pool: PgPool) {
    let w = world(&pool).await;
    let theirs: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
         VALUES ($1, $2, $3, '{\"0\": 0.8, \"0,1\": 0.2}'::jsonb) RETURNING id",
    )
    .bind(w.claim)
    .bind(w.frame)
    .bind(w.human)
    .fetch_one(&pool)
    .await
    .expect("the operator's BBA");

    let mut conn = session(&pool, "epigraph_app").await;
    stamp(&mut conn, w.agent, &[w.ag, w.hg, w.team], &[w.ag, w.hg]).await;
    let upsert = |masses: &'static str| {
        sqlx::query(
            "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
             VALUES ($1, $2, $3, $4::jsonb) \
             ON CONFLICT (claim_id, frame_id, source_agent_id, perspective_id, slot_kind, \
                          slot_id) \
             DO UPDATE SET masses = EXCLUDED.masses \
             WHERE mass_functions.masses IS DISTINCT FROM EXCLUDED.masses",
        )
        .bind(w.claim)
        .bind(w.frame)
        .bind(w.agent)
        .bind(masses)
    };
    // 077's USING reaches any row the session reads, so the operator's BBA is
    // reached; the arm's WITH CHECK (the row stays the agent's own) refuses
    // the edit, and the source guard refuses a takeover under the agent's id
    // (tried while the agent has no BBA at that key, so no unique key decides
    // it).
    let touch = sqlx::query(
        "UPDATE mass_functions SET masses = '{\"0\": 0.1, \"0,1\": 0.9}'::jsonb WHERE id = $1",
    )
    .bind(theirs)
    .execute(&mut *conn)
    .await
    .map(|d| d.rows_affected());
    assert_rls_refused(&touch, "editing the operator's BBA");
    let takeover = sqlx::query(
        "UPDATE mass_functions SET source_agent_id = $1, \
                masses = '{\"0\": 0.1, \"0,1\": 0.9}'::jsonb \
          WHERE id = $2",
    )
    .bind(w.agent)
    .bind(theirs)
    .execute(&mut *conn)
    .await
    .map(|d| d.rows_affected());
    assert_eq!(code_of(&takeover).as_deref(), Some("42501"), "{takeover:?}");
    assert!(
        message_of(&takeover).starts_with("OPW03: "),
        "taking over the operator's BBA under the agent's id: {takeover:?}"
    );

    let first = upsert(r#"{"0": 0.7, "0,1": 0.3}"#)
        .execute(&mut *conn)
        .await
        .map(|d| d.rows_affected());
    assert_written(&first, "the first file");
    let refile = upsert(r#"{"0": 0.4, "0,1": 0.6}"#)
        .execute(&mut *conn)
        .await
        .map(|d| d.rows_affected());
    assert_written(&refile, "a changed re-file at its own key");

    let reattribute = sqlx::query(
        "UPDATE mass_functions SET source_agent_id = $1 \
          WHERE claim_id = $2 AND source_agent_id = $3",
    )
    .bind(w.human)
    .bind(w.claim)
    .bind(w.agent)
    .execute(&mut *conn)
    .await
    .map(|d| d.rows_affected());
    release(conn).await;
    assert_rls_refused(&reattribute, "re-attributing its own BBA to the operator");

    let (theirs_masses, theirs_source): (serde_json::Value, Uuid) =
        sqlx::query_as("SELECT masses, source_agent_id FROM mass_functions WHERE id = $1")
            .bind(theirs)
            .fetch_one(&pool)
            .await
            .expect("the operator's BBA");
    assert_eq!(
        (theirs_masses, theirs_source),
        (serde_json::json!({"0": 0.8, "0,1": 0.2}), w.human),
        "the operator's BBA is unchanged"
    );
    let (masses, source): (serde_json::Value, Uuid) = sqlx::query_as(
        "SELECT masses, source_agent_id FROM mass_functions \
          WHERE claim_id = $1 AND source_agent_id = $2",
    )
    .bind(w.claim)
    .bind(w.agent)
    .fetch_one(&pool)
    .await
    .expect("the agent's BBA");
    assert_eq!(masses, serde_json::json!({"0": 0.4, "0,1": 0.6}));
    assert_eq!(source, w.agent);
}

// ===========================================================================
// Share and publicize: still the human's own acts (242)
// ===========================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn share_and_publicize_stay_refused(pool: PgPool) {
    let w = world(&pool).await;
    let mut conn = session(&pool, "epigraph_app").await;
    stamp(&mut conn, w.agent, &[w.ag, w.hg, w.team], &[w.ag, w.hg]).await;
    let publicized: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT claim_id, outcome FROM public.epigraph_publicize_claims($1, 'bc68d4f8 probe')",
    )
    .bind(vec![w.claim])
    .fetch_all(&mut *conn)
    .await
    .expect("publicize answers");
    assert_eq!(publicized, vec![(w.claim, "refused_not_human".to_string())]);
    let shared: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT claim_id, outcome \
           FROM public.epigraph_share_claims_with_team($1, $2, 'bc68d4f8 probe')",
    )
    .bind(vec![w.own_claim])
    .bind(w.team)
    .fetch_all(&mut *conn)
    .await
    .expect("share answers");
    assert_eq!(shared, vec![(w.own_claim, "refused_not_human".to_string())]);
    release(conn).await;
    let (vis, owner): (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
            .bind(w.claim)
            .fetch_one(&pool)
            .await
            .expect("claim");
    assert_eq!((vis.as_str(), owner), ("group", w.team), "nothing widened");
}

// ===========================================================================
// Catalog and undo
// ===========================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn the_definer_is_principal_bound_and_maintenance_owned(pool: PgPool) {
    let (owner, definer, config, app_exec, public_exec): (
        String,
        bool,
        Vec<String>,
        bool,
        bool,
    ) = sqlx::query_as(
        "SELECT r.rolname::text, p.prosecdef, COALESCE(p.proconfig, ARRAY[]::text[]), \
                has_function_privilege('epigraph_app', p.oid, 'EXECUTE'), \
                EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a \
                         WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE') \
           FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner \
          WHERE p.oid = 'public.epigraph_session_operator_teams(text[])'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("the definer");
    assert_eq!(owner, "epigraph_maintenance");
    assert!(definer, "SECURITY DEFINER");
    assert_eq!(config, vec!["search_path=pg_catalog, pg_temp".to_string()]);
    assert!(app_exec, "the application role's policies call it");
    assert!(!public_exec, "not PUBLIC");
}

fn repo_text(rel: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

async fn arm_objects(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM pg_policies WHERE policyname LIKE '%operator_team%') \
              + (SELECT count(*) FROM pg_trigger WHERE tgname IN \
                   ('claims_operator_team_columns', 'mass_functions_operator_team_source')) \
              + (SELECT count(*) FROM pg_proc WHERE proname IN \
                   ('epigraph_session_operator_teams', 'epigraph_operator_team_claim_guard', \
                    'epigraph_operator_team_bba_guard'))",
    )
    .fetch_one(pool)
    .await
    .expect("count")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_392_undo_removes_the_arm(pool: PgPool) {
    let w = world(&pool).await;
    assert!(arm_objects(&pool).await > 0, "PREMISE: 392 is applied");
    assert_written(
        &agent_write(&pool, &w, Write::Evidence).await,
        "before the undo",
    );
    let undo = repo_text("docs/runbooks/392-undo.sql");
    for pass in 1..=2 {
        pool.execute(undo.as_str())
            .await
            .unwrap_or_else(|e| panic!("undo pass {pass}: {e}"));
        assert_eq!(
            arm_objects(&pool).await,
            0,
            "undo pass {pass} removed everything"
        );
    }
    for write in ADMITTED {
        let r = agent_write(&pool, &w, write).await;
        assert_rls_refused(&r, &format!("after the undo: {write:?}"));
    }
}

// ===========================================================================
// Migration 469: public claims of the team
// ===========================================================================

/// Publish the two team claims with their owner kept, as the publicize
/// definers do: the widening guard's setting is transaction-local.
async fn publish(pool: &PgPool, w: &World) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('epigraph.allow_declassify', 'yes', true)")
        .execute(&mut *tx)
        .await
        .expect("the publicize setting");
    sqlx::query("UPDATE claims SET visibility = 'public' WHERE id = ANY($1)")
        .bind([w.claim, w.claim2].as_slice())
        .execute(&mut *tx)
        .await
        .expect("publish the team's claims");
    tx.commit().await.expect("commit");
}

/// `(owner_group_id, writer_owned)` of the row `write` stores on a public team
/// claim, as the operated agent, rolled back.
async fn stored_as(pool: &PgPool, w: &World, isolation: &str, write: Write) -> (Uuid, bool) {
    let mut conn = session(pool, "epigraph_app").await;
    let own = [w.ag, w.hg];
    stamp(&mut conn, w.agent, &[w.ag, w.hg, w.team], &own).await;
    conn.execute(format!("BEGIN ISOLATION LEVEL {isolation}").as_str())
        .await
        .expect("begin");
    let r = run(&mut conn, w, w.agent, write).await;
    assert_written(&r, &format!("{write:?} on a public claim"));
    let row = match write {
        Write::Evidence => sqlx::query_as(
            "SELECT owner_group_id, writer_owned FROM evidence WHERE claim_id = $1 AND id <> $2",
        )
        .bind(w.claim)
        .bind(w.evidence),
        _ => sqlx::query_as(
            "SELECT owner_group_id, writer_owned FROM mass_functions WHERE claim_id IN ($1, $2)",
        )
        .bind(w.claim)
        .bind(w.claim2),
    }
    .fetch_one(&mut *conn)
    .await
    .expect("the stored row");
    conn.execute("ROLLBACK").await.expect("rollback");
    release(conn).await;
    row
}

/// The rows 114's trigger stamps and 392's INSERT policies admit.
const ATTACHED: [Write; 5] = [
    Write::Evidence,
    Write::Bba,
    Write::EdgeBba,
    Write::AuthorSeed,
    Write::EdgeFactor,
];

async fn assert_writers_own(
    pool: &PgPool,
    w: &World,
    isolation: &str,
    writes: &[Write],
    why: &str,
) {
    for &write in writes {
        let (owner, writer_owned) = stored_as(pool, w, isolation, write).await;
        assert!(
            writer_owned && [w.ag, w.hg].contains(&owner),
            "{why}: {write:?} is the writer's own row, got owner {owner}, \
             writer_owned {writer_owned}"
        );
    }
}

async fn assert_teams(pool: &PgPool, w: &World, writes: &[Write], why: &str) {
    for &write in writes {
        assert_eq!(
            stored_as(pool, w, "READ COMMITTED", write).await,
            (w.team, false),
            "{why}: {write:?} inherits the claim's team"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn on_a_public_team_claim_the_attached_rows_are_the_teams(pool: PgPool) {
    let w = world(&pool).await;
    publish(&pool, &w).await;
    assert_teams(&pool, &w, &ATTACHED, "the operator administers the team").await;

    // What 392 does not admit keeps 114's answer.
    assert_writers_own(
        &pool,
        &w,
        "READ COMMITTED",
        &[Write::BbaAsOperator],
        "a BBA filed under another id",
    )
    .await;
    assert_writers_own(&pool, &w, "REPEATABLE READ", &ATTACHED, "an older snapshot").await;
    let mut conn = session(&pool, "epigraph_app").await;
    stamp(&mut conn, w.agent, &[w.ag, w.hg, w.team], &[w.ag, w.hg]).await;
    conn.execute("BEGIN").await.expect("begin");
    let trace: (Uuid, bool) = sqlx::query_as(
        "INSERT INTO reasoning_traces (claim_id, reasoning_type, confidence, explanation) \
         VALUES ($1, 'inductive', 0.5, 'bc68d4f8') RETURNING owner_group_id, writer_owned",
    )
    .bind(w.claim)
    .fetch_one(&mut *conn)
    .await
    .expect("a reasoning trace on a public claim");
    conn.execute("ROLLBACK").await.expect("rollback");
    release(conn).await;
    assert!(
        trace.1 && trace.0 != w.team,
        "a reasoning trace stays the writer's: {trace:?}"
    );

    // Armed (370): each row's own class, declared in the TEAM. The seeded
    // rows' own groups are declared too, so 370's evidence door is not what
    // decides.
    arm_scopes(&pool).await;
    for class in ["evidence_write", "edge_write"] {
        declare_scope(&pool, w.agent, w.ag, class).await;
        declare_scope(&pool, w.agent, w.hg, class).await;
    }
    assert_writers_own(&pool, &w, "READ COMMITTED", &ATTACHED, "armed, undeclared").await;
    declare_scope(&pool, w.agent, w.team, "edge_write").await;
    let (edge_half, evidence_half) = (
        [Write::EdgeBba, Write::EdgeFactor],
        [Write::Evidence, Write::Bba, Write::AuthorSeed],
    );
    assert_teams(&pool, &w, &edge_half, "edge_write declared").await;
    assert_writers_own(
        &pool,
        &w,
        "READ COMMITTED",
        &evidence_half,
        "edge_write only",
    )
    .await;
    declare_scope(&pool, w.agent, w.team, "evidence_write").await;
    assert_teams(&pool, &w, &ATTACHED, "both classes declared").await;

    sqlx::query(
        "UPDATE group_memberships SET role = 'reader' WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(w.team)
    .bind(w.human)
    .execute(&pool)
    .await
    .expect("demote the operator");
    assert_writers_own(
        &pool,
        &w,
        "READ COMMITTED",
        &ATTACHED,
        "an operator who reads",
    )
    .await;
    sqlx::query(
        "UPDATE group_memberships SET role = 'admin' WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(w.team)
    .bind(w.human)
    .execute(&pool)
    .await
    .expect("promote the operator again");
    assert_teams(&pool, &w, &ATTACHED, "the operator promoted again").await;
    sqlx::query("UPDATE operator_links SET retired = true WHERE agent_id = $1")
        .bind(w.agent)
        .execute(&pool)
        .await
        .expect("retire the link");
    assert_writers_own(&pool, &w, "READ COMMITTED", &ATTACHED, "a retired link").await;
}

/// Two sessions: the team changes the claim while the agent attaches to it.
/// The attach waits for the change to commit, and the stored row follows the
/// claim as it then is: narrowed to the team, the row is the team's and
/// group-visible; moved to a team the operator does not write, the row is the
/// writer's own.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attach_follows_a_claim_change_committed_while_it_ran(pool: PgPool) {
    for narrowed in [true, false] {
        for write in [Write::Evidence, Write::Bba] {
            let w = world(&pool).await;
            publish(&pool, &w).await;
            let other = keyed_team(&pool).await;

            let mut change = pool.begin().await.expect("begin the change");
            let sql = if narrowed {
                "UPDATE claims SET visibility = 'group' WHERE id = $1 AND $2::uuid IS NOT NULL"
            } else {
                "UPDATE claims SET owner_group_id = $2 WHERE id = $1"
            };
            let n = sqlx::query(sql)
                .bind(w.claim)
                .bind(other)
                .execute(&mut *change)
                .await
                .expect("change the claim")
                .rows_affected();
            assert_eq!(n, 1, "PREMISE: the claim changed");

            let mut conn = session(&pool, "epigraph_app").await;
            stamp(&mut conn, w.agent, &[w.ag, w.hg, w.team], &[w.ag, w.hg]).await;
            let (r, waited) = tokio::join!(run(&mut conn, &w, w.agent, write), async {
                tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                                     WHERE datname = current_database() \
                                       AND wait_event_type = 'Lock')",
                )
                .fetch_one(&pool)
                .await
                .expect("activity");
                change.commit().await.expect("commit the change");
                waiting
            });
            release(conn).await;
            let what = format!("{write:?}, narrowed {narrowed}");
            assert_written(&r, &what);

            let (owner, visibility, writer_owned): (Uuid, String, bool) = match write {
                Write::Evidence => sqlx::query_as(
                    "SELECT owner_group_id, visibility::text, writer_owned FROM evidence \
                      WHERE claim_id = $1 AND id <> $2",
                )
                .bind(w.claim)
                .bind(w.evidence),
                _ => sqlx::query_as(
                    "SELECT owner_group_id, visibility::text, writer_owned FROM mass_functions \
                      WHERE claim_id = $1",
                )
                .bind(w.claim),
            }
            .fetch_one(&pool)
            .await
            .expect("the stored row");
            if narrowed {
                assert_eq!(
                    (owner, visibility.as_str(), writer_owned),
                    (w.team, "group", false),
                    "{what}: the row has the narrowed claim's tenancy"
                );
            } else {
                assert!(
                    writer_owned && [w.ag, w.hg].contains(&owner),
                    "{what}: the row is the writer's own, got owner {owner}, \
                     writer_owned {writer_owned}"
                );
            }
            assert!(waited, "{what}: the attach waited for the change");
        }
    }
}

/// `truth_value_seed` and `edge_factor` rows in any shape other than the two
/// 392's INSERT policy names stay storable on a public claim, as the writer's
/// own row (114's answer), and are never the team's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bba_shape_392_does_not_admit_is_the_writers_own_row(pool: PgPool) {
    let w = world(&pool).await;
    publish(&pool, &w).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "bc68d4f8-stranger").await;
    let insert =
        |source: Uuid, method: &'static str, slot: Option<Uuid>, evidence: Option<Uuid>| {
            let (pool, w) = (&pool, &w);
            async move {
                let mut conn = session(pool, "epigraph_app").await;
                stamp(&mut conn, w.agent, &[w.ag, w.hg, w.team], &[w.ag, w.hg]).await;
                conn.execute("BEGIN").await.expect("begin");
                let r: Result<(Uuid, bool), sqlx::Error> = sqlx::query_as(
                    "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, \
                                             combination_method, slot_kind, slot_id, evidence_id) \
                 VALUES ($1, $2, $3, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, $4, $5, $6, $7) \
                 RETURNING owner_group_id, writer_owned",
                )
                .bind(w.claim2)
                .bind(w.frame)
                .bind(source)
                .bind(method)
                .bind(slot.map(|_| "edge"))
                .bind(slot)
                .bind(evidence)
                .fetch_one(&mut *conn)
                .await;
                conn.execute("ROLLBACK").await.expect("rollback");
                release(conn).await;
                r
            }
        };
    for (what, source, method, slot, evidence) in [
        (
            "a seed under another agent",
            stranger,
            "truth_value_seed",
            None,
            None,
        ),
        (
            "the author's seed naming an evidence row",
            w.human,
            "truth_value_seed",
            None,
            Some(w.evidence),
        ),
        (
            "an edge factor with no slot",
            w.human,
            "edge_factor",
            None,
            None,
        ),
        (
            "an edge factor under another agent",
            stranger,
            "edge_factor",
            Some(w.edge),
            None,
        ),
    ] {
        let (owner, writer_owned) = insert(source, method, slot, evidence)
            .await
            .unwrap_or_else(|e| panic!("{what}: stored, got {e:?}"));
        assert!(
            writer_owned && [w.ag, w.hg].contains(&owner),
            "{what}: the writer's own row, got owner {owner}, writer_owned {writer_owned}"
        );
    }
    // The two shapes it does admit, through the same statement: the team's.
    for (what, method, slot) in [
        ("the author's seed", "truth_value_seed", None),
        ("the edge's factor", "edge_factor", Some(w.edge)),
    ] {
        let row = insert(w.human, method, slot, None).await.expect(what);
        assert_eq!(row, (w.team, false), "{what} inherits the team");
    }
}

/// `(prosrc md5, owner, ACL, prosecdef, config)` of the attach trigger's body.
async fn attach_body(pool: &PgPool) -> (String, String, String, bool, String) {
    sqlx::query_as(
        "SELECT md5(prosrc), proowner::regrole::text, proacl::text, prosecdef, proconfig::text \
           FROM pg_proc WHERE oid = 'public.epigraph_attach_writer_owner()'::regprocedure",
    )
    .fetch_one(pool)
    .await
    .expect("the attach trigger's function")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_469_undo_restores_the_writer_owned_row(pool: PgPool) {
    let w = world(&pool).await;
    publish(&pool, &w).await;
    // 479 re-states 469's body, 484 re-states 479's and 554 re-states 484's, so
    // their undos run first.
    pool.execute(repo_text("docs/runbooks/570-undo.sql").as_str())
        .await
        .expect("570 edits a body of 569, so its undo runs first");
    pool.execute(repo_text("docs/runbooks/569-undo.sql").as_str())
        .await
        .expect("569 edits a body of 545, so its undo runs first");
    pool.execute(repo_text("docs/runbooks/545-undo.sql").as_str())
        .await
        .expect("545 edits a function 479's undo drops, so its undo runs first");
    pool.execute(repo_text("docs/runbooks/554-undo.sql").as_str())
        .await
        .expect("the 554 undo applies at head");
    pool.execute(repo_text("docs/runbooks/484-undo.sql").as_str())
        .await
        .expect("the 484 undo applies at head");
    pool.execute(repo_text("docs/runbooks/479-undo.sql").as_str())
        .await
        .expect("the 479 undo applies at head");
    let with_469 = attach_body(&pool).await;
    assert_eq!(
        with_469.0, "9c3d9eea0cef6a2cf580ca30518064aa",
        "469's body, as migration 479's own precondition names it"
    );
    assert_teams(&pool, &w, &[Write::Evidence], "before the undo").await;

    let undo = repo_text("docs/runbooks/469-undo.sql");
    for pass in 1..=2 {
        pool.execute(undo.as_str())
            .await
            .unwrap_or_else(|e| panic!("undo pass {pass}: {e}"));
        let undone = attach_body(&pool).await;
        // 114's body, as migration 469's own precondition names it.
        assert_eq!(undone.0, "fc77fa399fe6595fbc3f92cabb61af6f", "pass {pass}");
        assert_eq!(
            (&undone.1, &undone.2, undone.3, &undone.4),
            (&with_469.1, &with_469.2, with_469.3, &with_469.4),
            "pass {pass}: owner, ACL, security and path are unchanged"
        );
    }
    assert_writers_own(&pool, &w, "READ COMMITTED", &ATTACHED, "after the undo").await;

    // 469 applies again over 114's body, and neither file touches another one.
    let migration = repo_text("migrations/469_operator_team_public_attach_inherits.sql");
    let transact = format!("BEGIN;\n{migration}\nCOMMIT;");
    pool.execute(transact.as_str())
        .await
        .expect("469 re-applies");
    assert_eq!(attach_body(&pool).await, with_469);
    pool.execute(
        "CREATE OR REPLACE FUNCTION public.epigraph_attach_writer_owner() RETURNS trigger \
         LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp \
         AS $$ BEGIN RETURN NEW; END $$",
    )
    .await
    .expect("a later body");
    let later = attach_body(&pool).await;
    for (what, sql) in [("469", &transact), ("469-undo", &undo)] {
        let mut conn = pool.acquire().await.expect("acquire");
        let r = conn.execute(sql.as_str()).await;
        conn.execute("ROLLBACK").await.expect("rollback");
        assert_eq!(code_of(&r).as_deref(), Some("55000"), "{what}: {r:?}");
        assert_eq!(attach_body(&pool).await, later, "{what} changed nothing");
    }
}
