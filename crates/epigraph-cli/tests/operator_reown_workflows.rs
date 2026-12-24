//! `epigraph-operator reown-workflows` and its reversal through
//! `reown-reverse`, driven through the real binary against a `#[sqlx::test]`
//! database migrated 001 → head.
//!
//! # The fixture
//!
//! A human operator whose personal group SRC owns the plans, and a system
//! ingest agent LIVE-linked to the operator. Every workflow row, plan claim
//! and edge is inserted on a transaction STAMPED as that agent, so the edges'
//! tenancy is whatever the real edges trigger (migrations 072 and 120)
//! computes for an ingest, never a value this test forces. The fixture's first
//! assertion records what it computed: the claim-to-claim plan edges are
//! owned by SRC (the writer's group), and every edge with a workflow or agent
//! endpoint (`executes`, `variant_of`, `asserts`) is `('public', world)`.
//!
//! Lineages:
//!
//! * `alpha` (listed, moves): generations 0 and 1. It executes thesis T,
//!   phase P, steps S1, S2, S3, atom A1, the SHARED step X (also executed by
//!   another team's `gamma`, so it must be left on SRC and reported) and Z,
//!   a claim another group owns (left: not SRC's). S1N is S1's evolved
//!   successor (same step lineage, `supersedes` S1), executed by no workflow:
//!   it moves with its lineage.
//! * `beta` (listed, moves): one generation executing TB.
//! * `foreign` (listed): owned by another team. Held.
//! * `private` (listed): SRC's but `group`-visible. Held (a re-own keeps
//!   visibility, and moving a private row changes who reads it).
//! * `missing` (listed): no such lineage. Held.
//! * `gamma` (NOT listed): the other team's, executes X and GC.
//!
//! Attached rows: SRC's own evidence on S1 (follows the claim), a STRANGER's
//! writer-owned BBA on S2 (migration 114: stays the stranger's), and an edge
//! S1 -> Y owned by SRC that is not a plan edge (Y is an unrelated SRC claim):
//! it stays.
//!
//! The private neighbour PN: S6 `refines` PN, a group-visible note. Its group
//! is the fixture's one parameter ([`Neighbour`]): the SOURCE's by default
//! (in place it is the same group, so it never blocks; a move would make the
//! target the owner of that private edge, so the move holds the lineage), or
//! the TARGET's (a move meets it into the group it is already in).
//!
//! # What a snapshot is
//!
//! Every row of every table the run could reach, as `to_jsonb(row)::text`,
//! sorted, with `claims.updated_at` stripped (migration 001's trigger stamps
//! it and no tool can put it back). `security_events` is compared on its own:
//! an applied run and an applied reversal each add exactly one row there.

#[path = "fixtures/clustering_run.rs"]
mod clustering_run;
#[path = "fixtures/declared_edges.rs"]
mod declared_edges;
mod follower_fixture;
mod viewer_fixture;

use follower_fixture::{
    assert_every_follower_carries_its_parent, attach_to_every_parent, Follower,
};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const WORLD: Uuid = Uuid::nil();
const RULING: &str = "test ruling: move the team's science workflows into the team";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn show(&self) -> String {
        format!(
            "exit={}\n--- stdout\n{}\n--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

async fn run_op(pool: &PgPool, args: &[&str]) -> Run {
    let url = fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, &url)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn scratch_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("operator-reown-wf-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

fn h32(seed: Uuid) -> Vec<u8> {
    seed.as_bytes().iter().copied().cycle().take(32).collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixture
// ─────────────────────────────────────────────────────────────────────────────

#[allow(dead_code)]
struct Fx {
    operator: Uuid,
    src: Uuid,
    target: Uuid,
    other_team: Uuid,
    not_admin_team: Uuid,
    stranger_group: Uuid,
    w_a0: Uuid,
    w_a1: Uuid,
    w_b0: Uuid,
    w_f: Uuid,
    w_p: Uuid,
    w_g: Uuid,
    w_d0: Uuid,
    w_d1: Uuid,
    t: Uuid,
    p: Uuid,
    s1: Uuid,
    s1n: Uuid,
    s2: Uuid,
    s3: Uuid,
    a1: Uuid,
    x: Uuid,
    z: Uuid,
    tb: Uuid,
    fc: Uuid,
    pc: Uuid,
    gc: Uuid,
    y: Uuid,
    ev_s1: Uuid,
    mf_s2: Uuid,
    /// S4 (alpha) and S4B (gamma) share a step lineage: S4B is shared, so S4
    /// must be LEFT with it.
    s4: Uuid,
    s4b: Uuid,
    /// S6 (alpha) has an edge to the private note PN. Under `keep` that
    /// non-public endpoint leaves S6. A narrowing decides by the edge's meet
    /// instead (see [`Neighbour`]). S5 (alpha) shared a harvester fragment
    /// with S6, which kept it with S6 under `keep` (the cascaded-row
    /// fixpoint), until migration 354 dropped those tables: no other cascaded
    /// row hangs off two claims, so S5 now moves.
    s5: Uuid,
    s6: Uuid,
    /// author -> alpha generation 0 `AUTHORED`: structural, world-owned.
    e_authored: Uuid,
    /// alpha generation 0 `executes` S4, S5, S6 (three LEFT claims).
    e_exec_left: Vec<Uuid>,
    /// Claim-to-claim plan edges between moving claims (or to X): SRC's.
    plan_edges: Vec<Uuid>,
    /// `executes`, `variant_of`, `asserts`: world.
    structural_edges: Vec<Uuid>,
    /// S1 -> Y `supports`: SRC's, not a plan edge.
    e_s1_y: Uuid,
    /// The held private plan's `executes` edge: ('group', SRC).
    e_private: Uuid,
    /// The private note S6 refines, and that edge.
    pn: Uuid,
    e_s6_pn: Uuid,
}

/// Whose group the private note PN is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Neighbour {
    Source,
    Target,
}

async fn team_group(pool: &PgPool, label: &str, admin: Uuid, role: &str) -> Uuid {
    let g: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'did:epigraph:group:' || gen_random_uuid()::text, ''::bytea, 'team', $2) \
         RETURNING id",
    )
    .bind(label)
    .bind(admin)
    .fetch_one(pool)
    .await
    .expect("seed team group");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(g)
    .bind(admin)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed team membership");
    g
}

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// A connection stamped as `agent` (its own viewer's read and write sets and
/// principal), the way the ingest system agent's transaction is stamped.
async fn stamped(pool: &PgPool, agent: Uuid) -> sqlx::pool::PoolConnection<sqlx::Postgres> {
    let v = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("resolve the agent");
    let mut conn = pool.acquire().await.expect("acquire");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(csv(v.group_bind().expect("scoped")))
    .bind(csv(v.writable_groups()))
    .bind(agent.to_string())
    .execute(&mut *conn)
    .await
    .expect("stamp");
    conn
}

async fn unstamp(conn: &mut sqlx::PgConnection) {
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', '', false), \
                set_config('epigraph.writable_group_ids', '', false), \
                set_config('epigraph.principal_id', '', false)",
    )
    .execute(&mut *conn)
    .await
    .expect("unstamp");
}

async fn workflow(
    conn: &mut sqlx::PgConnection,
    name: &str,
    generation: i32,
    parent: Option<Uuid>,
    owner: Uuid,
    visibility: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, parent_id, \
                                owner_group_id, visibility) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(name)
    .bind(generation)
    .bind(format!("goal of {name}"))
    .bind(parent)
    .bind(owner)
    .bind(visibility)
    .execute(&mut *conn)
    .await
    .expect("seed workflow");
    id
}

async fn claim(
    conn: &mut sqlx::PgConnection,
    author: Uuid,
    owner: Uuid,
    visibility: &str,
    level: i32,
    content: &str,
) -> Uuid {
    claim_in_lineage(conn, author, owner, visibility, level, content, None).await
}

async fn claim_in_lineage(
    conn: &mut sqlx::PgConnection,
    author: Uuid,
    owner: Uuid,
    visibility: &str,
    level: i32,
    content: &str,
    step_lineage: Option<Uuid>,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties, step_lineage_id) \
         VALUES ($1, $2, $3, 0.7, $4, true, $5, $6, jsonb_build_object('level', $7), $8)",
    )
    .bind(id)
    .bind(content)
    .bind(h32(id))
    .bind(author)
    .bind(visibility)
    .bind(owner)
    .bind(level)
    .bind(step_lineage)
    .execute(&mut *conn)
    .await
    .expect("seed claim");
    id
}

async fn edge(
    conn: &mut sqlx::PgConnection,
    source: (Uuid, &str),
    target: (Uuid, &str),
    relationship: &str,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(source.0)
    .bind(source.1)
    .bind(target.0)
    .bind(target.1)
    .bind(relationship)
    .fetch_one(&mut *conn)
    .await
    .unwrap_or_else(|e| panic!("seed edge {relationship}: {e}"))
}

async fn seed(pool: &PgPool) -> Fx {
    seed_with(pool, Neighbour::Source).await
}

async fn seed_with(pool: &PgPool, neighbour: Neighbour) -> Fx {
    let (operator, src) = fixture::seed_human_operator(pool, "operator").await;
    let (ingest, _) = fixture::seed_agent_with_group(pool, "workflow-ingest").await;
    let (author, _) = fixture::seed_agent_with_group(pool, "author").await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(pool, "stranger").await;
    let (other_admin, _) = fixture::seed_agent_with_group(pool, "other-admin").await;
    sqlx::query("SELECT * FROM epigraph_link_operator($1, $2)")
        .bind(ingest)
        .bind(operator)
        .execute(pool)
        .await
        .expect("link the ingest agent to the operator");

    let target = team_group(pool, "target team", operator, "admin").await;
    let other_team = team_group(pool, "other team", other_admin, "admin").await;
    let not_admin_team =
        team_group(pool, "a team the operator only writes", operator, "writer").await;
    // The operator ADMINISTERS the stranger's personal group: so a refusal of
    // it as a target can only come from its kind, not from the admin check.
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(stranger_group)
    .bind(operator)
    .execute(pool)
    .await
    .expect("operator admin of a personal group");

    let mut c = stamped(pool, ingest).await;
    let w_a0 = workflow(&mut c, "alpha", 0, None, src, "public").await;
    let w_a1 = workflow(&mut c, "alpha", 1, Some(w_a0), src, "public").await;
    let w_b0 = workflow(&mut c, "beta", 0, None, src, "public").await;
    let w_f = workflow(&mut c, "foreign", 0, None, other_team, "public").await;
    let w_p = workflow(&mut c, "private", 0, None, src, "group").await;
    let w_g = workflow(&mut c, "gamma", 0, None, other_team, "public").await;
    // `delta`: generation 0 the target's already, generation 1 SRC's.
    let w_d0 = workflow(&mut c, "delta", 0, None, target, "public").await;
    let w_d1 = workflow(&mut c, "delta", 1, Some(w_d0), src, "public").await;

    let t = claim(&mut c, ingest, src, "public", 0, "alpha thesis").await;
    let p = claim(&mut c, ingest, src, "public", 1, "alpha phase").await;
    let step_lineage = Uuid::new_v4();
    let s1 = claim_in_lineage(
        &mut c,
        ingest,
        src,
        "public",
        2,
        "alpha step one",
        Some(step_lineage),
    )
    .await;
    // S1's evolved successor (evolve_step): executed by no workflow, reached
    // through its step lineage.
    let s1n = claim_in_lineage(
        &mut c,
        ingest,
        src,
        "public",
        2,
        "alpha step one, evolved",
        Some(step_lineage),
    )
    .await;
    let s2 = claim(&mut c, ingest, src, "public", 2, "alpha step two").await;
    let s3 = claim(&mut c, ingest, src, "public", 2, "alpha step three (gen 1)").await;
    let a1 = claim(&mut c, ingest, src, "public", 3, "alpha atom").await;
    let x = claim(&mut c, ingest, src, "public", 2, "a step two plans share").await;
    let z = claim(
        &mut c,
        ingest,
        other_team,
        "public",
        2,
        "another team's step",
    )
    .await;
    let tb = claim(&mut c, ingest, src, "public", 0, "beta thesis").await;
    let fc = claim(&mut c, ingest, other_team, "public", 0, "foreign thesis").await;
    let pc = claim(&mut c, ingest, src, "group", 0, "private thesis").await;
    let gc = claim(&mut c, ingest, other_team, "public", 0, "gamma thesis").await;
    let y = claim(
        &mut c,
        ingest,
        src,
        "public",
        0,
        "an unrelated claim of the operator",
    )
    .await;

    let step_lineage_2 = Uuid::new_v4();
    let s4 = claim_in_lineage(
        &mut c,
        ingest,
        src,
        "public",
        2,
        "alpha step four",
        Some(step_lineage_2),
    )
    .await;
    let s4b = claim_in_lineage(
        &mut c,
        ingest,
        src,
        "public",
        2,
        "step four as gamma runs it",
        Some(step_lineage_2),
    )
    .await;
    let s5 = claim(&mut c, ingest, src, "public", 2, "alpha step five").await;
    let s6 = claim(&mut c, ingest, src, "public", 2, "alpha step six").await;

    let mut structural = Vec::new();
    for (w, cl) in [
        (w_a0, t),
        (w_a0, p),
        (w_a0, s1),
        (w_a0, s2),
        (w_a0, a1),
        (w_a0, x),
        (w_a0, z),
        (w_a1, t),
        (w_a1, p),
        (w_a1, s1),
        (w_a1, s3),
        (w_a1, a1),
        (w_b0, tb),
        (w_f, fc),
        (w_g, x),
        (w_g, gc),
        (w_g, s4b),
    ] {
        structural.push(edge(&mut c, (w, "workflow"), (cl, "claim"), "executes").await);
    }
    let mut e_exec_left = Vec::new();
    for cl in [s4, s5, s6] {
        let e = edge(&mut c, (w_a0, "workflow"), (cl, "claim"), "executes").await;
        structural.push(e);
        e_exec_left.push(e);
    }
    let e_authored = edge(&mut c, (author, "agent"), (w_a0, "workflow"), "AUTHORED").await;
    structural.push(e_authored);
    structural.push(edge(&mut c, (w_a1, "workflow"), (w_a0, "workflow"), "variant_of").await);
    // The private plan's `executes` edge takes the meet of a private endpoint:
    // ('group', SRC). Its lineage is held, so it never moves.
    let e_private = edge(&mut c, (w_p, "workflow"), (pc, "claim"), "executes").await;
    structural.push(edge(&mut c, (author, "agent"), (t, "claim"), "asserts").await);

    let mut plan_edges = Vec::new();
    for (s, tg, rel) in [
        (t, p, "decomposes_to"),
        (p, s1, "decomposes_to"),
        (p, s2, "decomposes_to"),
        (p, s3, "decomposes_to"),
        (p, x, "decomposes_to"),
        (s1, a1, "decomposes_to"),
        (s1, s2, "step_follows"),
        (s1, s2, "refines"),
        (s1n, s1, "supersedes"),
    ] {
        plan_edges.push(edge(&mut c, (s, "claim"), (tg, "claim"), rel).await);
    }
    let e_s1_y = edge(&mut c, (s1, "claim"), (y, "claim"), "supports").await;
    unstamp(&mut c).await;
    drop(c);
    // The workflow-end edges as an ingest stamp wrote them before migration
    // 413: ('public', world), the author record kept. That legacy population
    // is what this fixture models. Since 413 the same stamp makes a
    // both-public workflow-end edge its SOURCE end's group's; that shape is
    // pinned by `a_keep_move_carries_its_source_owned_workflow_references`.
    sqlx::query(
        "UPDATE edges SET owner_group_id = $2 \
          WHERE id = ANY($1) AND visibility = 'public' \
            AND 'workflow' IN (source_type, target_type)",
    )
    .bind(&structural)
    .bind(WORLD)
    .execute(pool)
    .await
    .expect("restamp the workflow-end edges to their pre-413 owner");

    // S6 -> the private note PN: an edge with a non-public endpoint. Written
    // on the maintenance pool, so the edges trigger gives it the meet:
    // (PN's group, 'group').
    let pn_owner = match neighbour {
        Neighbour::Source => src,
        Neighbour::Target => target,
    };
    let (pn, e_s6_pn) = {
        let mut m = pool.acquire().await.expect("acquire");
        let pn = claim(&mut m, ingest, pn_owner, "group", 0, "a private note").await;
        let e = edge(&mut m, (s6, "claim"), (pn, "claim"), "refines").await;
        (pn, e)
    };

    let ev_s1: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content) \
         VALUES ($1, 'document', $2, 'evidence of step one') RETURNING id",
    )
    .bind(s1)
    .bind(h32(Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("seed evidence");
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses, owner_group_id, visibility) \
         VALUES ('reown-wf-frame', ARRAY['a','b'], $1, 'public') RETURNING id",
    )
    .bind(WORLD)
    .fetch_one(pool)
    .await
    .expect("seed frame");
    let mf_s2: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
         VALUES ($1, $2, $3, '{\"a\": 1.0}') RETURNING id",
    )
    .bind(s2)
    .bind(frame)
    .bind(stranger)
    .fetch_one(pool)
    .await
    .expect("seed mass function");
    // The stranger's BBA is WRITER-OWNED (migration 114). LAST: 070's insert
    // arm re-syncs every row of a table to its claim on each new insert.
    sqlx::query(
        "UPDATE mass_functions SET owner_group_id = $2, visibility = 'public', \
                writer_owned = true WHERE id = $1",
    )
    .bind(mf_s2)
    .bind(stranger_group)
    .execute(pool)
    .await
    .expect("make a writer-owned row");

    Fx {
        operator,
        src,
        target,
        other_team,
        not_admin_team,
        stranger_group,
        w_a0,
        w_a1,
        w_b0,
        w_f,
        w_p,
        w_g,
        w_d0,
        w_d1,
        t,
        p,
        s1,
        s1n,
        s2,
        s3,
        a1,
        x,
        z,
        tb,
        fc,
        pc,
        gc,
        y,
        ev_s1,
        mf_s2,
        s4,
        s4b,
        s5,
        s6,
        e_authored,
        e_exec_left,
        plan_edges,
        structural_edges: structural,
        e_s1_y,
        e_private,
        pn,
        e_s6_pn,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Reads
// ─────────────────────────────────────────────────────────────────────────────

const SNAPSHOT_TABLES: &[&str] = &[
    "workflows",
    "claims",
    "edges",
    "evidence",
    "mass_functions",
    "groups",
    "group_memberships",
    "operator_links",
    "readable_set_epochs",
];

async fn snapshot(pool: &PgPool) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for t in SNAPSHOT_TABLES {
        let strip = if *t == "claims" {
            " - 'updated_at'"
        } else {
            ""
        };
        // The narrowing counter alone: a shift bumps the other two on the way
        // back as well, so the whole row never returns to what it was.
        let sql = if *t == "readable_set_epochs" {
            "SELECT narrowed_n::text FROM readable_set_epochs WHERE visibility = 'public'"
                .to_string()
        } else {
            format!("SELECT (to_jsonb(x){strip})::text FROM {t} x ORDER BY 1")
        };
        let rows: Vec<String> = sqlx::query_scalar(&sql)
            .fetch_all(pool)
            .await
            .unwrap_or_else(|e| panic!("snapshot {t}: {e}"));
        out.insert((*t).to_string(), rows);
    }
    out
}

async fn security_events(pool: &PgPool, event_type: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
        .bind(event_type)
        .fetch_one(pool)
        .await
        .expect("count security events")
}

async fn tenancy(pool: &PgPool, table: &str, id: Uuid) -> (Uuid, String) {
    sqlx::query_as(&format!(
        "SELECT owner_group_id, visibility::text FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("tenancy of {table} {id}: {e}"))
}

async fn edge_writer(pool: &PgPool, id: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT writer_group_id FROM edges WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("edge writer")
}

async fn epoch(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT narrowed_n FROM readable_set_epochs WHERE visibility = 'public'")
        .fetch_one(pool)
        .await
        .expect("narrowing epoch")
}

/// `(table, id, visibility)` of every row in the snapshot tables that carries
/// a visibility column.
async fn visibilities(pool: &PgPool) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for t in ["workflows", "claims", "edges", "evidence", "mass_functions"] {
        let rows: Vec<(String, String)> = sqlx::query_as(&format!(
            "SELECT id::text, visibility::text FROM {t} ORDER BY 1"
        ))
        .fetch_all(pool)
        .await
        .expect("visibilities");
        out.extend(rows.into_iter().map(|(i, v)| (t.to_string(), i, v)));
    }
    out
}

fn names_file(dir: &Path, names: &[&str]) -> PathBuf {
    let p = dir.join("lineages.txt");
    let mut text = String::from("# lineages to move\n\n");
    for n in names {
        text.push_str(n);
        text.push('\n');
    }
    std::fs::write(&p, text).expect("write names file");
    p
}

const LISTED: &[&str] = &[
    "alpha", "beta", "foreign", "private", "missing", "delta", "alpha",
];

async fn apply(pool: &PgPool, fx: &Fx, dir: &Path, manifest: &Path) -> Run {
    apply_to(pool, fx, dir, manifest, fx.target, None).await
}

/// An `--apply` run into `target`, with `--visibility <v>` when given.
async fn apply_to(
    pool: &PgPool,
    fx: &Fx,
    dir: &Path,
    manifest: &Path,
    target: Uuid,
    visibility: Option<&str>,
) -> Run {
    let mut extra = Vec::new();
    if let Some(v) = visibility {
        extra.extend(["--visibility", v]);
    }
    reown_run(pool, fx, dir, manifest, target, Some("3"), &extra).await
}

/// A run of the LISTED lineages into `target` with `extra` arguments: an
/// `--apply` confirming `confirm` when given, else a dry run.
async fn reown_run(
    pool: &PgPool,
    fx: &Fx,
    dir: &Path,
    manifest: &Path,
    target: Uuid,
    confirm: Option<&str>,
    extra: &[&str],
) -> Run {
    let names = names_file(dir, LISTED);
    let target = target.to_string();
    let operator = fx.operator.to_string();
    let mut args = vec![
        "reown-workflows",
        "--canonical-names-file",
        names.to_str().unwrap(),
        "--target-group",
        &target,
        "--operator",
        &operator,
        "--manifest-out",
        manifest.to_str().unwrap(),
    ];
    if let Some(n) = confirm {
        args.extend([
            "--apply",
            "--confirm-count",
            n,
            "--ruling",
            RULING,
            "--reason",
            "the team evolves these plans",
        ]);
    }
    args.extend(extra.iter().copied());
    run_op(pool, &args).await
}

// ─────────────────────────────────────────────────────────────────────────────
// The fixture is what an ingest stamp writes
// ─────────────────────────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn the_fixture_edges_carry_the_triggers_tenancy(pool: PgPool) {
    let fx = seed(&pool).await;
    for e in &fx.plan_edges {
        assert_eq!(
            tenancy(&pool, "edges", *e).await,
            (fx.src, "public".to_string()),
            "a claim-to-claim plan edge written on the ingest stamp is owned by its writer's \
             group, the operator's (migration 120)"
        );
        assert_eq!(edge_writer(&pool, *e).await, Some(fx.src));
    }
    for e in &fx.structural_edges {
        assert_eq!(
            tenancy(&pool, "edges", *e).await,
            (WORLD, "public".to_string()),
            "an edge with a workflow or agent endpoint is structural: (public, world)"
        );
    }
    assert_eq!(
        tenancy(&pool, "edges", fx.e_private).await,
        (fx.src, "group".to_string()),
        "an edge to a private claim takes the meet"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Dry run
// ─────────────────────────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn a_dry_run_writes_nothing_and_reports_the_plan(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let names = names_file(&dir, LISTED);
    let manifest = dir.join("m.jsonl");
    let before = snapshot(&pool).await;
    let audits = security_events(&pool, "operator.workflows_reowned").await;

    let r = run_op(
        &pool,
        &[
            "reown-workflows",
            "--canonical-names-file",
            names.to_str().unwrap(),
            "--target-group",
            &fx.target.to_string(),
            "--operator",
            &fx.operator.to_string(),
            "--manifest-out",
            manifest.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        snapshot(&pool).await,
        before,
        "a dry run wrote: {}",
        r.show()
    );
    assert_eq!(
        security_events(&pool, "operator.workflows_reowned").await,
        audits
    );
    assert!(!manifest.exists(), "a dry run must not write a manifest");
    assert!(
        r.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t3"),
        "{}",
        r.show()
    );
    for (name, why) in [
        ("foreign", "owned by"),
        ("private", "visibility"),
        ("missing", "no workflow row"),
        ("delta", "partly the target's"),
    ] {
        assert!(
            r.stdout
                .lines()
                .any(|l| l.starts_with("HELD-LINEAGE\t") && l.contains(name) && l.contains(why)),
            "lineage {name} must be held ({why}): {}",
            r.show()
        );
    }
    assert!(
        r.stdout.lines().any(|l| l.starts_with("LEFT-CLAIM\t")
            && l.contains(&fx.x.to_string())
            && l.contains("SHARED")),
        "the shared step must be reported and left: {}",
        r.show()
    );
    assert!(
        r.stdout
            .lines()
            .any(|l| l.starts_with("LEFT-CLAIM\t") && l.contains(&fx.z.to_string())),
        "a step another group owns must be reported and left: {}",
        r.show()
    );
    assert!(
        r.stdout.lines().any(|l| l.starts_with("LEFT-CLAIM\t")
            && l.contains(&fx.s4.to_string())
            && l.contains("step lineage")),
        "a step whose lineage has a shared member is left whole: {}",
        r.show()
    );
    // Migration 354: S5 no longer shares a cascaded row (a harvester
    // fragment) with S6, so the fixpoint no longer leaves it.
    assert!(
        !r.stdout
            .lines()
            .any(|l| l.starts_with("LEFT-CLAIM\t") && l.contains(&fx.s5.to_string())),
        "S5 shares no cascaded row with a step that stays: {}",
        r.show()
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// Apply
// ─────────────────────────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn apply_moves_only_the_source_groups_rows_and_keeps_visibility(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let vis_before = visibilities(&pool).await;
    let epoch_before = epoch(&pool).await;
    let audits = security_events(&pool, "operator.workflows_reowned").await;
    let writers_before: Vec<Option<Uuid>> = {
        let mut v = Vec::new();
        for e in &fx.plan_edges {
            v.push(edge_writer(&pool, *e).await);
        }
        v
    };

    let r = apply(&pool, &fx, &dir, &manifest).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(manifest.exists(), "{}", r.show());

    let moved = (fx.target, "public".to_string());
    for w in [fx.w_a0, fx.w_a1, fx.w_b0] {
        assert_eq!(tenancy(&pool, "workflows", w).await, moved, "workflow {w}");
    }
    assert_eq!(
        tenancy(&pool, "workflows", fx.w_f).await,
        (fx.other_team, "public".into())
    );
    assert_eq!(
        tenancy(&pool, "workflows", fx.w_p).await,
        (fx.src, "group".into())
    );
    assert_eq!(
        tenancy(&pool, "workflows", fx.w_g).await,
        (fx.other_team, "public".into())
    );
    assert_eq!(
        tenancy(&pool, "workflows", fx.w_d1).await,
        (fx.src, "public".into()),
        "a lineage partly the target's already is held whole"
    );
    for c in [fx.t, fx.p, fx.s1, fx.s1n, fx.s2, fx.s3, fx.a1, fx.tb] {
        assert_eq!(tenancy(&pool, "claims", c).await, moved, "claim {c}");
    }
    assert_eq!(
        tenancy(&pool, "claims", fx.x).await,
        (fx.src, "public".into()),
        "the shared step stays on the source group"
    );
    assert_eq!(
        tenancy(&pool, "claims", fx.z).await,
        (fx.other_team, "public".into()),
        "another group's step is not taken"
    );
    assert_eq!(
        tenancy(&pool, "claims", fx.y).await,
        (fx.src, "public".into())
    );
    for c in [fx.s4, fx.s4b, fx.s6] {
        assert_eq!(
            tenancy(&pool, "claims", c).await,
            (fx.src, "public".into()),
            "a left step stays on the source: {c}"
        );
    }
    // Migration 354: S5 shares no cascaded row with S6 any more, so it moves.
    assert_eq!(tenancy(&pool, "claims", fx.s5).await, moved, "S5 moves");
    assert_eq!(
        tenancy(&pool, "claims", fx.pc).await,
        (fx.src, "group".into())
    );
    assert_eq!(tenancy(&pool, "evidence", fx.ev_s1).await, moved);
    assert_eq!(
        tenancy(&pool, "mass_functions", fx.mf_s2).await,
        (fx.stranger_group, "public".into()),
        "a writer-owned row stays its writer's"
    );
    for (i, e) in fx.plan_edges.iter().enumerate() {
        assert_eq!(tenancy(&pool, "edges", *e).await, moved, "plan edge {e}");
        assert_eq!(
            edge_writer(&pool, *e).await,
            writers_before[i],
            "writer_group_id is the author record and is not rewritten"
        );
    }
    for e in &fx.structural_edges {
        assert_eq!(
            tenancy(&pool, "edges", *e).await,
            (WORLD, "public".into()),
            "a structural world edge is not the source group's and stays"
        );
    }
    assert_eq!(
        tenancy(&pool, "edges", fx.e_s1_y).await,
        (fx.src, "public".into()),
        "a source-owned edge that is not a plan edge stays"
    );

    assert_eq!(
        visibilities(&pool).await,
        vis_before,
        "no row's visibility changed"
    );
    assert_eq!(
        epoch(&pool).await,
        epoch_before,
        "a public-to-public move must not bump the readable-set epoch (migration 452)"
    );
    assert_eq!(
        security_events(&pool, "operator.workflows_reowned").await,
        audits + 1
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn apply_requires_the_dry_runs_count_a_ruling_and_a_reason(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let names = names_file(&dir, LISTED);
    let manifest = dir.join("m.jsonl");
    let before = snapshot(&pool).await;
    let base = [
        "reown-workflows".to_string(),
        "--canonical-names-file".into(),
        names.to_str().unwrap().into(),
        "--target-group".into(),
        fx.target.to_string(),
        "--operator".into(),
        fx.operator.to_string(),
        "--manifest-out".into(),
        manifest.to_str().unwrap().into(),
        "--apply".into(),
    ];
    for extra in [
        vec!["--ruling", RULING, "--reason", "r"],
        vec!["--confirm-count", "2", "--ruling", RULING, "--reason", "r"],
        vec!["--confirm-count", "3", "--reason", "r"],
        vec!["--confirm-count", "3", "--ruling", RULING],
    ] {
        let mut args: Vec<&str> = base.iter().map(String::as_str).collect();
        args.extend(extra.iter().copied());
        let r = run_op(&pool, &args).await;
        assert_eq!(r.code, 1, "{extra:?} must be refused: {}", r.show());
        assert_eq!(snapshot(&pool).await, before, "{extra:?} wrote");
        assert!(!manifest.exists(), "{extra:?} wrote a manifest");
    }
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// Refusals of the groups
// ─────────────────────────────────────────────────────────────────────────────

/// Run with `target` (and `--from-group`), as a DRY RUN when `apply` is
/// false (so no `--confirm-count` can be what refuses it), else as an apply.
async fn refused_target(
    pool: &PgPool,
    fx: &Fx,
    target: Uuid,
    from: Option<Uuid>,
    apply: bool,
) -> Run {
    let dir = scratch_dir();
    let names = names_file(&dir, LISTED);
    let manifest = dir.join("m.jsonl");
    let before = snapshot(pool).await;
    let mut args = vec![
        "reown-workflows".to_string(),
        "--canonical-names-file".into(),
        names.to_str().unwrap().into(),
        "--target-group".into(),
        target.to_string(),
        "--operator".into(),
        fx.operator.to_string(),
        "--manifest-out".into(),
        manifest.to_str().unwrap().into(),
    ];
    if apply {
        for a in [
            "--apply",
            "--confirm-count",
            "3",
            "--ruling",
            RULING,
            "--reason",
            "r",
        ] {
            args.push(a.into());
        }
    }
    if let Some(g) = from {
        args.push("--from-group".into());
        args.push(g.to_string());
    }
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = run_op(pool, &a).await;
    assert_eq!(
        snapshot(pool).await,
        before,
        "a refused run wrote: {}",
        r.show()
    );
    assert!(!manifest.exists(), "a refused run wrote a manifest");
    std::fs::remove_dir_all(&dir).ok();
    r
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_target_the_operator_does_not_administer_is_refused(pool: PgPool) {
    let fx = seed(&pool).await;
    for apply in [false, true] {
        let r = refused_target(&pool, &fx, fx.not_admin_team, None, apply).await;
        assert_eq!(r.code, 1, "apply={apply}: {}", r.show());
        assert!(
            r.stderr.contains("not a live admin"),
            "apply={apply}: {}",
            r.show()
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_personal_target_is_refused_even_to_its_admin(pool: PgPool) {
    let fx = seed(&pool).await;
    for apply in [false, true] {
        let r = refused_target(&pool, &fx, fx.stranger_group, None, apply).await;
        assert_eq!(r.code, 1, "apply={apply}: {}", r.show());
        assert!(
            r.stderr.contains("not a team group"),
            "apply={apply}: {}",
            r.show()
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_source_group_the_operator_does_not_administer_is_refused(pool: PgPool) {
    let fx = seed(&pool).await;
    for apply in [false, true] {
        let r = refused_target(&pool, &fx, fx.target, Some(fx.other_team), apply).await;
        assert_eq!(r.code, 1, "apply={apply}: {}", r.show());
        assert!(
            r.stderr.contains("--from-group"),
            "apply={apply}: {}",
            r.show()
        );
    }
}

/// An admin row of a team lapses while its holder resolves to no registered
/// human (`epigraph_live_memberships`), though nothing revoked it. Neither
/// group check of a public run counts a lapsed one: not `--from-group`, not
/// `--target-group`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lapsed_admin_of_the_source_or_the_target_is_refused(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    // In place (source = target): only the source check authorizes it.
    let team = fx.target.to_string();
    let in_place = ["--from-group", team.as_str(), "--visibility", "group"];
    let runs: [(&[&str], &str); 2] = [(&in_place, "--from-group"), (&[], "--target-group")];

    // CALIBRATION: while the operator is a registered human both pass the
    // group checks.
    for (i, (extra, _)) in runs.iter().enumerate() {
        let m = dir.join(format!("before-{i}.jsonl"));
        let r = reown_run(&pool, &fx, &dir, &m, fx.target, None, extra).await;
        assert!(
            !r.stderr.contains("not a live admin"),
            "run {i}: {}",
            r.show()
        );
    }

    sqlx::query(
        "UPDATE human_operators SET revoked_at = now(), revoked_by = session_user, \
                revoked_reason = 'test' WHERE agent_id = $1",
    )
    .bind(fx.operator)
    .execute(&pool)
    .await
    .expect("end the operator's registration");
    let unrevoked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM group_memberships WHERE group_id = $1 AND agent_id = $2 \
                         AND role = 'admin' AND revoked_at IS NULL)",
    )
    .bind(fx.target)
    .bind(fx.operator)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(unrevoked, "PREMISE: the row itself was not revoked");

    let before = snapshot(&pool).await;
    for (i, (extra, flag)) in runs.iter().enumerate() {
        for confirm in [None, Some("3")] {
            let m = dir.join(format!("after-{i}.jsonl"));
            let r = reown_run(&pool, &fx, &dir, &m, fx.target, confirm, extra).await;
            assert_eq!(r.code, 1, "run {i} {confirm:?}: {}", r.show());
            assert!(
                r.stderr.contains(&format!("is not a live admin of {flag}")),
                "run {i} {confirm:?}: {}",
                r.show()
            );
            assert!(!m.exists(), "run {i} {confirm:?}: a manifest was written");
        }
    }
    assert_eq!(snapshot(&pool).await, before, "a refused run wrote");
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// Reversal
// ─────────────────────────────────────────────────────────────────────────────

async fn reverse(pool: &PgPool, manifest: &Path, apply: bool) -> Run {
    let mut args = vec!["reown-reverse", "--manifest", manifest.to_str().unwrap()];
    if apply {
        args.push("--apply");
    }
    run_op(pool, &args).await
}

/// Migration 413: an edge with a workflow end is owned by its SOURCE end's
/// group. A `--visibility keep` move carries the moving plan's OUTGOING
/// reference (alpha's head -> an unlisted public workflow of SRC) to the
/// target, and leaves the reference INTO the plan from that unlisted workflow
/// on SRC, its source's group; the reversal restores both exactly.
#[sqlx::test(migrations = "../../migrations")]
async fn a_keep_move_carries_its_source_owned_workflow_references(pool: PgPool) {
    let fx = seed(&pool).await;
    let w_out = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, owner_group_id, visibility) \
         VALUES ($1, 'unlisted-outside', 0, 'an unlisted public workflow of SRC', $2, 'public')",
    )
    .bind(w_out)
    .bind(fx.src)
    .execute(&pool)
    .await
    .expect("seed the unlisted workflow");
    let mut c = pool.acquire().await.expect("acquire");
    let out_ref = edge(
        &mut c,
        (fx.w_a1, "workflow"),
        (w_out, "workflow"),
        "invokes",
    )
    .await;
    let in_ref = edge(
        &mut c,
        (w_out, "workflow"),
        (fx.w_a1, "workflow"),
        "depends_on",
    )
    .await;
    drop(c);
    for e in [out_ref, in_ref] {
        assert_eq!(
            tenancy(&pool, "edges", e).await,
            (fx.src, "public".into()),
            "PREMISE: 413 stamps the source end's group, SRC"
        );
    }
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let before = snapshot(&pool).await;
    let r = apply(&pool, &fx, &dir, &manifest).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        tenancy(&pool, "workflows", fx.w_a1).await,
        (fx.target, "public".into()),
        "CALIBRATION: alpha moved"
    );
    assert_eq!(
        tenancy(&pool, "edges", out_ref).await,
        (fx.target, "public".into()),
        "the moving plan's outgoing reference follows its source"
    );
    assert_eq!(
        tenancy(&pool, "edges", in_ref).await,
        (fx.src, "public".into()),
        "a reference INTO the plan stays with its source's group"
    );
    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        snapshot(&pool).await,
        before,
        "the reversal restores every row"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn reverse_restores_every_row_exactly(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let before = snapshot(&pool).await;
    let r = apply(&pool, &fx, &dir, &manifest).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_ne!(snapshot(&pool).await, before, "the apply moved nothing");

    let after_apply = snapshot(&pool).await;
    let dry = reverse(&pool, &manifest, false).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_eq!(snapshot(&pool).await, after_apply, "a dry reversal wrote");

    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        snapshot(&pool).await,
        before,
        "the reversal did not restore every row: {}",
        rev.show()
    );
    assert_eq!(
        security_events(&pool, "operator.workflows_reown_reversed").await,
        1
    );

    // Idempotent: a second reversal finds every row on its prior state.
    let again = reverse(&pool, &manifest, true).await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(
        security_events(&pool, "operator.workflows_reown_reversed").await,
        1,
        "a reversal that changes nothing writes no audit row"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn reverse_refuses_when_a_moved_row_changed_since(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let r = apply(&pool, &fx, &dir, &manifest).await;
    assert_eq!(r.code, 0, "{}", r.show());

    // Someone (a maintenance act) moved one of the moved steps on.
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(fx.s3)
        .bind(fx.other_team)
        .execute(&pool)
        .await
        .expect("move a step on");
    let changed = snapshot(&pool).await;

    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 3, "{}", rev.show());
    assert!(rev.stdout.contains(&fx.s3.to_string()), "{}", rev.show());
    assert_eq!(
        snapshot(&pool).await,
        changed,
        "a refused reversal must write nothing"
    );
    assert_eq!(
        security_events(&pool, "operator.workflows_reown_reversed").await,
        0
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn reverse_refuses_after_a_new_generation_joined_the_lineage(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let r = apply(&pool, &fx, &dir, &manifest).await;
    assert_eq!(r.code, 0, "{}", r.show());

    // The team evolved the plan after the move: generation 2, the team's.
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, parent_id, \
                                owner_group_id, visibility) \
         VALUES (gen_random_uuid(), 'alpha', 2, 'goal', $1, $2, 'public')",
    )
    .bind(fx.w_a1)
    .bind(fx.target)
    .execute(&pool)
    .await
    .expect("a new generation");
    let changed = snapshot(&pool).await;

    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 3, "{}", rev.show());
    assert!(rev.stdout.contains("alpha"), "{}", rev.show());
    assert_eq!(snapshot(&pool).await, changed, "a refused reversal wrote");
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// Growth since the move: the reversal refuses
// ─────────────────────────────────────────────────────────────────────────────

/// Apply (with `visibility`), grow the moved plan with `grow`, then reverse:
/// the reversal must refuse (exit 3), write nothing, name `expect`, and write
/// no reversal audit row.
async fn reverse_refuses_after(
    pool: &PgPool,
    visibility: Option<&str>,
    grow: &str,
    expect: impl Fn(&Fx) -> String,
) {
    // A move that narrows meets S6's edge into the group PN is already in.
    let fx = if visibility == Some("group") {
        seed_with(pool, Neighbour::Target).await
    } else {
        seed(pool).await
    };
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let r = apply_to(pool, &fx, &dir, &manifest, fx.target, visibility).await;
    assert_eq!(r.code, 0, "{}", r.show());
    let vis = visibility.unwrap_or("public");
    match grow {
        // evolve_step: a successor in S1's step lineage, inheriting S1's
        // tenancy (the target's now), executed by no workflow.
        "evolved" => {
            sqlx::query(
                "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                                     is_current, visibility, owner_group_id, properties, \
                                     step_lineage_id) \
                 SELECT gen_random_uuid(), 'alpha step one, evolved by the team', \
                        decode(md5(random()::text) || md5(random()::text), 'hex'), 0.7, \
                        agent_id, true, $2, $3, properties, step_lineage_id \
                   FROM claims WHERE id = $1",
            )
            .bind(fx.s1)
            .bind(vis)
            .bind(fx.target)
            .execute(pool)
            .await
            .expect("an evolved successor");
        }
        // add_step: a new claim, executed by a moved generation.
        "add_step" => {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                                     is_current, visibility, owner_group_id, properties) \
                 SELECT gen_random_uuid(), 'a step the team added', \
                        decode(md5(random()::text) || md5(random()::text), 'hex'), 0.7, \
                        agent_id, true, $2, $3, properties \
                   FROM claims WHERE id = $1 RETURNING id",
            )
            .bind(fx.s2)
            .bind(vis)
            .bind(fx.target)
            .fetch_one(pool)
            .await
            .expect("an added step");
            sqlx::query(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
                 VALUES ($1, 'workflow', $2, 'claim', 'executes')",
            )
            .bind(fx.w_a1)
            .bind(id)
            .execute(pool)
            .await
            .expect("its executes edge");
        }
        // A team member's evidence on a moved step.
        "evidence" => {
            sqlx::query(
                "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content) \
                 VALUES ($1, 'document', $2, 'the team''s evidence')",
            )
            .bind(fx.s2)
            .bind(h32(Uuid::new_v4()))
            .execute(pool)
            .await
            .expect("new evidence");
        }
        // A new edge from a moved step.
        "edge" => {
            sqlx::query(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
                 VALUES ($1, 'claim', $2, 'claim', 'supports')",
            )
            .bind(fx.s2)
            .bind(fx.s3)
            .execute(pool)
            .await
            .expect("new edge");
        }
        // evolve_step's supersede cascade re-points a moved plan edge onto the
        // successor (same tenancy, new endpoint).
        "repoint" => {
            sqlx::query("UPDATE edges SET source_id = $2 WHERE id = $1")
                .bind(fx.plan_edges[5])
                .bind(fx.s1n)
                .execute(pool)
                .await
                .expect("re-point a moved plan edge");
        }
        other => panic!("unknown growth {other}"),
    }
    let grown = snapshot(pool).await;
    let rev = reverse(pool, &manifest, true).await;
    assert_eq!(
        rev.code,
        3,
        "growth `{grow}` must refuse the reversal: {}",
        rev.show()
    );
    assert!(
        rev.stdout.contains(&expect(&fx)),
        "growth `{grow}`: the refusal must name {}: {}",
        expect(&fx),
        rev.show()
    );
    assert_eq!(snapshot(pool).await, grown, "a refused reversal wrote");
    assert_eq!(
        security_events(pool, "operator.workflows_reown_reversed").await,
        0
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn reverse_refuses_after_the_team_evolved_a_moved_step(pool: PgPool) {
    reverse_refuses_after(&pool, None, "evolved", |_| "step lineage".into()).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn reverse_refuses_after_the_team_added_a_step(pool: PgPool) {
    reverse_refuses_after(&pool, None, "add_step", |fx| fx.w_a1.to_string()).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn reverse_refuses_after_new_evidence_on_a_moved_step(pool: PgPool) {
    reverse_refuses_after(&pool, None, "evidence", |_| "evidence".into()).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn reverse_refuses_after_a_new_edge_on_a_moved_step(pool: PgPool) {
    reverse_refuses_after(&pool, None, "edge", |fx| fx.s2.to_string()).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn reverse_refuses_after_a_moved_edge_was_repointed(pool: PgPool) {
    reverse_refuses_after(&pool, None, "repoint", |fx| fx.plan_edges[5].to_string()).await;
}

/// Another team evolving a step the run LEFT (S4B, shared with gamma, whose
/// lineage S4 stays with) is not growth of the moved plan: the reversal goes
/// ahead and restores exactly.
#[sqlx::test(migrations = "../../migrations")]
async fn reverse_ignores_growth_of_a_step_lineage_the_run_left(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let before = snapshot(&pool).await;
    let r = apply(&pool, &fx, &dir, &manifest).await;
    assert_eq!(r.code, 0, "{}", r.show());
    let successor: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties, step_lineage_id) \
         SELECT gen_random_uuid(), 'step four, evolved by the other team', \
                decode(md5(random()::text) || md5(random()::text), 'hex'), 0.7, agent_id, \
                true, 'public', $2, properties, step_lineage_id \
           FROM claims WHERE id = $1 RETURNING id",
    )
    .bind(fx.s4b)
    .bind(fx.other_team)
    .fetch_one(&pool)
    .await
    .expect("the other team's successor of a left step");

    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(
        rev.code,
        0,
        "growth of a lineage the run left must not refuse the reversal: {}",
        rev.show()
    );
    let mut after = snapshot(&pool).await;
    let id = successor.to_string();
    after
        .get_mut("claims")
        .expect("claims")
        .retain(|row| !row.contains(&id));
    assert_eq!(after, before, "the reversal did not restore exactly");
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_narrowing_reverse_refuses_after_the_team_evolved_a_moved_step(pool: PgPool) {
    reverse_refuses_after(&pool, Some("group"), "evolved", |_| "step lineage".into()).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Narrowing: --visibility group (into a team, or in place)
// ─────────────────────────────────────────────────────────────────────────────

async fn snapshot_sans_epoch(pool: &PgPool) -> BTreeMap<String, Vec<String>> {
    let mut s = snapshot(pool).await;
    s.remove("readable_set_epochs");
    s
}

/// Every edge with an endpoint among `ids`, with its full tenancy.
async fn edges_touching(pool: &PgPool, ids: &[Uuid]) -> Vec<(Uuid, Uuid, String, Option<Uuid>)> {
    sqlx::query_as(
        "SELECT id, owner_group_id, visibility::text, co_owner_group_id FROM edges \
          WHERE source_id = ANY($1) OR target_id = ANY($1) ORDER BY id",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .expect("edges touching")
}

async fn writer_owned(pool: &PgPool, table: &str, id: Uuid) -> bool {
    sqlx::query_scalar(&format!("SELECT writer_owned FROM {table} WHERE id = $1"))
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("writer_owned")
}

#[sqlx::test(migrations = "../../migrations")]
async fn group_apply_narrows_every_moved_row_into_the_target_and_bumps_the_epoch(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let epoch_before = epoch(&pool).await;
    let audits = security_events(&pool, "operator.workflows_reowned").await;
    let left_edges_before = edges_touching(&pool, &[fx.w_g, fx.w_f]).await;

    let r = apply_to(&pool, &fx, &dir, &manifest, fx.target, Some("group")).await;
    assert_eq!(r.code, 0, "{}", r.show());

    let narrowed = (fx.target, "group".to_string());
    let moved_wf = [fx.w_a0, fx.w_a1, fx.w_b0];
    // S5 and S6 included: S6's edge to PN, already private to the target,
    // meets into the target unchanged, so nothing keeps either public.
    let moved_claims = [
        fx.t, fx.p, fx.s1, fx.s1n, fx.s2, fx.s3, fx.a1, fx.tb, fx.s5, fx.s6,
    ];
    for w in moved_wf {
        assert_eq!(
            tenancy(&pool, "workflows", w).await,
            narrowed,
            "workflow {w}"
        );
    }
    for c in moved_claims {
        assert_eq!(tenancy(&pool, "claims", c).await, narrowed, "claim {c}");
    }
    assert_eq!(tenancy(&pool, "evidence", fx.ev_s1).await, narrowed);
    assert_eq!(
        tenancy(&pool, "mass_functions", fx.mf_s2).await,
        narrowed,
        "a writer-owned public row narrows with its claim (migration 114)"
    );
    assert!(!writer_owned(&pool, "mass_functions", fx.mf_s2).await);
    // Every edge touching a moved workflow or claim: no more visible than the
    // plan it belongs to. Claim endpoints: the cascade's meet. Workflow and
    // agent endpoints (`executes` into a left step, `variant_of`, `AUTHORED`):
    // narrowed by the tool.
    let all: Vec<Uuid> = moved_wf
        .iter()
        .chain(moved_claims.iter())
        .copied()
        .collect();
    for (e, o, v, co) in edges_touching(&pool, &all).await {
        assert_eq!(
            (o, v.clone(), co),
            (fx.target, "group".to_string(), None),
            "edge {e}"
        );
    }
    assert!(fx.e_exec_left.len() == 3);
    assert_eq!(tenancy(&pool, "edges", fx.e_authored).await, narrowed);
    assert_eq!(tenancy(&pool, "edges", fx.e_s1_y).await, narrowed);
    assert_eq!(
        tenancy(&pool, "edges", fx.e_s6_pn).await,
        narrowed,
        "an edge to a row already private to the target stays as it is"
    );
    // What stays: shared steps, other plans, their edges.
    for c in [fx.x, fx.s4, fx.s4b, fx.y] {
        assert_eq!(
            tenancy(&pool, "claims", c).await,
            (fx.src, "public".into()),
            "claim {c}"
        );
    }
    assert_eq!(
        tenancy(&pool, "claims", fx.z).await,
        (fx.other_team, "public".into())
    );
    assert_eq!(
        tenancy(&pool, "claims", fx.pc).await,
        (fx.src, "group".into())
    );
    for (w, t) in [
        (fx.w_f, (fx.other_team, "public".to_string())),
        (fx.w_g, (fx.other_team, "public".to_string())),
        (fx.w_p, (fx.src, "group".to_string())),
        (fx.w_d0, (fx.target, "public".to_string())),
        (fx.w_d1, (fx.src, "public".to_string())),
    ] {
        assert_eq!(tenancy(&pool, "workflows", w).await, t, "workflow {w}");
    }
    assert_eq!(
        edges_touching(&pool, &[fx.w_g, fx.w_f]).await,
        left_edges_before,
        "another plan's edges are untouched"
    );
    assert_eq!(
        epoch(&pool).await,
        epoch_before + 1,
        "a narrowing must bump the readable-set epoch (migration 452): {}",
        r.show()
    );
    assert_eq!(
        security_events(&pool, "operator.workflows_reowned").await,
        audits + 1
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Every moved table's rows as text, without the epoch tables: usable on a
/// database that does not hold migration 452.
async fn moved_rows(pool: &PgPool) -> Vec<String> {
    let mut out = Vec::new();
    for t in ["workflows", "claims", "evidence", "mass_functions", "edges"] {
        let rows: Vec<String> =
            sqlx::query_scalar(&format!("SELECT t::text FROM {t} t ORDER BY t.id"))
                .fetch_all(pool)
                .await
                .unwrap_or_else(|e| panic!("{t}: {e}"));
        out.extend(rows.into_iter().map(|r| format!("{t}: {r}")));
    }
    out
}

/// This binary on a database that does not hold migration 452: the old
/// triggers write `atlas_layout_epoch` and `atlas_map_epochs`, which the
/// batch's expectations no longer name, so its census finds an unpredicted
/// write and the batch rolls back. A refusal, never a narrowing the audit
/// under-reports.
#[sqlx::test(migrations = "../../migrations")]
async fn on_a_database_without_452_a_narrowing_batch_is_refused_whole(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    sqlx::raw_sql(include_str!("../../../docs/runbooks/452-undo.sql"))
        .execute(&pool)
        .await
        .expect("undo 452");
    let dir = scratch_dir();
    let before = moved_rows(&pool).await;

    let r = apply_to(
        &pool,
        &fx,
        &dir,
        &dir.join("m.jsonl"),
        fx.target,
        Some("group"),
    )
    .await;
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(
        r.show().contains("atlas_layout_epoch"),
        "refused for another reason: {}",
        r.show()
    );
    assert_eq!(moved_rows(&pool).await, before, "a refused batch wrote");
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn group_reverse_restores_every_row_and_its_visibility_exactly(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let before = snapshot_sans_epoch(&pool).await;
    let r = apply_to(&pool, &fx, &dir, &manifest, fx.target, Some("group")).await;
    assert_eq!(r.code, 0, "{}", r.show());
    let after_apply = snapshot_sans_epoch(&pool).await;
    assert_ne!(after_apply, before, "the apply narrowed nothing");
    let epoch_after_apply = epoch(&pool).await;

    let dry = reverse(&pool, &manifest, false).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_eq!(
        snapshot_sans_epoch(&pool).await,
        after_apply,
        "a dry reversal wrote"
    );

    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        snapshot_sans_epoch(&pool).await,
        before,
        "the reversal did not restore every row and its visibility: {}",
        rev.show()
    );
    assert_eq!(
        epoch(&pool).await,
        epoch_after_apply,
        "a widening never moves the atlas epoch, and nothing decrements it"
    );
    assert_eq!(
        security_events(&pool, "operator.workflows_reown_reversed").await,
        1
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn in_place_narrowing_keeps_every_owner_and_reverses_exactly(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let before = snapshot_sans_epoch(&pool).await;
    let epoch_before = epoch(&pool).await;

    let r = apply_to(&pool, &fx, &dir, &manifest, fx.src, Some("group")).await;
    assert_eq!(r.code, 0, "{}", r.show());
    let in_place = (fx.src, "group".to_string());
    for w in [fx.w_a0, fx.w_a1, fx.w_b0] {
        assert_eq!(
            tenancy(&pool, "workflows", w).await,
            in_place,
            "workflow {w}"
        );
    }
    for c in [fx.t, fx.p, fx.s1, fx.s1n, fx.s2, fx.s3, fx.a1, fx.tb] {
        assert_eq!(tenancy(&pool, "claims", c).await, in_place, "claim {c}");
    }
    assert_eq!(tenancy(&pool, "evidence", fx.ev_s1).await, in_place);
    for e in &fx.plan_edges {
        assert_eq!(tenancy(&pool, "edges", *e).await, in_place, "plan edge {e}");
    }
    assert_eq!(
        tenancy(&pool, "workflows", fx.w_p).await,
        in_place,
        "the already-private lineage is untouched"
    );
    assert_eq!(epoch(&pool).await, epoch_before + 1, "{}", r.show());

    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        snapshot_sans_epoch(&pool).await,
        before,
        "the in-place reversal did not restore exactly: {}",
        rev.show()
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn in_place_needs_group_visibility(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let before = snapshot(&pool).await;
    for vis in [None, Some("keep")] {
        let r = apply_to(&pool, &fx, &dir, &manifest, fx.src, vis).await;
        assert_eq!(r.code, 1, "{vis:?}: {}", r.show());
        assert!(
            r.stderr.contains("--visibility group"),
            "{vis:?}: {}",
            r.show()
        );
        assert_eq!(snapshot(&pool).await, before);
        assert!(!manifest.exists());
    }
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// A narrowing leaves no unshared plan row public
// ─────────────────────────────────────────────────────────────────────────────

/// The contents of `ids` an UNSTAMPED `epigraph_app` session reads.
async fn app_reads_claims(pool: &PgPool, ids: &[Uuid]) -> Vec<String> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL SESSION AUTHORIZATION epigraph_app")
        .execute(&mut *tx)
        .await
        .expect("become epigraph_app");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', '', true), \
                set_config('epigraph.writable_group_ids', '', true), \
                set_config('epigraph.principal_id', '', true)",
    )
    .execute(&mut *tx)
    .await
    .expect("unstamp");
    let out: Vec<String> =
        sqlx::query_scalar("SELECT content FROM claims WHERE id = ANY($1) ORDER BY content")
            .bind(ids)
            .fetch_all(&mut *tx)
            .await
            .expect("app read");
    tx.rollback().await.expect("rollback");
    out
}

/// The goal texts of the `behavioral_executions` rows among `ids` an UNSTAMPED
/// `epigraph_app` session reads.
async fn app_reads_runs(pool: &PgPool, ids: &[Uuid]) -> Vec<String> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL SESSION AUTHORIZATION epigraph_app")
        .execute(&mut *tx)
        .await
        .expect("become epigraph_app");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', '', true), \
                set_config('epigraph.writable_group_ids', '', true), \
                set_config('epigraph.principal_id', '', true)",
    )
    .execute(&mut *tx)
    .await
    .expect("unstamp");
    let out: Vec<String> = sqlx::query_scalar(
        "SELECT goal_text FROM behavioral_executions WHERE id = ANY($1) ORDER BY goal_text",
    )
    .bind(ids)
    .fetch_all(&mut *tx)
    .await
    .expect("app read");
    tx.rollback().await.expect("rollback");
    out
}

/// One recorded run of `workflow`, naming `step`, written on the harness.
async fn recorded_run(pool: &PgPool, workflow: Uuid, step: Uuid, goal: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO behavioral_executions (workflow_id, goal_text, success, step_claim_id) \
         VALUES ($1, $2, true, $3) RETURNING id",
    )
    .bind(workflow)
    .bind(goal)
    .bind(step)
    .fetch_one(pool)
    .await
    .expect("a recorded run")
}

fn line_with(stdout: &str, prefix: &str, needles: &[&str]) -> bool {
    stdout
        .lines()
        .any(|l| l.starts_with(prefix) && needles.iter().all(|n| l.contains(n)))
}

const GROUP: &[&str] = &["--visibility", "group"];
const CATCH_UP: &[&str] = &["--visibility", "group", "--catch-up"];

/// `--catch-up` following the act whose manifest is `after`.
fn catch_up_after(after: &Path) -> Vec<&str> {
    let mut v = CATCH_UP.to_vec();
    v.extend(["--after-manifest", after.to_str().unwrap()]);
    v
}

/// In place, every unshared step of a plan narrows. S6's edge to a note that
/// is already private to the SAME group meets into exactly the tuple it has,
/// and S3's pinned evidence is already in the group's private state: neither
/// hands anything to anyone, so neither may keep its step public. An edge on a step's
/// evidence narrows with the step instead of keeping it public. A recorded run
/// of the plan (`behavioral_executions`) follows its generation's tenancy
/// (migration 240, backlog 88cf603b): it is counted, narrowed with the plan
/// and readable to no unstamped session afterwards.
#[sqlx::test(migrations = "../../migrations")]
async fn in_place_narrowing_leaves_no_unshared_plan_row_public(pool: PgPool) {
    let fx = seed(&pool).await;
    let ev_pinned: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content) \
         VALUES ($1, 'document', $2, 'pinned evidence of step three') RETURNING id",
    )
    .bind(fx.s3)
    .bind(h32(Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("evidence to pin");
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'kept private by its owner')",
    )
    .bind(ev_pinned)
    .bind(fx.operator)
    .execute(&pool)
    .await
    .expect("pin");
    sqlx::query("UPDATE evidence SET visibility = 'group' WHERE id = $1")
        .bind(ev_pinned)
        .execute(&pool)
        .await
        .expect("pinned row private");
    assert_eq!(
        tenancy(&pool, "evidence", ev_pinned).await,
        (fx.src, "group".to_string()),
        "PREMISE: the pinned row is already in the in-place target state"
    );
    let e_ev = {
        let mut m = pool.acquire().await.expect("acquire");
        edge(&mut m, (fx.ev_s1, "evidence"), (fx.y, "claim"), "supports").await
    };
    assert_eq!(tenancy(&pool, "edges", e_ev).await.1, "public", "PREMISE");
    let run = recorded_run(&pool, fx.w_a0, fx.s2, "PRIVATE GOAL of alpha").await;

    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let before = snapshot_sans_epoch(&pool).await;
    let dry = reown_run(&pool, &fx, &dir, &manifest, fx.src, None, GROUP).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    for c in [fx.s3, fx.s5, fx.s6, fx.s1] {
        assert!(
            !line_with(&dry.stdout, "LEFT-CLAIM\t", &[&c.to_string()]),
            "unshared step {c} must not be left: {}",
            dry.show()
        );
    }
    assert!(
        line_with(
            &dry.stdout,
            "BEHAVIORAL-EXECUTIONS-TOTAL\t1",
            &["follow their workflow"]
        ),
        "the recorded run must be counted as following its plan: {}",
        dry.show()
    );

    let r = reown_run(&pool, &fx, &dir, &manifest, fx.src, Some("3"), GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    let in_place = (fx.src, "group".to_string());
    let alpha = [fx.t, fx.p, fx.s1, fx.s1n, fx.s2, fx.s3, fx.a1, fx.s5, fx.s6];
    for c in alpha {
        assert_eq!(tenancy(&pool, "claims", c).await, in_place, "claim {c}");
    }
    assert_eq!(
        app_reads_claims(&pool, &alpha).await,
        Vec::<String>::new(),
        "an unstamped session still reads a narrowed plan's steps"
    );
    assert_eq!(tenancy(&pool, "evidence", ev_pinned).await, in_place);
    assert_eq!(tenancy(&pool, "edges", fx.e_s6_pn).await, in_place);
    assert_eq!(
        tenancy(&pool, "edges", e_ev).await,
        in_place,
        "an edge on a narrowed step's evidence narrows with it"
    );
    assert!(
        r.stdout.contains("BEHAVIORAL-EXECUTIONS-TOTAL\t1"),
        "{}",
        r.show()
    );
    assert_eq!(
        tenancy(&pool, "behavioral_executions", run).await,
        in_place,
        "the recorded run narrows with its generation"
    );
    assert_eq!(
        app_reads_runs(&pool, &[run]).await,
        Vec::<String>::new(),
        "an unstamped session still reads a narrowed plan's recorded run"
    );

    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        snapshot_sans_epoch(&pool).await,
        before,
        "the reversal did not restore exactly: {}",
        rev.show()
    );
    assert_eq!(tenancy(&pool, "edges", e_ev).await.1, "public");
    std::fs::remove_dir_all(&dir).ok();
}

/// Each batch CHECKS that a narrowed plan's recorded runs followed it, rather
/// than trusting migration 240's follow trigger: with that trigger disabled
/// (a database whose trigger was lost), the run would stay public, so the
/// batch is rolled back (exit 2) naming the run, and nothing is narrowed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_run_the_follow_trigger_missed_rolls_the_batch_back(pool: PgPool) {
    let fx = seed(&pool).await;
    let run = recorded_run(&pool, fx.w_a0, fx.s2, "PRIVATE GOAL of alpha").await;
    sqlx::query(
        "ALTER TABLE public.workflows \
         DISABLE TRIGGER workflows_behavioral_executions_inherit_tenancy",
    )
    .execute(&pool)
    .await
    .expect("disable the follow trigger");

    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let r = reown_run(&pool, &fx, &dir, &manifest, fx.src, Some("3"), GROUP).await;
    assert_eq!(
        r.code,
        2,
        "a recorded run the narrowing left behind must roll its batch back: {}",
        r.show()
    );
    assert!(
        r.stdout.lines().any(|l| l.contains("behavioral_executions")
            && l.contains(&run.to_string())
            && l.contains("did not re-stamp")),
        "the run must be named: {}",
        r.show()
    );
    assert_eq!(
        tenancy(&pool, "workflows", fx.w_a0).await.1,
        "public",
        "the rolled-back batch narrowed nothing"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A run follows its WORKFLOW only (migration 240), so a run of a plan this
/// act does not narrow keeps that plan's tenancy even when it names a step the
/// act narrows: its `step_claim_id`, `tool_pattern` and deviation reasons stay
/// readable. The audit must say so: the dry run names those runs, the audit
/// row counts them as `behavioral_executions_unhidden`, and only the
/// narrowed plan's own run counts as followed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_of_another_plan_naming_a_narrowed_step_is_reported_unhidden(pool: PgPool) {
    let fx = seed(&pool).await;
    let own = recorded_run(&pool, fx.w_a0, fx.s2, "PRIVATE GOAL of alpha").await;
    // gamma is public, another team's, and not listed: it is not narrowed.
    let other = recorded_run(&pool, fx.w_g, fx.s2, "gamma run naming alpha's step").await;

    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let dry = reown_run(&pool, &fx, &dir, &manifest, fx.src, None, GROUP).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        line_with(
            &dry.stdout,
            "BEHAVIORAL-EXECUTIONS-TOTAL\t1",
            &["follow their workflow"]
        ),
        "only alpha's own run follows the narrowing: {}",
        dry.show()
    );
    assert!(
        line_with(
            &dry.stdout,
            "BEHAVIORAL-EXECUTIONS-OTHER-PLANS\t1",
            &["stay readable"]
        ),
        "the other plan's run naming a narrowed step must be reported: {}",
        dry.show()
    );

    let r = reown_run(&pool, &fx, &dir, &manifest, fx.src, Some("3"), GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    let (unhidden, followed): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT details->>'behavioral_executions_unhidden', \
                details->>'behavioral_executions_followed' \
           FROM security_events WHERE event_type = $1",
    )
    .bind("operator.workflows_reowned")
    .fetch_one(&pool)
    .await
    .expect("the apply's audit row");
    assert_eq!(
        (unhidden.as_deref(), followed.as_deref()),
        (Some("1"), Some("1")),
        "the audit must count the other plan's run as unhidden: {}",
        r.show()
    );
    assert_eq!(
        app_reads_runs(&pool, &[own, other]).await,
        vec!["gamma run naming alpha's step".to_string()],
        "PREMISE (the residual as designed): the narrowed plan's run is hidden, the other \
         plan's run keeps its public plan's tenancy"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A move that narrows must not make the target the OWNER of a row another
/// group keeps private: S6's edge to the SOURCE's private note would be
/// re-met to ('group', target, co-owner source). The whole lineage stays and
/// nothing of it is written; the lineages it does not touch narrow; the apply
/// exits 3.
#[sqlx::test(migrations = "../../migrations")]
async fn a_move_holds_a_lineage_whose_narrowing_would_hand_a_private_row_to_the_target(
    pool: PgPool,
) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let dry = reown_run(&pool, &fx, &dir, &manifest, fx.target, None, GROUP).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        line_with(
            &dry.stdout,
            "HELD-LINEAGE\talpha\t",
            &[&fx.e_s6_pn.to_string()]
        ),
        "alpha must be held on the edge: {}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t1"),
        "{}",
        dry.show()
    );
    let alpha_wf = [fx.w_a0, fx.w_a1];
    let alpha = [fx.t, fx.p, fx.s1, fx.s1n, fx.s2, fx.s3, fx.a1, fx.s5, fx.s6];

    let r = reown_run(&pool, &fx, &dir, &manifest, fx.target, Some("1"), GROUP).await;
    assert_eq!(
        r.code,
        3,
        "an apply that held a lineage on a hand-off must exit 3: {}",
        r.show()
    );
    assert!(
        line_with(&r.stdout, "SHORTFALL", &["alpha"]),
        "{}",
        r.show()
    );
    let src_public = (fx.src, "public".to_string());
    for w in alpha_wf {
        assert_eq!(tenancy(&pool, "workflows", w).await, src_public, "{w}");
    }
    for c in alpha {
        assert_eq!(tenancy(&pool, "claims", c).await, src_public, "{c}");
    }
    assert_eq!(
        tenancy(&pool, "edges", fx.e_s6_pn).await,
        (fx.src, "group".to_string())
    );
    let narrowed = (fx.target, "group".to_string());
    assert_eq!(tenancy(&pool, "workflows", fx.w_b0).await, narrowed);
    assert_eq!(tenancy(&pool, "claims", fx.tb).await, narrowed);
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// Catch-up: a lineage re-ingested between runs
// ─────────────────────────────────────────────────────────────────────────────

async fn reverse_many(pool: &PgPool, manifests: &[&Path], apply: bool) -> Run {
    let mut args = vec!["reown-reverse"];
    for m in manifests {
        args.push("--manifest");
        args.push(m.to_str().unwrap());
    }
    if apply {
        args.push("--apply");
    }
    run_op(pool, &args).await
}

/// After a move, alpha is re-ingested: generation 2 lands in the SOURCE's
/// private state (neither the run's FROM nor its TO state), with a new step.
/// The main act holds it and names `--catch-up`; `--catch-up` moves ONLY that
/// generation and its new step into the target, audited, and its manifest
/// reverses exactly. The original manifest then refuses (a generation joined
/// after it).
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_moves_only_a_re_ingested_generation_and_reverses(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    let m1 = dir.join("m1.jsonl");
    let m2 = dir.join("m2.jsonl");

    let r = reown_run(&pool, &fx, &dir, &m2, fx.target, None, &["--catch-up"]).await;
    assert_eq!(r.code, 1, "--catch-up needs a narrowing: {}", r.show());
    assert!(r.stderr.contains("--visibility group"), "{}", r.show());

    let r = reown_run(&pool, &fx, &dir, &m2, fx.target, None, CATCH_UP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    for n in ["alpha", "beta"] {
        assert!(
            r.stdout
                .lines()
                .any(|l| l.starts_with(&format!("SKIPPED-LINEAGE\t{n}\t"))),
            "{n}: a lineage with no stray generation is the main act's: {}",
            r.show()
        );
    }
    assert!(
        r.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t0"),
        "{}",
        r.show()
    );

    let r = reown_run(&pool, &fx, &dir, &m1, fx.target, Some("3"), GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());

    let (w_a2, ns, e_exec, e_var, e_exec_t) = {
        let mut m = pool.acquire().await.expect("acquire");
        let w = workflow(&mut m, "alpha", 2, Some(fx.w_a1), fx.src, "group").await;
        let ns = claim(
            &mut m,
            fx.operator,
            fx.src,
            "group",
            2,
            "alpha step seven (generation 2)",
        )
        .await;
        let e1 = edge(&mut m, (w, "workflow"), (ns, "claim"), "executes").await;
        let e2 = edge(&mut m, (w, "workflow"), (fx.w_a1, "workflow"), "variant_of").await;
        let e3 = edge(&mut m, (w, "workflow"), (fx.t, "claim"), "executes").await;
        (w, ns, e1, e2, e3)
    };
    let stray = snapshot_sans_epoch(&pool).await;

    let m3 = dir.join("m3.jsonl");
    let r = reown_run(&pool, &fx, &dir, &m3, fx.target, None, GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        line_with(&r.stdout, "HELD-LINEAGE\talpha\t", &["--catch-up"]),
        "the main act holds the re-ingested lineage and names the remedy: {}",
        r.show()
    );

    let r = reown_run(&pool, &fx, &dir, &m2, fx.target, None, &catch_up_after(&m1)).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t1"),
        "{}",
        r.show()
    );
    assert!(
        r.stdout
            .lines()
            .any(|l| l.starts_with("ALREADY-LINEAGE\tbeta\t")),
        "{}",
        r.show()
    );
    let audits = security_events(&pool, "operator.workflows_reowned").await;
    let r = reown_run(
        &pool,
        &fx,
        &dir,
        &m2,
        fx.target,
        Some("1"),
        &catch_up_after(&m1),
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        security_events(&pool, "operator.workflows_reowned").await,
        audits + 1,
        "the catch-up is audited"
    );
    let narrowed = (fx.target, "group".to_string());
    assert_eq!(tenancy(&pool, "workflows", w_a2).await, narrowed);
    assert_eq!(tenancy(&pool, "claims", ns).await, narrowed);
    for e in [e_exec, e_var, e_exec_t] {
        assert_eq!(tenancy(&pool, "edges", e).await, narrowed, "edge {e}");
    }
    let mut after = snapshot_sans_epoch(&pool).await;
    let mut want = stray.clone();
    for s in [&mut after, &mut want] {
        for rows in s.values_mut() {
            rows.retain(|row| {
                ![w_a2, ns, e_exec, e_var]
                    .iter()
                    .any(|id| row.contains(&id.to_string()))
            });
        }
    }
    assert_eq!(
        after, want,
        "the catch-up changed something besides the stray generation"
    );

    // Both manifests in one reversal, newest first, as the operator script
    // passes them.
    let rev = reverse_many(&pool, &[&m1, &m2], true).await;
    assert_eq!(rev.code, 3, "{}", rev.show());
    assert!(rev.stdout.contains(&w_a2.to_string()), "{}", rev.show());
    assert_eq!(
        snapshot_sans_epoch(&pool).await,
        stray,
        "the catch-up's reversal must restore exactly the state it started from"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// After an in-place narrowing, a generation ingested PUBLIC (before the
/// private default) is the FROM state while the rest of its lineage is the TO
/// state. The main act holds it; `--catch-up` narrows only it and its step.
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_narrows_a_public_generation_ingested_after_an_in_place_narrowing(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let m1 = dir.join("m1.jsonl");
    let m2 = dir.join("m2.jsonl");
    let r = reown_run(&pool, &fx, &dir, &m1, fx.src, Some("3"), GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    let (w_a2, np) = {
        let mut m = pool.acquire().await.expect("acquire");
        let w = workflow(&mut m, "alpha", 2, Some(fx.w_a1), fx.src, "public").await;
        let np = claim(&mut m, fx.operator, fx.src, "public", 2, "alpha step eight").await;
        edge(&mut m, (w, "workflow"), (np, "claim"), "executes").await;
        (w, np)
    };
    let r = reown_run(&pool, &fx, &dir, &m2, fx.src, None, GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        line_with(&r.stdout, "HELD-LINEAGE\talpha\t", &["--catch-up"]),
        "{}",
        r.show()
    );
    let r = reown_run(
        &pool,
        &fx,
        &dir,
        &m2,
        fx.src,
        Some("1"),
        &catch_up_after(&m1),
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let in_place = (fx.src, "group".to_string());
    assert_eq!(tenancy(&pool, "workflows", w_a2).await, in_place);
    assert_eq!(tenancy(&pool, "claims", np).await, in_place);
    assert_eq!(app_reads_claims(&pool, &[np]).await, Vec::<String>::new());
    std::fs::remove_dir_all(&dir).ok();
}

/// A step executed by a listed lineage AND by a source-owned public lineage
/// left off the list is shared, so this run never narrows it. Narrowing the
/// two lineages in separate runs would leave it public for good, so the dry
/// run names the split for the operator to rule on. (A step sharing a
/// harvester fragment with a shared step stayed with it, reported SHARED,
/// until migration 354 dropped those tables.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_dry_run_names_a_step_split_with_an_unlisted_source_lineage(pool: PgPool) {
    let fx = seed(&pool).await;
    {
        let mut m = pool.acquire().await.expect("acquire");
        let w = workflow(&mut m, "epsilon", 0, None, fx.src, "public").await;
        edge(&mut m, (w, "workflow"), (fx.s2, "claim"), "executes").await;
    }
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let r = reown_run(&pool, &fx, &dir, &manifest, fx.src, None, GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        line_with(
            &r.stdout,
            "SHARED-SPLIT\t",
            &[&fx.s2.to_string(), "epsilon"]
        ),
        "{}",
        r.show()
    );
    assert!(
        !line_with(&r.stdout, "SHARED-SPLIT\t", &[&fx.x.to_string()]),
        "X is shared with another team's lineage, not split: {}",
        r.show()
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// Catch-up never widens anything but the stray generation's own rows
// ─────────────────────────────────────────────────────────────────────────────

/// An edge's full tenancy: `(owner, visibility, co-owner)`.
async fn edge_tenancy(pool: &PgPool, id: Uuid) -> (Uuid, String, Option<Uuid>) {
    sqlx::query_as(
        "SELECT owner_group_id, visibility::text, co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("tenancy of edge {id}: {e}"))
}

/// A private re-ingest of `alpha` after its move: generation 2 and its new
/// step NS in the SOURCE's private state, with the edges a real ingest writes
/// (`executes` to NS and to the moved thesis T, `variant_of` to generation 1,
/// phase P `decomposes_to` NS, the author's `AUTHORED` on NS).
struct Stray {
    w_a2: Uuid,
    ns: Uuid,
    edges: Vec<Uuid>,
}

async fn private_reingest(pool: &PgPool, fx: &Fx) -> Stray {
    let mut m = pool.acquire().await.expect("acquire");
    let w_a2 = workflow(&mut m, "alpha", 2, Some(fx.w_a1), fx.src, "group").await;
    let ns = claim(
        &mut m,
        fx.operator,
        fx.src,
        "group",
        2,
        "alpha step nine (a private re-ingest)",
    )
    .await;
    let edges = vec![
        edge(&mut m, (w_a2, "workflow"), (ns, "claim"), "executes").await,
        edge(&mut m, (w_a2, "workflow"), (fx.t, "claim"), "executes").await,
        edge(
            &mut m,
            (w_a2, "workflow"),
            (fx.w_a1, "workflow"),
            "variant_of",
        )
        .await,
        edge(&mut m, (fx.p, "claim"), (ns, "claim"), "decomposes_to").await,
        edge(&mut m, (fx.operator, "agent"), (ns, "claim"), "AUTHORED").await,
    ];
    Stray { w_a2, ns, edges }
}

/// The main move of the LISTED lineages into the target, `alpha` included
/// (the private note is the target's, so nothing holds it).
async fn main_move(pool: &PgPool, fx: &Fx, dir: &Path) {
    let r = reown_run(
        pool,
        fx,
        dir,
        &dir.join("main.jsonl"),
        fx.target,
        Some("3"),
        GROUP,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        tenancy(pool, "claims", fx.p).await,
        (fx.target, "group".to_string()),
        "PREMISE: the main act moved alpha"
    );
}

/// A real private re-ingest after a move: every row of the stray generation
/// (its workflow row, the step only it executes, and that step's plan edges,
/// including the phase's `decomposes_to` met with the source and the author's
/// `AUTHORED`) lands exactly in the target state.
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_moves_every_own_row_of_a_private_re_ingest(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    main_move(&pool, &fx, &dir).await;
    let s = private_reingest(&pool, &fx).await;
    let src_private = (fx.src, "group".to_string(), None);
    assert_eq!(
        edge_tenancy(&pool, s.edges[0]).await,
        src_private,
        "PREMISE"
    );
    assert_eq!(
        edge_tenancy(&pool, s.edges[4]).await,
        src_private,
        "PREMISE"
    );
    assert_eq!(
        edge_tenancy(&pool, s.edges[3]).await,
        (fx.target, "group".to_string(), Some(fx.src)),
        "PREMISE: the phase's edge to the private step is co-owned by the source"
    );

    let m = dir.join("c.jsonl");
    let main = dir.join("main.jsonl");
    let r = reown_run(
        &pool,
        &fx,
        &dir,
        &m,
        fx.target,
        None,
        &catch_up_after(&main),
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t1"),
        "{}",
        r.show()
    );
    let r = reown_run(
        &pool,
        &fx,
        &dir,
        &m,
        fx.target,
        Some("1"),
        &catch_up_after(&main),
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let to = (fx.target, "group".to_string());
    assert_eq!(tenancy(&pool, "workflows", s.w_a2).await, to);
    assert_eq!(tenancy(&pool, "claims", s.ns).await, to);
    for e in &s.edges {
        assert_eq!(
            edge_tenancy(&pool, *e).await,
            (fx.target, "group".to_string(), None),
            "edge {e}"
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// Seal `claim` under `group`'s key epoch 0 (`claim_encryption`).
async fn seal_claim(pool: &PgPool, group: Uuid, claim: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("the group's key epoch");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
    )
    .bind(claim)
    .bind(group)
    .execute(pool)
    .await
    .expect("seal the claim");
}

/// A catch-up MOVE hands a stray generation's own private rows to the target
/// ([`catch_up_moves_every_own_row_of_a_private_re_ingest`]), so a SEALED one
/// holds its lineage exactly as in a private move: its ciphertext is keyed to
/// the source, and a move does not re-key it. The dry run names the seal and
/// takes nothing; an `--apply` writes nothing and exits 3 (a hand-off).
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_in_a_move_holds_a_stray_generations_sealed_step(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    main_move(&pool, &fx, &dir).await;
    let main = dir.join("main.jsonl");
    let s = private_reingest(&pool, &fx).await;
    seal_claim(&pool, fx.src, s.ns).await;
    let src_private = (fx.src, "group".to_string());
    assert_eq!(tenancy(&pool, "claims", s.ns).await, src_private, "PREMISE");
    let before = snapshot(&pool).await;
    let audits = security_events(&pool, "operator.workflows_reowned").await;

    let m = dir.join("c.jsonl");
    let dry = reown_run(
        &pool,
        &fx,
        &dir,
        &m,
        fx.target,
        None,
        &catch_up_after(&main),
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        line_with(
            &dry.stdout,
            "HELD-LINEAGE\talpha\t",
            &[&s.ns.to_string(), "sealed"]
        ),
        "the sealed stray step holds its lineage: {}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t0"),
        "{}",
        dry.show()
    );
    let r = reown_run(
        &pool,
        &fx,
        &dir,
        &m,
        fx.target,
        Some("0"),
        &catch_up_after(&main),
    )
    .await;
    assert_eq!(r.code, 3, "a sealed hold is a hand-off: {}", r.show());
    assert!(
        line_with(&r.stdout, "SHORTFALL\theld\talpha", &[]),
        "{}",
        r.show()
    );
    assert_eq!(tenancy(&pool, "workflows", s.w_a2).await, src_private);
    assert_eq!(tenancy(&pool, "claims", s.ns).await, src_private);
    assert_eq!(snapshot(&pool).await, before, "nothing is written");
    assert_eq!(
        security_events(&pool, "operator.workflows_reowned").await,
        audits,
        "no audit row for a run that wrote nothing"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// `alpha` is held by the main act (the source's private evidence on S2), then
/// gets a private generation 2 with NO generation in the target state. That is
/// the main act's lineage, not a stray one: `--catch-up` takes none of it, and
/// the private evidence stays the source's. The evidence alone also holds
/// `alpha`, so this test pins the main act's hint; the stray rule's own red
/// line is
/// [`catch_up_never_takes_a_lineage_with_a_private_generation_and_none_in_the_target`].
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_takes_nothing_of_a_lineage_with_no_generation_in_the_target(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let ev: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content) \
         VALUES ($1, 'document', $2, 'a private note on step two') RETURNING id",
    )
    .bind(fx.s2)
    .bind(h32(Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("evidence");
    sqlx::query("UPDATE evidence SET visibility = 'group' WHERE id = $1")
        .bind(ev)
        .execute(&pool)
        .await
        .expect("private evidence");
    let src_private = (fx.src, "group".to_string());
    assert_eq!(tenancy(&pool, "evidence", ev).await, src_private, "PREMISE");
    let dir = scratch_dir();
    let m = dir.join("m.jsonl");
    let r = reown_run(&pool, &fx, &dir, &m, fx.target, None, GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        line_with(&r.stdout, "HELD-LINEAGE\talpha\t", &[&ev.to_string()]),
        "PREMISE: the main act holds alpha on the evidence: {}",
        r.show()
    );
    let w_a2 = {
        let mut c = pool.acquire().await.expect("acquire");
        let w = workflow(&mut c, "alpha", 2, Some(fx.w_a1), fx.src, "group").await;
        edge(&mut c, (w, "workflow"), (fx.t, "claim"), "executes").await;
        w
    };
    let before = snapshot_sans_epoch(&pool).await;

    let r = reown_run(&pool, &fx, &dir, &m, fx.target, None, GROUP).await;
    assert!(
        !line_with(&r.stdout, "HELD-LINEAGE\talpha\t", &["--catch-up"]),
        "a lineage with nothing in the target state is not a catch-up's: {}",
        r.show()
    );
    let r = reown_run(&pool, &fx, &dir, &m, fx.target, None, CATCH_UP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        line_with(&r.stdout, "HELD-LINEAGE\talpha\t", &[]),
        "{}",
        r.show()
    );
    assert!(
        r.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t0"),
        "{}",
        r.show()
    );
    let r = reown_run(&pool, &fx, &dir, &m, fx.target, Some("3"), CATCH_UP).await;
    assert_eq!(r.code, 1, "the old count must be refused: {}", r.show());
    assert_eq!(tenancy(&pool, "evidence", ev).await, src_private);
    assert_eq!(tenancy(&pool, "workflows", w_a2).await, src_private);
    assert_eq!(
        snapshot_sans_epoch(&pool).await,
        before,
        "nothing is written"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Run a catch-up of a stray generation that carries one more source-private
/// row (`extra`) outside its own rows: the dry run holds `alpha` naming it, the
/// apply exits 3, and nothing is written.
async fn catch_up_holds_on(pool: &PgPool, fx: &Fx, dir: &Path, s: &Stray, extra: Uuid) {
    let before = snapshot_sans_epoch(pool).await;
    let m = dir.join("c.jsonl");
    let main = dir.join("main.jsonl");
    let r = reown_run(pool, fx, dir, &m, fx.target, None, &catch_up_after(&main)).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        line_with(&r.stdout, "HELD-LINEAGE\talpha\t", &[&extra.to_string()]),
        "the catch-up must hold alpha on {extra}: {}",
        r.show()
    );
    assert!(
        r.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t0"),
        "{}",
        r.show()
    );
    let r = reown_run(
        pool,
        fx,
        dir,
        &m,
        fx.target,
        Some("0"),
        &catch_up_after(&main),
    )
    .await;
    assert_eq!(r.code, 3, "a held hand-off exits 3: {}", r.show());
    let src_private = (fx.src, "group".to_string());
    assert_eq!(tenancy(pool, "workflows", s.w_a2).await, src_private);
    assert_eq!(tenancy(pool, "claims", s.ns).await, src_private);
    assert_eq!(
        snapshot_sans_epoch(pool).await,
        before,
        "nothing is written"
    );
}

/// The source's private evidence on the stray step is not one of the stray
/// generation's own rows (a derived row): the catch-up must not hand it to the
/// target.
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_holds_a_stray_step_whose_private_evidence_would_go_to_the_target(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    main_move(&pool, &fx, &dir).await;
    let s = private_reingest(&pool, &fx).await;
    let ev: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content) \
         VALUES ($1, 'document', $2, 'a private note on the new step') RETURNING id",
    )
    .bind(s.ns)
    .bind(h32(Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("evidence");
    assert_eq!(
        tenancy(&pool, "evidence", ev).await,
        (fx.src, "group".to_string()),
        "PREMISE: the evidence follows its private claim"
    );
    catch_up_holds_on(&pool, &fx, &dir, &s, ev).await;
    std::fs::remove_dir_all(&dir).ok();
}

/// A source-private edge from the stray step to a row OUTSIDE the plans (Y, an
/// unrelated public claim of the operator): its narrowing meets to exactly the
/// target state, the shape the round-3 exemption let through, but it is not
/// the stray generation's own. The catch-up must hold it.
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_holds_a_stray_steps_private_edge_to_a_row_outside_the_plans(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    main_move(&pool, &fx, &dir).await;
    let s = private_reingest(&pool, &fx).await;
    let e = {
        let mut m = pool.acquire().await.expect("acquire");
        edge(&mut m, (s.ns, "claim"), (fx.y, "claim"), "supports").await
    };
    assert_eq!(
        tenancy(&pool, "claims", fx.y).await,
        (fx.src, "public".to_string()),
        "PREMISE"
    );
    assert_eq!(
        edge_tenancy(&pool, e).await,
        (fx.src, "group".to_string(), None),
        "PREMISE: the edge is the source's private row"
    );
    catch_up_holds_on(&pool, &fx, &dir, &s, e).await;
    std::fs::remove_dir_all(&dir).ok();
}

/// A private step the main act LEFT (an evolved member of S1's step lineage,
/// which the moved plan reaches through that lineage) and the stray
/// generation then executes is not the stray generation's alone: it stays the
/// source's, and nothing hands it to the target.
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_never_moves_a_private_step_the_main_act_left(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let lineage: Uuid = sqlx::query_scalar("SELECT step_lineage_id FROM claims WHERE id = $1")
        .bind(fx.s1)
        .fetch_one(&pool)
        .await
        .expect("S1's step lineage");
    let q = {
        let mut m = pool.acquire().await.expect("acquire");
        claim_in_lineage(
            &mut m,
            fx.operator,
            fx.src,
            "group",
            2,
            "alpha step one, evolved privately",
            Some(lineage),
        )
        .await
    };
    let dir = scratch_dir();
    main_move(&pool, &fx, &dir).await;
    let src_private = (fx.src, "group".to_string());
    assert_eq!(
        tenancy(&pool, "claims", q).await,
        src_private,
        "PREMISE: the main act left the private step"
    );
    let s = private_reingest(&pool, &fx).await;
    let e_q = {
        let mut m = pool.acquire().await.expect("acquire");
        edge(&mut m, (s.w_a2, "workflow"), (q, "claim"), "executes").await
    };
    // Q is the stray generation's only through this edge; the moved plan
    // reaches it through S1's lineage. Left, its private `executes` edge from
    // the moving generation would become the target's: the lineage holds.
    catch_up_holds_on(&pool, &fx, &dir, &s, e_q).await;
    assert_eq!(tenancy(&pool, "claims", q).await, src_private);
    std::fs::remove_dir_all(&dir).ok();
}

/// A private step the moved plan executes DIRECTLY (one with no step lineage,
/// added to generation 1 after the move and kept in the source's private
/// state) that the stray generation then executes too is not the stray
/// generation's alone: it stays the source's, and nothing hands it to the
/// target.
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_never_moves_a_private_step_the_moved_plan_executes(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    main_move(&pool, &fx, &dir).await;
    let s = private_reingest(&pool, &fx).await;
    let (k, e_k) = {
        let mut m = pool.acquire().await.expect("acquire");
        let k = claim(
            &mut m,
            fx.operator,
            fx.src,
            "group",
            2,
            "alpha step ten, kept private in the moved plan",
        )
        .await;
        edge(&mut m, (fx.w_a1, "workflow"), (k, "claim"), "executes").await;
        let e_k = edge(&mut m, (s.w_a2, "workflow"), (k, "claim"), "executes").await;
        (k, e_k)
    };
    let src_private = (fx.src, "group".to_string());
    assert_eq!(tenancy(&pool, "claims", k).await, src_private, "PREMISE");
    assert_eq!(
        tenancy(&pool, "workflows", fx.w_a1).await,
        (fx.target, "group".to_string()),
        "PREMISE: generation 1 is in the target state"
    );
    let step_lineage: Option<Uuid> =
        sqlx::query_scalar("SELECT step_lineage_id FROM claims WHERE id = $1")
            .bind(k)
            .fetch_one(&pool)
            .await
            .expect("step lineage");
    assert_eq!(step_lineage, None, "PREMISE: reached only directly");
    // K is executed by the target-state generation 1 as well, so it is not
    // the stray generation's own; its private `executes` edge from the moving
    // generation would become the target's: the lineage holds.
    catch_up_holds_on(&pool, &fx, &dir, &s, e_k).await;
    assert_eq!(tenancy(&pool, "claims", k).await, src_private);
    std::fs::remove_dir_all(&dir).ok();
}

/// A lineage with source generations and NONE in the target state is the main
/// act's, never a catch-up's, even when one of its generations is in the
/// source's private state: `--catch-up` takes nothing of it. The fixture has
/// no other reason to hold `alpha` (no private derived row, no edge to a row
/// outside the plans, the private note is the target's: the PREMISE shows the
/// main act would take it whole), so the stray rule alone decides.
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_never_takes_a_lineage_with_a_private_generation_and_none_in_the_target(
    pool: PgPool,
) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    let m = dir.join("c.jsonl");
    let r = reown_run(&pool, &fx, &dir, &m, fx.target, None, GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        !r.stdout.contains("HELD-LINEAGE\talpha\t")
            && line_with(&r.stdout, "WORKFLOW\t", &[&fx.w_a1.to_string()]),
        "PREMISE: nothing else holds alpha, the main act would take it: {}",
        r.show()
    );
    let w_a2 = {
        let mut c = pool.acquire().await.expect("acquire");
        let w = workflow(&mut c, "alpha", 2, Some(fx.w_a1), fx.src, "group").await;
        edge(&mut c, (w, "workflow"), (fx.t, "claim"), "executes").await;
        w
    };
    let before = snapshot_sans_epoch(&pool).await;

    let r = reown_run(&pool, &fx, &dir, &m, fx.target, None, CATCH_UP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        line_with(&r.stdout, "HELD-LINEAGE\talpha\t", &["visibility group"]),
        "the source's private generation holds the main act's lineage: {}",
        r.show()
    );
    assert!(
        r.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t0"),
        "{}",
        r.show()
    );
    let r = reown_run(&pool, &fx, &dir, &m, fx.target, Some("3"), CATCH_UP).await;
    assert_eq!(r.code, 1, "the main act's count is refused: {}", r.show());
    // A lineage held for its state is reported, not a hand-off: the apply of
    // the dry run's count exits 0 and writes nothing.
    let r = reown_run(&pool, &fx, &dir, &m, fx.target, Some("0"), CATCH_UP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    let src_private = (fx.src, "group".to_string());
    let src_public = (fx.src, "public".to_string());
    assert_eq!(tenancy(&pool, "workflows", w_a2).await, src_private);
    assert_eq!(tenancy(&pool, "workflows", fx.w_a1).await, src_public);
    assert_eq!(tenancy(&pool, "claims", fx.p).await, src_public);
    assert_eq!(
        snapshot_sans_epoch(&pool).await,
        before,
        "nothing is written"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A catch-up takes a stray lineage only when an act on record moved it. After
/// the main move, `alpha` gets a private re-ingest (a stray generation beside
/// generations the main manifest moved), and `missing` appears with generation
/// 0 owned NATIVELY by the target, in exactly the target state, and generation
/// 1 in the source's private state executing a private step only it executes.
/// Neither carries another reason to hold it. With the main manifest passed,
/// the catch-up takes `alpha` and holds `missing`: the source's private rows
/// never go to a group because it owns a same-named generation. A manifest of
/// another act is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_holds_a_lineage_the_target_owns_natively(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    main_move(&pool, &fx, &dir).await;
    let main = dir.join("main.jsonl");
    let s = private_reingest(&pool, &fx).await;
    let (n0, n1, nc, e) = {
        let mut c = pool.acquire().await.expect("acquire");
        let n0 = workflow(&mut c, "missing", 0, None, fx.target, "group").await;
        let n1 = workflow(&mut c, "missing", 1, Some(n0), fx.src, "group").await;
        let nc = claim(
            &mut c,
            fx.operator,
            fx.src,
            "group",
            2,
            "a private step of the source's generation",
        )
        .await;
        let e = edge(&mut c, (n1, "workflow"), (nc, "claim"), "executes").await;
        (n0, n1, nc, e)
    };
    let to = (fx.target, "group".to_string());
    let src_private = (fx.src, "group".to_string());
    assert_eq!(tenancy(&pool, "workflows", n0).await, to, "PREMISE");
    assert_eq!(
        edge_tenancy(&pool, e).await,
        (fx.src, "group".to_string(), None),
        "PREMISE: the edge is the source's private row, like a stray step's"
    );

    // Another act's manifest (another target) is refused.
    let other = dir.join("other.jsonl");
    let text = std::fs::read_to_string(&main).expect("read the main manifest");
    std::fs::write(
        &other,
        text.replacen(&fx.target.to_string(), &fx.other_team.to_string(), 1),
    )
    .expect("write");
    let m = dir.join("c.jsonl");
    let r = reown_run(
        &pool,
        &fx,
        &dir,
        &m,
        fx.target,
        None,
        &catch_up_after(&other),
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("not this run's"), "{}", r.show());

    let before = snapshot_sans_epoch(&pool).await;
    let r = reown_run(
        &pool,
        &fx,
        &dir,
        &m,
        fx.target,
        None,
        &catch_up_after(&main),
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        line_with(
            &r.stdout,
            "HELD-LINEAGE\tmissing\t",
            &["not moved there by any --after-manifest"]
        ),
        "the target's own lineage is no catch-up's: {}",
        r.show()
    );
    assert!(
        line_with(&r.stdout, "WORKFLOW\t", &[&s.w_a2.to_string()]),
        "the act's lineage is: {}",
        r.show()
    );
    assert!(
        r.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t1"),
        "{}",
        r.show()
    );
    let r = reown_run(
        &pool,
        &fx,
        &dir,
        &m,
        fx.target,
        Some("1"),
        &catch_up_after(&main),
    )
    .await;
    assert_eq!(r.code, 0, "a held lineage is not a hand-off: {}", r.show());
    assert_eq!(tenancy(&pool, "workflows", s.w_a2).await, to);
    assert_eq!(tenancy(&pool, "workflows", n1).await, src_private);
    assert_eq!(tenancy(&pool, "claims", nc).await, src_private);
    assert_eq!(
        edge_tenancy(&pool, e).await,
        (fx.src, "group".to_string(), None)
    );
    let mut after = snapshot_sans_epoch(&pool).await;
    let mut want = before;
    let mut moved: Vec<Uuid> = vec![s.w_a2, s.ns];
    moved.extend(&s.edges);
    for snap in [&mut after, &mut want] {
        for rows in snap.values_mut() {
            rows.retain(|row| !moved.iter().any(|id| row.contains(&id.to_string())));
        }
    }
    assert_eq!(after, want, "the catch-up changed the target's lineage");
    std::fs::remove_dir_all(&dir).ok();
}

/// `missing` with generation 0 natively in `owner`'s private state (no act
/// moved it there) and generation 1 in SRC's public state, executing a public
/// step only it executes: (generation 0, generation 1, the step).
async fn native_beside_public(pool: &PgPool, fx: &Fx, owner: Uuid) -> (Uuid, Uuid, Uuid) {
    let mut c = pool.acquire().await.expect("acquire");
    let n0 = workflow(&mut c, "missing", 0, None, owner, "group").await;
    let n1 = workflow(&mut c, "missing", 1, Some(n0), fx.src, "public").await;
    let np = claim(
        &mut c,
        fx.operator,
        fx.src,
        "public",
        2,
        "missing public step",
    )
    .await;
    edge(&mut c, (n1, "workflow"), (np, "claim"), "executes").await;
    (n0, n1, np)
}

/// In place the target IS the source, so a catch-up can only narrow the
/// source's own public rows into its own private state: no act need be on
/// record. A personal lineage with a natively private generation beside a
/// public one is held by the main in-place act, whose hint names plain
/// `--catch-up` (no act moved generation 0, so there is no manifest to name);
/// a plain `--catch-up` then narrows generation 1 and its step, leaves
/// generation 0 as it is, leaves nothing of the lineage public, exits 0, and
/// its reversal restores exactly the state it found.
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_in_place_narrows_a_public_generation_beside_a_native_private_one(pool: PgPool) {
    let fx = seed(&pool).await;
    let (n0, n1, np) = native_beside_public(&pool, &fx, fx.src).await;
    let in_place = (fx.src, "group".to_string());
    let src_public = (fx.src, "public".to_string());
    let dir = scratch_dir();
    let m1 = dir.join("m1.jsonl");
    let r = reown_run(&pool, &fx, &dir, &m1, fx.src, None, GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        line_with(
            &r.stdout,
            "HELD-LINEAGE\tmissing\t",
            &["partly the target's", "--catch-up"]
        ) && !line_with(&r.stdout, "HELD-LINEAGE\tmissing\t", &["--after-manifest"]),
        "in place the hint names plain --catch-up, never a manifest no act wrote: {}",
        r.show()
    );
    let r = reown_run(&pool, &fx, &dir, &m1, fx.src, Some("3"), GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        tenancy(&pool, "workflows", n1).await,
        src_public,
        "PREMISE: the main act holds the lineage"
    );

    let m2 = dir.join("m2.jsonl");
    let before = snapshot_sans_epoch(&pool).await;
    let r = reown_run(&pool, &fx, &dir, &m2, fx.src, None, CATCH_UP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        !r.stdout.contains("HELD-LINEAGE\tmissing\t")
            && line_with(&r.stdout, "WORKFLOW\t", &[&n1.to_string()])
            && r.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t1"),
        "an in-place catch-up takes the public generation: {}",
        r.show()
    );
    let r = reown_run(&pool, &fx, &dir, &m2, fx.src, Some("1"), CATCH_UP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(tenancy(&pool, "workflows", n0).await, in_place);
    assert_eq!(tenancy(&pool, "workflows", n1).await, in_place);
    assert_eq!(tenancy(&pool, "claims", np).await, in_place);
    assert_eq!(
        app_reads_claims(&pool, &[np]).await,
        Vec::<String>::new(),
        "an unstamped session still reads the narrowed step"
    );
    let public: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workflows WHERE canonical_name = 'missing' \
            AND visibility = 'public'",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(public, 0, "a generation of the lineage stayed public");

    let rev = reverse(&pool, &m2, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        snapshot_sans_epoch(&pool).await,
        before,
        "the catch-up's reversal must restore exactly the state it found: {}",
        rev.show()
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The same shape in a MOVE: generation 0 natively in the TARGET's private
/// state, generation 1 in SRC's public state. No act moved generation 0, so a
/// catch-up must never take generation 1 into the target on a shared name: it
/// is held, by design, even with the main manifest passed, and nothing is
/// written. The main act's hint says so, and never sends the operator to "the
/// manifest of the act that moved them" when no act did.
#[sqlx::test(migrations = "../../migrations")]
async fn catch_up_in_a_move_holds_a_public_generation_beside_a_native_target_one(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    main_move(&pool, &fx, &dir).await;
    let main = dir.join("main.jsonl");
    let (n0, n1, np) = native_beside_public(&pool, &fx, fx.target).await;
    let src_public = (fx.src, "public".to_string());

    let m = dir.join("c.jsonl");
    let r = reown_run(&pool, &fx, &dir, &m, fx.target, None, GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        line_with(
            &r.stdout,
            "HELD-LINEAGE\tmissing\t",
            &["partly the target's", "held by design"]
        ) && !r.stdout.contains("the manifest of the act that moved them"),
        "a move's hint names the held-by-design case: {}",
        r.show()
    );

    let before = snapshot_sans_epoch(&pool).await;
    let r = reown_run(
        &pool,
        &fx,
        &dir,
        &m,
        fx.target,
        None,
        &catch_up_after(&main),
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        line_with(
            &r.stdout,
            "HELD-LINEAGE\tmissing\t",
            &["not moved there by any --after-manifest", "held by design"]
        ) && r.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t0"),
        "the target's own lineage is no catch-up's: {}",
        r.show()
    );
    let r = reown_run(
        &pool,
        &fx,
        &dir,
        &m,
        fx.target,
        Some("0"),
        &catch_up_after(&main),
    )
    .await;
    assert_eq!(r.code, 0, "a held lineage is not a hand-off: {}", r.show());
    assert_eq!(
        tenancy(&pool, "workflows", n0).await,
        (fx.target, "group".to_string())
    );
    assert_eq!(tenancy(&pool, "workflows", n1).await, src_public);
    assert_eq!(tenancy(&pool, "claims", np).await, src_public);
    assert_eq!(
        snapshot_sans_epoch(&pool).await,
        before,
        "nothing is written"
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// One lineage the target already owns: --lineage --expect-target-head
// ─────────────────────────────────────────────────────────────────────────────

const LINEAGE_RULING: &str =
    "test ruling: the source's generations of missing belong with the team";

/// `reown-workflows --lineage missing --expect-target-head <head>` into the
/// target, `--visibility group`, plus `extra`: an `--apply` confirming
/// `confirm` when given, else a dry run.
async fn lineage_run(
    pool: &PgPool,
    fx: &Fx,
    manifest: &Path,
    head: Uuid,
    confirm: Option<&str>,
    extra: &[&str],
) -> Run {
    let (target, operator, head) = (
        fx.target.to_string(),
        fx.operator.to_string(),
        head.to_string(),
    );
    let mut args = vec![
        "reown-workflows",
        "--lineage",
        "missing",
        "--expect-target-head",
        &head,
        "--target-group",
        &target,
        "--operator",
        &operator,
        "--manifest-out",
        manifest.to_str().unwrap(),
    ];
    if let Some(n) = confirm {
        args.extend([
            "--apply",
            "--confirm-count",
            n,
            "--ruling",
            LINEAGE_RULING,
            "--reason",
            "the team runs this plan",
        ]);
    }
    if !extra.contains(&"--visibility") {
        args.extend(GROUP.iter().copied());
    }
    args.extend(extra.iter().copied());
    run_op(pool, &args).await
}

/// The one `security_events` row of `event_type`'s `details`.
async fn audit_details(pool: &PgPool, event_type: &str) -> serde_json::Value {
    sqlx::query_scalar("SELECT details FROM security_events WHERE event_type = $1")
        .bind(event_type)
        .fetch_one(pool)
        .await
        .expect("one audit row")
}

/// A lineage every other act holds by design (generation 0 the TARGET's own,
/// generation 1 and its step the source's public rows) moves with `--lineage`
/// and the reviewed head: the dry run lists both sides and the head, the
/// apply narrows exactly the source's generation and step into the target
/// beside the target's untouched generation 0, writes one audit row naming
/// the lineage and both heads, and `reown-reverse` restores every row
/// byte-for-byte (`to_jsonb` of every row of every table the run reaches,
/// minus `claims.updated_at`, which migration 001's trigger restamps, and the
/// atlas epoch, which a narrowing bumps and nothing decrements).
#[sqlx::test(migrations = "../../migrations")]
async fn lineage_moves_a_held_lineage_beside_the_targets_head_and_reverses_exactly(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    let (n0, n1, np) = native_beside_public(&pool, &fx, fx.target).await;
    let to = (fx.target, "group".to_string());
    let src_public = (fx.src, "public".to_string());

    // PREMISE: a plain catch-up move holds it (no act moved generation 0).
    let names = names_file(&dir, &["missing"]);
    let m0 = dir.join("plain.jsonl");
    let r = run_op(
        &pool,
        &[
            "reown-workflows",
            "--canonical-names-file",
            names.to_str().unwrap(),
            "--target-group",
            &fx.target.to_string(),
            "--operator",
            &fx.operator.to_string(),
            "--manifest-out",
            m0.to_str().unwrap(),
            "--visibility",
            "group",
            "--catch-up",
        ],
    )
    .await;
    assert!(
        r.code == 0 && line_with(&r.stdout, "HELD-LINEAGE\tmissing\t", &["held by design"]),
        "PREMISE: {}",
        r.show()
    );

    let before = snapshot_sans_epoch(&pool).await;
    let applied = security_events(&pool, "operator.workflows_reowned").await;
    let reversed = security_events(&pool, "operator.workflows_reown_reversed").await;
    let m = dir.join("lineage.jsonl");
    let dry = lineage_run(&pool, &fx, &m, n0, None, &[]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    let (n0s, n1s) = (n0.to_string(), n1.to_string());
    assert!(
        line_with(
            &dry.stdout,
            "LINEAGE-SOURCE\tmissing\t",
            &[&n1s, "generation 1"]
        ) && line_with(
            &dry.stdout,
            "LINEAGE-TARGET\tmissing\t",
            &[&n0s, "generation 0"]
        ) && line_with(
            &dry.stdout,
            "LINEAGE-TARGET-HEAD\tmissing\t",
            &[&n0s, "MATCH"]
        ),
        "the dry run lists both sides and the head: {}",
        dry.show()
    );
    assert!(
        !dry.stdout.contains("HELD-LINEAGE\tmissing\t")
            && line_with(&dry.stdout, "WORKFLOW\t", &[&n1s])
            && !line_with(&dry.stdout, "WORKFLOW\t", &[&n0s])
            && dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t1")
            && dry.stdout.contains("act=LINEAGE-MOVE-AND-NARROW"),
        "{}",
        dry.show()
    );
    assert_eq!(
        snapshot_sans_epoch(&pool).await,
        before,
        "a dry run writes nothing"
    );
    assert!(!m.exists(), "a dry run writes no manifest");

    let r = lineage_run(&pool, &fx, &m, n0, Some("1"), &[]).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(tenancy(&pool, "workflows", n1).await, to);
    assert_eq!(tenancy(&pool, "claims", np).await, to);
    assert_eq!(
        tenancy(&pool, "workflows", n0).await,
        to,
        "the head is untouched"
    );
    assert_eq!(
        app_reads_claims(&pool, &[np]).await,
        Vec::<String>::new(),
        "an unstamped session still reads the narrowed step"
    );
    assert_eq!(
        security_events(&pool, "operator.workflows_reowned").await,
        applied + 1
    );
    let d = audit_details(&pool, "operator.workflows_reowned").await;
    assert_eq!(d["lineage"], "missing", "{d}");
    assert_eq!(d["expect_target_head"], n0s, "{d}");
    assert_eq!(d["target_head_observed"], n0s, "{d}");
    assert_eq!(d["ruling"], LINEAGE_RULING, "{d}");
    let header = std::fs::read_to_string(&m).expect("the manifest");
    assert!(
        header
            .lines()
            .next()
            .is_some_and(|h| h.contains("\"lineage\":\"missing\"")
                && h.contains(&format!("\"expect_target_head\":\"{n0}\""))),
        "{header}"
    );

    let rev = reverse(&pool, &m, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        snapshot_sans_epoch(&pool).await,
        before,
        "the reversal restores every row exactly: {}",
        rev.show()
    );
    assert_eq!(tenancy(&pool, "workflows", n1).await, src_public);
    assert_eq!(
        security_events(&pool, "operator.workflows_reown_reversed").await,
        reversed + 1
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The target ingests generation 2 after the operator reviewed generation 0 as
/// its head: a dry run and an `--apply` with the reviewed head are both
/// REFUSED (exit 1), the dry run names the head it found, and nothing is
/// written: no row, no manifest, no audit row. So is a head that is not the
/// target's at all (the source's own generation).
#[sqlx::test(migrations = "../../migrations")]
async fn lineage_refuses_a_stale_target_head_and_writes_nothing(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    let (n0, n1, _) = native_beside_public(&pool, &fx, fx.target).await;
    let n2 = {
        let mut c = pool.acquire().await.expect("acquire");
        workflow(&mut c, "missing", 2, Some(n1), fx.target, "group").await
    };
    let before = snapshot(&pool).await;
    let audits = security_events(&pool, "operator.workflows_reowned").await;
    let m = dir.join("lineage.jsonl");

    let dry = lineage_run(&pool, &fx, &m, n0, None, &[]).await;
    assert_eq!(dry.code, 1, "{}", dry.show());
    assert!(
        line_with(
            &dry.stdout,
            "LINEAGE-TARGET-HEAD\tmissing\t",
            &[&n2.to_string(), "generation 2", "STALE"]
        ) && dry.stderr.contains("stale")
            && dry.stderr.contains(&n2.to_string()),
        "{}",
        dry.show()
    );
    for head in [n0, n1] {
        let r = lineage_run(&pool, &fx, &m, head, Some("1"), &[]).await;
        assert_eq!(r.code, 1, "head {head}: {}", r.show());
        assert!(r.stderr.contains("stale"), "head {head}: {}", r.show());
        assert!(
            !m.exists(),
            "head {head}: a refused run creates no manifest"
        );
    }
    assert_eq!(snapshot(&pool).await, before, "nothing is written");
    assert_eq!(
        security_events(&pool, "operator.workflows_reowned").await,
        audits
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The target's head changes AFTER the dry plan read it and before the batch
/// takes its lock: a generation 2 of the target's, inserted but uncommitted
/// while the run plans (its `ROW EXCLUSIVE` on `workflows` blocks the batch's
/// `SHARE ROW EXCLUSIVE`, not the plan's reads), committed once the batch is
/// waiting on that lock. The batch re-plans under its lock, finds the stale
/// head, holds the lineage (`HELD-UNDER-LOCK`, exit 3), and writes nothing:
/// the source's generation and step stay where they were, and no audit row.
#[sqlx::test(migrations = "../../migrations")]
async fn lineage_holds_under_the_lock_a_head_that_changed_after_the_dry_plan(pool: PgPool) {
    use std::time::{Duration, Instant};
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    let (n0, n1, np) = native_beside_public(&pool, &fx, fx.target).await;
    let src_public = (fx.src, "public".to_string());
    let audits = security_events(&pool, "operator.workflows_reowned").await;

    let mut tx = pool.begin().await.expect("begin");
    let n2 = workflow(&mut tx, "missing", 2, None, fx.target, "group").await;
    let url = fixture::database_url_for(&pool).await;
    let m = dir.join("lineage.jsonl");
    let args: Vec<String> = [
        "reown-workflows",
        "--lineage",
        "missing",
        "--expect-target-head",
        &n0.to_string(),
        "--target-group",
        &fx.target.to_string(),
        "--operator",
        &fx.operator.to_string(),
        "--manifest-out",
        m.to_str().unwrap(),
        "--visibility",
        "group",
        "--lock-timeout",
        "120s",
        "--apply",
        "--confirm-count",
        "1",
        "--ruling",
        LINEAGE_RULING,
        "--reason",
        "the team runs this plan",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    let child = tokio::task::spawn_blocking(move || {
        Command::new(BIN)
            .args(&args)
            .env("RUST_LOG", "warn")
            .env_remove("DATABASE_URL")
            .env_remove("MAINTENANCE_DATABASE_URL")
            .env(DSN_ENV, &url)
            .output()
            .expect("spawn epigraph-operator")
    });
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation \
              WHERE l.locktype = 'relation' AND NOT l.granted AND c.relname = 'workflows' \
                AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())",
        )
        .fetch_one(&pool)
        .await
        .expect("pg_locks");
        if waiting > 0 {
            break;
        }
        assert!(
            !child.is_finished(),
            "the run ended before its batch waited on the workflows lock"
        );
        if Instant::now() > deadline {
            let activity: Vec<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
                "SELECT wait_event_type, wait_event, query FROM pg_stat_activity \
                  WHERE datname = current_database() AND pid <> pg_backend_pid()",
            )
            .fetch_all(&pool)
            .await
            .expect("pg_stat_activity");
            panic!("the batch never waited on the workflows lock: {activity:?}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tx.commit().await.expect("commit the new head");
    let out = child.await.expect("join");
    let r = Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(
        line_with(
            &r.stdout,
            "LINEAGE-TARGET-HEAD\tmissing\t",
            &[&n0.to_string(), "MATCH"]
        ) && line_with(&r.stdout, "HELD-UNDER-LOCK\tmissing\t", &[]),
        "the dry plan saw the reviewed head; the batch, under its lock, did not: {}",
        r.show()
    );
    assert!(
        !r.stdout.contains(&n2.to_string()),
        "the plan never saw the uncommitted head: {}",
        r.show()
    );
    assert_eq!(tenancy(&pool, "workflows", n1).await, src_public);
    assert_eq!(tenancy(&pool, "claims", np).await, src_public);
    assert_eq!(
        security_events(&pool, "operator.workflows_reowned").await,
        audits,
        "no audit row"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A source-private generation of the lineage, with a private step only it
/// executes: `--lineage` would take both into the target (the dry run says
/// so), until the step is SEALED under the source's key. Then the lineage is
/// held (a move does not re-key ciphertext), an `--apply` exits 3, and
/// nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn lineage_holds_a_lineage_with_a_sealed_row(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    let (n0, n1, nc) = {
        let mut c = pool.acquire().await.expect("acquire");
        let n0 = workflow(&mut c, "missing", 0, None, fx.target, "group").await;
        let n1 = workflow(&mut c, "missing", 1, Some(n0), fx.src, "group").await;
        let nc = claim(
            &mut c,
            fx.operator,
            fx.src,
            "group",
            2,
            "a private step of the source's generation",
        )
        .await;
        edge(&mut c, (n1, "workflow"), (nc, "claim"), "executes").await;
        (n0, n1, nc)
    };
    let m = dir.join("lineage.jsonl");
    let dry = lineage_run(&pool, &fx, &m, n0, None, &[]).await;
    assert!(
        dry.code == 0
            && line_with(&dry.stdout, "WORKFLOW\t", &[&n1.to_string()])
            && dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t1"),
        "PREMISE: unsealed, the private generation moves: {}",
        dry.show()
    );

    seal_claim(&pool, fx.src, nc).await;
    let before = snapshot(&pool).await;
    let audits = security_events(&pool, "operator.workflows_reowned").await;
    let dry = lineage_run(&pool, &fx, &m, n0, None, &[]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        line_with(
            &dry.stdout,
            "HELD-LINEAGE\tmissing\t",
            &[&nc.to_string(), "sealed"]
        ) && dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t0"),
        "{}",
        dry.show()
    );
    let r = lineage_run(&pool, &fx, &m, n0, Some("0"), &[]).await;
    assert_eq!(r.code, 3, "{}", r.show());
    let src_private = (fx.src, "group".to_string());
    assert_eq!(tenancy(&pool, "workflows", n1).await, src_private);
    assert_eq!(tenancy(&pool, "claims", nc).await, src_private);
    assert_eq!(snapshot(&pool).await, before, "nothing is written");
    assert_eq!(
        security_events(&pool, "operator.workflows_reowned").await,
        audits
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// `--lineage` is a catch-up MOVE of one lineage: refused without a head, with
/// a names file, with `--visibility keep`, `--from-visibility group` or an
/// `--after-manifest`, and in place; each before anything is written.
#[sqlx::test(migrations = "../../migrations")]
async fn lineage_refuses_every_other_shape(pool: PgPool) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    let dir = scratch_dir();
    let (n0, _, _) = native_beside_public(&pool, &fx, fx.target).await;
    let before = snapshot(&pool).await;
    let m = dir.join("lineage.jsonl");
    let names = names_file(&dir, &["missing"]);
    let (target, operator) = (fx.target.to_string(), fx.operator.to_string());
    let no_head = run_op(
        &pool,
        &[
            "reown-workflows",
            "--lineage",
            "missing",
            "--target-group",
            &target,
            "--operator",
            &operator,
            "--manifest-out",
            m.to_str().unwrap(),
            "--visibility",
            "group",
        ],
    )
    .await;
    assert_ne!(no_head.code, 0, "{}", no_head.show());
    assert!(
        no_head.stderr.contains("expect-target-head"),
        "{}",
        no_head.show()
    );
    for (extra, why) in [
        (
            vec!["--canonical-names-file", names.to_str().unwrap()],
            "cannot be used with",
        ),
        (vec!["--visibility", "keep"], "needs --visibility group"),
        (
            vec!["--from-visibility", "group"],
            "does not take --from-visibility group",
        ),
        (
            vec!["--after-manifest", m.to_str().unwrap()],
            "does not take --after-manifest",
        ),
    ] {
        let r = lineage_run(&pool, &fx, &m, n0, None, &extra).await;
        assert_ne!(r.code, 0, "{extra:?}: {}", r.show());
        assert!(r.stderr.contains(why), "{extra:?}: {}", r.show());
    }
    let src = fx.src.to_string();
    let in_place = run_op(
        &pool,
        &[
            "reown-workflows",
            "--lineage",
            "missing",
            "--expect-target-head",
            &n0.to_string(),
            "--target-group",
            &src,
            "--operator",
            &operator,
            "--manifest-out",
            m.to_str().unwrap(),
            "--visibility",
            "group",
        ],
    )
    .await;
    assert_eq!(in_place.code, 1, "{}", in_place.show());
    assert!(
        in_place.stderr.contains("between two groups"),
        "{}",
        in_place.show()
    );
    assert_eq!(snapshot(&pool).await, before, "nothing is written");
    assert!(!m.exists());
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// A private move: ('group', source) -> ('group', target)
// ─────────────────────────────────────────────────────────────────────────────

const PRIVATE: &[&str] = &["--from-visibility", "group", "--visibility", "group"];

/// A run of `names` with `extra` arguments into `target`: an `--apply`
/// confirming `confirm` when given, else a dry run. `from` is `--from-group`
/// (the operator's personal group when `None`).
#[allow(clippy::too_many_arguments)]
async fn run_names(
    pool: &PgPool,
    fx: &Fx,
    dir: &Path,
    manifest: &Path,
    names: &[&str],
    target: Uuid,
    from: Option<Uuid>,
    confirm: Option<&str>,
    extra: &[&str],
) -> Run {
    let file = names_file(dir, names);
    let target = target.to_string();
    let operator = fx.operator.to_string();
    let from = from.map(|g| g.to_string());
    let mut args = vec![
        "reown-workflows",
        "--canonical-names-file",
        file.to_str().unwrap(),
        "--target-group",
        &target,
        "--operator",
        &operator,
        "--manifest-out",
        manifest.to_str().unwrap(),
    ];
    if let Some(g) = from.as_deref() {
        args.extend(["--from-group", g]);
    }
    if let Some(n) = confirm {
        args.extend([
            "--apply",
            "--confirm-count",
            n,
            "--ruling",
            RULING,
            "--reason",
            "the plans move with the team that runs them",
        ]);
    }
    args.extend(extra.iter().copied());
    run_op(pool, &args).await
}

/// The setup every private-move test starts from: alpha and beta narrowed IN
/// PLACE by the real narrowing act, so their generations, plan claims, rows
/// and plan edges are in the source's private state exactly as that act
/// leaves them (nothing hand-forged).
async fn narrowed(pool: &PgPool, fx: &Fx, dir: &Path) {
    let m = dir.join("narrow-in-place.jsonl");
    let r = run_names(
        pool,
        fx,
        dir,
        &m,
        &["alpha", "beta"],
        fx.src,
        None,
        Some("3"),
        GROUP,
    )
    .await;
    assert_eq!(r.code, 0, "the in-place narrowing: {}", r.show());
    let private = (fx.src, "group".to_string());
    for w in [fx.w_a0, fx.w_a1, fx.w_b0] {
        assert_eq!(tenancy(pool, "workflows", w).await, private);
    }
    assert_eq!(tenancy(pool, "claims", fx.s2).await, private);
}

/// The ids among `ids` of `table` an `epigraph_app` session whose read set
/// is exactly `groups` reads.
async fn reads_as(pool: &PgPool, groups: &[Uuid], table: &str, ids: &[Uuid]) -> Vec<Uuid> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL SESSION AUTHORIZATION epigraph_app")
        .execute(&mut *tx)
        .await
        .expect("become epigraph_app");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, true), \
                set_config('epigraph.writable_group_ids', '', true), \
                set_config('epigraph.principal_id', '', true)",
    )
    .bind(csv(groups))
    .execute(&mut *tx)
    .await
    .expect("stamp");
    let mut out: Vec<Uuid> = sqlx::query_scalar(&format!(
        "SELECT id FROM {table} WHERE id = ANY($1) ORDER BY id"
    ))
    .bind(ids)
    .fetch_all(&mut *tx)
    .await
    .expect("read as epigraph_app");
    tx.rollback().await.expect("rollback");
    out.sort();
    out
}

fn sorted(mut v: Vec<Uuid>) -> Vec<Uuid> {
    v.sort();
    v
}

/// A self-contained private plan moves between groups and back: alpha and
/// beta, narrowed in place in the operator's personal group, move to a team
/// (the default source), then from that team to a second team
/// (`--from-group`), then from the second team into the operator's OWN
/// personal group. Each hop moves every generation, plan claim, row and plan
/// edge from `('group', source)` to `('group', target)`, never touches a
/// public row (the shared step X stays public), keeps the edge to the private
/// note PN co-owned with PN's group, never moves the atlas epoch, and is
/// readable by exactly the target's members. Reversing the three manifests
/// (newest first) restores every row exactly.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_carries_a_narrowed_plan_between_groups_and_reverses_exactly(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    narrowed(&pool, &fx, &dir).await;
    let team2 = team_group(&pool, "second team", fx.operator, "admin").await;
    let before = snapshot(&pool).await;
    let epoch_before = epoch(&pool).await;
    let names = ["alpha", "beta"];
    let moved_claims = [
        fx.t, fx.p, fx.s1, fx.s1n, fx.s2, fx.s3, fx.a1, fx.tb, fx.s5, fx.s6,
    ];

    // Dry run: the plan, nothing written.
    let m1 = dir.join("private-1.jsonl");
    let dry = run_names(
        &pool, &fx, &dir, &m1, &names, fx.target, None, None, PRIVATE,
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(dry.stdout.contains("act=PRIVATE-MOVE"), "{}", dry.show());
    assert!(
        dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t3"),
        "{}",
        dry.show()
    );
    assert!(
        line_with(&dry.stdout, "CO-OWNED-EDGE\t", &[&fx.e_s6_pn.to_string()]),
        "the edge to the note that stays in the source is reported: {}",
        dry.show()
    );
    assert_eq!(snapshot(&pool).await, before, "a dry run wrote");
    assert!(!m1.exists());

    // Hop 1: the operator's personal group -> the target team.
    let r1 = run_names(
        &pool,
        &fx,
        &dir,
        &m1,
        &names,
        fx.target,
        None,
        Some("3"),
        PRIVATE,
    )
    .await;
    assert_eq!(r1.code, 0, "{}", r1.show());
    let in_target = (fx.target, "group".to_string());
    for w in [fx.w_a0, fx.w_a1, fx.w_b0] {
        assert_eq!(tenancy(&pool, "workflows", w).await, in_target, "wf {w}");
    }
    for c in moved_claims {
        assert_eq!(tenancy(&pool, "claims", c).await, in_target, "claim {c}");
    }
    assert_eq!(tenancy(&pool, "evidence", fx.ev_s1).await, in_target);
    assert_eq!(tenancy(&pool, "mass_functions", fx.mf_s2).await, in_target);
    for e in &fx.plan_edges {
        assert_eq!(edge_tenancy(&pool, *e).await.0, fx.target, "plan edge {e}");
    }
    assert_eq!(
        tenancy(&pool, "claims", fx.x).await,
        (fx.src, "public".to_string()),
        "the shared public step is never touched"
    );
    assert_eq!(
        edge_tenancy(&pool, fx.e_s6_pn).await,
        (fx.target, "group".to_string(), Some(fx.src)),
        "an edge to the note that stays in the source is co-owned by both"
    );
    assert_eq!(epoch(&pool).await, epoch_before, "nothing public narrowed");
    assert_eq!(
        reads_as(&pool, &[fx.target], "claims", &moved_claims).await,
        sorted(moved_claims.to_vec())
    );
    assert!(reads_as(&pool, &[fx.src], "claims", &moved_claims)
        .await
        .is_empty());
    assert!(
        reads_as(&pool, &[fx.src], "workflows", &[fx.w_a0, fx.w_a1, fx.w_b0])
            .await
            .is_empty()
    );
    let body = std::fs::read_to_string(&m1).expect("manifest");
    let header: serde_json::Value =
        serde_json::from_str(body.lines().next().unwrap()).expect("header");
    assert_eq!(header["from_visibility"], "group");
    assert_eq!(header["act"], "PRIVATE-MOVE");

    // Hop 2: the target team -> a second team (`--from-group`).
    let m2 = dir.join("private-2.jsonl");
    let r2 = run_names(
        &pool,
        &fx,
        &dir,
        &m2,
        &names,
        team2,
        Some(fx.target),
        Some("3"),
        PRIVATE,
    )
    .await;
    assert_eq!(r2.code, 0, "{}", r2.show());
    for c in moved_claims {
        assert_eq!(
            tenancy(&pool, "claims", c).await,
            (team2, "group".to_string())
        );
    }
    assert_eq!(
        edge_tenancy(&pool, fx.e_s6_pn).await,
        (team2, "group".to_string(), Some(fx.src)),
        "the co-owner the note requires is kept"
    );

    // Hop 3: the second team -> the operator's OWN personal group.
    let m3 = dir.join("private-3.jsonl");
    let r3 = run_names(
        &pool,
        &fx,
        &dir,
        &m3,
        &names,
        fx.src,
        Some(team2),
        Some("3"),
        PRIVATE,
    )
    .await;
    assert_eq!(r3.code, 0, "{}", r3.show());
    for c in moved_claims {
        assert_eq!(
            tenancy(&pool, "claims", c).await,
            (fx.src, "group".to_string())
        );
    }
    assert_eq!(epoch(&pool).await, epoch_before);
    assert_eq!(
        security_events(&pool, "operator.workflows_reowned").await,
        4,
        "the narrowing and three moves: one audit row each"
    );

    let rev = reverse_many(&pool, &[&m1, &m2, &m3], true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        snapshot(&pool).await,
        before,
        "the reversals did not restore every row: {}",
        rev.show()
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A plan claim alpha shares with a lineage the list omits (epsilon, also
/// narrowed in the source) is LEFT where it is, reported as SHARED and as a
/// SHARED-SPLIT naming epsilon, and the edges from alpha's moved claims to it
/// become co-owned by both groups. The rest of alpha moves.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_leaves_a_shared_plan_claim_where_it_is_and_reports_the_split(pool: PgPool) {
    let fx = seed(&pool).await;
    {
        let mut m = pool.acquire().await.expect("acquire");
        let w = workflow(&mut m, "epsilon", 0, None, fx.src, "public").await;
        edge(&mut m, (w, "workflow"), (fx.s2, "claim"), "executes").await;
    }
    let dir = scratch_dir();
    let m0 = dir.join("narrow.jsonl");
    let r0 = run_names(
        &pool,
        &fx,
        &dir,
        &m0,
        &["alpha", "epsilon"],
        fx.src,
        None,
        Some("3"),
        GROUP,
    )
    .await;
    assert_eq!(r0.code, 0, "{}", r0.show());
    assert_eq!(
        tenancy(&pool, "claims", fx.s2).await,
        (fx.src, "group".to_string())
    );
    let m = dir.join("private.jsonl");
    let dry = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha"],
        fx.target,
        None,
        None,
        PRIVATE,
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        line_with(&dry.stdout, "LEFT-CLAIM\t", &[&fx.s2.to_string(), "SHARED"]),
        "{}",
        dry.show()
    );
    assert!(
        line_with(
            &dry.stdout,
            "SHARED-SPLIT\t",
            &[&fx.s2.to_string(), "epsilon"]
        ),
        "{}",
        dry.show()
    );
    let r = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha"],
        fx.target,
        None,
        Some("2"),
        PRIVATE,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        tenancy(&pool, "claims", fx.s2).await,
        (fx.src, "group".to_string()),
        "the shared claim stays"
    );
    assert_eq!(
        tenancy(&pool, "mass_functions", fx.mf_s2).await,
        (fx.src, "group".to_string()),
        "and so does every row it carries"
    );
    assert_eq!(
        tenancy(&pool, "claims", fx.s1).await,
        (fx.target, "group".to_string())
    );
    // plan_edges[2] is P -decomposes_to-> S2.
    assert_eq!(
        edge_tenancy(&pool, fx.plan_edges[2]).await,
        (fx.target, "group".to_string(), Some(fx.src))
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A row of a private plan owned by a third group (another person's evidence
/// on S1) would be handed to the target: the whole lineage is HELD, nothing of
/// it moves, and an `--apply` that moves the rest exits 3.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_holds_a_lineage_carrying_a_third_groups_row(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    narrowed(&pool, &fx, &dir).await;
    sqlx::query("UPDATE evidence SET owner_group_id = $2 WHERE id = $1")
        .bind(fx.ev_s1)
        .bind(fx.stranger_group)
        .execute(&pool)
        .await
        .expect("a third group's evidence");
    let before = snapshot(&pool).await;
    let m = dir.join("private.jsonl");
    let dry = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "beta"],
        fx.target,
        None,
        None,
        PRIVATE,
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        line_with(
            &dry.stdout,
            "HELD-LINEAGE\talpha\t",
            &[&fx.ev_s1.to_string()]
        ),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t1"),
        "{}",
        dry.show()
    );
    let r = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "beta"],
        fx.target,
        None,
        Some("1"),
        PRIVATE,
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert_eq!(
        tenancy(&pool, "workflows", fx.w_b0).await,
        (fx.target, "group".to_string())
    );
    for w in [fx.w_a0, fx.w_a1] {
        assert_eq!(
            tenancy(&pool, "workflows", w).await,
            (fx.src, "group".to_string())
        );
    }
    assert_eq!(
        tenancy(&pool, "evidence", fx.ev_s1).await,
        (fx.stranger_group, "group".to_string())
    );
    let rev = reverse(&pool, &m, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(snapshot(&pool).await, before);
    std::fs::remove_dir_all(&dir).ok();
}

/// Where a sealed row sits on alpha's plan.
#[derive(Clone, Copy, Debug)]
enum Seal {
    /// `claim_encryption` on the step S2.
    Claim,
    /// `evidence_encryption` on S1's evidence.
    Evidence,
    /// `edge_encryption` on the plan edge P -> S2.
    Edge,
    /// `claim_version_encryption` on a version of S2.
    ClaimVersion,
}

/// Seal one row of alpha's plan under the source's key epoch 0; returns the
/// id the hold must name and the (table, row) whose tuple must not change.
async fn seal(pool: &PgPool, fx: &Fx, how: Seal) -> (Uuid, &'static str, Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(fx.src)
    .execute(pool)
    .await
    .expect("the source's key epoch");
    match how {
        Seal::Claim => {
            sqlx::query(
                "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                               encrypted_content) \
                 VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
            )
            .bind(fx.s2)
            .bind(fx.src)
            .execute(pool)
            .await
            .expect("seal S2");
            (fx.s2, "claims", fx.s2)
        }
        Seal::Evidence => {
            sqlx::query(
                "INSERT INTO evidence_encryption (evidence_id, group_id, epoch, privacy_tier, \
                                                  encrypted_content) \
                 VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
            )
            .bind(fx.ev_s1)
            .bind(fx.src)
            .execute(pool)
            .await
            .expect("seal S1's evidence");
            (fx.ev_s1, "evidence", fx.ev_s1)
        }
        Seal::Edge => {
            let e = fx.plan_edges[2];
            sqlx::query(
                "INSERT INTO edge_encryption (edge_id, group_id, epoch, privacy_tier, \
                                              encrypted_labels) \
                 VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
            )
            .bind(e)
            .bind(fx.src)
            .execute(pool)
            .await
            .expect("seal the edge P -> S2");
            (e, "edges", e)
        }
        Seal::ClaimVersion => {
            let v: Uuid = sqlx::query_scalar(
                "INSERT INTO claim_versions (claim_id, version_number, content, truth_value) \
                 VALUES ($1, 1, 'alpha step two, version 1', 0.7) RETURNING id",
            )
            .bind(fx.s2)
            .fetch_one(pool)
            .await
            .expect("a version of S2");
            sqlx::query(
                "INSERT INTO claim_version_encryption (claim_version_id, claim_id, group_id, \
                                                       epoch, encrypted_content) \
                 VALUES ($1, $2, $3, 0, ''::bytea)",
            )
            .bind(v)
            .bind(fx.s2)
            .bind(fx.src)
            .execute(pool)
            .await
            .expect("seal S2's version");
            (fx.s2, "claims", fx.s2)
        }
    }
}

/// A sealed row on a moving plan: its ciphertext is keyed to the SOURCE, and
/// the move would not re-key it, so the target's members would get rows they
/// cannot decrypt (and the reversal would refuse it for good). The dry run
/// HOLDS the lineage and names the sealed row; nothing of alpha moves, an
/// `--apply` with the dry run's count moves beta only and exits 3, and the
/// reversal restores every row exactly.
async fn a_private_move_holds_a_sealed(pool: PgPool, how: Seal) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    narrowed(&pool, &fx, &dir).await;
    let (named, table, row) = seal(&pool, &fx, how).await;
    let private = (fx.src, "group".to_string());
    assert_eq!(tenancy(&pool, table, row).await, private, "{how:?}");
    let before = snapshot(&pool).await;
    let m = dir.join("private.jsonl");
    let dry = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "beta"],
        fx.target,
        None,
        None,
        PRIVATE,
    )
    .await;
    assert_eq!(dry.code, 0, "{how:?}: {}", dry.show());
    assert!(
        line_with(
            &dry.stdout,
            "HELD-LINEAGE\talpha\t",
            &[&named.to_string(), "sealed"]
        ),
        "{how:?}: {}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t1"),
        "{how:?}: {}",
        dry.show()
    );
    assert_eq!(snapshot(&pool).await, before, "a dry run writes nothing");
    let r = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "beta"],
        fx.target,
        None,
        Some("1"),
        PRIVATE,
    )
    .await;
    assert_eq!(r.code, 3, "{how:?}: {}", r.show());
    assert!(
        line_with(&r.stdout, "SHORTFALL\theld\talpha", &[]),
        "{how:?}: {}",
        r.show()
    );
    for w in [fx.w_a0, fx.w_a1] {
        assert_eq!(tenancy(&pool, "workflows", w).await, private, "{how:?}");
    }
    assert_eq!(tenancy(&pool, table, row).await, private, "{how:?}");
    assert_eq!(
        tenancy(&pool, "workflows", fx.w_b0).await,
        (fx.target, "group".to_string())
    );
    let rev = reverse(&pool, &m, true).await;
    assert_eq!(rev.code, 0, "{how:?}: {}", rev.show());
    assert_eq!(snapshot(&pool).await, before, "{how:?}");
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_holds_a_lineage_with_a_sealed_plan_claim(pool: PgPool) {
    a_private_move_holds_a_sealed(pool, Seal::Claim).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_holds_a_lineage_with_sealed_evidence(pool: PgPool) {
    a_private_move_holds_a_sealed(pool, Seal::Evidence).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_holds_a_lineage_with_a_sealed_plan_edge(pool: PgPool) {
    a_private_move_holds_a_sealed(pool, Seal::Edge).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_holds_a_lineage_with_a_sealed_claim_version(pool: PgPool) {
    a_private_move_holds_a_sealed(pool, Seal::ClaimVersion).await;
}

/// A row sealed under the TARGET's key after a private move cannot go back
/// to the source: the reversal refuses the whole manifest, naming the row,
/// and writes nothing. A sealed plan edge and a sealed claim version are
/// held as a sealed claim and sealed evidence are. (The version exists
/// before the move, so the run records it and only its seal is new.)
async fn a_private_move_reversal_refuses_a_row_sealed_since(pool: PgPool, how: Seal) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    narrowed(&pool, &fx, &dir).await;
    let version: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_versions (claim_id, version_number, content, truth_value) \
         VALUES ($1, 1, 'alpha step two, version 1', 0.7) RETURNING id",
    )
    .bind(fx.s2)
    .fetch_one(&pool)
    .await
    .expect("a version of S2");
    let m = dir.join("private.jsonl");
    let r = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "beta"],
        fx.target,
        None,
        Some("3"),
        PRIVATE,
    )
    .await;
    assert_eq!(r.code, 0, "{how:?}: {}", r.show());
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(fx.target)
    .execute(&pool)
    .await
    .expect("the target's key epoch");
    let named = match how {
        Seal::Edge => {
            let e = fx.plan_edges[2];
            sqlx::query(
                "INSERT INTO edge_encryption (edge_id, group_id, epoch, privacy_tier, \
                                              encrypted_labels) \
                 VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
            )
            .bind(e)
            .bind(fx.target)
            .execute(&pool)
            .await
            .expect("seal the moved edge P -> S2");
            e
        }
        Seal::ClaimVersion => {
            assert_eq!(
                tenancy(&pool, "claim_versions", version).await,
                (fx.target, "group".to_string()),
                "the version moved with S2"
            );
            sqlx::query(
                "INSERT INTO claim_version_encryption (claim_version_id, claim_id, group_id, \
                                                       epoch, encrypted_content) \
                 VALUES ($1, $2, $3, 0, ''::bytea)",
            )
            .bind(version)
            .bind(fx.s2)
            .bind(fx.target)
            .execute(&pool)
            .await
            .expect("seal S2's version");
            fx.s2
        }
        other => panic!("{other:?}: covered by the claim and evidence reversal checks"),
    };
    let sealed = snapshot(&pool).await;
    let rev = reverse(&pool, &m, true).await;
    assert_eq!(rev.code, 3, "{how:?}: {}", rev.show());
    assert!(
        rev.stdout
            .lines()
            .any(|l| l.contains(&named.to_string()) && l.contains("sealed since the run")),
        "{how:?}: {}",
        rev.show()
    );
    assert_eq!(
        snapshot(&pool).await,
        sealed,
        "a refused reversal writes nothing"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_reversal_refuses_an_edge_sealed_since(pool: PgPool) {
    a_private_move_reversal_refuses_a_row_sealed_since(pool, Seal::Edge).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_reversal_refuses_a_claim_version_sealed_since(pool: PgPool) {
    a_private_move_reversal_refuses_a_row_sealed_since(pool, Seal::ClaimVersion).await;
}

/// A private lineage `name`, one generation executing one claim, both
/// `('group', g)`, written on the maintenance pool. Returns (workflow, claim).
async fn private_lineage(pool: &PgPool, author: Uuid, g: Uuid, name: &str) -> (Uuid, Uuid) {
    let mut m = pool.acquire().await.expect("acquire");
    let w = workflow(&mut m, name, 0, None, g, "group").await;
    let c = claim(&mut m, author, g, "group", 0, &format!("{name} thesis")).await;
    edge(&mut m, (w, "workflow"), (c, "claim"), "executes").await;
    (w, c)
}

async fn make_admin(pool: &PgPool, g: Uuid, agent: Uuid) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(g)
    .bind(agent)
    .execute(pool)
    .await
    .expect("make the operator an admin");
}

/// A private move takes rows only out of an active team or community group
/// the operator administers, or out of the operator's OWN personal group:
/// another person's personal group and an operated agent's are refused as
/// `--from-group` even though the operator administers both (so the refusal
/// comes from the kind, not the admin check), and nothing is written. The
/// operator's own personal group named explicitly is accepted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_refuses_another_persons_or_an_agents_personal_group_as_source(
    pool: PgPool,
) {
    let fx = seed(&pool).await;
    let (person, person_group) = fixture::seed_human_operator(&pool, "another person").await;
    make_admin(&pool, person_group, fx.operator).await;
    let (agent, agent_group) = fixture::seed_agent_with_group(&pool, "operated agent").await;
    sqlx::query("SELECT * FROM epigraph_link_operator($1, $2)")
        .bind(agent)
        .bind(fx.operator)
        .execute(&pool)
        .await
        .expect("link the agent to the operator");
    make_admin(&pool, agent_group, fx.operator).await;
    private_lineage(&pool, person, person_group, "zeta-person").await;
    private_lineage(&pool, agent, agent_group, "zeta-agent").await;
    let dir = scratch_dir();
    let before = snapshot(&pool).await;
    for (i, (g, name)) in [(person_group, "zeta-person"), (agent_group, "zeta-agent")]
        .into_iter()
        .enumerate()
    {
        let m = dir.join(format!("m{i}.jsonl"));
        let r = run_names(
            &pool,
            &fx,
            &dir,
            &m,
            &[name],
            fx.target,
            Some(g),
            Some("1"),
            PRIVATE,
        )
        .await;
        assert_eq!(r.code, 1, "case {i}: {}", r.show());
        assert!(
            r.stderr.contains("--from-group")
                && r.stderr.contains("not the operator's own personal group"),
            "case {i}: {}",
            r.show()
        );
        assert!(!m.exists(), "case {i}");
    }
    assert_eq!(snapshot(&pool).await, before, "nothing is written");
    // The operated agent as --operator, with no --from-group: the default
    // source is the agent's own personal group, which is not a registered
    // human operator's own group, so it is refused just the same.
    make_admin(&pool, fx.target, agent).await;
    let before = snapshot(&pool).await;
    let file = names_file(&dir, &["zeta-agent"]);
    let m = dir.join("agent.jsonl");
    let (target, agent_s) = (fx.target.to_string(), agent.to_string());
    let mut args = vec![
        "reown-workflows",
        "--canonical-names-file",
        file.to_str().unwrap(),
        "--target-group",
        &target,
        "--operator",
        &agent_s,
        "--manifest-out",
        m.to_str().unwrap(),
        "--apply",
        "--confirm-count",
        "1",
        "--ruling",
        RULING,
        "--reason",
        "an operated agent moving its own group's private rows",
    ];
    args.extend(PRIVATE.iter().copied());
    let r = run_op(&pool, &args).await;
    assert_eq!(r.code, 1, "default source: {}", r.show());
    assert!(
        r.stderr.contains("not the operator's own personal group"),
        "default source: {}",
        r.show()
    );
    assert!(!m.exists());
    assert_eq!(snapshot(&pool).await, before, "nothing is written");
    // The operator's own personal group, named explicitly, is a source.
    narrowed(&pool, &fx, &dir).await;
    let m = dir.join("own.jsonl");
    let dry = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "beta"],
        fx.target,
        Some(fx.src),
        None,
        PRIVATE,
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t3"),
        "{}",
        dry.show()
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// The personal-source override: `--override-personal-source <owner>`
// ─────────────────────────────────────────────────────────────────────────────

const OVERRIDE_REASON: &str = "the owner asked for these plans to move into the team";

async fn member(pool: &PgPool, g: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(g)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

/// One `reown-workflows` run under `--override-personal-source`.
#[derive(Clone, Copy)]
struct Ov<'a> {
    names: &'a [&'a str],
    /// `--from-group`; `None` omits it.
    from: Option<Uuid>,
    owner: Uuid,
    target: Uuid,
    operator: Uuid,
    /// `--apply --confirm-count <n>`; `None` is a dry run.
    confirm: Option<&'a str>,
    /// `--ruling` and `--reason`.
    ruling: bool,
    /// The visibility flags (`PRIVATE` for a private move).
    mode: &'a [&'a str],
}

impl<'a> Ov<'a> {
    fn new(fx: &Fx, names: &'a [&'a str], from: Uuid, owner: Uuid) -> Self {
        Self {
            names,
            from: Some(from),
            owner,
            target: fx.target,
            operator: fx.operator,
            confirm: None,
            ruling: true,
            mode: PRIVATE,
        }
    }
}

async fn ov_run(pool: &PgPool, dir: &Path, manifest: &Path, o: &Ov<'_>) -> Run {
    let file = names_file(dir, o.names);
    let (target, operator, owner) = (
        o.target.to_string(),
        o.operator.to_string(),
        o.owner.to_string(),
    );
    let from = o.from.map(|g| g.to_string());
    let mut args = vec![
        "reown-workflows",
        "--canonical-names-file",
        file.to_str().unwrap(),
        "--target-group",
        &target,
        "--operator",
        &operator,
        "--override-personal-source",
        &owner,
        "--manifest-out",
        manifest.to_str().unwrap(),
    ];
    if let Some(g) = from.as_deref() {
        args.extend(["--from-group", g]);
    }
    if o.ruling {
        args.extend(["--ruling", RULING, "--reason", OVERRIDE_REASON]);
    }
    if let Some(n) = o.confirm {
        args.extend(["--apply", "--confirm-count", n]);
    }
    args.extend(o.mode.iter().copied());
    run_op(pool, &args).await
}

/// `o` is refused, as a dry run and as an `--apply`: exit `code`, `needle`
/// in stderr, no manifest, and nothing written.
async fn ov_refused(pool: &PgPool, dir: &Path, o: &Ov<'_>, code: i32, needle: &str, case: &str) {
    let before = snapshot(pool).await;
    for confirm in [None, Some("1")] {
        let m = dir.join(format!("refused-{}.jsonl", Uuid::new_v4()));
        let r = ov_run(pool, dir, &m, &Ov { confirm, ..*o }).await;
        assert_eq!(r.code, code, "{case} {confirm:?}: {}", r.show());
        assert!(
            r.stderr.contains(needle),
            "{case} {confirm:?}: {}",
            r.show()
        );
        assert!(!m.exists(), "{case} {confirm:?}: a manifest was written");
    }
    assert_eq!(snapshot(pool).await, before, "{case}: nothing is written");
}

/// Two generations of one private lineage (`omega`) and a second lineage
/// (`omicron`), all `('group', g)` and authored by `author`. Returns the
/// workflow ids, the claim ids and omega's claim-to-claim plan edge.
async fn owner_lineages(pool: &PgPool, author: Uuid, g: Uuid) -> (Vec<Uuid>, Vec<Uuid>, Uuid) {
    let mut m = pool.acquire().await.expect("acquire");
    let w0 = workflow(&mut m, "omega", 0, None, g, "group").await;
    let w1 = workflow(&mut m, "omega", 1, Some(w0), g, "group").await;
    let c0 = claim(&mut m, author, g, "group", 0, "omega thesis").await;
    let c1 = claim(&mut m, author, g, "group", 2, "omega step").await;
    for w in [w0, w1] {
        edge(&mut m, (w, "workflow"), (c0, "claim"), "executes").await;
        edge(&mut m, (w, "workflow"), (c1, "claim"), "executes").await;
    }
    let e = edge(&mut m, (c1, "claim"), (c0, "claim"), "supports").await;
    drop(m);
    let (w2, c2) = private_lineage(pool, author, g, "omicron").await;
    (vec![w0, w1, w2], vec![c0, c1, c2], e)
}

/// With the flag, the source must be the NAMED owner's own personal group:
/// another registered human named for a person's group, an operated agent
/// named for its own group (no registered human operator, so its group is
/// never admitted), and a team group named as the source are each refused
/// with exit 1, no manifest and nothing written, although every owner named
/// is a member of the target and the operator administers none of the
/// sources. (Without the flag a person's group is refused by
/// `a_private_move_refuses_another_persons_or_an_agents_personal_group_as_source`.)
#[sqlx::test(migrations = "../../migrations")]
async fn an_override_refuses_a_source_that_is_not_the_named_owners_personal_group(pool: PgPool) {
    let fx = seed(&pool).await;
    let (person, person_group) = fixture::seed_human_operator(&pool, "the owner").await;
    let (other, _) = fixture::seed_human_operator(&pool, "another person").await;
    let (agent, agent_group) = fixture::seed_agent_with_group(&pool, "operated agent").await;
    sqlx::query("SELECT * FROM epigraph_link_operator($1, $2)")
        .bind(agent)
        .bind(fx.operator)
        .execute(&pool)
        .await
        .expect("link the agent to the operator");
    for a in [person, other, agent] {
        member(&pool, fx.target, a, "writer").await;
    }
    let a_team = team_group(&pool, "the owner's other team", person, "admin").await;
    private_lineage(&pool, person, person_group, "zeta-person").await;
    private_lineage(&pool, agent, agent_group, "zeta-agent").await;
    private_lineage(&pool, person, a_team, "zeta-team").await;
    let dir = scratch_dir();
    let names = ["zeta-person"];
    ov_refused(
        &pool,
        &dir,
        &Ov::new(&fx, &names, person_group, other),
        1,
        "is not the own personal group of --override-personal-source",
        "another person named",
    )
    .await;
    let names = ["zeta-agent"];
    ov_refused(
        &pool,
        &dir,
        &Ov::new(&fx, &names, agent_group, agent),
        1,
        "is not a registered human operator",
        "an operated agent's own group",
    )
    .await;
    let names = ["zeta-team"];
    ov_refused(
        &pool,
        &dir,
        &Ov::new(&fx, &names, a_team, person),
        1,
        "not a personal group",
        "a team as the source",
    )
    .await;
    std::fs::remove_dir_all(&dir).ok();
}

/// The owner must hold a LIVE membership of the target, so that the owner
/// keeps reading what moves: refused with no membership, accepted (a dry run
/// listing the plan) once the owner is a writer, refused again once that
/// membership is revoked.
#[sqlx::test(migrations = "../../migrations")]
async fn an_override_refuses_an_owner_who_is_not_a_live_member_of_the_target(pool: PgPool) {
    let fx = seed(&pool).await;
    let (person, person_group) = fixture::seed_human_operator(&pool, "the owner").await;
    private_lineage(&pool, person, person_group, "zeta-person").await;
    let dir = scratch_dir();
    let names = ["zeta-person"];
    let o = Ov::new(&fx, &names, person_group, person);
    let needle = "is not a live member of --target-group";
    ov_refused(&pool, &dir, &o, 1, needle, "no membership").await;
    member(&pool, fx.target, person, "writer").await;
    let m = dir.join("member.jsonl");
    let dry = ov_run(&pool, &dir, &m, &o).await;
    assert_eq!(dry.code, 0, "a member: {}", dry.show());
    assert!(
        dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t1"),
        "{}",
        dry.show()
    );
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(fx.target)
    .bind(person)
    .execute(&pool)
    .await
    .expect("revoke the owner's membership");
    ov_refused(&pool, &dir, &o, 1, needle, "a revoked membership").await;
    std::fs::remove_dir_all(&dir).ok();
}

/// The owner's personal group must be ACTIVE: a suspended one is refused with
/// nothing written, and the same run is accepted once it is active again.
#[sqlx::test(migrations = "../../migrations")]
async fn an_override_refuses_a_source_group_that_is_not_active(pool: PgPool) {
    let fx = seed(&pool).await;
    let (person, person_group) = fixture::seed_human_operator(&pool, "the owner").await;
    member(&pool, fx.target, person, "writer").await;
    private_lineage(&pool, person, person_group, "zeta-person").await;
    let status = |s: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query("UPDATE groups SET status = $2 WHERE id = $1")
                .bind(person_group)
                .bind(s)
                .execute(&pool)
                .await
                .expect("set the group's status");
        }
    };
    let dir = scratch_dir();
    let names = ["zeta-person"];
    let o = Ov::new(&fx, &names, person_group, person);
    status("suspended").await;
    ov_refused(
        &pool,
        &dir,
        &o,
        1,
        "has status \"suspended\", not active",
        "a suspended source",
    )
    .await;
    status("active").await;
    let dry = ov_run(&pool, &dir, &dir.join("active.jsonl"), &o).await;
    assert_eq!(dry.code, 0, "the control: {}", dry.show());
    std::fs::remove_dir_all(&dir).ok();
}

/// A source member's standing in the target is what a session of that member
/// reads by: a role binding of the target counts like a direct membership, the
/// stronger of the two is named, and a revoked membership counts for nothing.
/// The dry run and the audit row say the same.
#[sqlx::test(migrations = "../../migrations")]
async fn an_override_counts_a_members_role_in_the_target_and_not_a_revoked_membership(
    pool: PgPool,
) {
    let fx = seed(&pool).await;
    let (person, person_group) = fixture::seed_human_operator(&pool, "the owner").await;
    member(&pool, fx.target, person, "writer").await;
    private_lineage(&pool, person, person_group, "zeta-person").await;
    let (by_role, _) = fixture::seed_human_operator(&pool, "holds the target's role").await;
    let (both, _) = fixture::seed_human_operator(&pool, "holds the role, reads directly").await;
    let (revoked, _) = fixture::seed_human_operator(&pool, "left the target").await;
    let (gone, _) = fixture::seed_human_operator(&pool, "left the source").await;
    for a in [by_role, both, revoked, gone] {
        member(&pool, person_group, a, "reader").await;
    }
    member(&pool, fx.target, both, "reader").await;
    member(&pool, fx.target, revoked, "writer").await;
    for (g, a) in [(fx.target, revoked), (person_group, gone)] {
        sqlx::query(
            "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
        )
        .bind(g)
        .bind(a)
        .execute(&pool)
        .await
        .expect("revoke a membership");
    }
    let mut c = pool.acquire().await.expect("acquire");
    sqlx::query("SET SESSION AUTHORIZATION epigraph_maintenance")
        .execute(&mut *c)
        .await
        .expect("act as maintenance");
    let _: Uuid = sqlx::query_scalar(
        "SELECT public.epigraph_define_group_role('role:probe', 'synthetic', $1, 'writer', \
                false, 'probe')",
    )
    .bind(fx.target)
    .fetch_one(&mut *c)
    .await
    .expect("bind a role to the target");
    for a in [by_role, both] {
        let _: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_grant_role('role:probe', $1, now() - interval '5 s', NULL, \
                    NULL, 'probe')",
        )
        .bind(a)
        .fetch_one(&mut *c)
        .await
        .expect("grant the role");
    }
    sqlx::query("RESET SESSION AUTHORIZATION")
        .execute(&mut *c)
        .await
        .expect("back to the test login");
    drop(c);

    let dir = scratch_dir();
    let m = dir.join("roles.jsonl");
    let names = ["zeta-person"];
    let o = Ov::new(&fx, &names, person_group, person);
    let want = [
        (person, "admin", Some("writer")),
        (by_role, "reader", Some("writer")),
        (both, "reader", Some("writer")),
        (revoked, "reader", None),
    ];
    for confirm in [None, Some("1")] {
        let r = ov_run(&pool, &dir, &m, &Ov { confirm, ..o }).await;
        assert_eq!(r.code, 0, "{confirm:?}: {}", r.show());
        for (agent, role, in_target) in want {
            let standing = in_target.unwrap_or("NONE");
            let reads = if in_target.is_some() {
                "keeps read"
            } else {
                "LOSES READ"
            };
            assert!(
                line_with(
                    &r.stdout,
                    "SOURCE-MEMBER\t",
                    &[
                        &agent.to_string(),
                        &format!("\t{role}\t{standing}\t"),
                        reads
                    ]
                ),
                "{confirm:?} {agent} {standing}: {}",
                r.show()
            );
        }
        assert_eq!(
            r.stdout.matches("SOURCE-MEMBER\t").count(),
            want.len(),
            "live members only: {}",
            r.show()
        );
    }
    let d = audit_details(&pool, "operator.workflows_reowned").await;
    let members = d["override"]["source_members"].as_array().expect("members");
    assert_eq!(members.len(), want.len(), "{d}");
    for (agent, _, in_target) in want {
        let row = members
            .iter()
            .find(|x| x["agent_id"] == agent.to_string())
            .unwrap_or_else(|| panic!("{agent}: {d}"));
        assert_eq!(row["target_role"].as_str(), in_target, "{agent}: {d}");
        let v = epigraph_db::visibility::Viewer::resolve(&pool, agent)
            .await
            .expect("the member's viewer");
        assert_eq!(
            v.group_bind().is_some_and(|g| g.contains(&fx.target)),
            in_target.is_some(),
            "{agent}: the report is what the member's session reads"
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// Every other shape is refused before anything is written: the flag with
/// the public act (`--from-visibility public`, explicit or by default);
/// without `--ruling`/`--reason` even on a dry run; without `--from-group`;
/// naming the operator; into a target that is not a team (the operator's own
/// personal group, which a plain private move accepts); into a team the
/// operator only writes; and run by an operator who is no registered human
/// operator (an operated agent that administers the target).
#[sqlx::test(migrations = "../../migrations")]
async fn an_override_refuses_public_input_and_every_other_shape(pool: PgPool) {
    let fx = seed(&pool).await;
    let (person, person_group) = fixture::seed_human_operator(&pool, "the owner").await;
    for g in [fx.target, fx.src, fx.not_admin_team] {
        member(&pool, g, person, "writer").await;
    }
    let (agent, _) = fixture::seed_agent_with_group(&pool, "operated agent").await;
    sqlx::query("SELECT * FROM epigraph_link_operator($1, $2)")
        .bind(agent)
        .bind(fx.operator)
        .execute(&pool)
        .await
        .expect("link the agent to the operator");
    member(&pool, fx.target, agent, "admin").await;
    private_lineage(&pool, person, person_group, "zeta-person").await;
    let dir = scratch_dir();
    let names = ["zeta-person"];
    let base = Ov::new(&fx, &names, person_group, person);
    let public: &[&str] = &["--from-visibility", "public", "--visibility", "group"];
    let needs_private =
        "--override-personal-source needs --from-visibility group --visibility group";
    let cases: Vec<(Ov<'_>, i32, &str, &str)> = vec![
        (
            Ov {
                mode: public,
                ..base
            },
            1,
            needs_private,
            "--from-visibility public",
        ),
        (
            Ov {
                mode: GROUP,
                ..base
            },
            1,
            needs_private,
            "the public act by default",
        ),
        (Ov { mode: &[], ..base }, 1, needs_private, "a keep move"),
        (
            Ov {
                ruling: false,
                ..base
            },
            1,
            "requires a non-empty --ruling and --reason",
            "no ruling",
        ),
        (
            Ov { from: None, ..base },
            2,
            "--from-group",
            "no --from-group",
        ),
        (
            Ov {
                owner: fx.operator,
                ..base
            },
            1,
            "names the operator",
            "the operator as owner",
        ),
        (
            Ov {
                target: fx.src,
                ..base
            },
            1,
            "not a team group",
            "the operator's own personal group as target",
        ),
        (
            Ov {
                target: fx.not_admin_team,
                ..base
            },
            1,
            "is not a live admin of --target-group",
            "a team the operator only writes",
        ),
        (
            Ov {
                operator: agent,
                ..base
            },
            1,
            "is not a registered human operator",
            "an operated agent as operator",
        ),
    ];
    for (o, code, needle, case) in &cases {
        ov_refused(&pool, &dir, o, *code, needle, case).await;
    }
    // The control: the same base run is accepted.
    let m = dir.join("control.jsonl");
    let dry = ov_run(&pool, &dir, &m, &base).await;
    assert_eq!(dry.code, 0, "control: {}", dry.show());
    std::fs::remove_dir_all(&dir).ok();
}

/// A member-requested move under the override, end to end. The owner's own
/// personal group holds two private lineages (omega: two generations, two
/// plan claims and a plan edge; omicron: one) and a second live member that
/// is not in the target; the operator does not administer that group. The
/// dry run writes nothing and lists the plan, the override and every source
/// member, naming the one that loses read. The apply moves every generation,
/// plan claim and plan edge from ('group', owner's group) to ('group',
/// team), keeps each claim's author, is read by exactly the team, and
/// records the override in the manifest header and the audit row. The
/// reversal (dry, then applied) restores every row exactly and records the
/// override too.
#[sqlx::test(migrations = "../../migrations")]
async fn an_override_moves_the_owners_private_lineages_into_the_team_and_reverses_exactly(
    pool: PgPool,
) {
    let fx = seed(&pool).await;
    let (person, person_group) = fixture::seed_human_operator(&pool, "the owner").await;
    let (session, _) = fixture::seed_agent_with_group(&pool, "the owner's session").await;
    member(&pool, person_group, session, "writer").await;
    member(&pool, fx.target, person, "writer").await;
    let (wfs, claims, plan_edge) = owner_lineages(&pool, person, person_group).await;
    let dir = scratch_dir();
    let names = ["omega", "omicron"];
    let o = Ov::new(&fx, &names, person_group, person);
    let before = snapshot(&pool).await;
    let epoch_before = epoch(&pool).await;

    let m = dir.join("override-1.jsonl");
    let dry = ov_run(&pool, &dir, &m, &o).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(dry.stdout.contains("act=PRIVATE-MOVE"), "{}", dry.show());
    assert!(
        dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t3"),
        "{}",
        dry.show()
    );
    assert!(
        line_with(
            &dry.stdout,
            "OVERRIDE-PERSONAL-SOURCE\t",
            &[
                &format!("owner={person}"),
                &format!("source_group={person_group}")
            ]
        ),
        "{}",
        dry.show()
    );
    assert!(
        line_with(
            &dry.stdout,
            "SOURCE-MEMBER\t",
            &[&person.to_string(), "\tadmin\twriter\t", "keeps read"]
        ),
        "the owner keeps read: {}",
        dry.show()
    );
    assert!(
        line_with(
            &dry.stdout,
            "SOURCE-MEMBER\t",
            &[&session.to_string(), "\twriter\tNONE\t", "LOSES READ"]
        ),
        "the member outside the target is named: {}",
        dry.show()
    );
    assert_eq!(
        dry.stdout.matches("SOURCE-MEMBER\t").count(),
        2,
        "every live member, once: {}",
        dry.show()
    );
    assert_eq!(snapshot(&pool).await, before, "a dry run wrote");
    assert!(!m.exists());

    let r = ov_run(
        &pool,
        &dir,
        &m,
        &Ov {
            confirm: Some("3"),
            ..o
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let in_target = (fx.target, "group".to_string());
    for w in &wfs {
        assert_eq!(tenancy(&pool, "workflows", *w).await, in_target, "wf {w}");
    }
    for c in &claims {
        assert_eq!(tenancy(&pool, "claims", *c).await, in_target, "claim {c}");
        let author: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
            .bind(c)
            .fetch_one(&pool)
            .await
            .expect("author");
        assert_eq!(author, person, "the author is kept");
    }
    assert_eq!(edge_tenancy(&pool, plan_edge).await.0, fx.target);
    assert_eq!(epoch(&pool).await, epoch_before, "nothing public narrowed");
    assert_eq!(
        reads_as(&pool, &[fx.target], "claims", &claims).await,
        sorted(claims.clone())
    );
    assert_eq!(
        reads_as(&pool, &[fx.target], "workflows", &wfs).await,
        sorted(wfs.clone())
    );
    assert!(reads_as(&pool, &[person_group], "claims", &claims)
        .await
        .is_empty());
    assert!(reads_as(&pool, &[person_group], "workflows", &wfs)
        .await
        .is_empty());

    let body = std::fs::read_to_string(&m).expect("manifest");
    let header: serde_json::Value =
        serde_json::from_str(body.lines().next().unwrap()).expect("header");
    assert_eq!(header["override_personal_source"], person.to_string());
    assert_eq!(header["source_group_id"], person_group.to_string());
    assert_eq!(header["from_visibility"], "group");
    let d = audit_details(&pool, "operator.workflows_reowned").await;
    assert_eq!(d["override_personal_source"], person.to_string());
    assert_eq!(d["override"]["owner"], person.to_string());
    assert_eq!(d["override"]["source_group_id"], person_group.to_string());
    assert_eq!(d["source_group_id"], person_group.to_string());
    assert_eq!(d["ruling"], RULING);
    let members = d["override"]["source_members"].as_array().expect("members");
    assert_eq!(members.len(), 2, "{d}");
    assert!(
        members
            .iter()
            .any(|x| x["agent_id"] == session.to_string() && x["target_role"].is_null()),
        "{d}"
    );

    let dry_rev = reverse(&pool, &m, false).await;
    assert_eq!(dry_rev.code, 0, "{}", dry_rev.show());
    for w in &wfs {
        assert_eq!(
            tenancy(&pool, "workflows", *w).await,
            in_target,
            "a dry reversal wrote"
        );
    }
    let rev = reverse(&pool, &m, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        snapshot(&pool).await,
        before,
        "the reversal did not restore every row: {}",
        rev.show()
    );
    let rd = audit_details(&pool, "operator.workflows_reown_reversed").await;
    assert_eq!(rd["override_personal_source"], person.to_string());
    assert_eq!(
        security_events(&pool, "operator.workflows_reowned").await,
        1
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The hand-off rule lets a private row change hands only when the SOURCE (or
/// the target) owns it. A third group's private claim K with an edge to the
/// moving step S1: the edge is K's group's, co-owned by the source, and the
/// move would make it (K's group, co-owner target), a tuple that still
/// requires every group the old one did with the source replaced by the
/// target. Only the source-owner guard holds it, since the owner is K's group:
/// the lineage is HELD naming the edge, and the edge is untouched.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_holds_a_third_groups_edge_even_when_its_image_is_kept(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    narrowed(&pool, &fx, &dir).await;
    let e = {
        let mut m = pool.acquire().await.expect("acquire");
        let k = claim(
            &mut m,
            fx.operator,
            fx.stranger_group,
            "group",
            0,
            "a third group's note",
        )
        .await;
        edge(&mut m, (k, "claim"), (fx.s1, "claim"), "supports").await
    };
    let prior = (fx.stranger_group, "group".to_string(), Some(fx.src));
    assert_eq!(edge_tenancy(&pool, e).await, prior, "the trigger's meet");
    let before = snapshot(&pool).await;
    let m = dir.join("private.jsonl");
    let dry = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "beta"],
        fx.target,
        None,
        None,
        PRIVATE,
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        line_with(&dry.stdout, "HELD-LINEAGE\talpha\t", &[&e.to_string()]),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t1"),
        "{}",
        dry.show()
    );
    let r = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "beta"],
        fx.target,
        None,
        Some("1"),
        PRIVATE,
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert_eq!(edge_tenancy(&pool, e).await, prior);
    for w in [fx.w_a0, fx.w_a1] {
        assert_eq!(
            tenancy(&pool, "workflows", w).await,
            (fx.src, "group".to_string())
        );
    }
    let rev = reverse(&pool, &m, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(snapshot(&pool).await, before);
    std::fs::remove_dir_all(&dir).ok();
}

/// Public input is reown-workflows' public act, never a private move's: a
/// public lineage is HELD (`public`), and so is a private lineage whose
/// unshared plan claim is public (the plan would split). Nothing is written,
/// and an `--apply` with the dry run's count exits 3 on the claim hold.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_refuses_public_input(pool: PgPool) {
    let fx = seed(&pool).await;
    let pubc = {
        let mut m = pool.acquire().await.expect("acquire");
        let w = workflow(&mut m, "zeta", 0, None, fx.src, "group").await;
        let c = claim(&mut m, fx.operator, fx.src, "public", 0, "zeta thesis").await;
        edge(&mut m, (w, "workflow"), (c, "claim"), "executes").await;
        c
    };
    let dir = scratch_dir();
    let before = snapshot(&pool).await;
    let m = dir.join("private.jsonl");
    let dry = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "zeta"],
        fx.target,
        None,
        None,
        PRIVATE,
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        line_with(&dry.stdout, "HELD-LINEAGE\talpha\t", &["public"]),
        "{}",
        dry.show()
    );
    assert!(
        line_with(
            &dry.stdout,
            "HELD-LINEAGE\tzeta\t",
            &[&pubc.to_string(), "public"]
        ),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t0"),
        "{}",
        dry.show()
    );
    let r = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "zeta"],
        fx.target,
        None,
        Some("0"),
        PRIVATE,
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert_eq!(snapshot(&pool).await, before, "nothing is written");
    assert!(!m.exists());
    std::fs::remove_dir_all(&dir).ok();
}

/// `--confirm-count` must repeat the dry run's count: a mismatch is refused
/// before any write, with no manifest and no audit row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_refuses_a_confirm_count_mismatch(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    narrowed(&pool, &fx, &dir).await;
    let before = snapshot(&pool).await;
    let audits = security_events(&pool, "operator.workflows_reowned").await;
    let m = dir.join("private.jsonl");
    let r = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "beta"],
        fx.target,
        None,
        Some("2"),
        PRIVATE,
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("does not match"), "{}", r.show());
    assert_eq!(snapshot(&pool).await, before);
    assert!(!m.exists());
    assert_eq!(
        security_events(&pool, "operator.workflows_reowned").await,
        audits
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The targets and flags a private move refuses before writing: another
/// person's personal group (even administered by the operator), a team the
/// operator only writes, the source itself, and the flag combinations that do
/// not describe a private move.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_refuses_bad_targets_and_flags(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    narrowed(&pool, &fx, &dir).await;
    let before = snapshot(&pool).await;
    let catch_up: Vec<&str> = PRIVATE.iter().copied().chain(["--catch-up"]).collect();
    let cases: Vec<(Uuid, &[&str], &str)> = vec![
        (
            fx.stranger_group,
            PRIVATE,
            "not the operator's own personal group",
        ),
        (fx.not_admin_team, PRIVATE, "not a live admin"),
        (fx.src, PRIVATE, "moves between two groups"),
        (
            fx.target,
            &["--from-visibility", "group"],
            "--from-visibility group needs --visibility group",
        ),
        (fx.target, &catch_up, "--catch-up"),
        (
            fx.target,
            &["--from-visibility", "private", "--visibility", "group"],
            "--from-visibility must be public or group",
        ),
    ];
    for (i, (target, extra, needle)) in cases.into_iter().enumerate() {
        let m = dir.join(format!("m{i}.jsonl"));
        let r = run_names(
            &pool,
            &fx,
            &dir,
            &m,
            &["alpha"],
            target,
            None,
            Some("2"),
            extra,
        )
        .await;
        assert_eq!(r.code, 1, "case {i}: {}", r.show());
        assert!(r.stderr.contains(needle), "case {i}: {}", r.show());
        assert!(!m.exists());
    }
    assert_eq!(snapshot(&pool).await, before);
    std::fs::remove_dir_all(&dir).ok();
}

/// An edge from a plan claim to a frame that is private to the SOURCE and
/// does not move: the cascade counts the frame as public, so moving the step
/// would put the edge in the target while it names a frame the target's
/// members cannot read. The lineage is HELD (the edge is named) and nothing
/// of it moves. A PUBLIC frame contributes nothing, so its edge moves with
/// the plan.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_move_holds_a_lineage_with_an_edge_to_a_private_node_that_stays(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    narrowed(&pool, &fx, &dir).await;
    let frame = |owner: Uuid, visibility: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO frames (name, hypotheses, owner_group_id, visibility) \
                 VALUES ('frame-' || gen_random_uuid()::text, ARRAY['a','b'], $1, $2) \
                 RETURNING id",
            )
            .bind(owner)
            .bind(visibility)
            .fetch_one(&pool)
            .await
            .expect("seed frame")
        }
    };
    let link = |a: Uuid, f: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
                 VALUES ($1, 'claim', $2, 'frame', 'relates_to') RETURNING id",
            )
            .bind(a)
            .bind(f)
            .fetch_one(&pool)
            .await
            .expect("seed claim -> frame edge")
        }
    };
    let private_frame = frame(fx.src, "group").await;
    let public_frame = frame(WORLD, "public").await;
    let e_private = link(fx.s1, private_frame).await;
    let e_public = link(fx.tb, public_frame).await;
    let before = snapshot(&pool).await;
    let m = dir.join("private.jsonl");
    let dry = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "beta"],
        fx.target,
        None,
        None,
        PRIVATE,
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        line_with(
            &dry.stdout,
            "HELD-LINEAGE\talpha\t",
            &[&e_private.to_string(), "group-private node"]
        ),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t1"),
        "{}",
        dry.show()
    );
    assert_eq!(snapshot(&pool).await, before);
    let r = run_names(
        &pool,
        &fx,
        &dir,
        &m,
        &["alpha", "beta"],
        fx.target,
        None,
        Some("1"),
        PRIVATE,
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert_eq!(
        tenancy(&pool, "claims", fx.s1).await,
        (fx.src, "group".to_string())
    );
    assert_eq!(
        edge_tenancy(&pool, e_private).await,
        (fx.src, "group".to_string(), None)
    );
    assert_eq!(
        edge_tenancy(&pool, e_public).await,
        (fx.target, "group".to_string(), None),
        "beta's edge to a public frame moves with beta"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The operator sequence for legacy claims a team holds (operator ruling,
/// 2026-11-12): alpha's thesis supersedes a legacy flat workflow claim L that
/// is group-private in a science team. Narrowing alpha in place in the
/// operator's personal group would hand the team's private edge to the
/// operator's group, so the narrowing HOLDS alpha (exit 3). `regroup-claims`
/// moves L into the operator's OWN personal group; the same narrowing then
/// takes alpha whole, and the edge ends private to the operator's group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_legacy_claim_regrouped_into_the_personal_group_lets_its_superseder_narrow(pool: PgPool) {
    let fx = seed(&pool).await;
    let science = team_group(&pool, "science team", fx.operator, "admin").await;
    let (legacy, e_sup) = {
        let mut m = pool.acquire().await.expect("acquire");
        let l = claim(
            &mut m,
            fx.operator,
            science,
            "group",
            0,
            "a legacy flat workflow",
        )
        .await;
        let e = edge(&mut m, (fx.t, "claim"), (l, "claim"), "supersedes").await;
        (l, e)
    };
    assert_eq!(
        edge_tenancy(&pool, e_sup).await,
        (science, "group".to_string(), None)
    );
    let dir = scratch_dir();
    let held = run_names(
        &pool,
        &fx,
        &dir,
        &dir.join("narrow-held.jsonl"),
        &["alpha"],
        fx.src,
        None,
        Some("0"),
        GROUP,
    )
    .await;
    assert_eq!(held.code, 3, "{}", held.show());
    assert!(
        line_with(&held.stdout, "HELD-LINEAGE\talpha\t", &[&e_sup.to_string()]),
        "{}",
        held.show()
    );

    let ids = dir.join("legacy.txt");
    std::fs::write(&ids, format!("{legacy}\n")).expect("ids file");
    let (science_s, src_s, op_s) = (
        science.to_string(),
        fx.src.to_string(),
        fx.operator.to_string(),
    );
    let regroup_manifest = dir.join("regroup.jsonl");
    let rg = run_op(
        &pool,
        &[
            "regroup-claims",
            "--claims-file",
            ids.to_str().unwrap(),
            "--source-group",
            &science_s,
            "--target-group",
            &src_s,
            "--operator",
            &op_s,
            "--manifest-out",
            regroup_manifest.to_str().unwrap(),
            "--apply",
            "--confirm-count",
            "1",
            "--ruling",
            RULING,
            "--reason",
            "the legacy claims go private to the operator",
        ],
    )
    .await;
    assert_eq!(rg.code, 0, "{}", rg.show());
    assert_eq!(
        tenancy(&pool, "claims", legacy).await,
        (fx.src, "group".to_string())
    );

    let narrow = run_names(
        &pool,
        &fx,
        &dir,
        &dir.join("narrow.jsonl"),
        &["alpha"],
        fx.src,
        None,
        Some("2"),
        GROUP,
    )
    .await;
    assert_eq!(narrow.code, 0, "{}", narrow.show());
    for w in [fx.w_a0, fx.w_a1] {
        assert_eq!(
            tenancy(&pool, "workflows", w).await,
            (fx.src, "group".to_string())
        );
    }
    assert_eq!(
        edge_tenancy(&pool, e_sup).await,
        (fx.src, "group".to_string(), None)
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// Migration 363: outcome reports follow their plan; reporter-owned rows stay
// ─────────────────────────────────────────────────────────────────────────────

/// One outcome report on `workflow`, written on the harness: it takes the
/// plan's pair (363's stamp) and is plan-tenanted.
async fn plan_report(pool: &PgPool, workflow: Uuid, details: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO workflow_outcome_reports (workflow_id, success, outcome_details, result) \
         VALUES ($1, true, $2, '{}'::jsonb) RETURNING id",
    )
    .bind(workflow)
    .bind(details)
    .fetch_one(pool)
    .await
    .expect("a plan-tenanted report")
}

/// A reader with its own group and no authority over `workflow` reports on
/// it: one reporter-owned run (naming `step`) and one reporter-owned report,
/// both stamped by 363's triggers from the reporter's session. Returns
/// `(run, report, the reporter's group)`.
async fn outsider_report(pool: &PgPool, workflow: Uuid, step: Uuid) -> (Uuid, Uuid, Uuid) {
    let (agent, group) = fixture::seed_agent_with_group(pool, "outsider reporter").await;
    let mut conn = stamped(pool, agent).await;
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO behavioral_executions \
             (workflow_id, goal_text, success, step_claim_id, reporter_owned) \
         VALUES ($1, 'the outsider''s private goal', true, $2, true) RETURNING id",
    )
    .bind(workflow)
    .bind(step)
    .fetch_one(&mut *conn)
    .await
    .expect("a reporter-owned run");
    let report: Uuid = sqlx::query_scalar(
        "INSERT INTO workflow_outcome_reports \
             (workflow_id, success, outcome_details, result, reporter_owned) \
         VALUES ($1, true, 'the outsider''s private details', '{}'::jsonb, true) RETURNING id",
    )
    .bind(workflow)
    .fetch_one(&mut *conn)
    .await
    .expect("a reporter-owned report");
    unstamp(&mut conn).await;
    let owned = (group, "group".to_string());
    assert_eq!(
        tenancy(pool, "behavioral_executions", run).await,
        owned,
        "PREMISE"
    );
    assert_eq!(
        tenancy(pool, "workflow_outcome_reports", report).await,
        owned,
        "PREMISE"
    );
    (run, report, group)
}

/// Migration 363 (backlog 1b2a760b): a plan-tenanted outcome report follows
/// its generation, so the batch's census must account for 363's follow and
/// check it. An in-place narrowing and a move each re-stamp the report with
/// the plan and exit 0, and the reversal puts it back. Before the census
/// counted reports, both batches rolled back (exit 2) on the report row 363's
/// follow trigger updated.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_tenanted_outcome_report_follows_a_narrowing_and_its_reversal(pool: PgPool) {
    let fx = seed(&pool).await;
    let report = plan_report(&pool, fx.w_a0, "alpha's report").await;
    let before = tenancy(&pool, "workflow_outcome_reports", report).await;
    assert_eq!(
        before,
        tenancy(&pool, "workflows", fx.w_a0).await,
        "PREMISE"
    );

    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let r = reown_run(&pool, &fx, &dir, &manifest, fx.src, Some("3"), GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        tenancy(&pool, "workflow_outcome_reports", report).await,
        (fx.src, "group".to_string()),
        "the report narrows with its generation"
    );
    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        tenancy(&pool, "workflow_outcome_reports", report).await,
        before,
        "the reversal restores the report with its generation"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The move twin: a move re-owns the generation, and the plan-tenanted
/// report's owner follows it (363's follow passes the owner-immutable guard on
/// the maintenance path), counted by the census, and comes back on reversal.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_tenanted_outcome_report_follows_a_move_and_its_reversal(pool: PgPool) {
    let fx = seed(&pool).await;
    let report = plan_report(&pool, fx.w_a0, "alpha's report").await;
    let before = tenancy(&pool, "workflow_outcome_reports", report).await;

    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let r = apply(&pool, &fx, &dir, &manifest).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        tenancy(&pool, "workflow_outcome_reports", report).await,
        (fx.target, "public".to_string()),
        "the report moves with its generation"
    );
    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        tenancy(&pool, "workflow_outcome_reports", report).await,
        before
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A run and a report from a reporter WITHOUT authority over the plan are
/// that reporter's group's (migration 363) and never follow the plan. A
/// narrowing must neither count them as following (dry run and audit) nor
/// fail its batch because they do not carry the plan's pair: the dry run
/// names them as `REPORTER-OWNED`, the apply and its reversal exit 0, and
/// both rows stay exactly where they were.
#[sqlx::test(migrations = "../../migrations")]
async fn reporter_owned_rows_stay_with_their_reporter_through_a_narrowing(pool: PgPool) {
    let fx = seed(&pool).await;
    let own = recorded_run(&pool, fx.w_a0, fx.s2, "alpha's own run").await;
    let (run, report, group) = outsider_report(&pool, fx.w_a0, fx.s2).await;
    let owned = (group, "group".to_string());

    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let dry = reown_run(&pool, &fx, &dir, &manifest, fx.src, None, GROUP).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        line_with(
            &dry.stdout,
            "BEHAVIORAL-EXECUTIONS-TOTAL\t1",
            &["follow their workflow"]
        ),
        "only the plan's own run follows; the reporter-owned run is not counted: {}",
        dry.show()
    );
    assert!(
        dry.stdout
            .lines()
            .any(|l| l.starts_with("REPORTER-OWNED\t1\t1\t")),
        "the reporter-owned run and report must be named: {}",
        dry.show()
    );

    let r = reown_run(&pool, &fx, &dir, &manifest, fx.src, Some("3"), GROUP).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        tenancy(&pool, "behavioral_executions", own).await,
        (fx.src, "group".to_string()),
        "the plan's own run follows"
    );
    assert_eq!(tenancy(&pool, "behavioral_executions", run).await, owned);
    assert_eq!(
        tenancy(&pool, "workflow_outcome_reports", report).await,
        owned
    );
    let followed: Option<String> = sqlx::query_scalar(
        "SELECT details->>'behavioral_executions_followed' \
           FROM security_events WHERE event_type = $1",
    )
    .bind("operator.workflows_reowned")
    .fetch_one(&pool)
    .await
    .expect("the apply's audit row");
    assert_eq!(followed.as_deref(), Some("1"), "{}", r.show());

    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(tenancy(&pool, "behavioral_executions", run).await, owned);
    assert_eq!(
        tenancy(&pool, "workflow_outcome_reports", report).await,
        owned
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The move twin: a move re-owns the plan, never a reporter's rows.
#[sqlx::test(migrations = "../../migrations")]
async fn reporter_owned_rows_stay_with_their_reporter_through_a_move(pool: PgPool) {
    let fx = seed(&pool).await;
    let (run, report, group) = outsider_report(&pool, fx.w_a0, fx.s2).await;
    let owned = (group, "group".to_string());

    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let r = apply(&pool, &fx, &dir, &manifest).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(tenancy(&pool, "behavioral_executions", run).await, owned);
    assert_eq!(
        tenancy(&pool, "workflow_outcome_reports", report).await,
        owned
    );
    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(tenancy(&pool, "behavioral_executions", run).await, owned);
    assert_eq!(
        tenancy(&pool, "workflow_outcome_reports", report).await,
        owned
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Each batch CHECKS that a plan-tenanted report followed its generation,
/// rather than trusting 363's follow trigger: with that trigger disabled the
/// report would keep the plan's old (public) pair, so the batch rolls back
/// (exit 2) naming the report, and nothing is narrowed.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outcome_report_the_follow_trigger_missed_rolls_the_batch_back(pool: PgPool) {
    let fx = seed(&pool).await;
    let report = plan_report(&pool, fx.w_a0, "alpha's report").await;
    sqlx::query(
        "ALTER TABLE public.workflows \
         DISABLE TRIGGER workflows_workflow_outcome_reports_inherit_tenancy",
    )
    .execute(&pool)
    .await
    .expect("disable the report follow trigger");

    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let r = reown_run(&pool, &fx, &dir, &manifest, fx.src, Some("3"), GROUP).await;
    assert_eq!(r.code, 2, "{}", r.show());
    assert!(
        r.stdout
            .lines()
            .any(|l| l.contains("workflow_outcome_reports")
                && l.contains(&report.to_string())
                && l.contains("did not re-stamp")),
        "the report must be named: {}",
        r.show()
    );
    assert_eq!(tenancy(&pool, "workflows", fx.w_a0).await.1, "public");
    std::fs::remove_dir_all(&dir).ok();
}

/// The followers of every row a workflow re-own and its reversal move.
async fn followers_survive_a_workflow_reown_and_reverse(pool: PgPool, kind: Follower) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    attach_to_every_parent(&pool, kind).await;
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let before = snapshot_sans_epoch(&pool).await;
    let r = apply_to(&pool, &fx, &dir, &manifest, fx.target, Some("group")).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_ne!(
        snapshot_sans_epoch(&pool).await,
        before,
        "the apply narrowed nothing"
    );
    assert_every_follower_carries_its_parent(&pool, "after the re-own").await;

    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(snapshot_sans_epoch(&pool).await, before, "{}", rev.show());
    assert_every_follower_carries_its_parent(&pool, "after the reversal").await;
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_reown_and_its_reversal_account_for_every_evidence_vector(pool: PgPool) {
    followers_survive_a_workflow_reown_and_reverse(pool, Follower::Vector).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_reown_and_its_reversal_account_for_every_provenance_row(pool: PgPool) {
    followers_survive_a_workflow_reown_and_reverse(pool, Follower::Provenance).await;
}

/// A stranger's public, writer-owned evidence on a moved step claim is carried
/// along by the claims UPDATE and put back by the reversal's own write, so each
/// follower of that row moves twice in one batch. Both runs must account for it.
async fn followers_of_a_strangers_evidence_survive_a_workflow_reown_and_reverse(
    pool: PgPool,
    kind: Follower,
) {
    let fx = seed_with(&pool, Neighbour::Target).await;
    sqlx::query(
        "UPDATE evidence \
            SET owner_group_id = $2, visibility = 'public', writer_owned = true \
          WHERE id = $1",
    )
    .bind(fx.ev_s1)
    .bind(fx.stranger_group)
    .execute(&pool)
    .await
    .expect("the stranger's writer-owned evidence");
    attach_to_every_parent(&pool, kind).await;
    let dir = scratch_dir();
    let manifest = dir.join("m.jsonl");
    let before = snapshot_sans_epoch(&pool).await;
    let r = apply_to(&pool, &fx, &dir, &manifest, fx.target, Some("group")).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_every_follower_carries_its_parent(&pool, "after the re-own").await;

    let rev = reverse(&pool, &manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(snapshot_sans_epoch(&pool).await, before, "{}", rev.show());
    assert_every_follower_carries_its_parent(&pool, "after the reversal").await;
    std::fs::remove_dir_all(&dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_reown_accounts_for_the_vectors_of_a_strangers_evidence(pool: PgPool) {
    followers_of_a_strangers_evidence_survive_a_workflow_reown_and_reverse(pool, Follower::Vector)
        .await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_reown_accounts_for_the_provenance_of_a_strangers_evidence(pool: PgPool) {
    followers_of_a_strangers_evidence_survive_a_workflow_reown_and_reverse(
        pool,
        Follower::Provenance,
    )
    .await;
}

/// A declared edge goes back by its declaration, and its tuple is settled from
/// that and its endpoints as they are at the reversal. The group of an endpoint
/// that has left it is not put back; a recorded declared group is; a recorded
/// group nothing explains refuses the reversal, names the edge and changes
/// nothing.
///
/// The verb holds a lineage whose edge names a third group, so the records that
/// name one are edited in: the shape an older manifest can have.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_edge_goes_back_by_its_declaration(pool: PgPool) {
    use declared_edges as de;
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    narrowed(&pool, &fx, &dir).await;
    let p = fixture::seed_public_claim(&pool, fx.operator, "a public neighbour").await;
    let left = de::declare(&pool, fx.tb, p, fx.target, None).await;
    let recorded = de::declare(&pool, p, fx.tb, fx.target, None).await;
    let both = [fx.target, fx.src];
    for e in [left, recorded] {
        assert_eq!(de::groups_of(&pool, e).await, de::want(&both, &[fx.target]));
    }
    let mf = dir.join("private.jsonl");
    let r = run_names(
        &pool,
        &fx,
        &dir,
        &mf,
        &["beta"],
        fx.target,
        None,
        Some("1"),
        PRIVATE,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let moved = (fx.target, "group".to_string());
    assert_eq!(tenancy(&pool, "claims", fx.tb).await, moved);
    for e in [left, recorded] {
        assert_eq!(
            de::groups_of(&pool, e).await,
            de::want(&[fx.target], &[fx.target])
        );
    }
    // An edge narrowed since by its tuple alone: the reversal would lose it.
    de::narrow_unrecorded(&pool, left, fx.other_team).await;
    let narrowed_since = snapshot(&pool).await;
    let rv = reverse(&pool, &mf, true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(de::names_the_edge(&rv.stdout, left), "{}", rv.show());
    assert_eq!(snapshot(&pool).await, narrowed_since, "a held reversal");
    de::drop_declared_co_owner(&pool, left).await;
    let before = snapshot(&pool).await;

    let third = (fx.target, Some(fx.other_team));
    let old = de::with_record(&mf, "old.jsonl", left, third, None);
    let rv = reverse(&pool, &old, true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(de::names_the_edge(&rv.stdout, left), "{}", rv.show());
    assert_eq!(snapshot(&pool).await, before, "a held reversal");

    // The public neighbour was another team's when the record was made; the
    // other edge was declared to SRC too.
    let ends = [fx.src, fx.other_team];
    let m = de::with_record(&mf, "a.jsonl", left, third, Some((&[fx.target], &ends)));
    let m = de::with_record(
        &m,
        "b.jsonl",
        recorded,
        (fx.target, Some(fx.src)),
        Some((&both, &[fx.src])),
    );
    // A settling write that matches no row rolls the reversal back.
    de::skip_settling(&pool, true).await;
    let rv = reverse(&pool, &m, true).await;
    assert_eq!(rv.code, 2, "{}", rv.show());
    assert!(de::not_settled(&rv.stdout, recorded), "{}", rv.show());
    assert_eq!(snapshot(&pool).await, before, "rolled back");
    de::skip_settling(&pool, false).await;
    let rv = reverse(&pool, &m, true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    let back = (fx.src, "group".to_string());
    assert_eq!(tenancy(&pool, "claims", fx.tb).await, back);
    assert_eq!(
        de::groups_of(&pool, left).await,
        de::want(&both, &[fx.target])
    );
    assert_eq!(de::groups_of(&pool, recorded).await, de::want(&both, &both));
    std::fs::remove_dir_all(&dir).ok();
}

/// The applied reversal of `manifest`, as a command to spawn.
async fn reverse_command(pool: &PgPool, manifest: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.args([
        "reown-reverse",
        "--lock-timeout",
        "120s",
        "--apply",
        "--manifest",
    ])
    .arg(manifest)
    .env("RUST_LOG", "warn")
    .env_remove("DATABASE_URL")
    .env_remove("MAINTENANCE_DATABASE_URL")
    .env(DSN_ENV, fixture::database_url_for(pool).await);
    cmd
}

/// A narrowing another session declares while the reversal runs is waited for
/// and kept: the edge is read under its lock.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_keeps_a_narrowing_declared_meanwhile(pool: PgPool) {
    use declared_edges as de;
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    narrowed(&pool, &fx, &dir).await;
    let p = fixture::seed_public_claim(&pool, fx.operator, "a public neighbour").await;
    let edge = de::declare(&pool, fx.tb, p, fx.target, None).await;
    let mf = dir.join("private.jsonl");
    let r = run_names(
        &pool,
        &fx,
        &dir,
        &mf,
        &["beta"],
        fx.target,
        None,
        Some("1"),
        PRIVATE,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let other = de::narrow_open(&pool, edge, fx.src).await;
    let cmd = reverse_command(&pool, &mf).await;
    let (code, out, err) = de::reverse_behind(&pool, other, cmd).await;
    assert_eq!(code, 0, "{out}\n{err}");
    let back = (fx.src, "group".to_string());
    assert_eq!(tenancy(&pool, "claims", fx.tb).await, back);
    let both = [fx.target, fx.src];
    assert_eq!(de::groups_of(&pool, edge).await, de::want(&both, &both));
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// A scheduled clustering run between the act and its reversal
// ─────────────────────────────────────────────────────────────────────────────

/// How the plans moved before the clustering run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Moved {
    /// Public to public (`--visibility keep`).
    Keep,
    /// Public to the target's private rows (`--visibility group`).
    Narrowed,
    /// The source's private rows to the target's.
    Private,
}

/// A plan moved with `how` between two clustering runs.
struct Clustered {
    fx: Fx,
    dir: PathBuf,
    manifest: PathBuf,
    /// The snapshot from before the act, without the narrowing counter.
    before: BTreeMap<String, Vec<String>>,
    /// The tuple of a moved step before the act and after it.
    prior: (Uuid, String),
    post: (Uuid, String),
    first: Uuid,
    second: Uuid,
}

async fn moved_then_clustered(pool: &PgPool, how: Moved) -> Clustered {
    let fx = if how == Moved::Narrowed {
        seed_with(pool, Neighbour::Target).await
    } else {
        seed(pool).await
    };
    let dir = scratch_dir();
    if how == Moved::Private {
        narrowed(pool, &fx, &dir).await;
    }
    let first = clustering_run::run(pool).await;
    let before = snapshot_sans_epoch(pool).await;
    let prior = tenancy(pool, "claims", fx.s2).await;
    let manifest = dir.join("m.jsonl");
    let r = match how {
        Moved::Keep => apply(pool, &fx, &dir, &manifest).await,
        Moved::Narrowed => apply_to(pool, &fx, &dir, &manifest, fx.target, Some("group")).await,
        Moved::Private => {
            run_names(
                pool,
                &fx,
                &dir,
                &manifest,
                &["alpha", "beta"],
                fx.target,
                None,
                Some("3"),
                PRIVATE,
            )
            .await
        }
    };
    assert_eq!(r.code, 0, "{}", r.show());
    let post = tenancy(pool, "claims", fx.s2).await;
    let vis = if how == Moved::Keep {
        "public"
    } else {
        "group"
    };
    assert_eq!(post, (fx.target, vis.to_string()), "PREMISE: S2 moved");
    let second = clustering_run::run(pool).await;
    for run in [first, second] {
        clustering_run::assert_rows(pool, run, fx.s2, &post, "PREMISE").await;
    }
    Clustered {
        fx,
        dir,
        manifest,
        before,
        prior,
        post,
        first,
        second,
    }
}

/// A clustering run after the act writes a row per claim that no manifest
/// records. Those rows follow their claim: the reversal restores every
/// recorded row, and the run's rows end on their claims' tuples.
async fn a_run_after_the_act_does_not_refuse_the_reversal(pool: &PgPool, how: Moved) {
    let m = moved_then_clustered(pool, how).await;
    let after = (snapshot(pool).await, clustering_run::rows(pool).await);
    let dry = reverse(pool, &m.manifest, false).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    let now = (snapshot(pool).await, clustering_run::rows(pool).await);
    assert_eq!(now, after, "a dry reversal wrote");

    let rev = reverse(pool, &m.manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert!(
        rev.stdout
            .contains("clustering row(s) written since followed their claim"),
        "{}",
        rev.show()
    );
    assert_eq!(
        snapshot_sans_epoch(pool).await,
        m.before,
        "the reversal did not restore every row: {}",
        rev.show()
    );
    for run in [m.first, m.second] {
        clustering_run::assert_rows(pool, run, m.fx.s2, &m.prior, "reversed").await;
    }

    let done = clustering_run::rows(pool).await;
    let again = reverse(pool, &m.manifest, true).await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert_eq!(snapshot_sans_epoch(pool).await, m.before);
    assert_eq!(clustering_run::rows(pool).await, done);
    std::fs::remove_dir_all(&m.dir).ok();
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_clustering_run_after_a_keep_move_does_not_refuse_the_reversal(pool: PgPool) {
    a_run_after_the_act_does_not_refuse_the_reversal(&pool, Moved::Keep).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_clustering_run_after_a_narrowing_does_not_refuse_the_reversal(pool: PgPool) {
    a_run_after_the_act_does_not_refuse_the_reversal(&pool, Moved::Narrowed).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_clustering_run_after_a_private_move_does_not_refuse_the_reversal(pool: PgPool) {
    a_run_after_the_act_does_not_refuse_the_reversal(&pool, Moved::Private).await;
}

/// The retention sweep deleted the rows the act recorded: they are skipped and
/// counted, and everything else is restored.
#[sqlx::test(migrations = "../../migrations")]
async fn swept_clustering_rows_do_not_refuse_the_reversal(pool: PgPool) {
    let m = moved_then_clustered(&pool, Moved::Keep).await;
    clustering_run::sweep_every_run(&pool).await;
    let rev = reverse(&pool, &m.manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert!(
        rev.stdout
            .contains("recorded row(s) no longer exist and were skipped"),
        "{}",
        rev.show()
    );
    assert_eq!(snapshot_sans_epoch(&pool).await, m.before);
    std::fs::remove_dir_all(&m.dir).ok();
}

/// Only a clustering row that stands where its claim stands follows it. One
/// on another tuple refuses the manifest, as any row written since does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_clustering_row_off_its_claims_tuple_refuses_the_reversal(pool: PgPool) {
    let m = moved_then_clustered(&pool, Moved::Narrowed).await;
    let elsewhere = (m.fx.other_team, "group".to_string());
    for t in clustering_run::TABLES {
        clustering_run::set_row(&pool, t, m.second, m.fx.s2, &elsewhere).await;
        let there = snapshot(&pool).await;
        let rev = reverse(&pool, &m.manifest, true).await;
        assert_eq!(rev.code, 3, "{t}: {}", rev.show());
        assert!(
            line_with(&rev.stdout, "HELD\t", &[&m.fx.s2.to_string(), t]),
            "{t}: {}",
            rev.show()
        );
        assert_eq!(snapshot(&pool).await, there, "a refused reversal wrote");
        clustering_run::set_row(&pool, t, m.second, m.fx.s2, &m.post).await;
    }
    let rev = reverse(&pool, &m.manifest, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    std::fs::remove_dir_all(&m.dir).ok();
}
