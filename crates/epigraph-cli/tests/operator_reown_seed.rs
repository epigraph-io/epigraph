//! `epigraph-operator reown-seed claims|workflows` and their reversal through
//! `reown-reverse`, driven through the real binary against a `#[sqlx::test]`
//! database migrated 001 -> head (backlog 4785ff1b).
//!
//! # The fixture
//!
//! What migration 074's seed arm left before 216: public rows owned by the
//! memberless seed group.
//!
//! * Claims: A1, A2 and the plan step P1 by author ALICE; B1 by author BOB;
//!   N1 by NOBODY, an agent with no personal group of its own; and the
//!   control W1, alice's world-owned claim, which is not the seed group's.
//! * Derived rows that inherit their claim's seed tenancy: evidence on A1, a
//!   reasoning trace on A2, a BBA on B1. An edge A1 -> B1.
//! * Workflows: lineage `seed-plan` (generations 0 and 1, both seed-owned;
//!   generation 0 executes P1) with a recorded run of generation 1; lineage
//!   `seed-mixed` whose generation 0 is seed-owned and generation 1 a team's,
//!   with a recorded run of generation 0 (the lineage is HELD whole, so its
//!   run stays seed-owned: the "left behind" the operator asked to see).
//! * Reunions, the shape the operator's ruling describes (the target already
//!   owns every other generation of the lineage): `seed-reunion`, whose
//!   generation 0 is seed-owned and generation 1 is `('public', OP_GROUP)`,
//!   both executing Q1, a plan step already `('public', OP_GROUP)`; and
//!   `seed-reunion-private`, whose generation 0 is `('group', OP_GROUP)` and
//!   generation 1 seed-owned. Every generation has a recorded run.
//! * E_SEED: an edge A2 -> B1 the seed arm stamped seed-owned. Neither act
//!   moves it (no act here rewrites an edge outside a moving plan).
//!
//! # What a snapshot is
//!
//! Every row of every table the acts could reach, as `to_jsonb(row)::text`,
//! sorted, with `claims.updated_at` stripped (migration 001's trigger stamps
//! it and no tool can put it back). `security_events` is compared on its own.

#[path = "fixtures/declared_edges.rs"]
mod declared_edges;
mod viewer_fixture;

use sqlx::PgPool;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const WORLD: Uuid = Uuid::nil();
const SEED: Uuid = Uuid::from_u128(0xdead);
const EVENT_CLAIMS: &str = "operator.seed_claims_reowned";
const EVENT_WORKFLOWS: &str = "operator.workflows_reowned";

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
    let d = std::env::temp_dir().join(format!("operator-reown-seed-{}", Uuid::new_v4()));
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
    op_group: Uuid,
    alice: Uuid,
    ga: Uuid,
    bob: Uuid,
    gb: Uuid,
    nobody: Uuid,
    team: Uuid,
    a1: Uuid,
    a2: Uuid,
    p1: Uuid,
    b1: Uuid,
    n1: Uuid,
    w1: Uuid,
    ev_a1: Uuid,
    trace_a2: Uuid,
    mf_b1: Uuid,
    e_ab: Uuid,
    wf0: Uuid,
    wf1: Uuid,
    m0: Uuid,
    m1: Uuid,
    run_wf1: Uuid,
    run_m0: Uuid,
    q1: Uuid,
    r1_0: Uuid,
    r1_1: Uuid,
    r2_0: Uuid,
    r2_1: Uuid,
    run_r1_0: Uuid,
    run_r1_1: Uuid,
    run_r2_0: Uuid,
    run_r2_1: Uuid,
    e_seed: Uuid,
}

async fn claim(pool: &PgPool, author: Uuid, owner: Uuid, text: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             owner_group_id, visibility) \
         VALUES ($1, $2, $3, 0.7, $4, true, $5, 'public')",
    )
    .bind(id)
    .bind(text)
    .bind(h32(id))
    .bind(author)
    .bind(owner)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn workflow(
    pool: &PgPool,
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
    .execute(pool)
    .await
    .expect("seed workflow");
    id
}

async fn recorded_run(pool: &PgPool, workflow: Uuid, goal: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO behavioral_executions (workflow_id, goal_text, success) \
         VALUES ($1, $2, true) RETURNING id",
    )
    .bind(workflow)
    .bind(goal)
    .fetch_one(pool)
    .await
    .expect("a recorded run")
}

async fn seed(pool: &PgPool) -> Fx {
    let (operator, op_group) = fixture::seed_human_operator(pool, "operator").await;
    let (alice, ga) = fixture::seed_agent_with_group(pool, "alice").await;
    let (bob, gb) = fixture::seed_agent_with_group(pool, "bob").await;
    let nobody = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(nobody)
        .bind(h32(nobody))
        .execute(pool)
        .await
        .expect("an agent with no personal group");
    let team = fixture::verb_team_group(pool, "seed-fixture-team", operator).await;

    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses, owner_group_id, visibility) \
         VALUES ('reown-seed-frame', ARRAY['a','b'], $1, 'public') RETURNING id",
    )
    .bind(WORLD)
    .fetch_one(pool)
    .await
    .expect("seed frame");

    let a1 = claim(pool, alice, SEED, "alice, seed-owned 1").await;
    let a2 = claim(pool, alice, SEED, "alice, seed-owned 2").await;
    let p1 = claim(pool, alice, SEED, "alice, a seed-owned plan step").await;
    let b1 = claim(pool, bob, SEED, "bob, seed-owned").await;
    let n1 = claim(pool, nobody, SEED, "an author with no personal group").await;
    let w1 = claim(pool, alice, WORLD, "alice, world-owned (control)").await;

    let ev_a1 = fixture::seed_evidence(pool, a1, "document").await;
    let trace_a2 = fixture::seed_reasoning_trace(pool, a2, "deductive").await;
    let mf_b1: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
         VALUES ($1, $2, $3, '{\"a\": 1.0}') RETURNING id",
    )
    .bind(b1)
    .bind(frame)
    .bind(bob)
    .fetch_one(pool)
    .await
    .expect("seed mass function");
    let e_ab: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(a1)
    .bind(b1)
    .fetch_one(pool)
    .await
    .expect("seed edge");

    // What the seed arm stamped on an edge: owner and writer the seed group.
    // Written with the tenancy triggers off, as no session can write that
    // tuple since 216.
    let e_seed = Uuid::new_v4();
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            owner_group_id, visibility, writer_group_id) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'refutes', $4, 'public', $4)",
    )
    .bind(e_seed)
    .bind(a2)
    .bind(b1)
    .bind(SEED)
    .execute(&mut *tx)
    .await
    .expect("a seed-owned edge");
    tx.commit().await.expect("commit");

    let executes = |w: Uuid, c: Uuid| async move {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'workflow', $2, 'claim', 'executes')",
        )
        .bind(w)
        .bind(c)
        .execute(pool)
        .await
        .expect("seed executes edge");
    };
    let wf0 = workflow(pool, "seed-plan", 0, None, SEED, "public").await;
    let wf1 = workflow(pool, "seed-plan", 1, Some(wf0), SEED, "public").await;
    executes(wf0, p1).await;
    let m0 = workflow(pool, "seed-mixed", 0, None, SEED, "public").await;
    let m1 = workflow(pool, "seed-mixed", 1, Some(m0), team, "public").await;
    let run_wf1 = recorded_run(pool, wf1, "a run of the seed plan").await;
    let run_m0 = recorded_run(pool, m0, "a run of the mixed lineage").await;

    // Reunions: the target (the operator's own group) owns the lineage's
    // other generations already.
    let q1 = claim(pool, operator, op_group, "the operator's plan step").await;
    let r1_0 = workflow(pool, "seed-reunion", 0, None, SEED, "public").await;
    let r1_1 = workflow(pool, "seed-reunion", 1, Some(r1_0), op_group, "public").await;
    executes(r1_0, q1).await;
    executes(r1_1, q1).await;
    let r2_0 = workflow(pool, "seed-reunion-private", 0, None, op_group, "group").await;
    let r2_1 = workflow(pool, "seed-reunion-private", 1, Some(r2_0), SEED, "public").await;
    let run_r1_0 = recorded_run(pool, r1_0, "a run of a seed generation").await;
    let run_r1_1 = recorded_run(pool, r1_1, "a run of the target's generation").await;
    let run_r2_0 = recorded_run(pool, r2_0, "a run of the target's private generation").await;
    let run_r2_1 = recorded_run(pool, r2_1, "a run of a seed generation").await;

    Fx {
        operator,
        op_group,
        alice,
        ga,
        bob,
        gb,
        nobody,
        team,
        a1,
        a2,
        p1,
        b1,
        n1,
        w1,
        ev_a1,
        trace_a2,
        mf_b1,
        e_ab,
        wf0,
        wf1,
        m0,
        m1,
        run_wf1,
        run_m0,
        q1,
        r1_0,
        r1_1,
        r2_0,
        r2_1,
        run_r1_0,
        run_r1_1,
        run_r2_0,
        run_r2_1,
        e_seed,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Reads
// ─────────────────────────────────────────────────────────────────────────────

const SNAPSHOT_TABLES: &[&str] = &[
    "workflows",
    "behavioral_executions",
    "claims",
    "edges",
    "evidence",
    "reasoning_traces",
    "mass_functions",
    "groups",
    "group_memberships",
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

async fn tenancy(pool: &PgPool, table: &str, id: Uuid) -> (Uuid, String) {
    sqlx::query_as(&format!(
        "SELECT owner_group_id, visibility::text FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("tenancy of {table} {id}: {e}"))
}

async fn security_events(pool: &PgPool, event_type: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
        .bind(event_type)
        .fetch_one(pool)
        .await
        .expect("count security events")
}

fn public(g: Uuid) -> (Uuid, String) {
    (g, "public".to_string())
}

fn line_with(stdout: &str, prefix: &str, needles: &[&str]) -> bool {
    stdout
        .lines()
        .any(|l| l.starts_with(prefix) && needles.iter().all(|n| l.contains(n)))
}

const RULING: &str = "test ruling: the author's own group, workflows to a named group";

async fn claims_run(pool: &PgPool, fx: &Fx, manifest: &Path, confirm: Option<&str>) -> Run {
    let operator = fx.operator.to_string();
    let mut args = vec![
        "reown-seed",
        "claims",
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
            "re-home the seed group's claims",
        ]);
    }
    run_op(pool, &args).await
}

async fn workflows_run(
    pool: &PgPool,
    operator: Uuid,
    target: Uuid,
    manifest: &Path,
    confirm: Option<&str>,
) -> Run {
    let operator = operator.to_string();
    let target = target.to_string();
    let mut args = vec![
        "reown-seed",
        "workflows",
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
            "re-home the seed group's workflows",
        ]);
    }
    run_op(pool, &args).await
}

async fn reverse(pool: &PgPool, manifest: &Path) -> Run {
    run_op(
        pool,
        &[
            "reown-reverse",
            "--manifest",
            manifest.to_str().unwrap(),
            "--apply",
        ],
    )
    .await
}

// ─────────────────────────────────────────────────────────────────────────────
// claims
// ─────────────────────────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn claims_dry_run_writes_nothing_and_plans_one_target_per_author(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let manifest = dir.join("seed-claims.jsonl");
    let before = snapshot(&pool).await;
    let r = claims_run(&pool, &fx, &manifest, None).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(snapshot(&pool).await, before, "a dry run writes nothing");
    assert!(!manifest.exists(), "a dry run writes no manifest");
    assert!(r.stdout.contains("ELIGIBLE-CLAIMS\t4\n"), "{}", r.show());
    assert!(
        line_with(
            &r.stdout,
            "TARGET",
            &[
                &format!("author={}", fx.alice),
                &format!("group={}", fx.ga),
                "3 claim"
            ]
        ),
        "alice's three seed claims go to alice's own group: {}",
        r.show()
    );
    assert!(
        line_with(
            &r.stdout,
            "TARGET",
            &[
                &format!("author={}", fx.bob),
                &format!("group={}", fx.gb),
                "1 claim"
            ]
        ),
        "{}",
        r.show()
    );
    assert!(
        line_with(
            &r.stdout,
            "HELD",
            &[&fx.n1.to_string(), "no personal group"]
        ),
        "a claim whose author has no personal group is held: {}",
        r.show()
    );
    assert!(
        !r.stdout.contains(&fx.w1.to_string()),
        "a claim the seed group does not own is not selected: {}",
        r.show()
    );
    assert!(r.stdout.contains("RESIDUE\tclaims\t5\t"), "{}", r.show());
    assert_eq!(security_events(&pool, EVENT_CLAIMS).await, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn claims_apply_needs_the_dry_runs_count_a_ruling_and_a_reason(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let before = snapshot(&pool).await;
    let operator = fx.operator.to_string();
    let manifest = dir.join("m.jsonl");
    let m = manifest.to_str().unwrap();
    for args in [
        vec![
            "reown-seed",
            "claims",
            "--operator",
            &operator,
            "--manifest-out",
            m,
            "--apply",
        ],
        vec![
            "reown-seed",
            "claims",
            "--operator",
            &operator,
            "--manifest-out",
            m,
            "--apply",
            "--confirm-count",
            "4",
            "--reason",
            "why",
        ],
        vec![
            "reown-seed",
            "claims",
            "--operator",
            &operator,
            "--manifest-out",
            m,
            "--apply",
            "--confirm-count",
            "4",
            "--ruling",
            "r",
        ],
    ] {
        let r = run_op(&pool, &args).await;
        assert_ne!(r.code, 0, "{args:?}: {}", r.show());
    }
    // A population that differs from what the operator confirmed refuses
    // before the manifest and before any write.
    let r = claims_run(&pool, &fx, &manifest, Some("3")).await;
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(r.stderr.contains("does not match"), "{}", r.show());
    assert!(!manifest.exists(), "refused before the manifest");
    assert_eq!(snapshot(&pool).await, before, "nothing was written");
    assert_eq!(security_events(&pool, EVENT_CLAIMS).await, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn claims_apply_moves_each_claim_to_its_authors_own_group(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let manifest = dir.join("seed-claims.jsonl");
    let edge_before = tenancy(&pool, "edges", fx.e_ab).await;
    let on_operator = |pool: PgPool, op_group: Uuid| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM claims WHERE owner_group_id = $1")
            .bind(op_group)
            .fetch_one(&pool)
            .await
            .expect("count")
    };
    let on_operator_before = on_operator(pool.clone(), fx.op_group).await;
    let r = claims_run(&pool, &fx, &manifest, Some("4")).await;
    // N1 is held (its author has no personal group): the seed group still
    // owns a claim, so the act did not finish its job and says so.
    assert_eq!(r.code, 3, "{}", r.show());
    for c in [fx.a1, fx.a2, fx.p1] {
        assert_eq!(
            tenancy(&pool, "claims", c).await,
            public(fx.ga),
            "{}",
            r.show()
        );
    }
    assert_eq!(tenancy(&pool, "claims", fx.b1).await, public(fx.gb));
    assert_eq!(
        tenancy(&pool, "claims", fx.n1).await,
        public(SEED),
        "held: never handed to anyone in its author's place"
    );
    assert_eq!(tenancy(&pool, "claims", fx.w1).await, public(WORLD));
    // Derived rows follow their claim; the edge is not rewritten (120).
    assert_eq!(tenancy(&pool, "evidence", fx.ev_a1).await, public(fx.ga));
    assert_eq!(
        tenancy(&pool, "reasoning_traces", fx.trace_a2).await,
        public(fx.ga)
    );
    assert_eq!(
        tenancy(&pool, "mass_functions", fx.mf_b1).await,
        public(fx.gb)
    );
    assert_eq!(tenancy(&pool, "edges", fx.e_ab).await, edge_before);
    // An edge the seed arm stamped stays the seed group's: the claims act
    // moves claims and the rows that follow them, never an edge (120).
    assert_eq!(
        tenancy(&pool, "edges", fx.e_seed).await,
        public(SEED),
        "{}",
        r.show()
    );
    // Nothing went to the operator's group.
    assert_eq!(
        on_operator(pool.clone(), fx.op_group).await,
        on_operator_before
    );
    assert_eq!(
        security_events(&pool, EVENT_CLAIMS).await,
        1,
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("RESIDUE\tclaims\t1\t"), "{}", r.show());
    assert!(manifest.exists());

    // A second run selects only what is left (the held claim) and moves
    // nothing.
    let again = claims_run(&pool, &fx, &dir.join("again.jsonl"), None).await;
    assert!(
        again.stdout.contains("ELIGIBLE-CLAIMS\t0\n"),
        "{}",
        again.show()
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn claims_reverse_restores_every_row_exactly(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let manifest = dir.join("seed-claims.jsonl");
    let before = snapshot(&pool).await;
    let r = claims_run(&pool, &fx, &manifest, Some("4")).await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert_ne!(snapshot(&pool).await, before, "the apply moved rows");
    let rev = reverse(&pool, &manifest).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        snapshot(&pool).await,
        before,
        "every claim and row is back on the seed group: {}",
        rev.show()
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn claims_operator_must_be_a_registered_human(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let before = snapshot(&pool).await;
    let alice = fx.alice.to_string();
    let m = dir.join("m.jsonl");
    let r = run_op(
        &pool,
        &[
            "reown-seed",
            "claims",
            "--operator",
            &alice,
            "--manifest-out",
            m.to_str().unwrap(),
        ],
    )
    .await;
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(
        r.stderr.contains("registered human operator"),
        "{}",
        r.show()
    );
    assert_eq!(snapshot(&pool).await, before);
}

// ─────────────────────────────────────────────────────────────────────────────
// claims --carry-non-public-for (backlog 6130955b)
// ─────────────────────────────────────────────────────────────────────────────

/// The ids among `ids` of `table` an `epigraph_app` session whose read set is
/// exactly `groups` can read (the tenancy policies read `epigraph.group_ids`).
async fn reads_as(pool: &PgPool, groups: &[Uuid], table: &str, ids: &[Uuid]) -> Vec<Uuid> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL SESSION AUTHORIZATION epigraph_app")
        .execute(&mut *tx)
        .await
        .expect("become epigraph_app");
    let csv = groups
        .iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, true), \
                set_config('epigraph.writable_group_ids', '', true), \
                set_config('epigraph.principal_id', '', true)",
    )
    .bind(csv)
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

async fn row_json(pool: &PgPool, table: &str, id: Uuid) -> String {
    sqlx::query_scalar(&format!(
        "SELECT to_jsonb(x)::text FROM {table} x WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("{table} {id}: {e}"))
}

/// The shapes `--carry-non-public-for` is about, on top of [`seed`]:
///
/// * L (alice, seed-owned): a `supports` edge to T, a claim private to the
///   operator's team, written through the edges trigger, so it is the team's
///   (`group`). LISTED.
/// * U (alice, seed-owned): the same shape, NOT listed: rule 3 still holds it.
/// * C (bob, seed-owned): a group-private evidence row (the tenancy trigger
///   would widen it to public if C moved). LISTED, but the waiver covers
///   edges only, so it stays HELD.
struct Carry {
    t: Uuid,
    l: Uuid,
    u: Uuid,
    c: Uuid,
    e_l: Uuid,
    e_u: Uuid,
    ev_c: Uuid,
}

async fn seed_carry(pool: &PgPool, fx: &Fx) -> Carry {
    let t = fixture::seed_group_claim(pool, fx.operator, fx.team, "the team's private claim").await;
    let l = claim(
        pool,
        fx.alice,
        SEED,
        "alice, seed-owned, a team edge (listed)",
    )
    .await;
    let u = claim(
        pool,
        fx.alice,
        SEED,
        "alice, seed-owned, a team edge (not listed)",
    )
    .await;
    let c = claim(
        pool,
        fx.bob,
        SEED,
        "bob, seed-owned, a private evidence row",
    )
    .await;
    let edge = |src: Uuid| async move {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
        )
        .bind(src)
        .bind(t)
        .fetch_one(pool)
        .await
        .expect("edge to the team's claim")
    };
    let e_l = edge(l).await;
    let e_u = edge(u).await;
    // A group-private evidence row on a public claim, as no writer path makes
    // one: written with the tenancy triggers off.
    let ev_c = Uuid::new_v4();
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    sqlx::query(
        "INSERT INTO evidence (id, claim_id, evidence_type, content_hash, raw_content, \
                               owner_group_id, visibility) \
         VALUES ($1, $2, 'document', $3, 'private to bob', $4, 'group')",
    )
    .bind(ev_c)
    .bind(c)
    .bind(h32(ev_c))
    .bind(fx.gb)
    .execute(&mut *tx)
    .await
    .expect("a private evidence row");
    tx.commit().await.expect("commit");
    for e in [e_l, e_u] {
        assert_eq!(
            tenancy(pool, "edges", e).await,
            (fx.team, "group".to_string()),
            "control: the trigger made the edge the team's"
        );
    }
    Carry {
        t,
        l,
        u,
        c,
        e_l,
        e_u,
        ev_c,
    }
}

async fn carry_run(
    pool: &PgPool,
    fx: &Fx,
    manifest: &Path,
    carry: Option<&Path>,
    confirm: Option<&str>,
) -> Run {
    let operator = fx.operator.to_string();
    let mut args = vec![
        "reown-seed",
        "claims",
        "--operator",
        &operator,
        "--manifest-out",
        manifest.to_str().unwrap(),
    ];
    if let Some(f) = carry {
        args.extend(["--carry-non-public-for", f.to_str().unwrap()]);
    }
    if let Some(n) = confirm {
        args.extend([
            "--apply",
            "--confirm-count",
            n,
            "--ruling",
            RULING,
            "--reason",
            "re-home the seed group's claims, carrying listed edges",
        ]);
    }
    run_op(pool, &args).await
}

/// Without the flag a seed claim with a non-public edge is HELD (rule 3).
/// Listed, it moves to its author's group and its team edge moves with it,
/// byte for byte: still the team's, still readable by the team and not by
/// the author's group. An unlisted claim of the same shape stays HELD, and a
/// listed claim with a private EVIDENCE row stays HELD (the waiver is for
/// edges only). The manifest header and the audit row name the listed ids,
/// and `reown-reverse` restores every row exactly.
#[sqlx::test(migrations = "../../migrations")]
async fn claims_carry_non_public_for_moves_a_listed_claim_with_its_edges(pool: PgPool) {
    let fx = seed(&pool).await;
    let cx = seed_carry(&pool, &fx).await;
    let dir = scratch_dir();
    let before = snapshot(&pool).await;
    let e_l_before = row_json(&pool, "edges", cx.e_l).await;

    // Rule 3 as it was: L, U and C are all held.
    let plain = carry_run(&pool, &fx, &dir.join("plain.jsonl"), None, None).await;
    assert_eq!(plain.code, 0, "{}", plain.show());
    assert!(
        plain.stdout.contains("ELIGIBLE-CLAIMS\t4\n"),
        "{}",
        plain.show()
    );
    for id in [cx.l, cx.u] {
        assert!(
            line_with(&plain.stdout, "HELD", &[&id.to_string(), "edges=1"]),
            "{}",
            plain.show()
        );
    }

    // L and C listed, and one id that is not a seed claim at all.
    let list = dir.join("carry.txt");
    std::fs::write(&list, format!("{}\n{}\n{}\n", cx.l, cx.c, fx.w1)).expect("carry file");
    let dry = carry_run(&pool, &fx, &dir.join("dry.jsonl"), Some(&list), None).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_eq!(snapshot(&pool).await, before, "a dry run writes nothing");
    assert!(
        dry.stdout.contains("ELIGIBLE-CLAIMS\t5\n"),
        "{}",
        dry.show()
    );
    assert!(
        line_with(
            &dry.stdout,
            "CARRY\t",
            &[&cx.l.to_string(), "1 non-public edge"]
        ),
        "{}",
        dry.show()
    );
    assert!(
        line_with(&dry.stdout, "HELD", &[&cx.u.to_string(), "edges=1"]),
        "an unlisted claim keeps rule 3: {}",
        dry.show()
    );
    assert!(
        line_with(&dry.stdout, "HELD", &[&cx.c.to_string(), "evidence=1"]),
        "a listed claim's private evidence row still holds it: {}",
        dry.show()
    );
    assert!(
        line_with(&dry.stdout, "CARRY-NOT-USED", &[&fx.w1.to_string()]),
        "{}",
        dry.show()
    );
    assert!(
        line_with(&dry.stdout, "CARRY-NOT-USED", &[&cx.c.to_string()]),
        "{}",
        dry.show()
    );

    let manifest = dir.join("carry.jsonl");
    let r = carry_run(&pool, &fx, &manifest, Some(&list), Some("5")).await;
    // N1, U and C are held, so the act did not empty the seed group.
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(
        r.stdout.contains("BATCH") && !r.stdout.contains("ROLLED BACK"),
        "{}",
        r.show()
    );
    assert_eq!(
        tenancy(&pool, "claims", cx.l).await,
        public(fx.ga),
        "{}",
        r.show()
    );
    assert_eq!(
        row_json(&pool, "edges", cx.e_l).await,
        e_l_before,
        "the carried edge moves with its claim unchanged"
    );
    assert_eq!(
        reads_as(&pool, &[fx.team], "edges", &[cx.e_l]).await,
        vec![cx.e_l],
        "the team still reads its edge"
    );
    assert_eq!(
        reads_as(&pool, &[fx.ga], "edges", &[cx.e_l]).await,
        Vec::<Uuid>::new(),
        "the new owner's group gains nothing"
    );
    assert_eq!(tenancy(&pool, "claims", cx.u).await, public(SEED));
    assert_eq!(
        tenancy(&pool, "edges", cx.e_u).await,
        (fx.team, "group".into())
    );
    assert_eq!(tenancy(&pool, "claims", cx.c).await, public(SEED));
    assert_eq!(
        tenancy(&pool, "evidence", cx.ev_c).await,
        (fx.gb, "group".into()),
        "never widened"
    );
    assert_eq!(
        tenancy(&pool, "claims", cx.t).await,
        (fx.team, "group".into())
    );

    // The manifest header and the audit row name what was listed.
    let header = std::fs::read_to_string(&manifest)
        .expect("manifest")
        .lines()
        .next()
        .expect("header")
        .to_string();
    for id in [cx.l, cx.c, fx.w1] {
        assert!(header.contains(&id.to_string()), "{header}");
    }
    assert!(header.contains("carry_non_public_for"), "{header}");
    let details: serde_json::Value =
        sqlx::query_scalar("SELECT details FROM security_events WHERE event_type = $1")
            .bind(EVENT_CLAIMS)
            .fetch_one(&pool)
            .await
            .expect("one audit row");
    let listed = details["carry_non_public_for"].to_string();
    assert!(listed.contains(&cx.l.to_string()), "{details}");
    assert_eq!(
        details["carried_non_public_edges"][cx.l.to_string()],
        serde_json::json!(1),
        "{details}"
    );

    let rev = reverse(&pool, &manifest).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        snapshot(&pool).await,
        before,
        "every claim and row, the carried edge included, is back: {}",
        rev.show()
    );
}

/// A carried DECLARED edge goes back by its declaration, and its tuple is
/// settled from that and its endpoints as they are at the reversal. A recorded
/// group that was an endpoint's then is not put back; a recorded declared group
/// is; a group nothing explains, in the record or on the edge, holds the claim,
/// names the edge and changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_edge_goes_back_by_its_declaration(pool: PgPool) {
    use declared_edges as de;
    let fx = seed(&pool).await;
    let l = claim(&pool, fx.alice, SEED, "alice, seed-owned, declared edges").await;
    let p = fixture::seed_public_claim(&pool, fx.operator, "a public neighbour").await;
    let left = de::declare(&pool, l, p, fx.gb, None).await;
    let narrowed = de::declare(&pool, p, l, fx.gb, Some(fx.team)).await;
    let (alone, both) = ([fx.gb], [fx.gb, fx.team]);
    let dir = scratch_dir();
    let list = dir.join("carry.txt");
    std::fs::write(&list, format!("{l}\n")).expect("carry file");
    let mf = dir.join("m.jsonl");
    let r = carry_run(&pool, &fx, &mf, Some(&list), Some("5")).await;
    // N1 is held, so the act did not empty the seed group.
    assert_eq!(r.code, 3, "{}", r.show());
    assert_eq!(tenancy(&pool, "claims", l).await, public(fx.ga));
    assert_eq!(de::groups_of(&pool, left).await, de::want(&alone, &alone));
    assert_eq!(de::groups_of(&pool, narrowed).await, de::want(&both, &both));

    // Since the run: one declaration lost the team, and the other edge was
    // narrowed by its tuple alone, which the reversal would lose.
    de::drop_declared_co_owner(&pool, narrowed).await;
    de::narrow_unrecorded(&pool, left, fx.team).await;
    let narrowed_since = snapshot(&pool).await;
    let rv = reverse(&pool, &mf).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(de::names_the_edge(&rv.stdout, left), "{}", rv.show());
    assert_eq!(tenancy(&pool, "claims", l).await, public(fx.ga));
    assert_eq!(de::groups_of(&pool, left).await, de::want(&both, &alone));
    assert_eq!(snapshot(&pool).await["edges"], narrowed_since["edges"]);
    de::drop_declared_co_owner(&pool, left).await;

    let third = (fx.gb, Some(fx.team));
    let old = de::with_record(&mf, "old.jsonl", narrowed, third, None);
    let rv = reverse(&pool, &old).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(de::names_the_edge(&rv.stdout, narrowed), "{}", rv.show());
    assert_eq!(tenancy(&pool, "claims", l).await, public(fx.ga));
    assert_eq!(
        de::groups_of(&pool, narrowed).await,
        de::want(&alone, &alone)
    );

    // The public neighbour was the team's when the record was made.
    let m = de::with_record(&mf, "m2.jsonl", left, third, Some((&alone, &[fx.team])));
    // A settling write that matches no row rolls the reversal back.
    de::skip_settling(&pool, true).await;
    let rv = reverse(&pool, &m).await;
    assert_eq!(rv.code, 2, "{}", rv.show());
    assert!(de::not_settled(&rv.stdout, narrowed), "{}", rv.show());
    assert_eq!(tenancy(&pool, "claims", l).await, public(fx.ga));
    de::skip_settling(&pool, false).await;
    let rv = reverse(&pool, &m).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(tenancy(&pool, "claims", l).await, public(SEED));
    assert_eq!(de::groups_of(&pool, left).await, de::want(&alone, &alone));
    assert_eq!(de::groups_of(&pool, narrowed).await, de::want(&both, &both));
}

/// A listed claim whose non-public edge is NOT at its meet cannot be carried:
/// moving the claim makes the propagation re-meet the edge (here from bob's
/// group to the team), which re-owns it, so the batch's invariants refuse it
/// ("rewrote 1 edge row(s)", the edge ended off its plan) and the batch rolls
/// back. Under `--apply` the run stops there and neither the claim nor its
/// edge changes.
#[sqlx::test(migrations = "../../migrations")]
async fn claims_carry_non_public_for_refuses_an_edge_off_its_meet(pool: PgPool) {
    let fx = seed(&pool).await;
    let t =
        fixture::seed_group_claim(&pool, fx.operator, fx.team, "the team's private claim").await;
    let l = claim(
        &pool,
        fx.alice,
        SEED,
        "alice, seed-owned, an off-meet edge (listed)",
    )
    .await;
    let e: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(l)
    .bind(t)
    .fetch_one(&pool)
    .await
    .expect("edge to the team's claim");
    // Off its meet, as no writer path leaves it: re-owned with the triggers off.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    sqlx::query("UPDATE edges SET owner_group_id = $2 WHERE id = $1")
        .bind(e)
        .bind(fx.gb)
        .execute(&mut *tx)
        .await
        .expect("off-meet owner");
    tx.commit().await.expect("commit");
    assert_eq!(
        tenancy(&pool, "edges", e).await,
        (fx.gb, "group".to_string()),
        "control: the edge is off its meet (the team's)"
    );
    let e_before = row_json(&pool, "edges", e).await;
    let dir = scratch_dir();
    let list = dir.join("carry.txt");
    std::fs::write(&list, format!("{l}\n")).expect("carry file");

    let dry = carry_run(&pool, &fx, &dir.join("dry.jsonl"), Some(&list), None).await;
    assert_eq!(dry.code, 2, "a rolled-back batch: {}", dry.show());
    assert!(
        line_with(
            &dry.stdout,
            "CARRY\t",
            &[&l.to_string(), "1 non-public edge"]
        ),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("ROLLED BACK"),
        "the batch is refused: {}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("the re-own rewrote 1 edge row(s)"),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout.contains(&format!("edges {e} ended as")),
        "the edge did not end as it was: {}",
        dry.show()
    );
    assert_eq!(row_json(&pool, "edges", e).await, e_before);

    let r = carry_run(&pool, &fx, &dir.join("apply.jsonl"), Some(&list), Some("5")).await;
    assert_eq!(r.code, 2, "{}", r.show());
    assert!(
        r.stdout.contains("ROLLED BACK") && r.stdout.contains("STOPPED"),
        "{}",
        r.show()
    );
    assert_eq!(
        tenancy(&pool, "claims", l).await,
        public(SEED),
        "the listed claim did not move"
    );
    assert_eq!(
        row_json(&pool, "edges", e).await,
        e_before,
        "its edge is untouched"
    );
    assert_eq!(
        tenancy(&pool, "claims", fx.a1).await,
        public(SEED),
        "nor did the rest of its (rolled-back) batch"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// workflows
// ─────────────────────────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn workflows_refuse_while_a_plan_claim_is_still_seed_owned(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let before = snapshot(&pool).await;
    let manifest = dir.join("seed-wf.jsonl");
    let r = workflows_run(&pool, fx.operator, fx.op_group, &manifest, None).await;
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(
        line_with(&r.stdout, "SEED-PLAN-CLAIM", &[&fx.p1.to_string()]),
        "{}",
        r.show()
    );
    assert!(r.stderr.contains("reown-seed claims"), "{}", r.show());
    // Not even under --apply: the plan step would otherwise go to the
    // workflows' target instead of its author's group.
    let r = workflows_run(&pool, fx.operator, fx.op_group, &manifest, Some("2")).await;
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(!manifest.exists());
    assert_eq!(snapshot(&pool).await, before, "nothing was written");
    assert_eq!(tenancy(&pool, "claims", fx.p1).await, public(SEED));
}

#[sqlx::test(migrations = "../../migrations")]
async fn workflows_refuse_a_target_the_operator_may_not_name(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let claims = claims_run(&pool, &fx, &dir.join("c.jsonl"), Some("4")).await;
    assert_eq!(claims.code, 3, "{}", claims.show());
    let before = snapshot(&pool).await;
    for (target, why) in [
        (SEED, "the seed group"),
        (WORLD, "the world group"),
        (fx.ga, "another person's personal group"),
        (Uuid::new_v4(), "no such group"),
    ] {
        let r = workflows_run(&pool, fx.operator, target, &dir.join("w.jsonl"), None).await;
        assert_ne!(r.code, 0, "{why}: {}", r.show());
    }
    // And the operator must be a registered human.
    let r = workflows_run(&pool, fx.alice, fx.ga, &dir.join("w.jsonl"), None).await;
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(
        r.stderr.contains("registered human operator"),
        "{}",
        r.show()
    );
    // The target is a required argument: no default group is guessed.
    let operator = fx.operator.to_string();
    let r = run_op(
        &pool,
        &[
            "reown-seed",
            "workflows",
            "--operator",
            &operator,
            "--manifest-out",
            dir.join("w.jsonl").to_str().unwrap(),
        ],
    )
    .await;
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(r.stderr.contains("--target-group"), "{}", r.show());
    assert_eq!(snapshot(&pool).await, before, "nothing was written");
}

#[sqlx::test(migrations = "../../migrations")]
async fn workflows_apply_moves_seed_lineages_and_reports_the_runs_left_behind(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let claims = claims_run(&pool, &fx, &dir.join("c.jsonl"), Some("4")).await;
    assert_eq!(claims.code, 3, "{}", claims.show());

    let manifest = dir.join("seed-wf.jsonl");
    let dry = workflows_run(&pool, fx.operator, fx.op_group, &manifest, None).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains("ELIGIBLE-WORKFLOW-ROWS\t4\n"),
        "the seed generations only (2 of seed-plan, 1 of each reunion): {}",
        dry.show()
    );
    assert!(
        line_with(&dry.stdout, "HELD-LINEAGE", &["seed-mixed"]),
        "a lineage with a generation another group owns is held whole: {}",
        dry.show()
    );

    let r = workflows_run(&pool, fx.operator, fx.op_group, &manifest, Some("4")).await;
    // The held lineage leaves a seed-owned workflows row: a shortfall.
    assert_eq!(r.code, 3, "{}", r.show());
    assert_eq!(
        tenancy(&pool, "workflows", fx.wf0).await,
        public(fx.op_group)
    );
    assert_eq!(
        tenancy(&pool, "workflows", fx.wf1).await,
        public(fx.op_group)
    );
    assert_eq!(
        tenancy(&pool, "behavioral_executions", fx.run_wf1).await,
        public(fx.op_group),
        "a run follows its generation (migration 240)"
    );
    assert_eq!(tenancy(&pool, "workflows", fx.m0).await, public(SEED));
    assert_eq!(tenancy(&pool, "workflows", fx.m1).await, public(fx.team));
    assert_eq!(
        tenancy(&pool, "behavioral_executions", fx.run_m0).await,
        public(SEED)
    );
    // The plan step stays on its author's group: the workflows act takes no
    // claim the claims act placed.
    assert_eq!(tenancy(&pool, "claims", fx.p1).await, public(fx.ga));
    assert!(r.stdout.contains("RESIDUE\tworkflows\t1\t"), "{}", r.show());
    assert!(
        r.stdout.contains("RESIDUE\tbehavioral_executions\t1\t"),
        "the run left behind is reported: {}",
        r.show()
    );
    assert_eq!(security_events(&pool, EVENT_WORKFLOWS).await, 1);
    let command: String =
        sqlx::query_scalar("SELECT details->>'command' FROM security_events WHERE event_type = $1")
            .bind(EVENT_WORKFLOWS)
            .fetch_one(&pool)
            .await
            .expect("the audit row's command");
    assert_eq!(command, "reown-seed workflows");
}

#[sqlx::test(migrations = "../../migrations")]
async fn workflows_reverse_restores_every_row_exactly(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let claims = claims_run(&pool, &fx, &dir.join("c.jsonl"), Some("4")).await;
    assert_eq!(claims.code, 3, "{}", claims.show());
    let before = snapshot(&pool).await;
    let manifest = dir.join("seed-wf.jsonl");
    let r = workflows_run(&pool, fx.operator, fx.op_group, &manifest, Some("4")).await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert_ne!(snapshot(&pool).await, before);
    assert_eq!(
        tenancy(&pool, "workflows", fx.r2_1).await,
        public(fx.op_group),
        "the reunion moved: {}",
        r.show()
    );
    let rev = reverse(&pool, &manifest).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(snapshot(&pool).await, before, "{}", rev.show());
}

/// The ruling's shape: the target already owns every other generation of a
/// lineage with a seed generation (public, or private to it). The seed
/// generations join it and their runs follow; the target's own generations,
/// their runs and their plan steps are seen, never written.
#[sqlx::test(migrations = "../../migrations")]
async fn workflows_reunite_a_seed_generation_with_the_targets_own_lineage(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let claims = claims_run(&pool, &fx, &dir.join("c.jsonl"), Some("4")).await;
    assert_eq!(claims.code, 3, "{}", claims.show());
    let group = |g: Uuid| (g, "group".to_string());

    let manifest = dir.join("seed-wf.jsonl");
    let dry = workflows_run(&pool, fx.operator, fx.op_group, &manifest, None).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    for name in ["seed-reunion", "seed-reunion-private"] {
        assert!(
            !line_with(&dry.stdout, "HELD-LINEAGE", &[name]),
            "{name} is the target's lineage, not another group's: {}",
            dry.show()
        );
    }
    assert!(
        line_with(
            &dry.stdout,
            "REUNITE-LINEAGE",
            &["seed-reunion", "1:public"]
        ),
        "{}",
        dry.show()
    );
    assert!(
        line_with(
            &dry.stdout,
            "REUNITE-LINEAGE",
            &["seed-reunion-private", "0:group"]
        ),
        "a reunion beside a private generation is said, not silent: {}",
        dry.show()
    );
    assert!(
        line_with(&dry.stdout, "HELD-LINEAGE", &["seed-mixed"]),
        "a third group's generation still holds its lineage: {}",
        dry.show()
    );

    let r = workflows_run(&pool, fx.operator, fx.op_group, &manifest, Some("4")).await;
    assert_eq!(r.code, 3, "seed-mixed is still held: {}", r.show());
    for (w, run) in [(fx.r1_0, fx.run_r1_0), (fx.r2_1, fx.run_r2_1)] {
        assert_eq!(
            tenancy(&pool, "workflows", w).await,
            public(fx.op_group),
            "{}",
            r.show()
        );
        assert_eq!(
            tenancy(&pool, "behavioral_executions", run).await,
            public(fx.op_group),
            "a run follows its generation (migration 240)"
        );
    }
    // The target's own rows are untouched, visibility included.
    assert_eq!(
        tenancy(&pool, "workflows", fx.r1_1).await,
        public(fx.op_group)
    );
    assert_eq!(
        tenancy(&pool, "behavioral_executions", fx.run_r1_1).await,
        public(fx.op_group)
    );
    assert_eq!(
        tenancy(&pool, "workflows", fx.r2_0).await,
        group(fx.op_group)
    );
    assert_eq!(
        tenancy(&pool, "behavioral_executions", fx.run_r2_0).await,
        group(fx.op_group)
    );
    assert_eq!(tenancy(&pool, "claims", fx.q1).await, public(fx.op_group));
    // Only the held lineage's generation and run are left on the seed group.
    assert!(r.stdout.contains("RESIDUE\tworkflows\t1\t"), "{}", r.show());
    assert!(
        r.stdout.contains("RESIDUE\tbehavioral_executions\t1\t"),
        "{}",
        r.show()
    );
}

/// Each verb's help opens with its own summary (the new verb must not take
/// `reown-reverse`'s).
#[test]
fn help_names_each_verb_by_its_own_summary() {
    let help = |verb: &str| {
        let out = Command::new(BIN)
            .args([verb, "--help"])
            .env_remove(DSN_ENV)
            .output()
            .expect("spawn epigraph-operator");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let seed = help("reown-seed");
    assert!(seed.starts_with("Re-home the rows"), "{seed}");
    assert!(!seed.contains("Restore every row"), "{seed}");
    let reverse = help("reown-reverse");
    assert!(
        reverse.starts_with("Restore every row a manifest's run moved"),
        "{reverse}"
    );
}

/// The `BEHAVIORAL-EXECUTIONS-OF-SEED-WORKFLOWS` count of a dry run.
fn seed_runs_line(stdout: &str) -> String {
    stdout
        .lines()
        .find(|l| l.starts_with("BEHAVIORAL-EXECUTIONS-OF-SEED-WORKFLOWS\t"))
        .and_then(|l| l.split('\t').nth(1))
        .unwrap_or_else(|| panic!("no seed-runs line: {stdout}"))
        .to_string()
}

/// Migration 363 (backlog 1b2a760b): a reader without authority over a seed
/// generation that reports on it writes a REPORTER-OWNED run and report,
/// owned by its own group, and the generation's own report is plan-tenanted.
/// The workflows act re-homes the generation: the plan-tenanted report
/// follows it, the reporter-owned rows stay with their reporter, the batch
/// still succeeds as before (exit 3 for the held lineage, not 2), and the dry
/// run does not count the reporter-owned run as following.
#[sqlx::test(migrations = "../../migrations")]
async fn workflows_move_a_seed_plans_report_and_leave_a_reporters_rows(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let claims = claims_run(&pool, &fx, &dir.join("c.jsonl"), Some("4")).await;
    assert_eq!(claims.code, 3, "{}", claims.show());
    let manifest = dir.join("seed-wf.jsonl");
    let dry = workflows_run(&pool, fx.operator, fx.op_group, &manifest, None).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    let runs_before = seed_runs_line(&dry.stdout);

    let report: Uuid = sqlx::query_scalar(
        "INSERT INTO workflow_outcome_reports (workflow_id, success, outcome_details, result) \
         VALUES ($1, true, 'the plan''s report', '{}'::jsonb) RETURNING id",
    )
    .bind(fx.wf1)
    .fetch_one(&pool)
    .await
    .expect("a plan-tenanted report");
    let (reporter, group) = fixture::seed_agent_with_group(&pool, "seed outsider").await;
    let viewer = epigraph_db::visibility::Viewer::resolve(&pool, reporter)
        .await
        .expect("resolve the reporter");
    let csv = |ids: &[Uuid]| {
        ids.iter()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut conn = pool.acquire().await.expect("acquire");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(csv(viewer.group_bind().expect("scoped")))
    .bind(csv(viewer.writable_groups()))
    .bind(reporter.to_string())
    .execute(&mut *conn)
    .await
    .expect("stamp");
    let owned_run: Uuid = sqlx::query_scalar(
        "INSERT INTO behavioral_executions (workflow_id, goal_text, success, reporter_owned) \
         VALUES ($1, 'the outsider''s goal', true, true) RETURNING id",
    )
    .bind(fx.wf1)
    .fetch_one(&mut *conn)
    .await
    .expect("a reporter-owned run");
    let owned_report: Uuid = sqlx::query_scalar(
        "INSERT INTO workflow_outcome_reports \
             (workflow_id, success, outcome_details, result, reporter_owned) \
         VALUES ($1, true, 'the outsider''s details', '{}'::jsonb, true) RETURNING id",
    )
    .bind(fx.wf1)
    .fetch_one(&mut *conn)
    .await
    .expect("a reporter-owned report");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', '', false), \
                set_config('epigraph.writable_group_ids', '', false), \
                set_config('epigraph.principal_id', '', false)",
    )
    .execute(&mut *conn)
    .await
    .expect("unstamp");
    drop(conn);
    let owned = (group, "group".to_string());
    assert_eq!(
        tenancy(&pool, "behavioral_executions", owned_run).await,
        owned
    );

    let dry = workflows_run(&pool, fx.operator, fx.op_group, &manifest, None).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_eq!(
        seed_runs_line(&dry.stdout),
        runs_before,
        "a reporter-owned run does not follow its generation: {}",
        dry.show()
    );

    let r = workflows_run(&pool, fx.operator, fx.op_group, &manifest, Some("4")).await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert_eq!(
        tenancy(&pool, "workflow_outcome_reports", report).await,
        public(fx.op_group),
        "the plan's report follows its generation"
    );
    assert_eq!(
        tenancy(&pool, "behavioral_executions", owned_run).await,
        owned
    );
    assert_eq!(
        tenancy(&pool, "workflow_outcome_reports", owned_report).await,
        owned
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────────────────────────────────────────────────────────────────────────
// Ownership P3 (backlog 3d02368f): a successor is re-homed by its chain root's
// author, never by its credit
// ─────────────────────────────────────────────────────────────────────────────

/// Since P3 a supersede successor is credited to its writer. Writer Y's
/// restatement of author X's seed-owned claim is still X's claim restated: the
/// seed re-own groups it under X, targets X's personal group with it and moves
/// it there, as it did when the successor carried X's credit.
///
/// Red with `reown_seed::run_claims` grouping by `claims.agent_id` (the
/// successor is planned under Y's group, then held NotAuthorsGroup), and red
/// with `reown::rule_hold`'s `Rule::Seed` arm reading `claims.agent_id` (the
/// successor is held: Y's personal group is not X's target). Either way it
/// stays seed-owned instead of landing in X's group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seed_successor_goes_to_its_chain_roots_authors_group(pool: PgPool) {
    let (operator, _) = fixture::seed_human_operator(&pool, "p3-seed-operator").await;
    let (x, gx) = fixture::seed_agent_with_group(&pool, "p3-seed-author-x").await;
    let (y, gy) = fixture::seed_agent_with_group(&pool, "p3-seed-writer-y").await;
    let legacy = claim(&pool, x, SEED, "X's seed-owned claim").await;
    let successor = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        let (new, _) = epigraph_db::ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            epigraph_core::ClaimId::from_uuid(legacy),
            "Y's restatement of X's seed-owned claim",
            epigraph_core::TruthValue::new(0.6).expect("truth"),
            "seed eligibility pin",
            epigraph_db::SupersedeActor::new(y, epigraph_db::SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("the act");
        tx.commit().await.expect("commit");
        (conn, new)
    })
    .await;
    let (author, owner): (Uuid, Uuid) =
        sqlx::query_as("SELECT agent_id, owner_group_id FROM claims WHERE id = $1")
            .bind(successor)
            .fetch_one(&pool)
            .await
            .expect("successor");
    assert_eq!(
        (author, owner),
        (y, SEED),
        "CALIBRATION: credited to the writer, owned by the seed group"
    );

    let dir = scratch_dir();
    let op = operator.to_string();
    let dry_manifest = dir.join("p3-seed-dry.jsonl");
    let dry = run_op(
        &pool,
        &[
            "reown-seed",
            "claims",
            "--operator",
            &op,
            "--manifest-out",
            dry_manifest.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains("ELIGIBLE-CLAIMS\t2\n"),
        "both rows of X's lineage are eligible: {}",
        dry.show()
    );
    assert!(
        line_with(
            &dry.stdout,
            "TARGET\t",
            &[
                &format!("author={x}"),
                &format!("group={gx}"),
                "\t2 claim(s)"
            ]
        ),
        "planned under X's own group: {}",
        dry.show()
    );
    assert!(
        !dry.stdout.contains(&format!("author={y}")),
        "never planned under the writer: {}",
        dry.show()
    );

    let manifest = dir.join("p3-seed.jsonl");
    let r = run_op(
        &pool,
        &[
            "reown-seed",
            "claims",
            "--operator",
            &op,
            "--manifest-out",
            manifest.to_str().unwrap(),
            "--apply",
            "--confirm-count",
            "2",
            "--ruling",
            RULING,
            "--reason",
            "re-home the seed group's claims",
        ],
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(tenancy(&pool, "claims", legacy).await, public(gx));
    assert_eq!(
        tenancy(&pool, "claims", successor).await,
        public(gx),
        "the successor lands in X's group, never Y's ({gy}): {}",
        r.show()
    );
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
    let l = claim(&pool, fx.alice, SEED, "alice, seed-owned, declared edges").await;
    let p = fixture::seed_public_claim(&pool, fx.operator, "a public neighbour").await;
    let edge = de::declare(&pool, l, p, fx.gb, None).await;
    let dir = scratch_dir();
    let list = dir.join("carry.txt");
    std::fs::write(&list, format!("{l}\n")).expect("carry file");
    let mf = dir.join("m.jsonl");
    let r = carry_run(&pool, &fx, &mf, Some(&list), Some("5")).await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert_eq!(tenancy(&pool, "claims", l).await, public(fx.ga));
    let other = de::narrow_open(&pool, edge, fx.team).await;
    let cmd = reverse_command(&pool, &mf).await;
    let (code, out, err) = de::reverse_behind(&pool, other, cmd).await;
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(tenancy(&pool, "claims", l).await, public(SEED));
    let both = [fx.gb, fx.team];
    assert_eq!(de::groups_of(&pool, edge).await, de::want(&both, &both));
}
