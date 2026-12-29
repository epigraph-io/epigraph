//! `epigraph-operator restrict-claims` and its reversal through
//! `reown-reverse`, driven through the real binary against a `#[sqlx::test]`
//! database migrated 001 → head.
//!
//! # The fixture
//!
//! A world-owned public claim A (the one that moves) carrying: its own
//! evidence, a reasoning trace, a claim version, a challenge, a frame
//! assignment, and ANOTHER WRITER's attachments (writer-owned evidence and a writer-owned
//! BBA, migration 114). Edges from A: a public edge to B owned by its writer's
//! group (D8), an edge to a group claim D in group K (meet `('group', K)`), and
//! an edge to B DECLARED `('group', target)` (the F2 shape that must come back
//! exactly). A second public claim H carries an edge to B declared
//! `('group', other)`: moving H would move another group's edge into the
//! target, so H must be held with nothing written.
//!
//! # What a snapshot is
//!
//! Every row of every table the run could reach, plus the control tables, as
//! `to_jsonb(row)::text`, sorted. `claims.updated_at` is stripped only in the
//! comparisons that span an apply (migration 001's trigger stamps it, and no
//! tool can put it back). `security_events` is compared on its own: an applied
//! run and an applied reversal each add exactly one row there.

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
const RULING: &str = "test ruling: four-eyes suspended, audited CLI act";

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
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, &url);
    let out = cmd.output().expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn scratch_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("operator-restrict-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

fn h32(seed: Uuid) -> Vec<u8> {
    seed.as_bytes().iter().copied().cycle().take(32).collect()
}

async fn exec(pool: &PgPool, sql: &str) {
    sqlx::query(sql)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixture
// ─────────────────────────────────────────────────────────────────────────────

#[allow(dead_code)]
struct Fx {
    operator: Uuid,
    target: Uuid,
    stranger: Uuid,
    stranger_group: Uuid,
    other_group: Uuid,
    k_group: Uuid,
    frame: Uuid,
    a: Uuid,
    b: Uuid,
    d: Uuid,
    h: Uuid,
    ev_a: Uuid,
    ev_w: Uuid,
    trace: Uuid,
    mf_w: Uuid,
    cv: Uuid,
    challenge: Uuid,
    e_ab_writer: Uuid,
    e_ad: Uuid,
    e_ab_declared: Uuid,
    e_hb_other: Uuid,
}

async fn evidence(pool: &PgPool, claim: Uuid, text: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO evidence (id, claim_id, evidence_type, content_hash, raw_content) \
         VALUES ($1, $2, 'document', $3, $4)",
    )
    .bind(id)
    .bind(claim)
    .bind(h32(id))
    .bind(text)
    .execute(pool)
    .await
    .expect("seed evidence");
    id
}

async fn seed(pool: &PgPool) -> Fx {
    let (operator, target) = fixture::seed_human_operator(pool, "operator").await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(pool, "stranger").await;
    let (other, other_group) = fixture::seed_agent_with_group(pool, "other").await;
    let (k_agent, k_group) = fixture::seed_agent_with_group(pool, "k").await;

    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses, owner_group_id, visibility) \
         VALUES ('restrict-frame', ARRAY['a','b'], $1, 'public') RETURNING id",
    )
    .bind(WORLD)
    .fetch_one(pool)
    .await
    .expect("seed frame");

    let a = fixture::seed_public_claim(pool, operator, "A: world-owned, moves").await;
    let b = fixture::seed_public_claim(pool, other, "B: world-owned, not listed").await;
    let d = fixture::seed_group_claim(pool, k_agent, k_group, "D: group K").await;
    let h = fixture::seed_public_claim(pool, other, "H: world-owned, carries H's edge").await;

    let ev_a = evidence(pool, a, "A's own evidence").await;
    let ev_w = evidence(pool, a, "the stranger's evidence on A").await;
    let trace = fixture::seed_reasoning_trace(pool, a, "deductive").await;
    let mf_w: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
         VALUES ($1, $2, $3, '{\"a\": 1.0}') RETURNING id",
    )
    .bind(a)
    .bind(frame)
    .bind(stranger)
    .fetch_one(pool)
    .await
    .expect("seed mass function");
    let cv: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_versions (claim_id, version_number, content, truth_value, created_by) \
         VALUES ($1, 1, 'v1', 0.5, $2) RETURNING id",
    )
    .bind(a)
    .bind(stranger)
    .fetch_one(pool)
    .await
    .expect("seed claim version");
    let challenge: Uuid = sqlx::query_scalar(
        "INSERT INTO challenges (claim_id, challenger_id, challenge_type, explanation) \
         VALUES ($1, $2, 'factual', 'disputed') RETURNING id",
    )
    .bind(a)
    .bind(stranger)
    .fetch_one(pool)
    .await
    .expect("seed challenge");
    sqlx::query("INSERT INTO claim_frames (claim_id, frame_id) VALUES ($1, $2)")
        .bind(a)
        .bind(frame)
        .execute(pool)
        .await
        .expect("seed claim frame");

    let e_ab_writer = fixture::seed_edge_owned_by(pool, a, b, "public", stranger_group).await;
    let e_ad = fixture::seed_edge(pool, a, d).await;
    let e_ab_declared = fixture::seed_edge_owned_by(pool, a, b, "group", target).await;
    let e_hb_other = fixture::seed_edge_owned_by(pool, h, b, "group", other_group).await;

    // The stranger's attachments are WRITER-OWNED (migration 114): its group,
    // public, flagged. LAST, on purpose: 070's insert arm re-syncs every row of
    // a table to its claim on each new insert for that claim.
    for (t, id) in [("evidence", ev_w), ("mass_functions", mf_w)] {
        sqlx::query(&format!(
            "UPDATE {t} SET owner_group_id = $2, visibility = 'public', writer_owned = true \
              WHERE id = $1"
        ))
        .bind(id)
        .bind(stranger_group)
        .execute(pool)
        .await
        .expect("make a writer-owned row");
    }

    Fx {
        operator,
        target,
        stranger,
        stranger_group,
        other_group,
        k_group,
        frame,
        a,
        b,
        d,
        h,
        ev_a,
        ev_w,
        trace,
        mf_w,
        cv,
        challenge,
        e_ab_writer,
        e_ad,
        e_ab_declared,
        e_hb_other,
    }
}

fn ids_file(dir: &Path, name: &str, ids: &[Uuid]) -> PathBuf {
    let p = dir.join(name);
    let body: Vec<String> = ids.iter().map(ToString::to_string).collect();
    std::fs::write(&p, format!("# restrict fixture\n{}\n", body.join("\n"))).expect("ids file");
    p
}

const SNAP_TABLES: &[&str] = &[
    "claims",
    "evidence",
    "reasoning_traces",
    "mass_functions",
    "claim_versions",
    "challenges",
    "claim_frames",
    "triples",
    "entity_mentions",
    "ds_combined_beliefs",
    "ds_bayesian_divergence",
    "experiment_triples",
    "experiment_entity_mentions",
    "claim_clusters",
    "claim_cluster_membership",
    "claim_neighborhood_membership",
    "claim_signature_revocations",
    "claim_embeddings",
    "edges",
    "factors",
    "evidence_visibility_pins",
    "groups",
    "group_memberships",
    "agents",
    "frames",
];

async fn snapshot(pool: &PgPool, strip_updated_at: bool) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for t in SNAP_TABLES {
        let expr = if *t == "claims" && strip_updated_at {
            "(to_jsonb(t) - 'updated_at')::text"
        } else {
            "to_jsonb(t)::text"
        };
        let sql = format!("SELECT {expr} FROM {t} t ORDER BY 1");
        let rows: Vec<String> = sqlx::query_scalar(&sql)
            .fetch_all(pool)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
        out.insert((*t).to_string(), rows);
    }
    out
}

fn assert_same(a: &BTreeMap<String, Vec<String>>, b: &BTreeMap<String, Vec<String>>, what: &str) {
    for (t, rows) in a {
        let other = &b[t];
        if rows != other {
            let gone: Vec<_> = rows.iter().filter(|r| !other.contains(r)).collect();
            let new: Vec<_> = other.iter().filter(|r| !rows.contains(r)).collect();
            panic!("{what}: table {t} differs\n  before-only: {gone:#?}\n  after-only: {new:#?}");
        }
    }
}

async fn audit_rows(pool: &PgPool) -> Vec<(String, Option<Uuid>, serde_json::Value)> {
    sqlx::query_as(
        "SELECT event_type::text, agent_id, details FROM security_events \
          WHERE event_type LIKE 'privatization.cli_restrict%' ORDER BY created_at, event_type",
    )
    .fetch_all(pool)
    .await
    .expect("read security_events")
}

/// `(owner, visibility, co_owner)` of an edge.
async fn edge(pool: &PgPool, id: Uuid) -> (Uuid, String, Option<Uuid>) {
    sqlx::query_as(
        "SELECT owner_group_id, visibility::text, co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("edge")
}

/// `(owner, visibility)` of a row by id.
async fn row(pool: &PgPool, table: &str, id: Uuid) -> (Uuid, String) {
    sqlx::query_as(&format!(
        "SELECT owner_group_id, visibility::text FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("{table} {id}: {e}"))
}

async fn writer_owned(pool: &PgPool, table: &str, id: Uuid) -> bool {
    sqlx::query_scalar(&format!("SELECT writer_owned FROM {table} WHERE id = $1"))
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("{table} {id}: {e}"))
}

fn grp(g: Uuid) -> (Uuid, String) {
    (g, "group".into())
}

fn publ(g: Uuid) -> (Uuid, String) {
    (g, "public".into())
}

struct Restrict<'a> {
    ids: &'a Path,
    target: Uuid,
    operator: Uuid,
    manifest: &'a Path,
    apply_count: Option<usize>,
    extra: &'a [&'a str],
}

async fn restrict(pool: &PgPool, r: Restrict<'_>) -> Run {
    let target = r.target.to_string();
    let op = r.operator.to_string();
    let count = r.apply_count.map(|n| n.to_string());
    let mut args = vec![
        "restrict-claims",
        "--claims-file",
        r.ids.to_str().unwrap(),
        "--target-group",
        &target,
        "--operator",
        &op,
        "--manifest-out",
        r.manifest.to_str().unwrap(),
    ];
    if let Some(c) = count.as_deref() {
        args.extend([
            "--apply",
            "--confirm-count",
            c,
            "--ruling",
            RULING,
            "--reason",
            "test",
        ]);
    }
    args.extend_from_slice(r.extra);
    run_op(pool, &args).await
}

async fn reverse(pool: &PgPool, manifests: &[&Path], extra: &[&str], apply: bool) -> Run {
    let mut args = vec!["reown-reverse"];
    for m in manifests {
        args.push("--manifest");
        args.push(m.to_str().unwrap());
    }
    args.extend_from_slice(extra);
    if apply {
        args.push("--apply");
    }
    run_op(pool, &args).await
}

/// A legacy permissive policy shape on claims, evidence and edges: PERMISSIVE,
/// TO public, FOR ALL, no WITH CHECK, USING a function TRUE for every row that
/// has no `fully_private` encryption row.
async fn seed_legacy_permissive_policies(pool: &PgPool) {
    exec(
        pool,
        "DO $$ BEGIN
           IF to_regprocedure('public.epigraph_current_group_id()') IS NULL THEN
             EXECUTE 'CREATE FUNCTION public.epigraph_current_group_id() RETURNS uuid \
                      LANGUAGE sql STABLE AS ''SELECT NULL::uuid''';
           END IF;
         END $$",
    )
    .await;
    exec(
        pool,
        "CREATE OR REPLACE FUNCTION public.epigraph_is_visible_to_group(p_entity_id uuid, p_table text)
          RETURNS boolean LANGUAGE plpgsql STABLE AS $f$
         DECLARE gid uuid := epigraph_current_group_id(); found boolean;
         BEGIN
           IF p_table = 'claim' THEN
             SELECT EXISTS(SELECT 1 FROM claim_encryption ce WHERE ce.claim_id = p_entity_id
                             AND ce.privacy_tier = 'fully_private'
                             AND (gid IS NULL OR ce.group_id != gid)) INTO found;
           ELSIF p_table = 'evidence' THEN
             SELECT EXISTS(SELECT 1 FROM evidence_encryption ee WHERE ee.evidence_id = p_entity_id
                             AND ee.privacy_tier = 'fully_private'
                             AND (gid IS NULL OR ee.group_id != gid)) INTO found;
           ELSE found := false;
           END IF;
           RETURN NOT found;
         END; $f$",
    )
    .await;
    for sql in [
        "CREATE POLICY claims_privacy ON public.claims AS PERMISSIVE FOR ALL TO public \
           USING (epigraph_is_visible_to_group(id, 'claim'::text))",
        "CREATE POLICY evidence_privacy ON public.evidence AS PERMISSIVE FOR ALL TO public \
           USING (epigraph_is_visible_to_group(id, 'evidence'::text))",
        "CREATE POLICY edges_privacy ON public.edges AS PERMISSIVE FOR ALL TO public \
           USING (epigraph_is_visible_to_group(source_id, 'claim'::text) \
             AND epigraph_is_visible_to_group(source_id, 'evidence'::text) \
             AND epigraph_is_visible_to_group(target_id, 'claim'::text) \
             AND epigraph_is_visible_to_group(target_id, 'evidence'::text))",
    ] {
        exec(pool, sql).await;
    }
    // Assert the shape, so the test cannot pass on a different policy.
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_policies p \
          WHERE p.schemaname = 'public' AND p.policyname = p.tablename || '_privacy' \
            AND p.tablename IN ('claims', 'evidence', 'edges') \
            AND p.permissive = 'PERMISSIVE' AND p.cmd = 'ALL' \
            AND p.roles::text[] = ARRAY['public']::text[] AND p.with_check IS NULL",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(n, 3, "the legacy policies are not in the intended shape");
}

// ─────────────────────────────────────────────────────────────────────────────
// Dry run
// ─────────────────────────────────────────────────────────────────────────────

/// A dry run executes every batch and rolls it back: every row of every table
/// is byte-identical afterwards (`updated_at` included), no manifest and no
/// audit row exist, and the report names the plan, per-table counts and a
/// sample. On a clean schema it reports ENFORCED.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dry_run_writes_nothing_and_reports_the_plan(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, fx.h, fx.d]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, false).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: None,
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_same(&before, &snapshot(&pool, false).await, "dry run");
    assert!(!mf.exists(), "a dry run must not write a manifest");
    assert!(
        audit_rows(&pool).await.is_empty(),
        "a dry run writes no audit row"
    );
    for needle in [
        "PLAN: 3 requested, 2 eligible, 1 held, 0 already",
        &format!("HELD\t{}\tclaim is ({}, group)", fx.d, fx.k_group),
        "ENFORCEMENT: ENFORCED",
        &format!("SAMPLE\t{}\tclaims\t{}", fx.a, fx.a),
        &format!("SAMPLE\t{}\tedges\t{}", fx.a, fx.e_ab_declared),
        &format!("HELD-UNDER-LOCK\t{}\tedges {}", fx.h, fx.e_hb_other),
        "claims moved: 1",
        "evidence: rows moved: 2",
        "edges: rows moved: 2",
        "audit row: none (dry run)",
    ] {
        assert!(
            r.stdout.contains(needle),
            "missing {needle:?}\n{}",
            r.show()
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Apply
// ─────────────────────────────────────────────────────────────────────────────

/// Every row that follows A is in the target, with the exact tuple the
/// cascade gives it; another writer's attachments follow too and lose their
/// writer-owned flag; the edges are their endpoints' meet; the declared target
/// edge is unchanged; nothing of B, D or H moved.
#[sqlx::test(migrations = "../../migrations")]
async fn apply_moves_the_claim_and_everything_that_follows(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let g = fx.target;
    assert_eq!(row(&pool, "claims", fx.a).await, grp(g));
    for (t, id) in [
        ("evidence", fx.ev_a),
        ("evidence", fx.ev_w),
        ("reasoning_traces", fx.trace),
        ("mass_functions", fx.mf_w),
        ("claim_versions", fx.cv),
        ("challenges", fx.challenge),
    ] {
        assert_eq!(row(&pool, t, id).await, grp(g), "{t} {id}");
    }
    assert!(!writer_owned(&pool, "evidence", fx.ev_w).await);
    assert!(!writer_owned(&pool, "mass_functions", fx.mf_w).await);
    let cf: (Uuid, String) = sqlx::query_as(
        "SELECT owner_group_id, visibility::text FROM claim_frames WHERE claim_id = $1",
    )
    .bind(fx.a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cf, grp(g));
    assert_eq!(
        edge(&pool, fx.e_ab_writer).await,
        (g, "group".into(), None),
        "A public, B public before; A now in the target: the meet is ('group', target)"
    );
    assert_eq!(
        edge(&pool, fx.e_ad).await,
        (g, "group".into(), Some(fx.k_group)),
        "A in the target and D in K: owned by both, readable by neither alone"
    );
    assert_eq!(
        edge(&pool, fx.e_ab_declared).await,
        (g, "group".into(), None)
    );
    assert_eq!(row(&pool, "claims", fx.b).await, publ(WORLD));
    assert_eq!(row(&pool, "claims", fx.d).await, grp(fx.k_group));
    assert_eq!(row(&pool, "claims", fx.h).await, publ(WORLD));
    assert_eq!(
        edge(&pool, fx.e_hb_other).await,
        (fx.other_group, "group".into(), None)
    );
    assert!(r.stdout.contains("claims moved: 1"), "{}", r.show());
}

// ─────────────────────────────────────────────────────────────────────────────
// Reverse
// ─────────────────────────────────────────────────────────────────────────────

/// Apply then reverse puts every tenancy column of every row back byte for
/// byte (owner, visibility, co-owner, `writer_owned`, `writer_group_id`; all
/// other columns too): the full-row snapshot matches, `claims.updated_at`
/// aside. A second reverse changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn apply_then_reverse_restores_every_row_byte_for_byte(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let moved = snapshot(&pool, true).await;
    assert_ne!(
        moved["evidence"], before["evidence"],
        "the apply moved nothing"
    );

    let dry = reverse(&pool, &[&mf], &[], false).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_same(&moved, &snapshot(&pool, true).await, "dry reverse");

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(&before, &snapshot(&pool, true).await, "apply then reverse");
    assert!(writer_owned(&pool, "evidence", fx.ev_w).await);
    assert_eq!(
        row(&pool, "evidence", fx.ev_w).await,
        publ(fx.stranger_group)
    );

    let again = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert!(
        again
            .stdout
            .contains("claims already on their recorded owner: 1"),
        "{}",
        again.show()
    );
    assert_same(&before, &snapshot(&pool, true).await, "second reverse");
}

/// Backlog 75d6dd3c (migration 426): an experiment carries its hypothesis
/// claim's pair and a result its experiment's, and 426's follow triggers
/// re-stamp both when the claim moves. The batch's census accounts for those
/// re-stamps (`tables::RunsFollow`): without that the follow's UPDATEs are
/// unpredicted rows and the census rolls the batch back. Restricting the
/// hypothesis takes its experiment and result into the target group, and the
/// reversal brings both back to the public pair.
#[sqlx::test(migrations = "../../migrations")]
async fn a_restricted_hypothesis_takes_its_experiments_with_it_and_reverse_restores_them(
    pool: PgPool,
) {
    let fx = seed(&pool).await;
    let x: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, 'design of A') RETURNING id",
    )
    .bind(fx.a)
    .bind(fx.operator)
    .fetch_one(&pool)
    .await
    .expect("seed experiment");
    let res: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source) \
         VALUES ($1, 'manual') RETURNING id",
    )
    .bind(x)
    .fetch_one(&pool)
    .await
    .expect("seed result");
    assert_eq!(
        row(&pool, "experiments", x).await,
        publ(WORLD),
        "calibration"
    );
    assert_eq!(row(&pool, "experiment_results", res).await, publ(WORLD));

    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "experiments", x).await, grp(fx.target));
    assert_eq!(row(&pool, "experiment_results", res).await, grp(fx.target));

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(row(&pool, "experiments", x).await, publ(WORLD));
    assert_eq!(row(&pool, "experiment_results", res).await, publ(WORLD));
}

/// Migration 472: an analysis carries the pair its concluded claim decides, so
/// restricting that claim takes the analysis into the target group and the
/// reversal makes it public again. The batch's census accounts for the
/// follow's UPDATE (`tables::RunsFollow`); unpredicted, it would roll the
/// batch back. (The reversed row stays owned by the target: a public row's
/// owner is who may write it, and the derivation keeps the one it has.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_restricted_conclusion_takes_its_analysis_with_it_and_reverse_restores_it(pool: PgPool) {
    let fx = seed(&pool).await;
    let a: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, inference_path, agent_id, \
                               concluded_claim_ids) \
         VALUES ('statistical', 'method on A', 'a -> b', $1, ARRAY[$2]) RETURNING id",
    )
    .bind(fx.operator)
    .bind(fx.a)
    .fetch_one(&pool)
    .await
    .expect("seed analysis");
    let visibility = || async {
        sqlx::query_scalar::<_, String>("SELECT visibility::text FROM analyses WHERE id = $1")
            .bind(a)
            .fetch_one(&pool)
            .await
            .expect("analysis visibility")
    };
    assert_eq!(visibility().await, "public", "calibration");

    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "analyses", a).await, grp(fx.target));

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(visibility().await, "public", "reversed");
}

/// A link from each row that follows `claim` (an experiment, its result, an
/// analysis) to `far` and to `evidence`, and one back from `far`, stamped by the
/// triggers; with `pair`, then set to that private tuple with no declaration.
async fn follower_links(
    pool: &PgPool,
    author: Uuid,
    claim: Uuid,
    (far, evidence): (Uuid, Option<Uuid>),
    pair: Option<Uuid>,
) -> Vec<Uuid> {
    let x: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, 'p') RETURNING id",
    )
    .bind(claim)
    .bind(author)
    .fetch_one(pool)
    .await
    .expect("seed the experiment");
    let r: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source) \
         VALUES ($1, 'manual') RETURNING id",
    )
    .bind(x)
    .fetch_one(pool)
    .await
    .expect("seed the result");
    let a: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, inference_path, agent_id, \
                               concluded_claim_ids) \
         VALUES ('statistical', 'm', 'a -> b', $1, ARRAY[$2]) RETURNING id",
    )
    .bind(author)
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("seed the analysis");
    let mut out = Vec::new();
    for near in [(x, "experiment"), (r, "experiment_result"), (a, "analysis")] {
        let mut pairs = vec![(near, (far, "claim")), ((far, "claim"), near)];
        pairs.extend(evidence.map(|e| (near, (e, "evidence"))));
        for (s, t) in pairs {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
                 VALUES ($1, $2, $3, $4, 'supports') RETURNING id",
            )
            .bind(s.0)
            .bind(s.1)
            .bind(t.0)
            .bind(t.1)
            .fetch_one(pool)
            .await
            .expect("seed the link");
            if let Some(group) = pair {
                sqlx::query(
                    "UPDATE edges SET visibility = 'group', owner_group_id = $2, \
                                      co_owner_group_id = NULL WHERE id = $1",
                )
                .bind(id)
                .bind(group)
                .execute(pool)
                .await
                .expect("the older tuple");
            }
            out.push(id);
        }
    }
    out
}

/// The links of what follows a restricted claim go into the target group with
/// it, and the reversal puts every row back byte for byte. The batch's census
/// accounts for them.
#[sqlx::test(migrations = "../../migrations")]
async fn the_links_of_what_follows_a_restricted_claim_go_with_it_and_come_back(pool: PgPool) {
    let fx = seed(&pool).await;
    let links = follower_links(&pool, fx.operator, fx.a, (fx.h, Some(fx.ev_a)), None).await;
    for e in &links {
        assert_eq!(edge(&pool, *e).await.1, "public", "calibration");
    }
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    for e in &links {
        let now = edge(&pool, *e).await;
        assert_eq!(now, (fx.target, "group".to_string(), None), "{}", r.show());
    }
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(&before, &snapshot(&pool, true).await, "follower links");
}

/// A third group's private link of what follows a claim holds that claim, as one
/// of the claim's own does, and only that claim: the other one of the same batch
/// moves with its links. The line names the link and says what to do.
#[sqlx::test(migrations = "../../migrations")]
async fn a_third_groups_link_of_what_follows_a_claim_holds_that_claim_only(pool: PgPool) {
    let fx = seed(&pool).await;
    let free = fixture::seed_public_claim(&pool, fx.operator, "world-owned, moves").await;
    let ends = (fx.b, None);
    let kept = follower_links(&pool, fx.operator, fx.a, ends, Some(fx.other_group)).await;
    let moving = follower_links(&pool, fx.operator, free, ends, None).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, free]);
    let mf = dir.join("m.jsonl");
    // Every row of the claim that is held, or of a link to it, as it is stored.
    let rows_of_a = || async {
        let mut ids = kept.clone();
        ids.extend([
            fx.a,
            fx.ev_a,
            fx.ev_w,
            fx.trace,
            fx.mf_w,
            fx.cv,
            fx.challenge,
        ]);
        ids.extend([fx.e_ab_writer, fx.e_ad, fx.e_ab_declared]);
        let ids: Vec<String> = ids.iter().map(Uuid::to_string).collect();
        let mut rows: Vec<String> = snapshot(&pool, false)
            .await
            .into_values()
            .flatten()
            .filter(|row| {
                ids.iter()
                    .any(|id| row.contains(&format!("\"id\": \"{id}\"")))
            })
            .collect();
        rows.sort();
        assert_eq!(rows.len(), ids.len(), "every row is read");
        rows
    };
    let before = rows_of_a().await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(2),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(r.stdout.contains("claims moved: 1"), "{}", r.show());
    assert!(
        r.stdout.contains("the other listed claims still move"),
        "{}",
        r.show()
    );
    let held: Vec<&str> = r
        .stdout
        .lines()
        .filter(|l| l.starts_with("HELD-UNDER-LOCK"))
        .collect();
    assert_eq!(held.len(), 1, "{}", r.show());
    assert!(
        kept.iter().any(|e| held[0]
            == format!(
                "HELD-UNDER-LOCK\t{}\tedges {e} is ({}, group): the link is private to a group \
                 other than the target, so nothing was moved for this claim. Have the link's \
                 owner move or remove it, then run the command again for this claim",
                fx.a, fx.other_group
            )),
        "{}",
        r.show()
    );
    assert_eq!(rows_of_a().await, before, "the held claim");
    for e in &moving {
        let now = edge(&pool, *e).await;
        assert_eq!(now, (fx.target, "group".to_string(), None), "{}", r.show());
    }
}

/// An experiment on `claim`, its result, and an analysis that concludes on `concluded`.
async fn followers_of(
    pool: &PgPool,
    author: Uuid,
    claim: Uuid,
    concluded: &[Uuid],
) -> [(Uuid, &'static str); 3] {
    let x: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, 'p') RETURNING id",
    )
    .bind(claim)
    .bind(author)
    .fetch_one(pool)
    .await
    .expect("seed the experiment");
    let r: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source) \
         VALUES ($1, 'manual') RETURNING id",
    )
    .bind(x)
    .fetch_one(pool)
    .await
    .expect("seed the result");
    let a: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, inference_path, agent_id, \
                               concluded_claim_ids) \
         VALUES ('statistical', 'm', 'a -> b', $1, $2) RETURNING id",
    )
    .bind(author)
    .bind(concluded)
    .fetch_one(pool)
    .await
    .expect("seed the analysis");
    [(x, "experiment"), (r, "experiment_result"), (a, "analysis")]
}

/// A link between `near` and `far` in each direction, stamped by the triggers.
async fn both_ways(pool: &PgPool, near: (Uuid, &str), far: (Uuid, &str)) -> [Uuid; 2] {
    let mut out = [Uuid::nil(); 2];
    for (slot, (s, t)) in out.iter_mut().zip([(near, far), (far, near)]) {
        *slot = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, $2, $3, $4, 'supports') RETURNING id",
        )
        .bind(s.0)
        .bind(s.1)
        .bind(t.0)
        .bind(t.1)
        .fetch_one(pool)
        .await
        .expect("seed the link");
    }
    out
}

/// An analysis that concludes on several claims goes with whichever of them is
/// restricted, listed or not the others, and takes its links along: the batch
/// accounts for them, and the reversal puts them back.
#[sqlx::test(migrations = "../../migrations")]
async fn an_analysis_of_several_claims_is_counted_with_any_of_them(pool: PgPool) {
    let fx = seed(&pool).await;
    let mut pair = [Uuid::nil(); 2];
    for c in &mut pair {
        *c = fixture::seed_public_claim(&pool, fx.operator, "one of two conclusions").await;
    }
    pair.sort();
    for listed in pair {
        let near = followers_of(&pool, fx.operator, listed, &pair).await;
        let mut links = both_ways(&pool, near[2], (fx.b, "claim")).await.to_vec();
        links.extend(both_ways(&pool, near[2], near[0]).await);
        let dir = scratch_dir();
        let ids = ids_file(&dir, "ids.txt", &[listed]);
        let mf = dir.join("m.jsonl");
        let before = snapshot(&pool, true).await;
        let r = restrict(
            &pool,
            Restrict {
                ids: &ids,
                target: fx.target,
                operator: fx.operator,
                manifest: &mf,
                apply_count: Some(1),
                extra: &[],
            },
        )
        .await;
        assert_eq!(r.code, 0, "{}", r.show());
        for e in &links {
            let now = edge(&pool, *e).await;
            assert_eq!(now, (fx.target, "group".to_string(), None), "{}", r.show());
        }
        let rv = reverse(&pool, &[&mf], &[], true).await;
        assert_eq!(rv.code, 0, "{}", rv.show());
        assert_same(&before, &snapshot(&pool, true).await, "a shared analysis");
    }
}

/// One claim of a batch is held and another moves. A link between the held claim,
/// or what follows it, and what follows the moving one goes with the moving one:
/// the batch accounts for it, and the reversal puts it back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_between_a_held_claim_and_a_moving_ones_followers_is_counted(pool: PgPool) {
    let fx = seed(&pool).await;
    let free = fixture::seed_public_claim(&pool, fx.operator, "world-owned, moves").await;
    let ev_free = evidence(&pool, free, "evidence of the one that moves").await;
    // H is held: it carries another group's link.
    let held = followers_of(&pool, fx.operator, fx.h, &[fx.h]).await;
    let moving = followers_of(&pool, fx.operator, free, &[free, fx.h]).await;
    let ev_h = evidence(&pool, fx.h, "evidence of the held claim").await;
    let mut links = Vec::new();
    for near in moving.into_iter().chain([(ev_free, "evidence")]) {
        for far in [(fx.h, "claim"), (ev_h, "evidence")]
            .into_iter()
            .chain(held)
        {
            links.extend(both_ways(&pool, near, far).await);
        }
    }
    for e in &links {
        assert_eq!(edge(&pool, *e).await.1, "public", "calibration");
    }
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.h, free]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(2),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(r.stdout.contains("claims moved: 1"), "{}", r.show());
    assert!(
        r.stdout.contains(&format!(
            "HELD-UNDER-LOCK\t{}\tedges {}",
            fx.h, fx.e_hb_other
        )),
        "{}",
        r.show()
    );
    for e in &links {
        let now = edge(&pool, *e).await;
        assert_eq!(now, (fx.target, "group".to_string(), None), "{}", r.show());
    }
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "links to a held claim",
    );
}

/// Backlog e7a58564: a run that crashed mid-append leaves its manifest ending
/// in a torn line with no newline. `reown-reverse` refuses the file as it
/// stands; with `--allow-truncated-tail` it drops that one line, says so on a
/// WARN line, and the dry run and the apply reverse every whole record.
#[sqlx::test(migrations = "../../migrations")]
async fn a_manifest_with_a_torn_tail_reverses_only_with_the_flag(pool: PgPool) {
    use std::io::Write as _;
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let moved = snapshot(&pool, true).await;
    // The torn start of one more record, as a crash during its write leaves it.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&mf)
        .and_then(|mut f| f.write_all(br#"{"table":"evidence","id":"0000"#))
        .expect("tear the tail");

    let strict = reverse(&pool, &[&mf], &[], false).await;
    assert_eq!(strict.code, 1, "{}", strict.show());
    assert!(
        strict.stderr.contains("not JSON"),
        "the strict read names the bad line: {}",
        strict.show()
    );

    let dry = reverse(&pool, &[&mf], &["--allow-truncated-tail"], false).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains("WARN\ttruncated-tail") && dry.stdout.contains("DROPPED"),
        "the dropped line is reported: {}",
        dry.show()
    );
    assert_same(&moved, &snapshot(&pool, true).await, "dry reverse");

    let rv = reverse(&pool, &[&mf], &["--allow-truncated-tail"], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(&before, &snapshot(&pool, true).await, "apply then reverse");
}

/// Migration 168 (ruling R-CH1): an OUTSIDER's challenge on A (the stranger's,
/// owned by the stranger's group, public, writer-owned) is not dragged into the
/// target when A is restricted: the cascade leaves it exactly as it was, the
/// run's prediction must agree (or its invariants roll the batch back), and the
/// claim-owned challenge on A (the fixture's) still follows. Reverse puts
/// every row back byte for byte, the outsider's included.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outsiders_challenge_is_not_dragged_into_the_target(pool: PgPool) {
    let fx = seed(&pool).await;
    let outsiders: Uuid = sqlx::query_scalar(
        "INSERT INTO challenges (claim_id, challenger_id, challenge_type, explanation) \
         VALUES ($1, $2, 'factual_error', 'the outsider objects') RETURNING id",
    )
    .bind(fx.a)
    .bind(fx.stranger)
    .fetch_one(&pool)
    .await
    .expect("seed the outsider's challenge");
    // The shape 168's attach rule gives it (the harness is privileged, so it
    // inherited; set it as the fixture sets the stranger's other rows).
    sqlx::query(
        "UPDATE challenges SET owner_group_id = $2, visibility = 'public', writer_owned = true \
          WHERE id = $1",
    )
    .bind(outsiders)
    .bind(fx.stranger_group)
    .execute(&pool)
    .await
    .expect("make the challenge outsider-owned");

    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "claims", fx.a).await, grp(fx.target));
    assert_eq!(
        row(&pool, "challenges", outsiders).await,
        publ(fx.stranger_group),
        "the outsider's challenge keeps its owner and visibility"
    );
    assert!(writer_owned(&pool, "challenges", outsiders).await);
    assert_eq!(
        row(&pool, "challenges", fx.challenge).await,
        grp(fx.target),
        "control: the claim-owned challenge follows A"
    );

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(&before, &snapshot(&pool, true).await, "apply then reverse");
}

/// The privatization re-meet (`PrivatizationRepository::recompute_boundary_meet_conn`)
/// once widened such an edge on revert; since migration 260 it keeps a recorded
/// declaration too. An edge DECLARED `('group', target)` between two public claims
/// keeps exactly that tuple through apply AND reverse. A reverse that recomputed
/// the edge from its (both public again) endpoints would make it PUBLIC.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_group_edge_keeps_its_exact_tuple_through_apply_and_reverse(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let declared = (fx.target, "group".to_string(), None);
    assert_eq!(edge(&pool, fx.e_ab_declared).await, declared);
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(edge(&pool, fx.e_ab_declared).await, declared);
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(row(&pool, "claims", fx.a).await, publ(WORLD));
    assert_eq!(
        edge(&pool, fx.e_ab_declared).await,
        declared,
        "F2: the declared group edge came back as something else (widened?)"
    );
}

/// A claim carrying ANOTHER group's declared edge is held: moving it would
/// move that group's edge into the target. Nothing at all is written, read
/// back from the database, and no audit row exists.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_whose_row_would_widen_into_the_target_is_held(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.h]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, false).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(
        r.stdout.contains(&format!(
            "HELD-UNDER-LOCK\t{}\tedges {}",
            fx.h, fx.e_hb_other
        )),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("claims moved: 0"), "{}", r.show());
    assert_same(&before, &snapshot(&pool, false).await, "held claim");
    assert!(
        audit_rows(&pool).await.is_empty(),
        "nothing changed, so no audit row"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Refusals
// ─────────────────────────────────────────────────────────────────────────────

/// A public claim owned by a group other than the world group is held (only
/// the world-owned corpus moves), and nothing is written; with
/// `--allow-non-world-owner` it moves.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_world_owned_claim_is_held_unless_allowed(pool: PgPool) {
    let fx = seed(&pool).await;
    let personal = fixture::seed_public_claim(&pool, fx.stranger, "personal-owned").await;
    exec(
        &pool,
        &format!(
            "UPDATE claims SET owner_group_id = '{}' WHERE id = '{personal}'",
            fx.stranger_group
        ),
    )
    .await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[personal]);
    let before = snapshot(&pool, false).await;
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(0),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(
        r.stdout.contains(&format!(
            "HELD\t{personal}\tpublic but owned by group {}",
            fx.stranger_group
        )),
        "{}",
        r.show()
    );
    assert_same(&before, &snapshot(&pool, false).await, "non-world claim");
    assert!(!mf.exists());
    assert!(audit_rows(&pool).await.is_empty());

    let mf2 = dir.join("m2.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf2,
            apply_count: Some(1),
            extra: &["--allow-non-world-owner"],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "claims", personal).await, grp(fx.target));
}

/// Backlog 57e9be7a. A public claim the TARGET group already owns (what
/// MCP/HTTP creation leaves in its author's personal group) is narrowed in
/// place: visibility `public` -> `group`, owner unchanged, and its derived rows
/// follow as for a move. The plan counted such a claim eligible while the
/// UPDATE's `owner_group_id IS DISTINCT FROM target` skipped it, so the batch
/// rolled back on "moved 0 row(s), the batch planned 1" and a claim could only
/// be made private by moving it into a DIFFERENT group. The reversal restores
/// every row byte for byte.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_claim_the_target_already_owns_is_narrowed_in_place(pool: PgPool) {
    let fx = seed(&pool).await;
    let own = fixture::seed_public_claim(&pool, fx.operator, "target-owned, public").await;
    exec(
        &pool,
        &format!(
            "UPDATE claims SET owner_group_id = '{}' WHERE id = '{own}'",
            fx.target
        ),
    )
    .await;
    let ev = evidence(&pool, own, "evidence of the target-owned claim").await;
    assert_eq!(row(&pool, "claims", own).await, publ(fx.target));
    assert_eq!(row(&pool, "evidence", ev).await, publ(fx.target));

    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[own]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &["--allow-non-world-owner"],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "claims", own).await, grp(fx.target));
    assert_eq!(
        row(&pool, "evidence", ev).await,
        grp(fx.target),
        "the claim's evidence narrows with it"
    );

    // A re-run counts it done rather than eligible.
    let mf2 = dir.join("m2.jsonl");
    let again = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf2,
            apply_count: Some(0),
            extra: &["--allow-non-world-owner"],
        },
    )
    .await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert!(
        again.stdout.contains("0 eligible, 0 held, 1 already"),
        "{}",
        again.show()
    );

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "in-place restrict then reverse",
    );
}

/// A target that does not exist, is not active, or that the operator does not
/// administer is refused before anything is written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bad_target_is_refused_and_nothing_is_written(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let before = snapshot(&pool, false).await;
    let cases: [(Uuid, &str); 3] = [
        (Uuid::new_v4(), "no such group"),
        (fx.k_group, "is not a live admin"),
        (WORLD, "world or seed"),
    ];
    for (target, needle) in cases {
        let mf = dir.join(format!("m-{target}.jsonl"));
        let r = restrict(
            &pool,
            Restrict {
                ids: &ids,
                target,
                operator: fx.operator,
                manifest: &mf,
                apply_count: Some(1),
                extra: &[],
            },
        )
        .await;
        assert_eq!(r.code, 1, "{}", r.show());
        assert!(r.stderr.contains(needle), "{needle}: {}", r.show());
        assert!(!mf.exists());
    }
    assert_same(&before, &snapshot(&pool, false).await, "refused targets");
    exec(
        &pool,
        &format!(
            "UPDATE groups SET status = 'suspended' WHERE id = '{}'",
            fx.target
        ),
    )
    .await;
    let suspended = snapshot(&pool, false).await;
    let mf = dir.join("m-suspended.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("not active"), "{}", r.show());
    assert!(!mf.exists());
    assert_same(
        &suspended,
        &snapshot(&pool, false).await,
        "suspended target",
    );
    assert!(audit_rows(&pool).await.is_empty());
}

/// With legacy permissive policies present, `--apply` refuses
/// and writes nothing (read back from the database, no manifest, no audit
/// row). With `--accept-unenforced` it moves the claim and says UNENFORCED in
/// its report and its audit row, and the reversal still restores everything.
#[sqlx::test(migrations = "../../migrations")]
async fn legacy_permissive_policies_refuse_apply_unless_accepted_and_the_run_says_unenforced(
    pool: PgPool,
) {
    let fx = seed(&pool).await;
    seed_legacy_permissive_policies(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let before = snapshot(&pool, false).await;
    let before_stripped = snapshot(&pool, true).await;
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stdout.contains("WARNING: UNENFORCED"), "{}", r.show());
    assert!(
        r.stderr.contains("--accept-unenforced") && r.stderr.contains("claims_privacy"),
        "{}",
        r.show()
    );
    assert_same(
        &before,
        &snapshot(&pool, false).await,
        "refused unenforced run",
    );
    assert!(!mf.exists());
    assert!(audit_rows(&pool).await.is_empty());

    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &["--accept-unenforced"],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "claims", fx.a).await, grp(fx.target));
    assert!(r.stdout.contains("enforcement: UNENFORCED"), "{}", r.show());
    let audit = audit_rows(&pool).await;
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0].2["enforcement"]["state"], "UNENFORCED");
    assert!(audit[0].2["enforcement"]["by"]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "claims_privacy"));

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before_stripped,
        &snapshot(&pool, true).await,
        "unenforced apply then reverse",
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit
// ─────────────────────────────────────────────────────────────────────────────

/// One `security_events` row per applied run and one per applied reversal,
/// attributed to the operator, naming the ruling, the target, the counts, the
/// operator login, and binding the manifest by digest (header line on apply,
/// the whole file on reverse) and the id file by digest.
#[sqlx::test(migrations = "../../migrations")]
async fn the_audit_rows_name_the_act(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let rows = audit_rows(&pool).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (ty, agent, d) = &rows[0];
    assert_eq!(ty, "privatization.cli_restrict");
    assert_eq!(*agent, Some(fx.operator));
    let session_user: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    let text = std::fs::read_to_string(&mf).unwrap();
    let header_line = text.lines().next().unwrap();
    let sha = |b: &[u8]| epigraph_cli::operator::restrict::sha256_hex(b);
    assert_eq!(d["ruling"], RULING);
    assert_eq!(d["reason"], "test");
    assert_eq!(d["target_group_id"], fx.target.to_string());
    assert_eq!(d["operator"]["session_user"], session_user);
    assert_eq!(d["manifest_header_sha256"], sha(header_line.as_bytes()));
    assert_eq!(d["claims_file_sha256"], sha(&std::fs::read(&ids).unwrap()));
    assert_eq!(d["planned"]["eligible"], 1);
    assert_eq!(d["planned"]["requested"], 1);
    assert_eq!(d["first_batch"]["claims_moved"], 1);
    assert_eq!(d["enforcement"]["state"], "ENFORCED");

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    let rows = audit_rows(&pool).await;
    assert_eq!(rows.len(), 2, "{rows:?}");
    let (ty, agent, d) = &rows[1];
    assert_eq!(ty, "privatization.cli_restrict_reverse");
    assert_eq!(*agent, Some(fx.operator));
    assert_eq!(
        d["manifest_sha256"],
        sha(&std::fs::read(&mf).unwrap()),
        "the reverse row binds the whole manifest file"
    );
    assert_eq!(d["ruling"], RULING);
    assert_eq!(d["first_batch"]["claims_restored"], 1);
}

// ─────────────────────────────────────────────────────────────────────────────
// Durability, resumability, cross-batch edges
// ─────────────────────────────────────────────────────────────────────────────

/// The manifest holds every row's prior BEFORE the write: a batch whose claims
/// UPDATE fails (a test trigger raises) leaves the database unchanged, no
/// audit row, and a manifest that already records the claim and each of its
/// rows with their exact prior tuples.
#[sqlx::test(migrations = "../../migrations")]
async fn the_manifest_is_on_disk_before_the_write(pool: PgPool) {
    let fx = seed(&pool).await;
    exec(
        &pool,
        &format!(
            "CREATE FUNCTION test_refuse_claim_update() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN IF NEW.id = '{}' THEN RAISE EXCEPTION 'test: refuse this write'; END IF; \
             RETURN NEW; END $$",
            fx.a
        ),
    )
    .await;
    exec(
        &pool,
        "CREATE TRIGGER test_refuse_claim_update BEFORE UPDATE ON claims \
         FOR EACH ROW EXECUTE FUNCTION test_refuse_claim_update()",
    )
    .await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, false).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 2, "{}", r.show());
    assert!(r.stdout.contains("test: refuse this write"), "{}", r.show());
    assert_same(&before, &snapshot(&pool, false).await, "failed batch");
    assert!(audit_rows(&pool).await.is_empty());
    let m = epigraph_cli::operator::manifest::read(&mf).expect("manifest");
    let prior: BTreeMap<(String, String), &epigraph_cli::operator::manifest::Record> = m
        .records
        .iter()
        .filter(|r| !r.after)
        .map(|r| ((r.table.clone(), r.id.to_string()), r))
        .collect();
    let q = |id: Uuid| format!("\"{id}\"");
    let rec = |t: &str, id: Uuid| prior.get(&(t.to_string(), q(id))).copied();
    let c = rec("claims", fx.a).expect("the claim's prior");
    assert_eq!((c.owner_group_id, c.visibility.as_str()), (WORLD, "public"));
    let w = rec("evidence", fx.ev_w).expect("the writer-owned row's prior");
    assert_eq!(
        (w.owner_group_id, w.visibility.as_str(), w.writer_owned),
        (fx.stranger_group, "public", Some(true))
    );
    let e = rec("edges", fx.e_ab_declared).expect("the declared edge's prior");
    assert_eq!(
        (e.owner_group_id, e.visibility.as_str(), e.co_owner_group_id),
        (fx.target, "group", Some(None))
    );
    let e = rec("edges", fx.e_ad).expect("the A-D edge's prior");
    assert_eq!(
        (e.owner_group_id, e.visibility.as_str()),
        (fx.k_group, "group")
    );
    assert!(
        m.records.iter().all(|r| !r.after),
        "no post record may exist for a batch that did not commit"
    );
}

/// An interrupted run (stopped by `--max-batches`) resumes: a re-run with a new
/// manifest moves exactly what is left, and both manifests in one reverse
/// restore every row byte for byte.
#[sqlx::test(migrations = "../../migrations")]
async fn an_interrupted_run_resumes_and_both_manifests_reverse(pool: PgPool) {
    let fx = seed(&pool).await;
    let c2 = fixture::seed_public_claim(&pool, fx.operator, "second").await;
    let c3 = fixture::seed_public_claim(&pool, fx.operator, "third").await;
    let _e23 = fixture::seed_edge(&pool, c2, c3).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, c2, c3]);
    let before = snapshot(&pool, true).await;
    let m1 = dir.join("m1.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &m1,
            apply_count: Some(3),
            extra: &["--batch-size", "1", "--max-batches", "1"],
        },
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(
        r.stdout.contains("STOPPED by --max-batches"),
        "{}",
        r.show()
    );
    assert_eq!(row(&pool, "claims", fx.a).await, grp(fx.target));
    assert_eq!(row(&pool, "claims", c2).await, publ(WORLD));

    let m2 = dir.join("m2.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &m2,
            apply_count: Some(2),
            extra: &["--batch-size", "1"],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout
            .contains("PLAN: 3 requested, 2 eligible, 0 held, 1 already"),
        "{}",
        r.show()
    );
    for c in [fx.a, c2, c3] {
        assert_eq!(row(&pool, "claims", c).await, grp(fx.target));
    }
    assert_eq!(audit_rows(&pool).await.len(), 2, "one row per applied run");

    let rv = reverse(&pool, &[&m1, &m2], &["--batch-size", "1"], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "resumed run reversed",
    );
}

/// An edge between two claims the run moved is not put back on its recorded
/// PUBLIC tuple while one of them is still restricted (held by the reversal):
/// it keeps the narrow meet. Once that claim is reversible and reversed, the
/// edge is restored exactly.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_is_not_widened_while_its_other_moved_endpoint_is_held(pool: PgPool) {
    let fx = seed(&pool).await;
    let c2 = fixture::seed_public_claim(&pool, fx.operator, "second").await;
    let e = fixture::seed_edge_owned_by(&pool, fx.a, c2, "public", fx.stranger_group).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, c2]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(2),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(edge(&pool, e).await, (fx.target, "group".into(), None));
    // A row written on c2 after the restriction is group-private and unrecorded:
    // restoring c2 would widen it, so the reversal must HOLD c2.
    let late = evidence(&pool, c2, "written after the restriction").await;
    assert_eq!(row(&pool, "evidence", late).await, grp(fx.target));
    let rv = reverse(&pool, &[&mf], &["--batch-size", "1"], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(rv.stdout.contains(&format!("HELD\t{c2}")), "{}", rv.show());
    assert_eq!(row(&pool, "claims", fx.a).await, publ(WORLD));
    assert_eq!(row(&pool, "claims", c2).await, grp(fx.target));
    assert_eq!(
        edge(&pool, e).await,
        (fx.target, "group".into(), None),
        "the edge must keep the meet of A (public again) and c2 (still in the target), not its \
         recorded public tuple"
    );
    assert!(
        rv.stdout.contains("1 edge(s) left on their narrow meet"),
        "{}",
        rv.show()
    );
    // The late row goes; the reversal then finishes and restores the edge.
    exec(&pool, &format!("DELETE FROM evidence WHERE id = '{late}'")).await;
    let rv = reverse(&pool, &[&mf], &["--batch-size", "1"], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(&before, &snapshot(&pool, true).await, "held then finished");
}

// ─────────────────────────────────────────────────────────────────────────────
// Edges with an EVIDENCE endpoint: the narrowest of their endpoints
// ─────────────────────────────────────────────────────────────────────────────

/// An edge between any two nodes (`claim` or `evidence`), stamped by the
/// tenancy trigger from its endpoints; with `force`, its tenancy is then set
/// to exactly `(visibility, owner, co_owner)`.
async fn node_edge(
    pool: &PgPool,
    (src, src_ty): (Uuid, &str),
    (tgt, tgt_ty): (Uuid, &str),
    force: Option<(&str, Uuid, Option<Uuid>)>,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5, 'supports')",
    )
    .bind(id)
    .bind(src)
    .bind(src_ty)
    .bind(tgt)
    .bind(tgt_ty)
    .execute(pool)
    .await
    .expect("seed node edge");
    if let Some((v, o, co)) = force {
        sqlx::query(
            "UPDATE edges SET visibility = $2, owner_group_id = $3, co_owner_group_id = $4 \
              WHERE id = $1",
        )
        .bind(id)
        .bind(v)
        .bind(o)
        .bind(co)
        .execute(pool)
        .await
        .expect("force edge tenancy");
    }
    id
}

/// Edges touching `claims` or their evidence that are PUBLIC while one of their
/// endpoints is not: the shape the operator's rule forbids ("an edge goes
/// invisible if one endpoint is invisible").
async fn visible_edges_with_an_invisible_endpoint(pool: &PgPool, claims: &[Uuid]) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT e.id FROM edges e \
           CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s \
           CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t \
          WHERE e.visibility = 'public' AND (s.v <> 'public' OR t.v <> 'public') \
            AND (e.source_id = ANY($1) OR e.target_id = ANY($1) \
                 OR e.source_id IN (SELECT id FROM evidence WHERE claim_id = ANY($1)) \
                 OR e.target_id IN (SELECT id FROM evidence WHERE claim_id = ANY($1))) \
          ORDER BY 1",
    )
    .bind(claims)
    .fetch_all(pool)
    .await
    .expect("visible edges with an invisible endpoint")
}

/// claim->evidence and evidence->evidence edges whose evidence endpoint moves
/// with its claim narrow to the narrowest of their endpoints, exactly as a
/// claim-endpoint edge does; an edge already narrower than that keeps its
/// tuple; no visible edge is left with an invisible endpoint; the dry run
/// reports the count; and the reversal restores every one byte for byte.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_endpoint_edges_narrow_on_apply_and_restore_exactly(pool: PgPool) {
    let fx = seed(&pool).await;
    let ev_b = evidence(&pool, fx.b, "B's evidence").await;
    let x_ce = node_edge(&pool, (fx.b, "claim"), (fx.ev_a, "evidence"), None).await;
    let x_ee = node_edge(&pool, (fx.ev_a, "evidence"), (ev_b, "evidence"), None).await;
    let x_narrow = node_edge(
        &pool,
        (fx.ev_a, "evidence"),
        (ev_b, "evidence"),
        Some(("group", fx.target, Some(fx.k_group))),
    )
    .await;
    assert_eq!(edge(&pool, x_ce).await, (WORLD, "public".into(), None));
    assert_eq!(edge(&pool, x_ee).await, (WORLD, "public".into(), None));
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let before = snapshot(&pool, true).await;

    let dry = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &dir.join("dry.jsonl"),
            apply_count: None,
            extra: &[],
        },
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains("EVIDENCE-ENDPOINT-EDGES\t3\t") && dry.stdout.contains("narrowed"),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("edges: rows moved: 4"),
        "{}",
        dry.show()
    );

    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let g = fx.target;
    assert_eq!(row(&pool, "evidence", fx.ev_a).await, grp(g));
    assert_eq!(
        edge(&pool, x_ce).await,
        (g, "group".into(), None),
        "claim(public) -> evidence(now in the target): the narrow tuple, as for a claim endpoint"
    );
    assert_eq!(
        edge(&pool, x_ee).await,
        (g, "group".into(), None),
        "evidence(now in the target) -> evidence(public): the narrow tuple"
    );
    assert_eq!(
        edge(&pool, x_narrow).await,
        (g, "group".into(), Some(fx.k_group)),
        "an edge already narrower than its endpoints keeps its tuple"
    );
    assert_eq!(
        visible_edges_with_an_invisible_endpoint(&pool, &[fx.a]).await,
        Vec::<Uuid>::new()
    );

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "evidence edges reversed",
    );
}

/// An evidence->evidence edge between two claims the run moved is not put back
/// on its recorded PUBLIC tuple while the other claim is still restricted
/// (held by the reversal); once that claim is reversed, the edge is restored
/// exactly.
#[sqlx::test(migrations = "../../migrations")]
async fn an_evidence_edge_is_not_widened_while_its_other_moved_endpoint_is_held(pool: PgPool) {
    let fx = seed(&pool).await;
    let c2 = fixture::seed_public_claim(&pool, fx.operator, "second").await;
    let ev_c2 = evidence(&pool, c2, "c2's evidence").await;
    let x = node_edge(&pool, (fx.ev_a, "evidence"), (ev_c2, "evidence"), None).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, c2]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(2),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(edge(&pool, x).await, (fx.target, "group".into(), None));
    let late = evidence(&pool, c2, "written after the restriction").await;
    let rv = reverse(&pool, &[&mf], &["--batch-size", "1"], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert_eq!(row(&pool, "evidence", fx.ev_a).await, publ(WORLD));
    assert_eq!(row(&pool, "evidence", ev_c2).await, grp(fx.target));
    assert_eq!(
        edge(&pool, x).await,
        (fx.target, "group".into(), None),
        "the edge must stay narrow while its other moved endpoint is still restricted"
    );
    assert_eq!(
        visible_edges_with_an_invisible_endpoint(&pool, &[fx.a, c2]).await,
        Vec::<Uuid>::new()
    );
    exec(&pool, &format!("DELETE FROM evidence WHERE id = '{late}'")).await;
    let rv = reverse(&pool, &[&mf], &["--batch-size", "1"], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(&before, &snapshot(&pool, true).await, "held then finished");
}

/// A claim whose EVIDENCE carries another group's declared edge is held:
/// narrowing that edge into the target would make it readable to the target's
/// members. Nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_whose_evidence_edge_would_widen_is_held(pool: PgPool) {
    let fx = seed(&pool).await;
    let h2 = fixture::seed_public_claim(&pool, fx.operator, "carries H's evidence edge").await;
    let ev_h2 = evidence(&pool, h2, "h2's evidence").await;
    let x = node_edge(
        &pool,
        (ev_h2, "evidence"),
        (fx.b, "claim"),
        Some(("group", fx.other_group, None)),
    )
    .await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[h2]);
    let before = snapshot(&pool, false).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &dir.join("m.jsonl"),
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(
        r.stdout
            .contains(&format!("HELD-UNDER-LOCK\t{h2}\tedges {x}")),
        "{}",
        r.show()
    );
    assert_same(
        &before,
        &snapshot(&pool, false).await,
        "held evidence-edge claim",
    );
    assert!(audit_rows(&pool).await.is_empty());
}

/// A link from a claim to its own evidence is met by the trigger, which goes by the
/// claim. Where it needs the target and a third group together, that would open it to
/// the target alone, so the claim is held, and the batch's other claim still moves.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claims_own_evidence_link_that_needs_a_third_group_too_holds_it(pool: PgPool) {
    let fx = seed(&pool).await;
    let c = fixture::seed_public_claim(&pool, fx.operator, "held with its evidence").await;
    let free = fixture::seed_public_claim(&pool, fx.operator, "moves").await;
    let ev = evidence(&pool, c, "its evidence").await;
    let both = ("group", fx.target, Some(fx.other_group));
    let link = node_edge(&pool, (c, "claim"), (ev, "evidence"), Some(both)).await;
    let before = edge(&pool, link).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c, free]);
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &dir.join("m.jsonl"),
            apply_count: Some(2),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(
        r.stdout
            .contains(&format!("HELD-UNDER-LOCK\t{c}\tedges {link}")),
        "{}",
        r.show()
    );
    assert_eq!(edge(&pool, link).await, before, "the link");
    assert_eq!(row(&pool, "claims", c).await.1, "public", "the held claim");
    assert_eq!(
        row(&pool, "claims", free).await,
        grp(fx.target),
        "the other"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Nodes stay; only this claim's dependent and link rows narrow
// ─────────────────────────────────────────────────────────────────────────────

/// The classification of every table a restriction touches: DEPENDENT rows
/// (the claim's own) and LINK rows (an association of the claim with another
/// node) narrow. (Harvester fragments were NODES until migration 354 dropped
/// them.) A table the cascade gains without a decision here fails this test.
#[sqlx::test(migrations = "../../migrations")]
async fn every_touched_table_is_classified_node_link_or_dependent(pool: PgPool) {
    use epigraph_cli::operator::restrict::{role_of, Role};
    let mut conn = pool.acquire().await.unwrap();
    let specs = epigraph_cli::operator::tables::propagated_tables(&mut conn)
        .await
        .expect("propagated tables");
    let mut got: Vec<(String, Role)> = specs
        .iter()
        .map(|s| {
            (
                s.name.clone(),
                role_of(&s.name).expect("unclassified table"),
            )
        })
        .collect();
    got.sort_by(|a, b| a.0.cmp(&b.0));
    let want: Vec<(String, Role)> = [
        ("challenges", Role::Dependent),
        ("claim_cluster_membership", Role::Link),
        ("claim_clusters", Role::Link),
        ("claim_embeddings", Role::Dependent),
        ("claim_frames", Role::Link),
        ("claim_neighborhood_membership", Role::Link),
        ("claim_signature_revocations", Role::Dependent),
        ("claim_versions", Role::Dependent),
        ("claims", Role::Dependent),
        ("ds_bayesian_divergence", Role::Dependent),
        ("ds_combined_beliefs", Role::Dependent),
        ("edges", Role::Link),
        ("entity_mentions", Role::Link),
        ("evidence", Role::Dependent),
        ("experiment_entity_mentions", Role::Link),
        ("experiment_triples", Role::Dependent),
        ("mass_functions", Role::Dependent),
        ("reasoning_traces", Role::Dependent),
        ("triples", Role::Dependent),
    ]
    .into_iter()
    .map(|(t, r)| (t.to_string(), r))
    .collect();
    assert_eq!(got, want);
}

/// A cluster, a frame and the far-end claim and evidence of A's edges are
/// NODES: after restricting A they are byte-identical, the other member's link
/// rows are unchanged, and only A's own link rows (graph cluster membership,
/// k-means assignment, frame assignment) and A's edges narrow. The reversal
/// restores every row.
#[sqlx::test(migrations = "../../migrations")]
async fn connected_nodes_stay_and_only_this_claims_links_narrow(pool: PgPool) {
    let fx = seed(&pool).await;
    let g = fx.target;
    let run = Uuid::new_v4();
    let gc = Uuid::new_v4();
    exec(
        &pool,
        &format!(
            "INSERT INTO graph_clusters (id, run_id, label, size) VALUES ('{gc}', '{run}', 'c', 2)"
        ),
    )
    .await;
    for c in [fx.a, fx.b] {
        exec(
            &pool,
            &format!(
                "INSERT INTO claim_cluster_membership (claim_id, cluster_id, run_id) \
                 VALUES ('{c}', '{gc}', '{run}')"
            ),
        )
        .await;
        exec(
            &pool,
            &format!(
                "INSERT INTO claim_clusters (claim_id, cluster_id, centroid_distance, \
                   second_centroid_dist, boundary_ratio, silhouette_score, cluster_run_id) \
                 VALUES ('{c}', 7, 0.1, 0.2, 0.5, 0.3, '{run}')"
            ),
        )
        .await;
    }
    exec(
        &pool,
        &format!(
            "INSERT INTO claim_frames (claim_id, frame_id) VALUES ('{}', '{}')",
            fx.b, fx.frame
        ),
    )
    .await;
    let ev_b = evidence(&pool, fx.b, "B's evidence").await;
    let x_ee = node_edge(&pool, (fx.ev_a, "evidence"), (ev_b, "evidence"), None).await;
    let node_rows = |t: &'static str, cond: String| {
        let pool = pool.clone();
        async move {
            let rows: Vec<String> = sqlx::query_scalar(&format!(
                "SELECT to_jsonb(t)::text FROM {t} t WHERE {cond} ORDER BY 1"
            ))
            .fetch_all(&pool)
            .await
            .unwrap();
            rows
        }
    };
    let b_links = |pool: PgPool, b: Uuid| async move {
        let mut out = Vec::new();
        for t in [
            "claim_cluster_membership",
            "claim_clusters",
            "claim_frames",
            "evidence",
        ] {
            let rows: Vec<String> = sqlx::query_scalar(&format!(
                "SELECT to_jsonb(t)::text FROM {t} t WHERE claim_id = $1 ORDER BY 1"
            ))
            .bind(b)
            .fetch_all(&pool)
            .await
            .unwrap();
            out.push((t, rows));
        }
        out
    };
    let nodes_before = (
        node_rows("graph_clusters", format!("id = '{gc}'")).await,
        node_rows("frames", format!("id = '{}'", fx.frame)).await,
        node_rows("claims", format!("id = '{}'", fx.b)).await,
    );
    let b_before = b_links(pool.clone(), fx.b).await;
    let before = snapshot(&pool, true).await;

    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: g,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());

    let nodes_after = (
        node_rows("graph_clusters", format!("id = '{gc}'")).await,
        node_rows("frames", format!("id = '{}'", fx.frame)).await,
        node_rows("claims", format!("id = '{}'", fx.b)).await,
    );
    assert_eq!(nodes_before, nodes_after, "a connected NODE changed");
    assert_eq!(
        b_before,
        b_links(pool.clone(), fx.b).await,
        "B's own rows changed"
    );
    for t in ["claim_cluster_membership", "claim_clusters", "claim_frames"] {
        let rows: Vec<(Uuid, String)> = sqlx::query_as(&format!(
            "SELECT owner_group_id, visibility::text FROM {t} WHERE claim_id = $1"
        ))
        .bind(fx.a)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert!(!rows.is_empty(), "{t}: A has no row");
        assert!(
            rows.iter().all(|r| *r == grp(g)),
            "{t}: A's link rows {rows:?}"
        );
    }
    assert_eq!(edge(&pool, x_ee).await, (g, "group".into(), None));
    assert_eq!(row(&pool, "evidence", ev_b).await, publ(WORLD));

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "nodes and links reversed",
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Per-batch locks on edges (backlog 48f5cb6f)
// ─────────────────────────────────────────────────────────────────────────────

/// Open (and leave uncommitted) an edge INSERT from `from` to `to` on its own
/// transaction. Its tenancy trigger stamps the edge from the endpoints as this
/// statement reads them, i.e. BEFORE any batch that runs while it is open.
async fn open_edge_insert(
    pool: &PgPool,
    from: Uuid,
    to: Uuid,
) -> (sqlx::Transaction<'static, sqlx::Postgres>, Uuid, i32) {
    let mut tx = pool.begin().await.expect("begin");
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'supports')",
    )
    .bind(id)
    .bind(from)
    .bind(to)
    .execute(&mut *tx)
    .await
    .expect("concurrent edge insert");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("pid");
    (tx, id, pid)
}

/// Spawn the binary with `args`, wait until it is BLOCKED behind backend
/// `pid` (`pg_blocking_pids`), then commit `tx` and collect the run. Panics
/// if the binary finishes before it ever waits on the open transaction: that
/// is a batch that ran past an uncommitted edge insert on its claim.
async fn run_blocked_behind(
    pool: &PgPool,
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
    pid: i32,
    args: &[&str],
) -> Run {
    let url = fixture::database_url_for(pool).await;
    let mut child = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, &url)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn epigraph-operator");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let out = child.wait_with_output().expect("output");
            panic!(
                "{} finished ({status}) without waiting for the open edge insert\n\
                 --- stdout\n{}\n--- stderr\n{}",
                args[0],
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE $1 = ANY (pg_blocking_pids(pid)))",
        )
        .bind(pid)
        .fetch_one(pool)
        .await
        .expect("pg_blocking_pids");
        if blocked {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{} never blocked on the open insert",
            args[0]
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tx.commit().await.expect("commit the concurrent insert");
    let out = child.wait_with_output().expect("output");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn restrict_args<'a>(
    ids: &'a str,
    target: &'a str,
    op: &'a str,
    mf: &'a str,
    apply: bool,
) -> Vec<&'a str> {
    let mut a = vec![
        "restrict-claims",
        "--claims-file",
        ids,
        "--target-group",
        target,
        "--operator",
        op,
        "--manifest-out",
        mf,
        "--lock-timeout",
        "60s",
    ];
    if apply {
        a.extend([
            "--apply",
            "--confirm-count",
            "1",
            "--ruling",
            RULING,
            "--reason",
            "test",
        ]);
    }
    a
}

/// A concurrent edge INSERT on the claim being restricted, open when the batch
/// starts: its trigger stamped A's PUBLIC tuple. The batch waits for it (it
/// holds SHARE ROW EXCLUSIVE on `edges`), then sees the committed edge and
/// narrows it with A. Without the lock the batch would commit past the
/// invisible row, which would then commit PUBLIC on a claim now in the target.
#[sqlx::test(migrations = "../../migrations")]
async fn a_concurrent_edge_insert_on_a_restricted_claim_is_waited_for_and_narrowed(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let (tx, late, pid) = open_edge_insert(&pool, fx.a, fx.b).await;
    let (target, op) = (fx.target.to_string(), fx.operator.to_string());
    let args = restrict_args(
        ids.to_str().unwrap(),
        &target,
        &op,
        mf.to_str().unwrap(),
        true,
    );
    let run = run_blocked_behind(&pool, tx, pid, &args).await;
    assert_eq!(run.code, 0, "{}", run.show());
    assert_eq!(row(&pool, "claims", fx.a).await, grp(fx.target));
    assert_eq!(
        edge(&pool, late).await,
        (fx.target, "group".to_string(), None),
        "the edge committed during the batch was narrowed with its claim\n{}",
        run.show()
    );
    let locked: Vec<&str> = run
        .stdout
        .lines()
        .find_map(|l| l.strip_prefix("LOCKED-PER-BATCH\t"))
        .and_then(|rest| rest.split('\t').next())
        .map(|list| list.split(',').collect())
        .unwrap_or_default();
    assert!(
        locked.contains(&"edges"),
        "every batch locks edges; the plan's LOCKED-PER-BATCH list is {locked:?}\n{}",
        run.show()
    );
    // Migration 354 dropped the harvester tables; the fragment lock went with
    // them.
    assert!(
        !locked.iter().any(|t| t.starts_with("harvester_")),
        "{locked:?}"
    );
}

/// The dry run runs the same batches (rolled back), so it holds the same
/// locks: it too waits for an open edge insert on a listed claim, and writes
/// nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dry_run_also_waits_for_an_open_edge_insert(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let (tx, late, pid) = open_edge_insert(&pool, fx.a, fx.b).await;
    let (target, op) = (fx.target.to_string(), fx.operator.to_string());
    let args = restrict_args(
        ids.to_str().unwrap(),
        &target,
        &op,
        mf.to_str().unwrap(),
        false,
    );
    let run = run_blocked_behind(&pool, tx, pid, &args).await;
    assert_eq!(run.code, 0, "{}", run.show());
    assert_eq!(row(&pool, "claims", fx.a).await, publ(WORLD));
    assert_eq!(edge(&pool, late).await.1, "public", "{}", run.show());
    assert!(!mf.exists(), "a dry run must not write a manifest");
}

/// The reversal's batches hold the same locks: an edge INSERT on a restricted
/// claim, open when `reown-reverse` starts, is waited for (its trigger
/// stamped the claim's ('group', target) tuple, which a reversal committed
/// past it would leave on a claim that is public again).
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_waits_for_an_open_edge_insert_on_a_restricted_claim(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let (tx, late, pid) = open_edge_insert(&pool, fx.a, fx.b).await;
    let args = vec![
        "reown-reverse",
        "--manifest",
        mf.to_str().unwrap(),
        "--lock-timeout",
        "60s",
        "--apply",
    ];
    let run = run_blocked_behind(&pool, tx, pid, &args).await;
    // Under the lock the batch sees the committed edge: a non-public row the
    // manifest does not name, which restoring A would leave narrower than its
    // claim. So it HOLDS A, and A and that edge stay together in the target.
    assert_eq!(
        row(&pool, "claims", fx.a).await,
        grp(fx.target),
        "{}",
        run.show()
    );
    assert_eq!(
        edge(&pool, late).await,
        (fx.target, "group".to_string(), None),
        "{}",
        run.show()
    );
    assert!(
        run.stdout
            .contains(&format!("edges {late} is ({}, group", fx.target))
            && run.stdout.contains("was written after the restriction"),
        "the reversal names the edge it waited for\n{}",
        run.show()
    );
}

/// Migration 240 (backlog 88cf603b): a recorded run of a flat workflow claim
/// (`behavioral_executions.workflow_id` = the claim) follows the claim's
/// tenancy. Restricting the claim re-stamps the run, and the batch's census
/// accounts for that update rather than rolling the batch back as "a row
/// outside the eligible set changed"; the reversal restores it the same way.
/// Verified to fail without `tables::RunsFollow` wired into restrict's batch:
/// exit 2, `table behavioral_executions: ... (0, 1, 0) rows, the batch
/// accounts for (0, 0, 0)`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_flat_workflow_claims_recorded_run_follows_restrict_and_reverse(pool: PgPool) {
    let fx = seed(&pool).await;
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO behavioral_executions (workflow_id, goal_text, success) \
         VALUES ($1, 'a run of a flat workflow', true) RETURNING id",
    )
    .bind(fx.a)
    .fetch_one(&pool)
    .await
    .expect("a recorded run");
    assert_eq!(
        row(&pool, "behavioral_executions", run).await,
        row(&pool, "claims", fx.a).await,
        "PREMISE: the run carries its claim's pair"
    );
    let before = row(&pool, "claims", fx.a).await;
    assert_eq!(before.1, "public", "PREMISE: the claim starts public");

    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "claims", fx.a).await, grp(fx.target));
    assert_eq!(
        row(&pool, "behavioral_executions", run).await,
        grp(fx.target),
        "the run narrows with its flat workflow claim"
    );

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(row(&pool, "claims", fx.a).await, before);
    assert_eq!(
        row(&pool, "behavioral_executions", run).await,
        before,
        "the reversal restores the run with its claim"
    );
}

/// A `provenance_log` row about `(kind, record)`, written on the harness
/// superuser; migration 421's stamp gives it the record's pair.
async fn provenance_row(pool: &PgPool, kind: &str, record: Uuid) -> Uuid {
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, created_at, updated_at) \
         VALUES ($1, $2, '95c3f4fc-restrict-client', 'human', ARRAY['claims:write'], \
                 ARRAY['claims:write'], 'active', now(), now())",
    )
    .bind(client)
    .bind(client.to_string())
    .execute(pool)
    .await
    .expect("an oauth client");
    sqlx::query_scalar(
        "INSERT INTO provenance_log \
           (record_type, record_id, action, submitted_by, principal_id, authorization_chain, \
            authorization_type, content_hash, provenance_sig, token_jti, scopes_used) \
         VALUES ($1, $2, 'create', $3, $3, ARRAY['00000000-0000-0000-0000-000000000001'::uuid], \
                 'auto_policy', '\\x00'::bytea, '\\x'::bytea, gen_random_uuid(), \
                 ARRAY['claims:write']) RETURNING id",
    )
    .bind(kind)
    .bind(record)
    .bind(client)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("a provenance row about {kind} {record}: {e}"))
}

/// Migration 421 (backlog 95c3f4fc): a claim's provenance rows, and those of
/// its evidence and trace, follow the claim when `restrict-claims` narrows it
/// and when the reversal restores it. The follow triggers' UPDATEs are rows
/// the batch's census must account for, or it rolls the batch back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claims_provenance_rows_follow_restrict_and_reverse(pool: PgPool) {
    let fx = seed(&pool).await;
    let rows = [
        provenance_row(&pool, "claim", fx.a).await,
        provenance_row(&pool, "evidence", fx.ev_a).await,
        provenance_row(&pool, "trace", fx.trace).await,
    ];
    // Every edge on A, whatever the batch does to it: each row must carry its
    // edge's pair after the batch and after the reversal.
    let edge_ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM edges WHERE source_id = $1 OR target_id = $1")
            .bind(fx.a)
            .fetch_all(&pool)
            .await
            .expect("A's edges");
    assert!(edge_ids.contains(&fx.e_ad), "PREMISE: A has edges");
    let mut edge_rows = Vec::new();
    for e in &edge_ids {
        edge_rows.push((*e, provenance_row(&pool, "edge", *e).await));
    }
    let edge_pairs = |pool: PgPool, edge_rows: Vec<(Uuid, Uuid)>| async move {
        let mut out = Vec::new();
        for (e, p) in edge_rows {
            let edge: (Uuid, String, Option<Uuid>) = sqlx::query_as(
                "SELECT owner_group_id, visibility::text, co_owner_group_id FROM edges WHERE id = $1",
            )
            .bind(e)
            .fetch_one(&pool)
            .await
            .expect("edge pair");
            let prov: (Uuid, String, Option<Uuid>) = sqlx::query_as(
                "SELECT owner_group_id, visibility::text, co_owner_group_id \
                   FROM provenance_log WHERE id = $1",
            )
            .bind(p)
            .fetch_one(&pool)
            .await
            .expect("provenance pair");
            out.push((e, edge, prov));
        }
        out
    };
    for (e, edge, prov) in edge_pairs(pool.clone(), edge_rows.clone()).await {
        assert_eq!(prov, edge, "PREMISE: edge {e}'s row carries its pair");
    }
    let before = row(&pool, "claims", fx.a).await;
    assert_eq!(before.1, "public", "PREMISE: the claim starts public");
    for p in rows {
        assert_eq!(
            row(&pool, "provenance_log", p).await,
            before,
            "PREMISE: the row carries its record's pair"
        );
    }

    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "claims", fx.a).await, grp(fx.target));
    for p in rows {
        assert_eq!(
            row(&pool, "provenance_log", p).await,
            grp(fx.target),
            "the provenance row narrows with its record"
        );
    }
    let narrowed = edge_pairs(pool.clone(), edge_rows.clone()).await;
    assert!(
        narrowed.iter().any(|(_, edge, _)| edge.1 == "group"),
        "PREMISE: the batch narrows at least one of A's edges: {narrowed:?}"
    );
    for (e, edge, prov) in narrowed {
        assert_eq!(prov, edge, "edge {e}'s row follows the batch");
    }

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(row(&pool, "claims", fx.a).await, before);
    for p in rows {
        assert_eq!(
            row(&pool, "provenance_log", p).await,
            before,
            "the reversal restores the provenance row with its record"
        );
    }
    for (e, edge, prov) in edge_pairs(pool.clone(), edge_rows).await {
        assert_eq!(prov, edge, "edge {e}'s row follows the reversal");
    }
}

/// Migration 457 (backlog 4e88eb1c): the reversal of a restrict WIDENS the
/// claim and its edges, and a payload row is not widened with its record. The
/// batch's follow check must accept the rows where they stood (it would
/// otherwise roll every such reversal back), while the claim's row without a
/// payload is restored.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_leaves_the_patch_rows_with_the_group(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let before = row(&pool, "claims", fx.a).await;
    assert_eq!(before.1, "public", "PREMISE: the claim starts public");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());

    // Both written while the claim is the group's.
    let create = provenance_row(&pool, "claim", fx.a).await;
    let mut patches = vec![patch_row(&pool, create, "claim", fx.a).await];
    let edge_ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM edges WHERE source_id = $1 OR target_id = $1")
            .bind(fx.a)
            .fetch_all(&pool)
            .await
            .expect("A's edges");
    for e in &edge_ids {
        patches.push(patch_row(&pool, create, "edge", *e).await);
    }
    let mut stood = Vec::new();
    for p in &patches {
        stood.push(row(&pool, "provenance_log", *p).await);
    }
    assert_eq!(row(&pool, "provenance_log", create).await, grp(fx.target));
    assert_eq!(stood[0], grp(fx.target));
    assert!(
        stood[1..].contains(&grp(fx.target)),
        "PREMISE: at least one edge narrowed into the group"
    );

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(row(&pool, "claims", fx.a).await, before);
    assert_eq!(
        row(&pool, "edges", fx.e_ab_writer).await.1,
        "public",
        "PREMISE: an edge published with the claim"
    );
    assert_eq!(
        row(&pool, "edges", fx.e_ad).await,
        grp(fx.k_group),
        "PREMISE: a co-owned edge that is now one co-owner's alone"
    );
    assert_eq!(
        row(&pool, "provenance_log", create).await,
        before,
        "the row without a payload is widened with its claim"
    );
    for (p, at) in patches.iter().zip(&stood) {
        assert_eq!(
            &row(&pool, "provenance_log", *p).await,
            at,
            "a patch row stays with the group that wrote it"
        );
    }
}

/// The ids among `ids` an `epigraph_app` session whose read set is exactly
/// `groups` reads from `provenance_log`.
async fn provenance_read_by(pool: &PgPool, groups: &[Uuid], ids: &[Uuid]) -> Vec<Uuid> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL SESSION AUTHORIZATION epigraph_app")
        .execute(&mut *tx)
        .await
        .expect("become epigraph_app");
    let csv: Vec<String> = groups.iter().map(Uuid::to_string).collect();
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, true), \
                set_config('epigraph.writable_group_ids', '', true), \
                set_config('epigraph.principal_id', '', true)",
    )
    .bind(csv.join(","))
    .execute(&mut *tx)
    .await
    .expect("stamp");
    let read: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM provenance_log WHERE id = ANY($1)")
        .bind(ids)
        .fetch_all(&mut *tx)
        .await
        .expect("read as epigraph_app");
    tx.rollback().await.expect("rollback");
    ids.iter().copied().filter(|i| read.contains(i)).collect()
}

/// Restrict public claim A and reverse it, with patches written BEFORE the
/// restrict: one on A (public), one on its edge to group K's claim D (K's
/// alone; co-owned by K and the target in between). After the reversal every
/// row is read by whom it was read by before.
async fn restrict_and_reverse_returns_the_patches(pool: &PgPool) {
    let fx = seed(pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let create = provenance_row(pool, "edge", fx.e_ad).await;
    let on_edge = patch_row(pool, create, "edge", fx.e_ad).await;
    let on_claim = patch_row(pool, create, "claim", fx.a).await;
    let rows = [create, on_edge, on_claim];
    let calibrate = |k: Vec<Uuid>, none: Vec<Uuid>, when: &str| {
        assert_eq!(
            k, rows,
            "{when}: K reads its edge's rows and the public patch"
        );
        assert_eq!(
            none,
            [on_claim],
            "{when}: anyone reads the public patch only"
        );
    };
    calibrate(
        provenance_read_by(pool, &[fx.k_group], &rows).await,
        provenance_read_by(pool, &[], &rows).await,
        "before",
    );

    let r = restrict(
        pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        provenance_read_by(pool, &[fx.k_group], &rows)
            .await
            .is_empty(),
        "PREMISE: restricted, the claim is the target's and the edge is co-owned"
    );
    assert_eq!(
        provenance_read_by(pool, &[fx.k_group, fx.target], &rows).await,
        rows
    );

    let rv = reverse(pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    calibrate(
        provenance_read_by(pool, &[fx.k_group], &rows).await,
        provenance_read_by(pool, &[], &rows).await,
        "after the reversal",
    );
}

/// Migration 457: a reversal gives the patches written before the restrict back
/// to the readers they were written for, and the follow check requires it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_returns_the_patches_written_before_the_restrict(pool: PgPool) {
    restrict_and_reverse_returns_the_patches(&pool).await;
}

/// The CLI is installed before migration 457: on a database without it (no
/// recorded pairs, 421's follow body) the same run works.
#[sqlx::test(migrations = false)]
async fn a_restrict_and_its_reversal_work_on_a_database_without_457(pool: PgPool) {
    let all = sqlx::migrate!("../../migrations");
    let below = sqlx::migrate::Migrator {
        migrations: all.iter().filter(|m| m.version < 457).cloned().collect(),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    let mut conn = pool.acquire().await.expect("acquire");
    below.run(&mut *conn).await.expect("migrate below 457");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);
    let table: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.provenance_log_written_tenancy')::text")
            .fetch_one(&pool)
            .await
            .expect("to_regclass");
    assert_eq!(table, None, "PREMISE: 457 has not run");
    restrict_and_reverse_returns_the_patches(&pool).await;
}

/// A maintenance login that may not read the recorded pairs fails loudly; it
/// must not take the database for one without migration 457, where a payload
/// row left behind is always excused. Calibrated: with the migration's own
/// grant the same login passes the check.
#[sqlx::test(migrations = "../../migrations")]
async fn a_login_that_cannot_read_the_written_pairs_is_an_error(pool: PgPool) {
    use epigraph_cli::operator::tables::RunsFollow;
    use sqlx::Connection;
    let fx = seed(&pool).await;
    let create = provenance_row(&pool, "claim", fx.a).await;
    patch_row(&pool, create, "claim", fx.a).await;

    let role = format!("restrict_maint_{}", Uuid::new_v4().simple());
    exec(
        &pool,
        &format!(
            "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER \
             IN ROLE epigraph_maintenance"
        ),
    )
    .await;
    let url = fixture::database_url_for(&pool).await;
    let (scheme, rest) = url.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials");
    let mut conn = sqlx::PgConnection::connect(&format!("{scheme}://{role}:probe-only@{host}"))
        .await
        .expect("connect as the maintenance login");

    let runs = RunsFollow::before(&mut conn, &[fx.a])
        .await
        .expect("snapshot")
        .expect("the claim has provenance rows");
    let violations = runs
        .expect_into(&mut conn, &mut BTreeMap::new())
        .await
        .expect("457 grants the maintenance role SELECT");
    assert!(violations.is_empty(), "nothing moved: {violations:?}");

    exec(
        &pool,
        "REVOKE ALL ON public.provenance_log_written_tenancy FROM epigraph_maintenance",
    )
    .await;
    let err = runs
        .expect_into(&mut conn, &mut BTreeMap::new())
        .await
        .expect_err("a login without SELECT must not pass for a database without 457");
    let said = format!("{err:#}");
    assert!(
        said.contains("permission denied for table provenance_log_written_tenancy"),
        "{said}"
    );
    conn.close().await.expect("close");
    exec(&pool, &format!("DROP ROLE {role}")).await;
}

/// The follow check, not only the trigger: with the return taken out of the
/// trigger's reach (its recorded pair is hidden from the follow function by a
/// body without that arm), a reversal that leaves a returning row behind is
/// refused and rolled back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_that_strands_a_returning_patch_is_refused(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let create = provenance_row(&pool, "edge", fx.e_ad).await;
    let patch = patch_row(&pool, create, "edge", fx.e_ad).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let restricted = row(&pool, "claims", fx.a).await;
    let replaced: bool = sqlx::query_scalar(
        "SELECT prosrc LIKE '%w.provenance_id = p.id%' FROM pg_proc \
          WHERE oid = 'public.epigraph_provenance_log_follow()'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("the follow body");
    assert!(replaced, "PREMISE: the body has the return arm");
    sqlx::raw_sql(
        "DO $x$ BEGIN EXECUTE replace(pg_get_functiondef(\
           'public.epigraph_provenance_log_follow()'::regprocedure), \
           'w.provenance_id = p.id', 'false'); END $x$",
    )
    .execute(&pool)
    .await
    .expect("a follow body that returns nothing");

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_ne!(rv.code, 0, "{}", rv.show());
    let said = format!("{}{}", rv.stdout, rv.stderr);
    assert!(
        said.contains(&format!("provenance_log {patch}")),
        "{}",
        rv.show()
    );
    assert_eq!(
        row(&pool, "claims", fx.a).await,
        restricted,
        "the refused batch is rolled back"
    );
}

/// A follow that MOVES a patch row to a group that is neither its record's nor
/// the one it stood in is refused, although the write that moved it is one of
/// several in the batch: the row is not "left behind", it was misplaced.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_that_sends_a_patch_to_another_group_is_refused(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let create = provenance_row(&pool, "claim", fx.a).await;
    let patch = patch_row(&pool, create, "claim", fx.a).await;
    let restricted = row(&pool, "claims", fx.a).await;
    assert_eq!(row(&pool, "provenance_log", patch).await, grp(fx.target));

    // The live follow body, with its last RETURN preceded by an UPDATE that
    // sends the claim's patch rows to an unrelated group.
    let def: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('public.epigraph_provenance_log_follow()'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .expect("the follow function");
    let at = def.rfind("RETURN").expect("a RETURN in the body");
    let broken = format!(
        "{}UPDATE public.provenance_log p \
              SET owner_group_id = '{}', visibility = 'group', co_owner_group_id = NULL \
            WHERE TG_ARGV[0] = 'claim' AND p.record_type = 'claim' AND p.record_id = NEW.id \
              AND p.tenancy_basis = 'record' AND p.patch_payload IS NOT NULL;\n    {}",
        &def[..at],
        fx.other_group,
        &def[at..]
    );
    sqlx::raw_sql(&broken)
        .execute(&pool)
        .await
        .expect("a follow that misplaces the patch rows");

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_ne!(rv.code, 0, "{}", rv.show());
    let said = format!("{}{}", rv.stdout, rv.stderr);
    assert!(
        said.contains(&format!("provenance_log {patch}: the row carries")),
        "{}",
        rv.show()
    );
    assert_eq!(
        row(&pool, "provenance_log", patch).await,
        grp(fx.target),
        "the refused batch is rolled back"
    );
    assert_eq!(row(&pool, "claims", fx.a).await, restricted);
}

/// Migration 457, a later move: a claim and its edge restricted into one group,
/// published by the reversal and restricted into ANOTHER group. The patch rows
/// already stand apart from their records; the follow check must accept them
/// there, and the second group gets none of them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_later_restrict_does_not_hand_over_the_kept_patch_rows(pool: PgPool) {
    let fx = seed(&pool).await;
    // A restrict moves claims only into a group the operator administers.
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(fx.other_group)
    .bind(fx.operator)
    .execute(&pool)
    .await
    .expect("make the operator an admin of the other group");
    // Not fixture claim A: its group-declared edge would (rightly) hold it.
    let c = fixture::seed_public_claim(&pool, fx.operator, "moves twice").await;
    let e = fixture::seed_edge(&pool, c, fx.b).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let (mf, mf2) = (dir.join("m.jsonl"), dir.join("m2.jsonl"));

    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let create = provenance_row(&pool, "claim", c).await;
    let patches = [
        patch_row(&pool, create, "claim", c).await,
        patch_row(&pool, create, "edge", e).await,
    ];
    for p in patches {
        assert_eq!(row(&pool, "provenance_log", p).await, grp(fx.target));
    }

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(row(&pool, "claims", c).await.1, "public", "PREMISE");
    assert_eq!(row(&pool, "edges", e).await.1, "public", "PREMISE");

    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.other_group,
            operator: fx.operator,
            manifest: &mf2,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    for (table, id) in [("claims", c), ("edges", e), ("provenance_log", create)] {
        assert_eq!(row(&pool, table, id).await, grp(fx.other_group), "{table}");
    }
    for p in patches {
        assert_eq!(
            row(&pool, "provenance_log", p).await,
            grp(fx.target),
            "a group the claim is restricted into later does not get the earlier patches"
        );
    }
}

/// A copy of the row `like` about `(kind, record)`, as a patch with a payload.
async fn patch_row(pool: &PgPool, like: Uuid, kind: &str, record: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO provenance_log \
           (record_type, record_id, action, submitted_by, principal_id, authorization_chain, \
            authorization_type, content_hash, provenance_sig, token_jti, scopes_used, \
            patch_payload) \
         SELECT $2, $3, 'patch', submitted_by, principal_id, authorization_chain, \
                authorization_type, content_hash, provenance_sig, gen_random_uuid(), \
                scopes_used, '[{\"before\": \"private\"}]'::jsonb \
           FROM provenance_log WHERE id = $1 RETURNING id",
    )
    .bind(like)
    .bind(kind)
    .bind(record)
    .fetch_one(pool)
    .await
    .expect("a patch row")
}

/// A figure's vector in a space (migration 449) carries its evidence row's
/// pair, so a batch that narrows the evidence narrows the vector with it, the
/// batch's own accounting admits that write, and the reversal restores it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_evidence_vector_follows_restrict_and_reverse(pool: PgPool) {
    let fx = seed(&pool).await;
    sqlx::query(
        "INSERT INTO evidence_embeddings (evidence_id, space_id, vector) \
         VALUES ($1, '7275ad55-8832-471a-a56d-3ffe62e04846', $2::vector)",
    )
    .bind(fx.ev_a)
    .bind(format!("[{}]", vec!["0.5"; 1024].join(",")))
    .execute(&pool)
    .await
    .expect("seed the vector");
    let vector_pair = || async {
        sqlx::query_as::<_, (Uuid, String)>(
            "SELECT owner_group_id, visibility::text FROM evidence_embeddings \
              WHERE evidence_id = $1",
        )
        .bind(fx.ev_a)
        .fetch_one(&pool)
        .await
        .expect("the vector's pair")
    };
    let before = row(&pool, "evidence", fx.ev_a).await;
    assert_eq!(before.1, "public", "PREMISE: the evidence starts public");
    assert_eq!(vector_pair().await, before, "PREMISE");

    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "evidence", fx.ev_a).await, grp(fx.target));
    assert_eq!(vector_pair().await, grp(fx.target));

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(row(&pool, "evidence", fx.ev_a).await, before);
    assert_eq!(vector_pair().await, before);
}

/// The reversal of a restrict widens the claim and its evidence together, then
/// puts the stranger's writer-owned evidence back on the stranger: that row, and
/// every follower of it, moves twice in one batch.
async fn followers_survive_restrict_and_reverse(pool: PgPool, kind: Follower) {
    let fx = seed(&pool).await;
    attach_to_every_parent(&pool, kind).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let moved = snapshot(&pool, true).await;
    assert_ne!(moved["evidence"], before["evidence"], "nothing moved");
    assert_every_follower_carries_its_parent(&pool, "after the restrict").await;

    let dry = reverse(&pool, &[&mf], &[], false).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_same(&moved, &snapshot(&pool, true).await, "dry reverse");

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "restrict then reverse",
    );
    assert_every_follower_carries_its_parent(&pool, "after the reversal").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn restrict_and_its_reversal_account_for_every_evidence_vector(pool: PgPool) {
    followers_survive_restrict_and_reverse(pool, Follower::Vector).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn restrict_and_its_reversal_account_for_every_provenance_row(pool: PgPool) {
    followers_survive_restrict_and_reverse(pool, Follower::Provenance).await;
}

/// A declared edge goes back by its declaration, and its tuple is settled from
/// that and its endpoints as they are at the reversal. The group of an endpoint
/// that has left it is not put back; a recorded declared group is; a recorded
/// group nothing explains holds the claim, names the edge and changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_edge_goes_back_by_its_declaration(pool: PgPool) {
    use declared_edges as de;
    let fx = seed(&pool).await;
    let left = de::declare(&pool, fx.b, fx.a, fx.target, None).await;
    let narrowed = de::declare(&pool, fx.a, fx.b, fx.target, None).await;
    let (alone, both) = ([fx.target], [fx.target, fx.k_group]);
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());

    // An edge narrowed since by its tuple alone: the reversal would lose it.
    de::narrow_unrecorded(&pool, left, fx.other_group).await;
    let narrowed_since = snapshot(&pool, false).await;
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(de::names_the_edge(&rv.stdout, left), "{}", rv.show());
    assert_same(
        &narrowed_since,
        &snapshot(&pool, false).await,
        "a held reversal",
    );
    de::drop_declared_co_owner(&pool, left).await;
    let before = snapshot(&pool, false).await;

    let third = (fx.target, Some(fx.k_group));
    let old = de::with_record(&mf, "old.jsonl", narrowed, third, None);
    let rv = reverse(&pool, &[&old], &[], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(de::names_the_edge(&rv.stdout, narrowed), "{}", rv.show());
    assert_same(&before, &snapshot(&pool, false).await, "a held reversal");

    // The public neighbour was K's when the record was made; the other edge
    // was declared to K too.
    let m = de::with_record(&mf, "a.jsonl", left, third, Some((&alone, &[fx.k_group])));
    let m = de::with_record(&m, "b.jsonl", narrowed, third, Some((&both, &[])));
    // A settling write that matches no row rolls the reversal back.
    de::skip_settling(&pool, true).await;
    let rv = reverse(&pool, &[&m], &[], true).await;
    assert_eq!(rv.code, 2, "{}", rv.show());
    assert!(de::not_settled(&rv.stdout, narrowed), "{}", rv.show());
    assert_same(&before, &snapshot(&pool, false).await, "rolled back");
    de::skip_settling(&pool, false).await;
    let rv = reverse(&pool, &[&m], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(row(&pool, "claims", fx.a).await, publ(WORLD));
    assert_eq!(de::groups_of(&pool, left).await, de::want(&alone, &alone));
    assert_eq!(de::groups_of(&pool, narrowed).await, de::want(&both, &both));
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
    let edge = de::declare(&pool, fx.b, fx.a, fx.target, None).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let other = de::narrow_open(&pool, edge, fx.k_group).await;
    let cmd = reverse_command(&pool, &mf).await;
    let (code, out, err) = de::reverse_behind(&pool, other, cmd).await;
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(row(&pool, "claims", fx.a).await, publ(WORLD));
    let both = [fx.target, fx.k_group];
    assert_eq!(de::groups_of(&pool, edge).await, de::want(&both, &both));
}

/// The other end of a declared edge, a frame, leaves its group in a session
/// the reversal waits behind: the edge is settled from the frame as it is then.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_counts_an_endpoints_change_it_waited_for(pool: PgPool) {
    use declared_edges as de;
    let fx = seed(&pool).await;
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, 'claim', $2, 'frame', 'supports', 'group', $3) RETURNING id",
    )
    .bind(fx.a)
    .bind(fx.frame)
    .bind(fx.target)
    .fetch_one(&pool)
    .await
    .expect("declare an edge to the frame");
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        &pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let set = "UPDATE frames SET visibility = $2, owner_group_id = $3 WHERE id = $1";
    sqlx::query(set)
        .bind(fx.frame)
        .bind("group")
        .bind(fx.k_group)
        .execute(&pool)
        .await
        .expect("the frame joins a group");
    let both = [fx.target, fx.k_group];
    assert_eq!(
        de::groups_of(&pool, edge).await,
        de::want(&both, &[fx.target])
    );
    let mut other = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL epigraph.allow_declassify = 'yes'")
        .execute(&mut *other)
        .await
        .expect("allow declassify");
    sqlx::query(set)
        .bind(fx.frame)
        .bind("public")
        .bind(WORLD)
        .execute(&mut *other)
        .await
        .expect("the frame leaves it");
    let cmd = reverse_command(&pool, &mf).await;
    let (code, out, err) = de::reverse_behind(&pool, other, cmd).await;
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(row(&pool, "claims", fx.a).await, publ(WORLD));
    let alone = [fx.target];
    assert_eq!(de::groups_of(&pool, edge).await, de::want(&alone, &alone));
}

// ─────────────────────────────────────────────────────────────────────────────
// A scheduled clustering run between the act and its reversal
// ─────────────────────────────────────────────────────────────────────────────

/// Restrict A after one clustering run, then run the clustering again.
/// Returns the manifest, the snapshot from before the act and both run ids.
async fn restricted_then_clustered(
    pool: &PgPool,
    fx: &Fx,
    dir: &Path,
) -> (PathBuf, BTreeMap<String, Vec<String>>, Uuid, Uuid) {
    let first = clustering_run::run(pool).await;
    let before = snapshot_sans_clustering(pool).await;
    let ids = ids_file(dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = restrict(
        pool,
        Restrict {
            ids: &ids,
            target: fx.target,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let second = clustering_run::run(pool).await;
    for run in [first, second] {
        clustering_run::assert_rows(pool, run, fx.a, &grp(fx.target), "PREMISE").await;
    }
    (mf, before, first, second)
}

async fn snapshot_sans_clustering(pool: &PgPool) -> BTreeMap<String, Vec<String>> {
    let mut s = snapshot(pool, true).await;
    for t in clustering_run::TABLES {
        s.remove(t).expect("a snapshot table");
    }
    s
}

/// A clustering run after a restriction writes a row per claim that no
/// manifest records. Those rows follow their claim: the reversal restores the
/// claim and every recorded row, and the run's rows end on the claim's tuple.
#[sqlx::test(migrations = "../../migrations")]
async fn a_clustering_run_after_the_act_does_not_hold_the_reversal(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let (mf, before, first, second) = restricted_then_clustered(&pool, &fx, &dir).await;

    let moved = snapshot(&pool, false).await;
    let dry = reverse(&pool, &[&mf], &[], false).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_same(&moved, &snapshot(&pool, false).await, "dry reverse");

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert!(rv.stdout.contains("claims restored: 1"), "{}", rv.show());
    assert!(
        rv.stdout
            .contains("2 clustering row(s) written since followed their claim"),
        "{}",
        rv.show()
    );
    assert_same(
        &before,
        &snapshot_sans_clustering(&pool).await,
        "reversed after a clustering run",
    );
    for run in [first, second] {
        clustering_run::assert_rows(&pool, run, fx.a, &publ(WORLD), "reversed").await;
    }

    let done = snapshot(&pool, false).await;
    let again = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert_same(&done, &snapshot(&pool, false).await, "second reverse");
}

/// The retention sweep deleted the rows the act recorded: nothing is left to
/// restore there, and the reversal goes through.
#[sqlx::test(migrations = "../../migrations")]
async fn swept_clustering_rows_do_not_hold_the_reversal(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let (mf, before, _, _) = restricted_then_clustered(&pool, &fx, &dir).await;
    clustering_run::sweep_every_run(&pool).await;
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot_sans_clustering(&pool).await,
        "reversed after the sweep",
    );
}

/// Only a clustering row that stands where its claim stands follows it. One
/// on another tuple holds the claim, as any row written since does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_clustering_row_off_its_claims_tuple_holds_the_reversal(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let (mf, _, _, second) = restricted_then_clustered(&pool, &fx, &dir).await;
    for t in clustering_run::TABLES {
        clustering_run::set_row(&pool, t, second, fx.a, &grp(fx.k_group)).await;
        let there = snapshot(&pool, false).await;
        let rv = reverse(&pool, &[&mf], &[], true).await;
        assert_eq!(rv.code, 3, "{t}: {}", rv.show());
        assert!(
            rv.stdout.contains(&format!("HELD\t{}\t{t} ", fx.a)),
            "{t}: {}",
            rv.show()
        );
        assert_same(&there, &snapshot(&pool, false).await, "a held reversal");
        clustering_run::set_row(&pool, t, second, fx.a, &grp(fx.target)).await;
    }
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
}
