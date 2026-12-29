//! `epigraph-operator regroup-claims` and its reversal through
//! `reown-reverse`, driven through the real binary against a `#[sqlx::test]`
//! database migrated 001 -> head.
//!
//! # The fixture
//!
//! Two team groups, SRC and DST, both administered by a registered human
//! operator, and a third group H that is not part of the act.
//!
//! * A: `('group', SRC)`, self-contained: its evidence, a reasoning trace, a
//!   BBA, a claim version and a frame assignment. Everything it carries moves
//!   with it.
//! * B: `('group', SRC)`, linked to S (`('group', SRC)`, NOT listed, so it
//!   stays) by a claim edge and by an evidence edge (B's evidence -> S's
//!   evidence), to a public claim P, and from a group-private workflow in SRC
//!   (`executes`). B moves; the edges to S become co-owned `(DST, group,
//!   co-owner SRC)`, readable only by a member of both, and so does the edge
//!   from the workflow, met with the workflow's own tuple
//!   (`(SRC, group, co-owner DST)`) by the tool and, since migration 219, by
//!   the cascade too.
//! * The holds: N is `('group', H)` (not the source's); Q is sealed; R carries
//!   an evidence row owned by H; V carries a PUBLIC evidence row; W carries
//!   PINNED evidence; E carries an edge to P DECLARED co-owned by H (the move's
//!   meet would drop H); U is a public claim (refused input).
//!
//! # What a snapshot is
//!
//! Every row of every table the run could reach, plus the control tables, as
//! `to_jsonb(row)::text`, sorted. `claims.updated_at` is stripped only in the
//! comparisons that span an apply (migration 001's trigger stamps it, and no
//! tool can put it back). `security_events` is compared on its own.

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
const RULING: &str = "test ruling: regroup between two team groups";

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
    let d = std::env::temp_dir().join(format!("operator-regroup-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

fn h32(seed: Uuid) -> Vec<u8> {
    seed.as_bytes().iter().copied().cycle().take(32).collect()
}

async fn exec(pool: &PgPool, sql: &str, ids: &[Uuid]) {
    let mut q = sqlx::query(sql);
    for id in ids {
        q = q.bind(*id);
    }
    q.execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixture
// ─────────────────────────────────────────────────────────────────────────────

#[allow(dead_code)]
struct Fx {
    operator: Uuid,
    operator_group: Uuid,
    src: Uuid,
    dst: Uuid,
    h_group: Uuid,
    frame: Uuid,
    a: Uuid,
    ev_a: Uuid,
    trace_a: Uuid,
    mf_a: Uuid,
    cv_a: Uuid,
    b: Uuid,
    ev_b: Uuid,
    s: Uuid,
    ev_s: Uuid,
    p: Uuid,
    e_bs: Uuid,
    e_bp: Uuid,
    e_ev_bs: Uuid,
    wf: Uuid,
    e_wf_b: Uuid,
    n: Uuid,
    q: Uuid,
    r: Uuid,
    ev_r_h: Uuid,
    v: Uuid,
    w: Uuid,
    e: Uuid,
    e_ep_declared: Uuid,
    u: Uuid,
}

async fn team_group(pool: &PgPool, label: &str, admin: Uuid) -> Uuid {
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
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(g)
    .bind(admin)
    .execute(pool)
    .await
    .expect("seed team membership");
    g
}

/// Make `agent` a live admin of `group` (a row the fixture adds directly).
async fn admin_of(pool: &PgPool, group: Uuid, agent: Uuid) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed admin membership");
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

/// An edge between two evidence rows, forced to `(owner, 'group')`.
async fn evidence_edge(pool: &PgPool, from: Uuid, to: Uuid, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'evidence', $3, 'evidence', 'supports')",
    )
    .bind(id)
    .bind(from)
    .bind(to)
    .execute(pool)
    .await
    .expect("seed evidence edge");
    exec(
        pool,
        "UPDATE edges SET owner_group_id = $2, visibility = 'group', co_owner_group_id = NULL \
          WHERE id = $1",
        &[id, owner],
    )
    .await;
    id
}

async fn seed(pool: &PgPool) -> Fx {
    let (operator, operator_group) = fixture::seed_human_operator(pool, "operator").await;
    let (h_agent, h_group) = fixture::seed_agent_with_group(pool, "h").await;
    let src = team_group(pool, "SRC team", operator).await;
    let dst = team_group(pool, "DST team", operator).await;
    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active')")
        .bind(src)
        .execute(pool)
        .await
        .expect("seed SRC key epoch");

    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses, owner_group_id, visibility) \
         VALUES ('regroup-frame', ARRAY['a','b'], $1, 'public') RETURNING id",
    )
    .bind(WORLD)
    .fetch_one(pool)
    .await
    .expect("seed frame");

    let gc = |content: &'static str| fixture::seed_group_claim(pool, operator, src, content);
    let a = gc("A: SRC, self-contained, moves").await;
    let b = gc("B: SRC, linked to S, moves").await;
    let s = gc("S: SRC, not listed, stays").await;
    let q = gc("Q: SRC, sealed").await;
    let r = gc("R: SRC, carries H's evidence").await;
    let v = gc("V: SRC, carries a public evidence row").await;
    let w = gc("W: SRC, carries pinned evidence").await;
    let e = gc("E: SRC, carries an edge declared co-owned by H").await;
    let n = fixture::seed_group_claim(pool, h_agent, h_group, "N: H's claim").await;
    let p = fixture::seed_public_claim(pool, operator, "P: public").await;
    let u = fixture::seed_public_claim(pool, operator, "U: public, listed").await;

    // A's own rows.
    let ev_a = evidence(pool, a, "A's evidence").await;
    let trace_a = fixture::seed_reasoning_trace(pool, a, "deductive").await;
    let mf_a: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
         VALUES ($1, $2, $3, '{\"a\": 1.0}') RETURNING id",
    )
    .bind(a)
    .bind(frame)
    .bind(operator)
    .fetch_one(pool)
    .await
    .expect("seed mass function");
    let cv_a: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_versions (claim_id, version_number, content, truth_value, created_by) \
         VALUES ($1, 1, 'v1', 0.5, $2) RETURNING id",
    )
    .bind(a)
    .bind(operator)
    .fetch_one(pool)
    .await
    .expect("seed claim version");
    exec(
        pool,
        "INSERT INTO claim_frames (claim_id, frame_id) VALUES ($1, $2)",
        &[a, frame],
    )
    .await;
    // B, S, P and their edges.
    let ev_b = evidence(pool, b, "B's evidence").await;
    let ev_s = evidence(pool, s, "S's evidence").await;
    let e_bs = fixture::seed_edge(pool, b, s).await;
    let e_bp = fixture::seed_edge(pool, b, p).await;
    let e_ev_bs = evidence_edge(pool, ev_b, ev_s, src).await;
    // A group-private workflow in SRC that executes B. Both are SRC's, so the
    // trigger stamps (SRC, group). Once B moves, the exact meet is (SRC,
    // group, co-owner DST): the cascade writes it itself since migration 219
    // (a workflow endpoint is met with its own row), and the tool writes the
    // same; the workflow row itself is a node and is not touched.
    let wf = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, owner_group_id, visibility) \
         VALUES ($1, 'regroup-fixture-wf', 0, 'goal', $2, 'group')",
    )
    .bind(wf)
    .bind(src)
    .execute(pool)
    .await
    .expect("seed workflow");
    let e_wf_b = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'workflow', $3, 'claim', 'executes')",
    )
    .bind(e_wf_b)
    .bind(wf)
    .bind(b)
    .execute(pool)
    .await
    .expect("seed executes edge");

    // The holds.
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
    )
    .bind(q)
    .bind(src)
    .execute(pool)
    .await
    .expect("seal Q");
    let ev_r_h = evidence(pool, r, "H's evidence on R").await;
    let ev_v = evidence(pool, v, "a public evidence row on V").await;
    let ev_w = evidence(pool, w, "pinned evidence on W").await;
    // E -> P (public), DECLARED narrower than its meet: co-owned by H. The
    // move's meet would be (DST, group), dropping H.
    let e_ep_declared = fixture::seed_edge(pool, e, p).await;
    exec(
        pool,
        "UPDATE edges SET owner_group_id = $2, visibility = 'group', co_owner_group_id = $3 \
          WHERE id = $1",
        &[e_ep_declared, src, h_group],
    )
    .await;
    // LAST: 070's insert arm re-syncs a table's rows to their claim on each
    // new insert for that claim.
    exec(
        pool,
        "UPDATE evidence SET owner_group_id = $2 WHERE id = $1",
        &[ev_r_h, h_group],
    )
    .await;
    exec(
        pool,
        "UPDATE evidence SET owner_group_id = $2, visibility = 'public' WHERE id = $1",
        &[ev_v, WORLD],
    )
    .await;
    exec(
        pool,
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'regroup fixture pin')",
        &[ev_w, operator],
    )
    .await;

    Fx {
        operator,
        operator_group,
        src,
        dst,
        h_group,
        frame,
        a,
        ev_a,
        trace_a,
        mf_a,
        cv_a,
        b,
        ev_b,
        s,
        ev_s,
        p,
        e_bs,
        e_bp,
        e_ev_bs,
        wf,
        e_wf_b,
        n,
        q,
        r,
        ev_r_h,
        v,
        w,
        e,
        e_ep_declared,
        u,
    }
}

fn ids_file(dir: &Path, name: &str, ids: &[Uuid]) -> PathBuf {
    let p = dir.join(name);
    let body: Vec<String> = ids.iter().map(ToString::to_string).collect();
    std::fs::write(&p, format!("# regroup fixture\n{}\n", body.join("\n"))).expect("ids file");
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
    "claim_encryption",
    "workflows",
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
          WHERE event_type LIKE 'privatization.cli_regroup%' ORDER BY created_at, event_type",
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

fn grp(g: Uuid) -> (Uuid, String) {
    (g, "group".into())
}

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

fn sorted(mut v: Vec<Uuid>) -> Vec<Uuid> {
    v.sort();
    v
}

struct Regroup<'a> {
    ids: &'a Path,
    src: Uuid,
    dst: Uuid,
    operator: Uuid,
    manifest: &'a Path,
    apply_count: Option<usize>,
    extra: &'a [&'a str],
}

async fn regroup(pool: &PgPool, r: Regroup<'_>) -> Run {
    let src = r.src.to_string();
    let dst = r.dst.to_string();
    let op = r.operator.to_string();
    let count = r.apply_count.map(|n| n.to_string());
    let mut args = vec![
        "regroup-claims",
        "--claims-file",
        r.ids.to_str().unwrap(),
        "--source-group",
        &src,
        "--target-group",
        &dst,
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

fn has_line(stdout: &str, prefix: &str, needles: &[&str]) -> bool {
    stdout
        .lines()
        .any(|l| l.starts_with(prefix) && needles.iter().all(|n| l.contains(n)))
}

// ─────────────────────────────────────────────────────────────────────────────
// Dry run
// ─────────────────────────────────────────────────────────────────────────────

/// A dry run executes every batch and rolls it back: every row is
/// byte-identical afterwards, no manifest and no audit row exist. The plan's
/// eligible count already excludes the row-level holds, every hold names its
/// reason, and every edge that becomes co-owned is reported with its other
/// end.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dry_run_writes_nothing_and_reports_holds_and_co_owned_edges(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(
        &dir,
        "ids.txt",
        &[fx.a, fx.b, fx.n, fx.q, fx.r, fx.v, fx.w, fx.e, fx.u],
    );
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, false).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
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
    assert!(
        r.stdout
            .contains("PLAN: 9 requested, 2 eligible, 7 held, 0 already ('group', target)"),
        "{}",
        r.show()
    );
    for (id, needle) in [
        (fx.n, "not-in-source"),
        (fx.q, "sealed"),
        (fx.r, "third-group"),
        (fx.v, "public-row"),
        (fx.w, "pinned"),
        (fx.e, "edge-would-widen"),
        (fx.u, "public-claim"),
    ] {
        assert!(
            has_line(&r.stdout, "HELD\t", &[&id.to_string(), needle]),
            "no HELD line for {id} ({needle})\n{}",
            r.show()
        );
    }
    // Both edges from B to S's side become co-owned with SRC; the edge to the
    // public claim P does not.
    for e in [fx.e_bs, fx.e_ev_bs] {
        assert!(
            has_line(
                &r.stdout,
                "CO-OWNED-EDGE\t",
                &[&e.to_string(), &fx.src.to_string(), "source group"]
            ),
            "no CO-OWNED-EDGE line for {e}\n{}",
            r.show()
        );
    }
    assert!(
        !r.stdout.contains(&format!("CO-OWNED-EDGE\t{}", fx.e_bp)),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("co-owned edges: 2"), "{}", r.show());
    // The edge from SRC's workflow is reported on its own line.
    assert!(
        has_line(
            &r.stdout,
            "SOURCE-NODE-EDGE\t",
            &[
                &fx.e_wf_b.to_string(),
                "workflow",
                &fx.wf.to_string(),
                "source group"
            ]
        ),
        "no SOURCE-NODE-EDGE line for the workflow edge\n{}",
        r.show()
    );
    assert!(r.stdout.contains("source-node edges: 1"), "{}", r.show());
    assert!(r.stdout.contains("claims moved: 2"), "{}", r.show());
    assert!(
        r.stdout.contains("audit row: none (dry run)"),
        "{}",
        r.show()
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Apply
// ─────────────────────────────────────────────────────────────────────────────

/// A self-contained claim moves with every row that follows it, keeping
/// `group` visibility; SRC's members lose it and DST's gain it; nothing else
/// changes; one audit row names the act; the manifest records every prior.
#[sqlx::test(migrations = "../../migrations")]
async fn apply_moves_a_self_contained_claim_and_everything_that_follows(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let g = fx.dst;
    assert_eq!(row(&pool, "claims", fx.a).await, grp(g));
    for (t, id) in [
        ("evidence", fx.ev_a),
        ("reasoning_traces", fx.trace_a),
        ("mass_functions", fx.mf_a),
        ("claim_versions", fx.cv_a),
    ] {
        assert_eq!(row(&pool, t, id).await, grp(g), "{t} {id}");
    }
    let cf: (Uuid, String) = sqlx::query_as(
        "SELECT owner_group_id, visibility::text FROM claim_frames WHERE claim_id = $1",
    )
    .bind(fx.a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cf, grp(g));
    // Nothing else moved.
    let after = snapshot(&pool, true).await;
    for t in ["groups", "group_memberships", "agents", "frames"] {
        assert_eq!(before[t], after[t], "{t} changed");
    }
    for c in [fx.b, fx.s, fx.r, fx.v, fx.w, fx.q] {
        assert_eq!(row(&pool, "claims", c).await, grp(fx.src), "{c} moved");
    }
    // Readability: SRC's members lost A and its evidence; DST's gained them.
    assert!(reads_as(&pool, &[fx.src], "claims", &[fx.a])
        .await
        .is_empty());
    assert!(reads_as(&pool, &[fx.src], "evidence", &[fx.ev_a])
        .await
        .is_empty());
    assert_eq!(
        reads_as(&pool, &[fx.dst], "claims", &[fx.a]).await,
        vec![fx.a]
    );
    assert_eq!(
        reads_as(&pool, &[fx.dst], "evidence", &[fx.ev_a]).await,
        vec![fx.ev_a]
    );
    assert!(reads_as(&pool, &[], "claims", &[fx.a]).await.is_empty());
    // One audit row naming the act; the manifest records the priors.
    let audit = audit_rows(&pool).await;
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0].0, "privatization.cli_regroup");
    assert_eq!(audit[0].1, Some(fx.operator));
    assert_eq!(audit[0].2["ruling"], RULING);
    assert_eq!(audit[0].2["source_group_id"], fx.src.to_string());
    assert_eq!(audit[0].2["target_group_id"], fx.dst.to_string());
    let body = std::fs::read_to_string(&mf).expect("manifest");
    let header: serde_json::Value =
        serde_json::from_str(body.lines().next().unwrap()).expect("header");
    assert_eq!(header["operation"], "regroup-claims");
    assert_eq!(header["source_group_id"], fx.src.to_string());
    for id in [fx.a, fx.ev_a, fx.trace_a, fx.mf_a, fx.cv_a] {
        assert!(
            body.lines().any(|l| l.contains(&id.to_string())
                && l.contains(&fx.src.to_string())
                && !l.contains("\"after\"")),
            "no prior record for {id}"
        );
    }
}

/// B moves; its edges to S, which stays in SRC, take the meet: owned by DST
/// and co-owned by SRC, so only a reader in BOTH groups reads them. A SRC-only
/// reader still reads S and no longer reads B; a DST-only reader reads B and
/// not S. The evidence-endpoint edge (which the trigger does not re-meet) ends
/// on the same tuple. The edge to the public claim P is DST's alone.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_to_a_claim_that_stays_in_source_becomes_co_owned(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.b]);
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let co = (fx.dst, "group".to_string(), Some(fx.src));
    assert_eq!(edge(&pool, fx.e_bs).await, co);
    assert_eq!(edge(&pool, fx.e_ev_bs).await, co);
    assert_eq!(
        edge(&pool, fx.e_bp).await,
        (fx.dst, "group".to_string(), None)
    );
    assert_eq!(
        edge(&pool, fx.e_wf_b).await,
        (fx.src, "group".to_string(), Some(fx.dst)),
        "the edge from SRC's workflow takes the exact meet (the workflow is its source end)"
    );
    assert!(
        has_line(
            &r.stdout,
            "SOURCE-NODE-EDGE\t",
            &[&fx.e_wf_b.to_string(), "workflow", "source group"]
        ),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("source-node edges: 1"), "{}", r.show());
    assert!(reads_as(&pool, &[fx.src], "edges", &[fx.e_wf_b])
        .await
        .is_empty());
    assert!(reads_as(&pool, &[fx.dst], "edges", &[fx.e_wf_b])
        .await
        .is_empty());
    assert_eq!(
        reads_as(&pool, &[fx.src, fx.dst], "edges", &[fx.e_wf_b]).await,
        vec![fx.e_wf_b]
    );
    assert_eq!(row(&pool, "workflows", fx.wf).await, grp(fx.src));
    assert_eq!(row(&pool, "claims", fx.s).await, grp(fx.src));
    assert_eq!(row(&pool, "evidence", fx.ev_s).await, grp(fx.src));
    assert_eq!(row(&pool, "evidence", fx.ev_b).await, grp(fx.dst));

    let claims = [fx.b, fx.s];
    let edges = [fx.e_bs, fx.e_ev_bs];
    assert_eq!(
        reads_as(&pool, &[fx.src], "claims", &claims).await,
        vec![fx.s]
    );
    assert!(reads_as(&pool, &[fx.src], "edges", &edges).await.is_empty());
    assert_eq!(
        reads_as(&pool, &[fx.dst], "claims", &claims).await,
        vec![fx.b]
    );
    assert!(reads_as(&pool, &[fx.dst], "edges", &edges).await.is_empty());
    assert_eq!(
        reads_as(&pool, &[fx.src, fx.dst], "claims", &claims).await,
        sorted(claims.to_vec())
    );
    assert_eq!(
        reads_as(&pool, &[fx.src, fx.dst], "edges", &edges).await,
        sorted(edges.to_vec())
    );
    assert!(reads_as(&pool, &[], "edges", &edges).await.is_empty());
    assert!(r.stdout.contains("co-owned edges: 2"), "{}", r.show());
}

/// A claim held for a row-level reason is held WHOLE: none of its rows moves,
/// the listed claim beside it moves, and `--apply` exits 3 because the list
/// was not fully moved.
#[sqlx::test(migrations = "../../migrations")]
async fn a_held_claim_is_held_whole_and_apply_exits_3(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, fx.r, fx.w, fx.q, fx.n, fx.e]);
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert_eq!(row(&pool, "claims", fx.a).await, grp(fx.dst));
    for c in [fx.r, fx.w, fx.q, fx.e] {
        assert_eq!(row(&pool, "claims", c).await, grp(fx.src), "{c}");
    }
    assert_eq!(
        edge(&pool, fx.e_ep_declared).await,
        (fx.src, "group".to_string(), Some(fx.h_group))
    );
    assert_eq!(row(&pool, "claims", fx.n).await, grp(fx.h_group));
    assert_eq!(row(&pool, "evidence", fx.ev_r_h).await, grp(fx.h_group));
    let r_own: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT owner_group_id, visibility::text FROM evidence WHERE claim_id = $1 AND id <> $2",
    )
    .bind(fx.r)
    .bind(fx.ev_r_h)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(r_own.iter().all(|t| *t == grp(fx.src)), "{r_own:?}");
}

/// Public input is refused and never touched: a public claim and a claim
/// carrying a public row are HELD, and an `--apply` with nothing eligible
/// writes nothing (no manifest, no audit row).
#[sqlx::test(migrations = "../../migrations")]
async fn public_input_is_refused_and_never_touched(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.u, fx.v]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, false).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(0),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(
        r.stdout.contains("PLAN: 2 requested, 0 eligible, 2 held"),
        "{}",
        r.show()
    );
    assert!(has_line(
        &r.stdout,
        "HELD\t",
        &[&fx.u.to_string(), "public-claim"]
    ));
    assert!(has_line(
        &r.stdout,
        "HELD\t",
        &[&fx.v.to_string(), "public-row"]
    ));
    assert_same(&before, &snapshot(&pool, false).await, "public input");
    assert!(!mf.exists());
    assert!(audit_rows(&pool).await.is_empty());
}

/// `--apply` with a `--confirm-count` that is not the dry run's eligible count
/// is refused before anything is written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_confirm_count_mismatch_is_refused_and_nothing_is_written(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, fx.b]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, false).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(3),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("--confirm-count 3"), "{}", r.show());
    assert_same(&before, &snapshot(&pool, false).await, "confirm mismatch");
    assert!(!mf.exists());
    assert!(audit_rows(&pool).await.is_empty());
}

/// The groups and the operator are checked before anything is written: the
/// same group twice, a target that is not a team or community group, an
/// operator who does not administer the source, and one who is not a
/// registered human operator.
#[sqlx::test(migrations = "../../migrations")]
async fn bad_groups_and_unauthorized_operators_are_refused(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let before = snapshot(&pool, false).await;
    let stranger_team = {
        let (agent, _) = fixture::seed_human_operator(&pool, "stranger").await;
        team_group(&pool, "stranger team", agent).await
    };
    // Another person's personal group, which the operator ADMINISTERS: so its
    // refusal can only come from whose group it is, not from the admin check.
    let (_, stranger_personal) = fixture::seed_human_operator(&pool, "stranger person").await;
    admin_of(&pool, stranger_personal, fx.operator).await;
    let (robot, _) = fixture::seed_agent_with_group(&pool, "robot").await;
    let robot_src = team_group(&pool, "robot src", robot).await;
    let robot_dst = team_group(&pool, "robot dst", robot).await;
    let cases: Vec<(Uuid, Uuid, Uuid, &str)> = vec![
        (fx.src, fx.src, fx.operator, "is the source group"),
        (
            fx.src,
            stranger_personal,
            fx.operator,
            "not the operator's own personal group",
        ),
        (
            stranger_team,
            fx.dst,
            fx.operator,
            "not a live admin of --source-group",
        ),
        (
            robot_src,
            robot_dst,
            robot,
            "not a registered human operator",
        ),
    ];
    for (i, (src, dst, op, needle)) in cases.into_iter().enumerate() {
        let mf = dir.join(format!("m{i}.jsonl"));
        let r = regroup(
            &pool,
            Regroup {
                ids: &ids,
                src,
                dst,
                operator: op,
                manifest: &mf,
                apply_count: Some(1),
                extra: &[],
            },
        )
        .await;
        assert_eq!(r.code, 1, "case {i}: {}", r.show());
        assert!(r.stderr.contains(needle), "case {i}: {}", r.show());
        assert!(!mf.exists());
    }
    let mut after = snapshot(&pool, false).await;
    for t in ["groups", "group_memberships", "agents"] {
        after.insert(t.into(), before[t].clone());
    }
    assert_same(&before, &after, "refusals");
    assert!(audit_rows(&pool).await.is_empty());
}

/// The operator's OWN personal group is a target (operator ruling,
/// 2026-11-12: legacy workflow claims a team holds go private to the person
/// whose lineages supersede them). A and B move into it with everything that
/// follows them; B's edge to S, which stays in SRC, is co-owned by both; a
/// reader of the personal group reads them and a SRC-only reader does not;
/// the reversal puts every row back byte for byte.
#[sqlx::test(migrations = "../../migrations")]
async fn the_operators_own_personal_group_is_a_target_and_the_move_reverses_exactly(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, fx.b]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let g = fx.operator_group;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: g,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(2),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.contains(&format!("target_group={g} (personal)")),
        "{}",
        r.show()
    );
    for c in [fx.a, fx.b] {
        assert_eq!(row(&pool, "claims", c).await, grp(g), "claim {c}");
    }
    for (t, id) in [
        ("evidence", fx.ev_a),
        ("reasoning_traces", fx.trace_a),
        ("mass_functions", fx.mf_a),
        ("claim_versions", fx.cv_a),
        ("evidence", fx.ev_b),
    ] {
        assert_eq!(row(&pool, t, id).await, grp(g), "{t} {id}");
    }
    assert_eq!(
        edge(&pool, fx.e_bs).await,
        (g, "group".to_string(), Some(fx.src)),
        "an edge to a claim that stays in SRC is co-owned by both groups"
    );
    assert_eq!(
        reads_as(&pool, &[g], "claims", &[fx.a, fx.b]).await,
        sorted(vec![fx.a, fx.b])
    );
    assert!(reads_as(&pool, &[fx.src], "claims", &[fx.a, fx.b])
        .await
        .is_empty());
    assert!(reads_as(&pool, &[], "claims", &[fx.a, fx.b])
        .await
        .is_empty());
    let audit = audit_rows(&pool).await;
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0].2["target_group_id"], g.to_string());
    assert_eq!(audit[0].2["target_group_kind"], "personal");

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "a move into the operator's personal group, then its reversal",
    );
}

/// A run into a personal group that is not the operator's own.
async fn refused_personal_target(pool: &PgPool, fx: &Fx, target: Uuid) {
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let before = snapshot(pool, false).await;
    for apply_count in [None, Some(1)] {
        let mf = dir.join(format!("m-{apply_count:?}.jsonl"));
        let r = regroup(
            pool,
            Regroup {
                ids: &ids,
                src: fx.src,
                dst: target,
                operator: fx.operator,
                manifest: &mf,
                apply_count,
                extra: &[],
            },
        )
        .await;
        assert_eq!(r.code, 1, "{}", r.show());
        assert!(
            r.stderr.contains("not the operator's own personal group"),
            "{}",
            r.show()
        );
        assert!(!mf.exists());
    }
    assert_same(&before, &snapshot(pool, false).await, "a refused target");
    assert!(audit_rows(pool).await.is_empty());
}

/// Another person's personal group is refused, even though the operator is
/// a live admin of it: a regroup never puts claims in a group that is someone
/// else's own.
#[sqlx::test(migrations = "../../migrations")]
async fn another_persons_personal_group_is_refused_even_to_its_admin(pool: PgPool) {
    let fx = seed(&pool).await;
    let (_, theirs) = fixture::seed_human_operator(&pool, "another person").await;
    admin_of(&pool, theirs, fx.operator).await;
    refused_personal_target(&pool, &fx, theirs).await;
}

/// An agent the operator OPERATES (a live operator link) has its own personal
/// group, and the operator is made a live admin of it: still refused. That
/// group is the agent's, where the agent's own writes land and which the
/// agent administers; migration 107's ownership model moves an operated
/// agent's claims OUT of it into the operator's group (`reown-linked`), never
/// into it. "The operator's own personal group" is the one carrying the
/// operator's personal did_key, created by the operator.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agents_personal_group_is_refused_even_to_its_operator(pool: PgPool) {
    let fx = seed(&pool).await;
    let (agent, agents_group) = fixture::seed_agent_with_group(&pool, "operated agent").await;
    sqlx::query("SELECT * FROM epigraph_link_operator($1, $2)")
        .bind(agent)
        .bind(fx.operator)
        .execute(&pool)
        .await
        .expect("link the agent to the operator");
    admin_of(&pool, agents_group, fx.operator).await;
    refused_personal_target(&pool, &fx, agents_group).await;
}

/// The SOURCE is held to the target's rule: an active team or community group
/// the operator administers, or the operator's OWN personal group. Another
/// person's personal group and an operated agent's are refused as
/// `--source-group` even though the operator administers both (so the
/// refusal comes from whose group it is, not from the admin check), into the
/// operator's own personal group and into a team alike. Each holds a claim the
/// run would otherwise move, and nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn another_persons_or_an_operated_agents_personal_group_is_refused_as_source(pool: PgPool) {
    let fx = seed(&pool).await;
    let (person, theirs) = fixture::seed_human_operator(&pool, "another person").await;
    admin_of(&pool, theirs, fx.operator).await;
    let (agent, agents_group) = fixture::seed_agent_with_group(&pool, "operated agent").await;
    sqlx::query("SELECT * FROM epigraph_link_operator($1, $2)")
        .bind(agent)
        .bind(fx.operator)
        .execute(&pool)
        .await
        .expect("link the agent to the operator");
    admin_of(&pool, agents_group, fx.operator).await;
    let c_theirs =
        fixture::seed_group_claim(&pool, person, theirs, "another person's private claim").await;
    let c_agent =
        fixture::seed_group_claim(&pool, agent, agents_group, "an operated agent's claim").await;
    let dir = scratch_dir();
    let before = snapshot(&pool, false).await;
    let cases = [
        (theirs, c_theirs, fx.operator_group),
        (theirs, c_theirs, fx.dst),
        (agents_group, c_agent, fx.operator_group),
    ];
    for (i, (src, claim, dst)) in cases.into_iter().enumerate() {
        let ids = ids_file(&dir, &format!("ids{i}.txt"), &[claim]);
        let mf = dir.join(format!("m{i}.jsonl"));
        let r = regroup(
            &pool,
            Regroup {
                ids: &ids,
                src,
                dst,
                operator: fx.operator,
                manifest: &mf,
                apply_count: Some(1),
                extra: &[],
            },
        )
        .await;
        assert_eq!(r.code, 1, "case {i}: {}", r.show());
        assert!(
            r.stderr.contains("--source-group")
                && r.stderr.contains("not the operator's own personal group"),
            "case {i}: {}",
            r.show()
        );
        assert!(!mf.exists(), "case {i}");
        assert_eq!(row(&pool, "claims", claim).await, grp(src), "case {i}");
    }
    assert_same(&before, &snapshot(&pool, false).await, "refused sources");
    assert!(audit_rows(&pool).await.is_empty());
}

/// The operator's OWN personal group is a source: a claim moved into it is
/// moved out of it again into a team.
#[sqlx::test(migrations = "../../migrations")]
async fn the_operators_own_personal_group_is_a_source(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let g = fx.operator_group;
    for (i, (src, dst)) in [(fx.src, g), (g, fx.dst)].into_iter().enumerate() {
        let r = regroup(
            &pool,
            Regroup {
                ids: &ids,
                src,
                dst,
                operator: fx.operator,
                manifest: &dir.join(format!("m{i}.jsonl")),
                apply_count: Some(1),
                extra: &[],
            },
        )
        .await;
        assert_eq!(r.code, 0, "step {i}: {}", r.show());
        assert_eq!(row(&pool, "claims", fx.a).await, grp(dst), "step {i}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Reverse and re-run
// ─────────────────────────────────────────────────────────────────────────────

/// Apply then reverse puts every row back byte for byte (`claims.updated_at`
/// aside); the dry reverse changes nothing; a second reverse finds every claim
/// already restored and changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn apply_then_reverse_restores_every_row_byte_for_byte(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, fx.b]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(2),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let moved = snapshot(&pool, true).await;
    assert_ne!(moved["edges"], before["edges"], "the apply moved nothing");

    let dry = reverse(&pool, &[&mf], &[], false).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_same(&moved, &snapshot(&pool, true).await, "dry reverse");

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert!(rv.stdout.contains("claims restored: 2"), "{}", rv.show());
    assert!(
        rv.stdout
            .contains("regroup manifests: 1 audit row(s) written"),
        "{}",
        rv.show()
    );
    assert_same(&before, &snapshot(&pool, true).await, "apply then reverse");
    let audit = audit_rows(&pool).await;
    assert_eq!(
        audit.iter().map(|a| a.0.as_str()).collect::<Vec<_>>(),
        vec![
            "privatization.cli_regroup",
            "privatization.cli_regroup_reverse"
        ]
    );

    let again = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert!(
        again
            .stdout
            .contains("claims already on their recorded owner: 2"),
        "{}",
        again.show()
    );
    assert_same(&before, &snapshot(&pool, true).await, "second reverse");
    assert_eq!(audit_rows(&pool).await.len(), 2);
}

/// Two linked claims moved and reversed one per batch: the edge between them
/// passes through the co-owned meet between batches and ends exactly where it
/// started, in both directions.
#[sqlx::test(migrations = "../../migrations")]
async fn linked_claims_across_batches_move_and_reverse_exactly(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.b, fx.s]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(2),
            extra: &["--batch-size", "1"],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let only_dst = (fx.dst, "group".to_string(), None);
    assert_eq!(edge(&pool, fx.e_bs).await, only_dst);
    assert_eq!(edge(&pool, fx.e_ev_bs).await, only_dst);
    let rv = reverse(&pool, &[&mf], &["--batch-size", "1"], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "batch-size 1 reverse",
    );
}

/// Migration 457 (backlog 4e88eb1c): the same round trip, and the patches of
/// the edge between the two claims. Between batches the edge is co-owned, so
/// its patch stays with members of both groups; reversed, SRC alone reads it
/// again, as before the move.
#[sqlx::test(migrations = "../../migrations")]
async fn a_linked_pairs_patch_returns_after_a_batch_size_1_reverse(pool: PgPool) {
    let fx = seed(&pool).await;
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, created_at, updated_at) \
         VALUES ($1, $1::text, '4e88eb1c-regroup-client', 'human', ARRAY['claims:write'], \
                 ARRAY['claims:write'], 'active', now(), now())",
    )
    .bind(client)
    .execute(&pool)
    .await
    .expect("an oauth client");
    let mut rows = Vec::new();
    for (action, payload) in [("create", None), ("patch", Some("{\"before\": \"x\"}"))] {
        rows.push(
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO provenance_log \
                   (record_type, record_id, action, submitted_by, principal_id, \
                    authorization_chain, authorization_type, content_hash, provenance_sig, \
                    token_jti, scopes_used, patch_payload) \
                 VALUES ('edge', $1, $2, $3, $3, \
                         ARRAY['00000000-0000-0000-0000-000000000001'::uuid], 'auto_policy', \
                         '\\x00'::bytea, '\\x'::bytea, gen_random_uuid(), \
                         ARRAY['claims:write'], $4::jsonb) RETURNING id",
            )
            .bind(fx.e_bs)
            .bind(action)
            .bind(client)
            .bind(payload)
            .fetch_one(&pool)
            .await
            .expect("a provenance row"),
        );
    }
    let (create, both) = (vec![rows[0]], sorted(rows.clone()));
    assert_eq!(
        reads_as(&pool, &[fx.src], "provenance_log", &rows).await,
        both
    );

    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.b, fx.s]);
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(2),
            extra: &["--batch-size", "1"],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        reads_as(&pool, &[fx.dst], "provenance_log", &rows).await,
        create,
        "moved one end at a time, the patch stays with members of both groups"
    );
    assert_eq!(
        reads_as(&pool, &[fx.src, fx.dst], "provenance_log", &rows).await,
        both
    );

    let rv = reverse(&pool, &[&mf], &["--batch-size", "1"], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(
        reads_as(&pool, &[fx.src], "provenance_log", &rows).await,
        both,
        "reversed, the source group reads its patch again"
    );
    assert!(reads_as(&pool, &[fx.dst], "provenance_log", &rows)
        .await
        .is_empty());
}

/// A re-run of the same list finds every claim already moved: nothing is
/// eligible, an `--apply` with `--confirm-count 0` writes nothing (no
/// manifest, no second audit row) and exits 0.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rerun_is_idempotent(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, fx.b]);
    let mf1 = dir.join("m1.jsonl");
    fn mk<'a>(fx: &Fx, ids: &'a Path, mf: &'a Path, n: Option<usize>) -> Regroup<'a> {
        Regroup {
            ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: mf,
            apply_count: n,
            extra: &[],
        }
    }
    let r = regroup(&pool, mk(&fx, &ids, &mf1, Some(2))).await;
    assert_eq!(r.code, 0, "{}", r.show());
    let moved = snapshot(&pool, false).await;
    let mf2 = dir.join("m2.jsonl");
    let dry = regroup(&pool, mk(&fx, &ids, &mf2, None)).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout
            .contains("PLAN: 2 requested, 0 eligible, 0 held, 2 already ('group', target)"),
        "{}",
        dry.show()
    );
    let again = regroup(&pool, mk(&fx, &ids, &mf2, Some(0))).await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert_same(&moved, &snapshot(&pool, false).await, "re-run");
    assert!(!mf2.exists());
    assert_eq!(audit_rows(&pool).await.len(), 1);
}

/// The reversal is a compare-and-swap: a claim something else moved since is
/// HELD (exit 3), and so is one that gained a row after the act (the trigger
/// would carry that row into the source group); the other claim is restored.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_holds_a_claim_moved_since_or_grown_since(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, fx.b, fx.v]);
    // V is held by the apply; make it movable first so three claims move.
    exec(
        &pool,
        "UPDATE evidence SET owner_group_id = $2, visibility = 'group' WHERE claim_id = $1",
        &[fx.v, fx.src],
    )
    .await;
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(3),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    // A moves on to H; B gains a row after the act; V is untouched since.
    exec(
        &pool,
        "UPDATE claims SET owner_group_id = $2 WHERE id = $1",
        &[fx.a, fx.h_group],
    )
    .await;
    let late = evidence(&pool, fx.b, "written after the regroup").await;
    assert_eq!(row(&pool, "evidence", late).await, grp(fx.dst));
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(has_line(
        &rv.stdout,
        "HELD\t",
        &[&fx.a.to_string(), "moved it since"]
    ));
    assert!(has_line(
        &rv.stdout,
        "HELD\t",
        &[&fx.b.to_string(), &late.to_string(), "written after"]
    ));
    assert_eq!(row(&pool, "claims", fx.a).await, grp(fx.h_group));
    assert_eq!(row(&pool, "claims", fx.b).await, grp(fx.dst));
    assert_eq!(row(&pool, "evidence", late).await, grp(fx.dst));
    assert_eq!(row(&pool, "claims", fx.v).await, grp(fx.src));
}

/// The shapes a `restrict-claims` run leaves (the case this verb exists for:
/// claims an earlier restriction put in the wrong team group). Two public
/// claims X and Y carrying an outsider's public challenge, another writer's
/// evidence, and edges X->Y, X->P, are restricted into SRC, then regrouped to
/// DST: nothing is held (the outsider's challenge is left as it is, the
/// writer's evidence follows), nothing becomes public, SRC's members lose
/// everything and DST's gain it. One `reown-reverse` call over both manifests
/// (newest first) puts every row back byte for byte.
#[sqlx::test(migrations = "../../migrations")]
async fn claims_a_restriction_put_in_source_regroup_and_both_acts_reverse(pool: PgPool) {
    let fx = seed(&pool).await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let x = fixture::seed_public_claim(&pool, fx.operator, "X: public, restricted").await;
    let y = fixture::seed_public_claim(&pool, fx.operator, "Y: public, restricted").await;
    let ev_x = evidence(&pool, x, "X's evidence").await;
    let ev_w = evidence(&pool, x, "the stranger's evidence on X").await;
    let ch: Uuid = sqlx::query_scalar(
        "INSERT INTO challenges (claim_id, challenger_id, challenge_type, explanation) \
         VALUES ($1, $2, 'factual_error', 'the outsider objects') RETURNING id",
    )
    .bind(x)
    .bind(stranger)
    .fetch_one(&pool)
    .await
    .expect("seed the outsider's challenge");
    let e_xy = fixture::seed_edge(&pool, x, y).await;
    let e_xp = fixture::seed_edge(&pool, x, fx.p).await;
    exec(
        &pool,
        "UPDATE evidence SET owner_group_id = $2, visibility = 'public', writer_owned = true \
          WHERE id = $1",
        &[ev_w, stranger_group],
    )
    .await;
    exec(
        &pool,
        "UPDATE challenges SET owner_group_id = $2, visibility = 'public', writer_owned = true \
          WHERE id = $1",
        &[ch, stranger_group],
    )
    .await;

    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[x, y]);
    let before = snapshot(&pool, true).await;
    let m_restrict = dir.join("restrict.jsonl");
    let (target, op) = (fx.src.to_string(), fx.operator.to_string());
    let rs = run_op(
        &pool,
        &[
            "restrict-claims",
            "--claims-file",
            ids.to_str().unwrap(),
            "--target-group",
            &target,
            "--operator",
            &op,
            "--manifest-out",
            m_restrict.to_str().unwrap(),
            "--apply",
            "--confirm-count",
            "2",
            "--ruling",
            RULING,
            "--reason",
            "the earlier act",
        ],
    )
    .await;
    assert_eq!(rs.code, 0, "{}", rs.show());
    assert_eq!(row(&pool, "claims", x).await, grp(fx.src));

    let m_regroup = dir.join("regroup.jsonl");
    let rg = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &m_regroup,
            apply_count: Some(2),
            extra: &[],
        },
    )
    .await;
    assert_eq!(rg.code, 0, "{}", rg.show());
    for c in [x, y] {
        assert_eq!(row(&pool, "claims", c).await, grp(fx.dst));
    }
    for e in [ev_x, ev_w] {
        assert_eq!(row(&pool, "evidence", e).await, grp(fx.dst));
    }
    assert_eq!(
        row(&pool, "challenges", ch).await,
        (stranger_group, "public".into()),
        "the outsider's challenge is the challenger's"
    );
    assert_eq!(edge(&pool, e_xy).await, (fx.dst, "group".into(), None));
    assert_eq!(edge(&pool, e_xp).await, (fx.dst, "group".into(), None));
    assert!(reads_as(&pool, &[fx.src], "claims", &[x, y])
        .await
        .is_empty());
    assert!(reads_as(&pool, &[fx.src], "challenges", &[ch])
        .await
        .is_empty());
    assert_eq!(
        reads_as(&pool, &[fx.dst], "challenges", &[ch]).await,
        vec![ch]
    );
    assert!(reads_as(&pool, &[], "claims", &[x, y]).await.is_empty());

    let rv = reverse(&pool, &[&m_restrict, &m_regroup], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(&before, &snapshot(&pool, true).await, "both acts reversed");
}

// ─────────────────────────────────────────────────────────────────────────────
// Edges to nodes with their own tenancy (workflow, frame, context,
// perspective, community)
// ─────────────────────────────────────────────────────────────────────────────

/// Insert a node of entity type `ty` owned by `(owner, visibility)`.
async fn seed_node(pool: &PgPool, ty: &str, owner: Uuid, visibility: &str) -> Uuid {
    let id = Uuid::new_v4();
    let name = format!("regroup-node-{id}");
    let sql = match ty {
        "workflow" => {
            "INSERT INTO workflows (id, canonical_name, generation, goal, owner_group_id, \
                                    visibility) VALUES ($1, $2, 0, 'goal', $3, $4)"
        }
        "frame" => {
            "INSERT INTO frames (id, name, hypotheses, owner_group_id, visibility) \
             VALUES ($1, $2, ARRAY['a','b'], $3, $4)"
        }
        "context" => {
            "INSERT INTO contexts (id, name, context_type, owner_group_id, visibility) \
             VALUES ($1, $2, 'domain', $3, $4)"
        }
        "perspective" => {
            "INSERT INTO perspectives (id, name, owner_group_id, visibility) \
             VALUES ($1, $2, $3, $4)"
        }
        "community" => {
            "INSERT INTO communities (id, name, owner_group_id, visibility) \
             VALUES ($1, $2, $3, $4)"
        }
        // Migration 246: a paper row carries its ingest's tenancy.
        "paper" => {
            "INSERT INTO papers (id, doi, owner_group_id, visibility) \
             VALUES ($1, $2, $3, $4)"
        }
        other => panic!("no seeder for node type {other}"),
    };
    sqlx::query(sql)
        .bind(id)
        .bind(&name)
        .bind(owner)
        .bind(visibility)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("seed {ty}: {e}"));
    id
}

/// An edge between `(a, a_ty)` and `(b, b_ty)`, stamped by the trigger.
async fn typed_edge(pool: &PgPool, a: Uuid, a_ty: &str, b: Uuid, b_ty: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5, 'relates_to')",
    )
    .bind(id)
    .bind(a)
    .bind(a_ty)
    .bind(b)
    .bind(b_ty)
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {a_ty} -> {b_ty} edge: {e}"));
    id
}

/// A fresh SRC claim C linked to a SRC-private node of type `ty` (the node is
/// the edge's source end when `node_first`). The node is in C's group, so the
/// edge starts on C's tuple. Regrouping C writes the EXACT meet
/// (co-owned by SRC through the node), reports it as a SOURCE-NODE-EDGE, and
/// neither a SRC-only nor a DST-only reader reads it; reversing puts every
/// row back byte for byte.
async fn a_source_node_edge_is_co_owned_and_reported(pool: PgPool, ty: &str, node_first: bool) {
    let fx = seed(&pool).await;
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, linked to a node").await;
    let table = row_table(ty);
    let node = seed_node(&pool, ty, fx.src, "group").await;
    let e = if node_first {
        typed_edge(&pool, node, ty, c, "claim").await
    } else {
        typed_edge(&pool, c, "claim", node, ty).await
    };
    assert_eq!(
        edge(&pool, e).await,
        (fx.src, "group".to_string(), None),
        "the {ty} and C are both SRC's"
    );
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let want = if node_first {
        (fx.src, "group".to_string(), Some(fx.dst))
    } else {
        (fx.dst, "group".to_string(), Some(fx.src))
    };
    assert_eq!(edge(&pool, e).await, want, "{ty} edge\n{}", r.show());
    assert!(
        has_line(
            &r.stdout,
            "SOURCE-NODE-EDGE\t",
            &[&e.to_string(), ty, &node.to_string(), "source group"]
        ),
        "no SOURCE-NODE-EDGE line for the {ty} edge\n{}",
        r.show()
    );
    assert!(r.stdout.contains("source-node edges: 1"), "{}", r.show());
    assert!(r.stdout.contains("co-owned edges: 0"), "{}", r.show());
    assert!(r.stdout.contains("irreversible edges: 0 "), "{}", r.show());
    assert!(reads_as(&pool, &[fx.src], "edges", &[e]).await.is_empty());
    assert!(reads_as(&pool, &[fx.dst], "edges", &[e]).await.is_empty());
    assert_eq!(
        reads_as(&pool, &[fx.src, fx.dst], "edges", &[e]).await,
        vec![e]
    );
    assert_eq!(row(&pool, table, node).await, grp(fx.src), "the node moved");
    assert_eq!(row(&pool, "claims", c).await, grp(fx.dst));

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(&before, &snapshot(&pool, true).await, "node edge reversed");
    assert_eq!(edge(&pool, e).await, (fx.src, "group".to_string(), None));
}

/// The dry run and the apply both name edge `e` as IRREVERSIBLE-EDGE, with
/// claim `c`, and count it: the reversal will hold `c`.
fn assert_irreversible(r: &Run, e: Uuid, c: Uuid) {
    assert!(
        has_line(
            &r.stdout,
            "IRREVERSIBLE-EDGE\t",
            &[
                &e.to_string(),
                &format!("claim {c}"),
                "will not be reversible"
            ]
        ),
        "no IRREVERSIBLE-EDGE line for edge {e}\n{}",
        r.show()
    );
    assert!(r.stdout.contains("irreversible edges: 1 "), "{}", r.show());
}

fn row_table(ty: &str) -> &'static str {
    match ty {
        "workflow" => "workflows",
        "frame" => "frames",
        "context" => "contexts",
        "perspective" => "perspectives",
        "community" => "communities",
        "paper" => "papers",
        other => panic!("no table for {other}"),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_edge_takes_the_exact_meet(pool: PgPool) {
    a_source_node_edge_is_co_owned_and_reported(pool, "workflow", true).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_frame_edge_takes_the_exact_meet(pool: PgPool) {
    a_source_node_edge_is_co_owned_and_reported(pool, "frame", false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_context_edge_takes_the_exact_meet(pool: PgPool) {
    a_source_node_edge_is_co_owned_and_reported(pool, "context", true).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_perspective_edge_takes_the_exact_meet(pool: PgPool) {
    a_source_node_edge_is_co_owned_and_reported(pool, "perspective", false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_community_edge_takes_the_exact_meet(pool: PgPool) {
    a_source_node_edge_is_co_owned_and_reported(pool, "community", true).await;
}

/// A group paper (migration 246) asserting the moving claim: the paper is the
/// edge's source end, as an ingest's `asserts` edge is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_paper_edge_takes_the_exact_meet(pool: PgPool) {
    a_source_node_edge_is_co_owned_and_reported(pool, "paper", true).await;
}

/// A reasoning trace is an entity type with its own tenancy that FOLLOWS its
/// claim. An edge from C to C's own trace ends on the target alone (both ends
/// move, and nothing is reported); an edge from the trace of S2, which stays
/// in SRC, to C is co-owned and reported. The reversal puts both back byte
/// for byte: C's trace comes back with C, so the first edge's recorded tuple
/// is no wider than its endpoints.
#[sqlx::test(migrations = "../../migrations")]
async fn a_trace_edge_takes_the_exact_meet(pool: PgPool) {
    let fx = seed(&pool).await;
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, with a trace").await;
    let s2 = fixture::seed_group_claim(&pool, fx.operator, fx.src, "S2: SRC, stays").await;
    let trace_c = fixture::seed_reasoning_trace(&pool, c, "deductive").await;
    let trace_s2 = fixture::seed_reasoning_trace(&pool, s2, "deductive").await;
    let e_own = typed_edge(&pool, c, "claim", trace_c, "trace").await;
    let e_other = typed_edge(&pool, trace_s2, "trace", c, "claim").await;
    for e in [e_own, e_other] {
        assert_eq!(edge(&pool, e).await, (fx.src, "group".to_string(), None));
    }
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "reasoning_traces", trace_c).await, grp(fx.dst));
    assert_eq!(row(&pool, "reasoning_traces", trace_s2).await, grp(fx.src));
    assert_eq!(
        edge(&pool, e_own).await,
        (fx.dst, "group".to_string(), None)
    );
    assert_eq!(
        edge(&pool, e_other).await,
        (fx.src, "group".to_string(), Some(fx.dst))
    );
    assert!(
        has_line(
            &r.stdout,
            "SOURCE-NODE-EDGE\t",
            &[
                &e_other.to_string(),
                "trace",
                &trace_s2.to_string(),
                "source group"
            ]
        ),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("source-node edges: 1"), "{}", r.show());
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "trace edges reversed",
    );
}

/// An edge from C1 to the reasoning trace of C2, both listed, moved one per
/// batch. C1's batch meets the edge with C2's trace still in SRC; C2's batch
/// reaches the edge through the trace (as it reaches an evidence edge through
/// the evidence) and settles it on DST alone, so no SOURCE-NODE-EDGE line
/// survives. The reversal, one per batch too, passes through the interim meet
/// and ends byte for byte where it started.
#[sqlx::test(migrations = "../../migrations")]
async fn a_trace_edge_across_batches_is_settled_by_the_later_batch(pool: PgPool) {
    let fx = seed(&pool).await;
    let c1 =
        fixture::seed_group_claim(&pool, fx.operator, fx.src, "C1: SRC, cites C2's trace").await;
    let c2 = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C2: SRC, with a trace").await;
    let trace_c2 = fixture::seed_reasoning_trace(&pool, c2, "deductive").await;
    let e = typed_edge(&pool, c1, "claim", trace_c2, "trace").await;
    assert_eq!(edge(&pool, e).await, (fx.src, "group".to_string(), None));
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c1, c2]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(2),
            extra: &["--batch-size", "1"],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "reasoning_traces", trace_c2).await, grp(fx.dst));
    assert_eq!(
        edge(&pool, e).await,
        (fx.dst, "group".to_string(), None),
        "{}",
        r.show()
    );
    assert!(
        !r.stdout
            .lines()
            .any(|l| l.starts_with("SOURCE-NODE-EDGE\t")),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("source-node edges: 0"), "{}", r.show());
    assert!(
        r.stdout.contains("irreversible edges: 0 "),
        "C1, moved by the first batch, comes back to SRC too\n{}",
        r.show()
    );
    assert_eq!(
        reads_as(&pool, &[fx.dst], "edges", &[e]).await,
        vec![e],
        "a DST-only reader reads the settled edge"
    );
    let rv = reverse(&pool, &[&mf], &["--batch-size", "1"], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert!(
        rv.stdout
            .contains("BATCH 2/2\tOK\t1 claim(s) restored, 0 edge(s)"),
        "{}",
        rv.show()
    );
    assert!(
        !rv.stdout.contains("not restored (held)"),
        "nothing was held, so no edge may be blamed on a held endpoint\n{}",
        rv.show()
    );
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "trace edge across batches reversed",
    );
}

/// An edge from the trace of a moving claim C to S, a SRC claim that is not
/// listed and stays. The trace follows C to DST, so the edge takes the exact
/// meet of the trace and S: co-owned by both groups, reported as a
/// CO-OWNED-EDGE whose other end is S (the trace, its source end, moved). The
/// reversal brings the trace back with C and the edge back on its recorded
/// tuple, byte for byte.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_from_an_unlisted_claim_to_a_moving_trace_is_co_owned(pool: PgPool) {
    let fx = seed(&pool).await;
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, with a trace").await;
    let s = fixture::seed_group_claim(&pool, fx.operator, fx.src, "S: SRC, stays").await;
    let trace_c = fixture::seed_reasoning_trace(&pool, c, "deductive").await;
    let e = typed_edge(&pool, trace_c, "trace", s, "claim").await;
    assert_eq!(edge(&pool, e).await, (fx.src, "group".to_string(), None));
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "reasoning_traces", trace_c).await, grp(fx.dst));
    assert_eq!(
        edge(&pool, e).await,
        (fx.dst, "group".to_string(), Some(fx.src)),
        "{}",
        r.show()
    );
    assert!(
        has_line(
            &r.stdout,
            "CO-OWNED-EDGE\t",
            &[
                &e.to_string(),
                &format!("other end claim {s}"),
                "source group"
            ]
        ),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("co-owned edges: 1"), "{}", r.show());
    assert!(r.stdout.contains("source-node edges: 0"), "{}", r.show());
    assert!(reads_as(&pool, &[fx.src], "edges", &[e]).await.is_empty());
    assert!(reads_as(&pool, &[fx.dst], "edges", &[e]).await.is_empty());
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "unlisted claim's trace edge reversed",
    );
}

/// An edge from a moving claim's reasoning trace to a PUBLIC frame. The
/// trigger counts both ends as public, so the edge is a public row; read
/// through the trace, it holds its claim whole (`public-row`), as a public
/// evidence edge does: this tool never touches a public row. The plan's
/// eligible count leaves the claim out.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_edge_from_a_moving_trace_holds_its_claim(pool: PgPool) {
    let fx = seed(&pool).await;
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, with a trace").await;
    let trace_c = fixture::seed_reasoning_trace(&pool, c, "deductive").await;
    let e = typed_edge(&pool, trace_c, "trace", fx.frame, "frame").await;
    assert_eq!(
        edge(&pool, e).await.1,
        "public",
        "both ends count as public"
    );
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: None,
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout
            .contains("PLAN: 1 requested, 0 eligible, 1 held, 0 already"),
        "{}",
        r.show()
    );
    assert!(
        has_line(
            &r.stdout,
            "HELD\t",
            &[&c.to_string(), "public-row", &format!("edges {e}")]
        ),
        "{}",
        r.show()
    );
    assert_eq!(row(&pool, "claims", c).await, grp(fx.src));
}

/// One experiment on `hypothesis` and one result of it, written as the
/// experiment CLI writes them (no tenancy columns named: migration 426 stamps
/// both from the hypothesis), with the CLI's `tests_hypothesis` edge
/// (experiment -> claim) and `result_of` edge (result -> experiment).
/// Returns `(experiment, result, tests_hypothesis edge, result_of edge)`.
async fn seed_experiment(
    pool: &PgPool,
    hypothesis: Uuid,
    author: Uuid,
) -> (Uuid, Uuid, Uuid, Uuid) {
    let x: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, 'regroup protocol') RETURNING id",
    )
    .bind(hypothesis)
    .bind(author)
    .fetch_one(pool)
    .await
    .expect("seed experiment");
    let r: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source) \
         VALUES ($1, 'manual') RETURNING id",
    )
    .bind(x)
    .fetch_one(pool)
    .await
    .expect("seed experiment result");
    let mut ids = [Uuid::nil(); 2];
    for (i, (a, a_ty, b, b_ty, rel)) in [
        (x, "experiment", hypothesis, "claim", "tests_hypothesis"),
        (r, "experiment_result", x, "experiment", "result_of"),
    ]
    .into_iter()
    .enumerate()
    {
        ids[i] = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, $2, $3, $4, $5) RETURNING id",
        )
        .bind(a)
        .bind(a_ty)
        .bind(b)
        .bind(b_ty)
        .bind(rel)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("seed {rel} edge: {e}"));
    }
    (x, r, ids[0], ids[1])
}

/// The experiments and their results, as text, for a byte-for-byte reversal
/// check (they are not in `SNAP_TABLES`, which the other tests share).
async fn experiment_rows(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT to_jsonb(t)::text FROM experiments t \
         UNION ALL SELECT to_jsonb(t)::text FROM experiment_results t ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("experiment rows")
}

/// An experiment and its result FOLLOW their hypothesis (migration 426), as a
/// reasoning trace follows its claim. Regrouping C carries C's experiment and
/// result to the target, and the edges among C, its experiment and its result
/// end on the target alone (every end moved; nothing is reported). The edge
/// between the experiment and its result has no claim end, so no trigger
/// re-meets it: the tool reaches it through the experiment, as it reaches a
/// trace's edges through the trace. An edge to C from the experiment of S2,
/// which stays in SRC, is co-owned and reported. The reversal puts every row
/// back byte for byte: C's experiment comes back with C, so the recorded
/// tuples are no wider than their endpoints.
#[sqlx::test(migrations = "../../migrations")]
async fn an_experiment_edge_takes_the_exact_meet(pool: PgPool) {
    let fx = seed(&pool).await;
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, a hypothesis").await;
    let s2 = fixture::seed_group_claim(&pool, fx.operator, fx.src, "S2: SRC, stays").await;
    let (x, res, e_tests, e_result) = seed_experiment(&pool, c, fx.operator).await;
    let (x2, _, _, _) = seed_experiment(&pool, s2, fx.operator).await;
    let e_other = typed_edge(&pool, x2, "experiment", c, "claim").await;
    for e in [e_tests, e_result, e_other] {
        assert_eq!(edge(&pool, e).await, (fx.src, "group".to_string(), None));
    }
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let before_x = experiment_rows(&pool).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "experiments", x).await, grp(fx.dst));
    assert_eq!(row(&pool, "experiment_results", res).await, grp(fx.dst));
    assert_eq!(row(&pool, "experiments", x2).await, grp(fx.src));
    for e in [e_tests, e_result] {
        assert_eq!(
            edge(&pool, e).await,
            (fx.dst, "group".to_string(), None),
            "edge {e} among C and its own experiment and result \
             (tests_hypothesis {e_tests}, result_of {e_result}): {}",
            r.show()
        );
        assert!(
            !r.stdout.lines().any(|l| l.contains(&e.to_string())
                && (l.starts_with("SOURCE-NODE-EDGE\t") || l.starts_with("CO-OWNED-EDGE\t"))),
            "edge {e} is not co-owned: {}",
            r.show()
        );
    }
    assert_eq!(
        edge(&pool, e_other).await,
        (fx.src, "group".to_string(), Some(fx.dst))
    );
    assert!(
        has_line(
            &r.stdout,
            "SOURCE-NODE-EDGE\t",
            &[&e_other.to_string(), "experiment", &x2.to_string()]
        ),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("source-node edges: 1"), "{}", r.show());
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "experiment edges reversed",
    );
    assert_eq!(
        before_x,
        experiment_rows(&pool).await,
        "experiments reversed"
    );
}

/// An analysis FOLLOWS the claim it concludes on (migration 472), as an
/// experiment follows its hypothesis: regrouping C carries it to the target
/// with its `concludes` edge, and an `analyzes` edge onto C's own result, which
/// has no claim end, goes there too. The analysis of S2, which stays in SRC,
/// stays, and its edge to C is co-owned and reported. The reversal puts every
/// row back.
#[sqlx::test(migrations = "../../migrations")]
async fn an_analysis_follows_its_conclusion_with_its_edges(pool: PgPool) {
    let fx = seed(&pool).await;
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, concluded on").await;
    let s2 = fixture::seed_group_claim(&pool, fx.operator, fx.src, "S2: SRC, stays").await;
    let (_, res, _, _) = seed_experiment(&pool, c, fx.operator).await;
    let mut analyses = Vec::new();
    for claim in [c, s2] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO analyses (analysis_type, method_description, inference_path, agent_id, \
                                   concluded_claim_ids) \
             VALUES ('statistical', 'regroup method', 'a -> b', $1, ARRAY[$2]) RETURNING id",
        )
        .bind(fx.operator)
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("seed analysis");
        assert_eq!(row(&pool, "analyses", id).await, grp(fx.src));
        analyses.push(id);
    }
    let (a, a2) = (analyses[0], analyses[1]);
    let e_concludes = typed_edge(&pool, a, "analysis", c, "claim").await;
    let e_analyzes = typed_edge(&pool, a, "analysis", res, "experiment_result").await;
    let e_other = typed_edge(&pool, a2, "analysis", c, "claim").await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(row(&pool, "analyses", a).await, grp(fx.dst));
    assert_eq!(row(&pool, "analyses", a2).await, grp(fx.src));
    for e in [e_concludes, e_analyzes] {
        assert_eq!(
            edge(&pool, e).await,
            (fx.dst, "group".to_string(), None),
            "edge {e} (concludes {e_concludes}, analyzes {e_analyzes}): {}",
            r.show()
        );
    }
    assert_eq!(
        edge(&pool, e_other).await,
        (fx.src, "group".to_string(), Some(fx.dst))
    );
    assert!(
        has_line(
            &r.stdout,
            "SOURCE-NODE-EDGE\t",
            &[&e_other.to_string(), "analysis", &a2.to_string()]
        ),
        "{}",
        r.show()
    );
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(&before, &snapshot(&pool, true).await, "analysis reversed");
    assert_eq!(row(&pool, "analyses", a).await, grp(fx.src));
}

/// A link from each row that follows `claim` (an experiment, its result, an
/// analysis) to `far` and to `evidence`, and one back from `far`, stamped by the
/// triggers; with `pair`, then set to that private tuple with no declaration.
async fn follower_links(
    pool: &PgPool,
    author: Uuid,
    claim: Uuid,
    (far, evidence): (Uuid, Uuid),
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
        for (s, t) in [
            (near, (far, "claim")),
            ((far, "claim"), near),
            (near, (evidence, "evidence")),
        ] {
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

/// The links of what follows a regrouped claim go with it, and a third group's
/// private one, with no declaration, holds the claim. The run counts every link
/// it moves, and its reversal puts every row back.
#[sqlx::test(migrations = "../../migrations")]
async fn the_links_of_what_follows_a_regrouped_claim_are_counted_or_hold_it(pool: PgPool) {
    let fx = seed(&pool).await;
    let far = fixture::seed_public_claim(&pool, fx.operator, "FAR: public").await;
    for third in [None, Some(fx.h_group)] {
        let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, followed").await;
        let ends = (far, evidence(&pool, c, "evidence of C").await);
        let links = follower_links(&pool, fx.operator, c, ends, third).await;
        for e in &links {
            let want = third.unwrap_or(fx.src);
            assert_eq!(edge(&pool, *e).await, (want, "group".to_string(), None));
        }
        let dir = scratch_dir();
        let ids = ids_file(&dir, "ids.txt", &[c]);
        let mf = dir.join("m.jsonl");
        let before = snapshot(&pool, true).await;
        let r = regroup(
            &pool,
            Regroup {
                ids: &ids,
                src: fx.src,
                dst: fx.dst,
                operator: fx.operator,
                manifest: &mf,
                apply_count: third.is_none().then_some(1),
                extra: &[],
            },
        )
        .await;
        if third.is_some() {
            assert_eq!(r.code, 0, "{}", r.show());
            assert!(r.stdout.contains("edge-would-widen"), "{}", r.show());
            assert_same(&before, &snapshot(&pool, true).await, "held claim");
            continue;
        }
        assert_eq!(r.code, 0, "{}", r.show());
        for e in &links {
            assert_eq!(edge(&pool, *e).await, (fx.dst, "group".to_string(), None));
        }
        assert!(!r.stdout.contains("IRREVERSIBLE-EDGE\t"), "{}", r.show());
        let rv = reverse(&pool, &[&mf], &[], true).await;
        assert_eq!(rv.code, 0, "{}", rv.show());
        assert_same(&before, &snapshot(&pool, true).await, "follower links");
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

/// An analysis that concludes on several claims of the source moves with them
/// when all of them move. When one of them stays, the analysis would leave the
/// source group for its author's own: a link of it holds the claim that moves.
#[sqlx::test(migrations = "../../migrations")]
async fn an_analysis_of_several_claims_moves_with_all_of_them_or_holds(pool: PgPool) {
    let fx = seed(&pool).await;
    let far = fixture::seed_public_claim(&pool, fx.operator, "FAR: public").await;
    let mut pair = [Uuid::nil(); 2];
    for c in &mut pair {
        *c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "one of two").await;
    }
    pair.sort();
    let near = followers_of(&pool, fx.operator, pair[0], &pair).await;
    let links = both_ways(&pool, near[2], (far, "claim")).await;
    for listed in [&pair[..1], &pair[1..], &pair[..]] {
        let dir = scratch_dir();
        let ids = ids_file(&dir, "ids.txt", listed);
        let mf = dir.join("m.jsonl");
        let before = snapshot(&pool, true).await;
        let run = |apply_count| Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count,
            extra: &[],
        };
        if listed.len() == 1 {
            let r = regroup(&pool, run(None)).await;
            assert_eq!(r.code, 0, "{}", r.show());
            assert!(r.stdout.contains("edge-would-widen"), "{}", r.show());
            assert_same(
                &before,
                &snapshot(&pool, true).await,
                "one conclusion stays",
            );
            continue;
        }
        let r = regroup(&pool, run(Some(2))).await;
        assert_eq!(r.code, 0, "{}", r.show());
        for e in &links {
            assert_eq!(edge(&pool, *e).await, (fx.dst, "group".to_string(), None));
        }
        assert!(!r.stdout.contains("IRREVERSIBLE-EDGE\t"), "{}", r.show());
        let rv = reverse(&pool, &[&mf], &[], true).await;
        assert_eq!(rv.code, 0, "{}", rv.show());
        assert_same(&before, &snapshot(&pool, true).await, "a shared analysis");
    }
}

/// An analysis concludes on a claim that is held for a reason of its own and on one
/// that could move. The first stays, so the analysis does not go to the target with the
/// second, and its link holds the second as well: the plan already says so.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_is_held_in_the_plan_when_its_analysis_stays_with_a_held_one(pool: PgPool) {
    let fx = seed(&pool).await;
    let far = fixture::seed_public_claim(&pool, fx.operator, "FAR: public").await;
    let free = fixture::seed_group_claim(&pool, fx.operator, fx.src, "FREE: could move").await;
    // E is held: it carries a link that H co-owns.
    let near = followers_of(&pool, fx.operator, free, &[fx.e, free]).await;
    let links = both_ways(&pool, near[2], (far, "claim")).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.e, free]);
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &dir.join("m.jsonl"),
            apply_count: None,
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout
            .contains("PLAN: 2 requested, 0 eligible, 2 held, 0 already ('group', target)"),
        "{}",
        r.show()
    );
    let line = |claim: Uuid, link: Uuid| {
        let (claim, link) = (claim.to_string(), link.to_string());
        has_line(&r.stdout, "HELD\t", &[&claim, "edge-would-widen", &link])
    };
    assert!(line(fx.e, fx.e_ep_declared), "{}", r.show());
    assert!(links.iter().any(|l| line(free, *l)), "{}", r.show());
}

/// One claim is held and another moves. A link between the held claim and what
/// follows the moving one asks for both groups then; the batch accounts for it,
/// and the reversal puts it back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_between_a_held_claim_and_a_moving_ones_followers_is_counted(pool: PgPool) {
    let fx = seed(&pool).await;
    // E is held: it carries a link that H co-owns.
    let free = fixture::seed_group_claim(&pool, fx.operator, fx.src, "FREE: moves").await;
    let mut links = Vec::new();
    for near in followers_of(&pool, fx.operator, free, &[free]).await {
        links.extend(both_ways(&pool, near, (fx.e, "claim")).await);
    }
    for e in &links {
        assert_eq!(edge(&pool, *e).await, (fx.src, "group".to_string(), None));
    }
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.e, free]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert!(r.stdout.contains("claims moved: 1"), "{}", r.show());
    for e in &links {
        let (owner, visibility, co) = edge(&pool, *e).await;
        let mut both = [Some(owner), co];
        both.sort();
        let mut want = [Some(fx.src), Some(fx.dst)];
        want.sort();
        assert_eq!((visibility.as_str(), both), ("group", want), "{}", r.show());
    }
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "links to a held claim",
    );
}

/// The recorded revision of a run (migration 494) FOLLOWS the run, which
/// follows its hypothesis; the reversal puts both back. A batch over a database
/// whose ledger no longer follows is refused and names the row it would leave.
///
/// Mutation: `RunsFollow` without `PROVENANCE_OF_RUNS_SQL` applies the second
/// batch.
#[sqlx::test(migrations = "../../migrations")]
async fn the_recorded_revision_of_a_run_follows_its_hypothesis(pool: PgPool) {
    let fx = seed(&pool).await;
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, a hypothesis").await;
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, created_at, updated_at) \
         VALUES ($1, $1::text, 'regroup-run-client', 'human', ARRAY['claims:write'], \
                 ARRAY['claims:write'], 'active', now(), now())",
    )
    .bind(client)
    .execute(&pool)
    .await
    .expect("an oauth client");
    let mut tx = pool.begin().await.expect("begin");
    let created = epigraph_db::RunRepository::create_conn(
        &mut tx,
        &epigraph_db::NewRun {
            hypothesis_id: Some(c),
            kind: "experiment",
            parent_run_id: None,
            idempotency_key: None,
            tenancy: None,
        },
        &epigraph_db::RunFields {
            outcome: Some("completed".into()),
            ..Default::default()
        },
        &epigraph_db::RunRecording {
            author: fx.operator,
            reason: None,
            key: None,
            credential: epigraph_db::WriteCredential {
                client_id: client,
                principal_id: client,
                token_jti: Uuid::new_v4(),
                scopes: &[],
            },
        },
    )
    .await
    .expect("record a run");
    tx.commit().await.expect("commit");
    let epigraph_db::CreatedRun::Created(run) = created else {
        panic!("{created:?}");
    };
    let revision: Uuid = sqlx::query_scalar("SELECT id FROM provenance_log WHERE record_id = $1")
        .bind(run)
        .fetch_one(&pool)
        .await
        .expect("its ledger row");
    assert_eq!(row(&pool, "provenance_log", revision).await, grp(fx.src));

    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let batch = |manifest| Regroup {
        ids: &ids,
        src: fx.src,
        dst: fx.dst,
        operator: fx.operator,
        manifest,
        apply_count: Some(1),
        extra: &[],
    };
    let mf = dir.join("m.jsonl");
    let r = regroup(&pool, batch(&mf)).await;
    assert_eq!(r.code, 0, "{}", r.show());
    for (table, id) in [("experiments", run), ("provenance_log", revision)] {
        assert_eq!(row(&pool, table, id).await, grp(fx.dst), "{table}");
    }
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    for (table, id) in [("experiments", run), ("provenance_log", revision)] {
        assert_eq!(row(&pool, table, id).await, grp(fx.src), "{table} reversed");
    }

    sqlx::query("DROP TRIGGER experiments_provenance_log_inherit_tenancy ON public.experiments")
        .execute(&pool)
        .await
        .expect("drop the follow");
    let r = regroup(&pool, batch(&dir.join("m2.jsonl"))).await;
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(r.show().contains(&revision.to_string()), "{}", r.show());
    assert_eq!(row(&pool, "claims", c).await, grp(fx.src), "nothing moved");
}

/// The node types the tool meets by their own row are exactly the entity
/// types (other than claim and evidence) whose table has tenancy columns at
/// head, and every one of them has a test above. A type that gains tenancy
/// columns fails here until it is covered.
#[sqlx::test(migrations = "../../migrations")]
async fn the_node_types_are_every_tenanted_entity_type(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: None,
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.lines().any(|l| l.starts_with(
            "NODE-TYPES\tanalysis=analyses,community=communities,context=contexts,\
             experiment=experiments,experiment_result=experiment_results,frame=frames,\
             paper=papers,perspective=perspectives,trace=reasoning_traces,\
             workflow=workflows\t"
        )),
        "{}",
        r.show()
    );
}

/// An edge to a PUBLIC node goes to the target alone (the node requires no
/// group) and is not reported.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_to_a_public_node_goes_to_the_target(pool: PgPool) {
    let fx = seed(&pool).await;
    let c =
        fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, linked to a frame").await;
    let e = typed_edge(&pool, c, "claim", fx.frame, "frame").await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(edge(&pool, e).await, (fx.dst, "group".to_string(), None));
    assert!(
        !r.stdout
            .lines()
            .any(|l| l.starts_with("SOURCE-NODE-EDGE\t")),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("source-node edges: 0"), "{}", r.show());
}

/// Put edge `e` back on `(owner, group)` with no co-owner: the claim's tuple
/// alone, which is how a database stamped an edge onto a group-private frame,
/// context, perspective or community before migration 258 met such a node with
/// its own row. No writer produces this row any more; legacy databases hold it.
async fn stamp_before_258(pool: &PgPool, e: Uuid, owner: Uuid) {
    sqlx::query(
        "UPDATE edges SET owner_group_id = $2, visibility = 'group', co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(e)
    .bind(owner)
    .execute(pool)
    .await
    .expect("restore the pre-258 stamp");
}

/// An edge to a node of a THIRD group is met with that group (it keeps
/// requiring it) and reported. Its recorded prior, the claim's tuple alone,
/// was already wider than the node: the reversal will not write it back and
/// holds the claim instead, which the dry run and the apply both report
/// (IRREVERSIBLE-EDGE and its count). Since migrations 219 (workflow) and 258
/// (frame, context, perspective, community) the trigger meets such a node with
/// its own row, so a NEW edge is stamped exactly at insert and never has this
/// stale prior; an edge stamped before 258 still does, and that is the row
/// this test rebuilds ([`stamp_before_258`]).
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_to_a_third_group_node_is_reported_and_its_reversal_holds(pool: PgPool) {
    let fx = seed(&pool).await;
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, in H's context").await;
    let node = seed_node(&pool, "context", fx.h_group, "group").await;
    let e = typed_edge(&pool, node, "context", c, "claim").await;
    assert_eq!(
        edge(&pool, e).await,
        (fx.h_group, "group".to_string(), Some(fx.src)),
        "CALIBRATION: since 258 the trigger meets the context with its own row"
    );
    stamp_before_258(&pool, e, fx.src).await;
    assert_eq!(edge(&pool, e).await, (fx.src, "group".to_string(), None));
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let mf = dir.join("m.jsonl");
    let dry = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: None,
            extra: &[],
        },
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_irreversible(&dry, e, c);
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        edge(&pool, e).await,
        (fx.h_group, "group".to_string(), Some(fx.dst))
    );
    assert!(
        has_line(
            &r.stdout,
            "SOURCE-NODE-EDGE\t",
            &[&e.to_string(), &format!("group {}", fx.h_group)]
        ),
        "{}",
        r.show()
    );
    assert_irreversible(&r, e, c);
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(
        has_line(
            &rv.stdout,
            "HELD\t",
            &[&c.to_string(), &e.to_string(), "widen"]
        ),
        "{}",
        rv.show()
    );
    assert_eq!(row(&pool, "claims", c).await, grp(fx.dst));
    assert_eq!(
        edge(&pool, e).await,
        (fx.h_group, "group".to_string(), Some(fx.dst))
    );
}

/// An edge from a node (a context) that is already in the TARGET goes to the
/// target alone (the node requires nothing beyond the target) and is not a
/// SOURCE-NODE-EDGE. Its recorded prior, the claim's tuple alone, was wider
/// than the node (a SOURCE-only reader read an edge naming a TARGET-private
/// node), so the reversal will not write it back and holds the claim
/// instead. The dry run and the apply both say so up front (IRREVERSIBLE-EDGE
/// and its count). The stale prior is an edge stamped before migration 258:
/// see [`an_edge_to_a_third_group_node_is_reported_and_its_reversal_holds`].
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_from_a_target_node_goes_to_the_target_and_its_reversal_holds(pool: PgPool) {
    let fx = seed(&pool).await;
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, in DST's context").await;
    let node = seed_node(&pool, "context", fx.dst, "group").await;
    let e = typed_edge(&pool, node, "context", c, "claim").await;
    assert_eq!(
        edge(&pool, e).await,
        (fx.dst, "group".to_string(), Some(fx.src)),
        "CALIBRATION: since 258 the trigger meets the context with its own row"
    );
    stamp_before_258(&pool, e, fx.src).await;
    assert_eq!(edge(&pool, e).await, (fx.src, "group".to_string(), None));
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let mf = dir.join("m.jsonl");
    let dry = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: None,
            extra: &[],
        },
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_irreversible(&dry, e, c);
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(edge(&pool, e).await, (fx.dst, "group".to_string(), None));
    assert!(
        !r.stdout
            .lines()
            .any(|l| l.starts_with("SOURCE-NODE-EDGE\t")),
        "{}",
        r.show()
    );
    assert_irreversible(&r, e, c);
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(
        has_line(
            &rv.stdout,
            "HELD\t",
            &[&c.to_string(), &e.to_string(), "widen"]
        ),
        "{}",
        rv.show()
    );
    assert_eq!(row(&pool, "claims", c).await, grp(fx.dst));
    assert_eq!(edge(&pool, e).await, (fx.dst, "group".to_string(), None));
}

// ─────────────────────────────────────────────────────────────────────────────
// Sealed evidence, a moved evidence endpoint, a concurrent edge insert
// ─────────────────────────────────────────────────────────────────────────────

async fn seal_evidence(pool: &PgPool, ev: Uuid, group: Uuid) {
    exec(
        pool,
        "INSERT INTO evidence_encryption (evidence_id, group_id, epoch, privacy_tier, \
                                          encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
        &[ev, group],
    )
    .await;
}

/// Evidence sealed under the source group holds its claim WHOLE (the plan
/// excludes it, the apply exits 3); evidence sealed after the act holds the
/// claim in the reversal.
#[sqlx::test(migrations = "../../migrations")]
async fn sealed_evidence_holds_its_claim_in_the_move_and_in_the_reversal(pool: PgPool) {
    let fx = seed(&pool).await;
    seal_evidence(&pool, fx.ev_a, fx.src).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, fx.b]);
    let dry = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &dir.join("dry.jsonl"),
            apply_count: None,
            extra: &[],
        },
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout
            .contains("PLAN: 2 requested, 1 eligible, 1 held, 0 already ('group', target)"),
        "{}",
        dry.show()
    );
    assert!(
        has_line(
            &dry.stdout,
            "HELD\t",
            &[&fx.a.to_string(), "sealed-evidence", &fx.ev_a.to_string()]
        ),
        "{}",
        dry.show()
    );
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert_eq!(row(&pool, "claims", fx.a).await, grp(fx.src));
    assert_eq!(row(&pool, "evidence", fx.ev_a).await, grp(fx.src));
    assert_eq!(row(&pool, "claims", fx.b).await, grp(fx.dst));

    // B's evidence is sealed under DST after the act: the reversal holds B.
    exec(
        &pool,
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active')",
        &[fx.dst],
    )
    .await;
    seal_evidence(&pool, fx.ev_b, fx.dst).await;
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(
        has_line(
            &rv.stdout,
            "HELD\t",
            &[&fx.b.to_string(), &fx.ev_b.to_string(), "sealed since"]
        ),
        "{}",
        rv.show()
    );
    assert_eq!(row(&pool, "claims", fx.b).await, grp(fx.dst));
    assert_eq!(row(&pool, "evidence", fx.ev_b).await, grp(fx.dst));
}

/// An active key epoch 0 for `group` (the seals' foreign key).
async fn key_epoch(pool: &PgPool, group: Uuid) {
    exec(
        pool,
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
        &[group],
    )
    .await;
}

async fn seal_edge(pool: &PgPool, e: Uuid, group: Uuid) {
    exec(
        pool,
        "INSERT INTO edge_encryption (edge_id, group_id, epoch, privacy_tier, encrypted_labels) \
         VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
        &[e, group],
    )
    .await;
}

async fn seal_version(pool: &PgPool, cv: Uuid, claim: Uuid, group: Uuid) {
    exec(
        pool,
        "INSERT INTO claim_version_encryption (claim_version_id, claim_id, group_id, epoch, \
                                               encrypted_content) \
         VALUES ($1, $2, $3, 0, ''::bytea)",
        &[cv, claim, group],
    )
    .await;
}

/// An edge sealed under the source (`edge_encryption`) holds the claim whose
/// move would re-tuple it, into a team and into the operator's own personal
/// group alike: its ciphertext is keyed to the source, so the moved edge would
/// sit where no reader holds the key while source members lose it. The plan
/// excludes the claim and names the edge; the apply exits 3 and writes
/// nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_edge_holds_the_claim_that_would_move_it(pool: PgPool) {
    let fx = seed(&pool).await;
    seal_edge(&pool, fx.e_bp, fx.src).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.b]);
    let before = snapshot(&pool, false).await;
    for (i, dst) in [fx.dst, fx.operator_group].into_iter().enumerate() {
        let dry = regroup(
            &pool,
            Regroup {
                ids: &ids,
                src: fx.src,
                dst,
                operator: fx.operator,
                manifest: &dir.join(format!("dry{i}.jsonl")),
                apply_count: None,
                extra: &[],
            },
        )
        .await;
        assert_eq!(dry.code, 0, "target {i}: {}", dry.show());
        assert!(
            dry.stdout
                .contains("PLAN: 1 requested, 0 eligible, 1 held, 0 already ('group', target)"),
            "target {i}: {}",
            dry.show()
        );
        assert!(
            has_line(
                &dry.stdout,
                "HELD\t",
                &[
                    &fx.b.to_string(),
                    "sealed-edge",
                    &fx.e_bp.to_string(),
                    "edge_encryption"
                ]
            ),
            "target {i}: {}",
            dry.show()
        );
    }
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.operator_group,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(0),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert_eq!(row(&pool, "claims", fx.b).await, grp(fx.src));
    assert_eq!(
        edge(&pool, fx.e_bp).await,
        (fx.src, "group".to_string(), None)
    );
    assert_eq!(
        reads_as(&pool, &[fx.src], "edges", &[fx.e_bp]).await,
        vec![fx.e_bp]
    );
    assert_same(&before, &snapshot(&pool, false).await, "a sealed-edge hold");
    assert!(audit_rows(&pool).await.is_empty());
}

/// An edge the run moved and that was sealed since (under the target) holds
/// its claim in the reversal: its ciphertext is the target's, so it never
/// goes back to the source.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_holds_an_edge_sealed_since(pool: PgPool) {
    let fx = seed(&pool).await;
    let g = fx.operator_group;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.b]);
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: g,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(edge(&pool, fx.e_bp).await, (g, "group".to_string(), None));
    key_epoch(&pool, g).await;
    seal_edge(&pool, fx.e_bp, g).await;
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(
        has_line(
            &rv.stdout,
            "HELD\t",
            &[&fx.b.to_string(), &fx.e_bp.to_string(), "edge_encryption"]
        ),
        "{}",
        rv.show()
    );
    assert_eq!(row(&pool, "claims", fx.b).await, grp(g));
    assert_eq!(edge(&pool, fx.e_bp).await, (g, "group".to_string(), None));
}

/// A claim with a sealed VERSION (`claim_version_encryption`) and no
/// `claim_encryption` row is held as sealed: the version row would follow the
/// claim away from the group that keys its ciphertext. A version sealed under
/// the target after the act holds the claim in the reversal.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claim_version_holds_its_claim_in_the_move_and_in_the_reversal(pool: PgPool) {
    let fx = seed(&pool).await;
    let g = fx.operator_group;
    seal_version(&pool, fx.cv_a, fx.a, fx.src).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a]);
    let dry = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: g,
            operator: fx.operator,
            manifest: &dir.join("dry.jsonl"),
            apply_count: None,
            extra: &[],
        },
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout
            .contains("PLAN: 1 requested, 0 eligible, 1 held, 0 already ('group', target)"),
        "{}",
        dry.show()
    );
    assert!(
        has_line(
            &dry.stdout,
            "HELD\t",
            &[&fx.a.to_string(), "sealed", "claim_version_encryption"]
        ),
        "{}",
        dry.show()
    );
    let held = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: g,
            operator: fx.operator,
            manifest: &dir.join("held.jsonl"),
            apply_count: Some(0),
            extra: &[],
        },
    )
    .await;
    assert_eq!(held.code, 3, "{}", held.show());
    assert_eq!(row(&pool, "claims", fx.a).await, grp(fx.src));
    assert_eq!(row(&pool, "claim_versions", fx.cv_a).await, grp(fx.src));

    // Unsealed, A moves; its version sealed under the target since holds the
    // reversal.
    exec(
        &pool,
        "DELETE FROM claim_version_encryption WHERE claim_version_id = $1",
        &[fx.cv_a],
    )
    .await;
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: g,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    key_epoch(&pool, g).await;
    seal_version(&pool, fx.cv_a, fx.a, g).await;
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(
        has_line(
            &rv.stdout,
            "HELD\t",
            &[&fx.a.to_string(), "claim_version_encryption"]
        ),
        "{}",
        rv.show()
    );
    assert_eq!(row(&pool, "claims", fx.a).await, grp(g));
    assert_eq!(row(&pool, "claim_versions", fx.cv_a).await, grp(g));
}

/// An evidence edge from B's evidence to the evidence of a claim S2 that is
/// not in the manifest: the neighbour watch sees only claim endpoints, so S2
/// moving on to H after the act is invisible to it, and the edge itself is
/// still on its post tuple. Writing its recorded `(SRC, group)` back would let
/// SRC-only members read an edge to H-private evidence; the reversal checks
/// the recorded tuple against the meet of the endpoints after the restore and
/// holds B.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_holds_an_edge_whose_evidence_endpoint_moved_since(pool: PgPool) {
    let fx = seed(&pool).await;
    let s2 = fixture::seed_group_claim(&pool, fx.operator, fx.src, "S2: SRC, not listed").await;
    let ev_s2 = evidence(&pool, s2, "S2's evidence").await;
    let e = evidence_edge(&pool, fx.ev_b, ev_s2, fx.src).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.b]);
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let post = (fx.dst, "group".to_string(), Some(fx.src));
    assert_eq!(edge(&pool, e).await, post);
    exec(
        &pool,
        "UPDATE claims SET owner_group_id = $2 WHERE id = $1",
        &[s2, fx.h_group],
    )
    .await;
    assert_eq!(row(&pool, "evidence", ev_s2).await, grp(fx.h_group));
    assert_eq!(
        edge(&pool, e).await,
        post,
        "the trigger does not re-meet it"
    );

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(
        has_line(
            &rv.stdout,
            "HELD\t",
            &[&fx.b.to_string(), &e.to_string(), "widen"]
        ),
        "{}",
        rv.show()
    );
    assert_eq!(row(&pool, "claims", fx.b).await, grp(fx.dst));
    assert_eq!(edge(&pool, e).await, post);
    assert!(reads_as(&pool, &[fx.src], "edges", &[e]).await.is_empty());
}

/// A concurrent edge INSERT on a moving claim, open (uncommitted) when the
/// regroup starts: its trigger stamped the claim's SOURCE tuple. The batch
/// waits for it (it locks `edges`), then sees the committed edge and moves
/// it. Without the lock the batch would commit past the invisible row, which
/// would then commit on the source tuple of a claim now in the target.
#[sqlx::test(migrations = "../../migrations")]
async fn a_concurrent_edge_insert_on_a_moving_claim_is_waited_for_and_moved(pool: PgPool) {
    let fx = seed(&pool).await;
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, gains an edge").await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let mf = dir.join("m.jsonl");

    let mut tx = pool.begin().await.expect("begin");
    let late = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'supports')",
    )
    .bind(late)
    .bind(c)
    .bind(fx.p)
    .execute(&mut *tx)
    .await
    .expect("concurrent edge insert");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("pid");

    let url = fixture::database_url_for(&pool).await;
    let (src, dst, op) = (
        fx.src.to_string(),
        fx.dst.to_string(),
        fx.operator.to_string(),
    );
    let mut child = Command::new(BIN)
        .args([
            "regroup-claims",
            "--claims-file",
            ids.to_str().unwrap(),
            "--source-group",
            &src,
            "--target-group",
            &dst,
            "--operator",
            &op,
            "--manifest-out",
            mf.to_str().unwrap(),
            "--apply",
            "--confirm-count",
            "1",
            "--ruling",
            RULING,
            "--reason",
            "test",
            "--lock-timeout",
            "60s",
        ])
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
                "the regroup finished ({status}) without waiting for the open edge insert\n\
                 --- stdout\n{}\n--- stderr\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE $1 = ANY (pg_blocking_pids(pid)))",
        )
        .bind(pid)
        .fetch_one(&pool)
        .await
        .expect("pg_blocking_pids");
        if blocked {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the regroup never blocked on the open insert"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tx.commit().await.expect("commit the concurrent insert");
    let out = child.wait_with_output().expect("output");
    let run = Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    assert_eq!(run.code, 0, "{}", run.show());
    assert_eq!(row(&pool, "claims", c).await, grp(fx.dst));
    assert_eq!(
        edge(&pool, late).await,
        (fx.dst, "group".to_string(), None),
        "the edge committed during the batch was moved with its claim\n{}",
        run.show()
    );
}

/// Backlog b1e2151c (1): `--refuse-irreversible` holds, instead of moving, a
/// claim the run predicts `reown-reverse` could not reverse, and moves the
/// rest of its batch. `c` has an edge to a context of the TARGET (its
/// recorded prior is wider than the node: IRREVERSIBLE-EDGE without the
/// flag, see `an_edge_from_a_target_node_goes_to_the_target_and_its_reversal_holds`);
/// `b` is an ordinary claim of the SAME batch. With the flag the dry run and
/// the apply hold `c` (HELD-UNDER-LOCK `irreversible`, naming the edge) and
/// report no irreversible edge; the apply moves `b` only, exits 3 (a listed
/// claim was held), leaves `c` and its edge untouched, and its manifest never
/// names `c` or the edge, so the run it recorded reverses cleanly.
#[sqlx::test(migrations = "../../migrations")]
async fn refuse_irreversible_holds_the_irreversible_claim_and_moves_the_rest_of_its_batch(
    pool: PgPool,
) {
    let fx = seed(&pool).await;
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: SRC, in DST's context").await;
    let node = seed_node(&pool, "context", fx.dst, "group").await;
    let e = typed_edge(&pool, node, "context", c, "claim").await;
    // Since migration 258 the trigger meets the context with its own row, so
    // only an edge stamped before 258 (its prior wider than the node) is
    // irreversible: see `an_edge_from_a_target_node_goes_to_the_target_and_its_reversal_holds`.
    stamp_before_258(&pool, e, fx.src).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c, fx.b]);
    let flag: &[&str] = &["--refuse-irreversible"];
    let dry = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &dir.join("dry.jsonl"),
            apply_count: None,
            extra: flag,
        },
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        has_line(
            &dry.stdout,
            "HELD-UNDER-LOCK\t",
            &[&c.to_string(), "irreversible", &e.to_string()]
        ),
        "the dry run holds C, naming its edge\n{}",
        dry.show()
    );
    assert!(
        !dry.stdout
            .lines()
            .any(|l| l.starts_with("IRREVERSIBLE-EDGE\t")),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("irreversible edges: 0 "),
        "{}",
        dry.show()
    );

    // One claim per batch: batch 1 holds C only, so every claim of it is
    // held. Its BATCH line still reports a lock hold (its probe's: the probe
    // takes the same locks), and the result counts the probes' transactions
    // as well as the real batches'.
    let single = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &dir.join("single.jsonl"),
            apply_count: None,
            extra: &["--refuse-irreversible", "--batch-size", "1"],
        },
    )
    .await;
    assert_eq!(single.code, 0, "{}", single.show());
    let all_held: Vec<&str> = single
        .stdout
        .lines()
        .filter(|l| l.starts_with("BATCH ") && l.contains("every claim held by"))
        .collect();
    assert_eq!(all_held.len(), 1, "{}", single.show());
    assert!(
        lock_hold_of(all_held[0]).is_some(),
        "the all-held batch reports its probe's lock hold: {}",
        all_held[0]
    );
    let batch_lines = single
        .stdout
        .lines()
        .filter(|l| l.starts_with("BATCH "))
        .count();
    let (_, transactions) = longest_lock_hold(&single.stdout)
        .unwrap_or_else(|| panic!("no longest lock hold line\n{}", single.show()));
    assert!(
        transactions > batch_lines,
        "the probes' transactions are counted too ({transactions} over {batch_lines} \
         batch(es))\n{}",
        single.show()
    );

    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(2),
            extra: flag,
        },
    )
    .await;
    assert_eq!(r.code, 3, "a listed claim was held\n{}", r.show());
    assert!(
        has_line(
            &r.stdout,
            "HELD-UNDER-LOCK\t",
            &[&c.to_string(), "irreversible", &e.to_string()]
        ),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("claims moved: 1"), "{}", r.show());
    assert_eq!(row(&pool, "claims", c).await, grp(fx.src), "C is not moved");
    assert_eq!(
        edge(&pool, e).await,
        (fx.src, "group".to_string(), None),
        "C's edge is untouched"
    );
    assert_eq!(row(&pool, "claims", fx.b).await, grp(fx.dst), "B is moved");
    let manifest = std::fs::read_to_string(&mf).expect("manifest");
    assert!(
        !manifest.contains(&c.to_string()) && !manifest.contains(&e.to_string()),
        "the manifest never records the held claim or its edge"
    );
    assert!(manifest.contains(&fx.b.to_string()), "B is recorded");

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(
        rv.code,
        0,
        "the recorded run reverses cleanly\n{}",
        rv.show()
    );
    assert_eq!(row(&pool, "claims", fx.b).await, grp(fx.src));
}

/// The `locks held <ms> ms` figure of a `BATCH` line, if it has one.
fn lock_hold_of(line: &str) -> Option<u128> {
    line.split("locks held ")
        .nth(1)
        .and_then(|t| t.strip_suffix(" ms"))
        .and_then(|t| t.parse::<u128>().ok())
}

/// `(longest, transactions)` from the result's `longest lock hold` line.
fn longest_lock_hold(stdout: &str) -> Option<(u128, usize)> {
    let l = stdout.lines().find(|l| l.contains("longest lock hold: "))?;
    let rest = l.split("longest lock hold: ").nth(1)?;
    let (ms, rest) = rest.split_once(" ms over ")?;
    let (n, _) = rest.split_once(" transaction(s)")?;
    Some((ms.parse().ok()?, n.parse().ok()?))
}

/// Backlog b1e2151c (2): every batch transaction reports how long it held
/// the LOCKED-PER-BATCH locks, and the result reports the longest, with the
/// batch size: the per-batch stall a concurrent edge writer
/// sees. A dry run reports it too (it takes the same locks).
///
/// The figure is measured, not printed: a concurrent edge writer holds
/// `ROW EXCLUSIVE` on `edges` (what an INSERT takes) until batch 1 is seen
/// WAITING for its `LOCK TABLE` in `pg_stat_activity`, then for a known
/// interval more. Batch 1's figure (timed from its begin, waits included)
/// must cover that interval, the result's longest must be the largest
/// `BATCH` figure, and it must count both transactions. A figure that is not
/// timed, timed from after the locks, or never recorded fails.
#[sqlx::test(migrations = "../../migrations")]
async fn every_batch_reports_how_long_it_held_the_instance_wide_locks(pool: PgPool) {
    const HELD_MS: u64 = 1000;
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, fx.b]);
    let url = fixture::database_url_for(&pool).await;

    let mut writer = pool.begin().await.expect("begin the concurrent writer");
    sqlx::query("LOCK TABLE public.edges IN ROW EXCLUSIVE MODE")
        .execute(&mut *writer)
        .await
        .expect("the writer's lock");
    let (src, dst, op) = (
        fx.src.to_string(),
        fx.dst.to_string(),
        fx.operator.to_string(),
    );
    let child = Command::new(BIN)
        .args([
            "regroup-claims",
            "--claims-file",
            ids.to_str().unwrap(),
            "--source-group",
            &src,
            "--target-group",
            &dst,
            "--operator",
            &op,
            "--manifest-out",
            dir.join("dry.jsonl").to_str().unwrap(),
            "--batch-size",
            "1",
            "--lock-timeout",
            "120s",
        ])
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
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() \
                               AND pid <> pg_backend_pid() \
                               AND wait_event_type = 'Lock' \
                               AND query LIKE 'LOCK TABLE %')",
        )
        .fetch_one(&pool)
        .await
        .expect("read pg_stat_activity");
        if waiting {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "batch 1 never waited on the concurrent writer's lock"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::thread::sleep(std::time::Duration::from_millis(HELD_MS));
    writer.rollback().await.expect("release the writer's lock");
    let out = child
        .wait_with_output()
        .expect("wait for epigraph-operator");
    let dry = Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };

    assert_eq!(dry.code, 0, "{}", dry.show());
    let batches: Vec<&str> = dry
        .stdout
        .lines()
        .filter(|l| l.starts_with("BATCH "))
        .collect();
    assert_eq!(batches.len(), 2, "{}", dry.show());
    let figures: Vec<u128> = batches
        .iter()
        .map(|l| {
            lock_hold_of(l).unwrap_or_else(|| panic!("a BATCH line without its lock hold: {l}"))
        })
        .collect();
    assert!(
        figures[0] >= u128::from(HELD_MS),
        "batch 1 waited at least {HELD_MS} ms behind the writer, and its figure includes the \
         wait: {figures:?}\n{}",
        dry.show()
    );
    let (longest, transactions) = longest_lock_hold(&dry.stdout)
        .unwrap_or_else(|| panic!("no longest lock hold line\n{}", dry.show()));
    assert_eq!(
        longest,
        *figures.iter().max().unwrap(),
        "the longest is the largest BATCH figure\n{}",
        dry.show()
    );
    assert_eq!(transactions, 2, "{}", dry.show());
    assert!(dry.stdout.contains("at --batch-size 1"), "{}", dry.show());
}

/// The followers of every row a regroup and its reversal move. Here each moves
/// once per batch, so this pins the count, not the per-step accounting (the
/// re-own and restrict tests do that).
async fn followers_survive_regroup_and_reverse(pool: PgPool, kind: Follower) {
    let fx = seed(&pool).await;
    // An edge whose other endpoint is not a claim, so the batch, not only the
    // trigger, settles its tenancy.
    let node = seed_node(&pool, "workflow", fx.src, "group").await;
    typed_edge(&pool, fx.a, "claim", node, "workflow").await;
    attach_to_every_parent(&pool, kind).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[fx.a, fx.b]);
    let mf = dir.join("m.jsonl");
    let before = snapshot(&pool, true).await;
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(2),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_ne!(
        snapshot(&pool, true).await["evidence"],
        before["evidence"],
        "nothing moved"
    );
    assert_every_follower_carries_its_parent(&pool, "after the regroup").await;

    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_same(
        &before,
        &snapshot(&pool, true).await,
        "regroup then reverse",
    );
    assert_every_follower_carries_its_parent(&pool, "after the reversal").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn regroup_and_its_reversal_account_for_every_evidence_vector(pool: PgPool) {
    followers_survive_regroup_and_reverse(pool, Follower::Vector).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn regroup_and_its_reversal_account_for_every_provenance_row(pool: PgPool) {
    followers_survive_regroup_and_reverse(pool, Follower::Provenance).await;
}

/// A declared edge goes back by its declaration, and its tuple is settled from
/// that and its endpoints as they are at the reversal. The group of an endpoint
/// that has left it is not put back; a recorded declared group is; a recorded
/// group nothing explains holds the claim, names the edge and changes nothing.
///
/// The verb holds a claim whose edge names a third group, so the records that
/// name one are edited in: the shape an older manifest can have.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_edge_goes_back_by_its_declaration(pool: PgPool) {
    use declared_edges as de;
    let fx = seed(&pool).await;
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: declared edges").await;
    let p = fixture::seed_public_claim(&pool, fx.operator, "a public neighbour").await;
    let left = de::declare(&pool, c, p, fx.dst, None).await;
    let narrowed = de::declare(&pool, p, c, fx.dst, None).await;
    let both = [fx.dst, fx.src];
    for e in [left, narrowed] {
        assert_eq!(de::groups_of(&pool, e).await, de::want(&both, &[fx.dst]));
    }
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    for e in [left, narrowed] {
        assert_eq!(
            de::groups_of(&pool, e).await,
            de::want(&[fx.dst], &[fx.dst])
        );
    }
    // An edge narrowed since by its tuple alone: the reversal would lose it.
    de::narrow_unrecorded(&pool, left, fx.h_group).await;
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

    let third = (fx.dst, Some(fx.h_group));
    let old = de::with_record(&mf, "old.jsonl", left, third, None);
    let rv = reverse(&pool, &[&old], &[], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert!(de::names_the_edge(&rv.stdout, left), "{}", rv.show());
    assert_same(&before, &snapshot(&pool, false).await, "a held reversal");

    // The public neighbour was H's when the record was made; the other edge
    // was declared to SRC too.
    let ends = [fx.src, fx.h_group];
    let m = de::with_record(&mf, "a.jsonl", left, third, Some((&[fx.dst], &ends)));
    let m = de::with_record(
        &m,
        "b.jsonl",
        narrowed,
        (fx.dst, Some(fx.src)),
        Some((&both, &[fx.src])),
    );
    // A settling write that matches no row rolls the reversal back.
    de::skip_settling(&pool, true).await;
    let rv = reverse(&pool, &[&m], &[], true).await;
    assert_eq!(rv.code, 2, "{}", rv.show());
    assert!(de::not_settled(&rv.stdout, narrowed), "{}", rv.show());
    assert_same(&before, &snapshot(&pool, false).await, "rolled back");
    de::skip_settling(&pool, false).await;
    let rv = reverse(&pool, &[&m], &[], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(row(&pool, "claims", c).await, grp(fx.src));
    assert_eq!(de::groups_of(&pool, left).await, de::want(&both, &[fx.dst]));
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
    let c = fixture::seed_group_claim(&pool, fx.operator, fx.src, "C: a declared edge").await;
    let p = fixture::seed_public_claim(&pool, fx.operator, "a public neighbour").await;
    let edge = de::declare(&pool, c, p, fx.dst, None).await;
    let dir = scratch_dir();
    let ids = ids_file(&dir, "ids.txt", &[c]);
    let mf = dir.join("m.jsonl");
    let r = regroup(
        &pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(1),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let other = de::narrow_open(&pool, edge, fx.src).await;
    let cmd = reverse_command(&pool, &mf).await;
    let (code, out, err) = de::reverse_behind(&pool, other, cmd).await;
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(row(&pool, "claims", c).await, grp(fx.src));
    let both = [fx.dst, fx.src];
    assert_eq!(de::groups_of(&pool, edge).await, de::want(&both, &both));
}

// ─────────────────────────────────────────────────────────────────────────────
// A scheduled clustering run between the act and its reversal
// ─────────────────────────────────────────────────────────────────────────────

/// Regroup A and B after one clustering run, then run the clustering again.
/// Returns the manifest, the snapshot from before the act and both run ids.
async fn regrouped_then_clustered(
    pool: &PgPool,
    fx: &Fx,
    dir: &Path,
) -> (PathBuf, BTreeMap<String, Vec<String>>, Uuid, Uuid) {
    let first = clustering_run::run(pool).await;
    let before = snapshot_sans_clustering(pool).await;
    let ids = ids_file(dir, "ids.txt", &[fx.a, fx.b]);
    let mf = dir.join("m.jsonl");
    let r = regroup(
        pool,
        Regroup {
            ids: &ids,
            src: fx.src,
            dst: fx.dst,
            operator: fx.operator,
            manifest: &mf,
            apply_count: Some(2),
            extra: &[],
        },
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let second = clustering_run::run(pool).await;
    for run in [first, second] {
        for c in [fx.a, fx.b] {
            clustering_run::assert_rows(pool, run, c, &grp(fx.dst), "PREMISE").await;
        }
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

/// A clustering run after a regroup writes a row per claim that no manifest
/// records. Those rows follow their claim back into the source, and every
/// recorded row is restored, one claim per batch included.
#[sqlx::test(migrations = "../../migrations")]
async fn a_clustering_run_after_the_act_does_not_hold_the_reversal(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let (mf, before, first, second) = regrouped_then_clustered(&pool, &fx, &dir).await;

    let moved = snapshot(&pool, false).await;
    let dry = reverse(&pool, &[&mf], &[], false).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_same(&moved, &snapshot(&pool, false).await, "dry reverse");

    let rv = reverse(&pool, &[&mf], &["--batch-size", "1"], true).await;
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert!(rv.stdout.contains("claims restored: 2"), "{}", rv.show());
    assert!(
        rv.stdout
            .contains("4 clustering row(s) written since followed their claim"),
        "{}",
        rv.show()
    );
    assert_same(
        &before,
        &snapshot_sans_clustering(&pool).await,
        "reversed after a clustering run",
    );
    for run in [first, second] {
        for c in [fx.a, fx.b] {
            clustering_run::assert_rows(&pool, run, c, &grp(fx.src), "reversed").await;
        }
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
    let (mf, before, _, _) = regrouped_then_clustered(&pool, &fx, &dir).await;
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
/// on another tuple holds its claim, as any row written since does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_clustering_row_off_its_claims_tuple_holds_the_reversal(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let (mf, _, _, second) = regrouped_then_clustered(&pool, &fx, &dir).await;
    for t in clustering_run::TABLES {
        clustering_run::set_row(&pool, t, second, fx.a, &grp(fx.h_group)).await;
        let rv = reverse(&pool, &[&mf], &[], false).await;
        assert!(
            has_line(&rv.stdout, "HELD\t", &[&fx.a.to_string(), t]),
            "{t}: {}",
            rv.show()
        );
        assert!(rv.stdout.contains("claims restored: 1"), "{}", rv.show());
        clustering_run::set_row(&pool, t, second, fx.a, &grp(fx.dst)).await;
    }
    clustering_run::set_row(
        &pool,
        clustering_run::TABLES[0],
        second,
        fx.a,
        &grp(fx.h_group),
    )
    .await;
    let rv = reverse(&pool, &[&mf], &[], true).await;
    assert_eq!(rv.code, 3, "{}", rv.show());
    assert_eq!(row(&pool, "claims", fx.a).await, grp(fx.dst));
    assert_eq!(row(&pool, "claims", fx.b).await, grp(fx.src));
}
