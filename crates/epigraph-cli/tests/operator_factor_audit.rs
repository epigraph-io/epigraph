//! `epigraph-operator factor-audit` and `factor-audit-reverse` (backlog
//! f92af2fe), driven through the real binary against a `#[sqlx::test]`
//! database migrated 001 -> head.
//!
//! # The fixture
//!
//! Eight public claims and claim-to-claim edges of several relationships
//! (`supports`, `contradicts`, `corroborates`, `refines`, `enables`, and a
//! cross-source matcher `corroborates` carrying its own score). Every edge's
//! factor is minted by the real edge INSERT trigger; nothing in a correct row
//! is hand-written. Then one row per class is FORGED the way a pre-217
//! application session could have forged it (an UPDATE or an INSERT on
//! `factors`), and one decomposition row (`X_decomposes_to`) that the verb must
//! never touch.

mod viewer_fixture;

use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const ALL: &str = "A,A2,B,C1,C2,C3,D,E";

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
    let d = std::env::temp_dir().join(format!("operator-factor-audit-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

/// A dry run (`apply = None`) or an apply of the reviewed dry run.
async fn audit(
    pool: &PgPool,
    operator: Uuid,
    classes: &str,
    out: &Path,
    apply: Option<&Path>,
) -> Run {
    let op = operator.to_string();
    let mut args = vec![
        "factor-audit",
        "--class",
        classes,
        "--operator",
        &op,
        "--manifest-out",
        out.to_str().unwrap(),
        "--sample",
        "10",
    ];
    if let Some(reviewed) = apply {
        args.extend([
            "--apply",
            "--reviewed",
            reviewed.to_str().unwrap(),
            "--ruling",
            "test ruling: repair the forged factors by class",
            "--reason",
            "pre-217 factor audit",
        ]);
    }
    run_op(pool, &args).await
}

async fn reverse(pool: &PgPool, operator: Uuid, manifest: &Path, apply: bool) -> Run {
    let op = operator.to_string();
    let mut args = vec![
        "factor-audit-reverse",
        "--manifest",
        manifest.to_str().unwrap(),
        "--operator",
        &op,
        "--reason",
        "undo the factor audit",
    ];
    if apply {
        args.push("--apply");
    }
    run_op(pool, &args).await
}

/// Every `factors` row, `to_jsonb(row)::text`, sorted: byte-exact.
async fn factors(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT to_jsonb(f)::text FROM factors f ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("read factors")
}

async fn events(pool: &PgPool, event_type: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
        .bind(event_type)
        .fetch_one(pool)
        .await
        .expect("count security events")
}

async fn edge(pool: &PgPool, source: Uuid, target: Uuid, rel: &str, props: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'claim', $2, 'claim', $3, $4::jsonb) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(rel)
    .bind(props)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed edge {rel}: {e}"))
}

/// The trigger-minted factor keyed to `edge`: (id, the row's semantic columns
/// as jsonb text: everything but `id` and `created_at`).
async fn factor_of(pool: &PgPool, edge: Uuid) -> (Uuid, String) {
    sqlx::query_as(
        "SELECT id, (to_jsonb(f) - 'id' - 'created_at')::text FROM factors f \
          WHERE properties->>'source_edge_id' = $1::text",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("the trigger's factor of edge {edge}: {e}"))
}

async fn exec(pool: &PgPool, sql: &str, id: Uuid) {
    sqlx::query(sql)
        .bind(id)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn forge_factor(pool: &PgPool, vars: [Uuid; 2], props: &str, descr: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO factors (factor_type, variable_ids, potential, description, properties) \
         VALUES ('evidential_support', ARRAY[LEAST($1::uuid, $2::uuid), GREATEST($1::uuid, $2::uuid)], \
                 '{\"strength\": 0.5}'::jsonb, $3, $4::jsonb) RETURNING id",
    )
    .bind(vars[0])
    .bind(vars[1])
    .bind(descr)
    .bind(props)
    .fetch_one(pool)
    .await
    .expect("forge a factor")
}

struct Fx {
    operator: Uuid,
    ok: Vec<Uuid>,
    /// (class letter, forged factor id)
    forged: Vec<(&'static str, Uuid)>,
    /// (edge, the trigger's original factor columns) for the C rows.
    regen: Vec<(Uuid, String)>,
    x: Uuid,
    /// The decomposition edge whose (BP-read) factor is C2.
    e_dec: Uuid,
}

#[allow(clippy::too_many_lines)]
async fn seed(pool: &PgPool) -> Fx {
    let (operator, _) = fixture::seed_human_operator(pool, "operator").await;
    let (author, _) = fixture::seed_agent_with_group(pool, "author").await;
    let mut k = Vec::new();
    for i in 0..8 {
        k.push(fixture::seed_public_claim(pool, author, &format!("factor audit claim {i}")).await);
    }
    let e_ok = edge(pool, k[0], k[1], "supports", "{}").await;
    let e_match = edge(
        pool,
        k[0],
        k[7],
        "corroborates",
        r#"{"source": "cross_source_matcher", "score": 0.42}"#,
    )
    .await;
    let e_c1 = edge(pool, k[0], k[2], "contradicts", "{}").await;
    let e_c2 = edge(pool, k[1], k[2], "corroborates", "{}").await;
    let e_c3 = edge(pool, k[2], k[3], "enables", "{}").await;
    let e_d = edge(pool, k[3], k[4], "supports", "{}").await;
    let e_b = edge(pool, k[4], k[5], "refines", "{}").await;
    let mut regen = Vec::new();
    for e in [e_c1, e_c2, e_c3] {
        regen.push((e, factor_of(pool, e).await.1));
    }
    let ok = vec![
        factor_of(pool, e_ok).await.0,
        factor_of(pool, e_match).await.0,
    ];

    // PREMISE: every row the trigger minted classifies OK.
    let dir = scratch_dir();
    let r = audit(pool, operator, ALL, &dir.join("premise.jsonl"), None).await;
    assert!(
        r.code == 0 && r.stdout.contains("SELECTED-FACTORS\t0"),
        "PREMISE: the trigger's own factors are all OK: {}",
        r.show()
    );
    std::fs::remove_dir_all(&dir).ok();

    let (c1, _) = factor_of(pool, e_c1).await;
    exec(
        pool,
        &format!(
            "UPDATE factors SET variable_ids = ARRAY[LEAST('{a}'::uuid, '{b}'::uuid), \
             GREATEST('{a}'::uuid, '{b}'::uuid)] WHERE id = $1",
            a = k[0],
            b = k[5]
        ),
        c1,
    )
    .await;
    let (c2, _) = factor_of(pool, e_c2).await;
    exec(
        pool,
        "UPDATE factors SET factor_type = 'mutual_exclusion', potential = '{}'::jsonb \
          WHERE id = $1",
        c2,
    )
    .await;
    let (c3, _) = factor_of(pool, e_c3).await;
    exec(
        pool,
        "UPDATE factors SET potential = jsonb_set(potential, '{forward_strength}', '0.99') \
          WHERE id = $1",
        c3,
    )
    .await;
    let (d, _) = factor_of(pool, e_d).await;
    exec(
        pool,
        "UPDATE edges SET valid_to = now() - interval '1 day' WHERE id = $1",
        e_d,
    )
    .await;
    let (b, _) = factor_of(pool, e_b).await;
    exec(
        pool,
        &format!(
            "UPDATE factors SET properties = jsonb_set(properties, '{{source_edge_id}}', \
             '\"{}\"') WHERE id = $1",
            Uuid::new_v4()
        ),
        b,
    )
    .await;
    let a = forge_factor(pool, [k[5], k[6]], "{}", "a hand-written factor").await;
    // A framed factor with no source edge (the shape a framed writer leaves):
    // the dry run counts it for the operator's review.
    exec(
        pool,
        "UPDATE factors SET frame_id = (SELECT id FROM frames ORDER BY id LIMIT 1) WHERE id = $1",
        a,
    )
    .await;
    let a2 = forge_factor(
        pool,
        [k[6], k[7]],
        r#"{"source_edge_id": "not-a-uuid"}"#,
        "a hand-written factor",
    )
    .await;
    let e = forge_factor(
        pool,
        [k[1], Uuid::new_v4()],
        "{}",
        "on a claim that is gone",
    )
    .await;
    let x = forge_factor(
        pool,
        [k[3], k[6]],
        r#"{"relationship": "decomposes_to"}"#,
        "a decomposition",
    )
    .await;
    // A factor keyed to a DECOMPOSITION edge whose own key does not say so:
    // BP reads it (its key is not `decomposes_to`), so it is not the
    // decomposition sweep's; type, pair and potential are the old mapping's,
    // so only the edge's relationship makes it a mismatch (C2).
    let e_dec = edge(pool, k[5], k[7], "decomposes_to", "{}").await;
    let dec: Uuid = sqlx::query_scalar(
        "INSERT INTO factors (factor_type, variable_ids, potential, description, properties) \
         SELECT 'directional_support', \
                ARRAY[LEAST(e.source_id, e.target_id), GREATEST(e.source_id, e.target_id)], \
                jsonb_build_object('forward_strength', 0.0::float8, 'reverse_strength', 0.6::float8, \
                                   'source_var', e.source_id::text), \
                format('Auto-generated from supports edge %s', e.id), \
                jsonb_build_object('source_edge_id', e.id, 'relationship', 'supports') \
           FROM edges e WHERE e.id = $1 RETURNING id",
    )
    .bind(e_dec)
    .fetch_one(pool)
    .await
    .expect("forge a factor on a decomposition edge");
    Fx {
        operator,
        ok,
        forged: vec![
            ("A", a),
            ("A2", a2),
            ("B", b),
            ("C1", c1),
            ("C2", c2),
            ("C3", c3),
            ("D", d),
            ("E", e),
            ("C2", dec),
        ],
        regen,
        x,
        e_dec,
    }
}

fn line_with(stdout: &str, prefix: &str, needles: &[&str]) -> bool {
    stdout
        .lines()
        .any(|l| l.starts_with(prefix) && needles.iter().all(|n| l.contains(n)))
}

/// Each forged row is in exactly its class (E taking the row the measurement
/// calls A, reported as `E-FROM`); the apply deletes exactly the reviewed
/// rows, regenerates each C row's factor as the trigger minted it, leaves the
/// OK rows and the decomposition row alone, writes one audit row; a second
/// dry run selects nothing; and the reversal restores the `factors` table
/// byte-for-byte.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_repairs_each_class_and_reverses_exactly(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    let before = factors(&pool).await;
    let r = audit(&pool, fx.operator, ALL, &dry, None).await;
    assert_eq!(r.code, 0, "{}", r.show());
    for (class, id) in &fx.forged {
        assert!(
            line_with(&r.stdout, &format!("SAMPLE\t{class}"), &[&id.to_string()]),
            "{class} {id}: {}",
            r.show()
        );
    }
    for class in [
        "E_retired_or_missing_claim\t1\tdelete",
        "A_null_source_edge\t1\tdelete",
        "A2_unparseable_source_edge\t1\tdelete",
        "B_dangling_edge\t1\tdelete",
        "C1_pair_mismatch\t1\tdelete and regenerate",
        "C2_type_mismatch\t2\tdelete and regenerate",
        "C3_potential_mismatch\t1\tdelete and regenerate",
        "D_edge_retracted\t1\tdelete",
    ] {
        assert!(
            r.stdout.contains(&format!("CLASS\t{class}")),
            "{class}: {}",
            r.show()
        );
    }
    assert!(
        r.stdout.contains("E-FROM\tA_null_source_edge\t1")
            && r.stdout.contains("WITH-FRAME\tA_null_source_edge\t1")
            && !r.stdout.contains("WITH-FRAME\tB_")
            && r.stdout.contains("SELECTED-FACTORS\t9"),
        "{}",
        r.show()
    );
    assert!(
        !r.stdout.contains(&fx.x.to_string())
            && !fx.ok.iter().any(|o| r.stdout.contains(&o.to_string())),
        "an OK or decomposition row is never selected: {}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "a dry run writes nothing");

    let applied = dir.join("apply.jsonl");
    let e_dec_s = fx.e_dec.to_string();
    let r = audit(&pool, fx.operator, ALL, &applied, Some(&dry)).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.contains("deleted: 9")
            && r.stdout.contains("regenerated (minted): 3")
            && line_with(&r.stdout, "REGENERATED-NONE\t", &[&e_dec_s]),
        "{}",
        r.show()
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM factors WHERE id = ANY($1)")
        .bind(fx.forged.iter().map(|f| f.1).collect::<Vec<_>>())
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(left, 0, "every reviewed row is deleted");
    for (e, original) in &fx.regen {
        assert_eq!(
            &factor_of(&pool, *e).await.1,
            original,
            "edge {e}: the regenerated factor is the trigger's own"
        );
    }
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM factors WHERE id = ANY($1)")
        .bind([fx.ok.clone(), vec![fx.x]].concat())
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(kept, 3, "the OK and decomposition rows stay");
    assert_eq!(events(&pool, "operator.factors_audited").await, 1);
    let again = audit(&pool, fx.operator, ALL, &dir.join("again.jsonl"), None).await;
    assert!(
        again.code == 0 && again.stdout.contains("SELECTED-FACTORS\t0"),
        "{}",
        again.show()
    );

    let dry_rev = reverse(&pool, fx.operator, &applied, false).await;
    assert_eq!(dry_rev.code, 0, "{}", dry_rev.show());
    assert_ne!(
        factors(&pool).await,
        before,
        "a dry reversal writes nothing"
    );
    let rev = reverse(&pool, fx.operator, &applied, true).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        factors(&pool).await,
        before,
        "the reversal restores every factor byte-for-byte"
    );
    assert_eq!(events(&pool, "operator.factors_audit_reversed").await, 1);
    std::fs::remove_dir_all(&dir).ok();
}

/// A selection that changed between the review and the apply (a new dangling
/// factor) is refused before anything is written: no row, no audit row, and
/// no apply manifest.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_apply_refuses_a_selection_that_changed_since_review(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    let r = audit(&pool, fx.operator, "B", &dry, None).await;
    assert!(r.stdout.contains("SELECTED-FACTORS\t1"), "{}", r.show());
    let (author, _) = fixture::seed_agent_with_group(&pool, "late author").await;
    let k = [
        fixture::seed_public_claim(&pool, author, "a late claim").await,
        fixture::seed_public_claim(&pool, author, "another late claim").await,
    ];
    forge_factor(
        &pool,
        [k[0], k[1]],
        &format!(r#"{{"source_edge_id": "{}"}}"#, Uuid::new_v4()),
        "a second dangling factor",
    )
    .await;
    let before = factors(&pool).await;
    let applied = dir.join("apply.jsonl");
    let r = audit(&pool, fx.operator, "B", &applied, Some(&dry)).await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(
        r.stderr.contains("not the reviewed dry run's") && r.stderr.contains("1 row(s) added"),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "nothing is written");
    assert!(!applied.exists(), "no apply manifest");
    assert_eq!(events(&pool, "operator.factors_audited").await, 0);
    std::fs::remove_dir_all(&dir).ok();
}

/// A minted factor changed after the apply: the reversal refuses the whole
/// manifest and writes nothing (it restores exactly, or not at all).
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_reverse_refuses_when_a_minted_row_changed(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    assert_eq!(audit(&pool, fx.operator, "C3", &dry, None).await.code, 0);
    let applied = dir.join("apply.jsonl");
    let r = audit(&pool, fx.operator, "C3", &applied, Some(&dry)).await;
    assert_eq!(r.code, 0, "{}", r.show());
    let (minted, _) = factor_of(&pool, fx.regen[2].0).await;
    exec(
        &pool,
        "UPDATE factors SET description = 'edited since' WHERE id = $1",
        minted,
    )
    .await;
    let before = factors(&pool).await;
    let rev = reverse(&pool, fx.operator, &applied, true).await;
    assert_eq!(rev.code, 1, "{}", rev.show());
    assert!(
        rev.stderr.contains("no longer exactly as recorded"),
        "{}",
        rev.show()
    );
    assert_eq!(factors(&pool).await, before, "nothing is written");
    assert_eq!(events(&pool, "operator.factors_audit_reversed").await, 0);
    std::fs::remove_dir_all(&dir).ok();
}
