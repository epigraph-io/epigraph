//! The read-only hypothesis fold census (`hypothesis_fold_census`, backlog
//! 4146768d).
//!
//! One seeded world holds one hypothesis per category and a control:
//!
//! * `split`: an active hypothesis whose only BBA sits on `binary_truth`
//!   (an edge factor filed before the wire learned the hypothesis frame), and
//!   whose cache records no frame: `binary_truth_inputs` and
//!   `cache_off_status_frame`.
//! * `stranded`: a promoted hypothesis whose old promotion left two rows on
//!   `hypothesis_assessment`, one of them under the same key as its row on
//!   `research_validity`: `stranded_after_promotion` (2 rows) and
//!   `promote_collisions` (1 row).
//! * `diverges`: an active hypothesis with two agents' analyses on
//!   `hypothesis_assessment`: the latest row says 0.5, the fold 0.8:
//!   `status_read_diverges`.
//! * `clean`: an active hypothesis with one full-weight row on its frame and
//!   its cache on that frame: no finding.
//! * `weighted`: the production shape, one untyped analysis row with no
//!   `source_strength`: the fold weights it at 0.5, so it is in
//!   `status_read_diverges` by the weight alone.
//! * a non-hypothesis claim with a `binary_truth` row: never scanned.
//!
//! The read-only half: `transaction_read_only` is read inside the census's
//! transaction, and `mass_functions` and `claims` are byte-identical before
//! and after it. The binary is driven end to end too: its JSONL, its refusal
//! of an existing `--out`, and its refusal without a maintenance DSN.

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use epigraph_cli::hypothesis_fold_census::{run_read_only, Options, Report};
use sqlx::PgPool;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_hypothesis_fold_census");

async fn frame_named(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['true','false']::text[]) \
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("frame {name}: {e}"))
}

/// A BBA at full weight (`source_strength` 1.0), so the fold of one row is
/// that row's masses.
async fn bba(pool: &PgPool, claim: Uuid, frame: Uuid, agent: Uuid, supported: f64) -> Uuid {
    weighted_bba(pool, claim, frame, agent, supported, Some(1.0)).await
}

async fn weighted_bba(
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
    agent: Uuid,
    supported: f64,
    source_strength: Option<f64>,
) -> Uuid {
    let masses = serde_json::json!({"0": supported, "0,1": 1.0 - supported});
    epigraph_db::MassFunctionRepository::store_with_perspective(
        pool,
        claim,
        frame,
        Some(agent),
        None,
        &masses,
        None,
        Some("error_derived"),
        source_strength,
        None,
        "unknown",
        None,
    )
    .await
    .expect("seed a BBA")
}

async fn hypothesis(pool: &PgPool, agent: Uuid, label: &str, status: &str) -> Uuid {
    let id =
        viewer_fixture::seed_public_claim(pool, agent, &format!("4146768d census {label}")).await;
    sqlx::query(
        "UPDATE claims SET properties = coalesce(properties, '{}'::jsonb) \
                || jsonb_build_object('hypothesis_status', $2::text) \
          WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .execute(pool)
    .await
    .expect("mark the hypothesis");
    id
}

/// Record the claim's cache frame, after its BBAs are seeded (a BBA write
/// may reset the recorded frame).
async fn cache_on(pool: &PgPool, claim: Uuid, frame: Uuid) {
    sqlx::query("UPDATE claims SET belief = 0.5, belief_frame_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(frame)
        .execute(pool)
        .await
        .expect("record the cache frame");
}

struct World {
    split: Uuid,
    stranded: Uuid,
    diverges: Uuid,
    clean: Uuid,
    weighted: Uuid,
    plain: Uuid,
}

async fn seed(pool: &PgPool) -> World {
    let (a, _) = viewer_fixture::seed_agent_with_group(pool, "4146768d-census-a").await;
    let (b, _) = viewer_fixture::seed_agent_with_group(pool, "4146768d-census-b").await;
    let hyp = frame_named(pool, "hypothesis_assessment").await;
    let rv = frame_named(pool, "research_validity").await;
    let bt = frame_named(pool, "binary_truth").await;

    let split = hypothesis(pool, a, "split", "active").await;
    bba(pool, split, bt, a, 0.7).await;

    let stranded = hypothesis(pool, a, "stranded", "promoted").await;
    bba(pool, stranded, hyp, a, 0.7).await;
    bba(pool, stranded, hyp, b, 0.6).await;
    bba(pool, stranded, rv, a, 0.7).await;
    cache_on(pool, stranded, rv).await;

    let diverges = hypothesis(pool, a, "diverges", "active").await;
    bba(pool, diverges, hyp, a, 0.6).await;
    bba(pool, diverges, hyp, b, 0.5).await;
    cache_on(pool, diverges, hyp).await;

    let clean = hypothesis(pool, a, "clean", "active").await;
    bba(pool, clean, hyp, a, 0.7).await;
    cache_on(pool, clean, hyp).await;

    // The production shape: ONE untyped analysis row with no source_strength.
    // The fold weights it at 0.5 (0.8 folds to 0.4), so the status the fixed
    // binary reports differs from the old latest-row read by the weight alone.
    let weighted = hypothesis(pool, a, "weighted", "active").await;
    weighted_bba(pool, weighted, hyp, a, 0.8, None).await;
    cache_on(pool, weighted, hyp).await;

    let plain = viewer_fixture::seed_public_claim(pool, a, "4146768d census plain claim").await;
    bba(pool, plain, bt, a, 0.7).await;

    World {
        split,
        stranded,
        diverges,
        clean,
        weighted,
        plain,
    }
}

/// Every column of every row of the tables the census reads.
async fn snapshot(pool: &PgPool) -> (Option<String>, Option<String>) {
    sqlx::query_as(
        "SELECT (SELECT md5(string_agg(to_jsonb(m)::text, ',' ORDER BY m.id)) FROM mass_functions m), \
                (SELECT md5(string_agg(to_jsonb(c)::text, ',' ORDER BY c.id)) FROM claims c)",
    )
    .fetch_one(pool)
    .await
    .expect("snapshot")
}

async fn census(pool: &PgPool, opts: &Options) -> (Report, Vec<serde_json::Value>) {
    let (_scoped, viewer) = viewer_fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("a connection");
    let mut out = Vec::new();
    let report = run_read_only(&mut conn, &viewer, opts, &mut out)
        .await
        .expect("the census");
    let lines = std::str::from_utf8(&out)
        .expect("utf-8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("a JSON line"))
        .collect();
    (report, lines)
}

fn ids(c: &epigraph_cli::hypothesis_fold_census::Category) -> BTreeSet<Uuid> {
    c.sample.iter().copied().collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn census_reports_each_split_and_writes_nothing(pool: PgPool) {
    let w = seed(&pool).await;
    let before = snapshot(&pool).await;
    let (report, lines) = census(&pool, &Options::default()).await;
    assert_eq!(snapshot(&pool).await, before, "the census wrote nothing");
    assert!(report.transaction_read_only, "it ran READ ONLY");
    assert!(report.complete);
    assert_eq!(
        report.hypotheses_scanned, 5,
        "the plain claim is not a hypothesis"
    );

    assert_eq!(ids(&report.binary_truth_inputs), BTreeSet::from([w.split]));
    assert_eq!(
        ids(&report.stranded_after_promotion),
        BTreeSet::from([w.stranded])
    );
    assert_eq!(
        ids(&report.promote_collisions),
        BTreeSet::from([w.stranded])
    );
    assert_eq!(
        ids(&report.cache_off_status_frame),
        BTreeSet::from([w.split])
    );
    assert_eq!(
        ids(&report.status_read_diverges),
        BTreeSet::from([w.diverges, w.weighted]),
        "{lines:#?}"
    );

    let by_id = |id: Uuid| {
        lines
            .iter()
            .find(|l| l["claim_id"] == serde_json::json!(id))
            .unwrap_or_else(|| panic!("a line for {id}"))
            .clone()
    };
    let s = by_id(w.stranded);
    assert_eq!(s["stranded_rows"], 2);
    assert_eq!(s["promote_collisions"], 1);
    assert_eq!(s["status_frame"], "research_validity");
    let d = by_id(w.diverges);
    assert!((d["last_row_belief"].as_f64().unwrap() - 0.5).abs() < 1e-9);
    assert!((d["fold_belief"].as_f64().unwrap() - 0.8).abs() < 1e-9);
    let u = by_id(w.weighted);
    assert!((u["last_row_belief"].as_f64().unwrap() - 0.8).abs() < 1e-9);
    assert!((u["fold_belief"].as_f64().unwrap() - 0.4).abs() < 1e-9);
    assert!(
        lines
            .iter()
            .all(|l| l["claim_id"] != serde_json::json!(w.clean)
                && l["claim_id"] != serde_json::json!(w.plain)),
        "the control and the plain claim have no line: {lines:#?}"
    );
    assert_eq!(lines.len(), 4);

    // --limit stops early and says so.
    let (partial, _) = census(
        &pool,
        &Options {
            limit: Some(2),
            ..Options::default()
        },
    )
    .await;
    assert_eq!(partial.hypotheses_scanned, 2);
    assert!(!partial.complete);
}

fn run_bin(dir: &Path, url: &str, maintenance: Option<&str>, out: &Path) -> std::process::Output {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", url)
        .env("RUST_LOG", "warn")
        .args(["--out", out.to_str().expect("utf-8 path")])
        .current_dir(dir);
    if let Some(m) = maintenance {
        cmd.env("MAINTENANCE_DATABASE_URL", m);
    }
    cmd.output().expect("run the binary")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_binary_writes_jsonl_and_refuses_without_a_maintenance_dsn(pool: PgPool) {
    let w = seed(&pool).await;
    let url = viewer_fixture::database_url_for(&pool).await;
    let dir = std::env::temp_dir().join(format!("hypothesis_fold_census_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("findings.jsonl");

    let refused = run_bin(&dir, &url, None, &out);
    assert!(!refused.status.success(), "no maintenance DSN is refused");
    assert!(!out.exists(), "refused before the file is created");

    let before = snapshot(&pool).await;
    let ran = run_bin(&dir, &url, Some(&url), &out);
    assert!(
        ran.status.success(),
        "census exited {:?}: {}",
        ran.status.code(),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(snapshot(&pool).await, before, "the binary wrote nothing");
    let report: serde_json::Value = serde_json::from_slice(&ran.stdout).expect("summary JSON");
    assert_eq!(report["transaction_read_only"], true);
    assert_eq!(report["promote_collisions"]["count"], 1);
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(&out)
            .expect("stat the findings")
            .permissions(),
    );
    assert_eq!(
        mode & 0o077,
        0,
        "the findings name private claim ids: owner-only, got {mode:o}"
    );
    let text = std::fs::read_to_string(&out).expect("the findings");
    assert_eq!(text.lines().count(), 4);
    assert!(text.contains(&w.diverges.to_string()));

    let again = run_bin(&dir, &url, Some(&url), &out);
    assert!(!again.status.success(), "an existing --out is refused");
    let _ = std::fs::remove_dir_all(&dir);
}
