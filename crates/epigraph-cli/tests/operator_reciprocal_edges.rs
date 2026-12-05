//! `epigraph-operator retract-reciprocal-edges` and `reverse-reciprocal-edges`
//! (backlog 9f9c96a2), driven through the real binary on the maintenance DSN
//! against a `#[sqlx::test]` database migrated 001 -> head.
//!
//! # The fixture
//!
//! Three reciprocal `corroborates` pairs, each decided by a different rule
//! step and each built so that the NEXT step (or a mis-read of this one) would
//! keep the opposite edge:
//!
//! * `paper`: the claim whose paper is later is the OLDER row with the
//!   smaller id, and its oldest ingest record names an even earlier paper
//!   (only its creating record names the later one).
//! * `created`: only the older claim has a dated paper (a missing date must
//!   not count as "earliest"); the newer row has the smaller id.
//! * `tie`: equal `created_at`, no papers; one direction is a legacy
//!   upper-case `CORROBORATES` row.
//!
//! Plus a one-way edge, which is never touched.

mod viewer_fixture;

use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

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

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("operator-reciprocal-edges-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d.join(name)
}

fn p(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

/// `(smaller, larger)` by the canonical spelling.
fn sorted(a: Uuid, b: Uuid) -> (Uuid, Uuid) {
    if a.to_string() < b.to_string() {
        (a, b)
    } else {
        (b, a)
    }
}

async fn edge(pool: &PgPool, src: Uuid, tgt: Uuid, rel: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(src)
    .bind(tgt)
    .bind(rel)
    .fetch_one(pool)
    .await
    .expect("edge")
}

async fn set_created(pool: &PgPool, claim: Uuid, at: &str) {
    sqlx::query("UPDATE claims SET created_at = $2::timestamptz WHERE id = $1")
        .bind(claim)
        .bind(at)
        .execute(pool)
        .await
        .expect("created_at");
}

async fn paper(pool: &PgPool, key: &str, props: serde_json::Value) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id, properties) \
         VALUES ($1, $1, 'public', '00000000-0000-0000-0000-000000000000', $2) RETURNING id",
    )
    .bind(key)
    .bind(props)
    .fetch_one(pool)
    .await
    .expect("paper")
}

async fn ingested(pool: &PgPool, paper: Uuid, claim: Uuid, created: bool, at: &str) {
    // Declared as the record's writer declares it (migration 399 admits the
    // record's keys only so).
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
        .bind(epigraph_db::INGEST_RECORD_SETTING)
        .execute(&mut *tx)
        .await
        .expect("declare the ingest record's writer");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, created_at) \
         VALUES ($1, 'paper', $2, 'claim', 'ingested_claim', \
                 jsonb_build_object('created_claim', $3), $4::timestamptz)",
    )
    .bind(paper)
    .bind(claim)
    .bind(created)
    .bind(at)
    .execute(&mut *tx)
    .await
    .expect("ingested_claim record");
    tx.commit().await.expect("commit");
}

async fn in_force(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT valid_to IS NULL FROM edges WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("edge row")
}

struct Pair {
    later: Uuid,
    earlier: Uuid,
    keep: Uuid,
    retract: Uuid,
}

struct Fx {
    paper: Pair,
    created: Pair,
    tie: Pair,
    one_way: Uuid,
}

async fn seed(pool: &PgPool) -> Fx {
    let (agent, _group) = fixture::seed_agent_with_group(pool, "reciprocal-edges").await;
    let mut claims = Vec::new();
    for i in 0..7 {
        claims
            .push(fixture::seed_public_claim(pool, agent, &format!("reciprocal claim {i}")).await);
    }

    // Step 1: the later paper's claim is `lo` (older row, smaller id).
    let (lo, hi) = sorted(claims[0], claims[1]);
    set_created(pool, lo, "2026-01-01T00:00:00Z").await;
    set_created(pool, hi, "2026-02-01T00:00:00Z").await;
    let early = paper(
        pool,
        "urn:test:reciprocal-early",
        serde_json::json!({"year": 1990}),
    )
    .await;
    let late = paper(
        pool,
        "urn:test:reciprocal-late",
        serde_json::json!({"publication_date": "2021-05-01"}),
    )
    .await;
    let mid = paper(
        pool,
        "urn:test:reciprocal-mid",
        serde_json::json!({"year": "2010"}),
    )
    .await;
    // The OLDEST record of `lo` names the 1990 paper; its creating record the
    // 2021 one. Only the creating record's paper decides.
    ingested(pool, early, lo, false, "2025-01-01T00:00:00Z").await;
    ingested(pool, late, lo, true, "2025-06-01T00:00:00Z").await;
    ingested(pool, mid, hi, true, "2025-06-01T00:00:00Z").await;
    let paper_pair = Pair {
        later: lo,
        earlier: hi,
        keep: edge(pool, lo, hi, "corroborates").await,
        retract: edge(pool, hi, lo, "corroborates").await,
    };

    // Step 2: `lo` is the NEWER row; only `hi` has a dated paper.
    let (lo, hi) = sorted(claims[2], claims[3]);
    set_created(pool, lo, "2026-03-02T00:00:00Z").await;
    set_created(pool, hi, "2026-03-01T00:00:00Z").await;
    let dated = paper(
        pool,
        "urn:test:reciprocal-dated",
        serde_json::json!({"year": 2024}),
    )
    .await;
    ingested(pool, dated, hi, true, "2025-06-01T00:00:00Z").await;
    let created_pair = Pair {
        later: lo,
        earlier: hi,
        keep: edge(pool, lo, hi, "corroborates").await,
        retract: edge(pool, hi, lo, "corroborates").await,
    };

    // Step 3: same instant, no paper; the legacy spelling one way.
    let (lo, hi) = sorted(claims[4], claims[5]);
    set_created(pool, lo, "2026-04-01T00:00:00Z").await;
    set_created(pool, hi, "2026-04-01T00:00:00Z").await;
    let tie_pair = Pair {
        later: hi,
        earlier: lo,
        keep: edge(pool, hi, lo, "CORROBORATES").await,
        retract: edge(pool, lo, hi, "corroborates").await,
    };

    let one_way = edge(pool, claims[6], claims[0], "corroborates").await;
    Fx {
        paper: paper_pair,
        created: created_pair,
        tie: tie_pair,
        one_way,
    }
}

fn to_retract(stdout: &str) -> u64 {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("to_retract: "))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no to_retract line in\n{stdout}"))
}

fn assert_decided(stdout: &str, pair: &Pair, step: &str) {
    let want = format!(
        "pair {} -> {}: keep [{}] (later -> earlier), retract [{}] (earlier -> later), \
         decided by {step}",
        pair.later, pair.earlier, pair.keep, pair.retract
    );
    assert!(
        stdout.lines().any(|l| l == want),
        "expected the line\n{want}\nin\n{stdout}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn each_rule_step_decides_its_pair_and_apply_is_idempotent_and_reversible(pool: PgPool) {
    let fx = seed(&pool).await;

    let dry = run_op(
        &pool,
        &["retract-reciprocal-edges", "--relationship", "corroborates"],
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_decided(&dry.stdout, &fx.paper, "paper_date");
    assert_decided(&dry.stdout, &fx.created, "created_at");
    assert_decided(&dry.stdout, &fx.tie, "tie_larger_id");
    assert_eq!(to_retract(&dry.stdout), 3, "{}", dry.show());
    assert!(
        dry.stdout.contains("  paper_date: 1")
            && dry.stdout.contains("  created_at: 1")
            && dry.stdout.contains("  tie_larger_id: 1"),
        "{}",
        dry.show()
    );
    for e in [fx.paper.retract, fx.created.retract, fx.tie.retract] {
        assert!(in_force(&pool, e).await, "a dry run writes nothing");
    }

    // A count that is not the census's is refused with nothing written.
    let manifest = scratch("run.jsonl");
    let wrong = run_op(
        &pool,
        &[
            "retract-reciprocal-edges",
            "--relationship",
            "corroborates",
            "--apply",
            "--confirm-count",
            "2",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test",
        ],
    )
    .await;
    assert_eq!(wrong.code, 1, "{}", wrong.show());
    assert!(!manifest.exists(), "a refused apply writes no manifest");

    let apply = run_op(
        &pool,
        &[
            "retract-reciprocal-edges",
            "--relationship",
            "CORROBORATES",
            "--apply",
            "--confirm-count",
            "3",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test",
            "--batch-size",
            "2",
        ],
    )
    .await;
    assert_eq!(apply.code, 0, "{}", apply.show());
    for pair in [&fx.paper, &fx.created, &fx.tie] {
        assert!(
            !in_force(&pool, pair.retract).await,
            "earlier -> later retracted"
        );
        assert!(in_force(&pool, pair.keep).await, "later -> earlier kept");
    }
    assert!(
        in_force(&pool, fx.one_way).await,
        "a one-way edge is untouched"
    );
    let still_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = ANY($1)")
        .bind(vec![fx.paper.retract, fx.created.retract, fx.tie.retract])
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(still_rows, 3, "a retraction deletes no row");
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'edge.reciprocal_retract'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audits, 1, "one audit row per applied run");
    let claims_file = std::fs::read_to_string(format!("{}.claims", p(&manifest))).unwrap();
    assert_eq!(claims_file.lines().count(), 6, "both ends of each pair");
    let tie_line = std::fs::read_to_string(&manifest)
        .unwrap()
        .lines()
        .find(|l| l.contains(&fx.tie.retract.to_string()))
        .map(str::to_string)
        .expect("the tie's manifest line");
    assert!(
        tie_line.contains("\"step\":\"tie_larger_id\""),
        "{tie_line}"
    );

    // Idempotent: the second census finds nothing.
    let again = run_op(
        &pool,
        &["retract-reciprocal-edges", "--relationship", "corroborates"],
    )
    .await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert_eq!(to_retract(&again.stdout), 0, "{}", again.show());
    assert!(
        again
            .stdout
            .contains("reciprocal corroborates pairs: 0 (0 held)"),
        "{}",
        again.show()
    );

    // Someone re-retracts one recorded edge at another instant: the reversal
    // leaves it alone.
    sqlx::query("UPDATE edges SET valid_to = valid_to - interval '1 second' WHERE id = $1")
        .bind(fx.tie.retract)
        .execute(&pool)
        .await
        .unwrap();

    let dry_rev = run_op(
        &pool,
        &["reverse-reciprocal-edges", "--manifest", p(&manifest)],
    )
    .await;
    assert_eq!(dry_rev.code, 0, "{}", dry_rev.show());
    assert!(
        !in_force(&pool, fx.paper.retract).await,
        "a dry reversal rolls back"
    );

    let rev = run_op(
        &pool,
        &[
            "reverse-reciprocal-edges",
            "--manifest",
            p(&manifest),
            "--apply",
        ],
    )
    .await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert!(
        rev.stdout.contains("3 recorded edge(s); 2 restored"),
        "{}",
        rev.show()
    );
    assert!(in_force(&pool, fx.paper.retract).await);
    assert!(in_force(&pool, fx.created.retract).await);
    assert!(
        !in_force(&pool, fx.tie.retract).await,
        "an edge retracted again since keeps that later decision"
    );

    let rev2 = run_op(
        &pool,
        &[
            "reverse-reciprocal-edges",
            "--manifest",
            p(&manifest),
            "--apply",
        ],
    )
    .await;
    assert_eq!(rev2.code, 0, "{}", rev2.show());
    assert!(
        rev2.stdout.contains("3 recorded edge(s); 0 restored"),
        "a second reversal restores nothing: {}",
        rev2.show()
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn other_relationships_are_refused_before_connecting(pool: PgPool) {
    let r = run_op(
        &pool,
        &["retract-reciprocal-edges", "--relationship", "supports"],
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("not supported"), "{}", r.show());
}

/// An edge with its tenancy and properties named.
async fn edge_with(
    pool: &PgPool,
    src: Uuid,
    tgt: Uuid,
    visibility: &str,
    group: Uuid,
    props: serde_json::Value,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, properties) \
         VALUES ($1, 'claim', $2, 'claim', 'corroborates', $3, $4, $5) RETURNING id",
    )
    .bind(src)
    .bind(tgt)
    .bind(visibility)
    .bind(group)
    .bind(props)
    .fetch_one(pool)
    .await
    .expect("edge with tenancy")
}

/// `(older, newer)`: the newer claim is the later one (step 2).
async fn aged_pair(pool: &PgPool, agent: Uuid, name: &str) -> (Uuid, Uuid) {
    let older = fixture::seed_public_claim(pool, agent, &format!("{name} older")).await;
    let newer = fixture::seed_public_claim(pool, agent, &format!("{name} newer")).await;
    set_created(pool, older, "2026-05-01T00:00:00Z").await;
    set_created(pool, newer, "2026-05-02T00:00:00Z").await;
    (older, newer)
}

/// The `evidential_support` factors over the pair, in any frame.
async fn pair_factors(pool: &PgPool, a: Uuid, b: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM factors WHERE factor_type = 'evidential_support' \
           AND (variable_ids = ARRAY[$1, $2]::uuid[] OR variable_ids = ARRAY[$2, $1]::uuid[])",
    )
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("pair factors")
}

fn held_line(stdout: &str, retract: Uuid, why: &str) -> bool {
    stdout.lines().any(|l| {
        l.starts_with("HELD pair ") && l.contains(&retract.to_string()) && l.ends_with(why)
    })
}

/// The holds (backlog 9f9c96a2 review): an edge to retract with a SCHEDULED
/// `valid_to` (the census counts it in force, `retract_by_id` closes only
/// open-ended rows, so the batch used to fail on it on every rerun), a kept
/// edge of a narrower tenancy than the edge to retract, and an edge to
/// retract keying a live BBA. And the factor graph: the pair's one factor,
/// keyed on the edge the run retracts, is left in place.
#[sqlx::test(migrations = "../../migrations")]
async fn scheduled_tenancy_and_bba_pairs_are_held_and_the_pair_factor_stays(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "reciprocal-holds").await;
    let nil = Uuid::nil();
    let public = || serde_json::json!({});

    // Scheduled: the edge to retract closes tomorrow.
    let (so, sn) = aged_pair(&pool, agent, "scheduled").await;
    edge(&pool, sn, so, "corroborates").await;
    let scheduled = edge(&pool, so, sn, "corroborates").await;
    sqlx::query("UPDATE edges SET valid_to = now() + interval '1 day' WHERE id = $1")
        .bind(scheduled)
        .execute(&pool)
        .await
        .unwrap();
    let scheduled_at: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT valid_to FROM edges WHERE id = $1")
            .bind(scheduled)
            .fetch_one(&pool)
            .await
            .unwrap();

    // Tenancy: the kept edge is the group's, the edge to retract public.
    let (to, tn) = aged_pair(&pool, agent, "tenancy").await;
    edge_with(&pool, tn, to, "group", group, public()).await;
    let wider = edge_with(&pool, to, tn, "public", nil, public()).await;

    // BBA: the edge to retract keys a live edge BBA.
    let (bo, bn) = aged_pair(&pool, agent, "bba").await;
    edge(&pool, bn, bo, "corroborates").await;
    let keyed = edge(&pool, bo, bn, "corroborates").await;
    let viewer = fixture::public_viewer(&pool).await;
    let frame = {
        let mut conn = pool.acquire().await.unwrap();
        epigraph_engine::edge_factor::ensure_binary_frame(&mut conn, &viewer)
            .await
            .expect("binary_truth frame")
    };
    sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, slot_kind, slot_id, \
                                     masses, combination_method, source_strength, evidence_type, \
                                     locality_tag) \
         VALUES ($1, $2, $3, 'edge', $4, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, 'edge_factor', 0.8, \
                 'derived_support', 'cross')",
    )
    .bind(bn)
    .bind(frame)
    .bind(agent)
    .bind(keyed)
    .execute(&pool)
    .await
    .expect("edge BBA");

    // Factor: the edge to retract is written FIRST, so the pair's one
    // factor is keyed on it.
    let (fo, fn_) = aged_pair(&pool, agent, "factor").await;
    let first = edge(&pool, fo, fn_, "corroborates").await;
    let kept = edge(&pool, fn_, fo, "corroborates").await;
    assert_eq!(pair_factors(&pool, fo, fn_).await, 1, "one factor per pair");

    let dry = run_op(
        &pool,
        &["retract-reciprocal-edges", "--relationship", "corroborates"],
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        held_line(
            &dry.stdout,
            scheduled,
            "an edge to retract has a scheduled valid_to"
        ),
        "{}",
        dry.show()
    );
    assert!(
        held_line(
            &dry.stdout,
            wider,
            "an edge to retract has no open-ended kept edge with the same readers (public, or \
             the same owner and co-owner groups)"
        ),
        "{}",
        dry.show()
    );
    assert!(
        held_line(&dry.stdout, keyed, "an edge to retract keys a live BBA"),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout
            .contains("reciprocal corroborates pairs: 4 (3 held)"),
        "{}",
        dry.show()
    );
    assert_eq!(to_retract(&dry.stdout), 1, "{}", dry.show());
    assert!(
        dry.stdout
            .contains("factors keyed on an edge to retract: 1 "),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout
            .contains("pairs with more than one evidential_support factor: 0"),
        "{}",
        dry.show()
    );

    let manifest = scratch("holds.jsonl");
    let apply = run_op(
        &pool,
        &[
            "retract-reciprocal-edges",
            "--relationship",
            "corroborates",
            "--apply",
            "--confirm-count",
            "1",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test",
        ],
    )
    .await;
    assert_eq!(apply.code, 0, "{}", apply.show());
    assert!(!in_force(&pool, first).await, "the unheld pair is repaired");
    assert!(in_force(&pool, kept).await);
    let still_scheduled: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT valid_to FROM edges WHERE id = $1")
            .bind(scheduled)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        still_scheduled,
        Some(scheduled_at),
        "a held edge keeps its schedule"
    );
    assert!(in_force(&pool, wider).await, "a held edge stays");
    assert!(in_force(&pool, keyed).await, "a held edge stays");
    assert_eq!(
        pair_factors(&pool, fo, fn_).await,
        1,
        "the pair's one factor is left in place"
    );

    let rev = run_op(
        &pool,
        &[
            "reverse-reciprocal-edges",
            "--manifest",
            p(&manifest),
            "--apply",
        ],
    )
    .await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert!(in_force(&pool, first).await, "{}", rev.show());
    assert_eq!(pair_factors(&pool, fo, fn_).await, 1);
}

/// Through the library: a census older than the database retracts only what
/// still holds (the pair whose kept edge went out of force since is skipped
/// and counted), and a reversal whose edge would come back beside a newer
/// in-force matcher edge of the same pair (the symmetric unique index) holds
/// it and goes on.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stale_census_skips_a_changed_pair_and_a_duplicate_return_is_held(pool: PgPool) {
    use epigraph_cli::operator::reciprocal_edges as re;

    let (agent, _group) = fixture::seed_agent_with_group(&pool, "reciprocal-stale").await;
    let nil = Uuid::nil();
    let matcher = || serde_json::json!({"source": "cross_source_matcher", "score": 0.9});

    let (xo, xn) = aged_pair(&pool, agent, "stale").await;
    let x_keep = edge(&pool, xn, xo, "corroborates").await;
    let x_retract = edge(&pool, xo, xn, "corroborates").await;

    let (dold, dnew) = aged_pair(&pool, agent, "duplicate").await;
    let d_keep = edge(&pool, dnew, dold, "corroborates").await;
    let d_retract = edge_with(&pool, dold, dnew, "public", nil, matcher()).await;

    let manifest = scratch("stale.jsonl");
    let o = re::Options {
        relationship: "corroborates".into(),
        apply: true,
        confirm_count: Some(2),
        manifest_out: Some(manifest.clone()),
        reason: "test".into(),
        batch_size: 10,
        lock_timeout: "5s".into(),
        statement_timeout: "1min".into(),
    };
    re::validate(&o).expect("options");
    let mut conn = pool.acquire().await.unwrap();
    let census = re::census(&mut conn, &o).await.expect("census");
    assert_eq!(census.to_retract, 2);

    // After the census, the stale pair's kept edge goes out of force.
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(x_keep)
        .execute(&pool)
        .await
        .unwrap();

    let mut out = Vec::new();
    let report = re::apply_census(&mut conn, &o, &census, "test", &mut out)
        .await
        .expect("apply");
    let shown = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(report.batch_failure, None, "{shown}");
    assert_eq!(report.changed_since_census, 1, "{shown}");
    assert_eq!(report.retracted, 1, "{shown}");
    assert!(
        in_force(&pool, x_retract).await,
        "a pair whose kept edge is gone keeps its other edge"
    );
    assert!(!in_force(&pool, d_retract).await);
    assert!(in_force(&pool, d_keep).await);

    // A newer matcher edge over the duplicate pair, in force.
    edge_with(&pool, dold, dnew, "public", nil, matcher()).await;

    let mut out = Vec::new();
    let rev = re::reverse(&mut conn, &manifest, true, "5s", "test", &mut out)
        .await
        .expect("reverse");
    let shown = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(rev.recorded, 1, "{shown}");
    assert_eq!(rev.held_duplicate, 1, "{shown}");
    assert_eq!(rev.restored, 0, "{shown}");
    assert!(!in_force(&pool, d_retract).await, "held, not restored");
}
