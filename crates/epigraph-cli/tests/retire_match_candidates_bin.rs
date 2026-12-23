//! `retire_match_candidates --apply`, driven as a real process on real LOGIN
//! roles (an `epigraph_app` application DSN and an `epigraph_maintenance`
//! maintenance DSN, neither a superuser), must leave the retired pair's
//! endpoints with a belief re-derived from the `mass_functions` that survive,
//! as the online retirement (`admin_cascade::apply_match_retire`) does
//! (U043, backlog 110f666a gap 3).
//!
//! Before this, the binary printed "run `POST /api/v1/bp/propagate`" as the
//! follow-up. That cannot repair a BP-written `pignistic_prob`: propagate builds
//! its variables from the surviving `factors` only, so an endpoint whose only
//! factor was the matcher edge is no longer a variable, and scalar BP seeds its
//! priors from the stored (biased) value.
//!
//! The superuser fixture pool only seeds rows and reads results.

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;

const RETIRE: &str = env!("CARGO_BIN_EXE_retire_match_candidates");

/// A stale BP-written value, far from any value the BBA below derives.
const POISONED_BETP: f64 = 0.93;

async fn create_login(pool: &PgPool, parent: &str) -> (String, String) {
    let role = format!("u043_{}_{}", parent, Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{password}' IN ROLE {parent}"
    ))
    .execute(pool)
    .await
    .expect("create the login");
    let base = viewer_fixture::database_url_for(pool).await;
    let scheme_end = base.find("://").expect("a scheme") + 3;
    let host_path = &base[base.find('@').expect("credentials in the DSN") + 1..];
    let url = format!("{}{role}:{password}@{host_path}", &base[..scheme_end]);
    (role, url)
}

async fn drop_login(pool: &PgPool, role: &str) {
    let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {role}"))
        .execute(pool)
        .await;
}

async fn seed_agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'u043-bin', 'system', ARRAY['test']) \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent")
}

async fn betp_of(pool: &PgPool, claim: Uuid) -> Option<f64> {
    sqlx::query_scalar("SELECT pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read pignistic_prob")
}

/// Give `claim` one BBA on the engine's own `binary_truth` frame, keyed on no
/// edge (so the retirement leaves it in place), derive its cache through the
/// engine's own entry point, and return the derived `pignistic_prob`.
async fn seed_surviving_bba_and_derive(pool: &PgPool, claim: Uuid, source_agent: Uuid) -> f64 {
    let scoped = epigraph_db::ScopedPool::connect(
        &viewer_fixture::database_url_for(pool).await,
        epigraph_db::SessionGucMode::Session,
    )
    .await
    .expect("ScopedPool over the test database")
    .with_maintenance_pool(pool.clone());
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::BeliefRecomputation)
        .await
        .expect("maintenance session");
    let (conn, viewer) = session.split();
    let frame = epigraph_engine::edge_factor::ensure_binary_frame(&mut *conn, viewer)
        .await
        .expect("the engine's binary frame");
    sqlx::query(
        "INSERT INTO mass_functions \
           (claim_id, frame_id, source_agent_id, perspective_id, masses, source_strength, \
            evidence_type) \
         VALUES ($1, $2, $3, NULL, $4, 1.0, 'empirical')",
    )
    .bind(claim)
    .bind(frame)
    .bind(source_agent)
    .bind(serde_json::json!({"0": 0.6, "1": 0.1, "0,1": 0.3}))
    .execute(&mut *conn)
    .await
    .expect("seed a surviving BBA");
    let derived =
        epigraph_engine::edge_factor::recompute_claim_cached_belief(&mut *conn, viewer, claim)
            .await
            .expect("derive the claim's belief from its BBA");
    assert!(
        derived,
        "CALIBRATION: the BBA is on a frame the recompute reads"
    );
    let d = betp_of(pool, claim)
        .await
        .expect("CALIBRATION: the recompute wrote pignistic_prob");
    assert!(
        (d - POISONED_BETP).abs() > 0.1,
        "CALIBRATION: the derived value ({d}) must be distinguishable from the poison"
    );
    d
}

/// A promoted candidate between `a` and `b` with its matcher edge (the
/// `edges_auto_factor` trigger derives the factor).
async fn promoted_candidate(pool: &PgPool, a: Uuid, b: Uuid) -> Uuid {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'claim', $2, 'claim', 'CORROBORATES', \
                 '{\"source\": \"cross_source_matcher\"}'::jsonb)",
    )
    .bind(a)
    .bind(b)
    .execute(pool)
    .await
    .expect("the matcher edge");
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    sqlx::query_scalar(
        "INSERT INTO match_candidates (claim_a, claim_b, score, features, status) \
         VALUES ($1, $2, 0.9, '{}'::jsonb, 'promoted') RETURNING id",
    )
    .bind(lo)
    .bind(hi)
    .fetch_one(pool)
    .await
    .expect("the promoted candidate")
}

/// A candidate between `a` and `b` in `status`, with NO matcher edge between
/// them: retiring it withdraws nothing.
async fn edgeless_candidate(pool: &PgPool, a: Uuid, b: Uuid, status: &str) -> Uuid {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    sqlx::query_scalar(
        "INSERT INTO match_candidates (claim_a, claim_b, score, features, status) \
         VALUES ($1, $2, 0.9, '{}'::jsonb, $3) RETURNING id",
    )
    .bind(lo)
    .bind(hi)
    .bind(status)
    .fetch_one(pool)
    .await
    .expect("the edgeless candidate")
}

/// Simulate a past `bp/propagate` with `apply_updates: true` on `claim`. A
/// claim with no BBA gets a cache only the factor graph can have written.
async fn poison_betp(pool: &PgPool, claim: Uuid) {
    sqlx::query(
        "UPDATE claims SET belief = COALESCE(belief, 0.5), \
                           plausibility = COALESCE(plausibility, 0.95), \
                           pignistic_prob = $2 WHERE id = $1",
    )
    .bind(claim)
    .bind(POISONED_BETP)
    .execute(pool)
    .await
    .expect("simulate a BP-written value");
}

async fn status_of(pool: &PgPool, candidate: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM match_candidates WHERE id = $1")
        .bind(candidate)
        .fetch_one(pool)
        .await
        .expect("candidate")
}

/// Run `retire_match_candidates --apply` over `candidates` as the non-superuser
/// LOGIN roles; returns (exit code, stdout, stderr).
async fn run_retire_apply(pool: &PgPool, candidates: &[Uuid]) -> (Option<i32>, String, String) {
    let dump = temp_dump();
    let out = run_retire(pool, candidates, &dump, &["--apply"]).await;
    let _ = std::fs::remove_file(&dump);
    out
}

fn temp_dump() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("u043-dump-{}.json", Uuid::new_v4().simple()))
}

/// As [`run_retire_apply`], with the `--dump` path and further arguments given.
async fn run_retire(
    pool: &PgPool,
    candidates: &[Uuid],
    dump: &std::path::Path,
    args: &[&str],
) -> (Option<i32>, String, String) {
    let (app_role, app_url) = create_login(pool, "epigraph_app").await;
    let (maint_role, maint_url) = create_login(pool, "epigraph_maintenance").await;
    let dir = std::env::temp_dir();
    let tag = Uuid::new_v4().simple().to_string();
    let ids = dir.join(format!("u043-ids-{tag}.txt"));
    let body: String = candidates.iter().map(|c| format!("{c}\n")).collect();
    std::fs::write(&ids, body).expect("write the ids file");
    let mut command = Command::new(RETIRE);
    command
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", &app_url)
        .env("MAINTENANCE_DATABASE_URL", &maint_url)
        .env("RUST_LOG", "warn")
        .arg("--ids-file")
        .arg(&ids)
        .arg("--dump")
        .arg(dump)
        .args(args)
        .current_dir(&dir);
    // Off the runtime: a test may hold a lock the binary waits for.
    let out = tokio::task::spawn_blocking(move || command.output())
        .await
        .expect("join")
        .expect("run the binary");
    let _ = std::fs::remove_file(&ids);
    drop_login(pool, &app_role).await;
    drop_login(pool, &maint_role).await;
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[sqlx::test(migrations = "../../migrations")]
async fn retire_apply_rederives_the_endpoints_belief(pool: PgPool) {
    let operator = seed_agent(&pool).await;
    let a = viewer_fixture::seed_public_claim(&pool, operator, "u043 cli a").await;
    let b = viewer_fixture::seed_public_claim(&pool, operator, "u043 cli b").await;
    let candidate = promoted_candidate(&pool, a, b).await;

    // b: backed by a BBA, its cache since overwritten by a BP apply.
    let d = seed_surviving_bba_and_derive(&pool, b, operator).await;
    // a: no BBA on any frame, and a cache only the factor graph can have written.
    poison_betp(&pool, a).await;
    poison_betp(&pool, b).await;

    let (code, stdout, stderr) = run_retire_apply(&pool, &[candidate]).await;
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    assert_eq!(
        status_of(&pool, candidate).await,
        "stale",
        "CALIBRATION: the retirement applied"
    );

    let after = betp_of(&pool, b)
        .await
        .unwrap_or_else(|| panic!("b keeps a cache: a BBA backs it\n{stdout}"));
    assert!(
        (after - d).abs() < 1e-9,
        "the retirement must re-derive b from its surviving BBA: expected {d}, found {after} \
         (still {POISONED_BETP} means nothing re-derived it)\n{stdout}"
    );
    assert_eq!(
        betp_of(&pool, a).await,
        Some(0.5),
        "an endpoint no BBA backs must have its stale cache vacated (the explicit vacuous \
         cache, never NULL: backlog 75726018)\n{stdout}"
    );
    assert!(
        !stdout.contains("bp/propagate reloads"),
        "the printed follow-up must no longer send the operator to bp/propagate:\n{stdout}"
    );
    // The report itself, not the no-op branch's "no belief was re-derived".
    for line in [
        "Belief re-derived on the 2 affected endpoint(s)",
        "recomputed:                   1",
        "cache vacated (no BBA backs): 1",
    ] {
        assert!(
            stdout.contains(line),
            "the run reports the re-derivation it did ({line:?}):\n{stdout}"
        );
    }
}

/// The re-derivation is per pair, like the online path's `withdrew` guard: a
/// batch mixing a promoted pair with a pending one (the binary stales both,
/// after its "not currently 'promoted'" NOTE) must re-derive only the endpoints
/// of the pair it withdrew something from. The pending pair's endpoints fed no
/// cache, and with no BBA behind them a re-derivation would CLEAR them.
#[sqlx::test(migrations = "../../migrations")]
async fn retire_apply_rederives_only_the_pairs_it_withdrew_from(pool: PgPool) {
    let operator = seed_agent(&pool).await;
    let a = viewer_fixture::seed_public_claim(&pool, operator, "u043 mixed a").await;
    let b = viewer_fixture::seed_public_claim(&pool, operator, "u043 mixed b").await;
    let c = viewer_fixture::seed_public_claim(&pool, operator, "u043 mixed c").await;
    let e = viewer_fixture::seed_public_claim(&pool, operator, "u043 mixed e").await;
    let promoted = promoted_candidate(&pool, a, b).await;
    let pending = edgeless_candidate(&pool, c, e, "pending").await;

    let d = seed_surviving_bba_and_derive(&pool, b, operator).await;
    for claim in [a, b, c, e] {
        poison_betp(&pool, claim).await;
    }

    let (code, stdout, stderr) = run_retire_apply(&pool, &[promoted, pending]).await;
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    assert_eq!(
        (
            status_of(&pool, promoted).await,
            status_of(&pool, pending).await
        ),
        ("stale".to_string(), "stale".to_string()),
        "CALIBRATION: the binary stales the whole batch"
    );
    let after = betp_of(&pool, b)
        .await
        .unwrap_or_else(|| panic!("b keeps a cache: a BBA backs it\n{stdout}"));
    assert!(
        (after - d).abs() < 1e-9,
        "CALIBRATION: the promoted pair is re-derived (expected {d}, found {after})\n{stdout}"
    );
    for claim in [c, e] {
        assert_eq!(
            betp_of(&pool, claim).await,
            Some(POISONED_BETP),
            "the pending pair withdrew nothing, so its endpoint {claim} must keep its cache\n{stdout}"
        );
    }
    assert!(
        stdout.contains("Belief re-derived on the 2 affected endpoint(s)"),
        "only the promoted pair's two endpoints are re-derived:\n{stdout}"
    );
}

/// A run that withdrew nothing (a candidate marked promoted whose matcher edge
/// is gone) re-derives nothing, even on an endpoint whose cache disagrees with
/// its BBA: nothing this run removed fed that cache.
#[sqlx::test(migrations = "../../migrations")]
async fn retire_apply_that_withdrew_nothing_rederives_nothing(pool: PgPool) {
    let operator = seed_agent(&pool).await;
    let a = viewer_fixture::seed_public_claim(&pool, operator, "u043 noop a").await;
    let b = viewer_fixture::seed_public_claim(&pool, operator, "u043 noop b").await;
    let candidate = edgeless_candidate(&pool, a, b, "promoted").await;
    seed_surviving_bba_and_derive(&pool, b, operator).await;
    poison_betp(&pool, b).await;

    let (code, stdout, stderr) = run_retire_apply(&pool, &[candidate]).await;
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    assert_eq!(
        status_of(&pool, candidate).await,
        "stale",
        "CALIBRATION: the retirement applied"
    );
    assert_eq!(
        betp_of(&pool, b).await,
        Some(POISONED_BETP),
        "nothing this run removed fed b's cache\n{stdout}"
    );
    assert!(
        stdout.contains("Nothing was withdrawn, so no belief was re-derived."),
        "{stdout}"
    );
}

/// A pair retired already, by an earlier run or the online path: its matcher
/// edge carries `valid_to` and its derived factor and bp_messages are gone.
/// The edge query still selects it (it has no `valid_to` filter, so the undo
/// dump records it), but nothing the run does to it changes a row. This makes
/// it the only input on which the per-edge `withdrew_here > 0` guard decides
/// anything.
async fn already_retired_candidate(pool: &PgPool, a: Uuid, b: Uuid) -> Uuid {
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'claim', $2, 'claim', 'CORROBORATES', \
                 '{\"source\": \"cross_source_matcher\"}'::jsonb) RETURNING id",
    )
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("the matcher edge");
    // The `edges_auto_factor` trigger ignores `valid_to`, so it derived a
    // factor; the earlier retirement deleted it, bp_messages first.
    let eid = edge.to_string();
    sqlx::query(
        "DELETE FROM bp_messages WHERE factor_id IN \
         (SELECT id FROM factors WHERE properties->>'source_edge_id' = $1)",
    )
    .bind(&eid)
    .execute(pool)
    .await
    .expect("drop the derived bp_messages");
    sqlx::query("DELETE FROM factors WHERE properties->>'source_edge_id' = $1")
        .bind(&eid)
        .execute(pool)
        .await
        .expect("drop the derived factor");
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(edge)
        .execute(pool)
        .await
        .expect("retract the edge");
    let (factors, retracted): (i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM factors WHERE properties->>'source_edge_id' = $2), \
                (SELECT valid_to IS NOT NULL FROM edges WHERE id = $1)",
    )
    .bind(edge)
    .bind(&eid)
    .fetch_one(pool)
    .await
    .expect("read the retired edge back");
    assert_eq!(
        (factors, retracted),
        (0, true),
        "CALIBRATION: the retired edge is retracted and has no derived factor left"
    );
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    sqlx::query_scalar(
        "INSERT INTO match_candidates (claim_a, claim_b, score, features, status) \
         VALUES ($1, $2, 0.9, '{}'::jsonb, 'stale') RETURNING id",
    )
    .bind(lo)
    .bind(hi)
    .fetch_one(pool)
    .await
    .expect("the already-retired candidate")
}

/// The per-edge guard itself: a batch with a live promoted pair and an
/// already-retired pair (see [`already_retired_candidate`]) finds BOTH matcher
/// edges, but withdraws only from the live one. The retired pair's endpoints
/// have no BBA, so re-deriving them would CLEAR caches the run never fed.
#[sqlx::test(migrations = "../../migrations")]
async fn retire_apply_leaves_an_already_retired_pair_alone(pool: PgPool) {
    let operator = seed_agent(&pool).await;
    let a = viewer_fixture::seed_public_claim(&pool, operator, "u043 rerun a").await;
    let b = viewer_fixture::seed_public_claim(&pool, operator, "u043 rerun b").await;
    let c = viewer_fixture::seed_public_claim(&pool, operator, "u043 rerun c").await;
    let e = viewer_fixture::seed_public_claim(&pool, operator, "u043 rerun e").await;
    let live = promoted_candidate(&pool, a, b).await;
    let retired = already_retired_candidate(&pool, c, e).await;

    let d = seed_surviving_bba_and_derive(&pool, b, operator).await;
    for claim in [a, b, c, e] {
        poison_betp(&pool, claim).await;
    }

    let (code, stdout, stderr) = run_retire_apply(&pool, &[live, retired]).await;
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    // Both edges reached the withdrawal loop, and only the live one withdrew.
    for line in [
        "Found 2 matcher edge(s) to delete.",
        "factors deleted:     1",
        "edges deleted:       1",
    ] {
        assert!(
            stdout.contains(line),
            "CALIBRATION: the retired edge is selected but withdraws nothing ({line:?}):\n{stdout}"
        );
    }
    let after = betp_of(&pool, b)
        .await
        .unwrap_or_else(|| panic!("b keeps a cache: a BBA backs it\n{stdout}"));
    assert!(
        (after - d).abs() < 1e-9,
        "CALIBRATION: the live pair is re-derived (expected {d}, found {after})\n{stdout}"
    );
    for claim in [c, e] {
        assert_eq!(
            betp_of(&pool, claim).await,
            Some(POISONED_BETP),
            "the already-retired pair withdrew nothing, so its endpoint {claim} must keep \
             its cache\n{stdout}"
        );
    }
    assert!(
        stdout.contains("Belief re-derived on the 2 affected endpoint(s)"),
        "only the live pair's two endpoints are re-derived:\n{stdout}"
    );
}

/// The matcher edge between `a` and `b`.
async fn matcher_edge(pool: &PgPool, a: Uuid, b: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT id FROM edges WHERE source_id = $1 AND target_id = $2")
        .bind(a)
        .bind(b)
        .fetch_one(pool)
        .await
        .expect("the matcher edge")
}

async fn in_force(pool: &PgPool, edge: Uuid) -> bool {
    sqlx::query_scalar("SELECT valid_to IS NULL FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("read the edge")
}

fn read_dump(path: &std::path::Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).expect("the dump")).expect("JSON")
}

/// The edge's BBA is retired with the edge, as online, so the re-derived
/// belief does not count it; and the undo record holds every row the run
/// changed, whole, as it was before.
#[sqlx::test(migrations = "../../migrations")]
async fn retire_apply_takes_the_edges_bba_and_records_every_row(pool: PgPool) {
    let operator = seed_agent(&pool).await;
    let a = viewer_fixture::seed_public_claim(&pool, operator, "u043 bba a").await;
    let b = viewer_fixture::seed_public_claim(&pool, operator, "u043 bba b").await;
    let candidate = promoted_candidate(&pool, a, b).await;
    let edge = matcher_edge(&pool, a, b).await;
    let d = seed_surviving_bba_and_derive(&pool, b, operator).await;
    let bba: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions \
           (claim_id, frame_id, source_agent_id, masses, source_strength, evidence_type, \
            slot_kind, slot_id) \
         SELECT claim_id, frame_id, source_agent_id, '{\"0\": 0.9, \"0,1\": 0.1}'::jsonb, 1.0, \
                'supports', 'edge', $2 \
           FROM mass_functions WHERE claim_id = $1 LIMIT 1 RETURNING id",
    )
    .bind(b)
    .bind(edge)
    .fetch_one(&pool)
    .await
    .expect("the matcher edge's BBA");
    let image = |sql: &'static str, id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, serde_json::Value>(sql)
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("a row image")
        }
    };
    let before = serde_json::json!({
        "candidates": [image("SELECT to_jsonb(m) FROM match_candidates m WHERE id = $1", candidate).await],
        "edges": [image("SELECT to_jsonb(e) FROM edges e WHERE id = $1", edge).await],
        "factors": [image(
            "SELECT to_jsonb(f) FROM factors f WHERE properties->>'source_edge_id' = $1::text",
            edge,
        ).await],
        "mass_functions": [image("SELECT to_jsonb(m) FROM mass_functions m WHERE id = $1", bba).await],
    });

    let dump = temp_dump();
    let (code, stdout, stderr) = run_retire(&pool, &[candidate], &dump, &["--apply"]).await;
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE id = $1")
        .bind(bba)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(left, 0, "the retired edge's BBA stays\n{stdout}");
    let after = betp_of(&pool, b).await.expect("b is backed");
    assert!(
        (after - d).abs() < 1e-9,
        "b still counts the retired edge: expected {d}, found {after}\n{stdout}"
    );
    let record = read_dump(&dump);
    let _ = std::fs::remove_file(&dump);
    for (table, rows) in before.as_object().expect("an object") {
        assert_eq!(&record[table], rows, "the undo record's {table}");
    }
    let reason: Option<String> = sqlx::query_scalar(
        "SELECT details->>'reason' FROM security_events \
          WHERE event_type = 'match_candidates.bulk_retired'",
    )
    .fetch_one(&pool)
    .await
    .expect("one audit row");
    assert!(reason.is_some_and(|r| !r.is_empty()));
}

/// An earlier run's undo record is the only copy of what it deleted.
#[sqlx::test(migrations = "../../migrations")]
async fn an_existing_dump_is_never_overwritten(pool: PgPool) {
    let operator = seed_agent(&pool).await;
    let a = viewer_fixture::seed_public_claim(&pool, operator, "u043 dump a").await;
    let b = viewer_fixture::seed_public_claim(&pool, operator, "u043 dump b").await;
    let candidate = promoted_candidate(&pool, a, b).await;
    let dump = temp_dump();
    std::fs::write(&dump, "an earlier record").expect("write");

    let (code, stdout, stderr) = run_retire(&pool, &[candidate], &dump, &["--apply"]).await;
    let kept = std::fs::read_to_string(&dump).expect("the earlier record");
    let _ = std::fs::remove_file(&dump);
    assert_eq!(kept, "an earlier record", "{stdout}\n{stderr}");
    assert_eq!(code, Some(1), "{stdout}\n{stderr}");
    assert_eq!(status_of(&pool, candidate).await, "promoted");
    assert!(in_force(&pool, matcher_edge(&pool, a, b).await).await);
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unknown_id_is_in_the_exit_code(pool: PgPool) {
    let operator = seed_agent(&pool).await;
    let a = viewer_fixture::seed_public_claim(&pool, operator, "u043 missing a").await;
    let b = viewer_fixture::seed_public_claim(&pool, operator, "u043 missing b").await;
    let candidate = promoted_candidate(&pool, a, b).await;
    let unknown = Uuid::new_v4();

    let (code, stdout, stderr) = run_retire_apply(&pool, &[candidate, unknown]).await;
    assert_eq!(code, Some(3), "{stdout}\n{stderr}");
    assert!(stdout.contains(&format!("missing: {unknown}")), "{stdout}");
    assert_eq!(
        status_of(&pool, candidate).await,
        "stale",
        "the rest is done"
    );
}

/// One candidate that cannot be retired: none is, and no undo record of a run
/// that changed nothing is left behind.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_candidate_leaves_the_whole_batch_unchanged(pool: PgPool) {
    let operator = seed_agent(&pool).await;
    let mut claims = Vec::new();
    for tag in ["a", "b", "c", "e"] {
        let tag = format!("u043 atomic {tag}");
        claims.push(viewer_fixture::seed_public_claim(&pool, operator, &tag).await);
    }
    let one = promoted_candidate(&pool, claims[0], claims[1]).await;
    let two = promoted_candidate(&pool, claims[2], claims[3]).await;
    let last = one.max(two);
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION public.test_refuse() RETURNS trigger LANGUAGE plpgsql AS \
           $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$; \
         CREATE TRIGGER test_refuse BEFORE UPDATE ON match_candidates FOR EACH ROW \
           WHEN (NEW.id = '{last}') EXECUTE FUNCTION public.test_refuse();"
    ))
    .execute(&pool)
    .await
    .expect("install the refusal");

    let dump = temp_dump();
    let (code, stdout, stderr) = run_retire(&pool, &[one, two], &dump, &["--apply"]).await;
    let left_behind = dump.exists();
    let _ = std::fs::remove_file(&dump);
    assert_eq!(code, Some(1), "{stdout}\n{stderr}");
    for id in [one, two] {
        assert_eq!(status_of(&pool, id).await, "promoted");
    }
    assert!(in_force(&pool, matcher_edge(&pool, claims[0], claims[1]).await).await);
    assert!(
        !left_behind,
        "nothing was changed, so there is nothing to undo"
    );
}

/// A decision still open when the run starts: the run waits for it, and its
/// record holds the status it retired, not the one it saw first.
#[sqlx::test(migrations = "../../migrations")]
async fn the_record_is_read_after_a_concurrent_decision(pool: PgPool) {
    let operator = seed_agent(&pool).await;
    let a = viewer_fixture::seed_public_claim(&pool, operator, "u043 race a").await;
    let b = viewer_fixture::seed_public_claim(&pool, operator, "u043 race b").await;
    let candidate = edgeless_candidate(&pool, a, b, "pending").await;
    let mut decision = pool.begin().await.expect("begin");
    sqlx::query("UPDATE match_candidates SET status = 'rejected' WHERE id = $1")
        .bind(candidate)
        .execute(&mut *decision)
        .await
        .expect("decide");

    let dump = temp_dump();
    let release = async {
        for _ in 0..200 {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                                 WHERE datname = current_database() \
                                   AND wait_event_type = 'Lock')",
            )
            .fetch_one(&pool)
            .await
            .expect("read pg_stat_activity");
            if waiting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        decision.commit().await.expect("commit the decision");
    };
    let candidates = [candidate];
    let (r, ()) = tokio::join!(run_retire(&pool, &candidates, &dump, &["--apply"]), release);
    assert_eq!(r.0, Some(0), "{}\n{}", r.1, r.2);
    let record = read_dump(&dump);
    let _ = std::fs::remove_file(&dump);
    assert_eq!(record["candidates"][0]["status"], "rejected", "{record}");
    assert_eq!(status_of(&pool, candidate).await, "stale");
}
