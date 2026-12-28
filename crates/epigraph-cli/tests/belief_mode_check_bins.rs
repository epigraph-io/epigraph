//! The CLI wave bins check their own belief modes against the API's `/health`
//! before a writing run (SPEC §10.2 flip runbook).
//!
//! Every belief-mode flag is read at startup by each process. A flip is a
//! restart window, and a bin started from a shell whose environment was not
//! updated (or was updated early) would write under a different fold than the
//! API serves. So a WRITING run of a wave bin reads the API's `/health` →
//! `belief_modes` and refuses when any mode differs. A dry run writes nothing
//! and is exempt, so a wave can be reviewed under its target fold
//! (`--dry-run --target-fold <mode>`) before the server's flag flips.
//!
//! The bins run as real processes, with a cleared environment, against a
//! fixture `/health` served from a plain thread (the bin is a separate
//! process, so the fixture must keep serving while the test blocks on it).
//! The writing-run tests seed a claim whose cached BetP is a stale sentinel
//! that a real `recompute_betp` wave (cohort v2: `--role`, `--snapshot`,
//! `--wave`, the disk gate) rewrites; "writes nothing" is checked on
//! that sentinel and on every BBA and combined-belief row, and the control
//! (`matching_modes_*`) proves the same run DOES write when the modes agree,
//! so a refusal is the mode check's doing and not a broken fixture.

#[path = "viewer_fixture.rs"]
mod fixture;
mod rewire_fixture;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use sqlx::PgPool;
use uuid::Uuid;

const RECOMPUTE_BETP: &str = env!("CARGO_BIN_EXE_recompute_betp");
const BACKFILL_FACTORS: &str = env!("CARGO_BIN_EXE_backfill_factors");
const DECOMPOSE_CLAIMS: &str = env!("CARGO_BIN_EXE_decompose_claims");
const RESTORE_EDGE_FACTORS: &str = env!("CARGO_BIN_EXE_restore_edge_factors");
const RECOMPUTE_CLAIM_BELIEF: &str = env!("CARGO_BIN_EXE_recompute_claim_belief");

/// The modes a server with no belief flag set reports (SPEC §10.2 defaults).
fn legacy_modes() -> serde_json::Value {
    serde_json::json!({
        "atom_fold": "legacy",
        "compound_belief": "legacy",
        "compound_write_guard": "warn",
        "contradict_compound_guard": "warn",
        "compound_source_edges": "frozen",
        "atom_cache_mode": "display",
        "inference": "off",
        "bp_apply": "off",
    })
}

/// [`legacy_modes`] with `atom_fold` set to `fold`.
fn modes_with_atom_fold(fold: &str) -> serde_json::Value {
    let mut modes = legacy_modes();
    modes["atom_fold"] = serde_json::json!(fold);
    modes
}

/// Serve `body` as the JSON answer to every request, forever, on a loopback
/// port. Returns the base URL.
fn fixture_health(body: serde_json::Value) -> String {
    fixture_health_counted(body).0
}

/// [`fixture_health`], also returning how many connections it has accepted, so
/// a test can show a run never contacted the API at all.
fn fixture_health_counted(body: serde_json::Value) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the fixture");
    let addr = listener.local_addr().expect("fixture address");
    let payload = body.to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            counter.fetch_add(1, Ordering::SeqCst);
            // Read the request head; the fixture answers every path alike.
            let mut buf = [0u8; 4096];
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{}",
                payload.len(),
                payload
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (format!("http://{addr}"), hits)
}

/// A `/health` body as the API returns it, with the given modes.
fn health_with(modes: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "status": "healthy",
        "version": "0.0.0-fixture",
        "timestamp": "2026-01-01T00:00:00Z",
        "belief_modes": modes,
    })
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Run `bin` with ONLY the given environment (plus `PATH`), so no
/// `EPIGRAPH_*` flag of the host running the tests can leak in.
fn run(bin: &str, args: &[&str], env: &[(&str, &str)]) -> Run {
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "warn")
        .args(args)
        .current_dir(std::env::temp_dir());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run the binary");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn seed_agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'belief-mode-check', 'system', \
                 ARRAY['test']) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent")
}

/// A two-source hub on a binary frame whose cached BetP is the sentinel 0.5,
/// far from what its BBAs combine to (> .9): a real `recompute_betp` run
/// rewrites it, a refused or dry run leaves it.
async fn seed_stale_hub(pool: &PgPool) -> Uuid {
    let owner = seed_agent(pool).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, description, hypotheses) \
         VALUES ('belief_mode_check_binary_' || gen_random_uuid(), 'test binary frame', \
                 ARRAY['TRUE', 'FALSE']) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed frame");
    let claim: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, pignistic_prob) \
         VALUES ('belief mode check hub ' || gen_random_uuid(), \
                 sha256(gen_random_uuid()::text::bytea), 0.5, $1, 0.5) RETURNING id",
    )
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed claim");
    for masses in [
        serde_json::json!({"0": 0.9, "0,1": 0.1}),
        serde_json::json!({"0": 0.85, "0,1": 0.15}),
    ] {
        let source = seed_agent(pool).await;
        sqlx::query(
            "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, locality_tag) \
             VALUES ($1, $2, $3, $4, 'unknown')",
        )
        .bind(claim)
        .bind(frame)
        .bind(source)
        .bind(masses)
        .execute(pool)
        .await
        .expect("seed BBA");
    }
    claim
}

async fn cached_betp(pool: &PgPool, claim: Uuid) -> Option<f64> {
    sqlx::query_scalar("SELECT pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the cache")
}

/// Every belief-bearing row a wave bin could write: claim cache columns, BBA
/// rows and per-frame combined beliefs.
async fn belief_state(pool: &PgPool) -> (String, String, String) {
    let one = |sql: &'static str| async move {
        sqlx::query_scalar::<_, Option<String>>(sql)
            .fetch_one(pool)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
            .unwrap_or_default()
    };
    (
        one(
            "SELECT md5(string_agg(concat_ws('|', id, belief, plausibility, mass_on_empty, \
             pignistic_prob, mass_on_missing, open_world_mass, belief_frame_id), ',' \
             ORDER BY id)) FROM claims",
        )
        .await,
        one("SELECT md5(string_agg(t::text, ',' ORDER BY t::text)) FROM mass_functions t").await,
        one("SELECT md5(string_agg(t::text, ',' ORDER BY t::text)) FROM ds_combined_beliefs t")
            .await,
    )
}

/// The exit status of a mode-check refusal, which an operator script keys on
/// to tell a refusal from a crash. A literal on purpose: the contract is the
/// number, not whatever the constant says.
const REFUSED: Option<i32> = Some(3);

fn assert_refused_for_atom_fold(r: &Run, what: &str) {
    assert_eq!(
        r.code, REFUSED,
        "{what}: a writing run whose modes differ from the server's must exit 3; \
         got {:?}\nstdout: {}\nstderr: {}",
        r.code, r.stdout, r.stderr
    );
    // "differ from the API's" pins the SKEW refusal, not the build's own fold
    // refusal, whose text also names `atom_fold` and `legacy`.
    for needle in [
        "differ from the API's",
        "atom_fold",
        "legacy",
        "aef_standalone",
    ] {
        assert!(
            r.stderr.contains(needle),
            "{what}: the refusal must be the skew refusal, naming the differing mode and \
             both values (missing {needle:?})\nstderr: {}",
            r.stderr
        );
    }
}

// ── recompute_betp ──────────────────────────────────────────────────────────
//
// Since cohort v2 (SPEC §10.7) a writing `recompute_betp` run is a WAVE: it
// needs `--role`, `--snapshot`, `--wave` and the disk gate, and its fold must
// cover the role. [`WaveArgs`] supplies all of them, so each test below varies
// only the mode it is about.

/// The flags of a writing standalone wave, with a scratch wave file.
struct WaveArgs {
    dir: std::path::PathBuf,
    args: Vec<String>,
}

impl WaveArgs {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("belief-mode-check-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let d = dir.to_str().expect("utf-8").to_string();
        let args = vec![
            "--role".into(),
            "standalone".into(),
            "--snapshot".into(),
            format!("{d}/wave.jsonl"),
            "--wave".into(),
            "mode-check".into(),
            "--disk-path".into(),
            d,
            "--min-free-gb".into(),
            "0".into(),
            "--disk-check-cmd".into(),
            "true".into(),
        ];
        Self { dir, args }
    }

    /// The wave flags plus `extra`.
    fn with<'a>(&'a self, extra: &[&'a str]) -> Vec<&'a str> {
        self.args
            .iter()
            .map(String::as_str)
            .chain(extra.iter().copied())
            .collect()
    }

    /// An empty snapshot S0, for a dry run (every claim then starts from its
    /// served value).
    fn empty_s0(&self) -> String {
        let p = self.dir.join("s0.jsonl");
        std::fs::write(&p, "").expect("write S0");
        p.to_str().expect("utf-8").to_string()
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_writing_run_refuses_when_its_atom_fold_differs_from_the_server(pool: PgPool) {
    let hub = seed_stale_hub(&pool).await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    // The server is the one ahead: this process runs `legacy`, so only the
    // skew check can refuse (it runs before the role-coverage check).
    let api = fixture_health(health_with(modes_with_atom_fold("aef_standalone")));
    let wave = WaveArgs::new();

    let r = run(
        RECOMPUTE_BETP,
        &wave.with(&[]),
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );

    assert_refused_for_atom_fold(&r, "recompute_betp");
    assert_eq!(cached_betp(&pool, hub).await, Some(0.5), "the sentinel");
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a refused run writes nothing"
    );
}

/// Control for the refusal above: the same bin, the same seeded claim, with
/// modes that agree (both `aef_standalone`, the fold a standalone wave runs
/// under). It must run and rewrite the sentinel; otherwise the refusal test
/// could pass on a broken fixture.
#[sqlx::test(migrations = "../../migrations")]
async fn matching_modes_let_the_same_writing_run_proceed_and_write(pool: PgPool) {
    let hub = seed_stale_hub(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(modes_with_atom_fold("aef_standalone")));
    let wave = WaveArgs::new();

    let r = run(
        RECOMPUTE_BETP,
        &wave.with(&[]),
        &[
            ("DATABASE_URL", &db),
            ("EPIGRAPH_API_URL", &api),
            ("EPIGRAPH_ATOM_FOLD", "aef_standalone"),
        ],
    );

    assert_eq!(
        r.code,
        Some(0),
        "matching modes must not refuse\nstdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    let after = cached_betp(&pool, hub)
        .await
        .expect("a cache after the run");
    assert!(
        (after - 0.5).abs() > 0.05,
        "a real run must rewrite the stale sentinel; got {after}"
    );
}

/// The wave-review shape (SPEC §10.3): the server still runs `legacy`
/// and the bin is asked for the fold the server will flip to. The bin's own
/// environment is ALSO skewed (`aef`), the worst case; a dry run is exempt
/// all the same, never contacts the API (so it runs on a host with no API),
/// writes nothing, and reports the claim's decomposition under the target.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dry_run_with_a_target_fold_proceeds_under_a_legacy_server_and_writes_nothing(
    pool: PgPool,
) {
    let hub = seed_stale_hub(&pool).await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let (api, hits) = fixture_health_counted(health_with(legacy_modes()));
    let wave = WaveArgs::new();
    let s0 = wave.empty_s0();

    let r = run(
        RECOMPUTE_BETP,
        &[
            "--dry-run",
            "--role",
            "standalone",
            "--target-fold",
            "aef",
            "--s0",
            &s0,
        ],
        &[
            ("DATABASE_URL", &db),
            ("EPIGRAPH_API_URL", &api),
            ("EPIGRAPH_ATOM_FOLD", "aef"),
        ],
    );

    assert_eq!(
        r.code,
        Some(0),
        "a dry run is exempt from the mode check\nstdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a dry run must not contact the API"
    );
    let line = r
        .stdout
        .lines()
        .find(|l| l.contains(&hub.to_string()))
        .unwrap_or_else(|| panic!("the hub's decomposition line\nstdout: {}", r.stdout));
    let v: serde_json::Value = serde_json::from_str(line).expect("a JSON line");
    assert_eq!(v["target_fold"], "aef", "{line}");
    assert!(
        v["components"].get("4").is_some(),
        "an AEF target reaches (4): {line}"
    );
    assert_eq!(cached_betp(&pool, hub).await, Some(0.5), "the sentinel");
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a dry run writes nothing"
    );
}

/// The cohort-v1 report is kept as a dry run (SPEC §10.7): `--dry-run` alone
/// previews the legacy owner fold of #197's cohort, prints the seeded hub's
/// row, never contacts the API and writes nothing, under a skewed
/// environment.
#[sqlx::test(migrations = "../../migrations")]
async fn the_cohort_v1_dry_run_report_previews_the_seeded_claim_without_contacting_the_api(
    pool: PgPool,
) {
    let hub = seed_stale_hub(&pool).await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let (api, hits) = fixture_health_counted(health_with(legacy_modes()));

    let r = run(
        RECOMPUTE_BETP,
        &["--dry-run"],
        &[
            ("DATABASE_URL", &db),
            ("EPIGRAPH_API_URL", &api),
            ("EPIGRAPH_ATOM_FOLD", "aef"),
        ],
    );

    assert_eq!(
        r.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a dry run must not contact the API"
    );
    assert!(
        r.stdout.contains(&hub.to_string()),
        "the cohort-v1 report prints the hub's row\nstdout: {}",
        r.stdout
    );
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a dry run writes nothing"
    );
}

/// The check fails CLOSED: a writing run that cannot read the server's modes
/// (nothing listening) does not proceed on the assumption that they agree.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writing_run_refuses_when_the_server_modes_cannot_be_read(pool: PgPool) {
    let hub = seed_stale_hub(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    // Port 1 is privileged and unbound: nothing a parallel test binds can
    // land on it, unlike a just-released ephemeral port.
    let dead = "http://127.0.0.1:1";
    let wave = WaveArgs::new();

    let r = run(
        RECOMPUTE_BETP,
        &wave.with(&[]),
        &[
            ("DATABASE_URL", &db),
            ("EPIGRAPH_API_URL", dead),
            ("EPIGRAPH_ATOM_FOLD", "aef_standalone"),
        ],
    );

    assert_eq!(
        r.code, REFUSED,
        "an unreachable API must refuse a writing run with exit 3; got {:?}\nstderr: {}",
        r.code, r.stderr
    );
    assert!(
        r.stderr.contains("belief_modes"),
        "the refusal must say the server's belief_modes could not be read\nstderr: {}",
        r.stderr
    );
    assert_eq!(cached_betp(&pool, hub).await, Some(0.5), "the sentinel");
}

/// A server built before `/health` reported its modes cannot be compared, so
/// a writing run refuses rather than treat "no report" as "the same modes".
#[sqlx::test(migrations = "../../migrations")]
async fn a_writing_run_refuses_a_server_that_does_not_report_belief_modes(pool: PgPool) {
    let hub = seed_stale_hub(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(serde_json::json!({
        "status": "healthy",
        "version": "0.0.0-fixture",
        "timestamp": "2026-01-01T00:00:00Z",
    }));
    let wave = WaveArgs::new();

    let r = run(
        RECOMPUTE_BETP,
        &wave.with(&[]),
        &[
            ("DATABASE_URL", &db),
            ("EPIGRAPH_API_URL", &api),
            ("EPIGRAPH_ATOM_FOLD", "aef_standalone"),
        ],
    );

    assert_eq!(
        r.code, REFUSED,
        "a server without belief_modes must refuse a writing run with exit 3; got {:?}\nstderr: {}",
        r.code, r.stderr
    );
    assert!(
        r.stderr.contains("belief_modes"),
        "the refusal must name the missing report\nstderr: {}",
        r.stderr
    );
    assert_eq!(cached_betp(&pool, hub).await, Some(0.5), "the sentinel");
}

/// `--target-fold` names the fold a REVIEW is for; a writing run under it
/// would write that fold while the server serves another, so clap refuses it
/// without `--dry-run`, before anything runs.
#[sqlx::test(migrations = "../../migrations")]
async fn a_target_fold_without_dry_run_is_refused_and_writes_nothing(pool: PgPool) {
    let hub = seed_stale_hub(&pool).await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(legacy_modes()));
    let wave = WaveArgs::new();

    let r = run(
        RECOMPUTE_BETP,
        &wave.with(&["--target-fold", "legacy"]),
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );

    assert!(
        r.code.is_some_and(|c| c != 0),
        "--target-fold needs --dry-run; got {:?}\nstderr: {}",
        r.code,
        r.stderr
    );
    assert!(r.stderr.contains("--dry-run"), "stderr: {}", r.stderr);
    assert_eq!(cached_betp(&pool, hub).await, Some(0.5), "the sentinel");
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a refused run writes nothing"
    );
}

/// The override: a skewed writing run with `--allow-mode-skew` proceeds and
/// writes, and says so on stderr. The skew is on a mode the run does not act
/// on (`compound_write_guard`); the fold agrees and covers the wave's role.
#[sqlx::test(migrations = "../../migrations")]
async fn allow_mode_skew_lets_a_skewed_writing_run_proceed_loudly(pool: PgPool) {
    let hub = seed_stale_hub(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(modes_with_atom_fold("aef_standalone")));
    let wave = WaveArgs::new();

    let r = run(
        RECOMPUTE_BETP,
        &wave.with(&["--allow-mode-skew"]),
        &[
            ("DATABASE_URL", &db),
            ("EPIGRAPH_API_URL", &api),
            ("EPIGRAPH_ATOM_FOLD", "aef_standalone"),
            ("EPIGRAPH_COMPOUND_WRITE_GUARD", "refuse"),
        ],
    );

    assert_eq!(r.code, Some(0), "stderr: {}", r.stderr);
    assert!(
        r.stderr.contains("--allow-mode-skew") && r.stderr.contains("compound_write_guard"),
        "the override must name what it overrode\nstderr: {}",
        r.stderr
    );
    let after = cached_betp(&pool, hub).await.expect("a cache");
    assert!((after - 0.5).abs() > 0.05, "the run wrote; got {after}");
}

/// A writing wave is the reviewed AEF apply of its role (SPEC §10.3): under a
/// fold that does not fold that role with the AEF it would write the legacy
/// owner fold over the cohort, which is the frozen cohort-v1 apply. So it
/// refuses even when the server agrees, and `--allow-mode-skew` (which
/// overrides a skew, not this) does not lift it. A standalone wave under
/// `legacy`, and a leaf wave under `aef_standalone`, are both refused.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writing_wave_under_a_fold_that_does_not_cover_its_role_refuses_even_when_the_server_agrees(
    pool: PgPool,
) {
    let hub = seed_stale_hub(&pool).await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let wave = WaveArgs::new();

    for (fold, role) in [("legacy", "standalone"), ("aef_standalone", "leaf")] {
        let api = fixture_health(health_with(modes_with_atom_fold(fold)));
        for extra in [&[][..], &["--allow-mode-skew"][..]] {
            let mut args = wave.with(extra);
            args[1] = role;
            let r = run(
                RECOMPUTE_BETP,
                &args,
                &[
                    ("DATABASE_URL", &db),
                    ("EPIGRAPH_API_URL", &api),
                    ("EPIGRAPH_ATOM_FOLD", fold),
                ],
            );
            assert_eq!(
                r.code, REFUSED,
                "a {role} wave under {fold} {extra:?} must exit 3\nstdout: {}\nstderr: {}",
                r.stdout, r.stderr
            );
            assert!(
                r.stderr.contains("cohort-v1 apply") && r.stderr.contains(fold),
                "the refusal must name the fold and why\nstderr: {}",
                r.stderr
            );
        }
    }
    assert_eq!(cached_betp(&pool, hub).await, Some(0.5), "the sentinel");
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a refused run writes nothing"
    );
}

// ── backfill_factors and decompose_claims --retarget ───────────────────────

/// A source with a cached interval `supports` a factorless target: exactly
/// what `backfill_factors --phase edges` selects and wires, writing the
/// target's first BBA. Returns the target.
async fn seed_unwired_edge(pool: &PgPool) -> Uuid {
    let author = seed_agent(pool).await;
    let claim = |content: &'static str, interval: Option<(f64, f64)>| async move {
        let (bel, pl) = interval.unzip();
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id, belief, \
                                 plausibility, pignistic_prob) \
             VALUES ($1 || gen_random_uuid(), sha256(gen_random_uuid()::text::bytea), 0.5, $2, \
                     $3, $4, $3) RETURNING id",
        )
        .bind(content)
        .bind(author)
        .bind(bel)
        .bind(pl)
        .fetch_one(pool)
        .await
        .expect("seed claim")
    };
    let source = claim("belief mode check edge source ", Some((0.8, 0.95))).await;
    let target = claim("belief mode check edge target ", None).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports')",
    )
    .bind(source)
    .bind(target)
    .execute(pool)
    .await
    .expect("seed edge");
    target
}

async fn bba_rows(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("count BBA rows")
}

#[sqlx::test(migrations = "../../migrations")]
async fn backfill_factors_refuses_a_writing_run_on_mode_skew(pool: PgPool) {
    let target = seed_unwired_edge(&pool).await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    // The server is the one ahead: this process runs `legacy`, so the build's
    // own fold refusal cannot fire and only the skew check can refuse.
    let api = fixture_health(health_with(modes_with_atom_fold("aef_standalone")));

    let r = run(
        BACKFILL_FACTORS,
        &["--phase", "edges"],
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );

    assert_refused_for_atom_fold(&r, "backfill_factors");
    assert_eq!(bba_rows(&pool, target).await, 0, "the edge was not wired");
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a refused run writes nothing"
    );
}

/// Control for the backfill refusal above: the same run with matching modes
/// wires the edge, so that refusal's "writes nothing" bites.
#[sqlx::test(migrations = "../../migrations")]
async fn backfill_factors_with_matching_modes_wires_the_same_edge(pool: PgPool) {
    let target = seed_unwired_edge(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(legacy_modes()));

    let r = run(
        BACKFILL_FACTORS,
        &["--phase", "edges"],
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );

    assert_eq!(
        r.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert_eq!(
        bba_rows(&pool, target).await,
        1,
        "a real edge phase wires the edge's factor onto the target\nstdout: {}",
        r.stdout
    );
}

/// `backfill_factors` folds the targets it wires through the same legacy
/// fold, so it too refuses a writing run under another fold, even when the
/// server agrees.
#[sqlx::test(migrations = "../../migrations")]
async fn backfill_factors_refuses_a_writing_run_under_a_fold_this_build_cannot_write(pool: PgPool) {
    let target = seed_unwired_edge(&pool).await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(modes_with_atom_fold("aef")));

    let r = run(
        BACKFILL_FACTORS,
        &["--phase", "edges"],
        &[
            ("DATABASE_URL", &db),
            ("EPIGRAPH_API_URL", &api),
            ("EPIGRAPH_ATOM_FOLD", "aef"),
        ],
    );

    assert_eq!(
        r.code, REFUSED,
        "backfill_factors: must exit 3\nstdout: {}\nstderr: {}",
        r.stdout, r.stderr
    );
    assert!(
        r.stderr.contains("writes only the legacy fold"),
        "stderr: {}",
        r.stderr
    );
    assert_eq!(bba_rows(&pool, target).await, 0, "the edge was not wired");
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a refused run writes nothing"
    );
}

/// `backfill_factors --dry-run` writes nothing, so it is exempt: a skewed
/// environment proceeds, and the API is never contacted.
#[sqlx::test(migrations = "../../migrations")]
async fn backfill_factors_dry_run_is_exempt_and_never_contacts_the_api(pool: PgPool) {
    let target = seed_unwired_edge(&pool).await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let (api, hits) = fixture_health_counted(health_with(legacy_modes()));

    let r = run(
        BACKFILL_FACTORS,
        &["--phase", "edges", "--dry-run"],
        &[
            ("DATABASE_URL", &db),
            ("EPIGRAPH_API_URL", &api),
            ("EPIGRAPH_ATOM_FOLD", "aef_standalone"),
        ],
    );

    assert_eq!(
        r.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a dry run must not contact the API"
    );
    assert!(
        r.stdout.contains(&target.to_string()),
        "the dry run lists the edge it would wire\nstdout: {}",
        r.stdout
    );
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a dry run writes nothing"
    );
}

/// `--retarget --apply-plan` writes edges through the API: a writing run. It
/// refuses on skew before it opens the database or mints a token, so this
/// run is given neither.
#[test]
fn retarget_apply_plan_refuses_on_mode_skew_before_touching_the_database() {
    let api = fixture_health(health_with(legacy_modes()));
    let manifest = std::env::temp_dir().join(format!("belief-mode-{}.jsonl", Uuid::new_v4()));

    let r = run(
        DECOMPOSE_CLAIMS,
        &[
            "--retarget",
            "--apply-plan",
            manifest.to_str().expect("utf-8 temp path"),
        ],
        &[
            ("EPIGRAPH_API_URL", &api),
            ("EPIGRAPH_ATOM_FOLD", "aef_standalone"),
        ],
    );

    assert_refused_for_atom_fold(&r, "decompose_claims --retarget --apply-plan");
}

/// A typo in this process's own flag runs the default (SPEC §10.2), so a
/// refusal that blames "this process runs legacy" without saying why sends
/// the operator to the wrong fix. The refusal must name the unrecognised
/// value. `decompose_claims` installs no log subscriber, so stderr is the
/// only place the typo can surface.
#[test]
fn a_refusal_names_this_process_s_unrecognised_flag_value() {
    let api = fixture_health(health_with(modes_with_atom_fold("aef_standalone")));
    let manifest = std::env::temp_dir().join(format!("belief-mode-{}.jsonl", Uuid::new_v4()));

    let r = run(
        DECOMPOSE_CLAIMS,
        &[
            "--retarget",
            "--apply-plan",
            manifest.to_str().expect("utf-8 temp path"),
        ],
        &[
            ("EPIGRAPH_API_URL", &api),
            ("EPIGRAPH_ATOM_FOLD", "aef-standalone"),
        ],
    );

    assert_eq!(r.code, REFUSED, "stderr: {}", r.stderr);
    for needle in ["EPIGRAPH_ATOM_FOLD", "aef-standalone"] {
        assert!(
            r.stderr.contains(needle),
            "the refusal must name the unrecognised value (missing {needle:?})\nstderr: {}",
            r.stderr
        );
    }
}

// ── recompute_claim_belief (backlog a7ab715d, 1ea4f6bf) ─────────────────────
//
// The per-claim owner-frame recompute writes the shared claim cache with the
// legacy fold, so a writing run refuses on mode skew (as `recompute_betp`)
// and under any fold other than legacy (as `backfill_factors`). The seeded
// hub's cached BetP is the 0.5 sentinel; its owner frame's two BBAs combine to
// > .9, so a run that writes moves it.

/// The argv of a writing `recompute_claim_belief` run over `claims`, plus
/// `extra`. The id list is written to a fresh scratch directory, which is
/// returned so the caller can remove it.
fn claim_belief_args(claims: &[Uuid], extra: &[&str]) -> (std::path::PathBuf, Vec<String>) {
    let dir = std::env::temp_dir().join(format!("belief-mode-rcb-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let list = dir.join("ids.txt");
    let body: String = claims.iter().map(|id| format!("{id}\n")).collect();
    std::fs::write(&list, body).expect("write the id list");
    let mut args = vec![
        "--input".to_string(),
        list.to_str().expect("utf-8").to_string(),
        // The disk gate a writing run must name (backlog 1ea4f6bf).
        "--disk-path".to_string(),
        dir.to_str().expect("utf-8").to_string(),
        "--min-free-gb".to_string(),
        "0".to_string(),
        "--no-backup-check".to_string(),
    ];
    args.extend(extra.iter().map(|a| (*a).to_string()));
    (dir, args)
}

fn as_strs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn recompute_claim_belief_refuses_a_writing_run_on_mode_skew(pool: PgPool) {
    let hub = seed_stale_hub(&pool).await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    // The server is the one ahead: this process runs `legacy`, so the build's
    // own fold refusal cannot fire and only the skew check can refuse.
    let api = fixture_health(health_with(modes_with_atom_fold("aef_standalone")));
    let (dir, args) = claim_belief_args(&[hub], &[]);

    let r = run(
        RECOMPUTE_CLAIM_BELIEF,
        &as_strs(&args),
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );

    assert_refused_for_atom_fold(&r, "recompute_claim_belief");
    assert_eq!(cached_betp(&pool, hub).await, Some(0.5), "the sentinel");
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a refused run writes nothing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Control for the refusals: the same run with matching (legacy) modes
/// rewrites the sentinel, so "writes nothing" above is the check's doing.
#[sqlx::test(migrations = "../../migrations")]
async fn recompute_claim_belief_with_matching_modes_rewrites_the_same_claim(pool: PgPool) {
    let hub = seed_stale_hub(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(legacy_modes()));
    let (dir, args) = claim_belief_args(&[hub], &[]);

    let r = run(
        RECOMPUTE_CLAIM_BELIEF,
        &as_strs(&args),
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );

    assert_eq!(
        r.code,
        Some(0),
        "matching modes must not refuse\nstdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    let after = cached_betp(&pool, hub)
        .await
        .expect("a cache after the run");
    assert!(
        (after - 0.5).abs() > 0.05,
        "a real run must rewrite the stale sentinel; got {after}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The owner-frame recompute folds only the legacy way, so a writing run
/// under another fold refuses even when the server agrees.
#[sqlx::test(migrations = "../../migrations")]
async fn recompute_claim_belief_refuses_a_writing_run_under_a_fold_this_build_cannot_write(
    pool: PgPool,
) {
    let hub = seed_stale_hub(&pool).await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(modes_with_atom_fold("aef")));
    let (dir, args) = claim_belief_args(&[hub], &[]);

    let r = run(
        RECOMPUTE_CLAIM_BELIEF,
        &as_strs(&args),
        &[
            ("DATABASE_URL", &db),
            ("EPIGRAPH_API_URL", &api),
            ("EPIGRAPH_ATOM_FOLD", "aef"),
        ],
    );

    assert_eq!(
        r.code, REFUSED,
        "recompute_claim_belief: must exit 3\nstdout: {}\nstderr: {}",
        r.stdout, r.stderr
    );
    assert!(
        r.stderr.contains("writes only the legacy fold"),
        "stderr: {}",
        r.stderr
    );
    assert_eq!(cached_betp(&pool, hub).await, Some(0.5), "the sentinel");
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a refused run writes nothing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--dry-run` writes nothing, so it is exempt: a skewed environment
/// proceeds, and the API is never contacted.
#[sqlx::test(migrations = "../../migrations")]
async fn recompute_claim_belief_dry_run_is_exempt_and_never_contacts_the_api(pool: PgPool) {
    let hub = seed_stale_hub(&pool).await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let (api, hits) = fixture_health_counted(health_with(legacy_modes()));
    let (dir, args) = claim_belief_args(&[hub], &["--dry-run"]);

    let r = run(
        RECOMPUTE_CLAIM_BELIEF,
        &as_strs(&args),
        &[
            ("DATABASE_URL", &db),
            ("EPIGRAPH_API_URL", &api),
            ("EPIGRAPH_ATOM_FOLD", "aef_standalone"),
        ],
    );

    assert_eq!(
        r.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert!(r.stdout.contains("DRY-RUN"), "stdout: {}", r.stdout);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a dry run must not contact the API"
    );
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a dry run writes nothing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The check runs before the database is opened: with no `DATABASE_URL` at
/// all, a skewed writing run is refused by the mode check, not by the pool.
#[test]
fn recompute_claim_belief_refuses_on_mode_skew_before_touching_the_database() {
    let api = fixture_health(health_with(modes_with_atom_fold("aef_standalone")));
    let (dir, args) = claim_belief_args(&[Uuid::new_v4()], &[]);

    let r = run(
        RECOMPUTE_CLAIM_BELIEF,
        &as_strs(&args),
        &[("EPIGRAPH_API_URL", &api)],
    );

    assert_refused_for_atom_fold(&r, "recompute_claim_belief (no database)");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── backfill_factors targeted rewire (R-177(4) class E) ────────────────────

/// A scratch directory for a targeted run's files.
fn targeted_scratch() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("cal4-targeted-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// A real targeted rewire is always an accepted list with both snapshot
/// files: without them it is refused from argv alone (exit 2), before any
/// connection, and writes no file.
#[test]
fn backfill_factors_refuses_a_targeted_real_run_without_its_list_and_snapshots() {
    let dir = targeted_scratch();
    let wave = dir.join("l1.jsonl");
    std::fs::write(&wave, "").expect("empty wave file");
    let wave_s = wave.to_str().expect("utf-8 path");

    let r = run(
        BACKFILL_FACTORS,
        &["--phase", "rewire-edges", "--sources-from-waves", wave_s],
        &[("DATABASE_URL", "postgres://nobody@127.0.0.1:1/none")],
    );

    assert_eq!(
        r.code,
        Some(2),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    for needle in ["--edges-from", "--snapshot", "--edge-rows"] {
        assert!(
            r.stderr.contains(needle),
            "names {needle}; stderr: {}",
            r.stderr
        );
    }
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert_eq!(left.len(), 1, "only the wave file: {left:?}");
}

/// A flag that would do nothing in the chosen mode is refused from argv
/// (exit 2, before any connection) rather than silently ignored: a page
/// bound on a targeted run, a pass cap without `--until-fixed`, a snapshot
/// file on a predict, a predict report on an apply, a targeted switch on the
/// un-targeted phase, and `--written-before` outside `rewire-edges`.
#[test]
fn backfill_factors_refuses_flags_that_would_do_nothing() {
    let dir = targeted_scratch();
    let wave = dir.join("l1.jsonl");
    std::fs::write(&wave, "").expect("empty wave file");
    let list = dir.join("accepted.txt");
    std::fs::write(&list, "").expect("empty list");
    let f = |name: &str| path_str(&dir.join(name)).to_string();
    let (snap, rows, pj) = (f("snap.jsonl"), f("rows.jsonl"), f("predict.json"));
    let w = path_str(&wave).to_string();
    let l = path_str(&list).to_string();
    let targeted = |extra: &[&str]| -> Vec<String> {
        let mut a: Vec<String> = ["--phase", "rewire-edges", "--sources-from-waves", &w]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        a.extend(extra.iter().map(|s| (*s).to_string()));
        a
    };
    let real = |extra: &[&str]| -> Vec<String> {
        let mut a = targeted(&[
            "--edges-from",
            &l,
            "--snapshot",
            &snap,
            "--edge-rows",
            &rows,
        ]);
        a.extend(extra.iter().map(|s| (*s).to_string()));
        a
    };
    let plain =
        |extra: &[&str]| -> Vec<String> { extra.iter().map(|s| (*s).to_string()).collect() };
    let cases: Vec<(Vec<String>, &str)> = vec![
        (targeted(&["--dry-run", "--limit", "5"]), "--limit"),
        (targeted(&["--dry-run", "--offset", "5"]), "--offset"),
        (
            targeted(&["--dry-run", "--written-before", "2026-01-01T00:00:00Z"]),
            "--written-before",
        ),
        (
            targeted(&["--dry-run", "--max-passes", "10"]),
            "--max-passes",
        ),
        (targeted(&["--dry-run", "--snapshot", &snap]), "--snapshot"),
        (
            targeted(&["--dry-run", "--edge-rows", &rows]),
            "--edge-rows",
        ),
        (real(&["--predict-json", &pj]), "--predict-json"),
        (real(&["--limit", "5"]), "--limit"),
        (
            plain(&["--phase", "rewire-edges", "--dry-run", "--max-passes", "3"]),
            "--max-passes",
        ),
        (
            plain(&["--phase", "rewire-edges", "--dry-run", "--epsilon", "1e-6"]),
            "--epsilon",
        ),
        (
            plain(&[
                "--phase",
                "rewire-edges",
                "--dry-run",
                "--rewrite-unchanged",
            ]),
            "--rewrite-unchanged",
        ),
        (
            plain(&[
                "--phase",
                "edges",
                "--dry-run",
                "--written-before",
                "2026-01-01T00:00:00Z",
            ]),
            "--written-before",
        ),
    ];
    for (args, needle) in cases {
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let r = run(
            BACKFILL_FACTORS,
            &argv,
            &[("DATABASE_URL", "postgres://nobody@127.0.0.1:1/none")],
        );
        assert_eq!(
            r.code,
            Some(2),
            "{argv:?} must be refused\nstdout: {}\nstderr: {}",
            r.stdout,
            r.stderr
        );
        assert!(
            r.stderr.contains(needle) && r.stderr.contains("refused rather than ignored"),
            "{argv:?}: the refusal names {needle}; stderr: {}",
            r.stderr
        );
    }
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert_eq!(left.len(), 2, "only the wave and list files: {left:?}");
}

/// The control for [`backfill_factors_refuses_flags_that_would_do_nothing`]:
/// the same flags where they DO act get past the argv check and fail only
/// at the connection (no `DATABASE_URL`), so the refusals above are the
/// argv check's doing.
#[test]
fn backfill_factors_accepts_the_same_flags_where_they_act() {
    let dir = targeted_scratch();
    let wave = dir.join("l1.jsonl");
    std::fs::write(&wave, "").expect("empty wave file");
    let w = path_str(&wave).to_string();
    let pj = path_str(&dir.join("predict.json")).to_string();
    let cases: Vec<Vec<&str>> = vec![
        vec![
            "--phase",
            "rewire-edges",
            "--sources-from-waves",
            &w,
            "--dry-run",
            "--until-fixed",
            "--max-passes",
            "10",
            "--epsilon",
            "1e-6",
            "--predict-json",
            &pj,
        ],
        vec![
            "--phase",
            "rewire-edges",
            "--dry-run",
            "--limit",
            "5",
            "--offset",
            "5",
            "--written-before",
            "2026-01-01T00:00:00Z",
        ],
        vec![
            "--phase",
            "edges",
            "--dry-run",
            "--limit",
            "5",
            "--offset",
            "1",
        ],
    ];
    for argv in cases {
        let r = run(BACKFILL_FACTORS, &argv, &[]);
        assert_ne!(
            r.code,
            Some(2),
            "{argv:?}\nstdout: {}\nstderr: {}",
            r.stdout,
            r.stderr
        );
        assert!(
            r.stderr.contains("DATABASE_URL not set"),
            "{argv:?} reached the connection; stderr: {}",
            r.stderr
        );
    }
}

/// A real targeted rewire is a writing run: under mode skew it is refused
/// (exit 3) like every other writing run of this binary, before it creates
/// its snapshot files or writes anything.
#[sqlx::test(migrations = "../../migrations")]
async fn backfill_factors_refuses_a_targeted_real_run_on_mode_skew(pool: PgPool) {
    let _target = seed_unwired_edge(&pool).await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(modes_with_atom_fold("aef_standalone")));
    let dir = targeted_scratch();
    let wave = dir.join("l1.jsonl");
    let edges = dir.join("accepted.txt");
    std::fs::write(&wave, "").unwrap();
    std::fs::write(&edges, format!("{}\n", Uuid::new_v4())).unwrap();
    let snapshot = dir.join("e-wave.jsonl");
    let rows = dir.join("e-rows.jsonl");

    let r = run(
        BACKFILL_FACTORS,
        &[
            "--phase",
            "rewire-edges",
            "--sources-from-waves",
            wave.to_str().unwrap(),
            "--edges-from",
            edges.to_str().unwrap(),
            "--snapshot",
            snapshot.to_str().unwrap(),
            "--edge-rows",
            rows.to_str().unwrap(),
            "--until-fixed",
            "--only-changed",
        ],
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );

    assert_refused_for_atom_fold(&r, "backfill_factors (targeted)");
    assert!(
        !snapshot.exists() && !rows.exists(),
        "no snapshot file was created"
    );
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a refused run writes nothing"
    );
}

/// `a —supports→ b —supports→ c`, every claim fresh and both edges wired by
/// the real wire; then a wave moves `a`, and its record is written to
/// `<dir>/<tag>-l1.jsonl` as `recompute_claim_belief --snapshot` writes one.
struct TargetedChain {
    a: Uuid,
    b: Uuid,
    c: Uuid,
    ab: Uuid,
    bc: Uuid,
    wave_file: std::path::PathBuf,
}

async fn targeted_chain(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    dir: &std::path::Path,
    tag: &str,
) -> TargetedChain {
    use rewire_fixture::{
        binary_frame, fresh_claim, move_claim, wired_edge, EVIDENCE_A, EVIDENCE_B, TARGET_EVIDENCE,
    };
    let author = rewire_fixture::seed_agent(pool, &format!("bin-targeted-{tag}")).await;
    let frame = binary_frame(pool, viewer).await;
    let a = fresh_claim(
        pool,
        viewer,
        author,
        frame,
        &format!("bin a {tag}"),
        EVIDENCE_A,
    )
    .await;
    let b = fresh_claim(
        pool,
        viewer,
        author,
        frame,
        &format!("bin b {tag}"),
        TARGET_EVIDENCE,
    )
    .await;
    let c = fresh_claim(
        pool,
        viewer,
        author,
        frame,
        &format!("bin c {tag}"),
        TARGET_EVIDENCE,
    )
    .await;
    let ab = wired_edge(pool, viewer, author, a, b, "supports").await;
    let bc = wired_edge(pool, viewer, author, b, c, "supports").await;
    let rec = move_claim(pool, viewer, a, EVIDENCE_B).await;
    let wave_file = dir.join(format!("{tag}-l1.jsonl"));
    let mut f = std::fs::File::create(&wave_file).expect("wave file");
    epigraph_cli::belief_cache::write_wave_record(&mut f, &rec).expect("write the wave record");
    TargetedChain {
        a,
        b,
        c,
        ab,
        bc,
        wave_file,
    }
}

fn path_str(p: &std::path::Path) -> &str {
    p.to_str().expect("utf-8 path")
}

fn read_predict(p: &std::path::Path) -> epigraph_cli::edge_rewire::PredictReport {
    serde_json::from_reader(std::fs::File::open(p).expect("predict report exists"))
        .expect("the predict report parses")
}

/// The operator's predict, through the binary: `--dry-run` on a targeted
/// rewire writes a `--predict-json` report that parses, names the wave file
/// it was seeded from and the options it ran with, and predicts both edges
/// of the chain with `--until-fixed`, only the first without it (one pass is
/// the default). Neither run writes a claim cache, a BBA row or a combined
/// belief.
#[sqlx::test(migrations = "../../migrations")]
async fn backfill_factors_targeted_dry_run_writes_its_predict_report_and_nothing_else(
    pool: PgPool,
) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let dir = targeted_scratch();
    let ch = targeted_chain(&pool, &viewer, &dir, "predict").await;
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(legacy_modes()));
    let wave = path_str(&ch.wave_file);
    let fixed = dir.join("predict-fixed.json");
    let one = dir.join("predict-one.json");

    let r = run(
        BACKFILL_FACTORS,
        &[
            "--phase",
            "rewire-edges",
            "--sources-from-waves",
            wave,
            "--dry-run",
            "--until-fixed",
            "--only-changed",
            "--predict-json",
            path_str(&fixed),
        ],
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );
    assert_eq!(
        r.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    let r1 = run(
        BACKFILL_FACTORS,
        &[
            "--phase",
            "rewire-edges",
            "--sources-from-waves",
            wave,
            "--dry-run",
            "--only-changed",
            "--predict-json",
            path_str(&one),
        ],
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );
    assert_eq!(
        r1.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r1.stdout,
        r1.stderr
    );

    let fixed = read_predict(&fixed);
    assert_eq!(
        fixed.would_rewrite(),
        vec![ch.ab, ch.bc],
        "{:?}",
        fixed.edges
    );
    assert_eq!(fixed.run.wave_files, vec![wave.to_string()]);
    assert_eq!(
        fixed.run.max_passes,
        epigraph_cli::edge_rewire::DEFAULT_MAX_PASSES
    );
    assert!(fixed.run.only_changed);
    assert!(fixed.converged, "{:?}", fixed.passes);
    let one = read_predict(&one);
    assert_eq!(one.run.max_passes, 1, "one pass without --until-fixed");
    assert_eq!(one.would_rewrite(), vec![ch.ab], "{:?}", one.edges);
    assert_eq!(one.unconverged_edges, vec![ch.bc]);
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a predict writes nothing"
    );
}

/// Backlog ed2f99a8, through the binary: a wave claim rewritten after the
/// predict refuses the real targeted run (exit 1, `l1_state_unknown`) before
/// it creates either snapshot file, so the re-run can use the same names, and
/// nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn backfill_factors_targeted_apply_refuses_a_wave_claim_rewritten_since_the_predict(
    pool: PgPool,
) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let dir = targeted_scratch();
    let ch = targeted_chain(&pool, &viewer, &dir, "stale").await;
    sqlx::query("UPDATE claims SET belief = 0.33 WHERE id = $1")
        .bind(ch.a)
        .execute(&pool)
        .await
        .expect("rewrite the wave claim");
    let before = belief_state(&pool).await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(legacy_modes()));
    let list = dir.join("stale-accepted.txt");
    std::fs::write(&list, format!("{}\n{}\n", ch.ab, ch.bc)).unwrap();
    let snapshot = dir.join("stale-e-wave.jsonl");
    let rows = dir.join("stale-e-rows.jsonl");

    let r = run(
        BACKFILL_FACTORS,
        &[
            "--phase",
            "rewire-edges",
            "--sources-from-waves",
            path_str(&ch.wave_file),
            "--edges-from",
            path_str(&list),
            "--snapshot",
            path_str(&snapshot),
            "--edge-rows",
            path_str(&rows),
            "--until-fixed",
            "--only-changed",
        ],
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );

    assert_eq!(
        r.code,
        Some(1),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert!(r.stderr.contains("l1_state_unknown"), "{}", r.stderr);
    assert!(
        !snapshot.exists() && !rows.exists(),
        "a refused run created its snapshot files"
    );
    assert_eq!(
        belief_state(&pool).await,
        before,
        "a refused run writes nothing"
    );
}

/// Targeted mode leaves an unchanged row alone by DEFAULT: a predict run
/// without `--only-changed` records `only_changed: true` (the apply must
/// reuse the predict's options, so both default the same way), and
/// `--rewrite-unchanged` is the one way to opt out. Naming both is an argv
/// error.
#[sqlx::test(migrations = "../../migrations")]
async fn backfill_factors_targeted_runs_only_changed_by_default(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let dir = targeted_scratch();
    let ch = targeted_chain(&pool, &viewer, &dir, "default-only-changed").await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(legacy_modes()));
    let wave = path_str(&ch.wave_file);
    let predict = |name: &str, extra: &[&str]| -> (Run, std::path::PathBuf) {
        let out = dir.join(format!("{name}.json"));
        let mut args = vec![
            "--phase",
            "rewire-edges",
            "--sources-from-waves",
            wave,
            "--dry-run",
            "--predict-json",
            path_str(&out),
        ];
        args.extend_from_slice(extra);
        let r = run(
            BACKFILL_FACTORS,
            &args,
            &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
        );
        (r, out)
    };

    let (r, plain) = predict("plain", &[]);
    assert_eq!(
        r.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert!(
        read_predict(&plain).run.only_changed,
        "a targeted run without the flag leaves unchanged rows alone"
    );
    assert!(
        r.stdout.contains("only_changed=true"),
        "stdout: {}",
        r.stdout
    );

    let (r, opted_out) = predict("opted-out", &["--rewrite-unchanged"]);
    assert_eq!(
        r.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert!(
        !read_predict(&opted_out).run.only_changed,
        "--rewrite-unchanged opts out"
    );

    let (r, both) = predict("both", &["--only-changed", "--rewrite-unchanged"]);
    assert_eq!(
        r.code,
        Some(2),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert!(
        r.stderr.contains("--rewrite-unchanged") && r.stderr.contains("--only-changed"),
        "the conflict names both flags; stderr: {}",
        r.stderr
    );
    assert!(!both.exists(), "an argv error writes no report");
}

/// sha256 (lower-case hex) of a file, the way a deploy kit's `SHA256SUMS`
/// records it.
fn file_sha256(path: &str) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(
        std::fs::read(path).expect("read the binary"),
    ))
}

/// The predict and the apply each carry the sha256 of the binary that ran
/// them: the predict report's `binary_sha256` and the apply's stdout line
/// both equal the sha256 of the `backfill_factors` file itself, so "the apply
/// ran the binary that predicted" is a string comparison.
#[sqlx::test(migrations = "../../migrations")]
async fn backfill_factors_targeted_predict_and_apply_carry_the_binary_sha256(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let dir = targeted_scratch();
    let ch = targeted_chain(&pool, &viewer, &dir, "binary-sha").await;
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(legacy_modes()));
    let wave = path_str(&ch.wave_file);
    let want = file_sha256(BACKFILL_FACTORS);
    assert_eq!(want.len(), 64, "fixture: a sha256 hex digest");
    let stamp = format!("backfill_factors binary sha256: {want}");

    let predict_json = dir.join("predict.json");
    let r = run(
        BACKFILL_FACTORS,
        &[
            "--phase",
            "rewire-edges",
            "--sources-from-waves",
            wave,
            "--dry-run",
            "--predict-json",
            path_str(&predict_json),
        ],
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );
    assert_eq!(
        r.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert_eq!(read_predict(&predict_json).binary_sha256, want);
    assert!(r.stdout.contains(&stamp), "predict stdout: {}", r.stdout);

    let list = dir.join("accepted.txt");
    std::fs::write(&list, format!("{}\n", ch.ab)).unwrap();
    let r = run(
        BACKFILL_FACTORS,
        &[
            "--phase",
            "rewire-edges",
            "--sources-from-waves",
            wave,
            "--edges-from",
            path_str(&list),
            "--snapshot",
            path_str(&dir.join("e-wave.jsonl")),
            "--edge-rows",
            path_str(&dir.join("e-rows.jsonl")),
        ],
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );
    assert_eq!(
        r.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert!(r.stdout.contains(&stamp), "apply stdout: {}", r.stdout);
}

/// The operator's apply and undo, through the binaries. A real targeted run
/// (`--edges-from`, `--snapshot`, `--edge-rows`, `--until-fixed`,
/// `--only-changed`) rewires both listed edges of the chain and writes both
/// snapshot files; a run without `--until-fixed` on a second chain rewires
/// only pass 1. Then `restore_edge_factors --edge-rows` puts the first
/// chain's rows back byte-identical (`created_at` included), and a second
/// restore finds them already restored.
#[sqlx::test(migrations = "../../migrations")]
async fn backfill_factors_targeted_apply_and_restore_edge_factors_round_trip(pool: PgPool) {
    use epigraph_cli::edge_rewire::{read_edge_row_records, EdgeRowRestoreReport};
    use rewire_fixture::edge_rows;

    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let dir = targeted_scratch();
    let ch = targeted_chain(&pool, &viewer, &dir, "apply").await;
    let ch2 = targeted_chain(&pool, &viewer, &dir, "onepass").await;
    let rows_pre = (edge_rows(&pool, ch.ab).await, edge_rows(&pool, ch.bc).await);
    let rows2_pre = (
        edge_rows(&pool, ch2.ab).await,
        edge_rows(&pool, ch2.bc).await,
    );
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(legacy_modes()));
    let apply = |ch: &TargetedChain, name: &str, until_fixed: bool| {
        let list = dir.join(format!("{name}-accepted.txt"));
        std::fs::write(&list, format!("# accepted\n{}\n{}\n", ch.ab, ch.bc)).unwrap();
        let snapshot = dir.join(format!("{name}-e-wave.jsonl"));
        let rows = dir.join(format!("{name}-e-rows.jsonl"));
        let mut args = vec![
            "--phase".to_string(),
            "rewire-edges".into(),
            "--sources-from-waves".into(),
            path_str(&ch.wave_file).into(),
            "--edges-from".into(),
            path_str(&list).into(),
            "--snapshot".into(),
            path_str(&snapshot).into(),
            "--edge-rows".into(),
            path_str(&rows).into(),
            "--only-changed".into(),
        ];
        if until_fixed {
            args.push("--until-fixed".into());
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let r = run(
            BACKFILL_FACTORS,
            &args,
            &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
        );
        assert_eq!(
            r.code,
            Some(0),
            "stdout: {}\nstderr: {}",
            r.stdout,
            r.stderr
        );
        (snapshot, rows)
    };

    let (snapshot, rows_file) = apply(&ch, "apply", true);
    let e_wave = epigraph_cli::belief_cache::read_wave(std::io::BufReader::new(
        std::fs::File::open(&snapshot).expect("snapshot file"),
    ))
    .expect("snapshot parses");
    let records = read_edge_row_records(std::io::BufReader::new(
        std::fs::File::open(&rows_file).expect("edge-rows file"),
    ))
    .expect("edge-rows parses");
    assert_eq!(
        e_wave.iter().map(|r| r.claim_id).collect::<Vec<_>>(),
        vec![ch.b, ch.c]
    );
    assert_eq!(
        records.iter().map(|r| r.edge_id).collect::<Vec<_>>(),
        vec![ch.ab, ch.bc]
    );
    assert_ne!(edge_rows(&pool, ch.ab).await, rows_pre.0, "ab rewired");
    assert_ne!(edge_rows(&pool, ch.bc).await, rows_pre.1, "bc rewired");

    let (_, rows2_file) = apply(&ch2, "onepass", false);
    let records2 = read_edge_row_records(std::io::BufReader::new(
        std::fs::File::open(&rows2_file).expect("edge-rows file"),
    ))
    .expect("edge-rows parses");
    assert_eq!(
        records2.iter().map(|r| r.edge_id).collect::<Vec<_>>(),
        vec![ch2.ab],
        "one pass by default"
    );
    assert_ne!(
        edge_rows(&pool, ch2.ab).await,
        rows2_pre.0,
        "pass 1 rewired"
    );
    assert_eq!(
        edge_rows(&pool, ch2.bc).await,
        rows2_pre.1,
        "pass 2 not run without --until-fixed"
    );

    let restore = |name: &str| -> EdgeRowRestoreReport {
        let out = dir.join(format!("{name}.outcomes.json"));
        let r = run(
            RESTORE_EDGE_FACTORS,
            &[
                "--edge-rows",
                path_str(&rows_file),
                "--outcomes-out",
                path_str(&out),
            ],
            &[("DATABASE_URL", &db)],
        );
        assert_eq!(
            r.code,
            Some(0),
            "stdout: {}\nstderr: {}",
            r.stdout,
            r.stderr
        );
        serde_json::from_reader(std::fs::File::open(&out).expect("outcomes file"))
            .expect("outcomes parse")
    };
    let mut want = vec![rows_pre.0[0].0, rows_pre.1[0].0];
    want.sort_unstable();
    let first = restore("restore-1");
    let mut got = first.restored.clone();
    got.sort_unstable();
    assert_eq!(got, want, "{first:?}");
    assert_eq!(
        (edge_rows(&pool, ch.ab).await, edge_rows(&pool, ch.bc).await),
        rows_pre,
        "rows back byte-identical, created_at included"
    );
    let second = restore("restore-2");
    let mut again = second.already_restored.clone();
    again.sort_unstable();
    assert_eq!(again, want, "{second:?}");
    assert!(second.restored.is_empty(), "{second:?}");
}

/// `restore_edge_factors` leaves every committed batch's outcomes on disk,
/// through the binary (`--batch-size 1`, so the chain's two rows are two
/// batches):
/// * a restore that cannot reach the database leaves the not-yet-started
///   report (`batches_done` 0 of 2, nothing restored), not an empty file;
/// * a restore whose second batch fails (a row trigger raises on that row's
///   UPDATE) exits 1 and leaves batch 1's outcome: `batches_done` 1 of 2,
///   exactly the other row restored, the failing row untouched;
/// * the re-run without the trigger finishes, finding batch 1's row
///   already restored.
///
/// The restore is LIFO (the row rewritten last goes back first), so the
/// first record's row is the second batch.
#[sqlx::test(migrations = "../../migrations")]
async fn restore_edge_factors_leaves_each_committed_batch_on_disk(pool: PgPool) {
    use epigraph_cli::edge_rewire::{read_edge_row_records, EdgeRowRestoreReport};
    use rewire_fixture::edge_rows;

    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let dir = targeted_scratch();
    let ch = targeted_chain(&pool, &viewer, &dir, "batches").await;
    let rows_pre = (edge_rows(&pool, ch.ab).await, edge_rows(&pool, ch.bc).await);
    let db = fixture::database_url_for(&pool).await;
    let api = fixture_health(health_with(legacy_modes()));
    let list = dir.join("batches-accepted.txt");
    std::fs::write(&list, format!("# accepted\n{}\n{}\n", ch.ab, ch.bc)).unwrap();
    let rows_file = dir.join("batches-e-rows.jsonl");
    let r = run(
        BACKFILL_FACTORS,
        &[
            "--phase",
            "rewire-edges",
            "--sources-from-waves",
            path_str(&ch.wave_file),
            "--edges-from",
            path_str(&list),
            "--snapshot",
            path_str(&dir.join("batches-e-wave.jsonl")),
            "--edge-rows",
            path_str(&rows_file),
            "--until-fixed",
        ],
        &[("DATABASE_URL", &db), ("EPIGRAPH_API_URL", &api)],
    );
    assert_eq!(
        r.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    let records = read_edge_row_records(std::io::BufReader::new(
        std::fs::File::open(&rows_file).expect("edge-rows file"),
    ))
    .expect("edge-rows parses");
    assert_eq!(
        records.iter().map(|r| r.edge_id).collect::<Vec<_>>(),
        vec![ch.ab, ch.bc],
        "PREMISE: both rows rewired, ab first"
    );
    let (ab_row, bc_row) = (rows_pre.0[0].0, rows_pre.1[0].0);
    assert_eq!(records[0].mf_id, ab_row);
    let rewired = (edge_rows(&pool, ch.ab).await, edge_rows(&pool, ch.bc).await);

    let restore = |name: &str, db: &str| -> (Run, Option<EdgeRowRestoreReport>) {
        let out = dir.join(format!("{name}.outcomes.json"));
        let r = run(
            RESTORE_EDGE_FACTORS,
            &[
                "--edge-rows",
                path_str(&rows_file),
                "--outcomes-out",
                path_str(&out),
                "--batch-size",
                "1",
            ],
            &[("DATABASE_URL", db)],
        );
        let text = std::fs::read_to_string(&out).expect("the outcomes file exists");
        (r, serde_json::from_str(&text).ok())
    };

    let (r, unreached) = restore("unreached", "postgres://nobody@127.0.0.1:1/none");
    assert_eq!(
        r.code,
        Some(1),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    let unreached = unreached.expect("an unreached restore leaves a parseable report");
    assert_eq!(
        (unreached.batches_done, unreached.batches_total),
        (0, 2),
        "{unreached:?}"
    );
    assert!(!unreached.complete());
    assert!(unreached.restored.is_empty(), "{unreached:?}");

    sqlx::query(
        "CREATE FUNCTION test_fail_restore() RETURNS trigger LANGUAGE plpgsql AS $f$ \
         BEGIN RAISE EXCEPTION 'test: batch 2 fails'; END $f$",
    )
    .execute(&pool)
    .await
    .expect("failing trigger function");
    sqlx::query(&format!(
        "CREATE TRIGGER test_fail_restore BEFORE UPDATE ON mass_functions \
         FOR EACH ROW WHEN (OLD.id = '{ab_row}'::uuid) EXECUTE FUNCTION test_fail_restore()"
    ))
    .execute(&pool)
    .await
    .expect("failing trigger");
    let (r, partial) = restore("partial", &db);
    assert_eq!(
        r.code,
        Some(1),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    let partial = partial.expect("a part-way restore leaves a parseable report");
    assert_eq!(
        (partial.batches_done, partial.batches_total),
        (1, 2),
        "batch 1 committed and was written before batch 2 failed: {partial:?}"
    );
    assert_eq!(partial.restored, vec![bc_row], "{partial:?}");
    assert_eq!(edge_rows(&pool, ch.bc).await, rows_pre.1, "bc restored");
    assert_eq!(edge_rows(&pool, ch.ab).await, rewired.0, "ab untouched");

    sqlx::query("DROP TRIGGER test_fail_restore ON mass_functions")
        .execute(&pool)
        .await
        .expect("drop the trigger");
    let (r, rest) = restore("rest", &db);
    assert_eq!(
        r.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    let rest = rest.expect("outcomes parse");
    assert!(rest.complete(), "{rest:?}");
    assert_eq!(rest.restored, vec![ab_row], "{rest:?}");
    assert_eq!(rest.already_restored, vec![bc_row], "{rest:?}");
    assert_eq!(
        (edge_rows(&pool, ch.ab).await, edge_rows(&pool, ch.bc).await),
        rows_pre
    );
}

/// A flag of the run's own that is not Unicode is refused by name before the
/// API or the database is reached, dry run and `--allow-mode-skew` included:
/// which mode was meant is unknown.
#[cfg(unix)]
#[test]
fn a_flag_that_is_not_unicode_refuses_every_run() {
    use std::os::unix::ffi::OsStrExt as _;
    let (api, hits) = fixture_health_counted(health_with(legacy_modes()));
    for args in [&["--dry-run"][..], &["--allow-mode-skew"]] {
        let out = Command::new(BACKFILL_FACTORS)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("DATABASE_URL", "postgres://nobody:nothing@127.0.0.1:1/nope")
            .env("EPIGRAPH_API_URL", &api)
            .env(
                "EPIGRAPH_COMPOUND_WRITE_GUARD",
                std::ffi::OsStr::from_bytes(b"refuse\xff"),
            )
            .args(args)
            .current_dir(std::env::temp_dir())
            .output()
            .expect("run the binary");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), REFUSED, "{args:?}: {stderr}");
        assert!(
            stderr.contains(
                "EPIGRAPH_COMPOUND_WRITE_GUARD is set, but its value is not valid Unicode"
            ),
            "{args:?}: {stderr}"
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "the API was asked");
}
