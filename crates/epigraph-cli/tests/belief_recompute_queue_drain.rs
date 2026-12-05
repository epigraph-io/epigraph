//! `recompute_claim_belief --from-queue` (migration 386): the maintenance
//! drain of the belief recompute queue, run as a real process with a cleared
//! environment, as the timer runs it.
//!
//! Each claim's cache starts on a SENTINEL no fold produces, set AFTER the BBA
//! write that queued it (a `claims` update queues nothing), so a test can tell
//! a claim the drain recomputed from one it left alone.
//!
//! Also here: the pin that keeps migration 386's
//! `epigraph_relationship_moves_belief` in step with
//! `epigraph_engine::sheaf::restriction_kind_with_profile`, in both
//! directions (this crate depends on both the engine and the database).

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;

use epigraph_cli::belief_cache::{read_cache_columns, read_wave, CacheColumns};
use epigraph_engine::sheaf::{restriction_kind_with_profile, RestrictionKind, RestrictionProfile};

const RECOMPUTE: &str = env!("CARGO_BIN_EXE_recompute_claim_belief");

// ── processes ──────────────────────────────────────────────────────────────

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn ok(&self, what: &str) {
        assert_eq!(
            self.code,
            Some(0),
            "{what}: expected exit 0\nstdout: {}\nstderr: {}",
            self.stdout,
            self.stderr
        );
    }

    fn count(&self, key: &str) -> usize {
        self.stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}: ")))
            .unwrap_or_else(|| panic!("no `{key}:` line in stdout:\n{}", self.stdout))
            .trim()
            .parse()
            .expect("a count")
    }
}

/// `recompute_claim_belief --from-queue <args>` with only `DATABASE_URL`, the
/// mode check overridden against an API address nothing listens on, and a
/// disk gate with no headroom and no backup check (these tests are about the
/// queue, not those checks; the snapshot and mode-check suites cover them).
fn drain(db: &str, cwd: &Path, args: &[&str]) -> Run {
    let out = Command::new(RECOMPUTE)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "warn")
        .env("DATABASE_URL", db)
        .env("EPIGRAPH_API_URL", "http://127.0.0.1:1")
        .arg("--from-queue")
        .args(args)
        .args([
            "--allow-mode-skew",
            "--disk-path",
            ".",
            "--min-free-gb",
            "0",
            "--no-backup-check",
        ])
        .current_dir(cwd)
        .output()
        .expect("run the binary");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn scratch_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("recompute-queue-drain-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

// ── seeding ────────────────────────────────────────────────────────────────

async fn agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'recompute-queue-test', 'system', \
                 ARRAY['test']) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent")
}

async fn frame(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, description, hypotheses) \
         VALUES ($1, 'recompute queue test frame', ARRAY['TRUE', 'FALSE']) RETURNING id",
    )
    .bind(format!("recompute_queue_{}", Uuid::new_v4().simple()))
    .fetch_one(pool)
    .await
    .expect("seed frame")
}

async fn claim(pool: &PgPool, owner: Uuid) -> Uuid {
    let content = format!("recompute queue claim {}", Uuid::new_v4());
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current) \
         VALUES ($1, sha256($1::bytea), 0.5, $2, true) RETURNING id",
    )
    .bind(&content)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

/// One support-leaning BBA of `claim` on `frame` (which queues the claim);
/// returns its id.
async fn bba(pool: &PgPool, claim: Uuid, frame: Uuid, source: Uuid, support: f64) -> Uuid {
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) \
         VALUES ($1, $2, 0) ON CONFLICT DO NOTHING",
    )
    .bind(claim)
    .bind(frame)
    .execute(pool)
    .await
    .expect("assign claim to frame");
    sqlx::query_scalar(
        "INSERT INTO mass_functions \
           (claim_id, frame_id, source_agent_id, masses, conflict_k, combination_method, \
            source_strength, evidence_type, locality_tag) \
         VALUES ($1, $2, $3, $4, 0.0, 'auto_wire', 0.9, 'empirical', 'unknown') RETURNING id",
    )
    .bind(claim)
    .bind(frame)
    .bind(source)
    .bind(serde_json::json!({ "0": support, "0,1": 1.0 - support }))
    .fetch_one(pool)
    .await
    .expect("insert BBA")
}

/// A cache no fold produces, recorded on `frame`.
async fn set_sentinel(pool: &PgPool, claim: Uuid, frame: Uuid) -> CacheColumns {
    sqlx::query(
        "UPDATE claims SET belief = 0.213, plausibility = 0.887, pignistic_prob = 0.641, \
                mass_on_empty = 0.017, mass_on_missing = 0.029, belief_frame_id = $2, \
                classification = 'sentinel' \
          WHERE id = $1",
    )
    .bind(claim)
    .bind(frame)
    .execute(pool)
    .await
    .expect("set the sentinel cache");
    cache(pool, claim).await
}

async fn cache(pool: &PgPool, claim: Uuid) -> CacheColumns {
    read_cache_columns(pool, &[claim])
        .await
        .expect("read cache")
        .remove(&claim)
        .expect("claim exists")
}

async fn queued(pool: &PgPool) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT claim_id FROM belief_recompute_queue ORDER BY enqueued_at")
        .fetch_all(pool)
        .await
        .expect("read the queue")
}

/// A claim with a BBA on a fresh frame (queued by the BBA's trigger) and a
/// sentinel cache on a second frame that holds no BBA.
async fn queued_claim(pool: &PgPool, support: f64) -> (Uuid, Uuid, CacheColumns) {
    let owner = agent(pool).await;
    let f = frame(pool).await;
    let sentinel_frame = frame(pool).await;
    let id = claim(pool, owner).await;
    let b = bba(pool, id, f, owner, support).await;
    let sentinel = set_sentinel(pool, id, sentinel_frame).await;
    (id, b, sentinel)
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .map(|e| e.path())
        .collect();
    v.sort();
    v
}

// ── tests ──────────────────────────────────────────────────────────────────

/// A BBA write queues its claim; the drain recomputes it, dequeues it (and
/// does not re-queue it by its own cache write), records the change in a wave
/// file it names under `--snapshot-dir`, and a claim queued with no input is
/// dequeued with its cache left alone. A run with nothing queued writes no
/// wave file.
#[sqlx::test(migrations = "../../migrations")]
async fn the_drain_recomputes_and_dequeues_what_the_triggers_queued(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let waves = dir.join("waves");
    sqlx::query("DELETE FROM belief_recompute_queue")
        .execute(&pool)
        .await
        .expect("start from an empty queue");

    let (x, _, sentinel) = queued_claim(&pool, 0.7).await;
    let no_input = claim(&pool, agent(&pool).await).await;
    let no_input_cache = set_sentinel(&pool, no_input, frame(&pool).await).await;
    sqlx::query("INSERT INTO belief_recompute_queue (claim_id, reason) VALUES ($1, 'operator')")
        .bind(no_input)
        .execute(&pool)
        .await
        .expect("queue a claim with no input by hand");
    assert_eq!(
        queued(&pool).await,
        vec![x, no_input],
        "the BBA queued its claim"
    );

    let r = drain(
        &db,
        &dir,
        &["--snapshot-dir", waves.to_str().unwrap(), "--wave", "q386"],
    );
    r.ok("drain");
    assert_ne!(
        cache(&pool, x).await,
        sentinel,
        "the drain did not recompute x"
    );
    assert_eq!(
        cache(&pool, no_input).await,
        no_input_cache,
        "a claim with no input was written"
    );
    assert_eq!(
        queued(&pool).await,
        Vec::<Uuid>::new(),
        "the drain left rows queued"
    );
    assert_eq!(r.count("dequeued"), 2);
    assert_eq!(r.count("busy"), 0);

    let wave_files: Vec<PathBuf> = files_in(&waves)
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .filter(|p| !p.to_string_lossy().ends_with(".scoped.jsonl"))
        .collect();
    assert_eq!(wave_files.len(), 1, "one wave file per run: {wave_files:?}");
    let name = wave_files[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(
        name.starts_with("q386-"),
        "the wave file is named for the wave: {name}"
    );
    let records = read_wave(std::io::BufReader::new(
        std::fs::File::open(&wave_files[0]).unwrap(),
    ))
    .expect("parse the wave file");
    assert_eq!(records.len(), 1, "one record, for x: {records:?}");
    assert_eq!(records[0].claim_id, x);
    assert_eq!(records[0].before, sentinel);

    let before = files_in(&waves);
    let r = drain(&db, &dir, &["--snapshot-dir", waves.to_str().unwrap()]);
    r.ok("drain of an empty queue");
    assert!(r.stdout.contains("nothing to do"), "{}", r.stdout);
    assert_eq!(files_in(&waves), before, "an empty run wrote a wave file");
    std::fs::remove_dir_all(&dir).ok();
}

/// `--limit 1` takes the OLDEST queued claim and leaves the rest queued and
/// unwritten.
#[sqlx::test(migrations = "../../migrations")]
async fn limit_takes_the_oldest_and_leaves_the_rest(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    sqlx::query("DELETE FROM belief_recompute_queue")
        .execute(&pool)
        .await
        .expect("start from an empty queue");
    let (x, _, x_sentinel) = queued_claim(&pool, 0.7).await;
    let (y, _, y_sentinel) = queued_claim(&pool, 0.8).await;
    assert_eq!(queued(&pool).await, vec![x, y]);

    let r = drain(&db, &dir, &["--limit", "1"]);
    r.ok("drain --limit 1");
    assert_eq!(r.count("dequeued"), 1);
    assert_ne!(
        cache(&pool, x).await,
        x_sentinel,
        "the oldest was not drained"
    );
    assert_eq!(
        cache(&pool, y).await,
        y_sentinel,
        "a claim past the limit was written"
    );
    assert_eq!(queued(&pool).await, vec![y]);
    std::fs::remove_dir_all(&dir).ok();
}

/// `recompute_claim_belief --input <x>`: the list recompute of one claim, to
/// compare a drained cache with the fold of the committed state.
fn recompute_by_list(db: &str, dir: &Path, x: Uuid) {
    let list = dir.join("ids.txt");
    std::fs::write(&list, format!("{x}\n")).unwrap();
    let out = Command::new(RECOMPUTE)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "warn")
        .env("DATABASE_URL", db)
        .env("EPIGRAPH_API_URL", "http://127.0.0.1:1")
        .args(["--input", list.to_str().unwrap(), "--allow-mode-skew"])
        .args([
            "--disk-path",
            ".",
            "--min-free-gb",
            "0",
            "--no-backup-check",
        ])
        .current_dir(dir)
        .output()
        .expect("run the list recompute");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
}

/// The open-writer race, whatever the writer's table (migration 386, section
/// 3): `x` is queued; `write` changes one of its inputs on an open
/// transaction; a drain runs meanwhile; the writer commits. Then `x` MUST
/// still be queued (the drain may have folded it without the write), and the
/// next drain's cache MUST be the fold of the committed state. An enqueue that
/// merges into the row already queued (`DO NOTHING`, or an insert skipped when
/// the claim is queued) fails here: the drain deletes that row and nothing
/// queues `x` again.
async fn open_writer_race(pool: &PgPool, x: Uuid, write: &str, bind: Uuid, what: &str) {
    let db = fixture::database_url_for(pool).await;
    let dir = scratch_dir();
    assert!(
        queued(pool).await.contains(&x),
        "{what}: x must start queued"
    );

    let mut writer = pool.begin().await.expect("writer");
    sqlx::query(write)
        .bind(bind)
        .execute(&mut *writer)
        .await
        .unwrap_or_else(|e| panic!("{what}: the writer's statement: {e}"));

    drain(&db, &dir, &[]).ok(&format!("{what}: drain beside an open writer"));

    writer.commit().await.expect("the writer commits");
    assert!(
        queued(pool).await.contains(&x),
        "{what}: x left the queue although its write committed after the drain"
    );
    let r = drain(&db, &dir, &[]);
    r.ok(&format!("{what}: drain after the writer"));
    assert_eq!(r.count("dequeued"), 1, "{what}");
    assert_eq!(queued(pool).await, Vec::<Uuid>::new(), "{what}");
    let drained = cache(pool, x).await;
    recompute_by_list(&db, &dir, x);
    assert_eq!(
        cache(pool, x).await,
        drained,
        "{what}: the drained cache was not the fold of the committed write"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// THE WRITER RACE on the `mass_functions` arm: an uncommitted update of a
/// queued claim's BBA masses.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_an_open_bba_writer_has_changed_stays_queued_until_folded(pool: PgPool) {
    sqlx::query("DELETE FROM belief_recompute_queue")
        .execute(&pool)
        .await
        .expect("start from an empty queue");
    let (x, b, sentinel) = queued_claim(&pool, 0.6).await;
    open_writer_race(
        &pool,
        x,
        "UPDATE mass_functions SET masses = '{\"0\": 0.95, \"0,1\": 0.05}'::jsonb \
          WHERE id = $1",
        b,
        "BBA arm",
    )
    .await;
    assert_ne!(cache(&pool, x).await, sentinel);
}

/// THE WRITER RACE on the `edges` arm: an uncommitted retirement
/// (`valid_to`) of a `supports` edge into a queued claim. Edges have no
/// foreign key to `claims`, so the drain's claim lock never sees this writer.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_an_open_edge_writer_has_changed_stays_queued_until_folded(pool: PgPool) {
    let owner = agent(&pool).await;
    let src = claim(&pool, owner).await;
    let (x, _, _) = queued_claim(&pool, 0.6).await;
    let e: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(src)
    .bind(x)
    .fetch_one(&pool)
    .await
    .expect("a supports edge into x");
    assert!(queued(&pool).await.contains(&x), "the edge queued x");
    open_writer_race(
        &pool,
        x,
        "UPDATE edges SET valid_to = now() WHERE id = $1",
        e,
        "edge arm",
    )
    .await;
}

/// A claim whose row another transaction holds (the key-share lock a BBA
/// insert takes) is left queued and unwritten as `busy`, and the run exits 0;
/// once the lock is gone the next run drains it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_another_transaction_holds_is_left_busy(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    sqlx::query("DELETE FROM belief_recompute_queue")
        .execute(&pool)
        .await
        .expect("start from an empty queue");
    let (x, _, sentinel) = queued_claim(&pool, 0.7).await;

    let mut holder = pool.begin().await.expect("holder");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR KEY SHARE")
        .bind(x)
        .execute(&mut *holder)
        .await
        .expect("hold a key-share lock on x");
    let started = std::time::Instant::now();
    let r = drain(&db, &dir, &[]);
    r.ok("drain beside a holder");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(60),
        "the drain waited on the held claim"
    );
    assert_eq!(r.count("busy"), 1);
    assert_eq!(r.count("dequeued"), 0);
    assert_eq!(cache(&pool, x).await, sentinel);
    assert_eq!(queued(&pool).await, vec![x]);

    holder.rollback().await.expect("release");
    let r = drain(&db, &dir, &[]);
    r.ok("drain after the holder");
    assert_eq!(r.count("dequeued"), 1);
    assert_ne!(cache(&pool, x).await, sentinel);
    std::fs::remove_dir_all(&dir).ok();
}

/// Deleting a claim with BBAs queues it (the cascade's BBA deletes), the
/// delete commits, and the drain dequeues the row as `gone`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_deleted_claim_is_dequeued_as_gone(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let (x, _, _) = queued_claim(&pool, 0.7).await;
    sqlx::query("DELETE FROM belief_recompute_queue")
        .execute(&pool)
        .await
        .expect("empty the queue");
    sqlx::query("DELETE FROM claims WHERE id = $1")
        .bind(x)
        .execute(&pool)
        .await
        .expect("a claim with BBAs deletes");
    assert_eq!(
        queued(&pool).await,
        vec![x],
        "the cascaded BBA delete queued it"
    );

    let r = drain(&db, &dir, &[]);
    r.ok("drain");
    assert_eq!(r.count("gone"), 1);
    assert_eq!(r.count("dequeued"), 1);
    assert_eq!(queued(&pool).await, Vec::<Uuid>::new());
    std::fs::remove_dir_all(&dir).ok();
}

/// The cache columns plus `updated_at`, which a rewrite of the same value
/// still moves.
async fn cache_and_stamp(pool: &PgPool, claim: Uuid) -> (CacheColumns, String) {
    let stamp: String = sqlx::query_scalar("SELECT updated_at::text FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read updated_at");
    (cache(pool, claim).await, stamp)
}

/// Backlog 8b3401d2 through the queue: a retraction queues its claim
/// (migration 386 counts every UPDATE), and a claim whose last BBA was
/// retracted while it kept the retracted fold is vacated by the drain,
/// recorded and reported on `vacated:`. A claim whose cache is ALREADY the
/// vacuous value (what the retract path writes today, and what the first
/// drain wrote here), queued again, is left exactly as it is: not rewritten
/// (`updated_at` does not move), not recorded and not counted as vacated.
#[sqlx::test(migrations = "../../migrations")]
async fn the_drain_vacates_a_claim_whose_last_bba_was_retracted_once(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let waves = dir.join("waves");
    let (x, b, _) = queued_claim(&pool, 0.7).await;
    sqlx::query("DELETE FROM belief_recompute_queue")
        .execute(&pool)
        .await
        .expect("start from an empty queue");

    sqlx::query(
        "UPDATE mass_functions SET retracted_at = now(), retracted_by = source_agent_id, \
                retract_reason = '8b3401d2 fixture' \
          WHERE id = $1",
    )
    .bind(b)
    .execute(&pool)
    .await
    .expect("retract the BBA");
    assert_eq!(
        queued(&pool).await,
        vec![x],
        "PREMISE: the retraction queued its claim"
    );
    // The retracted fold the claim kept (a retraction before the retract
    // path learned to vacate left the cache alone).
    let stale = set_sentinel(&pool, x, frame(&pool).await).await;

    let r = drain(&db, &dir, &["--snapshot-dir", waves.to_str().unwrap()]);
    r.ok("drain");
    let (vacuous, stamp) = cache_and_stamp(&pool, x).await;
    assert_eq!(
        (
            vacuous.belief,
            vacuous.plausibility,
            vacuous.pignistic_prob,
            vacuous.classification.as_deref()
        ),
        (Some(0.0), Some(1.0), Some(0.5), Some("not_enough_info")),
        "the drain did not vacate a claim whose last BBA was retracted (was {stale:?})"
    );
    assert_eq!(r.count("vacated"), 1, "stdout: {}", r.stdout);
    assert_eq!(queued(&pool).await, Vec::<Uuid>::new());
    let first = files_in(&waves);
    let wave_files: Vec<&PathBuf> = first
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .filter(|p| !p.to_string_lossy().ends_with(".scoped.jsonl"))
        .collect();
    assert_eq!(wave_files.len(), 1, "one wave file: {first:?}");
    let records = read_wave(std::io::BufReader::new(
        std::fs::File::open(wave_files[0]).unwrap(),
    ))
    .expect("parse the wave file");
    assert_eq!(records.len(), 1, "one record, for x: {records:?}");
    assert_eq!(records[0].claim_id, x);
    assert_eq!(records[0].before, stale, "`before` is not the stale cache");

    sqlx::query("INSERT INTO belief_recompute_queue (claim_id, reason) VALUES ($1, 'operator')")
        .bind(x)
        .execute(&pool)
        .await
        .expect("queue the vacated claim again");
    let r = drain(&db, &dir, &["--snapshot-dir", waves.to_str().unwrap()]);
    r.ok("second drain");
    assert_eq!(
        cache_and_stamp(&pool, x).await,
        (vacuous, stamp),
        "an already-vacuous cache was rewritten"
    );
    assert_eq!(
        r.count("vacated"),
        0,
        "an already-vacuous claim was counted as vacated again\nstdout: {}",
        r.stdout
    );
    assert_eq!(queued(&pool).await, Vec::<Uuid>::new());
    for f in files_in(&waves)
        .into_iter()
        .filter(|p| !first.contains(p) && p.extension().is_some_and(|e| e == "jsonl"))
    {
        let records = read_wave(std::io::BufReader::new(std::fs::File::open(&f).unwrap()))
            .expect("parse the wave file");
        assert!(
            records.is_empty(),
            "the second drain recorded a change: {records:?}"
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

// ── the relationship pin ───────────────────────────────────────────────────

/// The quoted literals of `src` (double quotes in Rust, single in SQL).
fn literals(src: &str, quote: char) -> BTreeSet<String> {
    src.split(quote)
        .skip(1)
        .step_by(2)
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .map(str::to_string)
        .collect()
}

fn rust_moves(relationship: &str) -> bool {
    !matches!(
        restriction_kind_with_profile(relationship, &RestrictionProfile::scientific()),
        RestrictionKind::Neutral
    )
}

/// `epigraph_relationship_moves_belief` (migration 386) answers exactly as
/// `restriction_kind_with_profile` does, both ways: every relationship the
/// engine's match names (and its upper-cased spelling) is classified alike by
/// both, and every relationship the SQL lists is one the engine transmits.
#[sqlx::test(migrations = "../../migrations")]
async fn the_sql_relationship_list_is_the_engines(pool: PgPool) {
    let sheaf = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../epigraph-engine/src/sheaf.rs"),
    )
    .expect("read sheaf.rs");
    let start = sheaf
        .find("pub fn restriction_kind_with_profile(")
        .expect("the engine's mapping");
    let body = &sheaf[start..];
    let body = &body[..body.find("\n}\n").expect("the function's end")];
    let engine = literals(body, '"');
    assert!(
        engine.iter().any(|r| rust_moves(r)) && engine.iter().any(|r| !rust_moves(r)),
        "the scan must see transmitting and neutral relationships: {engine:?}"
    );

    for r in &engine {
        for spelling in [r.clone(), r.to_uppercase()] {
            let sql: bool =
                sqlx::query_scalar("SELECT public.epigraph_relationship_moves_belief($1)")
                    .bind(&spelling)
                    .fetch_one(&pool)
                    .await
                    .expect("ask the SQL helper");
            assert_eq!(
                sql,
                rust_moves(&spelling),
                "{spelling:?}: the SQL helper and the engine disagree"
            );
        }
    }

    let src: String = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc WHERE proname = 'epigraph_relationship_moves_belief'",
    )
    .fetch_one(&pool)
    .await
    .expect("the helper's source");
    let listed = literals(&src, '\'');
    assert!(
        !listed.is_empty(),
        "no relationship read from the helper: {src}"
    );
    for r in &listed {
        assert!(
            rust_moves(r),
            "the SQL lists {r:?}, which the engine treats as Neutral"
        );
        assert!(
            engine.contains(r),
            "the SQL lists {r:?}, which the engine's match never names"
        );
    }
}
